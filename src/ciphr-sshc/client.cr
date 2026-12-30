require "ciphr-ssh/user_key"
require "socket"
require "./client_transport"
require "./session"
require "./sftp"

module Ciphr::SSHC
  # A connection to an SSH server.
  #
  # ```
  # key = Ciphr::SSH::UserKey.load("id_ed25519")
  # known_hosts = Ciphr::SSH::KnownHosts.new
  #
  # client = Ciphr::SSHC::Client.new("example.com", "me", [key],
  #   host_key_types: known_hosts.types("example.com", 22)) do |host_key|
  #   known_hosts.check("example.com", 22, host_key).known?
  # end
  #
  # client.run("uname -a", output: STDOUT) # => 0
  # client.close
  # ```
  class Client
    private alias Message = SSH::Message
    private alias Reader = SSH::Reader
    private alias Writer = SSH::Writer

    private REQUEST_SUCCESS = 81_u8

    # Discards everything written to it.
    private class Discard < IO
      INSTANCE = new

      def read(slice : Bytes) : Int32
        0
      end

      def write(slice : Bytes) : Nil
      end
    end

    @sessions = {} of UInt32 => ChannelSession::Channel
    @mutex = Mutex.new
    @next_id = 0_u32
    @ended = false
    @last_received : Time::Instant = Time.instant

    # Why the connection was closed, if this side did it
    @failure : String?

    # Connects and logs in as *user* with the first of the *keys* that the server
    # accepts. A key of `UserKey.load_locked` asks for its passphrase only if the
    # server would accept it.
    #
    # *connect_timeout* limits the wait for the connection, and then for each
    # answer of the server until the login is complete.
    #
    # The block decides whether to trust the key of the server. The server has
    # proved that it owns it.
    #
    # Raises `HostKeyRejected`, `AuthenticationFailed`, `ConnectionError`,
    # `SSH::InvalidKey` for a wrong passphrase, or `IO::Error` if there is no
    # connection at all.
    def self.new(host : String, user : String, keys : Enumerable(SSH::UserKey), port : Int = 22,
                 connect_timeout : Time::Span? = 30.seconds, host_key_types : Array(String) = SSH::PublicKey::TYPES,
                 &host_key_check : SSH::PublicKey -> Bool) : Client
      socket = TCPSocket.new(host, port, connect_timeout: connect_timeout)
      socket.tcp_nodelay = true
      socket.keepalive = true
      socket.read_timeout = socket.write_timeout = connect_timeout
      new(ClientTransport.new(socket, host_key_types, host_key_check), user, keys, socket)
    end

    # :nodoc:
    def initialize(@transport : ClientTransport, user : String, keys : Enumerable(SSH::UserKey), socket : TCPSocket? = nil)
      begin
        @transport.handshake
        log_in(user, keys)
        # Later, only `#keep_alive` limits the silence.
        socket.read_timeout = socket.write_timeout = nil if socket
      rescue ex
        disconnect(ex) if ex.is_a?(SSH::ProtocolError)
        @transport.close
        case ex
        when IO::TimeoutError
          raise ConnectionError.new("the server does not respond", cause: ex)
        when SSH::ProtocolError, IO::Error
          raise ConnectionError.new(ex.message, cause: ex)
        when SSH::Disconnected
          raise ConnectionError.new(ex.message || "the server closed the connection", cause: ex)
        else
          raise ex
        end
      end
      spawn { read_messages }
    end

    # Runs *command*, or a login shell if it is `nil`, and returns its exit
    # status, or 255 if a signal ended it. See `Session#pipe`.
    #
    # Raises `RequestRefused` or `ConnectionError`.
    def run(command : String?, input : IO? = nil, output : IO = Discard::INSTANCE, error : IO = Discard::INSTANCE) : Int32
      start(command).pipe(input, output, error)
    end

    # Starts *command*, or a login shell if it is `nil`, and returns the session
    # to talk to it.
    #
    # The server may ignore variables in *env*. Most accept `LANG` and `LC_*`.
    #
    # Raises `RequestRefused` or `ConnectionError`.
    def start(command : String?, terminal : Terminal? = nil, env : Hash(String, String) = {} of String => String) : Session
      command ? start("exec", command, terminal, env) : start("shell", nil, terminal, env)
    end

    # Starts a transfer of files.
    #
    # Raises `RequestRefused` or `ConnectionError`.
    def sftp : SFTP
      SFTP.new(start("subsystem", "sftp", nil, {} of String => String))
    end

    private def start(type : String, argument : String?, terminal : Terminal?, env : Hash(String, String)) : Session
      session = open_session
      begin
        if terminal
          accepted = session.request("pty-req") do |w|
            w.string(terminal.type)
            w.uint32(terminal.columns)
            w.uint32(terminal.rows)
            w.uint32(0)
            w.uint32(0)
            w.string(Bytes[0]) # no modes
          end
          raise RequestRefused.new("the server refused a terminal") unless accepted
        end

        env.each do |name, value|
          session.request("env", wait: false) do |w|
            w.string(name)
            w.string(value)
          end
        end

        accepted = session.request(type) { |w| w.string(argument) if argument }
        raise RequestRefused.new("the server refused the request #{type}") unless accepted
        ChannelSession.new(session)
      rescue ex
        session.close
        raise ex
      end
    rescue ex : IO::Error
      raise ConnectionError.new(ex.message, cause: ex)
    end

    # Asks the server for a sign of life whenever nothing was received for
    # *interval*. After *count* questions without any answer, closes the
    # connection at the next one. It never does if *count* is 0.
    #
    # This also keeps routers from forgetting an idle connection.
    def keep_alive(interval : Time::Span, count : Int = 3) : Nil
      raise ArgumentError.new("interval must be positive") unless interval.positive?
      spawn do
        unanswered = 0
        waiting_since = @last_received
        loop do
          remaining = waiting_since + interval - Time.instant
          sleep remaining if remaining.positive?
          break if @ended
          if @last_received > waiting_since
            unanswered = 0
            waiting_since = @last_received
            next
          end
          next if Time.instant < waiting_since + interval

          unanswered += 1
          if count > 0 && unanswered > count
            @failure = "the server does not respond"
            @transport.close
            break
          end
          waiting_since = Time.instant
          # Sending may block if the server does not read.
          spawn { ask_for_life }
        end
      end
    end

    private def ask_for_life : Nil
      @transport.send(Writer.build(Message::GLOBAL_REQUEST) do |w|
        w.string("keepalive@openssh.com")
        w.bool(true)
      end)
    rescue IO::Error | SSH::Disconnected
    end

    # Closes the connection and all sessions.
    def close : Nil
      begin
        @transport.disconnect(11_u32, "") # SSH_DISCONNECT_BY_APPLICATION
      rescue IO::Error
      end
      @transport.close
    end

    private def open_session : ChannelSession::Channel
      session = ChannelSession::Channel.new(@transport)
      id = 0_u32
      @mutex.synchronize do
        raise ConnectionError.new("the connection is closed") if @ended
        id = @next_id
        @next_id &+= 1
        @sessions[id] = session
      end
      session.open(id)
      session
    end

    private def log_in(user : String, keys : Enumerable(SSH::UserKey)) : Nil
      @transport.send(Writer.build(Message::SERVICE_REQUEST, &.string("ssh-userauth")))
      message = @transport.read
      raise SSH::ProtocolError.new("unexpected message #{message[0]}") unless message[0] == Message::SERVICE_ACCEPT

      refusal = nil
      accepted = false
      keys.each do |key|
        answer = nil
        # Without a passphrase to ask for, the signature alone is faster.
        if key.locked?
          @transport.send(authentication_request(user, key, signed: false))
          answer = read_authentication_answer || raise SSH::ProtocolError.new("login without a signature")
        end
        unless answer.is_a?(Refusal)
          @transport.send(authentication_request(user, key, signed: true))
          answer = read_authentication_answer
        end

        case answer
        in Nil  then return
        in Bool then raise SSH::ProtocolError.new("unexpected message #{Message::USERAUTH_PK_OK}")
        in Refusal
          refusal = answer
          accepted ||= answer.partial_success
          break unless answer.methods.includes?("publickey")
        end
      end

      raise AuthenticationFailed.new("no keys") unless refusal
      methods = refusal.methods.join(',')
      raise AuthenticationFailed.new(accepted ? "the server accepted the key, but also requires: #{methods}" : "the server did not accept the key, but offers: #{methods}")
    end

    # The methods that can continue. After a partial success, the server wants
    # another one, too.
    private record Refusal, methods : Array(String), partial_success : Bool

    # Returns `nil` after a success, or `true` if the server would accept the key.
    private def read_authentication_answer : Refusal | Bool | Nil
      loop do
        message = @transport.read
        case message[0]
        when Message::USERAUTH_SUCCESS then return
        when Message::USERAUTH_PK_OK   then return true
        when Message::USERAUTH_FAILURE
          reader = Reader.new(message[1..])
          return Refusal.new(reader.names, reader.bool)
        when Message::USERAUTH_BANNER # Only for people
        else raise SSH::ProtocolError.new("unexpected message #{message[0]}")
        end
      end
    end

    # Without a signature, it asks whether the server would accept the key.
    private def authentication_request(user : String, key : SSH::UserKey, signed : Bool) : Bytes
      request = Writer.build(Message::USERAUTH_REQUEST) do |w|
        w.string(user)
        w.string("ssh-connection")
        w.string("publickey")
        w.bool(signed)
        w.string(key.public_key.type)
        w.string(key.public_key.blob)
      end
      return request unless signed

      signature = key.sign(Writer.build do |w|
        w.string(@transport.session_id)
        w.bytes(request)
      end)
      request + Writer.build(&.string(signature))
    end

    private def read_messages : Nil
      loop do
        message = @transport.read
        @last_received = Time.instant
        dispatch(message)
      end
    rescue ex : SSH::ProtocolError
      disconnect(ex)
    rescue SSH::Disconnected | IO::Error
    ensure
      @transport.close
      sessions = @mutex.synchronize do
        @ended = true
        @sessions.values
      end
      sessions.each(&.lose_connection(@failure))
    end

    private def disconnect(error : SSH::ProtocolError) : Nil
      @transport.disconnect(error.reason, error.message || "")
    rescue IO::Error
    end

    private def dispatch(message : Bytes) : Nil
      reader = Reader.new(message[1..])
      case message[0]
      when Message::USERAUTH_BANNER
        # Nothing to do
      when Message::GLOBAL_REQUEST
        reader.string
        @transport.reply(Bytes[Message::REQUEST_FAILURE]) if reader.bool
      when REQUEST_SUCCESS, Message::REQUEST_FAILURE
        # The answer to `#keep_alive`
      when Message::CHANNEL_OPEN
        reader.string
        id = reader.uint32
        @transport.reply(Writer.build(Message::CHANNEL_OPEN_FAILURE) do |w|
          w.uint32(id)
          w.uint32(1) # SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
          w.string("not supported")
          w.string("")
        end)
      when Message::CHANNEL_OPEN_CONFIRMATION
        session(reader).receive_confirmation(reader.uint32, reader.uint32, reader.uint32)
      when Message::CHANNEL_OPEN_FAILURE
        id = reader.uint32
        session = session(id)
        reader.uint32
        remove(id)
        session.receive_failure(reader.text)
      when Message::CHANNEL_WINDOW_ADJUST
        session(reader).receive_window_adjust(reader.uint32)
      when Message::CHANNEL_DATA
        session(reader).receive(reader.string)
      when Message::CHANNEL_EXTENDED_DATA
        session = session(reader)
        error = reader.uint32 == 1 # SSH_EXTENDED_DATA_STDERR
        error ? session.receive_error(reader.string) : session.discard(reader.string)
      when Message::CHANNEL_EOF
        session(reader).receive_eof
      when Message::CHANNEL_CLOSE
        id = reader.uint32
        session = session(id)
        remove(id)
        session.receive_close
        spawn { session.finish }
      when Message::CHANNEL_REQUEST
        session = session(reader)
        type = reader.text
        wants_reply = reader.bool
        known = session.receive_request(type, reader)
        session.reply(known) if wants_reply
      when Message::CHANNEL_SUCCESS
        session(reader).receive_answer(true)
      when Message::CHANNEL_FAILURE
        session(reader).receive_answer(false)
      else
        @transport.unimplemented
      end
    end

    private def session(reader : Reader) : ChannelSession::Channel
      session(reader.uint32)
    end

    private def session(id : UInt32) : ChannelSession::Channel
      @mutex.synchronize { @sessions[id]? } || raise SSH::ProtocolError.new("unknown channel")
    end

    private def remove(id : UInt32) : Nil
      @mutex.synchronize { @sessions.delete(id) }
    end
  end
end
