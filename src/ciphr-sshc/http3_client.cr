require "base64"
require "uri"
require "ciphr-quic"
require "ciphr-ssh/monitor"
require "ciphr-ssh/ssh3/v0_1_7"
require "ciphr-ssh/user_key"
require "./session"
require "./sftp"

module Ciphr::SSHC
  # A connection to an SSH server over HTTP/3, as the program ssh3 has it in
  # its version 0.1.7. It has the methods of `Client`.
  #
  # ```
  # key = Ciphr::SSH::UserKey.load("id_ed25519")
  #
  # # The block is for a certificate that no authority vouches for.
  # client = Ciphr::SSHC::HTTP3Client.new("example.com", "me", [key], 443) do |certificate_key|
  #   known_hosts.check("example.com", 443, certificate_key).known?
  # end
  #
  # client.run("uname -a", output: STDOUT) # => 0
  # client.close
  # ```
  #
  # Each command has its own stream, so that one that waits does not hold up
  # the others.
  class HTTP3Client
    private alias Wire = SSH::SSH3::V0_1_7

    # The name of this client in the header `user-agent`.
    SOFTWARE = "ciphr-sshc"

    # In a request without `authorization`: a public key as Base64, to ask
    # whether the user may log in with it. In the answer: `ok` or `rejected`.
    # Only ciphr-sshd answers it.
    PROBE_HEADER   = "ssh-pubkey-probe"
    PROBE_OK       = "ok"
    PROBE_REJECTED = "rejected"

    # Discards everything written to it.
    private class Discard < IO
      INSTANCE = new

      def read(slice : Bytes) : Int32
        0
      end

      def write(slice : Bytes) : Nil
      end
    end

    @conversation = 0_u64
    @half_close = false

    # Connects to the UDP port *port* and logs in as *user* with the first of
    # the *keys* that the server accepts. A key of `UserKey.load_locked` asks
    # for its passphrase only if the server would accept it, if the server is
    # ciphr-sshd. Other servers do not tell, so that it is asked for each key
    # in turn.
    #
    # *connect_timeout* limits the wait for each answer of the server until the
    # login is complete, not the time that the block or a passphrase takes.
    # *path* is where the server has SSH.
    #
    # The certificate of the server must be for *host* and from an authority in
    # *roots*. For any other, the block decides whether to trust the key of the
    # certificate, as that of a host key. It is called after the server has
    # proved that it owns the key, and before anything about the user is sent.
    # A key that is not an ECDSA key on P-256 is not trusted.
    #
    # There is no other way to connect if this one fails: raises
    # `HostKeyRejected`, `AuthenticationFailed`, `SSH::InvalidKey` for a wrong
    # passphrase, or `ConnectionError`, also if the CPU has no AES, which HTTP/3
    # needs.
    def self.new(host : String, user : String, keys : Enumerable(SSH::UserKey), port : Int = 22,
                 connect_timeout : Time::Span = 30.seconds, path : String = Wire::DEFAULT_PATH,
                 roots : TLS::TrustStore = TLS::TrustStore.system,
                 &certificate_check : SSH::PublicKey -> Bool) : HTTP3Client
      # What the block has accepted
      accepted = Bytes.empty
      again = false
      loop do
        # The key of a certificate that no authority vouches for. Whether to
        # trust it is asked after the handshake, which proves that the server
        # owns it.
        seen = Bytes.empty
        unsupported = false
        untrusted = ->(certificate : TLS::Certificate, _error : TLS::CertificateError) do
          key = certificate_key(certificate)
          unsupported = key.nil?
          seen = key.blob if key
          !unsupported
        end
        quic = begin
          QUIC::Client.connect(host, port.to_i, [QUIC::HTTP3::PROTOCOL], roots, untrusted)
        rescue ex : IO::Error
          raise HostKeyRejected.new("the certificate of the server is not trusted") if unsupported
          raise ConnectionError.new("no connection over HTTP/3 to #{host} port #{port}: #{reason(ex)}", cause: ex)
        end

        unless seen.empty? || seen == accepted
          trusted = begin
            certificate_check.call(SSH::PublicKey.new(seen))
          rescue ex
            quic.close
            raise ex
          end
          unless trusted
            quic.close
            raise HostKeyRejected.new("the certificate of the server is not trusted")
          end
          accepted = seen
        end

        # The server has not waited for the answer: once more. The question
        # comes again only for another key.
        if quic.closed?
          raise ConnectionError.new("no connection over HTTP/3 to #{host} port #{port}: the server has closed it") if again
          again = true
          next
        end
        return new(quic, host, port.to_i, user, keys, connect_timeout, path)
      end
    end

    # Without the socket that sockets have in their messages
    private def self.reason(error : IO::Error) : String
      message = error.message || "unknown error"
      message.includes?("): ") ? message.split("): ", 2)[1] : message
    end

    # The key of a certificate, as that of a host.
    private def self.certificate_key(certificate : TLS::Certificate) : SSH::PublicKey?
      key = certificate.public_key
      return unless key.is_a?(P256::PublicKey)
      SSH::PublicKey.new(SSH::Writer.build do |w|
        w.string(SSH::PublicKey::ECDSA)
        w.string("nistp256")
        w.string(Slice.join({Bytes[4], key.x, key.y}))
      end)
    rescue TLS::Error | SSH::InvalidKey
      nil
    end

    # :nodoc:
    def initialize(@quic : QUIC::Connection, host : String, port : Int32, user : String,
                   keys : Enumerable(SSH::UserKey), @timeout : Time::Span, path : String)
      @http = QUIC::HTTP3::Connection.new(@quic)
      begin
        log_in(host, port, user, keys, path)
      rescue ex : IO::Error
        @http.close
        raise ConnectionError.new(@timed_out ? "the server does not respond" : ex.message, cause: ex)
      rescue ex
        @http.close
        raise ex
      end
    end

    @timed_out = false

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
    # *env* is ignored: the protocol has no way to send it.
    #
    # Raises `RequestRefused` or `ConnectionError`.
    def start(command : String?, terminal : Terminal? = nil, env : Hash(String, String) = {} of String => String) : Session
      start(command ? Wire::Exec.new(command) : Wire::Shell.new, terminal)
    end

    # Starts a transfer of files.
    #
    # Raises `RequestRefused` or `ConnectionError`.
    def sftp : SFTP
      SFTP.new(start(Wire::Subsystem.new("sftp"), nil))
    end

    # Does nothing: over HTTP/3, the connection itself asks for a sign of life
    # every 15 seconds, and ends after a minute without any.
    def keep_alive(interval : Time::Span, count : Int = 3) : Nil
      raise ArgumentError.new("interval must be positive") unless interval.positive?
    end

    # Closes the connection and all sessions.
    def close : Nil
      @http.close
    end

    private def start(body : Wire::RequestBody, terminal : Terminal?) : Session
      stream = @quic.open_stream
      session = StreamSession.new(stream, @quic, @half_close)
      begin
        buffer = IO::Memory.new
        Wire.write_channel_header(buffer, Wire::ChannelHeader.new(@conversation, "session"))
        if terminal
          # Without modes
          pty = Wire::Pty.new(terminal.type, terminal.columns.to_u64, terminal.rows.to_u64, 0_u64, 0_u64, Bytes[0])
          Wire.write_message(buffer, Wire::Request.new(pty))
        end
        Wire.write_message(buffer, Wire::Request.new(body))
        stream.write(buffer.to_slice)
        session.open
        session
      rescue ex
        session.close
        raise ex
      end
    rescue ex : IO::Error
      raise ConnectionError.new(ex.message, cause: ex)
    end

    private def log_in(host : String, port : Int32, user : String, keys : Enumerable(SSH::UserKey), path : String) : Nil
      authority = host.includes?(':') ? "[#{host}]:#{port}" : "#{host}:#{port}"
      target = "#{path}?#{URI::Params.encode({Wire::USER_PARAMETER => user})}"
      exporter = @quic.export(Wire::EXPORTER_LABEL, Bytes.empty, Wire::EXPORTER_SIZE)
      # Until a server does not answer the question
      probing = true
      tried = false

      keys.each do |key|
        if key.locked? && probing
          response = request(authority, target) { |headers| headers[PROBE_HEADER] = Base64.strict_encode(key.public_key.blob) }
          response.stream.close
          check(response)
          case response.headers.fetch(PROBE_HEADER, "")
          when PROBE_REJECTED then next
          when PROBE_OK
          else probing = false
          end
        end

        tried = true
        # Asks for the passphrase. The token is made after it, as it is not
        # valid for long.
        key.sign(Bytes.empty) if key.locked?
        token = token(key, user, exporter)
        response = request(authority, target) { |headers| headers["authorization"] = "Bearer #{token}" }
        if response.status == 200
          @conversation = response.stream.id
          @half_close = Wire.read_version(response.headers, Wire::Side::Server).half_close?
          return
        end
        response.stream.close
        check(response)
      end
      raise AuthenticationFailed.new(tried ? "the server did not accept the key" : "no keys that the server accepts")
    end

    private def request(authority : String, target : String, & : HTTP::Headers ->) : QUIC::HTTP3::Response
      headers = HTTP::Headers.new
      Wire.add_version(headers, Wire::Side::Client, SOFTWARE, VERSION)
      yield headers

      # Only the answer has a limit, not what a person does before.
      done = ::Channel(Nil).new
      spawn do
        select
        when done.receive?
        when timeout(@timeout)
          @timed_out = true
          @http.close
        end
      end
      begin
        @http.connect(authority, target, Wire::PROTOCOL, headers)
      ensure
        done.close
      end
    end

    # Goes on after an answer that is about the key. Raises for others.
    private def check(response : QUIC::HTTP3::Response) : Nil
      case response.status
      when 401
      when 403 then raise ConnectionError.new("the server does not speak this version of SSH over HTTP/3")
      when 404 then raise ConnectionError.new("the server has no SSH there")
      when 503 then raise ConnectionError.new("the server has too many connections")
      else          raise ConnectionError.new("the server answered with the status #{response.status}")
      end
    end

    # A JSON Web Token (RFC 7519) that the key has signed.
    private def token(key : SSH::UserKey, user : String, exporter : Bytes) : String
      content = "#{encode(%({"alg":"EdDSA","typ":"JWT"}).to_slice)}.#{encode(Wire.claims(user, exporter).to_slice)}"
      # In the signature of SSH, after its type
      reader = SSH::Reader.new(key.sign(content.to_slice))
      reader.string
      "#{content}.#{encode(reader.string)}"
    end

    private def encode(bytes : Bytes) : String
      Base64.urlsafe_encode(bytes, padding: false)
    end
  end

  # A `Session` in a stream of HTTP/3.
  #
  # :nodoc:
  class StreamSession < Session
    include IO::Buffered

    private alias Wire = SSH::SSH3::V0_1_7

    # Output that may wait to be read. The server can then not send more.
    private BUFFER_SIZE = 4 * 1024 * 1024

    # Room for the type and the sizes in a message with data
    private OVERHEAD = 16

    getter stderr : IO { ErrorInput.new(self) }
    getter failure : String?

    @monitor = SSH::Monitor.new
    @write_mutex = Mutex.new
    @output = Deque(Bytes).new
    @errors = Deque(Bytes).new
    @buffered = 0
    @end_of_input = false
    # The server has ended the session, or the connection is lost.
    @ended = false
    @closing = false
    @input_closed = false
    @opened = false
    @refusal = ""
    @exit_status = -1
    @exit_signal = ""
    @chunk : Int32 = Wire::MAX_PACKET_SIZE.to_i - OVERHEAD

    # With *half_close*, the server takes the end of the stream for the end of
    # the input, and goes on.
    def initialize(@stream : QUIC::Stream, @quic : QUIC::Connection, @half_close : Bool)
      # Like sockets, so that prompts appear without a flush
      self.sync = true
      spawn { read_messages }
    end

    def exit_signal : String?
      @monitor.synchronize { @exit_signal.empty? ? nil : @exit_signal }
    end

    # Waits until the server has accepted the channel. Raises `RequestRefused`
    # if it has not.
    def open : Nil
      @monitor.synchronize do
        until @opened || @ended
          @monitor.wait
        end
        next if @opened
        raise RequestRefused.new("the server refused a session: #{@refusal}") unless @refusal.empty?
        raise ConnectionError.new(@failure || "the session ended")
      end
    end

    def close_input : Nil
      return if @monitor.synchronize { @input_closed || @ended || @closing }
      flush
      # After a message that is being sent
      @write_mutex.synchronize do
        first = @monitor.synchronize do
          closed, @input_closed = @input_closed, true
          !closed && !@ended && !@closing
        end
        # Another server would end the session without an exit status.
        @stream.close_write if first && @half_close
      end
    end

    def wait : Int32
      @monitor.synchronize do
        until @ended
          @monitor.wait
        end
        return @exit_status if @exit_status >= 0
        return 255 unless @exit_signal.empty?
        raise ConnectionError.new(@failure || "the session ended without an exit status")
      end
    end

    def resize(columns : Int, rows : Int) : Nil
      send(Wire::Request.new(Wire::WindowChange.new(columns.to_u64, rows.to_u64, 0_u64, 0_u64)))
    end

    def finish : Nil
      over = @monitor.synchronize do
        next true if @closing
        @closing = true
        @end_of_input = true
        @monitor.broadcast
        @ended
      end
      return if over
      # The server ends the command, unless that ignores it.
      @stream.reset(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
      @stream.stop_reading(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
    rescue IO::Error
      # The connection is gone.
    end

    protected def end_input : Nil
      @monitor.synchronize do
        @end_of_input = true
        @monitor.broadcast
      end
    end

    protected def ending? : Bool
      @monitor.synchronize { @ended || @closing }
    end

    # Waits for data in *queue* and moves it to *slice*. Returns the size, 0 at
    # the end.
    protected def take(queue : Deque(Bytes), slice : Bytes) : Int32
      return 0 if slice.empty?
      @monitor.synchronize do
        while queue.empty?
          # What has arrived before the end stays to be read.
          return 0 if @end_of_input || @ended
          @monitor.wait
        end
        return 0 if @end_of_input
        data = queue.shift
        count = Math.min(data.size, slice.size)
        data[0, count].copy_to(slice)
        queue.unshift(data + count) if count < data.size
        @buffered -= count
        @monitor.broadcast
        count
      end
    end

    private def unbuffered_read(slice : Bytes) : Int32
      take(@output, slice)
    end

    private def unbuffered_write(slice : Bytes) : Nil
      until slice.empty?
        part = slice[0, Math.min(slice.size, @chunk)]
        send(Wire::Data.new(part))
        slice += part.size
      end
    end

    private def unbuffered_flush : Nil
    end

    # Closing the session ends the command, unless it ignores that.
    private def unbuffered_close : Nil
      finish
    end

    private def unbuffered_rewind : Nil
      raise IO::Error.new("can't rewind")
    end

    private def send(message : Wire::Message) : Nil
      buffer = IO::Memory.new
      Wire.write_message(buffer, message)
      @write_mutex.synchronize do
        raise IO::Error.new("session closed") if @monitor.synchronize { @ended || @closing || @input_closed }
        @stream.write(buffer.to_slice)
      end
    end

    private def read_messages : Nil
      loop do
        case message = Wire.read_message(@stream)
        in Wire::EndOfStream
          break
        in Wire::Confirmation
          @monitor.synchronize do
            @chunk = Math.max(Math.min(message.max_packet_size, Wire::MAX_PACKET_SIZE).to_i - OVERHEAD, 1)
            @opened = true
            @monitor.broadcast
          end
        in Wire::Failure
          @monitor.synchronize { @refusal = message.message.empty? ? "reason #{message.reason}" : message.message }
          break
        in Wire::Data
          receive(message.bytes, message.type == Wire::STDERR ? @errors : @output) if message.type <= Wire::STDERR
        in Wire::Request
          # The server of ssh3 does not end the stream after it.
          break if receive(message.body)
        end
      end
      conclude("")
      @stream.close
    rescue ex : SSH::ProtocolError
      conclude(ex.message || "protocol error")
      give_up
    rescue ex : IO::Error
      # Of this stream, or of the connection
      conclude(@quic.closed? ? (ex.message || "the connection is lost") : "")
      give_up
    end

    private def receive(data : Bytes, queue : Deque(Bytes)) : Nil
      return if data.empty?
      @monitor.synchronize do
        while @buffered >= BUFFER_SIZE && !@end_of_input
          @monitor.wait
        end
        next if @end_of_input
        queue << data
        @buffered += data.size
        @monitor.broadcast
      end
    end

    # Returns whether the request tells how the command has ended.
    private def receive(body : Wire::RequestBody) : Bool
      case body
      when Wire::ExitStatus
        @monitor.synchronize { @exit_status = Math.min(body.status, Int32::MAX.to_u64).to_i }
        true
      when Wire::ExitSignal
        @monitor.synchronize { @exit_signal = body.name.empty? ? "UNKNOWN" : body.name }
        true
      else
        false
      end
    end

    # What was received stays to be read.
    private def conclude(failure : String) : Nil
      @monitor.synchronize do
        @failure = failure unless failure.empty? || @closing
        @ended = true
        @monitor.broadcast
      end
    end

    private def give_up : Nil
      @stream.reset(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
      @stream.stop_reading(QUIC::HTTP3::ErrorCode::RequestCancelled.value)
    rescue IO::Error
    end

    private class ErrorInput < IO
      def initialize(@session : StreamSession)
      end

      def read(slice : Bytes) : Int32
        @session.take(@session.@errors, slice)
      end

      def write(slice : Bytes) : Nil
        raise IO::Error.new("not opened for writing")
      end
    end
  end
end
