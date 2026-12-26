require "./spec_helper"

private HOST_KEY = Ciphr::SSH::HostKey.generate
private KEY      = Ciphr::SSH::UserKey.generate

private def handle(session : Ciphr::SSHD::Session) : Nil
  case session.command
  when "cat"
    IO.copy(session, session)
  when "status"
    session.print "out"
    session.stderr.print "err"
    session.exit_status = 3
  when "zeros"
    20.times { session.write(Bytes.new(1_000_000)) }
  when "errors"
    20.times { session.stderr.write(Bytes.new(1_000_000)) }
  when "stop"
    # Ends without reading the input
  when "env"
    session.print session.env
  when "terminal"
    terminal = session.terminal.not_nil!
    session.puts "#{terminal.type} #{terminal.columns} #{terminal.rows}"
    session.on_resize { |size| session.puts "#{size.columns} #{size.rows}" }
    session.gets
  when nil
    session.print "shell"
  end
end

private def with_server(terminals = true, &)
  server = Ciphr::SSHD::Server.new(HOST_KEY)
  server.terminals = terminals
  server.authenticate { |user, key| user == "me" ? key == KEY.public_key : user == "locked" && key != KEY.public_key }
  server.handle { |session| handle(session) }
  listener = TCPServer.new("127.0.0.1", 0)
  spawn { server.listen(listener) }
  yield listener.local_address.port
ensure
  server.try &.close
end

private def with_client(terminals = true, &)
  with_server(terminals) do |port|
    client = Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], port) { true }
    begin
      yield client
    ensure
      client.close
    end
  end
end

private def run(client, command, input = nil) : {Int32, String, String}
  output, error = IO::Memory.new, IO::Memory.new
  status = client.run(command, input.try { |text| IO::Memory.new(text) }, output, error)
  {status, output.to_s, error.to_s}
end

private class FailingInput < IO
  def read(slice : Bytes) : Int32
    raise IO::Error.new("read failed")
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("not writable")
  end
end

private class FailingOutput < IO
  def read(slice : Bytes) : Int32
    0
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("write failed")
  end
end

describe Ciphr::SSHC::Client do
  it "runs commands" do
    with_client do |client|
      run(client, "status").should eq({3, "out", "err"})
      run(client, "cat", "hello").should eq({0, "hello", ""})
      run(client, "cat").should eq({0, "", ""})
      run(client, nil).should eq({0, "shell", ""})
      run(client, "stop", "x" * 5_000_000).should eq({0, "", ""})
    end
  end

  it "transfers a lot of data in both directions" do
    with_client do |client|
      data = Random.new(1).random_bytes(10_000_000)
      output = IO::Memory.new
      client.run("cat", IO::Memory.new(data), output).should eq 0
      (output.to_slice == data).should be_true
      run(client, "zeros")[1].bytesize.should eq 20_000_000
      run(client, "errors")[2].bytesize.should eq 20_000_000
      client.run("zeros").should eq 0
      client.run("errors").should eq 0
    end
  end

  it "stops pipe promptly on input or stderr write errors" do
    with_client do |client|
      expect_raises(IO::Error, "read failed") do
        client.run("cat", input: FailingInput.new)
      end
      expect_raises(IO::Error, "write failed") do
        client.run("errors", error: FailingOutput.new)
      end
    end
  end

  it "runs several commands at the same time" do
    with_client do |client|
      results = Channel({Int32, String, String}).new
      5.times { |i| spawn { results.send(run(client, "cat", i.to_s * 300_000)) } }
      Array.new(5) { results.receive[1] }.sort!.should eq Array.new(5) { |i| i.to_s * 300_000 }
    end
  end

  it "talks to a command" do
    with_client do |client|
      session = client.start("cat")
      3.times do |i|
        session.puts "line #{i}"
        session.gets.should eq "line #{i}"
      end
      session.close_input
      expect_raises(IO::Error) { session.puts "more" }
      session.gets.should be_nil
      session.wait.should eq 0
      session.close
    end
  end

  it "requests a terminal and variables" do
    with_client do |client|
      session = client.start("terminal", Ciphr::SSHC::Terminal.new("xterm", 80_u32, 24_u32))
      session.gets.should eq "xterm 80 24"
      session.resize(100, 50)
      session.gets.should eq "100 50"
      session.puts
      session.wait.should eq 0

      session = client.start("env", env: {"LANG" => "C", "OTHER" => "x"})
      session.gets_to_end.should eq({"LANG" => "C"}.to_s)
    end

    with_client(terminals: false) do |client|
      expect_raises(Ciphr::SSHC::RequestRefused, "terminal") do
        client.start("terminal", Ciphr::SSHC::Terminal.new("xterm", 80_u32, 24_u32))
      end
      run(client, "status")[0].should eq 3
    end
  end

  it "passes the host key to the block" do
    with_server do |port|
      seen = nil
      expect_raises(Ciphr::SSHC::HostKeyRejected) do
        Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], port) { |key| seen = key; false }
      end
      key = seen.not_nil!
      key.type.should eq "ecdsa-sha2-nistp256"
      key.blob.should eq HOST_KEY.public_key.blob
      key.fingerprint.should match /\ASHA256:[A-Za-z0-9+\/]{43}\z/

      expect_raises(Ciphr::SSHC::ConnectionError, "no common algorithms") do
        Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], port, host_key_types: ["ssh-ed25519"]) { true }
      end
    end
  end

  it "tries all keys" do
    with_server do |port|
      other = Ciphr::SSH::UserKey.generate
      Ciphr::SSHC::Client.new("127.0.0.1", "me", [other, KEY], port) { true }.close
      expect_raises(Ciphr::SSHC::AuthenticationFailed, "publickey") do
        Ciphr::SSHC::Client.new("127.0.0.1", "me", [other], port) { true }
      end
      expect_raises(Ciphr::SSHC::AuthenticationFailed) { Ciphr::SSHC::Client.new("127.0.0.1", "you", [KEY], port) { true } }
      expect_raises(Ciphr::SSHC::AuthenticationFailed, "no keys") do
        Ciphr::SSHC::Client.new("127.0.0.1", "me", [] of Ciphr::SSH::UserKey, port) { true }
      end
    end
  end

  it "ends sessions with the connection" do
    with_client do |client|
      session = client.start("cat")
      client.close
      session.gets.should be_nil
      expect_raises(Ciphr::SSHC::ConnectionError) { session.wait }
      expect_raises(Ciphr::SSHC::ConnectionError) { client.start("cat") }
    end
  end

  it "rejects other servers" do
    {"HTTP/1.1 400 Bad Request\r\n\r\n", "SSH-1.5-old\r\n", ""}.each do |answer|
      listener = TCPServer.new("127.0.0.1", 0)
      spawn do
        listener.accept do |socket|
          socket << answer
          socket.flush
          socket.close_write
          socket.gets
        end
      end
      expect_raises(Ciphr::SSHC::ConnectionError) do
        Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], listener.local_address.port) { true }
      end
      listener.close
    end
  end

  it "reads any greeting of a server" do
    server_line = "SSH-2.0-caf\xe9\r\n"
    {server_line, "x" * 8192 + "SSH-1.5-no\r\n" + server_line}.each do |greeting|
      listener = TCPServer.new("127.0.0.1", 0)
      # Then it is silent.
      spawn do
        socket = listener.accept
        socket << greeting
        socket.flush
        sleep 10.seconds
      end
      expect_raises(Ciphr::SSHC::ConnectionError, "the server does not respond") do
        Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], listener.local_address.port, connect_timeout: 100.milliseconds) { true }
      end
      listener.close
    end
  end

  it "limits the time only until the login" do
    with_server do |port|
      client = Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], port, connect_timeout: 200.milliseconds) { true }
      sleep 400.milliseconds
      run(client, "status").should eq({3, "out", "err"})
      client.close
    end
  end

  it "asks for the passphrase only of a key that the server accepts" do
    file = File.join(__DIR__, "fixtures", "encrypted")
    asked = 0
    locked = -> { Ciphr::SSH::UserKey.load_locked(file) { asked += 1; "pass phrase" } }
    with_server do |port|
      Ciphr::SSHC::Client.new("127.0.0.1", "me", [locked.call, KEY], port) { true }.close
      asked.should eq 0
      Ciphr::SSHC::Client.new("127.0.0.1", "locked", [locked.call], port) { true }.close
      asked.should eq 1
      wrong = Ciphr::SSH::UserKey.load_locked(file) { "x" }
      expect_raises(Ciphr::SSH::InvalidKey, "wrong passphrase") do
        Ciphr::SSHC::Client.new("127.0.0.1", "locked", [wrong], port) { true }
      end
    end
  end

  # A server whose signature does not fit its host key
  it "verifies that the server owns the host key" do
    socket, server = UNIXSocket.pair
    other = Ciphr::SSH::HostKey.generate
    host_key = Ciphr::SSH::HostKey.generate
    pointerof(host_key.@public_key).value = other.public_key
    spawn do
      Ciphr::SSHD::ServerTransport.new(server, host_key).handshake
    rescue Ciphr::SSH::Disconnected | Ciphr::SSH::ProtocolError | IO::Error
    end
    transport = Ciphr::SSHC::ClientTransport.new(socket, Ciphr::SSH::PublicKey::TYPES, ->(_key : Ciphr::SSH::PublicKey) { true })
    expect_raises(Ciphr::SSHC::ConnectionError, "invalid signature") { Ciphr::SSHC::Client.new(transport, "me", [KEY]) }
    server.close
  end

  it "replaces the keys during a transfer" do
    socket, server = UNIXSocket.pair
    connection = Ciphr::SSHD::Connection.new(
      Ciphr::SSHD::ServerTransport.new(server, HOST_KEY, rekey_after: 700_000_i64),
      Ciphr::SSHD::Connection::Authenticator.new { true },
      Ciphr::SSHD::Connection::Handler.new { |session| handle(session) },
    )
    spawn { connection.run }
    checks = 0
    check = ->(_key : Ciphr::SSH::PublicKey) { checks += 1; true }
    transport = Ciphr::SSHC::ClientTransport.new(socket, Ciphr::SSH::PublicKey::TYPES, check, rekey_after: 300_000_i64)
    client = Ciphr::SSHC::Client.new(transport, "me", [KEY])
    data = Random.new(2).random_bytes(8_000_000)
    output = IO::Memory.new
    client.run("cat", IO::Memory.new(data), output).should eq 0
    (output.to_slice == data).should be_true
    checks.should eq 1
    client.close
  end
end

describe "Ciphr::SSHC::Client#keep_alive" do
  it "keeps a connection whose server answers" do
    with_client do |client|
      client.keep_alive(10.milliseconds, 1)
      sleep 200.milliseconds
      run(client, "status").should eq({3, "out", "err"})
    end
  end

  it "closes a connection whose server does not answer" do
    with_server do |port|
      # Between them, passes everything on until it is told to stop.
      listener = TCPServer.new("127.0.0.1", 0)
      stopped = false
      spawn do
        client_side = listener.accept
        server_side = TCPSocket.new("127.0.0.1", port)
        { {client_side, server_side}, {server_side, client_side} }.each do |from, to|
          spawn do
            buffer = Bytes.new(4096)
            while (size = from.read(buffer)) > 0
              sleep 1.minute if stopped
              to.write(buffer[0, size])
            end
          rescue IO::Error
          end
        end
      end

      client = Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], listener.local_address.port) { true }
      session = client.start("cat")
      client.keep_alive(20.milliseconds, 2)
      stopped = true
      # Also while a write waits
      spawn do
        loop { session.write(Bytes.new(100_000)) }
      rescue IO::Error
      end
      expect_raises(Ciphr::SSHC::ConnectionError, "the server does not respond") { session.wait }
      expect_raises(Ciphr::SSHC::ConnectionError) { client.start("cat") }
      client.close
    end
  end
end
