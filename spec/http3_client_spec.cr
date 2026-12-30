require "./spec_helper"
require "ciphr-sshd/sftp"
require "file_utils"

private alias QUIC = Ciphr::QUIC
private alias Wire = Ciphr::SSH::SSH3::V0_1_7

private HOST_KEY  = Ciphr::SSH::HostKey.generate
private KEY       = Ciphr::SSH::UserKey.generate
private OTHER     = Ciphr::SSH::UserKey.generate
private ENCRYPTED = File.join(__DIR__, "fixtures", "encrypted")
private NO_ROOTS  = Ciphr::TLS::TrustStore.new([] of Ciphr::TLS::Certificate)
private GONE      = Channel(Nil).new(8)

private def handle(session : Ciphr::SSHD::Session) : Nil
  case session.command
  when "cat"
    IO.copy(session, session)
  when "status"
    session.print "out"
    session.stderr.print "err"
    session.exit_status = 3
  when "zeros"
    5.times { session.write(Bytes.new(1_000_000)) }
  when "errors"
    5.times { session.stderr.write(Bytes.new(1_000_000)) }
  when "stop"
    # Ends without reading the input
  when "killed"
    session.exit_status = 137
    session.exit_signal = "KILL"
  when "wait"
    gone = Channel(Nil).new(1)
    session.on_close { gone.send(nil) }
    session.print "ready"
    gone.receive
    GONE.send(nil)
  when "terminal"
    terminal = session.terminal.not_nil!
    session.puts "#{terminal.type} #{terminal.columns} #{terminal.rows}"
    session.on_resize { |size| session.puts "#{size.columns} #{size.rows}" }
    session.gets
  when nil
    if session.subsystem == "sftp"
      Ciphr::SSHD::SFTP.new(session, session).run
    else
      session.print "shell"
    end
  end
end

# Yields the port of a server over HTTP/3, and the server.
private def with_server(&)
  server = Ciphr::SSHD::Server.new(HOST_KEY)
  server.terminals = true
  server.subsystems = ["sftp"]
  encrypted = Ciphr::SSH::UserKey.load(ENCRYPTED, "pass phrase").public_key
  allowed = ->(user : String, key : Ciphr::SSH::PublicKey) do
    user == "me" ? key == KEY.public_key : user == "locked" && key == encrypted
  end
  server.authenticate { |user, key| allowed.call(user, key) }
  server.authorized_keys { |user| [OTHER.public_key, KEY.public_key, encrypted].select { |key| allowed.call(user, key) } }
  server.handle { |session| handle(session) }
  socket = UDPSocket.new
  socket.bind("127.0.0.1", 0)
  port = socket.local_address.port
  spawn { server.listen_http3(socket) }
  begin
    yield port, server
  ensure
    server.close
  end
end

private def connect(port : Int32, user = "me", keys = [KEY]) : Ciphr::SSHC::HTTP3Client
  Ciphr::SSHC::HTTP3Client.new("127.0.0.1", user, keys, port, roots: NO_ROOTS) { true }
end

private def with_client(&)
  with_server do |port|
    client = connect(port)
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

private def within(span = 15.seconds, &block : -> T) : T forall T
  result = Channel({T} | Exception).new(1)
  spawn do
    result.send({block.call})
  rescue error
    result.send(error)
  end
  select
  when value = result.receive
    raise value if value.is_a?(Exception)
    value[0]
  when timeout(span)
    fail "nothing after #{span}"
  end
end

# A server as that of ssh3 0.1.7: it does not answer questions about keys,
# and does not end a stream after the exit status. Returns its port, and
# tells for each session whether the client has ended its side before that.
private def ssh3_server(ended : Channel(Bool)) : {QUIC::Server, Int32}
  key = Ciphr::P256::PrivateKey.generate
  certificate = Ciphr::TLS::Certificate.self_signed(key, ["selfsigned.ssh3"])
  socket = UDPSocket.new
  socket.bind("127.0.0.1", 0)
  server = QUIC::Server.new(socket, [QUIC::HTTP3::PROTOCOL]) { {[certificate], key} }
  spawn do
    http = QUIC::HTTP3::Connection.new(server.accept)
    spawn do
      loop do
        _, stream = http.accept_stream
        spawn do
          # After the signal: the conversation, the type and the size
          QUIC::HTTP3.read_varint(stream)
          stream.skip(QUIC::HTTP3.read_varint(stream))
          QUIC::HTTP3.read_varint(stream)
          Wire.write_message(stream, Wire::Confirmation.new)
          Wire.read_message(stream).should eq(Wire::Request.new(Wire::Exec.new("cat")))
          data = Wire.read_message(stream).as(Wire::Data)
          # The end of the input does not arrive, as nothing else does.
          early = Channel(Bool).new(1)
          spawn { early.send(Wire.read_message(stream).is_a?(Wire::EndOfStream)) rescue nil }
          select
          when value = early.receive then ended.send(value)
          when timeout(200.milliseconds) then ended.send(false)
          end
          Wire.write_message(stream, Wire::Data.new(data.bytes))
          Wire.write_message(stream, Wire::Request.new(Wire::ExitStatus.new(5_u64)))
        rescue IO::Error
        end
      end
    rescue IO::Error
    end
    loop do
      request = http.accept
      headers = HTTP::Headers{"server" => "SSH 3.0 ssh3 0.1.7 experimental_spec_version=alpha-00"}
      if request.headers.has_key?("authorization")
        request.respond(200, headers)
      else
        request.respond(401, headers)
        request.stream.close
      end
    end
  rescue IO::Error
  end
  {server, socket.local_address.port}
end

describe Ciphr::SSHC::HTTP3Client do
  it "runs commands and returns their output and exit status" do
    next unless Ciphr::AES128GCM.supported?
    with_client do |client|
      within do
        run(client, "status").should eq({3, "out", "err"})
        run(client, nil).should eq({0, "shell", ""})
        run(client, "cat", "hello").should eq({0, "hello", ""})
        run(client, "stop", "ignored").should eq({0, "", ""})
        run(client, "cat").should eq({0, "", ""})
        input = "x" * 3_000_000
        run(client, "cat", input).should eq({0, input, ""})

        session = client.start("killed")
        session.wait.should eq(255)
        session.exit_signal.should eq("KILL")
        session.close
      end
    end
  end

  it "receives much output and much error output" do
    next unless Ciphr::AES128GCM.supported?
    with_client do |client|
      within(30.seconds) do
        status, output, error = run(client, "zeros")
        {status, output.bytesize, error.bytesize}.should eq({0, 5_000_000, 0})
        status, output, error = run(client, "errors")
        {status, output.bytesize, error.bytesize}.should eq({0, 0, 5_000_000})
      end
    end
  end

  it "talks to a command, and ends its input alone" do
    next unless Ciphr::AES128GCM.supported?
    with_client do |client|
      within do
        session = client.start("cat")
        session.puts "one"
        session.gets.should eq("one")
        session.puts "two"
        session.gets.should eq("two")
        session.close_input
        session.gets.should be_nil
        session.wait.should eq(0)
        expect_raises(IO::Error) { session.puts "three" }
        session.close
      end
    end
  end

  it "runs commands at the same time, each in its stream" do
    next unless Ciphr::AES128GCM.supported?
    with_client do |client|
      within do
        waiting = client.start("cat")
        results = Channel({Int32, String, String}).new(5)
        5.times { |index| spawn { results.send(run(client, "cat", "command #{index}")) } }
        Array.new(5) { results.receive[1] }.sort.should eq(Array.new(5) { |index| "command #{index}" })
        waiting.puts "still there"
        waiting.gets.should eq("still there")
        waiting.close
      end
    end
  end

  it "has a terminal and tells its size" do
    next unless Ciphr::AES128GCM.supported?
    with_client do |client|
      within do
        session = client.start("terminal", Ciphr::SSHC::Terminal.new("xterm", 80, 24))
        session.gets.should eq("xterm 80 24")
        session.resize(100, 30)
        session.gets.should eq("100 30")
        session.puts
        session.wait.should eq(0)
        session.close
      end
    end
  end

  it "transfers files" do
    next unless Ciphr::AES128GCM.supported?
    directory = File.tempname("sftp-http3")
    Dir.mkdir(directory)
    begin
      with_client do |client|
        within(30.seconds) do
          sftp = client.sftp
          content = Random.new(1).random_bytes(2_000_000)
          sftp.upload(IO::Memory.new(content), "#{directory}/remote")
          File.open("#{directory}/back", "w") { |file| sftp.download("#{directory}/remote", file) }
          (File.read("#{directory}/back").to_slice == content).should be_true
          sftp.close
          run(client, "status")[0].should eq(3)
        end
      end
    ensure
      FileUtils.rm_rf(directory)
    end
  end

  it "ends a command when its session is closed, and tells when the connection is lost" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |port, server|
      within do
        client = connect(port)
        session = client.start("wait")
        session.read_string(5).should eq("ready")
        session.close
        GONE.receive
        run(client, "status")[0].should eq(3)

        session = client.start("wait")
        session.read_string(5).should eq("ready")
        server.close
        expect_raises(Ciphr::SSHC::ConnectionError) { session.wait }
        expect_raises(Ciphr::SSHC::ConnectionError) { client.start("status") }
        client.close
      end
    end
  end

  it "refuses a subsystem that the server does not have" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |port, server|
      server.subsystems = [] of String
      within do
        client = connect(port)
        expect_raises(Ciphr::SSHC::ConnectionError) { client.sftp.real_path(".") }
        run(client, "status")[0].should eq(3)
        client.close
      end
    end
  end

  it "logs in with the first key that the server accepts, or with none" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |port|
      within do
        connect(port, keys: [OTHER, KEY]).close
        expect_raises(Ciphr::SSHC::AuthenticationFailed, "did not accept") { connect(port, keys: [OTHER]) }
        expect_raises(Ciphr::SSHC::AuthenticationFailed, "did not accept") { connect(port, "you") }
        expect_raises(Ciphr::SSHC::AuthenticationFailed, "no keys") { connect(port, keys: [] of Ciphr::SSH::UserKey) }
        expect_raises(Ciphr::SSHC::ConnectionError, "no SSH there") do
          Ciphr::SSHC::HTTP3Client.new("127.0.0.1", "me", [KEY], port, path: "/other", roots: NO_ROOTS) { true }
        end
      end
    end
  end

  it "asks for the passphrase only of a key that the server accepts" do
    next unless Ciphr::AES128GCM.supported?
    asked = 0
    locked = -> { Ciphr::SSH::UserKey.load_locked(ENCRYPTED) { asked += 1; "pass phrase" } }
    with_server do |port|
      within do
        connect(port, "me", [locked.call, KEY]).close
        asked.should eq 0
        expect_raises(Ciphr::SSHC::AuthenticationFailed, "no keys") { connect(port, "me", [locked.call]) }
        asked.should eq 0
        client = connect(port, "locked", [KEY, locked.call])
        asked.should eq 1
        run(client, "status")[0].should eq(3)
        client.close
        wrong = Ciphr::SSH::UserKey.load_locked(ENCRYPTED) { "x" }
        expect_raises(Ciphr::SSH::InvalidKey, "wrong passphrase") { connect(port, "locked", [wrong]) }
      end
    end
  end

  it "asks about a certificate that no authority vouches for, with its key" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |port, server|
      within do
        seen = [] of Ciphr::SSH::PublicKey
        2.times do
          Ciphr::SSHC::HTTP3Client.new("127.0.0.1", "me", [KEY], port, roots: NO_ROOTS) { |key| seen << key; true }.close
        end
        seen.size.should eq(2)
        seen[0].should eq(seen[1])
        seen[0].type.should eq("ecdsa-sha2-nistp256")
        certificate = Ciphr::TLS::Certificate.new(server.tls_identity[0][0])
        point = certificate.public_key.as(Ciphr::P256::PublicKey)
        Ciphr::SSH::Reader.new(seen[0].blob).tap(&.string).tap(&.string).string.should eq(Slice.join({Bytes[4], point.x, point.y}))

        expect_raises(Ciphr::SSHC::HostKeyRejected) do
          Ciphr::SSHC::HTTP3Client.new("127.0.0.1", "me", [KEY], port, roots: NO_ROOTS) { false }
        end

        # Not about one that an authority vouches for
        roots = Ciphr::TLS::TrustStore.new([certificate])
        asked = false
        expect_raises(Ciphr::SSHC::HostKeyRejected) do
          # The certificate is for another name than this address.
          Ciphr::SSHC::HTTP3Client.new("127.0.0.1", "me", [KEY], port, roots: roots) { asked = true; false }
        end
        asked.should be_true
      end
    end
  end

  it "asks about the certificate after the handshake, and waits for the answer and a passphrase" do
    next unless Ciphr::AES128GCM.supported?
    with_server do |port|
      within do
        asked = 0
        locked = Ciphr::SSH::UserKey.load_locked(ENCRYPTED) { sleep 1.5.seconds; "pass phrase" }
        # Longer than the limit for an answer of the server
        client = Ciphr::SSHC::HTTP3Client.new("127.0.0.1", "locked", [locked], port, connect_timeout: 1.second, roots: NO_ROOTS) do
          asked += 1
          sleep 1.5.seconds
          true
        end
        asked.should eq(1)
        run(client, "status")[0].should eq(3)
        client.close
      end
    end
  end

  it "does not ask about the certificate of a server that does not own its key" do
    next unless Ciphr::AES128GCM.supported?
    # The certificate of another server, with a key of its own
    certificate = Ciphr::TLS::Certificate.self_signed(Ciphr::P256::PrivateKey.generate, ["selfsigned.ssh3"])
    key = Ciphr::P256::PrivateKey.generate
    socket = UDPSocket.new
    socket.bind("127.0.0.1", 0)
    server = QUIC::Server.new(socket, [QUIC::HTTP3::PROTOCOL]) { {[certificate], key} }
    spawn { server.accept rescue nil }
    asked = false
    within do
      expect_raises(Ciphr::SSHC::ConnectionError) do
        Ciphr::SSHC::HTTP3Client.new("127.0.0.1", "me", [KEY], socket.local_address.port, roots: NO_ROOTS) { asked = true; true }
      end
    end
    asked.should be_false
    server.close
  end

  it "fails when nobody listens, without another way" do
    next unless Ciphr::AES128GCM.supported?
    socket = UDPSocket.new
    socket.bind("127.0.0.1", 0)
    port = socket.local_address.port
    socket.close
    within(20.seconds) do
      expect_raises(Ciphr::SSHC::ConnectionError) { connect(port) }
    end
  end

  it "waits for the exit status of a server of ssh3, without ending its side, and asks for each passphrase" do
    next unless Ciphr::AES128GCM.supported?
    ended = Channel(Bool).new(4)
    server, port = ssh3_server(ended)
    within do
      asked = 0
      locked = Ciphr::SSH::UserKey.load_locked(ENCRYPTED) { asked += 1; "pass phrase" }
      client = connect(port, "me", [locked])
      asked.should eq(1)
      run(client, "cat", "hello").should eq({5, "hello", ""})
      ended.receive.should be_false
      client.close
    end
    server.close
  end
end
