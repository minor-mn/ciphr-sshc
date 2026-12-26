require "./spec_helper"
require "ciphr-sshd/sftp"
require "file_utils"
require "../src/ciphr-sshc/transfer"

private HOST_KEY = Ciphr::SSH::HostKey.generate
private KEY      = Ciphr::SSH::UserKey.generate

# Yields a client of a server that answers with the block *serve*, and an empty
# directory.
private def with_sftp(serve = ->(session : Ciphr::SSHD::Session) { Ciphr::SSHD::SFTP.new(session, session).run }, &)
  directory = File.tempname("sftp")
  Dir.mkdir(directory)
  server = Ciphr::SSHD::Server.new(HOST_KEY)
  server.subsystems = ["sftp"]
  server.authenticate { true }
  server.handle { |session| serve.call(session) }
  listener = TCPServer.new("127.0.0.1", 0)
  spawn { server.listen(listener) }
  client = Ciphr::SSHC::Client.new("127.0.0.1", "me", [KEY], listener.local_address.port) { true }
  begin
    yield client.sftp, directory
  ensure
    client.close
    server.close
    FileUtils.rm_rf(directory)
  end
end

# A server that sends *replies*, one for each packet of the client.
private def fake(*replies : Bytes)
  ->(session : Ciphr::SSHD::Session) do
    replies.each do |reply|
      session.skip(session.read_bytes(UInt32, IO::ByteFormat::BigEndian))
      session.write(Ciphr::SSH::Writer.build(&.string(reply)))
    end
    nil
  end
end

private def packet(type, id = nil, &)
  Ciphr::SSH::Writer.build(type.to_u8) do |w|
    w.uint32(id) if id
    yield w
  end
end

private VERSION = packet(2) { |w| w.uint32(3) }
private HANDLE  = packet(102, 0) { |w| w.string("h") }

private def transfer(sftp, &) : {Int32, String}
  status = IO::Memory.new
  transfer = Ciphr::SSHC::Transfer.new(sftp, status, false)
  yield transfer
  {transfer.failures, status.to_s}
end

describe Ciphr::SSHC::SFTP do
  it "uploads and downloads files" do
    with_sftp do |sftp, directory|
      {0, 1, 32768, 32769, 5_000_000}.each do |size|
        content = Random.new(size).random_bytes(size)
        path = File.join(directory, "file")
        parts = [] of Int32
        sftp.upload(IO::Memory.new(content), path, 0o640) { |part| parts << part }
        parts.sum.should eq size
        File.read(path).to_slice.should eq content
        File.info(path).permissions.value.should eq 0o640

        copy = File.join(directory, "copy")
        File.open(copy, "w") { |file| sftp.download(path, file) }
        File.read(copy).to_slice.should eq content
      end
    end
  end

  it "reports errors and stays usable" do
    with_sftp do |sftp, directory|
      missing = File.join(directory, "missing", "file")
      expect_raises(Ciphr::SSHC::SFTP::Error, missing) { sftp.upload(IO::Memory.new("a"), missing) }
      expect_raises(Ciphr::SSHC::SFTP::Error, missing) { sftp.children(missing) }
      sftp.stat?(missing).should be_nil

      input, output = IO.pipe
      input.close
      expect_raises(IO::Error) { sftp.upload(input, File.join(directory, "file")) }
      output.close
      sftp.children(directory).should be_empty
      sftp.stat(directory).directory?.should be_true
    end
  end

  it "rejects dangerous names" do
    names = packet(104, 1) do |w|
      w.uint32(1)
      w.string("../evil")
      w.string("")
      w.uint32(0)
    end
    with_sftp(fake(VERSION, HANDLE, names, packet(101, 2) { |w| w.uint32(0) })) do |sftp, _|
      expect_raises(Ciphr::SSHC::SFTP::Error, "invalid name") { sftp.children("x") }
    end
  end

  it "completes short reads" do
    attributes = packet(105, 0) { |w| w.uint32(1); w.uint64(3) }
    data = ->(id : Int32, text : String) { packet(103, id) { |w| w.string(text) } }
    ended = ->(id : Int32) { packet(101, id) { |w| w.uint32(1) } }
    handle = packet(102, 1) { |w| w.string("h") }
    with_sftp(fake(VERSION, attributes, handle, data.call(2, "ab"), data.call(3, "c"), ended.call(4), ended.call(5), ended.call(6))) do |sftp, directory|
      path = File.join(directory, "file")
      File.open(path, "w") { |file| sftp.download("x", file) }
      File.read(path).should eq "abc"
    end
  end

  it "notices the end of the session and invalid replies" do
    with_sftp(fake(VERSION)) do |sftp, _|
      expect_raises(Ciphr::SSHC::ConnectionError) { sftp.stat("x") }
    end
    with_sftp(fake(VERSION, packet(105, 0) { })) do |sftp, _|
      expect_raises(Ciphr::SSHC::ConnectionError) { sftp.stat("x") }
    end
  end

  it "rejects EOF status for write, mkdir and close" do
    eof = ->(id : Int32) { packet(101, id) { |w| w.uint32(1) } }
    ok = ->(id : Int32) { packet(101, id) { |w| w.uint32(0) } }

    with_sftp(fake(VERSION, eof.call(0))) do |sftp, _|
      expect_raises(Ciphr::SSHC::SFTP::Error) { sftp.mkdir("dir") }
    end
    with_sftp(fake(VERSION, HANDLE, eof.call(1), ok.call(2))) do |sftp, _|
      expect_raises(Ciphr::SSHC::SFTP::Error) { sftp.upload(IO::Memory.new("a"), "file") }
    end
    with_sftp(fake(VERSION, HANDLE, ok.call(1), eof.call(2))) do |sftp, _|
      expect_raises(Ciphr::SSHC::SFTP::Error) { sftp.upload(IO::Memory.new("a"), "file") }
    end
  end

  it "drains stderr so it does not stall SFTP replies" do
    serve = ->(session : Ciphr::SSHD::Session) do
      spawn do
        6.times { session.stderr.write(Bytes.new(1_000_000)) }
      rescue IO::Error
      end
      Ciphr::SSHD::SFTP.new(session, session).run
    end
    with_sftp(serve) do |sftp, directory|
      path = File.join(directory, "file")
      sftp.upload(IO::Memory.new("hello"), path)
      sftp.stat(path).size.should eq 5
    end
  end

  it "preserves existing remote files when upload fails" do
    with_sftp do |sftp, directory|
      path = File.join(directory, "existing")
      File.write(path, "old")

      input, output = IO.pipe
      input.close
      expect_raises(IO::Error) { sftp.upload(input, path) }
      output.close

      File.read(path).should eq "old"
      Dir.children(directory).should eq ["existing"]
    end
  end
end

describe Ciphr::SSHC::Transfer do
  it "copies directories in both directions" do
    with_sftp do |sftp, directory|
      source = File.join(directory, "source")
      Dir.mkdir_p(File.join(source, "日本語", "empty"))
      File.write(File.join(source, "a"), "1", perm: 0o600)
      File.write(File.join(source, "日本語", "b c"), "2", perm: 0o755)
      remote, local = File.join(directory, "remote"), File.join(directory, "local")
      Dir.mkdir(local)

      # To a new name, then into a directory
      transfer(sftp) { |t| t.put([source], remote) }.should eq({0, ""})
      transfer(sftp) { |t| t.put([source], remote) }.should eq({0, ""})
      transfer(sftp) { |t| t.get([remote, File.join(source, "a")], local) }.should eq({0, ""})

      Dir.glob(File.join(local, "**", "*")).map(&.lchop("#{local}/")).sort!.should eq [
        "a", "remote", "remote/a", "remote/source", "remote/source/a", "remote/source/日本語",
        "remote/source/日本語/b c", "remote/source/日本語/empty", "remote/日本語", "remote/日本語/b c", "remote/日本語/empty",
      ]
      File.read(File.join(local, "remote", "日本語", "b c")).should eq "2"
      File.info(File.join(local, "remote", "a")).permissions.value.should eq 0o600
      File.info(File.join(local, "remote", "日本語", "b c")).permissions.value.should eq 0o755
    end
  end

  it "goes on after errors" do
    with_sftp do |sftp, directory|
      File.write(File.join(directory, "a"), "1")
      Dir.mkdir(File.join(directory, "target"))
      failures, status = transfer(sftp) do |t|
        t.put([File.join(directory, "mis\nsing"), File.join(directory, "a")], File.join(directory, "target"))
      end
      failures.should eq 1
      status.lines.size.should eq 1
      File.read(File.join(directory, "target", "a")).should eq "1"

      transfer(sftp) { |t| t.get(["x", "y"], File.join(directory, "a")) }[0].should eq 1
    end
  end

  it "preserves existing local files when download fails" do
    attributes = packet(105, 0) { |w| w.uint32(5); w.uint64(5); w.uint32(0o100644) }
    stat_attrs = packet(105, 1) { |w| w.uint32(5); w.uint64(5); w.uint32(0o100644) }
    denied = packet(101, 2) { |w| w.uint32(3); w.string("permission denied"); w.string("") }
    with_sftp(fake(VERSION, attributes, stat_attrs, denied)) do |sftp, directory|
      target = File.join(directory, "existing")
      File.write(target, "abc")

      failures, _ = transfer(sftp) { |t| t.get(["remote_file"], target) }
      failures.should eq 1
      File.read(target).should eq "abc"
      Dir.children(directory).should eq ["existing"]
    end
  end

  it "skips symbolic links and does not follow target links" do
    with_sftp do |sftp, directory|
      outside = File.join(directory, "outside")
      outside_dir = File.join(directory, "outside_dir")
      File.write(outside, "secret")
      Dir.mkdir(outside_dir)

      source = File.join(directory, "source")
      Dir.mkdir(source)
      File.write(File.join(source, "regular"), "ok")
      File.symlink(outside, File.join(source, "file_link"))
      File.symlink(source, File.join(source, "loop_link"))

      remote = File.join(directory, "remote")
      failures, _ = transfer(sftp) { |t| t.put([source], remote) }
      failures.should eq 2
      Dir.children(remote).sort!.should eq ["regular"]
      File.read(File.join(remote, "regular")).should eq "ok"

      # Add symlinks on the remote side and verify get skips them.
      File.symlink(outside, File.join(remote, "remote_file_link"))
      File.symlink(remote, File.join(remote, "remote_loop_link"))

      local = File.join(directory, "local")
      Dir.mkdir(local)
      failures, _ = transfer(sftp) { |t| t.get([remote], local) }
      failures.should eq 2
      Dir.children(File.join(local, "remote")).sort!.should eq ["regular"]

      # Existing symlinks at the download target must not be followed.
      target_file_link = File.join(directory, "target_link")
      File.symlink(outside, target_file_link)
      failures, _ = transfer(sftp) { |t| t.get([File.join(remote, "regular")], target_file_link) }
      failures.should eq 1
      File.read(outside).should eq "secret"

      target_parent = File.join(directory, "target_parent")
      Dir.mkdir(target_parent)
      File.symlink(outside_dir, File.join(target_parent, "remote"))
      failures, _ = transfer(sftp) { |t| t.get([remote], target_parent) }
      failures.should eq 1
      Dir.children(outside_dir).should be_empty
    end
  end

  it "splits hosts and paths" do
    {
      "host:"                 => {"host", ""},
      "me@host:a:b"           => {"me@host", "a:b"},
      "host:foo@bar:baz"      => {"host", "foo@bar:baz"},
      "user@host:foo@bar:baz" => {"user@host", "foo@bar:baz"},
      "[::1]:foo@bar:baz"     => {"::1", "foo@bar:baz"},
      "host:~/a"              => {"host", "a"},
      "host:~"                => {"host", ""},
      "host:/a b"             => {"host", "/a b"},
      "me@[::1]:file"         => {"me@::1", "file"},
      "[::1]:/file"           => {"::1", "/file"},
      "host"                  => nil,
      "@host:path"            => nil,
      "[a/b]:c"               => nil,
      "./a:b"                 => nil,
      "/a:b"                  => nil,
    }.each { |argument, result| Ciphr::SSHC::Transfer.split(argument).should eq result }
  end
end
