require "option_parser"
require "./ciphr-sshc"
require "./ciphr-sshc/shared_register"

lib LibCiphrTerminal
  struct WindowSize
    rows : UInt16
    columns : UInt16
    width : UInt16
    height : UInt16
  end

  fun ioctl(fd : LibC::Int, request : LibC::ULong, ...) : LibC::Int
end

# The exit status for errors of the client itself, like that of `ssh`
FAILURE = 255

def fail(message : String?) : NoReturn
  STDERR.puts "ciphr-sshc: #{message}"
  exit FAILURE
end

# Returns the columns and rows of the terminal.
def window_size : {UInt32, UInt32}
  size = uninitialized LibCiphrTerminal::WindowSize
  request = {{ flag?(:darwin) ? 0x40087468 : 0x5413 }} # TIOCGWINSZ
  result = LibCiphrTerminal.ioctl(STDIN.fd, LibC::ULong.new(request), pointerof(size))
  result == 0 ? {size.columns.to_u32, size.rows.to_u32} : {80_u32, 24_u32}
end

# Asks on the terminal, because the standard input may belong to the command.
# Returns `nil` without a terminal.
def ask(question : String, hidden : Bool = false) : String?
  File.open("/dev/tty", "r+") do |tty|
    tty.sync = true
    tty.print question
    answer = hidden ? tty.noecho(&.gets) : tty.gets
    tty.puts if hidden
    answer
  end
rescue File::Error
  nil
end

port = 22
user = nil
key_files = [] of String
known_hosts_file = Ciphr::SSH::KnownHosts.default_path.to_s
force_terminal = false
arguments = [] of String

begin
  OptionParser.parse do |parser|
    parser.banner = "Usage: ciphr-sshc [options] [user@]host [command]"
    parser.on("-p PORT", "--port PORT", "Default: #{port}") { |value| port = value.to_i? || fail("invalid port: #{value}") }
    parser.on("-l USER", "--login USER", "Default: the name of the local user") { |value| user = value }
    parser.on("-i FILE", "--identity FILE", "An Ed25519 private key, default: ~/.ssh/id_ed25519") { |value| key_files << value }
    parser.on("--known-hosts FILE", "Default: ~/.ssh/known_hosts") { |value| known_hosts_file = value }
    parser.on("-t", "Use a terminal for the command, too") { force_terminal = true }
    parser.on("-h", "--help", "Show this help") { puts parser; exit }
    # What follows the host belongs to the command.
    parser.before_each { |argument| parser.stop unless argument.starts_with?('-') }
    parser.unknown_args { |before, after| arguments = before + after }
  end
rescue ex : OptionParser::Exception
  fail(ex.message)
end

destination = arguments.shift? || fail("no host, see --help")
name, at, host = destination.rpartition('@')
user = name unless at.empty?
user ||= ENV["USER"]? || fail("no user name")
command = arguments.empty? ? nil : arguments.join(' ')

begin
  key_files << (Path.home / ".ssh" / "id_ed25519").to_s if key_files.empty?
  keys = key_files.map do |file|
    Ciphr::SSH::UserKey.load(file) do
      ask("Passphrase for #{file}: ", hidden: true) || fail("no terminal to ask for the passphrase")
    end
  rescue ex : Ciphr::SSH::InvalidKey
    fail("#{file}: #{ex.message}")
  end

  known_hosts = Ciphr::SSH::KnownHosts.new(known_hosts_file)
  client = Ciphr::SSHC::Client.new(host, user.not_nil!, keys, port, host_key_types: known_hosts.types(host, port)) do |key|
    case known_hosts.check(host, port, key)
    in .known?
      true
    in .unknown?
      answer = ask("The server #{host} is not known. Its key is #{key.type} #{key.fingerprint}\nConnect and remember the key (yes/no)? ")
      accepted = answer.try(&.strip) == "yes"
      known_hosts.add(host, port, key) if accepted
      accepted
    in .changed?
      fail("THE HOST KEY HAS CHANGED. This may be an attack. The new key is #{key.type} #{key.fingerprint}")
    in .revoked?
      fail("the host key is revoked: #{key.type} #{key.fingerprint}")
    end
  end

  STDOUT.sync = true
  env = ENV.to_h.select { |variable, _| variable == "LANG" || variable.starts_with?("LC_") }
  if STDIN.tty? && (command.nil? || force_terminal)
    terminal = Ciphr::SSHC::Terminal.new(ENV["TERM"]? || "vt100", *window_size)
  end

  session = client.start(command, terminal, env)
  status = if terminal
             resized = Channel(Nil).new(1)
             Signal::WINCH.trap do
               select
               when resized.send(nil)
               else
                 # Already waiting
               end
             end
             spawn do
               loop do
                 resized.receive
                 session.resize(*window_size)
               end
             rescue IO::Error
             end
             register = Ciphr::SSHC::SharedRegister.new(STDIN, STDOUT)
             STDIN.raw { session.pipe(register.input, register.output, STDERR) }
           else
             # Otherwise reading a pipe blocks the output as well.
             flags = LibC.fcntl(STDIN.fd, LibC::F_GETFL)
             LibC.fcntl(STDIN.fd, LibC::F_SETFL, flags | LibC::O_NONBLOCK)
             begin
               session.pipe(STDIN, STDOUT, STDERR)
             ensure
               LibC.fcntl(STDIN.fd, LibC::F_SETFL, flags)
             end
           end
  session.exit_signal.try { |signal| STDERR.puts "ciphr-sshc: the command was ended by the signal #{signal}" }
  client.close
  exit status
rescue ex : Ciphr::SSHC::Error | IO::Error
  fail(ex.message)
end
