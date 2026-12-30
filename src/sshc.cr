require "option_parser"
require "./ciphr-sshc"
require "./ciphr-sshc/config"
require "./ciphr-sshc/menu"
require "./ciphr-sshc/shared_register"
require "./ciphr-sshc/terminal_output"
require "./ciphr-sshc/transfer"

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

# Lets the user choose a host of the configuration. Returns its name.
def choose_host(config : Ciphr::SSHC::Config) : String
  hosts = config.hosts
  if hosts.empty? || !STDIN.tty? || !STDERR.tty?
    fail("no host, see --help")
  end

  width = hosts.max_of(&.name.size)
  lines = hosts.map do |host|
    user = host.user.try { |name| "#{name}@" }
    port = host.port.try { |number| ":#{number}" }
    "#{host.name.ljust(width)}  #{user}#{host.hostname}#{port}"
  end
  columns, rows = window_size
  menu = Ciphr::SSHC::Menu.new(lines, STDIN, STDERR, columns.to_i, rows.to_i)
  index = STDIN.raw { menu.choose }
  index ? hosts[index].name : exit(FAILURE)
end

# Returns the host and the paths of the command *name*, `put` or `get`.
def parse_transfer(name : String, arguments : Array(String)) : {String, Array(String), String}
  if name == "put"
    fail("expected put FILE... HOST:[PATH]") if arguments.size < 2
    host, target = Ciphr::SSHC::Transfer.split(arguments.last) || fail("expected HOST:[PATH] instead of #{arguments.last}")
    {host, arguments[0...-1], target}
  else
    fail("expected get HOST:PATH... [TARGET]") if arguments.empty?
    target = arguments.size > 1 ? arguments.last : "."
    sources = (arguments.size > 1 ? arguments[0...-1] : arguments).map do |argument|
      source = Ciphr::SSHC::Transfer.split(argument)
      fail("expected HOST:PATH instead of #{argument}") if source.nil? || source[1].empty?
      source
    end
    fail("only one host is possible") if sources.map(&.[0]).uniq!.size > 1
    {sources.first[0], sources.map(&.[1]), target}
  end
end

port_option = nil
user = nil
key_files = [] of String
known_hosts_file = Ciphr::SSH::KnownHosts.default_path.to_s
force_terminal = false
http3 = false
tcp = false
arguments = [] of String

begin
  OptionParser.parse do |parser|
    parser.banner = "Usage: ciphr-sshc [options] [[user@]host [command]]\n       ciphr-sshc [options] put FILE... [user@]host:[path]\n       ciphr-sshc [options] get [user@]host:path... [target]\n\nHosts and their options can be in ~/.config/ssh/config.yml. Without a host, choose\none of them.\n"
    parser.on("-p PORT", "--port PORT", "Default: 22") { |value| port_option = value.to_i? || fail("invalid port: #{value}") }
    parser.on("-l USER", "--login USER", "Default: the name of the local user") { |value| user = value }
    parser.on("-i FILE", "--identity FILE", "An Ed25519 private key, default: ~/.ssh/id_ed25519") { |value| key_files << value }
    parser.on("--known-hosts FILE", "Default: ~/.ssh/known_hosts") { |value| known_hosts_file = value }
    parser.on("-t", "Use a terminal for the command, too") { force_terminal = true }
    parser.on("--http3", "Connect over HTTP/3, to the UDP port. There is no other way if that fails") { http3 = true }
    parser.on("--no-http3", "Connect over TCP, also to a host with HTTP3 in config.yml") { tcp = true }
    parser.on("-h", "--help", "Show this help") { puts parser; exit }
    # What follows the host belongs to the command.
    parser.before_each { |argument| parser.stop unless argument.starts_with?('-') }
    parser.unknown_args { |before, after| arguments = before + after }
  end
rescue ex : OptionParser::Exception
  fail(ex.message)
end

begin
  config = Ciphr::SSHC::Config.load
  if arguments.first?.in?("put", "get")
    transfer_command = arguments.shift
    destination, sources, target = parse_transfer(transfer_command, arguments)
  else
    destination = arguments.shift? || choose_host(config)
  end
  name, at, host_name = destination.rpartition('@')
  user = name unless at.empty?
  options = config.find(host_name)
  http3 = (http3 || options.http3) && !tcp
rescue ex : Ciphr::SSHC::Config::Error
  fail(ex.message)
end
unless options.ignored.empty?
  STDERR.puts "ciphr-sshc: ignored options of #{options.name}: #{options.ignored.join(", ")}"
end
host = options.hostname
port = port_option || options.port || 22
user ||= options.user || ENV["USER"]? || fail("no user name")
key_files = options.identity_files if key_files.empty?
command = arguments.empty? ? nil : arguments.join(' ')

begin
  key_files << (Path.home / ".ssh" / "id_ed25519").to_s if key_files.empty?
  key_file = nil
  keys = key_files.map do |file|
    key_file = file
    # Asks later, and only for a key that the server accepts
    Ciphr::SSH::UserKey.load_locked(file) do
      key_file = file
      ask("Passphrase for #{file}: ", hidden: true) || fail("no terminal to ask for the passphrase")
    end
  end

  # Over HTTP/3, the key is that of a certificate that no authority vouches
  # for. It is another one than the host key, so it has a file of its own.
  known_hosts = Ciphr::SSH::KnownHosts.new(http3 ? "#{known_hosts_file}_http3" : known_hosts_file)
  what = http3 ? "The certificate of the server #{host} is not trusted" : "The server #{host} is not known"
  check = ->(key : Ciphr::SSH::PublicKey) do
    case known_hosts.check(host, port, key)
    in .known?
      true
    in .unknown?
      answer = ask("#{what}. Its key is #{key.type} #{key.fingerprint}\nConnect and remember the key (yes/no)? ")
      accepted = answer.try(&.strip) == "yes"
      known_hosts.add(host, port, key) if accepted
      accepted
    in .changed?
      fail("THE HOST KEY HAS CHANGED. This may be an attack. The new key is #{key.type} #{key.fingerprint}")
    in .revoked?
      fail("the host key is revoked: #{key.type} #{key.fingerprint}")
    end
  end
  client = if http3
             Ciphr::SSHC::HTTP3Client.new(host, user.not_nil!, keys, port, &check)
           else
             Ciphr::SSHC::Client.new(host, user.not_nil!, keys, port, host_key_types: known_hosts.types(host, port), &check)
           end

  if (interval = options.server_alive_interval) && interval > 0
    client.keep_alive(interval.seconds, options.server_alive_count || 3)
  end

  if transfer_command && sources && target
    transfer = Ciphr::SSHC::Transfer.new(client.sftp, STDERR, STDERR.tty?)
    transfer_command == "put" ? transfer.put(sources, target) : transfer.get(sources, target)
    client.close
    exit transfer.failures == 0 ? 0 : 1
  end

  STDOUT.sync = true
  output = STDOUT.tty? ? Ciphr::SSHC::TerminalOutput.new(STDOUT) : STDOUT
  error = STDERR.tty? ? Ciphr::SSHC::TerminalOutput.new(STDERR) : STDERR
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
             if options.shared_register != false
               register = Ciphr::SSHC::SharedRegister.new(STDIN, output)
               STDIN.raw { session.pipe(register.input, register.output, error) }
             else
               STDIN.raw { session.pipe(STDIN, output, error) }
             end
           else
             # Otherwise reading a pipe blocks the output as well.
             flags = LibC.fcntl(STDIN.fd, LibC::F_GETFL)
             LibC.fcntl(STDIN.fd, LibC::F_SETFL, flags | LibC::O_NONBLOCK)
             begin
               session.pipe(STDIN, output, error)
             ensure
               LibC.fcntl(STDIN.fd, LibC::F_SETFL, flags)
             end
           end
  session.exit_signal.try { |signal| STDERR.puts "ciphr-sshc: the command was ended by the signal #{signal}" }
  client.close
  exit status
rescue ex : Ciphr::SSH::InvalidKey
  fail("#{key_file}: #{ex.message}")
rescue ex : Ciphr::SSHC::Error | IO::Error
  fail(ex.message)
end
