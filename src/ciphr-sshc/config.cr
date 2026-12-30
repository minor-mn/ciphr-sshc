require "libyaml"

module Ciphr::SSHC
  # The hosts in `~/.config/ssh/config.yml`: a list with the options of
  # `~/.ssh/config`.
  #
  # ```yaml
  # - Host: example
  #   HostName: example.com
  #   Port: 2222
  #   User: me
  #   IdentityFile: ~/.ssh/example
  # - Host: "*"
  #   User: someone
  # ```
  #
  # As with `ssh`, a `Host` may be several patterns, separated by spaces or as a
  # list, with `*`, `?` and `!`. All entries that match a host apply, and the
  # first value of an option is used, but all of `IdentityFile`.
  #
  # :nodoc:
  class Config
    class Error < Exception
    end

    # The options for a host. *ignored* are the names of unsupported ones.
    # *http3* is not of `~/.ssh/config`: whether to connect over HTTP/3.
    record Host, name : String, hostname : String, port : Int32?, user : String?, identity_files : Array(String),
      server_alive_interval : Int32?, server_alive_count : Int32?, shared_register : Bool?, http3 : Bool, ignored : Array(String)

    # The options of an entry by their names in lower case.
    private record Entry, patterns : Array(String), options : Hash(String, Array(String))

    private OPTIONS = {"hostname", "port", "user", "identityfile", "serveraliveinterval", "serveralivecountmax", "sharedregister", "http3"}

    # Always so in this program
    private IMPLIED = {"identitiesonly"}

    @entries : Array(Entry)

    def self.default_path : Path
      Path.home / ".config" / "ssh" / "config.yml"
    end

    # Without the file, there are no hosts.
    def self.load(path : Path | String = default_path) : Config
      new(File.exists?(path) ? File.read(path) : "")
    rescue ex : Error | IO::Error
      raise Error.new("#{path}: #{ex.message}")
    end

    def initialize(yaml : String)
      @entries = parse(yaml)
    end

    # The hosts to choose from: the first name of each entry, unless it is a
    # pattern.
    def hosts : Array(Host)
      names = @entries.compact_map { |entry| entry.patterns.find { |pattern| !pattern.matches?(/[*?!]/) } }
      names.uniq.map { |name| find(name) }
    end

    # Returns the options for *name*, also if no entry matches.
    def find(name : String) : Host
      options = {} of String => Array(String)
      @entries.each do |entry|
        next unless matches?(entry.patterns, name)
        entry.options.each do |key, values|
          if key == "identityfile"
            options[key] = (options[key]? || [] of String) + values
          else
            options[key] ||= values
          end
        end
      end

      Host.new(name,
        hostname: options["hostname"]?.try(&.first) || name,
        port: number(options, name, "Port", 1..65535),
        user: options["user"]?.try(&.first),
        identity_files: (options["identityfile"]? || [] of String).map { |file| Path[file].expand(home: true).to_s }.uniq!,
        server_alive_interval: number(options, name, "ServerAliveInterval", 0..86400),
        server_alive_count: number(options, name, "ServerAliveCountMax", 0..1000),
        shared_register: boolean(options, name, "SharedRegister"),
        http3: boolean(options, name, "HTTP3") == true,
        ignored: options.keys.reject(&.in?(OPTIONS)).reject(&.in?(IMPLIED)))
    end

    private def boolean(options, host : String, key : String) : Bool?
      text = options[key.downcase]?.try(&.first) || return
      case text.downcase
      when "yes", "true" then true
      when "no", "false" then false
      else                    raise Error.new("invalid #{key} of #{host}: #{text}")
      end
    end

    private def number(options, host : String, key : String, range : Range(Int32, Int32)) : Int32?
      text = options[key.downcase]?.try(&.first) || return
      number = text.to_i?
      raise Error.new("invalid #{key} of #{host}: #{text}") unless number && number.in?(range)
      number
    end

    private def matches?(patterns : Array(String), name : String) : Bool
      matched = false
      patterns.each do |pattern|
        regex = Regex.escape(pattern.lchop('!')).gsub("\\*", ".*").gsub("\\?", ".")
        next unless name.matches?(/\A#{regex}\z/)
        return false if pattern.starts_with?('!')
        matched = true
      end
      matched
    end

    private def parse(yaml : String) : Array(Entry)
      document = Libyaml.load(yaml)
      return [] of Entry unless document && (root = document.root)
      return [] of Entry if root.is_a?(Libyaml::ScalarNode) && root.value.empty?
      raise Error.new("expected a list of hosts") unless root.is_a?(Libyaml::SequenceNode)

      root.items.map do |id|
        node = document.node(id)
        raise Error.new("expected entries like `- Host: name`") unless node.is_a?(Libyaml::MappingNode)
        options = {} of String => Array(String)
        node.pairs.each do |pair|
          key = scalar(document.node(pair.key), "a name")
          options[key.downcase] = values(document, document.node(pair.value), key)
        end
        patterns = options.delete("host") || raise Error.new("an entry has no Host")
        Entry.new(patterns.flat_map(&.split), options)
      end
    rescue ex : Libyaml::Error
      raise Error.new(ex.message)
    end

    # The value of *key*, or all of a list
    private def values(document, node, key : String) : Array(String)
      return [scalar(node, key)] unless node.is_a?(Libyaml::SequenceNode)
      raise Error.new("#{key} is empty") if node.items.empty?
      node.items.map { |id| scalar(document.node(id), key) }
    end

    private def scalar(node, key : String) : String
      raise Error.new("expected text for #{key}") unless node.is_a?(Libyaml::ScalarNode)
      raise Error.new("#{key} is empty") if node.value.empty?
      node.value
    end
  end
end
