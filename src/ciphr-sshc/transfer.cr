require "./sftp"

module Ciphr::SSHC
  # Copies files and directories for the commands `put` and `get`, and goes on
  # after errors of single files.
  #
  # :nodoc:
  class Transfer
    # The number of files and directories that could not be copied.
    getter failures = 0

    @shown : Time = Time.unix(0)

    # Shows the progress on *status* if *terminal*, and errors always.
    def initialize(@sftp : SFTP, @status : IO, @terminal : Bool)
    end

    # Splits `host:path`. Returns `nil` without a colon. An IPv6 address needs
    # brackets.
    def self.split(argument : String) : {String, String}?
      match = argument.match(/\A((?:[^@\/]*@)?(?:\[[^\]]*\]|[^:\[\/]+)):(.*)\z/m) || return
      host = match[1].gsub(/[\[\]]/, "")
      path = match[2]
      # Relative paths start there anyway.
      path = path.lchop('~').lstrip('/') if path == "~" || path.starts_with?("~/")
      {host, path}
    end

    # Copies local files to *target*, or into it if it is a directory.
    def put(sources : Array(String), target : String) : Nil
      target = "." if target.empty?
      directory = @sftp.stat?(target).try(&.directory?) || false
      if sources.size > 1 && !directory
        return report("#{target}: not a directory")
      end
      sources.each do |source|
        name = File.basename(File.expand_path(source))
        put(source, directory ? File.join(target, name) : target)
      end
    end

    # Copies files of the server to *target*, or into it if it is a directory.
    def get(sources : Array(String), target : String) : Nil
      directory = File.directory?(target)
      if sources.size > 1 && !directory
        return report("#{target}: not a directory")
      end
      sources.each do |source|
        guard do
          # The path may end in `..`, for example.
          name = File.basename(directory ? @sftp.real_path(source) : source)
          get(source, directory ? File.join(target, name) : target)
        end
      end
    end

    private def put(source : String, target : String) : Nil
      guard do
        info = File.info(source)
        if info.directory?
          unless @sftp.stat?(target).try(&.directory?)
            # The owner must be able to write into it.
            @sftp.mkdir(target, info.permissions.value & 0o777 | 0o700)
          end
          Dir.children(source).sort!.each { |name| put(File.join(source, name), File.join(target, name)) }
        elsif info.file?
          File.open(source) do |file|
            show(source, info.size) do |progress|
              @sftp.upload(file, target, info.permissions.value & 0o777) { |size| progress.call(size) }
            end
          end
        else
          report("#{source}: not a regular file")
        end
      end
    end

    private def get(source : String, target : String) : Nil
      guard do
        attributes = @sftp.stat(source)
        if attributes.directory?
          Dir.mkdir(target, attributes.permissions | 0o700) unless File.directory?(target)
          @sftp.children(source).each { |name| get(File.join(source, name), File.join(target, name)) }
        elsif attributes.file?
          File.open(target, "w", perm: attributes.permissions) do |file|
            show(source, attributes.size) do |progress|
              @sftp.download(source, file) { |size| progress.call(size) }
            end
          end
        else
          report("#{source}: not a regular file")
        end
      end
    end

    private def guard(&) : Nil
      yield
    rescue ex : SFTP::Error | IO::Error
      report(ex.message)
    end

    private def report(message : String?) : Nil
      @failures += 1
      @status.puts "ciphr-sshc: #{clean(message || "error")}"
    end

    private def show(name : String, total : Int, & : Proc(Int32, Nil) ->) : Nil
      started = Time.utc
      done = 0_i64
      progress = ->(size : Int32) do
        done += size
        now = Time.utc
        if @terminal && now - @shown >= 100.milliseconds
          @shown = now
          percent = total > 0 ? Math.min(done * 100 // total, 100) : 100
          @status << "\r\e[K" << clean(name) << "  " << percent << "%  " << speed(done, now - started)
          @status.flush
        end
        nil
      end
      begin
        yield progress
      rescue ex
        @status << "\r\e[K" if @terminal
        raise ex
      end
      @status << "\r\e[K" << clean(name) << "  " << done.humanize_bytes << "  " << speed(done, Time.utc - started) << '\n' if @terminal
    end

    private def speed(size : Int64, time : Time::Span) : String
      "#{(size / Math.max(time.total_seconds, 0.001)).to_i64.humanize_bytes}/s"
    end

    # Names and messages of the server must not control the terminal.
    private def clean(text : String) : String
      text.scrub.gsub(/[[:cntrl:]]/, '?')
    end
  end
end
