require "base64"

module Ciphr::SSHC
  # Shares the last yank of the editor [uim](https://github.com/minor-mn/uim)
  # between servers and this computer. The program uses it for terminals.
  #
  # uim asks its terminal with escape sequences, ended by BEL or `ESC \`:
  #
  # * `ESC ] 7520 ; set ; line|char ; Base64` stores a yank.
  # * `ESC ] 7520 ; get` is answered by `ESC ] 7520 ; line|char ; Base64`, or by
  #   `ESC ] 7520 ; empty`.
  #
  # If the terminal of this program does not answer, this does, with the file
  # that uim uses on this computer. The terminal answers if it is fm-ee2e, or if
  # this program itself runs on a server that was reached with it.
  #
  # :nodoc:
  class SharedRegister
    PREFIX = "\e]7520;".to_slice

    # The size of a sequence. Longer ones are dropped.
    LIMIT = 16 * 1024 * 1024

    # Time for the terminal to answer. uim itself waits for 2 seconds.
    TIMEOUT = 1.second

    # Unanswered get requests that may wait at the same time.
    MAX_PENDING = 4

    private enum Mode
      Unknown
      # The terminal answers.
      Terminal
      # The file answers.
      File
    end

    # The input for the server: that of the terminal and the answers.
    getter input : IO { Input.new(self) }

    # Takes the output of the server.
    getter output : IO { Output.new(self) }

    def self.default_path : Path
      Path.home / ".local" / "state" / "uim" / "register"
    end

    @mutex = Mutex.new
    @mode = Mode::Unknown
    @waiting = false
    @pending = 0
    @answering = false
    @chunks = ::Channel(Bytes).new
    @seen = 0

    def initialize(@terminal_input : IO, @terminal_output : IO, @path : Path = SharedRegister.default_path, @timeout : Time::Span = TIMEOUT)
    end

    # Handles a sequence that starts with `PREFIX`. *body* is its content.
    protected def receive(sequence : Bytes, body : String) : Nil
      command, _, content = body.partition(';')
      mode = @mutex.synchronize { @mode }
      save(content) if command == "set" && !mode.terminal?
      @terminal_output.write(sequence) unless mode.file?
      return unless body == "get"

      action = @mutex.synchronize do
        next :none if @mode.terminal?
        @pending += 1 if @pending < MAX_PENDING
        case @mode
        when .unknown?
          if @waiting
            :none
          else
            @waiting = true
            :wait
          end
        when .file?
          if @answering
            :none
          else
            @answering = true
            :answer
          end
        else
          :none
        end
      end

      case action
      when :wait   then wait_for_terminal
      when :answer then spawn_answer_worker
      end
    end

    private def wait_for_terminal : Nil
      spawn do
        sleep @timeout
        should_answer = @mutex.synchronize do
          if @mode.unknown?
            @mode = Mode::File
            if !@answering && @pending > 0
              @answering = true
              true
            else
              false
            end
          else
            false
          end
        end
        spawn_answer_worker if should_answer
      end
    end

    # Reads the input of the terminal, to be called once.
    protected def read_terminal : Nil
      spawn do
        buffer = Bytes.new(32 * 1024)
        while (size = @terminal_input.read(buffer)) > 0
          chunk = buffer[0, size].dup
          look_for_answer(chunk)
          @chunks.send(chunk)
        end
      rescue IO::Error
      ensure
        @chunks.close
      end
    end

    protected def next_chunk : Bytes?
      @chunks.receive?
    end

    protected def write_terminal(slice : Bytes) : Nil
      @terminal_output.write(slice)
    end

    protected def flush_terminal : Nil
      @terminal_output.flush
    end

    private def look_for_answer(chunk : Bytes) : Nil
      return if @mutex.synchronize { @mode.terminal? }
      chunk.each do |byte|
        @seen = byte == PREFIX[@seen] ? @seen + 1 : (byte == PREFIX[0] ? 1 : 0)
        next if @seen < PREFIX.size
        @seen = 0
        @mutex.synchronize do
          @mode = Mode::Terminal
          @pending = 0
        end
        return
      end
    end

    # Runs a single fiber for answers, because the server may not read before
    # its output is read, and reads the file only when sending the next answer.
    private def spawn_answer_worker : Nil
      spawn do
        loop do
          has_request = @mutex.synchronize do
            if @pending > 0 && @mode.file?
              @pending -= 1
              true
            else
              @answering = false
              false
            end
          end
          break unless has_request
          data = "\e]7520;#{load || "empty"}\a".to_slice
          @chunks.send(data)
        end
      rescue ::Channel::ClosedError
        @mutex.synchronize do
          @pending = 0
          @answering = false
        end
      end
    end

    private def valid?(content : String) : Bool
      kind, _, data = content.partition(';')
      return false unless kind.in?("line", "char")
      Base64.decode(data)
      true
    rescue Base64::Error
      false
    end

    # Yanks are not essential, so errors of the file are ignored.
    private def save(content : String) : Nil
      return unless valid?(content)
      temporary = "#{@path}.#{Process.pid}.tmp"
      Dir.mkdir_p(@path.dirname)
      ::File.write(temporary, content, perm: 0o600)
      ::File.rename(temporary, @path.to_s)
    rescue IO::Error
    end

    private def load : String?
      return if (::File.info?(@path).try(&.size) || 0) > LIMIT
      content = ::File.open(@path) { |file| file.gets_to_end }
      return if content.bytesize > LIMIT
      content if valid?(content)
    rescue IO::Error
    end

    private class Input < IO
      @chunk = Bytes.empty

      def initialize(@register : SharedRegister)
        @register.read_terminal
      end

      def read(slice : Bytes) : Int32
        if @chunk.empty?
          @chunk = @register.next_chunk || return 0
        end
        size = Math.min(slice.size, @chunk.size)
        @chunk[0, size].copy_to(slice)
        @chunk += size
        size
      end

      def write(slice : Bytes) : Nil
        raise IO::Error.new("not opened for writing")
      end
    end

    # Takes the sequences out of the output.
    private class Output < IO
      # A sequence, or its possible start
      @sequence = IO::Memory.new
      @escaped = false
      @too_long = false

      def initialize(@register : SharedRegister)
      end

      def read(slice : Bytes) : Int32
        raise IO::Error.new("not opened for reading")
      end

      def write(slice : Bytes) : Nil
        start = 0 # of what is not written yet
        slice.each_with_index do |byte, i|
          if @sequence.size < PREFIX.size
            if byte == PREFIX[@sequence.size]
              @register.write_terminal(slice[start...i]) if @sequence.empty?
              @sequence.write_byte(byte)
              start = i + 1
              next
            end
            next if @sequence.empty?
            # Something else, which may be followed by a sequence
            @register.write_terminal(@sequence.to_slice)
            @sequence.clear
            if byte == PREFIX[0]
              @sequence.write_byte(byte)
              start = i + 1
            else
              start = i
            end
          else
            start = i + 1
            continue(byte)
          end
        end
        @register.write_terminal(slice[start..]) if start < slice.size
      end

      def flush : Nil
        @register.flush_terminal
      end

      private def continue(byte : UInt8) : Nil
        escaped, @escaped = @escaped, byte == 0x1b
        ended = byte == 0x07 || (escaped && byte == '\\'.ord)
        if !ended && !escaped && (byte >= 0x20 || byte == 0x1b)
          # The content, or the start of the end
          @sequence.size < LIMIT ? @sequence.write_byte(byte) : (@too_long = true)
          return
        end

        sequence = @sequence.to_slice.dup
        too_long = @too_long
        @sequence.clear
        @escaped = @too_long = false
        if ended
          content = sequence[PREFIX.size...(escaped ? -1 : sequence.size)]
          @register.receive(sequence + Bytes[byte], String.new(content)) unless too_long
        else
          # Cut off by another sequence or a control character
          write(escaped ? Bytes[0x1b, byte] : Bytes[byte])
        end
      end
    end
  end
end
