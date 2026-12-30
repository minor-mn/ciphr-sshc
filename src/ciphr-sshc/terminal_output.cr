module Ciphr::SSHC
  # Passes output on to a terminal, without Application Program Commands
  # (`ESC _` and C1 `APC`).
  #
  # Terminals such as kitty, Ghostty and WezTerm use them to display images,
  # also from files on this computer, and tell the server in their error
  # messages whether a file exists and how large it is.
  #
  # :nodoc:
  class TerminalOutput < IO
    private enum State
      Ground
      Escape
      C2
      EscapeC2
      Apc
      ApcEscape
      ApcC2
      ApcEscapeC2
    end

    # Control bytes that a terminal executes inside `ESC` without leaving it
    private PENDING_LIMIT = 16

    @state = State::Ground
    @utf8_left = 0
    @apc_utf8_left = 0
    @pending = IO::Memory.new

    def initialize(@io : IO)
    end

    def read(slice : Bytes) : Int32
      raise IO::Error.new("not opened for reading")
    end

    def write(slice : Bytes) : Nil
      start = 0 # of what is in Ground and not written yet
      slice.each_with_index do |byte, index|
        if @state.ground?
          if @utf8_left > 0
            if 0x80 <= byte <= 0xbf
              @utf8_left -= 1
              next
            end
            @utf8_left = 0
          end

          case byte
          when 0x1b
            @io.write(slice[start...index]) if index > start
            @state = State::Escape
            start = index + 1
          when 0xc2
            @io.write(slice[start...index]) if index > start
            @state = State::C2
            start = index + 1
          when 0x9f
            @io.write(slice[start...index]) if index > start
            @state = State::Apc
            @apc_utf8_left = 0
            start = index + 1
          when 0xc3..0xdf
            @utf8_left = 1
          when 0xe0..0xef
            @utf8_left = 2
          when 0xf0..0xf4
            @utf8_left = 3
          end
        else
          start = index + 1
          step(byte)
        end
      end
      @io.write(slice[start..]) if @state.ground? && start < slice.size
    end

    def flush : Nil
      @io.flush
    end

    private def step(byte : UInt8) : Nil
      case @state
      in .ground?
        ground_byte(byte)
      in .c2?
        if byte == 0x9f
          enter_apc
        else
          @io.write_byte(0xc2)
          @state = State::Ground
          # Valid U+0080..U+00BF continuation other than 0x9f, or something new
          0x80 <= byte <= 0xbf ? @io.write_byte(byte) : ground_byte(byte)
        end
      in .escape?
        case byte
        when '_'.ord
          enter_apc
        when 0x9f
          enter_apc
        when 0xc2
          @state = State::EscapeC2
        when 0x1b
          flush_escape
          @state = State::Escape
        else
          if stay_in_escape?(byte)
            @pending.write_byte(byte) if @pending.size < PENDING_LIMIT
          else
            flush_escape
            @state = State::Ground
            ground_byte(byte)
          end
        end
      in .escape_c2?
        if byte == 0x9f
          enter_apc
        else
          flush_escape
          @io.write_byte(0xc2)
          @state = State::Ground
          0x80 <= byte <= 0xbf ? @io.write_byte(byte) : ground_byte(byte)
        end
      in .apc?
        apc_byte(byte)
      in .apc_c2?
        if byte == 0x9c
          @state = State::Ground
        else
          @state = State::Apc
          apc_byte(byte) unless 0x80 <= byte <= 0xbf
        end
      in .apc_escape?
        case byte
        when '\\'.ord, 0x18, 0x1a, 0x9c
          @state = State::Ground
        when '_'.ord, 0x9f
          @state = State::Apc
        when 0x1b
          # Stay in ApcEscape
        when 0xc2
          @state = State::ApcEscapeC2
        else
          unless stay_in_escape?(byte)
            @io.write_byte(0x1b)
            @state = State::Ground
            ground_byte(byte)
          end
        end
      in .apc_escape_c2?
        case byte
        when 0x9c
          @state = State::Ground
        when 0x9f
          @state = State::Apc
        else
          @io.write_byte(0x1b)
          @io.write_byte(0xc2)
          @state = State::Ground
          0x80 <= byte <= 0xbf ? @io.write_byte(byte) : ground_byte(byte)
        end
      end
    end

    private def enter_apc : Nil
      @pending.clear
      @apc_utf8_left = 0
      @state = State::Apc
    end

    private def flush_escape : Nil
      @io.write_byte(0x1b)
      unless @pending.empty?
        @io.write(@pending.to_slice)
        @pending.clear
      end
    end

    # C0 controls (except CAN, SUB, ESC) and DEL do not leave `ESC` in VT500.
    private def stay_in_escape?(byte : UInt8) : Bool
      (byte < 0x20 && byte != 0x18 && byte != 0x1a && byte != 0x1b) || byte == 0x7f
    end

    private def ground_byte(byte : UInt8) : Nil
      case byte
      when 0x1b
        @state = State::Escape
      when 0xc2
        @state = State::C2
      when 0x9f
        enter_apc
      when 0xc3..0xdf
        @utf8_left = 1
        @io.write_byte(byte)
      when 0xe0..0xef
        @utf8_left = 2
        @io.write_byte(byte)
      when 0xf0..0xf4
        @utf8_left = 3
        @io.write_byte(byte)
      else
        @io.write_byte(byte)
      end
    end

    private def apc_byte(byte : UInt8) : Nil
      if @apc_utf8_left > 0
        if 0x80 <= byte <= 0xbf
          @apc_utf8_left -= 1
          return
        end
        @apc_utf8_left = 0
      end

      case byte
      when 0x1b
        @state = State::ApcEscape
      when 0x18, 0x1a, 0x9c
        @state = State::Ground
      when 0xc2
        @state = State::ApcC2
      when 0xc3..0xdf
        @apc_utf8_left = 1
      when 0xe0..0xef
        @apc_utf8_left = 2
      when 0xf0..0xf4
        @apc_utf8_left = 3
      end
    end
  end
end
