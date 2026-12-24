module Ciphr::SSHC
  # Lets the user choose a line with the arrow keys and Enter.
  #
  # :nodoc:
  class Menu
    @selected = 0

    # The first line that is shown, if there are too many
    @top = 0

    # *columns* and *rows* are the size of the terminal.
    def initialize(@lines : Array(String), @input : IO, @output : IO, @columns : Int32, rows : Int32)
      @height = Math.min(@lines.size, Math.max(rows - 1, 1)).as(Int32)
    end

    # Returns the index of the line, or `nil` after Esc, q or Ctrl+C. The
    # terminal must be in raw mode.
    def choose : Int32?
      @output << "\e[?25l" # hides the cursor
      draw
      buffer = Bytes.new(256)
      while (size = @input.read(buffer)) > 0
        # A single Esc is a key, otherwise it starts a sequence.
        keys = String.new(buffer[0, size])
        return if keys == "\e"
        keys.scan(/\e[\[O][0-9;]*[ -~]|./m) do |match|
          case match[0]
          when "\e[A", "\eOA" then @selected = (@selected - 1) % @lines.size
          when "\e[B", "\eOB" then @selected = (@selected + 1) % @lines.size
          when "\r", "\n"     then return @selected
          when "q", "\u{3}"   then return
          end
        end
        @output << "\e[#{@height}A"
        draw
      end
    ensure
      @output << "\e[#{@height}A\e[J\e[?25h"
      @output.flush
    end

    private def draw : Nil
      @top = @top.clamp(@selected - @height + 1, @selected)
      @height.times do |i|
        index = @top + i
        line = "#{index == @selected ? '>' : ' '} #{@lines[index]}"[0, Math.max(@columns - 1, 1)]
        line = "\e[7m#{line}\e[0m" if index == @selected
        @output << "\r\e[K" << line << "\r\n"
      end
      @output.flush
    end
  end
end
