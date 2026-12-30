require "ciphr-ssh/data_channel"
require "./error"

module Ciphr::SSHC
  # The type and size of a terminal: `Terminal.new("xterm", 80, 24)`.
  alias Terminal = SSH::Terminal

  # A command or shell that runs on the server. See `Client#start`.
  #
  # It is an `IO`: reading returns the standard output of the command, and
  # writing goes to its standard input. Reading returns the end of the file when
  # the command ends or the connection is lost, see `#wait`.
  #
  # Output and errors share a limited buffer: read both, or the command waits.
  abstract class Session < IO
    # Reads the standard error of the command. Empty with a terminal.
    abstract def stderr : IO

    # The name of the signal that ended the command, without `SIG`.
    abstract def exit_signal : String?

    # Why this side closed the connection, if it did
    #
    # :nodoc:
    abstract def failure : String?

    # Sends the end of the file to the command. It can still be read from.
    abstract def close_input : Nil

    # Waits for the end of the command and returns its exit status, or 255 if a
    # signal ended it.
    #
    # Raises `ConnectionError` if the connection is lost before.
    abstract def wait : Int32

    # Tells the command the new size of the terminal.
    abstract def resize(columns : Int, rows : Int) : Nil

    # Closes this side of the session.
    #
    # :nodoc:
    abstract def finish : Nil

    # From now on, reading returns the end of the file.
    protected abstract def end_input : Nil

    # Whether the session is over or about to be: writing fails then.
    protected abstract def ending? : Bool

    # The most bytes of the input in one piece.
    private INPUT_SIZE = 32 * 1024

    # Copies *input* to the command, and its output to *output* and *error*,
    # until it ends. Returns the result of `#wait`.
    #
    # Without *input*, the command gets an empty one.
    def pipe(input : IO?, output : IO, error : IO) : Int32
      events = ::Channel(::Exception?).new(3)
      failure : ::Exception? = nil
      abort = ->(ex : ::Exception) do
        failure ||= ex
        end_input
        finish
        events.send(ex)
      end

      if input
        spawn do
          copy_input(input)
        rescue ex
          abort.call(ex)
        end
      else
        close_input
      end

      spawn do
        IO.copy(stderr, error)
        events.send(nil)
      rescue ex
        abort.call(ex)
      end

      spawn do
        IO.copy(self, output)
        events.send(nil)
      rescue ex
        abort.call(ex)
      end

      2.times do
        if ex = events.receive
          raise ex
        end
      end
      failure.try { |ex| raise ex }
      wait
    ensure
      end_input
      close
    end

    private def copy_input(input : IO) : Nil
      buffer = Bytes.new(INPUT_SIZE)
      loop do
        size = begin
          input.read(buffer)
        rescue ex
          begin
            close_input
          rescue IO::Error
          end
          raise ex
        end
        break if size == 0
        write_input { write(buffer[0, size]) }
      end
      write_input { close_input }
    end

    private def write_input(&) : Nil
      yield
    rescue ex : IO::Error
      return if ending?
      raise ConnectionError.new(self.failure || ex.message, cause: ex)
    end
  end

  # A `Session` in a channel of a connection over TCP.
  #
  # :nodoc:
  class ChannelSession < Session
    # :nodoc:
    getter channel : Channel

    def initialize(@channel : Channel)
    end

    delegate closed?, flush, peek, to: @channel

    def stderr : IO
      @channel.stderr
    end

    def exit_signal : String?
      @channel.exit_signal
    end

    def failure : String?
      @channel.failure
    end

    def close_input : Nil
      @channel.close_input
    end

    def wait : Int32
      @channel.wait
    end

    def finish : Nil
      @channel.finish
    end

    delegate :sync=, :sync?, :read_buffering=, :read_buffering?, :flush_on_newline=, :flush_on_newline?, to: @channel

    def resize(columns : Int, rows : Int) : Nil
      @channel.resize(columns, rows)
    end

    def read(slice : Bytes) : Int32
      @channel.read(slice)
    end

    def write(slice : Bytes) : Nil
      @channel.write(slice)
    end

    def close : Nil
      @channel.close
    end

    protected def end_input : Nil
      @channel.end_input
    end

    protected def ending? : Bool
      @channel.ending?
    end

    # The channel itself. The fiber that reads the connection calls its
    # methods named `receive`.
    class Channel < SSH::DataChannel
      # Reads the standard error of the command. Empty with a terminal.
      getter stderr : IO { ErrorInput.new(self) }

      # The name of the signal that ended the command, without `SIG`.
      getter exit_signal : String?

      @errors = Deque(Bytes).new
      @exit_status : Int32?

      # The answer to the last request, or to opening the channel.
      @answer : Bool?
      @awaiting = false
      @refusal : String?
      @closing = false

      # Why this side closed the connection, if it did
      #
      # :nodoc:
      getter failure : String?

      def close_input : Nil
        return if @monitor.synchronize { @finished }
        flush
        @transport.send(message(SSH::Message::CHANNEL_EOF)) unless stop_writing
      end

      def wait : Int32
        @monitor.synchronize do
          until @close_received
            @monitor.wait
          end
          @exit_status || (@exit_signal ? 255 : raise ConnectionError.new(@failure || "the session ended without an exit status"))
        end
      end

      def end_input : Nil
        @monitor.synchronize do
          @end_of_input = true
          @monitor.broadcast
        end
      end

      def ending? : Bool
        @monitor.synchronize { @close_received || @closing }
      end

      def resize(columns : Int, rows : Int) : Nil
        request("window-change", wait: false) do |w|
          w.uint32(columns)
          w.uint32(rows)
          w.uint32(0)
          w.uint32(0)
        end
      end

      # :nodoc:
      def open(id : UInt32) : Nil
        ask do
          @transport.send(SSH::Writer.build(SSH::Message::CHANNEL_OPEN) do |w|
            w.string("session")
            w.uint32(id)
            w.uint32(WINDOW_SIZE)
            w.uint32(MAX_DATA_SIZE)
          end)
        end || raise RequestRefused.new("the server refused a session: #{@refusal}")
      end

      # Sends a request and returns whether the server accepted it. Always returns
      # `true` without *wait*.
      #
      # :nodoc:
      def request(type : String, wait : Bool = true, & : SSH::Writer ->) : Bool
        message = SSH::Writer.build(SSH::Message::CHANNEL_REQUEST) do |w|
          w.uint32(@peer_id)
          w.string(type)
          w.bool(wait)
          yield w
        end
        return ask { @transport.send(message) } if wait
        @transport.send(message)
        true
      end

      private def ask(&) : Bool
        @monitor.synchronize do
          @answer = nil
          @awaiting = true
        end
        yield
        @monitor.synchronize do
          while @answer.nil? && !@close_received
            @monitor.wait
          end
          answer = @answer
          raise ConnectionError.new(@failure || "the session ended") if answer.nil?
          answer
        end
      end

      # Closing the session ends the command, unless it ignores that.
      private def unbuffered_close : Nil
        finish
      end

      # Closes this side of the channel.
      #
      # :nodoc:
      def finish : Nil
        return if @monitor.synchronize do
                    closing, @closing = @closing, true
                    closing
                  end
        stop_writing
        send_close
      rescue IO::Error
        # The connection is gone.
      end

      # The methods below are called by the fiber that reads the connection.

      # :nodoc:
      def receive_confirmation(peer_id : UInt32, window : UInt32, max_packet_size : UInt32) : Nil
        open(peer_id, window, max_packet_size)
        receive_answer(true)
      end

      # :nodoc:
      def receive_failure(@refusal : String) : Nil
        receive_answer(false)
        receive_close
      end

      # Called when the connection ends.
      #
      # :nodoc:
      def lose_connection(@failure : String?) : Nil
        receive_close
      end

      # :nodoc:
      def receive_answer(answer : Bool) : Nil
        @monitor.synchronize do
          raise SSH::ProtocolError.new("unexpected answer") unless @awaiting
          @awaiting = false
          @answer = answer
          @monitor.broadcast
        end
      end

      # :nodoc:
      def receive_error(data : Bytes) : Nil
        receive(data, @errors)
      end

      # Returns whether the request is known.
      #
      # :nodoc:
      def receive_request(type : String, reader : SSH::Reader) : Bool
        case type
        when "exit-status"
          status = reader.uint32.to_i!
          @monitor.synchronize { @exit_status = status }
        when "exit-signal"
          name = reader.text
          @monitor.synchronize { @exit_signal = name }
        else
          return false
        end
        true
      end

      private class ErrorInput < IO
        def initialize(@session : Channel)
        end

        def read(slice : Bytes) : Int32
          @session.take(@session.@errors, slice)
        end

        def write(slice : Bytes) : Nil
          raise IO::Error.new("not opened for writing")
        end
      end
    end
  end
end
