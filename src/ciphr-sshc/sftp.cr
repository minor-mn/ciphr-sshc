require "ciphr-ssh/wire"
require "./error"

module Ciphr::SSHC
  # Transfers files with SFTP version 3 (draft-ietf-secsh-filexfer-02). See
  # `Client#sftp`.
  #
  # Relative paths start at the home directory of the user. Only one fiber may
  # use it at a time.
  class SFTP
    # Raised when the server refuses a request, for example without permission.
    class Error < SSHC::Error
    end

    record Attributes, size : UInt64, mode : UInt32 do
      # The permissions, like `0o644`.
      def permissions : Int32
        (mode & 0o777).to_i
      end

      def file? : Bool
        type == 0o100000
      end

      def directory? : Bool
        type == 0o040000
      end

      def symlink? : Bool
        type == 0o120000
      end

      private def type : UInt32
        mode & 0o170000
      end
    end

    # The size of reads and writes, which all servers support.
    private CHUNK_SIZE = 32 * 1024

    # Reads or writes that wait for their replies.
    private MAX_PENDING = 64

    private MAX_PACKET_SIZE = 256 * 1024 + 1024

    private enum Request : UInt8
      Init     =  1
      Open     =  3
      Close    =  4
      Read     =  5
      Write    =  6
      Opendir  = 11
      Readdir  = 12
      Mkdir    = 14
      Realpath = 16
      Stat     = 17
    end

    private enum Reply : UInt8
      Version =   2
      Status  = 101
      Handle  = 102
      Data    = 103
      Name    = 104
      Attrs   = 105
    end

    private STATUS_OK  = 0
    private STATUS_EOF = 1

    @[Flags]
    private enum OpenFlags : UInt32
      Read
      Write
      Append
      Create
      Truncate
    end

    # Reads the content of a reply.
    private class ReplyReader < SSH::Reader
      def bytes(size : Int) : Bytes
        super
      rescue ex : SSH::ProtocolError
        raise ConnectionError.new("invalid SFTP reply", cause: ex)
      end
    end

    @next_id = 0_u32

    # :nodoc:
    def initialize(@session : Session)
      send(SSH::Writer.build(Request::Init.value, &.uint32(3)))
      type, reader = read_packet
      raise ConnectionError.new("invalid SFTP reply") unless type.version? && reader.uint32 >= 3
    end

    # Ends it. The connection stays open.
    def close : Nil
      @session.close
    end

    # Returns the attributes of a file, following links.
    def stat(path : String) : Attributes
      expect(:attrs, path, request(:stat, &.string(path)))
        .try { |reader| read_attributes(reader) } || raise Error.new("#{path}: no attributes")
    end

    # Like `#stat`, but returns `nil` if it is not possible.
    def stat?(path : String) : Attributes?
      stat(path)
    rescue Error
    end

    # Returns the absolute path without links.
    def real_path(path : String) : String
      reader = expect(:name, path, request(:realpath, &.string(path)))
      raise Error.new("#{path}: no name") unless reader && reader.uint32 > 0
      reader.text
    end

    # Returns the names in a directory, without `.` and `..`.
    def children(path : String) : Array(String)
      handle = open_handle(path, request(:opendir, &.string(path)))
      names = [] of String
      begin
        while reader = expect(:name, path, request(:readdir, &.string(handle)))
          reader.uint32.times do
            name = reader.text
            reader.string # for people
            read_attributes(reader)
            next if name.in?(".", "..")
            # The caller may use it for a local path.
            raise Error.new("#{path}: invalid name #{name.inspect}") if name.empty? || name.matches?(/[\/\0]/)
            names << name
          end
        end
      ensure
        close_handle(path, handle)
      end
      names.sort!
    end

    def mkdir(path : String, permissions : Int = 0o777) : Nil
      expect_ok(path, request(:mkdir) do |w|
        w.string(path)
        write_permissions(w, permissions)
      end)
    end

    # Writes the rest of *input* to the file *path*, which is replaced or created
    # with *permissions*. Yields the size of each part when it is written.
    def upload(input : IO, path : String, permissions : Int = 0o666, & : Int32 ->) : Nil
      handle = open(path, OpenFlags::Write | OpenFlags::Create | OpenFlags::Truncate, permissions)
      begin
        pending = {} of UInt32 => Int32
        buffer = Bytes.new(CHUNK_SIZE)
        offset = 0_u64
        ended = false
        error = nil
        loop do
          while !ended && !error && pending.size < MAX_PENDING
            begin
              size = input.read(buffer)
            rescue ex : IO::Error
              error = ex
              break
            end
            break ended = true if size == 0
            id = request(:write) do |w|
              w.string(handle)
              w.uint64(offset)
              w.string(buffer[0, size])
            end
            pending[id] = size
            offset += size
          end
          break if pending.empty?

          id, type, reader = read_reply
          size = pending.delete(id) || raise ConnectionError.new("unexpected SFTP reply")
          begin
            check(path, type, reader)
            yield size
          rescue ex : Error
            error ||= ex
          end
        end
        raise error if error
      rescue ex
        close_after_error(path, handle, ex)
        raise ex
      end
      # Some errors only appear here.
      close_handle(path, handle)
    end

    # :ditto:
    def upload(input : IO, path : String, permissions : Int = 0o666) : Nil
      upload(input, path, permissions) { }
    end

    # Writes the content of the file *path* to *output*, a file. Yields the size
    # of each part when it is written.
    def download(path : String, output : File, & : Int32 ->) : Nil
      size = stat(path).size
      handle = open(path, OpenFlags::Read)
      begin
        # The offsets and sizes of the requests
        pending = {} of UInt32 => {UInt64, Int32}
        offset = 0_u64
        position = 0_u64
        ended = false
        error = nil
        loop do
          # At the expected end, only one request finds out whether it is there.
          while !ended && !error && pending.size < (offset < size ? MAX_PENDING : 1)
            pending[request_read(handle, offset, CHUNK_SIZE)] = {offset, CHUNK_SIZE}
            offset += CHUNK_SIZE
          end
          break if pending.empty?

          id, type, reader = read_reply
          start, wanted = pending.delete(id) || raise ConnectionError.new("unexpected SFTP reply")
          begin
            unless type.data?
              check(path, type, reader)
              ended = true
              next
            end
            data = reader.string
            raise Error.new("#{path}: invalid data") if data.empty? || data.size > wanted
            next if error
            output.seek(start) unless position == start
            output.write(data)
            position = start + data.size
            yield data.size
            if data.size < wanted
              rest = {start + data.size, wanted - data.size}
              pending[request_read(handle, *rest)] = rest
            end
          rescue ex : Error | IO::Error
            error ||= ex
          end
        end
        raise error if error
        output.flush
      ensure
        close_after_error(path, handle, error)
      end
    end

    # :ditto:
    def download(path : String, output : File) : Nil
      download(path, output) { }
    end

    private def open(path : String, flags : OpenFlags, permissions : Int? = nil) : Bytes
      open_handle(path, request(:open) do |w|
        w.string(path)
        w.uint32(flags.value)
        permissions ? write_permissions(w, permissions) : w.uint32(0)
      end)
    end

    private def open_handle(path : String, id : UInt32) : Bytes
      reader = expect(:handle, path, id) || raise Error.new("#{path}: no handle")
      reader.string
    end

    private def close_handle(path : String, handle : Bytes) : Nil
      expect_ok(path, request(:close, &.string(handle)))
    end

    # Ignores errors, because there is a more important one or none matters.
    private def close_after_error(path : String, handle : Bytes, error : ::Exception?) : Nil
      close_handle(path, handle) unless error.is_a?(ConnectionError)
    rescue SSHC::Error
    end

    private def request_read(handle : Bytes, offset : UInt64, size : Int32) : UInt32
      request(:read) do |w|
        w.string(handle)
        w.uint64(offset)
        w.uint32(size)
      end
    end

    private def write_permissions(w : SSH::Writer, permissions : Int) : Nil
      w.uint32(4) # SSH_FILEXFER_ATTR_PERMISSIONS
      w.uint32(permissions)
    end

    private def read_attributes(reader : SSH::Reader) : Attributes
      flags = reader.uint32
      size = flags.bit(0) == 1 ? reader.uint64 : 0_u64
      2.times { reader.uint32 } if flags.bit(1) == 1
      mode = flags.bit(2) == 1 ? reader.uint32 : 0o100644_u32
      2.times { reader.uint32 } if flags.bit(3) == 1
      reader.uint32.times { 2.times { reader.string } } if flags.bit(31) == 1
      Attributes.new(size, mode)
    end

    # Sends a request and returns its number.
    private def request(type : Request, & : SSH::Writer ->) : UInt32
      id = @next_id
      @next_id &+= 1
      send(SSH::Writer.build(type.value) do |w|
        w.uint32(id)
        yield w
      end)
      id
    end

    private def expect_ok(path : String, id : UInt32) : Nil
      check(path, *read_reply_to(id))
    end

    # Returns the content of the reply to request *id*, or `nil` at the end of a
    # file or directory.
    private def expect(expected : Reply, path : String, id : UInt32) : SSH::Reader?
      type, reader = read_reply_to(id)
      type == expected ? reader : check(path, type, reader)
    end

    # Raises the error of a status. The end of a file is none.
    private def check(path : String, type : Reply, reader : SSH::Reader) : Nil
      raise ConnectionError.new("unexpected SFTP reply") unless type.status?
      code = reader.uint32
      return if code.in?(STATUS_OK, STATUS_EOF)
      message = reader.empty? ? "" : reader.text
      raise Error.new("#{path}: #{message.presence || "error #{code}"}")
    end

    private def read_reply_to(id : UInt32) : {Reply, SSH::Reader}
      reply_id, type, reader = read_reply
      raise ConnectionError.new("unexpected SFTP reply") unless reply_id == id
      {type, reader}
    end

    private def read_reply : {UInt32, Reply, SSH::Reader}
      type, reader = read_packet
      {reader.uint32, type, reader}
    end

    private def read_packet : {Reply, SSH::Reader}
      size = @session.read_bytes(UInt32, IO::ByteFormat::BigEndian)
      raise ConnectionError.new("invalid SFTP reply") unless 1 <= size <= MAX_PACKET_SIZE
      packet = Bytes.new(size)
      @session.read_fully(packet)
      type = Reply.from_value?(packet[0]) || raise ConnectionError.new("unknown SFTP reply")
      {type, ReplyReader.new(packet + 1)}
    rescue ex : IO::Error
      raise ConnectionError.new(@session.failure || "the SFTP session ended", cause: ex)
    end

    private def send(packet : Bytes) : Nil
      @session.write(SSH::Writer.build(&.string(packet)))
    rescue ex : IO::Error
      raise ConnectionError.new(@session.failure || "the SFTP session ended", cause: ex)
    end
  end
end
