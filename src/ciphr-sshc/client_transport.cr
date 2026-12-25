require "ciphr-ssh/public_key"
require "ciphr-ssh/transport"
require "./error"

module Ciphr::SSHC
  # The transport layer of the client.
  #
  # :nodoc:
  class ClientTransport < SSH::Transport
    IDENTIFICATION = "SSH-2.0-ciphr_sshc"

    # Servers may send other lines before the identification.
    private MAX_LINES = 1024

    @host_key : SSH::PublicKey?

    def initialize(io : IO, @host_key_types : Array(String), @host_key_check : SSH::PublicKey -> Bool, rekey_after : Int64 = REKEY_AFTER)
      super(io, rekey_after)
    end

    private def client? : Bool
      true
    end

    private def identification : String
      IDENTIFICATION
    end

    private def host_key_types : Enumerable(String)
      @host_key_types
    end

    private def read_identification : String
      line_start = true
      MAX_LINES.times do
        line = @io.gets('\n', limit: 8192, chomp: false) || raise SSH::Disconnected.new
        # The rest of a longer line is no line of its own.
        continued, line_start = !line_start, line.ends_with?('\n')
        next if continued || !line.starts_with?("SSH-")
        # Without a regular expression, because it may not be UTF-8
        break unless line_start && (line.starts_with?("SSH-2.0-") || line.starts_with?("SSH-1.99-"))
        return line.chomp
      end
      raise SSH::ProtocolError.new("not an SSH 2 server")
    end

    private def agree(name : String, host_key_type : String, peer_init : Bytes) : {Bytes, Bytes}
      key = SSH::KeyExchange::Initiator.new(name)
      init = SSH::Writer.build(SSH::Message::KEX_ECDH_INIT, &.string(key.public_value))
      @monitor.synchronize { write_packet(init) }

      reply = SSH::Reader.new(read_key_exchange_message(SSH::Message::KEX_ECDH_REPLY)[1..])
      host_key = SSH::PublicKey.new(reply.string)
      server_public = reply.string
      signature = reply.string

      secret = key.finish(server_public)
      hash = exchange_hash(peer_init, host_key.blob, key.public_value, server_public, secret)
      unless host_key.type == host_key_type && host_key.verify(hash, signature)
        raise SSH::ProtocolError.new("invalid signature of the host key", SSH::ProtocolError::KEY_EXCHANGE_FAILED)
      end

      if known = @host_key
        raise SSH::ProtocolError.new("the host key changed") unless host_key == known
      else
        raise HostKeyRejected.new("host key not accepted: #{host_key.fingerprint}") unless @host_key_check.call(host_key)
        @host_key = host_key
      end
      {secret, hash}
    rescue ex : SSH::InvalidKey
      raise SSH::ProtocolError.new("invalid host key: #{ex.message}", SSH::ProtocolError::KEY_EXCHANGE_FAILED)
    end
  end
end
