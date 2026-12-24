# A library for SSH clients. See `Client`.
module Ciphr::SSHC
  # The base class of all errors of this library.
  class Error < Exception
  end

  # Raised when the connection fails or ends too early.
  class ConnectionError < Error
  end

  # Raised when the block of `Client.new` does not accept the host key.
  class HostKeyRejected < Error
  end

  # Raised when the server does not accept any of the keys.
  class AuthenticationFailed < Error
  end

  # Raised when the server refuses a command, shell or terminal.
  class RequestRefused < Error
  end
end
