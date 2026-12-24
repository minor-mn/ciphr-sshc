require "ciphr-ssh/known_hosts"
require "ciphr-ssh/user_key"
require "./ciphr-sshc/client"

# A library for SSH clients. See `Client`.
module Ciphr::SSHC
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}
end
