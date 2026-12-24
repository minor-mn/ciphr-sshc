# ciphr-sshc

An SSH client in pure Crystal, built on
[ciphr-ssh](https://github.com/minor-mn/ciphr-ssh).
It is a program to run commands and shells on servers, and a library to do that from
your own code. It works with OpenSSH and
[ciphr-sshd](https://github.com/minor-mn/ciphr-sshd).

## Program

```sh
shards build --release
bin/ciphr-sshc -p 2222 -i ~/.ssh/id_ed25519 me@example.com           # a shell
bin/ciphr-sshc -p 2222 -i ~/.ssh/id_ed25519 me@example.com uname -a  # a command
```

Options come before the host. The key must be an Ed25519 key, with or without a
passphrase. `-i` can be given several times, and its default is `~/.ssh/id_ed25519`.

The keys of servers are kept in `~/.ssh/known_hosts`, which is shared with `ssh`. The
program asks before it adds one, and refuses a server whose key has changed.

The exit status is that of the command, or 255 after an error.

With a terminal, the editor [uim](https://github.com/minor-mn/uim) shares its last yank
between this computer and servers, in `~/.local/state/uim/register`. Programs on the
server can therefore read and replace that yank, but not the clipboard.

Not supported: passwords, `ssh-agent`, `~/.ssh/config`, file transfers, and forwarding
of ports, agents and X11.

## Library

Add the dependency to your `shard.yml` and run `shards install`:

```yaml
dependencies:
  ciphr-sshc:
    github: minor-mn/ciphr-sshc
```

```crystal
require "ciphr-sshc"

key = Ciphr::SSH::UserKey.load("id_ed25519")
known_hosts = Ciphr::SSH::KnownHosts.new     # ~/.ssh/known_hosts, or another path

client = Ciphr::SSHC::Client.new("example.com", "me", [key], port: 22) do |host_key|
  known_hosts.check("example.com", 22, host_key).known?
end

output = IO::Memory.new
client.run("uname -a", output: output) # => 0, the exit status
client.close
```

The block decides whether to trust the server. `host_key.fingerprint` is the
`SHA256:...` that `ssh` shows. If the server may have several keys, pass
`host_key_types: known_hosts.types("example.com", 22)` to get the known one.

For a key with a passphrase, use `UserKey.load(path, passphrase)`, or a block that
is only called if there is one.

### Sessions

`run` also takes an `input` and an `error`. To talk to a command, use `start`:

```crystal
session = client.start("cat")
session.puts "hello"  # a session is an IO: writes to the input of the command
session.gets          # => "hello", reads its output
session.stderr        # an IO for its errors
session.close_input   # sends the end of the file
session.wait          # => 0, the exit status
session.close
```

Output and errors share a buffer of 1 MiB. If a command writes many errors, read them
in another fiber, as `run` does.

A connection can run several sessions at the same time. `start(nil)` runs a login shell.
With `terminal: Ciphr::SSHC::Terminal.new("xterm", 80_u32, 24_u32)`, the command gets a
terminal, and `session.resize` changes its size.

### Errors

All are subclasses of `Ciphr::SSHC::Error`:

| | |
|---|---|
| `HostKeyRejected` | The block returned `false` |
| `AuthenticationFailed` | The server accepts none of the keys |
| `RequestRefused` | The server refuses the command or the terminal |
| `ConnectionError` | The connection failed or was lost |

Other errors are `Socket::Error` if the server cannot be reached, and
`Ciphr::SSH::InvalidKey` if a key file cannot be used or the passphrase is wrong.

### Algorithms

| | |
|---|---|
| Key exchange | `mlkem768x25519-sha256` (post-quantum), `curve25519-sha256` |
| Host keys | `ssh-ed25519`, `ecdsa-sha2-nistp256` |
| User keys | `ssh-ed25519` |
| Encryption | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` |

They are used in this order of preference. AES needs a CPU with AES instructions, and
ChaCha20 a server that supports the strict key exchange (OpenSSH 9.6 and later).

## Development

```sh
crystal spec
```
