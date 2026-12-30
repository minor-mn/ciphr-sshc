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

Hosts can be in `~/.config/ssh/config.yml`, with the option names of `~/.ssh/config`:

```yaml
- Host: example
  HostName: example.com
  Port: 2222
  User: me
  IdentityFile: ~/.ssh/example
- Host: "*" # for all hosts
  User: someone
  ServerAliveInterval: 60
- Host: fast
  HostName: fast.example.com
  HTTP3: yes # not of ~/.ssh/config: as with --http3
```

`ciphr-sshc example` then connects to it, and `ciphr-sshc` alone shows the hosts to
choose from with the arrow keys and Enter. As with `ssh`, the first value of an option is
used, and the command line comes before the file. `ServerAliveCountMax` is also supported
and 3 by default. Other options are ignored with a
warning.

`put` and `get` copy files and directories with SFTP. Relative paths on the server start
at the home directory:

```sh
ciphr-sshc put notes.txt photos example:backup  # into backup, if it is a directory
ciphr-sshc get example:backup/notes.txt         # to the current directory
ciphr-sshc get example:backup example:.profile /tmp
```

Existing files are replaced, and symbolic links are skipped. The status is 1 if a file could not be copied.

The keys of servers are kept in `~/.ssh/known_hosts`, which is shared with `ssh`. The
program asks before it adds one, and refuses a server whose key has changed.

The exit status is that of the command, or 255 after an error.

With `--http3`, the connection is over HTTP/3, to the UDP port of the same number of a
ciphr-sshd with its `--http3`. Commands, shells, `put` and `get` work as before. If it
fails, the program ends with the status 255: it does not connect over TCP instead.

```sh
bin/ciphr-sshc --http3 -p 2222 me@example.com
```

`HTTP3: yes` for a host in `~/.config/ssh/config.yml` does the same, and `--no-http3`
connects to such a host over TCP.

If the certificate of the server is not from an authority that this computer knows, the
program asks about its key as about a host key, and keeps it in
`~/.ssh/known_hosts_http3`.

With a terminal, the editor [uim](https://github.com/minor-mn/uim) shares its last yank
between this computer and servers, in `~/.local/state/uim/register`. Programs on the
server can therefore read and replace that yank, but not the clipboard. Set
`SharedRegister: no` for a host in `~/.config/ssh/config.yml` to disable this.

Not supported: passwords, `ssh-agent`, `~/.ssh/config`, and forwarding of ports,
agents and X11.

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

client = Ciphr::SSHC::Client.new("example.com", "me", [key], port: 22,
  host_key_types: known_hosts.types("example.com", 22)) do |host_key|
  known_hosts.check("example.com", 22, host_key).known?
end

output = IO::Memory.new
client.run("uname -a", output: output) # => 0, the exit status
client.close
```

The block decides whether to trust the server. `host_key.fingerprint` is the
`SHA256:...` that `ssh` shows. A server can have several keys: with `host_key_types`, it
uses a known one.

For a key with a passphrase, use `UserKey.load(path, passphrase)`. Or use
`UserKey.load_locked(path) { ... }`: the block returns the passphrase, and is only called
if the server would accept the key.

`connect_timeout`, 30 seconds by default, limits the wait for the connection and for each
answer until the login is complete.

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

Output and errors share a buffer of 4 MiB. If a command writes many errors, read them
in another fiber, as `run` does.

A connection can run several sessions at the same time. `start(nil)` runs a login shell.
With `terminal: Ciphr::SSHC::Terminal.new("xterm", 80_u32, 24_u32)`, the command gets a
terminal, and `session.resize` changes its size.

`client.keep_alive(60.seconds)` asks the server for a sign of life when the connection is
idle, and closes it if there is none after three times.

If the command ends without reading all of `input`, `run` still takes one more part from
it. Do not use the same `input` for another command.

### Files

```crystal
sftp = client.sftp
File.open("notes.txt") { |file| sftp.upload(file, "backup/notes.txt") }
File.open("copy.txt", "w") { |file| sftp.download("backup/notes.txt", file) }

sftp.children("backup")               # => ["notes.txt"]
sftp.stat("backup/notes.txt").size    # => 120
sftp.mkdir("backup/old")
sftp.close
```

### HTTP/3

`Ciphr::SSHC::HTTP3Client` is used like `Client`:

```crystal
client = Ciphr::SSHC::HTTP3Client.new("example.com", "me", [key], 443) do |certificate_key|
  # Only for a certificate that is not from a known authority
  known_hosts.check("example.com", 443, certificate_key).known?
end
client.run("uname -a", output: STDOUT)
client.close
```

### Errors

All are subclasses of `Ciphr::SSHC::Error`:

| | |
|---|---|
| `HostKeyRejected` | The block returned `false` |
| `AuthenticationFailed` | The server accepts none of the keys |
| `RequestRefused` | The server refuses the command or the terminal |
| `ConnectionError` | The connection failed or was lost |
| `SFTP::Error` | The server refuses to read or write a file |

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

The Kitty graphics protocol is not supported; its escape sequences are dropped to prevent servers from probing local files.
