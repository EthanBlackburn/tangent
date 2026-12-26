# sensor

The pack's eBPF sensor: what plugin `linux` reads.

```yaml
sources:
  host:
    type: linux
    sensor: target/release/tangent-sensor
```

`sensor:` names a build of your own, as here. Left out, tangent runs the
installed one, `/usr/libexec/tangent/tangent-sensor` (the pack's
[README](../README.md)).

It is two parts. `src/bpf/sensor.bpf.c` is the kernel's: thirteen small
programs the kernel checks and then runs where a program is started
(`sched_process_exec`), a process is made or ends (`sched_process_fork`,
`sched_process_exit`), a file is opened or closed (`security_file_open`,
`filp_close`, and the `close` call's own tracepoint, which since Linux 6.6
does not go through `filp_close`), removed, renamed or linked (`security_path_unlink`,
`security_path_rename`, `security_path_symlink`, `security_path_link`), cut
short by its path (`security_path_truncate`), a TCP connection begins
(`tcp_connect`), and a DNS answer arrives (a `cgroup_skb` program on the
root cgroup, which reads and lets every packet through). Each sends a record to a ring buffer. `src/` is the
reader: it loads the programs, reads the records in order, and writes each
as one JSON line to stdout, in the shape of the macos pack's sensor's
lines, which are `eslogger`'s.

```bash
sudo target/release/tangent-sensor --monitor $$ | head
```

## What a line holds

Every event has the process that did it, as eslogger's `process`: its pid
(`audit_token.pid`), its user (`euid`, `ruid`, and `auid`, who logged in,
whatever the process has become since), its parent, process group and
session, its program's path, its terminal and when it started. Beside
those, what Linux has: `cgroup`, which on a machine systemd runs names the
unit it is part of; `package`, the package that installed the program
(`pkg.rs`); and on `executable`, the file's owner and mode, and `detached`
for one in no directory (a memfd).

The kernel's part sends a process whole when it is made and when it becomes
another program, and names it by its pid alone on what it does after. The
reader keeps the table that pid stands for (`procs.rs`), so a file event's
`process` is the program as its last exec said it. A process's parent is
the one that forked it, whoever the kernel hands it to when that exits.

- **exec**: the program's path, as the kernel walks it from the file to the
  root (through mounts, and to the process's own root in a container); its
  arguments and environment, read from the process's memory as the exec
  completes, each whole to 32,768 bytes and past that by its first 24,576
  and its last 8,192 with what is between counted (`args_cut`, `env_cut`).
  Of the environment only the variables the pack's `env.txt` names are
  written, with `env_count` saying how many there were: a program's
  environment is where its keys are, and none of the rest leaves the
  sensor (`env.rs`);
  its working directory; `script`, when the kernel was handed a `#!` file
  and started its interpreter; and `hashes`, the SHA-256 of the script a
  shell or an interpreter was started on (`hash.rs`, as the macos sensor's
  `hash.swift`). A script is read only if it is a regular file of at most
  1 MB that the user who started the program may read, found from the
  process's own root with no link out of it followed: root opens nothing
  for a program that the program could not have opened.
- **open, close, create, rename, unlink**: by path. An `open` that made the
  file is a `create` and then the `open`. A `close` is written for a file
  that was opened for writing and is not as it was: the kernel's part
  remembers its size and the time its inode last changed at the open and
  compares them at each close, so a write through a descriptor the shell
  handed a command is that command's, when it ends. A file cut short by
  its path is a `close` with `truncated`. A symbolic link made is a
  `create` with `link_to`, and a hard link a `create` with `link_of`, the
  file it is another name for; it is written when either name is one a
  rule could match. A directory renamed is written, with `directory`, when
  files a rule names are under either of its names.
- **another mount namespace**: a process in a mount namespace that is not
  the machine's (a container, or one a program made for itself) names
  files by paths that mean nothing here. Its file events carry the
  machine's own path for the file, found from where the machine mounts the
  file's filesystem (`mounts.rs`), with the path the process used as
  `seen_as`; a file the machine has no path for keeps the process's, marked
  `namespace`. Such a program has a `package` only if the machine's path
  for its file is a package's.
- **net**: a TCP connection begun, with the process, the address and the
  port, as the macos source writes one from tcpdump: `{"net": {"proc",
  "pid", "proto", "dst", "port", "host", "named_by"}}`. `host` is the name
  the address was last asked for by, from the DNS answers the kernel's part
  sends (`dns.rs`), when any program asked.
- **ps**, ahead of the first event: each process that was already running,
  read from /proc once the programs are attached.
- **monitor**, after those, with `--monitor <pid>`: the process that reads
  the capture, which the plugin leaves out with everything under it.

## As a daemon

```bash
sudo systemctl enable --now tangent-sensor@$(id -u).socket
```

`tangent-sensor daemon` (`src/daemon.rs`) writes the same lines to whoever
connects to its socket, so a `linux` source reads it with no sudo and
nothing of tangent's runs as root but this. `systemd/` has its units, which
tangent's package installs and `tangent up` has root enable:

- `tangent-sensor@.socket`, one for a user, by uid: systemd holds
  `/run/tangent/<uid>/es.sock`, that user's alone to open.
- `tangent-sensor@.service`: systemd starts it when the user's tangent
  connects, and hands it the socket. It says `{"daemon_ready": true}` once
  the kernel's part is loaded (or `{"daemon_error": …}` when it cannot be),
  names the connecting process as the capture (`monitor`), writes the
  capture, and ends when its reader does. While nobody is connected the
  kernel's part is not loaded.
- `tangent.service`, for a user's own systemd: the watch, `tangent watch
  linux`.

What the daemon serves is what every user's programs do, so enabling a
socket is root letting that user read it. `deb.sh` builds the package.

## What is left out

The kernel's part sends an open of a regular file or a directory on a
filesystem that holds files (not /proc, /sys, a pipe, a socket, a device),
and nothing of the kernel's own threads or of the sensor itself. The reader
then writes a file's events only when a rule of the pack's `paths.txt`
could match the path (`rules.rs`, which reads the same file the plugin
does), and a read of a file that runs on its own (every shell reads
`~/.bashrc`, every `ls -l` reads `/etc/passwd`) not at all. Every exec,
fork, exit and connection is written.

## When the reader is too slow

The ring buffer is 16 MB. When it is full the kernel's part counts what it
could not send, by kind, and the reader says so on stderr once a second,
and numbers the next line of that kind past them: a line's `seq_num` counts
each kind's lines, as Endpoint Security numbers its events, so a gap is
what was lost, and a `linux` source counts the gaps as a macos source does.

## Build

```bash
sudo apt install clang llvm libelf-dev zlib1g-dev pkg-config bpftool   # Debian, Ubuntu
rustup component add rustfmt
cargo build --release          # target/release/tangent-sensor
cargo test                     # the reader's own tests
```

`build.rs` compiles the kernel's part with clang and writes the Rust that
loads it (libbpf-cargo's skeleton, which wants `rustfmt`). The C names the
kernel's types by a header of them all, `vmlinux.h`, which `bpftool` writes
from the kernel the build runs on; `VMLINUX_H=/path/to/vmlinux.h` names one
instead. Which kernel that is does not decide where the sensor runs: the
programs are fitted to the running kernel's own types as they are loaded
(CO-RE), and where a field has had more than one name (an inode's time of
last change has had three) the C reads whichever the kernel has.

The kernel's part is under the repository's licence or the GPL, as the
kernel asks of a program that uses its helpers (`Dual MPL/GPL`).

## What it needs

- Root.
- A kernel of 5.11 or later with BTF (`/sys/kernel/btf/vmlinux`), and
  `fentry` programs, which x86-64 has from 5.5 and arm64 from 6.0. The
  rename, unlink, link, symlink and truncate hooks are the kernel's path hooks
  (`CONFIG_SECURITY_PATH`), which a kernel built with AppArmor, Landlock or
  TOMOYO has: Debian's, Ubuntu's, Fedora's and Arch's all do. The `close`
  call's tracepoint is `CONFIG_FTRACE_SYSCALLS`, which they have too.

It has been run on one kernel: 7.0, x86-64 (Ubuntu 26.04).

## Limits

- **One kernel tried.** The programs load on 7.0. An older kernel's
  verifier is stricter about the loop that walks a path, and none has been
  tried.
- **A hook that is missing stops it.** If the kernel lacks one of the
  functions above the sensor does not start, where it could go on without
  that event and say so.
- **A path is 4,096 bytes and 48 names deep** at most; a longer one is its
  end, marked `path_truncated`.
- **dpkg only.** An RPM or pacman system's programs have no `package`.
- **A write through a mapping is not seen** unless it changed the file's
  size or time by the close: `mmap` writes are flushed when the kernel
  chooses.
- **Nothing is hashed but scripts.** A program is not checked against its
  package's checksums.
- **No UDP, no TLS server names, no `edit`.** The pack's README, "Not
  here".
