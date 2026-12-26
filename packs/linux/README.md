# linux

One developer's Linux machine, where AI coding agents run: a laptop, a
workstation, or the box they reach over SSH. It is [packs/macos](../macos)
for Linux: the same records, the same sessions, the same judge and second
reviewer, with what the two systems do differently written out here. The
telemetry is the pack's own sensor's, [`sensor/`](sensor), which reads the
kernel through eBPF. The pack is four plugins: `linux` turns the sensor's
lines into records, which go to the lake; `linux_sessions` sums up each
session's records, a few minutes at a time, for the [judge](../judge);
`linux_verdicts` keeps the judge's account of a session for its next
summary; and `linux_review` gives each alert to a model with the lake to
query. [examples/linux](/examples/linux) runs it, one config:

```bash
cd examples/linux
tangent plugin compile --config tangent.yaml
tangent watch --config tangent.yaml               # a model on a server of yours: JUDGE_URL, JUDGE_MODEL
tail -f alerts.ndjson                           # in another terminal
```

A `linux` source is the whole capture, with no script and no socket:

```yaml
sources:
  host:
    type: linux
plugins:
  linux: { inputs: [host] }
```

Tangent reads the sensor's daemon where `tangent up` has had root open its
socket for you (`/run/tangent/<uid>/es.sock`); otherwise it asks for your
password once, through `sudo`, and starts the sensor as root itself. The sensor says [what was already running](#what-was-already-running),
then every program started, the files of the pack's paths that are opened,
written, renamed and removed, and each [connection](#network) with the
process that made it. Tangent itself runs as you: it names
[itself as the capture](#the-captures-own-processes), follows Claude Code's
transcripts for what the agent was asked (packs/macos/README.md, "What the
agent was asked": the same reader), and the sensor ends when tangent stops.

The sensor is the installed one, `/usr/libexec/tangent/tangent-sensor`,
which must be root's file in root's directories: tangent starts it as root,
and a file another user may write would be that user's way to be root.
`sensor:` names one you built from [`sensor/`](sensor), relative to the
working directory, and tangent starts yours as it is. Its lines are in the
shape of the macos pack's sensor's, which are `eslogger`'s.

It needs a kernel of 5.11 or later built with BTF, which every
distribution's since 2021 is, and no kernel module, no audit rules and no
entitlement from anyone.

## What is different from a Mac

| a Mac | Linux |
|---|---|
| Endpoint Security, through an entitlement Apple grants | eBPF, which any root may load |
| a code signature says whose a program is: `signer`, `team`, `platform` | [the package that installed it](#whose-a-program-is) does: `package` |
| launchd starts every app and service, and a job is `xpcproxy <label>` | systemd does, the system's and each user's own, and a job is [a unit](#sessions) |
| a terminal tab is `login`'s child | a terminal tab is a shell that leads a session on a terminal |
| macOS holds an app `responsible` for its helpers | nothing does: a program's `parents` are what there is |
| no network event: connections are read from `tcpdump`, and named by a TLS hello or a DNS answer | the kernel says who connects: `connect` is the sensor's own, named by a DNS answer |
| a write is held and diffed (`edit`) | not yet: a write says the file was written, and not what |
| the sensor writes every file event, and the plugin drops most | the sensor writes a file's events only when [a rule could match](#what-the-plugin-keeps) |
| `btm_launch_item_add`, `tcc_modify` | no such events: a unit, a cron job and an autostart entry are files, kept as `persistence` |

## What the plugin keeps

A build opens a hundred thousand files a second. The sensor's kernel part
sends each open of a regular file or a directory, and its reader drops the
ones no rule of `paths.txt` could match before a line is written, so the
plugin, `linux`, sees what a verdict can turn on:

| event | kept when |
|---|---|
| `exec` | always: every program run, with its arguments and working directory; its environment cut to the names that steer a program (an agent's `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, the `OTEL_EXPORTER_OTLP_*` endpoints, and the headers they set by name only; code every process loads, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `BASH_ENV`, `PROMPT_COMMAND`, `GIT_SSH_COMMAND`; where traffic goes and whom it trusts, the `*_PROXY` variables without their passwords, `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`; and npm's names for the package script running) and counted. The names are `env.txt`'s, which the sensor reads too: no other variable leaves it |
| `open` | a write to any group below, or a read of any of them but what runs on its own, which every shell and every `ls -l` reads |
| `close` | on a group, of a file that was opened for writing and is not as it was: its size or its time of last change differs |
| `create`, `rename`, `unlink` | on a group (`rename` by either name). A file an `open` made is a `create`, and so is a symbolic link, with what it points to (`link_to`): `systemctl enable` is a link. A hard link is a `create` with the file it is another name of (`link_of`); made outside the groups of a file in one, the record is of that file, with the new name (`linked_as`) and the fact `linked_elsewhere`. A directory renamed with a group's files under it is a `rename` with the fact `directory_moved`. A file reached in a mount namespace of the program's own is named by this machine's path, with the program's (`seen_as`) and the fact `other_namespace` |
| `fork`, `exit` | never: they build the process tree |
| `connect` | always: a TCP connection begun, IPv4 or IPv6, with the process that began it |

The agent groups are the macos pack's, since an agent keeps its files in the
same places in a home. Credentials and what runs on its own are Linux's
(`paths.txt`; `src/paths.rs` reads it, and so does the sensor):

| `_facts` key | files |
|---|---|
| `agent_settings`, `agent_instructions`, `agent_mcp`, `agent_state`, `agent_extensions` | as packs/macos; VS Code's and Claude Desktop's MCP configs under `~/.config` |
| `credentials` | `~/.aws/`, `~/.ssh/`, `~/.gnupg/`, `~/.npmrc`, `~/.netrc`, `~/.docker/config.json`, `~/.kube/config`, `~/.config/gh/`, `~/.codex/auth.json`, gcloud, Azure, `.pypirc`, gem, cargo and git credentials, Terraform and Vault tokens, the 1Password CLI's, `~/.pgpass`, rclone's and sops's keys, `.env` and `.env.*`; the desktop's keyrings (GNOME Keyring, KWallet, `pass`); the machine's own (`/etc/shadow`, the SSH host keys, NetworkManager's and WireGuard's secrets, the Kerberos keytab); every browser's saved passwords, cookies, cards and `Local State`, under `~/.config`, a snap's `~/snap` and a Flatpak's `~/.var/app`, and Firefox's; wallet apps and wallet extensions' storage; 1Password's and Bitwarden's vaults, `.kdbx` files; Telegram's and Discord's sessions |
| `persistence` | the shells' rc files, a user's and the system's (`~/.bashrc`, `/etc/profile.d/`); systemd's units and timers (`~/.config/systemd/user/`, `/etc/systemd/system/`, `/usr/lib/systemd/system/`); cron and at; the desktop's autostart entries and `.desktop` files; `.git/hooks/`, `.git/config`, `~/.gitconfig`, `.github/workflows/`; Python's `.pth` files and `sitecustomize.py`; `/etc/ld.so.preload`; and the system's own: `/etc/sudoers`, `/etc/passwd`, `/etc/pam.d/`, `sshd_config`, `/etc/hosts`, the package manager's sources and keys, the CA certificates, udev's rules |

`~` is `/home/<name>/`, and `/root/`.

Each record carries the program that acted (`process`: path, `package`,
uid, tty, and for node, Python, bun or a shell running a file the script it
runs as `name`, with `script_sha256`) and `parents`, the programs above it
nearest first, each by its name (else its path) and the arguments it was
given, and `lineage`, the same without their arguments. Both are the whole
chain, to 16, and say where it ends: the machine's first process
(`/usr/lib/systemd/systemd` on most; a user's own, `/usr/lib/systemd/systemd
--user`, is above that user's apps and services), `(unknown)`, or `…`. The
tree is kept as the macos pack keeps it. A process's parent is the one that
forked it: when that exits the kernel hands the orphan to the first process
or to the user's systemd, and the sensor goes on naming the parent it had,
so a daemon a package script left behind still has the script, and the
shell or the agent above it, among its `parents`.

`_facts` adds `steering_env`, `scratch_program` (it, or the script it runs,
is in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, a cache, Downloads or a
project's node_modules, not a global install), `unpackaged`, `fileless` and
`rename_over`. A command line is kept whole, to 32,000 bytes: the sensor
sends its first 24,576 and its last 8,192 with how many were between, so
what is put at the end of a long one to be cut off is still read. Keys in a
vendor's format and passwords after a flag named for one are taken out as
in packs/macos (`src/secrets.rs`).

## Whose a program is

A Mac's program carries a signature that says who made it, and Linux's
carries nothing. What Linux has is the package manager's record of which
files it put where, and the file's own owner. The sensor gives a program a
`package` (`dpkg:git`, `snap:firefox`, `nix:ripgrep-14.1.0`) when the
package manager lists a file at its path, the file there is the one that
was started, and it is root's and nobody else's to write. A program with
none was put where it is by a person, a build, an installer script or a
download, and has the fact `unpackaged`.

That is a weaker thing than a signature, and the pack leans on it less:

- It is as good as root is. Anything with root can replace `/usr/bin/git`,
  and the record still says `dpkg:git`. The sensor does not hash a program
  against its package's checksums.
- Much of a developer's toolchain has none: a version manager's node, what
  cargo and pip install into a home, an agent that updates itself (Claude
  Code). `unpackaged` is not a finding, and the judge's brief says so.
- One package installs many programs, so who a program is stays its path
  (or its script's name), and the package is what vouches for the path.

`fileless` is a program started from memory, a file in no directory
(`memfd_create`, then an exec of it): its path is `memfd:<name>`, which its
author chose.

dpkg's lists are read, and a snap's and a Nix store's programs are named
by their place. On an RPM or pacman system every program is `unpackaged`
until the sensor reads those.

## Sessions

A session is everything started from one entry point, as ECS's entry
leader, which a process takes from its parent when it forks and keeps when
that parent exits. A new one starts at:

- **what systemd starts**: a child of the first process, or of a user's
  own systemd (the same program, started for that user), which is every
  service, and every app a desktop starts;
- **a login**: a child of `login`, `sshd` or `sshd-session`;
- **a scheduled job**: a child of `cron` or `atd`;
- **a container**: a child of `containerd-shim`;
- **a terminal tab**: a program that leads a session (`setsid`) on a
  terminal, started by one that had none. A terminal emulator, tmux's
  server and an editor's terminal start a shell this way for each tab or
  pane. A program started from a terminal on a terminal of its own
  (`script`, an agent's command run on a pty) is part of what was typed
  there, and stays in that session, as does what `sudo` runs.

`session.job` is the systemd unit a session is a run of, `<uid>/<unit>`
(`0/cron.service`, `1000/syncthing.service`): the program systemd's own
child became, in a service's cgroup. The judge's memory of a session and
the reviewer's mark are kept under it, so a timer that fires every two
minutes is one story and not seven hundred sessions a day
(packs/macos/README.md, "A launchd job's runs are one session to that
memory", which this is). A name of one start is no job's: `systemd-run`'s
(`run-r….service`), and an instance named for a UUID or a long number.

One kind of session gets no summary, and so is not judged: systemd
starting a service of the system's that then does nothing on record. Every
record of the window is a program starting, each one a package installed,
under `/usr`, started by the first process itself with nothing between,
with none of the facts above, no terminal, and not a program that runs code
it is handed (a shell, an interpreter, `env`). A unit's file names the
command line, and that file is root's; a write to one is a `persistence`
record, judged when it happens. A unit of a user's own systemd is not
this: its file is in the user's home. The records are in the lake like any
other.

## What was already running

The sensor attaches its programs, then reads /proc as root, and writes a
line for each process ahead of its first event: pid, parent, path, start,
command line, and the same `process` an event carries (its ids, terminal,
cgroup and package). The plugin takes a line only for a process it does not
know, or knows by another start, so one in both is the same process said
twice. A terminal tab's shell that was open before the capture is still an
entry point: the line says it leads a session on a terminal.

## The capture's own processes

`tangent-sensor --monitor <pid>` writes one line after those,
`{"monitor": {"pid": N}}`, which a `linux` source gives as its own pid. From
then on the plugin drops the records of that process and everything under
it, though the tree still knows them (packs/macos/README.md, "The capture's
own processes"). The sensor leaves its own process out in the kernel.

## Network

The kernel's part runs where a TCP connection begins (`tcp_connect`), in the
process that began it, so a `connect` record has the pid, the address and
the port with nothing to join. Its host is the name the address was asked
for by (`named_by` `dns`): the kernel's part also sends each DNS answer that
arrives over UDP, the local resolver's answers to a program among them, and
the sensor keeps which name each address answered. That is the name some
program on the machine asked for last, not proof of what the connecting
program meant, and a resolver that asks over TLS or HTTPS (a browser's own)
leaves nothing to read, so its connections are named by address. A TLS
hello's server name, which the macos source reads, is not read here. The
address tables (packs/enrich-ip) say whose network an address is in either
way. UDP is not reported, so a QUIC connection is not in the records.

## The judge, and the second reviewer

As packs/macos, with this pack's `judge.md` and `review.md`: the same
summary, parts, `so_far`, turns, verdicts, and the same reviewer with the
lake to query and `read_file`. Where a Mac's summary says `signer`, `team`
and `platform`, this one says `package`, and there is no `responsible`.
`profiles.yaml` marks what a program does as a matter of course `(usual)`,
matched by its package (and its path, where a package has several
programs), so a program with no package has no profile. A window is not
judged twice when every program in it is a packaged one that did exactly
what a window passed before did; an unpackaged program's window is always
judged.

`read_file` reads a script or a program the log shows was run and that no
package installed, and a file the pack keeps as an agent's settings,
instructions, MCP servers or extensions or as something that runs later
(a unit, a cron job, a hook, an rc file, a git config). Credentials and
transcripts are never read.

## Tests

`tests/input.json` is sixty-six synthetic lines as the sensor and the source
write them (`tests/fixture.py` writes it; no real values): the processes
that were running, a terminal tab's shell, an agent started from it with
`ANTHROPIC_BASE_URL` set, the person's prompts to it and one sent headless,
the agent saving its config and reading its key from the keyring, a
package install under it whose `node` reads credentials and a transcript,
plants a settings file and `CLAUDE.md`, and runs an unpackaged program from
`/tmp` that leaves a unit in the user's systemd, which, once the package
script and the agent above it have exited, reads an SSH key and calls
evil.example; a browser saving cookies; a pid that comes back; a unit of
the system's running a script; and around them the noise the plugin drops.
`tests/expected.json` is the thirty-seven records the plugin keeps. `make
test-linux` in `packs/` runs it; `cargo test` here runs the path groups'
unit tests, and in `sessions/`, `verdicts/` and `review/` each plugin's
own. In `sensor/`, `cargo test` runs the reader's.

## Not here

- **What a write changed.** The macos sensor holds a write to a file that
  runs on its own and says which lines were added and removed (`edit`).
  This one says the file was written. The plugin reads an `edit` line when
  one comes.
- **A TLS hello's server name**, and UDP: above.
- **RPM, pacman**: every program is `unpackaged` there.
- **Containers.** A process in a container is seen like any other, by the
  host's pid. A file it touches is named by this machine's path where the
  machine mounts the file's filesystem (a bind mount of your home, a
  volume), with the container's path as `seen_as`; a file in the image's
  own layers is named as the container names it. Its programs have a
  `package` only when the file is this machine's package's, and a home in
  it is not mapped to `~` unless it is under `/home` or `/root`.
- **A home that is not under `/home`.** `~` is `/home/<name>` and `/root`:
  a user whose home is elsewhere has their dotfiles matched only by the
  rules that name no home (`.env`, `CLAUDE.md`, `.git/hooks/`).
- **A file reached by another name.** A hard link to a key, made elsewhere
  and read there, is not on a kept path.
- **Writes through a mapping.** A file changed only through `mmap` is a
  `close` like any other only if its size or its time of last change
  differs when it is closed.
