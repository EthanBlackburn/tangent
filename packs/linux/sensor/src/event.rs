//! A record of the kernel's part (bpf/sensor.bpf.c) as the line plugin linux
//! reads.
//!
//! The lines are in the shape of eslogger's, Apple's Endpoint Security tool,
//! which the macos pack's sensor writes: the same events under the same
//! names (`exec`, `fork`, `exit`, `open`, `close`, `create`, `rename`,
//! `unlink`), each with the process that did it. What Linux has and a Mac
//! does not is beside them (a cgroup, a package), and what a Mac has and
//! Linux does not is absent (a code signature, a responsible process). A
//! connection is a `net` line, as the macos source writes one from tcpdump.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{json, Map, Value};

use crate::cgroup::Cgroups;
use crate::clock::Clock;
use crate::dns::Names;
use crate::env::Steering;
use crate::hash::Hashes;
use crate::mounts::Mounts;
use crate::pkg::Packages;
use crate::procs::{self, Proc, Procs};
use crate::rules::Rules;

// The kinds, as bpf/sensor.bpf.c numbers them.
pub const EXEC: u32 = 9;
pub const OPEN: u32 = 10;
pub const FORK: u32 = 11;
pub const CLOSE: u32 = 12;
pub const CREATE: u32 = 13;
pub const EXIT: u32 = 15;
pub const RENAME: u32 = 25;
pub const UNLINK: u32 = 32;
pub const CONNECT: u32 = 200;
pub const SYMLINK: u32 = 201;
pub const DNS: u32 = 202;
pub const LINK: u32 = 203;
pub const TRUNCATE: u32 = 204;
pub const KINDS: usize = 256;

const F_CUT: u32 = 1;
const F_DETACHED: u32 = 2;
const F_SCRIPT: u32 = 4;
const F_ARGS_UNREAD: u32 = 8;
const F_ENV_UNREAD: u32 = 16;
const F_CREATED: u32 = 32;
const F_EXISTING: u32 = 64;

const AF_INET: u16 = 2;

/// A kind by eslogger's name for it.
pub fn name(kind: u32) -> &'static str {
    match kind {
        EXEC => "exec",
        OPEN => "open",
        FORK => "fork",
        CLOSE => "close",
        CREATE => "create",
        EXIT => "exit",
        RENAME => "rename",
        UNLINK => "unlink",
        CONNECT => "connect",
        SYMLINK => "symlink",
        DNS => "dns",
        LINK => "link",
        TRUNCATE => "truncate",
        _ => "event",
    }
}

/// A record's bytes, read in the order its struct has them.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_ne_bytes(self.bytes(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_ne_bytes(self.bytes(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_ne_bytes(self.bytes(8)?.try_into().ok()?))
    }

    fn text(&mut self, n: usize) -> Option<String> {
        Some(String::from_utf8_lossy(self.bytes(n)?).into_owned())
    }
}

struct Hdr {
    ts: u64,
    kind: u32,
    pid: u32,
    euid: u32,
    /// The mount namespace the process names files in; 0 for one on its
    /// way out.
    mntns: u32,
}

fn hdr(r: &mut Reader) -> Option<Hdr> {
    let (ts, kind, pid, _tid, euid) = (r.u64()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    let (mntns, _pad) = (r.u32()?, r.u32()?);
    Some(Hdr {
        ts,
        kind,
        pid,
        euid,
        mntns,
    })
}

/// A `task_info`: the process as the kernel had it, less its program, which
/// only an exec says.
fn task(r: &mut Reader, clock: &Clock, cgroups: &mut Cgroups) -> Option<Proc> {
    let (pid, ppid, pgid, sid) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    let (uid, euid, gid, egid) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    let (loginuid, _sessionid) = (r.u32()?, r.u32()?);
    let (start, cgroup) = (r.u64()?, r.u64()?);
    let tty = r.bytes(32)?;
    let tty = &tty[..tty.iter().position(|b| *b == 0).unwrap_or(tty.len())];
    Some(Proc {
        pid,
        ppid,
        pgid,
        sid,
        uid,
        euid,
        gid,
        egid,
        loginuid: Some(loginuid).filter(|l| *l != u32::MAX),
        start: clock.started(start),
        tty: procs::tty_path(&String::from_utf8_lossy(tty)),
        cgroup: cgroups.path(cgroup),
        ..Proc::default()
    })
}

/// A command line or an environment as its strings: `data` is its first
/// `head` bytes and its last `tail` of `len`. Cut, the string the cut falls
/// in says how many bytes are missing from it.
fn strings(data: &[u8], head: usize, tail: usize, len: usize) -> (Vec<String>, usize) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (first, last) = data.split_at(head.min(data.len()));
    let mut out: Vec<String> = first.split(|b| *b == 0).map(text).collect();
    let cut = len.saturating_sub(head + tail);
    if tail == 0 || cut == 0 {
        // each string ends with a NUL, so the split's last is empty
        if out.last().is_some_and(String::is_empty) {
            out.pop();
        }
        return (out, 0);
    }
    let mut rest = last.split(|b| *b == 0).map(text);
    let across = format!(
        "{}[… {cut} bytes …]{}",
        out.pop().unwrap_or_default(),
        rest.next().unwrap_or_default()
    );
    out.push(across);
    out.extend(rest);
    if out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    (out, cut)
}

/// A path's directory and its last name.
fn split(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(0) => ("/", &path[1..]),
        Some(at) => (&path[..at], &path[at + 1..]),
        None => ("", path),
    }
}

fn file(path: &str, flags: u32) -> Value {
    json!({"path": path, "path_truncated": flags & F_CUT != 0})
}

/// A file a process in another mount namespace touched: by this machine's
/// path for it, with the path that process used (`seen_as`); or, where this
/// machine has no path for it, by that process's, marked as its namespace's.
fn file_from(path: &str, flags: u32, seen_as: Option<&str>, foreign: bool) -> Value {
    let mut f = file(path, flags);
    match seen_as {
        Some(theirs) => f["seen_as"] = json!(theirs),
        None if foreign => f["namespace"] = json!(true),
        None => {}
    }
    f
}

/// The type bits of a file's mode, and a directory's.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
/// Where the path within its filesystem is in a file record's data.
const SB_PATH_AT: usize = 2 * 4096;

/// What turns records into lines: the processes it knows, and what it knows
/// of a program and a script.
pub struct Events {
    pub clock: Clock,
    pub procs: Procs,
    pub cgroups: Cgroups,
    pub packages: Packages,
    pub hashes: Hashes,
    pub rules: Rules,
    /// Which name each address was asked for by, from the DNS answers seen.
    pub names: Names,
    /// Which of a program's environment leaves the sensor.
    steering: Steering,
    /// This machine's mount namespace, and where it mounts each filesystem:
    /// what a file from another namespace is named by.
    host_mntns: u32,
    mounts: Mounts,
    /// How many lines of each kind have been written, and what the kernel
    /// dropped before the next: a line's `seq_num`, as Endpoint Security
    /// numbers each kind's events, so that a gap is what was lost.
    seq: [u64; KINDS],
    global: u64,
}

impl Events {
    pub fn new(host_mntns: u32) -> Self {
        Events {
            clock: Clock::new(),
            procs: Procs::default(),
            cgroups: Cgroups::default(),
            packages: Packages::new(),
            hashes: Hashes::default(),
            rules: Rules::load(),
            names: Names::default(),
            steering: Steering::load(),
            host_mntns,
            mounts: Mounts::default(),
            seq: [0; KINDS],
            global: 0,
        }
    }

    /// The kernel dropped `n` records of `kind`: the next line of the kind
    /// is numbered past them.
    pub fn lost(&mut self, kind: u32, n: u64) {
        self.seq[kind as usize % KINDS] += n;
        self.global += n;
    }

    /// Whether an event is from a mount namespace that is not this
    /// machine's.
    fn foreign(&self, h: &Hdr) -> bool {
        h.mntns != 0 && self.host_mntns != 0 && h.mntns != self.host_mntns
    }

    /// The process `pid` stands for: the one the table has (or had until a
    /// moment ago: a process's files are closed after it is said to have
    /// ended), else the one /proc has now, else its pid and no more. Acting
    /// as `euid`, which a process may have changed since it started.
    fn process(&mut self, pid: u32, euid: u32) -> Proc {
        if let Some(known) = self.procs.get(pid) {
            let mut known = known.clone();
            known.euid = euid;
            return known;
        }
        match procs::read(pid, &self.clock, &mut self.cgroups, &mut self.packages) {
            Some((read, _)) => {
                self.procs.put(read.clone());
                read
            }
            None => Proc {
                pid,
                euid,
                uid: euid,
                ..Proc::default()
            },
        }
    }

    /// An event's line: eslogger's envelope around `body`.
    fn line(&mut self, h: &Hdr, kind: u32, process: &Proc, body: Value) -> Value {
        let seq = &mut self.seq[kind as usize % KINDS];
        *seq += 1;
        self.global += 1;
        json!({
            "time": self.clock.at(h.ts),
            "event_type": kind,
            "seq_num": *seq - 1,
            "global_seq_num": self.global - 1,
            "process": process.json(),
            "event": {name(kind): body},
        })
    }

    /// The lines of one record, in order; none for a record that is not
    /// whole, or of a file no rule could match.
    pub fn lines(&mut self, record: &[u8], out: &mut Vec<Value>) {
        let mut r = Reader {
            data: record,
            at: 0,
        };
        let Some(h) = hdr(&mut r) else { return };
        let done = match h.kind {
            EXEC => self.exec(&h, &mut r, out),
            FORK | EXIT => self.proc(&h, &mut r, out),
            OPEN | CLOSE | UNLINK | RENAME | SYMLINK | LINK | TRUNCATE => self.file(&h, &mut r, out),
            CONNECT => self.connect(&h, &mut r, out),
            DNS => self.dns(&mut r),
            _ => Some(()),
        };
        if done.is_none() {
            eprintln!(
                "tangent-sensor: a record of kind {} was {} bytes, too short to read",
                h.kind,
                record.len()
            );
        }
    }

    fn proc(&mut self, h: &Hdr, r: &mut Reader, out: &mut Vec<Value>) -> Option<()> {
        let mut t = task(r, &self.clock, &mut self.cgroups)?;
        let (parent, code) = (r.u32()?, r.u32()? as i32);
        if h.kind == EXIT {
            // as the table has it: under the parent it was forked from
            let was = self.procs.end(t.pid).unwrap_or(t);
            out.push(self.line(h, EXIT, &was, json!({"stat": code})));
            return Some(());
        }
        // a child is its parent's program until it execs
        let above = self.process(parent, h.euid);
        t.exe = above.exe.clone();
        t.exe_uid = above.exe_uid;
        t.exe_mode = above.exe_mode;
        t.detached = above.detached;
        t.foreign = above.foreign;
        t.package = above.package.clone();
        out.push(self.line(h, FORK, &above, json!({"child": t.json()})));
        self.procs.put(t);
        Some(())
    }

    fn exec(&mut self, h: &Hdr, r: &mut Reader, out: &mut Vec<Value>) -> Option<()> {
        let mut t = task(r, &self.clock, &mut self.cgroups)?;
        let (flags, exe_mode, exe_uid, _exe_gid) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (exe_ino, exe_dev, _exe_magic) = (r.u64()?, r.u64()?, r.u64()?);
        let (exe_len, cwd_len, file_len, exe_sb_len) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (args_len, args_head, args_tail, env_len) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (env_head, env_tail) = (r.u32()?, r.u32()?);
        let exe = r.text(exe_len as usize)?;
        let exe_within = r.text(exe_sb_len as usize)?;
        let cwd = r.text(cwd_len as usize)?;
        let given = r.text(file_len as usize)?;
        let (args, args_cut) = strings(
            r.bytes((args_head + args_tail) as usize)?,
            args_head as usize,
            args_tail as usize,
            args_len as usize,
        );
        let (env, env_cut) = strings(
            r.bytes((env_head + env_tail) as usize)?,
            env_head as usize,
            env_tail as usize,
            env_len as usize,
        );
        // of the environment, the names that steer a program and no more
        let (env, env_count) = self.steering.cut(env);

        // who it was until now: the line's `process`, as eslogger has it
        let before = self.process(t.pid, h.euid);
        // Its parent is the one it was forked from. When that has exited
        // the kernel names whoever took the orphan (the first process, or
        // a user's systemd), which did not start it.
        if before.start == t.start && before.ppid != 0 {
            t.ppid = before.ppid;
        }
        t.detached = flags & F_DETACHED != 0;
        t.foreign = self.foreign(h);
        // Whose it is: by the path it was started by here, and from another
        // namespace by where this machine has the file, if it has it.
        let ours = match t.foreign {
            false => Some(exe.clone()),
            true if exe_within.is_empty() => None,
            true => self.mounts.here(exe_dev, &exe_within),
        };
        t.package = match (t.detached, ours) {
            (false, Some(ours)) => self.packages.of(&ours, exe_dev, exe_ino, exe_uid, exe_mode, t.foreign),
            _ => None,
        };
        t.exe = exe;
        t.exe_uid = Some(exe_uid);
        t.exe_mode = Some(exe_mode);

        // a `#!` file, by the name the kernel was given
        let script = (flags & F_SCRIPT != 0)
            .then(|| crate::hash::script_path(&given, Some(&cwd)))
            .flatten();
        // read as the user who started it could have, and no further
        let hashes = self
            .hashes
            .of(t.pid, t.euid, &t.exe, &args, Some(&cwd), script.as_deref());

        let mut body = Map::new();
        body.insert("target".into(), t.json());
        body.insert("args".into(), json!(args));
        body.insert("env".into(), json!(env));
        body.insert("env_count".into(), json!(env_count));
        body.insert("cwd".into(), file(&cwd, 0));
        body.insert(
            "script".into(),
            script.as_deref().map_or(Value::Null, |s| file(s, 0)),
        );
        if !hashes.is_empty() {
            body.insert("hashes".into(), Value::Object(hashes));
        }
        // what the kernel's part could not send whole
        if args_cut > 0 {
            body.insert("args_cut".into(), json!(args_cut));
        }
        if env_cut > 0 {
            body.insert("env_cut".into(), json!(env_cut));
        }
        if flags & F_ARGS_UNREAD != 0 {
            body.insert("args_unread".into(), json!(true));
        }
        if flags & F_ENV_UNREAD != 0 {
            body.insert("env_unread".into(), json!(true));
        }
        out.push(self.line(h, EXEC, &before, Value::Object(body)));
        self.procs.put(t);
        Some(())
    }

    fn file(&mut self, h: &Hdr, r: &mut Reader, out: &mut Vec<Value>) -> Option<()> {
        let (fflag, mode, path_len, path2_len) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (_ino, _magic, flags, sb_len) = (r.u64()?, r.u64()?, r.u32()?, r.u32()?);
        let dev = r.u64()?;
        let data = r.at;
        let theirs = r.text(path_len as usize)?;
        let second = r.text(path2_len as usize)?;
        // a file in no directory (a memfd) is at no path a rule could name
        if flags & F_DETACHED != 0 {
            return Some(());
        }
        // From another mount namespace the path is that namespace's, where
        // a key may be mounted under any name: the file is named as this
        // machine mounts its filesystem, where it does.
        let foreign = self.foreign(h);
        let within = match sb_len {
            0 => None,
            n => Some(String::from_utf8_lossy(r.data.get(data + SB_PATH_AT..data + SB_PATH_AT + n as usize)?).into_owned()),
        };
        let ours = within.and_then(|within| self.mounts.here(dev, &within)).filter(|ours| *ours != theirs);
        let (path, seen_as) = match ours {
            Some(ours) => (ours, Some(theirs)),
            None => (theirs, None),
        };
        let named = |p: &str| file_from(p, flags, seen_as.as_deref(), foreign);

        // which of it could matter: the file itself, by either name; a
        // rename's or a link's other end; and a directory moved, when files
        // the rules name are under it or would be
        let directory = mode & S_IFMT == S_IFDIR;
        let either = |rules: &Rules, p: &str| rules.matches(p) || (directory && rules.covers(p));
        let matters = match h.kind {
            RENAME => either(&self.rules, &path) || either(&self.rules, &second),
            LINK => self.rules.matches(&path) || self.rules.matches(&second),
            _ => self.rules.matches(&path) || seen_as.as_deref().is_some_and(|p| self.rules.matches(p)),
        };
        if !matters {
            return Some(());
        }
        // a read of what every shell reads, which the plugin would drop
        const FWRITE: u32 = 2;
        if h.kind == OPEN
            && fflag & FWRITE == 0
            && flags & F_CREATED == 0
            && !self.rules.read_matters(&path)
        {
            return Some(());
        }
        let process = self.process(h.pid, h.euid);
        let (dir, last) = split(&path);
        match h.kind {
            OPEN => {
                if flags & F_CREATED != 0 {
                    let made = json!({"destination_type": 0, "destination": {"existing_file": named(&path)}});
                    out.push(self.line(h, CREATE, &process, made));
                }
                out.push(self.line(
                    h,
                    OPEN,
                    &process,
                    json!({"fflag": fflag, "file": named(&path)}),
                ));
            }
            CLOSE => {
                out.push(self.line(
                    h,
                    CLOSE,
                    &process,
                    json!({"modified": true, "target": named(&path)}),
                ));
            }
            // cut short by its path, which opened nothing: a write all the same
            TRUNCATE => {
                out.push(self.line(
                    h,
                    CLOSE,
                    &process,
                    json!({"modified": true, "truncated": true, "target": named(&path)}),
                ));
            }
            UNLINK => {
                let body = json!({"target": named(&path), "parent_dir": file(dir, 0)});
                out.push(self.line(h, UNLINK, &process, body));
            }
            RENAME => {
                let (to_dir, to_name) = split(&second);
                let destination = match flags & F_EXISTING != 0 {
                    true => json!({"existing_file": file(&second, 0)}),
                    false => json!({"new_path": {"dir": file(to_dir, 0), "filename": to_name}}),
                };
                let mut body = json!({
                    "source": named(&path),
                    "destination_type": u32::from(flags & F_EXISTING == 0),
                    "destination": destination,
                });
                if directory {
                    body["directory"] = json!(true);
                }
                out.push(self.line(h, RENAME, &process, body));
            }
            SYMLINK => {
                // a link made is a file made, which points somewhere
                let body = json!({
                    "destination_type": 1,
                    "destination": {"new_path": {"dir": file(dir, 0), "filename": last}},
                    "link_to": second,
                });
                out.push(self.line(h, CREATE, &process, body));
            }
            LINK => {
                // another name for a file that is there: made at the new
                // name, and the file it is (`link_of`) readable by it
                let body = json!({
                    "destination_type": 1,
                    "destination": {"new_path": {"dir": file(dir, 0), "filename": last}},
                    "link_of": second,
                });
                out.push(self.line(h, CREATE, &process, body));
            }
            _ => {}
        }
        Some(())
    }

    /// A DNS answer: no line of its own, and the name of the connections
    /// to its addresses from here on.
    fn dns(&mut self, r: &mut Reader) -> Option<()> {
        let (len, _pad) = (r.u32()?, r.u32()?);
        self.names.answer(r.bytes(len as usize)?);
        Some(())
    }

    fn connect(&mut self, h: &Hdr, r: &mut Reader, out: &mut Vec<Value>) -> Option<()> {
        let (family, dport, _sport, _proto) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        let daddr = r.bytes(16)?;
        let dst: IpAddr = match family {
            AF_INET => Ipv4Addr::new(daddr[0], daddr[1], daddr[2], daddr[3]).into(),
            _ => {
                let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(daddr).ok()?);
                // an IPv4 address a dual-stack socket connected to
                v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
            }
        };
        let process = self.process(h.pid, h.euid);
        let (_, proc_name) = split(&process.exe);
        let mut net = json!({"proc": proc_name, "pid": h.pid, "proto": "tcp", "dst": dst.to_string(), "port": dport});
        // the name some program asked this address by, when one did
        if let Some(host) = self.names.of(&dst) {
            net["host"] = json!(host);
            net["named_by"] = json!("dns");
        }
        out.push(json!({"time": self.clock.at(h.ts), "net": net}));
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_line_is_its_strings() {
        let (args, cut) = strings(b"git\0status\0", 11, 0, 11);
        assert_eq!(
            (args, cut),
            (vec!["git".to_string(), "status".to_string()], 0)
        );
        // an empty argument is one
        let (args, _) = strings(b"sh\0-c\0\0", 7, 0, 7);
        assert_eq!(args, ["sh", "-c", ""]);
        assert_eq!(strings(b"", 0, 0, 0), (Vec::new(), 0));
    }

    /// A long one is its start and its end, and the string the cut falls in
    /// says what is missing from it.
    #[test]
    fn a_long_command_line_says_what_is_cut() {
        let (args, cut) = strings(b"sh\0-c\0echo azzz\0last\0", 12, 9, 100);
        assert_eq!(cut, 79);
        assert_eq!(args, ["sh", "-c", "echo a[… 79 bytes …]zzz", "last"]);
    }

    /// A file from another namespace is named as this machine has it, with
    /// the name it was reached by; where this machine has none, it says so.
    #[test]
    fn a_file_from_another_namespace_says_how_it_was_named() {
        assert_eq!(
            file_from("/home/a/.ssh/id_ed25519", 0, Some("/tmp/x/id_ed25519"), true),
            json!({"path": "/home/a/.ssh/id_ed25519", "path_truncated": false, "seen_as": "/tmp/x/id_ed25519"})
        );
        assert_eq!(
            file_from("/x/id_ed25519", 0, None, true),
            json!({"path": "/x/id_ed25519", "path_truncated": false, "namespace": true})
        );
        assert_eq!(file_from("/etc/hosts", 0, None, false), file("/etc/hosts", 0));
    }

    #[test]
    fn a_path_is_its_directory_and_its_name() {
        assert_eq!(split("/home/a/.zshrc"), ("/home/a", ".zshrc"));
        assert_eq!(split("/vmlinuz"), ("/", "vmlinuz"));
    }
}
