//! The processes the sensor knows, by pid: who did what an event says.
//!
//! The kernel's part sends a process whole when it is made (fork) and when
//! it becomes another program (exec), and names it by its pid alone on what
//! it does after. This table is what the pid stands for when a line is
//! written: the program, its ids, its terminal, its cgroup and its package.
//! What was running before the sensor is read from /proc once, at the
//! start, and written out as the capture's first lines.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::cgroup::Cgroups;
use crate::clock::Clock;
use crate::pkg::Packages;

/// The most of a command line a snapshot's line carries: what names the
/// script an interpreter runs and what it was told, not a pasted file.
const COMMAND_BYTES: usize = 1000;

#[derive(Clone, Default)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    /// Who logged in, whatever the process has become since (`sudo`); none
    /// for what no login started.
    pub loginuid: Option<u32>,
    /// When it started, as a line says it; empty when not known.
    pub start: String,
    /// The program's path; empty when not known.
    pub exe: String,
    /// The program's file: who owns it and who may write it.
    pub exe_uid: Option<u32>,
    pub exe_mode: Option<u32>,
    /// The program is a file in no directory: one made in memory (memfd).
    pub detached: bool,
    /// It names files in a mount namespace that is not this machine's (a
    /// container's, or one it made): its paths are that namespace's.
    pub foreign: bool,
    pub tty: Option<String>,
    pub cgroup: Option<Rc<str>>,
    pub package: Option<Rc<str>>,
}

impl Proc {
    /// The process as a line's `process`: eslogger's names where Linux has
    /// the thing (a pid, a parent, a group, a session, a terminal, a start),
    /// and Linux's own beside them.
    pub fn json(&self) -> Value {
        let mut token = Map::new();
        token.insert("pid".into(), json!(self.pid));
        token.insert("euid".into(), json!(self.euid));
        token.insert("ruid".into(), json!(self.uid));
        token.insert("egid".into(), json!(self.egid));
        token.insert("rgid".into(), json!(self.gid));
        if let Some(auid) = self.loginuid {
            token.insert("auid".into(), json!(auid));
        }
        let mut exe = Map::new();
        exe.insert("path".into(), json!(self.exe));
        exe.insert("path_truncated".into(), json!(false));
        if let Some(uid) = self.exe_uid {
            exe.insert("uid".into(), json!(uid));
        }
        if let Some(mode) = self.exe_mode {
            exe.insert("mode".into(), json!(format!("{:o}", mode & 0o7777)));
        }
        if self.detached {
            exe.insert("detached".into(), json!(true));
        }
        if self.foreign {
            exe.insert("namespace".into(), json!(true));
        }
        let mut p = Map::new();
        p.insert("audit_token".into(), Value::Object(token));
        p.insert("ppid".into(), json!(self.ppid));
        p.insert("original_ppid".into(), json!(self.ppid));
        p.insert("group_id".into(), json!(self.pgid));
        p.insert("session_id".into(), json!(self.sid));
        p.insert("executable".into(), Value::Object(exe));
        p.insert(
            "tty".into(),
            self.tty
                .as_ref()
                .map_or(Value::Null, |t| json!({"path": t})),
        );
        if !self.start.is_empty() {
            p.insert("start_time".into(), json!(self.start));
        }
        if let Some(cgroup) = &self.cgroup {
            p.insert("cgroup".into(), json!(&**cgroup));
        }
        if let Some(package) = &self.package {
            p.insert("package".into(), json!(&**package));
        }
        Value::Object(p)
    }
}

/// A terminal as the kernel names it (`pts3`, `tty1`, `ttyS0`), by its path.
pub fn tty_path(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    Some(match name.strip_prefix("pts") {
        Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            format!("/dev/pts/{n}")
        }
        _ => format!("/dev/{name}"),
    })
}

/// A terminal by /proc's number for it (`tty_nr`), by its path.
fn tty_of(nr: i64) -> Option<String> {
    if nr <= 0 {
        return None;
    }
    let nr = nr as u64;
    let (major, minor) = ((nr >> 8) & 0xfff, (nr & 0xff) | ((nr >> 12) & 0xfff00));
    Some(match major {
        136..=143 => format!("/dev/pts/{}", (major - 136) * 256 + minor),
        4 if minor < 64 => format!("/dev/tty{minor}"),
        4 => format!("/dev/ttyS{}", minor - 64),
        _ => format!("/dev/char/{major}:{minor}"),
    })
}

/// /proc/<pid>/stat after the name, which is in brackets and may hold
/// anything: the state, then the numbers.
fn stat_fields(stat: &str) -> Option<Vec<&str>> {
    Some(
        stat[stat.rfind(')')? + 1..]
            .split_ascii_whitespace()
            .collect(),
    )
}

/// The first two numbers after `key` in /proc/<pid>/status: the real and
/// the effective id.
fn ids(status: &str, key: &str) -> Option<(u32, u32)> {
    let line = status.lines().find_map(|l| l.strip_prefix(key))?;
    let mut n = line.split_ascii_whitespace().map(|n| n.parse::<u32>().ok());
    Some((n.next()??, n.next()??))
}

/// A process as /proc has it now, and its command line, cut to
/// [`COMMAND_BYTES`]. None for one that has ended, and for the kernel's own
/// threads, which have no program.
pub fn read(
    pid: u32,
    clock: &Clock,
    cgroups: &mut Cgroups,
    packages: &mut Packages,
) -> Option<(Proc, String)> {
    let dir = format!("/proc/{pid}");
    let exe = std::fs::read_link(format!("{dir}/exe")).ok()?;
    let exe = exe.to_string_lossy();
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
    let stat = std::fs::read_to_string(format!("{dir}/stat")).ok()?;
    let fields = stat_fields(&stat)?;
    // after the name: state ppid pgrp session tty_nr ... starttime (the 20th)
    let number = |at: usize| fields.get(at).and_then(|f| f.parse::<i64>().ok());
    let status = std::fs::read_to_string(format!("{dir}/status")).unwrap_or_default();
    let (uid, euid) = ids(&status, "Uid:").unwrap_or((0, 0));
    let (gid, egid) = ids(&status, "Gid:").unwrap_or((0, 0));
    let loginuid = std::fs::read_to_string(format!("{dir}/loginuid"))
        .ok()
        .and_then(|l| l.trim().parse::<u32>().ok())
        .filter(|l| *l != u32::MAX);
    // `0::/user.slice/...` on a machine with one hierarchy
    let cgroup = std::fs::read_to_string(format!("{dir}/cgroup"))
        .ok()
        .and_then(|c| {
            c.lines()
                .find_map(|l| l.strip_prefix("0::"))
                .map(|path| Rc::<str>::from(path.trim()))
        });
    let file = std::fs::metadata(format!("{dir}/exe")).ok();
    // against the first process's, which is the machine's (main.rs)
    let foreign = mount_namespace(&dir).is_some_and(|its| {
        mount_namespace("/proc/1").is_some_and(|machines| machines != its)
    });
    let package = file.as_ref().and_then(|m| {
        // the kernel's number for a device, as the events give it
        let dev = (u64::from(libc::major(m.dev())) << 20) | u64::from(libc::minor(m.dev()));
        packages.of(&exe, dev, m.ino(), m.uid(), m.mode(), foreign)
    });
    let _ = cgroups;

    let mut command = std::fs::read(format!("{dir}/cmdline")).unwrap_or_default();
    while command.last() == Some(&0) {
        command.pop();
    }
    for byte in &mut command {
        if *byte == 0 {
            *byte = b' ';
        }
    }
    let mut command = String::from_utf8_lossy(&command).into_owned();
    let mut cut = command.len().min(COMMAND_BYTES);
    while !command.is_char_boundary(cut) {
        cut -= 1;
    }
    command.truncate(cut);

    Some((
        Proc {
            pid,
            ppid: number(1)? as u32,
            pgid: number(2).unwrap_or(0) as u32,
            sid: number(3).unwrap_or(0) as u32,
            uid,
            euid,
            gid,
            egid,
            loginuid,
            start: number(19)
                .map(|ticks| clock.started_ticks(ticks as u64))
                .unwrap_or_default(),
            detached: exe.starts_with("/memfd:"),
            foreign,
            exe,
            exe_uid: file.as_ref().map(MetadataExt::uid),
            exe_mode: file.as_ref().map(MetadataExt::mode),
            tty: number(4).and_then(tty_of),
            cgroup,
            package,
        },
        command,
    ))
}

/// The mount namespace of the process whose /proc directory is `dir`, by
/// its number: `mnt:[4026531841]`.
pub fn mount_namespace(dir: &str) -> Option<u32> {
    let link = std::fs::read_link(format!("{dir}/ns/mnt")).ok()?;
    link.to_str()?.strip_prefix("mnt:[")?.strip_suffix(']')?.parse().ok()
}

/// Every process running now, with its command line.
pub fn running(
    clock: &Clock,
    cgroups: &mut Cgroups,
    packages: &mut Packages,
) -> Vec<(Proc, String)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut found: Vec<(Proc, String)> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| read(pid, clock, cgroups, packages))
        .collect();
    found.sort_by_key(|(p, _)| p.pid);
    found
}

/// A snapshot's line for a process: what was running when the capture
/// began, as plugin linux reads it.
pub fn ps_line(now: &str, p: &Proc, command: &str) -> Value {
    let mut ps = Map::new();
    ps.insert("pid".into(), json!(p.pid));
    ps.insert("ppid".into(), json!(p.ppid));
    ps.insert("path".into(), json!(p.exe));
    if !p.start.is_empty() {
        // to the second, as a snapshot says a start
        ps.insert("start".into(), json!(format!("{}Z", &p.start[..19])));
    }
    if !command.is_empty() {
        ps.insert("command".into(), json!(command));
    }
    ps.insert("process".into(), p.json());
    json!({"time": now, "ps": ps})
}

/// How long a process that has ended is still known by its pid. The kernel
/// says a process has ended before it closes the files it left open, so a
/// write's `close` comes after: it is that process's, not whoever has the
/// pid next, and not nobody's.
const GONE_FOR: Duration = Duration::from_secs(10);

/// The table.
#[derive(Default)]
pub struct Procs {
    live: HashMap<u32, Proc>,
    /// Ended, with when: until [`GONE_FOR`] has passed or the pid is given
    /// to a new process.
    gone: HashMap<u32, (Proc, Instant)>,
}

impl Procs {
    /// The process `pid` is, or was a moment ago.
    pub fn get(&self, pid: u32) -> Option<&Proc> {
        self.live.get(&pid).or_else(|| {
            let (was, at) = self.gone.get(&pid)?;
            (at.elapsed() < GONE_FOR).then_some(was)
        })
    }

    pub fn put(&mut self, p: Proc) {
        self.gone.remove(&p.pid);
        self.live.insert(p.pid, p);
    }

    /// The process has ended: it is kept a while, for what it left open.
    pub fn end(&mut self, pid: u32) -> Option<Proc> {
        let was = self.live.remove(&pid)?;
        if self.gone.len() >= 8192 {
            self.gone.retain(|_, (_, at)| at.elapsed() < GONE_FOR);
        }
        self.gone.insert(pid, (was.clone(), Instant::now()));
        Some(was)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_is_named_by_its_path() {
        assert_eq!(tty_path("pts3").as_deref(), Some("/dev/pts/3"));
        assert_eq!(tty_path("tty1").as_deref(), Some("/dev/tty1"));
        assert_eq!(tty_path("ttyS0").as_deref(), Some("/dev/ttyS0"));
        assert_eq!(tty_path(""), None);
        // 136:3, and 136:300 whose minor is in the number's high bits
        assert_eq!(tty_of(0x8803).as_deref(), Some("/dev/pts/3"));
        assert_eq!(
            tty_of(0x100000 | 0x8800 | 0x2c).as_deref(),
            Some("/dev/pts/300")
        );
        assert_eq!(tty_of(0x0401).as_deref(), Some("/dev/tty1"));
        assert_eq!(tty_of(0), None);
    }

    /// A name may hold brackets and spaces: the numbers are after its last
    /// bracket.
    #[test]
    fn stats_numbers_follow_the_name() {
        let fields = stat_fields("4242 (my (odd) name) S 1 4242 4242 34819 4242 4194304").unwrap();
        assert_eq!(fields[..5], ["S", "1", "4242", "4242", "34819"]);
    }

    #[test]
    fn this_process_is_read_from_proc() {
        let clock = Clock::new();
        let (me, command) = read(
            std::process::id(),
            &clock,
            &mut Cgroups::default(),
            &mut Packages::new(),
        )
        .unwrap();
        assert!(me.exe.starts_with('/'), "{}", me.exe);
        assert!(me.ppid > 0);
        assert_eq!(me.start.len(), 30, "{}", me.start);
        assert!(!command.is_empty());
        let line = ps_line(&clock.now(), &me, &command);
        assert_eq!(line["ps"]["pid"], json!(std::process::id()));
        assert_eq!(line["ps"]["start"].as_str().unwrap().len(), 20);
    }
}
