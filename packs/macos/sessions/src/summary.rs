//! A session's summary from its records, as the judge reads it: the part
//! of `macos_sessions` that asks its host nothing. The plugin adds what it
//! keeps between a session's windows (what was asked, the judge's account
//! so far, a review's verdict) and what `profiles.yaml` says of a program.
//! `tangent session` includes this file to show a session still being
//! gathered as the judge will be shown it.

use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Files named one by one, per change, before directories.
pub const FILES: usize = 12;
/// Directories shown when files are collapsed.
pub const DIRS: usize = 8;

/// A prompt shown to this many bytes.
pub const PROMPT_BYTES: usize = 600;
/// What the agent had said that a prompt replies to, shown to this many
/// bytes (the source sends its start and its end): "yes, the second one"
/// answers something.
pub const AFTER_BYTES: usize = 1300;

/// Where macOS keeps its own programs: the sealed system volume, which
/// nothing a person or their programs run can write to.
pub const SYSTEM: [&str; 2] = ["/System/", "/usr/libexec/"];
/// What launchd starts each of its jobs through: its arguments name the job,
/// and it becomes the job's program.
pub const XPCPROXY: &str = "/usr/libexec/xpcproxy";
/// Spotlight's indexing worker, and the one command line launchd starts it
/// with: the arguments are Apple's own and say only which kind of worker it
/// is. On a Mac in use it is started every few seconds. What an importer
/// loaded into it then reads is a record of its own, and a window with one
/// is summed up whole.
pub const SPOTLIGHT_WORKER: &str = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared";
pub const SPOTLIGHT_WORKER_ARGS: [&str; 6] = [
    "-s",
    "mdworker",
    "-c",
    "MDSImporterWorker",
    "-m",
    "com.apple.mdworker.shared",
];
/// Programs that run the code they are handed, by the name before any
/// version (`perl5.34`): one of these with no arguments reads its script
/// from where launchd points its input.
pub const RUNS_CODE: &[&str] = &[
    "jsc",
    "osascript",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "perl",
    "ruby",
    "python",
    "Python",
    "tclsh",
    "wish",
    "php",
    "awk",
    "swift",
    "expect",
];

/// The JavaScript runtimes: programs that run the code they are handed, as
/// [`RUNS_CODE`] are.
pub const RUNTIMES: [&str; 3] = ["node", "bun", "deno"];

/// Whether the program at `path` runs the code it is handed, so that its
/// own identity says nothing of what it does: [`RUNS_CODE`] and
/// [`RUNTIMES`], by the name before any version.
pub fn runs_code(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    let name = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    RUNS_CODE.contains(&name) || RUNTIMES.contains(&name)
}

/// A program's command lines past this many bytes are shown with the ones
/// that are alike as one ([`alike`]): a quarter of what one request to the
/// judge holds, in one program's command lines. Under it every line is
/// shown as it was, so a session of some dozens of commands is read whole.
pub const ALIKE_BYTES: usize = 8_000;
/// Only a line this long is shown as one with the lines like it. What a
/// person types, an agent writes or a script runs a hundred times over
/// (`cat` on each key it found, `dscl` on each account) is shorter, and
/// there the paths are what happened; a build tool's line to its compiler
/// is longer, and its paths are the build's own files.
pub const ALIKE_LINE: usize = 400;
/// The line that stands for the ones like it is shown by this much of its
/// start and of its end.
pub const ALIKE_START: usize = 600;
pub const ALIKE_END: usize = 300;

/// Whether a session's records in one window are macOS starting a service
/// of its own and nothing more. Every one of them is a program starting:
/// an Apple platform binary, by its code signature; from the sealed system
/// volume; started by launchd itself, with nothing between; with no
/// arguments, so nobody told it what to do (launchd's own xpcproxy aside,
/// whose arguments name the job, and Spotlight's worker with the one command
/// line it is always started with); with no fact of the pack's on it; and not
/// one that runs code it is handed. Anything else the session did (a file
/// the pack keeps, a connection, a child) is a record that is not such a
/// start, and the session is summed up whole.
///
/// Each of these is a fact of the kernel's or of the sealed volume's, and
/// none is a name a program chooses. What is left out of the judge's
/// reading is a service of Apple's, started, that did nothing on record.
pub fn idle_service(records: &[Value]) -> bool {
    records.iter().all(|r| {
        let path = s(r, "/process/path").unwrap_or("");
        let base = path.rsplit('/').next().unwrap_or(path);
        let name = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        let bare = match r.pointer("/exec/args") {
            Some(Value::Array(args)) => {
                args.len() <= 1
                    || (path == SPOTLIGHT_WORKER
                        && args[1..]
                            .iter()
                            .map(Value::as_str)
                            .eq(SPOTLIGHT_WORKER_ARGS.iter().map(|a| Some(*a))))
            }
            _ => false,
        };
        let facts = match r.get("_facts") {
            Some(Value::Object(facts)) => facts
                .values()
                .any(|v| !(v.is_null() || v == &json!(false) || v == &json!([]))),
            Some(_) => true,
            None => false,
        };
        r["event"] == "exec"
            && r.pointer("/process/platform") == Some(&json!(true))
            && SYSTEM.iter().any(|dir| path.starts_with(dir))
            && r.get("parents") == Some(&json!(["/sbin/launchd"]))
            && (bare || path == XPCPROXY)
            && !RUNS_CODE.contains(&name)
            && !facts
            && r.pointer("/exec/env").is_none()
            && r.get("detail").is_none()
            && r.pointer("/process/tty").is_none()
    })
}

/// `_facts` keys that are not a file's group.
pub const NOT_GROUPS: &[&str] = &["rename_over", "scratch_program", "unsigned", "steering_env"];

pub fn s<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr).and_then(Value::as_str)
}

/// `/Users/<name>/...` as `~/...`.
pub fn tilde(p: &str) -> String {
    match p.strip_prefix("/Users/").and_then(|r| r.split_once('/')) {
        // as the `macos` plugin's `paths::home`: /Users/Shared is nobody's home
        Some((name, tail)) if !name.is_empty() && name != "Shared" => format!("~/{tail}"),
        _ => p.to_string(),
    }
}

pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// A long string by its first `start` bytes and its last `end`, with how
/// many between them were left out, as the `macos` plugin writes a command
/// line of tens of thousands of bytes.
pub fn ends(s: &str, start: usize, end: usize) -> String {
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

/// Whether an argument is a path: one that begins at the root, at a home or
/// at `.`, whatever is in it; or one with a `/` in it that holds nothing a
/// file's name seldom does (`src/main.c`, but not `s|^\./||`).
pub fn is_path(a: &str) -> bool {
    let rooted = ["/", "~/", "./", "../"].iter().any(|at| a.starts_with(at));
    let plain = |c: char| c.is_alphanumeric() || "_.-+@%,:=~/".contains(c);
    rooted || (a.contains('/') && a.chars().all(plain))
}

/// What two command lines of one program share when they are alike: the
/// names of their options, and every word that is not an option's value or
/// a path. A build starts its compiler some hundreds of times with the same
/// options, each time on another file; those lines have one of these, and
/// the summary shows the first of them with how many there were.
///
/// - An option is an argument that begins with `-`. Its name is what comes
///   before `=`, or before a path written against it (`-I/opt/include` is
///   `-I`).
/// - An option's value is the argument after one written without `=`, and
///   is not part of this: `--crate-name anyhow` and `--crate-name serde` are
///   alike. So is an argument after an option that takes none, which
///   nothing here can tell from a value.
/// - A path ([`is_path`]) is not part of it either. `NAME=/a/path` keeps
///   its name.
/// - Any other argument is kept as it is: `push` and `pull`, a host's name,
///   a number, `sed`'s script. So is one with `://` in it, wherever it
///   stands: two lines that name two addresses are not alike.
///
/// The options and words are a set: one more `--extern` does not make
/// another kind of line.
///
/// None for a line that hands something to a shell, an interpreter or a
/// runtime ([`runs_code`], named bare or under a `bin`): `ssh host sh -c
/// '…'`, `env python3 x.py`, `sudo bash`. What follows is code, and such a
/// line is like no other.
pub fn alike(args: &[String]) -> Option<String> {
    let mut said: BTreeSet<String> = BTreeSet::new();
    let mut value_next = false;
    for a in args {
        let option = a.len() > 1 && a.starts_with('-') && a != "--";
        if !option {
            let named = match a.rsplit_once('/') {
                Some((dir, name)) => (dir == "bin" || dir.ends_with("/bin")) && runs_code(name),
                None => runs_code(a),
            };
            if named {
                return None;
            }
        }
        if a.contains("://") {
            said.insert(a.clone());
            value_next = false;
        } else if a == "--" {
            value_next = false;
        } else if option {
            let name = a.split('=').next().unwrap_or(a);
            let name = name.split('/').next().unwrap_or(name);
            said.insert(name.to_string());
            value_next = !a.contains('=');
        } else if value_next {
            value_next = false;
        } else if !is_path(a) {
            said.insert(match a.split_once('=').filter(|(_, v)| is_path(v)) {
                Some((name, _)) => format!("{name}="),
                None => a.clone(),
            });
        }
    }
    Some(said.into_iter().collect::<Vec<_>>().join("\u{1f}"))
}

/// A command line a program was started with.
struct Ran {
    line: String,
    /// how often
    n: usize,
    /// what it shares with the lines like it ([`alike`])
    alike: String,
}

#[derive(Default)]
pub struct Program {
    events: usize,
    about: Map<String, Value>,
    /// commands in the order first run
    ran: Vec<Ran>,
    /// what it was started to do before these records, as the tree kept
    /// it: for a program with nothing in `ran`
    earlier: Option<String>,
    /// (group, path) -> its changes in order
    files: BTreeMap<(String, String), Vec<&'static str>>,
    /// path -> the lines its writes added and removed, and how many more
    /// there were than are kept
    edits: BTreeMap<String, Edit>,
    env: Map<String, Value>,
    /// the variables holding a secret it was started with or without,
    /// against the program that started it: `+NAME`, `-NAME`
    secret_env: BTreeSet<String>,
    facts: BTreeSet<String>,
    /// events that are neither a run nor a file, each as [`gist`] says
    other: Vec<Value>,
    /// where it connected (`host:port`, else the address), with how often
    connected: Vec<(String, usize)>,
}

#[derive(Default)]
struct Edit {
    added: Vec<String>,
    removed: Vec<String>,
    cut: u64,
}

/// The lines of one file's edits a summary holds, each way.
const EDIT_LINES: usize = 20;

/// Whether the write is git's own, in a command the person typed: a shell
/// with no script and no `-c`, itself not under another, is the first program
/// above it that is not git.
/// What a clone, a pull or a checkout writes is the repository's files, as
/// asked: the summary names them under `files`, and their lines stay in the
/// lake. git run by a script, an installer or an agent is not this.
fn typed_git(r: &Value) -> bool {
    let name = |path: &str| path.rsplit('/').next().unwrap_or("").to_string();
    if s(r, "/process/path").map(name).as_deref() != Some("git")
        || r.pointer("/process/tty").is_none()
    {
        return false;
    }
    let Some(Value::Array(parents)) = r.get("parents") else {
        return false;
    };
    let shell = |p: &str| {
        let mut words = p.split(' ');
        ["zsh", "bash", "sh", "fish"].contains(&name(words.next().unwrap_or("")).as_str())
            && words.all(|w| w.starts_with('-') && !w.contains('c'))
    };
    // the shell of the terminal itself: `curl | bash` is a shell with no
    // script too, under the shell it was typed in
    let mut above = parents
        .iter()
        .filter_map(Value::as_str)
        .skip_while(|p| name(p.split(' ').next().unwrap_or("")) == "git");
    above.next().is_some_and(shell) && !above.next().is_some_and(shell)
}

impl Program {
    /// Whether it did more than run: these come first, ahead of a build's
    /// thirty compilers.
    fn telling(&self) -> bool {
        !self.files.is_empty()
            || !self.edits.is_empty()
            || !self.facts.is_empty()
            || !self.env.is_empty()
            || !self.secret_env.is_empty()
            || !self.other.is_empty()
            || !self.connected.is_empty()
    }
}

/// Keys of an event's detail that say nothing to a reader: the kernel's
/// tokens and hashes, process versions and start times.
pub fn noise(key: &str) -> bool {
    key.contains("token")
        || key.contains("cdhash")
        || key.contains("pidversion")
        || key.ends_with("time")
        || key.ends_with("flags")
}

/// An event's detail as a reader needs it (a TCC grant's service, identity
/// and instigator, a login item's URL): its text at any depth, by its dotted
/// path, and its top-level numbers and flags.
pub fn gist(event: &str, detail: &Value) -> Value {
    fn walk(v: &Value, at: &str, depth: usize, out: &mut Map<String, Value>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if noise(k) {
                        continue;
                    }
                    let path = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    walk(x, &path, depth + 1, out);
                }
            }
            Value::String(t) if !t.is_empty() => {
                out.insert(at.to_string(), json!(tilde(t)));
            }
            Value::Number(_) | Value::Bool(_) if depth == 1 => {
                out.insert(at.to_string(), v.clone());
            }
            _ => {}
        }
    }
    let mut m = Map::new();
    m.insert("event".into(), json!(event));
    walk(detail, "", 0, &mut m);
    Value::Object(m)
}

/// What a file went through, from its changes in order.
pub fn change(seq: &[&str]) -> &'static str {
    let has = |c: &str| seq.contains(&c);
    if has("created") && has("deleted") {
        let d = seq.iter().position(|c| *c == "deleted").unwrap_or(0);
        let c = seq.iter().position(|c| *c == "created").unwrap_or(0);
        return if d < c {
            "replaced"
        } else {
            "created and deleted"
        };
    }
    for c in ["created", "deleted", "renamed into place", "written"] {
        if has(c) {
            return c;
        }
    }
    "read"
}

/// The paths, or when there are many, the directories they share with a
/// count and a few names: the deepest level with at most [`DIRS`] of them.
pub fn collapse(paths: &BTreeSet<String>) -> Vec<String> {
    if paths.len() <= FILES {
        return paths.iter().cloned().collect();
    }
    let mut depth = paths
        .iter()
        .map(|p| p.matches('/').count())
        .max()
        .unwrap_or(1);
    let mut by: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    while depth > 1 {
        by.clear();
        for p in paths {
            let d: Vec<&str> = p.split('/').take(depth).collect();
            by.entry(format!("{}/", d.join("/"))).or_default().push(p);
        }
        if by.len() <= DIRS {
            break;
        }
        depth -= 1;
    }
    let mut dirs: Vec<(String, Vec<&String>)> = by.into_iter().collect();
    dirs.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    dirs.into_iter()
        .map(|(d, ps)| {
            if ps.len() == 1 {
                return ps[0].clone();
            }
            let names: Vec<&str> = ps
                .iter()
                .take(4)
                .map(|p| &p[d.len().min(p.len())..])
                .collect();
            let more = if ps.len() > 4 { ", …" } else { "" };
            format!("{d} ({} files: {}{more})", ps.len(), names.join(", "))
        })
        .collect()
}

pub fn note(p: &mut Program, r: &Value) {
    p.events += 1;
    let event = s(r, "/event").unwrap_or("");
    let who = program_of(r);
    if event == "exec" {
        let each: Option<Vec<String>> = match r.pointer("/exec/args") {
            Some(Value::Array(a)) => Some(
                a.iter()
                    .skip(1)
                    .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                    .collect(),
            ),
            _ => None,
        };
        let args = match (&each, r.pointer("/exec/args")) {
            (Some(each), _) => each.join(" "),
            (None, Some(other)) => format!("<arguments: {other}>"),
            (None, None) => String::new(),
        };
        let args = agent_command(&args).unwrap_or(args);
        let line = format!("{who} {args}").trim_end().to_string();
        match p.ran.iter_mut().find(|ran| ran.line == line) {
            Some(ran) => ran.n += 1,
            None => {
                // a line that is like no other is its own kind
                let alike = each
                    .as_deref()
                    .and_then(alike)
                    .unwrap_or_else(|| line.clone());
                p.ran.push(Ran { line, n: 1, alike });
            }
        }
        if let Some(Value::Object(env)) = r.pointer("/exec/env") {
            p.env.extend(env.clone());
        }
    }
    if p.earlier.is_none() && event != "exec" {
        p.earlier = s(r, "/process/command").map(|c| format!("{who} {c}"));
    }
    if event == "connect" {
        let to = s(r, "/connect/host")
            .map(str::to_string)
            .or_else(|| s(r, "/connect/dst").map(str::to_string))
            .unwrap_or_else(|| "?".into());
        let port = r
            .pointer("/connect/port")
            .map_or(String::new(), |p| format!(":{p}"));
        let quic = if s(r, "/connect/proto") == Some("quic") {
            " (quic)"
        } else {
            ""
        };
        let line = format!("{to}{port}{quic}{}", owner(r));
        match p.connected.iter_mut().find(|(c, _)| *c == line) {
            Some((_, n)) => *n += 1,
            None => p.connected.push((line, 1)),
        }
    }
    if let Some(detail) = r.get("detail") {
        let g = gist(event, detail);
        if !p.other.contains(&g) {
            p.other.push(g);
        }
    }
    for f in ["scratch_program", "unsigned"] {
        if r.pointer(&format!("/_facts/{f}")).and_then(Value::as_bool) == Some(true) {
            p.facts.insert(f.to_string());
        }
    }
    let Some(path) = r
        .pointer("/file")
        .and_then(|f| f.as_str().or_else(|| s(f, "/path")))
    else {
        return;
    };
    if event == "edit" {
        // a sample hook does not run until it is renamed, and the rename
        // is an edit of its own
        if typed_git(r) || (path.contains("/.git/hooks/") && path.ends_with(".sample")) {
            return;
        }
        let e = p.edits.entry(tilde(path)).or_default();
        e.cut += r.pointer("/diff/cut").and_then(Value::as_u64).unwrap_or(0);
        for (key, kept) in [("added", &mut e.added), ("removed", &mut e.removed)] {
            let lines = r.pointer(&format!("/diff/{key}")).and_then(Value::as_array);
            for line in lines.into_iter().flatten().filter_map(Value::as_str) {
                if kept.len() < EDIT_LINES {
                    kept.push(line.to_string());
                } else {
                    e.cut += 1;
                }
            }
        }
        return;
    }
    let ch = match event {
        "create" => "created",
        "unlink" => "deleted",
        "rename" => "renamed into place",
        "open" if s(r, "/access") == Some("write") => "written",
        "open" => "read",
        "close" if r.pointer("/modified").and_then(Value::as_bool) == Some(true) => "written",
        _ => return,
    };
    let mut groups: Vec<String> = match r.pointer("/_facts") {
        Some(Value::Object(f)) => f
            .iter()
            .filter(|(k, v)| v.as_bool() == Some(true) && !NOT_GROUPS.contains(&k.as_str()))
            .map(|(k, _)| k.clone())
            .collect(),
        _ => Vec::new(),
    };
    if groups.is_empty() {
        groups.push("other".into());
    }
    // a rename is read by both its ends: `mv ~/.aws/credentials /tmp/c`
    let shown = match s(r, "/from") {
        Some(from) if event == "rename" => format!("{} (from {})", tilde(path), tilde(from)),
        _ => tilde(path),
    };
    for g in groups {
        p.files.entry((g, shown.clone())).or_default().push(ch);
    }
}

/// Whose network a connection's address is in, as the enrichment tables
/// answered the plugin (`_facts.ips`): ` [Example Hosting B.V.; datacenter]`,
/// the network's owner and what the address lists call it (a hosting
/// provider, a Tor exit, a VPN, a private address). Empty when the tables
/// know nothing of it. A host name says what was asked for; this says who
/// answers.
pub fn owner(r: &Value) -> String {
    let Some(ip) = r.pointer("/_facts/ips/connect.dst") else {
        return String::new();
    };
    let mut parts: Vec<&str> = Vec::new();
    parts.extend(s(ip, "/org"));
    parts.extend(s(ip, "/hosting"));
    for (key, label) in [
        ("tor", "Tor exit"),
        ("vpn", "VPN"),
        ("private", "private address"),
    ] {
        if ip[key] == true {
            parts.push(label);
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", parts.join("; "))
    }
}

/// The command in Claude Code's shell line: its Bash tool runs each one as
/// `zsh -c 'source <snapshot> … && eval '<command>' < /dev/null && pwd -P >| …'`,
/// some 150 bytes before the command and 70 after, so a cut from either end
/// leaves the wrapper. `-c <command>`, else None for any other line.
pub fn agent_command(args: &str) -> Option<String> {
    if !args.contains("/shell-snapshots/") {
        return None;
    }
    let (_, rest) = args.split_once(" && eval '")?;
    let cmd = rest.rsplit_once("' < /dev/null").map_or(rest, |(c, _)| c);
    Some(format!("-c {}", cmd.replace("'\\''", "'")))
}

/// A program as the summary names it: the script an interpreter runs, else
/// its path.
pub fn program_of(r: &Value) -> String {
    s(r, "/process/name")
        .map(str::to_string)
        .unwrap_or_else(|| tilde(s(r, "/process/path").unwrap_or("?")))
}

pub fn about(r: &Value) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(p) = s(r, "/process/path") {
        m.insert("path".into(), json!(tilde(p)));
    }
    for k in ["signer", "team", "platform", "tty"] {
        if let Some(v) = r.pointer(&format!("/process/{k}")).filter(|v| !v.is_null()) {
            m.insert(k.into(), v.clone());
        }
    }
    // the whole chain, as the plugin ends it: at launchd, at a program the
    // log never saw, or cut
    if let Some(Value::Array(ps)) = r.pointer("/parents") {
        if !ps.is_empty() {
            m.insert("parents".into(), Value::Array(ps.clone()));
        }
    }
    if let Some(who) = s(r, "/responsible") {
        m.insert("responsible".into(), json!(tilde(who)));
    }
    m
}

/// Ancestors that set a program apart: `curl` under the person's shell and
/// `curl` under a postinstall are two programs, as are `git` the person ran
/// and `git` an agent ran through its shell.
pub const LINEAGE: usize = 2;

/// A program as the summary counts it: who it is, under whom.
pub fn key_of(r: &Value) -> (String, Vec<String>) {
    let above = match r.pointer("/lineage") {
        Some(Value::Array(a)) => a
            .iter()
            .take(LINEAGE)
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    (program_of(r), above)
}

/// A program's command lines as the summary shows them, the most run first:
/// each with how often, when more than once.
///
/// `fold` is for a program that did nothing on record but start, and is not
/// one that runs the code it is handed. Past [`ALIKE_BYTES`] of command
/// lines, its lines of [`ALIKE_LINE`] bytes and more that are alike
/// ([`alike`]) are one line: the first of them, by its start and its end,
/// with how many more there were and how often they ran in all. A shorter
/// line, and a line like no other, is shown as it was. What
/// this leaves out is the other files a compiler was given and the other
/// values of its options, and the lake has each of those lines. It is not
/// done for a program with a file, a connection, a steering variable or
/// any other event on it in the window, whose every command line may be
/// the one that explains it; nor for a shell, an interpreter or a runtime,
/// whose arguments are what it does.
fn lines(mut ran: Vec<Ran>, fold: bool) -> Vec<Value> {
    let said = |line: &str, n: usize| {
        if n > 1 {
            format!("{line} ×{n}")
        } else {
            line.to_string()
        }
    };
    let bytes: usize = ran.iter().map(|r| r.line.len()).sum();
    if !fold || bytes <= ALIKE_BYTES {
        ran.sort_by_key(|r| std::cmp::Reverse(r.n));
        return ran.iter().map(|r| json!(said(&r.line, r.n))).collect();
    }
    // (the first line, how often all of them ran, how many lines)
    let mut kinds: Vec<(Ran, usize, usize)> = Vec::new();
    for r in ran {
        let long = |r: &Ran| r.line.len() >= ALIKE_LINE;
        let like = kinds
            .iter_mut()
            .find(|(first, _, _)| long(&r) && long(first) && first.alike == r.alike);
        match like {
            Some((_, n, lines)) => {
                *n += r.n;
                *lines += 1;
            }
            None => {
                let n = r.n;
                kinds.push((r, n, 1));
            }
        }
    }
    kinds.sort_by_key(|k| std::cmp::Reverse(k.1));
    kinds
        .into_iter()
        .map(|(first, n, lines)| {
            if lines == 1 {
                return json!(said(&first.line, n));
            }
            json!(format!(
                "{} … and {} more like it but for paths and option values ({n} starts in all)",
                ends(&first.line, ALIKE_START, ALIKE_END),
                lines - 1
            ))
        })
        .collect()
}

/// The names of the variables holding a secret that a program was started
/// with (`exec.secret_env`, the `macos` plugin's: names, never a value).
fn secret_env(r: &Value) -> BTreeSet<&str> {
    let names = r.pointer("/exec/secret_env").and_then(Value::as_array);
    names.into_iter().flatten().filter_map(Value::as_str).collect()
}

/// The variables holding a secret that the session's programs were started
/// with: those of most of its starts, since every program under one shell
/// or one agent is handed the same ones. They are said once, for the
/// session, and a program says only how its own differ from those of the
/// program that started it.
fn usual_secret_env(records: &[Value]) -> BTreeSet<&str> {
    let mut starts: BTreeMap<BTreeSet<&str>, usize> = BTreeMap::new();
    for r in records.iter().filter(|r| r["event"] == "exec") {
        *starts.entry(secret_env(r)).or_default() += 1;
    }
    let most = starts.into_iter().max_by_key(|(_, n)| *n);
    most.map(|(names, _)| names).unwrap_or_default()
}

/// One session's records, in the order they came, into its summary.
pub fn summary(id: &str, records: &[Value]) -> Value {
    let first = &records[0];
    let entry = s(first, "/session/entry").unwrap_or("?").to_string();
    let mut programs: Vec<((String, Vec<String>), Program)> = Vec::new();
    // what the person asked an agent: the session's, not a program's
    let mut asked: Vec<Value> = Vec::new();
    let usual = usual_secret_env(records);
    // pid -> what it was last started with, in these records
    let mut held: BTreeMap<i64, BTreeSet<&str>> = BTreeMap::new();
    for r in records {
        if r["event"] == "prompt" {
            let mut m = Map::new();
            m.insert("at".into(), r.get("ts").cloned().unwrap_or(Value::Null));
            if let Some(a) = s(r, "/prompt/agent") {
                m.insert("agent".into(), json!(a));
            }
            if let Some(a) = s(r, "/prompt/after") {
                m.insert("replying_to".into(), json!(cut(a.trim(), AFTER_BYTES)));
            }
            let text = s(r, "/prompt/text").unwrap_or("");
            m.insert("prompt".into(), json!(cut(text, PROMPT_BYTES)));
            if r["prompt"]["during"] == true {
                m.insert("while_working".into(), json!(true));
            }
            if r["prompt"]["headless"] == true {
                m.insert("headless".into(), json!(true));
            }
            asked.push(Value::Object(m));
            continue;
        }
        let who = key_of(r);
        let i = match programs.iter().position(|(w, _)| *w == who) {
            Some(i) => i,
            None => {
                programs.push((
                    who.clone(),
                    Program {
                        about: about(r),
                        ..Program::default()
                    },
                ));
                programs.len() - 1
            }
        };
        // who it is, from whichever of its records says: a connection knows
        // a process only as the tree did when it came
        for k in ["signer", "team", "platform"] {
            if !programs[i].1.about.contains_key(k) {
                if let Some(v) = r.pointer(&format!("/process/{k}")).filter(|v| !v.is_null()) {
                    programs[i].1.about.insert(k.into(), v.clone());
                }
            }
        }
        note(&mut programs[i].1, r);
        if r["event"] == "exec" {
            // against what started it: itself, when a program goes on as
            // another (`env X=1 cmd`); its parent; and when that started
            // before these records, the session's usual
            let now = secret_env(r);
            let of = |k: &str| r.pointer(k).and_then(Value::as_i64);
            let (pid, ppid) = (of("/process/pid"), of("/process/ppid"));
            let before = [pid, ppid].into_iter().flatten().find_map(|p| held.get(&p));
            let before = before.unwrap_or(&usual);
            let differs = &mut programs[i].1.secret_env;
            differs.extend(now.difference(before).map(|n| format!("+{n}")));
            differs.extend(before.difference(&now).map(|n| format!("-{n}")));
            if let Some(pid) = pid {
                held.insert(pid, now);
            }
        }
    }
    programs.sort_by_key(|p| std::cmp::Reverse((p.1.telling(), p.1.events)));
    let shown: Vec<Value> = programs
        .into_iter()
        .map(|((who, _), p)| {
            let only_started = !p.telling();
            let mut m = Map::new();
            m.insert("program".into(), json!(who));
            m.extend(p.about);
            m.insert("events".into(), json!(p.events));
            if !p.ran.is_empty() {
                let runs_code = m.get("path").and_then(Value::as_str).is_none_or(runs_code);
                let lines = lines(p.ran, only_started && !runs_code);
                m.insert("ran".into(), Value::Array(lines));
            } else if let Some(earlier) = p.earlier {
                m.insert("ran_earlier".into(), json!(earlier));
            }
            // by what was done to them, not by the group that chose them: a
            // file's group is a judgment, and a model reads it as one
            if !p.files.is_empty() {
                let mut by: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
                for ((_, path), seq) in &p.files {
                    by.entry(change(seq)).or_default().insert(path.clone());
                }
                let files: Map<String, Value> = by
                    .into_iter()
                    .map(|(c, ps)| (c.to_string(), json!(collapse(&ps))))
                    .collect();
                m.insert("files".into(), Value::Object(files));
            }
            if !p.edits.is_empty() {
                let edits: Map<String, Value> = p
                    .edits
                    .into_iter()
                    .map(|(path, e)| {
                        let mut m = Map::new();
                        if !e.added.is_empty() {
                            m.insert("added".into(), json!(e.added));
                        }
                        if !e.removed.is_empty() {
                            m.insert("removed".into(), json!(e.removed));
                        }
                        if e.cut > 0 {
                            m.insert("cut".into(), json!(e.cut));
                        }
                        (path, Value::Object(m))
                    })
                    .collect();
                m.insert("edits".into(), Value::Object(edits));
            }
            if !p.env.is_empty() {
                m.insert("env".into(), Value::Object(p.env));
            }
            if !p.secret_env.is_empty() {
                m.insert("secret_env".into(), json!(p.secret_env));
            }
            if !p.other.is_empty() {
                m.insert("other".into(), Value::Array(p.other));
            }
            if !p.connected.is_empty() {
                let mut to = p.connected;
                to.sort_by_key(|c| std::cmp::Reverse(c.1));
                let lines: Vec<Value> = to
                    .into_iter()
                    .map(|(c, n)| json!(if n > 1 { format!("{c} ×{n}") } else { c }))
                    .collect();
                m.insert("connected".into(), Value::Array(lines));
            }
            Value::Object(m)
        })
        .collect();
    let last = &records[records.len() - 1];
    let mut rec = json!({
        "source": "macos_session",
        "ts": first.get("ts").cloned().unwrap_or(Value::Null),
        "_norm": { "actor": format!("{}#{id}", tilde(&entry)), "org": first.pointer("/_norm/org").cloned().unwrap_or(Value::Null) },
        "session": {
            "id": id,
            "window": first.pointer("/session/window").cloned().unwrap_or(Value::Null),
            "entry": tilde(&entry),
            "turn": first.pointer("/session/turn").cloned().unwrap_or(Value::Null),
            "from": first.get("ts").cloned().unwrap_or(Value::Null),
            "to": last.get("ts").cloned().unwrap_or(Value::Null),
            "events": records.len() - asked.len(),
        },
        "programs": shown,
    });
    if rec["session"]["turn"].is_null() {
        if let Some(m) = rec["session"].as_object_mut() {
            m.remove("turn");
        }
    }
    // the launchd job this is a run of. Not the first record's: that is
    // launchd's xpcproxy starting, before the job's program and its user.
    // The run's entry point is that program too, not the xpcproxy it began
    // as: the job's memory is kept under both, and a label alone is its
    // author's to choose
    if let Some(run) = records.iter().find(|r| s(r, "/session/job").is_some()) {
        rec["session"]["job"] = run["session"]["job"].clone();
        if let Some(entry) = s(run, "/session/entry") {
            rec["session"]["entry"] = json!(tilde(entry));
        }
    }
    if !usual.is_empty() {
        rec["session"]["secret_env"] = json!(usual);
    }
    if !asked.is_empty() {
        rec["asked"] = Value::Array(asked);
    }
    rec
}
