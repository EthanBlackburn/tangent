//! `tangent report`: who touched this Mac's crown jewels. A crown jewel is
//! something of its owner's worth taking or changing: the Keychain, `~/.ssh`,
//! a cloud's credentials, a browser's logins, a wallet, an AI agent's
//! transcripts, and the files an agent is steered by. The macos pack lists
//! them (`packs/macos/src/paths.rs`), and this reads the same list.
//!
//! Each jewel something touched is a heading with two rankings under it:
//! the programs that read it, and the programs that wrote it, the most
//! often first. A shell is nobody's doing, so what a shell did is counted
//! to whatever ran the shell. The jewels that are on this Mac and that
//! nothing touched are named too.
//!
//! `--program` is one program's own report: the same jewels under the same
//! names, counting only what the program did, itself or through what it
//! ran, and then the hosts it connected to and the programs it ran.
//!
//! No model is asked anything: a line is a count of the lake's records. A
//! record is in the report from the moment the watcher has it. The lake's
//! Parquet files are sealed minutes after their records arrive, so the lines
//! of the files still being written are read too, as they are
//! ([`tangent_runtime::sinks::wal::unsealed_lines`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tangent_runtime::query;

/// The macos pack's list of the files that matter, which its plugins mark
/// records by: the report names a jewel as the pack groups it.
#[allow(dead_code)]
#[path = "../../../packs/macos/src/paths.rs"]
mod paths;

use paths::Group;

/// The rows a ranking shows in the terminal; the JSON has them all.
const SHOWN: usize = 6;

/// The programs that run other programs' commands and do nothing of their
/// own accord, and `login`, which a terminal starts a shell through: what
/// one of them did is its caller's doing.
const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "login",
];

/// One line of a ranking: a program (or, in a program's own report, a
/// jewel, a host or a program it ran), a word on it, and how often.
#[derive(Debug, PartialEq)]
pub struct Row {
    pub name: String,
    pub detail: String,
    pub count: u64,
}

/// One jewel that was touched: who read it and who wrote it, each ranked.
#[derive(Debug, PartialEq)]
pub struct Jewel {
    /// What kind of jewel, for a program that shows each its own way:
    /// `keys`, `transcripts`, `agents`.
    pub kind: &'static str,
    pub name: &'static str,
    pub read: Vec<Row>,
    pub written: Vec<Row>,
    /// The files the name stands for here: each one touched, `~` the home,
    /// the most often first. Not in the terminal's report: the app shows
    /// them when the name is pointed at.
    pub files: Vec<Row>,
}

/// A jewel that is on this Mac and that nothing touched.
#[derive(Debug, PartialEq)]
pub struct Untouched {
    pub name: &'static str,
    /// Where it is kept, `~` the home.
    pub at: &'static str,
}

/// A part of one program's report after its jewels, ranked: the hosts it
/// connected to, the programs it ran.
#[derive(Debug, PartialEq)]
pub struct Section {
    pub title: &'static str,
    pub rows: Vec<Row>,
}

#[derive(Debug)]
pub struct Report {
    /// The range asked for, each end an RFC 3339 time to the second.
    pub from: String,
    pub to: String,
    /// The first record in it: when the watching it reports began.
    pub since: Option<String>,
    pub records: u64,
    /// The programs that touched a jewel.
    pub programs: u64,
    pub jewels: Vec<Jewel>,
    pub untouched: Vec<Untouched>,
    /// With `--program`: the program, whose doing the jewels above then
    /// are, and the rest of its own report.
    pub program: Option<(String, Vec<Section>)>,
    /// And where that program is and who signed it, as its records say.
    pub path: Option<String>,
    pub signer: Option<String>,
}

fn rows_json(rows: &[Row]) -> Vec<Value> {
    rows.iter()
        .map(|r| json!({ "name": r.name, "detail": r.detail, "count": r.count }))
        .collect()
}

impl Report {
    /// The report for a program to read: the app shows it from this. A
    /// program's own has its jewels as the whole Mac's are, and its name
    /// and the rest of its report with them.
    pub fn to_json(&self) -> Value {
        let jewels: Vec<Value> = self
            .jewels
            .iter()
            .map(|j| {
                json!({
                    "kind": j.kind, "name": j.name,
                    "read": rows_json(&j.read), "written": rows_json(&j.written),
                    "files": rows_json(&j.files),
                })
            })
            .collect();
        let untouched: Vec<Value> = self
            .untouched
            .iter()
            .map(|u| json!({ "name": u.name, "at": u.at }))
            .collect();
        let mut report = json!({
            "from": self.from, "to": self.to, "since": self.since,
            "records": self.records, "programs": self.programs,
            "jewels": jewels, "untouched": untouched,
        });
        if let Some((name, sections)) = &self.program {
            let sections: Vec<Value> = sections
                .iter()
                .map(|s| json!({ "title": s.title, "rows": rows_json(&s.rows) }))
                .collect();
            report["program"] = json!(name);
            report["path"] = json!(self.path);
            report["signer"] = json!(self.signer);
            report["sections"] = json!(sections);
        }
        report
    }
}

/// A record's time to the second, as every record's compares: they are all
/// RFC 3339 in UTC, and differ only in how much of a second they give.
fn second(ts: &str) -> &str {
    ts.get(..19).unwrap_or(ts)
}

/// Seconds since 1970 of an RFC 3339 time in UTC, to the second.
fn epoch(ts: &str) -> Option<i64> {
    let n = |range: std::ops::Range<usize>| ts.get(range)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    // days from the civil date, Howard Hinnant's, as status.rs has its inverse
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?)
}

/// A program as a person names it, from its path: the app it is in, the
/// outermost one (`Google Chrome` for any of Chrome's helpers), and
/// otherwise its file's name. A file named for its version
/// (`claude/versions/2.1.330`) is named for the directory that keeps the
/// versions.
fn program(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if let Some(app) = parts.iter().find_map(|p| p.strip_suffix(".app")) {
        return app.to_string();
    }
    let versioned = |name: &str| {
        name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    match parts.as_slice() {
        [.., named, "versions", last] if versioned(last) => (*named).to_string(),
        [.., last] => (*last).to_string(),
        [] => path.to_string(),
    }
}

/// `1 program`, `13 programs`.
fn count(n: u64, one: &str) -> String {
    let n_said = grouped(n);
    if n == 1 {
        format!("{n_said} {one}")
    } else {
        format!("{n_said} {one}s")
    }
}

/// `4512` as it is read: `4,512`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `a`, `a and b`, `a, b and c`, and past three, `a, b and 4 more`.
fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, c] => format!("{a}, {b} and {c}"),
        [a, b, rest @ ..] => format!("{a}, {b} and {} more", rest.len()),
    }
}

/// A file a program wrote to, or took the place of, or removed: the events
/// that change one, as against opening it to read.
fn changes(record: &Value) -> bool {
    match record["event"].as_str().unwrap_or_default() {
        "create" | "rename" | "unlink" => true,
        "close" => record["modified"].as_bool().unwrap_or(false),
        "open" => record["access"]
            .as_str()
            .is_some_and(|a| a.contains("write")),
        _ => false,
    }
}

/// What kind of jewel a group's files are, if they are one. A credential
/// and an agent's transcripts are taken; an agent's settings, MCP servers
/// and instructions steer it. The rest of the pack's groups are not jewels.
fn kind(group: Group) -> Option<&'static str> {
    match group {
        Group::Credentials => Some("keys"),
        Group::State => Some("transcripts"),
        Group::Settings | Group::Mcp | Group::Instructions => Some("agents"),
        Group::Extensions | Group::Persistence => None,
    }
}

/// A record's process and the programs above it, each named, the process
/// first.
fn chain(record: &Value) -> Vec<String> {
    let own = record["process"]["path"].as_str().unwrap_or_default();
    let above = record["lineage"].as_array().into_iter().flatten();
    std::iter::once(own)
        .chain(above.filter_map(Value::as_str))
        .map(program)
        .collect()
}

/// Whose doing a record is, and who ran that: the process, or when it is a
/// shell the nearest program above it that is not one, and then the nearest
/// above that of another name, which launchd is not.
fn doer(chain: &[String]) -> (String, Option<String>) {
    let shell = |name: &String| SHELLS.contains(&name.as_str());
    let at = chain.iter().position(|name| !shell(name)).unwrap_or(0);
    let name = chain.get(at).cloned().unwrap_or_default();
    let by = chain[(at + 1).min(chain.len())..]
        .iter()
        .find(|above| !shell(above) && **above != name)
        .filter(|above| above.as_str() != "launchd");
    (name, by.cloned())
}

/// A program counted in a ranking: how often, who ran it, and whether it
/// is one of Apple's own.
#[derive(Default)]
struct Seen {
    count: u64,
    by: BTreeSet<String>,
    apple: bool,
}

/// A jewel something touched: who read it, who wrote it, and which of its
/// files.
struct Touched {
    group: Group,
    read: BTreeMap<String, Seen>,
    written: BTreeMap<String, Seen>,
    /// Each of its files: how often read, and how often written.
    files: BTreeMap<String, (u64, u64)>,
}

/// What is counted of the one program `--program` names, beside its
/// jewels: each host and through what, and each program it ran.
#[derive(Default)]
struct Own {
    hosts: BTreeMap<String, (u64, BTreeSet<String>)>,
    ran: BTreeMap<String, u64>,
    /// Where the program is, as a person names the path, and who signed
    /// it: a name alone (`security`) does not say which program it is.
    path: Option<String>,
    signer: Option<String>,
}

/// The records of a range, counted by the jewel each touched: every
/// program's, or with `program` only that program's.
#[derive(Default)]
pub struct Tally {
    /// The program whose own report is wanted, if one is: a record is then
    /// counted when it is that program's doing, its own or of anything
    /// under it.
    program: Option<String>,
    own: Own,
    records: u64,
    since: Option<String>,
    jewels: BTreeMap<&'static str, Touched>,
}

/// How many of a file's times are kept to be shown: the latest.
const TIMES_KEPT: usize = 500;

/// One time a file was touched: when, how, and the process that did it with
/// everything above it.
#[derive(Debug, PartialEq)]
pub struct Access {
    pub ts: String,
    /// `read` or `written`.
    pub what: &'static str,
    /// The process that did it, and then each program above it as far as
    /// the record goes: the name a person gives it, and where it is.
    pub chain: Vec<(String, String)>,
    /// What the process was run with, where its record says.
    pub command: Option<String>,
    pub pid: Option<u64>,
}

/// Every time one program touched one file, itself or through what it ran:
/// `--program` with `--file`. A program's own report says how often; this
/// is each of those, the latest first, for the one that is being asked
/// about, and under each the programs between it and the one that did it.
pub struct Times {
    program: String,
    file: String,
    since: Option<String>,
    /// How many there were: more than are kept, in a long range.
    pub total: u64,
    pub accesses: Vec<Access>,
}

impl Times {
    /// The times `program` touched `file`, a jewel's file as a program's
    /// own report names it: `~` its home.
    pub fn of(program: &str, file: &str) -> Self {
        Self {
            program: program.to_string(),
            file: file.to_string(),
            since: None,
            total: 0,
            accesses: Vec::new(),
        }
    }

    /// Counts one record of the lake, by the rule a report counts it by.
    pub fn add(&mut self, record: &Value) {
        let event = record["event"].as_str().unwrap_or_default();
        if matches!(event, "" | "monitor" | "prompt") {
            return;
        }
        let ts = record["ts"].as_str().unwrap_or_default();
        if self.since.as_deref().is_none_or(|first| second(ts) < first) {
            self.since = Some(second(ts).to_string());
        }
        if !chain(record).contains(&self.program) {
            return;
        }
        let file = record["file"].as_str().unwrap_or_default();
        if paths::jewel(file).filter(|(_, g)| kind(*g).is_some()).is_none() {
            return;
        }
        let named = paths::home(file).map_or_else(|| file.to_string(), |(_, tilde)| tilde);
        let written = changes(record);
        if named != self.file || (!written && event != "open") {
            return;
        }
        self.total += 1;
        let process = &record["process"];
        let above = record["lineage"].as_array().into_iter().flatten();
        self.accesses.push(Access {
            ts: ts.to_string(),
            what: if written { "written" } else { "read" },
            chain: std::iter::once(process["path"].as_str().unwrap_or_default())
                .chain(above.filter_map(Value::as_str))
                .map(|path| {
                    let at = paths::home(path).map_or_else(|| path.to_string(), |(_, tilde)| tilde);
                    (program(path), at)
                })
                .collect(),
            command: process["command"].as_str().filter(|c| !c.is_empty()).map(str::to_string),
            pid: process["pid"].as_u64(),
        });
    }

    /// The latest first, and of a great many the latest [`TIMES_KEPT`].
    pub fn latest(mut self) -> Self {
        self.accesses.sort_by(|a, b| b.ts.cmp(&a.ts));
        self.accesses.truncate(TIMES_KEPT);
        self
    }

    /// For a program to read: the app shows a file's times from this, and
    /// the tree under one of them from its `chain`.
    pub fn to_json(&self) -> Value {
        let times: Vec<Value> = self
            .accesses
            .iter()
            .map(|a| {
                let chain: Vec<Value> = a
                    .chain
                    .iter()
                    .map(|(name, path)| json!({ "name": name, "path": path }))
                    .collect();
                json!({
                    "ts": a.ts, "what": a.what, "by": a.chain.first().map(|(name, _)| name),
                    "command": a.command, "pid": a.pid, "chain": chain,
                })
            })
            .collect();
        json!({
            "program": self.program, "file": self.file, "since": self.since.as_ref().map(|s| format!("{s}Z")),
            "total": self.total, "times": times,
        })
    }

    /// As the terminal has it: a line a time, with the programs from the
    /// one asked about down to the one that did it.
    pub fn text(&self) -> String {
        let mut out = String::new();
        if self.total == 0 {
            let _ = writeln!(out, "Nothing is recorded of {} touching {} in this range.", self.program, self.file);
            return out;
        }
        let _ = writeln!(
            out,
            "{} touched {} {}, itself or through what it ran. The latest first:\n",
            self.program,
            self.file,
            count(self.total, "time"),
        );
        for access in &self.accesses {
            // from the program down: what it ran, and what that ran
            let mut down: Vec<&str> = Vec::new();
            for (name, _) in &access.chain {
                down.push(name);
                if *name == self.program {
                    break;
                }
            }
            down.reverse();
            let _ = writeln!(
                out,
                "  {}  {:<8} {}",
                second(&access.ts).replace('T', " "),
                access.what,
                down.join(" > "),
            );
        }
        if self.total as usize > self.accesses.len() {
            let _ = writeln!(out, "\n  and {} before those.", grouped(self.total - self.accesses.len() as u64));
        }
        out
    }
}

/// The rows of a ranking, the most often first.
fn ranked(rows: impl Iterator<Item = Row>) -> Vec<Row> {
    let mut rows: Vec<Row> = rows.collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    rows
}

/// A jewel's readers or writers, ranked: each with who ran it, or that it
/// is Apple's own when nothing did.
fn programs(seen: &BTreeMap<String, Seen>) -> Vec<Row> {
    ranked(seen.iter().map(|(name, seen)| Row {
        name: name.clone(),
        detail: match seen.by.is_empty() {
            false => format!(
                "run by {}",
                listed(&seen.by.iter().cloned().collect::<Vec<_>>())
            ),
            true if seen.apple => "Apple".to_string(),
            true => String::new(),
        },
        count: seen.count,
    }))
}

impl Tally {
    /// A tally for the jewels' report, or with a name for that program's.
    pub fn of(program: Option<&str>) -> Self {
        Self {
            program: program.map(str::to_string),
            ..Self::default()
        }
    }

    /// Counts one record of the lake.
    pub fn add(&mut self, record: &Value) {
        let event = record["event"].as_str().unwrap_or_default();
        // The capture saying it is the capture is not something the Mac
        // did, and a prompt is read from a transcript with the time it was
        // asked: the watching began with the first thing the sensor saw.
        if matches!(event, "" | "monitor" | "prompt") {
            return;
        }
        if let Some(ts) = record["ts"].as_str().map(second) {
            if self.since.as_deref().is_none_or(|first| ts < first) {
                self.since = Some(ts.to_string());
            }
        }
        let chain = chain(record);
        if self.program.as_ref().is_some_and(|p| !chain.contains(p)) {
            return;
        }
        self.records += 1;
        self.own(record, &chain);
        let file = record["file"].as_str().unwrap_or_default();
        let Some((jewel, group)) = paths::jewel(file).filter(|(_, g)| kind(*g).is_some()) else {
            return;
        };
        // a jewel is read by being opened, and written by any change to it
        let written = changes(record);
        if !written && event != "open" {
            return;
        }
        let (name, by) = doer(&chain);
        let jewel = self.jewels.entry(jewel).or_insert_with(|| Touched {
            group,
            read: BTreeMap::new(),
            written: BTreeMap::new(),
            files: BTreeMap::new(),
        });
        // a path as a person names it: their home is `~`, as the pack has it
        let named = paths::home(file).map_or_else(|| file.to_string(), |(_, tilde)| tilde);
        let times = jewel.files.entry(named).or_default();
        match written {
            true => times.1 += 1,
            false => times.0 += 1,
        }
        let seen = match written {
            true => jewel.written.entry(name.clone()),
            false => jewel.read.entry(name.clone()),
        }
        .or_default();
        seen.count += 1;
        seen.by.extend(by);
        // known of the process itself, not of what ran a shell
        seen.apple = chain.first() == Some(&name)
            && record["process"]["platform"].as_bool().unwrap_or(false);
    }

    /// Counts the rest of the one program's own report: where it connected
    /// and through what, and what it ran.
    fn own(&mut self, record: &Value, chain: &[String]) {
        let Some(program) = &self.program else {
            return;
        };
        let process = chain.first().cloned().unwrap_or_default();
        // through what, when not itself
        let via = Some(process.clone()).filter(|p| p != program);
        if via.is_none() {
            let of = &record["process"];
            if self.own.path.is_none() {
                // a path that is only the name says nothing more
                self.own.path = of["path"].as_str().filter(|path| path != program).map(|path| {
                    paths::home(path).map_or_else(|| path.to_string(), |(_, tilde)| tilde)
                });
            }
            if self.own.signer.is_none() {
                self.own.signer = match (of["platform"].as_bool(), of["signer"].as_str()) {
                    (Some(true), _) => Some("Apple".to_string()),
                    (_, Some(signer)) if !signer.is_empty() => Some(signer.to_string()),
                    _ => None,
                };
            }
        }
        match record["event"].as_str().unwrap_or_default() {
            "connect" => {
                let to = &record["connect"];
                if let Some(host) = to["host"].as_str().or_else(|| to["dst"].as_str()) {
                    let (count, through) = self.own.hosts.entry(host.to_string()).or_default();
                    *count += 1;
                    through.extend(via);
                }
            }
            // a shell it ran is how it ran the rest
            "exec" if via.is_some() && !SHELLS.contains(&process.as_str()) => {
                *self.own.ran.entry(process).or_default() += 1;
            }
            _ => {}
        }
    }

    /// The jewels touched: the keys first, and of a kind the one the most
    /// programs touched.
    pub fn jewels(&self) -> Vec<Jewel> {
        let mut jewels: Vec<Jewel> = self
            .jewels
            .iter()
            .filter_map(|(name, t)| {
                Some(Jewel {
                    kind: kind(t.group)?,
                    name,
                    read: programs(&t.read),
                    written: programs(&t.written),
                    files: ranked(t.files.iter().map(|(file, (read, written))| Row {
                        name: file.clone(),
                        detail: match (*read > 0, *written > 0) {
                            (true, true) => "read and written",
                            (false, true) => "written",
                            _ => "read",
                        }
                        .to_string(),
                        count: read + written,
                    })),
                })
            })
            .collect();
        let order = |kind: &str| {
            ["keys", "transcripts", "agents"]
                .iter()
                .position(|k| *k == kind)
        };
        jewels.sort_by_key(|j| {
            let programs: BTreeSet<&String> =
                j.read.iter().chain(&j.written).map(|r| &r.name).collect();
            (order(j.kind), std::cmp::Reverse(programs.len()), j.name)
        });
        jewels
    }

    /// The one program's own report after its jewels: the hosts it
    /// connected to and the programs it ran, each ranked, a part with
    /// nothing in it left out.
    fn sections(&self) -> Vec<Section> {
        let hosts = self.own.hosts.iter().map(|(host, (count, via))| Row {
            name: host.clone(),
            detail: match via.is_empty() {
                true => String::new(),
                false => format!("via {}", listed(&via.iter().cloned().collect::<Vec<_>>())),
            },
            count: *count,
        });
        let ran = self.own.ran.iter().map(|(name, count)| Row {
            name: name.clone(),
            detail: String::new(),
            count: *count,
        });
        [("Network", ranked(hosts)), ("Ran", ranked(ran))]
            .into_iter()
            .filter(|(_, rows)| !rows.is_empty())
            .map(|(title, rows)| Section { title, rows })
            .collect()
    }

    /// The report of what was counted, with the jewels kept under `home`
    /// that nothing touched. One program's own has no such list: what it
    /// left alone, another may not have.
    pub fn report(&self, from: &str, to: &str, home: &Path) -> Report {
        let mut untouched: Vec<Untouched> = Vec::new();
        for (name, at) in paths::kept() {
            let found = self.program.is_none() && home.join(at.trim_start_matches("~/")).exists();
            let said = self.jewels.contains_key(name) || untouched.iter().any(|u| u.name == name);
            if found && !said {
                untouched.push(Untouched { name, at });
            }
        }
        let jewels = self.jewels();
        let programs: BTreeSet<&String> = jewels
            .iter()
            .flat_map(|j| j.read.iter().chain(&j.written))
            .map(|row| &row.name)
            .collect();
        Report {
            from: from.to_string(),
            to: to.to_string(),
            since: self.since.as_ref().map(|first| format!("{first}Z")),
            records: self.records,
            programs: programs.len() as u64,
            program: self.program.clone().map(|name| (name, self.sections())),
            path: self.own.path.clone(),
            signer: self.own.signer.clone(),
            jewels,
            untouched,
        }
    }
}

/// `2h 10m`, `45m`, `3d 4h`: how long ago, to two units.
fn ago(seconds: i64) -> String {
    let minutes = (seconds / 60).max(1);
    match (minutes / 1440, (minutes % 1440) / 60, minutes % 60) {
        (0, 0, m) => format!("{m}m"),
        (0, h, 0) => format!("{h}h"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, 0, _) => format!("{d}d"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// A string cut to `width` columns, with `…` where it was cut.
fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let cut: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{cut}…")
}

/// A ranking's rows as the terminal has them, under `label` on the first.
fn lines(out: &mut String, label: &str, rows: &[Row]) {
    for (n, row) in rows.iter().take(SHOWN).enumerate() {
        let _ = writeln!(
            out,
            "    {:<9}{:<28} {:<40} {:>6}",
            if n == 0 { label } else { "" },
            fit(&row.name, 28),
            fit(&row.detail, 40),
            grouped(row.count)
        );
    }
    if rows.len() > SHOWN {
        let _ = writeln!(out, "    {:<9}and {} more", "", rows.len() - SHOWN);
    }
}

/// The report as the terminal has it.
pub fn text(report: &Report) -> String {
    let mut out = String::new();
    let Some(since) = &report.since else {
        return "Nothing is recorded yet. `tangent up` starts watching this Mac, and within a minute\n\
                of it this says which programs read your Keychain and your keys.\n"
            .to_string();
    };
    let watched = epoch(&report.to)
        .zip(epoch(since))
        .map_or(0, |(to, since)| to - since);
    let own = report.program.as_ref();
    let _ = match own {
        Some((name, _)) => {
            // which program the name is: where it is, and whose
            let which = match (&report.path, &report.signer) {
                (Some(path), Some(signer)) => format!(" ({path}, signed by {signer})"),
                (Some(path), None) => format!(" ({path})"),
                _ => String::new(),
            };
            writeln!(
                out,
                "{name}{which}, the last {}: {} of its doing, its own or of what it ran.",
                ago(watched),
                count(report.records, "record"),
            )
        }
        None => writeln!(
            out,
            "Your crown jewels, the last {}: {} of {} read or written, by {}.",
            ago(watched),
            report.jewels.len(),
            report.jewels.len() + report.untouched.len(),
            count(report.programs, "program"),
        ),
    };
    for jewel in &report.jewels {
        let _ = writeln!(out, "\n  {}", jewel.name);
        lines(&mut out, "read", &jewel.read);
        lines(&mut out, "written", &jewel.written);
    }
    for section in own.iter().flat_map(|(_, sections)| sections) {
        let _ = writeln!(out, "\n  {}", section.title);
        lines(&mut out, "", &section.rows);
    }
    if !report.untouched.is_empty() {
        let _ = writeln!(out, "\n  Untouched");
        for jewel in &report.untouched {
            let at = Some(jewel.at)
                .filter(|at| *at != jewel.name)
                .unwrap_or_default();
            let _ = writeln!(out, "    {:<9}{:<28} {at}", "", jewel.name);
        }
    }
    if own.is_none() && !report.jewels.is_empty() {
        out.push_str("\n`tangent report --program <name>` is what one of them did, and where it connected.\n");
    }
    out
}

/// Every `.parquet` file under `dir`, however deep.
fn parquet_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            parquet_files(&path, found);
        } else if path.extension().is_some_and(|e| e == "parquet") {
            found.push(path);
        }
    }
}

/// Hands `each` every record of `lake` (a `rolling_file` sink's directory,
/// with `logs` and `wal` in it) from `from` on that `wanted` keeps. `also`
/// is more for the Parquet files' `WHERE`, which `wanted` holds as well.
///
/// The lines not yet in a Parquet file are read first and the files listed
/// after, and a line's file that has arrived among them by then is read
/// there instead: so a record is handed over once, from whichever it is
/// found in.
pub async fn records(
    lake: &Path,
    from: &str,
    also: &str,
    wanted: impl Fn(&Value) -> bool,
    mut each: impl FnMut(Value),
) -> Result<()> {
    let within = |record: &Value| {
        let ts = record["ts"].as_str();
        ts.is_some_and(|ts| second(ts) >= second(from)) && wanted(record)
    };
    let unsealed = tangent_runtime::sinks::wal::unsealed_lines(&lake.join("wal"));
    let mut files = Vec::new();
    parquet_files(&lake.join("logs"), &mut files);
    let sealed: BTreeSet<String> = files
        .iter()
        .filter_map(|f| Some(f.file_stem()?.to_string_lossy().into_owned()))
        .collect();
    for (file, lines) in unsealed {
        if sealed.contains(&file) {
            continue;
        }
        // a line still being written is not a record yet
        let records = lines.lines().filter_map(|l| serde_json::from_str(l).ok());
        for record in records.filter(within) {
            each(record);
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    let rows = query::run(&query::Query {
        tables: files
            .iter()
            .map(|f| format!("lake={}", f.display()))
            .collect(),
        views: Vec::new(),
        sql: format!(
            "SELECT record FROM lake WHERE ts >= to_timestamp('{}'){also}",
            // only its digits and separators, whatever was asked for
            from.replace(
                |c: char| !(c.is_ascii_alphanumeric() || "-:.".contains(c)),
                ""
            )
        ),
        max_rows: usize::MAX,
        max_cell: usize::MAX,
        json: true,
    })
    .await
    .context("reading the lake")?;
    for row in rows.lines() {
        let row: Value = serde_json::from_str(row)?;
        let record = row["record"].as_str().map(serde_json::from_str::<Value>);
        if let Some(Ok(record)) = record.filter(|r| r.as_ref().is_ok_and(&wanted)) {
            each(record);
        }
    }
    Ok(())
}

/// Counts the records of `lake` from `from` on, into `tally`.
pub async fn tally(lake: &Path, from: &str, mut tally: Tally) -> Result<Tally> {
    records(lake, from, "", |_| true, |record| tally.add(&record)).await?;
    Ok(tally)
}

/// `tangent report [--last SPAN] [--program NAME [--file PATH]] [--json]`.
pub async fn run(last: &str, program: Option<&str>, file: Option<&str>, json: bool) -> Result<()> {
    let span = tangent_runtime::sources::poll::duration_ms(last)
        .filter(|ms| *ms > 0 && last.ends_with(|c: char| c.is_ascii_lowercase()))
        .with_context(|| format!("--last {last:?}: want a span with its unit (1h, 1d, 7d)"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let to = crate::status::format_rfc3339(now);
    let from = crate::status::format_rfc3339(now.saturating_sub(span as u64 / 1000));
    let lake = crate::watch::data_dir("mac")?.join("lake");
    if let (Some(program), Some(file)) = (program, file) {
        let mut times = Times::of(program, file);
        records(&lake, &from, "", |_| true, |record| times.add(&record)).await?;
        let times = times.latest();
        match json {
            true => println!("{}", times.to_json()),
            false => print!("{}", times.text()),
        }
        return Ok(());
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let counted = tally(&lake, &from, Tally::of(program)).await?;
    let report = counted.report(&from, &to, &home);
    if json {
        println!("{}", report.to_json());
    } else {
        print!("{}", text(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// When the tests' records are from.
    const NOW: &str = "2026-11-30T15:00:00Z";
    /// A home with nothing in it.
    const NOWHERE: &str = "/nonexistent";
    const CLAUDE: &str = "/Users/ana/.local/share/claude/versions/2.1.330";
    const GHOSTTY: &str = "/Applications/Ghostty.app/Contents/MacOS/ghostty";
    const LAUNCHD: &str = "/sbin/launchd";

    /// A record of a file touched, by a process with these above it.
    fn touch(
        event: &str,
        access: &str,
        path: &str,
        platform: bool,
        file: &str,
        above: &[&str],
    ) -> Value {
        json!({
            "ts": NOW, "event": event, "access": access, "file": file,
            "process": { "path": path, "platform": platform },
            "lineage": above,
            "session": { "id": "1", "entry": path },
        })
    }

    fn open(path: &str, platform: bool, file: &str, above: &[&str]) -> Value {
        touch("open", "read", path, platform, file, above)
    }

    fn row(name: &str, detail: &str, count: u64) -> Row {
        Row {
            name: name.into(),
            detail: detail.into(),
            count,
        }
    }

    fn jewel<'a>(jewels: &'a [Jewel], name: &str) -> &'a Jewel {
        jewels.iter().find(|j| j.name == name).unwrap()
    }

    /// A program is named for the app it is in, a version's file for what
    /// it is a version of, and anything else by its file.
    #[test]
    fn a_program_is_named_as_a_person_names_it() {
        let chrome = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/158.0/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper";
        assert_eq!(program(chrome), "Google Chrome");
        assert_eq!(program(CLAUDE), "claude");
        assert_eq!(program("/usr/bin/security"), "security");
        assert_eq!(program("zsh"), "zsh");
    }

    /// What a shell did is the doing of whatever ran the shell, and who ran
    /// a program is the nearest above it that is not a shell or itself.
    #[test]
    fn a_shell_is_nobodys_doing() {
        let named = |chain: &[&str]| {
            let chain: Vec<String> = chain.iter().map(|s| (*s).to_string()).collect();
            doer(&chain)
        };
        assert_eq!(
            named(&["zsh", "zsh", "claude", "Ghostty", "launchd"]),
            ("claude".into(), Some("Ghostty".into()))
        );
        assert_eq!(
            named(&["cat", "zsh", "claude", "launchd"]),
            ("cat".into(), Some("claude".into()))
        );
        assert_eq!(named(&["accountsd", "launchd"]), ("accountsd".into(), None));
        assert_eq!(
            named(&["Google Chrome", "Google Chrome", "launchd"]),
            ("Google Chrome".into(), None)
        );
        // typed at a terminal, which starts its shell through login
        assert_eq!(
            named(&["cat", "zsh", "login", "Ghostty", "launchd"]),
            ("cat".into(), Some("Ghostty".into()))
        );
    }

    /// Each jewel touched is a heading with who read it and who wrote it,
    /// each ranked, with who ran a program or that it is Apple's own.
    #[test]
    fn each_jewel_ranks_who_read_it_and_who_wrote_it() {
        let keychain = "/Users/ana/Library/Keychains/login.keychain-db";
        let mut tally = Tally::default();
        for _ in 0..2 {
            tally.add(&open("/usr/libexec/accountsd", true, keychain, &[LAUNCHD]));
        }
        let spotify = "/Applications/Spotify.app/Contents/MacOS/Spotify";
        tally.add(&open(spotify, false, keychain, &[LAUNCHD]));
        for _ in 0..3 {
            tally.add(&open(
                "/usr/bin/security",
                true,
                keychain,
                &[CLAUDE, "/bin/zsh", GHOSTTY, LAUNCHD],
            ));
        }
        tally.add(&touch(
            "rename",
            "",
            "/usr/bin/security",
            true,
            keychain,
            &[CLAUDE, "/bin/zsh", LAUNCHD],
        ));
        let git = ["/usr/bin/git", "/bin/zsh", CLAUDE, LAUNCHD];
        tally.add(&open(
            "/usr/bin/ssh",
            true,
            "/Users/ana/.ssh/id_ed25519",
            &git,
        ));
        tally.add(&open(
            "/usr/bin/ssh",
            true,
            "/Users/ana/.ssh/known_hosts",
            &git,
        ));
        // a shell's own write, a redirect, is the agent's that ran it
        let memory = "/Users/ana/.claude/projects/-x/memory/note.md";
        tally.add(&touch(
            "open",
            "write",
            "/bin/zsh",
            true,
            memory,
            &["zsh", CLAUDE, LAUNCHD],
        ));
        // not a jewel: counted as a record and no more
        tally.add(&open(
            "/bin/cat",
            true,
            "/Users/ana/notes.txt",
            &["/bin/zsh"],
        ));
        let report = tally.report(NOW, NOW, Path::new(NOWHERE));
        assert_eq!((report.records, report.programs), (11, 5));
        let names: Vec<_> = report.jewels.iter().map(|j| (j.kind, j.name)).collect();
        assert_eq!(
            names,
            [
                ("keys", "Keychain"),
                ("keys", "~/.ssh"),
                ("agents", "Agent instructions")
            ],
            "the keys first, the one the most programs touched before the rest"
        );
        let keys = jewel(&report.jewels, "Keychain");
        assert_eq!(
            keys.read,
            [
                row("security", "run by claude", 3),
                row("accountsd", "Apple", 2),
                row("Spotify", "", 1)
            ]
        );
        assert_eq!(keys.written, [row("security", "run by claude", 1)]);
        let ssh = jewel(&report.jewels, "~/.ssh");
        assert_eq!(ssh.read, [row("ssh", "run by git", 2)]);
        assert_eq!(
            ssh.files,
            [
                row("~/.ssh/id_ed25519", "read", 1),
                row("~/.ssh/known_hosts", "read", 1)
            ],
            "the files the name stands for"
        );
        assert_eq!(
            keys.files,
            [row("~/Library/Keychains/login.keychain-db", "read and written", 7)]
        );
        assert!(ssh.written.is_empty());
        let memory = jewel(&report.jewels, "Agent instructions");
        assert_eq!(memory.written, [row("claude", "", 1)]);
    }

    /// A read of an agent's settings and a write of them are both ranked.
    /// What runs on its own, and an agent's plugins, are not jewels.
    #[test]
    fn an_agents_files_are_jewels_and_startup_files_are_not() {
        let python = "/usr/bin/python3";
        let settings = "/Users/ana/.claude/settings.json";
        let mut tally = Tally::default();
        tally.add(&touch(
            "create",
            "",
            python,
            true,
            "/Users/ana/Library/LaunchAgents/x.plist",
            &[LAUNCHD],
        ));
        tally.add(&touch(
            "open",
            "write",
            python,
            true,
            "/Users/ana/.claude/plugins/x.json",
            &[LAUNCHD],
        ));
        // closed unchanged: neither a read nor a write
        tally.add(&touch("close", "", python, true, settings, &[LAUNCHD]));
        assert!(tally.jewels().is_empty());
        tally.add(&touch("open", "read", python, true, settings, &[LAUNCHD]));
        tally.add(&touch("open", "write", python, true, settings, &[LAUNCHD]));
        tally.add(&open(
            "/bin/cat",
            true,
            "/Users/ana/.claude/projects/-x/abc.jsonl",
            &["/bin/zsh", GHOSTTY],
        ));
        let jewels = tally.jewels();
        let names: Vec<_> = jewels.iter().map(|j| (j.kind, j.name)).collect();
        assert_eq!(
            names,
            [
                ("transcripts", "Agent transcripts"),
                ("agents", "Agent settings")
            ]
        );
        assert_eq!(jewels[0].read, [row("cat", "run by Ghostty", 1)]);
        assert_eq!(jewels[1].read, [row("python3", "Apple", 1)]);
        assert_eq!(jewels[1].written, [row("python3", "Apple", 1)]);
    }

    /// One program's report is its own doing and that of everything under
    /// it: the jewels and through what, the hosts, and what it ran. Another
    /// program's records are not in it, and a shell it ran is not listed.
    #[test]
    fn a_programs_own_report_is_what_it_and_what_it_ran_did() {
        let exec = |path: &str, above: &[&str]| json!({ "ts": NOW, "event": "exec", "process": { "path": path }, "lineage": above });
        let connect = |path: &str, host: &str, above: &[&str]| {
            json!({
                "ts": NOW, "event": "connect", "connect": { "host": host, "dst": "192.0.2.1" },
                "process": { "path": path }, "lineage": above,
            })
        };
        let under = [CLAUDE, "/bin/zsh", GHOSTTY, LAUNCHD];
        let shell = ["/bin/zsh", CLAUDE, GHOSTTY, LAUNCHD];
        let mut tally = Tally::of(Some("claude"));
        tally.add(&open(
            "/usr/bin/security",
            true,
            "/Users/ana/Library/Keychains/login.keychain-db",
            &under,
        ));
        tally.add(&touch(
            "rename",
            "",
            CLAUDE,
            false,
            "/Users/ana/.claude.json",
            &["/bin/zsh", GHOSTTY],
        ));
        tally.add(&connect(
            CLAUDE,
            "api.anthropic.example",
            &["/bin/zsh", GHOSTTY],
        ));
        tally.add(&connect(
            CLAUDE,
            "api.anthropic.example",
            &["/bin/zsh", GHOSTTY],
        ));
        tally.add(&connect("/usr/bin/curl", "acme.example", &shell));
        tally.add(&exec("/bin/zsh", &under));
        tally.add(&exec("/usr/bin/git", &shell));
        tally.add(&exec("/usr/bin/git", &shell));
        tally.add(&exec("/usr/bin/curl", &shell));
        // somebody else's
        tally.add(&connect(
            "/usr/bin/curl",
            "other.example",
            &["/bin/zsh", GHOSTTY],
        ));
        tally.add(&exec("/usr/bin/git", &["/bin/zsh", GHOSTTY]));
        let report = tally.report(NOW, NOW, Path::new(NOWHERE));
        let (name, sections) = report.program.as_ref().unwrap();
        assert_eq!((name.as_str(), report.records), ("claude", 9));
        // its jewels are the report's own, under the same names
        let names: Vec<_> = report.jewels.iter().map(|j| j.name).collect();
        assert_eq!(names, ["Keychain", "MCP servers"]);
        assert_eq!(
            jewel(&report.jewels, "Keychain").read,
            [row("security", "run by claude", 1)]
        );
        assert_eq!(
            jewel(&report.jewels, "MCP servers").written,
            [row("claude", "run by Ghostty", 1)]
        );
        assert!(report.untouched.is_empty());
        let titles: Vec<_> = sections.iter().map(|s| s.title).collect();
        assert_eq!(titles, ["Network", "Ran"]);
        assert_eq!(
            sections[0].rows,
            [
                row("api.anthropic.example", "", 2),
                row("acme.example", "via curl", 1)
            ]
        );
        assert_eq!(sections[1].rows, [row("git", "", 2), row("curl", "", 1)]);
        let said = text(&report);
        assert!(
            said.starts_with(
                "claude (~/.local/share/claude/versions/2.1.330), the last 1m: 9 records of its doing, its own or of what it ran.\n\n  Keychain\n    read     security "
            ),
            "{said}"
        );
        assert!(said.contains("\n  Network\n"), "{said}");
        let json = report.to_json();
        assert_eq!(json["program"], "claude");
        assert_eq!(json["path"], "~/.local/share/claude/versions/2.1.330");
        assert_eq!(json["signer"], Value::Null);

        // a program is said with where it is and who signed it, from a
        // record that is its own
        let mut tally = Tally::of(Some("security"));
        tally.add(&json!({ "ts": NOW, "event": "exec",
            "process": { "path": "/usr/bin/security", "platform": true }, "lineage": ["/bin/zsh"] }));
        let report = tally.report(NOW, NOW, Path::new("/Users/sam"));
        assert_eq!(report.to_json()["path"], "/usr/bin/security");
        assert_eq!(report.to_json()["signer"], "Apple");
        assert!(text(&report).starts_with("security (/usr/bin/security, signed by Apple), the last "), "{}", text(&report));
        assert_eq!(json["jewels"][0]["name"], "Keychain");
        assert_eq!(json["sections"][0]["rows"][1]["detail"], "via curl");

        // a program nothing is recorded of has nothing to say
        let mut none = Tally::of(Some("nobody"));
        none.add(&exec("/usr/bin/git", &shell));
        let none = none.report(NOW, NOW, Path::new(NOWHERE));
        assert!(none.jewels.is_empty() && none.program.unwrap().1.is_empty());
    }

    /// One file's times in one program's report: each time the program or
    /// something under it touched that file, the latest first, with the
    /// process that did it and what was above it. Another file's, another
    /// program's and what is no jewel are not among them.
    #[test]
    fn a_files_times_are_each_time_the_program_touched_it() {
        let key = "/Users/ana/.ssh/id_ed25519";
        let at = |ts: &str, mut record: Value| {
            record["ts"] = json!(ts);
            record
        };
        let mut times = Times::of("claude", "~/.ssh/id_ed25519");
        let mut ssh = open("/usr/bin/ssh", true, key, &["/usr/bin/git", "/bin/zsh", CLAUDE, GHOSTTY, LAUNCHD]);
        ssh["process"]["command"] = json!("-T git@github.com");
        ssh["process"]["pid"] = json!(4242);
        times.add(&at("2026-11-30T15:00:01Z", ssh));
        times.add(&at("2026-11-30T15:00:03Z", touch("rename", "", CLAUDE, false, key, &["/bin/zsh", GHOSTTY])));
        times.add(&at("2026-11-30T15:00:02Z", open("/bin/cat", true, key, &["/bin/zsh", CLAUDE, GHOSTTY])));
        // another file, somebody else's doing, and a file that is no jewel
        times.add(&open("/usr/bin/ssh", true, "/Users/ana/.ssh/known_hosts", &[CLAUDE]));
        times.add(&open("/bin/cat", true, key, &["/bin/zsh", GHOSTTY]));
        times.add(&open("/bin/cat", true, "/Users/ana/notes.txt", &[CLAUDE]));
        // a file only closed, unchanged, was not touched
        times.add(&touch("close", "", CLAUDE, false, key, &[GHOSTTY]));
        let times = times.latest();
        assert_eq!(times.total, 3);
        let said: Vec<(&str, &str, &str)> = times
            .accesses
            .iter()
            .map(|a| (second(&a.ts), a.what, a.chain[0].0.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("2026-11-30T15:00:03", "written", "claude"),
                ("2026-11-30T15:00:02", "read", "cat"),
                ("2026-11-30T15:00:01", "read", "ssh"),
            ]
        );
        let json = times.to_json();
        assert_eq!(json["total"], 3);
        assert_eq!(json["times"][2]["by"], "ssh");
        assert_eq!(json["times"][2]["command"], "-T git@github.com");
        assert_eq!(json["times"][2]["pid"], 4242);
        let chain: Vec<&str> = json["times"][2]["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(chain, ["ssh", "git", "zsh", "claude", "Ghostty", "launchd"]);
        assert_eq!(json["times"][2]["chain"][0]["path"], "/usr/bin/ssh");
        let text = times.text();
        assert!(
            text.starts_with("claude touched ~/.ssh/id_ed25519 3 times, itself or through what it ran."),
            "{text}"
        );
        assert!(text.contains("  2026-11-30 15:00:01  read     claude > zsh > git > ssh\n"), "{text}");
        assert!(text.contains("  2026-11-30 15:00:03  written  claude\n"), "{text}");

        let none = Times::of("claude", "~/.aws/credentials").latest();
        assert_eq!(none.text(), "Nothing is recorded of claude touching ~/.aws/credentials in this range.\n");
    }

    /// A jewel that is kept on this Mac and that nothing touched is named
    /// with where it is, once, and one that is not here is left out.
    #[test]
    fn a_jewel_nothing_touched_is_named_too() {
        let home = tempfile::tempdir().unwrap();
        let exodus = "Library/Application Support/Exodus";
        for dir in [".ssh", ".aws", "Library/Keychains", ".electrum", exodus] {
            std::fs::create_dir_all(home.path().join(dir)).unwrap();
        }
        let mut tally = Tally::default();
        tally.add(&open(
            "/usr/bin/ssh",
            true,
            "/Users/ana/.ssh/id_ed25519",
            &["/bin/zsh"],
        ));
        let report = tally.report(NOW, NOW, home.path());
        let untouched: Vec<_> = report.untouched.iter().map(|u| (u.name, u.at)).collect();
        assert_eq!(
            untouched,
            [
                ("~/.aws", "~/.aws"),
                ("Keychain", "~/Library/Keychains"),
                ("Crypto wallets", "~/Library/Application Support/Exodus"),
            ]
        );
        let said = text(&report);
        assert!(said.starts_with("Your crown jewels, the last 1m: 1 of 4 read or written, by 1 program.\n\n  ~/.ssh\n    read     ssh "), "{said}");
        assert!(said.contains("\n  Untouched\n             ~/.aws                       \n             Keychain                     ~/Library/Keychains\n"), "{said}");
    }

    /// With nothing recorded the report says so, and how soon there will be.
    #[test]
    fn an_empty_lake_is_said_plainly() {
        let report = Tally::default().report(NOW, NOW, Path::new(NOWHERE));
        assert!(report.jewels.is_empty());
        assert!(text(&report).starts_with("Nothing is recorded yet."));
    }

    /// The terminal's report has each jewel's rankings cut to their first
    /// rows, with the count of the rest. The watching began with the first
    /// thing the sensor saw, not with an older prompt.
    #[test]
    fn the_terminal_shows_a_rankings_first_rows() {
        let mut tally = Tally::default();
        for n in 0..8 {
            tally.add(&open(
                &format!("/usr/libexec/daemon{n}"),
                true,
                "/Users/ana/Library/Keychains/login.keychain-db",
                &[LAUNCHD],
            ));
        }
        tally.add(&json!({
            "ts": "2026-11-22T09:00:00Z", "event": "prompt",
            "prompt": { "agent": "claude-code", "text": "x" },
            "process": { "path": "claude" }, "session": { "id": "7" },
        }));
        let report = tally.report(NOW, "2026-11-30T17:10:00Z", Path::new(NOWHERE));
        assert_eq!(report.since.as_deref(), Some(NOW), "not the prompt's time");
        let said = text(&report);
        assert!(said.starts_with(
            "Your crown jewels, the last 2h 10m: 1 of 1 read or written, by 8 programs.\n\n  Keychain\n    read     daemon0 "
        ), "{said}");
        assert!(said.contains("\n             and 2 more\n"), "{said}");
        assert!(said.ends_with(
            "`tangent report --program <name>` is what one of them did, and where it connected.\n"
        ));
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(ago(7_800), "2h 10m");
        assert_eq!(epoch("2026-11-26T18:05:12Z"), Some(1_795_716_312));
    }

    /// A record is counted once: from the lines not yet in a file, and from
    /// the files, and a line's file that is already among them is read there.
    #[tokio::test]
    async fn the_lake_is_read_with_the_lines_not_yet_in_a_file() {
        let lake = tempfile::tempdir().unwrap();
        let wal = lake.path().join("wal");
        std::fs::create_dir_all(&wal).unwrap();
        let line = |ts: &str, key: &str| {
            json!({
                "ts": ts, "event": "open", "access": "read",
                "file": format!("/Users/ana/.ssh/{key}"),
                "process": { "path": "/usr/bin/ssh", "platform": true },
                "lineage": [LAUNCHD],
            })
            .to_string()
        };
        // two whole lines, one from before the range, and one half written
        std::fs::write(
            wal.join("01A.bin"),
            format!(
                "{}\n{}\n{}\n{{\"ts\":\"2026-11-30T15",
                line(NOW, "id_a"),
                line(NOW, "id_b"),
                line("2026-11-01T00:00:00Z", "id_old")
            ),
        )
        .unwrap();
        std::fs::write(
            wal.join("01B.bin.sealed"),
            format!("{}\n", line(NOW, "id_c")),
        )
        .unwrap();
        let from = "2026-11-30T00:00:00Z";
        let tally = tally(lake.path(), from, Tally::default()).await.unwrap();
        let report = tally.report(from, from, Path::new(NOWHERE));
        assert_eq!(report.records, 3);
        assert_eq!(report.jewels[0].read, [row("ssh", "Apple", 3)]);
    }
}
