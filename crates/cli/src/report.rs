//! `tangent report`: what this Mac has been doing, in a few facts with the
//! programs named: which of them opened your keys, which talked to the most
//! hosts, what your busiest session started, what wrote to your AI agents'
//! files. It is read from the lake `tangent up` keeps, and no model is asked
//! anything: a fact is a count of records, and each row under it is a
//! program by name.
//!
//! A record is in the report from the moment the watcher has it. The lake's
//! Parquet files are sealed minutes after their records arrive, so the lines
//! of the files still being written are read too, as they are
//! ([`tangent_runtime::sinks::wal::unsealed_lines`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tangent_runtime::query;

/// The rows a fact shows in the terminal; the JSON has them all.
const SHOWN: usize = 6;

/// One program or place under a fact: its name, what is said of it, and the
/// count it is ranked by.
#[derive(Debug, PartialEq)]
pub struct Row {
    pub name: String,
    pub detail: String,
    pub count: u64,
}

/// One fact: a sentence with its number in it, a second that qualifies it,
/// and the programs it counted.
#[derive(Debug, PartialEq)]
pub struct Fact {
    /// Which fact it is, for a program that shows each its own way: `keys`,
    /// `network`, `session`, `agents`, `unsigned`, `startup`.
    pub kind: &'static str,
    pub headline: String,
    pub note: String,
    /// What the count beside each row is of.
    pub counted: &'static str,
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
    pub programs: u64,
    pub hosts: u64,
    pub facts: Vec<Fact>,
}

impl Report {
    /// The report for a program to read: the app shows it from this.
    pub fn to_json(&self) -> Value {
        let facts: Vec<Value> = self
            .facts
            .iter()
            .map(|fact| {
                let rows: Vec<Value> = fact
                    .rows
                    .iter()
                    .map(|r| json!({ "name": r.name, "detail": r.detail, "count": r.count }))
                    .collect();
                json!({
                    "kind": fact.kind, "headline": fact.headline, "note": fact.note,
                    "counted": fact.counted, "rows": rows,
                })
            })
            .collect();
        json!({
            "from": self.from, "to": self.to, "since": self.since,
            "records": self.records, "programs": self.programs, "hosts": self.hosts,
            "facts": facts,
        })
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

/// A path as a person names it: their home is `~`.
fn tilde(path: &str, home: &str) -> String {
    match path.strip_prefix(home) {
        Some(rest) if !home.is_empty() && (rest.is_empty() || rest.starts_with('/')) => {
            format!("~{rest}")
        }
        _ => path.to_string(),
    }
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

/// A command line's program, named: the line up to its first argument.
fn program_of_line(line: &str) -> String {
    // a path may have spaces in it, and an argument starts with one: the
    // longest start of the line that ends an app's binary, else its first word
    let binary = match line.find(".app/") {
        Some(_) => line.split(" -").next().unwrap_or(line),
        None => line.split(' ').next().unwrap_or(line),
    };
    program(binary)
}

/// Where a credential file is, as the report names the place: the login
/// Keychain by its name, and otherwise the directory under the home that
/// holds it (`~/.ssh`, `~/.config/gh`, `~/Library/Application Support/Google`).
fn place(file: &str, home: &str) -> String {
    let path = tilde(file, home);
    if path.starts_with("~/Library/Keychains/") {
        return "your login Keychain".to_string();
    }
    let parts: Vec<&str> = path.split('/').collect();
    let keep = match parts.as_slice() {
        ["~", "Library", "Application Support", _, _, ..] => 4,
        ["~", "Library" | ".config", _, _, ..] => 3,
        ["~", _, _, ..] => 2,
        _ => parts.len().saturating_sub(1).max(1),
    };
    parts[..keep.min(parts.len())].join("/")
}

/// `claude-code` as it is said: `Claude Code`.
fn agent(name: &str) -> String {
    name.split(['-', '_'])
        .filter(|word| !word.is_empty())
        .map(|word| {
            let mut letters = word.chars();
            let first = letters.next().map(|c| c.to_ascii_uppercase());
            first.into_iter().chain(letters).collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(" ")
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

fn fact(record: &Value, name: &str) -> bool {
    record["_facts"][name].as_bool().unwrap_or(false)
}

/// A program counted under a fact: how often, what it touched, and whether
/// it is one of Apple's own.
#[derive(Default)]
struct Seen {
    count: u64,
    what: BTreeSet<String>,
    apple: bool,
    /// Who started it, when that says more than its own name does: one of
    /// Apple's tools run from a terminal or by another program.
    by: Option<String>,
}

/// The records of a range, counted as each fact needs them.
#[derive(Default)]
pub struct Tally {
    home: String,
    records: u64,
    since: Option<String>,
    programs: BTreeSet<String>,
    /// Credential files: who opened what, and each place's openers.
    keys: BTreeMap<String, Seen>,
    places: BTreeMap<String, BTreeSet<String>>,
    /// Connections: each program's hosts, and how many it made.
    hosts: BTreeMap<String, BTreeSet<String>>,
    connections: u64,
    /// Sessions by id: what started them, the programs they ran, and the
    /// prompts an agent took in them.
    sessions: HashMap<String, Session>,
    /// Writes to an AI agent's settings, MCP servers, instructions or
    /// extensions.
    agents: BTreeMap<String, Seen>,
    unsigned: BTreeMap<String, Seen>,
    startup: BTreeMap<String, Seen>,
}

#[derive(Default)]
struct Session {
    entry: String,
    ran: BTreeMap<String, u64>,
    prompts: BTreeMap<String, u64>,
}

impl Tally {
    pub fn new(home: &str) -> Self {
        Self {
            home: home.trim_end_matches('/').to_string(),
            ..Self::default()
        }
    }

    /// Counts one record of the lake.
    pub fn add(&mut self, record: &Value) {
        let event = record["event"].as_str().unwrap_or_default();
        // the capture saying it is the capture is not something the Mac did
        if event.is_empty() || event == "monitor" {
            return;
        }
        self.records += 1;
        let path = record["process"]["path"].as_str().unwrap_or_default();
        let name = program(path);
        let apple = record["process"]["platform"].as_bool().unwrap_or(false);
        let session = record["session"]["id"].as_str().unwrap_or_default();
        if event == "prompt" {
            let who = agent(record["prompt"]["agent"].as_str().unwrap_or("an agent"));
            let held = self.sessions.entry(session.to_string()).or_default();
            *held.prompts.entry(who).or_default() += 1;
            return;
        }
        // A prompt is read from a transcript, with the time it was asked:
        // the watching began with the first thing the sensor saw.
        if let Some(ts) = record["ts"].as_str().map(second) {
            if self.since.as_deref().is_none_or(|first| ts < first) {
                self.since = Some(ts.to_string());
            }
        }
        if !name.is_empty() {
            self.programs.insert(name.clone());
        }
        // one of Apple's tools is named with who ran it: `security`, run by
        // Claude Code, is Claude Code's doing
        let by = record["parents"][0]
            .as_str()
            .map(program_of_line)
            .filter(|parent| apple && parent != "launchd" && *parent != name);
        let file = record["file"].as_str().unwrap_or_default();
        let seen = |under: &mut BTreeMap<String, Seen>, what: String| {
            let seen = under.entry(name.clone()).or_default();
            seen.count += 1;
            seen.what.insert(what);
            seen.apple = apple;
            if seen.by.is_none() {
                seen.by.clone_from(&by);
            }
        };
        if fact(record, "credentials") && !file.is_empty() {
            let place = place(file, &self.home);
            self.places
                .entry(place.clone())
                .or_default()
                .insert(name.clone());
            seen(&mut self.keys, place);
        }
        let agents = ["agent_settings", "agent_mcp", "agent_instructions"];
        if agents.iter().any(|f| fact(record, f)) && changes(record) && !file.is_empty() {
            seen(&mut self.agents, tilde(file, &self.home));
        }
        if fact(record, "persistence") && changes(record) && !file.is_empty() {
            seen(&mut self.startup, tilde(file, &self.home));
        }
        match event {
            "connect" => {
                let to = &record["connect"];
                let host = to["host"].as_str().or_else(|| to["dst"].as_str());
                if let Some(host) = host {
                    self.connections += 1;
                    self.hosts.entry(name).or_default().insert(host.to_string());
                }
            }
            "exec" => {
                let held = self.sessions.entry(session.to_string()).or_default();
                if held.entry.is_empty() {
                    held.entry = record["session"]["entry"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                }
                *held.ran.entry(name.clone()).or_default() += 1;
                if fact(record, "unsigned") || fact(record, "scratch_program") {
                    // by its path: two of a name in two directories are two
                    let started = record["parents"][0].as_str().map(program_of_line);
                    let seen = self.unsigned.entry(tilde(path, &self.home)).or_default();
                    seen.count += 1;
                    seen.by = started;
                }
            }
            _ => {}
        }
    }

    /// The facts the records hold, each left out when it counted nothing.
    pub fn facts(&self) -> Vec<Fact> {
        [
            self.keys_fact(),
            self.network_fact(),
            self.session_fact(),
            self.agents_fact(),
            self.unsigned_fact(),
            self.startup_fact(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn keys_fact(&self) -> Option<Fact> {
        // the place the most programs opened is the sentence
        let (place, openers) = self
            .places
            .iter()
            .max_by_key(|(place, openers)| (openers.len(), std::cmp::Reverse(*place)))?;
        let others: Vec<String> = openers
            .iter()
            .filter(|name| !self.keys[*name].apple)
            .cloned()
            .collect();
        let note = match others.len() {
            0 => "All of them are Apple's own.".to_string(),
            n if n == openers.len() => "None of them is Apple's own.".to_string(),
            _ => format!("{} among them; the rest are Apple's own.", listed(&others)),
        };
        Some(Fact {
            kind: "keys",
            headline: format!("{} opened {place}", count(openers.len() as u64, "program")),
            note,
            counted: "times",
            rows: rows(&self.keys, |seen| {
                let places = listed(&seen.what.iter().cloned().collect::<Vec<_>>());
                let places = places.replace("your login Keychain", "login Keychain");
                match &seen.by {
                    Some(by) => format!("{places} · run by {by}"),
                    None => places,
                }
            }),
        })
    }

    fn network_fact(&self) -> Option<Fact> {
        let (top, most) = self
            .hosts
            .iter()
            .max_by_key(|(name, hosts)| (hosts.len(), std::cmp::Reverse(*name)))?;
        let all: BTreeSet<&String> = self.hosts.values().flatten().collect();
        let mut rows: Vec<Row> = self
            .hosts
            .iter()
            .map(|(name, hosts)| {
                // the hosts with a name first: an address says less
                let (named, bare): (Vec<&String>, Vec<&String>) = hosts.iter().partition(|h| {
                    h.contains(|c: char| c.is_ascii_alphabetic()) && !h.contains(':')
                });
                let some: Vec<String> = named.into_iter().chain(bare).cloned().collect();
                Row {
                    name: name.clone(),
                    detail: listed(&some),
                    count: hosts.len() as u64,
                }
            })
            .collect();
        rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        Some(Fact {
            kind: "network",
            headline: format!("{top} talked to {}", count(most.len() as u64, "host")),
            note: format!(
                "{} made {} to {} in all.",
                count(self.hosts.len() as u64, "program"),
                count(self.connections, "connection"),
                count(all.len() as u64, "host"),
            ),
            counted: "hosts",
            rows,
        })
    }

    fn session_fact(&self) -> Option<Fact> {
        let ran = |s: &Session| s.ran.values().sum::<u64>();
        let busiest = self
            .sessions
            .values()
            .filter(|s| ran(s) > 0)
            .max_by_key(|s| (ran(s), std::cmp::Reverse(&s.entry)))?;
        let prompts: Vec<String> = busiest
            .prompts
            .iter()
            .map(|(who, n)| format!("{who} took {} in it", count(*n, "prompt")))
            .collect();
        let mut rows: Vec<Row> = busiest
            .ran
            .iter()
            .map(|(name, n)| Row {
                name: name.clone(),
                detail: String::new(),
                count: *n,
            })
            .collect();
        rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        Some(Fact {
            kind: "session",
            headline: format!(
                "Your {} session started {}",
                program(&busiest.entry),
                count(ran(busiest), "program")
            ),
            note: match prompts.is_empty() {
                true => String::new(),
                false => format!("{}.", prompts.join(", and ")),
            },
            counted: "times",
            rows,
        })
    }

    fn agents_fact(&self) -> Option<Fact> {
        let n = self.agents.len() as u64;
        let headline = match self.agents.keys().next() {
            None => return None,
            Some(only) if n == 1 => format!("{only} wrote to your AI agents' own files"),
            Some(_) => format!("{} wrote to your AI agents' own files", count(n, "program")),
        };
        Some(Fact {
            kind: "agents",
            headline,
            note: "Their settings, MCP servers and instructions: what an agent runs, connects to and obeys."
                .to_string(),
            counted: "writes",
            rows: rows(&self.agents, files),
        })
    }

    fn unsigned_fact(&self) -> Option<Fact> {
        let n = self.unsigned.len() as u64;
        (n > 0).then(|| Fact {
            kind: "unsigned",
            headline: format!(
                "{} with no signature, or from a temporary directory, ran",
                count(n, "program")
            ),
            note: String::new(),
            counted: "times",
            rows: {
                let mut rows: Vec<Row> = self
                    .unsigned
                    .iter()
                    .map(|(path, seen)| {
                        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
                        Row {
                            name: name.to_string(),
                            detail: match &seen.by {
                                Some(by) => format!("{dir} · started by {by}"),
                                None => dir.to_string(),
                            },
                            count: seen.count,
                        }
                    })
                    .collect();
                rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
                rows
            },
        })
    }

    fn startup_fact(&self) -> Option<Fact> {
        let n = self.startup.len() as u64;
        (n > 0).then(|| Fact {
            kind: "startup",
            headline: format!("{} wrote a file that runs on its own", count(n, "program")),
            note: "At login, in every shell, on every git command, or in CI on every push."
                .to_string(),
            counted: "writes",
            rows: rows(&self.startup, files),
        })
    }

    pub fn report(&self, from: &str, to: &str) -> Report {
        let hosts: BTreeSet<&String> = self.hosts.values().flatten().collect();
        Report {
            from: from.to_string(),
            to: to.to_string(),
            since: self.since.as_ref().map(|first| format!("{first}Z")),
            records: self.records,
            programs: self.programs.len() as u64,
            hosts: hosts.len() as u64,
            facts: self.facts(),
        }
    }
}

/// The files a program wrote, as a row says them.
fn files(seen: &Seen) -> String {
    listed(&seen.what.iter().cloned().collect::<Vec<_>>())
}

/// The programs counted under a fact, the most often first.
fn rows(under: &BTreeMap<String, Seen>, detail: impl Fn(&Seen) -> String) -> Vec<Row> {
    let mut rows: Vec<Row> = under
        .iter()
        .map(|(name, seen)| Row {
            name: name.clone(),
            detail: detail(seen),
            count: seen.count,
        })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    rows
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

/// The report as the terminal has it.
pub fn text(report: &Report) -> String {
    let mut out = String::new();
    let Some(since) = &report.since else {
        return "Nothing is recorded yet. `tangent up` starts watching this Mac, and the first facts\n\
                are here within a minute of it.\n"
            .to_string();
    };
    let watched = epoch(&report.to)
        .zip(epoch(since))
        .map_or(0, |(to, since)| to - since);
    let _ = writeln!(
        out,
        "This Mac, the last {}: {} recorded, from {} and to {}.",
        ago(watched),
        count(report.records, "event"),
        count(report.programs, "program"),
        count(report.hosts, "host"),
    );
    for fact in &report.facts {
        let _ = writeln!(out, "\n  {}", fact.headline);
        if !fact.note.is_empty() {
            let _ = writeln!(out, "  {}", fact.note);
        }
        for row in fact.rows.iter().take(SHOWN) {
            let _ = writeln!(
                out,
                "      {:<26} {:<58} {:>6}",
                fit(&row.name, 26),
                fit(&row.detail, 58),
                grouped(row.count)
            );
        }
        if fact.rows.len() > SHOWN {
            let _ = writeln!(out, "      and {} more", fact.rows.len() - SHOWN);
        }
    }
    if report.facts.is_empty() {
        out.push_str("\nNothing in it is worth a line yet.\n");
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

/// Counts the records of `lake` (a `rolling_file` sink's directory, with
/// `logs` and `wal` in it) from `from` on.
///
/// The lines not yet in a Parquet file are read first and the files listed
/// after, and a line's file that has arrived among them by then is read
/// there instead: so a record is counted once, in whichever it is found.
pub async fn tally(lake: &Path, from: &str, home: &str) -> Result<Tally> {
    let mut tally = Tally::new(home);
    let within = |record: &Value| {
        let ts = record["ts"].as_str();
        ts.is_some_and(|ts| second(ts) >= second(from))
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
            tally.add(&record);
        }
    }
    if files.is_empty() {
        return Ok(tally);
    }
    let rows = query::run(&query::Query {
        tables: files
            .iter()
            .map(|f| format!("lake={}", f.display()))
            .collect(),
        views: Vec::new(),
        sql: format!(
            "SELECT record FROM lake WHERE ts >= to_timestamp('{}')",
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
        if let Some(Ok(record)) = record {
            tally.add(&record);
        }
    }
    Ok(tally)
}

/// `tangent report [--last SPAN] [--json]`.
pub async fn run(last: &str, json: bool) -> Result<()> {
    let span = tangent_runtime::sources::poll::duration_ms(last)
        .filter(|ms| *ms > 0 && last.ends_with(|c: char| c.is_ascii_lowercase()))
        .with_context(|| format!("--last {last:?}: want a span with its unit (1h, 1d, 7d)"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let to = crate::status::format_rfc3339(now);
    let from = crate::status::format_rfc3339(now.saturating_sub(span as u64 / 1000));
    let lake = crate::watch::data_dir("mac")?.join("lake");
    let home = std::env::var("HOME").unwrap_or_default();
    let report = tally(&lake, &from, &home).await?.report(&from, &to);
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

    const HOME: &str = "/Users/ana";
    /// When the tests' records are from.
    const NOW: &str = "2026-11-30T15:00:00Z";

    fn open(path: &str, platform: bool, file: &str, parent: &str) -> Value {
        json!({
            "ts": "2026-11-30T15:00:00Z", "event": "open", "access": "read", "file": file,
            "_facts": { "credentials": true },
            "process": { "path": path, "platform": platform },
            "parents": [parent],
            "session": { "id": "1", "entry": path },
        })
    }

    fn fact_of<'a>(facts: &'a [Fact], kind: &str) -> &'a Fact {
        facts.iter().find(|f| f.kind == kind).unwrap()
    }

    /// A program is named for the app it is in, a version's file for what
    /// it is a version of, and anything else by its file.
    #[test]
    fn a_program_is_named_as_a_person_names_it() {
        let chrome = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/158.0/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper";
        assert_eq!(program(chrome), "Google Chrome");
        assert_eq!(
            program("/Users/ana/.local/share/claude/versions/2.1.330"),
            "claude"
        );
        assert_eq!(program("/usr/bin/security"), "security");
        assert_eq!(
            program_of_line(
                "/Applications/Ghostty.app/Contents/MacOS/ghostty --working-directory=/tmp"
            ),
            "Ghostty"
        );
        assert_eq!(
            program_of_line("/opt/homebrew/bin/tmux new -s work"),
            "tmux"
        );
        assert_eq!(agent("claude-code"), "Claude Code");
    }

    /// The keys fact is about the place the most programs opened, names
    /// the ones that are not Apple's, and says who ran an Apple tool.
    #[test]
    fn the_keys_fact_names_who_opened_them() {
        let keychain = "/Users/ana/Library/Keychains/login.keychain-db";
        let mut tally = Tally::new(HOME);
        tally.add(&open(
            "/usr/libexec/accountsd",
            true,
            keychain,
            "/sbin/launchd",
        ));
        tally.add(&open(
            "/usr/libexec/accountsd",
            true,
            keychain,
            "/sbin/launchd",
        ));
        tally.add(&open(
            "/Applications/Spotify.app/Contents/MacOS/Spotify",
            false,
            keychain,
            "/sbin/launchd",
        ));
        tally.add(&open(
            "/usr/bin/security",
            true,
            "/Users/ana/Library/Keychains/login.keychain-db.sb-1",
            "/Users/ana/.local/share/claude/versions/2.1.330 --resume",
        ));
        tally.add(&open(
            "/usr/bin/ssh",
            true,
            "/Users/ana/.ssh/id_ed25519",
            "/bin/zsh",
        ));
        let facts = tally.facts();
        let keys = fact_of(&facts, "keys");
        assert_eq!(keys.headline, "3 programs opened your login Keychain");
        assert_eq!(keys.note, "Spotify among them; the rest are Apple's own.");
        assert_eq!(
            keys.rows[0],
            Row {
                name: "accountsd".into(),
                detail: "login Keychain".into(),
                count: 2
            }
        );
        let security = keys.rows.iter().find(|r| r.name == "security").unwrap();
        assert_eq!(security.detail, "login Keychain · run by claude");
        let ssh = keys.rows.iter().find(|r| r.name == "ssh").unwrap();
        assert_eq!(ssh.detail, "~/.ssh · run by zsh");
    }

    /// The network fact is the program with the most hosts, and counts a
    /// host once however often it was connected to.
    #[test]
    fn the_network_fact_counts_each_programs_hosts() {
        let connect = |path: &str, host: Value| {
            json!({
                "ts": "2026-11-30T15:00:00Z", "event": "connect", "connect": host,
                "process": { "path": path }, "session": { "id": "2" },
            })
        };
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
        let mut tally = Tally::new(HOME);
        for host in ["a.example", "b.example", "a.example"] {
            tally.add(&connect(
                chrome,
                json!({ "host": host, "dst": "192.0.2.1" }),
            ));
        }
        tally.add(&connect(chrome, json!({ "dst": "2001:db8::1" })));
        tally.add(&connect("/usr/bin/curl", json!({ "host": "a.example" })));
        let report = tally.report(NOW, NOW);
        let network = fact_of(&report.facts, "network");
        assert_eq!(network.headline, "Google Chrome talked to 3 hosts");
        assert_eq!(
            network.note,
            "2 programs made 5 connections to 3 hosts in all."
        );
        assert_eq!(
            network.rows[0].detail,
            "a.example, b.example and 2001:db8::1"
        );
        assert_eq!(report.hosts, 3);
    }

    /// The session fact is the session that started the most programs,
    /// with the prompts an agent took in it.
    #[test]
    fn the_session_fact_is_the_busiest_session() {
        let exec = |session: &str, path: &str| {
            json!({
                "ts": "2026-11-30T15:00:00Z", "event": "exec",
                "process": { "path": path },
                "session": { "id": session, "entry": "/opt/homebrew/Cellar/tmux/3.6a/bin/tmux" },
            })
        };
        let mut tally = Tally::new(HOME);
        for path in ["/usr/bin/git", "/usr/bin/git", "/bin/ls"] {
            tally.add(&exec("7", path));
        }
        tally.add(&exec("8", "/bin/ls"));
        tally.add(&json!({
            "ts": "2026-11-22T09:00:00Z", "event": "prompt",
            "prompt": { "agent": "claude-code", "text": "x" },
            "process": { "path": "claude" }, "session": { "id": "7" },
        }));
        let report = tally.report(NOW, NOW);
        assert_eq!(report.since.as_deref(), Some(NOW), "not the prompt's time");
        let facts = report.facts;
        let session = fact_of(&facts, "session");
        assert_eq!(session.headline, "Your tmux session started 3 programs");
        assert_eq!(session.note, "Claude Code took 1 prompt in it.");
        assert_eq!(
            session.rows[0],
            Row {
                name: "git".into(),
                detail: String::new(),
                count: 2
            }
        );
    }

    /// A program with no signature is a row by its name, with where it is
    /// and who started it.
    #[test]
    fn an_unsigned_program_is_named_with_where_it_is() {
        let mut tally = Tally::new(HOME);
        tally.add(&json!({
            "ts": NOW, "event": "exec", "_facts": { "unsigned": true },
            "process": { "path": "/Users/ana/Downloads/setup" },
            "parents": ["/bin/zsh -l"], "session": { "id": "4", "entry": "/bin/zsh" },
        }));
        let facts = tally.facts();
        let unsigned = fact_of(&facts, "unsigned");
        assert_eq!(
            unsigned.rows[0],
            Row {
                name: "setup".into(),
                detail: "~/Downloads · started by zsh".into(),
                count: 1
            }
        );
    }

    /// A write to an agent's settings is counted and a read of them is not,
    /// and the same of a file that starts on its own.
    #[test]
    fn only_a_write_to_an_agents_files_is_counted() {
        let touch = |event: &str, access: &str, facts: Value, file: &str| {
            json!({
                "ts": "2026-11-30T15:00:00Z", "event": event, "access": access, "file": file,
                "_facts": facts,
                "process": { "path": "/usr/bin/python3" }, "session": { "id": "3" },
            })
        };
        let settings = "/Users/ana/.claude/settings.json";
        let mut tally = Tally::new(HOME);
        tally.add(&touch(
            "open",
            "read",
            json!({ "agent_settings": true }),
            settings,
        ));
        assert!(tally.facts().iter().all(|f| f.kind != "agents"));
        tally.add(&touch(
            "open",
            "write",
            json!({ "agent_settings": true }),
            settings,
        ));
        tally.add(&touch(
            "create",
            "",
            json!({ "persistence": true }),
            "/Users/ana/Library/LaunchAgents/com.example.plist",
        ));
        let facts = tally.facts();
        let agents = fact_of(&facts, "agents");
        assert_eq!(
            agents.headline,
            "python3 wrote to your AI agents' own files"
        );
        assert_eq!(agents.rows[0].detail, "~/.claude/settings.json");
        let startup = fact_of(&facts, "startup");
        assert_eq!(
            startup.headline,
            "1 program wrote a file that runs on its own"
        );
        assert_eq!(
            startup.rows[0].detail,
            "~/Library/LaunchAgents/com.example.plist"
        );
    }

    /// With nothing recorded the report says so, and how soon there will be.
    #[test]
    fn an_empty_lake_is_said_plainly() {
        let report = Tally::new(HOME).report(NOW, NOW);
        assert!(report.facts.is_empty());
        assert!(text(&report).starts_with("Nothing is recorded yet."));
    }

    /// The terminal's report has each fact's sentence, its rows cut to
    /// their columns, and the count of the rows it left out.
    #[test]
    fn the_terminal_shows_a_facts_first_rows() {
        let mut tally = Tally::new(HOME);
        for n in 0..8 {
            tally.add(&open(
                &format!("/usr/libexec/daemon{n}"),
                true,
                "/Users/ana/Library/Keychains/login.keychain-db",
                "/sbin/launchd",
            ));
        }
        let said = text(&tally.report(NOW, "2026-11-30T17:10:00Z"));
        assert!(said.starts_with(
            "This Mac, the last 2h 10m: 8 events recorded, from 8 programs and to 0 hosts.\n"
        ));
        assert!(said.contains(
            "\n  8 programs opened your login Keychain\n  All of them are Apple's own.\n"
        ));
        assert!(said.contains("      daemon0 "));
        assert!(said.contains("      and 2 more\n"));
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
        let line = |host: &str| {
            json!({
                "ts": "2026-11-30T15:00:00Z", "event": "connect", "connect": { "host": host },
                "process": { "path": "/usr/bin/curl" }, "session": { "id": "1" },
            })
            .to_string()
        };
        let old = json!({
            "ts": "2026-11-01T00:00:00Z", "event": "connect", "connect": { "host": "old.example" },
            "process": { "path": "/usr/bin/curl" }, "session": { "id": "1" },
        });
        // two whole lines, one from before the range, and one half written
        std::fs::write(
            wal.join("01A.bin"),
            format!(
                "{}\n{}\n{old}\n{{\"ts\":\"2026-11-30T15",
                line("a.example"),
                line("b.example")
            ),
        )
        .unwrap();
        std::fs::write(
            wal.join("01B.bin.sealed"),
            format!("{}\n", line("c.example")),
        )
        .unwrap();
        let from = "2026-11-30T00:00:00Z";
        let tally = tally(lake.path(), from, HOME).await.unwrap();
        let report = tally.report(from, from);
        assert_eq!((report.records, report.hosts), (3, 3));
    }
}
