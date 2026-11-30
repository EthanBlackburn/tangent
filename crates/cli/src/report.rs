//! `tangent report`: who touched this Mac's crown jewels. A crown jewel is
//! something of its owner's worth taking or changing: the login Keychain,
//! SSH keys, a cloud's credentials, a browser's passwords and cookies, a
//! wallet, an AI agent's transcripts, and the files an agent is steered by.
//! The macos pack lists them (`packs/macos/src/paths.rs`), and this reads
//! the same list.
//!
//! For each jewel something touched, the report names the programs: which
//! opened the Keychain and which of them are not Apple's, what read the SSH
//! keys and who ran it, what changed an agent's MCP servers. The jewels
//! that are on this Mac and that nothing opened are named too. No model is
//! asked anything: a fact is a count of the lake's records.
//!
//! A record is in the report from the moment the watcher has it. The lake's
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

/// The rows a fact shows in the terminal; the JSON has them all.
const SHOWN: usize = 6;

/// One program under a jewel: its name, what it opened there and who ran
/// it, and how often.
#[derive(Debug, PartialEq)]
pub struct Row {
    pub name: String,
    pub detail: String,
    pub count: u64,
}

/// One jewel that was touched: a sentence with its number in it, a second
/// that qualifies it, and the programs it counted.
#[derive(Debug, PartialEq)]
pub struct Fact {
    /// What kind of jewel, for a program that shows each its own way:
    /// `keys`, `transcripts`, `agents`.
    pub kind: &'static str,
    pub jewel: &'static str,
    pub headline: String,
    pub note: String,
    pub rows: Vec<Row>,
}

/// A jewel that is on this Mac and that nothing opened.
#[derive(Debug, PartialEq)]
pub struct Untouched {
    pub name: &'static str,
    /// Where it is kept, `~` the home.
    pub at: &'static str,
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
    pub facts: Vec<Fact>,
    pub untouched: Vec<Untouched>,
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
                    "kind": fact.kind, "jewel": fact.jewel, "headline": fact.headline,
                    "note": fact.note, "rows": rows,
                })
            })
            .collect();
        let untouched: Vec<Value> = self
            .untouched
            .iter()
            .map(|u| json!({ "name": u.name, "at": u.at }))
            .collect();
        json!({
            "from": self.from, "to": self.to, "since": self.since,
            "records": self.records, "programs": self.programs,
            "facts": facts, "untouched": untouched,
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

/// A path as a person names it: their home is `~`, as the pack has it.
fn tilde(path: &str) -> String {
    paths::home(path).map_or_else(|| path.to_string(), |(_, tilde)| tilde)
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

/// A file of a jewel as a row names it: under the place the jewel is kept,
/// by its name there (`id_ed25519` of `~/.ssh`), and otherwise whole.
fn within(file: &str) -> String {
    let path = tilde(file);
    let kept = paths::kept().find_map(|(_, at)| path.strip_prefix(at)?.strip_prefix('/'));
    match kept {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => path,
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

/// What is said of a jewel's group: its kind, and what a program did to it
/// that is worth a line. A credential or a transcript opened at all is: it
/// is read to be taken. An agent's settings, MCP servers and instructions
/// are read by every agent that starts, and it is a change to them that
/// steers one. The rest of the pack's groups are not jewels.
fn said(group: Group) -> Option<(&'static str, &'static str, bool)> {
    match group {
        Group::Credentials => Some(("keys", "opened", false)),
        Group::State => Some(("transcripts", "opened", false)),
        Group::Settings | Group::Mcp | Group::Instructions => Some(("agents", "changed", true)),
        Group::Extensions | Group::Persistence => None,
    }
}

/// A program counted under a jewel: how often, which of its files, and
/// whether the program is one of Apple's own.
#[derive(Default)]
struct Seen {
    count: u64,
    files: BTreeSet<String>,
    apple: bool,
    /// Who started it, when that says more than its own name does: one of
    /// Apple's tools run from a terminal or by another program.
    by: Option<String>,
}

/// A jewel something touched, and the programs that did.
struct Touched {
    group: Group,
    programs: BTreeMap<String, Seen>,
}

/// The records of a range, counted by the jewel each touched.
#[derive(Default)]
pub struct Tally {
    records: u64,
    since: Option<String>,
    jewels: BTreeMap<&'static str, Touched>,
}

impl Tally {
    /// Counts one record of the lake.
    pub fn add(&mut self, record: &Value) {
        let event = record["event"].as_str().unwrap_or_default();
        // The capture saying it is the capture is not something the Mac
        // did, and a prompt is read from a transcript with the time it was
        // asked: the watching began with the first thing the sensor saw.
        if matches!(event, "" | "monitor" | "prompt") {
            return;
        }
        self.records += 1;
        if let Some(ts) = record["ts"].as_str().map(second) {
            if self.since.as_deref().is_none_or(|first| ts < first) {
                self.since = Some(ts.to_string());
            }
        }
        let file = record["file"].as_str().unwrap_or_default();
        let Some((jewel, group)) = paths::jewel(file) else {
            return;
        };
        let Some((_, _, only_changes)) = said(group) else {
            return;
        };
        if only_changes && !changes(record) {
            return;
        }
        let name = program(record["process"]["path"].as_str().unwrap_or_default());
        let apple = record["process"]["platform"].as_bool().unwrap_or(false);
        // One of Apple's tools is named with who ran it: `security`, run by
        // Claude Code, is Claude Code's doing. That is the nearest program
        // above it of another name: a shell is started by a shell.
        let above = record["parents"].as_array().into_iter().flatten();
        let by = above
            .filter_map(|line| line.as_str().map(program_of_line))
            .find(|parent| *parent != name)
            .filter(|parent| apple && parent != "launchd");
        let touched = self.jewels.entry(jewel).or_insert_with(|| Touched {
            group,
            programs: BTreeMap::new(),
        });
        let seen = touched.programs.entry(name).or_default();
        seen.count += 1;
        seen.files.insert(within(file));
        seen.apple = apple;
        if seen.by.is_none() {
            seen.by = by;
        }
    }

    /// A fact for each jewel touched: the keys first, and among them the
    /// ones the most programs that are not Apple's opened.
    pub fn facts(&self) -> Vec<Fact> {
        let others = |t: &Touched| t.programs.values().filter(|s| !s.apple).count();
        let mut touched: Vec<(&&'static str, &Touched)> = self.jewels.iter().collect();
        touched.sort_by_key(|(name, t)| {
            let kind = said(t.group).map_or("", |(kind, ..)| kind);
            let order = ["keys", "transcripts", "agents"]
                .iter()
                .position(|k| *k == kind);
            (
                order,
                std::cmp::Reverse(others(t)),
                std::cmp::Reverse(t.programs.len()),
                **name,
            )
        });
        touched
            .into_iter()
            .filter_map(|(jewel, t)| fact(jewel, t))
            .collect()
    }

    /// The report of what was counted, with the jewels kept under `home`
    /// that nothing touched.
    pub fn report(&self, from: &str, to: &str, home: &Path) -> Report {
        let mut untouched: Vec<Untouched> = Vec::new();
        for (name, at) in paths::kept() {
            let found = home.join(at.trim_start_matches("~/")).exists();
            let said = self.jewels.contains_key(name) || untouched.iter().any(|u| u.name == name);
            if found && !said {
                untouched.push(Untouched { name, at });
            }
        }
        let programs: BTreeSet<&String> = self
            .jewels
            .values()
            .flat_map(|t| t.programs.keys())
            .collect();
        Report {
            from: from.to_string(),
            to: to.to_string(),
            since: self.since.as_ref().map(|first| format!("{first}Z")),
            records: self.records,
            programs: programs.len() as u64,
            facts: self.facts(),
            untouched,
        }
    }
}

/// What is said of one jewel and the programs that touched it.
fn fact(jewel: &'static str, touched: &Touched) -> Option<Fact> {
    let (kind, did, _) = said(touched.group)?;
    let n = touched.programs.len();
    let others: Vec<String> = touched
        .programs
        .iter()
        .filter(|(_, seen)| !seen.apple)
        .map(|(name, _)| name.clone())
        .collect();
    // who ran the ones that are Apple's, each once
    let ran: BTreeSet<&String> = touched
        .programs
        .values()
        .filter_map(|s| s.by.as_ref())
        .collect();
    let ran: Vec<String> = ran.into_iter().cloned().collect();
    let (headline, note) = match touched.programs.iter().next() {
        Some((only, seen)) if n == 1 => (
            format!("Only {only} {did} your {jewel}"),
            match (seen.apple, &seen.by) {
                (true, Some(by)) => format!("It is Apple's own, run by {by}."),
                (true, None) => "It is Apple's own.".to_string(),
                (false, _) => String::new(),
            },
        ),
        _ => (
            format!("{} {did} your {jewel}", count(n as u64, "program")),
            match others.len() {
                0 if !ran.is_empty() => {
                    format!("All of them are Apple's own, run by {}.", listed(&ran))
                }
                0 => "All of them are Apple's own.".to_string(),
                o if o == n => "None of them is Apple's own.".to_string(),
                _ => format!("{} among them; the rest are Apple's own.", listed(&others)),
            },
        ),
    };
    let mut rows: Vec<Row> = touched
        .programs
        .iter()
        .map(|(name, seen)| {
            let files = listed(&seen.files.iter().cloned().collect::<Vec<_>>());
            Row {
                name: name.clone(),
                detail: match &seen.by {
                    Some(by) => format!("{files} · run by {by}"),
                    None => files,
                },
                count: seen.count,
            }
        })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    Some(Fact {
        kind,
        jewel,
        headline,
        note,
        rows,
    })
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
        return "Nothing is recorded yet. `tangent up` starts watching this Mac, and within a minute\n\
                of it this says which programs open your keys.\n"
            .to_string();
    };
    let watched = epoch(&report.to)
        .zip(epoch(since))
        .map_or(0, |(to, since)| to - since);
    let (touched, all) = (
        report.facts.len(),
        report.facts.len() + report.untouched.len(),
    );
    let _ = writeln!(
        out,
        "Your crown jewels, the last {}: {touched} of {all} opened or changed, by {}.",
        ago(watched),
        count(report.programs, "program"),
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
    if !report.untouched.is_empty() {
        let _ = writeln!(
            out,
            "\n  Nothing opened {}",
            match report.untouched.len() {
                1 => "this one".to_string(),
                n => format!("these {n}"),
            }
        );
        for jewel in &report.untouched {
            let _ = writeln!(out, "      {:<26} {}", jewel.name, jewel.at);
        }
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
pub async fn tally(lake: &Path, from: &str) -> Result<Tally> {
    let mut tally = Tally::default();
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
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let report = tally(&lake, &from).await?.report(&from, &to, &home);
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

    fn touch(
        event: &str,
        access: &str,
        path: &str,
        platform: bool,
        file: &str,
        parent: &str,
    ) -> Value {
        json!({
            "ts": NOW, "event": event, "access": access, "file": file,
            "process": { "path": path, "platform": platform },
            "parents": [parent],
            "session": { "id": "1", "entry": path },
        })
    }

    fn open(path: &str, platform: bool, file: &str, parent: &str) -> Value {
        touch("open", "read", path, platform, file, parent)
    }

    fn fact_of<'a>(facts: &'a [Fact], jewel: &str) -> &'a Fact {
        facts.iter().find(|f| f.jewel == jewel).unwrap()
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
    }

    /// Each jewel opened is a fact of its own: how many programs, which of
    /// them are not Apple's, each program's files there and who ran it.
    #[test]
    fn each_jewel_names_who_opened_it() {
        let keychain = "/Users/ana/Library/Keychains/login.keychain-db";
        let launchd = "/sbin/launchd";
        let git = "/usr/bin/git fetch";
        let mut tally = Tally::default();
        tally.add(&open("/usr/libexec/accountsd", true, keychain, launchd));
        tally.add(&open("/usr/libexec/accountsd", true, keychain, launchd));
        let spotify = "/Applications/Spotify.app/Contents/MacOS/Spotify";
        tally.add(&open(spotify, false, keychain, launchd));
        let claude = "/Users/ana/.local/share/claude/versions/2.1.330 --resume";
        tally.add(&open("/usr/bin/security", true, keychain, claude));
        tally.add(&open(
            "/usr/bin/ssh",
            true,
            "/Users/ana/.ssh/id_ed25519",
            git,
        ));
        tally.add(&open(
            "/usr/bin/ssh",
            true,
            "/Users/ana/.ssh/known_hosts",
            git,
        ));
        let hosts = "/Users/ana/.config/gh/hosts.yml";
        tally.add(&open("/opt/homebrew/bin/gh", false, hosts, "/bin/zsh"));
        // not a jewel: counted as a record and no more
        tally.add(&open("/bin/cat", true, "/Users/ana/notes.txt", "/bin/zsh"));
        let report = tally.report(NOW, NOW, Path::new(NOWHERE));
        assert_eq!((report.records, report.programs), (8, 5));
        let names: Vec<_> = report.facts.iter().map(|f| f.jewel).collect();
        assert_eq!(
            names,
            ["login Keychain", "GitHub CLI token", "SSH keys"],
            "the most programs that are not Apple's first, then the most programs"
        );

        let keys = fact_of(&report.facts, "login Keychain");
        assert_eq!(keys.kind, "keys");
        assert_eq!(keys.headline, "3 programs opened your login Keychain");
        assert_eq!(keys.note, "Spotify among them; the rest are Apple's own.");
        assert_eq!(
            keys.rows[0],
            Row {
                name: "accountsd".into(),
                detail: "login.keychain-db".into(),
                count: 2
            }
        );
        let security = keys.rows.iter().find(|r| r.name == "security").unwrap();
        assert_eq!(security.detail, "login.keychain-db · run by claude");

        let ssh = fact_of(&report.facts, "SSH keys");
        assert_eq!(ssh.headline, "Only ssh opened your SSH keys");
        assert_eq!(ssh.note, "It is Apple's own, run by git.");
        assert_eq!(
            ssh.rows[0].detail,
            "id_ed25519 and known_hosts · run by git"
        );
        assert_eq!(ssh.rows[0].count, 2);

        let gh = fact_of(&report.facts, "GitHub CLI token");
        assert_eq!(gh.headline, "Only gh opened your GitHub CLI token");
        assert_eq!(gh.note, "");
    }

    /// An agent's transcripts are a jewel when opened. Its settings, MCP
    /// servers and instructions are one when changed, and a read of them is
    /// not. What runs on its own, and an agent's plugins, are not reported.
    #[test]
    fn an_agents_files_are_jewels_when_changed() {
        let python = "/usr/bin/python3";
        let launchd = "/sbin/launchd";
        let settings = "/Users/ana/.claude/settings.json";
        let agent = "/Users/ana/Library/LaunchAgents/x.plist";
        let plugin = "/Users/ana/.claude/plugins/x.json";
        let mut tally = Tally::default();
        tally.add(&touch("open", "read", python, true, settings, launchd));
        tally.add(&touch("create", "", python, true, agent, launchd));
        tally.add(&touch("open", "write", python, true, plugin, launchd));
        assert!(tally.facts().is_empty());

        tally.add(&touch("open", "write", python, true, settings, launchd));
        let mcp = "/Users/ana/.claude.json";
        tally.add(&touch("rename", "", python, true, mcp, launchd));
        // a shell under a shell under the agent is the agent's
        let transcript = "/Users/ana/.claude/projects/-x/abc.jsonl";
        let mut read = open("/bin/zsh", true, transcript, "/bin/zsh -c cat");
        read["parents"] = json!([
            "/bin/zsh -c cat",
            "/Users/ana/.local/share/claude/versions/2.1.330"
        ]);
        tally.add(&read);
        tally.add(&open("/bin/cat", true, transcript, "/bin/zsh"));
        let facts = tally.facts();
        let kinds: Vec<_> = facts.iter().map(|f| (f.kind, f.jewel)).collect();
        assert_eq!(
            kinds,
            [
                ("transcripts", "AI agents' transcripts"),
                ("agents", "AI agents' MCP servers"),
                ("agents", "AI agents' settings and hooks"),
            ]
        );
        assert_eq!(
            fact_of(&facts, "AI agents' settings and hooks").headline,
            "Only python3 changed your AI agents' settings and hooks"
        );
        assert_eq!(
            facts[0].headline,
            "2 programs opened your AI agents' transcripts"
        );
        assert_eq!(
            facts[0].note,
            "All of them are Apple's own, run by claude and zsh."
        );
        assert_eq!(
            facts[0].rows[1].detail,
            "~/.claude/projects/-x/abc.jsonl · run by claude"
        );
    }

    /// A jewel that is kept on this Mac and that nothing opened is named
    /// with where it is, once, and one that is not here is left out.
    #[test]
    fn a_jewel_nothing_opened_is_named_too() {
        let home = tempfile::tempdir().unwrap();
        let exodus = "Library/Application Support/Exodus";
        for dir in [".ssh", ".aws", ".config/gh", ".electrum", exodus] {
            std::fs::create_dir_all(home.path().join(dir)).unwrap();
        }
        let mut tally = Tally::default();
        let key = "/Users/ana/.ssh/id_ed25519";
        tally.add(&open("/usr/bin/ssh", true, key, "/bin/zsh"));
        let report = tally.report(NOW, NOW, home.path());
        let untouched: Vec<_> = report.untouched.iter().map(|u| (u.name, u.at)).collect();
        assert_eq!(
            untouched,
            [
                ("AWS credentials", "~/.aws"),
                ("GitHub CLI token", "~/.config/gh"),
                ("crypto wallets", "~/Library/Application Support/Exodus"),
            ]
        );
        let said = text(&report);
        assert!(
            said.starts_with(
                "Your crown jewels, the last 1m: 1 of 4 opened or changed, by 1 program.\n"
            ),
            "{said}"
        );
        assert!(
            said.contains("\n  Nothing opened these 3\n      AWS credentials            ~/.aws\n"),
            "{said}"
        );
    }

    /// With nothing recorded the report says so, and how soon there will be.
    #[test]
    fn an_empty_lake_is_said_plainly() {
        let report = Tally::default().report(NOW, NOW, Path::new(NOWHERE));
        assert!(report.facts.is_empty());
        assert!(text(&report).starts_with("Nothing is recorded yet."));
    }

    /// The terminal's report has each jewel's sentence, its rows cut to
    /// their columns, and the count of the rows it left out. The watching
    /// began with the first thing the sensor saw, not with an older prompt.
    #[test]
    fn the_terminal_shows_a_jewels_first_rows() {
        let mut tally = Tally::default();
        for n in 0..8 {
            tally.add(&open(
                &format!("/usr/libexec/daemon{n}"),
                true,
                "/Users/ana/Library/Keychains/login.keychain-db",
                "/sbin/launchd",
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
            "Your crown jewels, the last 2h 10m: 1 of 1 opened or changed, by 8 programs.\n"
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
        let line = |ts: &str, key: &str| {
            json!({
                "ts": ts, "event": "open", "access": "read",
                "file": format!("/Users/ana/.ssh/{key}"),
                "process": { "path": "/usr/bin/ssh", "platform": true },
                "session": { "id": "1" },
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
        let tally = tally(lake.path(), from).await.unwrap();
        let report = tally.report(from, from, Path::new(NOWHERE));
        assert_eq!(report.records, 3);
        assert_eq!(report.facts[0].rows[0].detail, "id_a, id_b and id_c");
    }
}
