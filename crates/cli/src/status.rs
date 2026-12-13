//! Live watch status written atomically to `status.json` inside the pipeline
//! directory (`~/.local/share/tangent/mac/status.json` for a Mac's watch).
//!
//! Read by the macOS menu bar app (`Tangent.app`) via kqueue and by
//! `tangent status` so both show the same live counts, model info, recent
//! alerts, and permission errors without polling logs or talking to the
//! runtime over IPC.

use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

/// Status file name inside a watch directory.
pub const FILE: &str = "status.json";

/// Maximum number of recent upheld alerts kept in `status.json`.
const MAX_RECENT: usize = 5;

/// One upheld alert (`malicious` or `unresolved`) surfaced to the menu bar and
/// `tangent status`.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertSummary {
    pub ts: String,
    pub verdict: String,
    pub subject: String,
    pub who: String,
    pub summary: String,
    pub finding: String,
    pub check: String,
    pub feedback_file: Option<String>,
    pub feedback_line: Option<Value>,
}

impl AlertSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "ts": self.ts,
            "verdict": self.verdict,
            "subject": self.subject,
            "who": self.who,
            "summary": self.summary,
            "finding": self.finding,
            "check": self.check,
            "feedback_file": self.feedback_file,
            "feedback_line": self.feedback_line,
        })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Some(Self {
            ts: s("ts"),
            verdict: s("verdict"),
            subject: s("subject"),
            who: s("who"),
            summary: s("summary"),
            finding: s("finding"),
            check: s("check"),
            feedback_file: v
                .get("feedback_file")
                .and_then(Value::as_str)
                .map(str::to_string),
            feedback_line: v.get("feedback_line").filter(|x| !x.is_null()).cloned(),
        })
    }

    /// Parses an upheld review record from `reviews.ndjson`.
    pub fn from_review(record: &Value, dir: &Path) -> Option<Self> {
        let is_review = record.get("reviewed").is_some()
            || record.get("source").and_then(Value::as_str) == Some("macos_review");
        if !is_review {
            return None;
        }
        let verdict = record
            .pointer("/review/verdict")
            .and_then(Value::as_str)
            .unwrap_or("");
        if verdict != "malicious" && verdict != "unresolved" {
            return None;
        }
        let finding = clean_text(
            record
                .pointer("/review/explanation")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let check = clean_text(
            record
                .pointer("/review/check")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let who = record
            .pointer("/_norm/actor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| record.pointer("/session/entry").and_then(Value::as_str))
            .unwrap_or("");
        let subject = record
            .pointer("/session/entry")
            .and_then(Value::as_str)
            .and_then(|entry| entry.rsplit('/').next())
            .filter(|s| !s.is_empty())
            .unwrap_or(who);
        let ts = record
            .get("ts")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mac = record.get("source").and_then(Value::as_str) == Some("macos_review");
        let (feedback_file, feedback_line) = if mac {
            (
                Some(dir.join("feedback.ndjson").display().to_string()),
                Some(json!({
                    "source": "macos_feedback",
                    "session": record.get("session"),
                    "judge": record.pointer("/judge/warrants_investigation"),
                    "review": record.pointer("/review/verdict"),
                    "reviewed": record.get("ts"),
                })),
            )
        } else {
            (None, None)
        };
        Some(Self {
            ts,
            verdict: verdict.to_string(),
            subject: clean_text(subject),
            who: clean_text(who),
            summary: first_sentence(&finding, 100),
            finding,
            check,
            feedback_file,
            feedback_line,
        })
    }
}

/// Snapshot of a running or stopped `tangent watch` pipeline.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub state: String,
    pub pid: Option<u32>,
    pub started_at: Option<String>,
    pub updated_at: String,
    pub mode: String,
    pub models: String,
    pub checked: u64,
    pub flagged: u64,
    pub pending: u64,
    pub alerts: u64,
    pub recent_alerts: Vec<AlertSummary>,
    pub error: Option<String>,
    pub needs_fda: bool,
    pub auth_error: Option<String>,
    /// How long the models take in this run, in seconds, each the median
    /// and the 95th percentile, None until there is one: the judge a
    /// request, and an alert from flagged to its review's verdict, its wait
    /// for a reviewer included.
    pub judge_seconds: Option<(f64, f64)>,
    pub review_seconds: Option<(f64, f64)>,
    /// This run's tokens, what they cost and how fast sessions are checked
    /// ([`usage`]), None until a model has answered.
    pub usage: Option<Value>,
    /// The sessions not yet judged ([`underway`]): still being gathered, or
    /// with the judge. None until there has been one.
    pub underway: Option<Value>,
    /// How much comes in and whether the judge keeps up with it ([`flow`]).
    /// None until the watch has run a moment.
    pub flow: Option<Value>,
    /// Why the judge's model does not answer, while it is down: the error
    /// of the request that found it so. None while it answers.
    pub model_down: Option<String>,
    /// Whether every model has answered the check a run sends each as it
    /// starts. Until then nothing says the models can be reached.
    pub models_answer: bool,
}

impl Snapshot {
    pub fn to_json(&self) -> Value {
        let recent: Vec<Value> = self
            .recent_alerts
            .iter()
            .map(AlertSummary::to_json)
            .collect();
        json!({
            "state": self.state,
            "pid": self.pid,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "mode": self.mode,
            "models": self.models,
            "checked": self.checked,
            "flagged": self.flagged,
            "pending": self.pending,
            "alerts": self.alerts,
            "recent_alerts": recent,
            "error": self.error,
            "needs_fda": self.needs_fda,
            "auth_error": self.auth_error,
            "judge_seconds": self.judge_seconds.map(|(p50, p95)| json!({"p50": p50, "p95": p95})),
            "review_seconds": self.review_seconds.map(|(p50, p95)| json!({"p50": p50, "p95": p95})),
            "usage": self.usage,
            "underway": self.underway,
            "flow": self.flow,
            "model_down": self.model_down,
            "models_answer": self.models_answer,
        })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let u = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
        let recent_alerts = v
            .get("recent_alerts")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(AlertSummary::from_json).collect())
            .unwrap_or_default();
        Some(Self {
            state: s("state"),
            pid: v.get("pid").and_then(Value::as_u64).map(|n| n as u32),
            started_at: v
                .get("started_at")
                .and_then(Value::as_str)
                .map(str::to_string),
            updated_at: s("updated_at"),
            mode: s("mode"),
            models: s("models"),
            checked: u("checked"),
            flagged: u("flagged"),
            pending: u("pending"),
            alerts: u("alerts"),
            recent_alerts,
            error: v.get("error").and_then(Value::as_str).map(str::to_string),
            needs_fda: v.get("needs_fda").and_then(Value::as_bool).unwrap_or(false),
            auth_error: v
                .get("auth_error")
                .and_then(Value::as_str)
                .map(str::to_string),
            judge_seconds: spread(v.get("judge_seconds")),
            review_seconds: spread(v.get("review_seconds")),
            usage: v.get("usage").filter(|u| u.is_object()).cloned(),
            underway: v.get("underway").filter(|u| u.is_object()).cloned(),
            flow: v.get("flow").filter(|u| u.is_object()).cloned(),
            model_down: v
                .get("model_down")
                .and_then(Value::as_str)
                .map(str::to_string),
            models_answer: v.get("models_answer").and_then(Value::as_bool).unwrap_or(false),
        })
    }
}

/// A `{"p50", "p95"}` as its pair.
fn spread(v: Option<&Value>) -> Option<(f64, f64)> {
    let v = v?;
    Some((v.get("p50")?.as_f64()?, v.get("p95")?.as_f64()?))
}

/// The median and the 95th percentile of `seconds`, each the nearest one
/// there is, to a tenth of a second; None of none.
pub fn percentiles(seconds: &[f64]) -> Option<(f64, f64)> {
    let mut sorted = seconds.to_vec();
    sorted.sort_by(f64::total_cmp);
    let at = |p: f64| {
        let rank = (p * sorted.len() as f64).ceil() as usize;
        (sorted[rank.clamp(1, sorted.len()) - 1] * 10.0).round() / 10.0
    };
    (!sorted.is_empty()).then(|| (at(0.5), at(0.95)))
}

/// Shared handle used by `watch.rs` (`Ready` layer + lifecycle) and `follow.rs`
/// to keep `status.json` atomically up to date.
#[derive(Clone)]
pub struct Tracker {
    inner: Arc<Mutex<TrackerInner>>,
}

struct TrackerInner {
    dir: PathBuf,
    snapshot: Snapshot,
    /// What the judge's and the reviewer's answers last said of their
    /// credentials, from `Follow`.
    answered: Option<String>,
    /// What a request that is being tried again was refused for. A judge
    /// that is refused tries for minutes before it answers at all, and until
    /// then there is no answer to read it from.
    refused: Option<String>,
    /// When `usage` was last written for its own sake: it changes with
    /// every request, and is written at most every [`USAGE_EVERY`].
    usage_written: Option<std::time::Instant>,
    /// When `underway` was last written: it changes with every record.
    underway_written: Option<std::time::Instant>,
    /// When `flow` was last written: its rates change with every record.
    flow_written: Option<std::time::Instant>,
}

const UNDERWAY_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

/// How many sessions underway are named; the rest are counted.
const UNDERWAY_NAMED: usize = 40;

/// What the sessions in hand were called while they were gathered, by
/// session and window, for the moment each is with the judge.
static NAMES: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
const NAMES_KEPT: usize = 2000;

/// The app a path is inside, by its outermost bundle: `Google Chrome` for
/// one of Chrome's helpers.
fn app_of(path: &str) -> Option<&str> {
    let (before, _) = path.split_once(".app/")?;
    before.rsplit('/').next().filter(|name| !name.is_empty())
}

/// A path's last part.
fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// What a person would call a session, from its first record: what was
/// asked of an agent, the job launchd started, the shell and the terminal
/// it is in, or the app. None where the record says no more than the
/// session's entry does.
///
/// A session's entry is whatever was launched first, which is seldom what
/// a person would name it by: launchd starts every service through
/// `xpcproxy`, and a terminal tab is a shell.
pub fn called(first: &Value) -> Option<String> {
    let text = |ptr: &str| first.pointer(ptr).and_then(Value::as_str).filter(|s| !s.is_empty());
    let entry = base(text("/session/entry").unwrap_or(""));
    // an agent's turn is what was asked for
    if let Some(asked) = text("/prompt/text") {
        let agent = match text("/prompt/agent") {
            Some("claude-code") | None => "Claude Code",
            Some(other) => other,
        };
        let asked: String = asked.split_whitespace().collect::<Vec<_>>().join(" ");
        return Some(format!("{agent}: {asked}"));
    }
    let path = text("/process/path").unwrap_or("");
    // launchd's job, by the name it was started under
    if base(path) == "xpcproxy" {
        let job = first.pointer("/exec/args/1").and_then(Value::as_str)?;
        // an instance's number says nothing of what the job is
        let numbered = |part: &&str| part.len() == 36 && part.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit());
        let short: Vec<&str> = job.split('.').filter(|part| !numbered(part)).collect();
        // `com.apple.screencaptureui.agent` is `screencaptureui.agent`
        let short = if short.len() > 2 { short[2..].join(".") } else { job.to_string() };
        return Some(short);
    }
    let app = app_of(path).or_else(|| text("/responsible").and_then(app_of));
    // an agent's turn whose prompt is not this record: where it runs
    if text("/session/turn").is_some() {
        return Some(match app {
            Some(app) => format!("Agent turn in {app}"),
            None => format!("Agent turn ({entry})"),
        });
    }
    // a program by its name (a shell, tmux) is called with what it runs
    // in; an app's entry is its signing identifier, and its name says more
    let entry = entry.trim_start_matches('-');
    if entry.contains('.') {
        return app.filter(|app| !app.eq_ignore_ascii_case(entry)).map(str::to_string);
    }
    let within = app.or_else(|| text("/responsible").map(base))?;
    (!within.eq_ignore_ascii_case(entry)).then(|| format!("{entry} in {within}"))
}

/// The sessions the pipeline has in hand and has not judged, for the app:
/// how many are still being gathered (`grouping`) and how many are with the
/// judge (`judging`), and the latest of them by name. A session is one
/// group of `sessions`' open groups, or what `judge` is asking about of one
/// session's window: a long one is summed up in parts, each a request, and
/// is one session here.
pub fn underway(
    held: &[tangent_runtime::underway::Underway],
    sessions: &str,
    judge: &str,
) -> Value {
    use tangent_runtime::underway::Stage;
    let mut named: Vec<(SystemTime, Value)> = Vec::new();
    let (mut grouping, mut judging) = (0u64, 0u64);
    let mut seen = std::collections::HashSet::new();
    for h in held {
        let stage = match h.stage {
            Stage::Grouping if &*h.node == sessions => "grouping",
            Stage::Asking if &*h.node == judge => "judging",
            _ => continue,
        };
        let session = &h.record["session"];
        if !seen.insert((
            stage,
            session["id"].to_string(),
            session["window"].to_string(),
        )) {
            continue;
        }
        match h.stage {
            Stage::Grouping => grouping += 1,
            Stage::Asking => judging += 1,
            Stage::Waiting => {}
        }
        // a group's records so far, or the events its summary counts
        let events = match h.stage {
            Stage::Grouping | Stage::Waiting => h.records as u64,
            Stage::Asking => session["events"].as_u64().unwrap_or(1),
        };
        let since = h
            .since
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // what it is called: worked out from its first record while it is
        // gathered, and kept for when only its summary is in hand
        let key = format!("{}\t{}", session["id"], session["window"]);
        let name = {
            let mut names = NAMES.lock().unwrap();
            if names.len() > NAMES_KEPT {
                names.clear();
            }
            match h.stage {
                Stage::Asking => names.get(&key).cloned(),
                _ => {
                    let name = called(&h.record);
                    if let Some(name) = &name {
                        names.insert(key, name.clone());
                    }
                    name
                }
            }
        };
        named.push((
            h.since,
            json!({
                "stage": stage,
                "id": session["id"],
                "entry": session["entry"],
                "name": name,
                "window": session["window"],
                "events": events,
                "since": format_rfc3339(since),
            }),
        ));
    }
    named.sort_by(|a, b| b.0.cmp(&a.0));
    let sessions: Vec<Value> = named
        .into_iter()
        .take(UNDERWAY_NAMED)
        .map(|(_, v)| v)
        .collect();
    json!({"grouping": grouping, "judging": judging, "sessions": sessions})
}

/// How long the oldest session not yet judged may have waited before the
/// judge is said to be behind. A session waits the seconds its request
/// takes, and a review's length when one model does both: past this, more
/// is coming in than the model answers.
pub const BEHIND_AFTER: std::time::Duration = std::time::Duration::from_secs(120);

/// What the rates are taken over, and the least of it there is a rate for.
const RATES_OVER: std::time::Duration = std::time::Duration::from_secs(60);
const RATES_LEAST: std::time::Duration = std::time::Duration::from_secs(10);
const FLOW_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// The last minute's counts of the records read, the sessions judged and
/// the events the kernel dropped, each as it stood when it was added: what
/// their rates are worked out from.
#[derive(Default)]
pub struct Rates(std::collections::VecDeque<(std::time::Instant, [u64; 3])>);

impl Rates {
    /// `records` read, sessions `judged` and events `dropped` in all, as
    /// of `at`.
    pub fn add(&mut self, at: std::time::Instant, records: u64, judged: u64, dropped: u64) {
        self.0.push_back((at, [records, judged, dropped]));
        // the first kept is the latest that is a minute old
        while self.0.len() > 2 && at.duration_since(self.0[1].0) >= RATES_OVER {
            self.0.pop_front();
        }
    }

    /// Records read, sessions judged and events dropped, each a minute,
    /// over the last minute or what there is of it; None of under
    /// [`RATES_LEAST`].
    pub fn per_minute(&self) -> Option<[f64; 3]> {
        let (first, last) = (self.0.front()?, self.0.back()?);
        let span = last.0.duration_since(first.0);
        (span >= RATES_LEAST).then(|| {
            let minutes = span.as_secs_f64() / 60.0;
            [0, 1, 2].map(|i| last.1[i].saturating_sub(first.1[i]) as f64 / minutes)
        })
    }
}

/// How much comes in and whether the judge keeps up with it, for the app
/// and `tangent health`: the records read and the sessions judged, each a
/// minute (`rates`, None until there is a rate), how many sessions wait to
/// be judged (`waiting`), how long the oldest of them has (`behind_seconds`),
/// and whether that is longer than [`BEHIND_AFTER`] (`behind`). And what
/// never came in: the events the kernel dropped because the sensor's reader
/// was too slow to take them, a minute and in all this run (`dropped`).
///
/// A session waits from the moment its group closes at `sessions`, which is
/// when a judge that took no time would have answered, until its walk is
/// over: behind its key's session before it, in a worker's queue, for a
/// place with the model, and for the answer. A pipeline that gathers no
/// sessions has none of those, and what waits is what `judge` is asking
/// about, from when it reached it.
pub fn flow(
    held: &[tangent_runtime::underway::Underway],
    sessions: &str,
    judge: &str,
    now: SystemTime,
    rates: Option<[f64; 3]>,
    dropped: u64,
) -> Value {
    use tangent_runtime::underway::Stage;
    let closed: Vec<SystemTime> = held
        .iter()
        .filter(|h| h.stage == Stage::Waiting && &*h.node == sessions)
        .map(|h| h.since)
        .collect();
    let (waiting, oldest) = if closed.is_empty() {
        let mut asked = std::collections::HashMap::new();
        for h in held {
            if h.stage == Stage::Asking && &*h.node == judge {
                let session = &h.record["session"];
                let since = asked
                    .entry((session["id"].to_string(), session["window"].to_string()))
                    .or_insert(h.since);
                *since = h.since.min(*since);
            }
        }
        (asked.len(), asked.values().min().copied())
    } else {
        (closed.len(), closed.iter().min().copied())
    };
    let behind_seconds = oldest
        .and_then(|since| now.duration_since(since).ok())
        .map_or(0, |d| d.as_secs());
    let tenth = |n: f64| (n * 10.0).round() / 10.0;
    json!({
        "records_per_minute": rates.map(|r| tenth(r[0])),
        "judged_per_minute": rates.map(|r| tenth(r[1])),
        "dropped_per_minute": rates.map(|r| tenth(r[2])),
        "dropped": dropped,
        "waiting": waiting,
        "behind_seconds": behind_seconds,
        "behind": behind_seconds > BEHIND_AFTER.as_secs(),
    })
}

const USAGE_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// What the models were asked and what it cost, an hour at a time, kept in
/// the watch's directory so that a day's cost is what was measured and not
/// the first minutes of a run stretched to a day. An hour is the hours
/// since 1970, and has only the time a watch was running in it.
pub struct Ledger {
    path: PathBuf,
    hours: std::collections::BTreeMap<u64, Hour>,
    saved: std::time::Instant,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Hour {
    cost: f64,
    tokens: f64,
    checked: f64,
    /// The seconds of the hour a watch was running.
    seconds: f64,
}

/// The last day as the ledger has it: what was spent and checked over the
/// `hours` a watch was running in it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Day {
    pub cost: f64,
    pub tokens: f64,
    pub checked: f64,
    pub hours: f64,
}

const LEDGER: &str = "usage-hours.json";
const LEDGER_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
/// The hours kept: two days.
const LEDGER_HOURS: u64 = 48;

impl Ledger {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(LEDGER);
        let read: Option<Value> = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let mut hours = std::collections::BTreeMap::new();
        for (hour, of) in read
            .as_ref()
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let n = |k: &str| of.get(k).and_then(Value::as_f64).unwrap_or(0.0);
            if let Ok(hour) = hour.parse() {
                hours.insert(
                    hour,
                    Hour {
                        cost: n("cost"),
                        tokens: n("tokens"),
                        checked: n("checked"),
                        seconds: n("seconds"),
                    },
                );
            }
        }
        Self {
            path,
            hours,
            saved: std::time::Instant::now(),
        }
    }

    /// Adds what was spent and checked in the `seconds` just gone to hour
    /// `hour`, and writes the ledger every [`LEDGER_EVERY`].
    pub fn add(&mut self, hour: u64, cost: f64, tokens: f64, checked: f64, seconds: f64) {
        let of = self.hours.entry(hour).or_default();
        of.cost += cost;
        of.tokens += tokens;
        of.checked += checked;
        of.seconds += seconds;
        self.hours.retain(|h, _| h + LEDGER_HOURS > hour);
        if self.saved.elapsed() >= LEDGER_EVERY {
            self.saved = std::time::Instant::now();
            let out: serde_json::Map<String, Value> = self
                .hours
                .iter()
                .map(|(h, of)| {
                    (
                        h.to_string(),
                        json!({"cost": of.cost, "tokens": of.tokens, "checked": of.checked, "seconds": of.seconds}),
                    )
                })
                .collect();
            let tmp = self.path.with_extension("json.tmp");
            if fs::write(&tmp, Value::Object(out).to_string()).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
    }

    /// The 24 hours up to `hour`.
    pub fn day(&self, hour: u64) -> Day {
        let mut day = Day::default();
        for of in self
            .hours
            .range(hour.saturating_sub(23)..=hour)
            .map(|(_, of)| of)
        {
            day.cost += of.cost;
            day.tokens += of.tokens;
            day.checked += of.checked;
            day.hours += of.seconds / 3600.0;
        }
        day
    }
}

/// The hour it is, in hours since 1970.
pub fn hour_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 3600)
}

/// The shortest time a day's figures are worked out from.
const MEASURED_LEAST: f64 = 5.0 / 60.0;

/// The tokens, cost and rate `status.json` has. `nodes` is each inference
/// node's name and this run's totals; `day` the last 24 hours as the
/// [`Ledger`] measured them, restarts included.
///
/// - `tokens`: every token of this run's requests.
/// - `output_tokens_per_second`: by node, its output tokens over the time
///   its requests took, in this run.
/// - `measured_hours`: how much of the last 24 hours a watch was running,
///   which the rest are worked out from once it is five minutes; until
///   then they are left out and `measuring_seconds_left` says how long.
/// - `tokens_per_activity`, `cost_per_activity`: over the sessions checked,
///   the judge's requests and the reviews together.
/// - `cost_per_day`: USD at the providers' listed prices, what was spent
///   in the measured hours brought to 24. `priced` is false when a model
///   has no listed price, and then the costs are left out.
/// - `activities_per_second`, `activities_per_day`: sessions checked, at
///   the measured hours' rate.
pub fn usage(nodes: &[(&str, tangent_runtime::InferenceTotals)], day: &Day) -> Option<Value> {
    let requests: u64 = nodes.iter().map(|(_, t)| t.requests).sum();
    if requests == 0 {
        return None;
    }
    let tokens: u64 = nodes.iter().map(|(_, t)| t.tokens.all()).sum();
    let priced = nodes.iter().all(|(_, t)| t.unpriced == 0);
    let measured = day.hours >= MEASURED_LEAST;
    let per = |n: f64| (measured && day.checked > 0.0).then(|| n / day.checked);
    let a_day = |n: f64| measured.then(|| n / day.hours * 24.0);
    let speed: serde_json::Map<String, Value> = nodes
        .iter()
        .filter(|(_, t)| t.seconds > 0.0)
        .map(|(name, t)| (name.to_string(), json!(t.tokens.output as f64 / t.seconds)))
        .collect();
    Some(json!({
        "tokens": tokens,
        "output_tokens_per_second": speed,
        "measured_hours": day.hours,
        // how long until there is enough to work a day out from
        "measuring_seconds_left": (!measured).then(|| ((MEASURED_LEAST - day.hours) * 3600.0).ceil()),
        "tokens_per_activity": per(day.tokens),
        "priced": priced,
        "cost_per_day": a_day(day.cost).filter(|_| priced),
        "cost_per_activity": per(day.cost).filter(|_| priced),
        "activities_per_second": a_day(day.checked).map(|n| n / 86400.0),
        "activities_per_day": a_day(day.checked),
    }))
}

impl Tracker {
    /// Creates a new status tracker in `dir` with `state = "starting"`,
    /// seeding recent alerts from any existing `reviews.ndjson`.
    pub fn start(dir: &Path, mode: &str, models: &str) -> Self {
        let now = now_rfc3339();
        let seeded = seed_recent(dir);
        // A watch that ended on an error is started again by launchd every
        // few seconds until what it lacks is given. What it lacked is said
        // until this one is watching, so the menu bar does not go from
        // "Needs Full Disk Access" to "Starting" and back each time.
        let (error, needs_fda) = match read(dir) {
            Some(last) if last.state == "error" => (last.error, last.needs_fda),
            _ => (None, false),
        };
        let snapshot = Snapshot {
            state: "starting".to_string(),
            pid: Some(std::process::id()),
            started_at: Some(now.clone()),
            updated_at: now,
            mode: mode.to_string(),
            models: models.to_string(),
            checked: 0,
            flagged: 0,
            pending: 0,
            alerts: 0,
            recent_alerts: seeded,
            error,
            needs_fda,
            auth_error: None,
            judge_seconds: None,
            review_seconds: None,
            usage: None,
            underway: None,
            flow: None,
            model_down: None,
            models_answer: false,
        };
        let tracker = Self {
            inner: Arc::new(Mutex::new(TrackerInner {
                dir: dir.to_path_buf(),
                snapshot,
                answered: None,
                refused: None,
                usage_written: None,
                underway_written: None,
                flow_written: None,
            })),
        };
        tracker.flush();
        tracker
    }

    /// Marks the pipeline live once the sensor/pipeline starts. What a
    /// model refused this run for is still said: each model is checked as
    /// the run starts, which may be before the sensor has, and one that
    /// refuses is asked nothing more that would say it again.
    pub fn set_watching(&self) {
        let mut g = self.inner.lock().unwrap();
        g.snapshot.state = "watching".to_string();
        g.snapshot.error = None;
        g.snapshot.needs_fda = false;
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// Updates or clears the current provider authentication/billing error
    /// (401/403, invalid API key, expired AWS SSO token) observed on live
    /// judge or review calls.
    pub fn set_auth_error(&self, err: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        g.answered = err;
        Self::say_auth(&mut g);
    }

    /// What the judge's request, which is being tried again, was refused
    /// for, or `None` once the judge has answered.
    pub fn set_refused(&self, err: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        g.refused = err;
        Self::say_auth(&mut g);
    }

    /// `auth_error` is what an answer said, or else what a request still
    /// being tried was refused for. It is written when it changes.
    fn say_auth(g: &mut TrackerInner) {
        let err = g.answered.clone().or_else(|| g.refused.clone());
        if g.snapshot.auth_error == err {
            return;
        }
        g.snapshot.auth_error = err;
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// How long the models take ([`percentiles`]): written when either
    /// has changed.
    pub fn set_timing(&self, judge: Option<(f64, f64)>, review: Option<(f64, f64)>) {
        let mut g = self.inner.lock().unwrap();
        if (g.snapshot.judge_seconds, g.snapshot.review_seconds) == (judge, review) {
            return;
        }
        g.snapshot.judge_seconds = judge;
        g.snapshot.review_seconds = review;
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// This run's tokens, cost and rate ([`usage`]): written with whatever
    /// is written next, and for its own sake every [`USAGE_EVERY`].
    pub fn set_usage(&self, usage: Option<Value>) {
        let mut g = self.inner.lock().unwrap();
        if g.snapshot.usage == usage {
            return;
        }
        g.snapshot.usage = usage;
        if g.usage_written.is_some_and(|at| at.elapsed() < USAGE_EVERY) {
            return;
        }
        g.usage_written = Some(std::time::Instant::now());
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// The sessions not yet judged ([`underway`]): written when they have
    /// changed, at most every [`UNDERWAY_EVERY`].
    pub fn set_underway(&self, underway: Value) {
        let mut g = self.inner.lock().unwrap();
        if g.snapshot.underway.as_ref() == Some(&underway) {
            return;
        }
        if g.underway_written
            .is_some_and(|at| at.elapsed() < UNDERWAY_EVERY)
        {
            return;
        }
        g.snapshot.underway = Some(underway);
        g.underway_written = Some(std::time::Instant::now());
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// How much comes in and whether the judge keeps up ([`flow`]): written
    /// at once when the judge falls behind or catches up, and otherwise
    /// when it has changed, at most every [`FLOW_EVERY`].
    pub fn set_flow(&self, flow: Value) {
        let mut g = self.inner.lock().unwrap();
        if g.snapshot.flow.as_ref() == Some(&flow) {
            return;
        }
        let behind = |v: Option<&Value>| v.and_then(|v| v["behind"].as_bool()).unwrap_or(false);
        let turned = behind(g.snapshot.flow.as_ref()) != behind(Some(&flow));
        if !turned && g.flow_written.is_some_and(|at| at.elapsed() < FLOW_EVERY) {
            return;
        }
        g.snapshot.flow = Some(flow);
        g.flow_written = Some(std::time::Instant::now());
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// Why the judge's model does not answer, or `None` once it does again.
    pub fn set_down(&self, why: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        if g.snapshot.model_down == why {
            return;
        }
        g.snapshot.model_down = why;
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// Every model answered its check.
    pub fn set_answering(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.snapshot.models_answer {
            return;
        }
        g.snapshot.models_answer = true;
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// Updates counts and appends any new upheld alerts from `Follow`.
    pub fn update(&self, checked: u64, flagged: u64, pending: u64, new_alerts: Vec<AlertSummary>) {
        let mut g = self.inner.lock().unwrap();
        let changed = g.snapshot.checked != checked
            || g.snapshot.flagged != flagged
            || g.snapshot.pending != pending
            || !new_alerts.is_empty();
        if !changed {
            return;
        }
        g.snapshot.checked = checked;
        g.snapshot.flagged = flagged;
        g.snapshot.pending = pending;
        for alert in new_alerts {
            g.snapshot.alerts += 1;
            g.snapshot.recent_alerts.insert(0, alert);
            g.snapshot.recent_alerts.truncate(MAX_RECENT);
        }
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// Records clean shutdown (`state = "stopped"`).
    pub fn set_stopped(&self) {
        let mut g = self.inner.lock().unwrap();
        g.snapshot.state = "stopped".to_string();
        g.snapshot.pid = None;
        g.snapshot.pending = 0;
        // A watch that was stopped has no error: one left here from before
        // is what `tangent up` and the menu bar would take for today's.
        g.snapshot.error = None;
        g.snapshot.needs_fda = false;
        g.snapshot.auth_error = None;
        g.answered = None;
        g.refused = None;
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// Records a fatal startup/runtime error (`state = "error"`), flagging
    /// whether it looks like missing macOS Full Disk Access.
    pub fn set_error(&self, err: &str) {
        let mut g = self.inner.lock().unwrap();
        g.snapshot.state = "error".to_string();
        g.snapshot.pid = None;
        g.snapshot.pending = 0;
        g.snapshot.error = Some(err.to_string());
        g.snapshot.needs_fda = looks_like_fda(err);
        g.snapshot.updated_at = now_rfc3339();
        write_atomic(&g.dir, &g.snapshot);
    }

    /// The error this watch ended on, when it did.
    pub fn failed(&self) -> Option<String> {
        let g = self.inner.lock().unwrap();
        match g.snapshot.state.as_str() {
            "error" => g.snapshot.error.clone(),
            _ => None,
        }
    }

    fn flush(&self) {
        let g = self.inner.lock().unwrap();
        write_atomic(&g.dir, &g.snapshot);
    }
}

/// Reads `status.json` from `dir`, if present and valid.
pub fn read(dir: &Path) -> Option<Snapshot> {
    let text = fs::read_to_string(dir.join(FILE)).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    Snapshot::from_json(&value)
}

/// Whether `err` indicates macOS Full Disk Access has not been granted yet.
/// The sensor names it when that is what it lacks, as the daemon or under
/// sudo. "Operation not permitted" alone is any refusal by macOS, of a file
/// or a socket as much as of this.
pub fn looks_like_fda(err: &str) -> bool {
    err.to_ascii_lowercase().contains("full disk access")
}

/// Whether a judge or review error indicates rejected, expired, or missing
/// provider credentials (e.g. HTTP 401/403, revoked API key, expired AWS SSO).
pub fn looks_like_auth_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    [
        "401",
        "403",
        "unauthorized",
        "authentication_error",
        "authentication error",
        "invalid x-api-key",
        "invalid_api_key",
        "incorrect api key",
        "api key not valid",
        "expiredtoken",
        "sso token has expired",
        "token has expired",
        "no credentials",
        "unrecognizedclient",
        "invalidclienttokenid",
        "accessdenied",
        "credit balance is too low",
        "insufficient_quota",
        "invalid_payment_instrument",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Seeds up to [`MAX_RECENT`] upheld alerts from the tail of `reviews.ndjson`.
fn seed_recent(dir: &Path) -> Vec<AlertSummary> {
    let Ok(file) = File::open(dir.join("reviews.ndjson")) else {
        return Vec::new();
    };
    let mut alerts = Vec::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let Ok(record) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(alert) = AlertSummary::from_review(&record, dir) {
            alerts.push(alert);
        }
    }
    alerts.reverse();
    alerts.truncate(MAX_RECENT);
    alerts
}

fn write_atomic(dir: &Path, snapshot: &Snapshot) {
    let tmp = dir.join(".status.json.tmp");
    let dst = dir.join(FILE);
    let Ok(bytes) = serde_json::to_vec_pretty(&snapshot.to_json()) else {
        return;
    };
    if let Ok(mut file) = File::create(&tmp) {
        if file.write_all(&bytes).is_ok() && file.sync_all().is_ok() {
            let _ = fs::rename(&tmp, &dst);
        }
    }
}

fn clean_text(text: &str) -> String {
    let plain: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    plain.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_sentence(text: &str, limit: usize) -> String {
    let first = text.find(". ").map(|i| &text[..=i]).unwrap_or(text);
    if first.chars().count() <= limit {
        return first.to_string();
    }
    match text.char_indices().nth(limit) {
        Some((cut, _)) => format!("{}...", text[..cut].trim_end()),
        None => text.to_string(),
    }
}

/// Current UTC time formatted as RFC 3339 (`2026-11-26T18:05:12Z`) without
/// pulling in `chrono` into `tangent-cli`.
pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_rfc3339(secs)
}

pub fn format_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_underway_is_the_sessions_being_gathered_and_the_ones_with_the_judge() {
        use tangent_runtime::underway::{Stage, Underway};
        let at = |secs: u64| UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let held = |stage, node: &str, record: Value, records, secs| Underway {
            stage,
            node: std::sync::Arc::from(node),
            record,
            records,
            since: at(secs),
        };
        let all = [
            held(
                Stage::Grouping,
                "macos_sessions",
                json!({"session": {"id": "7", "entry": "/bin/zsh", "window": "w"}}),
                12,
                100,
            ),
            held(
                Stage::Asking,
                "judge",
                json!({"session": {"id": "9", "entry": "Python", "events": 4}}),
                1,
                200,
            ),
            // a second part of the same session's summary
            held(
                Stage::Asking,
                "judge",
                json!({"session": {"id": "9", "entry": "Python", "events": 4, "part": 2}}),
                1,
                150,
            ),
            // an alert waiting for its review, and the reviewer's turn: not sessions to be judged
            held(
                Stage::Grouping,
                "macos_review",
                json!({"session": {"id": "3"}}),
                1,
                300,
            ),
            held(Stage::Asking, "reviewer", json!({}), 1, 400),
        ];
        let told = underway(&all, "macos_sessions", "judge");
        assert_eq!(
            (told["grouping"].as_u64(), told["judging"].as_u64()),
            (Some(1), Some(1))
        );
        let sessions = told["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 2);
        // the latest first
        assert_eq!(
            sessions[0],
            json!({"stage": "judging", "id": "9", "entry": "Python", "name": null, "window": null, "events": 4, "since": "1970-01-01T00:03:20Z"})
        );
        assert_eq!(sessions[1]["stage"], "grouping");
        assert_eq!(sessions[1]["events"], 12);
    }

    /// A session is called what a person would call it, where its first
    /// record says: what was asked, launchd's job, the shell and its
    /// terminal, the app. Its name is kept for when it is with the judge.
    #[test]
    fn a_session_in_hand_is_named_by_what_it_is() {
        let asked = json!({"session": {"id": "1", "entry": "/bin/zsh", "turn": "t"},
            "prompt": {"agent": "claude-code", "text": "fix the\n  login test"}});
        assert_eq!(called(&asked).as_deref(), Some("Claude Code: fix the login test"));
        let job = json!({"session": {"id": "2", "entry": "/usr/libexec/xpcproxy"},
            "process": {"path": "/usr/libexec/xpcproxy"},
            "exec": {"args": ["xpcproxy", "com.apple.screencaptureui.agent"]}});
        assert_eq!(called(&job).as_deref(), Some("screencaptureui.agent"));
        let instance = json!({"session": {"id": "8", "entry": "/usr/libexec/xpcproxy"},
            "process": {"path": "/usr/libexec/xpcproxy"},
            "exec": {"args": ["xpcproxy", "com.apple.WebKit.Networking.C719624A-C05E-47FC-B5F3-645E03173099"]}});
        assert_eq!(called(&instance).as_deref(), Some("WebKit.Networking"));
        let tab = json!({"session": {"id": "3", "entry": "/bin/zsh"},
            "process": {"path": "/usr/bin/git"},
            "responsible": "/Applications/Ghostty.app/Contents/MacOS/ghostty"});
        assert_eq!(called(&tab).as_deref(), Some("zsh in Ghostty"));
        let helper = json!({"session": {"id": "4", "entry": "com.google.Chrome"},
            "process": {"path": "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"}});
        assert_eq!(called(&helper).as_deref(), Some("Google Chrome"));
        let turn = json!({"session": {"id": "6", "entry": "/bin/zsh", "turn": "t"},
            "process": {"path": "/usr/bin/git"},
            "responsible": "/Applications/Ghostty.app/Contents/MacOS/ghostty"});
        assert_eq!(called(&turn).as_deref(), Some("Agent turn in Ghostty"));
        let mux = json!({"session": {"id": "7", "entry": "/opt/homebrew/bin/tmux"},
            "responsible": "/Applications/Ghostty.app/Contents/MacOS/ghostty"});
        assert_eq!(called(&mux).as_deref(), Some("tmux in Ghostty"));
        // nothing more to say than its entry does
        let plain = json!({"session": {"id": "5", "entry": "/usr/sbin/syspolicyd"},
            "process": {"path": "/usr/sbin/syspolicyd"}});
        assert_eq!(called(&plain), None);

        use tangent_runtime::underway::{Stage, Underway};
        let held = |stage, node: &str, record: Value| Underway {
            stage,
            node: std::sync::Arc::from(node),
            record,
            records: 1,
            since: UNIX_EPOCH,
        };
        let tab = json!({"session": {"id": "named-3", "entry": "/bin/zsh", "window": "w"},
            "responsible": "/Applications/Ghostty.app/Contents/MacOS/ghostty"});
        let told = underway(&[held(Stage::Grouping, "macos_sessions", tab)], "macos_sessions", "judge");
        assert_eq!(told["sessions"][0]["name"], "zsh in Ghostty");
        let summary = json!({"session": {"id": "named-3", "entry": "/bin/zsh", "window": "w", "events": 2}});
        let told = underway(&[held(Stage::Asking, "judge", summary)], "macos_sessions", "judge");
        assert_eq!(told["sessions"][0]["name"], "zsh in Ghostty");
    }

    #[test]
    fn usage_is_what_the_ledger_measured_brought_to_a_day() {
        use tangent_runtime::inference::price::Tokens;
        use tangent_runtime::InferenceTotals;
        let judge = InferenceTotals {
            requests: 10,
            seconds: 20.0,
            tokens: Tokens {
                input: 9000,
                output: 1000,
                ..Tokens::default()
            },
            cost: 0.01,
            unpriced: 0,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(dir.path());
        // six hours of a watch in the last day, in two runs, and an hour
        // from two days ago that is no part of it
        ledger.add(1000 - 30, 9.0, 9e6, 900.0, 3600.0);
        ledger.add(1000 - 5, 0.20, 40_000.0, 10.0, 3.0 * 3600.0);
        ledger.add(1000, 0.30, 60_000.0, 10.0, 3.0 * 3600.0);
        let day = ledger.day(1000);
        assert_eq!(day.hours, 6.0);
        assert_eq!(usage(&[("judge", InferenceTotals::default())], &day), None);
        let u = usage(&[("judge", judge)], &day).unwrap();
        let near = |k: &str, want: f64| {
            let got = u.pointer(k).and_then(Value::as_f64).unwrap();
            assert!((got - want).abs() < 1e-9, "{k}: {got} != {want}");
        };
        near("/output_tokens_per_second/judge", 50.0);
        near("/measured_hours", 6.0);
        near("/tokens_per_activity", 5000.0);
        near("/cost_per_day", 2.0);
        assert_eq!(u["measuring_seconds_left"], Value::Null);
        near("/cost_per_activity", 0.025);
        near("/activities_per_day", 80.0);
        near("/activities_per_second", 80.0 / 86400.0);
        // a model with no listed price: no cost is said
        let unknown = InferenceTotals {
            unpriced: 1,
            ..judge
        };
        let u = usage(&[("judge", unknown)], &day).unwrap();
        assert_eq!(
            (&u["priced"], &u["cost_per_day"]),
            (&json!(false), &Value::Null)
        );
        assert_eq!(u["cost_per_activity"], Value::Null);
        // a first minute is not a day
        let young = Day {
            cost: 0.19,
            tokens: 5e5,
            checked: 76.0,
            hours: 0.06,
        };
        let u = usage(&[("judge", judge)], &young).unwrap();
        assert_eq!(u["cost_per_day"], Value::Null);
        assert_eq!(u["measuring_seconds_left"], 84.0);
    }

    #[test]
    fn the_ledger_is_read_back_by_the_next_watch() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(dir.path());
        ledger.saved = std::time::Instant::now() - LEDGER_EVERY;
        ledger.add(500, 0.5, 1000.0, 4.0, 1800.0);
        let again = Ledger::open(dir.path());
        assert_eq!(
            again.day(500),
            Day {
                cost: 0.5,
                tokens: 1000.0,
                checked: 4.0,
                hours: 0.5
            }
        );
        assert_eq!(again.day(600), Day::default());
    }

    /// The judge is behind when the oldest session that has closed and is
    /// not judged has waited past [`BEHIND_AFTER`], from when it closed:
    /// the ones in a queue count as the one with the judge does, and a
    /// group still open, or another plugin's, does not.
    #[test]
    fn the_judge_is_behind_by_the_oldest_session_closed_and_not_judged() {
        use tangent_runtime::underway::{Stage, Underway};
        let at = |secs: u64| UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let held = |stage, node: &str, id: &str, since| Underway {
            stage,
            node: node.into(),
            record: json!({"session": {"id": id, "window": "w"}}),
            records: 1,
            since: at(since),
        };
        let with = [
            // closed at 1000 and with the judge since 1090; two behind it
            held(Stage::Waiting, "macos_sessions", "1", 1000),
            held(Stage::Asking, "judge", "1", 1090),
            held(Stage::Waiting, "macos_sessions", "2", 1040),
            held(Stage::Waiting, "macos_sessions", "3", 1100),
            held(Stage::Waiting, "macos_review", "1", 10),
            held(Stage::Asking, "reviewer", "1", 10),
            held(Stage::Grouping, "macos_sessions", "4", 10),
        ];
        let flow_at = |now| {
            let rates = Some([412.04, 5.46, 1200.0]);
            flow(&with, "macos_sessions", "judge", at(now), rates, 2500)
        };
        assert_eq!(
            flow_at(1120),
            json!({"records_per_minute": 412.0, "judged_per_minute": 5.5,
                "dropped_per_minute": 1200.0, "dropped": 2500,
                "waiting": 3, "behind_seconds": 120, "behind": false})
        );
        let late = flow_at(1121);
        assert_eq!((&late["behind_seconds"], &late["behind"]), (&json!(121), &json!(true)));

        // a pipeline with no sessions to gather: what the judge is asking
        // about, a session of two requests once, from the first
        let asked = [
            held(Stage::Asking, "judge", "1", 1001),
            held(Stage::Asking, "judge", "1", 1000),
            held(Stage::Asking, "judge", "2", 1100),
            held(Stage::Asking, "reviewer", "3", 10),
        ];
        assert_eq!(
            flow(&asked, "macos_sessions", "judge", at(1050), None, 0),
            json!({"records_per_minute": null, "judged_per_minute": null,
                "dropped_per_minute": null, "dropped": 0,
                "waiting": 2, "behind_seconds": 50, "behind": false})
        );
        // nothing waits: it is behind by nothing
        assert_eq!(
            flow(&asked[3..], "macos_sessions", "judge", at(5000), None, 0)["behind_seconds"],
            json!(0)
        );
    }

    /// The rates are of the last minute, and there is none of a few seconds.
    #[test]
    fn the_rates_are_of_the_last_minute() {
        let start = std::time::Instant::now();
        let at = |secs: u64| start + std::time::Duration::from_secs(secs);
        let mut rates = Rates::default();
        rates.add(at(0), 100, 0, 0);
        rates.add(at(5), 150, 1, 0);
        assert_eq!(rates.per_minute(), None);
        rates.add(at(30), 400, 3, 50);
        assert_eq!(rates.per_minute(), Some([600.0, 6.0, 100.0]));
        // a busy start is out of it a minute on
        for s in (60..=180).step_by(30) {
            rates.add(at(s), 400 + (s - 30) / 30 * 10, 3, 50);
        }
        assert_eq!(rates.per_minute(), Some([20.0, 0.0, 0.0]));
    }

    /// A judge that falls behind is written at once, and a model that is
    /// down until it answers.
    #[test]
    fn falling_behind_and_a_model_down_are_written_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = Tracker::start(dir.path(), "local", "Inkling 2 Mini");
        let flow = |waiting: u64, behind: bool| json!({"waiting": waiting, "behind": behind});
        tracker.set_flow(flow(1, false));
        tracker.set_flow(flow(2, false));
        assert_eq!(read(dir.path()).unwrap().flow, Some(flow(1, false)), "not twice in a moment");
        tracker.set_flow(flow(9, true));
        assert_eq!(read(dir.path()).unwrap().flow, Some(flow(9, true)));
        tracker.set_down(Some("connection refused".to_string()));
        assert_eq!(read(dir.path()).unwrap().model_down.as_deref(), Some("connection refused"));
        tracker.set_down(None);
        assert_eq!(read(dir.path()).unwrap().model_down, None);
        // and that the models answered their check
        assert!(!read(dir.path()).unwrap().models_answer);
        tracker.set_answering();
        assert!(read(dir.path()).unwrap().models_answer);
    }

    #[test]
    fn the_median_and_the_95th_are_seconds_there_were() {
        assert_eq!(percentiles(&[]), None);
        assert_eq!(percentiles(&[3.04]), Some((3.0, 3.0)));
        let twenty: Vec<f64> = (1..=20).rev().map(f64::from).collect();
        assert_eq!(percentiles(&twenty), Some((10.0, 19.0)));
    }

    #[test]
    fn rfc3339_formats_known_epochs() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_764_180_312), "2025-11-26T18:05:12Z");
    }

    #[test]
    fn tracker_writes_and_updates_status_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let existing = json!({
            "ts": "2026-11-26T10:00:00Z",
            "source": "macos_review",
            "session": {"id": "1", "entry": "/usr/bin/curl"},
            "judge": {"warrants_investigation": "flag"},
            "review": {
                "verdict": "malicious",
                "explanation": "Uploaded SSH keys.",
                "check": "Inspect ~/.ssh."
            }
        });
        fs::write(dir.path().join("reviews.ndjson"), format!("{existing}\n")).unwrap();

        let tracker = Tracker::start(dir.path(), "hosted", "Claude Haiku 5.5 + Sonnet 5");
        let snap = read(dir.path()).unwrap();
        assert_eq!(snap.state, "starting");
        assert_eq!(snap.pid, Some(std::process::id()));
        assert_eq!(snap.recent_alerts.len(), 1);
        assert_eq!(snap.recent_alerts[0].subject, "curl");
        assert_eq!(snap.recent_alerts[0].verdict, "malicious");

        tracker.set_watching();
        assert_eq!(read(dir.path()).unwrap().state, "watching");

        let newer = AlertSummary::from_review(
            &json!({
                "ts": "2026-11-26T10:05:00Z",
                "source": "macos_review",
                "session": {"id": "2", "entry": "/Applications/VS Code.app/Code Helper"},
                "judge": {"warrants_investigation": "flag"},
                "review": {
                    "verdict": "unresolved",
                    "explanation": "Hidden script contacted external host.",
                    "check": "Check extensions."
                }
            }),
            dir.path(),
        )
        .unwrap();
        tracker.update(42, 2, 1, vec![newer]);
        let snap = read(dir.path()).unwrap();
        assert_eq!(snap.checked, 42);
        assert_eq!(snap.flagged, 2);
        assert_eq!(snap.pending, 1);
        assert_eq!(snap.alerts, 1);
        assert_eq!(snap.recent_alerts.len(), 2);
        assert_eq!(snap.recent_alerts[0].subject, "Code Helper");

        tracker.set_error("source mac: not permitted: grant Tangent Full Disk Access");
        let snap = read(dir.path()).unwrap();
        assert_eq!(snap.state, "error");
        assert!(snap.needs_fda);
        assert_eq!(snap.pid, None);

        assert_eq!(
            tracker.failed().as_deref(),
            Some("source mac: not permitted: grant Tangent Full Disk Access")
        );
        // the next start, which launchd makes, still says what is lacking
        let next = Tracker::start(dir.path(), "hosted", "Claude Haiku 5.5 + Sonnet 5");
        let snap = read(dir.path()).unwrap();
        assert_eq!(snap.state, "starting");
        assert!(snap.needs_fda);
        assert_eq!(next.failed(), None, "it has not failed itself");
        next.set_watching();
        assert!(
            !read(dir.path()).unwrap().needs_fda,
            "and no longer once it watches"
        );

        tracker.set_stopped();
        let snap = read(dir.path()).unwrap();
        assert_eq!(snap.state, "stopped");
        assert_eq!(snap.pid, None);
        assert!(!snap.needs_fda, "a stop leaves no error behind");
        assert_eq!(snap.error, None);
    }

    #[test]
    fn only_an_error_that_names_full_disk_access_asks_for_it() {
        assert!(looks_like_fda(
            "source mac: not permitted: grant Tangent Full Disk Access"
        ));
        assert!(!looks_like_fda(
            "opening lake/x.parquet: Operation not permitted (os error 1)"
        ));
    }

    #[test]
    fn a_request_still_being_tried_says_what_it_was_refused_for() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = Tracker::start(dir.path(), "hosted", "Claude Haiku 5.5 + Sonnet 5");
        tracker.set_watching();
        let said = || read(dir.path()).unwrap().auth_error;
        tracker.set_refused(Some("AWS sign-in has expired".to_string()));
        // `Follow` has read no answer, and says so each second
        tracker.set_auth_error(None);
        assert_eq!(said().as_deref(), Some("AWS sign-in has expired"));
        // an answer's own word is the one shown
        tracker.set_auth_error(Some("403 Forbidden".to_string()));
        assert_eq!(said().as_deref(), Some("403 Forbidden"));
        tracker.set_auth_error(None);
        tracker.set_refused(None);
        assert_eq!(said(), None);
    }

    #[test]
    fn auth_error_detects_provider_rejections_and_tracks_clear() {
        assert!(looks_like_auth_error(
            "HTTP 401 Unauthorized: invalid x-api-key"
        ));
        assert!(looks_like_auth_error(
            "ExpiredTokenException: The SSO token has expired"
        ));
        assert!(looks_like_auth_error(
            "403 Forbidden: INVALID_PAYMENT_INSTRUMENT"
        ));
        assert!(!looks_like_auth_error("request timed out after 90s"));

        let dir = tempfile::tempdir().unwrap();
        let tracker = Tracker::start(dir.path(), "hosted", "Claude Haiku 5.5 + Sonnet 5");
        tracker.set_watching();
        tracker.set_auth_error(Some("401 Unauthorized: invalid x-api-key".to_string()));
        assert_eq!(
            read(dir.path()).unwrap().auth_error.as_deref(),
            Some("401 Unauthorized: invalid x-api-key")
        );
        tracker.set_auth_error(None);
        assert_eq!(read(dir.path()).unwrap().auth_error, None);
    }
}
