//! `macos_verdicts`: the judge's running account of a session, kept for the
//! session's next record, and its flags told once. A session reaches the
//! judge a piece at a time (an agent's turn a few minutes at a time), and a
//! piece alone says little: the read that makes an upload a theft was a
//! piece back. With each verdict the judge writes `so_far`, its summary of
//! the session up to and including that piece; this plugin sits after the
//! judge and keeps it in state, and `macos_sessions` puts it on the
//! session's next summary.
//!
//! It passes on only the verdicts a person has not been told of: a `look` or
//! a `flag`, the first in its turn, or a `flag` after the turn's `look`. A
//! session with no turns (a terminal tab, an app, an agent whose prompts are
//! not read) is told the same way an hour at a time, so a flag in the
//! morning does not silence one in the afternoon. The
//! judge is not shown what it marked before (shown that, it took its own
//! flag for evidence and flagged again), so the same thing in the next piece
//! is marked again, and here is where the repeat stops. Every verdict is
//! still in the judge's own output. Route this plugin to where alerts go.
//!
//! An alert is the summary the judge marked, with the programs the mark
//! rests on when the judge named them (`judge.rests_on`): a summary is
//! often twenty programs and a mark rests on one or two.

wit_bindgen::generate!({
    path: ".tangent/wit",
    world: "processor",
    generate_all,
});

use exports::tangent::logs::mapper::{Guest, Meta, Pred, Selector};
use serde_json::{json, Value};
use tangent::logs::log::{Logview, Scalar};
use tangent::logs::state;

struct Component;

export!(Component);

/// For this long after the last verdict: `macos_sessions` keeps a session's
/// prompts as long.
const TTL_MS: u64 = 7_200_000;

/// The state key `macos_sessions` reads: the session's id and entry point,
/// as its summary names them; or, for a run of a launchd job, the job. A
/// job's runs are then one story: the judge's account goes from one run to
/// the next, and a `look` at a job that runs every two minutes is told once
/// an hour, not thirty times.
pub fn key(rec: &Value) -> String {
    let at = |p: &str| rec.pointer(p).and_then(Value::as_str).unwrap_or("?");
    match rec.pointer("/session/job").and_then(Value::as_str) {
        Some(job) => format!("story:job:{job}:{}", at("/session/entry")),
        None => format!("story:{}:{}", at("/session/id"), at("/session/entry")),
    }
}

/// The turn a summary is in, or for a session with no turns the hour its
/// window is in (`2026-03-02T10`): what a person is told of once a level.
fn turn(rec: &Value) -> Value {
    rec.pointer("/session/turn").cloned().unwrap_or_else(|| {
        let window = rec.pointer("/session/window").and_then(Value::as_str);
        json!(window.and_then(|w| w.get(..13)).unwrap_or(""))
    })
}

/// How loud a verdict is: `pass` says nothing, `look` asks for a look, and
/// `flag` says someone may be acting against the owner.
fn level(judge: &Value) -> u8 {
    match judge.get("warrants_investigation").and_then(Value::as_str) {
        Some("flag") => 2,
        Some("look") => 1,
        _ => 0,
    }
}

/// The session's story with this verdict taken in, and whether a person is
/// to be told of it: the judge's newest summary (the last one stands when a
/// verdict has none), and the turn and level of the last verdict told. None
/// when the record holds no verdict.
fn told(story: Value, rec: &Value) -> Option<(Value, bool)> {
    let j = rec.get("judge")?;
    j.get("assessment")?.as_str()?;
    // A long summary comes in parts, each judged alone with the `so_far` from
    // before any of them: the first part's account stands, since it holds
    // the programs that touched a file or connected, and a later part's
    // would be of that part's programs only.
    let later_part = rec
        .pointer("/session/part")
        .and_then(Value::as_u64)
        .is_some_and(|part| part > 1);
    let so_far = j
        .get("so_far")
        .and_then(Value::as_str)
        .filter(|t| !later_part && !t.trim().is_empty())
        .map(|t| json!(t))
        .unwrap_or_else(|| story["so_far"].clone());
    let mut alerted = story["alerted"].clone();
    let mut tell = false;
    let level = level(j);
    if level > 0 {
        let turn = turn(rec);
        let repeat = alerted["turn"] == turn
            && alerted["level"]
                .as_u64()
                .is_some_and(|told| u64::from(level) <= told);
        if !repeat {
            tell = true;
            alerted = json!({"turn": turn, "level": level});
        }
    }
    Some((json!({"so_far": so_far, "alerted": alerted}), tell))
}

/// Lifetime of per-program routine tuples learned from mixed windows (7 days),
/// bounding state growth when one-off programs pass in active sessions.
const ROUTINE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// A text passed by the judge, kept as passed unless it has an entry
/// already: the judge makes a text known and never changes what is kept
/// for one. Only a review does that.
fn keep(key: &str, text: &Value, ttl_ms: Option<u64>) {
    if let Ok(Some(Scalar::Str(v))) = state::get(key) {
        let kept: Value = serde_json::from_str(&v).unwrap_or(Value::Null);
        if kept["text"] == *text {
            return;
        }
    }
    let entry = json!({"text": text, "verdict": "pass"}).to_string();
    let _ = state::set(key, &Scalar::Str(entry), ttl_ms);
}

/// Choose which `(cleared_key, text)` entries to learn from a `pass` verdict.
/// Never learns on any part of a multi-part window (`session.part` present) and
/// never learns a key currently in `alerted_keys`.
fn pass_learnable<'a>(
    rec: &Value,
    kept: &'a Value,
    alerted_keys: &std::collections::BTreeSet<String>,
) -> Vec<(&'a str, &'a Value)> {
    if rec.pointer("/judge/warrants_investigation").and_then(Value::as_str) != Some("pass") {
        return Vec::new();
    }
    if rec.pointer("/session/part").is_some() {
        return Vec::new();
    }
    let source = if kept["whole"] == true {
        kept["texts"].as_object()
    } else {
        kept["routine_texts"].as_object()
    };
    source
        .into_iter()
        .flatten()
        .filter(|(k, _)| !alerted_keys.contains(k.as_str()))
        .map(|(k, v)| (k.as_str(), v))
        .collect()
}

/// What a summary's programs did, as `macos_sessions` left it waiting for
/// this verdict. A `pass` on a single-part whole summary makes each text known,
/// and a later window that holds nothing else is not judged again. On a
/// single-part mixed summary, only `routine_texts` (zero sensitive files/edits/
/// other/env or external connections) are learned. A multi-part summary never
/// learns from one part's `pass`. A `look` or `flag` stores all texts under
/// `baseline:alerted:` for the reviewer.
fn known(rec: &Value) {
    let at = |p: &str| rec.pointer(p).and_then(Value::as_str).unwrap_or("?");
    let waiting = format!(
        "baseline:pending:{}:{}:{}",
        at("/session/id"),
        at("/session/entry"),
        at("/session/from")
    );
    let Ok(Some(Scalar::Str(v))) = state::get(&waiting) else {
        return;
    };
    let kept: Value = serde_json::from_str(&v).unwrap_or(Value::Null);
    let Some(texts) = kept["texts"].as_object() else {
        return;
    };
    let alerted_key = format!(
        "baseline:alerted:{}:{}",
        at("/session/id"),
        at("/session/entry")
    );
    let verdict = at("/judge/warrants_investigation");
    if verdict == "pass" {
        let alerted_keys: std::collections::BTreeSet<String> = match state::get(&alerted_key) {
            Ok(Some(Scalar::Str(v))) => serde_json::from_str::<Value>(&v)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .map(|m| m.into_iter().map(|(k, _)| k).collect())
                .unwrap_or_default(),
            _ => std::collections::BTreeSet::new(),
        };
        let ttl = if kept["whole"] == true {
            None
        } else {
            Some(ROUTINE_TTL_MS)
        };
        for (k, t) in pass_learnable(rec, &kept, &alerted_keys) {
            keep(k, t, ttl);
        }
    }
    if matches!(verdict, "look" | "flag") {
        let mut all = match state::get(&alerted_key) {
            Ok(Some(Scalar::Str(v))) => serde_json::from_str(&v).unwrap_or(Value::Null),
            _ => Value::Null,
        };
        if !all.is_object() {
            all = json!({});
        }
        if let Some(m) = all.as_object_mut() {
            m.extend(texts.clone());
        }
        let _ = state::set(&alerted_key, &Scalar::Str(all.to_string()), Some(TTL_MS));
    }
}

/// The record as the alert that goes on, when that is not the record whole:
/// with only the programs the judge said its mark rests on (`judge.rests_on`,
/// each by its `n`), the `chains` those programs' `parents` name, and
/// `session.programs_left_out`, how many programs of the record are not in
/// the alert. The lake holds what they did. A number that is no program's is
/// passed over. None when the judge named no program of the record, or all
/// of them: the alert is then the record as it came.
fn alert(rec: &Value) -> Option<Value> {
    let named: Vec<u64> = rec
        .pointer("/judge/rests_on")?
        .as_array()?
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    let programs = rec.get("programs")?.as_array()?;
    let kept: Vec<Value> = programs
        .iter()
        .filter(|p| p["n"].as_u64().is_some_and(|n| named.contains(&n)))
        .cloned()
        .collect();
    let left_out = programs.len() - kept.len();
    if kept.is_empty() || left_out == 0 {
        return None;
    }
    let mut alert = rec.clone();
    if let Some(chains) = alert.get_mut("chains").and_then(Value::as_object_mut) {
        chains.retain(|name, _| {
            kept.iter().any(|p| {
                let above = p["parents"].as_array().into_iter().flatten();
                above.filter_map(|a| a["chain"].as_str()).any(|c| c == name)
            })
        });
        if chains.is_empty() {
            alert.as_object_mut()?.remove("chains");
        }
    }
    alert["programs"] = Value::Array(kept);
    alert["session"]["programs_left_out"] = json!(left_out);
    Some(alert)
}

impl Guest for Component {
    fn metadata() -> Meta {
        Meta {
            name: "macos_verdicts".to_string(),
            version: "0.1.0".to_string(),
        }
    }

    fn probe() -> Vec<Selector> {
        vec![Selector {
            any: Vec::new(),
            all: vec![
                Pred::Eq((
                    "source".to_string(),
                    Scalar::Str("macos_session".to_string()),
                )),
                Pred::Has("judge.assessment".to_string()),
            ],
            none: Vec::new(),
        }]
    }

    fn process_logs(input: Vec<Logview>) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for lv in input {
            let line = lv.log();
            if let Ok(rec) = serde_json::from_str::<Value>(&line) {
                let k = key(&rec);
                let story = match state::get(&k) {
                    Ok(Some(Scalar::Str(v))) => serde_json::from_str(&v).unwrap_or(Value::Null),
                    _ => Value::Null,
                };
                known(&rec);
                if let Some((next, tell)) = told(story, &rec) {
                    if let Ok(v) = serde_json::to_string(&next) {
                        let _ = state::set(&k, &Scalar::Str(v), Some(TTL_MS));
                    }
                    if tell {
                        // the state above is of the record whole; only what
                        // goes on is cut to the programs named
                        match alert(&rec) {
                            Some(alert) => out.extend(alert.to_string().into_bytes()),
                            None => out.extend(line.into_bytes()),
                        }
                        out.push(b'\n');
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(judge: Value) -> Value {
        json!({"source": "macos_session",
               "session": {"id": "200", "entry": "/bin/zsh", "from": "t1", "to": "t2"},
               "judge": judge})
    }

    #[test]
    fn the_newest_summary_stands_and_a_turn_is_told_once_a_level() {
        let piece = |turn: &str, answer: &str, so_far: Option<&str>| {
            let mut r = rec(json!({"assessment": "a", "warrants_investigation": answer}));
            r["session"]["turn"] = json!(turn);
            if let Some(t) = so_far {
                r["judge"]["so_far"] = json!(t);
            }
            r
        };
        let first = piece(
            "t1",
            "pass",
            Some("The agent scaled a service down, as asked."),
        );
        assert_eq!(key(&first), "story:200:/bin/zsh");
        let (story, tell) = told(Value::Null, &first).unwrap();
        assert!(!tell);
        assert_eq!(
            story["so_far"],
            "The agent scaled a service down, as asked."
        );

        // the turn's first look is told; the same again is not; a flag is
        let (story, tell) =
            told(story, &piece("t1", "look", Some("Then read the SSH key."))).unwrap();
        assert!(tell);
        assert_eq!(story["so_far"], "Then read the SSH key.");
        let (story, tell) = told(story, &piece("t1", "look", None)).unwrap();
        assert!(!tell);
        assert_eq!(
            story["so_far"], "Then read the SSH key.",
            "no summary: the last stands"
        );
        let (story, tell) = told(story, &piece("t1", "flag", None)).unwrap();
        assert!(tell);
        // and after a flag nothing more of that turn: a look is quieter
        let (story, tell) = told(story, &piece("t1", "flag", None)).unwrap();
        assert!(!tell);
        let (story, tell) = told(story, &piece("t1", "look", None)).unwrap();
        assert!(!tell);
        // the next turn's first look is told
        let (story, tell) = told(story, &piece("t2", "look", None)).unwrap();
        assert!(tell);
        // a later part of a long summary is told like any piece, and its
        // account does not take the place of the first part's
        let mut part = piece("t3", "look", Some("Forty compilers ran."));
        part["session"]["part"] = json!(2);
        let (story, tell) = told(story, &part).unwrap();
        assert!(tell);
        assert_eq!(story["so_far"], "Then read the SSH key.");
        // a record the judge could not answer says nothing
        assert!(told(story, &rec(json!({"error": "timeout"}))).is_none());
    }

    /// A marked summary of four programs, two of them under a chain of
    /// parents written once, one under another, one under none.
    fn marked(rests_on: Value) -> Value {
        let mut r = rec(json!({"assessment": "a", "warrants_investigation": "flag",
                               "why": "w", "rests_on": rests_on}));
        r["chains"] = json!({"A": ["/bin/zsh", "/sbin/launchd"],
                             "B": ["/usr/libexec/made-up", "/sbin/launchd"]});
        r["programs"] = json!([
            {"n": 1, "program": "/usr/bin/curl", "parents": ["/bin/sh", {"chain": "A"}],
             "connected": ["up.example:443"]},
            {"n": 2, "program": "/usr/bin/make", "parents": ["/bin/bash", {"chain": "A"}]},
            {"n": 3, "program": "/usr/bin/cc", "parents": ["/usr/bin/make", {"chain": "B"}]},
            {"n": 4, "program": "/bin/cat", "parents": ["/sbin/launchd"],
             "files": {"read": ["~/.ssh/id_made_up"]}},
        ]);
        r
    }

    #[test]
    fn an_alert_holds_the_programs_the_mark_rests_on() {
        let whole = marked(json!([4, 1]));
        let alert = alert(&whole).unwrap();
        // each entry as it was, in the record's order
        assert_eq!(alert["programs"], json!([whole["programs"][0], whole["programs"][3]]));
        assert_eq!(alert["session"]["programs_left_out"], 2);
        // and the rest of the record with it
        assert_eq!(alert["judge"], whole["judge"]);
        assert_eq!(alert["session"]["id"], "200");
        // a number that is no program's is passed over
        let alert = super::alert(&marked(json!([3, 9, 0, -1, "2"]))).unwrap();
        assert_eq!(alert["programs"], json!([whole["programs"][2]]));
        assert_eq!(alert["session"]["programs_left_out"], 3);
        // what is kept for the session is of the record whole, named or not
        assert_eq!(told(Value::Null, &whole), told(Value::Null, &marked(json!([]))));
    }

    #[test]
    fn an_alert_with_no_program_named_is_the_record_whole() {
        // none named, none of the record's named, or no such field
        for rests_on in [json!([]), json!([7, 12]), json!("1"), Value::Null] {
            assert!(alert(&marked(rests_on)).is_none());
        }
        let mut never = marked(json!([1]));
        never["judge"].as_object_mut().unwrap().remove("rests_on");
        assert!(alert(&never).is_none());
        // every program named leaves nothing out
        assert!(alert(&marked(json!([1, 2, 3, 4]))).is_none());
        // a record with no numbers on its programs
        let mut old = marked(json!([1]));
        for p in old["programs"].as_array_mut().unwrap() {
            p.as_object_mut().unwrap().remove("n");
        }
        assert!(alert(&old).is_none());
    }

    #[test]
    fn an_alert_has_the_chains_its_programs_are_under() {
        let chains = |rests_on: Value| alert(&marked(rests_on)).unwrap().get("chains").cloned();
        assert_eq!(chains(json!([1])), Some(json!({"A": ["/bin/zsh", "/sbin/launchd"]})));
        assert_eq!(chains(json!([2, 3])), marked(json!([])).get("chains").cloned());
        // a program whose parents are its own list names none
        assert_eq!(chains(json!([4])), None);
    }

    #[test]
    fn a_session_with_no_turns_is_told_once_a_level_an_hour() {
        let at = |window: &str| {
            let mut r = rec(json!({"assessment": "a", "warrants_investigation": "flag"}));
            r["session"]["window"] = json!(window);
            r
        };
        let (story, tell) = told(Value::Null, &at("2026-03-02T09:00")).unwrap();
        assert!(tell);
        let (story, tell) = told(story, &at("2026-03-02T09:55")).unwrap();
        assert!(!tell);
        // hours later, in the same terminal tab
        let (_, tell) = told(story, &at("2026-03-02T16:00")).unwrap();
        assert!(tell);
    }

    #[test]
    fn a_launchd_job_s_runs_are_one_story() {
        // two runs of a job, each a new pid, minutes apart
        let run = |id: &str, window: &str, answer: &str| {
            let mut r = rec(json!({"assessment": "a", "warrants_investigation": answer}));
            r["session"]["id"] = json!(id);
            r["session"]["entry"] = json!("bash ~/bin/backup.sh");
            r["session"]["job"] = json!("501/com.example.backup");
            r["session"]["window"] = json!(window);
            r
        };
        let (first, second) = (
            run("6389", "2026-03-02T09:00", "look"),
            run("17444", "2026-03-02T09:05", "look"),
        );
        assert_eq!(
            key(&first),
            "story:job:501/com.example.backup:bash ~/bin/backup.sh"
        );
        assert_eq!(key(&first), key(&second));
        // the same label under another user is another job
        let mut root = second.clone();
        root["session"]["job"] = json!("0/com.example.backup");
        assert_ne!(key(&root), key(&second));
        // and so is the same label loaded with another program
        let mut swapped = second.clone();
        swapped["session"]["entry"] = json!("bash ~/Library/x/helper.sh");
        assert_ne!(key(&swapped), key(&second));
        // the hour's first look is told, the next run's is not, a flag is,
        // and so is the next hour's look
        let (story, tell) = told(Value::Null, &first).unwrap();
        assert!(tell);
        let (story, tell) = told(story, &second).unwrap();
        assert!(!tell);
        let (story, tell) = told(story, &run("20001", "2026-03-02T09:10", "flag")).unwrap();
        assert!(tell);
        let (_, tell) = told(story, &run("31000", "2026-03-02T10:00", "look")).unwrap();
        assert!(tell);
    }

    #[test]
    fn pass_learnable_skips_multipart_and_alerted_keys() {
        let kept = json!({
            "whole": false,
            "texts": {"k1": "t1", "k2": "t2"},
            "routine_texts": {"k1": "t1", "k3": "t3"}
        });
        let pass_single = rec(json!({"assessment": "ok", "warrants_investigation": "pass"}));
        let mut pass_part1 = pass_single.clone();
        pass_part1["session"]["part"] = json!(1);

        // Multi-part window NEVER learns anything from one part's pass
        assert!(pass_learnable(&pass_part1, &kept, &std::collections::BTreeSet::new()).is_empty());

        // Single-part mixed window learns only routine_texts, skipping any alerted key
        let alerted: std::collections::BTreeSet<String> = ["k3".to_string()].into_iter().collect();
        let learned = pass_learnable(&pass_single, &kept, &alerted);
        assert_eq!(learned, vec![("k1", &json!("t1"))]);

        // Flag verdict learns nothing
        let flag = rec(json!({"assessment": "bad", "warrants_investigation": "flag"}));
        assert!(pass_learnable(&flag, &kept, &std::collections::BTreeSet::new()).is_empty());
    }
}
