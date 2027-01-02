//! `tangent session`: one window of a session on this Mac, as the judge
//! reads it. Tangent's app asks for it when a session still being gathered,
//! or with the judge, is clicked.
//!
//! It is made from the records the watch keeps in its lake, the ones not
//! yet in a Parquet file included, by the code `macos_sessions` makes the
//! judge's summary with (`packs/macos/sessions/src/summary.rs`). What the
//! plugin adds from what it keeps between a session's windows is not in
//! it: what was asked earlier, the judge's account so far, a review's
//! verdict, and what `profiles.yaml` says of a program.

use anyhow::Result;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "../../../packs/macos/sessions/src/summary.rs"]
#[allow(dead_code)]
mod summary;

/// How far back a window's records are looked for when its name does not
/// say when it began.
const BACK: u64 = 3600;

/// When a window's first record can be from, by its name: the `macos`
/// plugin names a window by the half minute it is, or by the time of the
/// prompt whose turn it is a piece of, and either is its start to the
/// minute.
fn began(window: &str) -> Option<String> {
    let minute = window.get(..16)?;
    let shaped = minute.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 => b == b':',
        _ => b.is_ascii_digit(),
    });
    shaped.then(|| format!("{minute}:00Z"))
}

/// The window's summary, or what stands in its place: `records` are the
/// window's, in any order.
fn shown(id: &str, window: &str, mut records: Vec<Value>) -> Value {
    if records.is_empty() {
        return json!({"id": id, "window": window, "events": 0});
    }
    records.sort_by(|a, b| a["ts"].as_str().cmp(&b["ts"].as_str()));
    json!({
        "id": id,
        "window": window,
        "events": records.len(),
        // a service of macOS's own that did nothing on record gets no
        // summary, and is not judged
        "idle": summary::idle_service(&records),
        "summary": summary::summary(id, &records),
    })
}

/// `tangent session --id ID --window WINDOW`.
pub async fn run(id: &str, window: &str) -> Result<()> {
    let lake = crate::watch::data_dir("mac")?.join("lake");
    let from = match began(window) {
        Some(from) => from,
        None => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            crate::status::format_rfc3339(now.saturating_sub(BACK))
        }
    };
    let of_it = |r: &Value| {
        r.pointer("/session/id").and_then(Value::as_str) == Some(id)
            && r.pointer("/session/window").and_then(Value::as_str) == Some(window)
    };
    let also = format!(" AND \"session\"['id'] = '{}'", id.replace('\'', "''"));
    let mut records = Vec::new();
    crate::report::records(&lake, &from, &also, of_it, |r| records.push(r)).await?;
    println!("{}", shown(id, window, records));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A window's records are summed up as the plugin sums them, whatever
    /// order the lake gave them in, and a window with none says so.
    #[test]
    fn a_window_is_shown_as_the_judge_reads_it() {
        let at = |ts: &str, args: &[&str]| {
            json!({"ts": ts, "event": "exec", "session": {"id": "s1", "window": "7", "entry": "/Users/sam/bin/tool"},
                "process": {"path": "/usr/bin/curl", "name": "curl", "pid": 9},
                "exec": {"args": args}})
        };
        let said = shown(
            "s1",
            "7",
            vec![
                at("2026-11-30T10:00:02Z", &["curl", "https://b.example"]),
                at("2026-11-30T10:00:01Z", &["curl", "https://a.example"]),
            ],
        );
        assert_eq!(said["events"], 2);
        assert_eq!(said["idle"], false);
        assert_eq!(said["summary"]["session"]["entry"], "~/bin/tool");
        assert_eq!(said["summary"]["session"]["from"], "2026-11-30T10:00:01Z");
        assert_eq!(said["summary"]["programs"][0]["program"], "curl");
        assert_eq!(shown("s1", "7", Vec::new()), json!({"id": "s1", "window": "7", "events": 0}));
    }

    /// A window's name says when it began, for both kinds of window.
    #[test]
    fn a_window_s_name_is_when_it_began() {
        assert_eq!(began("2026-11-03T21:25:30").as_deref(), Some("2026-11-03T21:25:00Z"));
        assert_eq!(began("2026-11-03T21:27:41Z+004").as_deref(), Some("2026-11-03T21:27:00Z"));
        assert_eq!(began("7"), None);
        assert_eq!(began("2026-11-03 21:25:00"), None);
    }
}
