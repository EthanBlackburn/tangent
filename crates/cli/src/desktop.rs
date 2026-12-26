//! `tangent notify`: the notifications a watch shows on a Linux desktop.
//!
//! A Mac's are shown by the sensor's app (packs/macos/sensor/notify.swift),
//! which the watch starts once and writes a line for each ([`crate::notify`]).
//! Linux has no app, and a desktop has a notification service any program
//! may ask (org.freedesktop.Notifications), so here tangent is that program
//! itself: the watch starts `tangent notify`, and it reads the same lines
//! and shows each with `notify-send`, the desktop's own tool.
//!
//! Each line of stdin is one notification, a JSON object: `title`,
//! `subtitle` and `body` are the banner, `detail` what the reviewer found,
//! and `sound` (true or false) whether it is urgent. With `feedback` it has
//! three buttons, "Not me", "Not sure" and "That was me": the answer is
//! added to the file `feedback.file` names, as the object `feedback.line`
//! with `answer` (`not_mine`, `unsure` or `mine`) and `ts` put in.
//!
//! Where there is no desktop (a machine reached over SSH, a watch started
//! before anyone has logged in) `notify-send` has nobody to ask, and the
//! notification is not shown: the review is in reviews.ndjson and `tangent
//! status` all the same. A `notify-send` from before it could ask a
//! question shows the banner without the buttons.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::Stdio;

use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::Command;

/// The desktop's tool for showing a notification.
pub const NOTIFY_SEND: &str = "notify-send";

/// The answers, each by its key in feedback.ndjson and as its button says it.
const ANSWERS: [(&str, &str); 3] = [
    ("not_mine", "Not me"),
    ("unsure", "Not sure"),
    ("mine", "That was me"),
];

/// `notify-send` on this machine's PATH, when it is there.
pub fn notify_send() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(NOTIFY_SEND))
        .find(|tool| tool.is_file())
}

/// A notification's arguments to `notify-send`, with its buttons or without.
fn arguments(note: &Value, buttons: bool) -> Vec<String> {
    let text = |key: &str| note[key].as_str().unwrap_or("").trim().to_string();
    let urgent = note["sound"].as_bool().unwrap_or(false);
    let mut args = vec![
        "--app-name=Tangent".to_string(),
        format!("--urgency={}", if urgent { "critical" } else { "normal" }),
        "--icon=dialog-warning".to_string(),
    ];
    if buttons {
        for (key, says) in ANSWERS {
            args.push(format!("--action={key}={says}"));
        }
    }
    // a banner has a summary and a body: the title, then the rest
    let (title, subtitle) = (text("title"), text("subtitle"));
    args.push(match subtitle.is_empty() {
        true => title,
        false => format!("{title}: {subtitle}"),
    });
    let (body, detail) = (text("body"), text("detail"));
    args.push(match detail.is_empty() {
        true => body,
        false => format!("{body}\n\n{detail}"),
    });
    args
}

/// The answer as a line of the feedback file: the note's own line with
/// `answer` and `ts` put in.
fn answered(line: &Value, answer: &str, ts: &str) -> Value {
    let mut line = line.clone();
    line["answer"] = json!(answer);
    line["ts"] = json!(ts);
    line
}

/// Shows one notification, and keeps its answer when it asks for one and is
/// given one. It returns when the banner is gone.
async fn show(tool: PathBuf, note: Value) {
    let feedback = note.get("feedback").filter(|f| f.is_object()).cloned();
    let asked = Command::new(&tool)
        .args(arguments(&note, feedback.is_some()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    let chose = match asked {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        // one that knows no buttons, or a desktop that is not there: the
        // banner alone, where there is anyone to show it to
        _ if feedback.is_some() => {
            let _ = Command::new(&tool)
                .args(arguments(&note, false))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            return;
        }
        _ => return,
    };
    let Some(feedback) = feedback else { return };
    if !ANSWERS.iter().any(|(key, _)| *key == chose) {
        return;
    }
    let Some(file) = feedback["file"].as_str() else {
        return;
    };
    let line = answered(&feedback["line"], &chose, &crate::status::now_rfc3339());
    if let Ok(mut to) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
    {
        let _ = writeln!(to, "{line}");
    }
}

/// `tangent notify`: each line of stdin, shown, until stdin ends and the
/// banners still up have been answered or have gone.
pub async fn run() -> Result<()> {
    let Some(tool) = notify_send() else {
        anyhow::bail!("{NOTIFY_SEND} is not installed (libnotify's tool), so there is nothing to show a notification with");
    };
    let mut shown = tokio::task::JoinSet::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let Ok(note) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        shown.spawn(show(tool.clone(), note));
    }
    while shown.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note() -> Value {
        json!({"title": "Tangent", "subtitle": "malicious", "body": "curl sent ~/.ssh/id_ed25519 to evil.example",
               "detail": "Check ~/.ssh/authorized_keys first.", "sound": true,
               "feedback": {"file": "/tmp/feedback.ndjson", "line": {"session": "200", "verdict": "malicious"}}})
    }

    /// A review the reviewer called malicious is urgent, and asks its three
    /// questions; the banner's two lines are the title and what was found.
    #[test]
    fn a_notification_is_notify_sends_arguments() {
        let args = arguments(&note(), true);
        assert_eq!(
            args[..3],
            [
                "--app-name=Tangent",
                "--urgency=critical",
                "--icon=dialog-warning"
            ]
        );
        assert_eq!(
            args[3..6],
            [
                "--action=not_mine=Not me",
                "--action=unsure=Not sure",
                "--action=mine=That was me"
            ]
        );
        assert_eq!(args[6], "Tangent: malicious");
        assert_eq!(
            args[7],
            "curl sent ~/.ssh/id_ed25519 to evil.example\n\nCheck ~/.ssh/authorized_keys first."
        );
        // without buttons, for a notify-send that knows none
        let plain = arguments(&note(), false);
        assert_eq!(plain.len(), 5);
        assert!(plain.iter().all(|a| !a.starts_with("--action")));
        // one that is not urgent, with no subtitle
        let quiet = arguments(
            &json!({"title": "Tangent", "body": "x", "sound": false}),
            false,
        );
        assert_eq!(quiet[1], "--urgency=normal");
        assert_eq!(quiet[3..], ["Tangent", "x"]);
    }

    #[test]
    fn an_answer_is_the_notes_line_with_the_answer_and_when() {
        let line = answered(&note()["feedback"]["line"], "mine", "2026-03-02T09:30:00Z");
        assert_eq!(
            line,
            json!({"session": "200", "verdict": "malicious", "answer": "mine", "ts": "2026-03-02T09:30:00Z"})
        );
    }

    /// A stand-in for the desktop: it answers "That was me", and the answer
    /// is kept in the file the note names.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_button_s_answer_is_kept_in_the_feedback_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("notify-send");
        std::fs::write(&tool, "#!/bin/sh\necho mine\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = dir.path().join("feedback.ndjson");
        let mut note = note();
        note["feedback"]["file"] = json!(file);
        show(tool.clone(), note.clone()).await;
        let kept: Value =
            serde_json::from_str(std::fs::read_to_string(&file).unwrap().trim()).unwrap();
        assert_eq!(kept["answer"], "mine");
        assert_eq!(kept["session"], "200");
        assert!(kept["ts"].is_string());
        // a banner closed with no answer keeps none
        std::fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
        show(tool, note).await;
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
    }
}
