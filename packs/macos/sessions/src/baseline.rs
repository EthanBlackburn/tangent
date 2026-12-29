//! What a window's programs did, exactly, and whether it has been passed
//! before: a window whose every program did only that is not judged again.

use crate::summary::{gist, runs_code, s};
use crate::tangent::logs::log::Scalar;
use crate::tangent::logs::state;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// What a window's programs did, exactly: for each program, one text that
/// holds who it is (its Developer ID team and signing identifier, or Apple's
/// own), every program above it and the app responsible for it, and each
/// thing it did in full: a command line with its working directory and the
/// variables that steer it, a file with what was done to it, a destination
/// with its port, an event with what it named. Nothing is cut, counted or
/// matched by pattern: two windows have the same text when a program did
/// the same things.
///
/// With them, whether every program in the window has one. A program
/// cannot be known this way, and its window is judged whatever else it
/// holds, when it has no signature of a vendor's or Apple's (an ad hoc
/// signature is a name its author chose), is an interpreter or a shell
/// started on no file (a line of code, its input, a terminal), is a script
/// the sensor has no hash of, or was run from a scratch directory.
///
/// A script is its interpreter's signature, its name and the hash of the
/// file it was started on (`process.script_sha256`, the sensor's): the
/// interpreter's identity is not the script's, and the hash is. The same
/// file with one line changed is another program, and so is the same
/// script under another interpreter. The hash is of that one file: what it
/// loads when it runs (a module, a file it sources) is not in it, and shows
/// only in what the program then did. A connection that names no
/// host is its address, or its network when that is one of [`OWN_NETWORKS`].
/// Networks whose every address is their owner's own service, by AS
/// number: Apple's two. A connection to one with no host name is the
/// network, since Apple answers on each of its addresses and they change by
/// the hour. No other is here: on a network that hosts what its customers
/// put there (a cloud's, a CDN's, Google's), who owns the address is not who
/// answers on it, and one address passed says nothing of the next.
const OWN_NETWORKS: [u64; 2] = [714, 6185];

/// The network of a connection that names no host, when it is one of
/// [`OWN_NETWORKS`] and the address is on no list of hosting, VPN or Tor
/// ranges.
fn network(r: &Value) -> Option<String> {
    if s(r, "/connect/host").is_some() {
        return None;
    }
    let ip = r.pointer("/_facts/ips/connect.dst")?;
    let asn = ip["asn"].as_u64().filter(|a| OWN_NETWORKS.contains(a))?;
    let listed = ip.get("hosting").is_some() || ip["vpn"] == true || ip["tor"] == true;
    (!listed).then(|| format!("AS{asn}"))
}

pub fn tuples(records: &[Value]) -> (Vec<String>, bool) {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut every = true;
    for r in records {
        let event = s(r, "/event").unwrap_or("");
        if event == "prompt" {
            continue;
        }
        let team = s(r, "/process/team").unwrap_or("");
        let platform = r.pointer("/process/platform") == Some(&json!(true));
        let signer = s(r, "/process/signer").filter(|_| !team.is_empty() || platform);
        // a script: named, with the hash of its file
        let script = s(r, "/process/name").zip(s(r, "/process/script_sha256"));
        let own = s(r, "/process/path").filter(|p| match s(r, "/process/name") {
            Some(_) => script.is_some(),
            None => !runs_code(p),
        });
        let scratch = ["scratch_program", "unsigned"]
            .iter()
            .any(|f| r.pointer(&format!("/_facts/{f}")) == Some(&json!(true)));
        let (Some(signer), Some(_), false) = (signer, own, scratch) else {
            every = false;
            continue;
        };
        let above: Vec<&str> = match r.pointer("/lineage") {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let mut who = format!(
            "{team}\x1f{signer}\x1f{platform}\n{}\n{}",
            above.join("\x1f"),
            s(r, "/responsible").unwrap_or("")
        );
        if let Some((name, hash)) = script {
            who.push_str(&format!("\nscript\x1f{name}\x1f{hash}"));
        }
        let did = by.entry(who).or_default();
        if event == "exec" {
            did.insert(format!(
                "ran\x1f{}\x1f{}\x1f{}",
                s(r, "/exec/cwd").unwrap_or(""),
                r.pointer("/exec/args").unwrap_or(&Value::Null),
                r.pointer("/exec/env").unwrap_or(&Value::Null)
            ));
        } else if let Some(c) = s(r, "/process/command") {
            did.insert(format!("started\x1f{c}"));
        }
        if event == "connect" {
            let network = network(r);
            did.insert(format!(
                "{}\x1f{}\x1f{}\x1f{}",
                if network.is_some() { "net" } else { "to" },
                network
                    .as_deref()
                    .or(s(r, "/connect/host"))
                    .or(s(r, "/connect/dst"))
                    .unwrap_or("?"),
                r.pointer("/connect/port").unwrap_or(&Value::Null),
                s(r, "/connect/proto").unwrap_or("")
            ));
        }
        if let Some(detail) = r.get("detail") {
            did.insert(format!("other\x1f{event}\x1f{}", gist(event, detail)));
        }
        if let Some(file) = r.get("file") {
            did.insert(format!(
                "file\x1f{event}\x1f{}\x1f{}\x1f{file}\x1f{}\x1f{}",
                s(r, "/access").unwrap_or(""),
                r.pointer("/modified") == Some(&json!(true)),
                s(r, "/from").unwrap_or(""),
                // an edit is known by its lines: the same file written with
                // other lines is another thing done
                r.get("diff").map_or(String::new(), Value::to_string)
            ));
        }
    }
    let texts = by
        .into_iter()
        .map(|(who, did)| {
            let did: Vec<String> = did.into_iter().collect();
            format!("{who}\n{}", did.join("\n"))
        })
        .collect();
    (texts, every)
}

/// Whether a text's entry says it is known: the entry holds the text itself
/// (so two texts with one hash are never taken for each other) and the last
/// verdict on it, and it is known when that is the judge's `pass` or the
/// reviewer's `benign`. The reviewer's `malicious` takes it back, and no
/// pass of the judge's after that makes it known again.
pub fn passed(text: &str) -> bool {
    let Ok(Some(Scalar::Str(v))) = state::get(&cleared_key(text)) else {
        return false;
    };
    let kept: Value = serde_json::from_str(&v).unwrap_or(Value::Null);
    kept["text"] == text && matches!(kept["verdict"].as_str(), Some("pass" | "benign"))
}

/// Where a text of [`tuples`] is kept with the last verdict on it.
pub fn cleared_key(text: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    format!("baseline:cleared:{:016x}", h.finish())
}

/// Where a summary's texts wait for its verdict: `macos_verdicts` reads
/// them there, by the session and the summary's first record.
pub fn pending_key(rec: &Value) -> String {
    format!(
        "baseline:pending:{}:{}:{}",
        s(rec, "/session/id").unwrap_or("?"),
        s(rec, "/session/entry").unwrap_or("?"),
        s(rec, "/session/from").unwrap_or("?")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn did(event: &str, more: Value) -> Value {
        let mut r = json!({
            "event": event,
            "process": {"path": "/usr/bin/curl", "signer": "com.apple.curl", "platform": true},
            "lineage": ["/Applications/Example.app/Contents/MacOS/Example", "/sbin/launchd"],
        });
        for (k, v) in more.as_object().unwrap() {
            if k == "process" {
                r["process"]
                    .as_object_mut()
                    .unwrap()
                    .extend(v.as_object().unwrap().clone());
            } else {
                r[k] = v.clone();
            }
        }
        r
    }

    /// The same programs doing the same things are the same texts, in any
    /// order and however often; a different working directory, argument,
    /// file, port or parent is another text.
    #[test]
    fn a_window_is_known_by_exactly_what_its_programs_did() {
        let run = did(
            "exec",
            json!({"exec": {"args": ["curl", "-L", "https://github.com/a/b"], "cwd": "/Users/x/code"}}),
        );
        let to = did(
            "connect",
            json!({"connect": {"host": "github.com", "port": 443}}),
        );
        let (once, every) = tuples(&[run.clone(), to.clone()]);
        assert!(every);
        assert_eq!(once.len(), 1, "{once:?}");
        assert_eq!(tuples(&[to.clone(), run.clone(), to.clone()]).0, once);

        let other_repo = did(
            "exec",
            json!({"exec": {"args": ["curl", "-L", "https://github.com/a/c"], "cwd": "/Users/x/code"}}),
        );
        let other_cwd = did(
            "exec",
            json!({"exec": {"args": ["curl", "-L", "https://github.com/a/b"], "cwd": "/tmp"}}),
        );
        let other_port = did(
            "connect",
            json!({"connect": {"host": "github.com", "port": 22}}),
        );
        let mut other_parent = run.clone();
        other_parent["lineage"] = json!(["/usr/bin/make", "/sbin/launchd"]);
        for changed in [
            vec![other_repo, to.clone()],
            vec![other_cwd, to.clone()],
            vec![run.clone(), other_port],
            vec![other_parent, to.clone()],
            vec![
                run.clone(),
                to.clone(),
                did(
                    "open",
                    json!({"file": "/Users/x/.ssh/id_ed25519", "access": "read"}),
                ),
            ],
        ] {
            assert_ne!(tuples(&changed).0, once, "{changed:?}");
        }
        // which variables it was started holding a secret in is no part of
        // the text: a key exported in a shell does not make every program
        // under it unknown
        let mut holding = run.clone();
        holding["exec"]["secret_env"] = json!(["ACME_API_KEY"]);
        assert_eq!(tuples(&[holding, to.clone()]).0, once);
        // the same host from another program is that program's
        let chrome = did(
            "connect",
            json!({"connect": {"host": "github.com", "port": 443},
            "process": {"signer": "com.google.Chrome.helper", "team": "EQHXZ8M8AV", "platform": false}}),
        );
        assert_eq!(tuples(&[run, to, chrome]).0.len(), 2);
    }

    /// A connection with no host name is its address, and no other address
    /// of the same network.
    #[test]
    fn an_address_is_only_itself() {
        let at = |dst: &str| {
            did(
                "connect",
                json!({"connect": {"dst": dst, "port": 443, "proto": "quic"},
            "_facts": {"ips": {"connect.dst": {"org": "Example Cloud"}}}}),
            )
        };
        assert_ne!(tuples(&[at("192.0.2.1")]), tuples(&[at("192.0.2.2")]));
    }

    /// On Apple's own networks a connection with no host name is the
    /// network. One that names a host is the host, and an address a list
    /// has as hosting is itself.
    #[test]
    fn an_address_on_apple_s_network_is_the_network() {
        let at = |dst: &str, connect: Value, ip: Value| {
            let mut c = json!({"dst": dst, "port": 443, "proto": "quic"});
            c.as_object_mut()
                .unwrap()
                .extend(connect.as_object().unwrap().clone());
            did(
                "connect",
                json!({"connect": c, "_facts": {"ips": {"connect.dst": ip}}}),
            )
        };
        let apple = json!({"asn": 714, "org": "Apple Inc."});
        let one = tuples(&[at("192.0.2.1", json!({}), apple.clone())]);
        assert!(one.0[0].contains("net\x1fAS714\x1f443"));
        assert_eq!(one, tuples(&[at("192.0.2.2", json!({}), apple.clone())]));
        for (what, other) in [
            (
                "another of Apple's networks",
                at("192.0.2.2", json!({}), json!({"asn": 6185})),
            ),
            (
                "a named host",
                at("192.0.2.2", json!({"host": "example.com"}), apple.clone()),
            ),
            (
                "a hosting range",
                at(
                    "192.0.2.2",
                    json!({}),
                    json!({"asn": 714, "hosting": "datacenter"}),
                ),
            ),
            (
                "another owner",
                at("192.0.2.2", json!({}), json!({"asn": 15169})),
            ),
        ] {
            let other = tuples(&[other]);
            assert_ne!(one, other, "{what}");
            if what != "another of Apple's networks" {
                assert!(!other.0[0].contains("net\x1f"), "{what}");
            }
        }
    }

    /// A script whose file the sensor hashed is known by that hash: the
    /// same file doing the same things is the same text, and the file
    /// changed, the script under another name or under another interpreter
    /// is another.
    #[test]
    fn a_script_is_known_by_the_hash_of_its_file() {
        let hash = |c: char| c.to_string().repeat(64);
        let script = |name: &str, signer: &str, sha: Option<String>| {
            let mut r = did(
                "exec",
                json!({"exec": {"args": ["bash", "/Users/x/bin/backup.sh"], "cwd": "/"},
                    "process": {"path": "/bin/bash", "name": name, "signer": signer}}),
            );
            if let Some(sha) = sha {
                r["process"]["script_sha256"] = json!(sha);
            }
            r
        };
        let backup = "bash ~/bin/backup.sh";
        let (once, every) = tuples(&[script(backup, "com.apple.bash", Some(hash('a')))]);
        assert!(every);
        assert_eq!(once.len(), 1);
        assert!(once[0].contains(&hash('a')), "{once:?}");
        // what it connects to, later, is the same program's
        let mut to = script(backup, "com.apple.bash", Some(hash('a')));
        to["event"] = json!("connect");
        to["connect"] = json!({"host": "example.com", "port": 443});
        let (with, every) = tuples(&[script(backup, "com.apple.bash", Some(hash('a'))), to]);
        assert!(every);
        assert_eq!(with.len(), 1);
        assert_ne!(with, once);
        for (what, other) in [
            (
                "the file changed",
                script(backup, "com.apple.bash", Some(hash('b'))),
            ),
            (
                "another script with the same lines",
                script("bash ~/bin/other.sh", "com.apple.bash", Some(hash('a'))),
            ),
            (
                "another interpreter",
                script(backup, "com.apple.zsh", Some(hash('a'))),
            ),
        ] {
            let (texts, every) = tuples(&[other]);
            assert!(every, "{what}");
            assert_ne!(texts, once, "{what}");
        }
        // no hash: the sensor could not read the file, or wrote none
        let (texts, every) = tuples(&[script(backup, "com.apple.bash", None)]);
        assert!(!every);
        assert!(texts.is_empty());
        // a hash is not a signature: under an interpreter no vendor signed,
        // or from a scratch directory, the script is never known
        let mut ad_hoc = script(backup, "bash", Some(hash('a')));
        ad_hoc["process"]["platform"] = json!(false);
        assert!(!tuples(&[ad_hoc]).1);
        let mut scratch = script(backup, "com.apple.bash", Some(hash('a')));
        scratch["_facts"] = json!({"scratch_program": true});
        assert!(!tuples(&[scratch]).1);
    }

    /// A script the sensor has no hash of, an interpreter or a shell started
    /// on no file, a program its author signed for themselves or nobody
    /// signed, and one run from a scratch directory are never known: their
    /// window is judged, and what its other programs did still has its
    /// texts, for the verdict to be kept with.
    #[test]
    fn what_runs_code_or_has_no_vendor_is_never_known() {
        let run = json!({"exec": {"args": ["x"], "cwd": "/"}});
        let with = |more: Value| {
            let mut r = did("exec", run.clone());
            for (k, v) in more.as_object().unwrap() {
                r[k] = v.clone();
            }
            r
        };
        for (what, r) in [
            (
                "a script with no hash",
                with(
                    json!({"process": {"path": "/opt/homebrew/bin/node", "name": "node ~/x/a.js", "signer": "node", "team": "HX7739G8FX"}}),
                ),
            ),
            (
                "a shell",
                with(
                    json!({"process": {"path": "/bin/zsh", "signer": "com.apple.zsh", "platform": true}}),
                ),
            ),
            (
                "python by its version",
                with(
                    json!({"process": {"path": "/usr/bin/python3.9", "signer": "com.apple.python3", "platform": true}}),
                ),
            ),
            (
                "an ad hoc signature",
                with(
                    json!({"process": {"path": "/opt/homebrew/bin/gh", "signer": "gh", "platform": false}}),
                ),
            ),
            (
                "no signature",
                with(json!({"process": {"path": "/Users/x/a.out"}})),
            ),
            (
                "a scratch program",
                with(json!({"_facts": {"scratch_program": true}})),
            ),
        ] {
            let (texts, every) = tuples(&[did("exec", run.clone()), r]);
            assert!(!every, "{what}");
            assert_eq!(texts.len(), 1, "{what}");
        }
        // a prompt is the session's, and no program's
        assert!(tuples(&[did("exec", run), json!({"event": "prompt"})]).1);
    }
}
