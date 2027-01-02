//! What a window's programs did, exactly, and whether it has been passed
//! before: a window whose every program did only that is not judged again.

use crate::summary::{
    gist, is_loopback_ip, is_verified_apple_connect, runs_code, s, EPHEMERAL_PORT_MIN,
};
use crate::tangent::logs::log::Scalar;
use crate::tangent::logs::state;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// What a window's programs did, for baseline matching: for each program, one
/// text that holds who it is (its Developer ID team and signing identifier, or
/// Apple's own), every program above it and the app responsible for it, and
/// each thing it did: a command line with its working directory and the
/// variables that steer it, a file with what was done to it, a destination
/// with its port, an event with what it named. Watched files, arguments, and
/// external hosts stay exact; only three verified ephemeral forms normalize:
/// verified loopback destination IPs (`connect.dst`) on dynamic ports
/// (`>= 49152`), Apple platform binaries connecting to verified unhosted Apple
/// ASNs (`714`, `6185`) on Apple infrastructure domains, and UUID / `.tmp.<id>`
/// segments inside unlisted (`home_files`) paths only.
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

/// Whether `r`'s process has a verifiable Apple/vendor identity (not unsigned,
/// not scratch, and not an unhashed code runner/script).
pub(crate) fn is_identifiable(r: &Value) -> bool {
    let team = s(r, "/process/team").unwrap_or("");
    let platform = r.pointer("/process/platform") == Some(&json!(true));
    let signer = s(r, "/process/signer").filter(|_| !team.is_empty() || platform);
    let script = s(r, "/process/name").zip(s(r, "/process/script_sha256"));
    let own = s(r, "/process/path").filter(|p| match s(r, "/process/name") {
        Some(_) => script.is_some(),
        None => !runs_code(p),
    });
    let scratch = ["scratch_program", "unsigned"]
        .iter()
        .any(|f| r.pointer(&format!("/_facts/{f}")) == Some(&json!(true)));
    signer.is_some() && own.is_some() && !scratch
}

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

/// Normalized connection key for baseline matching:
/// - Verified loopback destination IPs (`connect.dst`, never untrusted SNI) on
///   true dynamic/ephemeral ports (`>= 49152`) normalize to `loopback:<proto>`.
///   Registered/well-known loopback ports (`< 49152`, e.g. 3000, 2375, 9050,
///   9222) keep their exact port.
/// - Apple platform binaries connecting to a verified unhosted Apple ASN
///   (714/6185) on an Apple infrastructure domain normalize to
///   `apple:<port>:<proto>`.
/// - Every other destination stays exact.
fn connect_key(r: &Value, platform: bool) -> (String, bool) {
    let proto = s(r, "/connect/proto").unwrap_or("");
    let port_u64 = r.pointer("/connect/port").and_then(Value::as_u64);
    let port = r.pointer("/connect/port").unwrap_or(&Value::Null);
    let host = s(r, "/connect/host");
    let dst = s(r, "/connect/dst");
    if let Some(d) = dst.filter(|d| is_loopback_ip(d)) {
        if port_u64.is_some_and(|p| p >= u64::from(EPHEMERAL_PORT_MIN)) {
            return (format!("loopback\x1f{proto}"), true);
        }
        return (format!("to\x1f{d}\x1f{port}\x1f{proto}"), true);
    }
    if platform && host.is_some() && is_verified_apple_connect(r) {
        return (format!("apple\x1f{port}\x1f{proto}"), true);
    }
    let network = network(r);
    let is_apple_net = network.is_some();
    let line = format!(
        "{}\x1f{}\x1f{}\x1f{}",
        if is_apple_net { "net" } else { "to" },
        network.as_deref().or(host).or(dst).unwrap_or("?"),
        port,
        proto
    );
    (line, is_apple_net)
}

/// Normalize ephemeral UUID and `.tmp.<id>` fragments in **unlisted
/// (`home_files`) paths only**. Sensitive watched `files` paths are NEVER
/// passed through this function.
fn normalize_unlisted_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // 8-4-4-4-12 hex UUID
        if i + 36 <= bytes.len()
            && bytes[i + 8] == b'-'
            && bytes[i + 13] == b'-'
            && bytes[i + 18] == b'-'
            && bytes[i + 23] == b'-'
            && bytes[i..i + 36]
                .iter()
                .enumerate()
                .all(|(k, b)| matches!(k, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        {
            out.push_str("<UUID>");
            i += 36;
            continue;
        }
        // `.tmp.<alnum/dot/dash/underscore>`
        if path[i..].starts_with(".tmp.") {
            out.push_str(".tmp.<ID>");
            i += 5;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'-' | b'_'))
            {
                i += 1;
            }
            continue;
        }
        let ch = path[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Per-program baseline descriptor produced by [`tuples_detailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramTuple {
    /// Exact (normalized) baseline text hashed by [`cleared_key`].
    pub text: String,
    /// True when every record in this tuple had ZERO sensitive `files`, ZERO
    /// `edits`, ZERO `other` details, ZERO steering `env`, and ZERO external
    /// non-Apple / non-loopback connections. Routine tuples may be learned and
    /// elided per program in single-part mixed windows.
    pub routine: bool,
    /// Every `summary::program_of(r)` name seen across all records grouped into
    /// this tuple (including siblings that share a signer and lineage).
    pub names: BTreeSet<String>,
}

#[cfg(test)]
pub fn tuples(records: &[Value]) -> (Vec<String>, bool) {
    let (detailed, every) = tuples_detailed(records);
    (detailed.into_iter().map(|t| t.text).collect(), every)
}

pub fn tuples_detailed(records: &[Value]) -> (Vec<ProgramTuple>, bool) {
    struct Acc {
        did: BTreeSet<String>,
        routine: bool,
        names: BTreeSet<String>,
    }
    let mut by: BTreeMap<String, Acc> = BTreeMap::new();
    let mut every = true;
    for r in records {
        let event = s(r, "/event").unwrap_or("");
        if event == "prompt" {
            continue;
        }
        if !is_identifiable(r) {
            every = false;
            continue;
        }
        let team = s(r, "/process/team").unwrap_or("");
        let platform = r.pointer("/process/platform") == Some(&json!(true));
        let signer = s(r, "/process/signer").unwrap_or("");
        let script = s(r, "/process/name").zip(s(r, "/process/script_sha256"));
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
        let pname = crate::summary::program_of(r);
        let acc = by.entry(who).or_insert_with(|| Acc {
            did: BTreeSet::new(),
            routine: true,
            names: BTreeSet::new(),
        });
        acc.names.insert(pname);
        let did = &mut acc.did;
        if event == "exec" {
            let env = r.pointer("/exec/env").unwrap_or(&Value::Null);
            if !env.is_null() {
                acc.routine = false;
            }
            did.insert(format!(
                "ran\x1f{}\x1f{}\x1f{}",
                s(r, "/exec/cwd").unwrap_or(""),
                r.pointer("/exec/args").unwrap_or(&Value::Null),
                env
            ));
        } else if let Some(c) = s(r, "/process/command") {
            did.insert(format!("started\x1f{c}"));
        }
        if event == "connect" {
            let (conn, apple_or_local) = connect_key(r, platform);
            if !apple_or_local {
                acc.routine = false;
            }
            did.insert(conn);
        }
        if let Some(detail) = r.get("detail") {
            acc.routine = false;
            did.insert(format!("other\x1f{event}\x1f{}", gist(event, detail)));
        }
        if let Some(file) = r.get("file") {
            let unlisted = r.pointer("/_facts/unlisted") == Some(&json!(true));
            if !unlisted || event == "edit" {
                acc.routine = false;
            }
            let file_str = match (unlisted, file.as_str()) {
                (true, Some(p)) => Value::String(normalize_unlisted_path(p)).to_string(),
                _ => file.to_string(),
            };
            let from_str = match (unlisted, s(r, "/from")) {
                (true, Some(p)) => normalize_unlisted_path(p),
                (_, Some(p)) => p.to_string(),
                (_, None) => String::new(),
            };
            did.insert(format!(
                "file\x1f{event}\x1f{}\x1f{}\x1f{file_str}\x1f{from_str}\x1f{}",
                s(r, "/access").unwrap_or(""),
                r.pointer("/modified") == Some(&json!(true)),
                // an edit is known by its lines: the same file written with
                // other lines is another thing done
                r.get("diff").map_or(String::new(), Value::to_string)
            ));
        }
    }
    let texts = by
        .into_iter()
        .map(|(who, acc)| {
            let did: Vec<String> = acc.did.into_iter().collect();
            ProgramTuple {
                text: format!("{who}\n{}", did.join("\n")),
                routine: acc.routine,
                names: acc.names,
            }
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

    #[test]
    fn loopback_ephemeral_ports_and_apple_domains_normalize_safely() {
        let conn = |host: Option<&str>, dst: &str, port: u16, platform: bool, asn: Option<u64>| {
            let mut c = json!({"dst": dst, "port": port, "proto": "tcp"});
            if let Some(h) = host {
                c["host"] = json!(h);
            }
            let mut r = did(
                "connect",
                json!({
                    "process": {"path": "/usr/libexec/nsurlsessiond", "signer": "com.apple.nsurlsessiond", "platform": platform},
                    "connect": c
                }),
            );
            if let Some(a) = asn {
                r["_facts"] = json!({"ips": {"connect.dst": {"asn": a, "org": "Apple Inc."}}});
            }
            r
        };
        // Verified loopback IP on true dynamic/ephemeral ports (>= 49152) normalizes;
        // registered/service ports (< 49152: 3000, 9222, 9050, 2375) stay exact.
        assert_eq!(
            tuples(&[conn(None, "127.0.0.1", 50001, true, None)]).0,
            tuples(&[conn(None, "127.0.0.1", 61234, true, None)]).0
        );
        assert_ne!(
            tuples(&[conn(None, "127.0.0.1", 3000, true, None)]).0,
            tuples(&[conn(None, "127.0.0.1", 9222, true, None)]).0
        );
        // Attacker-controlled SNI "localhost" or "updates.apple.com" to an external IP NEVER normalizes!
        let spoof_local = conn(Some("localhost"), "203.0.113.5", 55000, true, None);
        let real_local = conn(None, "127.0.0.1", 55000, true, None);
        assert_ne!(
            tuples(std::slice::from_ref(&spoof_local)).0,
            tuples(&[real_local]).0
        );
        assert!(!tuples_detailed(&[spoof_local]).0[0].routine);

        let spoof_apple = conn(Some("updates.apple.com"), "203.0.113.5", 443, true, None);
        assert!(!tuples_detailed(&[spoof_apple]).0[0].routine);

        // Apple platform binary connecting to verified Apple ASN 714 + Apple infra domain normalizes;
        // user-content iCloud domains do NOT normalize.
        assert_eq!(
            tuples(&[conn(
                Some("gsp85-ssl.ls.apple.com"),
                "17.248.192.44",
                443,
                true,
                Some(714)
            )])
            .0,
            tuples(&[conn(
                Some("configuration.apple.com"),
                "17.253.144.10",
                443,
                true,
                Some(714)
            )])
            .0
        );
        let icloud = conn(
            Some("p12-content.icloud.com"),
            "17.248.192.44",
            443,
            true,
            Some(714),
        );
        assert!(!tuples_detailed(&[icloud]).0[0].routine);

        // External domain stays exact and marks routine = false
        let (ext, _) =
            tuples_detailed(&[conn(Some("evil.example"), "198.51.100.7", 443, true, None)]);
        assert!(!ext[0].routine);
        assert_ne!(
            tuples(&[conn(Some("a.example"), "198.51.100.1", 443, true, None)]).0,
            tuples(&[conn(Some("b.example"), "198.51.100.2", 443, true, None)]).0
        );
        // Unlisted home_files normalize UUIDs and .tmp.<id>, but watched sensitive files NEVER normalize
        let unlisted_a = did(
            "create",
            json!({"file": "/Users/x/.copilot/session-state/5b06ed38-dafa-4c63-8f66-c000c7c7a801/workspace.yaml.tmp.414bac21",
                   "_facts": {"unlisted": true}}),
        );
        let unlisted_b = did(
            "create",
            json!({"file": "/Users/x/.copilot/session-state/11111111-2222-3333-4444-555555555555/workspace.yaml.tmp.99999999",
                   "_facts": {"unlisted": true}}),
        );
        assert_eq!(tuples(&[unlisted_a]).0, tuples(&[unlisted_b]).0);
        let watched_a = did(
            "open",
            json!({"file": "/Users/x/.ssh/5b06ed38-dafa-4c63-8f66-c000c7c7a801", "access": "read",
                   "_facts": {"credentials": true}}),
        );
        let watched_b = did(
            "open",
            json!({"file": "/Users/x/.ssh/11111111-2222-3333-4444-555555555555", "access": "read",
                   "_facts": {"credentials": true}}),
        );
        assert_ne!(
            tuples(std::slice::from_ref(&watched_a)).0,
            tuples(&[watched_b]).0
        );
        assert!(!tuples_detailed(&[watched_a]).0[0].routine);
    }
}
