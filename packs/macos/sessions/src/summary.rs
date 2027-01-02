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
/// Sealed Apple system daemon roots eligible for [`quiet_service`].
/// Deliberately excludes `/usr/sbin/` and `/usr/bin/` where admin and
/// network CLIs live (`sysadminctl`, `dseditgroup`, `systemsetup`, `tcpdump`).
pub const SYSTEM_SEALED: [&str; 3] = ["/System/", "/usr/libexec/", "/Library/Apple/"];
/// Apple's own AS numbers, where every unhosted address belongs to Apple.
pub const APPLE_OWN_ASNS: [u64; 2] = [714, 6185];
/// Apple-owned infrastructure domain suffixes (excluding user-content/storage
/// domains such as iCloud/CloudKit) eligible for [`quiet_service`] and baseline
/// normalization on Apple platform binaries when paired with a verified Apple ASN.
pub const APPLE_OWN_DOMAINS: &[&str] = &[
    ".apple.com",
    ".cdn-apple.com",
    ".mzstatic.com",
    ".apple-dns.net",
    ".aaplimg.com",
    ".itunes.com",
];
/// Apple-signed binaries under [`SYSTEM_SEALED`] that are NEVER silenced by
/// [`quiet_service`] (e.g., firewall/plist/network/auth utilities).
const QUIET_EXCLUDED: &[&str] = &[
    "plistbuddy",
    "socketfilterfw",
    "sshd-session",
    "sshd-keygen-wrapper",
    "sftp-server",
    "security",
    "sqlite3",
    "base64",
    "launchctl",
    "xpcservice",
    "installer",
    "pkgutil",
    "codesign",
    "spctl",
    "open",
    "osascript",
    "wish",
];

/// Whether `host` is an Apple-owned infrastructure domain in [`APPLE_OWN_DOMAINS`].
pub fn is_apple_domain(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    APPLE_OWN_DOMAINS
        .iter()
        .any(|sfx| h == sfx[1..] || h.ends_with(sfx))
}

/// Whether `dst` is a parsed loopback IP address (`127.0.0.0/8` or `::1`).
/// Only call on verified destination IPs (`connect.dst`), never untrusted SNI/DNS names.
pub fn is_loopback_ip(dst: &str) -> bool {
    let clean = dst.trim_matches(|c| c == '[' || c == ']');
    clean
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `host` is a literal loopback address or `"localhost"` (used only for
/// already-rendered summary strings in `format_connected`).
pub fn is_loopback_host(host: &str) -> bool {
    is_loopback_ip(host) || host.eq_ignore_ascii_case("localhost")
}

/// Whether a `connect` record's verified destination IP belongs to an unhosted
/// Apple-owned ASN (and, if a hostname/SNI is present, matches [`APPLE_OWN_DOMAINS`]).
pub fn is_verified_apple_connect(r: &Value) -> bool {
    let Some(ip) = r.pointer("/_facts/ips/connect.dst") else {
        return false;
    };
    let listed = ip.get("hosting").is_some() || ip["vpn"] == true || ip["tor"] == true;
    if listed {
        return false;
    }
    let is_apple_asn = ip
        .get("asn")
        .and_then(Value::as_u64)
        .is_some_and(|asn| APPLE_OWN_ASNS.contains(&asn));
    if !is_apple_asn {
        return false;
    }
    match s(r, "/connect/host") {
        Some(host) => is_apple_domain(host),
        None => true,
    }
}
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
/// [`RUNTIMES`], by the lowercased name (both exact and before any version).
pub fn runs_code(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let trimmed = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    RUNS_CODE.contains(&base.as_str())
        || RUNTIMES.contains(&base.as_str())
        || RUNS_CODE.contains(&trimmed)
        || RUNTIMES.contains(&trimmed)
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

/// A run of this many hex digits, or of base64's characters, in a command
/// line is data and not a name: one more than a SHA-512 in hex, the longest
/// run in a command line that is something's name (a commit is 40, a
/// SHA-256 64, a UUID's longest group 12, a SHA-512 in base64 88). A
/// character repeated, or a few of them, over this many is padding.
pub const RUN: usize = 129;
/// A shorter run is looked at from this many characters, and only for
/// whether it is text in hiding (`echo 6375726c…|xxd -r -p|sh`): 8 bytes
/// in hex, 12 in base64. Bytes that are not text are a name (a hash, a
/// commit, an id) and stay as they are. From here up nothing that is a
/// name was found to decode to text: not a command line of the recorded
/// sessions, a word of the dictionary, or a name or a hash in this
/// repository. Below, some do: a UUID's last group of 12 hex digits, one
/// time in some hundreds, and a word of 12 letters or fewer as base64.
pub const TEXT: usize = 16;
/// A unit that repeats is this many characters at the most.
pub const UNIT: usize = 16;

/// About how many tokens a model reads `text` as. The pack's bounds are in
/// bytes, and bytes are not what a model's context is counted in: a word is
/// a token, and each digit of a hash is one. Counted by what a character
/// is:
///
/// - ASCII letters in a row, from one capital to the next (`DerivedData` is
///   two), are a token for every four;
/// - a digit is one;
/// - a space is none, and any other ASCII character half of one;
/// - a character outside ASCII is two.
///
/// Set against the tokenizer of the model the pack bundles, on the
/// summaries of recorded sessions and on made-up text: a summary comes out
/// a fifth over what the tokenizer counts (between 1.1 and 1.4 times), hex
/// and digits as counted, base64 a quarter under, and letters at random at
/// half. It is the same sum for any model: another's tokenizer differs by
/// less than hex does from prose.
pub fn tokens(text: &str) -> usize {
    let word = |letters: usize| letters.div_ceil(4) * 4;
    // in quarters of a token
    let (mut quarters, mut letters, mut lower) = (0, 0, false);
    for c in text.chars() {
        if c.is_ascii_alphabetic() {
            if lower && c.is_ascii_uppercase() {
                quarters += word(letters);
                letters = 0;
            }
            letters += 1;
            lower = c.is_ascii_lowercase();
            continue;
        }
        quarters += word(letters);
        letters = 0;
        quarters += match c {
            '0'..='9' => 4,
            ' ' => 0,
            c if c.is_ascii() => 2,
            _ => 8,
        };
    }
    (quarters + word(letters)).div_ceil(4)
}

/// What kind of file bytes are, where their first few say.
const KINDS: [(&[u8], &str); 10] = [
    (b"\x1f\x8b", "gzip"),
    (b"PK\x03\x04", "zip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\xcf\xfa\xed\xfe", "Mach-O program"),
    (b"\xce\xfa\xed\xfe", "Mach-O program"),
    (b"\xca\xfe\xba\xbe", "universal Mach-O program or Java class"),
    (b"\x7fELF", "ELF program"),
    (b"bplist00", "binary property list"),
];

/// The bytes a run of hex digits stands for, when it is pairs of them.
fn unhex(run: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    if run.len() % 2 == 1 {
        return None;
    }
    run.as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// The bytes a run of base64 stands for, in either alphabet (`+/` or `-_`):
/// its whole groups of four, and of a last group short of four what that
/// holds.
fn unbase64(run: &str) -> Option<Vec<u8>> {
    let six = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(run.len() / 4 * 3);
    for group in run.as_bytes().chunks(4) {
        let mut bits = 0u32;
        for b in group {
            bits = bits << 6 | u32::from(six(*b)?);
        }
        bits <<= 6 * (4 - group.len());
        out.extend(&bits.to_be_bytes()[1..group.len()]);
    }
    Some(out)
}

/// The runs of printable ASCII in `data`, four characters or more, a line
/// each, as `strings` prints them and as `macos_review` reads a binary file.
fn strings(data: &[u8]) -> String {
    data.split(|b| !(b.is_ascii_graphic() || *b == b' '))
        .filter(|run| run.len() >= 4)
        .map(|run| String::from_utf8_lossy(run))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What stands in a command line for a run of `chars` characters in
/// `encoding` (`hex`, `base64`) that is `bytes`: `{"hex": 8192, "text": …}`
/// with the text they are, when they are text (UTF-8 with no control
/// character but a tab and the ends of lines); else how many bytes, their
/// kind where their first bytes say ([`KINDS`]) or `not text`, and the
/// `strings` in them, so that text among bytes is still read. None for
/// bytes that are neither text nor of a known kind when `sure` is not set:
/// only a run that cannot be anything but data is taken for data.
///
/// A run shorter than [`RUN`] is not stood for: it stays in the line, and
/// when it is text, of ASCII alone, `{"decoded": "hex", "text": …}` after it
/// says what it reads as. For any other short run, None.
fn decoded(encoding: &str, chars: usize, bytes: &[u8], sure: bool) -> Option<Value> {
    let plain = |c: char| !c.is_control() || "\t\n\r".contains(c);
    let text = std::str::from_utf8(bytes).ok().filter(|text| text.chars().all(plain));
    if chars < RUN {
        return text.filter(|text| text.is_ascii()).map(|text| json!({"decoded": encoding, "text": text}));
    }
    let mut m = Map::new();
    m.insert(encoding.into(), json!(chars));
    match text {
        Some(text) => {
            m.insert("text".into(), json!(text));
        }
        _ => {
            let kind = KINDS.iter().find(|(first, _)| bytes.starts_with(first));
            if kind.is_none() && !sure {
                return None;
            }
            m.insert("bytes".into(), json!(bytes.len()));
            m.insert("kind".into(), json!(kind.map_or("not text", |k| k.1)));
            let strings = strings(bytes);
            if !strings.is_empty() {
                m.insert("strings".into(), json!(strings));
            }
        }
    }
    Some(Value::Object(m))
}

/// `text` in pieces: each run in it of [`TEXT`] characters or more that are
/// all `of` with what `note` makes of it, where it makes something, and the
/// text between them as it was. The note stands in place of a run of
/// [`RUN`] characters or more, and after a shorter one, which is kept. A
/// long run that is one unit repeated is left for [`repeats`].
fn runs(text: &str, of: impl Fn(char) -> bool, note: impl Fn(&str) -> Option<Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let (mut kept, mut at) = (0, 0);
    while at < text.len() {
        let run = text[at..].find(|c| !of(c)).map_or(text.len(), |n| at + n);
        if run == at {
            at += text[at..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        // every character of a run is one byte: none of them is outside ASCII.
        // One unit over and over is padding, whatever it would decode to
        let bytes = text[at..run].as_bytes();
        let long = run - at >= RUN;
        let padding = long && (1..=UNIT).any(|unit| bytes[unit..] == bytes[..bytes.len() - unit]);
        let data = run - at >= TEXT && !padding;
        if let Some(note) = data.then(|| note(&text[at..run])).flatten() {
            let to = if long { at } else { run };
            if kept < to {
                out.push(json!(text[kept..to]));
            }
            out.push(note);
            kept = run;
        }
        at = run;
    }
    if kept < text.len() {
        out.push(json!(text[kept..]));
    }
    out
}

/// `text` in pieces, with what repeats in it said once: a unit of up to
/// [`UNIT`] characters repeated over [`RUN`] of them or more is
/// `{"repeated": "A", "times": 5000}`, the shortest unit that will do.
fn repeats(text: &str) -> Vec<Value> {
    let chars: Vec<char> = text.chars().collect();
    // (where it starts, the unit's length, how often)
    let mut found: Vec<(usize, usize, usize)> = Vec::new();
    for unit in 1..=UNIT {
        let mut from = 0;
        for at in 0..=chars.len().saturating_sub(unit) {
            if at + unit < chars.len() && chars[at] == chars[at + unit] {
                continue;
            }
            // `from..at + unit` is the unit over and over
            let (start, long) = (from, at + unit - from);
            from = at + 1;
            let clear = |f: &(usize, usize, usize)| start + long <= f.0 || f.0 + f.1 * f.2 <= start;
            if long >= RUN && found.iter().all(clear) {
                found.push((start, unit, long / unit));
            }
        }
    }
    found.sort();
    let said = |range: std::ops::Range<usize>| json!(chars[range].iter().collect::<String>());
    let mut out = Vec::new();
    let mut kept = 0;
    for (start, unit, times) in found {
        if kept < start {
            out.push(said(kept..start));
        }
        out.push(json!({"repeated": said(start..start + unit), "times": times}));
        kept = start + unit * times;
    }
    if kept < chars.len() {
        out.push(said(kept..chars.len()));
    }
    out
}

/// A command line as the summary shows it: as it was, or, with data or
/// padding in it, a list of its pieces in order. A string in the list is
/// the line's own text, and an object is the summary's word for what stood
/// there:
///
/// - `{"hex": 8192, "text": "…"}` for a run of 8,192 hex digits, with the
///   text they decode to; `{"hex": 8192, "bytes": 4096, "kind": "gzip",
///   "strings": "…"}` when they are not text ([`decoded`]). A blob costs a
///   model a token a character and tells it nothing; what it decodes to is
///   what the command was given, at a quarter of the tokens.
/// - `{"base64": …}` the same for base64, when it decodes to text or to a
///   file of a known kind. A long path is base64's characters too, and
///   decodes to nothing: a run that is neither stays as it was, as does a
///   run of digits alone, which is a number.
/// - `{"repeated": "A", "times": 5000}` for padding ([`repeats`]).
/// - `{"decoded": "hex", "text": "curl -s …"}` after a run of [`TEXT`]
///   characters or more and fewer than [`RUN`] that is text in hex or in
///   base64. The run stays in the line before it: a run this short is as
///   a rule a name, and a name is never taken out, whatever it reads as.
///
/// It goes by the form of the line alone, and only for runs of [`TEXT`]
/// characters or more: a line with none is the string it was. Decoding is
/// done once: text that was decoded is shown as it came out, whatever is
/// encoded in it. Nothing else is taken out or cut short here, however
/// long the line. One argument longer than [`ARG_BYTES`] is cut where the
/// line is put together ([`Line::argument`]).
///
/// A command line cannot write one of these itself. Whatever it holds is
/// inside a string, and the objects are the summary's alone: a line that
/// spells out `{"hex": 8, "text": "ls"}` is a string that says so. What an
/// object holds of the line (decoded text, a unit) is as much its author's
/// as the rest of the line.
pub fn shown(line: &str) -> Value {
    if line.len() < TEXT {
        return json!(line);
    }
    let each = |pieces: Vec<Value>, cut: &dyn Fn(&str) -> Vec<Value>| -> Vec<Value> {
        pieces
            .into_iter()
            .flat_map(|p| match p.as_str() {
                Some(text) => cut(text),
                None => vec![p],
            })
            .collect()
    };
    let hex = |text: &str| {
        runs(text, |c| c.is_ascii_hexdigit(), |run| {
            // digits alone are a number
            let lettered = run.bytes().any(|b| b.is_ascii_alphabetic());
            decoded("hex", run.len(), &unhex(run).filter(|_| lettered)?, true)
        })
    };
    let base64 = |text: &str| {
        runs(text, |c| c.is_ascii_alphanumeric() || "+/-_".contains(c), |run| {
            decoded("base64", run.len(), &unbase64(run)?, false)
        })
    };
    let pieces = each(each(hex(line), &base64), &repeats);
    match pieces.as_slice() {
        [Value::String(_)] => json!(line),
        _ => Value::Array(pieces),
    }
}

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
            && !runs_code(path)
            && !facts
            && r.pointer("/exec/env").is_none()
            && r.get("detail").is_none()
            && r.pointer("/process/tty").is_none()
    })
}

/// Whether a `connect` record targets only verified Apple infrastructure
/// (unhosted Apple ASN 714/6185, plus Apple infrastructure domain if a host is
/// present) or a verified loopback destination IP (`connect.dst`).
/// Never trusts attacker-controlled `connect.host` / SNI alone.
fn apple_or_loopback_connect(r: &Value) -> bool {
    if s(r, "/connect/dst").is_some_and(is_loopback_ip) {
        return true;
    }
    is_verified_apple_connect(r)
}

/// Whether `r`'s `exec` arguments are bare (matching [`idle_service`]):
/// no arguments, `xpcproxy`, or Spotlight's fixed `mdworker_shared` arguments.
fn bare_daemon_exec(r: &Value, path: &str) -> bool {
    if path == XPCPROXY {
        return true;
    }
    match r.pointer("/exec/args").and_then(Value::as_array) {
        None => true,
        Some(a) if a.len() <= 1 => true,
        Some(a) if path == SPOTLIGHT_WORKER => a
            .iter()
            .skip(1)
            .map(|v| v.as_str().unwrap_or(""))
            .eq(SPOTLIGHT_WORKER_ARGS),
        Some(_) => false,
    }
}

/// Whether a `connect` record's `process.command` has no extra arguments
/// (absent, empty, or just the binary path/basename itself).
fn bare_daemon_command(r: &Value, path: &str) -> bool {
    match s(r, "/process/command") {
        None | Some("") => true,
        Some(cmd) => {
            let trimmed = cmd.trim();
            let base = path.rsplit('/').next().unwrap_or(path);
            trimmed == path || trimmed == base
        }
    }
}

/// A window of launchd-spawned Apple platform system daemons that touched no
/// watched or home file, set no steering variable, passed no non-bare
/// arguments, ran no code-runner or excluded utility, had no terminal, and at
/// most connected to verified Apple infrastructure or loopback IPs.
///
/// Callers must only silence a window with this when the session has no prior
/// memory (`so_far`, `alerted`, `reviewed`, or active agent turn).
pub fn quiet_service(records: &[Value]) -> bool {
    if records.is_empty() {
        return false;
    }
    records.iter().all(|r| {
        let event = s(r, "/event").unwrap_or("");
        if event != "exec" && event != "connect" {
            return false;
        }
        let path = s(r, "/process/path").unwrap_or("");
        if r.pointer("/process/platform") != Some(&json!(true))
            || !SYSTEM_SEALED.iter().any(|dir| path.starts_with(dir))
            || r.get("parents") != Some(&json!(["/sbin/launchd"]))
        {
            return false;
        }
        let base = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        let trimmed = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        if runs_code(path)
            || QUIET_EXCLUDED.contains(&base.as_str())
            || QUIET_EXCLUDED.contains(&trimmed)
        {
            return false;
        }
        // Only `ips` (on connect) may appear in `_facts`; any file group,
        // `unlisted`, `unsigned`, `scratch_program`, or `steering_env` fails.
        let bad_facts = match r.get("_facts") {
            Some(Value::Object(facts)) => facts.iter().any(|(k, v)| {
                if k == "ips" && event == "connect" {
                    return false;
                }
                !(v.is_null() || v == &json!(false) || v == &json!([]))
            }),
            Some(_) => true,
            None => false,
        };
        if bad_facts
            || r.pointer("/exec/env").is_some()
            || r.get("detail").is_some()
            || r.pointer("/process/tty").is_some()
            || r.get("file").is_some()
        {
            return false;
        }
        if event == "exec" {
            bare_daemon_exec(r, path)
        } else {
            bare_daemon_command(r, path) && apple_or_loopback_connect(r)
        }
    })
}

/// `_facts` keys that are not a file's group.
pub const NOT_GROUPS: &[&str] = &["rename_over", "scratch_program", "unsigned", "steering_env"];

/// The `_facts` key of a file kept for where it is and in no group.
const UNLISTED: &str = "/_facts/unlisted";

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

/// One argument of a command line is shown whole up to this many bytes. Of
/// the command lines of recorded sessions, nine in ten are under 230 bytes
/// whole, and one argument longer than this was a file handed over as text
/// (a profile, a script, a document) and never a path, an address or an
/// option. Sixteen lines of 441 held three fifths of all the bytes.
pub const ARG_BYTES: usize = 800;
/// Of a longer argument: this much of its start,
pub const ARG_START: usize = 300;
/// this much from each of two places in what is between, a third and two
/// thirds of the way in,
pub const ARG_MID: usize = 100;
/// and this much of its end.
pub const ARG_END: usize = 200;

/// An argument of this many bytes or more that an earlier command line of
/// the summary had too, to the byte, is said by its length and how it
/// begins: twice what the note takes.
pub const AGAIN_BYTES: usize = 120;
/// How much of its start says which one it was.
pub const AGAIN_BEGINS: usize = 40;

/// A list of paths in one argument is folded from this many paths
pub const LIST_ITEMS: usize = 6;
/// and this many bytes: `PATH` as a new Mac has it is five and under 100.
pub const LIST_BYTES: usize = 300;
/// What a folded list shows of its paths after what they share, or of its
/// names, in bytes: the first of them that fit.
pub const LIST_SHOWN: usize = 400;
/// An option given with a variable this many times in a row is folded.
pub const PAIRS: usize = 8;

/// As many of `all`, in order, as are [`LIST_SHOWN`] bytes together, and
/// how many are not among them.
fn first_of<'a>(all: &[&'a str]) -> (Vec<&'a str>, usize) {
    let mut bytes = 0;
    let fit = all.iter().take_while(|a| {
        bytes += a.len();
        bytes <= LIST_SHOWN
    });
    let shown: Vec<&str> = fit.copied().collect();
    let more = all.len() - shown.len();
    (shown, more)
}

/// An argument that is a list of paths (`-I/opt/a/x:/opt/a/y:…`,
/// `CPATH=…`, joined by `:` or by `,`), as what stands before the list and
/// the summary's note of it: `{"paths": 37, "joined_by": ":", "under":
/// "/opt/a/", "tails": ["x", "y", …], "more": 20}`. `under` is what every
/// path begins with, to a `/`; `tails` are the rest of each, each once, in
/// order, the first [`LIST_SHOWN`] bytes of them; `more` is how many
/// different ones are not shown, and is absent when all are.
///
/// It is a list by its form: [`LIST_ITEMS`] or more pieces, every one a
/// path from the root, a home or `.`, [`LIST_BYTES`] or more together. An
/// address (`https://host:8443/x`) is no such list, and neither is one
/// with a piece that is not a path. With every tail shown nothing is left
/// out, and the list is only written shorter. With `more`, paths are left
/// out and counted; the record of the start has them.
fn path_list(arg: &str) -> Option<(&str, Value)> {
    let rooted = |a: &str| ["/", "~/", "./", "../"].iter().any(|at| a.starts_with(at));
    let slash = arg.find('/')?;
    // back over the `~`, `.` or `..` the first path begins with
    let start = arg[..slash].trim_end_matches(['.', '~']).len();
    let (before, list) = arg.split_at(start);
    if list.len() < LIST_BYTES {
        return None;
    }
    [':', ','].into_iter().find_map(|by| {
        let paths: Vec<&str> = list.split(by).collect();
        if before.contains(by) || paths.len() < LIST_ITEMS || !paths.iter().all(|p| rooted(p)) {
            return None;
        }
        let shared = paths.iter().fold(paths[0].len(), |n, p| {
            let same = paths[0].bytes().zip(p.bytes()).take_while(|(a, b)| a == b).count();
            n.min(same)
        });
        let under = &paths[0][..paths[0].as_bytes()[..shared].iter().rposition(|&b| b == b'/')? + 1];
        let mut tails: Vec<&str> = Vec::new();
        for path in &paths {
            let tail = &path[under.len()..];
            if !tails.contains(&tail) {
                tails.push(tail);
            }
        }
        let (shown, more) = first_of(&tails);
        let mut note = json!({"paths": paths.len(), "joined_by": by.to_string(), "under": under, "tails": shown});
        if more > 0 {
            note["more"] = json!(more);
        }
        Some((before, note))
    })
}

/// The name in `NAME=value`, when it is a variable's: letters, digits and
/// `_`, and no digit first.
fn variable(arg: &str) -> Option<&str> {
    let (name, _) = arg.split_once('=')?;
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let first = name.chars().next()?;
    (!first.is_ascii_digit() && name.chars().all(named)).then_some(name)
}

/// One option given with a variable over and over, at the start of `args`
/// (`--env PATH=… --env HOME=… --env TERM=…`, a whole environment handed
/// on): how many arguments that is, and the summary's note of them,
/// `{"option": "--env", "times": 85, "names": ["PATH", "HOME", …], "more":
/// 40, "values": 1650}`. `names` are the variables in order, the first
/// [`LIST_SHOWN`] bytes of them; `more` is how many are not shown;
/// `values` is how many bytes their values came to, none of which is
/// shown.
///
/// By its form: the same argument that begins with `-`, [`PAIRS`] times
/// or more in a row, each time followed by `NAME=value` ([`variable`]). An
/// option followed by anything else (a script, a path, `key.name=value`)
/// is written as it was.
fn pairs(args: &[String]) -> Option<(usize, Value)> {
    let option = args.first().filter(|a| a.len() > 1 && a.starts_with('-'))?;
    let mut names: Vec<&str> = Vec::new();
    let mut values = 0;
    while let [again, value, ..] = &args[2 * names.len()..] {
        let Some(name) = variable(value).filter(|_| again == option) else {
            break;
        };
        values += value.len() - name.len() - 1;
        names.push(name);
    }
    if names.len() < PAIRS {
        return None;
    }
    let (shown, more) = first_of(&names);
    let mut note = json!({"option": option, "times": names.len(), "names": shown, "values": values});
    if more > 0 {
        note["more"] = json!(more);
    }
    Some((2 * names.len(), note))
}

/// A long text as what a summary shows of it: its start, two pieces from
/// between and its end, and how many bytes were between each, in order.
/// None for one of [`ARG_BYTES`] or fewer.
///
/// The start is what the text is (`(version 1)`, `#!/bin/sh`, `import`),
/// the end is where a line that was added to one is, and the two pieces
/// between say whether the middle is more of the same. They do not show
/// what is in the middle: where they fall follows from the length, which
/// is the author's to choose, and so a line put between them is not seen
/// here. What is seen is that there was a middle, and how long. The
/// record of the start holds the line whole.
fn shortened(text: &str) -> Option<(Vec<&str>, Vec<usize>)> {
    if text.len() <= ARG_BYTES {
        return None;
    }
    let at = |mut i: usize| {
        while !text.is_char_boundary(i) {
            i += 1;
        }
        i
    };
    let (start, end) = (at(ARG_START), at(text.len() - ARG_END));
    let third = (end - start) / 3;
    let mut kept = vec![&text[..start]];
    let mut left = Vec::new();
    let mut from = start;
    for i in 1..=2 {
        let a = at(start + third * i - ARG_MID / 2);
        let b = at(a + ARG_MID).min(end);
        left.push(a - from);
        kept.push(&text[a..b]);
        from = b;
    }
    left.push(end - from);
    kept.push(&text[end..]);
    Some((kept, left))
}

/// A command line as a summary writes it: text, and between the text the
/// summary's notes of what stood there ([`shown`]).
#[derive(Default)]
struct Line {
    pieces: Vec<Value>,
    text: String,
    /// whether anything was written other than as it was
    noted: bool,
}

impl Line {
    /// The text so far, with the data in it said for what it is.
    fn flush(&mut self) {
        if self.text.is_empty() {
            return;
        }
        match shown(&std::mem::take(&mut self.text)) {
            Value::Array(pieces) => self.pieces.extend(pieces),
            text => self.pieces.push(text),
        }
    }

    /// The space before the next argument.
    fn space(&mut self) {
        self.text.push(' ');
    }

    fn note(&mut self, note: Value) {
        self.flush();
        self.pieces.push(note);
        self.noted = true;
    }

    /// One argument: as it is, or a long one by its start, its end and two
    /// pieces from between, with `{"cut": N}` for each N bytes left out and
    /// on the first of them `of`, the argument's whole length.
    ///
    /// What an argument decodes to is as long as it is: a long run of hex
    /// or base64 in it is decoded first ([`shown`]), and long text that
    /// comes out is cut the same way, inside its note: `text` is its start,
    /// `middle` the two pieces, `end` its end and `cut` the bytes of it not
    /// shown.
    ///
    /// A list of paths is folded to what its paths share ([`path_list`]).
    ///
    /// An argument of [`AGAIN_BYTES`] or more that is in `seen`, the
    /// arguments the summary has shown so far under any program, is
    /// `{"again": N, "begins": "…"}`: the same N bytes as before, by their
    /// first [`AGAIN_BEGINS`]. A wrapper starts its tool with the arguments
    /// it was given, and both are in the summary. It is the same text only
    /// when every byte is: one changed, and it is shown as its own.
    fn argument(&mut self, arg: &str, seen: &mut BTreeSet<String>) {
        if arg.len() >= AGAIN_BYTES && !seen.insert(arg.to_string()) {
            self.note(json!({"again": arg.len(), "begins": cut(arg, AGAIN_BEGINS).trim_end_matches('…')}));
            return;
        }
        if let Some((before, list)) = path_list(arg) {
            self.text.push_str(before);
            self.note(list);
            return;
        }
        if arg.len() <= ARG_BYTES {
            self.text.push_str(arg);
            return;
        }
        self.flush();
        let pieces = match shown(arg) {
            Value::Array(pieces) => pieces,
            text => vec![text],
        };
        for piece in pieces {
            match piece {
                Value::String(text) => match shortened(&text) {
                    Some((kept, left)) => {
                        for (i, text) in kept.iter().enumerate() {
                            self.pieces.push(json!(text));
                            match left.get(i) {
                                Some(n) if i == 0 => self.note(json!({"cut": n, "of": arg.len()})),
                                Some(n) => self.note(json!({"cut": n})),
                                None => {}
                            }
                        }
                    }
                    None => self.pieces.push(json!(text)),
                },
                Value::Object(mut note) => {
                    let key = if note.contains_key("text") { "text" } else { "strings" };
                    let text = note.get(key).and_then(Value::as_str).unwrap_or("").to_string();
                    if let Some((kept, left)) = shortened(&text) {
                        note.insert(key.into(), json!(kept[0]));
                        note.insert("middle".into(), json!(kept[1..kept.len() - 1]));
                        note.insert("end".into(), json!(kept[kept.len() - 1]));
                        note.insert("cut".into(), json!(left.iter().sum::<usize>()));
                        self.noted = true;
                    }
                    self.pieces.push(Value::Object(note));
                }
                other => self.pieces.push(other),
            }
        }
    }
}

/// A command line a program was started with.
struct Ran {
    line: String,
    /// its arguments after the program's own name, when the record has
    /// them one by one
    args: Option<Vec<String>>,
    /// the program, as the line begins
    who: String,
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
    /// path -> its changes in order, of the files no list names, kept for
    /// where they are: apart from `files`, so that however many there are
    /// none of those is folded or cut for them
    home_files: BTreeMap<String, Vec<&'static str>>,
    /// path -> the lines its writes added and removed, and how many more
    /// there were than are kept
    edits: BTreeMap<String, Edit>,
    env: Map<String, Value>,
    /// whether a start of it had other steering variables than the program
    /// that started it: `env` is shown either way, and one every program
    /// under a shell inherits is nothing this one did
    steered: bool,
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
            || self.steered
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
    for c in ["linked", "cloned", "created", "deleted", "renamed into place", "written"] {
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

/// Files by what was done to them, each list collapsed ([`collapse`]).
fn by_change<'a>(files: impl Iterator<Item = (&'a String, &'a Vec<&'static str>)>) -> Value {
    let mut by: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (path, seq) in files {
        by.entry(change(seq)).or_default().insert(path.clone());
    }
    let lists = by.into_iter().map(|(c, ps)| (c.to_string(), json!(collapse(&ps))));
    Value::Object(lists.collect())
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
        // an agent's command is the one argument of its line
        let (args, said) = match agent_command(&args) {
            Some(command) => {
                let said = command.strip_prefix("-c ").unwrap_or(&command).to_string();
                (command, Some(vec!["-c".to_string(), said]))
            }
            None => (args, each.clone()),
        };
        let line = format!("{who} {args}").trim_end().to_string();
        match p.ran.iter_mut().find(|ran| ran.line == line) {
            Some(ran) => ran.n += 1,
            None => {
                // a line that is like no other is its own kind
                let alike = each
                    .as_deref()
                    .and_then(alike)
                    .unwrap_or_else(|| line.clone());
                p.ran.push(Ran { line, args: said, who: who.clone(), n: 1, alike });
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
        "link" => "linked",
        "clone" => "cloned",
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
        Some(from) if matches!(event, "rename" | "link" | "clone") => format!("{} (from {})", tilde(path), tilde(from)),
        _ => tilde(path),
    };
    if r.pointer(UNLISTED) == Some(&json!(true)) {
        p.home_files.entry(shown).or_default().push(ch);
        // not among `events`, which orders the programs: the rest of the
        // summary is what it would be without these
        p.events -= 1;
        return;
    }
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

/// A chain of parents two programs share is said once. Each program keeps
/// the one program above it, and where what is above that is also above
/// another program of the summary, `{"chain": "A"}` stands for it: the
/// summary's `chains` has `A`, the programs in order, nearest first, to
/// where the chain ends. A build's thirty compilers are under the same
/// shell, terminal and launchd, and said that thirty times over.
///
/// It is the longest run to the chain's end that another program has too,
/// of two programs or more: one alone is shorter than its name. Nothing is
/// left out: a chain reads as it did with the named one put back.
pub fn chains(programs: &mut [Value]) -> Option<Value> {
    let above = |p: &Value| -> Vec<String> {
        let all = p["parents"].as_array().map(Vec::as_slice).unwrap_or_default();
        match all.iter().map(Value::as_str).collect::<Option<Vec<_>>>() {
            Some(all) => all.into_iter().skip(1).map(str::to_string).collect(),
            None => Vec::new(),
        }
    };
    // each run to a chain's end, with how many programs have it
    let mut had: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    for p in programs.iter() {
        let above = above(p);
        for from in 0..above.len().saturating_sub(1) {
            *had.entry(above[from..].to_vec()).or_default() += 1;
        }
    }
    let mut named: Vec<Vec<String>> = Vec::new();
    for p in programs.iter_mut() {
        let above = above(p);
        let Some(from) = (0..above.len().saturating_sub(1)).find(|&from| had[&above[from..]] > 1)
        else {
            continue;
        };
        let shared = &above[from..];
        let i = named.iter().position(|n| n == shared).unwrap_or_else(|| {
            named.push(shared.to_vec());
            named.len() - 1
        });
        if let Some(parents) = p["parents"].as_array_mut() {
            parents.truncate(1 + from);
            parents.push(json!({"chain": chain_name(i)}));
        }
    }
    if named.is_empty() {
        return None;
    }
    let all: Map<String, Value> = named
        .into_iter()
        .enumerate()
        .map(|(i, chain)| (chain_name(i), json!(chain)))
        .collect();
    Some(Value::Object(all))
}

/// `A` to `Z`, then `A2` to `Z2`, and on.
fn chain_name(i: usize) -> String {
    let letter = (b'A' + (i % 26) as u8) as char;
    match i / 26 {
        0 => letter.to_string(),
        round => format!("{letter}{}", round + 1),
    }
}

/// A program's command lines as the summary shows them, the most run first:
/// each with how often, when more than once, and with the data and the
/// padding in it said for what they are ([`shown`]).
///
/// `fold` is for a program that did nothing on record but start, and is not
/// one that runs the code it is handed. Past [`ALIKE_BYTES`] of command
/// lines, its lines of [`ALIKE_LINE`] bytes and more that are alike
/// ([`alike`]) are one line: the first of them, by its start and its end,
/// with how many more there were and how often they ran in all. A shorter
/// line, and a line like no other, is shown as it was. What
/// this leaves out is the other files a compiler was given and the other
/// values of its options, and the lake has each of those lines. It is not
/// done for a program with a file, a connection, a steering variable the
/// program that started it is not seen to have had, or
/// any other event on it in the window, whose every command line may be
/// the one that explains it; nor for a shell, an interpreter or a runtime,
/// whose arguments are what it does.
fn lines(mut ran: Vec<Ran>, fold: bool, seen: &mut BTreeSet<String>) -> Vec<Value> {
    let mut said = |r: &Ran, n: usize| {
        // argument by argument, when one of them is not written as it was
        let by_argument = r.args.as_deref().and_then(|args| {
            let mut line = Line::default();
            line.text.push_str(&r.who);
            let mut at = 0;
            while at < args.len() {
                line.space();
                match pairs(&args[at..]) {
                    Some((taken, note)) => {
                        line.note(note);
                        at += taken;
                    }
                    None => {
                        line.argument(&args[at], seen);
                        at += 1;
                    }
                }
            }
            line.flush();
            line.noted.then_some(line.pieces)
        });
        match by_argument.map_or_else(|| shown(&r.line), Value::Array) {
            Value::Array(mut pieces) => {
                if n > 1 {
                    pieces.push(json!(format!(" ×{n}")));
                }
                Value::Array(pieces)
            }
            _ if n > 1 => json!(format!("{} ×{n}", r.line)),
            _ => json!(r.line),
        }
    };
    let bytes: usize = ran.iter().map(|r| r.line.len()).sum();
    if !fold || bytes <= ALIKE_BYTES {
        ran.sort_by_key(|r| std::cmp::Reverse(r.n));
        return ran.iter().map(|r| said(r, r.n)).collect();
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
                return said(&first, n);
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

/// The variables that steer a program, as it was started with them
/// (`exec.env`), or null.
fn steering_env(r: &Value) -> &Value {
    r.pointer("/exec/env").unwrap_or(&Value::Null)
}

/// Whether `path` is an Apple compiler or linker whose single-invocation flag
/// lists (e.g. `clang -cc1` or `ld`) can run to 15+ KB of target features and
/// object paths.
fn is_compiler_or_linker(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "clang" | "clang++" | "ld" | "ld-prime" | "swift-frontend"
    )
}

/// Single long command-line threshold for Apple platform compilers/linkers
/// that only started (`only_started`).
const COMPILER_LINE_MAX: usize = 1_200;

/// Whether a compiler/linker flag token itself (with inline value) is a routine
/// build-path or target-feature flag.
fn is_collapsible_build_flag(arg: &str) -> bool {
    arg.starts_with("-I")
        || arg.starts_with("-L")
        || arg.starts_with("-F")
        || arg.starts_with("-D")
        || arg.starts_with("-Wl,-rpath")
        || arg.starts_with("-target-feature")
}

/// Whether a positional token (NOT immediately preceded by an uncollapsed flag)
/// is a routine build object/archive/stub input.
fn is_collapsible_build_object(arg: &str) -> bool {
    !arg.starts_with('-')
        && (arg.ends_with(".o")
            || arg.ends_with(".a")
            || arg.ends_with(".tbd")
            || arg.ends_with(".swiftmodule")
            || arg.ends_with(".pcm"))
}

/// Whether a flag takes the immediately following non-flag token as a routine
/// build path or framework/feature name. Every entry here strictly consumes 1
/// argument (never boolean flags such as `-search_paths_first`).
fn is_collapsible_build_pair(arg: &str) -> bool {
    matches!(
        arg,
        "-I" | "-L"
            | "-F"
            | "-isystem"
            | "-iquote"
            | "-iframework"
            | "-framework"
            | "-weak_framework"
            | "-target-feature"
            | "-filelist"
            | "-rpath"
    )
}

/// Trim a single giant Apple compiler/linker command line by argument class:
/// preserves the binary, ALL `-o <target>` / `-o<target>` outputs, source files,
/// and security-relevant flags + their values (`-fplugin*`, `-Xclang`, `-load`,
/// `-force_load`, `-shared`, etc.), while collapsing repetitive
/// `-I`/`-L`/`-F`/`-D`/`.o`/`.a` build-path arguments.
fn trim_compiler_line(line: &str) -> String {
    if line.len() <= COMPILER_LINE_MAX {
        return line.to_string();
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 8 {
        return line.to_string();
    }
    let mut kept: Vec<&str> = Vec::with_capacity(tokens.len().min(64));
    let mut dropped = 0usize;
    let mut prev_was_kept_flag = false;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if i == 0 {
            kept.push(tok);
            prev_was_kept_flag = false;
            i += 1;
            continue;
        }
        // Always keep every `-o <target>` and `-o<target>` verbatim.
        if tok == "-o" {
            kept.push(tok);
            if i + 1 < tokens.len() {
                kept.push(tokens[i + 1]);
                i += 2;
            } else {
                i += 1;
            }
            prev_was_kept_flag = false;
            continue;
        }
        if tok.starts_with("-o") && tok.len() > 2 {
            kept.push(tok);
            prev_was_kept_flag = false;
            i += 1;
            continue;
        }
        if is_collapsible_build_pair(tok)
            && i + 1 < tokens.len()
            && !tokens[i + 1].starts_with('-')
        {
            dropped += 2;
            prev_was_kept_flag = false;
            i += 2;
            continue;
        }
        if is_collapsible_build_flag(tok) {
            dropped += 1;
            prev_was_kept_flag = false;
            i += 1;
            continue;
        }
        // Only drop positional .o/.a/.pcm inputs when NOT immediately following a
        // kept flag (e.g. `-Xclang /tmp/x.o` or `-force_load /tmp/x.a` stays).
        if !prev_was_kept_flag && is_collapsible_build_object(tok) {
            dropped += 1;
            i += 1;
            continue;
        }
        prev_was_kept_flag = tok.starts_with('-');
        kept.push(tok);
        i += 1;
    }
    if dropped < 6 {
        return line.to_string();
    }
    format!("{} … ({dropped} build args)", kept.join(" "))
}

/// True macOS/IANA dynamic/ephemeral port floor (`net.inet.ip.portrange.first`).
/// Ports below this (e.g., 3000 dev server, 2375 Docker, 9050 Tor, 9222 DevTools)
/// are well-known or registered service ports and are NEVER collapsed or normalized.
pub const EPHEMERAL_PORT_MIN: u16 = 49152;

/// Minimum distinct ephemeral loopback ports (`>= 49152`) on one program before
/// collapsing them into a single summary entry.
const EPHEMERAL_LOOPBACK_MIN: usize = 4;

/// Parse `host:port<suffix>` when `host` is loopback and `port >= 49152`.
/// Returns `(host, suffix)` (where `suffix` includes any ` (quic)` and owner).
fn ephemeral_loopback(entry: &str) -> Option<(&str, &str)> {
    let (host_port, suffix) = match entry.find(' ') {
        Some(i) => (&entry[..i], &entry[i..]),
        None => (entry, ""),
    };
    let (host, port_s) = host_port.rsplit_once(':')?;
    if !is_loopback_host(host) {
        return None;
    }
    let port: u16 = port_s.parse().ok()?;
    (port >= EPHEMERAL_PORT_MIN).then_some((host, suffix))
}

/// Collapse `>= EPHEMERAL_LOOPBACK_MIN` distinct ephemeral loopback ports
/// (`>= 49152`) for the same `(host, suffix)` into one concise line, leaving
/// registered/well-known ports (`< 49152`) and every non-loopback connection
/// untouched.
fn format_connected(mut to: Vec<(String, usize)>) -> Vec<Value> {
    let mut ephem_groups: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for (c, n) in &to {
        if let Some((host, suffix)) = ephemeral_loopback(c) {
            let e = ephem_groups
                .entry((host.to_string(), suffix.to_string()))
                .or_insert((0, 0));
            e.0 += 1;
            e.1 += *n;
        }
    }
    let mut collapsed: Vec<(String, usize)> = Vec::new();
    for (c, n) in to.drain(..) {
        if let Some((host, suffix)) = ephemeral_loopback(&c) {
            let key = (host.to_string(), suffix.to_string());
            if ephem_groups
                .get(&key)
                .is_some_and(|(ports, _)| *ports >= EPHEMERAL_LOOPBACK_MIN)
            {
                continue;
            }
        }
        collapsed.push((c, n));
    }
    for ((host, suffix), (ports, total)) in ephem_groups {
        if ports >= EPHEMERAL_LOOPBACK_MIN {
            let label = format!("{host}:<ephemeral>{suffix} ({ports} ports)");
            collapsed.push((label, total));
        }
    }
    collapsed.sort_by_key(|c| std::cmp::Reverse(c.1));
    collapsed
        .into_iter()
        .map(|(c, n)| json!(if n > 1 { format!("{c} ×{n}") } else { c }))
        .collect()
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
    let mut held: BTreeMap<i64, (BTreeSet<&str>, &Value)> = BTreeMap::new();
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
            let (before, steered_by) =
                before.map_or((&usual, &Value::Null), |(names, env)| (names, *env));
            // no usual here: a parent not in these records may have had none
            let steering = steering_env(r);
            programs[i].1.steered |= steering != steered_by;
            let differs = &mut programs[i].1.secret_env;
            differs.extend(now.difference(before).map(|n| format!("+{n}")));
            differs.extend(before.difference(&now).map(|n| format!("-{n}")));
            if let Some(pid) = pid {
                held.insert(pid, (now, steering));
            }
        }
    }
    programs.sort_by_key(|p| std::cmp::Reverse((p.1.telling(), p.1.events)));
    // the long arguments shown so far, under any program
    let mut again: BTreeSet<String> = BTreeSet::new();
    let shown: Vec<Value> = programs
        .into_iter()
        .enumerate()
        .map(|(i, ((who, _), mut p))| {
            let only_started = !p.telling();
            let mut m = Map::new();
            // its number in the record, from 1: what the judge's answer
            // names it by (`rests_on`)
            m.insert("n".into(), json!(i + 1));
            m.insert("program".into(), json!(who));
            m.extend(p.about);
            m.insert("events".into(), json!(p.events));
            if !p.ran.is_empty() {
                let path = m.get("path").and_then(Value::as_str);
                let runs_code = path.is_none_or(runs_code);
                let platform_compiler = m.get("platform") == Some(&json!(true))
                    && only_started
                    && path.is_some_and(is_compiler_or_linker);
                if platform_compiler {
                    for r in &mut p.ran {
                        if r.line.len() > COMPILER_LINE_MAX {
                            let trimmed = trim_compiler_line(&r.line);
                            if trimmed != r.line {
                                r.line = trimmed;
                                r.args = None;
                            }
                        }
                    }
                }
                let lines = lines(p.ran, only_started && !runs_code, &mut again);
                m.insert("ran".into(), Value::Array(lines));
            } else if let Some(earlier) = p.earlier {
                m.insert("ran_earlier".into(), json!(earlier));
            }
            // by what was done to them, not by the group that chose them: a
            // file's group is a judgment, and a model reads it as one
            if !p.files.is_empty() {
                let files = p.files.iter().map(|((_, path), seq)| (path, seq));
                m.insert("files".into(), by_change(files));
            }
            if !p.home_files.is_empty() {
                m.insert("home_files".into(), by_change(p.home_files.iter()));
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
                m.insert("connected".into(), Value::Array(format_connected(p.connected)));
            }
            Value::Object(m)
        })
        .collect();
    let mut shown = shown;
    let chains = chains(&mut shown);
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
    if let Some(chains) = chains {
        rec["chains"] = chains;
    }
    rec
}
