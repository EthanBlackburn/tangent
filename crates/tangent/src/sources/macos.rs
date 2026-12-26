//! A `macos` source: this Mac, as packs/macos reads it. Tangent starts the
//! Endpoint Security sensor (packs/macos/sensor) and sends on each line it
//! writes, with what the sensor cannot say for itself:
//!
//! - **Who was already running.** The sensor shows a process when it forks
//!   or execs, so the terminal, the apps and an agent left open never come
//!   into view, and what they start has no one above it. A snapshot of
//!   `ps` goes ahead of the sensor's first line, and again a second after
//!   it starts, for what began in between. The plugin takes a snapshot's
//!   line only for a process it does not know.
//! - **That tangent is the capture.** A line names tangent's own pid, and
//!   the plugin leaves out what it and the programs under it do: the sensor
//!   reading every file event is what spyware looks like.
//! - **New connections.** Endpoint Security reports no network, so tangent
//!   starts macOS's tcpdump beside the sensor and makes a line of each
//!   connection it sees begin ([`net`]). When tcpdump stops, the sensor is
//!   still read.
//! - **What the person asked.** The sensor shows what an agent ran, never
//!   why. Tangent follows Claude Code's transcripts under `~/.claude`, as
//!   you, and makes a line of each prompt as it is typed or, to an agent
//!   run headless (`claude -p`), sent
//!   ([`transcripts`]).
//!
//! The sensor and tcpdump need root and tangent does not. When the root
//! sensor daemon (`tangent-sensor daemon`, installed by `tangent up`) is
//! listening on its Unix sockets (`/var/run/tangent/es.sock` and `net.sock`)
//! and no custom `sensor` path is configured, this source connects to those
//! sockets directly with no `sudo` prompt. Otherwise they are started through
//! `sudo`, which asks for the password once, on the terminal, before anything
//! is read. Root's process is not tangent's to signal: each ends when the pipe
//! or socket it writes to closes, which is when this source stops.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::{json, Value};
use tangent_shared::dag::NodeRef;
use tangent_shared::sources::macos::MacosConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

mod net;
pub(super) mod transcripts;

use crate::router::Router;
use crate::sources::socket::drain_ndjson_lines;

/// How long after the sensor starts the second snapshot is taken.
const SECOND_SNAPSHOT: Duration = Duration::from_secs(1);
/// How long after the sensor ends a stop of tangent's may still explain it.
const STOP_KNOWN: Duration = Duration::from_millis(500);
/// How long to wait for the daemon's initial ready/error handshake line.
const DAEMON_HANDSHAKE: Duration = Duration::from_secs(10);

pub async fn run_consumer(
    name: Arc<str>,
    cfg: MacosConfig,
    router: Arc<Router>,
    shutdown: CancellationToken,
) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("source {name}: a macos source reads the Mac it runs on, and this is not one");
    }

    // Prefer the root sensor daemon's Unix sockets when no custom sensor path
    // is configured and the daemon is listening.
    #[cfg(unix)]
    if cfg.sensor.is_none() {
        let sock_dir = tangent_shared::sensor::daemon_dir();
        let es_sock = tangent_shared::sensor::es_socket(&sock_dir);
        if let Ok(stream) = tokio::net::UnixStream::connect(&es_sock).await {
            return run_daemon_consumer(name, sock_dir, stream, router, shutdown).await;
        }
    }

    let (path, release) = sensor(&name, &cfg)?;
    // The release's sensor is checked before the password is asked for.
    if let Some(dir) = &release {
        checked(&name, dir.clone()).await?;
    }
    allow_root(&name).await?;

    let from = NodeRef::Source { name: name.clone() };
    let mut first = snapshot(Utc::now()).await?;
    first.push(monitor(std::process::id(), Utc::now()));
    router.forward(&from, first, Vec::new()).await?;

    // And again last, with nothing between the check and the start but the
    // start.
    if let Some(dir) = release {
        checked(&name, dir).await?;
    }
    let mut sensor = as_root(path.as_os_str(), &[])
        .with_context(|| format!("source {name}: starting {}", path.display()))?;
    let mut out = sensor.stdout.take().expect("the sensor's stdout is piped");
    let err = sensor.stderr.take().expect("the sensor's stderr is piped");
    // What the sensor says of itself: the events the kernel dropped, and why
    // it stopped.
    let said = tokio::spawn(said(name.clone(), Some("sensor"), err));
    tracing::info!(source = %name, sensor = %path.display(), "the sensor is started");

    // The connections are read beside the sensor, and stop with it however
    // this returns.
    let stop = shutdown.child_token();
    let stops_with_the_sensor = stop.clone().drop_guard();
    let network = tokio::spawn(connections(name.clone(), None, router.clone(), stop.clone()));
    let asked = tokio::spawn(prompts(name.clone(), router.clone(), stop));

    let eof = stream_es(
        &name,
        &from,
        &mut out,
        BytesMut::with_capacity(512 * 1024),
        &router,
        &shutdown,
    )
    .await?;
    // The pipe closes here, and the sensor ends at its next line.
    drop(out);
    // The connections and the prompts end only when told to, and are waited
    // for below: a sensor that stopped by itself has told them nothing yet.
    drop(stops_with_the_sensor);
    if eof {
        let status = sensor.wait().await?;
        let last = said.await.unwrap_or_default();
        let _ = tokio::join!(network, asked);
        bail!("source {name}: the sensor stopped ({status}){}", why(&last));
    }
    let _ = tokio::join!(network, asked);
    Ok(())
}

/// Runs the macOS source against the privileged sensor daemon's Unix sockets.
#[cfg(unix)]
async fn run_daemon_consumer(
    name: Arc<str>,
    sock_dir: PathBuf,
    mut stream: tokio::net::UnixStream,
    router: Arc<Router>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(512 * 1024);
    daemon_handshake(&name, &mut stream, &mut buf).await?;

    let from = NodeRef::Source { name: name.clone() };
    let mut first = snapshot(Utc::now()).await?;
    first.push(monitor(std::process::id(), Utc::now()));
    router.forward(&from, first, Vec::new()).await?;

    let es_sock = tangent_shared::sensor::es_socket(&sock_dir);
    tracing::info!(source = %name, sensor = %es_sock.display(), "the sensor is started");

    let stop = shutdown.child_token();
    let stops_with_the_sensor = stop.clone().drop_guard();
    let net_sock = tangent_shared::sensor::net_socket(&sock_dir);
    let network = tokio::spawn(connections(
        name.clone(),
        Some(net_sock),
        router.clone(),
        stop.clone(),
    ));
    let asked = tokio::spawn(prompts(name.clone(), router.clone(), stop));

    let eof = stream_es(&name, &from, &mut stream, buf, &router, &shutdown).await?;
    drop(stream);
    // As above: the prompts are told to end before they are waited for.
    drop(stops_with_the_sensor);
    let _ = tokio::join!(network, asked);
    if eof {
        bail!(
            "source {name}: the sensor daemon closed {} unexpectedly",
            es_sock.display()
        );
    }
    Ok(())
}

/// Reads the daemon's initial control line (`daemon_ready` or `daemon_error`)
/// from `stream`, leaving any subsequent ES frames untouched in `buf`.
#[cfg(unix)]
pub(super) async fn daemon_handshake<R: AsyncRead + Unpin>(
    name: &str,
    stream: &mut R,
    buf: &mut BytesMut,
) -> Result<()> {
    let first_line = tokio::time::timeout(DAEMON_HANDSHAKE, async {
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                return Ok::<_, anyhow::Error>(buf.split_to(pos + 1));
            }
            let n = stream
                .read_buf(buf)
                .await
                .with_context(|| format!("source {name}: reading sensor daemon handshake"))?;
            if n == 0 {
                bail!("source {name}: sensor daemon closed the socket before becoming ready");
            }
        }
    })
    .await
    .with_context(|| format!("source {name}: timed out waiting for sensor daemon handshake"))??;

    let parsed: Value = serde_json::from_slice(&first_line)
        .with_context(|| format!("source {name}: invalid sensor daemon handshake"))?;
    if let Some(code) = parsed.get("daemon_error").and_then(Value::as_str) {
        let msg = parsed
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or(code);
        bail!("source {name}: {msg}");
    }
    if parsed.get("daemon_ready").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    // If a test or future daemon sends an ES line directly with no handshake,
    // put it back at the front of `buf` so it is forwarded normally.
    let rest = buf.split();
    buf.extend_from_slice(&first_line);
    buf.extend_from_slice(&rest);
    Ok(())
}

/// What the kernel dropped of one sensor's stream. While the sensor's
/// reader is too slow to take them the kernel drops events, and it numbers
/// the ones of each type as it queues them, so a gap in a type's `seq_num`
/// is what was dropped, and is in no session. The sensor says the same of
/// itself on its stderr, which under the daemon is a log of root's that a
/// watch does not read.
#[derive(Default)]
pub(super) struct Gaps {
    /// By `event_type`, the last `seq_num` read.
    last: std::collections::HashMap<u64, u64>,
}

impl Gaps {
    /// How many events went missing before this line's. None did before a
    /// line that is not an event's (a row of the snapshot), or a type's
    /// first.
    fn before(&mut self, line: &[u8]) -> u64 {
        let (Some(kind), Some(seq)) = (
            number(line, b"\"event_type\":"),
            number(line, b"\"seq_num\":"),
        ) else {
            return 0;
        };
        match self.last.insert(kind, seq) {
            Some(before) if seq > before + 1 => seq - before - 1,
            _ => 0,
        }
    }

    /// Counts what went missing before each of `frames`
    /// ([`crate::SENSOR_DROPPED_TOTAL`]).
    pub(super) fn count(&mut self, frames: &[BytesMut]) {
        let dropped: u64 = frames.iter().map(|line| self.before(line)).sum();
        if dropped > 0 {
            crate::SENSOR_DROPPED_TOTAL.inc_by(dropped);
        }
    }
}

/// The number after `key` in a line of JSON, where `key` is a name with its
/// quotes and colon. A string's own text cannot be taken for it: a quote in
/// one is written `\"`, so no string has the name's closing quote and colon
/// after it.
fn number(line: &[u8], key: &[u8]) -> Option<u64> {
    let at = memchr::memmem::find(line, key)? + key.len();
    let digits = line[at..].iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&line[at..at + digits]).ok()?.parse().ok()
}

/// Streams NDJSON Endpoint Security frames from `out` until `shutdown`
/// (returning `Ok(false)`) or unexpected EOF (returning `Ok(true)`).
async fn stream_es<R: AsyncRead + Unpin>(
    name: &str,
    from: &NodeRef,
    out: &mut R,
    mut buf: BytesMut,
    router: &Router,
    shutdown: &CancellationToken,
) -> Result<bool> {
    let mut gaps = Gaps::default();
    if !buf.is_empty() {
        let frames = drain_ndjson_lines(&mut buf);
        if !frames.is_empty() {
            gaps.count(&frames);
            router.forward(from, frames, Vec::new()).await?;
        }
    }
    let again = tokio::time::sleep(SECOND_SNAPSHOT);
    tokio::pin!(again);
    let mut snapshots_left = true;
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return Ok(false),
            () = &mut again, if snapshots_left => {
                snapshots_left = false;
                router.forward(from, snapshot(Utc::now()).await?, Vec::new()).await?;
            }
            read = out.read_buf(&mut buf) => {
                if read.with_context(|| format!("source {name}: reading the sensor"))? == 0 {
                    // Ctrl-C at a terminal reaches the sensor as it reaches
                    // tangent, and the sensor may be first to end.
                    if tokio::time::timeout(STOP_KNOWN, shutdown.cancelled()).await.is_ok() {
                        return Ok(false);
                    }
                    return Ok(true);
                }
                let frames = drain_ndjson_lines(&mut buf);
                if !frames.is_empty() {
                    gaps.count(&frames);
                    router.forward(from, frames, Vec::new()).await?;
                }
            }
        }
    }
}

/// The sensor to start, and for this release's the directory it is kept
/// in. One the config names is taken as it is: yours, built and signed by
/// you. With none named it is the release's, from tangent's cache
/// ([`tangent_shared::sensor`]).
fn sensor(name: &str, cfg: &MacosConfig) -> Result<(PathBuf, Option<PathBuf>)> {
    if let Some(sensor) = &cfg.sensor {
        if !sensor.is_file() {
            bail!(
                "source {name}: no sensor at {}: `sensor` names tangent-sensor inside a \
                 Tangent.app you built from packs/macos/sensor. Left out, tangent fetches \
                 its release's",
                sensor.display()
            );
        }
        return Ok((sensor.clone(), None));
    }
    let dir = tangent_shared::sensor::dir()?;
    let sensor = tangent_shared::sensor::binary(&dir);
    if !sensor.is_file() {
        bail!(
            "source {name}: this release's sensor is not at {}: `tangent watch` fetches it before \
             it starts",
            sensor.display()
        );
    }
    Ok((sensor, Some(dir)))
}

/// The release's sensor under `dir` is the one tangent's releases are
/// signed as, or the source does not start.
async fn checked(name: &str, dir: PathBuf) -> Result<()> {
    let kept = dir.clone();
    tokio::task::spawn_blocking(move || tangent_shared::sensor::check(&dir))
        .await?
        .with_context(|| {
            format!(
                "source {name}: the sensor is not started. Remove {}, and the next `tangent watch` \
                 fetches it again",
                kept.display()
            )
        })
}

/// A program started as root, for its output: `sudo -n`, which asks
/// nothing, since [`allow_root`] has asked.
pub(super) fn as_root(program: &OsStr, arguments: &[String]) -> std::io::Result<Child> {
    Command::new("sudo")
        .arg("-n")
        .arg("--")
        .arg(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// New connections until `stop`, from the daemon's `net.sock` when present or
/// from `sudo tcpdump`. An error here is logged and ends the connections only.
async fn connections(
    name: Arc<str>,
    net_sock: Option<PathBuf>,
    router: Arc<Router>,
    stop: CancellationToken,
) {
    if let Err(e) = read_connections(&name, net_sock.as_deref(), &router, &stop).await {
        tracing::error!(source = %name, "connections are not read from here on: {e:#}");
    }
}

async fn read_connections(
    name: &Arc<str>,
    net_sock: Option<&Path>,
    router: &Router,
    stop: &CancellationToken,
) -> Result<()> {
    #[cfg(unix)]
    if let Some(sock) = net_sock {
        let mut stream = tokio::net::UnixStream::connect(sock)
            .await
            .with_context(|| format!("connecting to {}", sock.display()))?;
        let eof = stream_tcpdump(name, &mut stream, router, stop).await?;
        if eof {
            bail!("sensor daemon closed {} unexpectedly", sock.display());
        }
        return Ok(());
    }

    let mut tcpdump = as_root(OsStr::new(net::TCPDUMP), &net::arguments())
        .with_context(|| format!("starting {}", net::TCPDUMP))?;
    let mut out = tcpdump.stdout.take().expect("tcpdump's stdout is piped");
    let err = tcpdump.stderr.take().expect("tcpdump's stderr is piped");
    // tcpdump says what it listens on as it starts, which is no warning.
    let said = tokio::spawn(said(name.clone(), None, err));

    let eof = stream_tcpdump(name, &mut out, router, stop).await?;
    if eof {
        let status = tcpdump.wait().await?;
        let last = said.await.unwrap_or_default();
        bail!("tcpdump stopped ({status}): {}", last.join("; "));
    }
    Ok(())
}

/// Parses tcpdump lines from `out` into connection events until `stop`
/// (returning `Ok(false)`) or unexpected EOF (returning `Ok(true)`).
async fn stream_tcpdump<R: AsyncRead + Unpin>(
    name: &Arc<str>,
    out: &mut R,
    router: &Router,
    stop: &CancellationToken,
) -> Result<bool> {
    let from = NodeRef::Source { name: name.clone() };
    let mut reader = net::Connections::new();
    let mut buf = BytesMut::with_capacity(64 * 1024);
    loop {
        let mut lines = Vec::new();
        tokio::select! {
            biased;
            () = stop.cancelled() => {
                reader.done(&mut lines);
                if !lines.is_empty() {
                    router.forward(&from, lines, Vec::new()).await?;
                }
                return Ok(false);
            }
            read = out.read_buf(&mut buf) => {
                if read.context("reading tcpdump")? == 0 {
                    if tokio::time::timeout(STOP_KNOWN, stop.cancelled()).await.is_ok() {
                        continue;
                    }
                    return Ok(true);
                }
                for line in drain_ndjson_lines(&mut buf) {
                    reader.line(String::from_utf8_lossy(&line).trim_end(), &mut lines);
                }
            }
        }
        if !lines.is_empty() {
            router.forward(&from, lines, Vec::new()).await?;
        }
    }
}

/// Root's leave to start the sensor, asked for on the terminal before
/// anything is read: `sudo -v` asks for the password when it has to and
/// remembers the answer, so starting the sensor asks nothing.
async fn allow_root(name: &str) -> Result<()> {
    let status = Command::new("sudo")
        .arg("-v")
        .arg("-p")
        .arg("tangent starts the Mac's sensor as root. Password: ")
        .status()
        .await
        .with_context(|| format!("source {name}: running sudo"))?;
    if !status.success() {
        bail!("source {name}: the sensor needs root, and sudo did not give it ({status})");
    }
    Ok(())
}

/// What Claude Code is asked, until `stop`: each prompt as it is typed or
/// sent, read from the transcripts under `~/.claude` as you. An error here
/// is logged and ends the prompts only.
pub(super) async fn prompts(name: Arc<str>, router: Arc<Router>, stop: CancellationToken) {
    let Some(home) = std::env::var_os("HOME") else {
        tracing::warn!(source = %name, "no HOME, so Claude Code's prompts are not read");
        return;
    };
    let from = NodeRef::Source { name: name.clone() };
    let mut follower = transcripts::Follower::new(&Path::new(&home).join(".claude"));
    let mut poll = tokio::time::interval(transcripts::POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            _ = poll.tick() => {}
        }
        // The transcripts are files, read off the runtime's threads.
        let read = tokio::task::spawn_blocking(move || {
            let lines = follower.poll(SystemTime::now());
            (follower, lines)
        });
        let lines = match read.await {
            Ok((back, lines)) => {
                follower = back;
                lines
            }
            Err(e) => {
                tracing::error!(source = %name, "prompts are not read from here on: {e:#}");
                return;
            }
        };
        if lines.is_empty() {
            continue;
        }
        if let Err(e) = router.forward(&from, lines, Vec::new()).await {
            tracing::error!(source = %name, "prompts are not read from here on: {e:#}");
            return;
        }
    }
}

/// A program's stderr: the last few lines, kept for when it stops, and
/// each line logged as a warning from `who` when there is one to name.
pub(super) async fn said(
    name: Arc<str>,
    who: Option<&'static str>,
    err: tokio::process::ChildStderr,
) -> Vec<String> {
    let mut last = Vec::new();
    let mut lines = BufReader::new(err).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        match who {
            Some(who) => tracing::warn!(source = %name, "{who}: {line}"),
            None => tracing::debug!(source = %name, "{line}"),
        }
        if last.len() == 5 {
            last.remove(0);
        }
        last.push(line);
    }
    last
}

/// What the sensor last said, for the error that it stopped; and what a
/// sensor that says nothing most often lacks.
fn why(last: &[String]) -> String {
    if last.is_empty() {
        return ": it said nothing. The terminal tangent runs in needs Full Disk Access \
                (System Settings, Privacy & Security), and a restart after the grant"
            .to_string();
    }
    format!(": {}", last.join("; "))
}

/// The line that names `pid` as the capture: the plugin leaves out what it
/// and the programs under it do from here on.
pub(super) fn monitor(pid: u32, now: DateTime<Utc>) -> BytesMut {
    line(&json!({"time": stamp(now), "monitor": {"pid": pid}}))
}

/// What `ps` lists with `columns`.
async fn ps(columns: &[&str]) -> Result<String> {
    // The start times in English and in UTC, whatever the Mac's language
    // and time zone.
    let ps = Command::new("ps")
        .args(columns)
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .output()
        .await
        .context("running ps")?;
    if !ps.status.success() {
        bail!("ps: {}", String::from_utf8_lossy(&ps.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&ps.stdout).into_owned())
}

/// Every process running now, one line each, as the plugin reads them.
async fn snapshot(now: DateTime<Utc>) -> Result<Vec<BytesMut>> {
    let rows = ps(&["-axo", "pid=,ppid=,lstart=,comm="]).await?;
    // Each one's command line, in a listing of its own: a path and a
    // command line both hold spaces, and one row cannot end both. A
    // process is known without it, so a listing that fails costs only that.
    let commands = ps(&["-axww", "-o", "pid=,args="]).await.unwrap_or_default();
    Ok(processes(&rows, &commands, now))
}

/// The most of a command line a snapshot's line carries: what names the
/// script an interpreter runs and what it was told, not a pasted file.
const COMMAND_BYTES: usize = 1000;

/// `ps -axo pid=,ppid=,lstart=,comm=` as the plugin's lines: a row is a
/// pid, its parent's, when it started (five words) and its path, which may
/// hold spaces. A row that is not one is left out. `commands` is
/// `ps -axww -o pid=,args=`, a pid and its command line: a process in both
/// has its command line as `ps` wrote it, to [`COMMAND_BYTES`].
fn processes(ps: &str, commands: &str, now: DateTime<Utc>) -> Vec<BytesMut> {
    let now = stamp(now);
    let commands: std::collections::HashMap<u32, &str> = commands
        .lines()
        .filter_map(|row| {
            let (pid, command) = row.trim_start().split_once(char::is_whitespace)?;
            Some((pid.parse().ok()?, command.trim()))
        })
        .collect();
    ps.lines()
        .filter_map(|row| {
            let mut rest = row;
            let mut words = Vec::with_capacity(7);
            for _ in 0..7 {
                rest = rest.trim_start();
                let end = rest.find(char::is_whitespace)?;
                words.push(&rest[..end]);
                rest = &rest[end..];
            }
            let (pid, ppid) = (words[0].parse::<u32>().ok()?, words[1].parse::<u32>().ok()?);
            // a login shell's argv[0] is its path after a dash
            let path = rest.trim();
            let path = path.strip_prefix('-').unwrap_or(path);
            if path.is_empty() {
                return None;
            }
            let mut ps = json!({"pid": pid, "ppid": ppid, "path": path});
            if let Some(start) = started(&words[2..]) {
                ps["start"] = json!(start);
            }
            if let Some(command) = commands.get(&pid).filter(|c| !c.is_empty()) {
                let mut cut = command.len().min(COMMAND_BYTES);
                while !command.is_char_boundary(cut) {
                    cut -= 1;
                }
                ps["command"] = json!(command[..cut]);
            }
            Some(line(&json!({"time": now, "ps": ps})))
        })
        .collect()
}

/// `ps`'s `lstart` (`Mon Mar  2 09:00:00 2026`, in UTC as it was asked for)
/// as the plugin reads a time; `None` when it is not one.
fn started(words: &[&str]) -> Option<String> {
    let at = NaiveDateTime::parse_from_str(&words.join(" "), "%a %b %d %H:%M:%S %Y").ok()?;
    Some(at.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn stamp(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

fn line(value: &serde_json::Value) -> BytesMut {
    let mut line = BytesMut::from(value.to_string().as_bytes());
    line.extend_from_slice(b"\n");
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::Value;

    fn at() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 3, 2, 9, 30, 0).unwrap()
    }

    fn parsed(lines: &[BytesMut]) -> Vec<Value> {
        lines
            .iter()
            .map(|l| {
                assert!(l.ends_with(b"\n"), "a line ends");
                serde_json::from_slice(l).unwrap()
            })
            .collect()
    }

    /// A row is a pid, its parent's, when it started and its path: the
    /// plugin's `ps` line. A path keeps
    /// its spaces, a login shell loses its dash, and a one-digit day, which
    /// ps pads with a space, is read.
    #[test]
    fn a_snapshot_row_is_the_plugins_ps_line() {
        let ps = "\
    1     0 Tue Nov 17 19:20:35 2026     /sbin/launchd
  412     1 Mon Mar  2 09:00:00 2026     /Applications/Visual Studio Code.app/Contents/MacOS/Electron
 5120   412 Mon Mar  2 09:01:07 2026     -zsh
";
        assert_eq!(
            parsed(&processes(ps, "", at())),
            [
                json!({"time": "2026-03-02T09:30:00.000000Z", "ps": {"pid": 1, "ppid": 0, "path": "/sbin/launchd", "start": "2026-11-17T19:20:35Z"}}),
                json!({"time": "2026-03-02T09:30:00.000000Z", "ps": {"pid": 412, "ppid": 1, "path": "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "start": "2026-03-02T09:00:00Z"}}),
                json!({"time": "2026-03-02T09:30:00.000000Z", "ps": {"pid": 5120, "ppid": 412, "path": "zsh", "start": "2026-03-02T09:01:07Z"}}),
            ]
        );
    }

    /// A process in both listings has its command line, as ps wrote it and
    /// no longer than the line carries; one in the first alone has none.
    #[test]
    fn a_snapshot_row_has_its_command_line() {
        let ps = "\
  412     1 Mon Mar  2 09:00:00 2026     /usr/local/bin/node
  413     1 Mon Mar  2 09:00:00 2026     /bin/cat
  414     1 Mon Mar  2 09:00:00 2026     /bin/sleep
";
        let long = "y".repeat(2 * COMMAND_BYTES);
        let commands =
            format!("  412 node /srv/app/server.js --port 8080\n  414 sleep {long}\n  999 gone\n");
        let lines = parsed(&processes(ps, &commands, at()));
        assert_eq!(
            lines[0]["ps"]["command"],
            "node /srv/app/server.js --port 8080"
        );
        assert!(lines[1]["ps"].get("command").is_none(), "{}", lines[1]);
        assert_eq!(
            lines[2]["ps"]["command"].as_str().unwrap().len(),
            COMMAND_BYTES
        );
        assert_eq!(lines.len(), 3);
    }

    /// A row that is not a process is left out, and one whose start is not
    /// a time keeps the rest.
    #[test]
    fn a_row_that_is_not_one_is_left_out() {
        let ps = "\
PID PPID STARTED COMMAND
  77     1 Mon Mar  2 09:00:00 2026
  78     x Mon Mar  2 09:00:00 2026     /bin/ls

  79     1 Mon Foo  2 09:00:00 2026     /bin/cat
";
        assert_eq!(
            parsed(&processes(ps, "", at())),
            [
                json!({"time": "2026-03-02T09:30:00.000000Z", "ps": {"pid": 79, "ppid": 1, "path": "/bin/cat"}})
            ]
        );
    }

    #[test]
    fn the_capture_is_named_by_its_pid() {
        assert_eq!(
            parsed(&[monitor(4242, at())]),
            [json!({"time": "2026-03-02T09:30:00.000000Z", "monitor": {"pid": 4242}})]
        );
    }

    /// This machine's own ps is read: tangent is in it, with a start time,
    /// so the line that names it the capture names a process the plugin
    /// knows.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn this_process_is_in_the_snapshot() {
        let lines = parsed(&snapshot(Utc::now()).await.unwrap());
        let me = lines
            .iter()
            .find(|l| l["ps"]["pid"] == json!(std::process::id()))
            .expect("this process is running");
        assert!(me["ps"]["start"].is_string(), "{me}");
        assert!(me["ps"]["command"].is_string(), "{me}");
        assert!(lines.len() > 20, "{} processes", lines.len());
    }

    /// A gap in a type's numbers is what the kernel dropped: each type is
    /// numbered on its own, and a row with no number is no event.
    #[test]
    fn a_gap_in_a_types_numbers_is_what_was_dropped() {
        let mut gaps = Gaps::default();
        let line = |kind: u64, seq: u64| {
            format!(r#"{{"event":{{"open":{{}}}},"event_type":{kind},"seq_num":{seq},"global_seq_num":9}}"#)
        };
        // each type's first, whatever its number, then the next in order
        for (kind, seq) in [(10, 5), (9, 700), (10, 6), (9, 701)] {
            assert_eq!(gaps.before(line(kind, seq).as_bytes()), 0);
        }
        assert_eq!(gaps.before(line(10, 10).as_bytes()), 3);
        assert_eq!(gaps.before(line(9, 702).as_bytes()), 0);
        assert_eq!(gaps.before(br#"{"event":{"ps":{}},"pid":7}"#), 0);
        // a new client numbers from the start again, and nothing is missing
        assert_eq!(gaps.before(line(10, 0).as_bytes()), 0);
        assert_eq!(gaps.before(line(10, 2).as_bytes()), 1);
        // a command line that says seq_num is text, not the event's number
        let said = r#"{"event":{"exec":{"args":["\"seq_num\":99999","x"]}},"seq_num":3,"event_type":10}"#;
        assert_eq!(gaps.before(said.as_bytes()), 0);
    }

    #[test]
    fn a_silent_sensor_is_most_often_without_full_disk_access() {
        assert!(why(&[]).contains("Full Disk Access"));
        assert_eq!(why(&["a".into(), "b".into()]), ": a; b");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_handshake_accepts_ready_and_preserves_trailing_events() {
        use tokio::io::AsyncWriteExt as _;

        let (mut server, mut client) = tokio::net::UnixStream::pair().unwrap();
        let writer = tokio::spawn(async move {
            server
                .write_all(b"{\"daemon_ready\":true}\n{\"event\":{\"exec\":{}}}\n")
                .await
                .unwrap();
        });
        let mut buf = BytesMut::new();
        daemon_handshake("mac", &mut client, &mut buf)
            .await
            .unwrap();
        writer.await.unwrap();
        // Ensure any bytes read past the handshake line remain buffered for stream_es.
        let mut rest = buf;
        let _ = client.read_buf(&mut rest).await.unwrap();
        let frames = drain_ndjson_lines(&mut rest);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&frames[0]).unwrap(),
            json!({"event": {"exec": {}}})
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_handshake_surfaces_daemon_error() {
        use tokio::io::AsyncWriteExt as _;

        let (mut server, mut client) = tokio::net::UnixStream::pair().unwrap();
        server
            .write_all(
                b"{\"daemon_error\":\"not_permitted\",\"message\":\"not permitted: grant Tangent Full Disk Access\"}\n",
            )
            .await
            .unwrap();
        let mut buf = BytesMut::new();
        let err = daemon_handshake("mac", &mut client, &mut buf)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Full Disk Access"), "{err}");
    }
}
