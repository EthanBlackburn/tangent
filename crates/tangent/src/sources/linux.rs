//! A `linux` source: this machine, as packs/linux reads it. Tangent reads
//! the eBPF sensor (packs/linux/sensor) and sends on each line it writes:
//! every program started, the files of the pack's paths that are opened,
//! written, renamed and removed, each new connection, and ahead of them all
//! the programs that were already running. What a `macos` source adds to its
//! sensor's lines, this one's sensor says for itself, since the kernel tells
//! it: who was running (from /proc, as root reads it), each connection
//! (with the process that made it), and that tangent is the capture (the
//! line that names tangent's own pid, which the plugin leaves out with the
//! programs under it).
//!
//! One thing is added here, as you:
//!
//! - **What the person asked.** The sensor shows what an agent ran, never
//!   why. Tangent follows Claude Code's transcripts under `~/.claude` and
//!   makes a line of each prompt as it is typed or, to an agent run
//!   headless (`claude -p`), sent ([`super::macos::transcripts`]).
//!
//! The sensor needs root and tangent does not. When the sensor's daemon
//! (`tangent-sensor daemon`, which systemd starts for a socket `tangent up`
//! has root enable) is listening on your socket (`/run/tangent/<uid>/es.sock`)
//! and no `sensor` is named, this source reads that, with no `sudo`. Otherwise the sensor is
//! started through `sudo`, which asks for the password once, on the
//! terminal, before anything is read. Root's process is not tangent's to
//! signal: it ends when the pipe or socket it writes to closes, which is
//! when this source stops.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use bytes::BytesMut;
use tangent_shared::dag::NodeRef;
use tangent_shared::sources::linux::LinuxConfig;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use super::macos::{as_root, prompts, said, Gaps};
use crate::router::Router;
use crate::sources::socket::drain_ndjson_lines;

/// How long after the sensor ends a stop of tangent's may still explain it.
const STOP_KNOWN: Duration = Duration::from_millis(500);

pub async fn run_consumer(
    name: Arc<str>,
    cfg: LinuxConfig,
    router: Arc<Router>,
    shutdown: CancellationToken,
) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!(
            "source {name}: a linux source reads the Linux machine it runs on, and this is not one"
        );
    }

    // The sensor's daemon, when no sensor is named and it is listening.
    #[cfg(unix)]
    if cfg.sensor.is_none() {
        // SAFETY: geteuid reads this process's id.
        let socket = tangent_shared::sensor::linux_socket(unsafe { libc::geteuid() });
        if let Ok(stream) = tokio::net::UnixStream::connect(&socket).await {
            return from_daemon(name, socket, stream, router, shutdown).await;
        }
    }

    let path = sensor(&name, &cfg)?;
    allow_root(&name).await?;
    // The sensor names this process as the capture, after the processes
    // that were running, of which this is one.
    let arguments = ["--monitor".to_string(), std::process::id().to_string()];
    let mut sensor = as_root(path.as_os_str(), &arguments)
        .with_context(|| format!("source {name}: starting {}", path.display()))?;
    let mut out = sensor.stdout.take().expect("the sensor's stdout is piped");
    let err = sensor.stderr.take().expect("the sensor's stderr is piped");
    // What the sensor says of itself: the events the kernel dropped, and why
    // it stopped.
    let said = tokio::spawn(said(name.clone(), Some("sensor"), err));
    tracing::info!(source = %name, sensor = %path.display(), "the sensor is started");

    // The prompts are read beside the sensor, and stop with it however this
    // returns.
    let stop = shutdown.child_token();
    let stops_with_the_sensor = stop.clone().drop_guard();
    let asked = tokio::spawn(prompts(name.clone(), router.clone(), stop));

    let from = NodeRef::Source { name: name.clone() };
    let eof = stream(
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
    drop(stops_with_the_sensor);
    if eof {
        let status = sensor.wait().await?;
        let last = said.await.unwrap_or_default();
        let _ = asked.await;
        bail!("source {name}: the sensor stopped ({status}){}", why(&last));
    }
    let _ = asked.await;
    Ok(())
}

/// Runs the source against the sensor daemon's socket.
#[cfg(unix)]
async fn from_daemon(
    name: Arc<str>,
    socket: PathBuf,
    mut stream_in: tokio::net::UnixStream,
    router: Arc<Router>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(512 * 1024);
    super::macos::daemon_handshake(&name, &mut stream_in, &mut buf).await?;
    tracing::info!(source = %name, sensor = %socket.display(), "the sensor is started");

    let stop = shutdown.child_token();
    let stops_with_the_sensor = stop.clone().drop_guard();
    let asked = tokio::spawn(prompts(name.clone(), router.clone(), stop));

    let from = NodeRef::Source { name: name.clone() };
    let eof = stream(&name, &from, &mut stream_in, buf, &router, &shutdown).await?;
    drop(stream_in);
    drop(stops_with_the_sensor);
    let _ = asked.await;
    if eof {
        bail!(
            "source {name}: the sensor daemon closed {} unexpectedly",
            socket.display()
        );
    }
    Ok(())
}

/// Sends on the sensor's lines from `out` until `shutdown` (returning
/// `Ok(false)`) or the sensor ends by itself (returning `Ok(true)`).
async fn stream<R: AsyncRead + Unpin>(
    name: &str,
    from: &NodeRef,
    out: &mut R,
    mut buf: BytesMut,
    router: &Router,
    shutdown: &CancellationToken,
) -> Result<bool> {
    let mut gaps = Gaps::default();
    loop {
        // what a handshake read past its own line is the first of them
        let frames = drain_ndjson_lines(&mut buf);
        if !frames.is_empty() {
            gaps.count(&frames);
            router.forward(from, frames, Vec::new()).await?;
        }
        tokio::select! {
            () = shutdown.cancelled() => return Ok(false),
            read = out.read_buf(&mut buf) => {
                if read.with_context(|| format!("source {name}: reading the sensor"))? == 0 {
                    // Ctrl-C at a terminal reaches the sensor as it reaches
                    // tangent, and the sensor may be first to end.
                    if tokio::time::timeout(STOP_KNOWN, shutdown.cancelled()).await.is_ok() {
                        return Ok(false);
                    }
                    return Ok(true);
                }
            }
        }
    }
}

/// The sensor to start. One the config names is taken as it is: yours,
/// built by you. With none named it is the installed one, which must be
/// root's own: this starts it as root, and a file another user may write
/// is that user's way to be root.
fn sensor(name: &str, cfg: &LinuxConfig) -> Result<PathBuf> {
    if let Some(sensor) = &cfg.sensor {
        if !sensor.is_file() {
            bail!(
                "source {name}: no sensor at {}: `sensor` names a tangent-sensor you built from \
                 packs/linux/sensor. Left out, tangent runs the installed one",
                sensor.display()
            );
        }
        return Ok(sensor.clone());
    }
    let installed = Path::new(tangent_shared::sensor::LINUX_INSTALLED);
    roots_own(installed).with_context(|| {
        format!(
            "source {name}: the sensor is not started. tangent's package installs it at {}; \
             `sensor:` names one you built",
            installed.display()
        )
    })?;
    Ok(installed.to_path_buf())
}

/// Whether the file at `path`, and each directory above it, is root's and
/// nobody else's to write.
#[cfg(unix)]
fn roots_own(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    if !path.is_file() {
        bail!("there is no file at {}", path.display());
    }
    for at in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let meta = std::fs::metadata(at).with_context(|| format!("reading {}", at.display()))?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            bail!(
                "{} is not root's alone to write (owner {}, mode {:o})",
                at.display(),
                meta.uid(),
                meta.mode() & 0o7777
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn roots_own(path: &Path) -> Result<()> {
    bail!("{} cannot be checked on this system", path.display())
}

/// Root's leave to start the sensor, asked for on the terminal before
/// anything is read: `sudo -v` asks for the password and remembers the
/// answer, so starting the sensor asks nothing.
async fn allow_root(name: &str) -> Result<()> {
    // Where sudo asks nothing (a rule without a password, or an answer it
    // still remembers) there is nothing to ask for. Not every sudo's `-v`
    // knows that: sudo-rs, which Ubuntu ships, asks for the password of a
    // user whose rule needs none.
    let unasked = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await;
    if unasked.is_ok_and(|status| status.success()) {
        return Ok(());
    }
    let status = Command::new("sudo")
        .arg("-v")
        .arg("-p")
        .arg("tangent starts this machine's sensor as root. Password: ")
        .status()
        .await
        .with_context(|| format!("source {name}: running sudo"))?;
    if !status.success() {
        bail!("source {name}: the sensor needs root, and sudo did not give it ({status})");
    }
    Ok(())
}

/// What the sensor last said, for the error that it stopped.
fn why(last: &[String]) -> String {
    if last.is_empty() {
        return ": it said nothing".to_string();
    }
    format!(": {}", last.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sensor_that_is_named_and_missing_says_where_it_looked() {
        let cfg = LinuxConfig {
            sensor: Some(PathBuf::from("/nonexistent/tangent-sensor")),
        };
        let err = sensor("box", &cfg).unwrap_err().to_string();
        assert!(err.contains("/nonexistent/tangent-sensor"), "{err}");
        assert!(err.contains("packs/linux/sensor"), "{err}");
    }

    /// Only a file that is root's, in directories that are root's, is
    /// started as root unasked.
    #[cfg(unix)]
    #[test]
    fn a_file_another_user_may_write_is_not_roots_own() {
        let dir = tempfile::tempdir().unwrap();
        let mine = dir.path().join("tangent-sensor");
        std::fs::write(&mine, "").unwrap();
        // SAFETY: geteuid reads this process's id.
        if unsafe { libc::geteuid() } != 0 {
            let err = roots_own(&mine).unwrap_err().to_string();
            assert!(err.contains("not root's alone to write"), "{err}");
        }
        let err = roots_own(&dir.path().join("absent"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("there is no file"), "{err}");
    }

    #[test]
    fn a_silent_sensor_is_said_to_be() {
        assert_eq!(why(&[]), ": it said nothing");
        assert_eq!(why(&["a".into(), "b".into()]), ": a; b");
    }
}
