//! Background macOS service management: `tangent up`, `tangent down`,
//! `tangent status`, and `tangent uninstall`.
//!
//! The three jobs are Tangent.app's own, in its bundle, and the app registers
//! them with macOS (`tangent-sensor service`, packs/macos/sensor/service.swift):
//! nothing is written outside the bundle and nothing asks for a password. The
//! person approves them once, with a switch in System Settings.
//! - the sensor (root): `tangent-sensor daemon`, exclusively for Endpoint
//!   Security + tcpdump over Unix sockets under `/var/run/tangent`.
//!   Lazy-starts on client connect (0% CPU when paused). macOS runs it from
//!   the app only as the app's signer signed it.
//! - the watch (user): `tangent watch mac`, which only launchd may start,
//!   unprivileged, connecting to the daemon's sockets.
//! - the menu bar (user, with a screen): `tangent-sensor menubar`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::mac::{self, Mac};
use crate::{fetch, local, status, watch};

// The jobs' names: the app's own (its bundle identifier) with a word added.
// The sensor's, which nothing here asks launchd of, is `….sensor.daemon`.
pub const WATCH_LABEL: &str = "com.ethanblackburn.tangent.sensor.watch";
pub const APP_LABEL: &str = "com.ethanblackburn.tangent.sensor.menubar";
/// What a tangent from before the app registered its own jobs called its
/// three. These are not used again: macOS remembers a job by its name, and
/// takes a new one of an old name for the old one.
const OLD_LABELS: [&str; 3] = [
    "com.ethanblackburn.tangent.sensor",
    "com.ethanblackburn.tangent.watch",
    "com.ethanblackburn.tangent.app",
];

/// Where a tangent from before the app registered its own jobs put the
/// sensor's, with sudo.
const OLD_DAEMON_PLIST: &str = "/Library/LaunchDaemons/com.ethanblackburn.tangent.sensor.plist";
/// How long the switch in System Settings is waited for.
const APPROVED_WITHIN: Duration = Duration::from_secs(300);
const LEGACY_ENV_FILE: &str = "env";
const LAUNCHCTL: &str = "/bin/launchctl";
const FDA_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
/// Has what this process prints from here on go to `dir`'s `daemon.log`:
/// what the watch says before it has a log of its own, and a panic's last
/// words. launchd would write them to a file its job named, and the job is
/// one file for every Mac, which can name nobody's home.
pub fn says_in(dir: &Path) {
    use std::os::fd::AsRawFd as _;
    let Ok(log) = fs::OpenOptions::new().create(true).append(true).open(dir.join("daemon.log")) else {
        return;
    };
    // SAFETY: both are open descriptors of this process, and dup2 only
    // makes 1 and 2 name the file the first does.
    unsafe {
        libc::dup2(log.as_raw_fd(), 1);
        libc::dup2(log.as_raw_fd(), 2);
    }
}

/// Locates `Tangent.app/Contents/MacOS/tangent-sensor` to broker macOS Login
/// Keychain operations under the app's Developer ID signing identity.
fn keychain_broker() -> Option<PathBuf> {
    if let Ok(app) = app() {
        return Some(app.join(SENSOR_IN_APP));
    }
    // A pipeline of the owner's own (`tangent watch --config`), with no app
    // installed: the sensor fetched for it has the same keys.
    if let Ok(cache_dir) = tangent_shared::sensor::dir() {
        let cached = tangent_shared::sensor::binary(&cache_dir);
        if cached.is_file() {
            return Some(cached);
        }
    }
    None
}

/// Removes every Tangent entry from the macOS Login Keychain (called by
/// `tangent uninstall` before `/Applications/Tangent.app` is deleted).
fn keychain_clear_all() {
    let Some(app) = keychain_broker() else {
        return;
    };
    let _ = Command::new(&app)
        .args(["key", "clear-all"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// `tangent up`: has the app register its jobs and starts the unprivileged
/// Mac watcher and the native menu bar in the background.
pub async fn up(headless: bool) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("`tangent up` manages the macOS background watcher and menu bar, and this machine is not a Mac");
    }

    // The app, whose jobs these are, before anything is written: without
    // it, or over an earlier Tangent's, nothing here can start.
    let app = app()?;
    before_the_app()?;

    let dir = watch::data_dir("mac")?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    // The model runs on this Mac, or nothing judges it.
    mac::runs_here()?;
    let mac = Mac::new().watched();

    // Write pipeline config & fetch plugins + sensor + local model if needed.
    crate::init::place(&dir, &mac.files())?;
    let config = dir.join("tangent.yaml");
    fetch::missing(&config).await?;

    // The model, where it is not here. At a terminal it is asked for and
    // waited for. With nobody to ask (the app, whose first run shows the
    // install as it goes) nothing waits on it: the jobs are registered, and
    // the watch they start goes on with the install or waits for the one
    // that is under way.
    let root = local::root()?;
    let missing = local::missing(&root);
    let mut installing = false;
    if !missing.nothing() {
        use std::io::IsTerminal as _;
        if std::io::stdin().is_terminal() {
            if !crate::init::ask_to_fetch(&missing, &root) {
                bail!(
                    "the model is not on this Mac, so there is nothing to judge with: `tangent model fetch` downloads it"
                );
            }
            local::fetch(&root).await?;
        } else {
            installing = true;
        }
    }
    // A file of keys an earlier tangent left in the clear.
    let _ = fs::remove_file(dir.join(LEGACY_ENV_FILE));

    // The jobs. A watch that is up already is started again, to run the
    // files just written.
    let watching = is_agent_loaded(WATCH_LABEL);
    // What the last watch left is not this one's: without this, the wait
    // below reads yesterday's error as today's.
    let _ = fs::remove_file(dir.join(status::FILE));
    let wanted: &[&str] = if headless {
        // No menu bar now, and none at the next login. The app stays where
        // it is, for the watch's notifications.
        service(&app, &["unregister", "app"])?;
        &["sensor", "watch"]
    } else {
        &["sensor", "watch", "app"]
    };
    if !registered(&app, wanted).await? {
        println!("Tangent is not watching yet: its switch in System Settings is still off.");
        println!("  General -> Login Items & Extensions -> Tangent. Then `tangent up` again.");
        return Ok(());
    }
    if watching {
        kickstart(WATCH_LABEL)?;
    }

    // Wait briefly for watcher startup to confirm watching vs missing FDA.
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut final_snap = None;
    while Instant::now() < deadline {
        if let Some(snap) = status::read(&dir) {
            if snap.state == "watching" || snap.needs_fda || snap.state == "error" {
                final_snap = Some(snap);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let (who, model) = mac::BRIEF;
    let model_label = format!("{model} · {who}");

    if let Some(snap) = &final_snap {
        if snap.needs_fda {
            open_fda_settings();
            println!("Tangent is installed, and needs Full Disk Access for Tangent.app.");
            println!("  System Settings -> Privacy & Security -> Full Disk Access is open.");
            println!("  Toggle Tangent on — watching starts automatically within seconds.");
            println!("  Check anytime with `tangent status`.");
            return Ok(());
        }
        if snap.state == "error" {
            if let Some(err) = &snap.error {
                println!("Tangent background service started with an error:\n  {err}");
                println!("  Logs: {}", dir.join("watch.log").display());
                return Ok(());
            }
        }
    }

    // Said only of a watch that has said so itself: one that is slow to
    // start, as a model on this Mac is to load, is starting, and one that
    // has written nothing has not started.
    if installing {
        println!("Tangent watches once its model is on this Mac, which its watch sees to: `tangent model status` says how far it is.");
    }
    match status::read(&dir).map(|snap| snap.state) {
        Some(state) if state == "watching" => println!("Tangent is watching this Mac in the background."),
        Some(_) => println!("Tangent is starting in the background: `tangent status` says when it is watching."),
        None => {
            println!("Tangent's jobs are registered, and its watch has not started yet.");
            println!("  `tangent status` says when it has. What it says first is in {}", dir.join("daemon.log").display());
            return Ok(());
        }
    }
    if headless {
        println!("  Menu bar   none (--headless); `tangent status --follow` says what it finds");
    } else {
        println!("  Menu bar   Tangent icon in your top bar");
    }
    println!("  Models     {model_label}");
    println!("  Logs       {}", dir.join("watch.log").display());
    println!("\n`tangent report` says who has opened this Mac's keys, from its first minute.");
    println!("Try `tangent simulate agent` to see it catch an attack, or `tangent status` anytime.");
    Ok(())
}

/// `tangent down [--all]`: stops the background Mac watcher (the sensor
/// daemon automatically drops to 0% CPU), until `tangent up`. Keeps the menu
/// bar running showing "Paused" unless `--all` is passed.
pub async fn down(all: bool) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("`tangent down` manages the macOS background watcher, and this machine is not a Mac");
    }
    before_the_app()?;
    // Taken back from macOS, so it stays down across a restart too.
    if let Ok(app) = app() {
        service(&app, if all { &["unregister", "watch", "app"] } else { &["unregister", "watch"] })?;
    }

    if let Ok(dir) = watch::data_dir("mac") {
        if let Some(mut snap) = status::read(&dir) {
            if snap.state != "stopped" {
                snap.state = "stopped".to_string();
                snap.pid = None;
                snap.pending = 0;
                snap.error = None;
                snap.needs_fda = false;
                snap.updated_at = status::now_rfc3339();
                if let Ok(bytes) = serde_json::to_vec_pretty(&snap.to_json()) {
                    let _ = fs::write(dir.join(status::FILE), bytes);
                }
            }
        }
    }

    if all {
        println!("Tangent watching and menu bar stopped. Run `tangent up` to resume.");
    } else {
        println!("Tangent watching paused (sensor idle). Run `tangent up` or click Resume in the menu bar.");
    }
    Ok(())
}

/// `tangent status [--json]`: instant, zero-sudo view of the background Mac
/// watcher, sensor daemon, menu bar, and recent alerts.
/// Seconds as they are read: `3.2s`, `48s`, `1m 25s`.
fn spoken(seconds: f64) -> String {
    if seconds < 10.0 {
        return format!("{seconds:.1}s");
    }
    let whole = seconds.round() as u64;
    if whole < 60 {
        format!("{whole}s")
    } else {
        format!("{}m {}s", whole / 60, whole % 60)
    }
}

/// A count as it is read: `940`, `5.2k`, `1.3M`.
fn counted(n: f64) -> String {
    if n < 1000.0 {
        format!("{n:.0}")
    } else if n < 1e6 {
        format!("{:.1}k", n / 1e3)
    } else {
        format!("{:.1}M", n / 1e6)
    }
}

/// What `tangent health` says, and whether all of it is well: each line a
/// name and its value, a line that needs attention marked.
fn health_lines(
    snap: Option<&status::Snapshot>,
    alive: bool,
    sensor: bool,
) -> (bool, Vec<(&'static str, String, bool)>) {
    let mut lines = Vec::new();
    // each of the three is healthy or it is not, and says why
    let said = |why: String, wrong: bool| {
        let health = if wrong { "not healthy" } else { "healthy" };
        (format!("{health}: {why}"), wrong)
    };
    let watcher = match snap {
        Some(s) if alive => format!(
            "{} since {}",
            s.state,
            s.started_at.as_deref().unwrap_or("?")
        ),
        Some(s) if s.state == "error" => {
            format!("stopped: {}", s.error.as_deref().unwrap_or("unknown error"))
        }
        _ => "not running (tangent up starts it)".to_string(),
    };
    let (watcher, wrong) = said(watcher, !alive);
    lines.push(("Watcher", watcher, wrong));
    // connected, and then taking what the kernel has for it: an event the
    // kernel dropped is in no session
    let dropped = snap
        .filter(|_| alive && sensor)
        .and_then(|s| s.flow.as_ref())
        .and_then(|f| Some((f.get("dropped_per_minute")?.as_f64()?, f.get("dropped")?.as_f64()?)));
    let (connected, wrong) = match (sensor, dropped) {
        (false, _) => said("not connected".to_string(), true),
        (true, Some((a_minute, in_all))) if a_minute > 0.0 => said(
            format!(
                "dropping events: {} in the last minute, {} in this run",
                counted(a_minute),
                counted(in_all)
            ),
            true,
        ),
        // it takes everything now, and what it lost earlier is still lost
        (true, Some((_, in_all))) if in_all > 0.0 => said(
            format!("connected, {} events dropped earlier in this run", counted(in_all)),
            false,
        ),
        (true, _) => said("connected".to_string(), false),
    };
    lines.push(("Sensor", connected, wrong));
    let Some(s) = snap.filter(|_| alive) else {
        return (false, lines);
    };
    if s.needs_fda {
        lines.push(("Access", "needs Full Disk Access".to_string(), true));
    }
    let flow = |k: &str| s.flow.as_ref().and_then(|f| f.get(k));
    let waiting = flow("waiting").and_then(Value::as_u64).unwrap_or(0);
    let behind_by = flow("behind_seconds").and_then(Value::as_u64).unwrap_or(0);
    let with_the_judge = format!(
        "{waiting} session{} waiting for the judge, the oldest for {}",
        if waiting == 1 { "" } else { "s" },
        spoken(behind_by as f64)
    );
    // not answering, and then answering too slowly for what comes in
    let trouble = (s.model_down.as_ref().map(|why| format!("not responding: {why}")))
        .or_else(|| {
            (flow("behind").and_then(Value::as_bool) == Some(true))
                .then(|| format!("not keeping up: {with_the_judge}"))
        });
    // and until one has answered, its check or a session, nothing says
    // the models are reached at all
    let (models, wrong) = match trouble {
        Some(why) => said(why, true),
        None if s.models_answer || s.checked > 0 => {
            said(format!("answering ({})", s.models), false)
        }
        None => said(format!("no answer yet ({})", s.models), true),
    };
    lines.push(("Models", models, wrong));
    let a_minute = |k: &str, what: &str| match flow(k).and_then(Value::as_f64) {
        Some(n) => format!("{n:.1} {what}/min"),
        None => "measuring".to_string(),
    };
    lines.push(("Log input", a_minute("records_per_minute", "records"), false));
    lines.push((
        "Judged",
        if waiting == 0 {
            a_minute("judged_per_minute", "sessions")
        } else {
            format!("{} · {with_the_judge}", a_minute("judged_per_minute", "sessions"))
        },
        false,
    ));
    lines.push((
        "This run",
        format!(
            "{} sessions checked · {} flagged · {} being reviewed",
            s.checked, s.flagged, s.pending
        ),
        false,
    ));
    let spread = |of: Option<(f64, f64)>| match of {
        Some((p50, p95)) => format!("{} median · {} 95th percentile", spoken(p50), spoken(p95)),
        None => "none yet".to_string(),
    };
    lines.push(("First pass", spread(s.judge_seconds), false));
    lines.push(("Flagged to verdict", spread(s.review_seconds), false));
    if let Some(u) = &s.usage {
        let n = |k: &str| u.pointer(k).and_then(Value::as_f64);
        let speed: Vec<String> = [("judge", "/output_tokens_per_second/judge"), ("reviewer", "/output_tokens_per_second/reviewer")]
            .iter()
            .filter_map(|(name, k)| n(k).map(|v| format!("{name} {v:.0} tok/s")))
            .collect();
        if !speed.is_empty() {
            lines.push(("Output speed", speed.join(" · "), false));
        }
        if let Some(v) = n("/tokens_per_activity") {
            lines.push(("Tokens per activity", counted(v), false));
        }
        if let (Some(second), Some(day)) = (n("/activities_per_second"), n("/activities_per_day")) {
            lines.push(("Activities", format!("{second:.2}/s · {}/day", counted(day)), false));
        }
    }
    (lines.iter().all(|(_, _, wrong)| !wrong), lines)
}

/// Whether the watch has its sensor, for `tangent health`, from what the
/// watch says of itself: it is `watching` once its sensor has started, and
/// ends when the sensor does. `tangent health` reads, and connects to
/// nothing. The daemon serves one connection and ends the one it has for a
/// new one, so asking the socket took the sensor from the watch, which then
/// stopped and was started again by launchd.
fn has_its_sensor(running: Option<&status::Snapshot>) -> bool {
    running.is_some_and(|watch| watch.state == "watching")
}

/// `tangent health`: says whether the Mac's watch is working and how fast,
/// and whether all of it is well.
pub fn health(as_json: bool) -> Result<bool> {
    let dir = watch::data_dir("mac")?;
    let snap = status::read(&dir);
    let alive = snap.as_ref().is_some_and(|s| {
        (s.state == "watching" || s.state == "starting") && s.pid.is_some_and(pid_alive)
    });
    let sensor = has_its_sensor(snap.as_ref().filter(|_| alive));
    let (healthy, lines) = health_lines(snap.as_ref(), alive, sensor);
    if as_json {
        let spread = |of: Option<(f64, f64)>| of.map(|(p50, p95)| json!({"p50": p50, "p95": p95}));
        let s = snap.as_ref().filter(|_| alive);
        let out = json!({
            "healthy": healthy,
            "watching": alive,
            "sensor_connected": sensor,
            "needs_fda": s.is_some_and(|s| s.needs_fda),
            "model_down": s.and_then(|s| s.model_down.clone()),
            "flow": s.and_then(|s| s.flow.clone()),
            "started_at": s.and_then(|s| s.started_at.clone()),
            "models": s.map(|s| s.models.clone()),
            "checked": s.map(|s| s.checked),
            "flagged": s.map(|s| s.flagged),
            "reviewing": s.map(|s| s.pending),
            "first_pass_seconds": s.and_then(|s| spread(s.judge_seconds)),
            "flagged_to_verdict_seconds": s.and_then(|s| spread(s.review_seconds)),
            "usage": s.and_then(|s| s.usage.clone()),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(healthy);
    }
    println!("Tangent is {}", if healthy { "healthy" } else { "not healthy" });
    for (name, value, wrong) in lines {
        println!("{} {name:<19} {value}", if wrong { "!" } else { " " });
    }
    Ok(healthy)
}

pub async fn show_status(as_json: bool) -> Result<()> {
    let dir = watch::data_dir("mac")?;
    let snap = status::read(&dir);
    let sock_dir = tangent_shared::sensor::daemon_dir();
    let es_sock = tangent_shared::sensor::es_socket(&sock_dir);
    let daemon_socket = es_sock.exists();
    let app_installed = tangent_shared::sensor::installed_binary().is_file();
    let alive = snap
        .as_ref()
        .and_then(|s| s.pid)
        .is_some_and(|pid| pid_alive(pid));
    let menubar_running = cfg!(target_os = "macos") && is_agent_loaded(APP_LABEL);

    let effective_state = match &snap {
        Some(s) if (s.state == "watching" || s.state == "starting") && alive => s.state.as_str(),
        Some(s) if s.needs_fda => "needs_fda",
        Some(s) if s.state == "error" => "error",
        _ => "stopped",
    };

    if as_json {
        let unfit = crate::init::no_inkling();
        let (name, models) = mac::BRIEF;
        let out = json!({
            "model": {
                "name": name,
                "models": models,
                "ready": unfit.is_none(),
                "note": unfit,
                // whether it and its engine are on this Mac, or how far
                // their install is
                "install": local::root().ok().map(|root| local::standing(&root)),
            },
            "state": effective_state,
            "alive": alive,
            "daemon_socket": daemon_socket,
            "daemon_socket_path": es_sock.display().to_string(),
            "app_installed": app_installed,
            "menubar_running": menubar_running,
            "data_dir": dir.display().to_string(),
            "status": snap.as_ref().map(status::Snapshot::to_json),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    let state_line = match effective_state {
        "watching" => {
            let pid = snap.as_ref().and_then(|s| s.pid).unwrap_or(0);
            format!("watching this Mac (pid {pid})")
        }
        "starting" => "starting...".to_string(),
        "needs_fda" => "needs Full Disk Access (System Settings -> Privacy & Security -> Full Disk Access -> Tangent)".to_string(),
        "error" => {
            let msg = snap
                .as_ref()
                .and_then(|s| s.error.as_deref())
                .unwrap_or("unknown error");
            format!("error: {msg}")
        }
        _ => "paused / not running (run `tangent up` to start)".to_string(),
    };

    println!("Tangent    {state_line}");
    let sensor_line = if daemon_socket && alive {
        format!("connected ({})", es_sock.display())
    } else if daemon_socket {
        format!("idle ({})", es_sock.display())
    } else if app_installed {
        "installed, daemon not running".to_string()
    } else {
        "not installed".to_string()
    };
    println!("  Sensor   {sensor_line}");
    if let Some(s) = &snap {
        if !s.models.is_empty() {
            println!("  Models   {}", s.models);
        }
        if alive {
            let mut line = format!("{} sessions checked · {} flagged", s.checked, s.flagged);
            if s.pending > 0 {
                line.push_str(&format!(" · {} reviewing", s.pending));
            }
            println!("  Checked  {line}");
        }
        if !s.recent_alerts.is_empty() {
            println!("  Alerts   {} recent:", s.recent_alerts.len());
            for a in &s.recent_alerts {
                println!("           [{}] {} — {}", a.verdict, a.subject, a.summary);
            }
        }
    }
    println!(
        "  Menu bar {}",
        if menubar_running { "running" } else { "stopped" }
    );
    println!("  Logs     {}", dir.join("watch.log").display());
    Ok(())
}

/// `tangent uninstall [--purge]`: cleanly stops and removes the user
/// LaunchAgents, root LaunchDaemon, `/var/run/tangent`, both copies of
/// `Tangent.app`, and the API keys an earlier tangent kept. Keeps the rest
/// of `~/.local/share/tangent/mac` unless `--purge` is passed.
pub async fn uninstall(purge: bool) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("`tangent uninstall` removes the macOS background service, and this machine is not a Mac");
    }

    before_the_app()?;
    // The jobs are taken back from macOS while the app is still there to
    // ask it: one that is deleted first leaves them registered.
    // The menu bar's last: asked from its window, this is its child.
    let app = app().ok();
    if let Some(app) = &app {
        service(app, &["unregister", "watch", "sensor", "app"])?;
    }
    // The API keys an earlier tangent kept in the Login Keychain, before
    // Tangent.app goes.
    keychain_clear_all();

    if let Ok(dir) = watch::data_dir("mac") {
        // Also remove any legacy plaintext env file left by an older build.
        let _ = fs::remove_file(dir.join(LEGACY_ENV_FILE));
        if purge {
            if dir.exists() {
                fs::remove_dir_all(&dir)
                    .with_context(|| format!("removing {}", dir.display()))?;
                println!("Removed data directory {}.", dir.display());
            }
        } else if dir.exists() {
            println!("Your logs and Parquet lake were kept in {} (pass --purge to delete).", dir.display());
        }
    }

    println!("Tangent's sensor, watch and menu bar are stopped and no longer start at login.");
    if let Some(app) = app {
        println!("{} can go to the Trash now.", app.display());
    }
    Ok(())
}

// MARK: the app and its jobs

/// The sensor in an app: what registers the app's jobs.
const SENSOR_IN_APP: &str = "Contents/MacOS/tangent-sensor";

/// The Tangent.app this tangent goes with: the one it is inside, as
/// `Contents/MacOS/tangent`, or else the one in /Applications.
/// `TANGENT_SENSOR_APP` names another, a build of one's own.
fn app() -> Result<PathBuf> {
    if let Some(named) = std::env::var_os("TANGENT_SENSOR_APP").filter(|p| !p.is_empty()) {
        let named = PathBuf::from(named);
        if !named.join(SENSOR_IN_APP).is_file() {
            bail!(
                "TANGENT_SENSOR_APP names {}, and there is no app with a sensor in it there",
                named.display()
            );
        }
        return Ok(named);
    }
    if let Some(app) = inside() {
        return Ok(app);
    }
    let installed = tangent_shared::sensor::installed_app();
    if installed.join(SENSOR_IN_APP).is_file() {
        return Ok(installed);
    }
    bail!(
        "Tangent.app is what watches a Mac, and it is not in /Applications: \
         Tangent.dmg, at https://github.com/EthanBlackburn/tangent/releases/latest, has it"
    )
}

/// The app this tangent is inside, as `Tangent.app/Contents/MacOS/tangent`,
/// when it is inside one.
fn inside() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.canonicalize().ok())
        .and_then(|exe| exe.ancestors().nth(3).map(Path::to_path_buf))
        .filter(|app| app.join(SENSOR_IN_APP).is_file())
}

/// The sensor of the app this tangent is inside: what shows its
/// notifications, wherever the app was put.
pub fn own_sensor() -> Option<PathBuf> {
    inside().map(|app| app.join(SENSOR_IN_APP))
}

/// The app's three jobs as macOS has them: `enabled`, `requiresApproval`
/// (its switch in System Settings is off), `notRegistered` or `notFound`.
#[derive(Debug, Default, PartialEq)]
struct Jobs {
    sensor: String,
    watch: String,
    app: String,
}

impl Jobs {
    /// The line `tangent-sensor service` ends with, read.
    fn read(said: &str) -> Option<Self> {
        let line = said.lines().rev().find(|l| l.trim_start().starts_with('{'))?;
        let v: Value = serde_json::from_str(line).ok()?;
        let of = |job: &str| v.get(job).and_then(Value::as_str).unwrap_or_default().to_string();
        Some(Self { sensor: of("sensor"), watch: of("watch"), app: of("app") })
    }

    fn of(&self, job: &str) -> &str {
        match job {
            "sensor" => &self.sensor,
            "watch" => &self.watch,
            _ => &self.app,
        }
    }
}

/// Asks the app of its jobs: only it may register them, being whose they
/// are. `args` is what follows `tangent-sensor service`.
fn service(app: &Path, args: &[&str]) -> Result<Jobs> {
    let sensor = app.join(SENSOR_IN_APP);
    let out = Command::new(&sensor)
        .arg("service")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {} service", sensor.display()))?;
    let jobs = Jobs::read(&String::from_utf8_lossy(&out.stdout));
    match (out.status.success(), jobs) {
        (true, Some(jobs)) => Ok(jobs),
        _ => {
            let said = String::from_utf8_lossy(&out.stderr);
            bail!(
                "{} service {} failed: {}",
                sensor.display(),
                args.join(" "),
                said.lines().last().unwrap_or("it said nothing").trim()
            )
        }
    }
}

/// Stops with how to remove it when a tangent from before the app registered
/// its own jobs is installed: that one's sensor and watch would run beside
/// this one's.
fn before_the_app() -> Result<()> {
    let [old_sensor, old_watch, old_app] = OLD_LABELS;
    let agents = launch_agents_dir().ok();
    let old_agent = |label: &str| agents.as_ref().is_some_and(|dir| dir.join(format!("{label}.plist")).exists());
    if !Path::new(OLD_DAEMON_PLIST).exists() && !old_agent(old_watch) && !old_agent(old_app) {
        return Ok(());
    }
    bail!(
        "an earlier Tangent is installed on this Mac, whose sensor was installed with sudo, and this one \
         cannot start or stop it. Remove it first, with the tangent that installed it (`tangent uninstall`, \
         which forgets your keys), or by hand, which keeps them:\n  \
         launchctl bootout gui/$(id -u)/{old_watch}; launchctl bootout gui/$(id -u)/{old_app}\n  \
         rm -f ~/Library/LaunchAgents/{old_watch}.plist ~/Library/LaunchAgents/{old_app}.plist\n  \
         sudo launchctl bootout system/{old_sensor}\n  \
         sudo rm -rf {OLD_DAEMON_PLIST} '{}'\n\
         Your logs are kept either way.",
        tangent_shared::sensor::DAEMON_APP_DIR
    )
}

/// Has the app register `wanted` of its jobs, and waits for the person where
/// macOS asks them: a job is `requiresApproval` until Tangent's switch under
/// Login Items is on, which System Settings is opened at. Whether they are
/// all on.
async fn registered(app: &Path, wanted: &[&str]) -> Result<bool> {
    let mut register = vec!["register"];
    register.extend(wanted);
    let on = |jobs: &Jobs| wanted.iter().all(|job| jobs.of(job) == "enabled");
    let mut jobs = service(app, &register)?;
    if on(&jobs) {
        return Ok(true);
    }
    println!("Tangent runs in the background, and macOS asks you first:");
    println!("  System Settings -> General -> Login Items & Extensions is open. Switch Tangent on.");
    let _ = service(app, &["settings"]);
    let deadline = Instant::now() + APPROVED_WITHIN;
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(1)).await;
        // The sensor is started by the switch. The others are started by
        // being registered again once it is on.
        jobs = service(app, &register)?;
        if on(&jobs) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn launch_agents_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("HOME is not set to an absolute path")?;
    Ok(home.join("Library").join("LaunchAgents"))
}

fn current_uid() -> Result<u32> {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .context("running /usr/bin/id -u")?;
    if !out.status.success() {
        bail!("id -u failed ({})", out.status);
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .context("parsing uid from id -u")
}

fn pid_alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn is_agent_loaded(label: &str) -> bool {
    let Ok(uid) = current_uid() else {
        return false;
    };
    Command::new(LAUNCHCTL)
        .args(["print", &format!("gui/{uid}/{label}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Has launchd end a job of this user's and start it again.
fn kickstart(label: &str) -> Result<()> {
    let uid = current_uid()?;
    let out = Command::new(LAUNCHCTL)
        .args(["kickstart", "-k", &format!("gui/{uid}/{label}")])
        .output()
        .with_context(|| format!("running launchctl kickstart for {label}"))?;
    if !out.status.success() {
        bail!(
            "launchctl kickstart {label} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn open_fda_settings() {
    let _ = Command::new("/usr/bin/open")
        .arg(FDA_SETTINGS_URL)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the app says of its jobs is its last line, whatever it warned
    /// of before it.
    #[test]
    fn the_jobs_are_read_from_what_the_app_says() {
        let said = "registering watch: Operation not permitted\n{\"app\":\"enabled\",\"sensor\":\"requiresApproval\",\"watch\":\"notRegistered\"}\n";
        let jobs = Jobs::read(said).unwrap();
        assert_eq!(jobs.of("sensor"), "requiresApproval");
        assert_eq!(jobs.of("watch"), "notRegistered");
        assert_eq!(jobs.of("app"), "enabled");
        assert_eq!(Jobs::read("nothing of the kind"), None);
    }

    #[test]
    fn health_is_well_only_when_every_line_is() {
        let snap = |edit: &dyn Fn(&mut Value)| {
            let mut v = json!({"state": "watching", "pid": 1, "started_at": "2026-11-28T13:00:00Z",
                "models": "a + b", "checked": 7, "flagged": 1, "pending": 1,
                "judge_seconds": {"p50": 2.3, "p95": 4.5}});
            edit(&mut v);
            status::Snapshot::from_json(&v).unwrap()
        };
        let well = snap(&|_| {});
        let (healthy, lines) = health_lines(Some(&well), true, true);
        assert!(healthy, "{lines:?}");
        let said = |name: &str| lines.iter().find(|l| l.0 == name).unwrap().1.clone();
        assert_eq!(said("First pass"), "2.3s median · 4.5s 95th percentile");
        assert_eq!(said("Flagged to verdict"), "none yet");

        // a watcher that is not running, a sensor that is not there: each
        // is not well
        assert!(!health_lines(Some(&well), false, true).0);
        assert!(!health_lines(Some(&well), true, false).0);
        assert!(!health_lines(None, false, true).0);
        assert_eq!((spoken(48.4), spoken(85.0)), ("48s".into(), "1m 25s".into()));

        // each of the three says healthy or not, and why
        let (_, lines) = health_lines(Some(&well), true, true);
        let said = |name: &str| lines.iter().find(|l| l.0 == name).unwrap().1.clone();
        assert_eq!(said("Watcher"), "healthy: watching since 2026-11-28T13:00:00Z");
        assert_eq!(said("Sensor"), "healthy: connected");
        assert_eq!(said("Models"), "healthy: answering (a + b)");
        assert_eq!(said("Log input"), "measuring");
        let (_, lines) = health_lines(Some(&well), true, false);
        assert!(lines.contains(&("Sensor", "not healthy: not connected".to_string(), true)));

        // a watch that has judged nothing: its models are healthy once
        // they have answered the check sent at its start, and not before
        let started = snap(&|v| v["checked"] = json!(0));
        let (healthy, lines) = health_lines(Some(&started), true, true);
        assert!(!healthy);
        assert!(lines.contains(&("Models", "not healthy: no answer yet (a + b)".to_string(), true)));
        let checked = snap(&|v| {
            v["checked"] = json!(0);
            v["models_answer"] = json!(true);
        });
        let (healthy, lines) = health_lines(Some(&checked), true, true);
        assert!(healthy, "{lines:?}");
        assert!(lines.contains(&("Models", "healthy: answering (a + b)".to_string(), false)));

        // a judge that answers, and not as fast as sessions come in
        let behind = snap(&|v| {
            v["flow"] = json!({"records_per_minute": 412.0, "judged_per_minute": 5.5,
                "waiting": 14, "behind_seconds": 200, "behind": true})
        });
        let (healthy, lines) = health_lines(Some(&behind), true, true);
        let said = |name: &str| lines.iter().find(|l| l.0 == name).unwrap().1.clone();
        assert!(!healthy);
        assert_eq!(
            said("Models"),
            "not healthy: not keeping up: 14 sessions waiting for the judge, the oldest for 3m 20s"
        );
        assert_eq!(said("Log input"), "412.0 records/min");
        assert_eq!(
            said("Judged"),
            "5.5 sessions/min · 14 sessions waiting for the judge, the oldest for 3m 20s"
        );
        let keeping_up = snap(&|v| {
            v["flow"] = json!({"records_per_minute": 43.0, "judged_per_minute": 6.0,
                "waiting": 1, "behind_seconds": 8, "behind": false})
        });
        let (healthy, lines) = health_lines(Some(&keeping_up), true, true);
        assert!(healthy, "{lines:?}");

        // a sensor that is connected and has events dropped
        let dropping = snap(&|v| {
            v["flow"] = json!({"records_per_minute": 9000.0, "judged_per_minute": 6.0,
                "dropped_per_minute": 51200.0, "dropped": 2719267,
                "waiting": 1, "behind_seconds": 8, "behind": false})
        });
        let (healthy, lines) = health_lines(Some(&dropping), true, true);
        assert!(!healthy);
        assert!(lines.contains(&(
            "Sensor",
            "not healthy: dropping events: 51.2k in the last minute, 2.7M in this run".to_string(),
            true
        )));
        // one that has stopped dropping still says what it lost
        let dropped = snap(&|v| {
            v["flow"] = json!({"records_per_minute": 9000.0, "judged_per_minute": 6.0,
                "dropped_per_minute": 0.0, "dropped": 718476,
                "waiting": 1, "behind_seconds": 8, "behind": false})
        });
        let (healthy, lines) = health_lines(Some(&dropped), true, true);
        assert!(healthy, "{lines:?}");
        assert!(lines.contains(&(
            "Sensor",
            "healthy: connected, 718.5k events dropped earlier in this run".to_string(),
            false
        )));

        // a model that is down is said before one that is behind
        let down = snap(&|v| {
            v["flow"] = json!({"waiting": 3, "behind_seconds": 300, "behind": true});
            v["model_down"] = json!("connection refused");
        });
        let (healthy, lines) = health_lines(Some(&down), true, true);
        assert!(!healthy);
        assert!(lines.contains(&(
            "Models",
            "not healthy: not responding: connection refused".to_string(),
            true
        )));

        let used = snap(&|v| {
            v["usage"] = json!({"output_tokens_per_second": {"judge": 84.6}, "tokens_per_activity": 5234.0,
                "activities_per_second": 0.118, "activities_per_day": 10195.0})
        });
        let (_, lines) = health_lines(Some(&used), true, true);
        let said = |name: &str| lines.iter().find(|l| l.0 == name).unwrap().1.clone();
        assert_eq!(said("Output speed"), "judge 85 tok/s");
        assert_eq!(said("Tokens per activity"), "5.2k");
        assert_eq!(said("Activities"), "0.12/s · 10.2k/day");
    }

    /// A watch has its sensor once it is watching, and no watch has none:
    /// said from the watch's own status, with nothing connected to.
    #[test]
    fn a_watch_says_whether_it_has_its_sensor() {
        let snap = |state: &str| {
            status::Snapshot::from_json(&json!({"state": state, "pid": 1})).unwrap()
        };
        assert!(has_its_sensor(Some(&snap("watching"))));
        assert!(!has_its_sensor(Some(&snap("starting"))));
        assert!(!has_its_sensor(None));
    }

}
