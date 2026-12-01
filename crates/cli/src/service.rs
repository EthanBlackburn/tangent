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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::init::{self, Provider, Server};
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
const SERVICE_FILE: &str = "service.json";
const LEGACY_ENV_FILE: &str = "env";
const LAUNCHCTL: &str = "/bin/launchctl";
const FDA_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
/// A provider as `--provider` and service.json name it.
fn provider_name(provider: Provider) -> String {
    use clap::ValueEnum as _;
    let value = provider.to_possible_value().expect("no provider is hidden");
    value.get_name().to_string()
}

/// Persisted service state in `<data_dir>/service.json`: the active provider
/// (`None` for local Inkling 2 Mini) and any non-secret environment variables
/// (such as `AWS_PROFILE`). Secret API keys are stored exclusively in the
/// macOS Login Keychain through `Tangent.app`.
fn read_service_json(dir: &Path) -> Value {
    fs::read_to_string(dir.join(SERVICE_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}))
}

fn read_choice(dir: &Path) -> Option<Option<Provider>> {
    use clap::ValueEnum as _;
    let val = read_service_json(dir);
    match val.get("provider")? {
        Value::Null => Some(None),
        Value::String(name) => Provider::from_str(name, false).ok().map(Some),
        _ => None,
    }
}

/// The models `tangent up --model` last named, the judge's and the
/// reviewer's: service.json's `models`, which is not there for a pair.
fn read_named(dir: &Path) -> Option<(String, String)> {
    let val = read_service_json(dir);
    match val.get("models")?.as_array()?.as_slice() {
        [Value::String(judge), Value::String(reviewer)] => Some((judge.clone(), reviewer.clone())),
        _ => None,
    }
}

/// Who judges, as `tangent up` last left it in `dir`: the provider, none
/// being the model on this Mac, and the models it named, if it named any.
/// The watch's job names neither: it is one file for every Mac.
pub fn chosen(dir: &Path) -> (Option<Provider>, Option<(String, String)>) {
    let provider = read_choice(dir).flatten();
    (provider, read_named(dir).filter(|_| provider.is_some()))
}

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

fn read_nonsecret_env(dir: &Path) -> BTreeMap<String, String> {
    let val = read_service_json(dir);
    let mut out = BTreeMap::new();
    if let Some(map) = val.get("env").and_then(Value::as_object) {
        for (k, v) in map {
            if !is_secret_var(k) {
                if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    out.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    out
}

fn write_service_state(
    dir: &Path,
    provider: Option<Provider>,
    named: Option<&(String, String)>,
    nonsecret_env: Option<&BTreeMap<String, String>>,
) -> Result<()> {
    let mut root = read_service_json(dir);
    let map = root.as_object_mut().expect("object");
    map.insert("provider".to_string(), json!(provider.map(provider_name)));
    match named {
        Some((judge, reviewer)) => map.insert("models".to_string(), json!([judge, reviewer])),
        None => map.remove("models"),
    };
    if let Some(env) = nonsecret_env {
        let filtered: serde_json::Map<String, Value> = env
            .iter()
            .filter(|(k, v)| !is_secret_var(k) && !v.trim().is_empty())
            .map(|(k, v)| (k.clone(), Value::String(v.trim().to_string())))
            .collect();
        map.insert("env".to_string(), Value::Object(filtered));
    }
    let body = serde_json::to_string_pretty(&root)?;
    fs::write(dir.join(SERVICE_FILE), format!("{body}\n"))
        .with_context(|| format!("writing {}", dir.join(SERVICE_FILE).display()))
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

/// Lists stored secret variable names from the macOS Login Keychain without
/// decrypting any secret values (never prompts for Keychain unlock).
fn keychain_list() -> BTreeSet<String> {
    let Some(app) = keychain_broker() else {
        return BTreeSet::new();
    };
    let Ok(out) = Command::new(&app)
        .args(["key", "list"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return BTreeSet::new();
    };
    if !out.status.success() {
        return BTreeSet::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Stores one secret in the macOS Login Keychain via stdin to `Tangent.app`
/// (the value never appears in argv, `ps`, or on disk).
fn keychain_set(name: &str, value: &str) -> Result<()> {
    let app = keychain_broker()
        .context("Tangent.app is not installed, so API keys cannot be stored in the Keychain")?;
    let mut child = Command::new(&app)
        .args(["key", "set", name])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {} key set", app.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(value.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "storing {name} in macOS Keychain failed{}",
            if err.is_empty() { String::new() } else { format!(": {err}") }
        );
    }
    Ok(())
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

/// Loads non-secret settings from `<dir>/service.json` and secret API keys
/// from the macOS Login Keychain into this process's environment when not
/// already set (used by `tangent watch mac --keychain` under launchd).
pub fn load_keychain_env(dir: &Path) -> Result<()> {
    for (key, value) in read_nonsecret_env(dir) {
        if std::env::var_os(&key).is_none() {
            std::env::set_var(&key, &value);
        }
    }
    let app = keychain_broker()
        .context("Tangent.app is not installed, so API keys cannot be read from the Keychain")?;
    let out = Command::new(&app)
        .args(["key", "dump"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("running {} key dump", app.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "reading API keys from macOS Keychain failed{}",
            if err.is_empty() { String::new() } else { format!(": {err}") }
        );
    }
    for (key, value) in parse_env(&String::from_utf8_lossy(&out.stdout)) {
        if std::env::var_os(&key).is_none() {
            std::env::set_var(&key, &value);
        }
    }
    Ok(())
}

fn parse_env(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

/// `tangent up [--provider <name> | --local]`: installs the privileged
/// sensor daemon if needed (one sudo prompt) and starts the unprivileged Mac
/// watcher + native menu bar in the background.
pub async fn up(
    provider_flag: Option<Provider>,
    local_flag: bool,
    model_flag: Option<(String, String)>,
    headless: bool,
) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("`tangent up` manages the macOS background watcher and menu bar, and this machine is not a Mac");
    }

    // The app, whose jobs these are, before anything is written: without
    // it, or over an earlier Tangent's, nothing here can start.
    let app = app()?;
    before_the_app()?;

    let dir = watch::data_dir("mac")?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    // What this one says, or what the last one did. Nothing hosted is
    // picked for whoever has named none: that is the model on this Mac,
    // where it has the memory to be started unasked, and where it has not
    // the choice is theirs to make.
    let provider = match (provider_flag, local_flag) {
        (Some(provider), _) => Some(provider),
        (None, true) => None,
        (None, false) => match read_choice(&dir) {
            Some(last) => last,
            None => match mac::say_who("tangent up") {
                // Nobody to ask but the terminal, without the app
                Some(say) if headless => bail!("{say}"),
                Some(say) => return choose_in_the_app(&dir, &say).await,
                None => None,
            },
        },
    };
    // The models go with the provider they were named for: naming a
    // provider again is its pair again, and `tangent up` alone is what the
    // last one started.
    let named = match (model_flag, provider_flag, local_flag) {
        (Some(models), _, _) => Some(models),
        (None, None, false) => read_named(&dir).filter(|_| provider.is_some()),
        (None, _, _) => None,
    };

    // Validate host eligibility (Apple Silicon + 32 GB for local).
    let mac = Mac::new(provider).naming(named.clone())?.watched();
    mac::runs_here_as(&mac, "tangent up")?;

    // Gather provider secrets (from current shell or already in macOS Keychain)
    // and non-secret settings (like AWS_PROFILE, kept in service.json).
    let mut pending_secrets: Vec<(String, String)> = Vec::new();
    let mut nonsecret_env = read_nonsecret_env(&dir);
    if provider.is_some() {
        let in_keychain = keychain_list();
        let mut available = BTreeSet::new();
        for key in &in_keychain {
            available.insert(key.clone());
        }
        for key in nonsecret_env.keys() {
            available.insert(key.clone());
        }
        for (var, _) in mac.needs() {
            if let Some(val) = std::env::var(var).ok().filter(|v| !v.trim().is_empty()) {
                available.insert(var.to_string());
                if is_secret_var(var) {
                    pending_secrets.push((var.to_string(), val));
                } else {
                    nonsecret_env.insert(var.to_string(), val);
                }
            }
        }
        // As the watch asks it: a variable the file has a fallback
        // for, as Bedrock's profile has `default`, is not missing.
        let missing = watch::unset(&mac.config(), &mac.needs(), |name| {
            available
                .contains(name)
                .then(|| std::ffi::OsString::from("set"))
        });
        if !missing.is_empty() {
            let lines: Vec<String> = missing
                .iter()
                .map(|(v, d)| format!("  {v}  ({d})"))
                .collect();
            bail!(
                "it reads these from the environment or macOS Keychain, and they are not set:\n{}",
                lines.join("\n")
            );
        }
        if provider == Some(Provider::Bedrock)
            && init::set("AWS_ACCESS_KEY_ID")
            && !nonsecret_env.contains_key("AWS_PROFILE")
        {
            println!(
                "This shell's AWS keys are not kept: the background watcher signs in with the profile `default` in ~/.aws. Set AWS_PROFILE to name another."
            );
        }
    }

    // Write pipeline config & fetch plugins + sensor + local model if needed.
    crate::init::place(&dir, &mac.files())?;
    let config = dir.join("tangent.yaml");
    fetch::missing(&config).await?;

    if mac.server() == Server::Ollama {
        let root = local::root()?;
        let missing = local::missing(&root);
        if !missing.nothing() {
            if !crate::init::ask_to_fetch(&missing, &root) {
                bail!(
                    "the model is not on this Mac, so there is nothing to judge with: `tangent model fetch` downloads it"
                );
            }
            local::fetch(&root).await?;
        }
    }

    // 1. The keys, kept under the app's signature.
    for (var, val) in &pending_secrets {
        keychain_set(var, val)?;
    }
    write_service_state(
        &dir,
        provider,
        named.as_ref(),
        provider.is_some().then_some(&nonsecret_env),
    )?;
    // Remove any legacy plaintext `env` file now that secrets live in Keychain.
    let _ = fs::remove_file(dir.join(LEGACY_ENV_FILE));

    // 2. The jobs. The watch reads who judges from service.json, so one that
    //    is up already is started again to read this choice.
    let watching = is_agent_loaded(WATCH_LABEL);
    // What the last watch left is not this one's: without this, the wait
    // below reads yesterday's error as today's.
    let _ = fs::remove_file(dir.join(status::FILE));
    let wanted: &[&str] = if headless {
        // No menu bar now, and none at the next login. The app stays where
        // it is, for the watch's notifications and its keys.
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

    // 3. Wait briefly for watcher startup to confirm watching vs missing FDA.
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

    let (who, pair) = mac::brief_of(provider, named.as_ref());
    let model_label = format!("{pair} · {who}");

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

/// What stands where a figure will be while too little has been measured
/// to work it out, with how long that is.
fn measuring(seconds_left: f64) -> String {
    let minutes = (seconds_left / 60.0).ceil().max(1.0);
    format!("measuring, ready in about {minutes:.0} min")
}

/// USD as it is read: cents when there are some, else to four places.
fn dollars(usd: f64) -> String {
    if usd >= 0.1 {
        format!("${usd:.2}")
    } else {
        format!("${usd:.4}")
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
    let trouble = (s.auth_error.clone())
        .or_else(|| s.model_down.as_ref().map(|why| format!("not responding: {why}")))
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
        let unpriced = || "unknown: a model has no listed price".to_string();
        lines.push((
            "Cost per activity",
            match (n("/cost_per_activity"), n("/measuring_seconds_left")) {
                (Some(v), _) => dollars(v),
                (None, Some(left)) => measuring(left),
                _ => unpriced(),
            },
            false,
        ));
        lines.push((
            "Cost per day",
            match (n("/cost_per_day"), n("/measuring_seconds_left")) {
                (Some(v), _) => format!(
                    "{} from the last {:.1} h measured",
                    dollars(v),
                    n("/measured_hours").unwrap_or(0.0)
                ),
                (None, Some(left)) => measuring(left),
                _ => unpriced(),
            },
            false,
        ));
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
            "auth_error": s.and_then(|s| s.auth_error.clone()),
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
        let nonsecret = read_nonsecret_env(&dir);
        let in_keychain = keychain_list();
        let named = read_named(&dir);
        let slow = init::inkling_is_asked_for().is_some();
        let choices = choices(read_choice(&dir), named.as_ref(), init::no_inkling(), slow, |var| {
            if is_secret_var(var) {
                (init::set(var) || in_keychain.contains(var)).then(|| "set".to_string())
            } else {
                std::env::var(var)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| nonsecret.get(var).cloned())
            }
        });
        let auth_error = if alive {
            snap.as_ref().and_then(|s| s.auth_error.clone())
        } else {
            None
        };
        let out = json!({
            "choices": choices,
            "state": effective_state,
            "alive": alive,
            "auth_error": auth_error,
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

    // Installed, with no model chosen yet
    let unset = effective_state == "stopped"
        && read_choice(&dir).is_none()
        && mac::say_who("tangent up").is_some();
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
        _ if unset => {
            "needs configuration (choose a model in the app's Models & Keys, or with `tangent up --provider`)".to_string()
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
        // an earlier watch's models are not this one's
        if !s.models.is_empty() && !unset {
            println!("  Models   {}", s.models);
        }
        if alive {
            if let Some(auth_err) = &s.auth_error {
                println!("  Auth     {auth_err}");
            }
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

/// Whether an environment variable holds a secret (never echoed in
/// `status --json`).
fn is_secret_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.contains("KEY") || upper.contains("TOKEN") || upper.contains("SECRET")
}

/// Who can judge this Mac, for the menu bar's Models menu and companion window:
/// the model on this Mac and each provider's pair, in `--provider`'s order.
/// Each has the arguments `tangent up` starts it with, whether it is the one
/// `up` last started, whether it can be started from where there is nobody to
/// ask, its configurable environment variables (secrets as booleans only, never
/// values), and when it cannot start yet, why.
fn choices(
    chosen: Option<Option<Provider>>,
    named: Option<&(String, String)>,
    no_inkling: Option<String>,
    slow: bool,
    lookup: impl Fn(&str) -> Option<String>,
) -> Vec<Value> {
    use clap::ValueEnum as _;
    let (name, models) = mac::brief(None);
    let mut choices = vec![json!({
        "provider": "local",
        "name": name,
        "models": models,
        "args": ["up", "--local"],
        "current": chosen == Some(None),
        "ready": no_inkling.is_none(),
        "note": match (no_inkling, slow) {
            (Some(_), _) => Some("Needs an Apple Silicon Mac with 32 GB of memory"),
            (None, true) => Some("Not recommended with under 64 GB of memory"),
            (None, false) => None,
        },
        "env_vars": [],
    })];
    for provider in Provider::value_variants() {
        let mac = Mac::new(Some(*provider)).watched();
        let config = mac.config();
        let needs = mac.needs();
        let missing = watch::unset(&config, &needs, |name| {
            lookup(name).map(std::ffi::OsString::from)
        });
        let note = (!missing.is_empty()).then(|| {
            let vars: Vec<&str> = missing.iter().map(|(var, _)| *var).collect();
            format!("Needs {}", vars.join(", "))
        });
        let env_vars: Vec<Value> = needs
            .iter()
            .map(|(var, desc)| {
                let required = config.contains(&format!("${{{var}}}"));
                let secret = is_secret_var(var);
                let val = lookup(var);
                let mut item = json!({
                    "name": var,
                    "description": desc,
                    "required": required,
                    "secret": secret,
                    "set": val.is_some(),
                });
                if !secret {
                    item["value"] = json!(val);
                }
                item
            })
            .collect();
        // the one that is running says the models it runs with
        let named = named.filter(|_| chosen == Some(Some(*provider)));
        let (name, models) = mac::brief_of(Some(*provider), named);
        let prov = provider_name(*provider);
        choices.push(json!({
            "provider": prov,
            "name": name,
            "models": models,
            "args": ["up", "--provider", prov],
            "current": chosen == Some(Some(*provider)),
            "ready": missing.is_empty(),
            "note": note,
            "env_vars": env_vars,
        }));
    }
    choices
}

/// `tangent uninstall [--purge]`: cleanly stops and removes the user
/// LaunchAgents, root LaunchDaemon, `/var/run/tangent`, both copies of
/// `Tangent.app`, and the API keys `tangent up --provider` kept. Keeps the rest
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
    // Remove API keys from the macOS Login Keychain before Tangent.app goes.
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

/// The sensor in an app: what registers the app's jobs and keeps its keys.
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

/// `tangent up` for whoever has named nobody to judge, on a Mac where
/// Inkling is not started unasked: the sensor and the menu bar are
/// registered, and the app's window opens on its models, where a provider's
/// key is set and a pair is picked. Nothing is judged until one is, and
/// nothing is remembered, so the next `tangent up` is this one again. `ways`
/// is each way to say it in a terminal instead.
async fn choose_in_the_app(_dir: &Path, ways: &str) -> Result<()> {
    let app = app()?;
    before_the_app()?;
    let was_running = is_agent_loaded(APP_LABEL);
    if !registered(&app, &["sensor", "app"]).await? {
        println!("Tangent's switch in System Settings is still off: General -> Login Items & Extensions -> Tangent. Then `tangent up` again.");
        return Ok(());
    }
    // One that starts now opens its window itself, having found nobody
    // chosen; one that was up is asked to, as opening the app again does.
    if was_running {
        let _ = Command::new("/usr/bin/open").arg(&app).status();
    }

    println!("Tangent needs configuration.");
    println!("  Choose a model in the window that opened, under Models & Keys. Watching starts once you do.");
    println!("  Or choose one here:\n");
    // the reason first, then the commands
    for line in ways.lines() {
        println!("  {line}");
    }
    Ok(())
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

    /// The watch's job names nobody: who judges is what `tangent up` left,
    /// and models are a provider's.
    #[test]
    fn the_watch_reads_who_was_chosen() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(chosen(dir.path()), (None, None));
        let named = ("j".to_string(), "r".to_string());
        write_service_state(dir.path(), Some(Provider::Anthropic), Some(&named), None).unwrap();
        assert_eq!(chosen(dir.path()), (Some(Provider::Anthropic), Some(named.clone())));
        write_service_state(dir.path(), None, None, None).unwrap();
        assert_eq!(chosen(dir.path()), (None, None));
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

        // a watcher that is not running, a sensor that is not there, a
        // model that is refused: each is not well
        assert!(!health_lines(Some(&well), false, true).0);
        assert!(!health_lines(Some(&well), true, false).0);
        assert!(!health_lines(None, false, true).0);
        let refused = snap(&|v| v["auth_error"] = json!("Your AWS sign-in has expired."));
        let (healthy, lines) = health_lines(Some(&refused), true, true);
        assert!(!healthy);
        assert!(lines.iter().any(|l| l.0 == "Models" && l.2));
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
                "cost_per_activity": 0.0041, "cost_per_day": 2.4, "measured_hours": 6.25,
                "activities_per_second": 0.118, "activities_per_day": 10195.0})
        });
        let (_, lines) = health_lines(Some(&used), true, true);
        let said = |name: &str| lines.iter().find(|l| l.0 == name).unwrap().1.clone();
        assert_eq!(said("Output speed"), "judge 85 tok/s");
        assert_eq!(said("Tokens per activity"), "5.2k");
        assert_eq!(said("Cost per activity"), "$0.0041");
        assert_eq!(said("Cost per day"), "$2.40 from the last 6.2 h measured");
        assert_eq!(said("Activities"), "0.12/s · 10.2k/day");

        let young = snap(&|v| {
            v["usage"] = json!({"output_tokens_per_second": {"judge": 84.6},
                "measured_hours": 0.03, "measuring_seconds_left": 192.0})
        });
        let (_, lines) = health_lines(Some(&young), true, true);
        let said = |name: &str| lines.iter().find(|l| l.0 == name).unwrap().1.clone();
        assert_eq!(said("Cost per day"), "measuring, ready in about 4 min");
        assert_eq!(said("Cost per activity"), "measuring, ready in about 4 min");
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

    #[test]
    fn service_json_stores_nonsecret_env_and_refuses_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = BTreeMap::new();
        vars.insert("AWS_PROFILE".to_string(), "prod".to_string());
        vars.insert("ANTHROPIC_API_KEY".to_string(), "sk-ant-never-on-disk".to_string());
        write_service_state(dir.path(), Some(Provider::Bedrock), None, Some(&vars)).unwrap();

        let text = fs::read_to_string(dir.path().join(SERVICE_FILE)).unwrap();
        assert!(!text.contains("sk-ant-never-on-disk"), "secrets must never touch service.json");
        assert_eq!(read_choice(dir.path()), Some(Some(Provider::Bedrock)));
        assert_eq!(
            read_nonsecret_env(dir.path()).get("AWS_PROFILE").map(String::as_str),
            Some("prod")
        );
    }

    /// The menu bar is given each way to judge this Mac: the one in use,
    /// and for one that cannot be started from there, why.
    #[test]
    fn the_menu_bar_is_told_who_can_judge() {
        let small = Some("this Mac has 16 GB of memory".to_string());
        let said = choices(Some(Some(Provider::Bedrock)), None, small, false, |var| match var {
            "OPENAI_API_KEY" => Some("sk-secret-do-not-leak".to_string()),
            "AWS_PROFILE" => Some("prod".to_string()),
            _ => None,
        });
        assert_eq!(said.len(), 5, "this Mac, and four providers");
        assert_eq!(said[0]["provider"], "local");
        assert_eq!(said[0]["args"], json!(["up", "--local"]));
        assert_eq!(said[0]["ready"], false);
        assert_eq!(said[0]["name"], "This Mac");
        assert_eq!(said[0]["note"], "Needs an Apple Silicon Mac with 32 GB of memory");
        let by = |name: &str| {
            said.iter()
                .find(|c| c["args"] == json!(["up", "--provider", name]))
                .unwrap()
                .clone()
        };
        // Bedrock's profile has `default` to fall back on, and is non-secret.
        assert_eq!(by("bedrock")["current"], true);
        assert_eq!(by("bedrock")["ready"], true);
        assert_eq!(by("bedrock")["name"], "Bedrock");
        assert_eq!(by("bedrock")["models"], "Claude Haiku 5.5 + Sonnet 5.5");
        assert_eq!(by("bedrock")["note"], Value::Null);
        assert_eq!(by("bedrock")["env_vars"][0]["name"], "AWS_PROFILE");
        assert_eq!(by("bedrock")["env_vars"][0]["secret"], false);
        assert_eq!(by("bedrock")["env_vars"][0]["value"], "prod");

        // Secret API keys report `set: true` but never echo the secret value.
        let openai = by("openai");
        assert_eq!(openai["ready"], true);
        assert_eq!(openai["env_vars"][0]["name"], "OPENAI_API_KEY");
        assert_eq!(openai["env_vars"][0]["secret"], true);
        assert_eq!(openai["env_vars"][0]["set"], true);
        assert!(openai["env_vars"][0].get("value").is_none());
        assert!(!serde_json::to_string(&said).unwrap().contains("sk-secret"));

        assert_eq!(by("anthropic")["current"], false);
        assert_eq!(by("anthropic")["ready"], false);
        assert_eq!(by("anthropic")["note"], "Needs ANTHROPIC_API_KEY");
        assert_eq!(by("anthropic")["env_vars"][0]["set"], false);
    }

    /// Before anybody is chosen no way is the one in use, the model on
    /// this Mac included, and the app is told so; once it is chosen it is.
    /// Where it fits and may not keep up, its row says that.
    #[test]
    fn nobody_is_in_use_until_somebody_is_chosen() {
        let said = choices(None, None, None, true, |_| None);
        assert!(said.iter().all(|c| c["current"] == false), "{said:?}");
        assert_eq!(said[0]["ready"], true);
        assert_eq!(said[0]["note"], "Not recommended with under 64 GB of memory");
        let said = choices(Some(None), None, None, false, |_| None);
        assert_eq!(said[0]["current"], true);
        assert_eq!(said[0]["note"], Value::Null);
        assert!(said[1..].iter().all(|c| c["current"] == false));
    }

    #[test]
    fn who_judges_persists_in_service_json() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_choice(dir.path()), None);
        write_service_state(dir.path(), Some(Provider::Bedrock), None, None).unwrap();
        assert_eq!(read_choice(dir.path()), Some(Some(Provider::Bedrock)));
        // the models named go with the provider, and a pair has none
        let named = ("a".to_string(), "b".to_string());
        write_service_state(dir.path(), Some(Provider::Bedrock), Some(&named), None).unwrap();
        assert_eq!(read_named(dir.path()), Some(named));
        write_service_state(dir.path(), Some(Provider::Bedrock), None, None).unwrap();
        assert_eq!(read_named(dir.path()), None);
        write_service_state(dir.path(), None, None, None).unwrap();
        assert_eq!(read_choice(dir.path()), Some(None));
    }
}
