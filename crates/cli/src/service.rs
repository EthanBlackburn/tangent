//! Background macOS service management: `tangent up`, `tangent down`,
//! `tangent status`, and `tangent uninstall`.
//!
//! Privilege split:
//! - `/Library/LaunchDaemons/com.ethanblackburn.tangent.sensor.plist` (root):
//!   runs `tangent-sensor daemon` from root's own copy of the app, under
//!   `/Library/Application Support/Tangent`, exclusively for Endpoint
//!   Security + tcpdump over `0600` user-owned Unix sockets under
//!   `/var/run/tangent`. Lazy-starts on client connect (0% CPU when paused).
//!   The copy in `/Applications` is never run as root: an administrator's
//!   programs can replace what is there without a password.
//! - `~/Library/LaunchAgents/com.ethanblackburn.tangent.watch.plist` (user):
//!   runs the watch (`tangent watch mac`, which only launchd may start) unprivileged, connecting to the daemon sockets
//!   with zero sudo prompts.
//! - `~/Library/LaunchAgents/com.ethanblackburn.tangent.app.plist` (user Aqua):
//!   runs `/Applications/Tangent.app/Contents/MacOS/tangent-sensor menubar`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::init::{self, Provider, Server};
use crate::mac::{self, Mac};
use crate::{fetch, local, status, watch};

pub const SENSOR_LABEL: &str = "com.ethanblackburn.tangent.sensor";
pub const WATCH_LABEL: &str = "com.ethanblackburn.tangent.watch";
pub const APP_LABEL: &str = "com.ethanblackburn.tangent.app";

const DAEMON_PLIST: &str = "/Library/LaunchDaemons/com.ethanblackburn.tangent.sensor.plist";
const DAEMON_LOG: &str = "/var/log/tangent-sensor.log";
/// How long a LaunchAgent told to stop is waited for. launchd kills what has
/// not ended twenty seconds after it asked.
const STOPS_WITHIN: Duration = Duration::from_secs(25);
const SERVICE_FILE: &str = "service.json";
const LEGACY_ENV_FILE: &str = "env";
const LAUNCHCTL: &str = "/bin/launchctl";
const FDA_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
/// What has macOS file a job under the app: with it, Login Items &
/// Extensions lists the job under "Tangent", and without it under the name
/// on the certificate the sensor is signed with. macOS takes it only from a
/// job whose program is signed by the app's team, which the sensor is and
/// the `tangent` the watcher's job runs is not: that job is listed as
/// "tangent", from no developer macOS knows.
const OF_THE_APP: &str = concat!(
    "    <key>AssociatedBundleIdentifiers</key>\n",
    "    <string>com.ethanblackburn.tangent.sensor</string>"
);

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
    if let Some(custom) = std::env::var_os("TANGENT_SENSOR_APP")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        let bin = custom.join("Contents/MacOS/tangent-sensor");
        if bin.is_file() {
            return Some(bin);
        }
    }
    let installed = tangent_shared::sensor::installed_binary();
    if installed.is_file() {
        return Some(installed);
    }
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

    // 1. Ensure `/Applications/Tangent.app` + root LaunchDaemon are installed and running
    //    first, so Keychain items are written under `/Applications/Tangent.app`'s own signature.
    let uid = current_uid()?;
    let app_replaced = ensure_sensor_daemon(uid).await?;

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

    // 2. Install & bootstrap the unprivileged user LaunchAgents (watcher + menu bar).
    let agents_dir = launch_agents_dir()?;
    fs::create_dir_all(&agents_dir)
        .with_context(|| format!("creating {}", agents_dir.display()))?;

    // The path tangent was run by, not what it links to: Homebrew's
    // /opt/homebrew/bin/tangent is a link into a directory named for the
    // version, which the next upgrade removes.
    let tangent_bin = std::env::current_exe().context("finding current tangent executable")?;
    let tangent_bin = std::path::absolute(&tangent_bin).unwrap_or(tangent_bin);

    let watch_plist_path = agents_dir.join(format!("{WATCH_LABEL}.plist"));
    let watch_xml = watch_agent_plist(&tangent_bin, &dir, provider, named.as_ref(), provider.is_some());
    let app_plist_path = agents_dir.join(format!("{APP_LABEL}.plist"));
    let app_xml = app_agent_plist(&tangent_shared::sensor::installed_binary(), &dir, &tangent_bin);

    let gui_domain = format!("gui/{uid}");
    stop_agent(&gui_domain, WATCH_LABEL)?;
    // What the last watch left is not this one's: without this, the wait
    // below reads yesterday's error as today's.
    let _ = fs::remove_file(dir.join(status::FILE));
    fs::write(&watch_plist_path, watch_xml)
        .with_context(|| format!("writing {}", watch_plist_path.display()))?;
    start_agent(&gui_domain, WATCH_LABEL, &watch_plist_path)?;

    if headless {
        // No menu bar now, and none at the next login: its job is stopped
        // and its plist goes. The app stays where it is, for the watch's
        // notifications and its keys.
        stop_agent(&gui_domain, APP_LABEL)?;
        match fs::remove_file(&app_plist_path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", app_plist_path.display()))
            }
            _ => {}
        }
    } else {
        start_menu_bar(&gui_domain, &app_plist_path, &app_xml, app_replaced)?;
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

    println!("Tangent is watching this Mac in the background.");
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

/// `tangent down [--all]`: stops the background Mac watcher (zero sudo; sensor
/// daemon automatically drops to 0% CPU). Keeps the menu bar running showing
/// "Paused" unless `--all` is passed.
pub async fn down(all: bool) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("`tangent down` manages the macOS background watcher, and this machine is not a Mac");
    }
    let uid = current_uid()?;
    let gui_domain = format!("gui/{uid}");
    let _ = bootout(&gui_domain, WATCH_LABEL);
    if all {
        let _ = bootout(&gui_domain, APP_LABEL);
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

    let uid = current_uid()?;
    let gui_domain = format!("gui/{uid}");
    let agents_dir = launch_agents_dir()?;

    for label in [WATCH_LABEL, APP_LABEL] {
        let _ = bootout(&gui_domain, label);
        let plist = agents_dir.join(format!("{label}.plist"));
        let _ = fs::remove_file(&plist);
    }

    // Remove API keys from the macOS Login Keychain before removing Tangent.app.
    keychain_clear_all();

    let needs_root = Path::new(DAEMON_PLIST).exists()
        || tangent_shared::sensor::installed_app().exists()
        || Path::new(tangent_shared::sensor::DAEMON_APP_DIR).exists()
        || Path::new(tangent_shared::sensor::DAEMON_DIR).exists();

    if needs_root {
        println!("Removing root sensor daemon and /Applications/Tangent.app (requires sudo)...");
        let script = format!(
            "launchctl bootout system/{SENSOR_LABEL} 2>/dev/null || true; \
             rm -f '{DAEMON_PLIST}' '{DAEMON_LOG}'; \
             rm -rf '{}' '{}' '{}'",
            tangent_shared::sensor::DAEMON_DIR,
            tangent_shared::sensor::DAEMON_APP_DIR,
            tangent_shared::sensor::installed_app().display()
        );
        let status = Command::new("sudo")
            .args(["-p", "tangent uninstall password: ", "--", "/bin/sh", "-c", &script])
            .status()
            .context("running sudo for uninstall")?;
        if !status.success() {
            bail!("sudo uninstall failed ({status})");
        }
    }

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

    println!("Tangent background service and menu bar removed.");
    Ok(())
}

// MARK: root LaunchDaemon installation

/// Whether the app at `installed` is the one at `source`: the same sensor
/// and the same Info.plist, which has its version.
fn same_app(source: &Path, installed: &Path) -> bool {
    ["Contents/MacOS/tangent-sensor", "Contents/Info.plist"]
        .iter()
        .all(|file| match (fs::read(source.join(file)), fs::read(installed.join(file))) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        })
}

/// Installs or updates both copies of `Tangent.app` and the root LaunchDaemon
/// unless they are this tangent's sensor already, with the daemon listening.
/// Needs zero `sudo` when already up to date. Whether the app was installed
/// or replaced, which what runs from it has to be started again for.
/// Starts the menu bar from `plist`, whose text is `xml`, unless it runs
/// as that already; whether it was running.
///
/// The menu bar's Resume runs `tangent up`, as the menu bar's child:
/// stopping the menu bar would end the command before it was started
/// again. One that is up and was started as it would be now is left
/// running. One running from an app that has just been replaced is the
/// old app still, whatever its plist says, and is started again from the
/// new.
fn start_menu_bar(gui_domain: &str, plist: &Path, xml: &str, app_replaced: bool) -> Result<bool> {
    let current = !app_replaced
        && is_agent_loaded(APP_LABEL)
        && fs::read_to_string(plist).is_ok_and(|now| now == xml);
    if !current {
        stop_agent(gui_domain, APP_LABEL)?;
        fs::write(plist, xml).with_context(|| format!("writing {}", plist.display()))?;
        start_agent(gui_domain, APP_LABEL, plist)?;
    }
    Ok(current)
}

/// `tangent up` for whoever has named nobody to judge, on a Mac where
/// Inkling is not started unasked: the sensor and the app are installed,
/// the menu bar is started, and the app's window opens on its models,
/// where a provider's key is set and a pair is picked. Nothing is judged
/// until one is, and nothing is remembered, so the next `tangent up` is
/// this one again. `ways` is each way to say it in a terminal instead.
async fn choose_in_the_app(dir: &Path, ways: &str) -> Result<()> {
    let uid = current_uid()?;
    let app_replaced = ensure_sensor_daemon(uid).await?;

    let agents_dir = launch_agents_dir()?;
    fs::create_dir_all(&agents_dir)
        .with_context(|| format!("creating {}", agents_dir.display()))?;
    let tangent_bin = std::env::current_exe().context("finding current tangent executable")?;
    let tangent_bin = std::path::absolute(&tangent_bin).unwrap_or(tangent_bin);
    let app_plist_path = agents_dir.join(format!("{APP_LABEL}.plist"));
    let app_xml = app_agent_plist(&tangent_shared::sensor::installed_binary(), dir, &tangent_bin);
    let was_running = start_menu_bar(&format!("gui/{uid}"), &app_plist_path, &app_xml, app_replaced)?;
    // One that starts now opens its window itself, having found nobody
    // chosen; one that was up is asked to, as opening the app again does.
    if was_running {
        let _ = Command::new("/usr/bin/open")
            .arg(tangent_shared::sensor::installed_app())
            .status();
    }

    println!("Tangent is installed and needs configuration.");
    println!("  Choose a model in the window that opened, under Models & Keys. Watching starts once you do.");
    println!("  Or choose one here:\n");
    // the reason first, then the commands
    for line in ways.lines() {
        println!("  {line}");
    }
    Ok(())
}

/// Whether a daemon answers on the socket. The file alone does not say: a
/// daemon that was unloaded, or killed, leaves it behind, and the watcher that
/// then finds nobody there falls back to a sudo it cannot have.
fn listening(sock: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(sock).is_ok()
}

async fn ensure_sensor_daemon(uid: u32) -> Result<bool> {
    let installed_app = tangent_shared::sensor::installed_app();
    let daemon_app = tangent_shared::sensor::daemon_app();
    let sock_dir = tangent_shared::sensor::daemon_dir();
    let es_sock = tangent_shared::sensor::es_socket(&sock_dir);

    // The daemon's sockets are one user's. Another's `tangent up` would find
    // them listening and never be let in.
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(&es_sock) {
        use std::os::unix::fs::MetadataExt as _;
        if meta.uid() != uid {
            bail!(
                "the sensor daemon on this Mac is installed for user {}, and serves one user: \
                 `tangent uninstall` as them, then `tangent up` here",
                meta.uid()
            );
        }
    }

    // The app to install: this version's, from the cache, or the one named.
    // One that is named and is not there is said, not passed over for the
    // release's: that sensor may be older than this tangent, and is then
    // installed in place of the one meant.
    let custom_app = std::env::var_os("TANGENT_SENSOR_APP")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    if let Some(custom) = &custom_app {
        if !tangent_shared::sensor::binary(custom.parent().unwrap_or(Path::new("/")))
            .is_file()
            || custom.file_name() != Some(std::ffi::OsStr::new(tangent_shared::sensor::APP))
        {
            bail!(
                "TANGENT_SENSOR_APP names {}, and there is no {} with a sensor in it there",
                custom.display(),
                tangent_shared::sensor::APP
            );
        }
    }
    let verified = custom_app.is_none();
    let source_app = if let Some(custom) = custom_app {
        custom
    } else {
        let cache_dir = tangent_shared::sensor::dir()?;
        if !tangent_shared::sensor::binary(&cache_dir).is_file() {
            fetch::sensor(&cache_dir).await?;
        }
        tangent_shared::sensor::check(&cache_dir)?;
        cache_dir.join(tangent_shared::sensor::APP)
    };

    // Fast path: both copies are this sensor, the plist is there, and the
    // daemon answers on its socket. An upgrade of tangent brings a new sensor, and is
    // not this.
    if same_app(&source_app, &installed_app)
        && same_app(&source_app, &daemon_app)
        && Path::new(DAEMON_PLIST).is_file()
        && listening(&es_sock)
    {
        return Ok(false);
    }

    if !std::io::stdin().is_terminal() {
        bail!(
            "the sensor daemon is to be installed or updated, which asks for your password: \
             run `tangent up` in a terminal"
        );
    }

    let plist_xml = sensor_daemon_plist(&tangent_shared::sensor::daemon_binary(), &sock_dir, uid);
    let tmp_plist = tempfile::NamedTempFile::new().context("creating temporary daemon plist")?;
    fs::write(tmp_plist.path(), plist_xml)?;

    // Root's copy is made first, in a directory only root writes to, and it
    // is that copy that is checked, as root, after it is made: what was
    // checked above sits in your cache, where anything running as you could
    // change it while the password is typed. The copy in /Applications is
    // made from root's.
    let verify = if verified {
        format!(
            "{} --verify --strict --deep '-R={}' '{}'; ",
            tangent_shared::sensor::CODESIGN,
            shell_escape_str(&tangent_shared::sensor::requirement()),
            shell_escape(&daemon_app),
        )
    } else {
        println!(
            "TANGENT_SENSOR_APP is set: {} is installed to run as root without its signature being checked.",
            source_app.display()
        );
        String::new()
    };
    println!("Installing Tangent.app and root sensor daemon (asks for your password once)...");
    // `bootout` returns before launchd has let go of the daemon, and a
    // `bootstrap` in the meantime is refused ("Bootstrap failed: 5"): the
    // old one is waited for, up to half a minute, and the new one is tried
    // once more if it is refused all the same.
    let install_script = format!(
        "set -eu; \
         launchctl bootout system/{SENSOR_LABEL} 2>/dev/null || true; \
         n=0; while launchctl print system/{SENSOR_LABEL} >/dev/null 2>&1 && [ $n -lt 150 ]; do sleep 0.2; n=$((n+1)); done; \
         rm -rf '{daemon_dir}'; \
         mkdir -p '{daemon_dir}'; \
         chown root:wheel '{daemon_dir}'; \
         chmod 755 '{daemon_dir}'; \
         /usr/bin/ditto '{src_app}' '{daemon_app}'; \
         chown -R root:wheel '{daemon_app}'; \
         chmod -R go-w '{daemon_app}'; \
         {verify}\
         rm -rf '{dest_app}'; \
         /usr/bin/ditto '{daemon_app}' '{dest_app}'; \
         cp '{tmp_plist}' '{DAEMON_PLIST}'; \
         chown root:wheel '{DAEMON_PLIST}'; \
         chmod 644 '{DAEMON_PLIST}'; \
         launchctl bootstrap system '{DAEMON_PLIST}' || {{ sleep 3; launchctl bootstrap system '{DAEMON_PLIST}'; }}",
        daemon_dir = shell_escape(Path::new(tangent_shared::sensor::DAEMON_APP_DIR)),
        daemon_app = shell_escape(&daemon_app),
        src_app = shell_escape(&source_app),
        dest_app = shell_escape(&installed_app),
        tmp_plist = shell_escape(tmp_plist.path()),
    );

    let status = Command::new("sudo")
        .args([
            "-p",
            "tangent installs the Mac sensor daemon once. Password: ",
            "--",
            "/bin/sh",
            "-c",
            &install_script,
        ])
        .status()
        .context("running sudo to install sensor daemon")?;
    if !status.success() {
        bail!("installing the sensor daemon failed ({status})");
    }

    // Wait briefly for the LaunchDaemon to bind `/var/run/tangent/es.sock`.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if listening(&es_sock) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // It is not left starting over as root every few seconds. sudo has just
    // been given the password, and is not asked to ask again.
    let _ = Command::new("sudo")
        .args(["-n", "--", LAUNCHCTL, "bootout", &format!("system/{SENSOR_LABEL}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let said = fs::read_to_string(DAEMON_LOG).unwrap_or_default();
    let last = said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("nothing");
    // A sensor from before the daemon takes `daemon` for no argument and
    // starts as the sensor a terminal runs, which says this.
    let old = if last.contains("give the terminal") {
        format!(
            "\nThe sensor installed, from {}, is one from before the daemon. A build of this tangent's own is named with TANGENT_SENSOR_APP=/path/to/Tangent.app.",
            source_app.display()
        )
    } else {
        String::new()
    };
    bail!(
        "the sensor daemon was installed and is not listening on {}, and has been stopped. It said: {last}{old}",
        es_sock.display()
    )
}

// MARK: launchd helpers & plist generators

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

fn bootout(domain: &str, label: &str) -> Result<()> {
    let _ = Command::new(LAUNCHCTL)
        .args(["bootout", &format!("{domain}/{label}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Ok(())
}

/// Stops a LaunchAgent and waits until launchd has let go of it. `bootout`
/// returns before that, and a `bootstrap` in the meantime is refused, or is
/// taken for done when it is the old one still ending.
fn stop_agent(domain: &str, label: &str) -> Result<()> {
    if !is_agent_loaded(label) {
        return Ok(());
    }
    let _ = bootout(domain, label);
    let deadline = Instant::now() + STOPS_WITHIN;
    while is_agent_loaded(label) {
        if Instant::now() >= deadline {
            bail!("{label} was told to stop and has not: `launchctl print {domain}/{label}` says what it is doing");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Starts a LaunchAgent that is not loaded, from its plist.
fn start_agent(domain: &str, label: &str, plist: &Path) -> Result<()> {
    let out = Command::new(LAUNCHCTL)
        .args(["bootstrap", domain])
        .arg(plist)
        .output()
        .with_context(|| format!("running launchctl bootstrap for {label}"))?;
    if !out.status.success() {
        bail!(
            "launchctl bootstrap {label} failed: {}",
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

fn shell_escape(path: &Path) -> String {
    shell_escape_str(&path.display().to_string())
}

/// `text` as it is written between single quotes in a shell.
fn shell_escape_str(text: &str) -> String {
    text.replace('\'', "'\\''")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn plist_string_array(items: &[String]) -> String {
    items
        .iter()
        .map(|item| format!("        <string>{}</string>", xml_escape(item)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Root LaunchDaemon plist for `tangent-sensor daemon`.
pub fn sensor_daemon_plist(sensor_bin: &Path, socket_dir: &Path, uid: u32) -> String {
    let args = vec![
        sensor_bin.display().to_string(),
        "daemon".to_string(),
        "--socket-dir".to_string(),
        socket_dir.display().to_string(),
        "--uid".to_string(),
        uid.to_string(),
    ];
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{SENSOR_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardErrorPath</key>
    <string>/var/log/tangent-sensor.log</string>
{OF_THE_APP}
</dict>
</plist>
"#,
        args = plist_string_array(&args),
    )
}

/// User LaunchAgent plist for `tangent watch mac`.
///
/// It names no `ProcessType`: as `Background`, macOS throttles the watcher's
/// disk reads, and a reviewer's query of the lake that takes half a second
/// takes most of a minute. And it may hold more files open than launchd's
/// 256, which a query over a lake of some days needs.
pub fn watch_agent_plist(
    tangent_bin: &Path,
    data_dir: &Path,
    provider: Option<Provider>,
    named: Option<&(String, String)>,
    use_keychain: bool,
) -> String {
    let mut args = vec![
        tangent_bin.display().to_string(),
        "watch".to_string(),
        "mac".to_string(),
    ];
    if let Some(provider) = provider {
        args.push("--provider".to_string());
        args.push(provider_name(provider));
        if let Some((judge, reviewer)) = named {
            args.push("--model".to_string());
            args.push(format!("{judge},{reviewer}"));
        }
    }
    if use_keychain {
        args.push("--keychain".to_string());
    }
    let daemon_log = xml_escape(&data_dir.join("daemon.log").display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{WATCH_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>4096</integer>
    </dict>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>{daemon_log}</string>
    <key>StandardErrorPath</key>
    <string>{daemon_log}</string>
</dict>
</plist>
"#,
        args = plist_string_array(&args),
    )
}

/// User Aqua LaunchAgent plist for the native menu bar (`tangent-sensor menubar`).
pub fn app_agent_plist(sensor_bin: &Path, data_dir: &Path, tangent_bin: &Path) -> String {
    let args = vec![
        sensor_bin.display().to_string(),
        "menubar".to_string(),
        "--dir".to_string(),
        data_dir.display().to_string(),
        "--tangent".to_string(),
        tangent_bin.display().to_string(),
    ];
    let log = xml_escape(&data_dir.join("menubar.log").display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{APP_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardErrorPath</key>
    <string>{log}</string>
{OF_THE_APP}
</dict>
</plist>
"#,
        args = plist_string_array(&args),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn plists_escape_xml_and_include_expected_arguments() {
        let daemon = sensor_daemon_plist(
            &tangent_shared::sensor::daemon_binary(),
            Path::new("/var/run/tangent"),
            501,
        );
        // root runs its own copy, never the one in /Applications
        assert!(daemon.contains(
            "<string>/Library/Application Support/Tangent/Tangent.app/Contents/MacOS/tangent-sensor</string>"
        ));
        assert!(!daemon.contains("/Applications/"));
        assert!(daemon.contains("<string>com.ethanblackburn.tangent.sensor</string>"));
        assert!(daemon.contains("<string>daemon</string>"));
        assert!(daemon.contains("<string>501</string>"));
        // named by the app in Login Items, not by who signed it
        let of_the_app = format!(
            "<key>AssociatedBundleIdentifiers</key>\n    <string>{}</string>",
            tangent_shared::sensor::IDENTIFIER
        );
        assert!(daemon.contains(&of_the_app));

        let watch = watch_agent_plist(
            Path::new("/opt/homebrew/bin/tangent"),
            Path::new("/Users/a&b/.local/share/tangent/mac"),
            Some(Provider::Bedrock),
            None,
            true,
        );
        assert!(!watch.contains("--model"), "a pair names no model");
        let named = ("us.anthropic.claude-haiku-5-5".to_string(), "us.anthropic.claude-sonnet-5".to_string());
        let other = watch_agent_plist(
            Path::new("/opt/homebrew/bin/tangent"),
            Path::new("/tmp/mac"),
            Some(Provider::Bedrock),
            Some(&named),
            true,
        );
        assert!(other.contains(
            "<string>--model</string>\n        <string>us.anthropic.claude-haiku-5-5,us.anthropic.claude-sonnet-5</string>"
        ));
        assert!(watch.contains("<string>--provider</string>\n        <string>bedrock</string>"));
        assert!(watch.contains("<string>--keychain</string>"));
        // throttled, a query of the lake outlasts its time
        assert!(!watch.contains("ProcessType"));
        assert!(watch.contains("<key>NumberOfFiles</key>\n        <integer>4096</integer>"));
        assert!(watch.contains("/Users/a&amp;b/.local/share/tangent/mac/daemon.log"));

        let app = app_agent_plist(
            Path::new("/Applications/Tangent.app/Contents/MacOS/tangent-sensor"),
            Path::new("/Users/dev/.local/share/tangent/mac"),
            Path::new("/opt/homebrew/bin/tangent"),
        );
        assert!(app.contains("<string>menubar</string>"));
        assert!(app.contains("<string>Aqua</string>"));
        assert!(app.contains(&of_the_app));
        assert!(!watch.contains("AssociatedBundleIdentifiers"));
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

    #[test]
    fn an_app_is_the_same_when_its_sensor_and_its_version_are() {
        let dir = tempfile::tempdir().unwrap();
        let app = |name: &str, sensor: &str, plist: &str| {
            let app = dir.path().join(name);
            fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
            fs::write(app.join("Contents/MacOS/tangent-sensor"), sensor).unwrap();
            fs::write(app.join("Contents/Info.plist"), plist).unwrap();
            app
        };
        let this = app("this", "sensor", "0.3.3");
        assert!(same_app(&this, &app("same", "sensor", "0.3.3")));
        assert!(!same_app(&this, &app("older", "sensor", "0.3.2")));
        assert!(!same_app(&this, &app("other", "another", "0.3.3")));
        assert!(!same_app(&this, &dir.path().join("absent")));
    }

    #[test]
    fn a_requirement_is_quoted_whole_for_the_shell() {
        assert_eq!(shell_escape_str("it's \"x\""), "it'\\''s \"x\"");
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
