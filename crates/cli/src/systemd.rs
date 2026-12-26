//! Background service management on Linux: `tangent up`, `tangent down` and
//! `tangent uninstall`, as [`crate::service`] is for a Mac. Two units, each
//! systemd's to start:
//!
//! - the sensor (root): `tangent-sensor daemon`, behind a socket systemd
//!   holds for one user (`tangent-sensor@<uid>.socket`,
//!   `/run/tangent/<uid>/es.sock`). The sensor is started when that user's
//!   tangent connects and ends when it goes, so nothing of it runs while
//!   nothing watches. Enabling the socket is root's doing, once: it lets
//!   that user read what every program on the machine does. `tangent up`
//!   asks for it through `sudo`, and says first what it will run.
//! - the watch (you): `tangent watch linux`, a unit of your own systemd
//!   (`tangent.service`), unprivileged, which reads the socket.
//!
//! tangent's package installs the sensor and the units. Without it, `tangent
//! up` installs a `tangent-sensor` that sits beside this `tangent`, and the
//! units from its own copy of them, in the same `sudo`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use sha2::{Digest as _, Sha256};

use crate::linux::{self, Linux};
use crate::{fetch, init, local, status, watch};

/// The watch's unit, in your own systemd.
pub const WATCH_UNIT: &str = "tangent.service";

/// The units, as packs/linux/sensor/systemd has them.
const SOCKET_UNIT: (&str, &str) = (
    "tangent-sensor@.socket",
    include_str!("../../../packs/linux/sensor/systemd/tangent-sensor@.socket"),
);
const SENSOR_UNIT: (&str, &str) = (
    "tangent-sensor@.service",
    include_str!("../../../packs/linux/sensor/systemd/tangent-sensor@.service"),
);
const WATCH_UNIT_TEXT: &str = include_str!("../../../packs/linux/sensor/systemd/tangent.service");

/// Where a package puts units, and where an administrator does: `tangent
/// up` writes the second, and only when the first has none.
const PACKAGED_UNITS: &str = "/usr/lib/systemd/system";
const LOCAL_UNITS: &str = "/etc/systemd/system";
/// Where a package puts a unit for every user's own systemd.
const PACKAGED_USER_UNITS: &str = "/usr/lib/systemd/user";

/// What the package's unit starts, which a unit `tangent up` writes names
/// by where this tangent is instead.
const PACKAGED_TANGENT: &str = "/usr/bin/tangent";

/// How long the watch is waited for to say it is watching.
const STARTED_WITHIN: Duration = Duration::from_secs(8);

fn uid() -> u32 {
    // SAFETY: geteuid reads this process's id.
    unsafe { libc::geteuid() }
}

/// The sensor's socket unit for this user.
fn socket_unit() -> String {
    format!("tangent-sensor@{}.socket", uid())
}

/// Where your own systemd reads units you wrote.
fn user_units() -> Result<PathBuf> {
    let var = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let config = var("XDG_CONFIG_HOME")
        .or_else(|| Some(var("HOME")?.join(".config")))
        .context("neither $XDG_CONFIG_HOME nor $HOME says where your systemd units are kept")?;
    Ok(config.join("systemd/user"))
}

/// `systemctl --user`, with what it printed when it failed.
fn user_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("running systemctl --user: this needs systemd, with a manager of your own")?;
    if !out.status.success() {
        bail!(
            "systemctl --user {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Whether your systemd has the watch's unit running.
pub fn watching() -> bool {
    Command::new("systemctl")
        .args(["--user", "--quiet", "is-active", WATCH_UNIT])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The `tangent-sensor` that came with this tangent, beside it: what a
/// release's archive unpacks, and what a build leaves.
fn sensor_beside() -> Option<PathBuf> {
    let beside = std::env::current_exe()
        .ok()?
        .parent()?
        .join("tangent-sensor");
    beside.is_file().then_some(beside)
}

/// One thing root is asked to do: a command, and what is written to it.
///
/// What root installs is given to it by this process, as bytes on the
/// command's input, and never as the name of a file for root to read: a
/// file in a directory anyone can write may be another's by the time root
/// opens it, and the password prompt gives it minutes.
struct Step {
    command: Vec<String>,
    /// What the command reads, when it installs something.
    input: Option<Vec<u8>>,
    /// The step as it is said before it is run.
    said: String,
}

impl Step {
    fn run(words: &[&str]) -> Self {
        Step {
            command: words.iter().map(|w| w.to_string()).collect(),
            input: None,
            said: format!("sudo {}", words.join(" ")),
        }
    }

    /// `bytes`, written by root to a new file at `to` with `mode`, and
    /// given its name only once it is whole.
    fn install(bytes: Vec<u8>, to: &Path, mode: &str, what: &str) -> Self {
        let script = "set -e; umask 022; mkdir -p \"$(dirname \"$0\")\"; cat > \"$0.new\"; chmod \"$1\" \"$0.new\"; mv -f \"$0.new\" \"$0\"";
        Step {
            command: ["sh", "-c", script, &to.to_string_lossy(), mode].map(str::to_string).to_vec(),
            input: Some(bytes),
            said: format!("sudo install {what} -> {} (mode {mode}, root's)", to.display()),
        }
    }
}

/// What root has to do before this user can read the sensor, in order;
/// nothing when it is done.
fn root_steps() -> Result<Vec<Step>> {
    let socket = tangent_shared::sensor::linux_socket(uid());
    if socket.exists() {
        return Ok(Vec::new());
    }
    let mut steps = Vec::new();
    let installed = Path::new(tangent_shared::sensor::LINUX_INSTALLED);
    if !installed.is_file() {
        let Some(beside) = sensor_beside() else {
            bail!(
                "the sensor is not installed ({} is missing), and no tangent-sensor is beside this tangent to install: \
                 tangent's package (.deb, .rpm) has both",
                installed.display()
            );
        };
        // Read once, here: what is said of it below is of these bytes, and
        // these are what root writes. It is whatever came with this
        // tangent: nothing vouches for it but where it was found, so its
        // hash is said, to be checked against the release's.
        let bytes = fs::read(&beside).with_context(|| format!("reading {}", beside.display()))?;
        let hash = hex::encode(Sha256::digest(&bytes));
        steps.push(Step::install(
            bytes,
            installed,
            "0755",
            &format!("{} (sha256 {hash})", beside.display()),
        ));
    }
    let mut wrote = false;
    for (name, text) in [SOCKET_UNIT, SENSOR_UNIT] {
        let unit = |dir: &str| Path::new(dir).join(name);
        if unit(PACKAGED_UNITS).is_file() || unit(LOCAL_UNITS).is_file() {
            continue;
        }
        steps.push(Step::install(
            text.as_bytes().to_vec(),
            &unit(LOCAL_UNITS),
            "0644",
            &format!("tangent's {name}"),
        ));
        wrote = true;
    }
    if wrote {
        steps.push(Step::run(&["systemctl", "daemon-reload"]));
    }
    steps.push(Step::run(&["systemctl", "enable", "--now", &socket_unit()]));
    Ok(steps)
}

/// Root's leave, asked for on the terminal before a step is run: a step
/// that installs something has its input taken, so sudo could not ask
/// then. Where sudo asks nothing there is nothing to ask for, which not
/// every sudo's `-v` knows (sudo-rs asks for a password its rule waives).
fn allow_root() -> Result<()> {
    let quiet = |args: &[&str]| {
        Command::new("sudo")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    if quiet(&["-n", "true"]) {
        return Ok(());
    }
    let status = Command::new("sudo").arg("-v").status().context("running sudo")?;
    if !status.success() {
        bail!("sudo did not give root's leave ({status})");
    }
    Ok(())
}

/// Has root do `steps`, through sudo, having said what they are.
fn run_as_root(steps: &[Step]) -> Result<()> {
    use std::io::Write as _;
    for step in steps {
        println!("  {}", step.said);
    }
    println!();
    allow_root()?;
    for step in steps {
        let mut sudo = Command::new("sudo")
            .arg("--")
            .args(&step.command)
            .stdin(if step.input.is_some() { Stdio::piped() } else { Stdio::null() })
            .spawn()
            .context("running sudo")?;
        if let (Some(bytes), Some(mut to)) = (&step.input, sudo.stdin.take()) {
            to.write_all(bytes).with_context(|| format!("writing to `{}`", step.said))?;
        }
        let status = sudo.wait().context("running sudo")?;
        if !status.success() {
            bail!("`{}` failed ({status})", step.said);
        }
    }
    Ok(())
}

/// Has root do what lets this user read the sensor.
fn as_root(steps: &[Step]) -> Result<()> {
    println!(
        "The sensor reads the kernel as root, and root says who may read the sensor. This needs your\n\
         password once, for:\n"
    );
    run_as_root(steps)?;
    println!(
        "User {} may now read what every program on this machine runs, opens and connects to.\n",
        uid()
    );
    Ok(())
}

/// The watch's unit where your systemd finds it: the package's, or one
/// written here that starts this tangent.
fn watch_unit() -> Result<()> {
    if Path::new(PACKAGED_USER_UNITS).join(WATCH_UNIT).is_file() {
        return Ok(());
    }
    let me = std::env::current_exe().context("finding this tangent")?;
    let text = WATCH_UNIT_TEXT.replace(PACKAGED_TANGENT, &me.to_string_lossy());
    let dir = user_units()?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let unit = dir.join(WATCH_UNIT);
    if fs::read_to_string(&unit).is_ok_and(|was| was == text) {
        return Ok(());
    }
    fs::write(&unit, text).with_context(|| format!("writing {}", unit.display()))?;
    user_systemctl(&["daemon-reload"])
}

/// Has your systemd go on running when you are not logged in, so a machine
/// reached over SSH is watched between logins and after a restart. Asked of
/// systemd as you, which a desktop allows and a server may not.
fn linger() -> bool {
    Command::new("loginctl")
        .arg("enable-linger")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `tangent up`: has root let this user read the sensor, and has your
/// systemd start the watch, now and at every boot.
pub async fn up() -> Result<()> {
    // The model runs on this machine, or nothing judges it.
    linux::runs_here()?;

    let dir = watch::data_dir("linux")?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let linux = Linux::new().watched();

    // The pipeline, its plugins and the model, before anything is asked of
    // root: what fails here has changed nothing.
    init::place(&dir, &linux.files())?;
    let config = dir.join("tangent.yaml");
    fetch::missing(&config).await?;
    let root = local::root()?;
    let missing = local::missing(&root);
    if !missing.nothing() {
        if !init::ask_to_fetch(&missing, &root) {
            bail!(
                "the model is not on this machine, so there is nothing to judge with: `tangent model fetch` downloads it"
            );
        }
        local::fetch(&root).await?;
    }

    let steps = root_steps()?;
    if !steps.is_empty() {
        as_root(&steps)?;
    }

    // The watch. One that is up already is started again, to run the files
    // just written; what the last left is not this one's.
    watch_unit()?;
    let _ = fs::remove_file(dir.join(status::FILE));
    user_systemctl(&["enable", WATCH_UNIT])?;
    user_systemctl(&["restart", WATCH_UNIT])?;
    let lingers = linger();

    let deadline = Instant::now() + STARTED_WITHIN;
    let mut said = None;
    while Instant::now() < deadline {
        if let Some(snap) = status::read(&dir) {
            if snap.state == "watching" || snap.state == "error" {
                said = Some(snap);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Some(snap) = said.as_ref().filter(|s| s.state == "error") {
        println!(
            "Tangent's watch started with an error:\n  {}",
            snap.error.as_deref().unwrap_or("unknown error")
        );
        println!("  Logs: {}", dir.join("watch.log").display());
        return Ok(());
    }
    match said {
        Some(_) => println!("Tangent is watching this machine in the background."),
        None => println!(
            "Tangent is starting in the background: `tangent status` says when it is watching."
        ),
    }
    let (who, model) = linux::BRIEF;
    println!("  Models     {model} · {who}");
    println!("  Logs       {}", dir.join("watch.log").display());
    if !lingers {
        println!(
            "  At boot    it starts when you log in. `sudo loginctl enable-linger {}` has it start with the machine.",
            whoami()
        );
    }
    println!("\n`tangent status --follow` says what it finds as it finds it.");
    Ok(())
}

/// Who runs this, by name, for a command to print.
fn whoami() -> String {
    std::env::var("USER").unwrap_or_else(|_| uid().to_string())
}

/// `tangent down`: stops the watch until `tangent up`, across a restart
/// too. The sensor ends when its reader does, and its socket stays.
pub async fn down() -> Result<()> {
    user_systemctl(&["disable", "--now", WATCH_UNIT])?;
    if let Ok(dir) = watch::data_dir("linux") {
        if let Some(mut snap) = status::read(&dir) {
            if snap.state != "stopped" {
                snap.state = "stopped".to_string();
                snap.pid = None;
                snap.pending = 0;
                snap.error = None;
                snap.updated_at = status::now_rfc3339();
                if let Ok(bytes) = serde_json::to_vec_pretty(&snap.to_json()) {
                    let _ = fs::write(dir.join(status::FILE), bytes);
                }
            }
        }
    }
    println!("Tangent watching stopped (the sensor is idle). Run `tangent up` to resume.");
    Ok(())
}

/// Whether root has the sensor's socket open for a user other than this
/// one: the units and the sensor are then theirs too.
fn others_sockets() -> bool {
    let mine = socket_unit();
    fs::read_dir(Path::new(LOCAL_UNITS).join("sockets.target.wants")).is_ok_and(|wanted| {
        wanted.flatten().any(|unit| {
            let name = unit.file_name();
            let name = name.to_string_lossy();
            name.starts_with("tangent-sensor@") && name.ends_with(".socket") && *name != mine
        })
    })
}

/// `tangent uninstall [--purge]`: stops the watch, takes its unit out of
/// your systemd, and has root close the sensor's socket for you. What a
/// package installed is the package manager's to remove.
pub async fn uninstall(purge: bool) -> Result<()> {
    let _ = user_systemctl(&["disable", "--now", WATCH_UNIT]);
    if let Ok(unit) = user_units().map(|dir| dir.join(WATCH_UNIT)) {
        if unit.is_file() {
            fs::remove_file(&unit).with_context(|| format!("removing {}", unit.display()))?;
            let _ = user_systemctl(&["daemon-reload"]);
        }
    }

    let mut steps = Vec::new();
    if tangent_shared::sensor::linux_socket(uid()).exists() {
        steps.push(Step::run(&["systemctl", "disable", "--now", &socket_unit()]));
    }
    // The units and the sensor `tangent up` put there itself: gone with the
    // last user of them, and left while another user's socket is open.
    let others = others_sockets();
    let mut ours = false;
    for (name, _) in [SOCKET_UNIT, SENSOR_UNIT] {
        let unit = Path::new(LOCAL_UNITS).join(name);
        if unit.is_file() && !others {
            steps.push(Step::run(&["rm", "-f", &unit.to_string_lossy()]));
            ours = true;
        }
    }
    if ours {
        steps.push(Step::run(&["rm", "-f", tangent_shared::sensor::LINUX_INSTALLED]));
        steps.push(Step::run(&["systemctl", "daemon-reload"]));
    }
    if !steps.is_empty() {
        println!("Root closes the sensor's socket. This needs your password, for:\n");
        run_as_root(&steps)?;
    }

    let dir = watch::data_dir("linux")?;
    if purge && dir.exists() {
        fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
        println!("Tangent's watch is stopped and no longer starts, and its records are removed.");
    } else {
        println!(
            "Tangent's watch is stopped and no longer starts. Your records are kept, in {}.",
            dir.display()
        );
    }
    if !ours && Path::new(tangent_shared::sensor::LINUX_INSTALLED).is_file() {
        println!(
            "The sensor itself is your package manager's: remove tangent's package to remove it."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The units a release ships name where its package puts things, and
    /// the socket is one user's.
    #[test]
    fn the_units_are_what_the_sensor_and_the_watch_need() {
        assert!(SOCKET_UNIT
            .1
            .contains("ListenStream=/run/tangent/%i/es.sock"));
        assert!(SOCKET_UNIT.1.contains("SocketUser=%i"));
        assert!(SOCKET_UNIT.1.contains("SocketMode=0600"));
        assert!(SENSOR_UNIT.1.contains(&format!(
            "ExecStart={} daemon",
            tangent_shared::sensor::LINUX_INSTALLED
        )));
        assert!(WATCH_UNIT_TEXT.contains(&format!("ExecStart={PACKAGED_TANGENT} watch linux")));
        // the socket the source reads is the one the unit makes
        std::env::remove_var(tangent_shared::sensor::SOCKET_DIR_ENV);
        assert_eq!(
            tangent_shared::sensor::linux_socket(1000),
            Path::new("/run/tangent/1000/es.sock")
        );
        assert_eq!(socket_unit(), format!("tangent-sensor@{}.socket", uid()));
    }
}
