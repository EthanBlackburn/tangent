//! A model on this machine, installed: Magnitude, and Tangent Qwen3.6 REAP
//! pulled by it, so that `tangent watch` can start the model with nothing
//! else installed.
//!
//! Installing them is one thing, done in one place: [`ensure`]. Whoever
//! needs the model calls it (`tangent model fetch`, `tangent init`, the watch
//! of a Mac that launchd runs), and none of them downloads anything itself.
//! One install runs on a machine at a time, under a lock in the cache: a
//! second caller waits for the first and takes it up if it ends unfinished.
//! Where it stands is data, [`Standing`], written to the cache as it goes
//! and read by [`standing`]: the terminal's line, `tangent model status`,
//! `tangent status --json` and the app's bar all say that one thing.
//!
//! Both go under tangent's cache ([`tangent_shared::cache::models`]), apart
//! from any Magnitude the user has, and tangent writes nothing outside it: no
//! shell profile, no application, no package manager.
//!
//! - **Magnitude**, the release named here, from GitHub: its archive's size and
//!   SHA-256 are in this file, checked as it is written.
//! - **The model**, which that Magnitude pulls from Hugging Face into its
//!   isolated home under the cache, configured for 32K context and no drafter.
//!   Its GGUF file's SHA-256 is in this file: a pull that ends with another
//!   build is refused. The build is the one the settings init writes were
//!   measured with.
//!
//! An install that is stopped goes on where it was: a part of the archive is
//! kept and resumed, and Magnitude takes up a pull where it broke off.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as _;

/// A file to fetch: its name, its size in bytes and its SHA-256.
type File = (&'static str, u64, &'static str);

/// Magnitude, and its CLI-only release archive for an Apple Silicon Mac.
const MAGNITUDE: &str = "0.3.60";
const ARCHIVE: File = (
    "magnitude-cli-only-darwin-arm64.tar.gz",
    144_241_225,
    "3a7b0a66147df244ce3768ee958f06ac872f66b8351048a73a52d9f5c85251c0",
);

/// The model as Magnitude's OpenAI API names it once pulled from Hugging Face:
/// Tangent's v7 REAP-pruned + 48k-vocab unified Telegraphic CoT + top-20 KL
/// Qwen3.6-35B-A3B (`K=64`, Q4_K_M, pinned 32K ctx).
pub const MODEL: &str =
    "hf:ethanblackburn/tangent-qwen36-reap-gguf/qwen36-k64-v7-v48k-telegraphic-q4_k_m.gguf";
/// The model ID passed to `magnitude models pull`.
const PULL: &str = MODEL;
/// The GGUF filename Magnitude stores for [`PULL`].
const MODEL_FILE: &str = "qwen36-k64-v7-v48k-telegraphic-q4_k_m.gguf";
/// The SHA-256 of [`MODEL_FILE`] at the pinned commit.
const DIGEST: &str = "b9f53e39ec944fe95c0af914431f9a61792f21d184a8f6544b28bd9c7dee94f7";
/// The paired all-6-layer sliding-window (4096) DFlash2 speculative drafter (`block=8`, Q8_0).
const DRAFTER: &str =
    "hf:ethanblackburn/tangent-qwen36-reap-gguf/tangent-dflash2-v7-v48k-b8-q8_0.gguf";
/// The GGUF filename Magnitude stores for [`DRAFTER`].
const DRAFTER_FILE: &str = "tangent-dflash2-v7-v48k-b8-q8_0.gguf";
/// The SHA-256 of [`DRAFTER_FILE`] at the pinned commit.
const DRAFTER_DIGEST: &str = "24936eac7a51c0be8f7efb01bea5e57226d7727625fec843544b0fe17f392e23";
/// What the model and drafter files come to together.
const MODEL_BYTES: u64 = 6_086_693_280 + 461_173_632;
/// Context size configured for the model: holds a full review conversation.
const CONTEXT: &str = "32768";

/// Where Magnitude listens while it serves its OpenAI-compatible API.
pub const PORT: u16 = 10100;

/// How much room a fetch wants beyond what it downloads.
const SPARE: u64 = 4_000_000_000;
/// How often an install writes how far it is, and a terminal says it.
const SAY_EVERY: Duration = Duration::from_secs(1);
/// How many times a download is taken up again after it breaks off.
const TRIES: usize = 5;
/// How long a started Magnitude daemon has to answer.
const READY: Duration = Duration::from_secs(60);
/// How often `pull` asks Magnitude how far its download is, and a caller
/// that waits for another's install looks again.
const POLL: Duration = Duration::from_secs(1);
/// What an install comes to: Magnitude's archive and the model.
const TOTAL: u64 = ARCHIVE.1 + MODEL_BYTES;
/// The two things installed, as they are named to a person.
const ENGINE_NAME: &str = "Magnitude";
pub const MODEL_NAME: &str = "Tangent Qwen3.6 REAP";

/// Where everything is kept.
pub fn root() -> Result<PathBuf> {
    tangent_shared::cache::models()
}

/// Isolated `HOME` directory for tangent's Magnitude under `root`.
fn home(root: &Path) -> PathBuf {
    root.join("magnitude-home")
}

/// Magnitude's versioned CLI directory under [`home`].
fn engine(root: &Path) -> PathBuf {
    home(root)
        .join(".magnitude")
        .join("cli")
        .join(MAGNITUDE)
}

/// Where tangent's Magnitude stores pulled models under [`home`].
fn store(root: &Path) -> PathBuf {
    home(root).join(".magnitude").join("models")
}

/// The two paths the config names, under the cache as the config writes it
/// (`${HOME}/.cache`, say): the program that serves, and the isolated `HOME`
/// directory it runs with.
pub fn paths(cache: &str) -> (String, String) {
    let root = format!("{cache}/tangent/models");
    (
        format!("{root}/magnitude-home/.magnitude/cli/{MAGNITUDE}/magnitude"),
        format!("{root}/magnitude-home"),
    )
}

/// Written last into Magnitude's directory, so one that is there is whole.
fn installed(root: &Path) -> PathBuf {
    engine(root).join(".tangent-installed")
}

/// Written into the store once the model and drafter are pulled and their digests checked.
fn pulled(root: &Path) -> PathBuf {
    store(root).join(format!(".tangent-{}-{}", &DIGEST[..12], &DRAFTER_DIGEST[..8]))
}

/// What is not there yet.
pub struct Missing {
    pub engine: bool,
    /// The bytes of the model still to download.
    pub model: u64,
}

impl Missing {
    pub fn nothing(&self) -> bool {
        !self.engine && self.model == 0
    }

    /// About how much there is to download, in bytes.
    pub fn bytes(&self) -> u64 {
        self.model + if self.engine { ARCHIVE.1 } else { 0 }
    }
}

/// A size as people, and the pages the model is downloaded from, say it:
/// in decimal units.
pub fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1_000_000_000 => format!("{:.1} GB", b as f64 / 1e9),
        b => format!("{} MB", b.div_ceil(1_000_000)),
    }
}

/// Sums the sizes of all regular files under `dir`.
fn tree_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            total += tree_bytes(&entry.path());
        } else if meta.is_file() {
            total += meta.len();
        }
    }
    total
}

/// Finds a file named `name` anywhere under `dir`.
fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file(&path, name) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(path);
        }
    }
    None
}

/// What of Magnitude and the model is not under `root` yet. The model counts
/// once its digest has been checked; until then, what a pull that was
/// stopped has left in the store counts for what it holds.
pub fn missing(root: &Path) -> Missing {
    let model = if pulled(root).is_file() {
        0
    } else {
        let have = tree_bytes(&store(root));
        // never nothing: the pull has still to end and be checked
        MODEL_BYTES.saturating_sub(have).max(1)
    };
    Missing {
        engine: !installed(root).is_file(),
        model,
    }
}

/// Where an install is: not begun, under way, done, or stopped on an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Absent,
    Fetching,
    Ready,
    Failed,
}

/// Where the install of Magnitude and the model stands, for anything that
/// shows it: how much of both is here, which is being fetched, and what the
/// last install said if it failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Standing {
    pub state: State,
    /// What is being fetched, while something is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetching: Option<String>,
    /// The bytes of both that are here, of how many.
    pub have: u64,
    pub total: u64,
    /// Why the last install stopped, where it failed and none has run since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Standing {
    /// A line for a terminal or a log.
    pub fn line(&self) -> String {
        match self.state {
            State::Ready => format!("Magnitude {MAGNITUDE} and {MODEL_NAME} are on this machine."),
            State::Fetching => format!(
                "Downloading {}: {} of {}.",
                self.fetching.as_deref().unwrap_or(MODEL_NAME),
                size(self.have),
                size(self.total)
            ),
            State::Absent => format!(
                "Magnitude {MAGNITUDE} and {MODEL_NAME} are not all on this machine: `tangent model fetch` downloads what is missing ({}).",
                size(self.total.saturating_sub(self.have))
            ),
            State::Failed => format!(
                "The last download stopped: {}\n`tangent model fetch` goes on where it stopped.",
                self.error.as_deref().unwrap_or("it did not say why")
            ),
        }
    }
}

/// Held by the one install that runs, for as long as it does.
fn lock(root: &Path) -> PathBuf {
    root.join("install.lock")
}

/// Where the install that runs writes how far it is, and the one that
/// failed why.
fn kept(root: &Path) -> PathBuf {
    root.join("install.json")
}

/// Whether an install is running under `root`, in any process: its lock is
/// held.
fn held(root: &Path) -> bool {
    let Ok(file) = std::fs::File::open(lock(root)) else {
        return false;
    };
    match file.try_lock_exclusive() {
        Ok(()) => {
            let _ = fs2::FileExt::unlock(&file);
            false
        }
        Err(_) => true,
    }
}

/// Writes where the install stands, whole or not at all.
fn keep(root: &Path, standing: &Standing) {
    let to = kept(root);
    let part = partial(&to);
    let written = serde_json::to_vec(standing)
        .ok()
        .and_then(|json| std::fs::write(&part, json).ok());
    if written.is_some() {
        let _ = std::fs::rename(&part, &to);
    }
}

/// The install that runs says how far it is.
fn say(root: &Path, fetching: &str, have: u64, total: u64) {
    keep(
        root,
        &Standing {
            state: State::Fetching,
            fetching: Some(fetching.to_string()),
            have: have.min(total),
            total,
            error: None,
        },
    );
}

/// Where the install under `root` stands. What is on the disk is believed
/// first: both there and checked is ready, whatever was written. An install
/// is under way only while its lock is held, so one that was killed is not
/// shown as running for ever.
pub fn standing(root: &Path) -> Standing {
    let missing = missing(root);
    if missing.nothing() {
        return Standing {
            state: State::Ready,
            fetching: None,
            have: TOTAL,
            total: TOTAL,
            error: None,
        };
    }
    let was: Option<Standing> = std::fs::read(kept(root))
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok());
    let here = Standing {
        state: State::Absent,
        fetching: None,
        have: TOTAL.saturating_sub(missing.bytes()),
        total: TOTAL,
        error: None,
    };
    if held(root) {
        return was.filter(|w| w.state == State::Fetching).unwrap_or(Standing {
            state: State::Fetching,
            ..here
        });
    }
    match was {
        Some(w) if w.state == State::Failed => Standing {
            state: State::Failed,
            error: w.error,
            ..here
        },
        _ => here,
    }
}

/// Has Magnitude and the model under `root`, installing what is missing: the
/// one place either is downloaded. Another install that is under way is
/// waited for, and taken up if it ends with something still missing. It
/// says nothing itself: [`standing`] is where it is, for whoever shows it.
pub async fn ensure(root: &Path) -> Result<()> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        bail!(
            "tangent starts {MODEL_NAME} on Apple Silicon Macs only, so there is nothing to fetch for this machine"
        );
    }
    std::fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    if missing(root).nothing() {
        return Ok(());
    }
    let lock_path = lock(root);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    loop {
        match lock.try_lock_exclusive() {
            Ok(()) => break,
            Err(e) if e.kind() == fs2::lock_contended_error().kind() => {
                tokio::time::sleep(POLL).await;
                if missing(root).nothing() {
                    return Ok(());
                }
            }
            Err(e) => return Err(e).with_context(|| format!("locking {}", lock_path.display())),
        }
    }
    // The lock is this install's from here until `lock` is dropped.
    let missing = missing(root);
    if missing.nothing() {
        return Ok(());
    }
    keep(
        root,
        &Standing {
            state: State::Fetching,
            fetching: None,
            have: TOTAL.saturating_sub(missing.bytes()),
            total: TOTAL,
            error: None,
        },
    );
    let done = install_missing(root, &missing).await;
    match &done {
        Ok(()) => {
            let _ = std::fs::remove_file(kept(root));
        }
        Err(e) => keep(
            root,
            &Standing {
                state: State::Failed,
                fetching: None,
                have: TOTAL.saturating_sub(self::missing(root).bytes()),
                total: TOTAL,
                error: Some(format!("{e:#}")),
            },
        ),
    }
    done
}

/// What [`ensure`] does once the install is its own.
async fn install_missing(root: &Path, missing: &Missing) -> Result<()> {
    let free = fs2::available_space(root)
        .with_context(|| format!("reading the free space of {}", root.display()))?;
    if free < missing.bytes() + SPARE {
        bail!(
            "{} has {} free, and this needs {} with {} to spare",
            root.display(),
            size(free),
            size(missing.bytes()),
            size(SPARE)
        );
    }
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()?;
    if missing.engine {
        install(root, &http).await?;
    }
    if missing.model > 0 {
        pull(root, &http).await?;
    }
    Ok(())
}

/// [`ensure`], said at a terminal as it goes: `tangent model fetch`, and
/// what `tangent init` and `tangent up` do when they are told yes. The line
/// is [`standing`]'s, as anything else that shows the install reads it.
pub async fn fetch(root: &Path) -> Result<()> {
    use std::io::IsTerminal as _;
    if standing(root).state == State::Ready {
        println!(
            "Magnitude {MAGNITUDE} and {MODEL_NAME} are already in {}.",
            root.display()
        );
        return Ok(());
    }
    println!(
        "Downloading Magnitude {MAGNITUDE} and {MODEL_NAME} into {}",
        root.display()
    );
    let line = std::io::stdout().is_terminal();
    let install = ensure(root);
    tokio::pin!(install);
    let mut tick = tokio::time::interval(SAY_EVERY);
    let mut said: Option<Standing> = None;
    let mut ticks = 0u32;
    let done = loop {
        tokio::select! {
            done = &mut install => break done,
            _ = tick.tick() => {
                let now = standing(root);
                if now.state != State::Fetching || said.as_ref() == Some(&now) {
                    continue;
                }
                let what = now.fetching.as_deref().unwrap_or(MODEL_NAME);
                if line {
                    print!("\r  {what}: {} of {}        ", size(now.have), size(now.total));
                    std::io::stdout().flush().ok();
                } else if ticks % 10 == 0 {
                    // a log is not a line that is written over
                    println!("  {what}: {} of {}", size(now.have), size(now.total));
                }
                ticks += 1;
                said = Some(now);
            }
        }
    };
    if line && said.is_some() {
        println!();
    }
    done?;
    println!(
        "Magnitude {MAGNITUDE} and {MODEL_NAME} are in {}.",
        root.display()
    );
    Ok(())
}

/// Magnitude's archive, checked and unpacked into its isolated home layout.
async fn install(root: &Path, http: &reqwest::Client) -> Result<()> {
    let archive = root.join(ARCHIVE.0);
    let url = format!(
        "https://github.com/magnitudedev/magnitude/releases/download/%40magnitudedev/cli%40{MAGNITUDE}/{}",
        ARCHIVE.0
    );
    // The model's bytes, where it is here already and only Magnitude is not.
    let before = TOTAL.saturating_sub(ARCHIVE.1 + missing(root).model);
    download(http, &url, &archive, ARCHIVE, &|have| {
        say(root, ENGINE_NAME, before + have, TOTAL)
    })
    .await?;
    // A directory left by an install that did not finish is made again.
    let dir = engine(root);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    run(
        tokio::process::Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&dir),
        "unpacking Magnitude",
    )
    .await?;
    std::fs::remove_file(&archive).ok();
    if !dir.join("magnitude").is_file() {
        bail!("Magnitude's archive did not hold magnitude");
    }
    // Magnitude expects `<home>/.magnitude/cli/current` and `bin/magnitude`.
    #[cfg(unix)]
    {
        let cli_dir = home(root).join(".magnitude").join("cli");
        let current = cli_dir.join("current");
        let _ = std::fs::remove_file(&current);
        std::os::unix::fs::symlink(MAGNITUDE, &current)
            .with_context(|| format!("linking {}", current.display()))?;
        let bin_dir = home(root).join(".magnitude").join("bin");
        std::fs::create_dir_all(&bin_dir)
            .with_context(|| format!("creating {}", bin_dir.display()))?;
        let link = bin_dir.join("magnitude");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("../cli/current/magnitude", &link)
            .with_context(|| format!("linking {}", link.display()))?;
    }
    std::fs::write(installed(root), format!("magnitude {MAGNITUDE}\n"))?;
    Ok(())
}

/// The model, pulled by tangent's Magnitude into its isolated home, and its
/// GGUF SHA-256 checked. Magnitude is started for the pull and stopped after.
async fn pull(root: &Path, http: &reqwest::Client) -> Result<()> {
    let program = engine(root).join("magnitude");
    let mag_home = home(root);
    let store = store(root);
    std::fs::create_dir_all(&store).with_context(|| format!("creating {}", store.display()))?;
    let env = [("HOME", mag_home.as_os_str())];

    let models_url = format!("http://127.0.0.1:{PORT}/inference/v1/models");
    let already_up = matches!(http.get(&models_url).send().await, Ok(r) if !r.status().is_server_error());
    let mut server = if already_up {
        None
    } else {
        let mut child = tokio::process::Command::new(&program)
            .arg("serve")
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {}", program.display()))?;
        let began = Instant::now();
        while !matches!(http.get(&models_url).send().await, Ok(r) if !r.status().is_server_error()) {
            if let Some(status) = child.try_wait()? {
                bail!("Magnitude stopped before it answered ({status})");
            }
            if began.elapsed() > READY {
                bail!("Magnitude did not answer at 127.0.0.1:{PORT} within a minute");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Some(child)
    };

    // What answers there is tangent's own, or the pull below is asked of
    // nobody: Magnitude serves once on a computer, at one port, and its
    // command only speaks to the service of its own home.
    listed(&program, &mag_home).await?;

    // The pull is asked for and how far it is asked after, both at once:
    // whether Magnitude's command comes back as soon as its service has
    // the pull or only once it is done, the install says how far it is.
    let mut asking = tokio::process::Command::new(&program);
    asking
        .args([
            "models",
            "pull",
            PULL,
            "--context",
            CONTEXT,
            "--drafter",
            DRAFTER,
            "--json",
        ])
        .envs(env)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let mut asked = Some(tokio::spawn(async move { asking.output().await }));

    let before = TOTAL - MODEL_BYTES;
    loop {
        if asked.as_ref().is_some_and(|a| a.is_finished()) {
            let out = asked
                .take()
                .expect("it was just there")
                .await
                .context("asking Magnitude for the model")?
                .with_context(|| format!("downloading the model: starting {}", program.display()))?;
            if !out.status.success() {
                bail!(
                    "Magnitude would not download {MODEL} ({}): {}",
                    out.status,
                    said(&out)
                );
            }
        }
        let listed = listed(&program, &mag_home).await?;
        let entry = listed["models"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["modelId"] == MODEL);
        let state = entry.map(|m| &m["acquisitionState"]);
        match state.and_then(|s| s["_tag"].as_str()) {
            // installed, and the command that asked has said so
            Some("Installed") if asked.is_none() => break,
            Some("Failed") => {
                let why = state
                    .and_then(|s| s["error"].as_str())
                    .unwrap_or("unknown error");
                bail!("Magnitude failed to download {MODEL}: {why}");
            }
            tag => {
                // Its own count, which has what it fetches to run the
                // model in it besides the model.
                let progress = state.map(|s| &s["progress"]);
                let of = |name: &str| progress.and_then(|p| p[name].as_u64());
                if let (Some("Installing"), Some(have), Some(total)) =
                    (tag, of("completedBytes"), of("totalBytes"))
                {
                    say(root, MODEL_NAME, before + have, before + total);
                }
                tokio::time::sleep(POLL).await;
            }
        }
    }

    verify_gguf(&store, MODEL_FILE, MODEL, DIGEST).await?;
    verify_gguf(&store, DRAFTER_FILE, DRAFTER, DRAFTER_DIGEST).await?;

    std::fs::write(pulled(root), format!("{MODEL} {DIGEST} {DRAFTER_DIGEST}\n"))?;
    if let Some(mut child) = server.take() {
        child.kill().await.ok();
    }
    Ok(())
}

/// Finds a pulled GGUF under `store` and verifies its whole-file SHA-256 digest.
async fn verify_gguf(store: &Path, file: &str, name: &str, expected: &str) -> Result<()> {
    let gguf = find_file(store, file).with_context(|| {
        format!(
            "Magnitude pulled {name}, and {file} was not found under {}",
            store.display()
        )
    })?;
    let digest = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut f = std::fs::File::open(&gguf)
            .with_context(|| format!("opening {} to verify SHA-256", gguf.display()))?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut f, &mut hasher)?;
        Ok(hex::encode(hasher.finalize()))
    })
    .await??;
    if digest != expected {
        bail!(
            "Hugging Face now gives another build of {name} than the one tangent's settings were measured with (SHA-256 {digest}, not {expected}); a newer tangent names the build it gives"
        );
    }
    Ok(())
}

/// What tangent's Magnitude lists (`magnitude models list --json`), asked of
/// the service of its own home. Where there is none and the port still
/// answers, another Magnitude has it, and that is said as what it is.
async fn listed(program: &Path, mag_home: &Path) -> Result<serde_json::Value> {
    let out = tokio::process::Command::new(program)
        .args(["models", "list", "--json"])
        .env("HOME", mag_home)
        .stdin(Stdio::null())
        .output()
        .await
        .context("asking Magnitude what it has")?;
    let listed: Option<serde_json::Value> = serde_json::from_slice(&out.stdout).ok();
    if failure(&out).is_some_and(|f| f["code"] == "no_service_running") {
        bail!(
            "another Magnitude, not tangent's own, is serving at 127.0.0.1:{PORT}, and Magnitude serves once on a computer: quit that one, and tangent's is started in its place"
        );
    }
    match listed {
        Some(listed) if out.status.success() => Ok(listed),
        _ => bail!(
            "`magnitude models list --json` failed ({}): {}",
            out.status,
            said(&out)
        ),
    }
}

/// The `error` of the JSON a Magnitude command printed as it failed, which
/// it prints where errors go and not where its answer would have.
fn failure(out: &std::process::Output) -> Option<serde_json::Value> {
    [&out.stderr, &out.stdout]
        .into_iter()
        .filter_map(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .map(|json| json["error"].clone())
        .find(|error| error.is_object())
}

/// What a command said as it failed: the message of the JSON it printed,
/// or the end of what it wrote.
fn said(out: &std::process::Output) -> String {
    if let Some(message) = failure(out).as_ref().and_then(|f| f["message"].as_str()) {
        return message.to_string();
    }
    let text = [&out.stderr[..], &out.stdout[..]]
        .iter()
        .map(|b| String::from_utf8_lossy(b).trim().to_string())
        .find(|t| !t.is_empty())
        .unwrap_or_else(|| "it said nothing".to_string());
    let from = text.len().saturating_sub(400);
    let from = (from..text.len()).find(|&i| text.is_char_boundary(i)).unwrap_or(0);
    text[from..].to_string()
}

/// Runs `command`, saying nothing, and fails when it does.
async fn run(command: &mut tokio::process::Command, doing: &str) -> Result<()> {
    let out = command
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("{doing}: starting {:?}", command.as_std().get_program()))?;
    if !out.status.success() {
        bail!("{doing} failed ({}): {}", out.status, said(&out));
    }
    Ok(())
}

/// Where a file is written until it is whole and checked.
fn partial(to: &Path) -> PathBuf {
    let mut name = to.as_os_str().to_owned();
    name.push(".part");
    PathBuf::from(name)
}

/// `url` to `to`, which must come to `file`'s size and SHA-256. It is
/// written beside `to` and renamed once it has passed; what a download that
/// broke off left there is kept and added to, and one that does not pass
/// is removed.
async fn download(
    http: &reqwest::Client,
    url: &str,
    to: &Path,
    file: File,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<()> {
    let (name, size, sha256) = file;
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let part = partial(to);
    let mut last = None;
    for attempt in 1..=TRIES {
        match resume(http, url, &part, size, progress).await {
            Ok(digest) if digest == sha256 => {
                std::fs::rename(&part, to).with_context(|| format!("naming {}", to.display()))?;
                return Ok(());
            }
            Ok(digest) => {
                std::fs::remove_file(&part).ok();
                bail!("{name}: what was downloaded is not the file expected (SHA-256 {digest}, not {sha256}); it is removed");
            }
            Err(e) => {
                // said once it has been tried enough: an install says
                // nothing as it goes
                last = Some(e.context(format!("after {attempt} tries")));
                tokio::time::sleep(Duration::from_secs(2 * attempt as u64)).await;
            }
        }
    }
    Err(last
        .expect("it was tried")
        .context(format!("downloading {name}")))
}

/// Downloads what `part` lacks of `size` bytes, and returns the SHA-256 of
/// the whole.
async fn resume(
    http: &reqwest::Client,
    url: &str,
    part: &Path,
    size: u64,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<String> {
    let mut have = std::fs::metadata(part).map_or(0, |m| m.len());
    if have > size {
        std::fs::remove_file(part)?;
        have = 0;
    }
    let mut hasher = Sha256::new();
    if have > 0 {
        let mut kept = std::fs::File::open(part)?;
        std::io::copy(&mut kept, &mut hasher)?;
    }
    if have < size {
        let mut request = http.get(url);
        if have > 0 {
            request = request.header(reqwest::header::RANGE, format!("bytes={have}-"));
        }
        let mut reply = request.send().await?.error_for_status()?;
        // A server that sends the whole file where the rest was asked for
        // is taken at its word: the part is started again.
        if have > 0 && reply.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            have = 0;
            hasher = Sha256::new();
        }
        let mut out = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(have > 0)
            .truncate(have == 0)
            .open(part)
            .await
            .with_context(|| format!("writing {}", part.display()))?;
        let mut said = Instant::now();
        while let Some(chunk) = reply.chunk().await? {
            out.write_all(&chunk).await?;
            hasher.update(&chunk);
            have += chunk.len() as u64;
            if have > size {
                bail!("more was sent than the file's {size} bytes");
            }
            if said.elapsed() >= SAY_EVERY {
                said = Instant::now();
                progress(have);
            }
        }
        out.flush().await?;
        progress(have);
    }
    if have != size {
        bail!("{} of {size} bytes arrived", have);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The archive, the model, and its drafter are pinned by whole SHA-256 digests.
    #[test]
    fn what_is_fetched_is_named_by_its_digest() {
        for digest in [ARCHIVE.2, DIGEST, DRAFTER_DIGEST] {
            assert_eq!(digest.len(), 64);
            assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(ARCHIVE.1 > 0);
        // pinned GGUFs under a specific repo, not floating latest tags
        assert!(MODEL.starts_with("hf:") && MODEL.ends_with(".gguf"));
        assert!(DRAFTER.starts_with("hf:") && DRAFTER.ends_with(".gguf"));
    }

    /// The config's two paths are where the fetch puts Magnitude and its
    /// isolated home.
    #[test]
    fn the_config_names_what_the_fetch_writes() {
        let root = Path::new("/c/tangent/models");
        let (program, mag_home) = paths("/c");
        assert_eq!(Path::new(&program), engine(root).join("magnitude"));
        assert_eq!(Path::new(&mag_home), home(root));
    }

    /// Nothing fetched is everything missing; what a stopped pull left
    /// counts for what it holds, and the model is there only once its
    /// digest was checked.
    #[test]
    fn what_is_missing_is_what_is_not_there_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let none = missing(tmp.path());
        assert!(none.engine);
        assert_eq!(none.model, MODEL_BYTES);
        assert_eq!(none.bytes(), MODEL_BYTES + ARCHIVE.1);
        assert!(!none.nothing());

        let hub = store(tmp.path()).join("hub");
        std::fs::create_dir_all(&hub).unwrap();
        std::fs::write(hub.join("part.gguf"), [0u8; 10]).unwrap();
        assert_eq!(missing(tmp.path()).model, MODEL_BYTES - 10);
        std::fs::write(pulled(tmp.path()), "").unwrap();
        assert_eq!(missing(tmp.path()).model, 0);

        std::fs::create_dir_all(engine(tmp.path())).unwrap();
        assert!(missing(tmp.path()).engine, "a directory is not an install");
        std::fs::write(installed(tmp.path()), "").unwrap();
        assert!(missing(tmp.path()).nothing());
    }

    /// Where an install stands is what is on the disk first, then whether
    /// one runs, which is its lock and not what it last wrote: one that was
    /// killed is not under way, and one that failed says why until the next.
    #[test]
    fn an_install_stands_where_its_lock_and_the_disk_say() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let stands = standing(root);
        assert_eq!(stands.state, State::Absent);
        assert_eq!((stands.have, stands.total), (0, TOTAL));

        // one that runs: its lock is held, and what it says is shown
        let running = std::fs::File::create(lock(root)).unwrap();
        running.lock_exclusive().unwrap();
        assert_eq!(standing(root).state, State::Fetching, "before it has said anything");
        say(root, ENGINE_NAME, 10, TOTAL);
        let stands = standing(root);
        assert_eq!(stands.state, State::Fetching);
        assert_eq!(stands.fetching.as_deref(), Some(ENGINE_NAME));
        assert_eq!(stands.have, 10);

        // killed: what it wrote is still there, and nothing runs
        drop(running);
        assert_eq!(standing(root).state, State::Absent);

        // failed: said until another runs
        keep(
            root,
            &Standing {
                state: State::Failed,
                fetching: None,
                have: 0,
                total: TOTAL,
                error: Some("no network".to_string()),
            },
        );
        let stands = standing(root);
        assert_eq!(stands.state, State::Failed);
        assert_eq!(stands.error.as_deref(), Some("no network"));
        assert!(stands.line().contains("no network"));

        // both there and checked is ready, whatever was written
        std::fs::create_dir_all(engine(root)).unwrap();
        std::fs::write(installed(root), "").unwrap();
        std::fs::create_dir_all(store(root)).unwrap();
        std::fs::write(pulled(root), "").unwrap();
        let stands = standing(root);
        assert_eq!(stands.state, State::Ready);
        assert_eq!(stands.have, stands.total);
    }

    /// What `tangent model status --json` prints is what the app reads.
    #[test]
    fn where_an_install_stands_is_written_as_the_app_reads_it() {
        let stands = Standing {
            state: State::Fetching,
            fetching: Some(MODEL_NAME.to_string()),
            have: 5,
            total: 9,
            error: None,
        };
        assert_eq!(
            serde_json::to_value(&stands).unwrap(),
            serde_json::json!({"state": "fetching", "fetching": MODEL_NAME, "have": 5, "total": 9})
        );
    }

    /// A Magnitude that answers at the port and is not tangent's own is
    /// said as that, not as a download that failed.
    #[cfg(unix)]
    #[tokio::test]
    async fn another_magnitude_at_the_port_is_named() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let program = tmp.path().join("magnitude");
        std::fs::write(
            &program,
            "#!/bin/sh\necho '{\"error\":{\"message\":\"No Magnitude service is running.\",\"code\":\"no_service_running\"}}' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = listed(&program, tmp.path()).await.unwrap_err();
        assert!(format!("{e:#}").contains("another Magnitude, not tangent's own"), "{e:#}");
    }

    /// A server of one file, which sends the rest of it when asked for a
    /// range, and `broken` times stops half way through what it was asked.
    async fn serves(body: Vec<u8>, broken: usize) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut head = vec![0u8; 4096];
                let n = sock.read(&mut head).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&head[..n]).to_ascii_lowercase();
                let from: usize = head
                    .split("range: bytes=")
                    .nth(1)
                    .and_then(|r| r.split('-').next())
                    .and_then(|n| n.trim().parse().ok())
                    .unwrap_or(0);
                let rest = &body[from..];
                let status = if from > 0 {
                    "206 Partial Content"
                } else {
                    "200 OK"
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    rest.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let nth = count.fetch_add(1, Ordering::SeqCst);
                let send = if nth < broken {
                    &rest[..rest.len() / 2]
                } else {
                    rest
                };
                let _ = sock.write_all(send).await;
            }
        });
        (url, asked)
    }

    fn digest(body: &[u8]) -> &'static str {
        Box::leak(hex::encode(Sha256::digest(body)).into_boxed_str())
    }

    /// A download that breaks off is taken up where it stopped, and the
    /// file has its name only once the whole has its digest.
    #[tokio::test]
    async fn a_download_that_breaks_off_goes_on_from_its_part() {
        let body: Vec<u8> = (0..200_000u32).flat_map(|n| n.to_le_bytes()).collect();
        let (url, asked) = serves(body.clone(), 2).await;
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("dir").join("file");
        let file = ("file", body.len() as u64, digest(&body));

        download(&reqwest::Client::new(), &url, &to, file, &|_| {})
            .await
            .unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), body);
        assert!(!partial(&to).exists());
        assert_eq!(
            asked.load(Ordering::SeqCst),
            3,
            "twice broken, then the rest"
        );
    }

    /// A file that is not the one expected is removed, and the error says
    /// so.
    #[tokio::test]
    async fn a_file_with_another_digest_is_refused_and_removed() {
        let body = b"not the file".to_vec();
        let (url, _) = serves(body.clone(), 0).await;
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("file");
        let file = ("file", body.len() as u64, digest(b"the file"));

        let e = download(&reqwest::Client::new(), &url, &to, file, &|_| {})
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("not the file expected"), "{e:#}");
        assert!(!to.exists());
        assert!(!partial(&to).exists());
    }
}
