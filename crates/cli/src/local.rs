//! A model on this machine, fetched: what `tangent init cloud` and
//! `tangent model fetch` download so that `tangent watch` can start Tangent
//! Qwen3.6 REAP on Magnitude with nothing else installed.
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
//! A fetch that is stopped goes on where it was: a part of the archive is
//! kept and resumed, and Magnitude takes up a pull where it broke off.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as _;

/// A file to fetch: its name, its size in bytes and its SHA-256.
type File = (&'static str, u64, &'static str);

/// Magnitude, and its CLI-only release archive for this machine: an Apple
/// Silicon Mac's, or a Linux machine's by its chip. (On anything else there
/// is nothing to fetch, and [`fetch`] says so; the Mac's stands in so that
/// this still builds there.)
const MAGNITUDE: &str = "0.3.50";
#[cfg(not(target_os = "linux"))]
const ARCHIVE: File = (
    "magnitude-cli-only-darwin-arm64.tar.gz",
    143_242_284,
    "49c1f907fe5784ad6d76c3f6469e5a50a95c4331b473f8a837cf18710833435c",
);
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const ARCHIVE: File = (
    "magnitude-cli-only-linux-x64-gnu.tar.gz",
    163_636_611,
    "602f119f17ed534896274a3d560e3aa35c4b2bccc006f05f37433040c6c5b3b0",
);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const ARCHIVE: File = (
    "magnitude-cli-only-linux-arm64-gnu.tar.gz",
    164_170_860,
    "00aedb0bdc9c31770d60e5f1ce190fa9a7794301ce838b348c9b213d43c7ee5c",
);

/// Whether tangent has a Magnitude to fetch for this machine.
pub const SERVED_HERE: bool = cfg!(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
));

/// The model as Magnitude's OpenAI API names it once pulled from Hugging Face:
/// Tangent's REAP-pruned + multi-task LoRA-healed Qwen3.6-35B-A3B (`K=64`, Q4_K_M).
pub const MODEL: &str = "hf:ethanblackburn/tangent-qwen36-reap-gguf/qwen36-k64-mt-Q4_K_M.gguf";
/// The model ID passed to `magnitude models pull`.
const PULL: &str = "hf:ethanblackburn/tangent-qwen36-reap-gguf/qwen36-k64-mt-Q4_K_M.gguf";
/// The GGUF filename Magnitude stores for [`PULL`].
const MODEL_FILE: &str = "qwen36-k64-mt-Q4_K_M.gguf";
/// The SHA-256 of [`MODEL_FILE`] at the pinned commit.
const DIGEST: &str = "824345af1b5f6f02bdc11a874674eb1013cdc43235202f312421d17fcc775aae";
/// What the model's files come to.
const MODEL_BYTES: u64 = 6_506_494_080;
/// Context size configured for the model: holds a full review conversation.
const CONTEXT: &str = "32768";

/// Where Magnitude listens while it serves its OpenAI-compatible API.
pub const PORT: u16 = 10100;

/// How much room a fetch wants beyond what it downloads.
const SPARE: u64 = 4_000_000_000;
/// How often a download says how far it is.
const SAY_EVERY: Duration = Duration::from_secs(5);
/// How many times a download is taken up again after it breaks off.
const TRIES: usize = 5;
/// How long a started Magnitude daemon has to answer.
const READY: Duration = Duration::from_secs(60);
/// How often `pull` checks whether an async Magnitude download has finished.
const POLL: Duration = Duration::from_secs(2);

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

/// Written into the store once the model is pulled and its digest checked.
fn pulled(root: &Path) -> PathBuf {
    store(root).join(format!(".tangent-{}", &DIGEST[..12]))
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

/// Fetches what is missing under `root`: Magnitude, then the model.
pub async fn fetch(root: &Path) -> Result<()> {
    if !SERVED_HERE {
        bail!(
            "tangent starts Tangent Qwen3.6 REAP on Apple Silicon Macs and on Linux (x86-64 and arm64) only, so there is nothing to fetch for this machine"
        );
    }
    std::fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let missing = missing(root);
    if missing.nothing() {
        println!(
            "Magnitude {MAGNITUDE} and Tangent Qwen3.6 REAP are already in {}.",
            root.display()
        );
        return Ok(());
    }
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
    println!(
        "Magnitude {MAGNITUDE} and Tangent Qwen3.6 REAP are in {}.",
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
    download(http, &url, &archive, ARCHIVE).await?;
    // A directory left by an install that did not finish is made again.
    let dir = engine(root);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    println!("Unpacking Magnitude {MAGNITUDE} into {}", dir.display());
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
    // On Linux, Magnitude is kept at the release checked here. Left to
    // itself it installs a newer one of its own within a minute of its first
    // start and starts again, which ends a download under way; and what
    // then serves the model is not what the SHA-256 above is of.
    if cfg!(target_os = "linux") {
        run(
            tokio::process::Command::new(dir.join("magnitude"))
                .args(["update", "pin", MAGNITUDE])
                .env("HOME", home(root))
                .stdout(Stdio::null()),
            "keeping Magnitude at this release",
        )
        .await?;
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

    println!(
        "Downloading Tangent Qwen3.6 REAP ({}) into {}",
        size(MODEL_BYTES),
        store.display()
    );
    let no_drafter = [
        "models",
        "pull",
        PULL,
        "--context",
        CONTEXT,
        "--drafter",
        "none",
    ];
    // On Linux, a machine whose GPU can run a drafter for the model is
    // refused the pull with `--drafter none`: Magnitude says to set the
    // drafter with `models drafter` instead. There, and for that refusal
    // only, the model is pulled as it comes and its drafter turned off once
    // it is here. Any other failure is the pull's, and is said as it is.
    let mut drafter_after = false;
    if cfg!(target_os = "linux") {
        let tried = tokio::process::Command::new(&program)
            .args(no_drafter)
            .envs(env)
            .stdin(Stdio::null())
            .output()
            .await
            .with_context(|| format!("downloading the model: starting {}", program.display()))?;
        if !tried.status.success() {
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&tried.stdout),
                String::from_utf8_lossy(&tried.stderr)
            );
            if !said.contains("models drafter") {
                bail!("downloading the model failed ({}): {}", tried.status, said.trim());
            }
            drafter_after = true;
            run(
                tokio::process::Command::new(&program)
                    .args(["models", "pull", PULL, "--context", CONTEXT])
                    .envs(env)
                    .stdout(Stdio::null()),
                "downloading the model",
            )
            .await?;
        }
    } else {
        run(
            tokio::process::Command::new(&program).args(no_drafter).envs(env),
            "downloading the model",
        )
        .await?;
    }

    // Magnitude's pull returns asynchronously; poll `models list --json` until Installed.
    loop {
        let out = tokio::process::Command::new(&program)
            .args(["models", "list", "--json"])
            .envs(env)
            .stdin(Stdio::null())
            .output()
            .await
            .context("reading what Magnitude pulled")?;
        if !out.status.success() {
            bail!("`magnitude models list --json` failed ({})", out.status);
        }
        let listed: serde_json::Value =
            serde_json::from_slice(&out.stdout).context("parsing `magnitude models list --json`")?;
        let entry = listed["models"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["modelId"] == MODEL);
        match entry.and_then(|m| m["acquisitionState"]["_tag"].as_str()) {
            Some("Installed") => break,
            Some("Failed") => {
                let why = entry
                    .and_then(|m| m["acquisitionState"]["error"].as_str())
                    .unwrap_or("unknown error");
                bail!("Magnitude failed to download {MODEL}: {why}");
            }
            _ => tokio::time::sleep(POLL).await,
        }
    }

    if drafter_after {
        run(
            tokio::process::Command::new(&program)
                .args(["models", "drafter", PULL, "none"])
                .envs(env)
                .stdout(Stdio::null()),
            "turning the model's drafter off",
        )
        .await?;
    }

    let gguf = find_file(&store, MODEL_FILE).with_context(|| {
        format!(
            "Magnitude pulled {MODEL}, and {MODEL_FILE} was not found under {}",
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
    if digest != DIGEST {
        bail!(
            "Hugging Face now gives another build of {MODEL} than the one tangent's settings were measured with (SHA-256 {digest}, not {DIGEST}); a newer tangent names the build it gives"
        );
    }

    std::fs::write(pulled(root), format!("{MODEL} {DIGEST}\n"))?;
    if let Some(mut child) = server.take() {
        child.kill().await.ok();
    }
    Ok(())
}

/// Runs `command` with tangent's own output, and fails when it does.
async fn run(command: &mut tokio::process::Command, doing: &str) -> Result<()> {
    let status = command
        .stdin(Stdio::null())
        .status()
        .await
        .with_context(|| format!("{doing}: starting {:?}", command.as_std().get_program()))?;
    if !status.success() {
        bail!("{doing} failed ({status})");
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
async fn download(http: &reqwest::Client, url: &str, to: &Path, file: File) -> Result<()> {
    let (name, size, sha256) = file;
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let part = partial(to);
    let mut last = None;
    for attempt in 1..=TRIES {
        match resume(http, url, &part, name, size).await {
            Ok(digest) if digest == sha256 => {
                std::fs::rename(&part, to).with_context(|| format!("naming {}", to.display()))?;
                return Ok(());
            }
            Ok(digest) => {
                std::fs::remove_file(&part).ok();
                bail!("{name}: what was downloaded is not the file expected (SHA-256 {digest}, not {sha256}); it is removed");
            }
            Err(e) => {
                eprintln!("  {name}: {e:#}; trying again ({attempt} of {TRIES})");
                last = Some(e);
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
    name: &str,
    size: u64,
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
            if size > 64 << 20 && said.elapsed() >= SAY_EVERY {
                said = Instant::now();
                print!(
                    "\r  {name}: {} of {}   ",
                    self::size(have),
                    self::size(size)
                );
                std::io::stdout().flush().ok();
            }
        }
        out.flush().await?;
        if size > 64 << 20 {
            println!(
                "\r  {name}: {} of {}   ",
                self::size(have),
                self::size(size)
            );
        }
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

    /// The archive and the model are pinned by whole SHA-256 digests.
    #[test]
    fn what_is_fetched_is_named_by_its_digest() {
        for digest in [ARCHIVE.2, DIGEST] {
            assert_eq!(digest.len(), 64);
            assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(ARCHIVE.1 > 0);
        // a pinned GGUF under a specific repo, not a floating latest tag
        assert!(MODEL.starts_with("hf:") && MODEL.ends_with(".gguf"));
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

        download(&reqwest::Client::new(), &url, &to, file)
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

        let e = download(&reqwest::Client::new(), &url, &to, file)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("not the file expected"), "{e:#}");
        assert!(!to.exists());
        assert!(!partial(&to).exists());
    }
}
