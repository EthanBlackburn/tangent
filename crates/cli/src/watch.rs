//! `tangent watch`: runs a pipeline and says what it finds.
//!
//! `watch cloud`, and the watch of a Mac that `tangent up` has launchd
//! start as `watch mac`, are `tangent init` and the run in one
//! command, for whoever has no wish to keep a config. What init would
//! write for the same flags goes into a directory of tangent's own, written
//! again at each start, and tangent runs in that directory, so what the
//! pipeline keeps (its lake, each actor's history, the alerts and their
//! reviews) is there too and the next start goes on from it. They start
//! only what can run: a variable the config reads and the environment
//! lacks stops them with the list, and a model that is to run here is
//! downloaded first.
//!
//! `watch --config` runs a config of the owner's where they are, as it is:
//! a source whose variable is unset is left idle.
//!
//! While any of them runs it says what the judge checks and flags and what
//! each review finds ([`crate::follow`]); unless `RUST_LOG` is set, the
//! runtime's own logs go to `watch.log` in the pipeline's directory and only
//! errors reach stderr.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use fs2::FileExt as _;
use tangent_runtime::RuntimeOptions;
use tangent_shared::sources::common::SourceConfig;
use tangent_shared::Config;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer as _};

use crate::follow::Follow;
use crate::init::{self, Choices, Provider, Server, Source};
use crate::mac::{self, Mac};
use crate::notify::{self, Notifier};
use crate::status::Tracker;
use crate::{fetch, local};

/// The queue a CloudTrail source reads its trail from as it is written.
const QUEUE: &str = "CLOUDTRAIL_QUEUE_URL";

/// Where `tangent watch <what>` keeps its pipeline:
/// `$XDG_DATA_HOME/tangent/<what>`, else `$HOME/.local/share/tangent/<what>`.
/// A variable that is unset, empty or relative is not one.
pub fn data_dir(what: &str) -> Result<PathBuf> {
    home(what, |name| std::env::var_os(name))
}

fn home(what: &str, var: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf> {
    let var = |name| var(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let Some(data) = var("XDG_DATA_HOME").or_else(|| Some(var("HOME")?.join(".local/share")))
    else {
        bail!("tangent watch keeps its pipeline in $XDG_DATA_HOME or $HOME/.local/share, and neither variable is set to an absolute path");
    };
    Ok(data.join("tangent").join(what))
}

/// The variables `config` reads with no value to fall back on, of `needs`,
/// that `var` has nothing for: `${NAME}` in the file, and not
/// `${NAME:-default}`.
pub fn unset(
    config: &str,
    needs: &[(&'static str, &'static str)],
    var: impl Fn(&str) -> Option<OsString>,
) -> Vec<(&'static str, &'static str)> {
    needs
        .iter()
        .filter(|(name, _)| config.contains(&format!("${{{name}}}")))
        .filter(|(name, _)| var(name).is_none_or(|v| v.to_string_lossy().trim().is_empty()))
        .copied()
        .collect()
}

/// `dir`, held as this process's for as long as the file returned lives: a
/// second watch of the same pipeline would write the same lake and history.
fn hold(dir: &Path) -> Result<std::fs::File> {
    let path = dir.join("watch.lock");
    let file =
        std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    if file.try_lock_exclusive().is_err() {
        bail!(
            "another tangent watch is running on {}: stop it first",
            dir.display()
        );
    }
    Ok(file)
}

/// Stops with the list when `config` reads a variable, of `needs`, that
/// the environment lacks.
fn needed(config: &str, needs: &[(&'static str, &'static str)]) -> Result<()> {
    let missing = unset(config, needs, |name| std::env::var_os(name));
    if missing.is_empty() {
        return Ok(());
    }
    let width = missing.iter().map(|(var, _)| var.len()).max().unwrap_or(0);
    let lines: Vec<String> = missing
        .iter()
        .map(|(var, what)| format!("  {var:width$}  {what}"))
        .collect();
    bail!(
        "it reads these from the environment, and they are not set:\n{}",
        lines.join("\n")
    );
}

/// A pipeline to watch: what `tangent init` writes for it, and what watch
/// says of it before it starts.
struct Pipeline {
    /// Its directory's name under tangent's own: what is watched.
    what: &'static str,
    /// Short mode name written into `status.json` (`local` or `hosted`).
    mode: &'static str,
    /// Concise model label shown in `tangent status` and the menu bar.
    models: String,
    /// tangent.yaml and the files beside it.
    files: Vec<(&'static str, String)>,
    server: Server,
    /// What is watched, who judges, and where the records go, as lines.
    said: Vec<String>,
    /// When an alert and a review come.
    pace: &'static str,
    /// How to see it catch something now, where there is a way.
    shown: Option<&'static str>,
    /// Whether it shows no notifications (--no-notify).
    no_notify: bool,
}

/// Whether there is something to watch: `tangent watch cloud` asks it
/// first, before who judges.
pub fn sourced(sources: &[Source]) -> Result<()> {
    if sources.is_empty() {
        bail!(
            "--sources says what to watch: one or more of {}",
            init::names::<Source>(", ")
        );
    }
    Ok(())
}

/// `tangent watch cloud`: the pipeline `tangent init cloud` writes for
/// these flags, kept in tangent's own directory, and run.
pub async fn cloud(
    sources: Vec<Source>,
    server: Server,
    models: Option<(String, String)>,
    no_notify: bool,
) -> Result<()> {
    sourced(&sources)?;
    init::runs_here(server)?;
    let choices = Choices::new(sources, server, models).watched();
    needed(&choices.config(), &choices.needs())?;
    // CloudTrail is read as it is written from a queue, and only from one.
    let queued = std::env::var_os(QUEUE).is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    let trail = choices.watch().contains(&Source::Cloudtrail) && !queued;
    if trail && choices.watch().len() == 1 {
        bail!(
            "CloudTrail is read as it is written from the SQS queue its trail's bucket notifies, and {QUEUE} is not set. Its last day needs no queue: `tangent init cloud` with these flags, then `tangent replay --config tangent.yaml --from 1d`"
        );
    }

    let watched: Vec<String> = choices.watch().iter().map(Source::to_string).collect();
    let mut said = vec![format!("Watching {}.", watched.join("; "))];
    if trail {
        said.push(format!(
            "CloudTrail is left out: it is read from the queue {QUEUE} names, which is not set."
        ));
    }
    said.push(format!("{}.", choices.models()));
    said.push(format!("Your records {}.", choices.records()));
    let mode = match server {
        Server::Magnitude | Server::Yours => "local",
        Server::Hosted(_) => "hosted",
    };
    start(Pipeline {
        what: "cloud",
        mode,
        models: choices.models(),
        files: choices.files(),
        server,
        said,
        pace: "an actor's\n\
               records are judged together, thirty at a time or an hour after the first, and an alert\n\
               is reviewed a little over an hour after it.",
        shown: None,
        no_notify,
    })
    .await
}

/// The watch of this Mac, which `tangent up` has launchd start: the
/// pipeline `tangent init mac` writes, kept in tangent's own directory, and
/// run.
pub async fn mac(
    provider: Option<Provider>,
    named: Option<(String, String)>,
    no_notify: bool,
) -> Result<()> {
    let (who, pair) = mac::brief_of(provider, named.as_ref());
    let mac = Mac::new(provider).naming(named)?.watched();
    mac::runs_here(&mac)?;
    needed(&mac.config(), &mac.needs())?;
    let mode = if provider.is_some() {
        "hosted"
    } else {
        "local"
    };
    let models = format!("{pair} · {who}");
    start(Pipeline {
        what: "mac",
        mode,
        models,
        files: mac.files(),
        server: mac.server(),
        said: vec![
            "Watching this Mac: what each program runs, opens and connects to, and what you ask Claude Code."
                .to_string(),
            format!("{}.", mac.models()),
            format!("Your records {}.", mac.records()),
            mac::BY_HAND.to_string(),
        ],
        pace: "a session\n\
               is judged five minutes at a time, or an agent's turn at its end, and an alert is\n\
               reviewed as soon as it is raised.",
        shown: Some("To see it catch an attack, run `tangent simulate`."),
        no_notify,
    })
    .await
}

/// Prints one confirmation line once the pipeline (or Mac sensor, after
/// `sudo`) is live, so the terminal is not left blank after startup, and
/// marks `status.json` as watching.
struct Ready {
    target: &'static str,
    message: &'static str,
    printed: AtomicBool,
    status: Option<Tracker>,
    /// Why AWS gave no credentials, as its own client last warned: the
    /// request that then fails says only that something did.
    credentials: std::sync::Mutex<Option<String>>,
    /// Whether AWS's client said it could not read this Mac's trusted
    /// certificates when it was built, and whether this process has been
    /// asked to stop for it.
    no_roots: AtomicBool,
    starting_over: AtomicBool,
    /// The models that are down, each with why as the status says it: the
    /// judge's is the error alone, and another's names its node.
    down: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl Ready {
    fn for_config(config: &Path, status: Option<Tracker>) -> Self {
        let has_mac = Config::load(config).is_ok_and(|loaded| {
            loaded
                .config
                .sources
                .values()
                .any(|s| matches!(s, SourceConfig::Macos(_)))
        });
        if has_mac {
            Self {
                target: "tangent_runtime::sources::macos",
                message: "the sensor is started",
                printed: AtomicBool::new(false),
                status,
                credentials: std::sync::Mutex::new(None),
                no_roots: AtomicBool::new(false),
                starting_over: AtomicBool::new(false),
                down: Default::default(),
            }
        } else {
            Self {
                target: "tangent_runtime",
                message: "pipeline started",
                printed: AtomicBool::new(false),
                status,
                credentials: std::sync::Mutex::new(None),
                no_roots: AtomicBool::new(false),
                starting_over: AtomicBool::new(false),
                down: Default::default(),
            }
        }
    }
}

impl Ready {
    /// Says in the status why the model `said` names does not answer, which
    /// is `why`, and what its request was refused for when that is its
    /// credentials. A request sent once, as a model's check is, is not
    /// tried again, so this is where it is said.
    fn is_down(&self, status: &Tracker, said: &Said, why: &str) {
        let credentials = self.credentials.lock().unwrap().clone();
        let why = match said.node.as_str() {
            "judge" => why.to_string(),
            node => format!("{node}: {why}"),
        };
        let mut down = self.down.lock().unwrap();
        down.insert(said.model.clone(), why);
        status.set_down(down.values().next().cloned());
        // A refusal is one of the things the models that are down say
        // now: a model refused before that now fails another way is not
        // still said to be refused. The certificates' message is not a
        // model's, and stays.
        if !self.starting_over.load(Ordering::Relaxed) {
            status.set_refused(
                down.values()
                    .find_map(|why| refused(why, credentials.as_deref())),
            );
        }
    }
}

struct MessageMatches {
    want: &'static str,
    matched: bool,
}

impl tracing::field::Visit for MessageMatches {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" && value == self.want {
            self.matched = true;
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" && format!("{value:?}") == self.want {
            self.matched = true;
        }
    }
}

/// Every field of an event, as text, and the node it names.
#[derive(Default)]
struct Said {
    message: String,
    node: String,
    model: String,
    all: String,
}

impl tracing::field::Visit for Said {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "message" => self.message = value.to_string(),
            "node" => self.node = value.trim_matches('"').to_string(),
            "model" => self.model = value.trim_matches('"').to_string(),
            _ => {}
        }
        self.all.push_str(value);
        self.all.push(' ');
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

/// What the runtime logs each time a model's request fails and is tried
/// again, before the error.
const TRIED_AGAIN: &str = "inference failed, retrying";

/// What the runtime logs when a request finds a model down, before how
/// often it is tried and the error, and when one finds it answering again.
const DOWN: &str = "the model is down: ";
const ANSWERS_AGAIN: &str = "the model answers again";

/// What the runtime logs for each request a model that is down did not
/// answer, before the error: what the model said to the one request a
/// minute that tries it, or, for every other, only that it is down.
const HELD: &str = "the model was not reached, and the records are held to be asked again: ";
const NOT_TRIED: &str = "the model is down, and is tried again every";

/// What to do about an AWS sign-in that has run out, for the profile the
/// watch signs in with.
fn sso_expired() -> String {
    let profile = std::env::var("AWS_PROFILE")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(|p| format!(" --profile {}", p.trim()))
        .unwrap_or_default();
    format!("Your AWS sign-in has expired. Run: aws sso login{profile}")
}

/// What a judge's request that is tried again was refused for, when it was
/// for its credentials: the error's own words, or what AWS's client warned
/// of just before an error that names nothing.
fn refused(error: &str, credentials: Option<&str>) -> Option<String> {
    if crate::status::looks_like_auth_error(error) {
        return Some(error.to_string());
    }
    error
        .contains("AWS keys")
        .then(|| credentials.map(str::to_string))
        .flatten()
}

/// What AWS's client warns of when macOS would not give it the trusted
/// certificates as it was built, which now and then it does not to a process
/// launchd has just started. The client is built once: it then trusts no
/// server for as long as the process runs, its sign-in included, and every
/// request fails with an issuer it does not know.
const NO_ROOTS: &str = "native root CA certificate loading errors";
const NO_ISSUER: &str = "UnknownIssuer";

/// How long after starting over for its certificates a watch does not do
/// it again: a Mac that never gives them is not started over and over.
const STARTS_OVER_ONCE_IN: Duration = Duration::from_secs(600);

/// Whether this watch may start over for its certificates, which it marks
/// by the file it leaves: not within [`STARTS_OVER_ONCE_IN`] of the last.
fn may_start_over() -> bool {
    let mark = std::env::temp_dir().join("tangent-watch-no-roots");
    let lately = std::fs::metadata(&mark)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|since| since < STARTS_OVER_ONCE_IN);
    if lately {
        return false;
    }
    std::fs::write(&mark, b"").is_ok()
}

/// An event's message, as text.
struct Message(String);

impl tracing::field::Visit for Message {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_string();
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

/// What the runtime logs when the Mac's source ends on an error, before the
/// error itself. The runtime goes on without a source that failed, which is
/// right for one audit log of several and not for the one thing a Mac's
/// watch reads.
const NO_SENSOR: &str = "macos source error: ";

/// Asks this process to stop as a signal would, so what waits for a model
/// is saved, and again a moment later, which ends the requests under way.
fn stop_this_process() {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "kill -TERM \"$0\"; sleep 2; kill -TERM \"$0\" 2>/dev/null",
                &std::process::id().to_string(),
            ])
            .stdin(std::process::Stdio::null())
            .spawn();
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Ready {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        // A watch tangent keeps the status of ends when its sensor does:
        // status.json says why, which is how the menu bar and `tangent up`
        // come to ask for Full Disk Access, and launchd starts it again.
        if let Some(status) = &self.status {
            let meta = event.metadata();
            // The judge tries a refused request for minutes before it
            // answers with an error, and until then nothing is judged: the
            // status says why while it tries. Its answer, when one comes,
            // clears it (`Follow`). The reviewer gives up within a few
            // tries, and its answer says it.
            if *meta.level() == tracing::Level::WARN {
                if meta.target().starts_with("aws_smithy_http_client") {
                    let mut said = Said::default();
                    event.record(&mut said);
                    if said.all.contains(NO_ROOTS) {
                        self.no_roots.store(true, Ordering::Relaxed);
                    }
                    return;
                }
                if meta.target().starts_with("aws_config") {
                    let mut said = Said::default();
                    event.record(&mut said);
                    // The client that could not read the certificates
                    // trusts no server until the process is a new one:
                    // launchd starts that, and what waits for the model is
                    // held for it. Once, and then it is only said.
                    if self.no_roots.load(Ordering::Relaxed)
                        && said.all.contains(NO_ISSUER)
                        && !self.starting_over.swap(true, Ordering::Relaxed)
                    {
                        if may_start_over() {
                            status.set_refused(Some(
                                "macOS did not give the watcher its trusted certificates. Starting it again…".to_string(),
                            ));
                            stop_this_process();
                        } else {
                            status.set_refused(Some(
                                "macOS will not give the watcher its trusted certificates, so no model is reached. Run: tangent up".to_string(),
                            ));
                        }
                        return;
                    }
                    if said.all.to_ascii_lowercase().contains("token has expired") {
                        *self.credentials.lock().unwrap() = Some(sso_expired());
                    }
                    return;
                }
                if meta.target() == "tangent_runtime::inference::model" {
                    let mut said = Said::default();
                    event.record(&mut said);
                    // the error is what follows the last "tries it: "
                    if let Some(rest) = said.message.strip_prefix(DOWN) {
                        let why = rest.split_once("tries it: ").map_or(rest, |(_, e)| e);
                        self.is_down(status, &said, why);
                    }
                    if said.node == "judge" {
                        if let Some((_, error)) = said
                            .message
                            .strip_prefix(TRIED_AGAIN)
                            .and_then(|rest| rest.split_once(": "))
                        {
                            let credentials = self.credentials.lock().unwrap().clone();
                            if let Some(why) = refused(error, credentials.as_deref()) {
                                status.set_refused(Some(why));
                            }
                        }
                    }
                    return;
                }
                // A model that is down is tried once a minute, and need
                // not say then what it said first: AWS refuses an account
                // it is still verifying, and then, verified, one it does
                // not serve the model. What it says now is what is said.
                if meta.target() == "tangent_runtime::inference" {
                    let mut said = Said::default();
                    event.record(&mut said);
                    if let Some(why) = said.message.strip_prefix(HELD) {
                        if !why.starts_with(NOT_TRIED) && !said.model.is_empty() {
                            self.is_down(status, &said, why);
                        }
                    }
                    return;
                }
            }
            if meta.target() == "tangent_runtime::inference::model"
                && *meta.level() == tracing::Level::INFO
            {
                let mut said = Said::default();
                event.record(&mut said);
                if said.message == ANSWERS_AGAIN {
                    let mut down = self.down.lock().unwrap();
                    down.remove(&said.model);
                    status.set_down(down.values().next().cloned());
                }
            }
            if meta.target() == "tangent_runtime::inference"
                && *meta.level() == tracing::Level::INFO
            {
                let mut said = Message(String::new());
                event.record(&mut said);
                if said.0 == tangent_runtime::inference::CHECKED {
                    status.set_answering();
                }
            }
            if meta.target() == "tangent_runtime::dag" && *meta.level() == tracing::Level::ERROR {
                let mut said = Message(String::new());
                event.record(&mut said);
                if let Some(why) = said.0.strip_prefix(NO_SENSOR) {
                    status.set_error(why);
                    stop_this_process();
                }
                return;
            }
        }
        if self.printed.load(Ordering::Relaxed) || event.metadata().target() != self.target {
            return;
        }
        let mut check = MessageMatches {
            want: self.message,
            matched: false,
        };
        event.record(&mut check);
        if check.matched && !self.printed.swap(true, Ordering::SeqCst) {
            if let Some(status) = &self.status {
                status.set_watching();
            }
            println!("Started. Activity will show up here.");
        }
    }
}

/// A review as it goes: each turn the runtime tells of a traced conversation
/// (`tangent_runtime::inference::TRACE`), a line in `agent.ndjson` with the
/// time, which the app reads a review in progress from. The reviews keep
/// their own turns, so the file starts over once it is large.
struct Told(Mutex<std::fs::File>);

const TOLD: &str = "agent.ndjson";
const TOLD_MOST: u64 = 8 << 20;

impl Told {
    fn in_dir(dir: &Path) -> Option<Self> {
        let path = dir.join(TOLD);
        let large = std::fs::metadata(&path).is_ok_and(|m| m.len() > TOLD_MOST);
        OpenOptions::new()
            .create(true)
            .append(!large)
            .write(true)
            .truncate(large)
            .open(path)
            .ok()
            .map(|file| Self(Mutex::new(file)))
    }
}

/// A told turn with its time, as its line; None when it is not JSON.
fn told(line: &str, at: &str) -> Option<String> {
    let mut line: serde_json::Value = serde_json::from_str(line).ok()?;
    line.as_object_mut()?.insert("ts".into(), at.into());
    Some(format!("{line}\n"))
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Told {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() != tangent_runtime::inference::TRACE {
            return;
        }
        struct Line(String);
        impl tracing::field::Visit for Line {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "line" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut line = Line(String::new());
        event.record(&mut line);
        if let Some(line) = told(&line.0, &crate::status::now_rfc3339()) {
            use std::io::Write as _;
            if let Ok(mut file) = self.0.lock() {
                let _ = file.write_all(line.as_bytes());
            }
        }
    }
}

/// Routes runtime logs to `watch.log` in `dir` (info+) and only errors to
/// stderr, when `RUST_LOG` was not set (otherwise `main` already initialized
/// stderr tracing and `try_init` is a no-op).
fn init_logging(dir: &Path, ready: Option<Ready>) -> Option<PathBuf> {
    if std::env::var_os("RUST_LOG").is_some() {
        return None;
    }
    let path = dir.join("watch.log");
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(EnvFilter::new("error"));
    let file_layer = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()
        .map(|file| {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(Mutex::new(file))
                // a traced turn is `agent.ndjson`'s ([`Told`])
                .with_filter(EnvFilter::new(format!(
                    "info,{}=off",
                    tangent_runtime::inference::TRACE
                )))
        });
    let logged = file_layer.is_some();
    let _ = tracing_subscriber::registry()
        .with(stderr)
        .with(file_layer)
        .with(Told::in_dir(dir))
        .with(ready)
        .try_init();
    logged.then_some(path)
}

/// Writes the pipeline to its directory, fetches what it needs, says what
/// it is, and runs it there until a signal, saying what it finds.
async fn start(pipeline: Pipeline) -> Result<()> {
    let dir = data_dir(pipeline.what)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let _held = hold(&dir)?;
    let status = Tracker::start(&dir, pipeline.mode, &pipeline.models);
    init::place(&dir, &pipeline.files)?;
    // A sink's path is read against the directory tangent runs in, and the
    // file's are its own: the lake, the alerts and their reviews.
    std::env::set_current_dir(&dir).with_context(|| format!("entering {}", dir.display()))?;
    let config = dir.join("tangent.yaml");
    let log = init_logging(&dir, Some(Ready::for_config(&config, Some(status.clone()))));
    if let Err(e) = fetch::missing(&config).await {
        status.set_error(&format!("{e:#}"));
        return Err(e);
    }
    // what the enrichment tables read: an address's country and owner
    crate::tables::fetch(&dir.join("data")).await;
    if pipeline.server == Server::Magnitude {
        let root = local::root()?;
        let missing = local::missing(&root);
        if !missing.nothing() {
            if !init::ask_to_fetch(&missing, &root) {
                let msg = "the model is not on this Mac, so there is nothing to judge with: `tangent model fetch` downloads it";
                status.set_error(msg);
                bail!("{msg}");
            }
            if let Err(e) = local::fetch(&root).await {
                status.set_error(&format!("{e:#}"));
                return Err(e);
            }
        }
    }

    println!("\n{}", pipeline.said.join("\n"));
    println!(
        "\nEach alert is said here as the judge marks it, and each review as it is written: {}",
        pipeline.pace
    );
    println!(
        "They are kept, with the pipeline and its lake, in {}",
        dir.display()
    );
    if let Some(log) = log {
        println!(
            "Runtime log: {} (set RUST_LOG=info for verbose terminal logs).",
            log.display()
        );
    }
    let notifier = match notify::app(&config, pipeline.no_notify).await {
        Some(app) => Notifier::start(app).await,
        None => None,
    };
    if notifier.is_some() {
        println!(
            "A review that upholds an alert is a notification on this Mac too, once you allow Tangent's (--no-notify shows none)."
        );
    }
    if let Some(shown) = pipeline.shown {
        println!("{shown}");
    }
    println!("Ctrl-C stops it.\n");

    following(
        &dir,
        &config,
        RuntimeOptions::default(),
        notifier,
        Some(status),
    )
    .await
}

/// `tangent watch --config`: the owner's config, run where they are.
pub async fn config(config: PathBuf, once: bool, no_notify: bool) -> Result<()> {
    let config = config.canonicalize().unwrap_or(config);
    // A sink's path is read against the directory tangent runs in.
    let dir = std::env::current_dir().context("reading the directory this runs in")?;
    let ready = (!once).then(|| Ready::for_config(&config, None));
    let log = init_logging(&dir, ready);
    fetch::missing(&config).await?;
    let notifier = match notify::app(&config, no_notify).await {
        Some(app) => Notifier::start(app).await,
        None => None,
    };
    if !once {
        if let Some(log) = log {
            println!(
                "Watching {}. Runtime log: {} (Ctrl-C stops it).\n",
                config.display(),
                log.display()
            );
        }
    }
    let opts = RuntimeOptions {
        once,
        ..Default::default()
    };
    following(&dir, &config, opts, notifier, None).await
}

/// How long the pipeline's review plugin holds an alert before starting the
/// reviewer (`expire_after_ms` on `macos_review` or `review`), so `Follow`
/// can tell the user when a queued review will begin.
fn review_wait(config: &Path) -> Option<Duration> {
    let cfg = Config::load(config).ok()?.config;
    let plugin = cfg
        .plugins
        .get("macos_review")
        .or_else(|| cfg.plugins.get("review"))?;
    Some(Duration::from_millis(plugin.expire_after_ms))
}

/// `tangent status --follow`: says what the watch running in `dir` finds as
/// it finds it, in the lines that watch would say at a terminal of its own,
/// until a signal. It is another process than the watch, and reads what the
/// watch writes there: it keeps no status, shows no notification (the watch
/// shows its own), and stopping it stops nothing.
pub async fn follow(dir: &Path) -> Result<()> {
    println!("\nFollowing what the watcher finds. Ctrl-C stops following; the watcher goes on.");
    let wait = review_wait(&dir.join("tangent.yaml"));
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let said = tokio::spawn(Follow::new(dir, None, wait, None).run(stopped));
    signalled().await;
    let _ = stop.send(());
    let _ = said.await;
    Ok(())
}

/// Runs `config` until it ends or a signal, saying what it writes in
/// `dir`, the directory it runs in, and showing through `notifier`, when
/// there is one, the reviews that are notifications.
async fn following(
    dir: &Path,
    config: &PathBuf,
    opts: RuntimeOptions,
    notifier: Option<Notifier>,
    status: Option<Tracker>,
) -> Result<()> {
    let wait = review_wait(config);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let said = tokio::spawn(Follow::new(dir, notifier, wait, status.clone()).run(stopped));
    tokio::spawn(async {
        if signalled().await {
            println!(
                "Stopping: the requests a model already has are waited for, and what was waiting is saved for the next start. Ctrl-C again ends them."
            );
        }
    });
    let ran = tangent_runtime::run(config, opts).await;
    let _ = stop.send(());
    let _ = said.await;
    if let Some(status) = status {
        match (&ran, status.failed()) {
            // The sensor ended it: the status says why already, and the
            // exit is a failure, so launchd starts it again.
            (_, Some(why)) => bail!("{why}"),
            (Ok(()), None) => status.set_stopped(),
            (Err(e), None) => status.set_error(&format!("{e:#}")),
        }
    }
    ran
}

/// Waits for the signal that stops the pipeline, which the runtime hears
/// too. False when this process cannot listen for one.
async fn signalled() -> bool {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            return false;
        };
        tokio::select! {
            got = tokio::signal::ctrl_c() => got.is_ok(),
            _ = term.recv() => true,
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_told_turn_is_a_line_with_its_time() {
        let line = told(r#"{"kind":"turn","trace":"501|w"}"#, "2026-11-28T12:00:00Z").unwrap();
        let read: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(read["ts"], "2026-11-28T12:00:00Z");
        assert_eq!(read["trace"], "501|w");
        assert!(line.ends_with('\n'));
        assert!(told("not json", "t").is_none());
    }

    #[test]
    fn a_judge_tried_again_says_why_only_when_it_is_its_credentials() {
        let sso = "Your AWS sign-in has expired. Run: aws sso login --profile prod";
        let vague = "HttpError: Http client error: An unexpected error occurred. Verify Internet connection or AWS keys";
        assert_eq!(refused(vague, Some(sso)).as_deref(), Some(sso));
        assert_eq!(refused(vague, None), None, "it may be the network");
        assert_eq!(
            refused("status 403 Forbidden: INVALID_PAYMENT_INSTRUMENT", None).as_deref(),
            Some("status 403 Forbidden: INVALID_PAYMENT_INSTRUMENT")
        );
        assert_eq!(refused("request timed out after 90s", Some(sso)), None);
    }
    use crate::init::Provider;

    fn vars(vars: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            let (_, value) = vars.iter().find(|(n, _)| *n == name)?;
            Some(OsString::from(value))
        }
    }

    /// The pipeline is kept under the data directory, XDG's or the home's,
    /// by what is watched.
    /// What AWS said to someone's new account, in the order it said it: it
    /// refused the models' checks while it verified the account, before the
    /// sensor had started, and a minute later refused the judge's model to
    /// the account outright. The status says each while it is so.
    #[test]
    fn what_a_model_that_is_down_says_now_is_what_the_status_says() {
        use tracing_subscriber::layer::SubscriberExt;
        let dir = tempfile::tempdir().unwrap();
        let status = Tracker::start(dir.path(), "hosted", "Claude Haiku 5.5 + Sonnet 5");
        let ready = Ready {
            target: "tangent_runtime::sources::macos",
            message: "the sensor is started",
            printed: AtomicBool::new(false),
            status: Some(status),
            credentials: std::sync::Mutex::new(None),
            no_roots: AtomicBool::new(false),
            starting_over: AtomicBool::new(false),
            down: Default::default(),
        };
        let said = || {
            let status = crate::status::read(dir.path()).unwrap();
            (
                status.auth_error.unwrap_or_default(),
                status.model_down.unwrap_or_default(),
            )
        };
        const VERIFYING: &str =
            "ProviderResponseError: status 403 Forbidden: Your account is currently being verified.";
        const NOT_SERVED: &str = "ProviderResponseError: status 403 Forbidden: \
             anthropic.claude-haiku-5-5 is not available for this account.";
        tracing::subscriber::with_default(tracing_subscriber::registry().with(ready), || {
            tracing::warn!(
                target: "tangent_runtime::inference::model",
                node = "judge",
                model = "judge",
                "the model is down: requests to it fail at once, and one every 60 s tries it: {VERIFYING}"
            );
            tracing::info!(target: "tangent_runtime::sources::macos", "the sensor is started");
            assert_eq!(
                said(),
                (VERIFYING.to_string(), VERIFYING.to_string()),
                "once watching"
            );

            // a request that was not sent says nothing of the model
            tracing::warn!(
                target: "tangent_runtime::inference",
                node = "judge",
                model = "judge",
                records = 2,
                "{HELD}{NOT_TRIED} 60 s"
            );
            assert_eq!(said().0, VERIFYING);

            tracing::warn!(
                target: "tangent_runtime::inference",
                node = "judge",
                model = "judge",
                records = 2,
                "{HELD}{NOT_SERVED}"
            );
            assert_eq!(said(), (NOT_SERVED.to_string(), NOT_SERVED.to_string()));

            // refused no longer, and down another way: the refusal is gone
            const TIMED_OUT: &str = "the request timed out after 60 s";
            tracing::warn!(
                target: "tangent_runtime::inference",
                node = "judge",
                model = "judge",
                records = 2,
                "{HELD}{TIMED_OUT}"
            );
            assert_eq!(said(), (String::new(), TIMED_OUT.to_string()));
        });
    }

    #[test]
    fn the_pipeline_is_kept_in_the_data_directory() {
        let both = vars(&[("XDG_DATA_HOME", "/x/data"), ("HOME", "/home/me")]);
        assert_eq!(
            home("cloud", both).unwrap(),
            PathBuf::from("/x/data/tangent/cloud")
        );
        for xdg in ["", "relative/data"] {
            let home_only = move |name: &str| match name {
                "XDG_DATA_HOME" => Some(OsString::from(xdg)),
                "HOME" => Some(OsString::from("/home/me")),
                _ => None,
            };
            assert_eq!(
                home("cloud", home_only).unwrap(),
                PathBuf::from("/home/me/.local/share/tangent/cloud"),
                "XDG_DATA_HOME={xdg:?}"
            );
        }
        let e = home("cloud", vars(&[])).unwrap_err().to_string();
        assert!(e.contains("XDG_DATA_HOME") && e.contains("HOME"), "{e}");
    }

    /// A variable the file reads with nothing to fall back on is needed,
    /// and one with a default is not: on Bedrock with CloudTrail,
    /// AWS_PROFILE falls back to `default`, and nothing is missing.
    #[test]
    fn a_variable_with_no_default_is_needed() {
        let okta = Choices::new(
            vec![Source::Okta],
            Server::Hosted(Provider::Anthropic),
            None,
        );
        let names = |missing: Vec<(&'static str, &'static str)>| -> Vec<&'static str> {
            missing.into_iter().map(|(var, _)| var).collect()
        };
        assert_eq!(
            names(unset(&okta.config(), &okta.needs(), vars(&[]))),
            ["ANTHROPIC_API_KEY", "OKTA_ORG_URL", "OKTA_API_TOKEN"]
        );
        let some = vars(&[("ANTHROPIC_API_KEY", "k"), ("OKTA_ORG_URL", "  ")]);
        assert_eq!(
            names(unset(&okta.config(), &okta.needs(), some)),
            ["OKTA_ORG_URL", "OKTA_API_TOKEN"],
            "a blank value is none"
        );
        let aws = Choices::new(
            vec![Source::Cloudtrail],
            Server::Hosted(Provider::Bedrock),
            None,
        );
        assert!(!aws.needs().is_empty());
        assert!(unset(&aws.config(), &aws.needs(), vars(&[])).is_empty());
    }

    /// A directory is one watch's at a time.
    #[test]
    fn a_directory_is_held_by_one_watch() {
        let dir = tempfile::tempdir().unwrap();
        let held = hold(dir.path()).unwrap();
        let e = hold(dir.path()).unwrap_err().to_string();
        assert!(e.contains("another tangent watch"), "{e}");
        drop(held);
        hold(dir.path()).unwrap();
    }
}
