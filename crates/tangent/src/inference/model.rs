//! A model, as an entry under `models` describes it: the client that reaches
//! it, and the limits every node that names it shares.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use parking_lot::Mutex;
use rig_core::completion::request::CompletionRequest;
use rig_core::completion::{CompletionResponse, FinishReason};
use rig_core::operation::Completion;
use rig_core::providers::openai::{OpenAIConfig, Route};
use rig_core::DynModel;
use secrecy::ExposeSecret;
use tangent_shared::models::{ModelConfig, DEFAULT_URL};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::stop::Stop;

/// The tokens of one request: `input` is the part of the prompt neither read
/// from the server's cache nor written to it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Tokens {
    pub input: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub output: u64,
}

impl Tokens {
    pub fn all(&self) -> u64 {
        self.input + self.cache_read + self.cache_write + self.output
    }
}

pub struct Model {
    pub name: Arc<str>,
    pub cfg: ModelConfig,
    client: DynModel<Completion>,
    /// Reusable HTTP client for direct SSE streaming on urgent local requests.
    http: reqwest::Client,
    /// `fallback`, reached as this model is: who is asked what it declines.
    fallback: Option<(Arc<str>, DynModel<Completion>)>,
    /// `concurrency` places: requests in flight to this model, from every
    /// node that names it.
    places: Arc<Mutex<Places>>,
    /// The run's stop: once it is finishing, a request sent is not sent
    /// again, and the nodes send no new one.
    stop: Stop,
    /// Whether its last request ended [`Unreached`]. While it is, a
    /// request to it fails at once, and one each `tried_every` is let
    /// through to try it ([`Self::admit`]).
    down: std::sync::atomic::AtomicBool,
    /// When it was last tried while down.
    probed: parking_lot::Mutex<Option<std::time::Instant>>,
    /// How often it is tried while down, in milliseconds.
    tried_every: std::sync::atomic::AtomicU64,
}

/// How often a model that is down is tried.
const TRIED_EVERY: Duration = Duration::from_secs(60);

/// What becomes of a request, by whether its model is down.
enum Admit {
    /// The model is not known to be down: asked, with its retries.
    Asked,
    /// The model is down and this is the request that tries it: once.
    Tries,
    /// The model is down and was tried a moment ago: not sent.
    Refused,
}

/// A request that got no answer to read, for a reason another time may not
/// have: the model was not reached in any of its tries, or would not serve
/// the key it was asked with.
#[derive(Debug)]
pub struct Unreached(pub String);

impl std::fmt::Display for Unreached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreached {}

/// Whether a server's error is a refusal of the key, and not of the
/// request: a 401 or a 403, or a key it does not know. The same request is
/// served once that is mended.
pub fn refuses_the_key(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    [
        "401",
        "403",
        "unauthorized",
        "forbidden",
        "authentication",
        "invalid_api_key",
        "incorrect api key",
    ]
    .iter()
    .any(|needle| e.contains(needle))
}

/// A background request cancelled in flight so an urgent live stop could take
/// the model's GPU slot immediately; the caller drops its place and re-queues.
#[derive(Debug)]
pub struct Preempted;

impl std::fmt::Display for Preempted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("background inference preempted by urgent request")
    }
}

impl std::error::Error for Preempted {}

/// A model's places, and who waits for one. Priority order is strict:
/// `urgent` (live freezes/stops) > `turns` (interactive reviewer turns) >
/// `requests` (background session summaries). When an `urgent` request arrives
/// and no slot is free, it cancels one in-flight background request so the GPU
/// is handed over within one prefill/decode step instead of waiting behind a
/// multi-second background batch.
struct Places {
    free: usize,
    urgent: VecDeque<oneshot::Sender<Place>>,
    turns: VecDeque<oneshot::Sender<Place>>,
    /// Background waiters: `(sender, cancellable)`.
    requests: VecDeque<(oneshot::Sender<Place>, bool)>,
    /// Active cancellable background slots: `(id, cancel_token)`.
    active_bg: Vec<(u64, CancellationToken)>,
    next_bg_id: u64,
}

impl Places {
    fn register_bg(&mut self) -> (u64, CancellationToken) {
        self.next_bg_id += 1;
        let id = self.next_bg_id;
        let tok = CancellationToken::new();
        self.active_bg.push((id, tok.clone()));
        (id, tok)
    }
}

/// One of a model's places, held while a request is out and given on when
/// dropped.
pub struct Place {
    places: Option<Arc<Mutex<Places>>>,
    bg_id: Option<u64>,
    cancel: CancellationToken,
}

impl Place {
    fn new(places: Arc<Mutex<Places>>, bg_id: Option<u64>, cancel: CancellationToken) -> Self {
        Self {
            places: Some(places),
            bg_id,
            cancel,
        }
    }

    /// Cancellation token fired when an urgent request preempts this background
    /// place. Never fires on `urgent`, `turn`, or uncancellable places.
    pub fn token(&self) -> &CancellationToken {
        &self.cancel
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let Some(places) = self.places.take() else {
            return;
        };
        let mut removed_bg = self.bg_id.take();
        loop {
            let (tx, bg_id, tok) = {
                let mut guard = places.lock();
                if let Some(id) = removed_bg.take() {
                    guard.active_bg.retain(|(bg, _)| *bg != id);
                }
                if let Some(tx) = guard.urgent.pop_front() {
                    (tx, None, CancellationToken::new())
                } else if let Some(tx) = guard.turns.pop_front() {
                    (tx, None, CancellationToken::new())
                } else if let Some((tx, cancellable)) = guard.requests.pop_front() {
                    if cancellable {
                        let (id, tok) = guard.register_bg();
                        (tx, Some(id), tok)
                    } else {
                        (tx, None, CancellationToken::new())
                    }
                } else {
                    guard.free += 1;
                    return;
                }
            };
            // Given whole, so one whose waiting ended after this gives it
            // on in its turn. One that ended before is not there to take
            // it: the place is still this one's to give.
            match tx.send(Place::new(Arc::clone(&places), bg_id, tok)) {
                Ok(()) => return,
                Err(mut unheld) => {
                    unheld.places = None;
                    removed_bg = unheld.bg_id.take();
                }
            }
        }
    }
}

/// Model `model` on the server `cfg` points at, behind rig's erased handle.
fn client(cfg: &ModelConfig, model: &str) -> Result<DynModel<Completion>> {
    // A server that takes no key is given "none". One that is set and empty
    // is "${MODEL_SERVER_KEY}" unset: said here, not by a 401 on every record.
    let key = match cfg.api_key.as_ref().map(|k| k.expose_secret()) {
        None => "none",
        Some(k) if k.trim().is_empty() => bail!(
            "`api_key` is empty: is the variable it names, e.g. \"${{MODEL_SERVER_KEY}}\", set? \
             A server that takes no key needs no `api_key`"
        ),
        Some(k) => k,
    };
    Ok(OpenAIConfig::new(key)
        .with_base_url(
            cfg.url
                .as_deref()
                .unwrap_or(DEFAULT_URL)
                .trim_end_matches('/'),
        )
        .with_route(Route::Chat)
        .client()
        .chat(model)
        .erase())
}

impl Model {
    pub fn new(name: &Arc<str>, cfg: ModelConfig, stop: Stop) -> Result<Self> {
        let client = client(&cfg, &cfg.model)?;
        let fallback = match cfg.fallback.as_deref().map(str::trim) {
            Some("") => {
                bail!("`fallback` is empty: it names the model asked what this one declines")
            }
            Some(id) => Some((Arc::from(id), self::client(&cfg, id)?)),
            None => None,
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .build()?;
        let places = Arc::new(Mutex::new(Places {
            free: cfg.concurrency.max(1),
            urgent: VecDeque::new(),
            turns: VecDeque::new(),
            requests: VecDeque::new(),
            active_bg: Vec::new(),
            next_bg_id: 0,
        }));
        tracing::info!(model = %name, id = %cfg.model, "model ready");
        Ok(Self {
            name: Arc::clone(name),
            cfg,
            client,
            http,
            fallback,
            places,
            stop,
            down: std::sync::atomic::AtomicBool::new(false),
            probed: parking_lot::Mutex::new(None),
            tried_every: std::sync::atomic::AtomicU64::new(TRIED_EVERY.as_millis() as u64),
        })
    }

    /// Whether the last request to it ended [`Unreached`].
    pub fn down(&self) -> bool {
        self.down.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn every(&self) -> Duration {
        Duration::from_millis(self.tried_every.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Whether a request sent now would be asked of the model: it is not
    /// down, or it is and is due to be tried. Records held for it wait
    /// until then rather than be refused and held again.
    pub fn takes(&self) -> bool {
        !self.down() || (*self.probed.lock()).is_none_or(|at| at.elapsed() >= self.every())
    }

    /// What becomes of a request now. A model that is down is not asked by
    /// everything that reaches it, each waiting out its retries: a worker
    /// would stand at a dead model for a minute a record, and the pipeline
    /// behind it with it. One request each `tried_every` tries it, once,
    /// and the rest fail at once, as unreached as the last that was sent.
    fn admit(&self) -> Admit {
        if !self.down() {
            return Admit::Asked;
        }
        let mut probed = self.probed.lock();
        if probed.is_some_and(|at| at.elapsed() < self.every()) {
            return Admit::Refused;
        }
        *probed = Some(std::time::Instant::now());
        Admit::Tries
    }

    /// Sets how often it is tried while down.
    #[cfg(test)]
    pub fn tried_every(&self, every: Duration) {
        self.tried_every.store(
            every.as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    pub fn stop(&self) -> &Stop {
        &self.stop
    }

    /// OpenAI-compatible `/chat/completions` endpoint URL for direct SSE
    /// streaming on urgent live stops.
    pub fn chat_completions_url(&self) -> String {
        let base = self
            .cfg
            .url
            .as_deref()
            .unwrap_or(DEFAULT_URL)
            .trim_end_matches('/');
        format!("{base}/chat/completions")
    }

    /// Bearer key for direct HTTP requests to this model's server.
    pub fn bearer_key(&self) -> &str {
        self.cfg
            .api_key
            .as_ref()
            .map(|k| k.expose_secret())
            .unwrap_or("none")
    }

    /// Reusable HTTP client for direct SSE streaming on urgent local requests.
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Gate a direct streaming request through the model's `down` circuit
    /// breaker (mirroring [`Self::ask`]).
    pub(crate) fn stream_admit(&self) -> Result<()> {
        match self.admit() {
            Admit::Asked | Admit::Tries => Ok(()),
            Admit::Refused => Err(anyhow::Error::new(Unreached(format!(
                "the model is down, and is tried again every {} s",
                self.every().as_secs().max(1)
            )))),
        }
    }

    /// Mark the model healthy after a direct streaming request succeeded.
    pub(crate) fn stream_answered(&self, node: &str) {
        if self.down.swap(false, std::sync::atomic::Ordering::Relaxed) {
            tracing::info!(node, model = %self.name, "the model answers again");
        }
    }

    /// Whether this model runs on the local machine (`serve` configured or
    /// loopback/unspecified host URL), where single-GPU head-of-line blocking matters.
    pub fn is_local(&self) -> bool {
        if self.cfg.serve.is_some() {
            return true;
        }
        let url = self.cfg.url.as_deref().unwrap_or(DEFAULT_URL);
        let after_scheme = url.split("://").nth(1).unwrap_or(url);
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        host.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
    }

    /// One of the model's `concurrency` places for a background request,
    /// preemptible by [`Self::urgent`] unless the model is currently down (so
    /// down-model probes are never cancelled mid-probe).
    pub async fn place(&self) -> Place {
        self.place_bg(!self.down()).await
    }

    /// A background place that cannot be preempted (used after a chunk reaches
    /// its preemption limit so background work never starves).
    pub async fn place_uncancellable(&self) -> Place {
        self.place_bg(false).await
    }

    async fn place_bg(&self, cancellable: bool) -> Place {
        let given = {
            let mut places = self.places.lock();
            if places.free > 0 {
                places.free -= 1;
                if cancellable {
                    let (id, tok) = places.register_bg();
                    return Place::new(Arc::clone(&self.places), Some(id), tok);
                }
                return Place::new(Arc::clone(&self.places), None, CancellationToken::new());
            }
            let (give, given) = oneshot::channel();
            places.requests.push_back((give, cancellable));
            given
        };
        given
            .await
            .expect("whoever waits is given a place or is still in line")
    }

    /// One for a turn of a conversation, which takes the next that comes
    /// free ahead of the records' requests.
    pub async fn turn(&self) -> Place {
        self.wait_non_bg(|places| &mut places.turns, false).await
    }

    /// One for an urgent live request: jumps ahead of both `turns` and
    /// `requests`, and (for local models, when not shutting down) cancels one
    /// in-flight cancellable background request if all slots are busy so the
    /// GPU is handed over immediately.
    pub async fn urgent(&self) -> Place {
        let preempt = self.is_local() && !self.stop.finishing();
        self.wait_non_bg(|places| &mut places.urgent, preempt).await
    }

    async fn wait_non_bg(
        &self,
        line: impl FnOnce(&mut Places) -> &mut VecDeque<oneshot::Sender<Place>>,
        preempt_bg: bool,
    ) -> Place {
        let given = {
            let mut places = self.places.lock();
            if places.free > 0 {
                places.free -= 1;
                return Place::new(Arc::clone(&self.places), None, CancellationToken::new());
            }
            if preempt_bg {
                // Cancel the most recently started non-cancelled background slot.
                if let Some((_, tok)) = places
                    .active_bg
                    .iter()
                    .rev()
                    .find(|(_, tok)| !tok.is_cancelled())
                {
                    tok.cancel();
                }
            }
            let (give, given) = oneshot::channel();
            line(&mut places).push_back(give);
            given
        };
        given
            .await
            .expect("whoever waits is given a place or is still in line")
    }

    /// Like [`Self::send`], but aborts the in-flight request immediately (closing
    /// the socket so a local server frees the GPU) and returns [`Preempted`] if
    /// `cancel` fires before the reply arrives.
    pub async fn send_cancellable(
        &self,
        node: &str,
        request: CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse> {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(anyhow::Error::new(Preempted)),
            reply = self.send(node, request) => reply,
        }
    }

    /// One request's reply: the model's, or its `fallback`'s to a request
    /// the model declined (the reply says it was refused or filtered). The
    /// fallback is asked once, the same request with the same tries, and
    /// what it replies is the reply, a decline of its own included. A run
    /// that is stopping asks no one else.
    pub async fn send(&self, node: &str, request: CompletionRequest) -> Result<CompletionResponse> {
        let began = std::time::Instant::now();
        let reply = self.answer(node, request).await;
        if let Ok(reply) = &reply {
            let n = |of: Option<u64>| of.unwrap_or(0);
            let (read, write) = (
                n(reply.usage.cached_input_tokens),
                n(reply.usage.cache_creation_input_tokens),
            );
            let tokens = Tokens {
                // `input_tokens` is every token of the prompt
                input: n(reply.usage.input_tokens).saturating_sub(read + write),
                cache_read: read,
                cache_write: write,
                output: n(reply.usage.output_tokens),
            };
            crate::inference_took(node, began.elapsed().as_secs_f64(), &tokens);
        }
        reply
    }

    /// One request to find whether the model answers, as a run sends each
    /// model when it starts: a key the provider refuses or a server that is
    /// not there is then known before the first record needs it. It is
    /// sent once, and a model that does not answer it is down from then,
    /// as it is from any request that got no answer ([`Self::admit`]).
    pub async fn check(&self, node: &str, request: CompletionRequest) -> Result<()> {
        self.ask(&self.client, node, &request, true).await?;
        tracing::info!(node, model = %self.name, "the model answered its check");
        Ok(())
    }

    async fn answer(&self, node: &str, request: CompletionRequest) -> Result<CompletionResponse> {
        let reply = self.ask(&self.client, node, &request, false).await?;
        let declined = reply.finish_reason() == Some(FinishReason::ContentFilter);
        match &self.fallback {
            Some((id, second)) if declined && !self.stop.finishing() => {
                tracing::info!(
                    node, model = %self.name,
                    "{} declined the request, asking {id}", self.cfg.model
                );
                self.ask(second, node, &request, false).await
            }
            _ => Ok(reply),
        }
    }

    /// `request`'s reply from `client`. A request that got none (nothing
    /// within `timeout_ms`, a dropped connection, a 429, a 5xx) is sent
    /// again, `retries` times, a longer wait before each. One the provider
    /// would refuse the same way again (a key it rejects, a request it
    /// cannot read) is the error at once. So is every error of a request
    /// sent `once`.
    async fn ask(
        &self,
        client: &DynModel<Completion>,
        node: &str,
        request: &CompletionRequest,
        once: bool,
    ) -> Result<CompletionResponse> {
        let tries = match self.admit() {
            Admit::Asked => once,
            Admit::Tries => true,
            Admit::Refused => {
                return Err(anyhow::Error::new(Unreached(format!(
                    "the model is down, and is tried again every {} s",
                    self.every().as_secs().max(1)
                ))));
            }
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            let timeout = Duration::from_millis(self.cfg.timeout_ms);
            let (e, again) = match tokio::time::timeout(timeout, client.call(request.clone())).await
            {
                Ok(Ok(reply)) => {
                    if self.down.swap(false, std::sync::atomic::Ordering::Relaxed) {
                        tracing::info!(node, model = %self.name, "the model answers again");
                    }
                    return Ok(reply);
                }
                Ok(Err(e)) => (anyhow!("{e}"), e.is_retryable()),
                Err(_) => (anyhow!("no reply within {} ms", self.cfg.timeout_ms), true),
            };
            // A run that is stopping waits for the requests it sent, and
            // sends none again.
            // The request that tries a model that is down is sent once.
            if !again || tries || attempt > self.cfg.retries || self.stop.finishing() {
                // One that would be answered another time is told apart
                // from one the provider refuses for what it says.
                let said = format!("{e:#}");
                if again || refuses_the_key(&said) {
                    if !self.down.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        *self.probed.lock() = Some(std::time::Instant::now());
                        tracing::warn!(
                            node, model = %self.name,
                            "the model is down: requests to it fail at once, and one every {} s tries it: {said}",
                            self.every().as_secs().max(1)
                        );
                    }
                    return Err(anyhow::Error::new(Unreached(said)));
                }
                return Err(e);
            }
            let wait = Duration::from_secs(1 << (attempt - 1).min(6));
            tracing::warn!(
                node, model = %self.name,
                attempt,
                "inference failed, retrying in {wait:?}: {e:#}"
            );
            tokio::time::sleep(wait).await;
        }
    }
}
