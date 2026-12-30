use std::collections::BTreeMap;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

/// A model, as tangent reaches it: where it is served, which model, and how
/// hard it may be pushed. It is a model on a server of yours, which speaks
/// the OpenAI chat completions API (Magnitude, llama-server, mlx_lm.server,
/// Ollama, vLLM). An inference node names one (`model: <name>`) and holds
/// what is asked of it. Nodes that name the same entry share its
/// `concurrency`: a server that answers one request at a time is asked one
/// at a time, whoever asks, a conversation's turn before the request of a
/// node's records.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    /// Base URL of the server's chat completions API; [`DEFAULT_URL`] when
    /// unset.
    #[serde(
        default,
        deserialize_with = "some_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub url: Option<String>,

    /// The server's bearer token, where it asks for one, e.g.
    /// "${MODEL_SERVER_KEY}".
    #[serde(default, skip_serializing)]
    pub api_key: Option<SecretString>,

    /// Model id as the server knows it, e.g. `mlx-community/GLM-4.7-Flash-4bit`.
    pub model: String,

    /// Requests in flight at once to this model, from every node that names
    /// it and every worker together. Three unless it is written: a server
    /// that answers one at a time is given 1.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,

    /// A request past this is a failure; it also frees the concurrency slot it
    /// held. 30 s by default; a local model may need more.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,

    /// Attempts after the first for a request that got no reply (a timeout, a
    /// connection or server error), which back off 1 s, 2 s, 4 s, ..., and
    /// for one record's reply with no answer in it (no text, not JSON, an
    /// empty list). A reply to several records that answers none is asked
    /// again in halves instead.
    #[serde(default = "default_retries")]
    pub retries: u32,

    /// The model asked what this one declines: an id the same server knows,
    /// asked with the same key and limits. A request is declined when the
    /// reply says the model refused it or the server filtered it
    /// (`finish_reason: content_filter`);
    /// it is then sent once more, as it was, to this model, and that reply
    /// is the reply. Unset, a declined request is the node's error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,

    /// Its server, when tangent is to run it; unset when the server is
    /// someone else's to run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<ServeConfig>,
}

/// A model's server that tangent runs. It is started with the pipeline unless
/// something already answers at the model's `url`, nothing is read from a
/// source until it answers there, and it is stopped when tangent stops. One
/// that was already answering is left as it was found.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServeConfig {
    /// The program and its arguments, e.g.
    /// `[llama-server, -m, model.gguf, --port, "8080"]`.
    pub command: Vec<String>,

    /// Variables it is started with, beside tangent's own.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// Where a model that names no `url` is asked.
pub const DEFAULT_URL: &str = "http://localhost:8080/v1";

impl ModelConfig {
    /// Gives a model without a `url` the default, as the config shows it.
    pub fn default_url(&mut self) {
        if self.url.is_none() {
            self.url = Some(DEFAULT_URL.into());
        }
    }
}

/// A `url:` written but left empty is the empty string, as it was when
/// `url` was a `String`; only a `url` not written at all is unset.
fn some_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

const fn default_concurrency() -> usize {
    3
}
const fn default_timeout_ms() -> u64 {
    30_000
}
const fn default_retries() -> u32 {
    2
}
