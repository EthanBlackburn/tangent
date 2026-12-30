use std::path::{Path, PathBuf};
use std::sync::Arc;

use ahash::{HashMap, HashMapExt, HashSet, HashSetExt};
use anyhow::{Context, Result};

use serde_json::Value;
use wasmtime::component::{Component, Linker};
use wasmtime::{Engine, Store};
use wasmtime_wasi::{FsPerms, WasiCtxBuilder};

use crate::enrichment::Tables;
use crate::inference::Nodes;
use crate::state::{StateStore, PLUGIN_NS};
use crate::stop::Stop;
use crate::wasm::host::tangent::logs::{config, enrichment, lake, log, model, remote, state};
use crate::wasm::host::{HostEngine, Lake, Processor};
pub struct WasmEngine {
    engine: Engine,
    linker: Linker<HostEngine>,
    state: Arc<dyn StateStore>,
    /// `runtime.state.max_ttl_ms`, which each plugin's writes are held to.
    max_ttl_ms: u64,
    config: HashMap<Arc<str>, Arc<HashMap<String, Value>>>,
    /// Each plugin's state namespace: `PLUGIN_NS` unless configured otherwise.
    state_ns: HashMap<Arc<str>, Arc<str>>,
    /// The store of each plugin that has one of its own
    /// (`plugins.<name>.state_backend`): the same for every worker.
    own_state: HashMap<Arc<str>, Arc<dyn StateStore>>,
    /// Each plugin's data directory (`plugins.<name>.data`), seen by the
    /// guest read-only at `/data`.
    data: HashMap<Arc<str>, PathBuf>,
    /// Each plugin's tables for its `lake.query` (`plugins.<name>.tables`):
    /// where the sink each names keeps its records, and the sink.
    lake: HashMap<Arc<str>, Arc<Lake>>,
    /// The inference nodes plugins hold conversations with, and each
    /// plugin's own of them (`plugins.<name>.inference`).
    models: Nodes,
    plugin_models: HashMap<Arc<str>, Nodes>,
    /// The run's stop, for a model's turn.
    stop: Stop,
    /// The enrichment tables, loaded once for the process: every engine and
    /// every plugin instance holds the same ones.
    tables: Arc<Tables>,
    /// Plugins whose records go on unchanged when a call fails
    /// (`plugins.<name>.drop_on_error: false`).
    pass_on_error: HashSet<Arc<str>>,
    /// How many times a plugin's call is made (`plugins.<name>.attempts`),
    /// where it is more than once.
    attempts: HashMap<Arc<str>, usize>,
    disable_remote_calls: bool,
}

impl WasmEngine {
    pub fn new(
        state: Arc<dyn StateStore>,
        max_ttl_ms: u64,
        tables: Arc<Tables>,
        models: Nodes,
        stop: Stop,
        disable_remote_calls: bool,
    ) -> Result<Self> {
        let engine = tangent_shared::wasm_engine::build()?;
        let mut linker = Linker::<HostEngine>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
        log::add_to_linker::<HostEngine, HostEngine>(&mut linker, |host: &mut HostEngine| host)?;
        remote::add_to_linker::<HostEngine, HostEngine>(&mut linker, |host: &mut HostEngine| host)?;
        state::add_to_linker::<HostEngine, HostEngine>(&mut linker, |host: &mut HostEngine| host)?;
        config::add_to_linker::<HostEngine, HostEngine>(&mut linker, |host: &mut HostEngine| host)?;
        enrichment::add_to_linker::<HostEngine, HostEngine>(
            &mut linker,
            |host: &mut HostEngine| host,
        )?;
        lake::add_to_linker::<HostEngine, HostEngine>(&mut linker, |host: &mut HostEngine| host)?;
        model::add_to_linker::<HostEngine, HostEngine>(&mut linker, |host: &mut HostEngine| host)?;

        Ok(Self {
            engine,
            linker,
            state,
            max_ttl_ms,
            tables,
            disable_remote_calls,
            config: HashMap::new(),
            state_ns: HashMap::new(),
            data: HashMap::new(),
            own_state: HashMap::new(),
            lake: HashMap::new(),
            models,
            plugin_models: HashMap::new(),
            stop,
            pass_on_error: HashSet::new(),
            attempts: HashMap::new(),
        })
    }

    /// Gives plugin `name` a state store of its own, in place of the
    /// pipeline's.
    pub fn set_state(&mut self, name: &Arc<str>, store: Arc<dyn StateStore>) {
        self.own_state.insert(Arc::clone(name), store);
    }

    pub fn load_component(&self, loc: &Path) -> Result<Component> {
        Ok(Component::from_file(&self.engine, loc)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn load_precompiled(
        &mut self,
        name: Arc<str>,
        loc: &Path,
        cfg: HashMap<String, Value>,
        state_ns: Option<&str>,
        data: Option<&Path>,
        lake: Lake,
        models: &[Arc<str>],
        drop_on_error: bool,
    ) -> Result<Component> {
        // Read, not mapped from its file. Under macOS's hardened runtime, which
        // a notarized binary runs under, a process may not make an unsigned
        // file's pages executable whatever it is entitled to, and may its own
        // memory, with `allow-unsigned-executable-memory`.
        let code = std::fs::read(loc).with_context(|| format!("reading {}", loc.display()))?;
        let comp = unsafe { Component::deserialize(&self.engine, code)? };

        let ns: Arc<str> = state_ns.map_or_else(|| Arc::from(PLUGIN_NS), Arc::from);
        self.state_ns.insert(Arc::clone(&name), ns);
        if let Some(dir) = data {
            self.data.insert(Arc::clone(&name), dir.to_path_buf());
        }
        if !lake.tables.is_empty() {
            self.lake.insert(Arc::clone(&name), Arc::new(lake));
        }
        if !models.is_empty() {
            let own = models
                .iter()
                .filter_map(|m| self.models.get_key_value(m))
                .map(|(m, node)| (Arc::clone(m), Arc::clone(node)))
                .collect();
            self.plugin_models.insert(Arc::clone(&name), Arc::new(own));
        }
        if !drop_on_error {
            self.pass_on_error.insert(Arc::clone(&name));
        }
        self.config.insert(name, Arc::new(cfg));

        Ok(comp)
    }

    pub fn drops_on_error(&self, name: &str) -> bool {
        !self.pass_on_error.contains(name)
    }

    /// `name`'s calls are made up to `attempts` times.
    pub fn set_attempts(&mut self, name: &Arc<str>, attempts: usize) {
        if attempts > 1 {
            self.attempts.insert(Arc::clone(name), attempts);
        }
    }

    pub fn attempts(&self, name: &str) -> usize {
        self.attempts.get(name).copied().unwrap_or(1)
    }

    pub fn make_store(&self, component_name: &Arc<str>) -> Result<Store<HostEngine>> {
        let mut wasi = WasiCtxBuilder::new();
        wasi.inherit_stdout().inherit_stderr().inherit_env();
        if let Some(dir) = self.data.get(component_name) {
            // The plugin's data directory, read-only, at /data in the guest.
            wasi.preopened_dir(dir, "/data", FsPerms::ReadOnly)
                .map_err(anyhow::Error::from)
                .with_context(|| {
                    format!(
                        "opening data directory {} for plugin {component_name}",
                        dir.display()
                    )
                })?;
        }
        Ok(Store::new(
            &self.engine,
            HostEngine::new(
                wasi.build(),
                self.own_state
                    .get(component_name)
                    .map_or_else(|| self.state.clone(), Arc::clone),
                self.state_ns
                    .get(component_name)
                    .map_or_else(|| Arc::from(PLUGIN_NS), Arc::clone),
                self.max_ttl_ms,
                self.config.get(component_name).unwrap().clone(),
                Arc::clone(&self.tables),
                self.lake.get(component_name).cloned(),
                self.plugin_models
                    .get(component_name)
                    .cloned()
                    .unwrap_or_default(),
                self.stop.clone(),
                self.disable_remote_calls,
            ),
        ))
    }

    pub async fn make_processor(
        &self,
        store: &mut Store<HostEngine>,
        component: &Component,
    ) -> Result<Processor> {
        Ok(Processor::instantiate_async(store, component, &self.linker).await?)
    }
}
