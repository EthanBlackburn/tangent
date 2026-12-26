use ahash::AHashMap as HashMap;

use anyhow::{anyhow, Context, Result};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tangent_shared::{
    dag::NodeRef,
    plugins::{built, compiled},
    runtime::{StateBackend, StateConfig},
    sources::common::SourceConfig,
    Config,
};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::group::Group;
use crate::pending::{Forget, Pending, Saved};
use crate::stop::Stop;
use wasmtime::component::Component;

use crate::{
    enrichment::Tables,
    group::{self, Dispatch, GroupConfig, Grouper},
    inference::Nodes,
    router::Router,
    sinks::manager::SinkManager,
    sources, state,
    state::{lru::LruStore, StateStore},
    wasm::engine::WasmEngine,
    wasm::host::Lake,
    worker::WorkerPool,
};

pub struct DagRuntime {
    pub router: Arc<Router>,
    pool: Arc<WorkerPool>,
    sink_manager: Arc<SinkManager>,
    consumer_handles: Vec<tokio::task::JoinHandle<()>>,
    /// What stops the task that deletes expired state, and the task; none
    /// when the pipeline reads another's state.
    purge: Option<(CancellationToken, tokio::task::JoinHandle<()>)>,
    /// Each grouped plugin's grouping task, and the pool it hands groups to.
    groups: Vec<(Grouper, tokio::task::JoinHandle<()>, Arc<WorkerPool>)>,
    /// The model servers this pipeline started (`serve` on a `models`
    /// entry), stopped when it has shut down.
    served: Vec<crate::inference::serve::Served>,
    /// The run's stop, for the shutdown: one that is stopping saves its
    /// open groups rather than close them.
    stop: Stop,
    /// Where a stop's waiting records are kept for the next start; none in
    /// a replay, and in a run that only reads its state.
    pending: Option<Arc<Pending>>,
    /// The task handing back what the last stop saved.
    resume: Option<tokio::task::JoinHandle<()>>,
    /// The enrichment tables every plugin on every worker reads, here so a
    /// test can count what holds them; the engines keep them alive.
    #[cfg(test)]
    pub(crate) tables: Arc<Tables>,
}

impl DagRuntime {
    /// The DAG, and a consumer reading each source until `shutdown`.
    pub async fn build(
        cfg: Config,
        cfg_path: &Path,
        shutdown: CancellationToken,
        stop: Stop,
    ) -> anyhow::Result<Self> {
        Self::assemble(cfg, cfg_path, Some(shutdown), stop).await
    }

    /// The DAG with nothing reading its sources: the caller hands each
    /// source's records to `router` as the source would, and the source's
    /// edges take them on. `tangent replay` feeds it the sources' past.
    pub async fn fed(cfg: Config, cfg_path: &Path, stop: Stop) -> anyhow::Result<Self> {
        Self::assemble(cfg, cfg_path, None, stop).await
    }

    async fn assemble(
        cfg: Config,
        cfg_path: &Path,
        consumers: Option<CancellationToken>,
        stop: Stop,
    ) -> anyhow::Result<Self> {
        let sink_manager = Arc::new(SinkManager::new(&cfg.sinks).await?);
        let config_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
        // What `tangent plugin compile` built, and what `tangent plugin
        // fetch` downloaded; a config of prebuilt plugins has no plugins
        // directory.
        let plugins_dir = config_dir.join(&cfg.runtime.plugins_path);
        let cache = tangent_shared::cache::plugins().ok();
        let plugins = compiled_plugins(&cfg, &plugins_dir, cache.as_deref())?;

        let workers = cfg.runtime.workers;

        if cfg.runtime.state.read_only {
            if let Some(w) = state_writer(&cfg) {
                anyhow::bail!("runtime.state.read_only: this pipeline writes state ({w})");
            }
        }
        let store = state::open(&cfg.runtime.state, config_dir)?;

        // Read once, here, for the whole process: the workers' engines and
        // every plugin instance in them share these.
        let tables = Arc::new(Tables::load(&cfg.enrichment_tables, config_dir)?);

        for (name, p) in &cfg.plugins {
            if p.group_by.is_empty()
                && (p.max_events.is_some() || p.max_age_ms.is_some() || p.history > 0)
            {
                anyhow::bail!(
                    "plugin {name}: max_events, max_age_ms and history group records, and it has no group_by"
                );
            }
            if p.workers.is_some() && p.group_by.is_empty() {
                anyhow::bail!(
                    "plugin {name}: workers is a grouped plugin's, and it has no group_by"
                );
            }
            if p.workers == Some(0) {
                anyhow::bail!("plugin {name}: workers must be at least 1");
            }
            if !p.group_by.is_empty() && p.expire_after_ms == 0 {
                anyhow::bail!("plugin {name}: expire_after_ms must be at least 1");
            }
            if p.max_age_ms == Some(0) {
                anyhow::bail!("plugin {name}: max_age_ms must be at least 1");
            }
        }
        // One of each inference node, whichever pool runs it and whichever
        // plugin holds a conversation with it.
        let models = crate::inference::nodes(&cfg.models, &cfg.inference, config_dir, &stop)?;
        // A run keeps what a stop leaves waiting for a model; a replay reads
        // a past it can read again, and a run that only reads its state has
        // nowhere to keep it.
        let pending = (consumers.is_some() && !cfg.runtime.state.read_only)
            .then(|| Pending::new(Arc::clone(&store)));
        // `unreached: hold` holds only where what is held is kept.
        for node in models.values() {
            node.keep(pending.is_some());
        }
        // A run asks each model once as it starts, so that one that does
        // not answer is known before the first record needs it. A replay
        // and a run that is fed its records ask when they have something.
        if consumers.is_some() {
            let models = Arc::clone(&models);
            tokio::spawn(async move { crate::inference::check(&models).await });
        }
        let own = own_state(&cfg)?;
        let (engines, components) = load(
            &cfg,
            &plugins,
            config_dir,
            &store,
            &own,
            &tables,
            &models,
            &stop,
            &sink_manager,
            workers,
        )?;
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        // `validate` has checked every name, so each resolves
        for e in &cfg.edges() {
            let Some(from) = cfg.node(&e.from) else {
                continue;
            };
            let to = e.to.iter().filter_map(|t| cfg.node(t));
            outs.entry(from).or_default().extend(to);
        }

        let batch_size = cfg.batch_size_kb();
        let batch_age = cfg.batch_age_ms();

        let router =
            Arc::new(Router::new(outs, Arc::clone(&sink_manager)).with_sink_batch(batch_size));

        // Every worker hosts every plugin, reaches every inference node, and walks
        // the DAG for the records it is handed.
        let pool = Arc::new(
            WorkerPool::new(
                workers,
                engines,
                components,
                Arc::clone(&models),
                batch_size,
                batch_age,
                Arc::clone(&router),
                stop.clone(),
                pending.clone(),
            )
            .await?,
        );
        router.set_pool(&pool);

        // A grouped plugin gets a pool of its own and a grouping task that
        // hands it whole groups; a walk that reaches the plugin hands the
        // task its records instead.
        let mut groups = Vec::new();
        let mut groupers = std::collections::HashMap::new();
        for (name, p) in cfg.plugins.iter().filter(|(_, p)| !p.group_by.is_empty()) {
            let workers = group_workers(&cfg, name);
            let (engines, components) = load(
                &cfg,
                &plugins,
                config_dir,
                &store,
                &own,
                &tables,
                &models,
                &stop,
                &sink_manager,
                workers,
            )?;
            let pool = Arc::new(
                WorkerPool::new(
                    workers,
                    engines,
                    components,
                    Arc::clone(&models),
                    batch_size,
                    batch_age,
                    Arc::clone(&router),
                    stop.clone(),
                    pending.clone(),
                )
                .await?,
            );
            let cfg = GroupConfig {
                group_by: p.group_by.clone(),
                max_events: p.max_events,
                expire_after: Duration::from_millis(p.expire_after_ms),
                max_age: p.max_age_ms.map(Duration::from_millis),
                history: p.history,
                probe_every: group::PROBE_EVERY,
            };
            let (grouper, task) = group::spawn(
                Arc::clone(name),
                cfg,
                Arc::clone(&pool) as Arc<dyn Dispatch>,
                Arc::clone(&store),
            );
            groupers.insert(Arc::clone(name), grouper.clone());
            groups.push((grouper, task, pool));
        }
        router.set_groupers(groupers);

        // A model's own server (`serve`), answering before a record is read.
        // After the rest that can fail, since a model may take minutes to
        // load.
        let served = crate::inference::serve::start(&cfg.models).await?;

        // What the last stop kept from the models goes back to the node it
        // waited for, now that its server answers.
        let resume = match &pending {
            Some(pending) => resume(&cfg, pending, &router, &pool).await?,
            None => None,
        };

        // Last, after everything that can fail, so a failed build leaves no
        // task holding the store (and SQLite's lock with it). Expired
        // entries in a store this pipeline only reads are its writer's. It
        // stops with the consumers; a fed DAG's stops at its shutdown.
        // A plugin's own store is this pipeline's to purge whatever the
        // pipeline's is.
        let purged: Vec<Arc<dyn StateStore>> = (!cfg.runtime.state.read_only)
            .then(|| Arc::clone(&store))
            .into_iter()
            .chain(own.values().cloned())
            .collect();
        let purge = (!purged.is_empty()).then(|| {
            let stop = consumers
                .as_ref()
                .map_or_else(CancellationToken::new, CancellationToken::child_token);
            let tasks: Vec<_> = purged
                .into_iter()
                .map(|store| state::spawn_purge(store, state::PURGE_EVERY, stop.clone()))
                .collect();
            let task = tokio::spawn(async move {
                for task in tasks {
                    let _ = task.await;
                }
            });
            (stop, task)
        });
        let consumer_handles = match consumers {
            Some(shutdown) => spawn_consumers(
                cfg.sources,
                batch_size,
                router.clone(),
                Arc::clone(&store),
                shutdown,
            ),
            None => Vec::new(),
        };

        Ok(Self {
            router,
            pool,
            sink_manager,
            consumer_handles,
            purge,
            groups,
            served,
            stop,
            pending,
            resume,
            #[cfg(test)]
            tables,
        })
    }

    /// The end of input, before a shutdown: waits for what is on its way
    /// through the DAG, then closes every open group and waits until each is
    /// through, however long its walk takes. `tangent replay` ends its range
    /// with it: every actor's group closes at once there, and the judge can
    /// take minutes over them, past what shutdown waits.
    pub async fn finish(&self) {
        drained(&self.router).await;
        self.sink_manager.seal().await;
        close_groups(&self.groups, &self.router, None).await;
    }

    /// Records in groups not yet out, open or waiting for their key's group
    /// out to be through, across the grouped plugins: what a caller feeding
    /// the DAG faster than real time holds in memory.
    pub fn held(&self) -> usize {
        self.groups.iter().map(|(g, _, _)| g.held()).sum()
    }

    /// Closes every open group and does not wait for them: for a caller
    /// feeding the DAG faster than groups go quiet, whose open groups would
    /// otherwise only grow.
    pub async fn close_open_groups(&self) {
        self.sink_manager.seal().await;
        for (g, _, _) in &self.groups {
            let _ = g.close_open().await;
        }
    }

    pub async fn shutdown(self, worker_timeout: Duration, sink_timeout: Duration) -> Result<()> {
        let Self {
            router,
            pool,
            sink_manager,
            consumer_handles,
            purge,
            groups,
            served,
            stop,
            pending,
            resume,
            ..
        } = self;

        // Saved records not yet handed back stay saved.
        if let Some(task) = resume {
            task.abort();
            let _ = task.await;
        }

        // Stopped with the shutdown signal already; this stops it when the
        // caller never sent one.
        if let Some((stop, task)) = purge {
            stop.cancel();
            let _ = task.await;
        }

        tracing::info!("waiting on consumers to shutdown...");
        for mut h in consumer_handles {
            let sleep = tokio::time::sleep(Duration::from_secs(30));
            tokio::pin!(sleep);

            tokio::select! {
                _ = &mut sleep => {
                    tracing::warn!("consumer shutdown timeout exceeded; aborting task");
                    h.abort();
                    let _ = h.await;
                }
                res = &mut h => {
                    if let Err(e) = res {
                        tracing::warn!("consumer task panicked or was cancelled: {e}");
                    }
                }
            }
        }

        // Nothing new comes in now, but records already handed to a worker
        // are still on their way through the DAG. After a signal the model
        // calls have ended, and records that were waiting on one go to no
        // sink and are not acked; a --once run waits for its calls. Wait for
        // the DAG to go quiet, then take the workers down.
        tracing::info!("draining workers...");
        if timeout(worker_timeout, drained(&router)).await.is_err() {
            tracing::warn!(
                in_flight = router.in_flight(),
                "drain timeout exceeded. Records may be dropped."
            );
        }

        // Then the groups. The end of input closes every open one; a run
        // that is stopping keeps them for the next start, as it keeps what
        // waits for a model, so a stop cuts no group short.
        match &pending {
            Some(pending) if stop.finishing() => {
                save_groups(&groups, pending).await;
                let _ = timeout(worker_timeout, drained(&router)).await;
            }
            _ => close_groups(&groups, &router, Some(worker_timeout)).await,
        }
        let mut pools = vec![pool];
        for (grouper, task, pool) in groups {
            drop(grouper);
            task.abort();
            let _ = task.await;
            pools.push(pool);
        }
        drop(router);

        tracing::info!("waiting on workers to shutdown...");
        for pool in pools {
            if let Ok(pool_owned) = Arc::try_unwrap(pool) {
                if let Err(e) = timeout(worker_timeout, pool_owned.join()).await {
                    tracing::warn!(?e, "pool shutdown timeout exceeded. Logs may be dropped.");
                }
            } else {
                tracing::warn!("WorkerPool still has refs; cannot consume for join()");
            }
        }

        tracing::info!("waiting on sink manager to shutdown...");
        let sink_owned = Arc::try_unwrap(sink_manager)
            .map_err(|_| anyhow!("SinkManager still has refs; drop all clones before shutdown"))?;
        match timeout(sink_timeout, sink_owned.join()).await {
            Err(e) => {
                tracing::warn!(
                    ?e,
                    "sink manager shutdown timeout exceeded. Logs may be dropped."
                )
            }
            Ok(_) => (),
        }

        for server in served {
            server.stop().await;
        }
        Ok(())
    }
}

/// Hands back what the last stop saved, each to the node it waited for. A
/// grouped plugin's records join its groups again, here; the rest are walked
/// from their node by the workers, in a task so that a slow model does not
/// hold the start. Records saved for a node this config has not are left
/// where they are.
async fn resume(
    cfg: &Config,
    pending: &Arc<Pending>,
    router: &Arc<Router>,
    pool: &Arc<WorkerPool>,
) -> Result<Option<tokio::task::JoinHandle<()>>> {
    let mut walks = Vec::new();
    let mut records = 0;
    for saved in pending.saved().await? {
        let known = match &saved.node {
            NodeRef::Plugin { name } => cfg.plugins.contains_key(name),
            NodeRef::Inference { name } => cfg.inference.contains_key(name),
            _ => false,
        };
        if !known {
            tracing::warn!(node = ?saved.node, records = saved.records.len(), "saved by a stop for a node this config has not; left in the state store");
            continue;
        }
        records += saved.records.len();
        let grouper = match &saved.node {
            NodeRef::Plugin { name } => router.grouper(name),
            _ => None,
        };
        match grouper {
            // In a group they are where they were when the stop came. Not
            // those of a call to be made again (`attempts`): they are a
            // group already, and go to the plugin as they are.
            Some(grouper) if saved.tries == 0 => {
                grouper.add(saved.records).await?;
                pending.forget(&saved.key).await?;
            }
            _ => walks.push(saved),
        }
    }
    if records > 0 {
        tracing::info!(records, "handing back what the last stop saved");
    }
    if walks.is_empty() {
        return Ok(None);
    }
    let (pending, pool) = (Arc::clone(pending), Arc::clone(pool));
    Ok(Some(tokio::spawn(async move {
        for Saved {
            key,
            node,
            records,
            tries,
        } in walks
        {
            let group = Group {
                node,
                records,
                context: 0,
                done: Arc::new(Forget {
                    pending: Arc::clone(&pending),
                    key,
                }),
                saved: true,
                tries,
                waiting: None,
            };
            if let Err(e) = Dispatch::dispatch(pool.as_ref(), group).await {
                tracing::warn!("saved records could not reach a worker, and stay saved: {e:#}");
                return;
            }
        }
    })))
}

/// Saves the records of every group still open, or waiting behind its key's
/// group out, for the next start.
async fn save_groups(groups: &Groups, pending: &Pending) {
    for (grouper, _, _) in groups {
        let node = NodeRef::Plugin {
            name: Arc::clone(&grouper.node),
        };
        match grouper.take().await {
            Ok(records) if records.is_empty() => {}
            Ok(records) => match pending.save(&node, &records).await {
                Ok(_) => {
                    tracing::info!(
                        ?node,
                        records = records.len(),
                        "open groups saved for the next start"
                    );
                }
                Err(e) => {
                    tracing::error!(
                        ?node,
                        records = records.len(),
                        "open groups could not be saved, and are left out: {e:#}"
                    );
                }
            },
            Err(e) => tracing::warn!(?node, "its groups could not be read: {e:#}"),
        }
    }
}

/// Each grouped plugin's grouping task, and the pool it hands groups to.
type Groups = [(Grouper, tokio::task::JoinHandle<()>, Arc<WorkerPool>)];

/// Closes every open group and waits until each is through. A group's walk
/// may reach another grouped plugin, so a round per grouped plugin, each
/// waiting for the DAG to go quiet again. With a `limit`, each wait gives up
/// after it, and the groups still open are left to be dropped.
async fn close_groups(groups: &Groups, router: &Router, limit: Option<Duration>) {
    for _ in 0..groups.len() {
        for (grouper, _, _) in groups {
            if within(limit, grouper.flush()).await.is_none() {
                tracing::warn!("closing the groups timed out; groups still open are dropped");
            }
        }
        within(limit, drained(router)).await;
    }
}

/// Until nothing is on its way through the DAG.
async fn drained(router: &Router) {
    while router.in_flight() > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `f`, given up after `limit` when there is one.
async fn within<T>(limit: Option<Duration>, f: impl std::future::Future<Output = T>) -> Option<T> {
    match limit {
        Some(limit) => timeout(limit, f).await.ok(),
        None => Some(f.await),
    }
}

/// `workers` engines, and every plugin loaded into each.
type Loaded = (Vec<WasmEngine>, Vec<Vec<(Arc<str>, Component)>>);

/// Each plugin's `.cwasm`, in `cfg.plugins`' order: what `tangent plugin
/// compile` built in `plugins_dir`, else what `tangent plugin fetch` kept
/// under `cache` for its `prebuilt` ([`compiled`]). All are found before any
/// is loaded, so a plugin found nowhere stops the build at once, saying
/// which command makes it.
fn compiled_plugins(
    cfg: &Config,
    plugins_dir: &Path,
    cache: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(cfg.plugins.len());
    for (name, plugin) in &cfg.plugins {
        let Some(path) = compiled(name, plugin, plugins_dir, cache) else {
            let built = built(name, plugin, plugins_dir);
            let no_build = built
                .map(|b| format!("no {}, and ", b.display()))
                .unwrap_or_default();
            anyhow::bail!(match &plugin.prebuilt {
                None if no_build.is_empty() => {
                    format!("plugin {name}: no `path` to compile it from, and no `prebuilt`")
                }
                None => format!(
                    "plugin {name}: not compiled: {no_build}it has no `prebuilt`; `tangent plugin compile` builds it"
                ),
                Some(p) => format!(
                    "plugin {name}: not compiled: {no_build}none fetched from {} {}; `tangent plugin fetch` gets it",
                    p.repo,
                    p.release(env!("CARGO_PKG_VERSION"))
                ),
            });
        };
        paths.push(path);
    }
    Ok(paths)
}

/// A store for each plugin that keeps its state in memory
/// (`state_backend: lru`), made once: every worker's instance of the plugin
/// has the same one.
fn own_state(cfg: &Config) -> Result<HashMap<Arc<str>, Arc<dyn StateStore>>> {
    let mut own: HashMap<Arc<str>, Arc<dyn StateStore>> = HashMap::default();
    for (name, plugin) in &cfg.plugins {
        match plugin.state_backend {
            None => {}
            Some(StateBackend::Lru) => {
                let store = LruStore::new(StateConfig {
                    backend: StateBackend::Lru,
                    read_only: false,
                    max_entries: plugin
                        .state_max_entries
                        .unwrap_or(cfg.runtime.state.max_entries),
                    ..cfg.runtime.state.clone()
                })
                .with_context(|| format!("plugin {name}: state_backend: lru"))?;
                own.insert(Arc::clone(name), Arc::new(store));
            }
            Some(StateBackend::Sqlite) => anyhow::bail!(
                "plugin {name}: state_backend: sqlite is the pipeline's own store (runtime.state); leave it out"
            ),
        }
        if plugin.state_max_entries.is_some() && plugin.state_backend.is_none() {
            anyhow::bail!("plugin {name}: state_max_entries is for state_backend: lru");
        }
    }
    Ok(own)
}

#[allow(clippy::too_many_arguments)]
fn load(
    cfg: &Config,
    plugins: &[PathBuf],
    config_dir: &Path,
    store: &Arc<dyn StateStore>,
    own: &HashMap<Arc<str>, Arc<dyn StateStore>>,
    tables: &Arc<Tables>,
    models: &Nodes,
    stop: &Stop,
    sinks: &SinkManager,
    workers: usize,
) -> Result<Loaded> {
    let mut engines: Vec<WasmEngine> = (0..workers)
        .map(|_| {
            WasmEngine::new(
                Arc::clone(store),
                cfg.runtime.state.max_ttl_ms,
                Arc::clone(tables),
                Arc::clone(models),
                stop.clone(),
                cfg.runtime.disable_remote_calls,
            )
        })
        .collect::<Result<_, _>>()?;
    // where each plugin's `tables` are read, the same for every worker
    let tables = cfg
        .plugins
        .iter()
        .map(|(name, plugin)| cfg.tables_of(name, plugin))
        .collect::<Result<Vec<_>>>()?;
    let mut components: Vec<Vec<(Arc<str>, Component)>> = Vec::with_capacity(workers);
    for i in 0..workers {
        components.push(Vec::<(Arc<str>, Component)>::new());
        let plugins = cfg.plugins.iter().zip(plugins).zip(&tables);
        for (((name, plugin_cfg), plugin_path), tables) in plugins {
            let data_dir = match &plugin_cfg.data {
                Some(dir) => Some(config_dir.join(dir).canonicalize().with_context(|| {
                    format!(
                        "plugin {name}: data directory {}",
                        config_dir.join(dir).display()
                    )
                })?),
                None => None,
            };
            // Each table with the sink that keeps it, which holds what it
            // has put in no file yet. `tables_of` has found each sink.
            let named = |(table, path): (&String, &PathBuf)| format!("{table}={}", path.display());
            let kept = plugin_cfg.tables.iter().map(|(table, sink)| {
                let kept = sinks.sink(sink).expect("a table's sink is running");
                (table.clone(), kept)
            });
            let lake = Lake {
                tables: tables.iter().map(named).collect(),
                sinks: kept.collect(),
            };

            engines[i].set_attempts(name, plugin_cfg.attempts);
            if let Some(store) = own.get(name) {
                engines[i].set_state(name, Arc::clone(store));
            }
            components[i].push((
                Arc::clone(name),
                engines[i]
                    .load_precompiled(
                        Arc::clone(name),
                        plugin_path,
                        plugin_cfg.config.clone(),
                        plugin_cfg.state_namespace.as_deref(),
                        data_dir.as_deref(),
                        lake,
                        &plugin_cfg.inference,
                        plugin_cfg.drop_on_error,
                    )
                    .with_context(|| format!("plugin {name}: loading {}", plugin_path.display()))?,
            ));
        }
    }
    Ok((engines, components))
}

/// What writes state besides the plugins: a grouped plugin's history, and
/// the cursors of the sources that poll an API.
/// How many groups grouped plugin `name` is given at once: its `workers`;
/// or, where its groups go on to a model, as many as the model takes
/// requests at once (its `concurrency`, the most of them where they go on
/// to several); or `runtime.workers`.
///
/// A plugin's worker carries each group on to the model and waits for the
/// answer. With fewer workers than the model's `concurrency`, the model is
/// never asked that many at once, whatever its `concurrency` says.
fn group_workers(cfg: &Config, name: &str) -> usize {
    let Some(plugin) = cfg.plugins.get(name) else {
        return cfg.runtime.workers;
    };
    let asked_at_once = cfg
        .inference
        .values()
        .filter(|node| node.inputs.iter().any(|input| &**input == name))
        .filter_map(|node| cfg.models.get(&node.model))
        .map(|model| model.concurrency.max(1))
        .max();
    plugin
        .workers
        .or(asked_at_once)
        .unwrap_or(cfg.runtime.workers)
}

fn state_writer(cfg: &Config) -> Option<String> {
    if let Some((name, _)) = cfg
        .plugins
        .iter()
        .find(|(_, p)| !p.group_by.is_empty() && p.history > 0)
    {
        return Some(format!("plugin {name}'s history"));
    }
    cfg.sources
        .iter()
        .find_map(|(name, s)| s.keeps_cursor().then(|| format!("source {name}")))
}

fn spawn_consumers(
    sources: BTreeMap<Arc<str>, SourceConfig>,
    batch_size: usize,
    router: Arc<Router>,
    store: Arc<dyn StateStore>,
    shutdown: CancellationToken,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    for src in sources {
        let shutdown = shutdown.clone();
        // The polling sources keep their cursor in the state store; those that
        // do say so in `SourceConfig::keeps_cursor`.
        let store = Arc::clone(&store);
        match src {
            (name, SourceConfig::File(fc)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::file::run_consumer(name, fc, batch_size, router, shutdown.clone())
                            .await
                    {
                        tracing::error!("file consumer error: {e}");
                    }
                }));
            }
            (name, SourceConfig::Socket(sc)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::socket::run_consumer(name, sc, router, shutdown.clone()).await
                    {
                        tracing::error!("socket listener error: {e}");
                    }
                }));
            }
            (name, SourceConfig::Tcp(tc)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::tcp::run_consumer(name, tc, router, shutdown.clone()).await
                    {
                        tracing::error!("tcp listener error: {e}");
                    }
                }));
            }
            (name, SourceConfig::SQS(sq)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::sqs::run_consumer(name, sq, batch_size, router, shutdown.clone())
                            .await
                    {
                        tracing::error!("SQS consumer error: {e}");
                    }
                }));
            }
            (name, SourceConfig::GithubWebhook(gw)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::github_webhook::run_consumer(name, gw, router, shutdown.clone())
                            .await
                    {
                        tracing::error!("Github Webhook consumer error: {e}");
                    }
                }));
            }
            (name, SourceConfig::Cloudtrail(ct)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = sources::cloudtrail::run_consumer(
                        name,
                        ct,
                        batch_size,
                        router,
                        shutdown.clone(),
                    )
                    .await
                    {
                        tracing::error!("cloudtrail consumer error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::GithubAudit(ga)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = sources::github_audit::run_consumer(
                        name,
                        ga,
                        router,
                        store,
                        shutdown.clone(),
                    )
                    .await
                    {
                        tracing::error!("github_audit consumer error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::Okta(ok)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::okta::run_consumer(name, ok, router, store, shutdown.clone()).await
                    {
                        tracing::error!("okta consumer error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::Sqlite(sq)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::sqlite::run_consumer(name, sq, router, shutdown.clone()).await
                    {
                        tracing::error!("sqlite source error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::GoogleWorkspace(gw)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = sources::google_workspace::run_consumer(
                        name,
                        gw,
                        router,
                        store,
                        shutdown.clone(),
                    )
                    .await
                    {
                        tracing::error!("google_workspace consumer error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::Supabase(sb)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::supabase::run_consumer(name, sb, router, store, shutdown.clone())
                            .await
                    {
                        tracing::error!("supabase consumer error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::Macos(mc)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::macos::run_consumer(name, mc, router, shutdown.clone()).await
                    {
                        tracing::error!("macos source error: {e:#}");
                    }
                }));
            }
            (name, SourceConfig::Linux(lc)) => {
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        sources::linux::run_consumer(name, lc, router, shutdown.clone()).await
                    {
                        tracing::error!("linux source error: {e:#}");
                    }
                }));
            }
        }
    }

    handles
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sinks::manager::{Sink, SinkManager, SinkWrite};
    use crate::worker::Ack;
    use anyhow::Result;
    use async_trait::async_trait;
    use bytes::BytesMut;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::{Mutex, Notify};

    #[derive(Default)]
    struct BlockingSink {
        writes: Mutex<Vec<Vec<u8>>>,
        flush_ready: Notify,
        flush_called: AtomicBool,
    }

    impl BlockingSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                writes: Mutex::new(Vec::new()),
                flush_ready: Notify::new(),
                flush_called: AtomicBool::new(false),
            })
        }

        fn allow_flush(&self) {
            self.flush_ready.notify_waiters();
        }

        async fn write_count(&self) -> usize {
            self.writes.lock().await.len()
        }

        fn flush_completed(&self) -> bool {
            self.flush_called.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Sink for BlockingSink {
        async fn write(&self, req: SinkWrite) -> Result<()> {
            self.writes.lock().await.push(req.payload.freeze().to_vec());
            Ok(())
        }

        async fn flush(&self) -> Result<()> {
            self.flush_called.store(true, Ordering::SeqCst);
            self.flush_ready.notified().await;
            Ok(())
        }
    }

    #[derive(Default)]
    struct CountingAck {
        count: AtomicUsize,
    }

    impl CountingAck {
        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Ack for CountingAck {
        async fn ack(&self) -> Result<()> {
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn shutdown_waits_for_sink_flush() {
        let sink_name: Arc<str> = Arc::from("blocking");
        let blocking_sink = BlockingSink::new();
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name.clone(), blocking_sink.clone())],
            1,
        ));

        let router = Arc::new(Router::new(HashMap::default(), Arc::clone(&sink_manager)));
        let worker_pool = Arc::new(WorkerPool::new_for_test(vec![tokio::spawn(async move {})]));

        let runtime = DagRuntime {
            router,
            pool: worker_pool,
            sink_manager: Arc::clone(&sink_manager),
            consumer_handles: vec![],
            purge: None,
            groups: vec![],
            served: vec![],
            stop: Stop::default(),
            pending: None,
            resume: None,
            tables: Default::default(),
        };

        let ack = Arc::new(CountingAck::default());
        let ack_dyn: Arc<dyn Ack> = ack.clone();
        sink_manager
            .enqueue(
                sink_name.clone(),
                BytesMut::from("{\"msg\":\"block\"}\n"),
                vec![ack_dyn],
            )
            .await
            .unwrap();

        drop(sink_manager);

        let shutdown = runtime.shutdown(Duration::from_millis(200), Duration::from_millis(200));
        tokio::pin!(shutdown);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), shutdown.as_mut())
                .await
                .is_err()
        );

        blocking_sink.allow_flush();
        shutdown.await.unwrap();

        assert_eq!(blocking_sink.write_count().await, 1);
        assert!(blocking_sink.flush_completed());
        assert_eq!(ack.count(), 1);
    }

    /// A fed DAG reads none of its sources, and what its caller hands it as
    /// a source's records goes on along that source's edges.
    #[tokio::test]
    async fn a_fed_dag_takes_a_sources_records_from_its_caller() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("in.ndjson"), "{\"n\":1}\n").unwrap();
        let cfg_path = root.join("tangent.yaml");
        std::fs::write(
            &cfg_path,
            format!(
                "runtime: {{ state: {{ backend: lru }} }}\nsources:\n  in: {{ type: file, path: {r}/in.ndjson, decoding: {{ format: {{ type: ndjson }} }} }}\nsinks:\n  out: {{ type: file, path: {r}/out.ndjson, compression: {{ type: none }}, inputs: [in] }}\n",
                r = root.display()
            ),
        )
        .unwrap();
        let cfg = Config::from_file(&cfg_path).unwrap();
        let dag = DagRuntime::fed(cfg, &cfg_path, Stop::default())
            .await
            .unwrap();
        let ack = Arc::new(CountingAck::default());
        dag.router
            .forward(
                &NodeRef::Source { name: "in".into() },
                vec![BytesMut::from("{\"n\":2}\n")],
                vec![ack.clone() as Arc<dyn Ack>],
            )
            .await
            .unwrap();
        dag.shutdown(Duration::from_secs(5), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(ack.count(), 1);
        assert_eq!(
            std::fs::read_to_string(root.join("out.ndjson")).unwrap(),
            "{\"n\":2}\n"
        );
    }

    /// Three actors' records in open groups, and a walk that takes `walk` a
    /// group: a judge working through the groups at the end of a replay.
    /// Returns how many records are through.
    async fn slow_groups(walk: Duration) -> (DagRuntime, Arc<AtomicUsize>) {
        struct Slow(Arc<AtomicUsize>, Duration);
        #[async_trait]
        impl Dispatch for Slow {
            async fn dispatch(&self, g: group::Group) -> Result<()> {
                let (through, walk) = (Arc::clone(&self.0), self.1);
                tokio::spawn(async move {
                    tokio::time::sleep(walk).await;
                    through.fetch_add(g.records.len(), Ordering::SeqCst);
                    g.done.ack().await.unwrap();
                });
                Ok(())
            }
        }
        let through = Arc::new(AtomicUsize::new(0));
        let store = state::open(
            &tangent_shared::runtime::StateConfig {
                backend: tangent_shared::runtime::StateBackend::Lru,
                ..Default::default()
            },
            Path::new("."),
        )
        .unwrap();
        let (grouper, task) = group::spawn(
            Arc::from("judge"),
            GroupConfig {
                group_by: vec!["actor".into()],
                max_events: None,
                expire_after: Duration::from_secs(1800),
                max_age: None,
                history: 0,
                probe_every: group::PROBE_EVERY,
            },
            Arc::new(Slow(Arc::clone(&through), walk)),
            store,
        );
        let records = ["a", "b", "c"]
            .iter()
            .map(|a| {
                let line = format!("{{\"actor\":\"{a}\"}}");
                crate::wasm::host::JsonLogView::from_bytes(line.as_str().into()).unwrap()
            })
            .collect();
        grouper.add(records).await.unwrap();
        let sink_manager = Arc::new(SinkManager::for_test(vec![], 1));
        let runtime = DagRuntime {
            router: Arc::new(Router::new(HashMap::default(), Arc::clone(&sink_manager))),
            pool: Arc::new(WorkerPool::new_for_test(vec![])),
            sink_manager,
            consumer_handles: vec![],
            purge: None,
            groups: vec![(grouper, task, Arc::new(WorkerPool::new_for_test(vec![])))],
            served: vec![],
            stop: Stop::default(),
            pending: None,
            resume: None,
            tables: Default::default(),
        };
        (runtime, through)
    }

    /// The end of a replay: finish closes every open group and waits until
    /// each is through, however long past the time shutdown gives them.
    #[tokio::test]
    async fn finish_waits_for_every_group_however_long() {
        let (runtime, through) = slow_groups(Duration::from_millis(300)).await;
        runtime.finish().await;
        assert_eq!(through.load(Ordering::SeqCst), 3);
        runtime
            .shutdown(Duration::from_millis(100), Duration::from_millis(100))
            .await
            .unwrap();
    }

    /// A running pipeline deletes the state rows that have expired, not
    /// just skips them on read: here the ids a polling source remembered
    /// while it last ran.
    #[tokio::test]
    async fn a_running_pipeline_deletes_expired_state() {
        use crate::state::{sqlite::SqliteStore, StateValue};
        use tangent_shared::runtime::StateConfig;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        {
            let store = SqliteStore::open(&StateConfig::default(), &root).unwrap();
            let seen = StateValue::Bool(true);
            store
                .set("sources", "okta:seen:1", &seen, Some(1))
                .await
                .unwrap();
            let cursor = StateValue::Str("2026-11-07T00:00:00Z".into());
            store
                .set("sources", "okta:cursor", &cursor, Some(0))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        std::fs::write(root.join("in.ndjson"), "{\"id\":1}\n").unwrap();
        let cfg_path = root.join("tangent.yaml");
        std::fs::write(
            &cfg_path,
            format!(
                "
sources:
  in: {{ type: file, path: {root}/in.ndjson, decoding: {{ format: {{ type: ndjson }} }} }}
sinks:
  out: {{ type: file, path: {root}/out.ndjson, compression: {{ type: none }}, inputs: [in] }}
",
                root = root.display()
            ),
        )
        .unwrap();
        let cfg = Config::from_file(&cfg_path).unwrap();

        let shutdown = CancellationToken::new();
        let rt = DagRuntime::build(cfg, &cfg_path, shutdown.clone(), Stop::default())
            .await
            .unwrap();
        // The table itself, read beside the running pipeline: `get` skips
        // an expired row whether or not it is still there.
        let reader = SqliteStore::open_readonly(&root.join("state.sqlite")).unwrap();
        let keys = || -> Vec<String> {
            reader
                .sql("SELECT key FROM state ORDER BY key", 10)
                .unwrap()
                .into_iter()
                .map(|r| r["key"].as_str().unwrap().to_string())
                .collect()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while keys().len() > 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(keys(), ["okta:cursor"], "the expired id is gone");

        shutdown.cancel();
        rt.shutdown(Duration::from_secs(5), Duration::from_secs(5))
            .await
            .unwrap();
    }

    /// A plugin with no `.cwasm` and no `prebuilt` stops the build naming
    /// the file it looked for and the command that builds it, also when
    /// there is no plugins directory at all.
    #[tokio::test]
    async fn a_plugin_never_compiled_names_the_command_that_builds_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg_path = root.join("tangent.yaml");
        std::fs::write(
            &cfg_path,
            format!(
                "runtime: {{ state: {{ backend: lru }} }}\nplugins:\n  p: {{ module_type: rust, path: ., inputs: [in] }}\nsources:\n  in: {{ type: file, path: {}/in.ndjson, decoding: {{ format: {{ type: ndjson }} }} }}\nsinks:\n  out: {{ type: blackhole, inputs: [p] }}\n",
                root.display()
            ),
        )
        .unwrap();
        let cfg = Config::from_file(&cfg_path).unwrap();
        let err = DagRuntime::build(cfg, &cfg_path, CancellationToken::new(), Stop::default())
            .await
            .err()
            .unwrap();
        let err = format!("{err:#}");
        let want = format!(
            "plugin p: not compiled: no {}, and it has no `prebuilt`; `tangent plugin compile` builds it",
            root.join("plugins/p.cwasm").display()
        );
        assert!(err.contains(&want), "{err}");
    }

    /// A prebuilt plugin runs from what `tangent plugin fetch` kept, with no
    /// plugins directory, and only when it was fetched for this `prebuilt`.
    /// A plugin without a source never runs a plugins/ file of its name:
    /// this config's `tangent plugin compile` did not build it.
    #[test]
    fn a_fetched_plugin_loads_from_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let (root, cache) = (dir.path(), dir.path().join("cache"));
        let yaml = |release: &str| {
            format!("runtime: {{ state: {{ backend: lru }} }}\nplugins:\n  p: {{ module_type: rust, prebuilt: {{ repo: acme/packs, release: {release} }} }}\n")
        };
        let cfg: Config = serde_yaml::from_str(&yaml("packs-3")).unwrap();
        let fetched =
            tangent_shared::plugins::fetched(&cache, cfg.plugins["p"].prebuilt.as_ref().unwrap());
        std::fs::create_dir_all(&fetched).unwrap();
        let cwasm = tangent_shared::wasm_engine::build()
            .unwrap()
            .precompile_component(
                include_str!("../testdata/enrichment/plain.component.wat").as_bytes(),
            )
            .unwrap();
        std::fs::write(fetched.join("p.cwasm"), cwasm).unwrap();
        let store = state::open(&cfg.runtime.state, root).unwrap();
        let tables = Arc::new(Tables::default());
        let plugins_dir = root.join("plugins");
        std::fs::create_dir(&plugins_dir).unwrap();
        std::fs::write(plugins_dir.join("p.cwasm"), "another config's").unwrap();

        let plugins = compiled_plugins(&cfg, &plugins_dir, Some(&cache)).unwrap();
        assert_eq!(plugins, [fetched.join("p.cwasm")]);
        let (_, components) = load(
            &cfg,
            &plugins,
            root,
            &store,
            &own_state(&cfg).unwrap(),
            &tables,
            &Default::default(),
            &Default::default(),
            &SinkManager::for_test(Vec::new(), 1),
            2,
        )
        .unwrap();
        assert_eq!(components.len(), 2);
        assert!(components.iter().all(|c| c.len() == 1 && &*c[0].0 == "p"));

        let other: Config = serde_yaml::from_str(&yaml("packs-4")).unwrap();
        let err = compiled_plugins(&other, &plugins_dir, Some(&cache))
            .err()
            .unwrap();
        assert_eq!(
            format!("{err:#}"),
            "plugin p: not compiled: none fetched from acme/packs packs-4; `tangent plugin fetch` gets it"
        );
    }

    /// A plugin with `state_backend: lru` keeps its state in a store of its
    /// own: each worker's instance of it has the same one, no other plugin
    /// reads it though their namespace is the same, the pipeline's SQLite
    /// file is given none of it, and it holds `state_max_entries`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_plugins_own_state_is_in_memory_and_not_in_the_pipelines_store() {
        use crate::wasm::host::tangent::logs::state::{Host as _, Scalar};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg: Config = serde_yaml::from_str(
            "plugins:\n  \
               tree: { module_type: rust, path: ., state_backend: lru, state_max_entries: 2 }\n  \
               other: { module_type: rust, path: . }\n",
        )
        .unwrap();
        let plugins_dir = root.join("plugins");
        std::fs::create_dir(&plugins_dir).unwrap();
        let cwasm = tangent_shared::wasm_engine::build()
            .unwrap()
            .precompile_component(
                include_str!("../testdata/enrichment/plain.component.wat").as_bytes(),
            )
            .unwrap();
        for name in ["tree", "other"] {
            std::fs::write(plugins_dir.join(format!("{name}.cwasm")), &cwasm).unwrap();
        }
        let plugins = compiled_plugins(&cfg, &plugins_dir, None).unwrap();
        let store = state::open(&cfg.runtime.state, root).unwrap();
        let sink_manager = Arc::new(SinkManager::new(&cfg.sinks).await.unwrap());
        let (engines, _components) = load(
            &cfg,
            &plugins,
            root,
            &store,
            &own_state(&cfg).unwrap(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &sink_manager,
            2,
        )
        .unwrap();
        let host = |worker: usize, plugin: &str| engines[worker].make_store(&Arc::from(plugin));
        let (mut first, mut second) = (host(0, "tree").unwrap(), host(1, "tree").unwrap());
        let mut other = host(0, "other").unwrap();
        let text = |t: &str| Scalar::Str(t.to_string());
        let said = |got: Result<Option<Scalar>, String>| match got.unwrap() {
            Some(Scalar::Str(t)) => Some(t),
            _ => None,
        };

        let set = first.data_mut().set("p:1".into(), text("launchd"), None);
        set.await.unwrap();
        let got = second.data_mut().get("p:1".into()).await;
        assert_eq!(said(got).as_deref(), Some("launchd"), "another worker's");
        let got = other.data_mut().get("p:1".into()).await;
        assert_eq!(said(got), None, "another plugin's, in the same namespace");
        let kept = store.scan(None, "", 10).await.unwrap();
        assert!(kept.is_empty(), "in the pipeline's store: {kept:?}");

        // the other plugin's is the pipeline's, as before
        let set = other.data_mut().set("seen".into(), text("yes"), None);
        set.await.unwrap();
        assert_eq!(store.scan(None, "", 10).await.unwrap().len(), 1);
        let got = first.data_mut().get("seen".into()).await;
        assert_eq!(said(got), None);

        // two entries, and the one read least lately goes for a third
        let set = first.data_mut().set("p:2".into(), text("zsh"), None);
        set.await.unwrap();
        let got = first.data_mut().get("p:1".into()).await;
        assert!(said(got).is_some());
        let set = first.data_mut().set("p:3".into(), text("cargo"), None);
        set.await.unwrap();
        let got = second.data_mut().get("p:2".into()).await;
        assert_eq!(said(got), None, "the least recently used");
        let got = second.data_mut().get("p:1".into()).await;
        assert_eq!(said(got).as_deref(), Some("launchd"));
    }

    /// `state_backend` names the store a plugin keeps to itself: the
    /// pipeline's own kind is not one, and a size is the lru's.
    #[test]
    fn a_plugins_own_state_is_the_lru() {
        let of = |plugin: &str| -> Config {
            serde_yaml::from_str(&format!(
                "plugins:\n  p: {{ module_type: rust, {plugin} }}\n"
            ))
            .unwrap()
        };
        let Err(e) = own_state(&of("state_backend: sqlite")) else {
            panic!("sqlite was taken");
        };
        assert!(e.to_string().contains("runtime.state"), "{e}");
        let Err(e) = own_state(&of("state_max_entries: 5")) else {
            panic!("a size with no lru was taken");
        };
        assert!(e.to_string().contains("state_backend: lru"), "{e}");
        let Err(e) = own_state(&of("state_backend: lru, state_max_entries: 0")) else {
            panic!("a store of no entries was taken");
        };
        assert!(format!("{e:#}").contains("at least 1"), "{e:#}");
        assert_eq!(own_state(&of("state_backend: lru")).unwrap().len(), 1);
        assert!(own_state(&of("path: .")).unwrap().is_empty());
    }

    /// A plugin's query at shutdown, in a `--once` run or after a signal:
    /// a group closed then is walked before the sinks are joined, so its
    /// records are in no Parquet file yet, and a plugin may still be asking
    /// while they are sealed and sent. Each query sees every record once
    /// and returns, and the plugin's hold on its table's sink does not keep
    /// shutdown from joining the sinks.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_plugin_queries_through_shutdown_and_shutdown_joins_the_sinks() {
        use crate::wasm::host::tangent::logs::lake::{Host as _, Statement};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let yaml = format!(
            "runtime: {{ state: {{ backend: lru }} }}\n\
             plugins:\n  p: {{ module_type: rust, path: ., tables: {{ Records_1: lake }} }}\n\
             sinks:\n  lake:\n    type: rolling_file\n    path: {0}/out/%Y/%m/%d/%H\n    wal_path: {0}/wal\n    max_file_age_seconds: 3600\n    \
             encoding: {{ type: parquet, record_column: record, schema: {{ ts: timestamp, n: int }} }}\n",
            root.display()
        );
        let cfg: Config = serde_yaml::from_str(&yaml).unwrap();
        let plugins_dir = root.join("plugins");
        std::fs::create_dir(&plugins_dir).unwrap();
        let cwasm = tangent_shared::wasm_engine::build()
            .unwrap()
            .precompile_component(
                include_str!("../testdata/enrichment/plain.component.wat").as_bytes(),
            )
            .unwrap();
        std::fs::write(plugins_dir.join("p.cwasm"), cwasm).unwrap();
        let plugins = compiled_plugins(&cfg, &plugins_dir, None).unwrap();
        let store = state::open(&cfg.runtime.state, root).unwrap();

        // the plugin's host as `build` makes it: its table's sink from the
        // sink manager
        let sink_manager = Arc::new(SinkManager::new(&cfg.sinks).await.unwrap());
        let (engines, _components) = load(
            &cfg,
            &plugins,
            root,
            &store,
            &own_state(&cfg).unwrap(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            &sink_manager,
            1,
        )
        .unwrap();
        let mut guest = engines[0].make_store(&Arc::from("p")).unwrap();
        let sql = "SELECT count(*) AS n, count(DISTINCT n) AS different FROM Records_1";
        let statement = || Statement {
            views: Vec::new(),
            sql: sql.into(),
            max_rows: 10,
            json: true,
            max_cell: 100,
            timeout_ms: Some(10_000),
        };

        // four hours of records, acknowledged, their files open
        let ack = Arc::new(CountingAck::default());
        let frame: String = (0..40)
            .map(|n| format!("{{\"ts\":\"2026-11-12T1{}:00:00Z\",\"n\":{n}}}\n", n % 4))
            .collect();
        sink_manager
            .enqueue(
                Arc::from("lake"),
                BytesMut::from(frame.as_str()),
                vec![ack.clone() as Arc<dyn Ack>],
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while ack.count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("acknowledged");
        let all = r#"{"n":40,"different":40}"#;
        let before = guest.data_mut().query(statement()).await.unwrap();
        assert_eq!(before.trim(), all);
        assert!(!root.join("out").exists(), "no file sealed yet");

        let runtime = DagRuntime {
            router: Arc::new(Router::new(HashMap::default(), Arc::clone(&sink_manager))),
            pool: Arc::new(WorkerPool::new_for_test(vec![tokio::spawn(async {})])),
            sink_manager,
            consumer_handles: vec![],
            purge: None,
            groups: vec![],
            served: vec![],
            stop: Stop::default(),
            pending: None,
            resume: None,
            tables: Default::default(),
        };
        let down = AtomicBool::new(false);
        let shutdown = async {
            let joined = runtime
                .shutdown(Duration::from_secs(5), Duration::from_secs(10))
                .await;
            down.store(true, Ordering::SeqCst);
            joined
        };
        let asking = async {
            let mut asked = 0;
            while !down.load(Ordering::SeqCst) {
                let rows = guest.data_mut().query(statement()).await.unwrap();
                assert_eq!(rows.trim(), all, "while the sinks are joined");
                asked += 1;
            }
            asked
        };
        let (joined, asked) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(shutdown, asking)
        })
        .await
        .expect("neither hangs");
        joined.expect("the sink manager is shutdown's alone, though the plugin holds its sink");
        assert!(asked > 0);

        // sealed and sent, and still the plugin's to read
        let wal: Vec<_> = std::fs::read_dir(root.join("wal")).unwrap().collect();
        assert!(wal.is_empty(), "{wal:?}");
        let after = guest.data_mut().query(statement()).await.unwrap();
        assert_eq!(after.trim(), all);
    }

    /// A read-only pipeline whose runtime writes state is refused: a
    /// polling source keeps its cursor there.
    #[test]
    fn what_writes_state_besides_the_plugins() {
        let cfg = |yaml: &str| -> Config { serde_yaml::from_str(yaml).unwrap() };
        let logs = "runtime: {}\nsources:\n  logs: { type: sqlite, path: logs.sqlite, table: logs, partition: actor, batch_size: 40, timeout_secs: 60 }\n";
        assert_eq!(state_writer(&cfg(logs)), None);
        let okta = format!("{logs}  okta: {{ type: okta }}\n");
        assert_eq!(state_writer(&cfg(&okta)).as_deref(), Some("source okta"));
        let history =
            "runtime: {}\nplugins:\n  r: { module_type: rust, group_by: [actor], history: 3 }\n";
        assert_eq!(
            state_writer(&cfg(history)).as_deref(),
            Some("plugin r's history")
        );
    }

    /// A grouped plugin whose groups go on to a model has as many workers
    /// as the model takes requests at once, so that `concurrency` is how
    /// many the model is asked at once. Its own `workers` is what it says,
    /// and one that feeds no model has the pipeline's.
    #[test]
    fn a_grouped_plugin_before_a_model_has_the_model_s_concurrency_in_workers() {
        let cfg = |workers: &str| -> Config {
            let yaml = r#"
runtime:
  workers: 1
plugins:
  sessions:
    module_type: rust
    group_by: [id]
    WORKERS
  alone:
    module_type: rust
    group_by: [id]
models:
  judge: { url: "http://127.0.0.1:1/v1", model: m, concurrency: 16 }
  small: { url: "http://127.0.0.1:1/v1", model: m, concurrency: 3 }
inference:
  judge: { inputs: [sessions], model: judge, prompt_file: judge.md }
  second: { inputs: [sessions], model: small, prompt_file: judge.md }
"#;
            serde_yaml::from_str(&yaml.replace("    WORKERS\n", workers)).unwrap()
        };
        assert_eq!(group_workers(&cfg(""), "sessions"), 16);
        assert_eq!(group_workers(&cfg("    workers: 2\n"), "sessions"), 2);
        assert_eq!(group_workers(&cfg(""), "alone"), 1);
    }
}
