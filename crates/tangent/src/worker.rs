use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tangent_shared::dag::NodeRef;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use tokio::time::{self, Instant as TokioInstant};
use wasmtime::component::{Component, Resource};

use crate::group::{Dispatch, Group};
use crate::inference::{lines, Nodes};
use crate::pending::{Forget, Pending};
use crate::router::{RefCountAck, Router};
use crate::stop::Stop;
use crate::wasm::host::JsonLogView;
use crate::wasm::{
    self,
    mapper::Mappers,
    probe::{eval_selector, CompiledSelector},
};
use crate::{
    CONSUMER_BYTES_TOTAL, CONSUMER_OBJECTS_TOTAL, GUEST_BYTES_TOTAL, GUEST_LATENCY,
    PLUGIN_TRAPS_TOTAL,
};

#[async_trait]
pub trait Ack: Send + Sync {
    async fn ack(&self) -> Result<()>;

    /// Whether records whose walk fails can go back to where they were
    /// gathered, to go through again with what has joined them since
    /// ([`Self::failed`]): a group's ack. Not a source's.
    fn regroups(&self) -> bool {
        false
    }

    /// A node of the walk could not do its work, for a reason another time
    /// may not have. With `again` the records go back and the walk ends,
    /// this ack unfired; without, they have had their tries and go on as
    /// they are, and the ack still fires.
    async fn failed(&self, _again: bool) {}
}

pub struct Record {
    /// The record, one line of NDJSON.
    pub payload: BytesMut,
    pub ack: Option<Arc<dyn Ack>>,
    /// The source the record came in from: where its walk of the DAG starts.
    pub from: NodeRef,
}

/// Records at one node of the walk.
type Views = Vec<JsonLogView>;

/// Takes `n` records off the DAG's in-flight count when dropped: after the
/// batch has been through the DAG, or lost to an error.
struct Done(Arc<AtomicUsize>, usize);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}

/// The records as one NDJSON frame, for a sink.
fn frame_of<'a>(views: impl IntoIterator<Item = &'a JsonLogView>) -> BytesMut {
    let mut frame = BytesMut::new();
    for lv in views {
        frame.extend_from_slice(lv.to_json().as_bytes());
        frame.extend_from_slice(b"\n");
    }
    frame
}

/// A node's output frames, as the node wrote them.
type Frames = Vec<BytesMut>;

/// A node's output on its way to the node's outputs. A sink takes the frames
/// as they are; a plugin or a model needs the records, so frames are parsed
/// only then, and once.
enum Hop {
    Frames(Frames),
    Views(Views),
}

/// The frames as one, for a sink; a single frame moves.
fn join_frames(mut frames: Frames) -> BytesMut {
    if frames.len() == 1 {
        return frames.pop().expect("one frame");
    }
    let mut joined = BytesMut::with_capacity(frames.iter().map(|f| f.len() + 1).sum());
    for f in &frames {
        joined.extend_from_slice(f);
        if !f.ends_with(b"\n") {
            joined.extend_from_slice(b"\n");
        }
    }
    joined
}

/// A frame for a sink: its name and the bytes.
type Delivery = (Arc<str>, BytesMut);

/// One frame to each of `sinks`: the last takes it, the others a copy.
fn deliver(deliveries: &mut Vec<Delivery>, sinks: Vec<Arc<str>>, frame: BytesMut) {
    let mut frame = Some(frame);
    let last = sinks.len().saturating_sub(1);
    for (i, name) in sinks.into_iter().enumerate() {
        let f = if i == last {
            frame.take().expect("frame")
        } else {
            frame.as_ref().expect("frame").clone()
        };
        deliveries.push((name, f));
    }
}

/// A worker hosts every plugin, reaches every inference node, and walks the DAG
/// for each batch it is handed: a record enters at its source and goes to
/// each of the node's outputs in turn, a plugin's or a model's output being
/// the next node's input, until the sinks.
pub struct Worker {
    id: usize,
    rx: mpsc::Receiver<Record>,
    /// Whole groups for a grouped plugin, on a pool of the plugin's own: the
    /// walk starts at the plugin. Each is counted in flight from dispatch.
    groups: mpsc::Receiver<(Group, Done)>,
    mappers: Mappers,
    /// What the plugins were instantiated from, to instantiate one again
    /// after it traps.
    engine: wasm::engine::WasmEngine,
    components: Vec<(Arc<str>, Component)>,
    inference: Nodes,
    batch_max_size: usize,
    batch_max_age: Duration,
    router: Arc<Router>,
    /// Records anywhere between a source and a sink, shared with the router.
    in_flight: Arc<AtomicUsize>,
    /// The run's stop: no request to a model is sent once it is finishing,
    /// and the ones under way end when it says so.
    stop: Stop,
    /// Where the records a stop keeps from a model wait for the next start.
    /// None in a replay, and in a run that only reads its state: there they
    /// go nowhere, and are not acked.
    pending: Option<Arc<Pending>>,
    /// The way back for what is held for a model that was not reached; none
    /// where nothing is kept.
    again: Option<Arc<Again>>,
}

/// How long records held for a model that was not reached (`unreached:
/// hold`) wait before they go back to its node, and how often a model that
/// is down is tried.
const ASKS_AGAIN_EVERY: Duration = Duration::from_secs(60);

/// The way back for records an inference node holds because its model was
/// not reached (`unreached: hold`), and for those of a plugin's call that
/// ended unanswered (`attempts`). The worker that held them sends them to
/// their node again after a while, as a group through the workers' queues:
/// they wait there as any group does, and a model that is still down holds
/// them again. They are kept where a stop's are meanwhile, so a start in
/// between hands them back too.
pub(crate) struct Again {
    pending: Arc<Pending>,
    nodes: Nodes,
    /// The workers' queues of whole groups. Weak: a queue closes when its
    /// pool is done with it, whatever still waits here.
    queues: Vec<mpsc::WeakSender<(Group, Done)>>,
    rr: AtomicUsize,
    in_flight: Arc<AtomicUsize>,
    stop: Stop,
    every: Duration,
}

impl Again {
    /// Sends what is saved under `key` back through `node`, in `every` from
    /// now: or later, for an inference node whose model is down while
    /// another request is the one trying it. A run that stops first leaves
    /// the records saved for the next start.
    fn later(self: &Arc<Self>, node: &NodeRef, key: String) {
        let (again, node) = (Arc::clone(self), node.clone());
        tokio::spawn(async move {
            loop {
                let slept = tokio::time::sleep(again.every);
                if again.stop.unless_finishing(slept).await.is_none() {
                    return;
                }
                if let NodeRef::Inference { name } = &node {
                    let Some(asks) = again.nodes.get(name) else {
                        return;
                    };
                    // down and tried a moment ago: sent now they would be
                    // refused and held again, so they wait where they are
                    if !asks.takes() {
                        continue;
                    }
                }
                let saved = match again.pending.one(&key).await {
                    Ok(Some(saved)) => saved,
                    // forgotten: a start's hand-back took it through
                    Ok(None) => return,
                    Err(e) => {
                        tracing::warn!(?node, "what is held could not be read: {e:#}");
                        continue;
                    }
                };
                let group = Group {
                    node: saved.node,
                    records: saved.records,
                    context: 0,
                    done: Arc::new(Forget {
                        pending: Arc::clone(&again.pending),
                        key,
                    }),
                    saved: true,
                    tries: saved.tries,
                    waiting: None,
                };
                let queues: Vec<_> = again.queues.iter().filter_map(|q| q.upgrade()).collect();
                let start = again.rr.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = send_group(&queues, start, &again.in_flight, group).await {
                    tracing::warn!(
                        ?node,
                        "held records could not reach a worker, and stay held: {e:#}"
                    );
                }
                return;
            }
        });
    }
}

/// A whole group to one of the workers' queues, the first with room from
/// `start` on, counted in flight until its walk is done with it or it is
/// dropped on the way.
async fn send_group(
    queues: &[mpsc::Sender<(Group, Done)>],
    start: usize,
    in_flight: &Arc<AtomicUsize>,
    group: Group,
) -> Result<()> {
    let n = queues.len();
    if n == 0 {
        bail!("worker pool is closed");
    }
    let records = group.records.len();
    in_flight.fetch_add(records, Ordering::AcqRel);
    let mut job = (group, Done(Arc::clone(in_flight), records));
    let start = start % n;
    for i in 0..n {
        match queues[(start + i) % n].try_send(job) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Full(j)) | Err(TrySendError::Closed(j)) => job = j,
        }
    }
    if queues[start].send(job).await.is_err() {
        bail!("all workers unavailable");
    }
    Ok(())
}

/// The records in a node's output frames.
fn parse(frames: &Frames) -> Views {
    let mut views = Views::new();
    for frame in frames {
        for line in lines(frame) {
            let mut b = BytesMut::with_capacity(line.len());
            b.extend_from_slice(line);
            match JsonLogView::from_bytes(b) {
                Ok(lv) => views.push(lv),
                Err(e) => tracing::warn!(error = %e, "node output is not JSON; dropping"),
            }
        }
    }
    views
}

impl Worker {
    pub async fn run(mut self) -> Result<()> {
        let mut batch = Vec::<Record>::new();
        let mut total_size = 0usize;

        let mut deadline = TokioInstant::now() + self.batch_max_age;
        let sleeper = time::sleep_until(deadline);
        tokio::pin!(sleeper);

        enum Next {
            Record(Record),
            Group(Group, Done),
            NoMoreGroups,
            Closed,
            Tick,
        }

        let mut groups_open = true;
        loop {
            let next = tokio::select! {
                maybe = self.rx.recv() => match maybe {
                    Some(rec) => Next::Record(rec),
                    None => Next::Closed,
                },
                maybe = self.groups.recv(), if groups_open => match maybe {
                    Some((g, done)) => Next::Group(g, done),
                    None => Next::NoMoreGroups,
                },
                () = &mut sleeper => Next::Tick,
            };
            match next {
                Next::Group(g, done) => self.walk_group(g, done).await?,
                Next::NoMoreGroups => groups_open = false,
                Next::Closed => {
                    if !batch.is_empty() {
                        let _ = self.flush_batch(&mut batch, &mut total_size).await;
                    }
                    break;
                }
                Next::Tick => {
                    if !batch.is_empty() {
                        self.flush_batch(&mut batch, &mut total_size).await?;
                    }
                    deadline = TokioInstant::now() + self.batch_max_age;
                    sleeper.as_mut().reset(deadline);
                }
                Next::Record(rec) => {
                    if batch.is_empty() {
                        deadline = TokioInstant::now() + self.batch_max_age;
                        sleeper.as_mut().reset(deadline);
                    }

                    let payload_len = rec.payload.len();

                    // What came before goes first; a record over the size on
                    // its own finds nothing before it and goes alone below.
                    if total_size + payload_len > self.batch_max_size && !batch.is_empty() {
                        self.flush_batch(&mut batch, &mut total_size).await?;
                        deadline = TokioInstant::now() + self.batch_max_age;
                        sleeper.as_mut().reset(deadline);
                    }

                    if payload_len > self.batch_max_size && batch.is_empty() {
                        let mut single = vec![rec];
                        self.flush_batch(&mut single, &mut total_size).await?;
                        deadline = TokioInstant::now() + self.batch_max_age;
                        sleeper.as_mut().reset(deadline);
                    } else {
                        total_size += payload_len;
                        batch.push(rec);
                    }
                }
            }
        }

        Ok(())
    }

    /// A batch through the DAG, a walk per source the records came in from.
    pub async fn flush_batch(
        &mut self,
        batch: &mut Vec<Record>,
        total_size: &mut usize,
    ) -> Result<()> {
        if batch.is_empty() {
            tracing::warn!("flushed empty batch");
            return Ok(());
        }
        let _done = Done(Arc::clone(&self.in_flight), batch.len());

        // Parsed, and grouped with their acks by the source they came in from.
        let mut entries: Vec<(NodeRef, Views, Vec<_>)> = Vec::new();
        for Record { payload, from, ack } in batch.drain(..) {
            let lv = match JsonLogView::from_bytes(payload) {
                Ok(lv) => lv,
                Err(e) => {
                    // A bad record is not worth the batch, or the worker.
                    tracing::warn!(error = %e, "record is not valid JSON; dropping");
                    if let Some(a) = ack {
                        let _ = a.ack().await;
                    }
                    continue;
                }
            };
            match entries.iter_mut().find(|(node, _, _)| *node == from) {
                Some((_, views, acks)) => {
                    views.push(lv);
                    acks.extend(ack);
                }
                None => entries.push((from, vec![lv], ack.into_iter().collect())),
            }
        }

        for (from, views, upstream) in entries {
            self.walk(VecDeque::from([(from, Hop::Views(views))]), upstream)
                .await?;
        }

        batch.clear();
        *total_size = 0;
        Ok(())
    }

    /// A walk of the DAG from the first node in `queue`: each node's records
    /// go to each of its outputs, a plugin or a model turning them into the
    /// next node's records; a sink's share is collected and delivered at the
    /// end, so `upstream` is acked once every delivery is.
    async fn walk(
        &mut self,
        mut queue: VecDeque<(NodeRef, Hop)>,
        upstream: Vec<Arc<dyn Ack>>,
    ) -> Result<()> {
        let router = Arc::clone(&self.router);
        let mut deliveries: Vec<Delivery> = Vec::new();
        while let Some((node, hop)) = queue.pop_front() {
            let outs = router.outs(&node);
            let sinks: Vec<Arc<str>> = outs
                .iter()
                .filter_map(|to| match to {
                    NodeRef::Sink { name } => Some(Arc::clone(name)),
                    _ => None,
                })
                .collect();
            let nodes: Vec<&NodeRef> = outs
                .iter()
                .filter(|to| matches!(to, NodeRef::Plugin { .. } | NodeRef::Inference { .. }))
                .collect();
            // A sink or a model takes every record; plugins only those
            // their probe matches, and one no target takes goes nowhere.
            let takes_all = !sinks.is_empty()
                || nodes
                    .iter()
                    .any(|to| matches!(to, NodeRef::Inference { .. }));
            if let Some(bad) = outs.iter().find(|to| matches!(to, NodeRef::Source { .. })) {
                tracing::warn!(from = ?node, to = ?bad, "a source is not an output; dropping");
            }

            // Sinks take the node's output as it is: no parse, one copy at
            // most.
            if nodes.is_empty() {
                if !sinks.is_empty() {
                    let frame = match hop {
                        Hop::Frames(frames) => join_frames(frames),
                        Hop::Views(views) => frame_of(&views),
                    };
                    deliver(&mut deliveries, sinks, frame);
                }
                continue;
            }
            // A plugin or a model needs the records: parse now. The node's
            // sinks take its output as it came.
            let views = match hop {
                Hop::Views(views) => {
                    if !sinks.is_empty() {
                        deliver(&mut deliveries, sinks, frame_of(&views));
                    }
                    views
                }
                Hop::Frames(frames) => {
                    let views = parse(&frames);
                    if !sinks.is_empty() {
                        deliver(&mut deliveries, sinks, join_frames(frames));
                    }
                    views
                }
            };
            if views.is_empty() {
                continue;
            }
            let mut taken = vec![takes_all; views.len()];
            for to in nodes {
                let out = match to {
                    NodeRef::Plugin { name } => match router.grouper(name) {
                        // A grouped plugin's records wait in its groups;
                        // the walk goes on there when a group closes.
                        Some(grouper) => {
                            let taken_here = self.probe(name, &views, &mut taken)?;
                            if !taken_here.is_empty() {
                                grouper.add(taken_here).await?;
                            }
                            Vec::new()
                        }
                        None => {
                            let ran = self.run_plugin(name, &views, &mut taken).await?;
                            match ran.cut {
                                // The stop kept a turn from the model: what
                                // the plugin took waits for the next start.
                                Some(cut) if self.pending.is_some() => {
                                    if save(&self.pending, to, &cut).await.is_none() {
                                        return Ok(());
                                    }
                                    Vec::new()
                                }
                                _ if try_again(
                                    &self.pending,
                                    &self.again,
                                    &self.stop,
                                    to,
                                    &ran,
                                    0,
                                )
                                .await =>
                                {
                                    Vec::new()
                                }
                                _ => ran.out,
                            }
                        }
                    },
                    NodeRef::Inference { name } => {
                        let (out, unsent) =
                            run_inference(&self.inference, name, &views, &self.stop).await?;
                        // Not sent, or ended: saved for the next start, or
                        // with nowhere to save the walk ends here, unacked.
                        // Held for a model that was not reached, they go
                        // back to the group they were gathered in, which
                        // goes again with what has joined it since; or,
                        // gathered in none, to the node in a while.
                        if !unsent.is_empty() {
                            if !self.stop.finishing() && regroup(&upstream).await {
                                return Ok(());
                            }
                            let Some(key) = save(&self.pending, to, &unsent).await else {
                                return Ok(());
                            };
                            self.ask_again(name, key);
                        }
                        out
                    }
                    _ => unreachable!("sinks and sources were filtered out"),
                };
                if !out.is_empty() {
                    queue.push_back((to.clone(), Hop::Frames(out)));
                }
            }
            let missed = taken.iter().filter(|t| !**t).count();
            if missed > 0 {
                router.unrouted(&node, missed);
            }
        }

        // The group's acks cover every sink delivery.
        if deliveries.is_empty() {
            for a in upstream {
                let _ = a.ack().await;
            }
        } else {
            let shared: Arc<dyn Ack> = Arc::new(RefCountAck::new(upstream, deliveries.len()));
            for (name, frame) in deliveries {
                router
                    .sinks()
                    .enqueue(name, frame, vec![Arc::clone(&shared)])
                    .await?;
            }
        }
        Ok(())
    }

    /// A group through the node its walk starts at, and on through the DAG
    /// from there: a closed group through its plugin, on the plugin's own
    /// workers, or records a stop saved through the node they waited for.
    async fn walk_group(&mut self, mut g: Group, _done: Done) -> Result<()> {
        // told as waiting until this walk is over, however it ends
        let _waiting = g.waiting.take();
        let out = match &g.node {
            NodeRef::Plugin { name } => {
                let mut taken = vec![false; g.records.len()];
                let ran = self.run_plugin(name, &g.records, &mut taken).await?;
                if ran.cut.is_some() && self.pending.is_some() {
                    // The group waits for the next start without its
                    // history, which it is given again then. Its ack is not
                    // fired, so the key's history does not take it as seen;
                    // saved records read back stay saved as they were.
                    if !g.saved {
                        save(&self.pending, &g.node, &g.records[g.context..]).await;
                    }
                    return Ok(());
                }
                // A call that ended unanswered: the group goes back to be
                // gathered and run again, until its tries are spent.
                if let (Some((attempts, _)), true, false) =
                    (&ran.unanswered, g.done.regroups(), self.stop.finishing())
                {
                    let again = g.tries + 1 < *attempts;
                    tracing::info!(
                        node = ?g.node,
                        tried = g.tries + 1,
                        of = attempts,
                        "the call ended unanswered{}",
                        if again { ", and its group goes again" } else { ": its last try" }
                    );
                    g.done.failed(again).await;
                    if again {
                        return Ok(());
                    }
                } else if try_again(
                    &self.pending,
                    &self.again,
                    &self.stop,
                    &g.node,
                    &ran,
                    g.tries,
                )
                .await
                {
                    // the entry of the try before is done with: the new
                    // one stands for the records now
                    if g.saved {
                        let _ = g.done.ack().await;
                    }
                    return Ok(());
                }
                ran.out
            }
            NodeRef::Inference { name } => {
                let (out, unsent) =
                    run_inference(&self.inference, name, &g.records, &self.stop).await?;
                if !unsent.is_empty() {
                    if !self.stop.finishing() && regroup(std::slice::from_ref(&g.done)).await {
                        return Ok(());
                    }
                    let Some(key) = save(&self.pending, &g.node, &unsent).await else {
                        return Ok(());
                    };
                    self.ask_again(name, key);
                }
                out
            }
            other => bail!("a walk starts at a plugin or an inference node, not {other:?}"),
        };
        let queue = if out.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from([(g.node, Hop::Frames(out))])
        };
        self.walk(queue, vec![g.done]).await
    }

    /// Records just saved under `key` for inference node `name` go back to
    /// it in a while, unless it is the stop that kept them from the model:
    /// those wait for the next start.
    fn ask_again(&self, name: &Arc<str>, key: String) {
        if let (Some(again), false) = (&self.again, self.stop.finishing()) {
            let node = NodeRef::Inference {
                name: Arc::clone(name),
            };
            again.later(&node, key);
        }
    }

    /// The records plugin `name`'s probe takes, each marked in `taken`.
    fn probe(
        &self,
        name: &Arc<str>,
        views: &Views,
        taken: &mut [bool],
    ) -> Result<Vec<JsonLogView>> {
        let Some(m) = self.mappers.mappers.iter().find(|m| m.cfg_name == *name) else {
            bail!("unknown plugin {name}");
        };
        Ok(by_probe(&m.selectors, views, taken).0)
    }

    /// `views` through plugin `name`: one guest call with the records whose
    /// probe matched, each marked in `taken`. The plugin's output frame, if
    /// it wrote one, and the records it took if the stop cut the call.
    async fn run_plugin(
        &mut self,
        name: &Arc<str>,
        views: &Views,
        taken: &mut [bool],
    ) -> Result<Ran> {
        let Some(idx) = self
            .mappers
            .mappers
            .iter()
            .position(|m| m.cfg_name == *name)
        else {
            bail!("unknown plugin {name}");
        };

        let (group, bytes) = by_probe(&self.mappers.mappers[idx].selectors, views, taken);
        if group.is_empty() {
            tracing::debug!(plugin = %name, "no record matched the probe");
            return Ok(Ran::out(Vec::new()));
        }

        {
            let m = &mut self.mappers.mappers[idx];
            let drop_on_error = m.drop_on_error;

            let mut owned: Vec<Resource<JsonLogView>> = Vec::with_capacity(group.len());
            for lv in &group {
                owned.push(m.store.data_mut().table.push(lv.clone())?);
            }

            let start = Instant::now();
            let res = m
                .proc
                .tangent_logs_mapper()
                .call_process_logs(&mut m.store, &owned)
                .await;
            // Only what the guest committed stays: a transaction it left open
            // (it trapped, failed or forgot) is rolled back here.
            if m.store.data_mut().end_call() {
                tracing::warn!(
                    mapper = %m.name,
                    "the call returned with a state transaction open; rolled back"
                );
            }
            // The stop kept a turn of this call from the model.
            let cut = m.store.data_mut().take_cut();
            // Its last request of a model or the lake went unanswered: with
            // `attempts` the records may go through it again.
            let unanswered = m.store.data_mut().take_unreached() && m.attempts > 1;
            let attempts = m.attempts;
            let ran = |out: Frames| Ran {
                out,
                cut: cut.then(|| group.clone()),
                unanswered: unanswered.then(|| (attempts, group.clone())),
            };

            GUEST_LATENCY
                .with_label_values(&[&self.id.to_string()])
                .observe(start.elapsed().as_secs_f64());
            GUEST_BYTES_TOTAL.inc_by(bytes as u64);

            let frame = match res {
                Ok(Ok(frame)) => Some(frame),
                Err(trap) => {
                    // The guest trapped (a panic, an out-of-bounds access, a
                    // host failure under it). Its memory is not to be trusted
                    // any more, so it is instantiated again from the component;
                    // the worker goes on. Without this one bad record took the
                    // worker down for good.
                    tracing::error!(
                        error = ?trap,
                        mapper = %m.name,
                        records = owned.len(),
                        drop_on_error,
                        "plugin trapped; reinstantiating it"
                    );
                    PLUGIN_TRAPS_TOTAL
                        .with_label_values(&[m.cfg_name.as_ref()])
                        .inc();
                    let component = self
                        .components
                        .iter()
                        .find(|(n, _)| *n == *name)
                        .map(|(_, c)| c)
                        .ok_or_else(|| anyhow::anyhow!("no component for plugin {name}"))?;
                    self.mappers.mappers[idx] = Mappers::load_one(&self.engine, name, component)
                        .await
                        .with_context(|| format!("reinstantiating plugin {name} after a trap"))?;
                    None
                }
                Ok(Err(guest_err)) => {
                    tracing::warn!(mapper = %m.name, error = ?guest_err, drop_on_error, "guest error");
                    None
                }
            };
            let Some(frame) = frame else {
                // A failed call: its records are dropped, or go on unchanged.
                return Ok(ran(if drop_on_error {
                    Vec::new()
                } else {
                    vec![frame_of(&group)]
                }));
            };
            if frame.is_empty() {
                // A plugin that filters emits nothing for most batches.
                tracing::debug!(plugin = %name, "mapper produced empty output");
                return Ok(ran(Vec::new()));
            }
            // The guest's buffer becomes the frame without a copy.
            let frame = Bytes::from(frame)
                .try_into_mut()
                .unwrap_or_else(|b| BytesMut::from(&b[..]));
            Ok(ran(vec![frame]))
        }
    }
}

/// Whether the records of a walk that a node failed go back to the groups
/// they were gathered in: when every ack of theirs is a group's. The walk
/// ends there, unacked.
async fn regroup(upstream: &[Arc<dyn Ack>]) -> bool {
    if upstream.is_empty() || !upstream.iter().all(|a| a.regroups()) {
        return false;
    }
    for a in upstream {
        a.failed(true).await;
    }
    true
}

/// Whether a plugin's call that ended unanswered is to be made again
/// (`attempts`): its records, with which it has now been made `tries`
/// times and once more, are saved and go back through `node` in a
/// while, and what the call wrote is to be left out. Not the last try,
/// whose output goes on whatever it is; nor in a run that is stopping
/// or keeps nothing. A free function for the reason [`run_inference`] is
/// one.
async fn try_again(
    pending: &Option<Arc<Pending>>,
    again: &Option<Arc<Again>>,
    stop: &Stop,
    node: &NodeRef,
    ran: &Ran,
    tries: usize,
) -> bool {
    let Some((attempts, records)) = &ran.unanswered else {
        return false;
    };
    let (Some(pending), Some(again)) = (pending, again) else {
        return false;
    };
    if tries + 1 >= *attempts || stop.finishing() {
        return false;
    }
    match pending.save_tried(node, records, tries + 1).await {
        Ok(Some(key)) => {
            tracing::info!(
                ?node,
                records = records.len(),
                tried = tries + 1,
                of = attempts,
                "the call ended unanswered, and is made again in a while"
            );
            again.later(node, key);
            true
        }
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(
                ?node,
                "could not be saved to try again, and goes on as it is: {e:#}"
            );
            false
        }
    }
}

/// Records kept from a model, by the stop or because it was not reached,
/// saved for `node` until they are handed back: the key they are under.
/// None when there is nowhere to save them, or the save failed: the walk
/// that held them ends, and its source is not acked. A free function for
/// the reason [`run_inference`] is one.
async fn save(
    pending: &Option<Arc<Pending>>,
    node: &NodeRef,
    records: &[JsonLogView],
) -> Option<String> {
    let pending = pending.as_ref()?;
    match pending.save(node, records).await {
        Ok(key) => {
            tracing::info!(?node, records = records.len(), "saved to be handed back");
            key
        }
        Err(e) => {
            tracing::error!(
                ?node,
                records = records.len(),
                "could not be saved, and are left out: {e:#}"
            );
            None
        }
    }
}

/// What a plugin made of the records it took.
struct Ran {
    /// Its output frame, if it wrote one.
    out: Frames,
    /// The records it took, when the stop kept one of its model turns from
    /// the model: `out` is then what it made of a conversation cut short,
    /// which a run that can save the records leaves out.
    cut: Option<Vec<JsonLogView>>,
    /// The plugin's `attempts` and the records it took, when the call's
    /// last request of a model or of the lake went unanswered.
    unanswered: Option<(usize, Vec<JsonLogView>)>,
}

impl Ran {
    fn out(out: Frames) -> Self {
        Self {
            out,
            cut: None,
            unanswered: None,
        }
    }
}

/// The records `selectors` take, with their bytes. Each record taken is
/// marked in `taken`.
fn by_probe(
    selectors: &[CompiledSelector],
    views: &Views,
    taken: &mut [bool],
) -> (Vec<JsonLogView>, usize) {
    let mut group = Vec::new();
    let mut bytes = 0;
    for (i, lv) in views.iter().enumerate() {
        if !selectors.iter().any(|s| eval_selector(s, lv)) {
            continue;
        }
        taken[i] = true;
        bytes += lv.byte_len();
        group.push(lv.clone());
    }
    (group, bytes)
}

/// `views` through inference node `name`, `concurrency` at a time: the
/// records the model answered, annotated and in the order given, and the
/// ones the stop kept from it, which is all of them once the requests are
/// ended. A free function rather than a method: the worker's guest stores
/// are not `Sync`, so a `&Worker` cannot be held across the model's await.
async fn run_inference(
    nodes: &Nodes,
    name: &Arc<str>,
    views: &Views,
    stop: &Stop,
) -> Result<(Frames, Views)> {
    let Some(node) = nodes.get(name) else {
        bail!("unknown inference node {name}");
    };
    let records: Vec<serde_json::Value> = views
        .iter()
        .map(|lv| serde_json::from_str(&lv.to_json()).unwrap_or(serde_json::Value::Null))
        .collect();
    let Some(annotated) = stop.unless_ended(node.annotate_unsent(records)).await else {
        tracing::info!(node = %name, records = views.len(), "stopped before the model answered");
        return Ok((Vec::new(), views.clone()));
    };
    let mut frame = BytesMut::new();
    let mut unsent = Views::new();
    for (answer, view) in annotated.into_iter().zip(views) {
        match answer {
            Some(v) => {
                frame.extend_from_slice(&serde_json::to_vec(&v)?);
                frame.extend_from_slice(b"\n");
            }
            None => unsent.push(view.clone()),
        }
    }
    if !unsent.is_empty() {
        match stop.finishing() {
            true => {
                tracing::info!(node = %name, records = unsent.len(), "not sent to the model: the run is stopping");
            }
            false => {
                tracing::info!(node = %name, records = unsent.len(), "held for a model that was not reached");
            }
        }
    }
    Ok((
        if frame.is_empty() {
            Vec::new()
        } else {
            vec![frame]
        },
        unsent,
    ))
}

pub struct WorkerPool {
    senders: Vec<mpsc::Sender<Record>>,
    /// Each worker's queue of whole groups.
    group_senders: Vec<mpsc::Sender<(Group, Done)>>,
    rr: AtomicUsize,
    handles: Vec<JoinHandle<()>>,
    in_flight: Arc<AtomicUsize>,
}

impl WorkerPool {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        size: usize,
        engines: Vec<wasm::engine::WasmEngine>,
        components: Vec<Vec<(Arc<str>, Component)>>,
        inference: Nodes,
        batch_max_size: usize,
        batch_max_age: Duration,
        router: Arc<Router>,
        stop: Stop,
        pending: Option<Arc<Pending>>,
    ) -> anyhow::Result<Self> {
        let mut senders = Vec::with_capacity(size);
        let mut group_senders = Vec::with_capacity(size);
        let mut handles = Vec::with_capacity(size);
        let in_flight = router.in_flight_counter();

        let ch_capacity = 4096;
        // Every worker's queue of groups first: what a worker holds for a
        // model goes back through any of them.
        let mut group_queues = Vec::with_capacity(size);
        for _ in 0..engines.len() {
            let (group_tx, groups) = mpsc::channel::<(Group, Done)>(16);
            group_senders.push(group_tx);
            group_queues.push(groups);
        }
        let again = pending.as_ref().map(|pending| {
            Arc::new(Again {
                pending: Arc::clone(pending),
                nodes: Arc::clone(&inference),
                queues: group_senders.iter().map(mpsc::Sender::downgrade).collect(),
                rr: AtomicUsize::new(0),
                in_flight: Arc::clone(&in_flight),
                stop: stop.clone(),
                every: ASKS_AGAIN_EVERY,
            })
        });
        let engines = engines.into_iter().zip(components).zip(group_queues);
        for (i, ((engine, comps), groups)) in engines.enumerate() {
            let (tx, rx) = mpsc::channel::<Record>(ch_capacity);
            senders.push(tx);

            let mut mappers = Mappers::load_all(&engine, &comps).await?;
            if let Some(first) = mappers.mappers.first_mut() {
                let start = Instant::now();
                let warmed = first
                    .proc
                    .tangent_logs_mapper()
                    .call_metadata(&mut first.store)
                    .await;
                first.store.data_mut().end_call();
                match warmed {
                    Ok(_) => tracing::info!(
                        target:"sidecar",
                        "worker {i} warmup in {} µs",
                        start.elapsed().as_micros()
                    ),
                    Err(e) => tracing::warn!(
                        target:"sidecar",
                        "worker {i} warmup failed after {} µs: {e}",
                        start.elapsed().as_micros()
                    ),
                }
            }

            let worker = Worker {
                id: i,
                rx,
                groups,
                mappers,
                engine,
                components: comps,
                inference: Arc::clone(&inference),
                batch_max_size,
                batch_max_age,
                router: Arc::clone(&router),
                in_flight: Arc::clone(&in_flight),
                stop: stop.clone(),
                pending: pending.clone(),
                again: again.clone(),
            };
            let h = tokio::spawn(async move {
                if let Err(e) = worker.run().await {
                    tracing::error!("worker {i} exited: {e:#}");
                }
            });
            handles.push(h);
        }

        Ok(Self {
            senders,
            group_senders,
            rr: AtomicUsize::new(0),
            handles,
            in_flight,
        })
    }

    pub async fn dispatch(&self, mut job: Record) -> Result<()> {
        let n = self.senders.len();
        if n == 0 {
            anyhow::bail!("worker pool is closed")
        }

        CONSUMER_BYTES_TOTAL.inc_by(job.payload.len() as u64);
        CONSUMER_OBJECTS_TOTAL.inc();

        // Counted from here until a worker has walked it through the DAG (`Done`).
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % n;
        for i in 0..n {
            let idx = (start + i) % n;
            match self.senders[idx].try_send(job) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(j)) | Err(TrySendError::Closed(j)) => {
                    job = j;
                }
            }
        }

        let idx = start;
        if let Err(_e) = self.senders[idx].send(job).await {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!("all workers unavailable; dropping job");
            anyhow::bail!("all workers unavailable")
        }

        Ok(())
    }

    pub async fn join(self) {
        let WorkerPool {
            senders,
            group_senders,
            rr: _,
            mut handles,
            in_flight: _,
        } = self;
        drop(senders);
        drop(group_senders);

        for h in handles.drain(..) {
            let _ = h.await;
        }
    }
}

/// A grouped plugin's pool takes its closed groups whole, each to one worker.
#[async_trait]
impl Dispatch for WorkerPool {
    async fn dispatch(&self, group: Group) -> Result<()> {
        let start = self.rr.fetch_add(1, Ordering::Relaxed);
        send_group(&self.group_senders, start, &self.in_flight, group).await
    }
}

#[cfg(test)]
impl WorkerPool {
    pub fn new_for_test(handles: Vec<JoinHandle<()>>) -> Self {
        Self {
            senders: Vec::new(),
            group_senders: Vec::new(),
            rr: AtomicUsize::new(0),
            handles,
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inference::stub;
    use crate::pending::Saved;
    use crate::sinks::manager::{Sink, SinkManager, SinkWrite};
    use crate::state::StateStore;
    use crate::wasm::engine::WasmEngine;
    use ahash::AHashMap as HashMap;
    use serde_json::Value;
    use tangent_shared::runtime::StateConfig;
    use tokio::sync::Mutex;

    /// A record no probe matches is not taken; each taken one is marked,
    /// whichever target took it.
    #[test]
    fn a_probe_marks_the_records_it_takes() {
        use crate::wasm::host::exports::tangent::logs::mapper::{Pred, Selector};
        use crate::wasm::host::tangent::logs::log::Scalar;
        use crate::wasm::probe::compile_selector;

        let source_is = |names: &[&str]| {
            vec![compile_selector(&Selector {
                any: vec![],
                all: vec![Pred::In((
                    "source".into(),
                    names.iter().map(|n| Scalar::Str(n.to_string())).collect(),
                ))],
                none: vec![],
            })
            .unwrap()]
        };
        let views: Views = ["okta", "cloudtrail", "mystery", "okta"]
            .iter()
            .map(|s| {
                let line = format!("{{\"source\":\"{s}\"}}");
                JsonLogView::from_bytes(BytesMut::from(line.as_str())).unwrap()
            })
            .collect();
        let mut taken = vec![false; views.len()];
        let (okta, _) = by_probe(&source_is(&["okta"]), &views, &mut taken);
        assert_eq!(okta.len(), 2);
        let (aws, _) = by_probe(&source_is(&["cloudtrail"]), &views, &mut taken);
        assert_eq!(aws.len(), 1);
        assert_eq!(
            taken,
            [true, true, false, true],
            "the mystery record went nowhere"
        );
    }

    #[derive(Default)]
    struct RecordingSink {
        writes: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Sink for RecordingSink {
        async fn write(&self, req: SinkWrite) -> Result<()> {
            self.writes
                .lock()
                .await
                .push(String::from_utf8_lossy(&req.payload).into_owned());
            Ok(())
        }
    }

    #[derive(Default)]
    struct CountingAck(AtomicUsize);

    #[async_trait]
    impl Ack for CountingAck {
        async fn ack(&self) -> Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A worker walks source → judge → sink: every record reaches the sink
    /// in order, annotated under the node's name, and its ack fires once the
    /// sink has it. A line that is not JSON is dropped and acked, and the
    /// worker goes on.
    #[tokio::test]
    async fn a_worker_walks_the_dag_from_the_source() {
        let (url, _seen) = stub::model().await;
        let dir = stub::dir("walk");
        let source = NodeRef::Source {
            name: Arc::from("events"),
        };
        let judge: Arc<str> = Arc::from("judge");
        let sink_name: Arc<str> = Arc::from("out");
        let sink = Arc::new(RecordingSink::default());
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name.clone(), sink.clone() as Arc<dyn Sink>)],
            1,
        ));
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        outs.insert(
            source.clone(),
            vec![NodeRef::Inference {
                name: judge.clone(),
            }],
        );
        outs.insert(
            NodeRef::Inference {
                name: judge.clone(),
            },
            vec![NodeRef::Sink { name: sink_name }],
        );
        let router = Arc::new(Router::new(outs, Arc::clone(&sink_manager)));
        let in_flight = router.in_flight_counter();
        let inference = stub::config(&url).nodes("judge", &dir).unwrap();
        let (tx, rx) = mpsc::channel(16);
        let store: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let worker = Worker {
            id: 0,
            rx,
            groups: mpsc::channel(1).1,
            mappers: Mappers {
                mappers: Vec::new(),
            },
            engine: WasmEngine::new(
                Arc::clone(&store),
                0,
                Default::default(),
                Default::default(),
                Default::default(),
                true,
            )
            .unwrap(),
            components: Vec::new(),
            inference,
            batch_max_size: 1 << 20,
            batch_max_age: Duration::from_millis(20),
            router: Arc::clone(&router),
            in_flight: Arc::clone(&in_flight),
            stop: Stop::default(),
            pending: None,
            again: None,
        };
        let handle = tokio::spawn(worker.run());

        let ack = Arc::new(CountingAck::default());
        in_flight.fetch_add(1, Ordering::AcqRel);
        tx.send(Record {
            payload: BytesMut::from("not json\n"),
            ack: Some(ack.clone() as Arc<dyn Ack>),
            from: source.clone(),
        })
        .await
        .unwrap();
        for (i, msg) in ["fine", "bad login", "fine"].iter().enumerate() {
            in_flight.fetch_add(1, Ordering::AcqRel);
            tx.send(Record {
                payload: BytesMut::from(
                    format!("{{\"id\":{},\"msg\":\"{msg}\"}}\n", i + 1).as_str(),
                ),
                ack: Some(ack.clone() as Arc<dyn Ack>),
                from: source.clone(),
            })
            .await
            .unwrap();
        }
        drop(tx);
        handle.await.unwrap().unwrap();
        assert_eq!(
            router.in_flight(),
            0,
            "the walk is the whole in-flight span"
        );
        drop(router);
        Arc::try_unwrap(sink_manager)
            .ok()
            .expect("sink manager refs")
            .join()
            .await
            .unwrap();

        let writes = sink.writes.lock().await.clone();
        let lines: Vec<Value> = writes
            .iter()
            .flat_map(|w| w.lines())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines
                .iter()
                .map(|v| v["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            [1, 2, 3],
            "in order past the model"
        );
        assert_eq!(lines[1]["judge"]["flag"], true);
        assert_eq!(lines[0]["judge"]["flag"], false);
        assert_eq!(lines[2]["judge"]["flag"], false);
        assert_eq!(
            ack.0.load(Ordering::SeqCst),
            4,
            "every record acked once the sink had it, and the bad line dropped"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A stop ends a call the model never answers; none starts after.
    #[tokio::test]
    async fn stop_ends_a_hung_call() {
        let (url, taken) = stub::silent().await;
        let dir = stub::dir("stop-call");
        let judge: Arc<str> = Arc::from("judge");
        let mut cfg = stub::config(&url);
        cfg.model.timeout_ms = 600_000;
        let nodes = cfg.nodes("judge", &dir).unwrap();
        let views: Views = vec![JsonLogView::from_bytes(BytesMut::from("{\"id\":1}")).unwrap()];
        let stop = Stop::default();
        tokio::spawn({
            let (stop, taken) = (stop.clone(), Arc::clone(&taken));
            async move {
                while taken.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                stop.end();
            }
        });
        let out = tokio::time::timeout(
            Duration::from_secs(2),
            run_inference(&nodes, &judge, &views, &stop),
        )
        .await
        .expect("the stop ends the call");
        let (answered, unsent) = out.unwrap();
        assert!(answered.is_empty());
        assert_eq!(unsent.len(), 1, "the record is handed back");
        let (answered, unsent) = run_inference(&nodes, &judge, &views, &stop).await.unwrap();
        assert!(answered.is_empty());
        assert_eq!(unsent.len(), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            taken.load(Ordering::SeqCst),
            1,
            "nothing asked after the stop"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A group cut off at the model is neither delivered nor acked; another source's is.
    #[tokio::test]
    async fn stop_drops_only_the_stopped_group() {
        let (url, taken) = stub::silent().await;
        let dir = stub::dir("stop-walk");
        let judged = NodeRef::Source {
            name: Arc::from("actors"),
        };
        let ingest = NodeRef::Source {
            name: Arc::from("ingest"),
        };
        let judge: Arc<str> = Arc::from("judge");
        let sink_name: Arc<str> = Arc::from("out");
        let to_sink = NodeRef::Sink {
            name: sink_name.clone(),
        };
        let sink = Arc::new(RecordingSink::default());
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name.clone(), sink.clone() as Arc<dyn Sink>)],
            1,
        ));
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        outs.insert(
            judged.clone(),
            vec![
                to_sink.clone(),
                NodeRef::Inference {
                    name: judge.clone(),
                },
            ],
        );
        outs.insert(
            NodeRef::Inference {
                name: judge.clone(),
            },
            vec![to_sink.clone()],
        );
        outs.insert(ingest.clone(), vec![to_sink]);
        let router = Arc::new(Router::new(outs, Arc::clone(&sink_manager)));
        let in_flight = router.in_flight_counter();
        let mut cfg = stub::config(&url);
        cfg.model.timeout_ms = 600_000;
        let inference = cfg.nodes("judge", &dir).unwrap();
        let (tx, rx) = mpsc::channel(16);
        let store: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let stop = Stop::default();
        let worker = Worker {
            id: 0,
            rx,
            groups: mpsc::channel(1).1,
            mappers: Mappers {
                mappers: Vec::new(),
            },
            engine: WasmEngine::new(
                Arc::clone(&store),
                0,
                Default::default(),
                Default::default(),
                Default::default(),
                true,
            )
            .unwrap(),
            components: Vec::new(),
            inference,
            batch_max_size: 1 << 20,
            batch_max_age: Duration::from_millis(200),
            router: Arc::clone(&router),
            in_flight: Arc::clone(&in_flight),
            stop: stop.clone(),
            pending: None,
            again: None,
        };
        let handle = tokio::spawn(worker.run());

        let judged_ack = Arc::new(CountingAck::default());
        let ingest_ack = Arc::new(CountingAck::default());
        let send = |id: usize, from: &NodeRef, ack: &Arc<CountingAck>| {
            in_flight.fetch_add(1, Ordering::AcqRel);
            tx.send(Record {
                payload: BytesMut::from(format!("{{\"id\":{id}}}\n").as_str()),
                ack: Some(ack.clone() as Arc<dyn Ack>),
                from: from.clone(),
            })
        };
        // one batch: each source's record is its own group
        send(1, &judged, &judged_ack).await.unwrap();
        send(10, &ingest, &ingest_ack).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while taken.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the model is asked");
        stop.end();
        send(2, &judged, &judged_ack).await.unwrap();
        send(11, &ingest, &ingest_ack).await.unwrap();
        drop(tx);
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("the worker does not wait on the model")
            .unwrap()
            .unwrap();
        assert_eq!(router.in_flight(), 0);
        drop(router);
        Arc::try_unwrap(sink_manager)
            .ok()
            .expect("sink manager refs")
            .join()
            .await
            .unwrap();

        let ids: Vec<i64> = sink
            .writes
            .lock()
            .await
            .iter()
            .flat_map(|w| w.lines())
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["id"]
                    .as_i64()
                    .unwrap()
            })
            .collect();
        assert_eq!(ids, [10, 11]);
        assert_eq!(ingest_ack.0.load(Ordering::SeqCst), 2);
        assert_eq!(judged_ack.0.load(Ordering::SeqCst), 0);
        assert_eq!(taken.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A group whose judge's model is not reached goes back to where it was
    /// gathered: its ack is told so and is not fired, and nothing of it is
    /// kept apart or reaches a sink.
    #[tokio::test]
    async fn a_group_whose_model_is_not_reached_goes_back_to_be_gathered() {
        #[derive(Default)]
        struct Gathered {
            back: AtomicUsize,
            acked: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl Ack for Gathered {
            async fn ack(&self) -> Result<()> {
                self.acked.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn regroups(&self) -> bool {
                true
            }
            async fn failed(&self, again: bool) {
                assert!(again);
                self.back.fetch_add(1, Ordering::SeqCst);
            }
        }

        let dir = stub::dir("regroup");
        let judge = NodeRef::Inference {
            name: Arc::from("judge"),
        };
        let sink_name: Arc<str> = Arc::from("out");
        let sink = Arc::new(RecordingSink::default());
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name.clone(), sink.clone() as Arc<dyn Sink>)],
            1,
        ));
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        outs.insert(judge.clone(), vec![NodeRef::Sink { name: sink_name }]);
        let router = Arc::new(Router::new(outs, Arc::clone(&sink_manager)));
        let kept: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let pending = Pending::new(kept);
        let stop = Stop::default();
        // nothing listens here
        let mut asked = stub::config("http://127.0.0.1:9/v1");
        asked.node.unreached = tangent_shared::inference::Unreached::Hold;
        let nodes = asked.nodes_until("judge", &dir, &stop).unwrap();
        nodes["judge"].keep(true);
        let (groups_tx, groups) = mpsc::channel(4);
        let (tx, rx) = mpsc::channel(4);
        let running = tokio::spawn(worker(&router, nodes, &stop, &pending, rx, groups).run());

        let done = Arc::new(Gathered::default());
        router.in_flight_counter().fetch_add(1, Ordering::AcqRel);
        let group = Group {
            node: judge,
            records: vec![JsonLogView::from_bytes(BytesMut::from("{\"id\":1}")).unwrap()],
            context: 0,
            done: done.clone() as Arc<dyn Ack>,
            saved: false,
            tries: 0,
            waiting: None,
        };
        groups_tx
            .send((group, Done(router.in_flight_counter(), 1)))
            .await
            .ok()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while done.back.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("it goes back");
        drop((tx, groups_tx));
        running.await.unwrap().unwrap();
        assert_eq!(done.back.load(Ordering::SeqCst), 1);
        assert_eq!(done.acked.load(Ordering::SeqCst), 0, "not through");
        assert!(
            pending.saved().await.unwrap().is_empty(),
            "kept nowhere else"
        );
        assert!(sink.writes.lock().await.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A judge whose model is not reached holds its record, which goes on
    /// to no sink with an error, and is asked again until the model answers:
    /// then it is judged, reaches the sink and is forgotten.
    #[tokio::test]
    async fn a_record_held_for_a_model_is_asked_again_until_it_answers() {
        let dir = stub::dir("held");
        let source = NodeRef::Source {
            name: Arc::from("actors"),
        };
        let judge = NodeRef::Inference {
            name: Arc::from("judge"),
        };
        let sink_name: Arc<str> = Arc::from("out");
        let sink = Arc::new(RecordingSink::default());
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name.clone(), sink.clone() as Arc<dyn Sink>)],
            1,
        ));
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        outs.insert(source.clone(), vec![judge.clone()]);
        outs.insert(judge.clone(), vec![NodeRef::Sink { name: sink_name }]);
        let router = Arc::new(Router::new(outs, Arc::clone(&sink_manager)));
        let kept: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let pending = Pending::new(kept);

        // The model fails a "flaky" request twice with a 500, then answers.
        let (url, seen) = stub::model().await;
        let stop = Stop::default();
        let mut asked = stub::config(&url);
        asked.node.unreached = tangent_shared::inference::Unreached::Hold;
        let nodes = asked.nodes_until("judge", &dir, &stop).unwrap();
        nodes["judge"].keep(true);
        nodes["judge"].tried_every(Duration::from_millis(30));
        let (groups_tx, groups) = mpsc::channel(4);
        let (tx, rx) = mpsc::channel(4);
        // the worker's own way back for what it holds, as a run gives it
        let again = Arc::new(Again {
            pending: Arc::clone(&pending),
            nodes: Arc::clone(&nodes),
            queues: vec![groups_tx.downgrade()],
            rr: AtomicUsize::new(0),
            in_flight: router.in_flight_counter(),
            stop: stop.clone(),
            every: Duration::from_millis(40),
        });
        let mut held = worker(&router, Arc::clone(&nodes), &stop, &pending, rx, groups);
        held.again = Some(again);
        let running = tokio::spawn(held.run());
        let ack = Arc::new(CountingAck::default());
        router.in_flight_counter().fetch_add(1, Ordering::AcqRel);
        tx.send(Record {
            payload: BytesMut::from("{\"id\":1,\"msg\":\"flaky bad link\"}\n"),
            ack: Some(ack.clone() as Arc<dyn Ack>),
            from: source.clone(),
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while pending.saved().await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the record is held");
        assert!(
            sink.writes.lock().await.is_empty(),
            "no error goes on in its place"
        );

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let judged = !sink.writes.lock().await.is_empty();
                if judged && pending.saved().await.unwrap().is_empty() && router.in_flight() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("it is judged once the model answers");
        assert_eq!(seen.lock().await.len(), 3, "asked once, and twice again");
        assert!(!nodes["judge"].down());
        let writes = sink.writes.lock().await;
        let lines: Vec<Value> = writes
            .iter()
            .flat_map(|w| w.lines())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 1, "judged once: {lines:?}");
        assert_eq!(lines[0]["judge"]["flag"], true, "{lines:?}");
        drop(writes);
        drop((tx, groups_tx));
        running.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A plugin's call that ended unanswered is made again while it has
    /// tries left: its records are saved with the count and come back as a
    /// group for the plugin, and the last try is left to go on as it is.
    #[tokio::test]
    async fn a_call_that_ended_unanswered_is_made_again_until_its_tries_are_spent() {
        let store: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let pending = Some(Pending::new(store));
        let (queue, mut groups) = mpsc::channel(4);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let stop = Stop::default();
        let again = Some(Arc::new(Again {
            pending: Arc::clone(pending.as_ref().unwrap()),
            nodes: Nodes::default(),
            queues: vec![queue.downgrade()],
            rr: AtomicUsize::new(0),
            in_flight: Arc::clone(&in_flight),
            stop: stop.clone(),
            every: Duration::from_millis(20),
        }));
        let review = NodeRef::Plugin {
            name: Arc::from("review"),
        };
        let alert = JsonLogView::from_bytes(BytesMut::from("{\"id\":1}")).unwrap();
        let ran = |attempts| Ran {
            out: vec![BytesMut::from("{\"review\":{\"error\":\"no reply\"}}\n")],
            cut: None,
            unanswered: Some((attempts, vec![alert.clone()])),
        };

        // answered, or a plugin that asks once: it goes on as it is
        assert!(!try_again(&pending, &again, &stop, &review, &Ran::out(Vec::new()), 0).await);
        // the first of three tries: saved, and back in a while
        assert!(try_again(&pending, &again, &stop, &review, &ran(3), 0).await);
        let held = pending.as_ref().unwrap().saved().await.unwrap();
        assert_eq!((held.len(), held[0].tries), (1, 1));
        let (back, _done) = tokio::time::timeout(Duration::from_secs(5), groups.recv())
            .await
            .expect("it comes back")
            .unwrap();
        assert_eq!((back.node.clone(), back.records.len()), (review.clone(), 1));
        assert!(back.saved);
        assert_eq!(back.tries, 1);
        // the second: again
        assert!(try_again(&pending, &again, &stop, &review, &ran(3), back.tries).await);
        // the third is the last: what it wrote goes on
        assert!(!try_again(&pending, &again, &stop, &review, &ran(3), 2).await);
        // and a run that is stopping tries nothing again
        stop.finish();
        assert!(!try_again(&pending, &again, &stop, &review, &ran(3), 0).await);
    }

    /// A worker of no plugins over `router`, as a run builds one.
    fn worker(
        router: &Arc<Router>,
        inference: Nodes,
        stop: &Stop,
        pending: &Arc<Pending>,
        rx: mpsc::Receiver<Record>,
        groups: mpsc::Receiver<(Group, Done)>,
    ) -> Worker {
        let store: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        Worker {
            id: 0,
            rx,
            groups,
            mappers: Mappers {
                mappers: Vec::new(),
            },
            engine: WasmEngine::new(
                store,
                0,
                Default::default(),
                Default::default(),
                Default::default(),
                true,
            )
            .unwrap(),
            components: Vec::new(),
            inference,
            batch_max_size: 1 << 20,
            batch_max_age: Duration::from_millis(50),
            router: Arc::clone(router),
            in_flight: router.in_flight_counter(),
            stop: stop.clone(),
            pending: Some(Arc::clone(pending)),
            again: None,
        }
    }

    /// A run that is stopping sends the model nothing: the record that was
    /// about to be asked about is saved for the judge and its source acked,
    /// and what the walk had for a sink is delivered. Handed back at the
    /// next start, the record is judged, reaches the sink and is forgotten.
    #[tokio::test]
    async fn a_stop_saves_what_waits_for_a_model_and_the_next_start_hands_it_back() {
        let dir = stub::dir("stop-save");
        let source = NodeRef::Source {
            name: Arc::from("actors"),
        };
        let judge = NodeRef::Inference {
            name: Arc::from("judge"),
        };
        let sink_name: Arc<str> = Arc::from("out");
        let to_sink = NodeRef::Sink {
            name: sink_name.clone(),
        };
        let sink = Arc::new(RecordingSink::default());
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name.clone(), sink.clone() as Arc<dyn Sink>)],
            1,
        ));
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        outs.insert(source.clone(), vec![to_sink.clone(), judge.clone()]);
        outs.insert(judge.clone(), vec![to_sink]);
        let router = Arc::new(Router::new(outs, Arc::clone(&sink_manager)));
        let kept: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let pending = Pending::new(kept);

        // The run that is stopped: its model would never answer.
        let (silent, taken) = stub::silent().await;
        let stop = Stop::default();
        let nodes = stub::config(&silent)
            .nodes_until("judge", &dir, &stop)
            .unwrap();
        let (tx, rx) = mpsc::channel(16);
        let stopped =
            tokio::spawn(worker(&router, nodes, &stop, &pending, rx, mpsc::channel(1).1).run());
        stop.finish();
        let ack = Arc::new(CountingAck::default());
        router.in_flight_counter().fetch_add(1, Ordering::AcqRel);
        tx.send(Record {
            payload: BytesMut::from("{\"id\":1}\n"),
            ack: Some(ack.clone() as Arc<dyn Ack>),
            from: source.clone(),
        })
        .await
        .unwrap();
        drop(tx);
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("the worker does not wait on the model")
            .unwrap()
            .unwrap();
        assert_eq!(taken.load(Ordering::SeqCst), 0, "nothing is sent");
        let saved = pending.saved().await.unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].node, judge);
        assert_eq!(saved[0].records.len(), 1);

        // The next start: a model that answers, and the saved record handed
        // back to the judge.
        let (answers, _) = stub::model().await;
        let stop = Stop::default();
        let nodes = stub::config(&answers)
            .nodes_until("judge", &dir, &stop)
            .unwrap();
        let (groups_tx, groups) = mpsc::channel(1);
        let (tx, rx) = mpsc::channel(1);
        let next = tokio::spawn(worker(&router, nodes, &stop, &pending, rx, groups).run());
        for Saved {
            key,
            node,
            records,
            tries,
        } in saved
        {
            let done = Done(router.in_flight_counter(), records.len());
            router
                .in_flight_counter()
                .fetch_add(records.len(), Ordering::AcqRel);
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
            groups_tx.send((group, done)).await.ok().unwrap();
        }
        // The worker is done with it before its queues close: one that
        // finds them closed ends, whatever is still queued.
        tokio::time::timeout(Duration::from_secs(5), async {
            while router.in_flight() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the judge answers");
        drop((tx, groups_tx));
        next.await.unwrap().unwrap();
        drop(router);
        Arc::try_unwrap(sink_manager)
            .ok()
            .expect("sink manager refs")
            .join()
            .await
            .unwrap();

        let writes = sink.writes.lock().await;
        let lines: Vec<Value> = writes
            .iter()
            .flat_map(|w| w.lines())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].get("judge").is_none(), "the source's own line");
        assert!(lines[1].get("judge").is_some(), "the judged one: {lines:?}");
        assert_eq!(ack.0.load(Ordering::SeqCst), 1, "saved is delivered");
        assert!(pending.saved().await.unwrap().is_empty(), "and forgotten");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A plugin that traps on every call. Its metadata and probe (one empty
    /// selector: every record) are static data.
    const TRAPS: &str = r#"
(component
  (import "tangent:logs/log@0.1.0" (instance $log
    (export "logview" (type (sub resource)))))
  (alias export $log "logview" (type $logview))
  (core module $m
    (memory (export "memory") 1)
    (global $next (mut i32) (i32.const 1024))
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      (local.set $p (global.get $next))
      (global.set $next (i32.and
        (i32.add (i32.add (local.get $p) (local.get 3)) (i32.const 7))
        (i32.const -8)))
      (local.get $p))
    (data (i32.const 0) "fail0")
    (data (i32.const 16) "\00\00\00\00\04\00\00\00\04\00\00\00\01\00\00\00")
    (data (i32.const 32) "\30\00\00\00\01\00\00\00")
    (func (export "metadata") (result i32) (i32.const 16))
    (func (export "probe") (result i32) (i32.const 32))
    (func (export "process-logs") (param i32 i32) (result i32) unreachable))
  (core instance $i (instantiate $m))
  (type $scalar (variant (case "str" string) (case "int" s64) (case "float" f64)
    (case "boolean" bool) (case "bytes" (list u8))))
  (type $meta (record (field "name" string) (field "version" string)))
  (type $pred (variant (case "has" string) (case "eq" (tuple string $scalar))
    (case "prefix" (tuple string string)) (case "in" (tuple string (list $scalar)))
    (case "gt" (tuple string f64)) (case "regex" (tuple string string))))
  (type $selector (record (field "any" (list $pred)) (field "all" (list $pred))
    (field "none" (list $pred))))
  (func $metadata (result $meta)
    (canon lift (core func $i "metadata") (memory (core memory $i "memory"))))
  (func $probe (result (list $selector))
    (canon lift (core func $i "probe") (memory (core memory $i "memory"))))
  (func $process (param "input" (list (own $logview))) (result (result (list u8) (error string)))
    (canon lift (core func $i "process-logs") (memory (core memory $i "memory"))
      (realloc (core func $i "cabi_realloc"))))
  (instance $mapper
    (export "scalar" (type $scalar))
    (export "meta" (type $meta))
    (export "pred" (type $pred))
    (export "selector" (type $selector))
    (export "metadata" (func $metadata))
    (export "probe" (func $probe))
    (export "process-logs" (func $process)))
  (export "tangent:logs/mapper@0.1.0" (instance $mapper)))
"#;

    /// A failed call's records are dropped, or with `drop_on_error: false`
    /// go on to the next node unchanged.
    #[tokio::test]
    async fn a_failed_call_passes_its_records_on_when_asked() {
        let dir = stub::dir("pass-on-error");
        let cwasm = dir.join("traps.cwasm");
        let compiled = tangent_shared::wasm_engine::build()
            .unwrap()
            .precompile_component(TRAPS.as_bytes())
            .unwrap();
        std::fs::write(&cwasm, compiled).unwrap();
        let store: Arc<dyn StateStore> =
            Arc::new(crate::state::lru::LruStore::new(StateConfig::default()).unwrap());
        let mut engine = WasmEngine::new(
            Arc::clone(&store),
            0,
            Default::default(),
            Default::default(),
            Default::default(),
            true,
        )
        .unwrap();
        let keeps: Arc<str> = Arc::from("keeps");
        let drops: Arc<str> = Arc::from("drops");
        let mut components = Vec::new();
        for (name, drop_on_error) in [(&keeps, false), (&drops, true)] {
            let c = engine
                .load_precompiled(
                    Arc::clone(name),
                    &cwasm,
                    Default::default(),
                    None,
                    None,
                    Default::default(),
                    &[],
                    drop_on_error,
                )
                .unwrap();
            components.push((Arc::clone(name), c));
        }

        let source = NodeRef::Source {
            name: Arc::from("events"),
        };
        let sink_name: Arc<str> = Arc::from("out");
        let to_sink = NodeRef::Sink {
            name: sink_name.clone(),
        };
        let sink = Arc::new(RecordingSink::default());
        let sink_manager = Arc::new(SinkManager::for_test(
            vec![(sink_name, sink.clone() as Arc<dyn Sink>)],
            1,
        ));
        let mut outs: HashMap<NodeRef, Vec<NodeRef>> = HashMap::default();
        let plugins: Vec<NodeRef> = [&keeps, &drops]
            .into_iter()
            .map(|name| NodeRef::Plugin {
                name: Arc::clone(name),
            })
            .collect();
        for p in &plugins {
            outs.insert(p.clone(), vec![to_sink.clone()]);
        }
        outs.insert(source.clone(), plugins);
        let router = Arc::new(Router::new(outs, Arc::clone(&sink_manager)));
        let in_flight = router.in_flight_counter();
        let (tx, rx) = mpsc::channel(16);
        let worker = Worker {
            id: 0,
            rx,
            groups: mpsc::channel(1).1,
            mappers: Mappers::load_all(&engine, &components).await.unwrap(),
            engine,
            components,
            inference: Default::default(),
            batch_max_size: 1 << 20,
            batch_max_age: Duration::from_millis(20),
            router: Arc::clone(&router),
            in_flight: Arc::clone(&in_flight),
            stop: Stop::default(),
            pending: None,
            again: None,
        };
        let handle = tokio::spawn(worker.run());

        let ack = Arc::new(CountingAck::default());
        let sent: Vec<String> = (1..=3)
            .map(|i| format!("{{\"id\":{i},\"msg\":\"fine\"}}"))
            .collect();
        for line in &sent {
            in_flight.fetch_add(1, Ordering::AcqRel);
            tx.send(Record {
                payload: BytesMut::from(format!("{line}\n").as_str()),
                ack: Some(ack.clone() as Arc<dyn Ack>),
                from: source.clone(),
            })
            .await
            .unwrap();
        }
        drop(tx);
        handle.await.unwrap().unwrap();
        drop(router);
        Arc::try_unwrap(sink_manager)
            .ok()
            .expect("sink manager refs")
            .join()
            .await
            .unwrap();

        let got: Vec<Value> = sink
            .writes
            .lock()
            .await
            .iter()
            .flat_map(|w| w.lines())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let want: Vec<Value> = sent
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(got, want, "once each, unchanged, from keeps only");
        assert_eq!(ack.0.load(Ordering::SeqCst), 3);
        let _ = std::fs::remove_dir_all(dir);
    }
}
