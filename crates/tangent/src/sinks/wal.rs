use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression as f2Compression;
use std::cmp::max;
use std::collections::{HashMap, HashSet};
use std::fs::File as stdFile;
use std::io::{copy, BufRead, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tangent_shared::sinks::common::{Compression, Encoding};
use tokio::fs::{self, File};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::{spawn_blocking, JoinHandle, JoinSet};
use tokio::time::{sleep, Duration, Instant};
use tokio_util::sync::CancellationToken;

use crate::sinks::encoding::{self, Unfit};
use crate::sinks::manager::{Sink, SinkWrite, NO_RECORDS};
use crate::sinks::s3;
use crate::SINK_BYTES_UNCOMPRESSED_TOTAL;
use crate::{
    SINK_BYTES_TOTAL, SINK_OBJECTS_TOTAL, SINK_RECORDS_UNFIT_TOTAL, WAL_PENDING_BYTES,
    WAL_PENDING_FILES, WAL_SEALED_BYTES_TOTAL, WAL_SEALED_FILES_TOTAL,
};

/// How often a sealed file whose send failed is tried again.
const RETRY_EVERY: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(30)
};

/// The most routes a WAL keeps a file open for at once. Each open route
/// holds a file descriptor, and a prefix rendered from records' own times
/// can name thousands of routes (a year of hours is 8,760): at the cap, the
/// route written longest ago is sealed before another opens. Live records
/// and a replay in time order keep one or two routes open. 32 leaves room
/// for several WAL sinks under macOS's default of 256 descriptors.
const MAX_OPEN_ROUTES: usize = if cfg!(test) { 4 } else { 32 };

pub struct DurableFileSink {
    inner: Arc<dyn WALSink>,
    dir: PathBuf,
    routes: Mutex<HashMap<RouteKey, RouteState>>,
    inflight: Arc<AtomicUsize>,
    max_inflight: Arc<Semaphore>,
    max_file_size: usize,
    max_file_age: Duration,
    compression: Compression,
    encoding: Encoding,
    rotator: Mutex<Option<JoinHandle<()>>>,
    /// Stops the rotator between its rounds.
    stop: CancellationToken,
    uploads: tokio::sync::Mutex<JoinSet<()>>,
    /// Sealed files being sent now: a retry passes them by.
    sending: Arc<parking_lot::Mutex<HashSet<PathBuf>>>,
    /// What the sink's readers have had encoded of its open files
    /// ([`Sink::unsealed`]), by each file's path without its extensions: an
    /// open file is encoded once, as it grows, and not whole for each
    /// reader. Empty until a reader asks, and a file's goes when the file is
    /// sealed, so it is never more than the open files' records.
    unsealed: Arc<parking_lot::Mutex<HashMap<PathBuf, Encoded>>>,
}

/// What has been encoded of a WAL file for the sink's readers: the name the
/// file will go out by, how many of its bytes are encoded, and for each
/// stretch of them, in the file's order, where it starts and its object.
#[derive(Default)]
struct Encoded {
    name: String,
    upto: u64,
    objects: Vec<(u64, Bytes)>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
struct WalMeta {
    bucket_name: Arc<str>,
    key_prefix: Option<Arc<str>>,

    encoding: Encoding,
    compression: Compression,
}

#[derive(Hash, Eq, PartialEq, Clone)]
pub struct RouteKey {
    pub sink_name: Arc<str>,
    pub prefix: Option<Arc<str>>,
}

struct RouteState {
    cur: Current,
    meta: s3::S3SinkItem,
    last_used: Instant,
}

struct Current {
    path: PathBuf,
    file: Option<File>,
    bytes: usize,
    created_at: Instant,
}

/// Where a sealed file goes once it is in the sink's encoding: `path` holds
/// the object's bytes, `name` is what to call it (see [`object_name`]). The
/// sink may move `path` away; the WAL removes it if it is still there.
#[async_trait]
pub trait WALSink: Send + Sync {
    async fn write_path_with(
        &self,
        path: &Path,
        name: &str,
        encoding: &Encoding,
        compression: &Compression,
        meta: &s3::S3SinkItem,
    ) -> Result<()>;
}

impl DurableFileSink {
    pub async fn new(
        inner: Arc<dyn WALSink>,
        dir: impl AsRef<Path>,
        max_inflight: usize,
        max_file_size: usize,
        max_file_age: Duration,
        compression: Compression,
        encoding: Encoding,
    ) -> Result<Arc<Self>> {
        let dir = dir.as_ref().to_path_buf();
        tokio::fs::create_dir_all(&dir).await?;

        let s = Arc::new(Self {
            inner,
            dir,
            inflight: Arc::default(),
            routes: Mutex::new(HashMap::new()),
            max_inflight: Arc::new(Semaphore::new(max_inflight)),
            max_file_size,
            max_file_age,
            compression,
            encoding,
            rotator: Mutex::new(None),
            stop: CancellationToken::new(),
            uploads: Mutex::new(JoinSet::new()),
            sending: Arc::default(),
            unsealed: Arc::default(),
        });
        let d = s.dir.clone();
        let recovered = spawn_blocking(move || recover(&d)).await?;
        if recovered > 0 {
            tracing::info!(files = recovered, dir = ?s.dir, "WAL sealed files left open by a stop without flush");
        }
        s.retry_leftovers(true).await;

        let s_cloned = s.clone();
        let stop = s.stop.clone();
        let handle = tokio::spawn(async move {
            let tick = max(Duration::from_millis(250), max_file_age / 4).min(RETRY_EVERY);
            let mut retried = Instant::now();
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = sleep(tick) => {
                        // a file whose send failed is in the WAL still
                        if retried.elapsed() >= RETRY_EVERY {
                            s_cloned.retry_leftovers(false).await;
                            retried = Instant::now();
                        }
                        // each with the file found aged: a writer may have
                        // sealed it since
                        let to_rotate: Vec<(RouteKey, PathBuf)> = {
                            let routes = s_cloned.routes.lock().await;
                            routes.iter()
                                .filter(|(_, rs)| rs.cur.bytes > 0 && rs.cur.created_at.elapsed() >= s_cloned.max_file_age)
                                .map(|(k, rs)| (k.clone(), rs.cur.path.clone()))
                                .collect()
                        };
                        for (k, path) in to_rotate {
                            let _ = s_cloned.rotate_route(k, Some(&path)).await;
                        }
                    }
                }
            }
        });

        *s.rotator.lock().await = Some(handle);
        Ok(s)
    }

    /// Stops the rotator and leaves each open file as it is, as a process
    /// killed before its flush does.
    #[cfg(test)]
    pub(crate) async fn stop_without_flush(&self) {
        self.stop.cancel();
        if let Some(h) = self.rotator.lock().await.take() {
            let _ = h.await;
        }
    }

    /// Seals the route's open file and closes the route: its next file is
    /// opened by the write that needs it. With `only`, only if the open file
    /// is still that one, so writers that each found it full seal it once
    /// between them.
    async fn rotate_route(&self, rkey: RouteKey, only: Option<&Path>) -> anyhow::Result<()> {
        let (sealed_ready, sealed_bytes, meta) = {
            let mut routes = self.routes.lock().await;
            let Some(rs) = routes.get_mut(&rkey) else {
                return Ok(());
            };
            if rs.cur.bytes == 0 || only.is_some_and(|p| p != rs.cur.path) {
                return Ok(());
            }

            // the file stays the route's until it is sealed: a route whose
            // seal failed takes its next write, and is sealed at the next try
            if let Some(f) = &rs.cur.file {
                f.sync_data().await?;
            }

            let mut sealed = rs.cur.path.clone();
            sealed.set_extension("bin.sealed");
            fs::rename(&rs.cur.path, &sealed).await?;
            let sealed_bytes = rs.cur.bytes as u64;
            let meta = rs.meta.clone();
            // and is closed with it
            routes.remove(&rkey);

            (sealed, sealed_bytes, meta)
        };
        // What its readers had encoded of it goes, off this task: a reader
        // may be encoding now, and whoever sealed the file does not wait.
        let (held, base) = (self.unsealed.clone(), base_for(&sealed_ready));
        drop(spawn_blocking(move || {
            held.lock().remove(&base);
        }));

        WAL_SEALED_FILES_TOTAL.inc();
        WAL_SEALED_BYTES_TOTAL.inc_by(sealed_bytes);
        WAL_PENDING_FILES.inc();
        WAL_PENDING_BYTES.add(sealed_bytes as i64);

        self.spawn_upload_with_meta(sealed_ready, sealed_bytes, meta)
            .await;
        Ok(())
    }

    /// Sends each sealed file in the WAL not being sent now: at the start,
    /// what an earlier process left, counted as pending as a file sealed now
    /// is; later, a file whose send failed.
    async fn retry_leftovers(&self, at_start: bool) {
        let Ok(mut rd) = fs::read_dir(&self.dir).await else {
            return;
        };
        while let Ok(Some(ent)) = rd.next_entry().await {
            let p = ent.path();
            let name = match ent.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            if !is_sealed_file_name(&name) {
                continue;
            }

            let meta_path = meta_path_for(&p);
            let meta = match read_meta(&meta_path).await {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!("missing/corrupt meta for {:?}: {e}", p);
                    let _ = fs::remove_file(&p).await;
                    continue;
                }
            };

            if let Ok(md) = fs::metadata(&p).await {
                if at_start {
                    WAL_PENDING_FILES.inc();
                    WAL_PENDING_BYTES.add(md.len() as i64);
                }
                self.spawn_upload_with_meta(
                    p.clone(),
                    md.len(),
                    s3::S3SinkItem {
                        bucket_name: meta.bucket_name,
                        key_prefix: meta.key_prefix,
                    },
                )
                .await;
            }
        }
    }

    async fn spawn_upload_with_meta(
        &self,
        sealed_path: PathBuf,
        orig_size: u64,
        route_meta: s3::S3SinkItem,
    ) {
        // flush retries what is sealed, which includes what it just sealed
        if !self.sending.lock().insert(sealed_path.clone()) {
            return;
        }
        let permit = self.max_inflight.clone().acquire_owned().await.unwrap();
        self.inflight.fetch_add(1, Ordering::AcqRel);

        let inner = self.inner.clone();
        let inflight = self.inflight.clone();
        let sending = self.sending.clone();
        let compression = self.compression.clone();
        let encoding = self.encoding.clone();
        let sealed_path_clone = sealed_path.clone();

        let fut = async move {
            let _permit = permit;

            let meta_path = meta_path_for(&sealed_path_clone);
            let wal_meta = read_meta(&meta_path).await.unwrap_or_else(|_| WalMeta {
                bucket_name: route_meta.bucket_name.clone(),
                key_prefix: route_meta.key_prefix.clone(),
                encoding: encoding.clone(),
                compression: compression.clone(),
            });

            let name = object_name(
                &sealed_path_clone,
                &wal_meta.encoding,
                &wal_meta.compression,
            );
            let (upload_path, upload_size, unfit) = encode_sealed(
                &sealed_path_clone,
                orig_size,
                &name,
                &wal_meta.encoding,
                &wal_meta.compression,
            )
            .await?;

            let sent = inner
                .write_path_with(
                    &upload_path,
                    &name,
                    &wal_meta.encoding,
                    &wal_meta.compression,
                    &s3::S3SinkItem {
                        bucket_name: wal_meta.bucket_name,
                        key_prefix: wal_meta.key_prefix,
                    },
                )
                .await;
            // the encoded copy goes whether or not it went out: a retry makes
            // it again from the sealed file
            if upload_path != sealed_path_clone {
                let _ = fs::remove_file(&upload_path).await;
            }
            sent?;

            let _ = fs::remove_file(&sealed_path_clone).await;
            let _ = fs::remove_file(&meta_path).await;

            Ok::<_, anyhow::Error>((upload_size, unfit))
        };

        let mut js = self.uploads.lock().await;
        // a finished send is let go here, not kept until the next flush
        while let Some(done) = js.try_join_next() {
            if let Err(e) = done {
                tracing::warn!("upload task join error: {e}");
            }
        }

        js.spawn(async move {
            match fut.await {
                Ok((uploaded, unfit)) => {
                    SINK_OBJECTS_TOTAL.inc();
                    SINK_BYTES_TOTAL.inc_by(uploaded);
                    SINK_BYTES_UNCOMPRESSED_TOTAL.inc_by(orig_size);
                    WAL_PENDING_FILES.dec();
                    WAL_PENDING_BYTES.sub(orig_size as i64);
                    tracing::debug!(bytes = uploaded, "WAL uploaded & removed");
                    // counted once the file is out: each try encodes it again
                    if unfit != Unfit::default() {
                        SINK_RECORDS_UNFIT_TOTAL
                            .with_label_values(&["kept"])
                            .inc_by(unfit.kept as u64);
                        SINK_RECORDS_UNFIT_TOTAL
                            .with_label_values(&["dropped"])
                            .inc_by(unfit.dropped as u64);
                        tracing::warn!(
                            kept = unfit.kept,
                            dropped = unfit.dropped,
                            "{:?}: lines its encoding could not read",
                            sealed_path
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "upload error for {:?}, retried in {RETRY_EVERY:?}: {e}",
                        sealed_path
                    );
                }
            }
            sending.lock().remove(&sealed_path);
            inflight.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

#[async_trait::async_trait]
impl Sink for DurableFileSink {
    async fn write(&self, mut req: SinkWrite) -> Result<()> {
        let Some(meta) = req.s3 else {
            anyhow::bail!("DurableFileSink requires s3 meta (bucket/prefix)")
        };
        if req.payload.is_empty() {
            return Ok(());
        }
        // a write's last line must not run into the next write's first
        if !req.payload.ends_with(b"\n") {
            req.payload.extend_from_slice(b"\n");
        }
        let rkey = RouteKey {
            sink_name: req.sink_name,
            prefix: meta.key_prefix.clone(),
        };

        loop {
            let mut routes = self.routes.lock().await;
            // a route has a file only while a write needs one, opened under
            // the lock: concurrent writes open one file, not one each, the
            // losers' left empty in the WAL
            if !routes.contains_key(&rkey) && routes.len() >= MAX_OPEN_ROUTES {
                let (oldest, rs) = routes
                    .iter()
                    .min_by_key(|(_, rs)| rs.last_used)
                    .expect("routes at the cap");
                let (oldest, path) = (oldest.clone(), rs.cur.path.clone());
                if rs.cur.bytes == 0 {
                    // a route whose only write failed: sealing passes an
                    // empty file by, so it goes, as at a flush
                    routes.remove(&oldest);
                    drop(routes);
                    let _ = fs::remove_file(&path).await;
                    let _ = fs::remove_file(meta_path_for(&path)).await;
                } else {
                    drop(routes);
                    self.rotate_route(oldest, Some(&path)).await?;
                }
                continue;
            }
            if !routes.contains_key(&rkey) {
                let cur = open_route_current(
                    &self.dir,
                    &WalMeta {
                        bucket_name: meta.bucket_name.clone(),
                        key_prefix: meta.key_prefix.clone(),
                        encoding: self.encoding.clone(),
                        compression: self.compression.clone(),
                    },
                )
                .await?;
                routes.insert(
                    rkey.clone(),
                    RouteState {
                        cur,
                        meta: meta.clone(),
                        last_used: Instant::now(),
                    },
                );
            }
            let rs = routes.get_mut(&rkey).expect("route opened above");
            // a write bigger than a file gets a file of its own: rotating
            // an empty file does nothing, and would go round for ever
            if rs.cur.bytes == 0 || rs.cur.bytes + req.payload.len() <= self.max_file_size {
                let f = rs.cur.file.as_mut().expect("current file missing");
                // acked once write(2) is done: tokio's write_all returns with
                // the bytes in its own buffer, and an error writing them out
                // would surface on the next write instead of this one
                let wrote = async {
                    f.write_all(&req.payload).await?;
                    f.flush().await
                }
                .await;
                if let Err(e) = wrote {
                    // what part of it reached the file goes, so the retry's
                    // lines do not follow a torn one
                    let _ = f.set_len(rs.cur.bytes as u64).await;
                    return Err(e.into());
                }
                rs.cur.bytes += req.payload.len();
                rs.last_used = Instant::now();
                break;
            }
            let full = rs.cur.path.clone();
            drop(routes);
            self.rotate_route(rkey.clone(), Some(&full)).await?;
        }

        Ok(())
    }

    async fn flush(&self) -> Result<()> {
        // The rotator loops for as long as the sink lives: stop it between
        // rounds, then seal what is left below. Aborted in a round, it could
        // leave a sealed file marked as being sent with nothing sending it,
        // or the in-flight count raised for good.
        self.stop.cancel();
        let value = self.rotator.lock().await.take();
        if let Some(h) = value {
            let _ = h.await;
        }

        self.seal_open().await;
        // a route whose only write failed holds an empty file: it goes,
        // rather than wait in the WAL for the next start
        let empty: Vec<PathBuf> = {
            let mut routes = self.routes.lock().await;
            let mut empty = Vec::new();
            routes.retain(|_, rs| {
                if rs.cur.bytes > 0 {
                    return true;
                }
                rs.cur.file.take();
                empty.push(rs.cur.path.clone());
                false
            });
            empty
        };
        for p in empty {
            let _ = fs::remove_file(&p).await;
            let _ = fs::remove_file(meta_path_for(&p)).await;
        }

        loop {
            self.retry_leftovers(false).await;
            let mut js = {
                let mut g = self.uploads.lock().await;
                std::mem::take(&mut *g)
            };

            while let Some(res) = js.join_next().await {
                if let Err(e) = res {
                    tracing::warn!("upload task join error: {e}");
                }
            }
            *self.uploads.lock().await = js;

            if self.inflight.load(Ordering::Acquire) == 0 {
                break;
            }
        }
        Ok(())
    }

    async fn seal(&self) -> Result<()> {
        self.seal_open().await;
        // Each send is a task of its own, counted until it ends. The set
        // they are in is flush's to empty: taken here, a file the rotator
        // sealed meanwhile would lose its send. One that fails is the
        // rotator's to try again.
        while self.inflight.load(Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(())
    }

    async fn unsealed(&self) -> Result<Vec<(String, Bytes)>> {
        // Each open file and the length acknowledged. A write holds the
        // routes until it is whole in its file, so none is in progress here,
        // and the routes are held only for this copy.
        let open: Vec<(PathBuf, u64)> = {
            let routes = self.routes.lock().await;
            let open = routes.values().filter(|rs| rs.cur.bytes > 0);
            open.map(|rs| (rs.cur.path.clone(), rs.cur.bytes as u64))
                .collect()
        };
        let dir = self.dir.clone();
        let own = (self.encoding.clone(), self.compression.clone());
        let encoded = self.unsealed.clone();
        spawn_blocking(move || {
            let mut objects = Vec::new();
            let mut add = |held: &Encoded| {
                let named = |(_, object): &(u64, Bytes)| (held.name.clone(), object.clone());
                objects.extend(held.objects.iter().map(named));
            };
            // Then the sealed files, whole. A file goes from open to sealed
            // to out and never back, so one sealed since the routes were
            // read is found here too, not missed: it is taken once, as it
            // was open. A sealed file is encoded for this reader alone:
            // while sends fail there are as many as the WAL has room for.
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let found = |(open, _): &(PathBuf, u64)| base_for(open) == base_for(&path);
                let mut whole = Encoded::default();
                if is_sealed_file_name(&name)
                    && !open.iter().any(found)
                    && encode_more(&mut whole, &path, u64::MAX, &own)?
                {
                    add(&whole);
                }
            }
            // One reader encodes an open file at a time, and the next finds
            // what it made.
            let mut encoded = encoded.lock();
            for (path, len) in open {
                let base = base_for(&path);
                let mut held = encoded.remove(&base).unwrap_or_default();
                if !encode_more(&mut held, &path, len, &own)? {
                    continue;
                }
                add(&held);
                // Kept while the file is open. Sealed, what was kept of it
                // went, or goes once this lock is free (`rotate_route`).
                if path.exists() {
                    encoded.insert(base, held);
                }
            }
            // and the sink's own encoding of no records, so a reader finds
            // the columns of a table with none
            let (none, _) = encode(&[][..], Vec::new(), &own.0, &own.1)?;
            objects.push((format!("{NO_RECORDS}.{}", own.0.extension()), none.into()));
            Ok(objects)
        })
        .await?
    }
}

impl DurableFileSink {
    /// Seals every route's open file that holds anything.
    async fn seal_open(&self) {
        let keys: Vec<RouteKey> = {
            let routes = self.routes.lock().await;
            routes
                .iter()
                .filter(|(_, rs)| rs.cur.bytes > 0)
                .map(|(k, _)| k.clone())
                .collect()
        };
        for k in keys {
            let _ = self.rotate_route(k, None).await;
        }
    }
}

/// Encodes what a WAL file holds from where `held` ends to `len`, as its
/// send would: `held`'s stretches are then the file's first `len` bytes,
/// each once. False for a file that has gone out since it was found.
fn encode_more(
    held: &mut Encoded,
    path: &Path,
    len: u64,
    own: &(Encoding, Compression),
) -> Result<bool> {
    if len <= held.upto {
        return Ok(true);
    }
    // The meta before the file: it is made before its file and removed
    // after, and it holds the encoding the file goes out in, which is an
    // earlier config's for a file an earlier process left. Without one a
    // send falls back to the sink's own, and so does this.
    let meta = std::fs::read(meta_path_for(path))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<WalMeta>(&bytes).ok());
    let (enc, comp) = match &meta {
        Some(meta) => (&meta.encoding, &meta.compression),
        None => (&own.0, &own.1),
    };
    // Open, then sealed, the way a file goes: sealed since it was found
    // open, it is under its sealed name, and under neither, it is out.
    let mut sealed = base_for(path);
    sealed.set_extension("bin.sealed");
    let file = match stdFile::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => stdFile::open(&sealed),
        opened => opened,
    };
    let mut file = match file {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    // a sealed file is taken whole, and an open one no further than `len`
    let len = len.min(file.metadata()?.len());
    if len > held.upto {
        // The new stretch takes in each one before it that is not twice
        // its length, and they are encoded again as one. So a file read as
        // it grows is a few objects, each a half of the one before it at
        // most, and what a reader encodes is in step with what is new.
        let mut from = held.upto;
        while let Some(&(start, _)) = held.objects.last() {
            if from - start > 2 * (len - from) {
                break;
            }
            held.objects.pop();
            from = start;
        }
        file.seek(SeekFrom::Start(from))?;
        let lines = BufReader::new(file.take(len - from));
        let (object, _) = encode(lines, Vec::new(), enc, comp)?;
        held.name = object_name(path, enc, comp);
        held.objects.push((from, object.into()));
        held.upto = len;
    }
    Ok(true)
}

/// The sealed NDJSON as the object it goes out as: the sealed file itself
/// for NDJSON left uncompressed, and otherwise an encoded copy beside it
/// under the object's name. With the records the encoding could not take.
async fn encode_sealed(
    sealed: &Path,
    size: u64,
    name: &str,
    enc: &Encoding,
    comp: &Compression,
) -> Result<(PathBuf, u64, Unfit)> {
    if matches!(enc, Encoding::NDJSON) && !compresses_whole(comp) {
        return Ok((sealed.to_path_buf(), size, Unfit::default()));
    }
    encode_to_file(sealed, &sealed.with_file_name(name), enc, comp).await
}

async fn encode_to_file(
    src: &Path,
    dst: &Path,
    enc: &Encoding,
    comp: &Compression,
) -> Result<(PathBuf, u64, Unfit)> {
    let (src, dst) = (src.to_path_buf(), dst.to_path_buf());
    let (enc, comp) = (enc.clone(), comp.clone());
    spawn_blocking(move || -> Result<(PathBuf, u64, Unfit)> {
        let tmp = tmp_path(&dst);
        let made = encode_file(&src, &tmp, &enc, &comp);
        if made.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        let unfit = made?;
        std::fs::rename(&tmp, &dst)?;
        let size = std::fs::metadata(&dst)?.len();
        Ok((dst, size, unfit))
    })
    .await?
}

/// `src`'s records into `tmp` in the encoding, a batch, a line or a block in
/// memory at a time, not the file. NDJSON and JSON are compressed whole,
/// Parquet and Avro inside the file. Returns the records the encoding could
/// not take.
fn encode_file(src: &Path, tmp: &Path, enc: &Encoding, comp: &Compression) -> Result<Unfit> {
    let fin = BufReader::new(stdFile::open(src)?);
    let out = BufWriter::new(stdFile::create(tmp)?);
    let (mut out, unfit) = encode(fin, out, enc, comp)?;
    out.flush()?;
    Ok(unfit)
}

/// [`encode_file`] from a reader to a writer: a sealed file to the file it
/// goes out as, or what is not yet out to memory, for a reader of the sink
/// ([`Sink::unsealed`]).
fn encode<R: BufRead, W: Write + Send>(
    fin: R,
    out: W,
    enc: &Encoding,
    comp: &Compression,
) -> Result<(W, Unfit)> {
    Ok(match (enc, comp) {
        (
            Encoding::Parquet {
                schema,
                record_column,
            },
            _,
        ) => encoding::write_parquet(fin, out, schema, record_column.as_deref(), comp)?,
        (Encoding::Avro { schema }, _) => {
            let (out, dropped) = encoding::write_avro(fin, out, schema, comp)?;
            (out, Unfit { kept: 0, dropped })
        }
        (_, Compression::Gzip { level }) => {
            let gz = GzEncoder::new(out, f2Compression::new(*level));
            let (gz, unfit) = write_whole(enc, fin, gz)?;
            (gz.finish()?, unfit)
        }
        (_, Compression::Zstd { level }) => {
            let zst = zstd::stream::Encoder::new(out, *level)?;
            let (zst, unfit) = write_whole(enc, fin, zst)?;
            (zst.finish()?, unfit)
        }
        _ => write_whole(enc, fin, out)?,
    })
}

/// NDJSON as it is, or JSON as one array.
fn write_whole<W: Write>(enc: &Encoding, mut fin: impl BufRead, mut out: W) -> Result<(W, Unfit)> {
    if matches!(enc, Encoding::JSON) {
        let (out, dropped) = encoding::write_json_array(fin, out)?;
        return Ok((out, Unfit { kept: 0, dropped }));
    }
    copy(&mut fin, &mut out)?;
    Ok((out, Unfit::default()))
}

/// Whether the compression is applied around a whole NDJSON or JSON file
/// (gzip, zstd); the others are Parquet's and Avro's own.
fn compresses_whole(comp: &Compression) -> bool {
    matches!(comp, Compression::Gzip { .. } | Compression::Zstd { .. })
}

/// Where a stage is written before it is renamed into place.
fn tmp_path(dst: &Path) -> PathBuf {
    let mut tmp = dst.as_os_str().to_owned();
    tmp.push(".tmp");
    tmp.into()
}

/// Whether the encoding is compressed whole, by a compressor around the file
/// (NDJSON, JSON), rather than inside it (Parquet, Avro).
pub fn compressed_whole(enc: &Encoding) -> bool {
    matches!(enc, Encoding::NDJSON | Encoding::JSON)
}

/// What a sealed file is called once it is out: its ULID, which sorts by the
/// time the file was opened and is unique, the encoding's extension, and
/// for an encoding compressed whole, the compression's.
pub fn object_name(sealed: &Path, enc: &Encoding, comp: &Compression) -> String {
    let base = base_for(sealed);
    let stem = base.file_name().unwrap_or_default().to_string_lossy();
    let mut name = format!("{stem}.{}", enc.extension());
    if compressed_whole(enc) {
        name.push_str(comp.extension());
    }
    name
}

#[must_use]
pub fn base_for(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return path.to_path_buf();
    };
    let mut out = name.to_owned();

    if out.ends_with(".gz") || out.ends_with(".zst") {
        if let Some(idx) = out.rfind('.') {
            out.truncate(idx);
        }
    }

    if out.ends_with(".sealed") {
        let new_len = out.len() - ".sealed".len();
        out.truncate(new_len);
    }

    if out.ends_with(".bin") {
        let new_len = out.len() - ".bin".len();
        out.truncate(new_len);
    }

    path.with_file_name(out)
}

fn meta_path_for(any_stage_path: &Path) -> PathBuf {
    let mut b = base_for(any_stage_path);
    b.set_extension("meta");
    b
}

async fn write_meta_atomic(meta_path: &Path, meta: &WalMeta) -> anyhow::Result<()> {
    let tmp = meta_path.with_extension("meta.tmp");
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .await?;
    let json = serde_json::to_vec(meta)?;
    f.write_all(&json).await?;
    f.sync_data().await?;
    drop(f);
    fs::rename(&tmp, meta_path).await?;
    Ok(())
}

async fn read_meta(meta_path: &Path) -> anyhow::Result<WalMeta> {
    let bytes = fs::read(meta_path).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// A sealed WAL file. The compressed copy made from one on its way out is
/// not: it is made again from the sealed file, which stays until it is sent.
fn is_sealed_file_name(name: &str) -> bool {
    name.ends_with(".bin.sealed")
}

/// The records in a WAL directory that are in no object yet, for a reader
/// in another process than the sink's: each file still open or sealed and
/// not yet sent, by the name its object will have without its extensions,
/// with its lines as they are now. The sink's own process reads them encoded
/// as their objects ([`Sink::unsealed`]); this is for one that only counts
/// them. An open file may end in a line still being written, which is the
/// reader's to pass by, and a file that goes out while this reads is left
/// out or is whole: its object is then where its records are. No directory
/// is no lines.
#[must_use]
pub fn unsealed_lines(dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for path in entries.flatten().map(|e| e.path()) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !(name.ends_with(".bin") || is_sealed_file_name(&name)) {
            continue;
        }
        let stem = base_for(&path).with_extension("");
        let stem = stem.file_name().unwrap_or_default().to_string_lossy();
        if let Ok(bytes) = std::fs::read(&path) {
            files.push((
                stem.into_owned(),
                String::from_utf8_lossy(&bytes).into_owned(),
            ));
        }
    }
    files
}

/// Makes ready to send what a process that stopped without its flush
/// (killed, crashed, out of time at shutdown) left in the WAL, and says how
/// many files it sealed: a file still open is cut back to its last whole
/// line (a write is acked only once it is whole in the file, so what follows
/// was never acked) and sealed; an empty one goes, with its meta; and so do
/// a meta whose file is gone, a half-made stage (`.tmp`), and the compressed
/// copy an earlier version made beside a sealed file. Only the names a WAL
/// makes, a ULID and its extensions, are touched.
fn recover(dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let names: HashSet<String> = rd
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    let mut sealed = 0;
    for name in &names {
        let Some((base, ext)) = name.split_once('.') else {
            continue;
        };
        if ulid::Ulid::from_string(base).is_err() {
            continue;
        }
        let has = |e: &str| names.contains(&format!("{base}.{e}"));
        let path = dir.join(name);
        let done = match ext {
            "bin" => match whole_lines(&path) {
                Ok(0) => std::fs::remove_file(&path)
                    .and_then(|()| std::fs::remove_file(dir.join(format!("{base}.meta")))),
                Ok(keep) => {
                    let cut = std::fs::OpenOptions::new()
                        .write(true)
                        .open(&path)
                        .and_then(|f| {
                            f.set_len(keep)?;
                            f.sync_all()
                        });
                    cut.and_then(|()| {
                        std::fs::rename(&path, dir.join(format!("{base}.bin.sealed")))
                    })
                    .map(|()| sealed += 1)
                }
                Err(e) => Err(e),
            },
            "bin.sealed.zst" | "bin.sealed.gz" if has("bin.sealed") => std::fs::remove_file(&path),
            "meta" if !has("bin") && !has("bin.sealed") => std::fs::remove_file(&path),
            e if e.ends_with("tmp") => std::fs::remove_file(&path),
            _ => Ok(()),
        };
        if let Err(e) = done {
            tracing::warn!("WAL recovery of {path:?}: {e}");
        }
    }
    sealed
}

/// The length of the file up to and including its last newline.
fn whole_lines(path: &Path) -> std::io::Result<u64> {
    let mut f = stdFile::open(path)?;
    let mut end = f.metadata()?.len();
    let mut buf = vec![0u8; 64 << 10];
    while end > 0 {
        let start = end.saturating_sub(buf.len() as u64);
        let chunk = &mut buf[..(end - start) as usize];
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(chunk)?;
        if let Some(i) = memchr::memrchr(b'\n', chunk) {
            return Ok(start + i as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

fn make_base_ulid(dir: &Path) -> PathBuf {
    dir.join(format!("{}.bin", ulid::Ulid::new()))
        .with_extension("")
}

fn bin_path_from_base(base: &Path) -> PathBuf {
    let mut p = base.to_path_buf();
    p.set_extension("bin");
    p
}

async fn open_route_current(dir: &Path, meta: &WalMeta) -> anyhow::Result<Current> {
    let base = make_base_ulid(dir);
    let meta_path = {
        let mut p = base.clone();
        p.set_extension("meta");
        p
    };
    write_meta_atomic(&meta_path, meta).await?;

    let bin_path = bin_path_from_base(&base);
    // appending: a write cut back after a failure leaves the end where the
    // next one goes
    let file = fs::OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&bin_path)
        .await?;

    Ok(Current {
        path: bin_path,
        file: Some(file),
        bytes: 0,
        created_at: Instant::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::io::Write;

    /// What reached the inner sink: each file's name and bytes.
    #[derive(Default)]
    struct Recorder {
        got: Mutex<Vec<(String, Vec<u8>)>>,
    }

    #[async_trait]
    impl WALSink for Recorder {
        async fn write_path_with(
            &self,
            path: &Path,
            name: &str,
            _encoding: &Encoding,
            _compression: &Compression,
            _meta: &s3::S3SinkItem,
        ) -> Result<()> {
            let bytes = fs::read(path).await?;
            self.got.lock().await.push((name.to_string(), bytes));
            Ok(())
        }
    }

    fn wal_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tangent-wal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn write(payload: &str) -> SinkWrite {
        SinkWrite {
            sink_name: Arc::from("logs"),
            payload: BytesMut::from(payload),
            s3: Some(s3::S3SinkItem {
                bucket_name: Arc::from(""),
                key_prefix: None,
            }),
        }
    }

    #[tokio::test]
    async fn flush_seals_and_sends_what_is_open_and_returns() {
        let dir = wal_dir("flush");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        wal.write(write("{\"n\":1}\n")).await.unwrap();
        wal.write(write("{\"n\":2}\n")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), wal.flush())
            .await
            .expect("flush returns")
            .unwrap();
        let got = rec.got.lock().await;
        assert_eq!(got.len(), 1, "sent once");
        assert_eq!(got[0].1, b"{\"n\":1}\n{\"n\":2}\n");
        assert_eq!(
            names_in(&dir),
            Vec::<String>::new(),
            "sent, and nothing left"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A seal sends what is open and leaves the sink as it was: it takes
    /// the next write, and seals that one by age.
    #[tokio::test]
    async fn seal_sends_what_is_open_and_the_sink_goes_on() {
        let dir = wal_dir("seal");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_millis(400),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        wal.write(write("{\"n\":1}\n")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), wal.seal())
            .await
            .expect("seal returns")
            .unwrap();
        assert_eq!(rec.got.lock().await.len(), 1, "sent by the seal");
        wal.write(write("{\"n\":2}\n")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while rec.got.lock().await.len() < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the next write sealed by age");
        assert_eq!(rec.got.lock().await[1].1, b"{\"n\":2}\n");
        wal.flush().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    fn routed(payload: &str, prefix: &str) -> SinkWrite {
        let mut w = write(payload);
        w.s3.as_mut().unwrap().key_prefix = Some(Arc::from(prefix));
        w
    }

    async fn open_routes(wal: &DurableFileSink) -> Vec<String> {
        let routes = wal.routes.lock().await;
        let mut open: Vec<String> = routes
            .keys()
            .map(|k| k.prefix.as_deref().unwrap_or_default().to_string())
            .collect();
        open.sort();
        open
    }

    #[tokio::test]
    async fn past_the_cap_a_new_route_seals_the_one_written_longest_ago() {
        let dir = wal_dir("cap");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        let record = |n: usize, h: &str| format!("{{\"n\":{n},\"h\":\"{h}\"}}\n");
        let hours = ["h0", "h1", "h2", "h3", "h0", "h4"];
        for (n, h) in hours.iter().enumerate() {
            wal.write(routed(&record(n, h), h)).await.unwrap();
            assert!(open_routes(&wal).await.len() <= MAX_OPEN_ROUTES);
        }
        assert_eq!(
            open_routes(&wal).await,
            ["h0", "h2", "h3", "h4"],
            "h1 was written longest ago; h0 again since"
        );
        let mut want: Vec<String> = hours
            .iter()
            .enumerate()
            .map(|(n, h)| record(n, h))
            .collect();
        for n in 6..12 {
            let h = format!("h{n}");
            wal.write(routed(&record(n, &h), &h)).await.unwrap();
            assert!(open_routes(&wal).await.len() <= MAX_OPEN_ROUTES);
            want.push(record(n, &h));
        }
        wal.flush().await.unwrap();
        let mut got: Vec<String> = rec
            .got
            .lock()
            .await
            .iter()
            .flat_map(|(_, bytes)| {
                let text = String::from_utf8(bytes.clone()).unwrap();
                text.split_inclusive('\n')
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "every record sent once");
        assert_eq!(names_in(&dir), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A route whose only write failed holds an empty file, which sealing
    /// passes by: at the cap it goes, with its meta, or the write waiting
    /// for its slot would wait for ever.
    #[tokio::test]
    async fn at_the_cap_an_empty_route_is_removed() {
        let dir = wal_dir("cap-empty");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        let meta = WalMeta {
            bucket_name: Arc::from(""),
            key_prefix: None,
            encoding: Encoding::NDJSON,
            compression: Compression::None,
        };
        for n in 0..MAX_OPEN_ROUTES {
            let cur = open_route_current(&dir, &meta).await.unwrap();
            wal.routes.lock().await.insert(
                RouteKey {
                    sink_name: Arc::from("logs"),
                    prefix: Some(Arc::from(format!("failed{n}"))),
                },
                RouteState {
                    cur,
                    meta: s3::S3SinkItem {
                        bucket_name: Arc::from(""),
                        key_prefix: Some(Arc::from(format!("failed{n}"))),
                    },
                    last_used: Instant::now(),
                },
            );
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            wal.write(routed("{\"n\":1}\n", "new")),
        )
        .await
        .expect("the write returns")
        .unwrap();
        let open = open_routes(&wal).await;
        assert_eq!(open.len(), MAX_OPEN_ROUTES, "{open:?}");
        assert!(!open.contains(&"failed0".to_string()), "{open:?}");
        // the removed route's file and meta, and the rest at the flush
        wal.flush().await.unwrap();
        assert_eq!(rec.got.lock().await.len(), 1);
        assert_eq!(names_in(&dir), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_route_sealed_by_age_leaves_no_file_open() {
        let dir = wal_dir("idle");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_millis(300),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        // routes that stop getting writes, as an hour's directory does
        for hour in ["h1", "h2", "h3"] {
            let mut w = write("{\"n\":1}\n");
            w.s3.as_mut().unwrap().key_prefix = Some(Arc::from(hour));
            wal.write(w).await.unwrap();
        }
        // sent, and nothing left: no empty file opened for a next write
        tokio::time::timeout(Duration::from_secs(10), async {
            while rec.got.lock().await.len() < 3 || !names_in(&dir).is_empty() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("each route sealed, sent and gone by age");
        assert_eq!(wal.routes.lock().await.len(), 0, "no route kept open");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A finished send is let go when the next one starts, not kept until
    /// a flush.
    #[tokio::test]
    async fn a_finished_send_is_not_kept() {
        let dir = wal_dir("reap");
        let rec = Arc::new(Recorder::default());
        // a file holds one write: each write seals the one before
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            8,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        for n in 0..40 {
            wal.write(write(&format!("{{\"n\":{n}}}\n"))).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while rec.got.lock().await.len() < 39 || wal.inflight.load(Ordering::Acquire) > 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("39 sealed and sent");
        sleep(Duration::from_millis(50)).await;
        wal.write(write("{\"n\":40}\n")).await.unwrap();
        assert_eq!(
            wal.uploads.lock().await.len(),
            1,
            "only the send just started"
        );
        wal.flush().await.unwrap();
        assert_eq!(rec.got.lock().await.len(), 41);
        assert_eq!(names_in(&dir), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A route whose seal failed keeps its file: its next write goes in,
    /// and the next try seals both.
    #[tokio::test]
    async fn a_route_whose_seal_failed_takes_its_next_write() {
        let dir = wal_dir("seal-failed");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        wal.write(write("{\"n\":1}\n")).await.unwrap();
        let (key, open) = {
            let routes = wal.routes.lock().await;
            let (k, rs) = routes.iter().next().unwrap();
            (k.clone(), rs.cur.path.clone())
        };
        // a directory where the sealed file goes fails the rename
        let blocker = open.with_extension("bin.sealed");
        std::fs::create_dir(&blocker).unwrap();
        assert!(wal.rotate_route(key, None).await.is_err());
        wal.write(write("{\"n\":2}\n")).await.unwrap();
        std::fs::remove_dir(&blocker).unwrap();
        wal.flush().await.unwrap();
        let got = rec.got.lock().await;
        assert_eq!(got.len(), 1, "sent once");
        assert_eq!(got[0].1, b"{\"n\":1}\n{\"n\":2}\n");
        assert_eq!(names_in(&dir), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Fails its first send, then records as [`Recorder`] does.
    #[derive(Default)]
    struct FailsOnce {
        failed: std::sync::atomic::AtomicBool,
        rec: Recorder,
    }

    #[async_trait]
    impl WALSink for FailsOnce {
        async fn write_path_with(
            &self,
            path: &Path,
            name: &str,
            encoding: &Encoding,
            compression: &Compression,
            meta: &s3::S3SinkItem,
        ) -> Result<()> {
            if !self.failed.swap(true, Ordering::SeqCst) {
                anyhow::bail!("the disk is full");
            }
            self.rec
                .write_path_with(path, name, encoding, compression, meta)
                .await
        }
    }

    /// Holds each send until it is given a permit, then records it.
    struct Waits {
        go: Semaphore,
        rec: Recorder,
    }

    #[async_trait]
    impl WALSink for Waits {
        async fn write_path_with(
            &self,
            path: &Path,
            name: &str,
            encoding: &Encoding,
            compression: &Compression,
            meta: &s3::S3SinkItem,
        ) -> Result<()> {
            self.go.acquire().await?.forget();
            self.rec
                .write_path_with(path, name, encoding, compression, meta)
                .await
        }
    }

    /// What a reader of the sink's files is given of what is in none yet:
    /// each open file up to the length acknowledged and each sealed file,
    /// once, under the name it will go out by, and the sink's encoding of
    /// no records.
    #[tokio::test]
    async fn unsealed_is_what_was_acknowledged_and_is_not_yet_out() {
        let dir = wal_dir("unsealed");
        let far = Arc::new(Waits {
            go: Semaphore::new(0),
            rec: Recorder::default(),
        });
        let wal = DurableFileSink::new(
            far.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        let unsealed = || async {
            let mut objects = wal.unsealed().await.unwrap();
            objects.sort();
            let text = |(name, bytes): (String, Bytes)| {
                (name, String::from_utf8_lossy(&bytes).into_owned())
            };
            objects.into_iter().map(text).collect::<Vec<_>>()
        };
        let none = ("none.ndjson".to_string(), String::new());
        assert_eq!(unsealed().await, std::slice::from_ref(&none));

        wal.write(routed("{\"n\":1}\n", "h1")).await.unwrap();
        wal.write(routed("{\"n\":2}\n", "h1")).await.unwrap();
        wal.write(routed("{\"n\":3}\n", "h2")).await.unwrap();
        let (h1, open) = {
            let routes = wal.routes.lock().await;
            let (k, rs) = routes
                .iter()
                .find(|(k, _)| k.prefix.as_deref() == Some("h1"))
                .unwrap();
            (k.clone(), rs.cur.path.clone())
        };
        let name = object_name(&open, &Encoding::NDJSON, &Compression::None);
        let mut both = vec![
            (name.clone(), "{\"n\":1}\n{\"n\":2}\n".to_string()),
            (unsealed().await[1].0.clone(), "{\"n\":3}\n".to_string()),
            none.clone(),
        ];
        both.sort();
        assert_eq!(unsealed().await, both);

        // a write in progress: in the file, and not acknowledged
        let mut torn = std::fs::OpenOptions::new()
            .append(true)
            .open(&open)
            .unwrap();
        torn.write_all(b"{\"n\":").unwrap();
        assert_eq!(unsealed().await, both);
        torn.set_len(16).unwrap();
        drop(torn);

        // sealed, its send held: still one file, by the same name, and
        // nothing of it is kept from here on
        wal.rotate_route(h1, None).await.unwrap();
        assert!(!open.exists() && open.with_extension("bin.sealed").exists());
        kept(&wal, 1).await;
        assert_eq!(unsealed().await, both);
        // found open and sealed before it was read: what was acknowledged
        // when it was found
        let own = (Encoding::NDJSON, Compression::None);
        let mut found = Encoded::default();
        assert!(encode_more(&mut found, &open, 8, &own).unwrap());
        assert_eq!((found.name, found.upto), (name, 8));
        assert_eq!(found.objects, [(0, Bytes::from("{\"n\":1}\n"))]);

        // out: gone from here, and whoever found it here before finds it there
        far.go.add_permits(1);
        tokio::time::timeout(Duration::from_secs(10), async {
            while names_in(&dir).iter().any(|n| n.ends_with(".sealed")) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("sent");
        assert_eq!(unsealed().await, both[1..]);
        assert!(!encode_more(&mut Encoded::default(), &open, 8, &own).unwrap());
        assert_eq!(wal.unsealed.lock().len(), 1, "the open file's alone");
        assert_eq!(far.rec.got.lock().await.len(), 1);

        far.go.add_permits(10);
        wal.flush().await.unwrap();
        kept(&wal, 0).await;
        assert_eq!(unsealed().await, [none]);
        assert_eq!(wal.unsealed.lock().len(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Waits until the sink keeps, for its readers, what it has encoded of
    /// `files` files: a sealed file's goes off the task that sealed it.
    async fn kept(wal: &DurableFileSink, files: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while wal.unsealed.lock().len() != files {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("what was kept of a sealed file goes");
    }

    /// Never sends: every sealed file stays in the WAL.
    struct Down;

    #[async_trait]
    impl WALSink for Down {
        async fn write_path_with(
            &self,
            _path: &Path,
            _name: &str,
            _encoding: &Encoding,
            _compression: &Compression,
            _meta: &s3::S3SinkItem,
        ) -> Result<()> {
            anyhow::bail!("the disk is full")
        }
    }

    /// What the sink keeps in memory for its readers is its open files'
    /// records and no more. Sealed files that cannot be sent pile up in the
    /// WAL, on disk: a reader is given each, and none is kept. And what was
    /// kept of an open file goes when the file is sealed, not when the next
    /// reader comes.
    #[tokio::test]
    async fn only_the_open_files_are_kept_for_readers_and_only_while_open() {
        let dir = wal_dir("unsealed-kept");
        let wal = DurableFileSink::new(
            Arc::new(Down),
            &dir,
            4,
            16,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        let held = || {
            let held = wal.unsealed.lock();
            let bytes = |e: &Encoded| e.objects.iter().map(|(_, o)| o.len()).sum::<usize>();
            (held.len(), held.values().map(bytes).sum::<usize>())
        };
        let mut lines = Vec::new();
        for round in 1..=3 {
            // each write seals the file before it, whose send fails
            for n in 0..20 {
                let line = format!("{{\"n\":{n},\"round\":{round}}}\n");
                wal.write(write(&line)).await.unwrap();
                lines.push(line);
            }
            let names = names_in(&dir);
            let sealed = names.iter().filter(|n| n.ends_with(".sealed"));
            assert_eq!(sealed.count(), round * 20 - 1, "waiting in the WAL");
            let found = wal.unsealed().await.unwrap();
            let all: Vec<u8> = found.iter().flat_map(|o| o.1.to_vec()).collect();
            let mut read: Vec<&str> = std::str::from_utf8(&all)
                .unwrap()
                .split_inclusive('\n')
                .collect();
            read.sort_unstable();
            let last = lines.last().unwrap().len();
            let mut written = lines.clone();
            written.sort_unstable();
            assert_eq!(read, written, "each once");
            assert_eq!(held(), (1, last), "kept: the open file's");
        }

        // asked once, and then nobody asks: the open file is sealed, and
        // what a reader was given of it is the reader's alone
        let open = wal.routes.lock().await.keys().next().unwrap().clone();
        let found = wal.unsealed().await.unwrap();
        let records = found.iter().filter(|(_, object)| !object.is_empty());
        let shared = || records.clone().filter(|(_, object)| !object.is_unique());
        assert_eq!((records.clone().count(), shared().count()), (60, 1));
        wal.rotate_route(open, None).await.unwrap();
        kept(&wal, 0).await;
        assert_eq!(shared().count(), 0);
        wal.flush().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file sealed while a reader that found it open is still encoding
    /// the sealed files before it: the reader is given its records, and
    /// nothing is kept of it, though it was sealed before it was read.
    #[tokio::test]
    async fn nothing_is_kept_of_a_file_sealed_under_its_reader() {
        let dir = wal_dir("unsealed-race");
        let wal = DurableFileSink::new(
            Arc::new(Down),
            &dir,
            4,
            16,
            Duration::from_secs(3600),
            Compression::Zstd { level: 3 },
            Encoding::Parquet {
                schema: serde_yaml::from_str("{ n: int }").unwrap(),
                record_column: Some("record".into()),
            },
        )
        .await
        .unwrap();
        // sealed files to encode first, each write sealing the one before
        for n in 0..40 {
            wal.write(write(&format!("{{\"n\":{n},\"pad\":\"x\"}}\n")))
                .await
                .unwrap();
        }
        for round in 0..5 {
            let open = wal.routes.lock().await.keys().next().unwrap().clone();
            let (found, sealed) = tokio::join!(wal.unsealed(), wal.rotate_route(open, None));
            sealed.unwrap();
            assert_eq!(found.unwrap().len(), 41 + round, "each file, and none");
            kept(&wal, 0).await;
            wal.write(write("{\"n\":40}\n")).await.unwrap();
        }
        wal.flush().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file a reader finds longer than the last reader did is encoded
    /// from where that one stopped, not again from its start: its objects,
    /// in order, are its records once. A reader that finds nothing new
    /// encodes nothing. And the objects stay few however many readers
    /// came: each is more than twice the one after it.
    #[tokio::test]
    async fn a_file_is_encoded_for_its_readers_once_as_it_grows() {
        let dir = wal_dir("unsealed-grows");
        let wal = DurableFileSink::new(
            Arc::new(Recorder::default()),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        let objects = || async {
            let mut objects = wal.unsealed().await.unwrap();
            assert_eq!(objects.pop().unwrap().0, "none.ndjson");
            objects
        };
        let mut lines = String::new();
        let mut most = 0;
        for n in 0..200 {
            // a line or a few, so the stretches are of many lengths
            let line = format!("{{\"n\":{n}}}\n").repeat(1 + n % 7);
            wal.write(write(&line)).await.unwrap();
            lines.push_str(&line);
            let found = objects().await;
            let all: Vec<u8> = found.iter().flat_map(|o| o.1.to_vec()).collect();
            assert_eq!(String::from_utf8(all).unwrap(), lines, "after {n}");
            assert!(found.iter().all(|o| o.0 == found[0].0), "one file's");
            let sizes: Vec<usize> = found.iter().map(|o| o.1.len()).collect();
            assert!(sizes.windows(2).all(|w| w[0] > 2 * w[1]), "{sizes:?}");
            most = most.max(found.len());
            // nothing new: the same objects, not the same bytes made again
            let again = objects().await;
            assert_eq!(again, found);
            assert_eq!(again[0].1.as_ptr(), found[0].1.as_ptr());
        }
        assert!((2..=12).contains(&most), "at most {most} objects");
        wal.flush().await.unwrap();
        assert_eq!(objects().await, []);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_failed_send_is_tried_again_without_a_restart() {
        let dir = wal_dir("retry");
        let sink = Arc::new(FailsOnce::default());
        let wal = DurableFileSink::new(
            sink.clone(),
            &dir,
            4,
            16,
            Duration::from_secs(3600),
            Compression::Zstd { level: 3 },
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        // the second write seals the first's file, whose send fails
        wal.write(write("{\"n\":1,\"pad\":\"x\"}\n")).await.unwrap();
        wal.write(write("{\"n\":2}\n")).await.unwrap();
        let mut waited = Duration::ZERO;
        while sink.rec.got.lock().await.is_empty() && waited < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += Duration::from_millis(50);
        }
        assert!(sink.failed.load(Ordering::SeqCst));
        {
            let got = sink.rec.got.lock().await;
            assert_eq!(got.len(), 1, "sent on a retry, before any flush");
            let sent = zstd::decode_all(&got[0].1[..]).unwrap();
            assert_eq!(sent, b"{\"n\":1,\"pad\":\"x\"}\n");
        }
        let left = names_in(&dir);
        assert!(
            !left
                .iter()
                .any(|n| n.ends_with(".zst") || n.ends_with(".tmp")),
            "no staged copy left: {left:?}"
        );
        wal.flush().await.unwrap();
        assert_eq!(sink.rec.got.lock().await.len(), 2);
        assert_eq!(names_in(&dir), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn each_write_ends_its_last_line() {
        let dir = wal_dir("newline");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        for payload in ["{\"n\":1}", "", "{\"n\":2}\n{\"n\":3}"] {
            wal.write(write(payload)).await.unwrap();
        }
        wal.flush().await.unwrap();
        let got = rec.got.lock().await;
        assert_eq!(got[0].1, b"{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_sealed_file_left_from_before_is_sent_once() {
        let dir = wal_dir("leftover");
        std::fs::create_dir_all(&dir).unwrap();
        let meta = WalMeta {
            bucket_name: Arc::from(""),
            key_prefix: None,
            encoding: Encoding::NDJSON,
            compression: Compression::None,
        };
        write_meta_atomic(&dir.join("01LEFT.meta"), &meta)
            .await
            .unwrap();
        std::fs::write(dir.join("01LEFT.bin.sealed"), "{\"n\":1}\n").unwrap();
        // a compressed copy, made before the process stopped
        std::fs::write(dir.join("01LEFT.bin.sealed.zst"), "not this").unwrap();
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        wal.flush().await.unwrap();
        let got = rec.got.lock().await;
        assert_eq!(got.len(), 1, "sent once");
        assert_eq!(got[0].1, b"{\"n\":1}\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_restart_sends_what_was_open_when_the_process_stopped() {
        let dir = wal_dir("restart");
        let ndjson = |rec: Arc<Recorder>| {
            DurableFileSink::new(
                rec,
                &dir,
                4,
                1 << 20,
                Duration::from_secs(3600),
                Compression::None,
                Encoding::NDJSON,
            )
        };
        let first = ndjson(Arc::new(Recorder::default())).await.unwrap();
        first.write(write("{\"n\":1}\n")).await.unwrap();
        first.write(write("{\"n\":2}\n")).await.unwrap();
        // it stops without a flush, in the middle of a write it never acked
        first.stop.cancel();
        let rotator = first.rotator.lock().await.take().unwrap();
        rotator.await.unwrap();
        let open = names_in(&dir)
            .into_iter()
            .find(|n| n.ends_with(".bin"))
            .unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(&open))
            .unwrap()
            .write_all(b"{\"n\":")
            .unwrap();
        let meta = WalMeta {
            bucket_name: Arc::from(""),
            key_prefix: None,
            encoding: Encoding::NDJSON,
            compression: Compression::None,
        };
        let ulid = || ulid::Ulid::new().to_string();
        // a file sealed and compressed by an earlier version, not yet sent
        let old = ulid();
        write_meta_atomic(&dir.join(format!("{old}.meta")), &meta)
            .await
            .unwrap();
        std::fs::write(dir.join(format!("{old}.bin.sealed")), "{\"n\":0}\n").unwrap();
        std::fs::write(dir.join(format!("{old}.bin.sealed.zst")), "a copy").unwrap();
        // an empty pair, a meta whose file was sent, a half-written meta
        let empty = ulid();
        std::fs::write(dir.join(format!("{empty}.bin")), "").unwrap();
        write_meta_atomic(&dir.join(format!("{empty}.meta")), &meta)
            .await
            .unwrap();
        write_meta_atomic(&dir.join(format!("{}.meta", ulid())), &meta)
            .await
            .unwrap();
        std::fs::write(dir.join(format!("{}.meta.tmp", ulid())), "{").unwrap();

        let rec = Arc::new(Recorder::default());
        let second = ndjson(rec.clone()).await.unwrap();
        second.flush().await.unwrap();
        let mut got: Vec<Vec<u8>> = rec.got.lock().await.iter().map(|g| g.1.clone()).collect();
        got.sort();
        assert_eq!(
            got,
            [b"{\"n\":0}\n".to_vec(), b"{\"n\":1}\n{\"n\":2}\n".to_vec()]
        );
        assert_eq!(names_in(&dir), Vec::<String>::new(), "nothing left");
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn sent(encoding: Encoding, compression: Compression, tag: &str) -> (String, Vec<u8>) {
        let dir = wal_dir(tag);
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            1 << 20,
            Duration::from_secs(3600),
            compression,
            encoding,
        )
        .await
        .unwrap();
        wal.write(write("{\"n\":1,\"m\":\"x\"}\n{\"n\":2}\n"))
            .await
            .unwrap();
        wal.write(write("{\"n\":3}\n")).await.unwrap();
        wal.flush().await.unwrap();
        let mut got = rec.got.lock().await;
        assert_eq!(got.len(), 1);
        assert_eq!(names_in(&dir), Vec::<String>::new(), "gone once sent");
        let _ = std::fs::remove_dir_all(dir);
        got.pop().unwrap()
    }

    #[tokio::test]
    async fn a_sealed_file_goes_out_in_the_sinks_encoding() {
        let lines = "{\"n\":1,\"m\":\"x\"}\n{\"n\":2}\n{\"n\":3}\n";

        let (name, bytes) = sent(Encoding::NDJSON, Compression::Zstd { level: 3 }, "zst").await;
        assert!(name.ends_with(".ndjson.zst"), "{name}");
        assert_eq!(zstd::decode_all(&bytes[..]).unwrap(), lines.as_bytes());

        let (name, bytes) = sent(Encoding::NDJSON, Compression::Gzip { level: 6 }, "gz").await;
        assert!(name.ends_with(".ndjson.gz"), "{name}");
        let mut ndjson = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&bytes[..]), &mut ndjson)
            .unwrap();
        assert_eq!(ndjson, lines);

        let (name, bytes) = sent(Encoding::NDJSON, Compression::None, "plain").await;
        assert!(name.ends_with(".ndjson"), "{name}");
        assert_eq!(bytes, lines.as_bytes());

        let (name, bytes) = sent(Encoding::JSON, Compression::Gzip { level: 6 }, "json").await;
        assert!(name.ends_with(".json.gz"), "{name}");
        let mut json = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&bytes[..]), &mut json)
            .unwrap();
        assert_eq!(json, r#"[{"n":1,"m":"x"},{"n":2},{"n":3}]"#);

        let parquet = Encoding::Parquet {
            schema: serde_yaml::from_str("{ n: int }").unwrap(),
            record_column: Some("record".into()),
        };
        let (name, bytes) = sent(parquet, Compression::Zstd { level: 3 }, "parquet").await;
        assert!(name.ends_with(".parquet"), "compressed inside: {name}");
        let rows = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(bytes))
            .unwrap()
            .build()
            .unwrap()
            .map(|b| b.unwrap().num_rows())
            .sum::<usize>();
        assert_eq!(rows, 3);
    }

    /// Another process reads a WAL's open and sealed files as lines, each
    /// under the name its object will have, and nothing else in the
    /// directory.
    #[test]
    fn a_wal_is_read_as_lines_from_outside_its_sink() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("01A.bin"), "{\"n\":1}\n{\"n\":").unwrap();
        std::fs::write(dir.path().join("01B.bin.sealed"), "{\"n\":2}\n").unwrap();
        std::fs::write(dir.path().join("01A.meta"), "{}").unwrap();
        std::fs::write(dir.path().join("01C.parquet"), "PAR1").unwrap();
        let mut read = unsealed_lines(dir.path());
        read.sort();
        assert_eq!(
            read,
            vec![
                ("01A".to_string(), "{\"n\":1}\n{\"n\":".to_string()),
                ("01B".to_string(), "{\"n\":2}\n".to_string()),
            ]
        );
        assert!(unsealed_lines(&dir.path().join("none")).is_empty());
    }

    #[test]
    fn object_name_is_the_ulid_then_extensions_the_bytes_have() {
        let sealed = Path::new("/wal/01JBX4N3V2.bin.sealed");
        let zstd = Compression::Zstd { level: 3 };
        assert_eq!(
            object_name(sealed, &Encoding::NDJSON, &zstd),
            "01JBX4N3V2.ndjson.zst"
        );
        assert_eq!(
            object_name(sealed, &Encoding::JSON, &Compression::None),
            "01JBX4N3V2.json"
        );
        let parquet = Encoding::Parquet {
            schema: Default::default(),
            record_column: None,
        };
        assert_eq!(object_name(sealed, &parquet, &zstd), "01JBX4N3V2.parquet");
    }

    #[tokio::test]
    async fn a_write_bigger_than_a_file_is_a_file_of_its_own() {
        let dir = wal_dir("big");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            4,
            16,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        let big = "{\"n\":1,\"m\":\"more than sixteen bytes\"}\n";
        for payload in ["{\"n\":0}\n", big, "{\"n\":2}\n"] {
            tokio::time::timeout(Duration::from_secs(10), wal.write(write(payload)))
                .await
                .expect("the write returns")
                .unwrap();
        }
        wal.flush().await.unwrap();
        let mut got: Vec<Vec<u8>> = rec.got.lock().await.iter().map(|g| g.1.clone()).collect();
        got.sort();
        assert_eq!(
            got,
            [
                b"{\"n\":0}\n".to_vec(),
                big.as_bytes().to_vec(),
                b"{\"n\":2}\n".to_vec()
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn concurrent_writers_fill_each_file_and_open_one_at_a_time() {
        let dir = wal_dir("concurrent");
        let rec = Arc::new(Recorder::default());
        let wal = DurableFileSink::new(
            rec.clone(),
            &dir,
            64,
            1000,
            Duration::from_secs(3600),
            Compression::None,
            Encoding::NDJSON,
        )
        .await
        .unwrap();
        // 100 bytes a write: a file is sealed with 901 to 1000 bytes in it
        let payload = format!("{{\"pad\":\"{}\"}}\n", "x".repeat(89));
        assert_eq!(payload.len(), 100);
        let writers: Vec<_> = (0..16)
            .map(|_| {
                let (wal, payload) = (wal.clone(), payload.clone());
                tokio::spawn(async move {
                    for _ in 0..50 {
                        wal.write(write(&payload)).await.unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.await.unwrap();
        }
        let open: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".bin"))
            .collect();
        assert_eq!(open.len(), 1, "one open file: {open:?}");
        wal.flush().await.unwrap();
        let got = rec.got.lock().await;
        let total: usize = got.iter().map(|g| g.1.len()).sum();
        assert_eq!(total, 16 * 50 * 100);
        let small = got.iter().filter(|g| g.1.len() <= 900).count();
        assert!(small <= 1, "{small} files sealed before they were full");
        let _ = std::fs::remove_dir_all(dir);
    }
}
