//! Reading a repository: snapshot listing, blob reads and restore.
//!
//! Everything read from the store is untrusted. Objects are checked against
//! their names, frames against their authentication tags and declared sizes,
//! and plaintext against its keyed hash before it is used.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::Fut;
use crate::attest::{read_attestations, read_attestations_complete};
use crate::check::is_data_error;
use crate::chunker::blob_id;
use crate::config;
use crate::crypto::{BLOB_TYPE_DATA, BLOB_TYPE_TREE, BlobId, Key32, RepoId, open_frame};
use crate::error::{Error, Result};
use crate::fs::filter::PathMatcher;
use crate::fs::raw::RawSink;
use crate::fs::restore::{RestoreSettings, Restorer, check_extents};
use crate::image::load_image;
use crate::index::{
    BlobLocation, INDEX_PREFIX, Index, MAX_SHARD_SIZE, SupersedesTrust, fetch_attested_shard_bytes,
    fetch_shard_bytes, hex32, index_object_key, open_shard, parse_hex32,
};
use crate::keys::ReadKeys;
use crate::pack::{HEADER_OVERHEAD, PACK_PREFIX_LEN, decompress, open_prefix, pack_object_key};
use crate::pb;
use crate::provenance::{LatestPick, LatestScope, ProvenanceSet, pick_latest_in};
use crate::selection::Selection;
use crate::snapshot::{
    MAX_SNAPSHOT_SIZE, SnapshotEntry, SnapshotList, TreeSource, list_snapshots, open_snapshot,
    snapshot_object_key,
};
use crate::store::{BlobError, BlobStore, read_bounded};
use crate::tree::{
    Action, SelectedWalk, Step, TreeBudget, TreeCursor, count_tree_nodes, decode_tree,
    selection_totals, validate_subtree,
};

pub use crate::fs::restore::{Overwrite, RestoreFailure, Unapplied};

#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Absolute path inside the snapshot; empty restores the whole snapshot.
    /// A directory's entries land directly in the target, a file lands in it
    /// under its own name.
    pub path: Vec<u8>,
    /// What to do with files already in the target.
    pub overwrite: Overwrite,
    /// Restore only what matches, with the directories above it. Patterns
    /// are those of `--exclude`, matched against absolute snapshot paths.
    pub include: Option<PathMatcher>,
    /// Read every restored file back and compare its chunk ids.
    pub verify: bool,
    /// Decide and count without creating or changing anything.
    pub dry_run: bool,
    /// Leave owners, setuid/setgid bits and file capabilities of the
    /// snapshot out.
    pub skip_owners: bool,
}

/// Splits `<snapshot>[:<path>]`. The path is empty when none is given.
pub fn parse_snapshot_path(spec: &str) -> (&str, &[u8]) {
    match spec.split_once(':') {
        Some((snapshot, path)) => (snapshot, path.as_bytes()),
        None => (spec, &[]),
    }
}

/// The components of an absolute snapshot path; `.`/`..` and NUL are refused.
fn components(path: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    for part in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
        if part == b"." || part == b".." || part.contains(&0) {
            return Err(Error::InvalidInput(format!(
                "{:?} is not a snapshot path",
                String::from_utf8_lossy(path)
            )));
        }
        out.push(part);
    }
    Ok(out)
}

/// Where a snapshot path points.
struct Located {
    /// `None` for the top of the snapshot.
    node: Option<pb::Node>,
    /// Absolute path of `node`; empty for the top.
    path: Vec<u8>,
    /// The entries of the directory `node` is in, or the top-level ones when
    /// `node` is `None`.
    top: Vec<pb::Node>,
    /// Tree bytes `top` was read with.
    top_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RestoreProgress {
    pub files_done: u64,
    pub bytes_done: u64,
    pub current: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct RestoreReport {
    /// Files written or hard-linked, and their total size.
    pub files: u64,
    pub bytes: u64,
    /// Files left alone because of `--overwrite`.
    pub skipped: u64,
    pub verified: u64,
    /// Dry run: what a real run would write and leave alone.
    pub would_write: u64,
    pub would_skip: u64,
    pub unapplied: Vec<Unapplied>,
    /// Entries that could not be restored.
    pub errors: Vec<RestoreFailure>,
}

/// What a selection would restore.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectionTotals {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

/// Opens one chunk fetched by whoever holds the pack key: authenticates the
/// frame against the repository, blob type and id, decompresses it into at
/// most `ulen` bytes and checks that the plaintext hashes back to `id` under
/// `k_id`. The server and the agent read chunks through this one function.
pub fn open_chunk(
    pack_key: &Key32,
    repo_id: &RepoId,
    blob_type: u8,
    id: &BlobId,
    frame: &[u8],
    ulen: u32,
    k_id: &[u8; 32],
) -> Result<Vec<u8>> {
    let name = || format!("blob {}", hex32(id));
    let (codec, payload) = open_frame(pack_key, repo_id, blob_type, id, frame)
        .map_err(|_| Error::corrupt(name(), "authentication failed"))?;
    let plain = decompress(codec, payload, ulen as usize, blob_type)?;
    if &blob_id(k_id, &plain) != id {
        return Err(Error::corrupt(name(), "content does not match its id"));
    }
    Ok(plain)
}

/// Tree bytes a [`ReaderCache`] keeps unless told otherwise.
pub const DEFAULT_TREE_BUDGET: usize = 128 << 20;

const RELIST_AFTER: Duration = Duration::from_secs(30);

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct TreeBytes {
    bytes: HashMap<BlobId, Arc<Vec<u8>>>,
    order: VecDeque<BlobId>,
    used: usize,
    budget: usize,
}

impl TreeBytes {
    fn insert(&mut self, id: BlobId, bytes: Arc<Vec<u8>>) {
        if bytes.len() > self.budget || self.bytes.contains_key(&id) {
            return;
        }
        while self.used + bytes.len() > self.budget {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(gone) = self.bytes.remove(&old) {
                self.used -= gone.len();
            }
        }
        self.used += bytes.len();
        self.order.push_back(id);
        self.bytes.insert(id, bytes);
    }
}

/// What the readers of one repository can share: the index, the keys of the
/// packs read so far and the decrypted tree blobs. Nothing in it can go stale
/// except the list of index shards, which a snapshot names itself and which is
/// listed again after [`RELIST_AFTER`] when a blob is not found.
// ponytail: trees leave in the order they came in, not the order they were
// last used; an LRU would keep a hot directory longer if that ever shows in a profile.
pub struct ReaderCache {
    repo_id: OnceLock<RepoId>,
    index: tokio::sync::RwLock<Index>,
    load: tokio::sync::Mutex<()>,
    trust_set: tokio::sync::OnceCell<HashSet<BlobId>>,
    listed_at: Mutex<Option<Instant>>,
    pack_keys: Mutex<HashMap<BlobId, Key32>>,
    trees: Mutex<TreeBytes>,
}

impl ReaderCache {
    /// An empty cache holding at most `tree_budget_bytes` of tree blobs.
    pub fn new(tree_budget_bytes: usize) -> Arc<Self> {
        Arc::new(ReaderCache {
            repo_id: OnceLock::new(),
            index: tokio::sync::RwLock::default(),
            load: tokio::sync::Mutex::new(()),
            trust_set: tokio::sync::OnceCell::new(),
            listed_at: Mutex::new(None),
            pack_keys: Mutex::default(),
            trees: Mutex::new(TreeBytes {
                bytes: HashMap::new(),
                order: VecDeque::new(),
                used: 0,
                budget: tree_budget_bytes,
            }),
        })
    }

    fn may_list(&self) -> bool {
        locked(&self.listed_at).is_none_or(|at| at.elapsed() >= RELIST_AFTER)
    }
}

impl<S: BlobStore> TreeSource for Reader<S> {
    fn snapshot_root<'a>(
        &'a mut self,
        id: &'a BlobId,
    ) -> Fut<'a, (pb::Snapshot, Vec<pb::Node>, u64)> {
        Box::pin(async move { self.open_root(id).await })
    }

    fn tree<'a>(
        &'a mut self,
        ids: &'a [Vec<u8>],
        above_entries: u64,
        above_bytes: u64,
    ) -> Fut<'a, (Vec<pb::Node>, u64)> {
        Box::pin(async move { self.load_tree(ids, above_entries, above_bytes).await })
    }
}

pub struct Reader<S: BlobStore> {
    store: S,
    keys: ReadKeys,
    cache: Arc<ReaderCache>,
    walk: TreeBudget,
    /// The size the chunks of a file hold, found by reading them, by the hash
    /// of its list of chunk ids. Only files whose sizes in the index do not
    /// add up are put here, so a file reached from many parents is read once.
    file_lens: HashMap<[u8; 32], u64>,
    file_lens_limit: usize,
    /// Chunks of such files that did not read, with the error, so that an
    /// operation that goes on after the error does not read them again.
    unreadable: HashMap<BlobId, (String, String)>,
}

/// The most entries `Reader::file_lens` holds.
const MAX_FILE_LENS: usize = 1 << 16;

impl<S: BlobStore> Reader<S> {
    /// A reader with a cache of its own.
    pub fn open(store: S, keys: ReadKeys, config: &pb::Config) -> Result<Self> {
        Self::open_shared(store, keys, config, ReaderCache::new(DEFAULT_TREE_BUDGET))
    }

    /// A reader that shares `cache` with the others of the same repository.
    pub fn open_shared(
        store: S,
        keys: ReadKeys,
        config: &pb::Config,
        cache: Arc<ReaderCache>,
    ) -> Result<Self> {
        config::check_read_version(config)?;
        if config::repo_id_of(config)? != *keys.repo_id() {
            return Err(Error::InvalidInput(
                "the keys belong to a different repository".into(),
            ));
        }
        if cache.repo_id.get_or_init(|| *keys.repo_id()) != keys.repo_id() {
            return Err(Error::InvalidInput(
                "the cache belongs to a different repository".into(),
            ));
        }
        Ok(Reader {
            store,
            keys,
            cache,
            walk: TreeBudget::default(),
            file_lens: HashMap::new(),
            file_lens_limit: MAX_FILE_LENS,
            unreadable: HashMap::new(),
        })
    }

    /// Replaces the allowance of one operation; the next one starts with it.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_walk_limits(&mut self, nodes: u64, bytes: u64) {
        self.walk = TreeBudget::new(nodes, bytes);
    }

    /// Replaces the number of files whose chunk lengths are remembered.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_file_lens_limit(&mut self, n: usize) {
        self.file_lens_limit = n;
    }

    /// The budget the next operations of this reader are charged to, until it
    /// is replaced; `open_root` and a restore start it again.
    pub(crate) fn set_walk_budget(&mut self, walk: TreeBudget) {
        self.walk = walk;
    }

    /// Replaces the limit on one directory and on the entries held at once.
    pub fn set_dir_limits(&mut self, dir: u64, held: u64) {
        self.walk = self.walk.with_dir_limits(dir, held);
    }

    /// Replaces the limit on the tree bytes of one directory and on the tree
    /// bytes held at once.
    pub fn set_dir_byte_limits(&mut self, dir: u64, held: u64) {
        self.walk = self.walk.with_dir_byte_limits(dir, held);
    }

    /// Lifts the limits on one directory and on what is held at once, entries
    /// and tree bytes alike, for a snapshot written before a backup refused
    /// such a tree. Memory is then bounded only by the snapshot and the
    /// whole-walk limits; a reader shared by many users, as the server's,
    /// never calls this.
    pub fn allow_large_directories(&mut self) {
        self.set_dir_limits(u64::MAX, u64::MAX);
        self.set_dir_byte_limits(u64::MAX, u64::MAX);
    }

    pub async fn list_snapshots(&self) -> Result<SnapshotList> {
        list_snapshots(&self.store, &self.keys).await
    }

    /// What the server and the password holder have signed. A read that a
    /// cleanup cycle keeps changing is an error, never a partial set.
    pub async fn provenance(&self) -> Result<ProvenanceSet> {
        let set = read_attestations_complete(&self.store, &self.keys).await?;
        Ok(ProvenanceSet::from_attested(&set, &self.keys))
    }

    /// The `latest` snapshot with the warnings that go with the choice.
    /// `expect_upgraded` is true for a caller that knows the repository
    /// carried server signatures before.
    pub async fn resolve_latest(&self, expect_upgraded: bool) -> Result<LatestPick> {
        self.resolve_latest_in(expect_upgraded, &LatestScope::Files)
            .await
    }

    /// `latest` inside `scope`: files, or one source instance on any host.
    pub async fn resolve_latest_in(
        &self,
        expect_upgraded: bool,
        scope: &LatestScope,
    ) -> Result<LatestPick> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        let entries = self.list_snapshots().await?.entries;
        pick_latest_in(
            entries,
            &self.provenance().await?,
            now_ms,
            expect_upgraded,
            scope,
        )
    }

    /// Finds a snapshot by `latest`, its full id or a unique hex prefix.
    /// `latest` here assumes the caller knows nothing of an earlier upgrade;
    /// a caller that keeps that knowledge calls [`Reader::resolve_latest`].
    pub async fn resolve_snapshot(&self, spec: &str) -> Result<SnapshotEntry> {
        if spec == "latest" {
            return Ok(self.resolve_latest(false).await?.entry);
        }
        let spec = spec.to_ascii_lowercase();
        if spec.is_empty() || !spec.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidInput(format!(
                "{spec:?} is not a snapshot id"
            )));
        }
        let mut hits: Vec<SnapshotEntry> = self
            .list_snapshots()
            .await?
            .entries
            .into_iter()
            .filter(|e| hex32(&e.id).starts_with(&spec))
            .collect();
        match hits.len() {
            0 => Err(Error::InvalidInput(format!("no snapshot matches {spec}"))),
            1 => Ok(hits.remove(0)),
            n => Err(Error::InvalidInput(format!(
                "{spec} is ambiguous, {n} snapshots match"
            ))),
        }
    }

    pub fn keys(&self) -> &ReadKeys {
        &self.keys
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The snapshot `id`, read at most [`MAX_SNAPSHOT_SIZE`] bytes.
    pub async fn snapshot(&self, id: &BlobId) -> Result<pb::Snapshot> {
        let bytes = read_bounded(
            &self.store,
            &snapshot_object_key(id),
            None,
            MAX_SNAPSHOT_SIZE,
            "snapshot",
        )
        .await?;
        open_snapshot(
            self.keys.hpke_private_key(),
            self.keys.repo_id(),
            id,
            &bytes,
        )
    }

    /// The key that opens the frames of a pack, read from the pack's prefix.
    pub async fn pack_key(&mut self, pack_id: &BlobId) -> Result<Key32> {
        let known = locked(&self.cache.pack_keys).get(pack_id).cloned();
        if let Some(key) = known {
            return Ok(key);
        }
        let prefix = self
            .store
            .get_range(&pack_object_key(pack_id), 0..PACK_PREFIX_LEN as u64)
            .await?;
        let key = open_prefix(self.keys.hpke_private_key(), self.keys.repo_id(), &prefix)?;
        locked(&self.cache.pack_keys).insert(*pack_id, key.clone());
        Ok(key)
    }

    /// Makes sure one index shard is in the shared index. Reading it from the
    /// store happens outside the index lock; only one shard is fetched at a
    /// time, and a shard another reader fetched meanwhile is not fetched again.
    /// `false` when the store does not have it.
    async fn load_shard(&self, shard_id: BlobId, listed: Option<u64>) -> Result<bool> {
        if self.cache.index.read().await.has_shard(&shard_id) {
            return Ok(true);
        }
        let _one_at_a_time = self.cache.load.lock().await;
        if self.cache.index.read().await.has_shard(&shard_id) {
            return Ok(true);
        }
        let attested = match self
            .cache
            .trust_set
            .get_or_try_init(|| self.trust_attested())
            .await
        {
            Ok(set) => set.contains(&shard_id),
            Err(this_call) => this_call.contains(&shard_id),
        };
        let key = index_object_key(&shard_id);
        let fetched = if attested {
            fetch_attested_shard_bytes(&self.store, &shard_id, listed).await?
        } else {
            fetch_shard_bytes(&self.store, &key, listed, MAX_SHARD_SIZE).await?
        };
        match fetched {
            Some(bytes) => {
                let shard = open_shard(self.keys.k_idx(), self.keys.repo_id(), &shard_id, &bytes)?;
                self.cache.index.write().await.add_shard(shard_id, &shard)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Only shards the server attested may supersede others. When the
    /// attestations cannot be read in full only what was read is trusted, for
    /// this call alone (`Err`), and the next shard to load reads them again:
    /// that costs the preference for a newer copy and the larger size a signed
    /// shard may have until a read succeeds.
    async fn trust_attested(&self) -> std::result::Result<HashSet<BlobId>, HashSet<BlobId>> {
        let read = read_attestations(&self.store, &self.keys).await;
        let attested = match &read {
            Ok(set) => set.shards.clone(),
            Err(_) => HashSet::new(),
        };
        self.cache
            .index
            .write()
            .await
            .replace_supersedes_trust(SupersedesTrust::Only(attested.clone()));
        match read {
            Ok(set) if !set.incomplete => Ok(attested),
            _ => Err(attested),
        }
    }

    /// Lists the shards in the store and loads those that open; one that does
    /// not costs deduplication only, and a rebuild finds its packs again.
    async fn load_all_shards(&self) -> Result<()> {
        for entry in self.store.list(INDEX_PREFIX).await? {
            let Some(shard_id) = entry.key.strip_prefix(INDEX_PREFIX).and_then(parse_hex32) else {
                continue;
            };
            match self.load_shard(shard_id, Some(entry.size)).await {
                Ok(_) | Err(Error::Corrupt { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        *locked(&self.cache.listed_at) = Some(Instant::now());
        Ok(())
    }

    /// Every location the index knows for a blob, the preferred one first. The
    /// index named by the snapshot is loaded already; a blob missing from it
    /// triggers one listing of all shards.
    async fn locate_blob_all(&mut self, id: &BlobId, blob_type: u8) -> Result<Vec<BlobLocation>> {
        let mut locs = self.cache.index.read().await.locations(id, blob_type);
        if locs.is_empty() && self.cache.may_list() {
            self.load_all_shards().await?;
            locs = self.cache.index.read().await.locations(id, blob_type);
        }
        if locs.is_empty() {
            return Err(Error::corrupt(
                format!("blob {}", hex32(id)),
                "not in the index; if index/ objects are missing, run `lode repo rebuild-index`",
            ));
        }
        Ok(locs)
    }

    async fn locate_blob(&mut self, id: &BlobId, blob_type: u8) -> Result<BlobLocation> {
        Ok(self.locate_blob_all(id, blob_type).await?.remove(0))
    }

    /// The pack key and the frame of one copy of a blob.
    async fn fetch_frame(
        &mut self,
        loc: &BlobLocation,
        id: &BlobId,
    ) -> Result<(Key32, bytes::Bytes)> {
        let name = || format!("blob {}", hex32(id));
        let missing = |e: Error| match e {
            Error::Store(BlobError::NotFound) => {
                Error::corrupt(name(), "its pack is missing from the store")
            }
            e => e,
        };
        let pack_key = self.pack_key(&loc.pack_id).await.map_err(missing)?;
        let start = u64::from(loc.offset);
        let frame = self
            .store
            .get_range(
                &pack_object_key(&loc.pack_id),
                start..start + u64::from(loc.enc_len),
            )
            .await
            .map_err(|e| missing(e.into()))?;
        if frame.len() != loc.enc_len as usize {
            return Err(Error::corrupt(
                name(),
                "pack is shorter than the index says",
            ));
        }
        Ok((pack_key, frame))
    }

    /// Reads, decrypts, decompresses and verifies one blob. A location that
    /// does not open (a shard from a write-key holder can name wrong offsets,
    /// or a pack of a version this build does not know) is followed by the
    /// next known copy; when none works the shards are listed once more,
    /// since the real record may sit in one not loaded yet. Store errors
    /// other than a missing pack are returned at once.
    pub async fn read_blob(&mut self, id: &BlobId, blob_type: u8) -> Result<Vec<u8>> {
        self.read_copies(id, blob_type, false).await
    }

    /// [`Reader::read_blob`], charging the walk budget as
    /// [`Reader::read_frames`] says when `charge` is set.
    async fn read_copies(&mut self, id: &BlobId, blob_type: u8, charge: bool) -> Result<Vec<u8>> {
        let locs = self.locate_blob_all(id, blob_type).await?;
        let first_err = match self.read_frames(&locs, id, blob_type, charge).await {
            Ok(bytes) => return Ok(bytes),
            Err(e) if is_data_error(&e) => e,
            Err(e) => return Err(e),
        };
        if self.cache.may_list() {
            self.load_all_shards().await?;
            let fresh: Vec<BlobLocation> = (self.cache.index.read().await)
                .locations(id, blob_type)
                .into_iter()
                .filter(|l| !locs.contains(l))
                .collect();
            match self.read_frames(&fresh, id, blob_type, charge).await {
                Ok(bytes) => return Ok(bytes),
                Err(e) if is_data_error(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(first_err)
    }

    /// Tries the copies `locs` in order, fetching each frame once: copies at
    /// one extent of a pack differ only in the length they declare, and are
    /// tried one after another against the same bytes. Returns the first data
    /// error when none opens. With `charge`, a frame is fetched only while
    /// bytes of the walk budget are left, and what it fetched beyond the
    /// decoded length its caller charges is charged: a frame none of whose
    /// copies opens costs its length, and the pack prefix when the pack key
    /// was not known before; the frame of the copy that opens costs its
    /// length less the nonce, codec byte and tag, where that is more than the
    /// decoded length. A blob whose first copy opens, as in an honest
    /// repository, costs nothing here.
    async fn read_frames(
        &mut self,
        locs: &[BlobLocation],
        id: &BlobId,
        blob_type: u8,
        charge: bool,
    ) -> Result<Vec<u8>> {
        let mut groups: Vec<Vec<&BlobLocation>> = Vec::new();
        let mut at: HashMap<(BlobId, u32, u32), usize> = HashMap::new();
        for loc in locs {
            let i = *at
                .entry((loc.pack_id, loc.offset, loc.enc_len))
                .or_insert_with(|| {
                    groups.push(Vec::new());
                    groups.len() - 1
                });
            if let Some(group) = groups.get_mut(i) {
                group.push(loc);
            }
        }
        let unreadable = || Error::corrupt(format!("blob {}", hex32(id)), "unreadable");
        let mut first_err = None;
        for group in &groups {
            let Some(first) = group.first() else {
                continue;
            };
            if charge {
                self.walk.check_bytes_left()?;
            }
            let cold = !locked(&self.cache.pack_keys).contains_key(&first.pack_id);
            let got = match self.fetch_frame(first, id).await {
                Ok((key, frame)) => {
                    let mut got = Err(unreadable());
                    for (n, loc) in group.iter().enumerate() {
                        let k_id = self.keys.k_id();
                        let repo_id = self.keys.repo_id();
                        match open_chunk(&key, repo_id, blob_type, id, &frame, loc.ulen, k_id) {
                            Ok(bytes) => {
                                got = Ok(bytes);
                                break;
                            }
                            Err(e) if n == 0 => got = Err(e),
                            Err(_) => {}
                        }
                    }
                    got
                }
                Err(e) => Err(e),
            };
            let frame = u64::from(first.enc_len);
            match got {
                Ok(bytes) => {
                    if charge {
                        let framing = (HEADER_OVERHEAD + 1) as u64;
                        let over = frame.saturating_sub(framing + bytes.len() as u64);
                        self.walk.charge_bytes(over)?;
                    }
                    return Ok(bytes);
                }
                Err(e) if is_data_error(&e) => {
                    if charge {
                        let prefix = if cold { PACK_PREFIX_LEN as u64 } else { 0 };
                        // Spent or not, the error is the read's.
                        let _ = self.walk.charge_bytes(frame + prefix);
                    }
                    first_err.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(first_err.unwrap_or_else(unreadable))
    }

    /// Where the data chunks of a file are stored, in content order.
    pub async fn chunk_locations(&mut self, node: &pb::Node) -> Result<Vec<BlobLocation>> {
        let mut out = Vec::with_capacity(node.content.len());
        for raw in &node.content {
            let id: BlobId = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::corrupt("tree", "content id must be 32 bytes"))?;
            out.push(self.locate_blob(&id, BLOB_TYPE_DATA).await?);
        }
        Ok(out)
    }

    /// A tree blob, from the cache when it is there. A blob never changes
    /// under its id, so what the cache holds was verified when it was read.
    async fn tree_bytes(&mut self, id: &BlobId) -> Result<Arc<Vec<u8>>> {
        let known = locked(&self.cache.trees).bytes.get(id).cloned();
        if let Some(bytes) = known {
            return Ok(bytes);
        }
        let bytes = Arc::new(self.read_copies(id, BLOB_TYPE_TREE, false).await?);
        locked(&self.cache.trees).insert(*id, Arc::clone(&bytes));
        Ok(bytes)
    }

    /// Loads one directory: its tree blobs read back as one ordered run, with
    /// the tree bytes they came to. `above_entries` and `above_bytes` are what
    /// the directories open above this one already hold; the limits on what is
    /// held are checked before a blob is read or decoded.
    pub(crate) async fn load_tree(
        &mut self,
        ids: &[Vec<u8>],
        above_entries: u64,
        above_bytes: u64,
    ) -> Result<(Vec<pb::Node>, u64)> {
        let ids = ids
            .iter()
            .map(|raw| {
                BlobId::try_from(raw.as_slice())
                    .map_err(|_| Error::corrupt("tree", "tree id must be 32 bytes"))
            })
            .collect::<Result<Vec<_>>>()?;
        let listed = {
            let index = self.cache.index.read().await;
            ids.iter().fold(0u64, |sum, id| {
                sum.saturating_add(u64::from(
                    index.smallest_ulen(id, BLOB_TYPE_TREE).unwrap_or(0),
                ))
            })
        };
        self.walk.check_dir_bytes(listed)?;
        self.walk
            .check_held_bytes(above_bytes.saturating_add(listed))?;
        let mut nodes = Vec::new();
        let mut read = 0u64;
        let mut previous: Option<Vec<u8>> = None;
        for id in &ids {
            let bytes = self.tree_bytes(id).await?;
            self.walk.charge_bytes(bytes.len() as u64)?;
            read = read.saturating_add(bytes.len() as u64);
            self.walk.check_dir_bytes(read)?;
            self.walk
                .check_held_bytes(above_bytes.saturating_add(read))?;
            let entries = (nodes.len() as u64).saturating_add(count_tree_nodes(&bytes)?);
            self.walk.check_dir(entries)?;
            self.walk
                .check_held(above_entries.saturating_add(entries))?;
            let piece = decode_tree(&bytes, previous.as_deref())?;
            self.walk.charge_nodes(piece.len() as u64)?;
            if let Some(last) = piece.last() {
                previous = Some(last.name.clone());
            }
            nodes.extend(piece);
        }
        Ok((nodes, read))
    }

    /// Loads a snapshot and the index shards it names; returns it with its
    /// top-level nodes.
    pub(crate) async fn open_root(
        &mut self,
        id: &BlobId,
    ) -> Result<(pb::Snapshot, Vec<pb::Node>, u64)> {
        self.walk.reset();
        let snapshot = self.snapshot(id).await?;
        for raw in &snapshot.index_refs {
            let shard_id: BlobId = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::corrupt("snapshot", "index reference must be 32 bytes"))?;
            self.load_shard(shard_id, None).await?;
        }
        let (root, bytes) = self
            .load_tree(std::slice::from_ref(&snapshot.root_tree), 0, 0)
            .await?;
        Ok((snapshot, root, bytes))
    }

    /// Loads a snapshot and the index shards it names; returns its top-level nodes.
    async fn open_tree(&mut self, snapshot_id: &BlobId) -> Result<(Vec<pb::Node>, u64)> {
        let (_, root, bytes) = self.open_root(snapshot_id).await?;
        Ok((root, bytes))
    }

    /// Follows `path` from the top of the snapshot.
    async fn locate(&mut self, top: Vec<pb::Node>, top_bytes: u64, path: &[u8]) -> Result<Located> {
        let parts = components(path)?;
        let mut nodes = top;
        let mut bytes = top_bytes;
        let mut abs = Vec::new();
        let mut found = None;
        for (i, part) in parts.iter().enumerate() {
            let missing = || {
                Error::InvalidInput(format!(
                    "{:?} is not in the snapshot",
                    String::from_utf8_lossy(path)
                ))
            };
            let at = nodes
                .binary_search_by(|n| n.name.as_slice().cmp(part))
                .map_err(|_| missing())?;
            let node = nodes.swap_remove(at);
            abs.push(b'/');
            abs.extend_from_slice(part);
            if i + 1 == parts.len() {
                found = Some(node);
            } else if node.r#type == pb::NodeType::Dir as i32 {
                (nodes, bytes) = self.load_tree(&node.subtrees, 0, 0).await?;
            } else {
                return Err(missing());
            }
        }
        Ok(Located {
            node: found,
            path: abs,
            top: nodes,
            top_bytes: bytes,
        })
    }

    /// The directory entries a path stands for, and the absolute path of the
    /// directory holding them: a directory's own entries, or the file alone.
    async fn entries_at(
        &mut self,
        snapshot_id: &BlobId,
        path: &[u8],
    ) -> Result<(Vec<pb::Node>, u64, Vec<u8>)> {
        let (top, top_bytes) = self.open_tree(snapshot_id).await?;
        let at = self.locate(top, top_bytes, path).await?;
        match at.node {
            None => Ok((at.top, at.top_bytes, Vec::new())),
            Some(node) if node.r#type == pb::NodeType::Dir as i32 => {
                let (nodes, bytes) = self.load_tree(&node.subtrees, 0, 0).await?;
                Ok((nodes, bytes, at.path))
            }
            Some(node) => {
                let parent = at.path[..at.path.len() - node.name.len() - 1].to_vec();
                Ok((vec![node], at.top_bytes, parent))
            }
        }
    }

    /// The entries of the directory at `path`; an empty path or `/` is the
    /// top of the snapshot.
    pub async fn list_dir(&mut self, snapshot_id: &BlobId, path: &[u8]) -> Result<Vec<pb::Node>> {
        let (top, top_bytes) = self.open_tree(snapshot_id).await?;
        let at = self.locate(top, top_bytes, path).await?;
        match at.node {
            None => Ok(at.top),
            Some(node) if node.r#type == pb::NodeType::Dir as i32 => {
                Ok(self.load_tree(&node.subtrees, 0, 0).await?.0)
            }
            Some(_) => Err(Error::InvalidInput(format!(
                "{:?} is not a directory",
                String::from_utf8_lossy(path)
            ))),
        }
    }

    /// Counts what a selection would restore. Every tree and file it touches
    /// is checked as a restore checks them, so a bad one fails here.
    pub async fn selection_totals(
        &mut self,
        snapshot_id: &BlobId,
        selection: &Selection,
    ) -> Result<SelectionTotals> {
        selection_totals(self, snapshot_id, selection).await
    }

    /// Calls `visit` with the absolute path and node of `path` itself and then
    /// of everything below it, in tree order. The top of the snapshot has no
    /// node of its own and is not visited.
    pub async fn walk_subtree(
        &mut self,
        snapshot_id: &BlobId,
        path: &[u8],
        visit: &mut dyn FnMut(&[u8], &pb::Node) -> Result<()>,
    ) -> Result<()> {
        let (top, top_bytes) = self.open_tree(snapshot_id).await?;
        let at = self.locate(top, top_bytes, path).await?;
        let (nodes, bytes, base) = match at.node {
            None => (at.top, at.top_bytes, Vec::new()),
            Some(node) => {
                visit(&at.path, &node)?;
                if node.r#type != pb::NodeType::Dir as i32 {
                    return Ok(());
                }
                let (nodes, bytes) = self.load_tree(&node.subtrees, 0, 0).await?;
                (nodes, bytes, at.path)
            }
        };
        let mut cursor = TreeCursor::new(nodes, bytes, base);
        while let Some(step) = cursor.next() {
            let Step::Node(node) = step else { continue };
            visit(&cursor.path_of(&node.name), &node)?;
            if node.r#type == pb::NodeType::Dir as i32 {
                cursor.descend(self, &node).await?;
            }
        }
        Ok(())
    }

    /// Checks that the chunks of a regular file add up to the size it claims.
    /// The sizes come from the index; when they do not add up, the chunks are
    /// read, since a shard from a write-key holder can list a copy with a
    /// wrong size ahead of the real one. On every visit of such a file each
    /// distinct chunk is read once, the bytes of every reference are charged
    /// to the walk budget as they are read, and reading and charging stop
    /// once the chunks hold more than the node says; the error then names no
    /// sum. A length found in `file_lens` is charged the same; the cache only
    /// saves the reading. Returns the extents and, when the sizes did not add
    /// up, the length found.
    pub(crate) async fn check_file(
        &mut self,
        node: &pb::Node,
    ) -> Result<(Vec<(u64, u64)>, Option<u64>)> {
        let extents = check_extents(node)?;
        let expected = if extents.is_empty() {
            node.size
        } else {
            extents.iter().map(|e| e.1).sum()
        };
        let mut total = self.content_len(node).await?;
        let mut found = None;
        if total != expected {
            self.walk.charge_nodes(node.content.len() as u64)?;
            // A sum cut short depends on `expected`, so it is part of the key.
            let mut hasher = blake3::Hasher::new();
            for raw in &node.content {
                hasher.update(raw);
            }
            hasher.update(&expected.to_le_bytes());
            let key = *hasher.finalize().as_bytes();
            total = match self.file_lens.get(&key) {
                Some(&known) => {
                    self.walk.charge_bytes(known)?;
                    known
                }
                None => {
                    let read = self.read_len(node, expected).await?;
                    if self.file_lens.len() < self.file_lens_limit {
                        self.file_lens.insert(key, read);
                    }
                    read
                }
            };
            found = Some(total);
        }
        if total > expected {
            return Err(Error::corrupt(
                String::from_utf8_lossy(&node.name),
                format!("its chunks hold more than the {expected} bytes the node says"),
            ));
        }
        if total != expected {
            return Err(Error::corrupt(
                String::from_utf8_lossy(&node.name),
                format!("its chunks hold {total} bytes, the node says {expected}"),
            ));
        }
        Ok((extents, found))
    }

    /// The size of a file's chunks, from the index.
    async fn content_len(&mut self, node: &pb::Node) -> Result<u64> {
        let mut total = 0u64;
        for raw in &node.content {
            let id: BlobId = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::corrupt("tree", "content id must be 32 bytes"))?;
            let len = u64::from(self.locate_blob(&id, BLOB_TYPE_DATA).await?.ulen);
            total = total.saturating_add(len);
        }
        Ok(total)
    }

    /// The size of a file's chunks, read from the chunks themselves, each
    /// distinct one once, charging the bytes of every reference as it goes.
    /// Stops once the sum is over `expected`, so it may then be partial. Each
    /// frame of a chunk is fetched only while bytes of the budget are left
    /// and is charged as [`Reader::read_frames`] says, so a shard that lists
    /// a chunk first at copies that do not open pays for them; a chunk none
    /// of whose copies opens is remembered and not read again; and a charge
    /// that fails spends what is left. A check that goes on after the error
    /// therefore fetches at most one frame and one pack prefix past the
    /// budget over its whole run. Below the budget, what is fetched and not
    /// charged is the 41 bytes of framing of each chunk read and the prefix
    /// of each pack the first time its key opens.
    async fn read_len(&mut self, node: &pb::Node, expected: u64) -> Result<u64> {
        let mut lens: HashMap<BlobId, u64> = HashMap::new();
        let mut total = 0u64;
        for raw in &node.content {
            let id: BlobId = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::corrupt("tree", "content id must be 32 bytes"))?;
            let len = match lens.get(&id) {
                Some(&len) => len,
                None => {
                    if let Some((object, reason)) = self.unreadable.get(&id) {
                        return Err(Error::corrupt(object.clone(), reason.clone()));
                    }
                    let len = match self.read_copies(&id, BLOB_TYPE_DATA, true).await {
                        Ok(bytes) => bytes.len() as u64,
                        Err(e) => {
                            if let Error::Corrupt { object, reason } = &e
                                && self.unreadable.len() < self.file_lens_limit
                            {
                                self.unreadable.insert(id, (object.clone(), reason.clone()));
                            }
                            return Err(e);
                        }
                    };
                    lens.insert(id, len);
                    len
                }
            };
            self.walk.charge_bytes(len)?;
            total = total.saturating_add(len);
            if total > expected {
                break;
            }
        }
        Ok(total)
    }

    /// Writes the content of one regular file to `out`; holes of a sparse
    /// file are written as zeros.
    pub async fn dump_file<W: Write + ?Sized>(
        &mut self,
        snapshot_id: &BlobId,
        path: &[u8],
        out: &mut W,
    ) -> Result<()> {
        let (top, top_bytes) = self.open_tree(snapshot_id).await?;
        let at = self.locate(top, top_bytes, path).await?;
        let node = match at.node {
            Some(n) if n.r#type == pb::NodeType::File as i32 => n,
            _ => {
                return Err(Error::InvalidInput(format!(
                    "{:?} is not a regular file",
                    String::from_utf8_lossy(path)
                )));
            }
        };
        let (extents, _) = self.check_file(&node).await?;
        let (mut pos, mut extent, mut extent_pos) = (0u64, 0usize, 0u64);
        for raw in &node.content {
            let id: BlobId = raw.as_slice().try_into().expect("length checked");
            let data = self.read_blob(&id, BLOB_TYPE_DATA).await?;
            if extents.is_empty() {
                out.write_all(&data)?;
                continue;
            }
            let mut rest = data.as_slice();
            while !rest.is_empty() {
                let Some(&(offset, len)) = extents.get(extent) else {
                    return Err(Error::corrupt(
                        String::from_utf8_lossy(&node.name),
                        "content is longer than its data extents",
                    ));
                };
                if extent_pos == len {
                    extent += 1;
                    extent_pos = 0;
                    continue;
                }
                write_zeros(out, (offset + extent_pos).saturating_sub(pos))?;
                pos = pos.max(offset + extent_pos);
                let n = usize::try_from(len - extent_pos).map_or(rest.len(), |r| r.min(rest.len()));
                out.write_all(&rest[..n])?;
                pos += n as u64;
                extent_pos += n as u64;
                rest = &rest[n..];
            }
        }
        if !extents.is_empty() {
            write_zeros(out, node.size.saturating_sub(pos))?;
        }
        Ok(())
    }

    /// Restores a snapshot to `<target>/<absolute path>`. The trees to be used
    /// are all read and checked first; a bad one fails the restore before the
    /// target is touched. After that, a file whose data does not check out is
    /// left out and listed in `errors`, the rest is restored, and metadata that
    /// cannot be applied is listed in `unapplied`. Failures to create things
    /// abort.
    pub async fn restore(
        &mut self,
        snapshot_id: &BlobId,
        target: &Path,
        options: &RestoreOptions,
        progress: &dyn Fn(&RestoreProgress),
    ) -> Result<RestoreReport> {
        let (nodes, bytes, base) = self.entries_at(snapshot_id, &options.path).await?;
        // Nothing is written until every tree that will be used has passed.
        validate_subtree(
            self,
            nodes.clone(),
            bytes,
            base.clone(),
            options.include.as_ref(),
        )
        .await?;
        let settings = RestoreSettings {
            overwrite: options.overwrite,
            verify: options.verify && !options.dry_run,
            dry_run: options.dry_run,
            k_id: Key32::new(*self.keys.k_id()),
            seed: self.keys.cdc_seed(),
            restore_owners: !options.skip_owners,
            keep_privileges: true,
        };
        self.walk.reset();
        let mut restorer = Restorer::open(target, settings)?;
        let mut walk = SelectedWalk::new(
            TreeCursor::new(nodes, bytes, base),
            options.include.as_ref(),
        );
        while let Some(action) = walk.next(self).await? {
            let node = match action {
                Action::Enter { node, .. } => {
                    restorer.enter_dir(&node)?;
                    continue;
                }
                Action::Leave => {
                    restorer.leave_dir();
                    continue;
                }
                Action::Entry(node) => node,
            };
            if node.r#type != pb::NodeType::File as i32 {
                restorer.create_other(&node)?;
                continue;
            }
            match self.restore_file(&mut restorer, &node, &|_| {}).await {
                Ok(()) => {}
                // One bad file does not stop the others.
                Err(e @ (Error::Corrupt { .. } | Error::Crypto)) => {
                    restorer.record_failure(&node.name, e.to_string());
                }
                Err(e) => return Err(e),
            }
            let stats = restorer.stats();
            progress(&RestoreProgress {
                files_done: stats.restored + stats.skipped + stats.would_write + stats.would_skip,
                bytes_done: stats.bytes,
                current: walk.path_of(&node.name),
            });
        }
        let stats = restorer.take_stats();
        Ok(RestoreReport {
            files: stats.restored,
            bytes: stats.bytes,
            skipped: stats.skipped,
            verified: stats.verified,
            would_write: stats.would_write,
            would_skip: stats.would_skip,
            unapplied: restorer.take_unapplied(),
            errors: restorer.take_failures(),
        })
    }

    /// Restores the disk `disk_name` of an image snapshot as the one sparse
    /// file `<target>/<disk_name>.img`; holes stay holes.
    pub async fn restore_image(
        &mut self,
        snapshot_id: &BlobId,
        disk_name: &str,
        target: &Path,
        options: &RestoreOptions,
        progress: &dyn Fn(&RestoreProgress),
    ) -> Result<RestoreReport> {
        if !options.path.is_empty() || options.include.is_some() {
            return Err(Error::InvalidInput(
                "an image is restored whole: no path and no include filter".into(),
            ));
        }
        let image = load_image(self, snapshot_id, disk_name).await?;
        let node = image.file_node()?;
        let settings = RestoreSettings {
            overwrite: options.overwrite,
            verify: options.verify && !options.dry_run,
            dry_run: options.dry_run,
            k_id: Key32::new(*self.keys.k_id()),
            seed: self.keys.cdc_seed(),
            restore_owners: !options.skip_owners,
            keep_privileges: true,
        };
        self.walk.reset();
        let mut restorer = Restorer::open(target, settings)?;
        let on_chunk = |done: u64| {
            progress(&RestoreProgress {
                files_done: 0,
                bytes_done: done,
                current: node.name.clone(),
            });
        };
        match self.restore_file(&mut restorer, &node, &on_chunk).await {
            Ok(()) => {}
            Err(e @ (Error::Corrupt { .. } | Error::Crypto)) => {
                restorer.record_failure(&node.name, e.to_string());
            }
            Err(e) => return Err(e),
        }
        let stats = restorer.stats();
        progress(&RestoreProgress {
            files_done: stats.restored + stats.skipped + stats.would_write + stats.would_skip,
            bytes_done: stats.bytes,
            current: node.name.clone(),
        });
        let stats = restorer.take_stats();
        Ok(RestoreReport {
            files: stats.restored,
            bytes: stats.bytes,
            skipped: stats.skipped,
            verified: stats.verified,
            would_write: stats.would_write,
            would_skip: stats.would_skip,
            unapplied: restorer.take_unapplied(),
            errors: restorer.take_failures(),
        })
    }

    /// Writes the disk `disk_name` of an image snapshot into an open block
    /// device (or file) of `out_size` bytes: data where it was, zeros in the
    /// holes, nothing past the image. An error after the first write leaves
    /// the device partly written.
    pub async fn restore_image_raw(
        &mut self,
        snapshot_id: &BlobId,
        disk_name: &str,
        out: &File,
        out_size: u64,
        progress: &dyn Fn(&RestoreProgress),
    ) -> Result<RestoreReport> {
        let image = load_image(self, snapshot_id, disk_name).await?;
        let node = image.file_node()?;
        if node.size > out_size {
            return Err(Error::InvalidInput(format!(
                "the device holds {out_size} bytes; the image needs {}",
                node.size
            )));
        }
        let mut sink = RawSink::new(out, &node)?;
        let mut done = 0u64;
        for raw in &node.content {
            let id: BlobId = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::corrupt("tree", "content id must be 32 bytes"))?;
            let data = self.read_blob(&id, BLOB_TYPE_DATA).await?;
            sink.write(&data)?;
            done += data.len() as u64;
            progress(&RestoreProgress {
                files_done: 0,
                bytes_done: done,
                current: node.name.clone(),
            });
        }
        let bytes = sink.finish(true)?;
        Ok(RestoreReport {
            files: 1,
            bytes,
            ..Default::default()
        })
    }

    /// Writes one regular file (or links it to an earlier member of its
    /// hardlink group). A failure leaves no file under the final name.
    /// `on_chunk` gets the bytes written so far after each chunk.
    async fn restore_file(
        &mut self,
        restorer: &mut Restorer,
        node: &pb::Node,
        on_chunk: &dyn Fn(u64),
    ) -> Result<()> {
        if restorer.link_if_seen(node)? {
            return Ok(());
        }
        let Some(mut sink) = restorer.begin_file(node)? else {
            return Ok(());
        };
        let mut done = 0u64;
        for raw in &node.content {
            let id: BlobId = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::corrupt("tree", "content id must be 32 bytes"))?;
            let data = self.read_blob(&id, BLOB_TYPE_DATA).await?;
            sink.write(&data)?;
            done += data.len() as u64;
            on_chunk(done);
        }
        restorer.finish_file(sink, node)
    }
}

fn write_zeros<W: Write + ?Sized>(out: &mut W, mut n: u64) -> Result<()> {
    static ZEROS: [u8; 64 << 10] = [0; 64 << 10];
    while n > 0 {
        let chunk = usize::try_from(n).map_or(ZEROS.len(), |n| n.min(ZEROS.len()));
        out.write_all(&ZEROS[..chunk])?;
        n -= chunk as u64;
    }
    Ok(())
}
