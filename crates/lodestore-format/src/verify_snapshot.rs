//! Proving from the bytes that a new snapshot can be restored.
//!
//! Whatever an agent wrote is untrusted until the server has opened the
//! frames: a shard may name blobs that are not where it says, or not there at
//! all. [`verify_shard`] opens every frame a shard describes, and
//! [`check_snapshot_resolves`] accepts a snapshot only when every tree and
//! data blob resolves through shards whose frames were opened. An attestation
//! lets a shard's `supersedes` count; it never replaces opening the frames.
//!
//! A [`VerifyMemo`] lets the server remember which shards it opened and which
//! frames of which pack opened, so a pack is read once for as long as its
//! object is unchanged; [`verify_pass`] is the one loop that uses it. The
//! plain functions run with a [`KnownShards`] set and no pack cache.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use crate::check::is_data_error;
use crate::crypto::{BLOB_TYPE_DATA, BLOB_TYPE_TREE, BlobId, Key32, RepoId};
use crate::error::{Error, Result, within_size};
use crate::index::{
    INDEX_PREFIX, Index, MAX_SHARD_SIZE, SupersedesTrust, check_shard, fetch_shard_bytes, hex32,
    index_object_key, open_shard, parse_hex32,
};
use crate::keys::ReadKeys;
use crate::pack::{
    ENTRY_LEN, PACK_MAX_SIZE, PACK_PREFIX_LEN, pack_object_key, parse_entries, parse_prefix,
};
use crate::pb;
use crate::reader::open_chunk;
use crate::snapshot::{MAX_SNAPSHOT_SIZE, open_snapshot, snapshot_object_key};
use crate::store::{BlobError, BlobStore, read_bounded};
use crate::tree::decode_tree;

/// Shards of the index that one `verified_among` call asks about.
const PREFETCH_BATCH: usize = 4096;

/// How many shards that fail verification one pass records before it stops
/// looking for more.
pub const MAX_LIES_PER_PASS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShardCheck {
    pub packs: u64,
    pub blobs: u64,
    pub bytes_read: u64,
}

/// The pack records of one pack whose frames opened, with the identity of the
/// object they opened in. A shard record is a cache hit only when its pack has
/// the same size, key material, modification time and ETag and every one of its
/// 45-byte entries is in `entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackFrames {
    pub pack_size: u64,
    pub key_digest: [u8; 32],
    pub modified_ms: i64,
    pub etag: Option<String>,
    /// Entries (blob id, type, offset, encrypted length, length) that opened;
    /// sorted, without repeats.
    pub entries: Vec<[u8; ENTRY_LEN]>,
}

impl PackFrames {
    /// Whether every 45-byte record of `raw` (a shard record's `entries`) is
    /// one of the opened entries. A length that is not a multiple of the record
    /// size is never contained.
    pub fn contains_all(&self, raw: &[u8]) -> bool {
        let (records, rest) = raw.as_chunks::<ENTRY_LEN>();
        rest.is_empty()
            && records
                .iter()
                .all(|r| self.entries.binary_search(r).is_ok())
    }

    /// The entries as stored in the `verified_packs.frames` column.
    pub fn encode(&self) -> Vec<u8> {
        self.entries.concat()
    }

    /// The reverse of [`PackFrames::encode`]; `None` unless the bytes are whole
    /// records in strictly increasing order.
    pub fn decode_entries(bytes: &[u8]) -> Option<Vec<[u8; ENTRY_LEN]>> {
        let (records, rest) = bytes.as_chunks::<ENTRY_LEN>();
        if !rest.is_empty() || !records.windows(2).all(|w| w[0] < w[1]) {
            return None;
        }
        Some(records.to_vec())
    }

    fn describes(
        &self,
        pack_size: u64,
        key_digest: &[u8; 32],
        modified_ms: i64,
        etag: &Option<String>,
    ) -> bool {
        self.pack_size == pack_size
            && self.key_digest == *key_digest
            && self.modified_ms == modified_ms
            && self.etag == *etag
    }
}

/// What a pack's key material is, as a shard record states it: the cache key
/// ties the opened frames to the repository and to the key that opened them.
pub fn pack_key_digest(repo_id: &RepoId, hpke_enc: &[u8], sealed_pack_key: &[u8]) -> [u8; 32] {
    let len = |b: &[u8]| u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes();
    let mut h = blake3::Hasher::new();
    h.update(repo_id);
    h.update(&len(hpke_enc));
    h.update(hpke_enc);
    h.update(&len(sealed_pack_key));
    h.update(sealed_pack_key);
    *h.finalize().as_bytes()
}

/// What the verifier remembers between passes. Every method may fail, and the
/// failure must be a store error (`Error::Store(BlobError::Backend)`) or
/// `Error::InvalidInput`, never a data error: a failing database says nothing
/// about the bucket.
pub trait VerifyMemo: Send + Sync {
    /// The ids among `ids` whose frames the server has opened.
    fn verified_among(
        &self,
        ids: &[BlobId],
    ) -> impl Future<Output = Result<HashSet<BlobId>>> + Send;

    fn record_verified(&self, ids: &[BlobId]) -> impl Future<Output = Result<()>> + Send;

    fn pack_frames(&self, pack: &BlobId)
    -> impl Future<Output = Result<Option<PackFrames>>> + Send;

    /// Replaces what is known of the pack. Called only after every entry of the
    /// set opened.
    fn add_pack_frames(
        &self,
        pack: &BlobId,
        frames: PackFrames,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Whether the pack cache is kept. When it is, a pack is checked with a
    /// `stat` of its key before it is read.
    fn caches_packs(&self) -> bool {
        true
    }
}

/// A set of shards known to be verified and no pack cache.
pub struct KnownShards<'a>(pub &'a HashSet<BlobId>);

impl VerifyMemo for KnownShards<'_> {
    async fn verified_among(&self, ids: &[BlobId]) -> Result<HashSet<BlobId>> {
        Ok(ids
            .iter()
            .filter(|id| self.0.contains(*id))
            .copied()
            .collect())
    }

    async fn record_verified(&self, _ids: &[BlobId]) -> Result<()> {
        Ok(())
    }

    async fn pack_frames(&self, _pack: &BlobId) -> Result<Option<PackFrames>> {
        Ok(None)
    }

    async fn add_pack_frames(&self, _pack: &BlobId, _frames: PackFrames) -> Result<()> {
        Ok(())
    }

    fn caches_packs(&self) -> bool {
        false
    }
}

/// A [`VerifyMemo`] in memory, for tests and the fuzz kit.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Default)]
pub struct MemoryMemo {
    verified: std::sync::Mutex<HashSet<BlobId>>,
    frames: std::sync::Mutex<HashMap<BlobId, PackFrames>>,
}

#[cfg(any(test, feature = "test-hooks"))]
impl MemoryMemo {
    pub fn new(verified: HashSet<BlobId>) -> Self {
        MemoryMemo {
            verified: std::sync::Mutex::new(verified),
            frames: std::sync::Mutex::default(),
        }
    }

    pub fn mark_verified(&self, ids: &[BlobId]) {
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(ids.iter().copied());
    }

    pub fn verified(&self) -> HashSet<BlobId> {
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn frames(&self, pack: &BlobId) -> Option<PackFrames> {
        self.frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(pack)
            .cloned()
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl Clone for MemoryMemo {
    fn clone(&self) -> Self {
        MemoryMemo {
            verified: std::sync::Mutex::new(self.verified()),
            frames: std::sync::Mutex::new(
                self.frames
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            ),
        }
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl VerifyMemo for MemoryMemo {
    async fn verified_among(&self, ids: &[BlobId]) -> Result<HashSet<BlobId>> {
        let verified = self.verified();
        Ok(ids
            .iter()
            .filter(|id| verified.contains(*id))
            .copied()
            .collect())
    }

    async fn record_verified(&self, ids: &[BlobId]) -> Result<()> {
        self.mark_verified(ids);
        Ok(())
    }

    async fn pack_frames(&self, pack: &BlobId) -> Result<Option<PackFrames>> {
        Ok(self.frames(pack))
    }

    async fn add_pack_frames(&self, pack: &BlobId, frames: PackFrames) -> Result<()> {
        self.frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(*pack, frames);
        Ok(())
    }
}

async fn fetch_shard<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    shard_id: &BlobId,
) -> Result<Option<pb::IndexShard>> {
    match fetch_shard_bytes(store, &index_object_key(shard_id), None, MAX_SHARD_SIZE).await? {
        Some(bytes) => open_shard(keys.k_idx(), keys.repo_id(), shard_id, &bytes).map(Some),
        None => Ok(None),
    }
}

/// Opens every frame of every pack the shard names. `None` when the shard
/// object does not exist. A data error (`is_data_error`) means the shard lies;
/// any other error is the store failing and may be retried.
pub async fn verify_shard<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    shard_id: &BlobId,
) -> Result<Option<ShardCheck>> {
    verify_shard_with(store, keys, shard_id, &KnownShards(&HashSet::new())).await
}

/// [`verify_shard`] that remembers in `memo` which frames of which pack
/// opened, and skips reading a pack whose object is unchanged and whose
/// entries all opened before. It does not record the shard as verified.
pub async fn verify_shard_with<S: BlobStore, M: VerifyMemo>(
    store: &S,
    keys: &ReadKeys,
    shard_id: &BlobId,
    memo: &M,
) -> Result<Option<ShardCheck>> {
    match fetch_shard(store, keys, shard_id).await? {
        Some(shard) => verify_opened(store, keys, shard_id, &shard, memo)
            .await
            .map(Some),
        None => Ok(None),
    }
}

/// Reads one pack and opens the frames of its shard record. Returns the number
/// of frames and the bytes read; the pack bytes are gone when it returns.
async fn open_pack<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    pack: &pb::PackRecord,
    name: &str,
) -> Result<(u64, u64)> {
    let bytes = match store
        .get_range(name, 0..pack.pack_size.saturating_add(1))
        .await
    {
        Ok(bytes) => bytes,
        Err(BlobError::NotFound) => return Err(Error::corrupt(name, "pack is missing")),
        Err(e) => return Err(e.into()),
    };
    if bytes.len() as u64 != pack.pack_size {
        return Err(Error::corrupt(name, "size differs from the shard record"));
    }
    let prefix = bytes
        .get(..PACK_PREFIX_LEN)
        .ok_or_else(|| Error::corrupt(name, "shorter than the pack prefix"))?;
    let prefix = parse_prefix(prefix)?;
    if prefix.hpke_enc != pack.hpke_enc || prefix.sealed_pack_key != pack.sealed_pack_key {
        return Err(Error::corrupt(
            name,
            "key material differs from the shard record",
        ));
    }
    let pack_key = prefix.open_key(keys.hpke_private_key(), keys.repo_id())?;
    let mut blobs = 0;
    for e in parse_entries(&pack.entries)? {
        let lies = || {
            Error::corrupt(
                name,
                format!("blob {} lies outside the pack", hex32(&e.blob_id)),
            )
        };
        let start = e.offset as usize;
        let end = start.checked_add(e.enc_len as usize).ok_or_else(lies)?;
        let frame = bytes.get(start..end).ok_or_else(lies)?;
        open_chunk(
            &pack_key,
            keys.repo_id(),
            e.blob_type,
            &e.blob_id,
            frame,
            e.ulen,
            keys.k_id(),
        )?;
        blobs += 1;
    }
    Ok((blobs, bytes.len() as u64))
}

/// What the `stat` of one pack found, kept to write the cache after the frames
/// opened.
struct Stamp {
    modified_ms: i64,
    etag: Option<String>,
    key_digest: [u8; 32],
    /// What the cache held for this very object, to extend rather than replace.
    prior: Option<PackFrames>,
}

async fn verify_opened<S: BlobStore, M: VerifyMemo>(
    store: &S,
    keys: &ReadKeys,
    shard_id: &BlobId,
    shard: &pb::IndexShard,
    memo: &M,
) -> Result<ShardCheck> {
    let mut out = ShardCheck::default();
    for pack in &shard.packs {
        let pack_id: BlobId =
            pack.pack_id.as_slice().try_into().map_err(|_| {
                Error::corrupt(index_object_key(shard_id), "pack id must be 32 bytes")
            })?;
        let name = pack_object_key(&pack_id);
        if pack.pack_size > PACK_MAX_SIZE as u64 {
            return Err(Error::corrupt(
                name,
                "the shard record names a pack larger than a pack can be",
            ));
        }
        let mut stamp = None;
        if memo.caches_packs() {
            let meta = store
                .stat(&name)
                .await?
                .ok_or_else(|| Error::corrupt(name.clone(), "pack is missing"))?;
            if meta.size != pack.pack_size {
                return Err(Error::corrupt(name, "size differs from the shard record"));
            }
            if let Some(modified_ms) = meta.modified_ms {
                let key_digest =
                    pack_key_digest(keys.repo_id(), &pack.hpke_enc, &pack.sealed_pack_key);
                let prior = memo
                    .pack_frames(&pack_id)
                    .await?
                    .filter(|f| f.describes(pack.pack_size, &key_digest, modified_ms, &meta.etag));
                if let Some(frames) = &prior
                    && parse_entries(&pack.entries).is_ok()
                    && frames.contains_all(&pack.entries)
                {
                    out.blobs += (pack.entries.len() / ENTRY_LEN) as u64;
                    out.packs += 1;
                    continue;
                }
                stamp = Some(Stamp {
                    modified_ms,
                    etag: meta.etag,
                    key_digest,
                    prior,
                });
            }
        }
        let (blobs, bytes_read) = open_pack(store, keys, pack, &name).await?;
        out.blobs += blobs;
        out.packs += 1;
        out.bytes_read += bytes_read;
        if let Some(stamp) = stamp {
            let mut entries = pack.entries.as_chunks::<ENTRY_LEN>().0.to_vec();
            if let Some(prior) = stamp.prior {
                entries.extend(prior.entries);
            }
            entries.sort_unstable();
            entries.dedup();
            let frames = PackFrames {
                pack_size: pack.pack_size,
                key_digest: stamp.key_digest,
                modified_ms: stamp.modified_ms,
                etag: stamp.etag,
                entries,
            };
            memo.add_pack_frames(&pack_id, frames).await?;
        }
    }
    Ok(out)
}

fn blob_ref(raw: &[u8], what: &str) -> Result<BlobId> {
    raw.try_into()
        .map_err(|_| Error::corrupt(what, "blob id must be 32 bytes"))
}

async fn read_snapshot<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    id: &BlobId,
) -> Result<pb::Snapshot> {
    let key = snapshot_object_key(id);
    let size = store
        .stat(&key)
        .await?
        .map(|m| m.size)
        .ok_or(BlobError::NotFound)?;
    within_size(&key, size, MAX_SNAPSHOT_SIZE, "snapshot")?;
    let bytes = read_bounded(store, &key, Some(size), MAX_SNAPSHOT_SIZE, "snapshot").await?;
    open_snapshot(keys.hpke_private_key(), keys.repo_id(), id, &bytes)
}

/// The index shards a snapshot names, as the agent recorded them.
pub async fn snapshot_index_refs<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    snapshot_id: &BlobId,
) -> Result<Vec<BlobId>> {
    let snapshot = read_snapshot(store, keys, snapshot_id).await?;
    snapshot
        .index_refs
        .iter()
        .map(|r| blob_ref(r, &snapshot_object_key(snapshot_id)))
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotCheck {
    pub trees: u64,
    pub data_blobs: u64,
    /// Shards the check opened the frames of itself; the caller records them
    /// as verified.
    pub newly_verified: Vec<BlobId>,
    /// Attested shards whose frames did not open during the check; the caller
    /// stops trusting them for deduplication.
    pub lying: Vec<BlobId>,
}

struct Resolver<'a, S, M> {
    store: &'a S,
    keys: &'a ReadKeys,
    memo: &'a M,
    /// What the memo said about a shard, so each id is asked about once.
    known: HashMap<BlobId, bool>,
    attested: &'a HashSet<BlobId>,
    index: Index,
    loaded: HashSet<BlobId>,
    newly_verified: Vec<BlobId>,
    lying: Vec<BlobId>,
    pack_keys: HashMap<BlobId, Key32>,
    // shortcut: after the first miss the blob ids of every listed attested shard are held in
    // memory, about the size of the index the server holds for GC; upgrade to per-miss
    // lookups if snapshots with many unrelated misses show up.
    holders: Option<HashMap<(BlobId, u8), Vec<BlobId>>>,
}

impl<S: BlobStore, M: VerifyMemo> Resolver<'_, S, M> {
    /// Asks the memo about every id not asked about yet, in one call.
    async fn prefetch(&mut self, ids: &[BlobId]) -> Result<()> {
        let todo: HashSet<BlobId> = ids
            .iter()
            .filter(|id| !self.known.contains_key(*id))
            .copied()
            .collect();
        if todo.is_empty() {
            return Ok(());
        }
        let todo: Vec<BlobId> = todo.into_iter().collect();
        let verified = self.memo.verified_among(&todo).await?;
        for id in todo {
            self.known.insert(id, verified.contains(&id));
        }
        Ok(())
    }

    async fn is_verified(&mut self, id: &BlobId) -> Result<bool> {
        if !self.known.contains_key(id) {
            self.prefetch(&[*id]).await?;
        }
        Ok(self.known.get(id).copied().unwrap_or(false))
    }

    /// Adds a shard to the index: a verified one as it is, an attested one
    /// only after its frames open. A shard that is neither is never loaded.
    /// One that fails with a data error is left out and not tried again: any
    /// writer can plant a shard, and another may still hold the blob.
    async fn load_shard(&mut self, id: &BlobId) -> Result<()> {
        if self.loaded.contains(id) {
            return Ok(());
        }
        let is_verified = self.is_verified(id).await?;
        if !(is_verified || self.attested.contains(id)) {
            return Ok(());
        }
        match self.add(id, is_verified).await {
            Err(e) if is_data_error(&e) => {
                self.loaded.insert(*id);
                if !is_verified {
                    self.lying.push(*id);
                }
                Ok(())
            }
            other => other,
        }
    }

    async fn add(&mut self, id: &BlobId, is_verified: bool) -> Result<()> {
        let Some(shard) = fetch_shard(self.store, self.keys, id).await? else {
            return Ok(());
        };
        if !is_verified {
            verify_opened(self.store, self.keys, id, &shard, self.memo).await?;
        }
        self.index.add_shard(*id, &shard)?;
        if !is_verified {
            self.newly_verified.push(*id);
            self.known.insert(*id, true);
        }
        self.loaded.insert(*id);
        Ok(())
    }

    async fn build_holders(&mut self) -> Result<()> {
        let mut holders: HashMap<(BlobId, u8), Vec<BlobId>> = HashMap::new();
        let listed: Vec<BlobId> = self
            .store
            .list(INDEX_PREFIX)
            .await?
            .iter()
            .filter_map(|entry| entry.key.strip_prefix(INDEX_PREFIX).and_then(parse_hex32))
            .collect();
        for batch in listed.chunks(PREFETCH_BATCH) {
            let fresh: Vec<BlobId> = batch
                .iter()
                .filter(|id| !self.loaded.contains(*id))
                .copied()
                .collect();
            self.prefetch(&fresh).await?;
            for id in fresh {
                if self.loaded.contains(&id) {
                    continue;
                }
                if self.is_verified(&id).await? {
                    self.load_shard(&id).await?;
                } else if self.attested.contains(&id) {
                    let Some(shard) = fetch_shard_lenient(self.store, self.keys, &id).await? else {
                        continue;
                    };
                    if check_shard(id, &shard).is_err() {
                        continue;
                    }
                    for pack in &shard.packs {
                        for e in parse_entries(&pack.entries)? {
                            holders
                                .entry((e.blob_id, e.blob_type))
                                .or_default()
                                .push(id);
                        }
                    }
                }
            }
        }
        self.holders = Some(holders);
        Ok(())
    }

    /// Makes sure the blob resolves in the index. A miss lists the shards
    /// once: verified ones are added, and an attested one is opened and
    /// verified only if it holds a record of a blob that is missing.
    async fn ensure(&mut self, id: &BlobId, blob_type: u8) -> Result<()> {
        if self.index.get(id, blob_type).is_some() {
            return Ok(());
        }
        if self.holders.is_none() {
            self.build_holders().await?;
        }
        let from = self
            .holders
            .as_ref()
            .and_then(|h| h.get(&(*id, blob_type)))
            .cloned()
            .unwrap_or_default();
        for shard in from {
            self.load_shard(&shard).await?;
        }
        if self.index.get(id, blob_type).is_some() {
            return Ok(());
        }
        Err(Error::corrupt(
            format!("blob {}", hex32(id)),
            "is not in a shard the server verified",
        ))
    }

    async fn read_at(
        &mut self,
        loc: &crate::index::BlobLocation,
        id: &BlobId,
        blob_type: u8,
    ) -> Result<Vec<u8>> {
        let name = || format!("blob {}", hex32(id));
        if loc.enc_len as usize > PACK_MAX_SIZE {
            return Err(Error::corrupt(
                name(),
                "a frame is longer than a pack can be",
            ));
        }
        let pack_name = pack_object_key(&loc.pack_id);
        let missing = |e: BlobError| match e {
            BlobError::NotFound => Error::corrupt(name(), "its pack is missing from the store"),
            e => e.into(),
        };
        let pack_key = match self.pack_keys.get(&loc.pack_id) {
            Some(key) => key.clone(),
            None => {
                let prefix = self
                    .store
                    .get_range(&pack_name, 0..PACK_PREFIX_LEN as u64)
                    .await
                    .map_err(missing)?;
                let key = parse_prefix(&prefix)?
                    .open_key(self.keys.hpke_private_key(), self.keys.repo_id())?;
                self.pack_keys.insert(loc.pack_id, key.clone());
                key
            }
        };
        let start = u64::from(loc.offset);
        let frame = self
            .store
            .get_range(&pack_name, start..start + u64::from(loc.enc_len))
            .await
            .map_err(missing)?;
        if frame.len() != loc.enc_len as usize {
            return Err(Error::corrupt(
                name(),
                "pack is shorter than the index says",
            ));
        }
        open_chunk(
            &pack_key,
            self.keys.repo_id(),
            blob_type,
            id,
            &frame,
            loc.ulen,
            self.keys.k_id(),
        )
    }

    /// The first known copy of the tree that opens.
    async fn read_tree(&mut self, id: &BlobId) -> Result<Vec<u8>> {
        let mut first_err = None;
        for loc in self.index.locations(id, BLOB_TYPE_TREE) {
            match self.read_at(&loc, id, BLOB_TYPE_TREE).await {
                Ok(bytes) => return Ok(bytes),
                Err(e) if is_data_error(&e) => {
                    first_err.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(first_err.unwrap_or_else(|| {
            Error::corrupt(format!("blob {}", hex32(id)), "has no known location")
        }))
    }
}

/// Like `fetch_shard`, but a shard that does not open is skipped: this only
/// looks for candidates, and an attested shard that is damaged cannot help.
async fn fetch_shard_lenient<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    id: &BlobId,
) -> Result<Option<pb::IndexShard>> {
    match fetch_shard(store, keys, id).await {
        Err(e) if is_data_error(&e) => Ok(None),
        other => other,
    }
}

/// Accepts the snapshot only when its trees and data blobs all resolve in an
/// index built from shards whose frames the server opened: those in
/// `verified`, and those in `attested` that [`verify_shard`] passes during
/// this call (reported in `newly_verified`). Any other shard is never read.
/// Trees are read and opened; data blobs are not read, because their records
/// come from opened frames.
pub async fn check_snapshot_resolves<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    snapshot_id: &BlobId,
    verified: &HashSet<BlobId>,
    attested: &HashSet<BlobId>,
) -> Result<SnapshotCheck> {
    check_snapshot_resolves_with(store, keys, snapshot_id, &KnownShards(verified), attested).await
}

/// [`check_snapshot_resolves`] with the verified shards and the opened pack
/// frames in `memo`: the memo is asked about the shards in batches, and an
/// attested shard whose entries opened before is not read again.
pub async fn check_snapshot_resolves_with<S: BlobStore, M: VerifyMemo>(
    store: &S,
    keys: &ReadKeys,
    snapshot_id: &BlobId,
    memo: &M,
    attested: &HashSet<BlobId>,
) -> Result<SnapshotCheck> {
    let snapshot = read_snapshot(store, keys, snapshot_id).await?;
    let name = snapshot_object_key(snapshot_id);
    let mut index = Index::default();
    index.set_supersedes_trust(SupersedesTrust::Only(attested.clone()));
    let mut r = Resolver {
        store,
        keys,
        memo,
        known: HashMap::new(),
        attested,
        index,
        loaded: HashSet::new(),
        newly_verified: Vec::new(),
        lying: Vec::new(),
        pack_keys: HashMap::new(),
        holders: None,
    };
    let named: Vec<BlobId> = snapshot
        .index_refs
        .iter()
        .filter_map(|raw| BlobId::try_from(raw.as_slice()).ok())
        .collect();
    r.prefetch(&named).await?;
    for raw in &snapshot.index_refs {
        r.load_shard(&blob_ref(raw, &name)?).await?;
    }
    let mut out = SnapshotCheck::default();
    let mut seen = HashSet::new();
    let mut stack = vec![blob_ref(&snapshot.root_tree, &name)?];
    while let Some(tree) = stack.pop() {
        if !seen.insert(tree) {
            continue;
        }
        r.ensure(&tree, BLOB_TYPE_TREE).await?;
        let bytes = r.read_tree(&tree).await?;
        out.trees += 1;
        for node in decode_tree(&bytes, None)? {
            for raw in &node.content {
                r.ensure(&blob_ref(raw, "tree")?, BLOB_TYPE_DATA).await?;
                out.data_blobs += 1;
            }
            for raw in &node.subtrees {
                stack.push(blob_ref(raw, "tree")?);
            }
        }
    }
    out.newly_verified = r.newly_verified;
    out.lying = r.lying;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyPass {
    /// Every shard the snapshot names that is verified after the pass, and the
    /// ones the check opened.
    pub verified: HashSet<BlobId>,
    /// Shards the snapshot names whose frames did not open, with the reason.
    pub lies: Vec<(BlobId, String)>,
    /// `None` when a shard lied or a store error stopped the loop after one did.
    pub check: Option<SnapshotCheck>,
}

/// The verification pass of the server; the differential test drives this
/// function, so keep server policy (verdicts, distrust, attestations) out of it.
pub async fn verify_pass<S: BlobStore, M: VerifyMemo>(
    store: &S,
    keys: &ReadKeys,
    snapshot_id: &BlobId,
    refs: &[BlobId],
    memo: &M,
    attested: &HashSet<BlobId>,
) -> Result<VerifyPass> {
    let mut verified = memo.verified_among(refs).await?;
    let mut lies = Vec::new();
    let mut seen = HashSet::new();
    for shard in refs {
        if verified.contains(shard) || !seen.insert(*shard) {
            continue;
        }
        if lies.len() >= MAX_LIES_PER_PASS {
            break;
        }
        match verify_shard_with(store, keys, shard, memo).await {
            Ok(Some(_)) => {
                memo.record_verified(&[*shard]).await?;
                verified.insert(*shard);
            }
            Ok(None) => {}
            Err(error) if is_data_error(&error) => lies.push((*shard, error.to_string())),
            Err(error) if lies.is_empty() => return Err(error),
            Err(_) => break,
        }
    }
    if !lies.is_empty() {
        return Ok(VerifyPass {
            verified,
            lies,
            check: None,
        });
    }
    let check = check_snapshot_resolves_with(store, keys, snapshot_id, memo, attested).await?;
    memo.record_verified(&check.newly_verified).await?;
    verified.extend(check.newly_verified.iter().copied());
    Ok(VerifyPass {
        verified,
        lies,
        check: Some(check),
    })
}
