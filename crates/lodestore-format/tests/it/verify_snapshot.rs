//! The server proves a new snapshot by opening frames: a shard is believed
//! only after `verify_shard`, and a snapshot resolves only through such shards.

use crate::adv_support;
use crate::gc_support;

use std::collections::HashSet;
use std::fs;
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use adv_support::{
    attacker_keys, forge_offsets, open_all_shards, plant_blobs, plant_shard, plant_shard_where,
};
use bytes::Bytes;
use gc_support::Fx;
use lodestore_format::Error;
use lodestore_format::check::is_data_error;
use lodestore_format::chunker::blob_id;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BLOB_TYPE_TREE, BlobId};
use lodestore_format::pack::{ENTRY_LEN, PACK_MAX_SIZE, pack_object_key, parse_entries};
use lodestore_format::pb;
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::store::{
    BlobError, BlobStore, ListEntry, LocalFsStore, ObjectMeta, put_named,
};
use lodestore_format::tree::encode_tree;
use lodestore_format::verify_snapshot::{
    KnownShards, MAX_LIES_PER_PASS, MemoryMemo, PackFrames, SnapshotCheck, VerifyMemo, VerifyPass,
    check_snapshot_resolves, check_snapshot_resolves_with, pack_key_digest, snapshot_index_refs,
    verify_pass, verify_shard, verify_shard_with,
};
use lodestore_format::verify_snapshot_reference as old;

const FILE: &[(&str, u8, usize)] = &[("f", 1, 1000)];

struct Refusing<'a> {
    inner: &'a LocalFsStore,
    key: String,
}

impl BlobStore for Refusing<'_> {
    async fn put_if_absent(&self, key: &str, data: Bytes) -> Result<(), BlobError> {
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> Result<Bytes, BlobError> {
        if key == self.key {
            return Err(BlobError::Denied {
                message: "no".into(),
            });
        }
        self.inner.get(key).await
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, BlobError> {
        if key == self.key {
            return Err(BlobError::Denied {
                message: "no".into(),
            });
        }
        self.inner.get_range(key, range).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        self.inner.list(prefix).await
    }

    fn publishes_atomically(&self) -> bool {
        true
    }
}

async fn refs(fx: &Fx, snapshot: &BlobId) -> Vec<BlobId> {
    snapshot_index_refs(&fx.store, fx.repo.read_keys(), snapshot)
        .await
        .unwrap()
}

async fn honest_shard(fx: &Fx) -> (BlobId, pb::IndexShard) {
    fx.backup("a", FILE).await;
    let keys = attacker_keys(&fx.repo);
    open_all_shards(&fx.store, &keys)
        .await
        .into_iter()
        .find(|(_, s)| !s.packs.is_empty())
        .unwrap()
}

async fn verify_err(fx: &Fx, shard: &BlobId) -> Error {
    verify_shard(&fx.store, fx.repo.read_keys(), shard)
        .await
        .unwrap_err()
}

#[tokio::test]
async fn verify_shard_accepts_honest_shard() {
    let fx = Fx::new().await;
    let (id, shard) = honest_shard(&fx).await;
    let want: usize = shard
        .packs
        .iter()
        .map(|p| parse_entries(&p.entries).unwrap().len())
        .sum();
    let got = verify_shard(&fx.store, fx.repo.read_keys(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.blobs as usize, want);
    assert_eq!(got.packs as usize, shard.packs.len());
    assert!(got.bytes_read > 0);
}

#[tokio::test]
async fn verify_shard_rejects_false_offset() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let keys = attacker_keys(&fx.repo);
    let forged = plant_shard(
        &fx.store,
        &keys,
        shard.packs.iter().map(forge_offsets).collect(),
        Vec::new(),
    )
    .await;
    assert!(is_data_error(&verify_err(&fx, &forged).await));
}

#[tokio::test]
async fn verify_shard_rejects_missing_pack() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let mut record = shard.packs[0].clone();
    record.pack_id = vec![7; 32];
    let keys = attacker_keys(&fx.repo);
    let forged = plant_shard(&fx.store, &keys, vec![record], Vec::new()).await;
    assert!(is_data_error(&verify_err(&fx, &forged).await));
}

#[tokio::test]
async fn verify_shard_rejects_size_mismatch() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let mut record = shard.packs[0].clone();
    record.pack_size += 1;
    let keys = attacker_keys(&fx.repo);
    let forged = plant_shard(&fx.store, &keys, vec![record], Vec::new()).await;
    assert!(is_data_error(&verify_err(&fx, &forged).await));
}

#[tokio::test]
async fn verify_shard_rejects_foreign_key_material() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let keys = attacker_keys(&fx.repo);
    let mut record = shard.packs[0].clone();
    record.hpke_enc[0] ^= 1;
    let forged = plant_shard(&fx.store, &keys, vec![record], Vec::new()).await;
    assert!(is_data_error(&verify_err(&fx, &forged).await));
    let mut record = shard.packs[0].clone();
    record.sealed_pack_key[0] ^= 1;
    let forged = plant_shard(&fx.store, &keys, vec![record], Vec::new()).await;
    assert!(is_data_error(&verify_err(&fx, &forged).await));
}

#[tokio::test]
async fn verify_shard_missing_shard_is_none() {
    let fx = Fx::new().await;
    fx.backup("a", FILE).await;
    let got = verify_shard(&fx.store, fx.repo.read_keys(), &[3; 32])
        .await
        .unwrap();
    assert!(got.is_none());
}

#[tokio::test]
async fn verify_shard_store_error_is_not_data_error() {
    let fx = Fx::new().await;
    let (id, shard) = honest_shard(&fx).await;
    let pack: BlobId = shard.packs[0].pack_id.as_slice().try_into().unwrap();
    let store = Refusing {
        inner: &fx.store,
        key: pack_object_key(&pack),
    };
    let err = verify_shard(&store, fx.repo.read_keys(), &id)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Store(BlobError::Denied { .. })));
    assert!(!is_data_error(&err));
}

fn set(ids: impl IntoIterator<Item = BlobId>) -> HashSet<BlobId> {
    ids.into_iter().collect()
}

async fn resolves(
    fx: &Fx,
    snapshot: &BlobId,
    verified: &HashSet<BlobId>,
    attested: &HashSet<BlobId>,
) -> Result<lodestore_format::verify_snapshot::SnapshotCheck, Error> {
    check_snapshot_resolves(&fx.store, fx.repo.read_keys(), snapshot, verified, attested).await
}

/// A shard that claims the data blob of `FILE` in a junk pack, planted before
/// the snapshot of that file is written, so the writer deduplicates against it.
async fn snapshot_over_forged_shard(fx: &Fx) -> (BlobId, BlobId) {
    let src = fx.make_src("f", FILE);
    let content = fs::read(src.join("f")).unwrap();
    let id = blob_id(fx.repo.read_keys().k_id(), &content);
    let keys = attacker_keys(&fx.repo);
    let forged = plant_blobs(&fx.store, &keys, &[(id, BLOB_TYPE_DATA)]).await;
    let mut w = fx.open_writer().await;
    let out = fx.commit(&mut w, src).await;
    let named = refs(fx, &out.snapshot_id).await;
    assert!(named.contains(&forged), "the writer did not deduplicate");
    (out.snapshot_id, forged)
}

#[tokio::test]
async fn verify_snapshot_honest_resolves() {
    let fx = Fx::new().await;
    let out = fx.backup("a", FILE).await;
    let named = refs(&fx, &out.snapshot_id).await;
    let got = resolves(&fx, &out.snapshot_id, &set(named), &HashSet::new())
        .await
        .unwrap();
    assert!(got.trees >= 1);
    assert!(got.data_blobs >= 1);
    assert!(got.newly_verified.is_empty());
}

#[tokio::test]
async fn verify_snapshot_checks_attested_ref_before_trusting_it() {
    let fx = Fx::new().await;
    let a = fx.backup("a", FILE).await;
    let shard_a = refs(&fx, &a.snapshot_id).await;
    let b = fx.backup("b", FILE).await;
    let named = refs(&fx, &b.snapshot_id).await;
    assert!(shard_a.iter().all(|s| named.contains(s)));
    let own = set(named.into_iter().filter(|s| !shard_a.contains(s)));
    let got = resolves(&fx, &b.snapshot_id, &own, &set(shard_a.clone()))
        .await
        .unwrap();
    assert_eq!(set(got.newly_verified), set(shard_a));
}

#[tokio::test]
async fn verify_snapshot_rejects_forged_shard_attested_at_upgrade() {
    let fx = Fx::new().await;
    let (snapshot, forged) = snapshot_over_forged_shard(&fx).await;
    let own = set(refs(&fx, &snapshot)
        .await
        .into_iter()
        .filter(|s| *s != forged));
    let err = resolves(&fx, &snapshot, &own, &set([forged]))
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
    let trusting = set(refs(&fx, &snapshot).await);
    resolves(&fx, &snapshot, &trusting, &HashSet::new())
        .await
        .expect("only opening the frames of the shard rejects it");
}

/// A snapshot whose data blob is only in the shards of an earlier backup:
/// `(snapshot, its own shards, the earlier shards)`.
async fn snapshot_over_earlier_shards(fx: &Fx) -> (BlobId, Vec<BlobId>, Vec<BlobId>) {
    let a = fx.backup("a", FILE).await;
    let shard_a = refs(fx, &a.snapshot_id).await;
    let content = fs::read(fx.tmp.path().join("src-a/f")).unwrap();
    let data = blob_id(fx.repo.read_keys().k_id(), &content);
    let mut w = fx.open_writer().await;
    let tree = w
        .put_tree_raw(&encode_tree(vec![pb::Node {
            name: b"f".to_vec(),
            r#type: pb::NodeType::File as i32,
            mode: 0o644,
            content: vec![data.to_vec()],
            ..Default::default()
        }]))
        .unwrap();
    let raw = w.commit_snapshot_raw(tree, Vec::new()).await.unwrap();
    let named = refs(fx, &raw).await;
    assert!(named.iter().all(|s| !shard_a.contains(s)));
    (raw, named, shard_a)
}

#[tokio::test]
async fn verify_snapshot_verifies_attested_fallback() {
    let fx = Fx::new().await;
    let (raw, named, shard_a) = snapshot_over_earlier_shards(&fx).await;
    let got = resolves(&fx, &raw, &set(named), &set(shard_a.clone()))
        .await
        .unwrap();
    assert_eq!(set(got.newly_verified), set(shard_a));
}

#[tokio::test]
async fn verify_snapshot_skips_attested_holder_that_fails() {
    let fx = Fx::new().await;
    let (raw, named, shard_a) = snapshot_over_earlier_shards(&fx).await;
    let keys = attacker_keys(&fx.repo);
    let records: Vec<pb::PackRecord> = open_all_shards(&fx.store, &keys)
        .await
        .into_iter()
        .filter(|(id, _)| shard_a.contains(id))
        .flat_map(|(_, shard)| shard.packs)
        .collect();
    let missing = records
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, mut r)| {
            r.pack_id = vec![200 + i as u8; 32];
            r
        })
        .collect();
    let lowest = *shard_a.iter().min().unwrap();
    let bad = plant_shard_where(&fx.store, &keys, missing, Vec::new(), |id| *id < lowest).await;
    let mut truncated = records;
    for r in &mut truncated {
        r.entries.pop();
    }
    let malformed = plant_shard(&fx.store, &keys, truncated, Vec::new()).await;

    let mut attested = set(shard_a.clone());
    attested.extend([bad, malformed]);
    let got = resolves(&fx, &raw, &set(named), &attested).await.unwrap();
    assert_eq!(set(got.newly_verified), set(shard_a));
}

#[tokio::test]
async fn verify_snapshot_rejects_blob_only_in_unverified_foreign_shard() {
    let fx = Fx::new().await;
    let (snapshot, forged) = snapshot_over_forged_shard(&fx).await;
    let own = set(refs(&fx, &snapshot)
        .await
        .into_iter()
        .filter(|s| *s != forged));
    let err = resolves(&fx, &snapshot, &own, &HashSet::new())
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
}

#[tokio::test]
async fn verify_snapshot_rejects_tree_with_false_location() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let snapshot = fx.sources.borrow().keys().next().copied().unwrap();
    let keys = attacker_keys(&fx.repo);
    let forged = plant_shard(
        &fx.store,
        &keys,
        shard.packs.iter().map(forge_offsets).collect(),
        Vec::new(),
    )
    .await;
    let err = resolves(&fx, &snapshot, &set([forged]), &HashSet::new())
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
}

#[tokio::test]
async fn verify_snapshot_rejects_renamed_object() {
    let fx = Fx::new().await;
    let out = fx.backup("a", FILE).await;
    let bytes = fs::read(
        fx.tmp
            .path()
            .join("repo")
            .join(snapshot_object_key(&out.snapshot_id)),
    )
    .unwrap();
    let fake: BlobId = [9; 32];
    put_named(&fx.store, &snapshot_object_key(&fake), bytes)
        .await
        .unwrap();
    let err = resolves(&fx, &fake, &HashSet::new(), &HashSet::new())
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
}

#[derive(Debug, Clone, PartialEq)]
enum Call {
    Get(String, Range<u64>),
    List(String),
    Stat(String),
}

/// A store that records what it is asked and can lie about the pack stat.
struct Spy<'a> {
    inner: &'a LocalFsStore,
    calls: Mutex<Vec<Call>>,
    junk_packs: bool,
    etag: Mutex<Option<String>>,
    no_mtime: bool,
}

impl<'a> Spy<'a> {
    fn new(inner: &'a LocalFsStore) -> Self {
        Spy {
            inner,
            calls: Mutex::default(),
            junk_packs: false,
            etag: Mutex::default(),
            no_mtime: false,
        }
    }

    fn log(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn gets_under(&self, prefix: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, Call::Get(k, _) if k.starts_with(prefix)))
            .count()
    }

    fn lists_under(&self, prefix: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, Call::List(k) if k.starts_with(prefix)))
            .count()
    }

    fn stats_of(&self, key: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, Call::Stat(k) if k == key))
            .count()
    }

    fn longest_get(&self) -> u64 {
        self.calls()
            .iter()
            .filter_map(|c| match c {
                Call::Get(_, r) => Some(r.end.saturating_sub(r.start)),
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }
}

impl BlobStore for Spy<'_> {
    async fn put_if_absent(&self, key: &str, data: Bytes) -> Result<(), BlobError> {
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> Result<Bytes, BlobError> {
        self.log(Call::Get(key.to_owned(), 0..u64::MAX));
        self.inner.get(key).await
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, BlobError> {
        self.log(Call::Get(key.to_owned(), range.clone()));
        self.inner.get_range(key, range).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        self.log(Call::List(prefix.to_owned()));
        let mut listed = self.inner.list(prefix).await?;
        if self.junk_packs && prefix.starts_with("packs/") {
            listed.extend((0..100_000).map(|i| ListEntry {
                key: format!("packs/zz/junk-{i}"),
                size: 1,
                modified_ms: None,
            }));
        }
        Ok(listed)
    }

    async fn stat(&self, key: &str) -> Result<Option<ObjectMeta>, BlobError> {
        self.log(Call::Stat(key.to_owned()));
        let mut meta = self.inner.stat(key).await?;
        if let Some(meta) = &mut meta
            && key.starts_with("packs/")
        {
            if let Some(etag) = self.etag.lock().unwrap().clone() {
                meta.etag = Some(etag);
            }
            if self.no_mtime {
                meta.modified_ms = None;
            }
        }
        Ok(meta)
    }

    fn publishes_atomically(&self) -> bool {
        true
    }
}

/// A memo that fails the way a database does.
struct FailingMemo;

impl VerifyMemo for FailingMemo {
    async fn verified_among(&self, _: &[BlobId]) -> Result<HashSet<BlobId>, Error> {
        Ok(HashSet::new())
    }

    async fn record_verified(&self, _: &[BlobId]) -> Result<(), Error> {
        Ok(())
    }

    async fn pack_frames(&self, _: &BlobId) -> Result<Option<PackFrames>, Error> {
        Err(Error::Store(BlobError::backend("the database is down")))
    }

    async fn add_pack_frames(&self, _: &BlobId, _: PackFrames) -> Result<(), Error> {
        Ok(())
    }
}

/// A memo that counts the questions it is asked about shards.
struct CountingMemo {
    inner: MemoryMemo,
    asked: Mutex<Vec<usize>>,
}

impl VerifyMemo for CountingMemo {
    async fn verified_among(&self, ids: &[BlobId]) -> Result<HashSet<BlobId>, Error> {
        self.asked.lock().unwrap().push(ids.len());
        self.inner.verified_among(ids).await
    }

    async fn record_verified(&self, ids: &[BlobId]) -> Result<(), Error> {
        self.inner.record_verified(ids).await
    }

    async fn pack_frames(&self, pack: &BlobId) -> Result<Option<PackFrames>, Error> {
        self.inner.pack_frames(pack).await
    }

    async fn add_pack_frames(&self, pack: &BlobId, frames: PackFrames) -> Result<(), Error> {
        self.inner.add_pack_frames(pack, frames).await
    }
}

struct Warm {
    fx: Fx,
    id: BlobId,
    copy: BlobId,
    shard: pb::IndexShard,
    pack: BlobId,
    memo: MemoryMemo,
}

impl Warm {
    /// An honest shard that was verified once (so `memo` holds its frames) and
    /// a second shard with the same records under another id.
    async fn new() -> Warm {
        Warm::with(FILE).await
    }

    async fn with(files: &[(&str, u8, usize)]) -> Warm {
        let fx = Fx::new().await;
        fx.backup("a", files).await;
        let (id, shard) = open_all_shards(&fx.store, &attacker_keys(&fx.repo))
            .await
            .into_iter()
            .find(|(_, s)| !s.packs.is_empty())
            .unwrap();
        let memo = MemoryMemo::new(HashSet::new());
        verify_shard_with(&fx.store, fx.repo.read_keys(), &id, &memo)
            .await
            .unwrap()
            .unwrap();
        let copy = plant_shard(
            &fx.store,
            &attacker_keys(&fx.repo),
            shard.packs.clone(),
            Vec::new(),
        )
        .await;
        let pack: BlobId = shard.packs[0].pack_id.as_slice().try_into().unwrap();
        Warm {
            fx,
            id,
            copy,
            shard,
            pack,
            memo,
        }
    }

    fn keys(&self) -> &lodestore_format::keys::ReadKeys {
        self.fx.repo.read_keys()
    }

    fn pack_key(&self) -> String {
        pack_object_key(&self.pack)
    }

    fn pack_path(&self) -> PathBuf {
        self.fx.tmp.path().join("repo").join(self.pack_key())
    }

    /// Rewrites the pack file in place, then sets its modification time.
    fn rewrite_pack(&self, edit: impl FnOnce(&mut Vec<u8>), mtime: SystemTime) {
        let path = self.pack_path();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        edit(&mut bytes);
        fs::write(&path, bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    fn mtime(&self) -> SystemTime {
        fs::metadata(self.pack_path()).unwrap().modified().unwrap()
    }

    /// Flips a byte of the first frame, leaving size and mtime as they were.
    fn corrupt_a_frame(&self, mtime: SystemTime) {
        let at = parse_entries(&self.shard.packs[0].entries).unwrap()[0].offset as usize;
        self.rewrite_pack(|b| b[at] ^= 1, mtime);
    }

    async fn verify_copy<S: BlobStore>(&self, store: &S) -> Result<(), Error> {
        verify_shard_with(store, self.keys(), &self.copy, &self.memo)
            .await
            .map(|checked| assert!(checked.is_some()))
    }

    async fn verify_shard_of<S: BlobStore>(&self, store: &S, id: &BlobId) -> Result<(), Error> {
        verify_shard_with(store, self.keys(), id, &self.memo)
            .await
            .map(|checked| assert!(checked.is_some()))
    }
}

fn records(raw: &[u8]) -> Vec<&[u8]> {
    raw.chunks(ENTRY_LEN).collect()
}

#[tokio::test]
async fn verify_cache_hit_skips_the_pack() {
    let w = Warm::new().await;
    let frames = w.memo.frames(&w.pack).expect("the opened frames are kept");
    let meta = w.fx.store.stat(&w.pack_key()).await.unwrap().unwrap();
    assert_eq!(Some(frames.modified_ms), meta.modified_ms);
    assert_eq!(frames.pack_size, meta.size);

    let spy = Spy::new(&w.fx.store);
    let got = verify_shard_with(&spy, w.keys(), &w.copy, &w.memo)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.bytes_read, 0);
    let blobs: usize = w
        .shard
        .packs
        .iter()
        .map(|p| p.entries.len() / ENTRY_LEN)
        .sum();
    assert_eq!(got.blobs as usize, blobs);
    assert_eq!(spy.gets_under("packs/"), 0);
    assert_eq!(spy.lists_under("packs/"), 0);
    assert_eq!(spy.stats_of(&w.pack_key()), 1);
}

#[tokio::test]
async fn verify_cache_junk_keys_are_never_listed() {
    let w = Warm::new().await;
    let mut spy = Spy::new(&w.fx.store);
    spy.junk_packs = true;
    w.verify_shard_of(&spy, &w.id).await.unwrap();
    w.verify_copy(&spy).await.unwrap();
    assert_eq!(spy.lists_under("packs/"), 0);
    assert!(spy.stats_of(&w.pack_key()) >= 2);
}

#[tokio::test]
async fn verify_cache_new_etag_rereads() {
    let w = Warm::new().await;
    let spy = Spy::new(&w.fx.store);
    *spy.etag.lock().unwrap() = Some("a".into());
    let memo = MemoryMemo::new(HashSet::new());
    verify_shard_with(&spy, w.keys(), &w.id, &memo)
        .await
        .unwrap();
    assert_eq!(
        memo.frames(&w.pack).unwrap().etag.as_deref(),
        Some("a"),
        "the ETag is part of what is cached"
    );
    w.corrupt_a_frame(w.mtime());

    let before = spy.gets_under("packs/");
    verify_shard_with(&spy, w.keys(), &w.copy, &memo)
        .await
        .expect("same size, time and ETag: the documented residual of the cache");
    assert_eq!(spy.gets_under("packs/"), before);

    *spy.etag.lock().unwrap() = Some("b".into());
    let err = verify_shard_with(&spy, w.keys(), &w.copy, &memo)
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(spy.gets_under("packs/") > before);
}

#[tokio::test]
async fn verify_cache_subset_and_permutation_hit() {
    let w = Warm::with(&[("a", 1, 1000), ("b", 2, 1000), ("c", 3, 1000)]).await;
    let keys = attacker_keys(&w.fx.repo);
    let record = w
        .shard
        .packs
        .iter()
        .max_by_key(|p| p.entries.len())
        .unwrap();
    let all = records(&record.entries);
    assert!(all.len() >= 2, "the fixture needs two entries in one pack");

    let mut subset = record.clone();
    subset.entries = all[..1].concat();
    let mut permuted = record.clone();
    permuted.entries = all.iter().rev().copied().collect::<Vec<_>>().concat();
    assert_ne!(permuted.entries, record.entries);
    for variant in [subset, permuted] {
        let planted = plant_shard(&w.fx.store, &keys, vec![variant], Vec::new()).await;
        let spy = Spy::new(&w.fx.store);
        w.verify_shard_of(&spy, &planted).await.unwrap();
        assert_eq!(spy.gets_under("packs/"), 0);
    }
}

#[tokio::test]
async fn verify_cache_forged_offset_misses() {
    let w = Warm::new().await;
    let keys = attacker_keys(&w.fx.repo);
    let forged = plant_shard(
        &w.fx.store,
        &keys,
        w.shard.packs.iter().map(forge_offsets).collect(),
        Vec::new(),
    )
    .await;
    let spy = Spy::new(&w.fx.store);
    let err = w.verify_shard_of(&spy, &forged).await.unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(spy.gets_under("packs/") > 0);
}

#[tokio::test]
async fn verify_cache_partial_failure_writes_nothing() {
    let w = Warm::new().await;
    let keys = attacker_keys(&w.fx.repo);
    let mut record = w.shard.packs[0].clone();
    let mut last = records(&record.entries).last().unwrap().to_vec();
    last[..32].copy_from_slice(&[0xff; 32]);
    record.entries.extend_from_slice(&last);
    let bad = plant_shard(&w.fx.store, &keys, vec![record.clone()], Vec::new()).await;

    let before = w.memo.frames(&w.pack);
    let spy = Spy::new(&w.fx.store);
    let err = w.verify_shard_of(&spy, &bad).await.unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(spy.gets_under("packs/") > 0, "the pack was read");
    assert_eq!(w.memo.frames(&w.pack), before);

    let fresh = MemoryMemo::new(HashSet::new());
    let err = verify_shard_with(&w.fx.store, w.keys(), &bad, &fresh)
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(fresh.frames(&w.pack).is_none());
}

#[tokio::test]
async fn verify_cache_deleted_pack_fails() {
    let w = Warm::new().await;
    fs::remove_file(w.pack_path()).unwrap();
    let spy = Spy::new(&w.fx.store);
    let err = w.verify_copy(&spy).await.unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(err.to_string().contains("pack is missing"), "{err}");
    assert_eq!(spy.gets_under("packs/"), 0);
}

#[tokio::test]
async fn verify_cache_resized_pack_fails() {
    let w = Warm::new().await;
    w.rewrite_pack(|b| b.push(0), w.mtime());
    let spy = Spy::new(&w.fx.store);
    let err = w.verify_copy(&spy).await.unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(
        err.to_string()
            .contains("size differs from the shard record"),
        "{err}"
    );
    assert_eq!(spy.gets_under("packs/"), 0);
}

#[tokio::test]
async fn verify_cache_new_mtime_rereads() {
    let w = Warm::new().await;
    w.corrupt_a_frame(w.mtime() + Duration::from_secs(10));
    let spy = Spy::new(&w.fx.store);
    let err = w.verify_copy(&spy).await.unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(spy.gets_under("packs/") > 0);
}

#[tokio::test]
async fn verify_cache_without_mtime_never_caches() {
    let fx = Fx::new().await;
    let (id, shard) = honest_shard(&fx).await;
    let mut spy = Spy::new(&fx.store);
    spy.no_mtime = true;
    let memo = MemoryMemo::new(HashSet::new());
    for round in 1..=2 {
        verify_shard_with(&spy, fx.repo.read_keys(), &id, &memo)
            .await
            .unwrap();
        assert!(memo.verified().is_empty());
        assert_eq!(
            spy.gets_under("packs/"),
            round * shard.packs.len(),
            "round {round} read every pack"
        );
    }
    let pack: BlobId = shard.packs[0].pack_id.as_slice().try_into().unwrap();
    assert!(memo.frames(&pack).is_none());
}

#[tokio::test]
async fn verify_cache_store_error_is_not_data_error() {
    let fx = Fx::new().await;
    let (id, _) = honest_shard(&fx).await;
    let err = verify_shard_with(&fx.store, fx.repo.read_keys(), &id, &FailingMemo)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Store(BlobError::Backend { .. })),
        "{err}"
    );
    assert!(!is_data_error(&err));
}

#[tokio::test]
async fn verify_cache_known_shards_do_not_stat_or_list_packs() {
    let fx = Fx::new().await;
    let (id, shard) = honest_shard(&fx).await;
    let pack: BlobId = shard.packs[0].pack_id.as_slice().try_into().unwrap();
    let spy = Spy::new(&fx.store);
    verify_shard(&spy, fx.repo.read_keys(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(spy.lists_under("packs/"), 0);
    assert_eq!(spy.stats_of(&pack_object_key(&pack)), 0);
    assert!(spy.gets_under("packs/") > 0);
    let none = HashSet::new();
    let known = KnownShards(&none);
    assert!(!known.caches_packs());
}

#[test]
fn verify_cache_pack_frames_encoding_round_trips() {
    let mut entries: Vec<[u8; ENTRY_LEN]> = (0..5u8).map(|i| [i; ENTRY_LEN]).collect();
    entries.sort();
    let frames = PackFrames {
        pack_size: 10,
        key_digest: pack_key_digest(&[1; 16], b"enc", b"sealed"),
        modified_ms: 5,
        etag: None,
        entries,
    };
    let bytes = frames.encode();
    assert_eq!(
        PackFrames::decode_entries(&bytes),
        Some(frames.entries.clone())
    );
    assert_eq!(PackFrames::decode_entries(&[]), Some(Vec::new()));
    assert_eq!(PackFrames::decode_entries(&bytes[1..]), None);
    let mut swapped = frames.entries.clone();
    swapped.swap(0, 1);
    assert_eq!(PackFrames::decode_entries(&swapped.concat()), None);
    let mut repeated = frames.entries.clone();
    repeated.push(repeated[4]);
    assert_eq!(PackFrames::decode_entries(&repeated.concat()), None);
    assert!(frames.contains_all(&bytes));
    assert!(!frames.contains_all(&bytes[1..]));
    assert!(!frames.contains_all(&[9; ENTRY_LEN]));
    assert!(frames.contains_all(&[]));
}

#[test]
fn verify_cache_key_digest_binds_repository_and_lengths() {
    let a = pack_key_digest(&[1; 16], b"ab", b"c");
    assert_ne!(a, pack_key_digest(&[2; 16], b"ab", b"c"));
    assert_ne!(a, pack_key_digest(&[1; 16], b"a", b"bc"));
    assert_eq!(a, pack_key_digest(&[1; 16], b"ab", b"c"));
}

/// Both ways of asking give the same answer; returns the one with the full set.
async fn same_verdict(
    fx: &Fx,
    snapshot: &BlobId,
    verified: HashSet<BlobId>,
    attested: &HashSet<BlobId>,
) -> Result<SnapshotCheck, Error> {
    let full = resolves(fx, snapshot, &verified, attested).await;
    let memo = MemoryMemo::new(verified);
    let with =
        check_snapshot_resolves_with(&fx.store, fx.repo.read_keys(), snapshot, &memo, attested)
            .await;
    match (&full, &with) {
        (Ok(a), Ok(b)) => assert_eq!(a, b),
        (Err(a), Err(b)) => {
            assert_eq!(is_data_error(a), is_data_error(b));
            assert_eq!(a.to_string(), b.to_string());
        }
        (a, b) => panic!("the full set says {a:?}, the memo says {b:?}"),
    }
    full
}

#[tokio::test]
async fn verify_cache_resolver_asks_in_batches() {
    let fx = Fx::new().await;
    fx.backup("a", &[("a", 1, 1000)]).await;
    fx.backup("b", &[("b", 2, 3000)]).await;
    let out = fx.backup("c", &[("c", 3, 5000)]).await;
    let named = refs(&fx, &out.snapshot_id).await;
    assert!(!named.is_empty());
    let memo = CountingMemo {
        inner: MemoryMemo::new(set(named.clone())),
        asked: Mutex::default(),
    };
    check_snapshot_resolves_with(
        &fx.store,
        fx.repo.read_keys(),
        &out.snapshot_id,
        &memo,
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(*memo.asked.lock().unwrap(), vec![named.len()]);
}

#[tokio::test]
async fn verify_cache_resolver_matches_full_set() {
    let fx = Fx::new().await;
    let out = fx.backup("a", FILE).await;
    let named = refs(&fx, &out.snapshot_id).await;
    let got = same_verdict(&fx, &out.snapshot_id, set(named), &HashSet::new())
        .await
        .unwrap();
    assert!(got.trees >= 1 && got.data_blobs >= 1);

    let fx = Fx::new().await;
    let (raw, named, shard_a) = snapshot_over_earlier_shards(&fx).await;
    let got = same_verdict(&fx, &raw, set(named), &set(shard_a.clone()))
        .await
        .unwrap();
    assert_eq!(set(got.newly_verified), set(shard_a));

    let fx = Fx::new().await;
    let (snapshot, forged) = snapshot_over_forged_shard(&fx).await;
    let own = set(refs(&fx, &snapshot)
        .await
        .into_iter()
        .filter(|s| *s != forged));
    let err = same_verdict(&fx, &snapshot, own.clone(), &set([forged]))
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
    let err = same_verdict(&fx, &snapshot, own, &HashSet::new())
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
    same_verdict(
        &fx,
        &snapshot,
        set(refs(&fx, &snapshot).await),
        &HashSet::new(),
    )
    .await
    .unwrap();

    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let snapshot = fx.sources.borrow().keys().next().copied().unwrap();
    let forged = plant_shard(
        &fx.store,
        &attacker_keys(&fx.repo),
        shard.packs.iter().map(forge_offsets).collect(),
        Vec::new(),
    )
    .await;
    let err = same_verdict(&fx, &snapshot, set([forged]), &HashSet::new())
        .await
        .unwrap_err();
    assert!(is_data_error(&err), "{err}");
}

/// Bytes of a pack request that read the whole object, as a shard check does.
fn whole_pack_reads(fx: &Fx, spy: &Spy<'_>) -> usize {
    spy.calls()
        .iter()
        .filter(|c| match c {
            Call::Get(key, range) if key.starts_with("packs/") => {
                let size = fs::metadata(fx.tmp.path().join("repo").join(key))
                    .map(|m| m.len())
                    .unwrap_or(0);
                range.start == 0 && range.end == size + 1
            }
            _ => false,
        })
        .count()
}

#[tokio::test]
async fn verify_cache_attested_shard_uses_frames_cache() {
    let fx = Fx::new().await;
    let (raw, named, shard_a) = snapshot_over_earlier_shards(&fx).await;
    let keys = fx.repo.read_keys();
    let attested = set(shard_a.clone());

    let cold = MemoryMemo::new(set(named.clone()));
    let spy = Spy::new(&fx.store);
    check_snapshot_resolves_with(&spy, keys, &raw, &cold, &attested)
        .await
        .unwrap();
    assert!(
        whole_pack_reads(&fx, &spy) > 0,
        "a cold memo reads the packs"
    );

    let warm = MemoryMemo::new(set(named));
    for shard in &shard_a {
        verify_shard_with(&fx.store, keys, shard, &warm)
            .await
            .unwrap()
            .unwrap();
    }
    let spy = Spy::new(&fx.store);
    let got = check_snapshot_resolves_with(&spy, keys, &raw, &warm, &attested)
        .await
        .unwrap();
    assert_eq!(set(got.newly_verified), attested);
    assert_eq!(whole_pack_reads(&fx, &spy), 0);
}

#[tokio::test]
async fn verify_cache_frame_longer_than_a_pack_is_corrupt() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let snapshot = fx.sources.borrow().keys().next().copied().unwrap();
    let mut records = shard.packs.clone();
    let mut changed = 0;
    for record in &mut records {
        for r in record.entries.as_chunks_mut::<ENTRY_LEN>().0.iter_mut() {
            if r[32] == BLOB_TYPE_TREE {
                r[37..41].copy_from_slice(&(PACK_MAX_SIZE as u32 + 1).to_le_bytes());
                changed += 1;
            }
        }
    }
    assert!(changed > 0);
    let forged = plant_shard(&fx.store, &attacker_keys(&fx.repo), records, Vec::new()).await;
    let spy = Spy::new(&fx.store);
    let memo = MemoryMemo::new(set([forged]));
    let err =
        check_snapshot_resolves_with(&spy, fx.repo.read_keys(), &snapshot, &memo, &HashSet::new())
            .await
            .unwrap_err();
    assert!(is_data_error(&err), "{err}");
    assert!(spy.longest_get() <= PACK_MAX_SIZE as u64 + 1);
}

#[tokio::test]
async fn verify_cache_snapshot_read_does_not_list() {
    let fx = Fx::new().await;
    let out = fx.backup("a", FILE).await;
    let named = refs(&fx, &out.snapshot_id).await;
    let spy = Spy::new(&fx.store);
    let memo = MemoryMemo::new(set(named));
    check_snapshot_resolves_with(
        &spy,
        fx.repo.read_keys(),
        &out.snapshot_id,
        &memo,
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(spy.lists_under("snapshots/"), 0);
    assert_eq!(spy.stats_of(&snapshot_object_key(&out.snapshot_id)), 1);
}

/// What the loop of `verify_job` at 318f1e80 decided, over the frozen module.
struct OldPass {
    verified: HashSet<BlobId>,
    lies: Vec<(BlobId, String)>,
    check: Option<(u64, u64, Vec<BlobId>, Vec<BlobId>)>,
}

async fn old_pass<S: BlobStore>(
    store: &S,
    keys: &lodestore_format::keys::ReadKeys,
    snapshot: &BlobId,
    refs: &[BlobId],
    mut verified: HashSet<BlobId>,
    attested: &HashSet<BlobId>,
) -> Result<OldPass, Error> {
    let mut lies = Vec::new();
    let mut seen = HashSet::new();
    for shard in refs {
        if verified.contains(shard) || !seen.insert(*shard) {
            continue;
        }
        if lies.len() >= MAX_LIES_PER_PASS {
            break;
        }
        match old::verify_shard(store, keys, shard).await {
            Ok(Some(_)) => {
                verified.insert(*shard);
            }
            Ok(None) => {}
            Err(error) if is_data_error(&error) => lies.push((*shard, error.to_string())),
            Err(error) if lies.is_empty() => return Err(error),
            Err(_) => break,
        }
    }
    if !lies.is_empty() {
        return Ok(OldPass {
            verified,
            lies,
            check: None,
        });
    }
    let c = old::check_snapshot_resolves(store, keys, snapshot, &verified, attested).await?;
    verified.extend(c.newly_verified.iter().copied());
    Ok(OldPass {
        verified,
        lies,
        check: Some((c.trees, c.data_blobs, c.newly_verified, c.lying)),
    })
}

/// `verify_pass` and the old loop agree; returns the new pass.
async fn same_pass<S: BlobStore>(
    fx: &Fx,
    store: &S,
    snapshot: &BlobId,
    refs: &[BlobId],
    attested: &HashSet<BlobId>,
) -> Result<VerifyPass, Error> {
    let keys = fx.repo.read_keys();
    let old = old_pass(store, keys, snapshot, refs, HashSet::new(), attested).await;
    let memo = MemoryMemo::new(HashSet::new());
    let new = verify_pass(store, keys, snapshot, refs, &memo, attested).await;
    match (old, &new) {
        (Ok(o), Ok(n)) => {
            assert_eq!(o.lies, n.lies);
            let got = n.check.as_ref().map(|c| {
                (
                    c.trees,
                    c.data_blobs,
                    c.newly_verified.clone(),
                    c.lying.clone(),
                )
            });
            assert_eq!(o.check, got);
            assert_eq!(memo.verified(), o.verified);
            assert!(n.verified.is_subset(&o.verified));
        }
        (Err(o), Err(n)) => {
            assert_eq!(is_data_error(&o), is_data_error(n));
            assert_eq!(o.to_string(), n.to_string());
        }
        (o, n) => panic!(
            "the old loop says {:?}, verify_pass says {n:?}",
            o.map(|_| ())
        ),
    }
    new
}

/// A shard that names a pack which is not in the bucket.
async fn lying_shard(fx: &Fx, shard: &pb::IndexShard) -> BlobId {
    let mut record = shard.packs[0].clone();
    record.pack_id = vec![7; 32];
    plant_shard(
        &fx.store,
        &attacker_keys(&fx.repo),
        vec![record],
        Vec::new(),
    )
    .await
}

#[tokio::test]
async fn verify_pass_matches_the_old_loop() {
    let fx = Fx::new().await;
    let out = fx.backup("a", FILE).await;
    let named = refs(&fx, &out.snapshot_id).await;
    let pass = same_pass(&fx, &fx.store, &out.snapshot_id, &named, &HashSet::new())
        .await
        .unwrap();
    assert!(pass.lies.is_empty());
    assert!(pass.check.is_some());
    assert!(named.iter().all(|s| pass.verified.contains(s)));

    let fx = Fx::new().await;
    let (raw, named, shard_a) = snapshot_over_earlier_shards(&fx).await;
    let pass = same_pass(&fx, &fx.store, &raw, &named, &set(shard_a.clone()))
        .await
        .unwrap();
    assert_eq!(
        set(pass.check.unwrap().newly_verified),
        set(shard_a.clone())
    );
    assert!(shard_a.iter().all(|s| pass.verified.contains(s)));

    let fx = Fx::new().await;
    let (snapshot, forged) = snapshot_over_forged_shard(&fx).await;
    let named = refs(&fx, &snapshot).await;
    let pass = same_pass(&fx, &fx.store, &snapshot, &named, &HashSet::new())
        .await
        .unwrap();
    assert!(pass.lies.iter().any(|(id, _)| *id == forged));
    assert!(pass.check.is_none());
}

#[tokio::test]
async fn verify_pass_skips_repeats_and_collects_every_liar() {
    let fx = Fx::new().await;
    let (id, shard) = honest_shard(&fx).await;
    let snapshot = fx.sources.borrow().keys().next().copied().unwrap();
    let bad = lying_shard(&fx, &shard).await;
    let worse = lying_shard(&fx, &shard).await;
    assert_ne!(bad, worse);

    let pass = same_pass(&fx, &fx.store, &snapshot, &[id, id], &HashSet::new())
        .await
        .unwrap();
    assert!(pass.lies.is_empty() && pass.check.is_some());

    let pass = same_pass(
        &fx,
        &fx.store,
        &snapshot,
        &[bad, bad, id, worse],
        &HashSet::new(),
    )
    .await
    .unwrap();
    let liars: Vec<BlobId> = pass.lies.iter().map(|(id, _)| *id).collect();
    assert_eq!(liars, vec![bad, worse]);
    assert!(pass.check.is_none());
    assert!(pass.verified.contains(&id));
}

#[tokio::test]
async fn verify_pass_stops_collecting_at_the_limit() {
    let fx = Fx::new().await;
    let (_, shard) = honest_shard(&fx).await;
    let snapshot = fx.sources.borrow().keys().next().copied().unwrap();
    let mut liars = Vec::new();
    for _ in 0..MAX_LIES_PER_PASS + 6 {
        liars.push(lying_shard(&fx, &shard).await);
    }
    let pass = same_pass(&fx, &fx.store, &snapshot, &liars, &HashSet::new())
        .await
        .unwrap();
    assert_eq!(pass.lies.len(), MAX_LIES_PER_PASS);
    assert!(pass.check.is_none());
}

#[tokio::test]
async fn verify_pass_store_error_stops_the_loop() {
    let fx = Fx::new().await;
    let (id, shard) = honest_shard(&fx).await;
    let snapshot = fx.sources.borrow().keys().next().copied().unwrap();
    let pack: BlobId = shard.packs[0].pack_id.as_slice().try_into().unwrap();
    let store = Refusing {
        inner: &fx.store,
        key: pack_object_key(&pack),
    };

    let err = same_pass(&fx, &store, &snapshot, &[id], &HashSet::new())
        .await
        .unwrap_err();
    assert!(!is_data_error(&err), "{err}");

    let bad = lying_shard(&fx, &shard).await;
    let pass = same_pass(&fx, &store, &snapshot, &[bad, id], &HashSet::new())
        .await
        .unwrap();
    assert_eq!(pass.lies.len(), 1);
    assert!(pass.check.is_none());
}

#[tokio::test]
async fn verify_pass_records_what_it_verified() {
    let fx = Fx::new().await;
    let (raw, named, shard_a) = snapshot_over_earlier_shards(&fx).await;
    let memo = MemoryMemo::new(HashSet::new());
    let pass = verify_pass(
        &fx.store,
        fx.repo.read_keys(),
        &raw,
        &named,
        &memo,
        &set(shard_a.clone()),
    )
    .await
    .unwrap();
    assert_eq!(memo.verified(), pass.verified);
    assert!(
        named
            .iter()
            .chain(&shard_a)
            .all(|s| memo.verified().contains(s))
    );
}
