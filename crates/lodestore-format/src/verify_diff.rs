//! The frame of the differential test between the bounded verification and
//! the frozen one: hostile cases, the way a case is applied to a bucket, the
//! frozen path as the reference, and the rules the two outcomes must satisfy.
//! The format test and the server test drive the same cases through it, each
//! with its own subject.

use std::collections::{BTreeSet, HashSet};
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use rand_core::TryRng;

use crate::attest::{put_attestation, read_attestations};
use crate::check::is_data_error;
use crate::crypto::{BlobId, Entropy, HPKE_ENC_LEN, SEALED_KEY_LEN};
use crate::error::{Error, Result};
use crate::index::{index_object_key, open_shard, parse_hex32, seal_shard_superseding};
use crate::keys::{ReadKeys, WriteKeys};
use crate::locks::{LockId, lock_id_hex};
use crate::pack::{ENTRY_LEN, PACK_PREFIX_LEN, PackEntry, pack_object_key, parse_entries};
use crate::pb;
use crate::snapshot::{open_snapshot, seal_snapshot, snapshot_object_key};
use crate::store::{BlobError, BlobStore, ListEntry, LocalFsStore, ObjectMeta, put_named};
use crate::verify_snapshot::MAX_LIES_PER_PASS;
use crate::verify_snapshot_reference as old;

/// What a verification pass decided about one snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Verified,
    Failed,
    Retry,
    Limit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub class: Class,
    /// Every shard the pass recorded as verified.
    pub newly_verified: BTreeSet<BlobId>,
    /// Attested shards whose frames did not open during the check.
    pub lying: BTreeSet<BlobId>,
    /// Shards the snapshot names whose frames did not open.
    pub lies: BTreeSet<BlobId>,
}

impl Outcome {
    /// What the server stops trusting: it does not tell the two sets apart.
    pub fn distrusted(&self) -> BTreeSet<BlobId> {
        self.lies.union(&self.lying).copied().collect()
    }
}

pub fn classify(error: &Error) -> Class {
    if is_data_error(error) {
        Class::Failed
    } else {
        Class::Retry
    }
}

/// A field of a pack entry a hostile shard can state falsely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Offset,
    EncLen,
    Ulen,
    Type,
}

/// How a dropped shard can still be reached by the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// Nothing names it: the snapshot does not resolve.
    Unattested,
    /// The server attested it: the check opens its frames.
    Attested,
    /// As `Attested`, with an attested shard that lies listed ahead of it.
    BehindLiar,
}

/// One change to the bucket. The `u8` of a shard-adding change picks the pack
/// record it works from (low nibble) and where the shard goes in the
/// snapshot's `index_refs` (high nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    /// A shard with some of the entries of an earlier pack record.
    Subset(u8),
    /// The entries of an earlier record in reverse order.
    Permute(u8),
    /// Every entry of an earlier record twice.
    Duplicate(u8),
    /// An earlier record with one field of every entry false.
    Forge(u8, Field),
    /// An earlier record naming a pack the bucket does not have.
    MissingPack(u8),
    /// Shards that hold blobs of an earlier record in packs that do not open.
    FakeCopies(u8),
    /// An attestation without a valid MAC.
    LyingHint(u8),
    /// A large `locks/attest-*` object without a valid MAC.
    BigAttestation,
    /// A shard that lies, attested with the server key and named by the snapshot.
    AttestedLiar(u8),
    /// The snapshot stops naming its first shard.
    Drop(Holder),
    /// The snapshot names a shard twice.
    RepeatRef(u8),
    /// Between snapshots: a pack of an earlier record is deleted.
    DeletePack(u8),
    /// Between snapshots: a pack is rewritten with other bytes, same size,
    /// and a modification time a day ago.
    OverwriteSame(u8),
    /// Between snapshots: a pack is rewritten with another size.
    OverwriteOther(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Applied to the bucket before the snapshot is written.
    pub between: Vec<Mutation>,
    /// Applied to the snapshot and the bucket after the honest backup.
    pub mutations: Vec<Mutation>,
    /// `None`: no limit. `Some(n)`: `n` thousandths of the bytes the frozen
    /// path reads for this snapshot; see [`budget_bytes`].
    pub budget: Option<u64>,
    /// Seeds the choices and the randomness of the planted objects.
    pub salt: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// For the fixture's own randomness.
    pub seed: u64,
    /// Honest backups verified first, so the caches are warm.
    pub honest: u8,
    pub steps: Vec<Step>,
}

/// The byte budget a step's thousandths stand for.
pub fn budget_bytes(thousandths: u64, reference_bytes: u64) -> u64 {
    u64::try_from(u128::from(reference_bytes) * u128::from(thousandths.min(1000)) / 1000)
        .unwrap_or(u64::MAX)
}

/// What the caller gives the frame to work on.
pub trait Fixture {
    fn store(&self) -> &LocalFsStore;
    /// The directory `store()` keeps its objects in.
    fn root(&self) -> &Path;
    fn read_keys(&self) -> &ReadKeys;
    fn write_keys(&self) -> &WriteKeys;
    /// An honest backup whose snapshot names the host and the source right.
    /// `label` is unique within the repository.
    fn honest_backup(&mut self, label: &str) -> impl Future<Output = BlobId>;
}

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl TryRng for SplitMix {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        Ok((self.next() >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        Ok(self.next())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

fn entropy_of(salt: u64) -> Entropy {
    Entropy::from_rng(SplitMix(salt))
}

fn entropy_bytes(entropy: &mut Entropy, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    entropy.fill(&mut out);
    out
}

fn invalid(what: impl Into<String>) -> Error {
    Error::InvalidInput(what.into())
}

const MUTATIONS: u64 = 16;

fn mutation_from(n: u64, pick: u8, rng: &mut SplitMix) -> Mutation {
    match n % MUTATIONS {
        0 | 1 => Mutation::Subset(pick),
        2 => Mutation::Permute(pick),
        3 => Mutation::Duplicate(pick),
        4 => Mutation::Forge(pick, Field::Offset),
        5 => Mutation::Forge(pick, Field::EncLen),
        6 => Mutation::Forge(pick, Field::Ulen),
        7 => Mutation::Forge(pick, Field::Type),
        8 | 9 => Mutation::MissingPack(pick),
        10 => Mutation::FakeCopies(pick),
        11 => Mutation::LyingHint(pick),
        12 => Mutation::BigAttestation,
        13 => Mutation::AttestedLiar(pick),
        14 => Mutation::Drop(match rng.next() % 3 {
            0 => Holder::Unattested,
            1 => Holder::Attested,
            _ => Holder::BehindLiar,
        }),
        _ => Mutation::RepeatRef(pick),
    }
}

/// A case from a number; the same number gives the same case.
pub fn case_from_seed(seed: u64) -> Case {
    let mut rng = SplitMix(seed);
    let honest = 1 + (rng.next() % 3) as u8;
    let steps = (0..2 + rng.next() % 5)
        .map(|_| {
            let mut mutations = Vec::new();
            for _ in 0..rng.next() % 3 {
                let (n, pick) = (rng.next(), (rng.next() & 0xff) as u8);
                mutations.push(mutation_from(n, pick, &mut rng));
            }
            let between = if rng.next().is_multiple_of(4) {
                let (n, pick) = (rng.next() % 3, (rng.next() & 0xff) as u8);
                vec![match n {
                    0 => Mutation::DeletePack(pick),
                    1 => Mutation::OverwriteSame(pick),
                    _ => Mutation::OverwriteOther(pick),
                }]
            } else {
                Vec::new()
            };
            let budget = rng.next().is_multiple_of(2).then(|| rng.next() % 1001);
            Step {
                between,
                mutations,
                budget,
                salt: rng.next(),
            }
        })
        .collect();
    Case {
        seed,
        honest,
        steps,
    }
}

fn step(salt: u64, mutations: &[Mutation]) -> Step {
    Step {
        between: Vec::new(),
        mutations: mutations.to_vec(),
        budget: None,
        salt,
    }
}

fn one(salt: u64, mutations: &[Mutation]) -> Case {
    Case {
        seed: salt,
        honest: 1,
        steps: vec![step(salt, mutations)],
    }
}

/// One case for every kind of change and for each outcome of a budget.
pub fn fixed_cases() -> Vec<Case> {
    use Mutation::*;
    let mut out = vec![
        one(1, &[Subset(0)]),
        one(2, &[Permute(0)]),
        one(3, &[Duplicate(0)]),
        one(4, &[Forge(0, Field::Offset)]),
        one(5, &[Forge(0, Field::EncLen)]),
        one(6, &[Forge(0, Field::Ulen)]),
        one(7, &[Forge(0, Field::Type)]),
        one(8, &[MissingPack(0)]),
        one(9, &[FakeCopies(0)]),
        one(10, &[LyingHint(0)]),
        one(11, &[BigAttestation]),
        one(12, &[AttestedLiar(0)]),
        one(13, &[Drop(Holder::Unattested)]),
        one(14, &[Drop(Holder::Attested)]),
        one(15, &[Drop(Holder::BehindLiar)]),
        one(16, &[RepeatRef(0)]),
        one(17, &[Subset(0), Subset(0x11), Forge(0x22, Field::Offset)]),
    ];
    for (salt, change) in [
        (18, DeletePack(0)),
        (19, OverwriteSame(0)),
        (20, OverwriteOther(0)),
    ] {
        let mut case = one(salt, &[Subset(0)]);
        case.steps[0].between = vec![change];
        out.push(case);
    }
    let mut quiet = one(21, &[Subset(0)]);
    quiet.steps[0].budget = Some(0);
    out.push(quiet);
    for (salt, thousandths) in [
        (22, 500),
        (23, 720),
        (24, 760),
        (25, 800),
        (26, 840),
        (27, 880),
    ] {
        let mut case = one(salt, &[MissingPack(0)]);
        case.steps[0].budget = Some(thousandths);
        out.push(case);
    }
    for (salt, thousandths) in [(28, 0), (29, 500), (30, 900), (31, 1000)] {
        let mut case = one(salt, &[Subset(0), FakeCopies(0x20), BigAttestation]);
        case.steps[0].budget = Some(thousandths);
        out.push(case);
    }
    out
}

/// The counters that show a differential run was not empty.
#[derive(Debug, Default)]
pub struct Tally {
    /// Snapshots the bounded path verified reading fewer pack bytes than the
    /// frozen path.
    pub hits: AtomicUsize,
    /// Runs the budget ended.
    pub exhausted: AtomicUsize,
    /// Snapshots with a shard whose frames did not open.
    pub liars: AtomicUsize,
    /// Snapshots after a pack was deleted or rewritten.
    pub pack_changes: AtomicUsize,
    /// Runs the budget ended after a liar was found.
    pub exhausted_after_liar: AtomicUsize,
}

impl Tally {
    pub fn bump(counter: &AtomicUsize) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn get(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::Relaxed)
    }

    pub fn line(&self) -> String {
        format!(
            "verify_props counters: hits={} exhausted={} liars={} pack_changes={} exhausted_after_liar={}",
            Self::get(&self.hits),
            Self::get(&self.exhausted),
            Self::get(&self.liars),
            Self::get(&self.pack_changes),
            Self::get(&self.exhausted_after_liar),
        )
    }

    /// Panics when a class of case was never run.
    pub fn assert_floor(&self) {
        let floors = [
            ("cache hits", &self.hits, 4),
            ("exhausted budgets", &self.exhausted, 4),
            ("snapshots with liars", &self.liars, 4),
            ("changed packs", &self.pack_changes, 2),
            ("exhausted after a liar", &self.exhausted_after_liar, 1),
        ];
        for (what, counter, floor) in floors {
            assert!(
                Self::get(counter) >= floor,
                "too few {what}: {}",
                self.line()
            );
        }
    }
}

/// What the store was asked for since the last [`Counting::take`].
#[derive(Debug, Default, Clone)]
pub struct Reads {
    /// Key and bytes returned of every `get` and `get_range`.
    pub gets: Vec<(String, u64)>,
    pub lists: usize,
    pub stats: usize,
}

impl Reads {
    pub fn bytes(&self) -> u64 {
        self.gets.iter().map(|(_, n)| n).sum()
    }

    pub fn bytes_under(&self, prefix: &str) -> u64 {
        self.gets
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(_, n)| n)
            .sum()
    }
}

/// A store that counts what it is asked for and passes everything on.
pub struct Counting<S> {
    inner: S,
    gets: Mutex<Vec<(String, u64)>>,
    lists: AtomicUsize,
    stats: AtomicUsize,
}

impl<S> Counting<S> {
    pub fn new(inner: S) -> Self {
        Counting {
            inner,
            gets: Mutex::new(Vec::new()),
            lists: AtomicUsize::new(0),
            stats: AtomicUsize::new(0),
        }
    }

    pub fn take(&self) -> Reads {
        Reads {
            gets: std::mem::take(&mut *self.gets.lock().unwrap_or_else(PoisonError::into_inner)),
            lists: self.lists.swap(0, Ordering::Relaxed),
            stats: self.stats.swap(0, Ordering::Relaxed),
        }
    }

    fn note(&self, key: &str, got: &std::result::Result<Bytes, BlobError>) {
        let len = got.as_ref().map_or(0, |b| b.len() as u64);
        self.gets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((key.to_owned(), len));
    }
}

impl<S: BlobStore> BlobStore for Counting<S> {
    async fn put_if_absent(&self, key: &str, data: Bytes) -> std::result::Result<(), BlobError> {
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> std::result::Result<Bytes, BlobError> {
        let got = self.inner.get(key).await;
        self.note(key, &got);
        got
    }

    async fn get_range(
        &self,
        key: &str,
        range: Range<u64>,
    ) -> std::result::Result<Bytes, BlobError> {
        let got = self.inner.get_range(key, range).await;
        self.note(key, &got);
        got
    }

    async fn list(&self, prefix: &str) -> std::result::Result<Vec<ListEntry>, BlobError> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        self.inner.list(prefix).await
    }

    async fn ensure_prefixes(&self, prefixes: &[&str]) -> std::result::Result<(), BlobError> {
        self.inner.ensure_prefixes(prefixes).await
    }

    async fn object_size(&self, key: &str) -> std::result::Result<Option<u64>, BlobError> {
        self.inner.object_size(key).await
    }

    async fn stat(&self, key: &str) -> std::result::Result<Option<ObjectMeta>, BlobError> {
        self.stats.fetch_add(1, Ordering::Relaxed);
        self.inner.stat(key).await
    }

    fn publishes_atomically(&self) -> bool {
        self.inner.publishes_atomically()
    }
}

/// What the loop of `verify_job` at 318f1e80 decided, over the frozen module.
#[derive(Debug)]
pub struct ReferencePass {
    pub lies: Vec<(BlobId, String)>,
    /// `trees`, `data_blobs`, `newly_verified`, `lying`; `None` when a shard lied.
    pub check: Option<(u64, u64, Vec<BlobId>, Vec<BlobId>)>,
}

/// The loop of `verify_job` at 318f1e80 (lines 375-441) over the frozen
/// `verify_snapshot_reference`. `verified` grows as the old loop recorded it,
/// also when the pass ends in an error.
pub async fn reference_pass<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    snapshot: &BlobId,
    refs: &[BlobId],
    verified: &mut HashSet<BlobId>,
    attested: &HashSet<BlobId>,
) -> Result<ReferencePass> {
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
        return Ok(ReferencePass { lies, check: None });
    }
    let c = old::check_snapshot_resolves(store, keys, snapshot, verified, attested).await?;
    verified.extend(c.newly_verified.iter().copied());
    Ok(ReferencePass {
        lies,
        check: Some((c.trees, c.data_blobs, c.newly_verified, c.lying)),
    })
}

/// The frozen path over a snapshot with no limit. `verified` is what the
/// server knows and grows as the server's records would.
pub async fn drive_reference<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    snapshot: &BlobId,
    verified: &mut HashSet<BlobId>,
) -> Outcome {
    let before = verified.clone();
    let result = async {
        let attested = read_attestations(store, keys).await?;
        if attested.incomplete {
            return Err(invalid("the attestations changed while they were read"));
        }
        let refs = old::snapshot_index_refs(store, keys, snapshot).await?;
        reference_pass(store, keys, snapshot, &refs, verified, &attested.shards).await
    }
    .await;
    let ids = |v: Vec<BlobId>| v.into_iter().collect::<BTreeSet<_>>();
    let (class, lies, lying) = match result {
        Ok(pass) if !pass.lies.is_empty() => (
            Class::Failed,
            ids(pass.lies.into_iter().map(|(id, _)| id).collect()),
            BTreeSet::new(),
        ),
        Ok(pass) => (
            Class::Verified,
            BTreeSet::new(),
            ids(pass.check.map(|c| c.3).unwrap_or_default()),
        ),
        Err(error) => (classify(&error), BTreeSet::new(), BTreeSet::new()),
    };
    Outcome {
        class,
        newly_verified: verified.difference(&before).copied().collect(),
        lying,
        lies,
    }
}

/// The rules for a bounded outcome against the frozen one. `exhausted`: the
/// budget refused a request. Without it the two agree on class and sets; with
/// it the bounded one ended as `Limit`, or as `Failed` when it found a liar
/// first (the frozen path finds that liar too), and whatever it names is
/// named by the frozen path as well. A budget error never makes a liar.
pub fn assert_agrees(oracle: &Outcome, subject: &Outcome, exhausted: bool, context: &str) {
    let fail = |why: &str| -> ! {
        panic!("{context}: {why}\n  frozen path: {oracle:?}\n  bounded path: {subject:?}")
    };
    if !exhausted {
        if oracle.class != subject.class {
            fail("the class differs");
        }
        if oracle.newly_verified != subject.newly_verified {
            fail("the shards recorded as verified differ");
        }
        if oracle.distrusted() != subject.distrusted() {
            fail("the shards distrusted differ");
        }
        return;
    }
    match subject.class {
        Class::Limit => {}
        Class::Failed if oracle.class == Class::Failed => {}
        _ => fail("an exhausted budget must end as Limit, or as Failed after a liar"),
    }
    if !subject.lies.is_subset(&oracle.lies) {
        fail("the bounded path names a liar the frozen path does not");
    }
    if !subject.lying.is_subset(&oracle.lying) {
        fail("the bounded path names an attested liar the frozen path does not");
    }
    if !subject.newly_verified.is_subset(&oracle.newly_verified) {
        fail("the bounded path verified a shard the frozen path did not");
    }
}

/// Attempts before a predicate on the id of a planted shard is given up on.
const PLANT_ATTEMPTS: u32 = 1_000_000;

async fn plant_where<F: Fixture>(
    fx: &F,
    records: Vec<pb::PackRecord>,
    entropy: &mut Entropy,
    accept: impl Fn(&BlobId) -> bool,
) -> Result<BlobId> {
    let keys = fx.write_keys();
    for _ in 0..PLANT_ATTEMPTS {
        let (id, bytes) = seal_shard_superseding(
            &keys.k_idx,
            &keys.repo_id,
            records.clone(),
            Vec::new(),
            entropy,
        )?;
        if accept(&id) {
            put_named(fx.store(), &index_object_key(&id), bytes).await?;
            return Ok(id);
        }
    }
    Err(invalid("no shard id satisfied the predicate"))
}

async fn plant<F: Fixture>(
    fx: &F,
    records: Vec<pb::PackRecord>,
    entropy: &mut Entropy,
) -> Result<BlobId> {
    plant_where(fx, records, entropy, |_| true).await
}

/// Random bytes under a valid pack name; no frame in it opens.
async fn put_junk_pack<F: Fixture>(fx: &F, size: usize, entropy: &mut Entropy) -> Result<BlobId> {
    let id: BlobId = entropy.bytes();
    let bytes = entropy_bytes(entropy, size);
    put_named(fx.store(), &pack_object_key(&id), bytes).await?;
    Ok(id)
}

/// A junk pack and a shard that names `blobs` in it.
async fn plant_blobs<F: Fixture>(
    fx: &F,
    blobs: &[(BlobId, u8)],
    entropy: &mut Entropy,
) -> Result<BlobId> {
    const FRAME: u32 = 64;
    let size = PACK_PREFIX_LEN + blobs.len() * FRAME as usize + 64;
    let pack_id = put_junk_pack(fx, size, entropy).await?;
    let mut sorted = blobs.to_vec();
    sorted.sort();
    let mut entries = Vec::with_capacity(sorted.len() * ENTRY_LEN);
    for (i, (blob_id, blob_type)) in sorted.iter().enumerate() {
        let offset = u32::try_from(PACK_PREFIX_LEN + i * FRAME as usize)
            .map_err(|_| invalid("offset out of range"))?;
        PackEntry {
            blob_id: *blob_id,
            blob_type: *blob_type,
            offset,
            enc_len: FRAME,
            ulen: 16,
        }
        .write(&mut entries);
    }
    let record = pb::PackRecord {
        pack_id: pack_id.to_vec(),
        hpke_enc: entropy_bytes(entropy, HPKE_ENC_LEN),
        sealed_pack_key: entropy_bytes(entropy, SEALED_KEY_LEN),
        pack_size: size as u64,
        entries,
    };
    plant(fx, vec![record], entropy).await
}

/// A `locks/attest-*` object an agent reads as a deduplication hint and the
/// server rejects: the protobuf body written by hand (id = 1, shard ids = 3)
/// and a random MAC. `extra` more random shard ids make it large.
async fn plant_attestation_hint<F: Fixture>(
    fx: &F,
    shards: &[BlobId],
    extra: usize,
    entropy: &mut Entropy,
) -> Result<String> {
    let id: LockId = entropy.bytes();
    let mut body = vec![0x0a, 16];
    body.extend_from_slice(&id);
    for shard in shards
        .iter()
        .copied()
        .chain((0..extra).map(|_| entropy.bytes()))
    {
        body.extend_from_slice(&[0x1a, 32]);
        body.extend_from_slice(&shard);
    }
    let mut bytes = vec![1u8];
    bytes.extend_from_slice(&entropy.bytes::<32>());
    bytes.extend_from_slice(&body);
    let key = format!("locks/attest-{}", lock_id_hex(&id));
    put_named(fx.store(), &key, bytes).await?;
    Ok(key)
}

async fn attest<F: Fixture>(fx: &F, shards: &[BlobId], entropy: &mut Entropy) -> Result<()> {
    put_attestation(fx.store(), fx.read_keys(), shards, &[], Vec::new(), entropy).await?;
    Ok(())
}

/// Every pack record of every shard that opens, in an order that does not
/// depend on shard ids.
async fn source_records<F: Fixture>(fx: &F) -> Result<Vec<pb::PackRecord>> {
    let keys = fx.write_keys();
    let mut out = Vec::new();
    for entry in fx.store().list("index/").await? {
        let Some(id) = entry.key.strip_prefix("index/").and_then(parse_hex32) else {
            continue;
        };
        let bytes = fx.store().get(&entry.key).await?;
        if let Ok(shard) = open_shard(&keys.k_idx, &keys.repo_id, &id, &bytes) {
            out.extend(
                shard
                    .packs
                    .into_iter()
                    .filter(|p| parse_entries(&p.entries).is_ok_and(|e| !e.is_empty())),
            );
        }
    }
    out.sort_by(|a, b| (&a.pack_id, &a.entries).cmp(&(&b.pack_id, &b.entries)));
    out.dedup_by(|a, b| a.pack_id == b.pack_id && a.entries == b.entries);
    Ok(out)
}

fn pick_record(records: &[pb::PackRecord], pick: u8) -> Option<&pb::PackRecord> {
    if records.is_empty() {
        return None;
    }
    records.get(usize::from(pick & 0x0f) % records.len())
}

fn position(pick: u8, len: usize) -> usize {
    usize::from(pick >> 4) % (len + 1)
}

fn with_entries(record: &pb::PackRecord, entries: &[PackEntry]) -> pb::PackRecord {
    let mut out = record.clone();
    out.entries = Vec::with_capacity(entries.len() * ENTRY_LEN);
    for entry in entries {
        entry.write(&mut out.entries);
    }
    out
}

fn forge(record: &pb::PackRecord, field: Field) -> Result<pb::PackRecord> {
    let mut entries = parse_entries(&record.entries)?;
    for e in &mut entries {
        match field {
            Field::Offset => {
                e.offset = if u64::from(e.offset) + u64::from(e.enc_len) < record.pack_size {
                    e.offset + 1
                } else {
                    e.offset.saturating_sub(1)
                }
            }
            Field::EncLen => e.enc_len = e.enc_len.saturating_sub(1),
            Field::Ulen => e.ulen = e.ulen.saturating_add(1),
            Field::Type => e.blob_type ^= 1,
        }
    }
    Ok(with_entries(record, &entries))
}

/// The record a record-shaped change plants, `None` for the other changes.
fn changed_record(
    m: Mutation,
    r: &pb::PackRecord,
    entropy: &mut Entropy,
) -> Result<Option<pb::PackRecord>> {
    Ok(Some(match m {
        Mutation::Subset(_) => {
            let kept: Vec<_> = parse_entries(&r.entries)?.into_iter().step_by(2).collect();
            with_entries(r, &kept)
        }
        Mutation::Permute(_) => {
            let mut entries = parse_entries(&r.entries)?;
            entries.reverse();
            with_entries(r, &entries)
        }
        Mutation::Duplicate(_) => {
            let entries = parse_entries(&r.entries)?;
            with_entries(r, &[entries.clone(), entries].concat())
        }
        Mutation::Forge(_, field) => forge(r, field)?,
        Mutation::MissingPack(_) | Mutation::AttestedLiar(_) => {
            let mut missing = r.clone();
            missing.pack_id = entropy.bytes::<32>().to_vec();
            missing
        }
        _ => return Ok(None),
    }))
}

fn pick_of(m: Mutation) -> u8 {
    match m {
        Mutation::Subset(p)
        | Mutation::Permute(p)
        | Mutation::Duplicate(p)
        | Mutation::Forge(p, _)
        | Mutation::MissingPack(p)
        | Mutation::FakeCopies(p)
        | Mutation::LyingHint(p)
        | Mutation::AttestedLiar(p)
        | Mutation::RepeatRef(p)
        | Mutation::DeletePack(p)
        | Mutation::OverwriteSame(p)
        | Mutation::OverwriteOther(p) => p,
        Mutation::BigAttestation | Mutation::Drop(_) => 0,
    }
}

fn change_pack<F: Fixture>(fx: &F, m: Mutation, records: &[pb::PackRecord]) -> Result<()> {
    let Some(record) = pick_record(records, pick_of(m)) else {
        return Ok(());
    };
    let id: BlobId = record
        .pack_id
        .as_slice()
        .try_into()
        .map_err(|_| invalid("pack id must be 32 bytes"))?;
    let path = fx.root().join(pack_object_key(&id));
    if !path.exists() {
        return Ok(());
    }
    match m {
        Mutation::DeletePack(_) => fs::remove_file(&path)?,
        Mutation::OverwriteSame(_) | Mutation::OverwriteOther(_) => {
            use std::os::unix::fs::PermissionsExt;
            let mut bytes = fs::read(&path)?;
            if matches!(m, Mutation::OverwriteSame(_)) {
                bytes
                    .iter_mut()
                    .skip(PACK_PREFIX_LEN)
                    .for_each(|b| *b ^= 0xa5);
            } else {
                bytes.push(0);
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            fs::write(&path, bytes)?;
            if matches!(m, Mutation::OverwriteSame(_)) {
                let day_ago = SystemTime::now()
                    .checked_sub(Duration::from_secs(24 * 3600))
                    .ok_or_else(|| invalid("the clock is before the epoch"))?;
                fs::File::options()
                    .write(true)
                    .open(&path)?
                    .set_modified(day_ago)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The snapshot to verify for a step: an honest backup of new content, the
/// changes the step makes to the bucket, and, when a change adds or removes a
/// shard the snapshot names, the snapshot written again with the new
/// `index_refs` (its host and source are kept).
pub async fn apply_step<F: Fixture>(fx: &mut F, step: &Step) -> Result<BlobId> {
    let mut entropy = entropy_of(step.salt);
    let records = source_records(&*fx).await?;
    for m in &step.between {
        change_pack(&*fx, *m, &records)?;
    }
    let carrier = fx.honest_backup(&format!("step-{}", step.salt)).await;

    let fx = &*fx;
    let keys = fx.read_keys();
    let bytes = fx.store().get(&snapshot_object_key(&carrier)).await?;
    let mut snapshot = open_snapshot(keys.hpke_private_key(), keys.repo_id(), &carrier, &bytes)?;
    let original = snapshot.index_refs.clone();
    for m in &step.mutations {
        let p = pick_of(*m);
        let record = pick_record(&records, p);
        if let Some(r) = record
            && let Some(changed) = changed_record(*m, r, &mut entropy)?
        {
            let id = plant(fx, vec![changed], &mut entropy).await?;
            if matches!(m, Mutation::AttestedLiar(_)) {
                attest(fx, &[id], &mut entropy).await?;
            }
            let at = position(p, snapshot.index_refs.len());
            snapshot.index_refs.insert(at, id.to_vec());
            continue;
        }
        match *m {
            Mutation::FakeCopies(_) => {
                let Some(r) = record else { continue };
                let blobs: Vec<(BlobId, u8)> = parse_entries(&r.entries)?
                    .iter()
                    .take(2)
                    .map(|e| (e.blob_id, e.blob_type))
                    .collect();
                let kept: Vec<_> = parse_entries(&r.entries)?.into_iter().step_by(2).collect();
                let copies = [
                    plant_blobs(fx, &blobs, &mut entropy).await?,
                    plant(fx, vec![with_entries(r, &kept)], &mut entropy).await?,
                    plant_blobs(fx, &blobs, &mut entropy).await?,
                ];
                let at = position(p, snapshot.index_refs.len());
                for (i, id) in copies.iter().enumerate() {
                    snapshot.index_refs.insert(at + i, id.to_vec());
                }
            }
            Mutation::LyingHint(_) => {
                let named: Vec<BlobId> = snapshot
                    .index_refs
                    .iter()
                    .filter_map(|r| r.as_slice().try_into().ok())
                    .take(1)
                    .collect();
                plant_attestation_hint(fx, &named, 0, &mut entropy).await?;
            }
            Mutation::BigAttestation => {
                plant_attestation_hint(fx, &[], (1 << 20) / 34 + 1, &mut entropy).await?;
            }
            Mutation::RepeatRef(_) => {
                if !snapshot.index_refs.is_empty() {
                    let from = usize::from(p) % snapshot.index_refs.len();
                    let again = snapshot.index_refs[from].clone();
                    let at = position(p, snapshot.index_refs.len());
                    snapshot.index_refs.insert(at, again);
                }
            }
            Mutation::Drop(holder) => {
                if snapshot.index_refs.is_empty() {
                    continue;
                }
                let dropped = snapshot.index_refs.remove(0);
                let Ok(id) = BlobId::try_from(dropped.as_slice()) else {
                    continue;
                };
                if holder == Holder::Unattested {
                    continue;
                }
                attest(fx, &[id], &mut entropy).await?;
                if holder == Holder::BehindLiar {
                    let held = fx.store().get(&index_object_key(&id)).await?;
                    let keys = fx.write_keys();
                    let shard = open_shard(&keys.k_idx, &keys.repo_id, &id, &held)?;
                    let mut records = shard.packs;
                    for r in &mut records {
                        r.pack_id = entropy.bytes::<32>().to_vec();
                    }
                    let liar = plant_where(fx, records, &mut entropy, |l| *l < id).await?;
                    attest(fx, &[liar], &mut entropy).await?;
                }
            }
            _ => {}
        }
    }
    if snapshot.index_refs == original {
        return Ok(carrier);
    }
    let (id, bytes) = seal_snapshot(
        &snapshot,
        keys.hpke_public_key(),
        keys.repo_id(),
        &mut entropy,
    )?;
    put_named(fx.store(), &snapshot_object_key(&id), bytes).await?;
    Ok(id)
}
