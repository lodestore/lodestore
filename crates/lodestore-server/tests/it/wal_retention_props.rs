//! What retention and cleanup leave has to serve every restore that worked before them. Hostile
//! histories go into a real repository, the real pass and the real cleanup run over them, and the
//! plans before and after are made from what the test wrote itself, never from the catalog: a
//! base the catalog cannot see is held to the same promise as any other.

use crate::common::{Backend, WAIT, backends, seed_agent, wait_until};
use crate::gc_support::{
    PASSWORD, after_pause, age_packs, cycle_state, enable, pack_listing, start_cycle, steps,
};
use crate::guest_restore::set_capabilities;
use crate::pg_pitr_plan::{Env, Item, base_tree, env, put};
use crate::pg_window::{SEG, SYSID, T0, snapshot_row};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use lodestore_format::crypto::{BLOB_TYPE_TREE, Entropy};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pb;
use lodestore_format::pg_chain::oracle::{bend_lines, chain_from_seed};
use lodestore_format::pg_chain::{
    BackupEndFact, BaseFact, BatchFact, ChainFacts, HistoryFact, SegmentFact, Target,
    TargetRefusal, plan_target,
};
use lodestore_format::pg_physical::{
    HistoryEntry, Lsn, backup_file_name, seg_start, segno_of, walfile_name,
};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::snapshot::{seal_snapshot, snapshot_object_key};
use lodestore_format::store::{BlobStore, LocalFsStore, put_named};
use lodestore_format::tree::decode_tree;
use lodestore_format::writer::Writer;
use lodestore_policy::{BackupPolicy, parse_yaml};
use lodestore_server::catalog::pg_chain::{
    self, BackupRow, BaseFacts, Derived, FileKind, HistoryRow, WalFacts, WalFile,
};
use lodestore_server::catalog::retention::{ForgetOutcome, bury, forget_snapshot, run_for_pair};
use lodestore_server::catalog::wal_retention::{
    WalChunk, WalHold, WalUnknown, forget_chunk, forget_wal, settled_hold, wal_plan,
};
use lodestore_server::catalog::{OpenRepository, open_repository, sync_repository};
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::gc::GcState;
use lodestore_server::maintenance::gc::cycle::StepOutcome;

const SEEDS: std::ops::Range<u64> = 0..24;
/// The rounds in which data arrives.
const ROUNDS: usize = 4;
/// And those after it in which a human lets bases go: the special ones, then the lower half of
/// what is left, then all but the one that starts highest.
const STEPS: usize = ROUNDS + 3;
const CAPS: &str = r#"["restore_v1","restore_roots_v1","pg_pitr_v1","gc_v1","shard_limit_v1"]"#;
const DAY: i64 = 86_400_000;

/// Why the special base of a stream is one the server has to go out of its way to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HolderState {
    Quarantined,
    FailedCheck,
    Suspicious,
    OtherPolicy,
    /// The storage refused to delete it: out of the catalog, its manifest still in the bucket.
    Refused,
    /// Nothing signs it, so the server has not read its label.
    Unsigned,
    /// Its `backup_label` does not read.
    NoLabel,
    /// The stream has batches with segments of two sizes.
    TwoSizes,
}

const STATES: [HolderState; 8] = [
    HolderState::Quarantined,
    HolderState::FailedCheck,
    HolderState::Suspicious,
    HolderState::OtherPolicy,
    HolderState::Refused,
    HolderState::Unsigned,
    HolderState::NoLabel,
    HolderState::TwoSizes,
];

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n.max(1) as u64).unwrap()
    }
}

fn digest_of(tag: &str) -> [u8; 32] {
    *blake3::hash(tag.as_bytes()).as_bytes()
}

/// One WAL snapshot: its facts, whose digests are those of `files`.
#[derive(Debug, Default)]
struct Batch {
    round: usize,
    segments: Vec<SegmentFact>,
    histories: Vec<HistoryFact>,
    ends: Vec<BackupEndFact>,
    files: BTreeMap<String, Vec<u8>>,
    /// Below every base of its stream from the start.
    low: bool,
    /// Cut from the generated history.
    hostile: bool,
    id: String,
}

impl Batch {
    /// The contents of a file are the digest its fact came with, and the fact gets the digest of
    /// those contents. False when the batch has a file of that name.
    fn file(&mut self, name: &str, digest: &mut [u8; 32]) -> bool {
        if self.files.contains_key(name) {
            return false;
        }
        self.files.insert(name.to_owned(), digest.to_vec());
        *digest = *blake3::hash(&digest[..]).as_bytes();
        true
    }

    fn segment(&mut self, seg_size: u64, mut fact: SegmentFact) -> bool {
        let name = walfile_name(fact.tli, fact.segno, seg_size);
        let new = self.file(&name, &mut fact.digest);
        if new {
            self.segments.push(fact);
        }
        new
    }

    fn history(&mut self, mut fact: HistoryFact) -> bool {
        let new = self.file(&format!("{:08X}.history", fact.tli), &mut fact.digest);
        if new {
            self.histories.push(fact);
        }
        new
    }

    fn end(&mut self, mut fact: BackupEndFact) -> bool {
        let new = self.file(&fact.name.clone(), &mut fact.digest);
        if new {
            self.ends.push(fact);
        }
        new
    }

    fn last_segno(&self, seg_size: u64) -> Option<u64> {
        let ends = self.ends.iter().map(|e| segno_of(e.start_lsn, seg_size));
        self.segments.iter().map(|s| s.segno).chain(ends).max()
    }

    /// Whether nothing needs the batch once the oldest base starts in segment `boundary`.
    fn below(&self, seg_size: u64, boundary: u64) -> bool {
        self.histories.is_empty()
            && self
                .last_segno(seg_size)
                .is_some_and(|last| last < boundary)
    }
}

#[derive(Debug)]
struct Base {
    fact: BaseFact,
    round: usize,
    id: String,
}

/// What a restore takes: every file with its digest and the snapshot it comes from.
#[derive(Debug, PartialEq)]
struct Plan {
    timeline: u32,
    files: Vec<(String, [u8; 32], String)>,
    histories: Vec<(String, [u8; 32], String)>,
}

/// A stream as the bucket holds it: the manifests that are there and every plan they give.
struct Seen {
    manifests: BTreeSet<String>,
    /// By base snapshot and target.
    plans: BTreeMap<(String, String), Plan>,
}

struct Stream {
    seed: u64,
    host: String,
    sysid: u64,
    seg_size: u64,
    state: Option<HolderState>,
    batches: Vec<Batch>,
    /// The oldest by arrival first.
    bases: Vec<Base>,
    special: Option<usize>,
    /// The batch with segments of another size.
    odd: Option<String>,
}

impl Stream {
    fn new(seed: u64, host: &str, sysid: u64, seg_size: u64) -> Stream {
        Stream {
            seed,
            host: host.to_owned(),
            sysid,
            seg_size,
            state: None,
            batches: Vec::new(),
            bases: Vec::new(),
            special: None,
            odd: None,
        }
    }

    /// A batch of `segs` of timeline `tli`; returns its index.
    fn segments(&mut self, tli: u32, segs: &[u64]) -> usize {
        let mut batch = Batch::default();
        for &segno in segs {
            let fact = SegmentFact {
                tli,
                segno,
                page_tli: tli,
                digest: digest_of(&format!("segment {} {tli} {segno}", self.seed)),
                mtime_ms: T0 + i64::try_from(segno).unwrap(),
                batch: 0,
            };
            assert!(batch.segment(self.seg_size, fact));
        }
        self.batches.push(batch);
        self.batches.len() - 1
    }

    /// Puts the `.backup` file of a base into the batch with its first segment.
    fn end(&mut self, end: BackupEndFact) {
        let segno = segno_of(end.start_lsn, self.seg_size);
        let with_it = |b: &Batch| {
            b.segments
                .iter()
                .any(|s| (s.tli, s.segno) == (end.start_tli, segno))
                && !b.files.contains_key(&end.name)
        };
        let at = self.batches.iter().position(with_it).unwrap_or_else(|| {
            self.batches.push(Batch::default());
            self.batches.len() - 1
        });
        assert!(self.batches[at].end(end));
    }

    /// A complete base that starts at `start` and arrives after those there are, with its
    /// `.backup` file.
    fn base(&mut self, start: Lsn, tli: u32, time_ms: i64) -> usize {
        self.bases.push(Base {
            fact: BaseFact {
                id: 0,
                start_lsn: start,
                start_tli: tli,
                checkpoint_lsn: Lsn(start.0 + 0x38),
                time_ms,
                complete: true,
            },
            round: 0,
            id: String::new(),
        });
        self.end(BackupEndFact {
            name: backup_file_name(tli, start, self.seg_size),
            digest: digest_of(&format!("backup {} {tli} {}", self.seed, start.0)),
            start_lsn: start,
            start_tli: tli,
            stop_lsn: Lsn(start.0 + 0x200),
            stop_tli: tli,
            stop_time_ms: Some(time_ms + 1000),
            batch: 0,
        });
        self.bases.len() - 1
    }

    /// The first position of a base that starts inside segment `segno`.
    fn inside(&self, segno: u64) -> Lsn {
        Lsn(seg_start(segno, self.seg_size).unwrap().0 + 0x28)
    }

    fn special_id(&self) -> Option<&str> {
        self.special.map(|at| self.bases[at].id.as_str())
    }

    /// Whether the server cannot say what the stream needs, so nothing of its WAL may go.
    fn silent(&self, manifests: &BTreeSet<String>) -> bool {
        match self.state {
            Some(HolderState::Unsigned | HolderState::NoLabel) => {
                self.special_id().is_some_and(|id| manifests.contains(id))
            }
            Some(HolderState::TwoSizes) => self.bases.iter().any(|b| manifests.contains(&b.id)),
            _ => false,
        }
    }

    /// The segment the oldest base in the bucket starts in.
    fn boundary(&self, manifests: &BTreeSet<String>, without: Option<&str>) -> Option<u64> {
        self.bases
            .iter()
            .filter(|b| manifests.contains(&b.id) && Some(b.id.as_str()) != without)
            .map(|b| segno_of(b.fact.start_lsn, self.seg_size))
            .min()
    }

    fn below(&self, manifests: &BTreeSet<String>, boundary: u64) -> BTreeSet<String> {
        self.batches
            .iter()
            .filter(|b| manifests.contains(&b.id) && b.below(self.seg_size, boundary))
            .map(|b| b.id.clone())
            .collect()
    }

    fn batch_ids(&self, manifests: &BTreeSet<String>) -> BTreeSet<String> {
        self.batches
            .iter()
            .filter(|b| manifests.contains(&b.id))
            .map(|b| b.id.clone())
            .collect()
    }

    /// Every restore the invariant asks about: to the end of the backup, on any line and on each
    /// one, and to the end of each line.
    fn targets(&self) -> Vec<(Option<u32>, Target)> {
        let lines: BTreeSet<u32> = self
            .batches
            .iter()
            .flat_map(|b| {
                let segments = b.segments.iter().map(|s| s.tli);
                segments.chain(b.histories.iter().map(|h| h.tli))
            })
            .chain(self.bases.iter().map(|b| b.fact.start_tli))
            .collect();
        let mut targets = vec![(None, Target::Immediate)];
        for tli in lines {
            targets.push((Some(tli), Target::Immediate));
            targets.push((Some(tli), Target::Latest { accept_gap: None }));
        }
        targets
    }

    /// The plans of every base whose manifest is there, each from that base alone and the batches
    /// that are there.
    fn seen(&self, manifests: &BTreeSet<String>) -> Seen {
        let mut facts = ChainFacts {
            seg_size: self.seg_size,
            ..ChainFacts::default()
        };
        for (at, b) in self.batches.iter().enumerate() {
            if !manifests.contains(&b.id) {
                continue;
            }
            let batch = u32::try_from(at).unwrap();
            facts.batches.push(BatchFact {
                id: batch,
                time_cap_ms: verified_at(at),
            });
            let segments = b.segments.iter().cloned();
            facts
                .segments
                .extend(segments.map(|s| SegmentFact { batch, ..s }));
            let histories = b.histories.iter().cloned();
            facts
                .histories
                .extend(histories.map(|h| HistoryFact { batch, ..h }));
            let ends = b.ends.iter().cloned();
            facts
                .backup_ends
                .extend(ends.map(|e| BackupEndFact { batch, ..e }));
        }
        let known: Vec<(u32, u64)> = facts.segments.iter().map(|s| (s.tli, s.segno)).collect();
        let targets = self.targets();
        let named = |files: &[(String, u32)]| {
            files
                .iter()
                .map(|(name, batch)| {
                    let batch = &self.batches[*batch as usize];
                    let digest = *blake3::hash(&batch.files[name]).as_bytes();
                    (name.clone(), digest, batch.id.clone())
                })
                .collect()
        };
        let mut plans = BTreeMap::new();
        for base in self.bases.iter().filter(|b| manifests.contains(&b.id)) {
            facts.bases = vec![base.fact.clone()];
            for (timeline, target) in &targets {
                let mut got = plan_target(&facts, &known, *timeline, target);
                if let Err(TargetRefusal::LatestBeforeGap(gap)) = &got {
                    let accept_gap = Some(gap.name.clone());
                    let target = Target::Latest { accept_gap };
                    got = plan_target(&facts, &known, *timeline, &target);
                }
                let Ok(plan) = got else { continue };
                let kind = match target {
                    Target::Immediate => "immediate",
                    _ => "latest",
                };
                plans.insert(
                    (base.id.clone(), format!("{kind} on {timeline:?}")),
                    Plan {
                        timeline: plan.timeline,
                        files: named(&plan.files),
                        histories: named(&plan.histories),
                    },
                );
            }
        }
        Seen {
            manifests: manifests.clone(),
            plans,
        }
    }
}

fn verified_at(batch: usize) -> i64 {
    T0 + (i64::try_from(batch).unwrap() + 1) * 3_600_000
}

/// The label of a base: what its `data/backup_label` holds.
fn label(stream: &Stream, at: usize) -> Vec<u8> {
    format!("label {} {at}", stream.seed).into_bytes()
}

/// The files of snapshots as the storage gives them now.
struct Files {
    reader: Reader<LocalFsStore>,
    read: HashMap<String, Result<BTreeMap<String, Vec<u8>>, String>>,
}

impl Files {
    async fn open(env: &Env) -> Files {
        let repo = Repository::open(&env.store, PASSWORD).await.unwrap();
        let store = LocalFsStore::new(env.pg.ts.local_repo_root("main"));
        let reader = Reader::open(store, repo.read_keys().duplicate(), repo.config()).unwrap();
        Files {
            reader,
            read: HashMap::new(),
        }
    }

    async fn walk(&mut self, id: &str) -> lodestore_format::Result<BTreeMap<String, Vec<u8>>> {
        let snapshot = self.reader.snapshot(&parse_hex32(id).unwrap()).await?;
        let root = snapshot.root_tree.as_slice().try_into().unwrap();
        let mut trees = vec![(String::new(), root)];
        let mut files = BTreeMap::new();
        while let Some((dir, tree)) = trees.pop() {
            let bytes = self.reader.read_blob(&tree, BLOB_TYPE_TREE).await?;
            for node in decode_tree(&bytes, None)? {
                let path = format!("{dir}{}", String::from_utf8_lossy(&node.name));
                if let Some(subtree) = node.subtrees.first() {
                    let subtree = subtree.as_slice().try_into().unwrap();
                    trees.push((format!("{path}/"), subtree));
                    continue;
                }
                let mut content = Vec::new();
                for blob in &node.content {
                    let blob = blob.as_slice().try_into().unwrap();
                    let data = lodestore_format::crypto::BLOB_TYPE_DATA;
                    content.extend(self.reader.read_blob(&blob, data).await?);
                }
                files.insert(path, content);
            }
        }
        Ok(files)
    }

    /// `None` when the file of the snapshot reads and has `digest`.
    async fn wrong(&mut self, snapshot: &str, path: &str, digest: [u8; 32]) -> Option<String> {
        if !self.read.contains_key(snapshot) {
            let files = self.walk(snapshot).await.map_err(|e| e.to_string());
            self.read.insert(snapshot.to_owned(), files);
        }
        let why = match &self.read[snapshot] {
            Err(error) => error.clone(),
            Ok(files) => match files.get(path) {
                None => "no such file".to_owned(),
                Some(content) if *blake3::hash(content).as_bytes() == digest => return None,
                Some(_) => "other contents".to_owned(),
            },
        };
        Some(format!("unreadable: {path} of snapshot {snapshot}: {why}"))
    }
}

/// What a restore lost between `before` and `after`: a plan of a base that is still there, a file
/// of a plan or of a base in the storage, or a `.history` file.
async fn lost(files: &mut Files, stream: &Stream, before: &Seen, after: &Seen) -> Vec<String> {
    let mut out = Vec::new();
    for (key, plan) in &before.plans {
        if !after.manifests.contains(&key.0) || after.plans.get(key) == Some(plan) {
            continue;
        }
        out.push(format!(
            "plan lost: base {} {}: before {plan:?}, after {:?}",
            key.0,
            key.1,
            after.plans.get(key)
        ));
    }
    for (at, base) in stream.bases.iter().enumerate() {
        if after.manifests.contains(&base.id) {
            let digest = *blake3::hash(&label(stream, at)).as_bytes();
            out.extend(files.wrong(&base.id, "data/backup_label", digest).await);
        }
    }
    for plan in after.plans.values() {
        for (name, digest, snapshot) in plan.files.iter().chain(&plan.histories) {
            let path = format!("wal/{name}");
            out.extend(files.wrong(snapshot, &path, *digest).await);
        }
    }
    for batch in &stream.batches {
        if batch.histories.is_empty() || !before.manifests.contains(&batch.id) {
            continue;
        }
        if !after.manifests.contains(&batch.id) {
            out.push(format!("history gone: batch {}", batch.id));
            continue;
        }
        for history in &batch.histories {
            let path = format!("wal/{:08X}.history", history.tli);
            out.extend(files.wrong(&batch.id, &path, history.digest).await);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The invariant of one pass: nothing a restore needs is lost, and the batches that went are
/// those below the oldest base that is left, none while the server cannot know.
async fn violations(
    files: &mut Files,
    stream: &Stream,
    before: &Seen,
    after: &Seen,
) -> Vec<String> {
    let mut out = lost(files, stream, before, after).await;
    let had = stream.batch_ids(&before.manifests);
    let has = stream.batch_ids(&after.manifests);
    let gone: BTreeSet<String> = had.difference(&has).cloned().collect();
    let expected = match stream.boundary(&after.manifests, None) {
        Some(boundary) if !stream.silent(&after.manifests) => {
            stream.below(&before.manifests, boundary)
        }
        _ => BTreeSet::new(),
    };
    if gone != expected {
        out.push(format!(
            "batches gone that should stay: {:?}; still there that should be gone: {:?}",
            gone.difference(&expected).collect::<Vec<_>>(),
            expected.difference(&gone).collect::<Vec<_>>()
        ));
    }
    out
}

async fn in_bucket(store: &LocalFsStore) -> BTreeSet<String> {
    store
        .list("snapshots/")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.key.trim_start_matches("snapshots/").to_owned())
        .collect()
}

async fn sql(env: &Env, statement: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
    for value in binds {
        query = query.bind(value.to_string());
    }
    query.execute(&env.pg.ts.state().db.pool).await.unwrap();
}

/// A catalog row of a signed snapshot, received just now.
async fn row(env: &Env, host: &str, id: &str, source: &str, time_ms: i64, received_at: i64) {
    let (ts, repo) = (&env.pg.ts, &env.pg.repo);
    snapshot_row(ts, repo, host, id, source, time_ms).await;
    sqlx::query("UPDATE snapshots SET received_at = $1 WHERE id = $2")
        .bind(received_at)
        .bind(id)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn facts(env: &Env, host: &str, id: &str, verified: i64, derived: Derived) {
    let (state, repo) = (env.pg.ts.state(), &env.pg.repo);
    pg_chain::store_facts(state, repo, host, id, verified, &derived)
        .await
        .unwrap();
}

fn wal_facts(sysid: u64, seg_size: u64, batch: &Batch) -> Derived {
    let file = |name: String, kind, tli, segno, digest| WalFile {
        name,
        kind,
        tli,
        segno,
        size: seg_size,
        mtime_ms: Some(T0),
        digest,
        page_tli: None,
    };
    let segments = batch.segments.iter().map(|s| {
        let name = walfile_name(s.tli, s.segno, seg_size);
        WalFile {
            mtime_ms: Some(s.mtime_ms),
            page_tli: (s.page_tli != 0).then_some(s.page_tli),
            ..file(name, FileKind::Segment, s.tli, Some(s.segno), s.digest)
        }
    });
    let histories = batch.histories.iter().map(|h| {
        let name = format!("{:08X}.history", h.tli);
        file(name, FileKind::History, h.tli, None, h.digest)
    });
    let ends = batch.ends.iter().map(|e| {
        let segno = Some(segno_of(e.start_lsn, seg_size));
        let name = e.name.clone();
        file(name, FileKind::Backup, e.start_tli, segno, e.digest)
    });
    Derived::Wal(WalFacts {
        sysid,
        files: segments.chain(histories).chain(ends).collect(),
        histories: batch
            .histories
            .iter()
            .map(|h| HistoryRow {
                tli: h.tli,
                digest: h.digest,
                entries: h.entries.clone(),
            })
            .collect(),
        backups: batch
            .ends
            .iter()
            .map(|e| BackupRow {
                name: e.name.clone(),
                digest: e.digest,
                start_lsn: e.start_lsn,
                start_tli: e.start_tli,
                stop_lsn: e.stop_lsn,
                stop_tli: e.stop_tli,
                stop_time_ms: e.stop_time_ms,
            })
            .collect(),
    })
}

/// Writes what of `stream` arrives in `round` into the bucket and the catalog, as verified jobs
/// leave it; the special base gets its state.
async fn commit(env: &Env, stream: &mut Stream, round: usize) {
    let repo = Repository::open(&env.store, PASSWORD).await.unwrap();
    let keys = repo.read_keys().write_keys(repo.config_hash());
    let mut writer = Writer::new(&env.store, keys, repo.config()).await.unwrap();
    let (host, sysid, seg_size) = (stream.host.clone(), stream.sysid, stream.seg_size);
    let state = env.pg.ts.state();
    let wal = format!("postgres-wal/{sysid}");
    let cluster = format!("postgres-cluster/{sysid}");

    for (at, batch) in stream.batches.iter_mut().enumerate() {
        if batch.round != round {
            continue;
        }
        let items = batch
            .files
            .iter()
            .map(|(name, content)| Item::File(name.clone(), content.clone()))
            .collect();
        let root = put(&mut writer, &[Item::Dir("wal".into(), items)]);
        let paths = vec![b"/".to_vec()];
        batch.id = hex32(&writer.commit_snapshot_raw(root, paths).await.unwrap());
        row(env, &host, &batch.id, &wal, T0, now_ms()).await;
        let derived = wal_facts(sysid, seg_size, batch);
        facts(env, &host, &batch.id, verified_at(at), derived).await;
    }

    let arrived = now_ms() - 60_000;
    for at in 0..stream.bases.len() {
        if stream.bases[at].round != round {
            continue;
        }
        let special = stream.state.filter(|_| stream.special == Some(at));
        let fact = stream.bases[at].fact.clone();
        let root = put(&mut writer, &base_tree(&label(stream, at)));
        let source = pb::Source {
            key: cluster.clone(),
            meta: vec![pb::SourceMeta {
                key: "server_version".into(),
                value: "16.4".into(),
            }],
        };
        let paths = vec![b"/".to_vec()];
        let mut id = writer
            .commit_snapshot_raw_with(root, paths.clone(), Some(source.clone()))
            .await
            .unwrap();
        if special == Some(HolderState::Unsigned) {
            // the manifest names the host as the agent's would, and no job stands behind it
            let root_dir = env.pg.ts.local_repo_root("main");
            std::fs::remove_file(root_dir.join(snapshot_object_key(&id))).unwrap();
            let snapshot = pb::Snapshot {
                hostname: b"elsewhere".to_vec(),
                agent_id: host.clone().into_bytes(),
                paths,
                root_tree: root.to_vec(),
                source: Some(source),
                ..Default::default()
            };
            let keys = repo.read_keys();
            let public = keys.hpke_public_key();
            let sealed = seal_snapshot(&snapshot, public, keys.repo_id(), &mut Entropy::os());
            let (unsigned, bytes) = sealed.unwrap();
            put_named(&env.store, &snapshot_object_key(&unsigned), bytes)
                .await
                .unwrap();
            id = unsigned;
        }
        let id = hex32(&id);
        stream.bases[at].id.clone_from(&id);
        if special == Some(HolderState::Unsigned) {
            continue;
        }
        let received = arrived + i64::try_from(at).unwrap();
        row(env, &host, &id, &cluster, fact.time_ms, received).await;
        if special == Some(HolderState::NoLabel) {
            continue;
        }
        let derived = Derived::Base(BaseFacts {
            sysid,
            start_lsn: fact.start_lsn,
            start_tli: fact.start_tli,
            checkpoint_lsn: fact.checkpoint_lsn,
            label_time_ms: Some(fact.time_ms),
            complete: fact.complete,
        });
        facts(env, &host, &id, T0 + 1000 * DAY, derived).await;
        match special {
            Some(HolderState::FailedCheck) => {
                sqlx::query(
                    "INSERT INTO jobs (id, host_id, source, source_ref, state, verify_state, \
                     spec, queued_at, kind, snapshot_id) \
                     VALUES ($1, $2, 'files', $3, 'succeeded', 'failed', $4, 0, 'backup', $5)",
                )
                .bind(format!("check-{}", stream.seed))
                .bind(&host)
                .bind(&cluster)
                .bind(Vec::<u8>::new())
                .bind(&id)
                .execute(&state.db.pool)
                .await
                .unwrap();
            }
            Some(HolderState::Suspicious) => {
                let update = "UPDATE snapshots SET suspicious = 1 WHERE id = $1";
                sql(env, update, &[&id]).await;
            }
            Some(HolderState::OtherPolicy) => {
                let update = "UPDATE snapshots SET policy_name = 'other' WHERE id = $1";
                sql(env, update, &[&id]).await;
            }
            Some(HolderState::Refused) => {
                bury(state, &env.pg.repo, &id, "the storage refused")
                    .await
                    .unwrap();
            }
            _ => {}
        }
    }

    if stream.state == Some(HolderState::TwoSizes) && round == 0 {
        let other = if seg_size == 1 << 20 {
            1 << 24
        } else {
            1 << 20
        };
        let mut batch = Batch::default();
        let fact = SegmentFact {
            tli: 1,
            segno: 1,
            page_tli: 1,
            digest: digest_of(&format!("odd {}", stream.seed)),
            mtime_ms: T0,
            batch: 0,
        };
        assert!(batch.segment(other, fact));
        let items = batch
            .files
            .iter()
            .map(|(name, content)| Item::File(name.clone(), content.clone()))
            .collect();
        let root = put(&mut writer, &[Item::Dir("wal".into(), items)]);
        let paths = vec![b"/".to_vec()];
        let id = hex32(&writer.commit_snapshot_raw(root, paths).await.unwrap());
        row(env, &host, &id, &wal, T0, now_ms()).await;
        // checked last, so the size of the stream stays that of the others
        let derived = wal_facts(sysid, other, &batch);
        facts(env, &host, &id, T0 + 1000 * DAY, derived).await;
        stream.odd = Some(id);
    }
}

/// Moves the whole history up by `segments`.
fn shifted(hostile: &mut ChainFacts, segments: u64) {
    let by = segments * hostile.seg_size;
    let up = |lsn: &mut Lsn| lsn.0 += by;
    for s in &mut hostile.segments {
        s.segno += segments;
    }
    for entry in hostile.histories.iter_mut().flat_map(|h| &mut h.entries) {
        up(&mut entry.switch_lsn);
    }
    for b in &mut hostile.bases {
        up(&mut b.start_lsn);
        up(&mut b.checkpoint_lsn);
    }
    let seg_size = hostile.seg_size;
    for e in &mut hostile.backup_ends {
        up(&mut e.start_lsn);
        up(&mut e.stop_lsn);
        e.name = backup_file_name(e.start_tli, e.start_lsn, seg_size);
    }
}

/// The lowest segment anything of a history names.
fn lowest(facts: &ChainFacts) -> u64 {
    let of = |lsn: Lsn| segno_of(lsn, facts.seg_size);
    let segments = facts.segments.iter().map(|s| s.segno);
    let bases = facts.bases.iter().map(|b| of(b.start_lsn));
    let ends = facts.backup_ends.iter().map(|e| of(e.start_lsn));
    let entries = facts.histories.iter().flat_map(|h| &h.entries);
    let forks = entries.map(|e| of(e.switch_lsn));
    segments
        .chain(bases)
        .chain(ends)
        .chain(forks)
        .min()
        .unwrap()
}

/// Cuts a history into batches as an archiver does, a run of segments of one line in each; every
/// fifth also holds a segment of another, mostly of another line.
fn lay_out(facts: &ChainFacts, r: &mut Rng) -> Vec<Batch> {
    let seg_size = facts.seg_size;
    let mut segments = facts.segments.clone();
    segments.sort_by_key(|s| (s.tli, s.segno, s.digest));
    let mut primaries: Vec<SegmentFact> = Vec::new();
    let mut copies = Vec::new();
    for s in segments {
        let again = primaries
            .last()
            .is_some_and(|p| (p.tli, p.segno) == (s.tli, s.segno));
        if again {
            copies.push(s);
        } else {
            primaries.push(s);
        }
    }

    let mut batches: Vec<Batch> = Vec::new();
    let mut rest = primaries.iter().peekable();
    while rest.peek().is_some() {
        let mut batch = Batch::default();
        for _ in 0..=r.below(4) {
            let next = rest.next_if(|s| {
                batch
                    .segments
                    .last()
                    .is_none_or(|p| p.tli == s.tli && p.segno + 1 == s.segno)
            });
            let Some(s) = next else { break };
            assert!(batch.segment(seg_size, s.clone()));
        }
        batches.push(batch);
    }

    for batch in batches.iter_mut().skip(4).step_by(5) {
        let line = batch.segments[0].tli;
        let free = |s: &&SegmentFact| {
            let name = walfile_name(s.tli, s.segno, seg_size);
            !batch.files.contains_key(&name)
        };
        let mut others: Vec<&SegmentFact> = primaries.iter().filter(free).collect();
        if others.iter().any(|s| s.tli != line) {
            others.retain(|s| s.tli != line);
        }
        if !others.is_empty() {
            assert!(batch.segment(seg_size, others[r.below(others.len())].clone()));
        }
    }

    // into the first batch from a random one on that takes it, else one of its own
    let mut place = |batches: &mut Vec<Batch>, put: &dyn Fn(&mut Batch) -> bool| {
        let from = r.below(batches.len());
        let n = batches.len();
        if (0..n).any(|i| put(&mut batches[(from + i) % n])) {
            return;
        }
        let mut batch = Batch::default();
        assert!(put(&mut batch));
        batches.push(batch);
    };
    for copy in copies {
        place(&mut batches, &|b| b.segment(seg_size, copy.clone()));
    }
    for (at, history) in facts.histories.iter().enumerate() {
        if at % 4 == 3 {
            place(&mut batches, &|b| b.history(history.clone()));
        } else {
            let mut batch = Batch::default();
            assert!(batch.history(history.clone()));
            batches.push(batch);
        }
    }
    batches
}

/// The stream of a seed: a hostile history moved up and cut into batches, two batches below
/// everything, and a special base in the state the seed names. The special base of the first
/// eight seeds starts below the others, so their state alone holds the WAL.
fn generate(seed: u64) -> Stream {
    let mut hostile = chain_from_seed(seed);
    bend_lines(&mut hostile, seed);
    let mut history = hostile.facts;
    let seg_size = history.seg_size;
    let mut r = Rng(seed ^ 0x57A1_57A1_57A1_57A1);
    let low = lowest(&history);
    // even seeds move by eight segments, odd ones so that the history crosses an xlogid
    let shift = if seed.is_multiple_of(2) {
        8
    } else {
        (1 << 32) / seg_size - 2 - low
    };
    shifted(&mut history, shift);
    let low = low + shift;

    let mut stream = Stream::new(seed, &format!("host-{seed:02}"), SYSID + seed, seg_size);
    stream.state = Some(STATES[usize::try_from(seed % 8).unwrap()]);
    stream.batches = lay_out(&history, &mut r);
    let cut = stream.batches.len();

    let constructed = seed < 8;
    let hostile_bases = history.bases.len();
    for fact in &history.bases {
        stream.bases.push(Base {
            fact: fact.clone(),
            round: 0,
            id: String::new(),
        });
    }
    for end in &history.backup_ends {
        stream.end(end.clone());
    }
    // the human who forgets a base of every third stream leaves another behind
    let others = if seed.is_multiple_of(3) { 2 } else { 1 };
    let wanted = others + usize::from(!constructed);
    // At least one more starts at the top of the history: once the bases below it are gone, most
    // of the hostile WAL is free.
    let mut top: Vec<(u64, u32)> = history.segments.iter().map(|s| (s.segno, s.tli)).collect();
    top.sort_unstable();
    top.dedup();
    for n in hostile_bases..wanted.max(hostile_bases + 1) {
        let (segno, tli) = top.pop().unwrap_or((low + 1, 1));
        let time = T0 + i64::try_from(n).unwrap() * 1000 + DAY;
        stream.base(stream.inside(segno), tli, time);
    }
    let mut special = if constructed {
        0
    } else {
        r.below(stream.bases.len())
    };
    let special_batches = stream.batches.len();
    for batch in &mut stream.batches {
        batch.hostile = true;
    }
    // Hostile bases seldom restore, and the rules never forget one that does not: the others get
    // four old bases that do, in the two segments below their history, for the rules to forget.
    if !constructed {
        for segno in [low - 2, low - 1] {
            stream.segments(1, &[segno]);
        }
        for (nth, segno) in [low - 2, low - 2, low - 1, low - 1].into_iter().enumerate() {
            let nth = i64::try_from(nth).unwrap();
            let start = Lsn(stream.inside(segno).0 + 8 * nth.unsigned_abs());
            let at = stream.base(start, 1, T0 - 100 + nth);
            let base = stream.bases.remove(at);
            stream.bases.insert(nth.unsigned_abs() as usize, base);
        }
        special += 4;
    }
    if constructed {
        stream.segments(1, &[low - 2]);
        let at = stream.base(stream.inside(low - 2), 1, T0 - 1);
        let base = stream.bases.remove(at);
        stream.bases.insert(special, base);
        stream.segments(1, &[low - 1]);
    }
    stream.special = Some(special);
    for segs in [[low - 6, low - 5], [low - 4, low - 3]] {
        let at = stream.segments(1, &segs);
        stream.batches[at].low = true;
    }

    // the batches arrive as the archive grows
    let mut order: Vec<usize> = (0..special_batches)
        .filter(|&at| at < cut || !stream.batches[at].segments.is_empty())
        .collect();
    order.sort_by_key(|&at| {
        let last = stream.batches[at].last_segno(seg_size);
        (last.unwrap_or(low + r.below(12) as u64), at)
    });
    for (n, &at) in order.iter().enumerate() {
        stream.batches[at].round = n * ROUNDS / order.len();
    }
    let n = stream.bases.len() - 1;
    let rest = (0..stream.bases.len()).filter(|&at| at != special);
    for (nth, at) in rest.enumerate() {
        stream.bases[at].round = if seed.is_multiple_of(3) && nth < 2 {
            0
        } else {
            nth * ROUNDS / n
        };
    }
    stream
}

/// What a run of the driver does where retention and cleanup go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    Real,
    /// Forgets the WAL below the newest base.
    NewestBase,
    /// Forgets also the batch that ends in the first segment of the oldest base.
    NotAbove,
    /// Takes the bases that hold the WAL from the chain, which leaves out those a restore plan
    /// does not take.
    ChainHolders,
}

#[derive(Debug, Default)]
struct Report {
    violations: Vec<String>,
    bases: usize,
    bases_by_retention: usize,
    bases_by_hand: usize,
    wal: usize,
    hostile_wal: usize,
    packs: usize,
    plans: usize,
    /// The bases that gave a plan at some time.
    planned: BTreeSet<String>,
    /// The seeds where the state of the special base alone kept WAL.
    at_stake: BTreeMap<HolderState, BTreeSet<u64>>,
}

fn policy(name: &str, keep_last: u64) -> BackupPolicy {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: test\n  \
         paths:\n    - /data\n  retention:\n    keepLast: {keep_last}\n"
    );
    parse_yaml(&yaml).unwrap()
}

async fn retain(env: &Env, stream: &Stream, name: &str, keep_last: u64) -> u64 {
    let policy = policy(name, keep_last);
    run_for_pair(env.pg.ts.state(), &policy, &stream.host, "no-job")
        .await
        .unwrap()
        .forgot
}

/// The host of the stand may take part in cleanup, which is on.
async fn allow_cleanup(env: &Env) {
    set_capabilities(&env.pg.ts, &env.pg.host, CAPS).await;
    enable(&env.pg.ts, &env.api, &env.pg.repo).await;
}

/// One whole cleanup cycle past its pause; returns how many packs it deleted.
async fn cleanup(env: &Env) -> usize {
    let ts = &env.pg.ts;
    let before: BTreeSet<String> = pack_listing(&env.store).await.into_iter().collect();
    age_packs(&ts.local_repo_root("main"));
    let cycle = start_cycle(&env.api, &env.pg.repo).await;
    let settled = wait_until(WAIT, || async {
        let state = cycle_state(ts, &cycle).await.0;
        ["waiting", "done", "failed", "aborted"].contains(&state.as_str())
    });
    assert!(settled.await, "{:?}", cycle_state(ts, &cycle).await);
    if cycle_state(ts, &cycle).await.0 == "waiting" {
        let later = after_pause(ts, &cycle).await;
        // a scheduled check of the repository may be running: deletion waits for it to end
        let done = wait_until(WAIT, || async {
            steps(ts, &cycle, later).await == StepOutcome::Finished(GcState::Done)
        });
        assert!(done.await, "{:?}", cycle_state(ts, &cycle).await);
    }
    let (state, _, error) = cycle_state(ts, &cycle).await;
    assert_eq!(state, "done", "{error:?}");
    let after: BTreeSet<String> = pack_listing(&env.store).await.into_iter().collect();
    before.difference(&after).count()
}

/// Forgets batches by a wrong boundary, manifests and rows.
async fn broken(env: &Env, stream: &Stream, manifests: &BTreeSet<String>, pass: Pass) {
    let state = env.pg.ts.state();
    let (repo, seg_size) = (&env.pg.repo, stream.seg_size);
    let starts = stream
        .bases
        .iter()
        .filter(|b| manifests.contains(&b.id))
        .map(|b| segno_of(b.fact.start_lsn, seg_size));
    let boundary = match pass {
        Pass::Real => unreachable!("the server forgets then"),
        Pass::NewestBase => starts.max(),
        Pass::NotAbove => starts.min().map(|segno| segno + 1),
        Pass::ChainHolders => {
            let (chain, _) = pg_chain::load_chain(state, repo, &stream.host, stream.sysid)
                .await
                .unwrap();
            let starts = chain.bases.iter().map(|b| segno_of(b.start_lsn, seg_size));
            starts.min()
        }
    };
    let Some(boundary) = boundary else { return };
    let root = env.pg.ts.local_repo_root("main");
    for id in stream.below(manifests, boundary) {
        let key = snapshot_object_key(&parse_hex32(&id).unwrap());
        std::fs::remove_file(root.join(key)).unwrap();
        let mut tx = state.db.pool.begin().await.unwrap();
        sqlx::query("DELETE FROM snapshots WHERE id = $1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap();
        pg_chain::drop_facts(&mut tx, repo, &id).await.unwrap();
        tx.commit().await.unwrap();
    }
}

/// Whether the special base of `stream` kept WAL that would have gone without it, or a silent
/// stream kept WAL that lies below every base.
fn at_stake(stream: &Stream, before: &Seen, after: &Seen) -> bool {
    let held = if stream.state == Some(HolderState::TwoSizes) {
        match stream.boundary(&after.manifests, None) {
            Some(boundary) => stream.below(&after.manifests, boundary),
            None => return false,
        }
    } else {
        let Some(special) = stream.special_id() else {
            return false;
        };
        let Some(boundary) = stream.boundary(&after.manifests, Some(special)) else {
            return false;
        };
        let without = stream.below(&after.manifests, boundary);
        before
            .plans
            .iter()
            .filter(|((base, _), _)| base == special && after.manifests.contains(special))
            .flat_map(|(_, plan)| &plan.files)
            .map(|(_, _, snapshot)| snapshot.clone())
            .filter(|snapshot| without.contains(snapshot))
            .collect()
    };
    !held.is_empty()
}

/// What the server itself says holds the WAL of each stream after the rounds.
async fn holds(env: &Env, streams: &[Stream]) {
    let manifests = in_bucket(&env.store).await;
    for stream in streams {
        let state = stream.state.unwrap();
        let special = stream.special_id().unwrap();
        let case = format!("seed {} {state:?}", stream.seed);
        let (hold, _) = settled_hold(
            env.pg.ts.state(),
            &env.pg.repo,
            &stream.host,
            stream.sysid,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        if state != HolderState::TwoSizes {
            assert!(manifests.contains(special), "{case}: the special base left");
        }
        match state {
            HolderState::Unsigned | HolderState::NoLabel => {
                let unread = WalHold::Unknown {
                    why: WalUnknown::LabelUnread,
                    snapshot: Some(special.to_owned()),
                };
                assert_eq!(hold, unread, "{case}");
            }
            HolderState::TwoSizes => {
                let sizes = WalHold::Unknown {
                    why: WalUnknown::SegmentSizes,
                    snapshot: None,
                };
                assert_eq!(hold, sizes, "{case}");
            }
            _ => {
                let WalHold::From { base, .. } = hold else {
                    panic!("{case}: {hold:?}");
                };
                if stream.seed < 8 {
                    assert_eq!(base, special, "{case}");
                }
            }
        }
    }
}

/// The human lets the special base go: the storage deletes the refused one at the next try.
async fn remove_special(env: &Env, stream: &Stream) {
    let state = env.pg.ts.state();
    let special = stream.special_id().unwrap();
    let case = format!("seed {} {:?}", stream.seed, stream.state);
    match stream.state.unwrap() {
        HolderState::TwoSizes => {}
        HolderState::Refused => {
            // long enough ago to be tried again
            let update = "UPDATE snapshot_tombstones SET forgotten_at = 1000 WHERE id = $1";
            sql(env, update, &[special]).await;
            sync_repository(state, &env.pg.repo).await.unwrap();
            let left = sqlx::query("SELECT id FROM snapshot_tombstones WHERE id = $1")
                .bind(special)
                .fetch_optional(&state.db.pool)
                .await
                .unwrap();
            assert!(left.is_none(), "{case}");
            assert!(!in_bucket(&env.store).await.contains(special), "{case}");
        }
        _ => {
            let outcome = forget_snapshot(state, &env.pg.repo, special).await.unwrap();
            assert_eq!(outcome, ForgetOutcome::Deleted, "{case}");
        }
    }
}

/// A human forgets the bases that start lowest: half of them, or all but one. Returns their ids.
async fn climb(
    env: &Env,
    stream: &Stream,
    manifests: &BTreeSet<String>,
    all_but_one: bool,
) -> Vec<String> {
    let mut there: Vec<&Base> = stream
        .bases
        .iter()
        .filter(|b| manifests.contains(&b.id))
        .collect();
    there.sort_by_key(|b| b.fact.start_lsn);
    let n = if all_but_one {
        there.len().saturating_sub(1)
    } else {
        there.len() / 2
    };
    let mut gone = Vec::new();
    for base in &there[..n] {
        let outcome = forget_snapshot(env.pg.ts.state(), &env.pg.repo, &base.id)
            .await
            .unwrap();
        assert_eq!(outcome, ForgetOutcome::Deleted, "seed {}", stream.seed);
        gone.push(base.id.clone());
    }
    gone
}

/// Every stream in one repository, round by round: more arrives, the rules and the pass run, one
/// cleanup cycle serves them all, and every stream is held to the invariant. After the rounds the
/// bases go step by step, the special ones first. A broken pass stops at its first violation.
async fn drive(backend: &Backend, pass: Pass) -> Report {
    let env = env(backend).await;
    let mut streams: Vec<Stream> = SEEDS.map(generate).collect();
    for stream in &streams {
        seed_agent(&env.pg.ts, &env.pg.repo, &stream.host, CAPS).await;
    }
    allow_cleanup(&env).await;
    let mut report = Report::default();

    for round in 0..STEPS {
        if round < ROUNDS {
            for stream in &mut streams {
                commit(&env, stream, round).await;
            }
        } else if round == ROUNDS && pass == Pass::Real {
            holds(&env, &streams).await;
        }
        for stream in &streams {
            if stream.state == Some(HolderState::Quarantined) && round < ROUNDS {
                // cleanup lifts an exclusion its own walk does not confirm
                sql(
                    &env,
                    "INSERT INTO gc_quarantine (repository_id, snapshot_id, object_key, reason, \
                     confirmable, detected_at) VALUES ($1, $2, 'k', 'r', 0, 0) \
                     ON CONFLICT (repository_id, snapshot_id) DO NOTHING",
                    &[&env.pg.repo, stream.special_id().unwrap()],
                )
                .await;
            }
        }

        let manifests = in_bucket(&env.store).await;
        let before: Vec<Seen> = streams.iter().map(|s| s.seen(&manifests)).collect();
        if round == ROUNDS {
            for stream in &streams {
                remove_special(&env, stream).await;
            }
        }
        let mut by_hand = BTreeSet::new();
        if round > ROUNDS {
            for (stream, before) in streams.iter().zip(&before) {
                let all_but_one = round + 1 == STEPS;
                by_hand.extend(climb(&env, stream, &before.manifests, all_but_one).await);
            }
        }
        if round == 0 && pass == Pass::Real {
            for stream in streams.iter().filter(|s| s.seed.is_multiple_of(3)) {
                let normal = stream
                    .bases
                    .iter()
                    .enumerate()
                    .find(|(at, b)| Some(*at) != stream.special && b.round == 0)
                    .map(|(_, b)| &b.id)
                    .unwrap();
                let outcome = forget_snapshot(env.pg.ts.state(), &env.pg.repo, normal)
                    .await
                    .unwrap();
                assert_eq!(outcome, ForgetOutcome::Deleted, "seed {}", stream.seed);
                by_hand.insert(normal.clone());
            }
        }

        if pass == Pass::Real {
            for stream in &streams {
                let keep = 1 + stream.seed % 3;
                retain(&env, stream, "inst", keep).await;
                if stream.state == Some(HolderState::OtherPolicy) {
                    retain(&env, stream, "other", keep).await;
                }
            }
            report.packs += cleanup(&env).await;
        } else {
            for (stream, before) in streams.iter().zip(&before) {
                broken(&env, stream, &before.manifests, pass).await;
            }
        }

        let manifests = in_bucket(&env.store).await;
        let mut files = Files::open(&env).await;
        for (stream, before) in streams.iter().zip(&before) {
            let after = stream.seen(&manifests);
            let case = format!(
                "seed {} {:?} round {round}",
                stream.seed,
                stream.state.unwrap()
            );
            let found = violations(&mut files, stream, before, &after).await;
            report
                .violations
                .extend(found.into_iter().map(|v| format!("{case}: {v}")));

            report.plans += before.plans.len();
            report
                .planned
                .extend(before.plans.keys().map(|(base, _)| base.clone()));
            for base in stream
                .bases
                .iter()
                .filter(|b| before.manifests.contains(&b.id))
            {
                if !after.manifests.contains(&base.id) {
                    if by_hand.contains(&base.id) {
                        report.bases_by_hand += 1;
                    } else if round != ROUNDS || stream.special_id() != Some(&base.id) {
                        report.bases_by_retention += 1;
                    }
                }
            }
            for batch in &stream.batches {
                if before.manifests.contains(&batch.id) && !after.manifests.contains(&batch.id) {
                    report.wal += 1;
                    report.hostile_wal += usize::from(batch.hostile);
                }
            }
            if round < ROUNDS && at_stake(stream, before, &after) {
                let seeds = report.at_stake.entry(stream.state.unwrap()).or_default();
                seeds.insert(stream.seed);
            }
            if pass == Pass::Real {
                if let Some(odd) = &stream.odd {
                    assert!(after.manifests.contains(odd), "{case}: the odd batch left");
                }
                let low = stream.batches.iter().filter(|b| b.low);
                let there = low.filter(|b| after.manifests.contains(&b.id)).count();
                if round + 1 == ROUNDS {
                    // the two batches below everything left every stream that is not silent
                    let expected = if stream.silent(&after.manifests) {
                        2
                    } else {
                        0
                    };
                    assert_eq!(there, expected, "{case}");
                }
                if round == ROUNDS && stream.state != Some(HolderState::TwoSizes) {
                    assert_eq!(there, 0, "{case}");
                    if stream.seed < 8 {
                        // what only the special base held left with it
                        let held = stream.batches.iter().filter(|b| {
                            b.round == 0 && b.below(stream.seg_size, lowest_other(stream))
                        });
                        for batch in held {
                            assert!(!after.manifests.contains(&batch.id), "{case}");
                        }
                    }
                }
            }
        }
        if pass != Pass::Real && !report.violations.is_empty() {
            break;
        }
    }
    report.bases = streams.iter().map(|s| s.bases.len()).sum();
    env.pg.ts.stop().await;
    report
}

/// The segment the lowest base of `stream` but the special one starts in.
fn lowest_other(stream: &Stream) -> u64 {
    stream
        .bases
        .iter()
        .enumerate()
        .filter(|(at, _)| Some(*at) != stream.special)
        .map(|(_, b)| segno_of(b.fact.start_lsn, stream.seg_size))
        .min()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_props_kept_bases_stay_restorable() {
    for backend in backends() {
        let name = backend.name();
        let started = Instant::now();
        let report = drive(&backend, Pass::Real).await;
        assert!(
            report.violations.is_empty(),
            "[{name}] {}",
            report.violations.join("\n")
        );
        let at_stake: BTreeMap<_, _> = report
            .at_stake
            .iter()
            .map(|(state, seeds)| (state, seeds.len()))
            .collect();
        println!(
            "[{name}] {:?}: {} bases, {} never gave a plan, {} plans compared; forgotten: {} \
             bases by retention, {} by hand, {} WAL batches ({} of the hostile history); {} \
             packs deleted; streams where the state alone kept WAL: {at_stake:?}",
            started.elapsed(),
            report.bases,
            report.bases - report.planned.len(),
            report.plans,
            report.bases_by_retention,
            report.bases_by_hand,
            report.wal,
            report.hostile_wal,
            report.packs,
        );
        assert!(report.wal >= 30, "[{name}] {} WAL batches", report.wal);
        // fifteen streams or more sweep their histories up to the highest base
        assert!(report.hostile_wal >= 30, "[{name}] {}", report.hostile_wal);
        let bases = report.bases_by_retention + report.bases_by_hand;
        assert!(bases >= 8, "[{name}] {bases} bases");
        assert!(report.bases_by_retention > 0, "[{name}]");
        assert!(report.packs > 0, "[{name}]");
        for state in STATES {
            assert!(report.at_stake.contains_key(&state), "[{name}] {state:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_props_catch_a_broken_boundary() {
    for backend in backends() {
        let name = backend.name();
        for pass in [Pass::NewestBase, Pass::NotAbove, Pass::ChainHolders] {
            let report = drive(&backend, pass).await;
            let lost: Vec<&String> = report
                .violations
                .iter()
                .filter(|v| v.contains("plan lost"))
                .collect();
            assert!(!lost.is_empty(), "[{name}] {pass:?} goes unnoticed");
            let states: BTreeSet<&str> = lost.iter().filter_map(|v| v.split(' ').nth(2)).collect();
            println!(
                "[{name}] {pass:?}: {} violations, {} lost plans, in streams {states:?}, the \
                 first: {:.200}",
                report.violations.len(),
                lost.len(),
                lost[0]
            );
        }
    }
}

/// A hand-made stream of `host`, everything arriving at once.
fn hand(seed: u64, host: &str) -> Stream {
    Stream::new(seed, host, SYSID + seed, 16 << 20)
}

/// Commits a hand-made stream, runs the real pass and a cleanup, and requires the invariant and
/// that exactly the batches `gone` left.
async fn passes(env: &Env, mut stream: Stream, gone: &[usize], case: &str) {
    commit(env, &mut stream, 0).await;
    let before = stream.seen(&in_bucket(&env.store).await);
    for base in &stream.bases {
        let planned = before.plans.keys().any(|(id, _)| *id == base.id);
        assert!(planned, "{case}: a base without a plan");
    }
    retain(env, &stream, "inst", 100).await;
    cleanup(env).await;
    let after = stream.seen(&in_bucket(&env.store).await);
    let mut files = Files::open(env).await;
    let found = violations(&mut files, &stream, &before, &after).await;
    assert!(found.is_empty(), "{case}: {found:?}");
    let left = stream.batch_ids(&before.manifests);
    let left: BTreeSet<&String> = left.difference(&after.manifests).collect();
    let gone: BTreeSet<&String> = gone.iter().map(|&at| &stream.batches[at].id).collect();
    assert_eq!(left, gone, "{case}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_props_edges_of_the_boundary() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        allow_cleanup(&env).await;
        let stand = |seed: u64| {
            let host = format!("edge-{seed}");
            (hand(seed, &host), host)
        };
        let agent = async |host: &str| seed_agent(&env.pg.ts, &env.pg.repo, host, CAPS).await;

        let (mut stream, host) = stand(1);
        agent(&host).await;
        for segno in 1..=10 {
            stream.segments(1, &[segno]);
        }
        stream.base(stream.inside(9), 1, T0);
        stream.base(stream.inside(3), 1, T0 + 1);
        let case = format!("[{name}] a newer base lower down");
        passes(&env, stream, &[0, 1], &case).await;

        let (mut stream, host) = stand(2);
        agent(&host).await;
        for segno in 3..=6 {
            stream.segments(1, &[segno]);
        }
        let start = seg_start(5, stream.seg_size).unwrap();
        stream.base(start, 1, T0);
        let case = format!("[{name}] a start on the edge of a segment");
        passes(&env, stream, &[0, 1], &case).await;

        // 256 segments of 16 MiB make an xlogid: segment 255 ends in FF, 256 in 00
        for (seed, base, gone) in [(3, 256, &[0, 1][..]), (4, 255, &[0])] {
            let (mut stream, host) = stand(seed);
            agent(&host).await;
            for segno in 254..=257 {
                stream.segments(1, &[segno]);
            }
            assert!(walfile_name(1, 255, stream.seg_size).ends_with("00000000000000FF"));
            assert!(walfile_name(1, 256, stream.seg_size).ends_with("0000000100000000"));
            stream.base(stream.inside(base), 1, T0);
            let case = format!("[{name}] a start in segment {base}");
            passes(&env, stream, gone, &case).await;
        }

        let (mut stream, host) = stand(5);
        agent(&host).await;
        stream.segments(1, &[2]);
        let copy = stream.segments(1, &[2, 5]);
        stream.segments(1, &[3, 4]);
        stream.base(stream.inside(3), 1, T0);
        assert_eq!(copy, 1);
        let case = format!("[{name}] a segment on both sides of the boundary");
        passes(&env, stream, &[0], &case).await;
        env.pg.ts.stop().await;
    }
}

/// The stream of `db1`: a batch for each of segments 1 to 12 of timeline 1 and a base in each
/// segment of `bases`.
async fn archive(backend: &Backend, bases: &[u64]) -> (Env, Stream) {
    let env = env(backend).await;
    allow_cleanup(&env).await;
    let mut stream = Stream::new(0, &env.pg.host.id, SYSID, SEG);
    for segno in 1..=12 {
        stream.segments(1, &[segno]);
    }
    for &segno in bases {
        stream.base(stream.inside(segno), 1, T0 + i64::try_from(segno).unwrap());
    }
    commit(&env, &mut stream, 0).await;
    (env, stream)
}

async fn seen(env: &Env, stream: &Stream) -> Seen {
    stream.seen(&in_bucket(&env.store).await)
}

/// The pass over a stream taken apart, so that something can happen between its chunks.
struct Chunks {
    source: Arc<OpenRepository>,
    planned: Lsn,
    due: Vec<Vec<String>>,
}

impl Chunks {
    /// What `forget_wal` would take, `size` batches at a time.
    async fn of(env: &Env, size: usize) -> Chunks {
        let (state, repo) = (env.pg.ts.state(), &env.pg.repo);
        sync_repository(state, repo).await.unwrap();
        let plan = wal_plan(state, repo, &env.pg.host.id, SYSID, &BTreeSet::new())
            .await
            .unwrap();
        let WalHold::From { start_lsn, .. } = plan.hold else {
            panic!("{:?}", plan.hold);
        };
        Chunks {
            source: Arc::new(open_repository(state, repo).await.unwrap()),
            planned: start_lsn,
            due: plan.forget.chunks(size).map(<[String]>::to_vec).collect(),
        }
    }

    async fn run(&self, env: &Env, at: usize) -> WalChunk {
        forget_chunk(
            env.pg.ts.state(),
            &self.source,
            &env.pg.repo,
            &env.pg.host.id,
            SYSID,
            self.planned,
            &self.due[at],
        )
        .await
        .unwrap()
    }

    /// Runs the chunks of `range`, each of which has to delete all of its batches.
    async fn all(&self, env: &Env, range: std::ops::Range<usize>, case: &str) {
        for at in range {
            let chunk = self.run(env, at).await;
            assert!(chunk.stopped.is_none(), "{case}: {:?}", chunk.stopped);
            assert_eq!(chunk.forgot.len(), self.due[at].len(), "{case}");
        }
    }
}

/// The pass, run to its end.
async fn whole_pass(env: &Env, case: &str) -> usize {
    let (state, repo) = (env.pg.ts.state(), &env.pg.repo);
    let pass = forget_wal(state, repo, &env.pg.host.id, SYSID, None)
        .await
        .unwrap();
    assert_eq!(pass.stopped, None, "{case}");
    pass.forgot.len()
}

/// The invariant since `before`.
async fn holds_since(env: &Env, stream: &Stream, before: &Seen, case: &str) {
    let after = seen(env, stream).await;
    let found = violations(&mut Files::open(env).await, stream, before, &after).await;
    assert!(found.is_empty(), "{case}: {found:?}");
}

/// Every plan of `before` of a base that is left is still there and reads.
async fn still_reads(env: &Env, stream: &Stream, before: &Seen, case: &str) {
    let after = seen(env, stream).await;
    let found = lost(&mut Files::open(env).await, stream, before, &after).await;
    assert!(found.is_empty(), "{case}: {found:?}");
}

async fn reads_after_cleanup(env: &Env, stream: &Stream, before: &Seen, case: &str) {
    cleanup(env).await;
    still_reads(env, stream, before, case).await;
}

/// A base backup of the cluster is running, or `state` says its agent went away with it.
async fn base_job(env: &Env, state: &str) {
    sqlx::query("UPDATE agents SET last_seen_at = $1 WHERE id = $2")
        .bind(now_ms() + 3_600_000)
        .bind(&env.pg.host.id)
        .execute(&env.pg.ts.state().db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO jobs (id, host_id, source, source_ref, state, verify_state, spec, \
         queued_at, started_at, kind) \
         VALUES ('base-job', $1, 'files', $2, $3, '', $4, 0, $5, 'backup')",
    )
    .bind(&env.pg.host.id)
    .bind(format!("postgres-cluster/{SYSID}"))
    .bind(state)
    .bind(Vec::<u8>::new())
    .bind(now_ms())
    .execute(&env.pg.ts.state().db.pool)
    .await
    .unwrap();
}

/// A base backup starts after `point` chunks: the pass stops there, and every plan of `before`
/// still stands. Then the base of timeline `tli` that starts in segment `segno` is archived with
/// that segment, which makes `latest` on that line longer, and the job ends.
async fn base_during_the_pass(
    env: &Env,
    stream: &mut Stream,
    chunks: &Chunks,
    (point, job): (usize, &str),
    (tli, segno): (u32, u64),
    before: &Seen,
    case: &str,
) -> usize {
    chunks.all(env, 0..point, case).await;
    base_job(env, job).await;
    for at in point..chunks.due.len() {
        let chunk = chunks.run(env, at).await;
        assert!(chunk.forgot.is_empty(), "{case}");
        let reason = chunk.stopped.map(|stop| stop.reason).unwrap_or_default();
        assert!(reason.contains("running"), "{case}: {reason}");
    }
    still_reads(env, stream, before, case).await;
    let batch = stream.segments(tli, &[segno]);
    stream.batches[batch].round = 1;
    let base = stream.base(stream.inside(segno), tli, T0 + 100);
    stream.bases[base].round = 1;
    commit(env, stream, 1).await;
    let done = "UPDATE jobs SET state = 'succeeded' WHERE id = $1";
    sql(env, done, &["base-job"]).await;
    base
}

/// The new base has a plan to the end of its backup on its own line.
fn assert_plan(stream: &Stream, seen: &Seen, base: usize, case: &str) {
    let base = &stream.bases[base];
    let target = format!("immediate on Some({})", base.fact.start_tli);
    let key = (base.id.clone(), target);
    assert!(
        seen.plans.contains_key(&key),
        "{case}: no plan of the new base"
    );
}

async fn same_line(backend: &Backend) {
    for point in 0..=4 {
        let case = format!("[{}] a base on the line, at {point}", backend.name());
        let (env, mut stream) = archive(backend, &[9]).await;
        let before = seen(&env, &stream).await;
        let chunks = Chunks::of(&env, 2).await;
        assert_eq!(chunks.due.len(), 4, "{case}");
        let at = (point, "running");
        let new =
            base_during_the_pass(&env, &mut stream, &chunks, at, (1, 13), &before, &case).await;
        let arrived = seen(&env, &stream).await;
        assert_plan(&stream, &arrived, new, &case);
        assert_eq!(whole_pass(&env, &case).await, 8 - 2 * point, "{case}");
        holds_since(&env, &stream, &arrived, &case).await;
        reads_after_cleanup(&env, &stream, &arrived, &case).await;
        env.pg.ts.stop().await;
    }
}

/// Timeline 2 forked in segment 3 long ago; a standby of it takes a backup that starts below
/// the only base there is.
async fn lower_line(backend: &Backend) {
    let running = (0..=5).map(|point| (point, "running"));
    // the server lost the agent, and the backup goes on
    let lost = [0, 2, 5].map(|point| (point, "interrupted"));
    for (point, job) in running.chain(lost) {
        let name = backend.name();
        let case = format!("[{name}] a base on a lower line, at {point}, {job}");
        let (env, mut stream) = archive(backend, &[9]).await;
        let mut batch = Batch::default();
        assert!(batch.history(HistoryFact {
            tli: 2,
            digest: digest_of("history of timeline 2"),
            entries: vec![HistoryEntry {
                parent_tli: 1,
                switch_lsn: stream.inside(3),
                reason: "promoted".into(),
            }],
            batch: 0,
        }));
        stream.batches.push(batch);
        stream.segments(2, &[3]);
        stream.segments(2, &[4]);
        // the first twelve are committed already
        for batch in &mut stream.batches[..12] {
            batch.round = 2;
        }
        commit(&env, &mut stream, 0).await;
        let before = seen(&env, &stream).await;
        let chunks = Chunks::of(&env, 2).await;
        assert_eq!(chunks.due.len(), 5, "{case}");
        let at = (point, job);
        let new =
            base_during_the_pass(&env, &mut stream, &chunks, at, (2, 5), &before, &case).await;
        let arrived = seen(&env, &stream).await;
        assert_plan(&stream, &arrived, new, &case);
        // the boundary is at segment 5 now, below what went already
        whole_pass(&env, &case).await;
        reads_after_cleanup(&env, &stream, &arrived, &case).await;
        env.pg.ts.stop().await;
    }
}

/// A restore of the base at segment 5 is asked for between two chunks.
async fn queued_restore(backend: &Backend) {
    for point in 0..=4 {
        let case = format!("[{}] a restore queued at {point}", backend.name());
        let (env, stream) = archive(backend, &[5, 9]).await;
        let before = seen(&env, &stream).await;
        let chunks = Chunks::of(&env, 1).await;
        assert_eq!(chunks.due.len(), 4, "{case}");
        chunks.all(&env, 0..point, &case).await;
        let target = Lsn(stream.inside(8).0 + 0x100).to_string();
        let job = env
            .job(serde_json::json!({ "kind": "lsn", "lsn": target, "timeline": 1 }))
            .await;
        let plan = env.plan(&job).await;
        let planned: BTreeSet<&String> = plan.wal.iter().flat_map(|b| &b.files).collect();
        // from the older base to the end of the archive
        let wanted: Vec<String> = (5..=12).map(|s| walfile_name(1, s, SEG)).collect();
        assert!(planned.iter().copied().eq(&wanted), "{case}: {planned:?}");
        chunks.all(&env, point..4, &case).await;
        whole_pass(&env, &case).await;
        let got = env.read(&job).await;
        assert!(got.error.is_none() && got.last, "{case}: {got:?}");
        holds_since(&env, &stream, &before, &case).await;

        env.set_state(&job, "succeeded").await;
        cleanup(&env).await;
        let mut files = Files::open(&env).await;
        for part in &plan.wal {
            let batch = stream.batches.iter().find(|b| b.id == part.snapshot);
            for name in &part.files {
                let digest = *blake3::hash(&batch.unwrap().files[name]).as_bytes();
                let path = format!("wal/{name}");
                let wrong = files.wrong(&part.snapshot, &path, digest).await;
                assert_eq!(wrong, None, "{case}");
            }
        }
        env.pg.ts.stop().await;
    }
}

async fn interrupted(backend: &Backend) {
    for point in 0..=4 {
        let case = format!("[{}] stopped after {point}", backend.name());
        let (mut env, stream) = archive(backend, &[9]).await;
        let before = seen(&env, &stream).await;
        let chunks = Chunks::of(&env, 2).await;
        assert_eq!(chunks.due.len(), 4, "{case}");
        chunks.all(&env, 0..point, &case).await;
        still_reads(&env, &stream, &before, &case).await;
        drop(chunks);
        env.pg.ts.restart().await;
        env.api = env.pg.ts.api().await;
        assert_eq!(whole_pass(&env, &case).await, 8 - 2 * point, "{case}");
        holds_since(&env, &stream, &before, &case).await;
        reads_after_cleanup(&env, &stream, &before, &case).await;
        env.pg.ts.stop().await;
    }
}

/// The storage refuses to delete the older base between two chunks, and takes the delete later.
async fn refused(backend: &Backend) {
    for point in 0..=4 {
        let case = format!("[{}] a delete refused at {point}", backend.name());
        let (env, stream) = archive(backend, &[5, 9]).await;
        let (state, repo) = (env.pg.ts.state(), &env.pg.repo);
        let old = stream.bases[0].id.clone();
        let before = seen(&env, &stream).await;
        let chunks = Chunks::of(&env, 1).await;
        assert_eq!(chunks.due.len(), 4, "{case}");
        chunks.all(&env, 0..point, &case).await;
        bury(state, repo, &old, "the storage refused")
            .await
            .unwrap();
        chunks.all(&env, point..4, &case).await;
        assert_eq!(whole_pass(&env, &case).await, 0, "{case}");
        assert!(in_bucket(&env.store).await.contains(&old), "{case}");
        holds_since(&env, &stream, &before, &case).await;

        let held = seen(&env, &stream).await;
        let update = "UPDATE snapshot_tombstones SET forgotten_at = 1000 WHERE id = $1";
        sql(&env, update, &[&old]).await;
        sync_repository(state, repo).await.unwrap();
        assert!(!in_bucket(&env.store).await.contains(&old), "{case}");
        assert_eq!(whole_pass(&env, &case).await, 4, "{case}");
        holds_since(&env, &stream, &held, &case).await;
        reads_after_cleanup(&env, &stream, &held, &case).await;
        env.pg.ts.stop().await;
    }
}

/// Two policies of one host share the stream, and their passes run at once.
async fn two_policies(backend: &Backend) {
    let case = format!("[{}] two policies", backend.name());
    let (env, stream) = archive(backend, &[5, 9]).await;
    let others = stream.batches[6..].iter().map(|b| &b.id);
    for id in others.chain([&stream.bases[1].id]) {
        let update = "UPDATE snapshots SET policy_name = 'other' WHERE id = $1";
        sql(&env, update, &[id]).await;
    }
    let before = seen(&env, &stream).await;
    let (inst, other) = tokio::join!(
        retain(&env, &stream, "inst", 100),
        retain(&env, &stream, "other", 100)
    );
    assert_eq!(inst + other, 4, "{case}: {inst} and {other}");
    holds_since(&env, &stream, &before, &case).await;
    reads_after_cleanup(&env, &stream, &before, &case).await;
    env.pg.ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_props_a_base_on_a_lower_line_starts_during_the_pass() {
    for backend in backends() {
        lower_line(&backend).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_props_a_backup_starts_during_the_pass() {
    for backend in backends() {
        same_line(&backend).await;
        queued_restore(&backend).await;
        interrupted(&backend).await;
        refused(&backend).await;
        two_policies(&backend).await;
    }
}
