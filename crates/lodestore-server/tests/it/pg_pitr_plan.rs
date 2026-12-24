//! The plan stream of a point-in-time restore: the base backup, then exactly the WAL files the
//! server stored for the job. The trees are real, the job and its plan are those the API makes.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::common::{Api, Backend, backends};
use crate::guest_restore::set_capabilities;
use crate::pg_window::{Pg, SEG, SYSID, T0, base_facts, snapshot_row, start_in, wal_file};

use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pb;
use lodestore_format::pg_physical::{self, Lsn, WalName, backup_file_name, walfile_name};
use lodestore_format::repo::Repository;
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::store::LocalFsStore;
use lodestore_format::tree::encode_tree;
use lodestore_format::writer::Writer;
use lodestore_proto::agent::v1::plan_item::Kind;
use lodestore_server::catalog::pg_chain::{self, BackupRow, Derived, HistoryRow, WalFacts};
use lodestore_server::db::now_ms;
use lodestore_server::grpc::restore::restore_plan;
use lodestore_server::jobs::pg_pitr::{StoredPlan, load_plan};
use prost::Message;
use serde_json::{Value, json};
use tokio_stream::StreamExt;
use tonic::Code;

const PASSWORD: &[u8] = b"test-password";
const CAPS: &str = r#"["restore_v1","restore_roots_v1","pg_pitr_v1"]"#;
const ROOT: &str = "/var/lib/lodestore-pitr";
/// The `.backup` file of the base.
const END: (u64, u64) = (3 * SEG + 0x28, 3 * SEG + 0x228);
/// The entries of [`base_tree`] in the order a plan sends them.
const BASE: [&str; 13] = [
    "enter config",
    "postgresql.conf",
    "leave",
    "enter data",
    "PG_VERSION",
    "backup_label",
    "enter global",
    "pg_control",
    "leave",
    "leave",
    "tablespace_map",
    "enter tablespaces",
    "leave",
];
const BASE_FILES: u64 = 5;
const BASE_BYTES: u64 = 5 * 8;

pub enum Item {
    File(String, Vec<u8>),
    Dir(String, Vec<Item>),
}

/// Every file of the base holds eight bytes, `backup_label` holds `label`.
pub fn base_tree(label: &[u8]) -> Vec<Item> {
    let file = |name: &str| Item::File(name.into(), b"8 bytes!".to_vec());
    let dir = |name: &str, items| Item::Dir(name.into(), items);
    vec![
        dir("config", vec![file("postgresql.conf")]),
        dir(
            "data",
            vec![
                file("PG_VERSION"),
                Item::File("backup_label".into(), label.to_vec()),
                dir("global", vec![file("pg_control")]),
            ],
        ),
        file("tablespace_map"),
        dir("tablespaces", Vec::new()),
    ]
}

pub fn put(writer: &mut Writer<&LocalFsStore>, items: &[Item]) -> BlobId {
    let mut nodes: Vec<pb::Node> = items
        .iter()
        .map(|item| match item {
            Item::File(name, content) => {
                let id = writer
                    .put_blob_raw(BLOB_TYPE_DATA, 0, content, content.len() as u32)
                    .unwrap();
                pb::Node {
                    name: name.clone().into_bytes(),
                    r#type: pb::NodeType::File as i32,
                    size: content.len() as u64,
                    content: vec![id.to_vec()],
                    ..Default::default()
                }
            }
            Item::Dir(name, children) => pb::Node {
                name: name.clone().into_bytes(),
                r#type: pb::NodeType::Dir as i32,
                subtrees: vec![put(writer, children).to_vec()],
                ..Default::default()
            },
        })
        .collect();
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    writer.put_tree_raw(&encode_tree(nodes)).unwrap()
}

/// A WAL file of a batch: its name and contents.
pub type File = (String, Vec<u8>);

/// A segment of timeline `tli`; its contents are its name.
fn segment(tli: u32, segno: u64) -> File {
    let name = walfile_name(tli, segno, SEG);
    (name.clone(), name.into_bytes())
}

pub fn segments(tli: u32, segs: &[u64]) -> Vec<File> {
    segs.iter().map(|&segno| segment(tli, segno)).collect()
}

pub fn history(tli: u32, parent: u32, switch: u64, reason: &str) -> File {
    (
        format!("{tli:08X}.history"),
        format!("{parent}\t{}\t{reason}\n", Lsn(switch)).into_bytes(),
    )
}

/// What a batch holds (`tree`) and what the server read from it (`facts`); they differ only in a
/// test of a tree that lost a file.
pub struct Batch {
    tree: Vec<Item>,
    facts: Vec<File>,
}

pub fn batch(files: Vec<File>) -> Batch {
    Batch {
        tree: files
            .iter()
            .map(|(name, content)| Item::File(name.clone(), content.clone()))
            .collect(),
        facts: files,
    }
}

/// The `.backup` file of the base of timeline 1.
fn backup_file() -> File {
    backup_file_of(END.0)
}

/// The `.backup` file of a base of timeline 1 that started at `start`.
pub fn backup_file_of(start: u64) -> File {
    (backup_file_name(1, Lsn(start), SEG), b"backup end".to_vec())
}

pub struct Env {
    pub pg: Pg,
    pub api: Api,
    pub store: LocalFsStore,
}

/// Host `db1` that can restore clusters.
pub async fn env(backend: &Backend) -> Env {
    let pg = Pg::start(backend).await;
    let api = pg.ts.api().await;
    set_capabilities(&pg.ts, &pg.host, CAPS).await;
    sqlx::query("UPDATE agents SET facts_json = $1 WHERE id = $2")
        .bind(json!({ "restore": { "pitr_roots": [ROOT] } }).to_string())
        .bind(&pg.host.id)
        .execute(&pg.ts.state().db.pool)
        .await
        .unwrap();
    let store = LocalFsStore::new(pg.ts.local_repo_root("main"));
    Env { pg, api, store }
}

impl Env {
    async fn row(&self, id: &str, kind: &str) {
        let (ts, repo, host) = (&self.pg.ts, &self.pg.repo, &self.pg.host.id);
        snapshot_row(ts, repo, host, id, &format!("{kind}/{SYSID}"), T0).await;
        // received now: a catalog sync that listed the bucket before the object was written
        // would else take the row for a snapshot that vanished long ago
        sqlx::query("UPDATE snapshots SET received_at = $1 WHERE id = $2")
            .bind(now_ms())
            .bind(id)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
    }

    /// A base backup that starts in segment 3.
    pub async fn base(&self) -> String {
        self.base_in(3).await
    }

    /// A base backup that starts in segment `segno`.
    pub async fn base_in(&self, segno: u64) -> String {
        let repo = Repository::open(&self.store, PASSWORD).await.unwrap();
        let keys = repo.read_keys().write_keys(repo.config_hash());
        let mut writer = Writer::new(&self.store, keys, repo.config()).await.unwrap();
        let root = put(&mut writer, &base_tree(b"8 bytes!"));
        let source = pb::Source {
            key: format!("postgres-cluster/{SYSID}"),
            meta: vec![pb::SourceMeta {
                key: "server_version".into(),
                value: "16.4".into(),
            }],
        };
        let id = hex32(
            &writer
                .commit_snapshot_raw_with(root, vec![b"/".to_vec()], Some(source))
                .await
                .unwrap(),
        );
        self.row(&id, "postgres-cluster").await;
        let (ts, repo, host) = (&self.pg.ts, &self.pg.repo, &self.pg.host.id);
        base_facts(ts, repo, host, (SYSID, &id), (start_in(segno), 1, true)).await;
        id
    }

    /// Verified WAL batches, in the order given; returns their snapshot ids.
    pub async fn wal(&self, batches: Vec<Batch>) -> Vec<String> {
        let repo = Repository::open(&self.store, PASSWORD).await.unwrap();
        let keys = repo.read_keys().write_keys(repo.config_hash());
        let mut writer = Writer::new(&self.store, keys, repo.config()).await.unwrap();
        let mut ids = Vec::with_capacity(batches.len());
        for batch in batches {
            let wal = Item::Dir("wal".into(), batch.tree);
            let root = put(&mut writer, &[wal]);
            let id = hex32(
                &writer
                    .commit_snapshot_raw(root, vec![b"/".to_vec()])
                    .await
                    .unwrap(),
            );
            self.row(&id, "postgres-wal").await;
            self.facts(&id, &batch.facts).await;
            ids.push(id);
        }
        ids
    }

    async fn facts(&self, id: &str, files: &[File]) {
        let mut derived = WalFacts {
            sysid: SYSID,
            files: Vec::new(),
            histories: Vec::new(),
            backups: Vec::new(),
        };
        for (name, content) in files {
            let digest = *blake3::hash(content).as_bytes();
            derived.files.push(wal_file(name, digest));
            let tli = u32::from_str_radix(&name[..8], 16).unwrap();
            if name.ends_with(".history") {
                derived.histories.push(HistoryRow {
                    tli,
                    digest,
                    entries: pg_physical::parse_history(content, tli).unwrap(),
                });
            } else if let Some(WalName::Backup { segno, offset, .. }) =
                pg_physical::parse_wal_name(name.as_bytes(), SEG)
            {
                let start = segno * SEG + u64::from(offset);
                derived.backups.push(BackupRow {
                    name: name.clone(),
                    digest,
                    start_lsn: Lsn(start),
                    start_tli: tli,
                    stop_lsn: Lsn(start + END.1 - END.0),
                    stop_tli: tli,
                    stop_time_ms: Some(T0 + 1000),
                });
            }
        }
        let (ts, repo, host) = (&self.pg.ts, &self.pg.repo, &self.pg.host.id);
        let derived = Derived::Wal(derived);
        pg_chain::store_facts(ts.state(), repo, host, id, T0 + 86_400_000, &derived)
            .await
            .unwrap();
    }

    /// Queues a restore to `target` and hands the job to the host.
    pub async fn job(&self, target: Value) -> String {
        let body = json!({
            "host_id": self.pg.host.id,
            "sysid": SYSID.to_string(),
            "target": target,
        });
        let response = self.api.post("/api/v1/restores/postgres-pitr", &body).await;
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, 201, "{body}");
        let job = body["job_id"].as_str().unwrap().to_owned();
        // the janitor takes a running job of a host it has not heard of for lost
        sqlx::query("UPDATE agents SET last_seen_at = $1 WHERE id = $2")
            .bind(now_ms() + 3_600_000)
            .bind(&self.pg.host.id)
            .execute(&self.pg.ts.state().db.pool)
            .await
            .unwrap();
        self.set_state(&job, "running").await;
        job
    }

    pub async fn set_state(&self, job: &str, state: &str) {
        sqlx::query("UPDATE jobs SET state = $1 WHERE id = $2")
            .bind(state)
            .bind(job)
            .execute(&self.pg.ts.state().db.pool)
            .await
            .unwrap();
    }

    pub async fn plan(&self, job: &str) -> StoredPlan {
        load_plan(self.pg.ts.state(), job).await.unwrap().unwrap()
    }

    /// Opens the plan stream as the agent of the host and reads it to its end.
    pub async fn read(&self, job: &str) -> Got {
        self.read_as(&self.pg.host.id, job).await
    }

    pub async fn read_as(&self, agent: &str, job: &str) -> Got {
        let mut got = Got::default();
        let mut stream = match restore_plan(self.pg.ts.state(), agent, job).await {
            Ok(stream) => stream,
            Err(status) => {
                got.error = Some((status.code(), status.message().to_owned()));
                return got;
            }
        };
        while let Some(message) = stream.next().await {
            assert!(got.error.is_none(), "nothing follows an error");
            match message {
                Ok(batch) => got.take(batch),
                Err(status) => got.error = Some((status.code(), status.message().to_owned())),
            }
        }
        got
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Got {
    /// `enter <name>`, `<name>` of a file and `leave`.
    pub items: Vec<String>,
    pub totals: Option<(u64, u64)>,
    pub last: bool,
    pub error: Option<(Code, String)>,
}

impl Got {
    fn take(&mut self, batch: lodestore_proto::agent::v1::RestorePlanBatch) {
        assert!(!self.last, "nothing follows the message marked last");
        self.last = batch.last;
        if let Some(totals) = batch.totals {
            assert!(self.items.is_empty(), "only the first message has totals");
            self.totals = Some((totals.files, totals.bytes));
        }
        let name = |raw: &[u8]| {
            let node = pb::Node::decode(raw).unwrap();
            String::from_utf8(node.name).unwrap()
        };
        for item in batch.items {
            self.items.push(match item.kind.unwrap() {
                Kind::Enter(enter) => {
                    assert!(!enter.ancestor, "the whole folder is restored");
                    format!("enter {}", name(&enter.node))
                }
                Kind::Entry(entry) => {
                    assert!(!entry.more);
                    name(&entry.node)
                }
                Kind::Leave(_) => "leave".to_owned(),
                Kind::Chunks(_) => panic!("no file here is that large"),
            });
        }
    }

    /// The names sent below `enter wal`.
    fn wal(&self) -> Vec<String> {
        let start = self.items.iter().position(|item| item == "enter wal");
        self.items[start.expect("a wal folder") + 1..]
            .iter()
            .filter(|item| *item != "leave")
            .cloned()
            .collect()
    }
}

/// The names of the plan in the order of the batches, those of one batch in the order of its tree.
fn planned(plan: &StoredPlan) -> Vec<String> {
    plan.wal
        .iter()
        .flat_map(|batch| batch.files.iter().cloned().collect::<BTreeSet<_>>())
        .collect()
}

/// A base at segment 3 and three batches; the second also holds a segment from before the base,
/// the first the `.backup` file: neither is part of a plan.
async fn three_batches(env: &Env) -> (String, Vec<String>) {
    let base = env.base().await;
    let mut first = segments(1, &[3, 4]);
    first.push(backup_file());
    let ids = env
        .wal(vec![
            batch(first),
            batch(segments(1, &[2, 5, 6])),
            batch(segments(1, &[7, 8])),
        ])
        .await;
    (base, ids)
}

fn latest() -> Value {
    json!({ "kind": "latest" })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_the_stream_is_the_base_then_the_planned_wal() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        three_batches(&env).await;
        let job = env.job(latest()).await;
        let plan = env.plan(&job).await;
        let wal: Vec<String> = (3..=8).map(|s| walfile_name(1, s, SEG)).collect();
        assert_eq!(planned(&plan), wal, "[{name}]");

        let got = env.read(&job).await;
        assert_eq!(got.error, None, "[{name}]");
        assert!(got.last, "[{name}]");
        let mut items: Vec<String> = BASE.iter().map(|s| (*s).to_owned()).collect();
        items.push("enter wal".into());
        items.extend(wal);
        items.push("leave".into());
        assert_eq!(got.items, items, "[{name}]");
        let totals = (BASE_FILES + 6, BASE_BYTES + 6 * SEG);
        assert_eq!(got.totals, Some(totals), "[{name}]");

        assert_eq!(env.read(&job).await, got, "[{name}] opened again");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_missing_object_ends_the_stream_after_what_came_before() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        let (_, ids) = three_batches(&env).await;
        let job = env.job(latest()).await;
        let key = snapshot_object_key(&parse_hex32(&ids[2]).unwrap());
        std::fs::remove_file(env.pg.ts.local_repo_root("main").join(key)).unwrap();

        let got = env.read(&job).await;
        assert_eq!(got.error.as_ref().unwrap().0, Code::DataLoss, "[{name}]");
        assert!(!got.last, "[{name}]");
        assert_eq!(
            got.wal(),
            (3..=6).map(|s| walfile_name(1, s, SEG)).collect::<Vec<_>>(),
            "[{name}]"
        );
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_planned_name_that_is_no_file_of_its_batch_is_an_error() {
    for backend in backends() {
        let name = backend.name();
        for folder_in_its_place in [false, true] {
            let env = env(&backend).await;
            env.base().await;
            let mut lost = batch({
                let mut files = segments(1, &[3, 4]);
                files.push(backup_file());
                files
            });
            let gone = walfile_name(1, 4, SEG);
            lost.tree
                .retain(|item| !matches!(item, Item::File(file, _) if *file == gone));
            if folder_in_its_place {
                lost.tree.push(Item::Dir(gone.clone(), Vec::new()));
            }
            env.wal(vec![lost]).await;
            let job = env.job(latest()).await;

            let got = env.read(&job).await;
            let (code, message) = got.error.clone().unwrap();
            assert_eq!(code, Code::DataLoss, "[{name}] {message}");
            assert!(message.contains(&gone), "[{name}] {message}");
            assert!(!got.last, "[{name}]");
            env.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_only_the_agent_of_an_active_job_reads_it() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        three_batches(&env).await;
        let job = env.job(latest()).await;

        let other = env.read_as("another-agent", &job).await;
        assert_eq!(other.error.unwrap().0, Code::PermissionDenied, "[{name}]");
        env.set_state(&job, "succeeded").await;
        let over = env.read(&job).await;
        assert_eq!(over.error.unwrap().0, Code::PermissionDenied, "[{name}]");
        env.pg.ts.stop().await;
    }
}

impl Env {
    /// A verification of the snapshot that found it failing.
    async fn fail_check(&self, snapshot: &str) {
        sqlx::query(
            "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, snapshot_id, \
             verify_state) VALUES ($1, $2, 'wal', 'succeeded', $3, 0, 'backup', $4, 'failed')",
        )
        .bind(format!("check-{snapshot}"))
        .bind(&self.pg.host.id)
        .bind(Vec::<u8>::new())
        .bind(snapshot)
        .execute(&self.pg.ts.state().db.pool)
        .await
        .unwrap();
    }

    async fn quarantine(&self, snapshot: &str) {
        sqlx::query(
            "INSERT INTO gc_quarantine (repository_id, snapshot_id, object_key, reason, \
             confirmable, detected_at) VALUES ($1, $2, 'k', 'test', 0, 0)",
        )
        .bind(&self.pg.repo)
        .bind(snapshot)
        .execute(&self.pg.ts.state().db.pool)
        .await
        .unwrap();
    }

    /// Takes the snapshot out of the catalog, as retention does.
    async fn forget(&self, snapshot: &str) {
        sqlx::query("DELETE FROM snapshots WHERE id = $1")
            .bind(snapshot)
            .execute(&self.pg.ts.state().db.pool)
            .await
            .unwrap();
    }

    /// The stream ends before its first item with `pitr_plan_lost` and a message with `named`.
    async fn lost(&self, job: &str, named: &str) -> String {
        let got = self.read(job).await;
        assert_eq!(got.items, Vec::<String>::new(), "{got:?}");
        assert!(!got.last);
        let (code, message) = got.error.expect("an error");
        assert_eq!(code, Code::FailedPrecondition, "{message}");
        assert!(message.starts_with("pitr_plan_lost: "), "{message}");
        assert!(message.contains(named), "{message}");
        assert!(message.contains("Start the restore again"), "{message}");
        message
    }

    /// The stream runs to its end.
    async fn whole(&self, job: &str) -> Got {
        let got = self.read(job).await;
        assert_eq!(got.error, None);
        assert!(got.last);
        got
    }
}

const BASE_LOST: &str = "The base backup of this restore is no longer in the repository.";

/// An accepted job over [`three_batches`].
async fn queued(backend: &Backend) -> (Env, String, Vec<String>, String) {
    let env = env(backend).await;
    let (base, ids) = three_batches(&env).await;
    let job = env.job(latest()).await;
    (env, base, ids, job)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_batch_that_failed_its_check_loses_the_plan() {
    for backend in backends() {
        let (env, _, ids, job) = queued(&backend).await;
        // an agent that broke off asks again, and the plan is compared again
        let mut broken_off = restore_plan(env.pg.ts.state(), &env.pg.host.id, &job)
            .await
            .unwrap();
        broken_off.next().await.unwrap().unwrap();
        drop(broken_off);

        env.fail_check(&ids[1]).await;
        env.lost(&job, &ids[1]).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_quarantined_batch_loses_the_plan() {
    for backend in backends() {
        let (env, _, ids, job) = queued(&backend).await;
        env.quarantine(&ids[2]).await;
        env.lost(&job, &ids[2]).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_second_content_of_a_segment_loses_the_plan() {
    for backend in backends() {
        let (mut env, _, _, job) = queued(&backend).await;
        let name = walfile_name(1, 6, SEG);
        env.pg.wal_files(vec![wal_file(&name, [9; 32])]).await;
        env.lost(&job, &name).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_base_that_failed_its_check_loses_the_plan() {
    for backend in backends() {
        let (env, base, _, job) = queued(&backend).await;
        env.fail_check(&base).await;
        env.lost(&job, BASE_LOST).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_forgotten_base_loses_the_plan() {
    for backend in backends() {
        let (env, base, _, job) = queued(&backend).await;
        env.forget(&base).await;
        env.lost(&job, BASE_LOST).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_what_leaves_the_files_usable_does_not_stop_it() {
    for backend in backends() {
        let name = backend.name();
        let (mut env, _, _, job) = queued(&backend).await;
        let before = env.whole(&job).await;

        env.pg.wal(1, &[9, 10], &[]).await;
        let other = env.pg.base(9, 1, T0 + 3_600_000).await;
        env.forget(&other).await;
        let same = walfile_name(1, 6, SEG);
        let digest = *blake3::hash(same.as_bytes()).as_bytes();
        env.pg.wal_files(vec![wal_file(&same, digest)]).await;
        // a batch whose segments are of another size is no part of the chain, so its copy of a
        // planned name makes no conflict
        let odd = "f".repeat(64);
        env.row(&odd, "postgres-wal").await;
        let mut file = wal_file(&same, [9; 32]);
        file.size = SEG / 2;
        let derived = Derived::Wal(WalFacts {
            sysid: SYSID,
            files: vec![file],
            histories: Vec::new(),
            backups: Vec::new(),
        });
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        pg_chain::store_facts(ts.state(), repo, host, &odd, T0 + 2 * 86_400_000, &derived)
            .await
            .unwrap();

        assert_eq!(env.whole(&job).await, before, "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_split_history_off_the_line_does_not_stop_it() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        env.base().await;
        let mut wal = segments(1, &[3, 4, 5]);
        wal.push(backup_file());
        env.wal(vec![
            batch(wal),
            batch(vec![history(2, 1, 4 * SEG + 0x100, "one")]),
            batch(vec![history(2, 1, 4 * SEG + 0x100, "another")]),
        ])
        .await;
        let job = env.job(json!({ "kind": "latest", "timeline": 1 })).await;

        let got = env.whole(&job).await;
        assert!(
            got.wal().contains(&"00000002.history".to_owned()),
            "[{name}] {:?}",
            got.items
        );
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_split_history_of_a_timeline_without_files_does_not_stop_it() {
    for backend in backends() {
        let env = env(&backend).await;
        env.base().await;
        let mut parent = segments(1, &[3, 4, 5]);
        parent.push(backup_file());
        // timeline 2 began and ended in segment 6, which timeline 3 has
        let (from, to) = (Lsn(6 * SEG + 0x100), Lsn(6 * SEG + 0x200));
        let line = format!("1\t{from}\tone\n2\t{to}\tone\n").into_bytes();
        env.wal(vec![
            batch(parent),
            batch(vec![history(2, 1, from.0, "one")]),
            batch(vec![history(2, 1, from.0, "another")]),
            batch(vec![("00000003.history".to_owned(), line)]),
            batch(segments(3, &[6, 7])),
        ])
        .await;
        let job = env.job(json!({ "kind": "latest", "timeline": 3 })).await;
        assert_eq!(env.plan(&job).await.path, [1, 2, 3]);
        env.whole(&job).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_split_history_on_the_line_loses_the_plan() {
    for backend in backends() {
        let env = env(&backend).await;
        env.base().await;
        let mut parent = segments(1, &[3, 4, 5, 6]);
        parent.push(backup_file());
        env.wal(vec![
            batch(parent),
            batch(vec![history(2, 1, 6 * SEG + 0x100, "one")]),
            batch(segments(2, &[6, 7])),
        ])
        .await;
        let job = env.job(json!({ "kind": "latest", "timeline": 2 })).await;
        assert_eq!(env.plan(&job).await.path, [1, 2]);
        env.whole(&job).await;

        env.wal(vec![batch(vec![history(2, 1, 6 * SEG + 0x100, "another")])])
            .await;
        env.lost(&job, "00000002.history").await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_a_new_stream_ends_the_one_before() {
    for backend in backends() {
        let name = backend.name();
        let (env, _, _, job) = queued(&backend).await;
        let (state, host) = (env.pg.ts.state(), &env.pg.host.id);

        let mut old = Vec::new();
        for wait in [0, 200, 0] {
            old.push(restore_plan(state, host, &job).await.unwrap());
            // with a wait the whole plan is in the stream, which nobody reads
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
        env.whole(&job).await;
        for stream in &mut old {
            let first = stream.next().await.expect("an error, not an end");
            let status = first.expect_err("nothing of the old plan is left");
            assert_eq!(status.code(), Code::Aborted, "[{name}] {status}");
            assert!(stream.next().await.is_none(), "[{name}]");
        }

        let opens = (0..20).map(|_| {
            let (state, host, job) = (state.clone(), host.clone(), job.clone());
            tokio::spawn(async move {
                let mut stream = restore_plan(&state, &host, &job).await?;
                let mut last = false;
                while let Some(batch) = stream.next().await {
                    last = batch?.last;
                }
                Ok::<_, tonic::Status>(last)
            })
        });
        let mut whole = 0;
        for open in opens.collect::<Vec<_>>() {
            match open.await.unwrap() {
                Ok(last) => {
                    assert!(last, "[{name}]");
                    whole += 1;
                }
                Err(status) => assert_eq!(status.code(), Code::Aborted, "[{name}] {status}"),
            }
        }
        assert!(whole > 0, "[{name}] the newest stream is never refused");
        env.whole(&job).await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_plan_two_thousand_batches_are_read_as_the_stream_is_taken() {
    const BATCHES: u64 = 2000;
    // what the planner reads ahead does not depend on the database
    let env = env(&Backend::Sqlite).await;
    env.base().await;
    let batches = (3..3 + BATCHES)
        .map(|segno| {
            let mut files = segments(1, &[segno]);
            if segno == 3 {
                files.push(backup_file());
            }
            batch(files)
        })
        .collect();
    env.wal(batches).await;
    let job = env.job(latest()).await;
    let registry = &env.pg.ts.state().registry;

    let mut stream = restore_plan(env.pg.ts.state(), &env.pg.host.id, &job)
        .await
        .unwrap();
    // each batch has a data pack of its own, so the packs given out are the batches opened
    let mut opened = 0;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = registry.issued_count(&job);
        if now > 0 && now == opened {
            break;
        }
        opened = now;
    }
    assert!(opened <= 8, "{opened} packs before the first read");

    let mut got = Got::default();
    while let Some(message) = stream.next().await {
        got.take(message.unwrap());
    }
    assert!(got.last);
    assert_eq!(got.wal().len() as u64, BATCHES);
    assert_eq!(registry.issued_count(&job) as u64, BATCHES + 1);
    env.pg.ts.stop().await;
}
