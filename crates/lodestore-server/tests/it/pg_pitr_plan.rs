//! The plan stream of a point-in-time restore: the base backup, then exactly the WAL files the
//! server stored for the job. The trees are real, the job and its plan are those the API makes.

use std::collections::BTreeSet;

use crate::common::{Api, Backend, backends};
use crate::guest_restore::set_capabilities;
use crate::pg_window::{Pg, SEG, SYSID, T0, base_facts, snapshot_row, start_in, wal_file};

use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pb;
use lodestore_format::pg_physical::{self, Lsn, backup_file_name, walfile_name};
use lodestore_format::repo::Repository;
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::store::LocalFsStore;
use lodestore_format::tree::encode_tree;
use lodestore_format::writer::Writer;
use lodestore_proto::agent::v1::plan_item::Kind;
use lodestore_server::catalog::pg_chain::{self, BackupRow, Derived, HistoryRow, WalFacts};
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

enum Item {
    File(String, Vec<u8>),
    Dir(String, Vec<Item>),
}

/// Every file of the base holds eight bytes.
fn base_tree() -> Vec<Item> {
    let file = |name: &str| Item::File(name.into(), b"8 bytes!".to_vec());
    let dir = |name: &str, items| Item::Dir(name.into(), items);
    vec![
        dir("config", vec![file("postgresql.conf")]),
        dir(
            "data",
            vec![
                file("PG_VERSION"),
                file("backup_label"),
                dir("global", vec![file("pg_control")]),
            ],
        ),
        file("tablespace_map"),
        dir("tablespaces", Vec::new()),
    ]
}

fn put(writer: &mut Writer<&LocalFsStore>, items: &[Item]) -> BlobId {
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
type File = (String, Vec<u8>);

/// A segment of timeline `tli`; its contents are its name.
fn segment(tli: u32, segno: u64) -> File {
    let name = walfile_name(tli, segno, SEG);
    (name.clone(), name.into_bytes())
}

fn segments(tli: u32, segs: &[u64]) -> Vec<File> {
    segs.iter().map(|&segno| segment(tli, segno)).collect()
}

fn history(tli: u32, parent: u32, switch: u64, reason: &str) -> File {
    (
        format!("{tli:08X}.history"),
        format!("{parent}\t{}\t{reason}\n", Lsn(switch)).into_bytes(),
    )
}

/// What a batch holds (`tree`) and what the server read from it (`facts`); they differ only in a
/// test of a tree that lost a file.
struct Batch {
    tree: Vec<Item>,
    facts: Vec<File>,
}

fn batch(files: Vec<File>) -> Batch {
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
    (backup_file_name(1, Lsn(END.0), SEG), b"backup end".to_vec())
}

struct Env {
    pg: Pg,
    api: Api,
    store: LocalFsStore,
}

/// Host `db1` that can restore clusters.
async fn env(backend: &Backend) -> Env {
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
    }

    /// A base backup that starts in segment 3.
    async fn base(&self) -> String {
        let repo = Repository::open(&self.store, PASSWORD).await.unwrap();
        let keys = repo.read_keys().write_keys(repo.config_hash());
        let mut writer = Writer::new(&self.store, keys, repo.config()).await.unwrap();
        let root = put(&mut writer, &base_tree());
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
        base_facts(ts, repo, host, (SYSID, &id), (start_in(3), 1, true)).await;
        id
    }

    /// Verified WAL batches, in the order given; returns their snapshot ids.
    async fn wal(&self, batches: Vec<Batch>) -> Vec<String> {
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
            } else if name.ends_with(".backup") {
                derived.backups.push(BackupRow {
                    name: name.clone(),
                    digest,
                    start_lsn: Lsn(END.0),
                    start_tli: tli,
                    stop_lsn: Lsn(END.1),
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
    async fn job(&self, target: Value) -> String {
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
        self.set_state(&job, "running").await;
        job
    }

    async fn set_state(&self, job: &str, state: &str) {
        sqlx::query("UPDATE jobs SET state = $1 WHERE id = $2")
            .bind(state)
            .bind(job)
            .execute(&self.pg.ts.state().db.pool)
            .await
            .unwrap();
    }

    async fn plan(&self, job: &str) -> StoredPlan {
        load_plan(self.pg.ts.state(), job).await.unwrap().unwrap()
    }

    /// Opens the plan stream as the agent of the host and reads it to its end.
    async fn read(&self, job: &str) -> Got {
        self.read_as(&self.pg.host.id, job).await
    }

    async fn read_as(&self, agent: &str, job: &str) -> Got {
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
struct Got {
    /// `enter <name>`, `<name>` of a file and `leave`.
    items: Vec<String>,
    totals: Option<(u64, u64)>,
    last: bool,
    error: Option<(Code, String)>,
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
