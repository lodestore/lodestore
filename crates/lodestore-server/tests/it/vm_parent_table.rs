use crate::common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::fake_agent::{Host, channel};
use common::{Api, Backend, TestServer, backends};
use lodestore_format::image::{ChunkRef, ImageExtent, ImageSource};
use lodestore_format::index::hex32;
use lodestore_format::pb;
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::store::{BlobStore, LocalFsStore};
use lodestore_format::vm::{FsFreeze, VmMeta, VmMode, load_vm_disk};
use lodestore_format::writer::{BackupOptions, VmBackup, Writer};
use lodestore_proto::agent::v1::agent_client::AgentClient;
use lodestore_proto::agent::v1::parent_table_batch::Body;
use lodestore_proto::agent::v1::{
    JobSpec, ParentDisk, ParentTablePurpose, ParentTableRequest, ParentTableVerdict,
};
use lodestore_server::catalog::open_repository;
use lodestore_server::catalog::retention::forget_snapshot;
use lodestore_server::catalog::{JobLink, ingest_snapshot};
use lodestore_server::db::now_ms;
use lodestore_server::grpc::parent_table::{
    Limits, MAX_PARENT_BATCH, PARENT_TABLE_PERMITS, PARENT_TABLE_SLOTS, parent_table_with,
};
use lodestore_server::maintenance::attest::ensure_upgraded;
use lodestore_server::maintenance::attest::verify::verify_then_retain;
use prost::Message;
use sqlx::Row;
use tokio_stream::StreamExt;
use tonic::Code;

use crate::guest_restore::{enroll, node_facts, seed_facts};

const PASSWORD: &[u8] = b"test-password";
pub(crate) const CLUSTER: &str = "pve-prod";
pub(crate) const POLICY: &str = "vm-daily";
pub(crate) const VM_A: &str = "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11";
pub(crate) const VM_B: &str = "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a12";
const CONFIG: &str = "boot: order=scsi0\nmemory: 2048\nscsi0: local-lvm:vm-100-disk-0,size=10G\n";
const MIB: usize = 1 << 20;
const DAY_MS: i64 = 86_400_000;

static JOBS: AtomicU64 = AtomicU64::new(0);

pub(crate) struct MemDisk {
    pub data: Vec<u8>,
    pub incremental: bool,
}

impl ImageSource for MemDisk {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn has_dirty(&self) -> bool {
        self.incremental
    }

    async fn extents(
        &mut self,
        offset: u64,
        len: u64,
    ) -> Result<Vec<ImageExtent>, lodestore_format::Error> {
        let piece = &self.data[offset as usize..(offset + len) as usize];
        Ok(vec![ImageExtent {
            len,
            zero: piece.iter().all(|&b| b == 0),
            dirty: false,
        }])
    }

    async fn read(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, lodestore_format::Error> {
        let start = offset as usize;
        Ok(self.data[start..start + len].to_vec())
    }
}

struct ZeroDisk(u64);

impl ImageSource for ZeroDisk {
    fn size(&self) -> u64 {
        self.0
    }

    async fn extents(
        &mut self,
        _offset: u64,
        len: u64,
    ) -> Result<Vec<ImageExtent>, lodestore_format::Error> {
        Ok(vec![ImageExtent {
            len,
            zero: true,
            dirty: false,
        }])
    }

    async fn read(&mut self, _offset: u64, len: usize) -> Result<Vec<u8>, lodestore_format::Error> {
        Ok(vec![0; len])
    }
}

pub(crate) fn pattern(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| ((i / 4093) as u8).wrapping_mul(31).wrapping_add(seed) | 1)
        .collect()
}

pub(crate) fn two_disks() -> Vec<(&'static str, Vec<u8>)> {
    vec![("scsi0", pattern(5 * MIB, 3)), ("virtio0", pattern(MIB, 9))]
}

pub(crate) struct Snap<'a> {
    pub uuid: &'a str,
    pub policy: &'a str,
    pub verify: bool,
    pub unclaimed: bool,
    pub order: i64,
    pub time: Option<pb::Timestamp>,
    pub disks: Vec<(&'static str, Vec<u8>)>,
}

impl<'a> Snap<'a> {
    pub fn new(uuid: &'a str, order: i64) -> Self {
        Snap {
            uuid,
            policy: POLICY,
            verify: false,
            unclaimed: false,
            order,
            time: None,
            disks: two_disks(),
        }
    }
}

pub(crate) struct Made {
    pub id: String,
    pub job: String,
}

pub(crate) struct Env {
    pub ts: TestServer,
    pub api: Api,
    pub repo: String,
    pub host: Host,
}

pub(crate) fn vm_backup(uuid: &str) -> VmBackup {
    VmBackup {
        key: SourceKey::proxmox_vm(CLUSTER, uuid).unwrap(),
        meta: VmMeta {
            mode: VmMode::Snapshot,
            fs_freeze: FsFreeze::Frozen,
            vm_uuid: Some(uuid.to_owned()),
            vmgenid: None,
        },
        source_meta: Meta::from([
            ("name".to_owned(), "web".to_owned()),
            ("vmid".to_owned(), "100".to_owned()),
        ]),
        config: CONFIG.to_owned(),
        firewall: None,
    }
}

pub(crate) fn key_of(cluster: &str, uuid: &str) -> String {
    format!("proxmox-vm/{cluster}/{uuid}")
}

impl Env {
    pub(crate) async fn new(backend: &Backend) -> Env {
        let ts = TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "pve1").await;
        seed_facts(&ts, &host, node_facts(CLUSTER, "pve1", vec![]), 0).await;
        Env {
            ts,
            api,
            repo,
            host,
        }
    }

    pub(crate) async fn second_host(&self, name: &str, cluster: &str) -> Host {
        let host = enroll(&self.ts, &self.api, &self.repo, name).await;
        seed_facts(&self.ts, &host, node_facts(cluster, name, vec![]), 0).await;
        host
    }

    pub(crate) fn pool(&self) -> &sqlx::AnyPool {
        &self.ts.state().db.pool
    }

    pub(crate) async fn writer_parts(&self) -> (LocalFsStore, lodestore_format::keys::WriteKeys) {
        let store = LocalFsStore::new(self.ts.local_repo_root("main"));
        let repo = Repository::open(&store, PASSWORD).await.unwrap();
        let keys = repo.read_keys().write_keys(repo.config_hash());
        (store, keys)
    }

    async fn insert_job(
        &self,
        (id, host): (&str, &str),
        (policy, uuid, verify): (&str, &str, bool),
        (state, snapshot, verify_state): (&str, Option<&str>, Option<&str>),
    ) {
        let spec = JobSpec {
            policy_name: policy.to_string(),
            vm_verify: verify,
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, state, spec, queued_at, \
             finished_at, snapshot_id, verify_state, source_ref) \
             VALUES ($1, $2, $3, 'schedule', $4, $5, $6, $6, $7, $8, $9)",
        )
        .bind(id)
        .bind(host)
        .bind(policy)
        .bind(state)
        .bind(spec.encode_to_vec())
        .bind(now_ms())
        .bind(snapshot)
        .bind(verify_state)
        .bind(key_of(CLUSTER, uuid))
        .execute(self.pool())
        .await
        .unwrap();
    }

    /// A VM snapshot written by `host`, its job finished and its row in the catalog;
    /// not verified.
    pub(crate) async fn snapshot(&self, host: &Host, snap: &Snap<'_>) -> Made {
        let (store, keys) = self.writer_parts().await;
        let mut writer = Writer::connect(&store, keys).await.unwrap();
        let mut outcomes = Vec::new();
        for (name, data) in &snap.disks {
            outcomes.push(
                writer
                    .vm_disk(
                        name,
                        &mut MemDisk {
                            data: data.clone(),
                            incremental: false,
                        },
                        None,
                        Some(lodestore_format::image::FullReason::NoParent),
                        BackupOptions::default(),
                        &|_| {},
                    )
                    .await
                    .unwrap(),
            );
        }
        let vm = vm_backup(snap.uuid);
        let options = BackupOptions {
            agent_id: (!snap.unclaimed).then(|| host.id.as_bytes().to_vec()),
            time: snap.time,
            ..BackupOptions::default()
        };
        let outcome = writer
            .backup_vm(vm, outcomes, options, &|_| {})
            .await
            .unwrap()
            .commit(&mut writer)
            .await
            .unwrap();
        self.record(host, snap, hex32(&outcome.snapshot_id)).await
    }

    pub(crate) async fn record(&self, host: &Host, snap: &Snap<'_>, id: String) -> Made {
        let job = format!("job-{}", JOBS.fetch_add(1, Ordering::Relaxed));
        self.insert_job(
            (&job, &host.id),
            (snap.policy, snap.uuid, snap.verify),
            ("succeeded", Some(&id), Some("pending")),
        )
        .await;
        ingest_snapshot(
            self.ts.state(),
            &self.repo,
            &id,
            Some(JobLink {
                job_id: &job,
                host_id: &host.id,
            }),
        )
        .await
        .expect("ingest");
        sqlx::query("UPDATE snapshots SET received_at = $1, received_exact = 1 WHERE id = $2")
            .bind(snap.order * 1000)
            .bind(&id)
            .execute(self.pool())
            .await
            .unwrap();
        Made { id, job }
    }

    pub(crate) async fn verify(&self, made: &Made) {
        verify_then_retain(self.ts.state().clone(), made.job.clone()).await;
    }

    /// A snapshot that the server has verified.
    pub(crate) async fn verified(&self, snap: &Snap<'_>) -> Made {
        let made = self.snapshot(&self.host, snap).await;
        self.verify(&made).await;
        made
    }

    pub(crate) async fn running_job(&self, host: &Host, policy: &str, uuid: &str) -> String {
        let id = format!("run-{}", JOBS.fetch_add(1, Ordering::Relaxed));
        self.insert_job(
            (&id, &host.id),
            (policy, uuid, false),
            ("running", None, None),
        )
        .await;
        id
    }

    pub(crate) async fn verify_state(&self, job: &str) -> Option<String> {
        sqlx::query("SELECT verify_state FROM jobs WHERE id = $1")
            .bind(job)
            .fetch_one(self.pool())
            .await
            .unwrap()
            .get("verify_state")
    }

    pub(crate) async fn ask(
        &self,
        host: &Host,
        job: &str,
        snapshot: &str,
        disks: &[&str],
        purpose: ParentTablePurpose,
    ) -> Result<Answer, tonic::Status> {
        let mut client = AgentClient::new(channel(&self.ts, &host.paths).await);
        let mut stream = client
            .parent_table(request(job, snapshot, disks, purpose))
            .await?
            .into_inner();
        let mut answer = Answer::default();
        while let Some(batch) = stream.message().await? {
            answer.take(batch.body.expect("a body"));
        }
        Ok(answer)
    }

    pub(crate) async fn verdict(
        &self,
        job: &str,
        made: &Made,
        disks: &[&str],
    ) -> ParentTableVerdict {
        self.ask(&self.host, job, &made.id, disks, ParentTablePurpose::Parent)
            .await
            .expect("an answer")
            .verdict
    }

    pub(crate) async fn expected_table(&self, snapshot: &str, disk: &str) -> Vec<Vec<u8>> {
        self.chunk_refs(snapshot, disk)
            .await
            .into_iter()
            .map(|entry| match entry {
                ChunkRef::Zero => Vec::new(),
                ChunkRef::Data(id) => id.to_vec(),
            })
            .collect()
    }

    pub(crate) async fn chunk_refs(&self, snapshot: &str, disk: &str) -> Vec<ChunkRef> {
        let source = open_repository(self.ts.state(), &self.repo).await.unwrap();
        let mut reader = Reader::open(source.store, source.keys, &source.config).unwrap();
        let id = lodestore_format::index::parse_hex32(snapshot).unwrap();
        load_vm_disk(&mut reader, &id, disk)
            .await
            .unwrap()
            .layout
            .chunk_table()
            .unwrap()
    }
}

fn request(
    job: &str,
    snapshot: &str,
    disks: &[&str],
    purpose: ParentTablePurpose,
) -> ParentTableRequest {
    ParentTableRequest {
        job_id: job.to_string(),
        snapshot_id: snapshot.to_string(),
        disks: disks.iter().map(|d| (*d).to_string()).collect(),
        purpose: purpose as i32,
    }
}

pub(crate) struct Answer {
    pub verdict: ParentTableVerdict,
    pub disks: Vec<ParentDisk>,
    /// Batches in the order they came: disk, first index, ids.
    pub batches: Vec<(String, u64, Vec<Vec<u8>>)>,
}

impl Default for Answer {
    fn default() -> Self {
        Answer {
            verdict: ParentTableVerdict::Unspecified,
            disks: Vec::new(),
            batches: Vec::new(),
        }
    }
}

impl Answer {
    fn take(&mut self, body: Body) {
        match body {
            Body::Head(head) => {
                self.verdict = ParentTableVerdict::try_from(head.verdict).unwrap();
                self.disks = head.disks;
            }
            Body::Chunks(chunks) => self.batches.push((chunks.disk, chunks.first, chunks.ids)),
        }
    }

    pub fn table(&self, disk: &str) -> Vec<Vec<u8>> {
        let mut at = 0;
        let mut out = Vec::new();
        for (name, first, ids) in &self.batches {
            if name == disk {
                assert_eq!(*first, at, "batches of {disk} are in order");
                at += ids.len() as u64;
                out.extend(ids.iter().cloned());
            }
        }
        out
    }
}

macro_rules! each_backend {
    ($env:ident, $body:block) => {
        for backend in backends() {
            let $env = Env::new(&backend).await;
            $body
            $env.ts.stop().await;
        }
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_ok_streams_tables() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let answer = env
            .ask(
                &env.host,
                &job,
                &x.id,
                &["scsi0", "virtio0"],
                ParentTablePurpose::Parent,
            )
            .await
            .unwrap();
        assert_eq!(answer.verdict, ParentTableVerdict::Ok);
        assert_eq!(
            answer.disks,
            vec![
                ParentDisk {
                    name: "scsi0".into(),
                    size: (5 * MIB) as u64,
                    chunks: 2,
                },
                ParentDisk {
                    name: "virtio0".into(),
                    size: MIB as u64,
                    chunks: 1,
                },
            ]
        );
        for disk in ["scsi0", "virtio0"] {
            assert_eq!(
                answer.table(disk),
                env.expected_table(&x.id, disk).await,
                "{disk}"
            );
        }
        assert!(answer.table("scsi0").iter().all(|id| id.len() == 32));
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_batches() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let size = (MAX_PARENT_BATCH as u64 + 1024) * (4 << 20);
        let (store, keys) = {
            let store = LocalFsStore::new(env.ts.local_repo_root("main"));
            let repo = Repository::open(&store, PASSWORD).await.unwrap();
            let keys = repo.read_keys().write_keys(repo.config_hash());
            (store, keys)
        };
        let mut writer = Writer::connect(&store, keys).await.unwrap();
        let disk = writer
            .vm_disk(
                "scsi0",
                &mut ZeroDisk(size),
                None,
                Some(lodestore_format::image::FullReason::NoParent),
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap();
        let vm = vm_backup(VM_A);
        let options = BackupOptions {
            agent_id: Some(env.host.id.as_bytes().to_vec()),
            ..BackupOptions::default()
        };
        let id = hex32(
            &writer
                .backup_vm(vm, vec![disk], options, &|_| {})
                .await
                .unwrap()
                .commit(&mut writer)
                .await
                .unwrap()
                .snapshot_id,
        );
        let made = env.record(&env.host, &Snap::new(VM_A, 1), id).await;
        env.verify(&made).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let answer = env
            .ask(
                &env.host,
                &job,
                &made.id,
                &["scsi0"],
                ParentTablePurpose::Parent,
            )
            .await
            .unwrap();
        assert_eq!(answer.verdict, ParentTableVerdict::Ok);
        assert_eq!(answer.batches.len(), 2, "[{}]", backend.name());
        assert!(
            answer
                .batches
                .iter()
                .all(|(_, _, ids)| ids.len() <= MAX_PARENT_BATCH)
        );
        assert_eq!(answer.table("scsi0").len() as u64, answer.disks[0].chunks);
        assert!(answer.table("scsi0").iter().all(Vec::is_empty));
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_verifies_on_request() {
    each_backend!(env, {
        let x = env.snapshot(&env.host, &Snap::new(VM_A, 1)).await;
        assert_eq!(env.verify_state(&x.job).await.as_deref(), Some("pending"));
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::Ok
        );
        assert_eq!(env.verify_state(&x.job).await.as_deref(), Some("verified"));
        let rows: i64 =
            sqlx::query("SELECT COUNT(*) AS n FROM vm_snapshot_disks WHERE snapshot_id = $1")
                .bind(&x.id)
                .fetch_one(env.pool())
                .await
                .unwrap()
                .get("n");
        assert_eq!(rows, 2);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_verification_failed() {
    each_backend!(env, {
        let mut snap = Snap::new(VM_A, 1);
        snap.unclaimed = true;
        let x = env.snapshot(&env.host, &snap).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::Unverified
        );
        assert_eq!(env.verify_state(&x.job).await.as_deref(), Some("failed"));
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::Unverified
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_no_double_verify() {
    each_backend!(env, {
        ensure_upgraded(env.ts.state(), &env.repo).await.unwrap();
        let store = LocalFsStore::new(env.ts.local_repo_root("main"));
        let attestations = |store: &LocalFsStore| {
            let store = store.clone();
            async move {
                store
                    .list(lodestore_format::attest::ATTEST_PREFIX)
                    .await
                    .unwrap()
                    .len()
            }
        };
        let x = env.snapshot(&env.host, &Snap::new(VM_A, 1)).await;
        let before = attestations(&store).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let (a, b) = tokio::join!(
            env.verdict(&job, &x, &["scsi0"]),
            env.verdict(&job, &x, &["virtio0"])
        );
        assert_eq!((a, b), (ParentTableVerdict::Ok, ParentTableVerdict::Ok));
        assert_eq!(attestations(&store).await, before + 1);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_other_key() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_B).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::OtherSource
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_other_policy() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, "vm-weekly", VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::OtherSource
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_not_found() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let unknown = "ab".repeat(32);
        let ask = |snapshot: &str, disks: &'static [&'static str]| {
            let job = job.clone();
            let snapshot = snapshot.to_string();
            let env = &env;
            async move {
                env.ask(
                    &env.host,
                    &job,
                    &snapshot,
                    disks,
                    ParentTablePurpose::Parent,
                )
                .await
                .unwrap()
                .verdict
            }
        };
        assert_eq!(
            ask(&unknown, &["scsi0"]).await,
            ParentTableVerdict::NotFound
        );
        assert_eq!(ask(&x.id, &["scsi1"]).await, ParentTableVerdict::NotFound);
        assert_eq!(
            ask(&x.id, &["scsi0", "virtio0"]).await,
            ParentTableVerdict::Ok
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_unreliable() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        sqlx::query(
            "UPDATE vm_snapshot_disks SET unreliable = 1, unreliable_at = $1 \
             WHERE snapshot_id = $2 AND disk = 'scsi0'",
        )
        .bind(now_ms())
        .bind(&x.id)
        .execute(env.pool())
        .await
        .unwrap();
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0", "virtio0"]).await,
            ParentTableVerdict::Unreliable
        );
        assert_eq!(
            env.verdict(&job, &x, &["virtio0"]).await,
            ParentTableVerdict::Ok
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_not_newest() {
    each_backend!(env, {
        let x1 = env.verified(&Snap::new(VM_A, 1)).await;
        let x2 = env.verified(&Snap::new(VM_A, 2)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x1, &["scsi0"]).await,
            ParentTableVerdict::NotNewest
        );
        assert_eq!(
            env.verdict(&job, &x2, &["scsi0"]).await,
            ParentTableVerdict::Ok
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_newer_verification_ignored() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let mut control = Snap::new(VM_A, 2);
        control.verify = true;
        env.verified(&control).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::Ok
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_catalog_sync_never_counts() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let lone = env.snapshot(&env.host, &Snap::new(VM_A, 3)).await;
        sqlx::query("UPDATE snapshots SET job_id = NULL WHERE id = $1")
            .bind(&lone.id)
            .execute(env.pool())
            .await
            .unwrap();
        let guessed = env.snapshot(&env.host, &Snap::new(VM_A, 4)).await;
        sqlx::query("UPDATE snapshots SET received_exact = 0, received_at = 4000 WHERE id = $1")
            .bind(&guessed.id)
            .execute(env.pool())
            .await
            .unwrap();
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::Ok
        );
        for made in [&lone, &guessed] {
            assert_eq!(
                env.verdict(&job, made, &["scsi0"]).await,
                ParentTableVerdict::NotFound
            );
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_newer_unverified_counts() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        env.snapshot(&env.host, &Snap::new(VM_A, 2)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::NotNewest
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_manifest_time_ignored() {
    each_backend!(env, {
        let at = |offset_ms: i64| {
            let ms = now_ms() + offset_ms;
            Some(pb::Timestamp {
                seconds: ms.div_euclid(1000),
                nanos: 0,
            })
        };
        let mut older_manifest = Snap::new(VM_A, 2);
        older_manifest.time = at(-30 * DAY_MS);
        let first = env.verified(&Snap::new(VM_A, 1)).await;
        env.verified(&older_manifest).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &first, &["scsi0"]).await,
            ParentTableVerdict::NotNewest
        );

        let mut later_manifest = Snap::new(VM_B, 1);
        later_manifest.time = at(30 * DAY_MS);
        let early_received = env.verified(&later_manifest).await;
        env.verified(&Snap::new(VM_B, 2)).await;
        let job = env.running_job(&env.host, POLICY, VM_B).await;
        assert_eq!(
            env.verdict(&job, &early_received, &["scsi0"]).await,
            ParentTableVerdict::NotNewest
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_other_cluster() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let stranger = env.second_host("pve9", "pve-other").await;
        let job = env.running_job(&stranger, POLICY, VM_A).await;
        let status = env
            .ask(
                &stranger,
                &job,
                &x.id,
                &["scsi0"],
                ParentTablePurpose::Parent,
            )
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(status.code(), Code::PermissionDenied);

        seed_facts(
            &env.ts,
            &env.host,
            node_facts("pve-other", "pve1", vec![]),
            0,
        )
        .await;
        let pinned: Option<String> = sqlx::query("SELECT pve_scope FROM agents WHERE id = $1")
            .bind(&env.host.id)
            .fetch_one(env.pool())
            .await
            .unwrap()
            .get("pve_scope");
        assert_eq!(pinned.as_deref(), Some(CLUSTER));
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::Ok
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_bounded() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let limits = Limits {
            permit_wait: Duration::from_millis(200),
            ..Limits::default()
        };
        let held = PARENT_TABLE_SLOTS
            .acquire_many(PARENT_TABLE_PERMITS as u32)
            .await
            .unwrap();
        let busy = parent_table_with(
            env.ts.state(),
            &env.host.id,
            request(&job, &x.id, &["scsi0"], ParentTablePurpose::Parent),
            limits,
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert_eq!(busy.code(), Code::Unavailable);
        drop(held);

        let mut stream = parent_table_with(
            env.ts.state(),
            &env.host.id,
            request(
                &job,
                &x.id,
                &["scsi0", "virtio0"],
                ParentTablePurpose::Parent,
            ),
            limits,
        )
        .await
        .unwrap();
        let mut order = Vec::new();
        while let Some(batch) = stream.next().await {
            if let Some(Body::Chunks(chunks)) = batch.unwrap().body {
                order.push(chunks.disk);
            }
        }
        assert_eq!(order, ["scsi0", "virtio0"]);
        assert_eq!(PARENT_TABLE_SLOTS.available_permits(), PARENT_TABLE_PERMITS);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_verification_purpose() {
    each_backend!(env, {
        let mut control = Snap::new(VM_A, 1);
        control.verify = true;
        let f = env.verified(&control).await;
        let x = env.verified(&Snap::new(VM_A, 2)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let ask = |made: &Made, purpose| {
            let (job, id) = (job.clone(), made.id.clone());
            let env = &env;
            async move {
                env.ask(&env.host, &job, &id, &["scsi0"], purpose)
                    .await
                    .unwrap()
                    .verdict
            }
        };
        assert_eq!(
            ask(&f, ParentTablePurpose::Verification).await,
            ParentTableVerdict::Ok
        );
        assert_eq!(
            ask(&f, ParentTablePurpose::Parent).await,
            ParentTableVerdict::NotFound
        );
        assert_eq!(
            ask(&x, ParentTablePurpose::Verification).await,
            ParentTableVerdict::NotFound
        );
        assert_eq!(
            ask(&x, ParentTablePurpose::Parent).await,
            ParentTableVerdict::Ok
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_other_host_same_key() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let migrated = env.second_host("pve2", CLUSTER).await;
        let job = env.running_job(&migrated, POLICY, VM_A).await;
        let answer = env
            .ask(
                &migrated,
                &job,
                &x.id,
                &["scsi0"],
                ParentTablePurpose::Parent,
            )
            .await
            .unwrap();
        assert_eq!(answer.verdict, ParentTableVerdict::Ok);
        assert_eq!(
            answer.table("scsi0"),
            env.expected_table(&x.id, "scsi0").await
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_wrong_agent() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let other = env.second_host("pve2", CLUSTER).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let denied = |status: tonic::Status| assert_eq!(status.code(), Code::PermissionDenied);
        denied(
            env.ask(&other, &job, &x.id, &["scsi0"], ParentTablePurpose::Parent)
                .await
                .map(|_| ())
                .unwrap_err(),
        );
        denied(
            env.ask(
                &env.host,
                "no-such-job",
                &x.id,
                &["scsi0"],
                ParentTablePurpose::Parent,
            )
            .await
            .map(|_| ())
            .unwrap_err(),
        );
        sqlx::query("UPDATE jobs SET state = 'succeeded' WHERE id = $1")
            .bind(&job)
            .execute(env.pool())
            .await
            .unwrap();
        denied(
            env.ask(
                &env.host,
                &job,
                &x.id,
                &["scsi0"],
                ParentTablePurpose::Parent,
            )
            .await
            .map(|_| ())
            .unwrap_err(),
        );
        let files = env.running_job(&env.host, POLICY, VM_A).await;
        sqlx::query("UPDATE jobs SET source_ref = '' WHERE id = $1")
            .bind(&files)
            .execute(env.pool())
            .await
            .unwrap();
        denied(
            env.ask(
                &env.host,
                &files,
                &x.id,
                &["scsi0"],
                ParentTablePurpose::Parent,
            )
            .await
            .map(|_| ())
            .unwrap_err(),
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_bad_request() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let many: Vec<&str> = (0..65).map(|_| "scsi0").collect();
        let cases: Vec<(&str, Vec<&str>, ParentTablePurpose)> = vec![
            (&x.id, vec![], ParentTablePurpose::Parent),
            (&x.id, vec!["scsi0", "scsi0"], ParentTablePurpose::Parent),
            (&x.id, many, ParentTablePurpose::Parent),
            (&x.id, vec!["scsi01"], ParentTablePurpose::Parent),
            (&x.id, vec!["../scsi0"], ParentTablePurpose::Parent),
            (&x.id, vec!["scsi0"], ParentTablePurpose::Unspecified),
            ("not-hex", vec!["scsi0"], ParentTablePurpose::Parent),
        ];
        for (snapshot, disks, purpose) in cases {
            let status = env
                .ask(&env.host, &job, snapshot, &disks, purpose)
                .await
                .map(|_| ())
                .unwrap_err();
            assert_eq!(status.code(), Code::InvalidArgument, "{snapshot} {disks:?}");
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_forgotten_snapshot_is_gone() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        forget_snapshot(env.ts.state(), &env.repo, &x.id)
            .await
            .unwrap();
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        assert_eq!(
            env.verdict(&job, &x, &["scsi0"]).await,
            ParentTableVerdict::NotFound
        );
    });
}

async fn open_stream(
    env: &Env,
    agent: &str,
    job: &str,
    x: &Made,
    limits: Limits,
) -> Result<lodestore_server::grpc::parent_table::ParentStream, tonic::Status> {
    parent_table_with(
        env.ts.state(),
        agent,
        request(
            job,
            &x.id,
            &["scsi0", "virtio0"],
            ParentTablePurpose::Parent,
        ),
        limits,
    )
    .await
}

async fn chunk_disks(
    mut stream: lodestore_server::grpc::parent_table::ParentStream,
) -> Vec<String> {
    let mut order = Vec::new();
    while let Some(batch) = stream.next().await {
        if let Some(Body::Chunks(chunks)) = batch.unwrap().body {
            order.push(chunks.disk);
        }
    }
    order
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_one_stream_per_agent() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let limits = Limits {
            permit_wait: Duration::from_millis(200),
            ..Limits::default()
        };
        let unread = open_stream(&env, &env.host.id, &job, &x, limits)
            .await
            .unwrap();
        let busy = open_stream(&env, &env.host.id, &job, &x, limits)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(busy.code(), Code::Unavailable, "{busy:?}");
        assert!(PARENT_TABLE_SLOTS.available_permits() > 0);

        let other = env.second_host("pve2", CLUSTER).await;
        let other_job = env.running_job(&other, POLICY, VM_A).await;
        let served = open_stream(&env, &other.id, &other_job, &x, limits)
            .await
            .unwrap();
        assert_eq!(chunk_disks(served).await, ["scsi0", "virtio0"]);

        drop(unread);
        let again = open_stream(&env, &env.host.id, &job, &x, limits)
            .await
            .unwrap();
        assert_eq!(chunk_disks(again).await, ["scsi0", "virtio0"]);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_parent_table_slow_reader_dropped() {
    each_backend!(env, {
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let job = env.running_job(&env.host, POLICY, VM_A).await;
        let limits = Limits {
            permit_wait: Duration::from_millis(200),
            send_timeout: Duration::from_millis(200),
            ..Limits::default()
        };
        let unread = open_stream(&env, &env.host.id, &job, &x, limits)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while PARENT_TABLE_SLOTS.available_permits() < PARENT_TABLE_PERMITS {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a stream nobody reads keeps its slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            chunk_disks(unread).await,
            ["scsi0"],
            "the stream ends before the table does"
        );
        let again = open_stream(&env, &env.host.id, &job, &x, limits)
            .await
            .unwrap();
        assert_eq!(chunk_disks(again).await, ["scsi0", "virtio0"]);
    });
}
