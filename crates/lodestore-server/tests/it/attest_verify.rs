use crate::adv_support;
use crate::common;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use adv_support::{attacker_keys, plant_blobs};
use common::{AgentEnv, TestServer, WAIT, backends, wait_until};
use lodestore_format::attest::{
    ATTEST_PREFIX, MARKER_LEGACY_SHARDS, put_attestation, read_attestations,
};
use lodestore_format::chunker::blob_id;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId, Entropy};
use lodestore_format::index::{hex32, index_object_key, open_shard, parse_hex32};
use lodestore_format::pack::pack_object_key;
use lodestore_format::pb;
use lodestore_format::provenance::{
    ALL_SIGNED_STORED_IN_FUTURE, FUTURE_TOLERANCE_MS, LatestScope, LatestWarning,
    NO_VERIFIED_SNAPSHOT, ProvenanceSet,
};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::source::{self, Meta, SourceKey};
use lodestore_format::store::{BlobError, BlobStore, ListEntry, LocalFsStore, put_named};
use lodestore_format::verify_snapshot::snapshot_index_refs;
use lodestore_format::verify_snapshot::{PackFrames, VerifyMemo};
use lodestore_format::writer::{BackupOptions, Writer};
use lodestore_server::alerts::inputs::gather;
use lodestore_server::catalog::retention::{after_backup, plan_policy};
use lodestore_server::catalog::{open_repository, sync_repository};
use lodestore_server::config::Config;
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::attest::memo::DbMemo;
use lodestore_server::maintenance::attest::verify::{
    Verdict, repo_locks, verify_now, verify_then_retain,
};
use lodestore_server::maintenance::attest::{
    consolidate_due, consolidate_repository, ensure_upgraded, record_distrusted, record_verified,
    remove_rejected_due, remove_rejected_repository, resume_interrupted, tick_once,
};
use lodestore_server::maintenance::gc::cycle::{StepOutcome, step};
use lodestore_server::maintenance::gc::{GcOrigin, GcSettings, GcState, db as gc_db, start_cycle};
use lodestore_server::state::AppState;
use proptest::prelude::{Just, ProptestConfig, Strategy, prop_assert, prop_assert_eq, prop_oneof};
use proptest::test_runner::{TestCaseError, TestRunner};
use serde_json::Value;
use sqlx::Row;

const PASSWORD: &[u8] = b"test-password";
const HOST: &str = "h1";
const POLICY: &str = "daily";

struct Env {
    ts: TestServer,
    repo: String,
    store: LocalFsStore,
}

#[derive(Clone, Copy, PartialEq)]
enum Plant {
    None,
    AfterUpgrade,
    BeforeUpgrade,
}

impl Env {
    async fn new(backend: &common::Backend) -> Env {
        Env::new_with(backend, |_| {}).await
    }

    async fn new_with(backend: &common::Backend, tweak: impl FnOnce(&mut Config)) -> Env {
        let ts = TestServer::start_with(backend, |c| {
            c.schedule_tick_secs = 0;
            tweak(c);
        })
        .await;
        let repo = ts.create_local_repository("main").await;
        let store = LocalFsStore::new(ts.local_repo_root("main"));
        let env = Env { ts, repo, store };
        env.host().await;
        env.policy("  retention:\n    keepLast: 1\n").await;
        env
    }

    fn pool(&self) -> &sqlx::AnyPool {
        &self.ts.state().db.pool
    }

    async fn host(&self) {
        self.host_named(HOST).await;
    }

    async fn host_named(&self, id: &str) {
        self.host_in(id, &self.repo).await;
    }

    async fn host_in(&self, id: &str, repository_id: &str) {
        sqlx::query(
            "INSERT INTO agents (id, hostname, repository_id, labels_json, os, arch, version, \
             status, enrolled_at, cert_serial, cert_issued_at, cert_not_after, last_seen_at) \
             VALUES ($1, $1, $2, '[]', 'linux', 'x86_64', '0.1.0', 'active', $3, 'serial', $3, $4, $3)",
        )
        .bind(id)
        .bind(repository_id)
        .bind(now_ms() - 3_600_000)
        .bind(now_ms() + 86_400_000_000)
        .execute(self.pool())
        .await
        .unwrap();
    }

    async fn policy(&self, extra: &str) {
        let yaml = format!(
            "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {POLICY}\n\
             spec:\n  repository: main\n  selector:\n    hosts: [{HOST}]\n  paths: [/etc]\n{extra}"
        );
        let policy = lodestore_policy::parse_yaml(&yaml).unwrap();
        sqlx::query(
            "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
             created_at, updated_at) VALUES ($1, $1, $2, $3, $4, 1, $5, $5)",
        )
        .bind(POLICY)
        .bind(&self.repo)
        .bind(&yaml)
        .bind(serde_json::to_string(&policy).unwrap())
        .bind(now_ms() - 86_400_000)
        .execute(self.pool())
        .await
        .unwrap();
    }

    async fn server_keys(&self) -> lodestore_format::keys::ReadKeys {
        open_repository(self.ts.state(), &self.repo)
            .await
            .unwrap()
            .keys
    }

    async fn upgrade(&self) {
        ensure_upgraded(self.ts.state(), &self.repo).await.unwrap();
    }

    async fn writer_keys(&self) -> (Repository, lodestore_format::keys::WriteKeys) {
        writer_keys_in(&self.store).await
    }

    fn source(&self, label: &str) -> (PathBuf, Vec<u8>) {
        let dir = self.ts.dir.path().join(format!("src-{label}"));
        std::fs::create_dir_all(&dir).unwrap();
        let content = format!("content of {label}, unique to this test").into_bytes();
        std::fs::write(dir.join("file.txt"), &content).unwrap();
        (dir, content)
    }

    async fn snapshot(&self, label: &str, plant: Plant) -> (String, Option<BlobId>) {
        self.snapshot_with(label, plant, 0).await
    }

    async fn snapshot_with(
        &self,
        label: &str,
        plant: Plant,
        extra: usize,
    ) -> (String, Option<BlobId>) {
        let (dir, content) = self.source(label);
        if extra > 0 {
            std::fs::write(dir.join("big.bin"), noise(extra, label.len() as u64)).unwrap();
        }
        let (repo, keys) = self.writer_keys().await;
        let mut planted = None;
        if plant != Plant::None {
            let id = blob_id(repo.read_keys().k_id(), &content);
            planted = Some(
                plant_blobs(&self.store, &attacker_keys(&repo), &[(id, BLOB_TYPE_DATA)]).await,
            );
        }
        if plant == Plant::BeforeUpgrade {
            self.upgrade().await;
        }
        let mut writer = if plant == Plant::BeforeUpgrade {
            Writer::connect_attested(&self.store, keys, &HashSet::new(), &HashSet::new()).await
        } else {
            Writer::connect(&self.store, keys).await
        }
        .unwrap();
        let out = writer
            .backup(
                &[dir],
                BackupOptions {
                    agent_id: Some(HOST.as_bytes().to_vec()),
                    ..BackupOptions::default()
                },
                &|_| {},
            )
            .await
            .expect("backup");
        let refs = snapshot_index_refs(&self.store, repo.read_keys(), &out.snapshot_id)
            .await
            .unwrap();
        if let Some(planted) = planted {
            assert!(refs.contains(&planted), "the writer did not deduplicate");
        }
        (hex32(&out.snapshot_id), planted)
    }

    async fn job(&self, id: &str, snapshot_id: &str, verify_state: &str) {
        self.job_row(HOST, id, snapshot_id, verify_state).await;
    }

    async fn job_row(&self, host: &str, id: &str, snapshot_id: &str, verify_state: &str) {
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, state, spec, queued_at, \
             finished_at, snapshot_id, verify_state) \
             VALUES ($1, $2, $3, 'schedule', 'succeeded', $4, $5, $5, $6, $7)",
        )
        .bind(id)
        .bind(host)
        .bind(POLICY)
        .bind(Vec::<u8>::new())
        .bind(now_ms())
        .bind(snapshot_id)
        .bind(verify_state)
        .execute(self.pool())
        .await
        .unwrap();
    }

    async fn column(&self, job: &str, column: &str) -> Option<String> {
        sqlx::query(
            "SELECT state, verify_state, error_code, error_message, retention_json \
             FROM jobs WHERE id = $1",
        )
        .bind(job)
        .fetch_one(self.pool())
        .await
        .unwrap()
        .try_get(column)
        .unwrap()
    }

    async fn verify_next_at(&self, job: &str) -> Option<i64> {
        sqlx::query("SELECT verify_next_at FROM jobs WHERE id = $1")
            .bind(job)
            .fetch_one(self.pool())
            .await
            .unwrap()
            .try_get("verify_next_at")
            .unwrap()
    }

    async fn shift_retry_log(&self, job: &str, back_ms: i64) {
        sqlx::query(
            "UPDATE job_events SET at = at - $1 WHERE job_id = $2 AND kind = 'verification_retry'",
        )
        .bind(back_ms)
        .bind(job)
        .execute(self.pool())
        .await
        .unwrap();
    }

    async fn events(&self, job: &str, kind: &str) -> Vec<String> {
        sqlx::query("SELECT message FROM job_events WHERE job_id = $1 AND kind = $2")
            .bind(job)
            .bind(kind)
            .fetch_all(self.pool())
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get("message").unwrap())
            .collect()
    }

    async fn snapshot_json(&self, id: &str) -> Value {
        let response = self
            .ts
            .api()
            .await
            .get(&format!("/api/v1/snapshots/{id}"))
            .await;
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }

    async fn attested(&self) -> HashSet<BlobId> {
        read_attestations(&self.store, &self.server_keys().await)
            .await
            .unwrap()
            .shards
    }

    async fn verify(&self, job: &str) {
        verify_then_retain(self.ts.state().clone(), job.to_string()).await;
    }

    async fn assert_failed(&self, job: &str, snapshot_id: &str) {
        assert_eq!(self.column(job, "state").await.unwrap(), "failed");
        assert_eq!(
            self.column(job, "error_code").await.unwrap(),
            "verification_failed"
        );
        assert_eq!(self.column(job, "verify_state").await.unwrap(), "failed");
        let events = self.events(job, "verification_failed").await;
        assert_eq!(events.len(), 1);
        let snapshot = self.snapshot_json(snapshot_id).await;
        assert!(
            snapshot["unverified_reason"]
                .as_str()
                .is_some_and(|r| !r.is_empty()),
            "{snapshot}"
        );
        assert_eq!(snapshot["job_id"], job);
    }
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ seed.wrapping_mul(0xD1B5_4A32_D192_ED03);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

async fn writer_keys_in(store: &LocalFsStore) -> (Repository, lodestore_format::keys::WriteKeys) {
    let repo = Repository::open(store, PASSWORD).await.unwrap();
    let keys = repo.read_keys().write_keys(repo.config_hash());
    (repo, keys)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_attests_finished_backup() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        ensure_upgraded(env.ts().state(), &env.repo).await.unwrap();
        let dir = env.work.path().join("data");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"alpha alpha alpha").unwrap();
        let snapshot_id = env.backup(&[&dir]).await;

        let pool = &env.ts().state().db.pool;
        let verified = wait_until(WAIT, || async {
            sqlx::query("SELECT verify_state FROM jobs WHERE snapshot_id = $1")
                .bind(&snapshot_id)
                .fetch_one(pool)
                .await
                .unwrap()
                .try_get::<Option<String>, _>("verify_state")
                .unwrap()
                .as_deref()
                == Some("verified")
        })
        .await;
        assert!(verified, "{}", backend.name());

        let source = open_repository(env.ts().state(), &env.repo).await.unwrap();
        let id: BlobId = parse_hex32(&snapshot_id).unwrap();
        let refs = snapshot_index_refs(&source.store, &source.keys, &id)
            .await
            .unwrap();
        let attested = read_attestations(&source.store, &source.keys)
            .await
            .unwrap()
            .shards;
        assert!(!refs.is_empty());
        assert!(refs.iter().all(|r| attested.contains(r)));

        let job = sqlx::query("SELECT state FROM jobs WHERE snapshot_id = $1")
            .bind(&snapshot_id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(job.try_get::<String, _>("state").unwrap(), "succeeded");
        let snapshot = env.json(&format!("/api/v1/snapshots/{snapshot_id}")).await;
        assert!(snapshot["unverified_reason"].is_null(), "{snapshot}");
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_fails_job_deduped_against_planted_shard() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, planted) = env.snapshot("planted", Plant::AfterUpgrade).await;
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        env.assert_failed("j1", &snapshot_id).await;
        assert!(
            !env.attested().await.contains(&planted.unwrap()),
            "{}",
            backend.name()
        );
        let reason = env.events("j1", "verification_failed").await.remove(0);
        assert!(reason.contains("could not verify"));
        let inputs = gather(env.ts.state(), now_ms()).await.unwrap();
        let failure = inputs
            .hosts
            .iter()
            .flat_map(|h| &h.pairs)
            .find(|p| p.policy == POLICY)
            .and_then(|p| p.last_failure.as_ref());
        assert!(failure.is_some());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_fails_job_deduped_against_shard_planted_before_upgrade() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let (snapshot_id, planted) = env.snapshot("before-upgrade", Plant::BeforeUpgrade).await;
        let planted = planted.unwrap();
        assert!(env.attested().await.contains(&planted));
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        env.assert_failed("j1", &snapshot_id).await;
        let verified =
            lodestore_server::maintenance::attest::load_verified(env.ts.state(), &env.repo)
                .await
                .unwrap();
        assert!(!verified.contains(&planted), "{}", backend.name());
        env.ts.stop().await;
    }
}

/// A host's shard whose frames open but which lists shards it supersedes
/// may serve its own snapshot, but the server never attests it: that would
/// let a host hide other shards from readers and cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_does_not_attest_superseding_host_shard() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (original, _) = env.snapshot("supersedes", Plant::None).await;
        let keys = env.server_keys().await;
        let id: BlobId = parse_hex32(&original).unwrap();
        let bytes = BlobStore::get(&env.store, &snapshot_object_key(&id))
            .await
            .unwrap();
        let mut snapshot = lodestore_format::snapshot::open_snapshot(
            keys.hpke_private_key(),
            keys.repo_id(),
            &id,
            &bytes,
        )
        .unwrap();
        let honest: BlobId = snapshot.index_refs[0].as_slice().try_into().unwrap();
        let bytes = BlobStore::get(&env.store, &index_object_key(&honest))
            .await
            .unwrap();
        let shard = open_shard(keys.k_idx(), keys.repo_id(), &honest, &bytes).unwrap();
        let (forged, bytes) = lodestore_format::index::seal_shard_superseding(
            keys.k_idx(),
            keys.repo_id(),
            shard.packs,
            vec![[7u8; 32]],
            &mut Entropy::os(),
        )
        .unwrap();
        put_named(&env.store, &index_object_key(&forged), bytes)
            .await
            .unwrap();
        snapshot.index_refs[0] = forged.to_vec();
        let (rewritten, bytes) = lodestore_format::snapshot::seal_snapshot(
            &snapshot,
            keys.hpke_public_key(),
            keys.repo_id(),
            &mut Entropy::os(),
        )
        .unwrap();
        put_named(&env.store, &snapshot_object_key(&rewritten), bytes)
            .await
            .unwrap();
        env.job("j1", &hex32(&rewritten), "pending").await;

        env.verify("j1").await;

        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("verified"),
            "[{}] {:?}",
            backend.name(),
            env.column("j1", "error_message").await
        );
        assert!(
            !env.attested().await.contains(&forged),
            "[{}] a host's superseding shard was attested",
            backend.name()
        );
        env.ts.stop().await;
    }
}

/// A job that names a snapshot the catalog already links to another job
/// fails, and leaves that job's snapshot alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_fails_job_naming_another_jobs_snapshot() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("claimed", Plant::None).await;
        env.job("j0", &snapshot_id, "verified").await;
        let link = lodestore_server::catalog::JobLink {
            job_id: "j0",
            host_id: HOST,
        };
        lodestore_server::catalog::ingest_snapshot(
            env.ts.state(),
            &env.repo,
            &snapshot_id,
            Some(link),
        )
        .await
        .unwrap();
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("failed"),
            "{}",
            backend.name()
        );
        assert_eq!(
            env.column("j1", "error_code").await.as_deref(),
            Some("verification_failed")
        );
        let snapshot = env.snapshot_json(&snapshot_id).await;
        assert_eq!(snapshot["job_id"], "j0");
        assert!(snapshot["unverified_reason"].is_null(), "{snapshot}");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_resumes_after_restart() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("resume", Plant::None).await;
        let keys = env.server_keys().await;
        let id: BlobId = parse_hex32(&snapshot_id).unwrap();
        let refs = snapshot_index_refs(&env.store, &keys, &id).await.unwrap();
        assert!(!refs.is_empty());
        record_verified(env.ts.state(), &env.repo, &refs[..1])
            .await
            .unwrap();
        env.job("j1", &snapshot_id, "running").await;

        resume_interrupted(env.ts.state()).await.unwrap();
        assert_eq!(env.column("j1", "verify_state").await.unwrap(), "pending");
        tick_once(env.ts.state()).await.unwrap();

        let verified = wait_until(WAIT, || async {
            env.column("j1", "verify_state").await.as_deref() == Some("verified")
        })
        .await;
        assert!(verified, "{}", backend.name());
        let attested = env.attested().await;
        assert!(
            refs.iter().all(|r| attested.contains(r)),
            "{}",
            backend.name()
        );
        env.ts.stop().await;
    }
}

/// Checks cut short by a restart are queued again before the server
/// accepts agents, so a job finishing meanwhile is never checked twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_restart_requeues_before_serving() {
    for backend in backends() {
        let mut env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("requeue", Plant::None).await;
        env.job("j1", &snapshot_id, "running").await;

        env.ts.restart().await;

        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("pending"),
            "{}",
            backend.name()
        );
        env.ts.stop().await;
    }
}

/// A job whose log is full still gets an hour of retries counted on the
/// server's clock, not from the finish time its agent reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_retry_window_ignores_agent_finish_time() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let keys = env.server_keys().await;
        put_attestation(&env.store, &keys, &[], &[], Vec::new(), &mut Entropy::os())
            .await
            .unwrap();
        let (snapshot_id, _) = env.snapshot("full-log", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;
        sqlx::query("UPDATE jobs SET finished_at = $1, log_lines = 5000 WHERE id = 'j1'")
            .bind(now_ms() - 86_400_000)
            .execute(env.pool())
            .await
            .unwrap();

        env.verify("j1").await;

        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("pending"),
            "[{}] {:?}",
            backend.name(),
            env.column("j1", "error_message").await
        );
        assert_eq!(env.column("j1", "state").await.unwrap(), "succeeded");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_retention_waits_for_verification() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("retain", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;
        assert!(env.column("j1", "retention_json").await.is_none());

        env.verify("j1").await;

        assert_eq!(env.column("j1", "verify_state").await.unwrap(), "verified");
        assert!(
            env.column("j1", "retention_json").await.is_some(),
            "{}",
            backend.name()
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_skips_unchecked_job_and_keeps_retention() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("legacy", Plant::None).await;
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, state, spec, queued_at, \
             finished_at, snapshot_id) VALUES ('j0', $1, $2, 'schedule', 'succeeded', $3, $4, $4, $5)",
        )
        .bind(HOST)
        .bind(POLICY)
        .bind(Vec::<u8>::new())
        .bind(now_ms())
        .bind(&snapshot_id)
        .execute(env.pool())
        .await
        .unwrap();
        env.verify("j0").await;
        assert!(env.column("j0", "retention_json").await.is_some());
        after_backup(env.ts.state(), "j0").await.unwrap();
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_gives_up_after_retry_window() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let keys = env.server_keys().await;
        put_attestation(&env.store, &keys, &[], &[], Vec::new(), &mut Entropy::os())
            .await
            .unwrap();
        assert_eq!(
            lodestore_format::store::BlobStore::list(&env.store, ATTEST_PREFIX)
                .await
                .unwrap()
                .len(),
            1
        );
        let (snapshot_id, _) = env.snapshot("giveup", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;
        env.verify("j1").await;

        assert_eq!(env.column("j1", "state").await.unwrap(), "succeeded");
        assert_eq!(env.column("j1", "verify_state").await.unwrap(), "pending");
        assert_eq!(env.events("j1", "verification_retry").await.len(), 1);

        sqlx::query(
            "UPDATE job_events SET at = at - 3600001 WHERE job_id = 'j1' AND kind = 'verification_retry'",
        )
        .execute(env.pool())
        .await
        .unwrap();
        env.verify("j1").await;

        env.assert_failed("j1", &snapshot_id).await;
        let message = env.column("j1", "error_message").await.unwrap();
        assert!(message.contains("1 hour"), "{message}");
        assert!(
            message.contains("refusing to sign its shards again"),
            "{message}"
        );
        env.ts.stop().await;
    }
}

/// A job whose store keeps failing is tried again after a pause that grows
/// but stays inside the one-hour window, and fails when the window ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_retry_backs_off_within_the_window() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let keys = env.server_keys().await;
        put_attestation(&env.store, &keys, &[], &[], Vec::new(), &mut Entropy::os())
            .await
            .unwrap();
        let (snapshot_id, _) = env.snapshot("backoff", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;
        let first = env.verify_next_at("j1").await.unwrap();
        let wait = first - now_ms();
        assert!((14_000..=16_000).contains(&wait), "{wait}");
        assert_eq!(env.column("j1", "verify_state").await.unwrap(), "pending");

        tick_once(env.ts.state()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(env.verify_next_at("j1").await, Some(first));

        sqlx::query("UPDATE jobs SET verify_next_at = 0 WHERE id = 'j1'")
            .execute(env.pool())
            .await
            .unwrap();
        tick_once(env.ts.state()).await.unwrap();
        let again = wait_until(WAIT, || async {
            env.verify_next_at("j1").await.is_some_and(|at| at > 0)
        })
        .await;
        assert!(again, "{}", backend.name());

        env.shift_retry_log("j1", 20 * 60_000).await;
        env.verify("j1").await;
        let wait = env.verify_next_at("j1").await.unwrap() - now_ms();
        assert!((599_000..=601_000).contains(&wait), "{wait}");

        env.shift_retry_log("j1", 38 * 60_000).await;
        env.verify("j1").await;
        let started: i64 = sqlx::query(
            "SELECT MIN(at) AS first_at FROM job_events \
             WHERE job_id = 'j1' AND kind = 'verification_retry'",
        )
        .fetch_one(env.pool())
        .await
        .unwrap()
        .get("first_at");
        let last = env.verify_next_at("j1").await.unwrap();
        assert!((last - (started + 3_600_000)).abs() <= 1000, "{last}");

        env.shift_retry_log("j1", 3_600_000).await;
        env.verify("j1").await;
        env.assert_failed("j1", &snapshot_id).await;
        env.ts.stop().await;
    }
}

/// The tick starts verifications and goes on: a long check holds neither the
/// tick nor the checks of other jobs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_tick_does_not_wait_for_a_verification() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("tick", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        let locks = repo_locks(&env.repo);
        let sweep = locks.sweep.write().await;
        let ticked = tokio::time::timeout(Duration::from_secs(2), tick_once(env.ts.state())).await;
        assert!(matches!(ticked, Ok(Ok(()))), "{}", backend.name());
        let running = wait_until(WAIT, || async {
            env.column("j1", "verify_state").await.as_deref() == Some("running")
        })
        .await;
        assert!(running, "{}", backend.name());

        drop(sweep);
        let verified = wait_until(WAIT, || async {
            env.column("j1", "verify_state").await.as_deref() == Some("verified")
        })
        .await;
        assert!(verified, "{}", backend.name());
        env.ts.stop().await;
    }
}

impl Env {
    async fn enable_gc(&self) {
        sqlx::query("UPDATE agents SET capabilities_json = '[\"gc_v1\"]' WHERE id = $1")
            .bind(HOST)
            .execute(self.pool())
            .await
            .unwrap();
        let settings = GcSettings {
            enabled: true,
            ..GcSettings::default()
        };
        gc_db::save_settings(self.ts.state(), &self.repo, &settings)
            .await
            .unwrap();
    }

    /// Removes the snapshot, so that its packs hold nothing alive, and makes
    /// every pack in the bucket old enough for cleanup.
    fn forget_and_age(&self, snapshot_id: &str) {
        let root = self.ts.local_repo_root("main");
        let id = parse_hex32(snapshot_id).unwrap();
        std::fs::remove_file(root.join(snapshot_object_key(&id))).unwrap();
        let old = SystemTime::now() - Duration::from_secs(3 * 86_400);
        for path in walk(&root.join("packs")) {
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
    }

    /// Steps a new cleanup cycle on the real clock until it waits out the
    /// pause; returns its id and a time past the pause.
    async fn gc_marked(&self) -> (String, i64) {
        let id = start_cycle(
            self.ts.state(),
            &self.repo,
            false,
            GcOrigin::Manual,
            "admin",
        )
        .await
        .unwrap();
        loop {
            match step(self.ts.state(), &id, now_ms()).await.unwrap() {
                StepOutcome::Advanced(_) => {}
                StepOutcome::Waiting { until_ms } => return (id, until_ms + 1_000),
                other => panic!("the cycle was expected to wait out the pause: {other:?}"),
            }
        }
    }
}

/// Steps the cycle on a clock past the pause until it ends.
async fn gc_finish(state: AppState, id: String, later: i64) {
    loop {
        match step(&state, &id, later).await.unwrap() {
            StepOutcome::Advanced(_) => {}
            StepOutcome::Finished(state) => {
                assert_eq!(state, GcState::Done);
                return;
            }
            other => panic!("the cycle stopped on {other:?}"),
        }
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// A backup whose verification has not run yet when a cleanup cycle
/// compacts the index and sweeps: the cycle must not move the backup's own
/// shard into one the server does not vouch for, or the verification that
/// follows fails an honest job.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_backup_pending_through_gc_cycle_is_verified() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.enable_gc().await;
        let (gone, _) = env.snapshot("gone", Plant::None).await;
        env.forget_and_age(&gone);
        let (snapshot_id, _) = env.snapshot("fresh", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        let (cycle, later) = env.gc_marked().await;
        gc_finish(env.ts.state().clone(), cycle, later).await;
        env.verify("j1").await;

        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("verified"),
            "[{}] {:?}",
            backend.name(),
            env.column("j1", "error_message").await
        );
        assert_eq!(env.column("j1", "state").await.unwrap(), "succeeded");
        env.ts.stop().await;
    }
}

/// A verification that is reading the bucket holds a cleanup back from
/// deleting: the sweep starts only once the verification lets go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_gc_sweep_waits_for_running_verification() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.enable_gc().await;
        let (gone, _) = env.snapshot("gone", Plant::None).await;
        env.forget_and_age(&gone);
        let (cycle, later) = env.gc_marked().await;
        let index = env.ts.local_repo_root("main").join("index");

        let locks = repo_locks(&env.repo);
        let reading = locks.sweep.read().await;
        let before = walk(&index);
        let mut finish = tokio::spawn(gc_finish(env.ts.state().clone(), cycle.clone(), later));
        let deciding = wait_until(WAIT, || async {
            let state: String = sqlx::query("SELECT state FROM gc_cycles WHERE id = $1")
                .bind(&cycle)
                .fetch_one(env.pool())
                .await
                .unwrap()
                .get("state");
            state != "waiting" && state != "verifying"
        })
        .await;
        assert!(
            deciding,
            "[{}] the cycle never got past verifying",
            backend.name()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut finish)
                .await
                .is_err(),
            "[{}] the sweep ran while a verification was reading",
            backend.name()
        );
        assert!(
            before.iter().all(|p| p.exists()),
            "[{}] a shard went while a verification was reading",
            backend.name()
        );

        drop(reading);
        finish.await.unwrap();
        assert!(
            before.iter().any(|p| !p.exists()),
            "[{}] the cycle deleted no shard, so it proved nothing",
            backend.name()
        );
        env.ts.stop().await;
    }
}

/// A shard that names a pack which never reached the bucket fails the job
/// at once; it is not mistaken for data a cleanup moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_fails_job_deduped_against_shard_of_missing_pack() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, planted) = env.snapshot("no-pack", Plant::AfterUpgrade).await;
        let planted = planted.unwrap();
        let keys = env.server_keys().await;
        let bytes = BlobStore::get(&env.store, &index_object_key(&planted))
            .await
            .unwrap();
        let shard = open_shard(keys.k_idx(), keys.repo_id(), &planted, &bytes).unwrap();
        for record in &shard.packs {
            let pack: BlobId = record.pack_id.as_slice().try_into().unwrap();
            std::fs::remove_file(env.ts.local_repo_root("main").join(pack_object_key(&pack)))
                .unwrap();
        }
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        env.assert_failed("j1", &snapshot_id).await;
        let message = env.column("j1", "error_message").await.unwrap();
        assert!(
            message.contains("pack is missing"),
            "[{}] {message}",
            backend.name()
        );
        assert!(env.events("j1", "verification_retry").await.is_empty());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_fails_job_with_foreign_policy_tag() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (dir, _) = env.source("foreign-tag");
        let (_, keys) = env.writer_keys().await;
        let mut writer = Writer::connect(&env.store, keys).await.unwrap();
        let out = writer
            .backup(
                &[dir],
                BackupOptions {
                    agent_id: Some(HOST.as_bytes().to_vec()),
                    tags: vec!["policy=other".to_string()],
                    ..BackupOptions::default()
                },
                &|_| {},
            )
            .await
            .expect("backup");
        let snapshot_id = hex32(&out.snapshot_id);
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        assert_eq!(env.column("j1", "state").await.as_deref(), Some("failed"));
        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("failed"),
            "{}",
            backend.name()
        );
        assert_eq!(
            env.column("j1", "error_code").await.as_deref(),
            Some("verification_failed")
        );
        let message = env.column("j1", "error_message").await.unwrap();
        assert!(message.contains("tagged for policy"), "{message}");
        let linked: i64 = sqlx::query("SELECT COUNT(*) AS n FROM snapshots WHERE job_id = 'j1'")
            .fetch_one(env.pool())
            .await
            .unwrap()
            .try_get("n")
            .unwrap();
        assert_eq!(linked, 0);
        env.ts.stop().await;
    }
}

#[tokio::test]
async fn attest_verify_clips_a_long_foreign_policy_tag_in_the_job_error() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (dir, _) = env.source("long-tag");
        let (_, keys) = env.writer_keys().await;
        let mut writer = Writer::connect(&env.store, keys).await.unwrap();
        let out = writer
            .backup(
                &[dir],
                BackupOptions {
                    agent_id: Some(HOST.as_bytes().to_vec()),
                    tags: vec![format!("policy={}", "x".repeat(100_000))],
                    ..BackupOptions::default()
                },
                &|_| {},
            )
            .await
            .expect("backup");
        let snapshot_id = hex32(&out.snapshot_id);
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        assert_eq!(
            env.column("j1", "error_code").await.as_deref(),
            Some("verification_failed"),
            "{}",
            backend.name()
        );
        let message = env.column("j1", "error_message").await.unwrap();
        assert!(message.contains("tagged for policy"), "{}", backend.name());
        assert!(
            message.len() < 4096 + 256,
            "{}: {}",
            backend.name(),
            message.len()
        );
        env.ts.stop().await;
    }
}

const GUEST_A: &str = "proxmox-vm/pve1/11111111-1111-4111-8111-111111111111";
const GUEST_B: &str = "proxmox-vm/pve1/22222222-2222-4222-8222-222222222222";

fn claim(key: &str) -> Option<pb::Source> {
    Some(pb::Source {
        key: key.to_string(),
        meta: Vec::new(),
    })
}

impl Env {
    async fn snapshot_claiming(&self, label: &str, source: Option<pb::Source>) -> String {
        self.snapshot_on(HOST, label, source, None).await
    }

    async fn snapshot_on(
        &self,
        host: &str,
        label: &str,
        source: Option<pb::Source>,
        time: Option<pb::Timestamp>,
    ) -> String {
        self.snapshot_in(&self.store, host, label, source, time)
            .await
    }

    async fn snapshot_in(
        &self,
        store: &LocalFsStore,
        host: &str,
        label: &str,
        source: Option<pb::Source>,
        time: Option<pb::Timestamp>,
    ) -> String {
        let (dir, _) = self.source(label);
        let (_, keys) = writer_keys_in(store).await;
        let mut writer = Writer::connect(store, keys).await.unwrap();
        let out = writer
            .backup(
                &[dir],
                BackupOptions {
                    agent_id: Some(host.as_bytes().to_vec()),
                    source,
                    time,
                    ..BackupOptions::default()
                },
                &|_| {},
            )
            .await
            .expect("backup");
        hex32(&out.snapshot_id)
    }

    async fn job_of_source(&self, id: &str, snapshot_id: &str, key: &str, meta: Option<&str>) {
        self.job_on(HOST, id, snapshot_id, key, meta).await;
    }

    async fn job_on(&self, host: &str, id: &str, snapshot_id: &str, key: &str, meta: Option<&str>) {
        self.job_row(host, id, snapshot_id, "pending").await;
        sqlx::query("UPDATE jobs SET source_ref = $1, source_meta_json = $2 WHERE id = $3")
            .bind(key)
            .bind(meta)
            .bind(id)
            .execute(self.pool())
            .await
            .unwrap();
    }

    async fn signed_source(&self, snapshot_id: &str) -> Option<(SourceKey, Meta)> {
        let keys = self.server_keys().await;
        let set = read_attestations(&self.store, &keys).await.unwrap();
        let provenance = ProvenanceSet::from_attested(&set, &keys);
        let record = provenance.get(&parse_hex32(snapshot_id).unwrap())?;
        Some(source::decode(record.source.as_ref()).unwrap())
    }

    async fn catalog_source(&self, snapshot_id: &str) -> (String, String, Option<String>, bool) {
        let row = sqlx::query(
            "SELECT source_type, source_ref, source_label, verified_at FROM snapshots WHERE id = $1",
        )
        .bind(snapshot_id)
        .fetch_one(self.pool())
        .await
        .unwrap();
        (
            row.try_get("source_type").unwrap(),
            row.try_get("source_ref").unwrap(),
            row.try_get("source_label").unwrap(),
            row.try_get::<Option<i64>, _>("verified_at")
                .unwrap()
                .is_some(),
        )
    }

    async fn assert_refused_as_foreign_source(&self, job: &str, snapshot_id: &str) {
        self.assert_failed(job, snapshot_id).await;
        let message = self.column(job, "error_message").await.unwrap();
        assert!(
            message.contains("names another source than its job"),
            "{message}"
        );
        assert_unsigned_and_out_of_retention(self, snapshot_id).await;
    }
}

async fn assert_unsigned_and_out_of_retention(env: &Env, snapshot_id: &str) {
    assert!(
        env.signed_source(snapshot_id).await.is_none(),
        "a signed record exists for {snapshot_id}"
    );
    let (_, _, _, verified) = env.catalog_source(snapshot_id).await;
    assert!(!verified, "{snapshot_id} is marked verified");
    let row = sqlx::query("SELECT spec_json FROM policies WHERE name = $1")
        .bind(POLICY)
        .fetch_one(env.pool())
        .await
        .unwrap();
    let policy: lodestore_policy::BackupPolicy =
        serde_json::from_str(&row.try_get::<String, _>("spec_json").unwrap()).unwrap();
    let rules = policy.spec.retention.clone().unwrap();
    let plan = plan_policy(env.ts.state(), &policy, &rules).await.unwrap();
    assert!(
        !plan
            .hosts
            .iter()
            .flat_map(|h| &h.items)
            .any(|i| i.id == snapshot_id),
        "{snapshot_id} is in the retention plan"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_signs_the_source_of_its_job() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let snapshot_id = env.snapshot_claiming("guest-a", claim(GUEST_A)).await;
        env.job_of_source(
            "j1",
            &snapshot_id,
            GUEST_A,
            Some(r#"{"name":"web","vmid":"101"}"#),
        )
        .await;

        env.verify("j1").await;

        assert_eq!(
            env.column("j1", "state").await.as_deref(),
            Some("succeeded")
        );
        assert_eq!(
            env.column("j1", "verify_state").await.as_deref(),
            Some("verified"),
            "{}",
            backend.name()
        );
        let (kind, key, label, verified) = env.catalog_source(&snapshot_id).await;
        assert_eq!(kind, "proxmox-vm");
        assert_eq!(key, GUEST_A);
        assert_eq!(label.as_deref(), Some("VM 101 · web"));
        assert!(verified);
        let (signed, meta) = env.signed_source(&snapshot_id).await.unwrap();
        assert_eq!(signed.as_str(), GUEST_A);
        assert_eq!(meta.get("vmid").map(String::as_str), Some("101"));
        assert_eq!(meta.get("name").map(String::as_str), Some("web"));
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_a_snapshot_naming_another_guest() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let snapshot_id = env.snapshot_claiming("guest-b", claim(GUEST_B)).await;
        env.job_of_source("j1", &snapshot_id, GUEST_A, Some(r#"{"vmid":"101"}"#))
            .await;

        env.verify("j1").await;

        env.assert_refused_as_foreign_source("j1", &snapshot_id)
            .await;
        env.ts.stop().await;
    }
}

const PG_A: &str = "postgres/7300000000000000001/16384";
const PG_B: &str = "postgres/7300000000000000002/16384";

/// One job naming `job_key`, one snapshot claiming `claimed`: the job must fail unsigned.
async fn refuses(label: &str, job_key: &str, claimed: Option<pb::Source>) {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let snapshot_id = env.snapshot_claiming(label, claimed.clone()).await;
        env.job_of_source("j1", &snapshot_id, job_key, None).await;

        env.verify("j1").await;

        env.assert_refused_as_foreign_source("j1", &snapshot_id)
            .await;
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_a_snapshot_naming_another_postgres_cluster() {
    refuses("pg", PG_A, claim(PG_B)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_a_files_snapshot_for_a_guest_job() {
    refuses("files-for-guest", GUEST_A, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_a_guest_claim_in_a_files_job() {
    refuses("guest-in-files", "", claim(GUEST_A)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_an_invalid_source_claim() {
    refuses("short-key", GUEST_A, claim("proxmox-vm/pve1")).await;
    let crowded = pb::Source {
        key: GUEST_A.to_string(),
        meta: (0..33)
            .map(|n| pb::SourceMeta {
                key: format!("k{n:02}"),
                value: "v".to_string(),
            })
            .collect(),
    };
    refuses("crowded", GUEST_A, Some(crowded)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_a_claim_found_by_a_catalog_sync_first() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let snapshot_id = env.snapshot_claiming("synced", claim(GUEST_B)).await;
        sync_repository(env.ts.state(), &env.repo).await.unwrap();
        env.job_of_source("j1", &snapshot_id, GUEST_A, Some(r#"{"vmid":"101"}"#))
            .await;

        env.verify("j1").await;

        env.assert_refused_as_foreign_source("j1", &snapshot_id)
            .await;
        let (_, source_ref, _, verified) = env.catalog_source(&snapshot_id).await;
        assert_eq!(source_ref, GUEST_A, "[{}]", backend.name());
        assert!(!verified);
        env.ts.stop().await;
    }
}

// Differential test of `latest`: the server's `latest_verified_id` and what
// `lode` picks from the bucket alone, on repositories with several hosts,
// shared and borrowed host names, renames and skewed clocks. Its limits: no
// retention or forget runs (policies are deleted), and the store reports
// object times (LocalFs, S3).

const PG_WAL: &str = "postgres-wal/7300000000000000001";
const KEYS: [&str; 5] = [GUEST_A, GUEST_B, PG_A, "", PG_WAL];
const FILES: usize = 3;
const WAL: usize = 4;
const HOST_IDS: [&str; 3] = [HOST, "h2", "h3"];
const NAMES: [&str; 5] = ["web", "db", "h1", "h2", "h3"];
const YEAR_MS: i64 = 365 * 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Fate {
    Verified,
    /// The manifest claims another source than its job.
    Refused,
    NotRun,
}

/// When the store says it wrote the snapshot. Nothing lands within a minute
/// of the future cutoff: the server and `lode` read their clocks apart.
#[derive(Debug, Clone, Copy)]
enum Stored {
    AsWritten,
    Past(i64),
    SameAsPrevious,
    NearFuture(i64),
    FarFuture(i64),
}

#[derive(Debug, Clone)]
struct Step {
    host: usize,
    key: usize,
    fate: Fate,
    stored: Stored,
    manifest_offset_ms: Option<i64>,
    rename: Option<usize>,
}

#[derive(Debug, Clone)]
struct Case {
    /// The first name of each host; its length is the number of hosts.
    names: Vec<usize>,
    steps: Vec<Step>,
}

fn plain(host: usize, key: usize, fate: Fate) -> Step {
    Step {
        host,
        key,
        fate,
        stored: Stored::AsWritten,
        manifest_offset_ms: None,
        rename: None,
    }
}

fn case_strategy() -> impl Strategy<Value = Case> {
    let step = (
        0usize..3,
        0..KEYS.len(),
        prop_oneof![
            3 => Just(Fate::Verified),
            1 => Just(Fate::Refused),
            1 => Just(Fate::NotRun),
        ],
        prop_oneof![
            Just(Stored::AsWritten),
            (60_000..10 * YEAR_MS).prop_map(Stored::Past),
            Just(Stored::SameAsPrevious),
            (60_000..300_000i64).prop_map(Stored::NearFuture),
            (3_600_000..10 * YEAR_MS).prop_map(Stored::FarFuture),
        ],
        proptest::option::of(-10 * YEAR_MS..10 * YEAR_MS),
        proptest::option::weighted(0.2, 0..NAMES.len()),
    )
        .prop_map(
            |(host, key, fate, stored, manifest_offset_ms, rename)| Step {
                host,
                key,
                fate,
                stored,
                manifest_offset_ms,
                rename,
            },
        );
    (
        proptest::collection::vec(0..NAMES.len(), 1..=3),
        proptest::collection::vec(step, 1..=8),
    )
        .prop_map(|(names, mut steps)| {
            for s in &mut steps {
                s.host %= names.len();
            }
            Case { names, steps }
        })
}

fn fixed_cases() -> Vec<Case> {
    use Fate::*;
    let (web, db, h1, h2, h3) = (0, 1, 2, 3, 4);
    let renamed = Step {
        rename: Some(db),
        ..plain(1, 2, Verified)
    };
    let tied = Step {
        stored: Stored::SameAsPrevious,
        ..plain(0, 0, Verified)
    };
    let ahead = |host| Step {
        stored: Stored::FarFuture(YEAR_MS),
        ..plain(host, 0, Verified)
    };
    vec![
        Case {
            names: vec![h1, h2],
            steps: vec![
                plain(0, 0, Verified),
                plain(1, 0, Verified),
                plain(0, FILES, Verified),
                plain(1, WAL, Verified),
            ],
        },
        Case {
            names: vec![h1, web, web],
            steps: vec![plain(1, 0, Verified), plain(2, 0, Verified)],
        },
        Case {
            names: vec![h1, h1],
            steps: vec![
                plain(0, 0, Verified),
                plain(0, FILES, Verified),
                plain(1, 0, Verified),
                plain(1, 1, Verified),
            ],
        },
        Case {
            names: vec![h1, web],
            steps: vec![plain(1, 2, Verified), renamed],
        },
        Case {
            names: vec![h1],
            steps: vec![
                plain(0, 0, Verified),
                plain(0, 0, Refused),
                plain(0, 0, NotRun),
            ],
        },
        Case {
            names: vec![h1],
            steps: vec![plain(0, 0, Verified), tied],
        },
        Case {
            names: vec![h1, h3],
            steps: vec![plain(0, 0, Verified), ahead(0), ahead(1)],
        },
    ]
}

#[derive(Debug, Default)]
struct Coverage {
    two_hosts: usize,
    shared_name: usize,
    name_is_other_id: usize,
    renamed: usize,
    newer_skipped: usize,
    tie: usize,
    future_stored: usize,
}

/// Records each read with the size of the answer.
struct Counting<S> {
    inner: S,
    reads: std::sync::Mutex<Vec<(String, usize)>>,
}

impl<S: BlobStore> Counting<S> {
    fn new(inner: S) -> Self {
        Counting {
            inner,
            reads: std::sync::Mutex::default(),
        }
    }

    fn note(&self, key: &str, got: &Result<bytes::Bytes, BlobError>) {
        let len = got.as_ref().map_or(0, bytes::Bytes::len);
        self.reads.lock().unwrap().push((key.to_string(), len));
    }

    fn take(&self) -> Vec<(String, usize)> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }
}

impl<S: BlobStore> BlobStore for Counting<S> {
    fn publishes_atomically(&self) -> bool {
        self.inner.publishes_atomically()
    }

    async fn put_if_absent(&self, key: &str, data: bytes::Bytes) -> Result<(), BlobError> {
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> Result<bytes::Bytes, BlobError> {
        let got = self.inner.get(key).await;
        self.note(key, &got);
        got
    }

    async fn get_range(
        &self,
        key: &str,
        range: std::ops::Range<u64>,
    ) -> Result<bytes::Bytes, BlobError> {
        let got = self.inner.get_range(key, range).await;
        self.note(key, &got);
        got
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        self.inner.list(prefix).await
    }
}

#[derive(Debug, PartialEq)]
enum Got {
    Snapshot(String, Option<String>),
    Nothing,
    TwoHosts,
    TwoNamed,
}

impl Got {
    fn from_server(id: Option<String>, by_name: Option<&str>) -> Got {
        id.map_or(Got::Nothing, |id| {
            Got::Snapshot(id, by_name.map(str::to_string))
        })
    }
}

/// `resolve_latest_in` over a fresh reader, checking that it read only the
/// snapshot manifests and attestations, each once.
async fn lode_latest(
    source: &lodestore_server::catalog::OpenRepository,
    scope: &LatestScope,
) -> Result<Got, TestCaseError> {
    let counting = Counting::new(&source.store);
    let reader = Reader::open(&counting, source.keys.duplicate(), &source.config).unwrap();
    counting.take();
    let pick = reader.resolve_latest_in(false, scope).await;
    let reads = counting.take();

    let mut listed = source.store.list("snapshots/").await.unwrap();
    listed.extend(
        source
            .store
            .list("locks/")
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.key.starts_with(ATTEST_PREFIX)),
    );
    let keys: HashSet<&str> = reads.iter().map(|(k, _)| k.as_str()).collect();
    prop_assert!(
        reads
            .iter()
            .all(|(k, _)| k.starts_with("snapshots/") || k.starts_with(ATTEST_PREFIX)),
        "{scope:?} read {reads:?}"
    );
    prop_assert_eq!(keys.len(), reads.len(), "{:?} read a key twice", scope);
    prop_assert_eq!(reads.len(), listed.len(), "{:?}", scope);
    let read: usize = reads.iter().map(|(_, n)| n).sum();
    let size: u64 = listed.iter().map(|e| e.size).sum();
    prop_assert!(read as u64 <= size, "{scope:?} read {read} of {size} bytes");

    Ok(match pick {
        Ok(p) => Got::Snapshot(
            hex32(&p.entry.id),
            p.warnings.iter().find_map(|w| match w {
                LatestWarning::HostByName { host_id, .. } => Some(host_id.clone()),
                _ => None,
            }),
        ),
        Err(lodestore_format::Error::InvalidInput(m))
            if m == NO_VERIFIED_SNAPSHOT
                || m == ALL_SIGNED_STORED_IN_FUTURE
                || m.starts_with("No signed snapshot of ") =>
        {
            Got::Nothing
        }
        Err(lodestore_format::Error::InvalidInput(m)) if m.contains("names more than one host") => {
            Got::TwoNamed
        }
        Err(lodestore_format::Error::InvalidInput(m))
            if m.contains("come from more than one host") =>
        {
            Got::TwoHosts
        }
        Err(e) => return Err(TestCaseError::fail(format!("{scope:?}: {e}"))),
    })
}

struct Done {
    host: usize,
    key: usize,
    fate: Fate,
    id: String,
    stored_ms: i64,
    /// The host's name when the server signed it.
    name: String,
}

fn mtime_ms(path: &Path) -> i64 {
    let at = std::fs::metadata(path).unwrap().modified().unwrap();
    i64::try_from(
        at.duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

impl Env {
    async fn rename(&self, host: &str, name: &str) {
        sqlx::query("UPDATE agents SET hostname = $1 WHERE id = $2")
            .bind(name)
            .bind(host)
            .execute(self.pool())
            .await
            .unwrap();
    }

    async fn play(&self, case: &Case) -> Result<Vec<Done>, TestCaseError> {
        for (i, &name) in case.names.iter().enumerate() {
            if i > 0 {
                common::seed_agent(&self.ts, &self.repo, HOST_IDS[i], "[]").await;
            }
            self.rename(HOST_IDS[i], NAMES[name]).await;
        }
        let mut names: Vec<&str> = case.names.iter().map(|&n| NAMES[n]).collect();
        let root = self.ts.local_repo_root("main");
        let mut journal: Vec<Done> = Vec::new();
        for (n, step) in case.steps.iter().enumerate() {
            let key = KEYS[step.key];
            let claimed = match step.fate {
                Fate::Refused if key == GUEST_A => GUEST_B,
                Fate::Refused => GUEST_A,
                _ => key,
            };
            let time = step
                .manifest_offset_ms
                .map(|d| manifest_time(now_ms().saturating_add(d)));
            let host = HOST_IDS[step.host];
            let id = self
                .snapshot_on(
                    host,
                    &format!("step-{n}"),
                    Some(claimed).filter(|k| !k.is_empty()).and_then(claim),
                    time,
                )
                .await;
            let path = root.join(snapshot_object_key(&parse_hex32(&id).unwrap()));
            let now = now_ms();
            let at = match step.stored {
                Stored::AsWritten => None,
                Stored::Past(d) => Some(now - d),
                Stored::SameAsPrevious => journal.last().map(|d| d.stored_ms),
                Stored::NearFuture(d) | Stored::FarFuture(d) => Some(now + d),
            };
            if let Some(at) = at {
                File::options()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_modified(
                        SystemTime::UNIX_EPOCH + Duration::from_millis(u64::try_from(at).unwrap()),
                    )
                    .unwrap();
            }
            if let Some(r) = step.rename {
                names[step.host] = NAMES[r];
                self.rename(host, NAMES[r]).await;
            }
            let job = format!("j{n}");
            self.job_on(host, &job, &id, key, None).await;
            if step.fate != Fate::NotRun {
                self.verify(&job).await;
            }
            let want = match step.fate {
                Fate::Verified => "verified",
                Fate::Refused => "failed",
                Fate::NotRun => "pending",
            };
            let state = self.column(&job, "verify_state").await;
            prop_assert_eq!(state.as_deref(), Some(want), "step {}", n);
            journal.push(Done {
                host: step.host,
                key: step.key,
                fate: step.fate,
                id,
                stored_ms: mtime_ms(&path),
                name: names[step.host].to_string(),
            });
        }
        Ok(journal)
    }

    async fn server_latest(&self, host: usize, key: usize) -> Option<String> {
        let source = if key == FILES {
            String::new()
        } else {
            format!("&source={}", KEYS[key].replace('/', "%2F"))
        };
        let page: Value = self
            .ts
            .api()
            .await
            .get(&format!(
                "/api/v1/restore/snapshots?host={}{source}",
                HOST_IDS[host]
            ))
            .await
            .json()
            .await
            .unwrap();
        page["latest_verified_id"].as_str().map(str::to_string)
    }

    async fn received_at(&self, id: &str) -> i64 {
        sqlx::query("SELECT received_at FROM snapshots WHERE id = $1")
            .bind(id)
            .fetch_one(self.pool())
            .await
            .unwrap()
            .try_get("received_at")
            .unwrap()
    }

    async fn compare(
        &self,
        case: &Case,
        journal: &[Done],
        coverage: &RefCell<Coverage>,
    ) -> Result<(), TestCaseError> {
        let hosts = case.names.len();
        let source = open_repository(self.ts.state(), &self.repo).await.unwrap();
        let verified = || journal.iter().filter(|d| d.fate == Fate::Verified);
        let signed_hosts: BTreeSet<usize> = verified().map(|d| d.host).collect();
        let id_of = |name: &str| {
            HOST_IDS
                .iter()
                .position(|h| *h == name)
                .filter(|h| signed_hosts.contains(h))
        };

        for key in [0, 1, 2, WAL] {
            let source_key = SourceKey::parse(KEYS[key]).unwrap();
            let of_key = || verified().filter(|d| d.key == key && key != WAL);
            for (host, host_id) in HOST_IDS.iter().enumerate().take(hosts) {
                let server = self.server_latest(host, key).await;
                // An id no signed record carries is looked up as a name; the name checks cover it.
                if signed_hosts.contains(&host) {
                    let scope = LatestScope::InstanceOnHost(source_key.clone(), (*host_id).into());
                    let lode = lode_latest(&source, &scope).await?;
                    prop_assert_eq!(
                        &lode,
                        &Got::from_server(server.clone(), None),
                        "{:?}",
                        scope
                    );
                }
                if let Some(chosen) = &server {
                    let bar = journal.iter().find(|d| &d.id == chosen).unwrap().stored_ms;
                    if journal.iter().any(|d| {
                        d.host == host
                            && d.key == key
                            && d.fate != Fate::Verified
                            && d.stored_ms > bar
                    }) {
                        coverage.borrow_mut().newer_skipped += 1;
                    }
                }
                let pair: Vec<&Done> = of_key().filter(|d| d.host == host).collect();
                if pair.iter().map(|d| &d.name).collect::<BTreeSet<_>>().len() > 1 {
                    coverage.borrow_mut().renamed += 1;
                }
                let times: BTreeSet<i64> = pair.iter().map(|d| d.stored_ms).collect();
                if times.len() < pair.len() {
                    coverage.borrow_mut().tie += 1;
                }
            }

            let on: BTreeSet<usize> = of_key().map(|d| d.host).collect();
            let scope = LatestScope::Instance(source_key.clone());
            let lode = lode_latest(&source, &scope).await?;
            if on.len() > 1 {
                prop_assert_eq!(&lode, &Got::TwoHosts, "{:?}", scope);
                coverage.borrow_mut().two_hosts += 1;
            } else {
                let want = match on.first() {
                    Some(&host) => self.server_latest(host, key).await,
                    None => None,
                };
                prop_assert_eq!(&lode, &Got::from_server(want, None), "{:?}", scope);
            }

            for name in NAMES {
                let scope = LatestScope::InstanceOnHost(source_key.clone(), name.into());
                let lode = lode_latest(&source, &scope).await?;
                let want = if let Some(host) = id_of(name) {
                    Got::from_server(self.server_latest(host, key).await, None)
                } else {
                    let named: BTreeSet<usize> = of_key()
                        .filter(|d| d.name == name)
                        .map(|d| d.host)
                        .collect();
                    match named.len() {
                        0 => Got::Nothing,
                        1 => {
                            let host = *named.first().unwrap();
                            Got::from_server(
                                self.server_latest(host, key).await,
                                Some(HOST_IDS[host]),
                            )
                        }
                        _ => {
                            coverage.borrow_mut().shared_name += 1;
                            Got::TwoNamed
                        }
                    }
                };
                prop_assert_eq!(&lode, &want, "{:?}", scope);
            }
        }

        // `lode` keeps one files `latest` for the whole repository; the server keeps one per host.
        let mut newest: Option<(i64, String)> = None;
        for host in 0..hosts {
            if let Some(id) = self.server_latest(host, FILES).await {
                newest = newest.max(Some((self.received_at(&id).await, id)));
            }
        }
        let lode = lode_latest(&source, &LatestScope::Files).await?;
        prop_assert_eq!(
            lode,
            Got::from_server(newest.map(|(_, id)| id), None),
            "files"
        );

        let mut seen = coverage.borrow_mut();
        if verified().any(|d| id_of(&d.name).is_some_and(|h| h != d.host)) {
            seen.name_is_other_id += 1;
        }
        let cutoff = now_ms() + FUTURE_TOLERANCE_MS;
        if verified().any(|d| d.stored_ms > cutoff) {
            seen.future_stored += 1;
        }
        Ok(())
    }
}

fn manifest_time(at_ms: i64) -> pb::Timestamp {
    pb::Timestamp {
        seconds: at_ms.div_euclid(1000),
        nanos: 0,
    }
}

async fn check_case(
    backend: &common::Backend,
    case: &Case,
    coverage: &RefCell<Coverage>,
) -> Result<(), TestCaseError> {
    let env = Env::new(backend).await;
    sqlx::query("DELETE FROM policies")
        .execute(env.pool())
        .await
        .unwrap();
    env.upgrade().await;
    let result = match env.play(case).await {
        Ok(journal) => env.compare(case, &journal, coverage).await,
        Err(e) => Err(e),
    };
    env.ts.stop().await;
    result.map_err(|e| TestCaseError::fail(format!("[{}] {e}", backend.name())))
}

fn multi_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn attest_verify_latest_agrees_with_lode_on_hostile_repositories() {
    let rt = multi_thread();
    for backend in backends() {
        let started = std::time::Instant::now();
        let coverage = RefCell::new(Coverage::default());
        for (n, case) in fixed_cases().iter().enumerate() {
            if let Err(e) = rt.block_on(check_case(&backend, case, &coverage)) {
                panic!("fixed case {}: {e}\n{case:#?}", n + 1);
            }
        }
        let mut runner = TestRunner::new(ProptestConfig {
            cases: 12,
            failure_persistence: None,
            max_shrink_iters: 64,
            ..ProptestConfig::default()
        });
        if let Err(e) = runner.run(&case_strategy(), |case| {
            rt.block_on(check_case(&backend, &case, &coverage))
        }) {
            panic!("{e}");
        }
        let seen = coverage.into_inner();
        eprintln!(
            "[{}] 7 fixed + 12 generated cases in {:?}: {seen:?}",
            backend.name(),
            started.elapsed()
        );
        for (class, count) in [
            ("two_hosts", seen.two_hosts),
            ("shared_name", seen.shared_name),
            ("name_is_other_id", seen.name_is_other_id),
            ("renamed", seen.renamed),
            ("newer_skipped", seen.newer_skipped),
            ("tie", seen.tie),
            ("future_stored", seen.future_stored),
        ] {
            assert!(count >= 1, "[{}] no case covered {class}", backend.name());
        }
    }
}

#[test]
fn attest_verify_latest_of_a_cloned_key_needs_a_host() {
    let rt = multi_thread();
    for backend in backends() {
        let coverage = RefCell::new(Coverage::default());
        let clone = Case {
            names: vec![2, 3],
            steps: vec![plain(0, 0, Fate::Verified), plain(1, 0, Fate::Verified)],
        };
        if let Err(e) = rt.block_on(check_case(&backend, &clone, &coverage)) {
            panic!("{e}");
        }
        assert_eq!(coverage.into_inner().two_hosts, 1, "[{}]", backend.name());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_refuses_a_job_with_malformed_meta() {
    let crowded = format!(
        "{{{}}}",
        (0..33)
            .map(|n| format!("\"k{n:02}\":\"v\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        for (job, meta) in [
            ("j-bad-key", r#"{"BAD":"x"}"#),
            ("j-crowded", crowded.as_str()),
        ] {
            let snapshot_id = env.snapshot_claiming(job, claim(GUEST_A)).await;
            env.job_of_source(job, &snapshot_id, GUEST_A, Some(meta))
                .await;
            for _ in 0..2 {
                env.verify(job).await;
                let at = format!("{job} [{}]", backend.name());
                let column = |name| env.column(job, name);
                assert_eq!(column("state").await.as_deref(), Some("failed"), "{at}");
                assert_eq!(
                    column("verify_state").await.as_deref(),
                    Some("failed"),
                    "{at}"
                );
                assert_eq!(
                    column("error_code").await.as_deref(),
                    Some("verification_failed"),
                    "{at}"
                );
                let message = column("error_message").await.unwrap();
                assert!(message.contains("malformed source"), "{at}: {message}");
                assert_eq!(
                    env.events(job, "verification_failed").await.len(),
                    1,
                    "{at}"
                );
                let linked: i64 =
                    sqlx::query("SELECT COUNT(*) AS n FROM snapshots WHERE job_id = $1")
                        .bind(job)
                        .fetch_one(env.pool())
                        .await
                        .unwrap()
                        .try_get("n")
                        .unwrap();
                assert_eq!(linked, 0, "{at}");
                assert!(env.signed_source(&snapshot_id).await.is_none(), "{at}");
            }
        }
        env.ts.stop().await;
    }
}

fn state_with(state: &AppState, tweak: impl FnOnce(&mut Config)) -> AppState {
    let mut config = (*state.config).clone();
    tweak(&mut config);
    let mut state = state.clone();
    state.config = std::sync::Arc::new(config);
    state
}

impl Env {
    async fn count(&self, sql: &'static str, binds: &[&str]) -> i64 {
        let mut query = sqlx::query(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query
            .fetch_one(self.pool())
            .await
            .unwrap()
            .try_get("n")
            .unwrap()
    }

    async fn distrusted(&self, shard: &BlobId) -> bool {
        self.count(
            "SELECT COUNT(*) AS n FROM distrusted_shards WHERE repository_id = $1 AND shard_id = $2",
            &[&self.repo, &hex32(shard)],
        )
        .await
            > 0
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_limit_fails_without_signing() {
    for backend in backends() {
        let env = Env::new_with(&backend, |c| c.verify.max_read_bytes = 1).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("limit", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        assert_eq!(env.column("j1", "state").await.unwrap(), "failed");
        assert_eq!(env.column("j1", "verify_state").await.unwrap(), "failed");
        assert_eq!(
            env.column("j1", "error_code").await.unwrap(),
            "verification_read_limit"
        );
        let message = env.column("j1", "error_message").await.unwrap();
        assert!(message.contains("verify.max_read_gb"), "{message}");
        let snapshot = env.snapshot_json(&snapshot_id).await;
        let reason = snapshot["unverified_reason"].as_str().unwrap_or_default();
        assert!(reason.contains("verify.max_read_gb"), "{reason}");
        assert_eq!(env.events("j1", "verification_read_limit").await.len(), 1);
        assert!(env.events("j1", "verification_retry").await.is_empty());
        assert!(env.events("j1", "verification_failed").await.is_empty());
        assert_eq!(
            env.count(
                "SELECT COUNT(*) AS n FROM distrusted_shards WHERE repository_id = $1",
                &[&env.repo]
            )
            .await,
            0
        );
        assert_unsigned_and_out_of_retention(&env, &snapshot_id).await;
        let inputs = gather(env.ts.state(), now_ms()).await.unwrap();
        assert!(
            inputs
                .hosts
                .iter()
                .flat_map(|h| &h.pairs)
                .find(|p| p.policy == POLICY)
                .and_then(|p| p.last_failure.as_ref())
                .is_some()
        );

        env.verify("j1").await;
        assert_eq!(env.events("j1", "verification_read_limit").await.len(), 1);

        let (second, _) = env.snapshot("limit-second", Plant::None).await;
        env.job("j2", &second, "pending").await;
        let verdict = verify_now(env.ts.state(), "j2", Duration::from_secs(1)).await;
        assert!(matches!(verdict, Verdict::Failed(_)), "{verdict:?}");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_limit_yields_to_a_lie() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let mut seen_lie = false;
        let mut limit = 4096u64;
        let mut round = 0;
        while limit <= 64 << 20 {
            let state = state_with(env.ts.state(), |c| c.verify.max_read_bytes = limit);
            let (snapshot_id, planted) = env
                .snapshot(&format!("lie-{round}"), Plant::AfterUpgrade)
                .await;
            let planted = planted.unwrap();
            let job = format!("j{round}");
            env.job(&job, &snapshot_id, "pending").await;

            verify_then_retain(state, job.clone()).await;

            assert_ne!(
                env.column(&job, "verify_state").await.unwrap(),
                "verified",
                "limit {limit}"
            );
            match env.column(&job, "error_code").await.unwrap().as_str() {
                "verification_read_limit" => {
                    assert!(!seen_lie, "limit {limit}: read limit after a lie");
                    assert!(!env.distrusted(&planted).await, "limit {limit}");
                }
                "verification_failed" => {
                    seen_lie = true;
                    assert!(env.distrusted(&planted).await, "limit {limit}");
                }
                other => panic!("limit {limit}: {other}"),
            }
            limit *= 4;
            round += 1;
        }
        assert!(seen_lie, "the planted shard was never found");
        env.ts.stop().await;
    }
}

const HOSTS: [&str; 4] = ["h1", "h2", "h3", "h4"];

impl Env {
    async fn more_hosts(&self) {
        for host in &HOSTS[1..] {
            self.host_named(host).await;
        }
    }

    async fn files_job(&self, host: &str, job: &str) {
        let snapshot = self.snapshot_on(host, job, None, None).await;
        self.job_row(host, job, &snapshot, "pending").await;
    }

    async fn guest_job(&self, host: &str, job: &str, n: usize) {
        let key = format!("proxmox-vm/pve1/{n}{n}{n}{n}{n}{n}{n}{n}-1111-4111-8111-111111111111");
        let snapshot = self.snapshot_on(host, job, claim(&key), None).await;
        let meta = format!(r#"{{"vmid":"{}"}}"#, 100 + n);
        self.job_on(host, job, &snapshot, &key, Some(&meta)).await;
    }

    async fn verify_state(&self, job: &str) -> Option<String> {
        self.column(job, "verify_state").await
    }

    async fn all_verified(&self, jobs: &[String]) -> bool {
        for job in jobs {
            if self.verify_state(job).await.as_deref() != Some("verified") {
                return false;
            }
        }
        true
    }

    async fn pack_rows(&self) -> Vec<(String, i64, i64, Option<String>, Vec<u8>)> {
        sqlx::query(
            "SELECT pack_id, pack_size, modified_ms, etag, frames FROM verified_packs \
             WHERE repository_id = $1 ORDER BY pack_id",
        )
        .bind(&self.repo)
        .fetch_all(self.pool())
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.try_get("pack_id").unwrap(),
                r.try_get("pack_size").unwrap(),
                r.try_get("modified_ms").unwrap(),
                r.try_get("etag").unwrap(),
                r.try_get("frames").unwrap(),
            )
        })
        .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_parent_wait_does_not_cancel_the_check() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("parent", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        let verdict = verify_now(env.ts.state(), "j1", Duration::from_millis(1)).await;
        assert!(matches!(verdict, Verdict::Retry(_)), "{verdict:?}");

        assert!(
            wait_until(WAIT, || async {
                env.verify_state("j1").await.as_deref() == Some("verified")
            })
            .await,
            "{}",
            backend.name()
        );
        let verdict = verify_now(env.ts.state(), "j1", Duration::from_secs(10)).await;
        assert_eq!(verdict, Verdict::Verified);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_pool_of_one_pack_serves_many() {
    for backend in backends() {
        let env = Env::new_with(&backend, |c| c.verify.memory_bytes = 65 << 20).await;
        env.more_hosts().await;
        env.upgrade().await;
        let mut jobs = Vec::new();
        for (n, host) in HOSTS.iter().enumerate() {
            let files = format!("files-{n}");
            env.files_job(host, &files).await;
            let guest = format!("guest-{n}");
            env.guest_job(host, &guest, n + 1).await;
            jobs.extend([files, guest]);
        }
        let tasks: Vec<_> = jobs
            .iter()
            .map(|job| tokio::spawn(verify_then_retain(env.ts.state().clone(), job.clone())))
            .collect();
        for task in tasks {
            tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
        }
        assert!(env.all_verified(&jobs).await, "{}", backend.name());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_cache_records_opened_packs() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("cache", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;

        env.verify("j1").await;

        assert_eq!(env.verify_state("j1").await.as_deref(), Some("verified"));
        let keys = env.server_keys().await;
        let snapshot = parse_hex32(&snapshot_id).unwrap();
        let mut packs = BTreeSet::new();
        for shard in snapshot_index_refs(&env.store, &keys, &snapshot)
            .await
            .unwrap()
        {
            let bytes = BlobStore::get(&env.store, &index_object_key(&shard))
                .await
                .unwrap();
            let shard = open_shard(keys.k_idx(), keys.repo_id(), &shard, &bytes).unwrap();
            packs.extend(
                shard
                    .packs
                    .iter()
                    .map(|p| hex32(&p.pack_id.as_slice().try_into().unwrap())),
            );
        }
        let rows = env.pack_rows().await;
        assert_eq!(
            rows.iter().map(|r| r.0.clone()).collect::<BTreeSet<_>>(),
            packs,
            "{}",
            backend.name()
        );
        for (pack, size, modified_ms, etag, frames) in &rows {
            let meta = env
                .store
                .stat(&pack_object_key(&parse_hex32(pack).unwrap()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(u64::try_from(*size).unwrap(), meta.size);
            assert_eq!(Some(*modified_ms), meta.modified_ms);
            assert_eq!(*etag, None);
            assert!(!frames.is_empty() && frames.len() % 45 == 0);
        }

        let (again, _) = env.snapshot("cache", Plant::None).await;
        env.job("j2", &again, "pending").await;
        env.verify("j2").await;
        assert_eq!(env.verify_state("j2").await.as_deref(), Some("verified"));
        let after = env.pack_rows().await;
        assert!(
            rows.iter().all(|row| after.contains(row)),
            "{}",
            backend.name()
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_cache_memo_answers_in_batches() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let state = env.ts.state();
        let memo = DbMemo::new(state, &env.repo);
        let ids: Vec<BlobId> = (0..1200u32)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_le_bytes());
                id
            })
            .collect();
        let known = [ids[3], ids[600], ids[1199]];
        record_verified(state, &env.repo, &known).await.unwrap();
        let answered = memo.verified_among(&ids).await.unwrap();
        assert_eq!(answered, known.iter().copied().collect::<HashSet<_>>());

        let pack = [9u8; 32];
        memo.add_pack_frames(
            &pack,
            PackFrames {
                pack_size: 77,
                key_digest: [5; 32],
                modified_ms: 1234,
                etag: Some("x".into()),
                entries: vec![[1; 45], [2; 45]],
            },
        )
        .await
        .unwrap();
        let back = memo.pack_frames(&pack).await.unwrap().unwrap();
        assert_eq!(back.etag.as_deref(), Some("x"));
        assert_eq!((back.pack_size, back.modified_ms), (77, 1234));
        sqlx::query("UPDATE verified_packs SET frames = $1 WHERE pack_id = $2")
            .bind(vec![0u8; 44])
            .bind(hex32(&pack))
            .execute(env.pool())
            .await
            .unwrap();
        assert_eq!(memo.pack_frames(&pack).await.unwrap(), None);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_cache_last_write_wins_without_false_hits() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let memo = DbMemo::new(env.ts.state(), &env.repo);
        let pack = [7u8; 32];
        let frames = |entries: Vec<[u8; 45]>| PackFrames {
            pack_size: 10,
            key_digest: [1; 32],
            modified_ms: 5,
            etag: None,
            entries,
        };
        memo.add_pack_frames(&pack, frames(vec![[1; 45], [2; 45]]))
            .await
            .unwrap();
        memo.add_pack_frames(&pack, frames(vec![[3; 45], [4; 45]]))
            .await
            .unwrap();

        let stored = memo.pack_frames(&pack).await.unwrap().unwrap();
        assert_eq!(stored.entries, vec![[3; 45], [4; 45]]);
        assert!(!stored.contains_all(&[[1u8; 45], [2u8; 45]].concat()));
        assert!(stored.contains_all(&[[3u8; 45], [4u8; 45]].concat()));
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_slots_bound_concurrent_verifications() {
    for backend in backends() {
        let env = Env::new_with(&backend, |c| c.verify.max_concurrent = 2).await;
        env.more_hosts().await;
        env.upgrade().await;
        let jobs: Vec<String> = (0..6).map(|n| format!("slot-{n}")).collect();
        for (n, job) in jobs.iter().enumerate() {
            env.files_job(HOSTS[n % 3], job).await;
        }
        let state = env.ts.state().clone();
        let held = state
            .verify_slots
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for job in &jobs[..4] {
            tasks.push(tokio::spawn(verify_then_retain(state.clone(), job.clone())));
        }
        for job in &jobs[4..] {
            let verdict = verify_now(&state, job, Duration::from_millis(300)).await;
            assert!(matches!(verdict, Verdict::Retry(_)), "{verdict:?}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        for job in &jobs {
            assert_eq!(
                env.verify_state(job).await.as_deref(),
                Some("running"),
                "{job}"
            );
        }
        assert_eq!(
            state.verify_memory.available_permits() as u64,
            state.config.verify.memory_bytes
        );

        drop(held);
        assert!(
            wait_until(WAIT, || env.all_verified(&jobs)).await,
            "{}",
            backend.name()
        );
        for task in tasks {
            task.await.unwrap();
        }
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_slots_cover_vm_disk_records() {
    for backend in backends() {
        let env = Env::new_with(&backend, |c| c.verify.max_concurrent = 1).await;
        env.more_hosts().await;
        env.upgrade().await;
        let mut jobs = Vec::new();
        for (n, host) in HOSTS.iter().enumerate() {
            let job = format!("vm-{n}");
            env.guest_job(host, &job, n + 1).await;
            jobs.push(job);
        }
        let tasks: Vec<_> = jobs
            .iter()
            .map(|job| tokio::spawn(verify_then_retain(env.ts.state().clone(), job.clone())))
            .collect();
        for task in tasks {
            tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
        }
        assert!(env.all_verified(&jobs).await, "{}", backend.name());
        assert_eq!(lodestore_server::catalog::vm::ingest_peak(), 1);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_limit_keeps_what_was_checked() {
    for backend in backends() {
        let mut limit = 8192u64;
        let mut kept = false;
        while limit <= 8 << 20 && !kept {
            let env = Env::new(&backend).await;
            env.upgrade().await;
            let (snapshot_id, _) = env.snapshot("kept", Plant::None).await;
            env.job("j1", &snapshot_id, "pending").await;
            let state = state_with(env.ts.state(), |c| c.verify.max_read_bytes = limit);

            verify_then_retain(state, "j1".into()).await;

            let code = env.column("j1", "error_code").await;
            if code.as_deref() == Some("verification_read_limit") {
                kept = !env.pack_rows().await.is_empty();
                assert_unsigned_and_out_of_retention(&env, &snapshot_id).await;
            } else {
                assert_eq!(env.verify_state("j1").await.as_deref(), Some("verified"));
            }
            env.ts.stop().await;
            limit *= 2;
        }
        assert!(
            kept,
            "{}: no budget stopped after the first pack",
            backend.name()
        );
    }
}

impl Env {
    async fn repository(&self, name: &str) -> (String, LocalFsStore) {
        let id = self.ts.create_local_repository(name).await;
        ensure_upgraded(self.ts.state(), &id).await.unwrap();
        (id, LocalFsStore::new(self.ts.local_repo_root(name)))
    }

    async fn job_in(
        &self,
        store: &LocalFsStore,
        host: &str,
        job: &str,
        key: Option<&str>,
        meta: Option<&str>,
    ) {
        let snapshot = self
            .snapshot_in(store, host, job, key.and_then(claim), None)
            .await;
        self.job_on(host, job, &snapshot, key.unwrap_or(""), meta)
            .await;
    }
}

/// A cleanup holding back one repository does not hold back the verifications of another, and
/// takes none of the slots while it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_parallel_other_repository_runs_during_a_sweep() {
    for backend in backends() {
        let env = Env::new_with(&backend, |c| c.verify.max_concurrent = 3).await;
        env.more_hosts().await;
        env.upgrade().await;
        let (repo_b, store_b) = env.repository("second").await;
        let hosts_b = ["b1", "b2", "b3"];
        for host in hosts_b {
            env.host_in(host, &repo_b).await;
        }
        let jobs_a: Vec<String> = (0..3).map(|n| format!("a-{n}")).collect();
        for (n, job) in jobs_a.iter().enumerate() {
            env.files_job(HOSTS[n], job).await;
        }
        let guest_meta = Some(r#"{"vmid":"101"}"#);
        let mut jobs_b = Vec::new();
        for (n, (host, key, meta)) in [
            ("b1", None, None),
            ("b1", Some(PG_A), None),
            ("b2", None, None),
            ("b2", Some(GUEST_A), guest_meta),
            ("b3", Some(PG_A), None),
            ("b3", Some(GUEST_A), guest_meta),
        ]
        .into_iter()
        .enumerate()
        {
            let job = format!("b-{n}");
            env.job_in(&store_b, host, &job, key, meta).await;
            jobs_b.push(job);
        }
        let state = env.ts.state().clone();

        let locks = repo_locks(&env.repo);
        let sweeping = locks.sweep.write().await;
        let tasks_a: Vec<_> = jobs_a
            .iter()
            .map(|job| tokio::spawn(verify_then_retain(state.clone(), job.clone())))
            .collect();
        let started = wait_until(WAIT, || async {
            for job in &jobs_a {
                if env.verify_state(job).await.as_deref() != Some("running") {
                    return false;
                }
            }
            true
        })
        .await;
        assert!(started, "{}: the first repository's checks", backend.name());
        let tasks_b: Vec<_> = jobs_b
            .iter()
            .map(|job| tokio::spawn(verify_then_retain(state.clone(), job.clone())))
            .collect();

        let done = wait_until(WAIT, || env.all_verified(&jobs_b)).await;
        assert!(
            done,
            "[{}] the second repository waited for the first one's sweep",
            backend.name()
        );
        for job in &jobs_a {
            assert_eq!(env.verify_state(job).await.as_deref(), Some("running"));
        }

        drop(sweeping);
        assert!(
            wait_until(WAIT, || env.all_verified(&jobs_a)).await,
            "{}",
            backend.name()
        );
        for task in tasks_a.into_iter().chain(tasks_b) {
            task.await.unwrap();
        }
        env.ts.stop().await;
    }
}

/// Without a sweep in the way, a verification waits only for the memory budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_parallel_waits_only_for_memory() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.more_hosts().await;
        env.upgrade().await;
        let jobs: Vec<String> = (0..4).map(|n| format!("mem-{n}")).collect();
        for (n, job) in jobs.iter().enumerate() {
            env.files_job(HOSTS[n], job).await;
        }
        let state = env.ts.state().clone();
        let all = u32::try_from(state.verify_memory.available_permits()).unwrap();
        let held = state
            .verify_memory
            .clone()
            .acquire_many_owned(all)
            .await
            .unwrap();

        let tasks: Vec<_> = jobs
            .iter()
            .map(|job| tokio::spawn(verify_then_retain(state.clone(), job.clone())))
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        for job in &jobs {
            assert_ne!(
                env.verify_state(job).await.as_deref(),
                Some("verified"),
                "{job}"
            );
        }

        drop(held);
        assert!(
            wait_until(WAIT, || env.all_verified(&jobs)).await,
            "{}",
            backend.name()
        );
        for task in tasks {
            task.await.unwrap();
        }
        env.ts.stop().await;
    }
}

/// A cleanup that deletes packs takes their cached frames with them; the cached frames of
/// the packs that stay are left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_gc_forgets_swept_packs() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.enable_gc().await;
        let (gone, _) = env.snapshot("gone", Plant::None).await;
        env.job("j-gone", &gone, "pending").await;
        env.verify("j-gone").await;
        let doomed: Vec<String> = env.pack_rows().await.into_iter().map(|r| r.0).collect();
        assert!(!doomed.is_empty(), "{}", backend.name());
        env.forget_and_age(&gone);
        let (kept, _) = env.snapshot("kept", Plant::None).await;
        env.job("j-kept", &kept, "pending").await;
        env.verify("j-kept").await;
        let staying: Vec<String> = env
            .pack_rows()
            .await
            .into_iter()
            .map(|r| r.0)
            .filter(|id| !doomed.contains(id))
            .collect();
        assert!(!staying.is_empty(), "{}", backend.name());

        let (cycle, later) = env.gc_marked().await;
        gc_finish(env.ts.state().clone(), cycle, later).await;

        let root = env.ts.local_repo_root("main");
        for id in &doomed {
            let key = pack_object_key(&parse_hex32(id).unwrap());
            assert!(!root.join(key).exists(), "[{}] {id} stayed", backend.name());
        }
        let rows: Vec<String> = env.pack_rows().await.into_iter().map(|r| r.0).collect();
        assert!(
            rows.iter().all(|id| !doomed.contains(id)),
            "[{}] rows of deleted packs remain: {rows:?}",
            backend.name()
        );
        assert!(
            staying.iter().all(|id| rows.contains(id)),
            "[{}] rows of kept packs went: {rows:?}",
            backend.name()
        );
        env.ts.stop().await;
    }
}

impl Env {
    async fn attest_count(&self) -> usize {
        BlobStore::list(&self.store, ATTEST_PREFIX)
            .await
            .unwrap()
            .len()
    }

    /// Backs up and verifies one snapshot per label; returns their ids. The policy goes first:
    /// its retention would forget all but the newest snapshot.
    async fn verified(&self, labels: &[&str]) -> Vec<String> {
        sqlx::query("DELETE FROM policies WHERE id = $1")
            .bind(POLICY)
            .execute(self.pool())
            .await
            .unwrap();
        let mut ids = Vec::new();
        for label in labels {
            let (snapshot_id, _) = self.snapshot(label, Plant::None).await;
            let job = format!("job-{label}");
            self.job(&job, &snapshot_id, "pending").await;
            self.verify(&job).await;
            assert_eq!(
                self.column(&job, "verify_state").await.as_deref(),
                Some("verified"),
                "{:?}",
                self.column(&job, "error_message").await
            );
            ids.push(snapshot_id);
        }
        ids
    }

    async fn refs_of(&self, snapshot_id: &str) -> Vec<BlobId> {
        let keys = self.server_keys().await;
        snapshot_index_refs(&self.store, &keys, &parse_hex32(snapshot_id).unwrap())
            .await
            .unwrap()
    }

    async fn has_provenance(&self, snapshot_id: &str) -> bool {
        let keys = self.server_keys().await;
        let set = read_attestations(&self.store, &keys).await.unwrap();
        ProvenanceSet::from_attested(&set, &keys)
            .get(&parse_hex32(snapshot_id).unwrap())
            .is_some()
    }

    async fn repository_column(&self, column: &str) -> Option<i64> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {column} FROM repositories WHERE id = $1"
        )))
        .bind(&self.repo)
        .fetch_one(self.pool())
        .await
        .unwrap()
        .try_get(column)
        .unwrap()
    }

    async fn set_repository_column(&self, column: &str, value: Option<i64>) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE repositories SET {column} = $1 WHERE id = $2"
        )))
        .bind(value)
        .bind(&self.repo)
        .execute(self.pool())
        .await
        .unwrap();
    }

    async fn consolidate_due(&self) {
        consolidate_due(self.ts.state(), now_ms(), 1, 0)
            .await
            .unwrap();
    }

    async fn distrusted_rows(&self, shard: &BlobId) -> i64 {
        sqlx::query(
            "SELECT COUNT(*) AS n FROM distrusted_shards WHERE repository_id = $1 AND shard_id = $2",
        )
        .bind(&self.repo)
        .bind(hex32(shard))
        .fetch_one(self.pool())
        .await
        .unwrap()
        .get("n")
    }
}

/// Stops the first write of an attestation object until the test lets it go.
struct Gated<S> {
    inner: S,
    armed: std::sync::atomic::AtomicBool,
    entered: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Arc<tokio::sync::Notify>,
}

impl<S> Gated<S> {
    fn new(inner: S) -> Self {
        Gated {
            inner,
            armed: true.into(),
            entered: Default::default(),
            release: Default::default(),
        }
    }
}

impl<S: BlobStore> BlobStore for Gated<S> {
    async fn put_if_absent(&self, key: &str, data: bytes::Bytes) -> Result<(), BlobError> {
        if key.starts_with(ATTEST_PREFIX)
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> Result<bytes::Bytes, BlobError> {
        self.inner.get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        range: std::ops::Range<u64>,
    ) -> Result<bytes::Bytes, BlobError> {
        self.inner.get_range(key, range).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        self.inner.list(prefix).await
    }

    async fn object_size(&self, key: &str) -> Result<Option<u64>, BlobError> {
        self.inner.object_size(key).await
    }

    async fn stat(
        &self,
        key: &str,
    ) -> Result<Option<lodestore_format::store::ObjectMeta>, BlobError> {
        self.inner.stat(key).await
    }

    fn publishes_atomically(&self) -> bool {
        self.inner.publishes_atomically()
    }
}

impl<S: lodestore_format::store::BlobDelete> lodestore_format::store::BlobDelete for Gated<S> {
    async fn delete(&self, key: &str) -> Result<(), BlobError> {
        self.inner.delete(key).await
    }
}

impl<S: lodestore_format::store::BlobPurge> lodestore_format::store::BlobPurge for Gated<S> {
    async fn purge(&self, key: &str) -> lodestore_format::store::PurgeOutcome {
        self.inner.purge(key).await
    }

    async fn deleted_keys(
        &self,
        prefix: &str,
        older_than_ms: i64,
    ) -> Result<Vec<String>, BlobError> {
        self.inner.deleted_keys(prefix, older_than_ms).await
    }

    async fn rewritten_keys(&self, prefix: &str) -> Result<Vec<String>, BlobError> {
        self.inner.rewritten_keys(prefix).await
    }
}

/// A store that refuses every delete as locked; with `list_fails` its first
/// listing under `locks/` times out.
struct KeepsDeleted<S> {
    inner: S,
    list_fails: std::sync::atomic::AtomicBool,
}

impl<S> KeepsDeleted<S> {
    fn new(inner: S, list_fails: bool) -> Self {
        KeepsDeleted {
            inner,
            list_fails: list_fails.into(),
        }
    }
}

impl<S: BlobStore> BlobStore for KeepsDeleted<S> {
    async fn put_if_absent(&self, key: &str, data: bytes::Bytes) -> Result<(), BlobError> {
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> Result<bytes::Bytes, BlobError> {
        self.inner.get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        range: std::ops::Range<u64>,
    ) -> Result<bytes::Bytes, BlobError> {
        self.inner.get_range(key, range).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        if prefix.starts_with("locks/")
            && self
                .list_fails
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(BlobError::backend("timeout"));
        }
        self.inner.list(prefix).await
    }

    async fn object_size(&self, key: &str) -> Result<Option<u64>, BlobError> {
        self.inner.object_size(key).await
    }

    async fn stat(
        &self,
        key: &str,
    ) -> Result<Option<lodestore_format::store::ObjectMeta>, BlobError> {
        self.inner.stat(key).await
    }

    fn publishes_atomically(&self) -> bool {
        self.inner.publishes_atomically()
    }
}

impl<S: Send + Sync> lodestore_format::store::BlobDelete for KeepsDeleted<S> {
    async fn delete(&self, _key: &str) -> Result<(), BlobError> {
        Err(BlobError::Denied {
            message: "object is locked".into(),
        })
    }
}

impl<S: lodestore_format::store::BlobPurge> lodestore_format::store::BlobPurge for KeepsDeleted<S> {
    async fn purge(&self, key: &str) -> lodestore_format::store::PurgeOutcome {
        self.inner.purge(key).await
    }

    async fn deleted_keys(
        &self,
        prefix: &str,
        older_than_ms: i64,
    ) -> Result<Vec<String>, BlobError> {
        self.inner.deleted_keys(prefix, older_than_ms).await
    }

    async fn rewritten_keys(&self, prefix: &str) -> Result<Vec<String>, BlobError> {
        self.inner.rewritten_keys(prefix).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_consolidation_drops_revoked_and_keeps_provenance() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let ids = env.verified(&["one", "two", "three"]).await;
        let revoked = env.refs_of(&ids[0]).await[0];
        assert!(env.attested().await.contains(&revoked));
        record_distrusted(env.ts.state(), &env.repo, &revoked, "test")
            .await
            .unwrap();
        let before = env.attest_count().await;

        env.consolidate_due().await;

        let attested = env.attested().await;
        assert!(!attested.contains(&revoked), "{}", backend.name());
        for id in &ids {
            for shard in env.refs_of(id).await {
                assert!(
                    shard == revoked || attested.contains(&shard),
                    "[{}] {id}",
                    backend.name()
                );
            }
            assert!(env.has_provenance(id).await, "[{}] {id}", backend.name());
        }
        let after = env.attest_count().await;
        assert!(after < before, "{after} of {before}");
        let stamped = env.repository_column("attest_consolidated_at").await;
        assert!(stamped.is_some());

        // Nothing verified since the last attempt: a repeat reads nothing.
        let at = stamped.unwrap();
        consolidate_due(env.ts.state(), at, 1, 0).await.unwrap();
        assert_eq!(env.attest_count().await, after);
        assert_eq!(
            env.repository_column("attest_consolidated_at").await,
            Some(at)
        );

        // A repository that was not upgraded is left alone.
        env.set_repository_column("attest_upgraded_at", None).await;
        env.set_repository_column("attest_consolidated_at", None)
            .await;
        env.consolidate_due().await;
        assert_eq!(env.repository_column("attest_consolidated_at").await, None);
        env.set_repository_column("attest_upgraded_at", Some(1))
            .await;

        // A repository that cannot be opened is logged and not retried until the interval passes.
        let root = env.ts.local_repo_root("main");
        let aside = root.with_extension("aside");
        std::fs::rename(&root, &aside).unwrap();
        env.consolidate_due().await;
        std::fs::rename(&aside, &root).unwrap();
        assert!(
            env.repository_column("attest_consolidated_at")
                .await
                .is_some(),
            "{}",
            backend.name()
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_consolidation_skips_a_held_repository() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.verified(&["one", "two"]).await;
        let before = env.attest_count().await;
        assert!(before >= 2);

        let locks = repo_locks(&env.repo);
        let held = locks.attest.lock().await;
        env.consolidate_due().await;
        assert_eq!(env.attest_count().await, before, "{}", backend.name());
        assert_eq!(env.repository_column("attest_consolidated_at").await, None);
        let keys = env.server_keys().await;
        let skipped = consolidate_repository(env.ts.state(), &env.repo, &env.store, &keys)
            .await
            .unwrap();
        assert!(skipped.is_none());
        drop(held);

        env.consolidate_due().await;
        assert!(env.attest_count().await < before, "{}", backend.name());
        env.ts.stop().await;
    }
}

/// A shard revoked while a consolidation is between loading the revoked set
/// and deleting what it read waits for it, and the next consolidation leaves
/// it out of the summary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_consolidation_holds_back_a_revocation() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let ids = env.verified(&["one", "two", "three"]).await;
        let shard = env.refs_of(&ids[0]).await[0];
        assert!(env.attested().await.contains(&shard));

        let gated = Gated::new(LocalFsStore::new(env.ts.local_repo_root("main")));
        let (entered, release) = (gated.entered.clone(), gated.release.clone());
        let keys = env.server_keys().await;
        let state = env.ts.state().clone();
        let consolidation = tokio::spawn({
            let (state, repo) = (state.clone(), env.repo.clone());
            async move { consolidate_repository(&state, &repo, &gated, &keys).await }
        });
        tokio::time::timeout(WAIT, entered.notified())
            .await
            .expect("the consolidation never reached the summary");

        let revocation = tokio::spawn({
            let (state, repo) = (state.clone(), env.repo.clone());
            async move { record_distrusted(&state, &repo, &shard, "test").await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!revocation.is_finished(), "{}", backend.name());
        assert_eq!(env.distrusted_rows(&shard).await, 0, "{}", backend.name());

        release.notify_one();
        let outcome = consolidation.await.unwrap().unwrap().unwrap();
        assert!(outcome.deleted >= 1);
        revocation.await.unwrap().unwrap();
        assert_eq!(env.distrusted_rows(&shard).await, 1);
        assert!(env.attested().await.contains(&shard));

        let keys = env.server_keys().await;
        let second = consolidate_repository(&state, &env.repo, &env.store, &keys)
            .await
            .unwrap();
        assert!(second.is_some());
        assert!(!env.attested().await.contains(&shard), "{}", backend.name());
        for id in &ids {
            assert!(env.has_provenance(id).await, "[{}] {id}", backend.name());
        }
        env.ts.stop().await;
    }
}

/// Consolidation of the tick runs next to verifications, revocations and a
/// GC cycle: no attestation of a verified snapshot is lost and no revoked
/// shard comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_consolidation_interleaves_with_verifications_and_gc() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.enable_gc().await;
        let (gone, _) = env.snapshot("gone", Plant::None).await;
        let ids = env.verified(&["first", "second"]).await;
        let (r1, r2) = (env.refs_of(&ids[0]).await[0], env.refs_of(&ids[1]).await[0]);
        env.forget_and_age(&gone);

        let mut fresh = Vec::new();
        for n in 0..4 {
            let host = format!("host-{n}");
            env.host_named(&host).await;
            let snapshot_id = env
                .snapshot_on(&host, &format!("fresh-{n}"), None, None)
                .await;
            env.job_row(&host, &format!("fresh-{n}"), &snapshot_id, "pending")
                .await;
            fresh.push((format!("fresh-{n}"), snapshot_id));
        }
        sqlx::query("UPDATE agents SET capabilities_json = '[\"gc_v1\"]'")
            .execute(env.pool())
            .await
            .unwrap();
        record_distrusted(env.ts.state(), &env.repo, &r1, "test")
            .await
            .unwrap();
        let (cycle, later) = env.gc_marked().await;

        let state = env.ts.state().clone();
        let verifications: Vec<_> = fresh
            .iter()
            .map(|(job, _)| tokio::spawn(verify_then_retain(state.clone(), job.clone())))
            .collect();
        let consolidations = async {
            for _ in 0..5 {
                env.consolidate_due().await;
                env.set_repository_column("attest_consolidated_at", None)
                    .await;
            }
        };
        let revocation = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            record_distrusted(&state, &env.repo, &r2, "test")
                .await
                .unwrap();
        };
        tokio::join!(
            gc_finish(state.clone(), cycle, later),
            consolidations,
            revocation
        );
        for verification in verifications {
            verification.await.unwrap();
        }

        for (job, _) in &fresh {
            assert_eq!(
                env.column(job, "verify_state").await.as_deref(),
                Some("verified"),
                "[{}] {job}: {:?}",
                backend.name(),
                env.column(job, "error_message").await
            );
        }
        env.set_repository_column("attest_consolidated_at", None)
            .await;
        env.set_repository_column("attest_tick_paused_at", None)
            .await;
        env.consolidate_due().await;
        let attested = env.attested().await;
        assert!(!attested.contains(&r1), "{}", backend.name());
        assert!(!attested.contains(&r2), "{}", backend.name());
        for (_, id) in &fresh {
            assert!(env.has_provenance(id).await, "[{}] {id}", backend.name());
        }
        let listed = BlobStore::list(&env.store, "index/").await.unwrap();
        assert!(!listed.is_empty());
        for entry in listed {
            let shard = parse_hex32(entry.key.strip_prefix("index/").unwrap()).unwrap();
            assert!(
                attested.contains(&shard) || shard == r1 || shard == r2,
                "[{}] the shard {} is listed but not attested",
                backend.name(),
                hex32(&shard)
            );
        }
        env.ts.stop().await;
    }
}

/// A store that refuses deletes keeps every object the tick read: the tick
/// writes one summary, then leaves the repository to the GC cycle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_consolidation_pauses_when_deletes_are_refused() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.verified(&["one", "two", "three"]).await;
        let before = env.attest_count().await;
        assert!(before >= 2);
        let keys = env.server_keys().await;
        let root = env.ts.local_repo_root("main");

        let flaky = KeepsDeleted::new(LocalFsStore::new(root.clone()), true);
        let failed = consolidate_repository(env.ts.state(), &env.repo, &flaky, &keys).await;
        assert!(failed.is_err(), "{}", backend.name());
        assert_eq!(env.repository_column("attest_tick_paused_at").await, None);
        assert_eq!(env.attest_count().await, before);

        let refusing = KeepsDeleted::new(LocalFsStore::new(root), false);
        let mut results = Vec::new();
        for _ in 0..5 {
            results.push(consolidate_repository(env.ts.state(), &env.repo, &refusing, &keys).await);
            env.set_repository_column("attest_consolidated_at", None)
                .await;
        }
        let first = results.remove(0).expect_err("the delete was refused");
        let cause = first.downcast_ref::<lodestore_format::Error>().unwrap();
        assert!(
            lodestore_format::attest::kept_after_summary(cause),
            "{first:#}"
        );
        assert!(
            results.iter().all(|r| matches!(r, Ok(None))),
            "[{}] {results:?}",
            backend.name()
        );
        assert!(
            env.repository_column("attest_tick_paused_at")
                .await
                .is_some()
        );
        assert!(env.attest_count().await <= before + 1, "{}", backend.name());

        let held = env.attest_count().await;
        env.consolidate_due().await;
        assert_eq!(env.attest_count().await, held);
        assert_eq!(env.repository_column("attest_consolidated_at").await, None);

        env.set_repository_column("attest_tick_paused_at", None)
            .await;
        let merged = consolidate_repository(env.ts.state(), &env.repo, &env.store, &keys)
            .await
            .unwrap();
        assert!(merged.is_some_and(|m| m.deleted >= 1));
        assert!(env.attest_count().await < held, "{}", backend.name());
        env.ts.stop().await;
    }
}

const JUNK: usize = 8;
const MIB: usize = 1 << 20;

impl Env {
    fn plant_junk(&self, count: usize, size: usize) -> Vec<PathBuf> {
        let root = self.ts.local_repo_root("main");
        std::fs::create_dir_all(root.join("locks")).unwrap();
        (0..count)
            .map(|n| {
                let name = format!(
                    "{ATTEST_PREFIX}{:032x}",
                    0xA000 + n as u128 + now_ms() as u128
                );
                let path = root.join(name);
                std::fs::write(&path, noise(size, n as u64 + 1)).unwrap();
                path
            })
            .collect()
    }

    fn repo_bytes(&self) -> u64 {
        walk(&self.ts.local_repo_root("main"))
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum()
    }

    async fn rejected_at(&self) -> Option<i64> {
        sqlx::query("SELECT attest_rejected_at FROM repositories WHERE id = $1")
            .bind(&self.repo)
            .fetch_one(self.pool())
            .await
            .unwrap()
            .try_get("attest_rejected_at")
            .unwrap()
    }
}

fn age(paths: &[PathBuf], minutes: u64) {
    let old = SystemTime::now() - Duration::from_secs(minutes * 60);
    for path in paths {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
}

/// Objects planted in `locks/` spend their own ceiling, never the budget of an honest job.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_junk_attestations_do_not_fail_an_honest_job() {
    for backend in backends() {
        let probe = Env::new(&backend).await;
        probe.upgrade().await;
        probe
            .snapshot_with("junk-probe", Plant::None, 2 * MIB)
            .await;
        let honest = probe.repo_bytes();
        probe.ts.stop().await;

        let junk = honest as usize / JUNK + 1;
        let limit = honest + honest / 2;
        assert!(junk * JUNK < 2 * honest as usize);
        for planted in [false, true] {
            let env = Env::new_with(&backend, |c| c.verify.max_read_bytes = limit).await;
            env.upgrade().await;
            let (snapshot_id, _) = env.snapshot_with("junk", Plant::None, 2 * MIB).await;
            env.job("j1", &snapshot_id, "pending").await;
            if planted {
                env.plant_junk(JUNK, junk);
            }

            env.verify("j1").await;

            assert_eq!(
                env.column("j1", "verify_state").await.as_deref(),
                Some("verified"),
                "{} planted={planted}",
                backend.name()
            );
            assert!(env.events("j1", "verification_read_limit").await.is_empty());
            assert!(env.events("j1", "verification_failed").await.is_empty());
            assert_eq!(env.rejected_at().await.is_some(), planted);
            env.ts.stop().await;
        }
    }
}

/// Past the ceiling the check is tried again, not failed; the tick removes what is old enough
/// and leaves what is young.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_junk_beyond_the_ceiling_retries_and_the_tick_removes_it() {
    for backend in backends() {
        let env = Env::new_with(&backend, |c| c.verify.max_read_bytes = 4 << 20).await;
        env.upgrade().await;
        let (snapshot_id, _) = env.snapshot("junk-ceiling", Plant::None).await;
        env.job("j1", &snapshot_id, "pending").await;
        let honest = env.attest_count().await;
        let junk = env.plant_junk(JUNK, MIB);

        env.verify("j1").await;

        assert_eq!(env.column("j1", "verify_state").await.unwrap(), "pending");
        assert_eq!(env.events("j1", "verification_retry").await.len(), 1);
        assert!(env.events("j1", "verification_read_limit").await.is_empty());
        assert!(env.events("j1", "verification_failed").await.is_empty());
        assert!(env.rejected_at().await.is_some());

        remove_rejected_due(env.ts.state()).await.unwrap();
        assert!(junk.iter().all(|p| p.exists()), "{}", backend.name());
        assert!(env.rejected_at().await.is_some());

        age(&junk, 11);
        remove_rejected_due(env.ts.state()).await.unwrap();
        assert!(junk.iter().all(|p| !p.exists()), "{}", backend.name());
        assert_eq!(env.attest_count().await, honest);
        assert_eq!(env.rejected_at().await, None);

        sqlx::query("UPDATE jobs SET verify_next_at = 0 WHERE id = 'j1'")
            .execute(env.pool())
            .await
            .unwrap();
        tick_once(env.ts.state()).await.unwrap();
        let verified = wait_until(WAIT, || async {
            env.column("j1", "verify_state").await.as_deref() == Some("verified")
        })
        .await;
        assert!(verified, "{}", backend.name());
        env.ts.stop().await;
    }
}

/// Publishes in the open, like an SFTP store in `direct` mode: the first attestation write
/// shows half of its bytes under the final name until the test lets it finish.
struct Torn<S> {
    inner: S,
    root: PathBuf,
    atomic: bool,
    armed: std::sync::atomic::AtomicBool,
    entered: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Arc<tokio::sync::Notify>,
}

impl<S> Torn<S> {
    fn new(inner: S, root: PathBuf, atomic: bool) -> Self {
        Torn {
            inner,
            root,
            atomic,
            armed: true.into(),
            entered: Default::default(),
            release: Default::default(),
        }
    }
}

impl<S: BlobStore> BlobStore for Torn<S> {
    async fn put_if_absent(&self, key: &str, data: bytes::Bytes) -> Result<(), BlobError> {
        if key.starts_with(ATTEST_PREFIX)
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            let path = self.root.join(key);
            std::fs::write(&path, &data[..data.len() / 2]).unwrap();
            self.entered.notify_one();
            self.release.notified().await;
            std::fs::write(&path, &data).unwrap();
            return Ok(());
        }
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, key: &str) -> Result<bytes::Bytes, BlobError> {
        self.inner.get(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        range: std::ops::Range<u64>,
    ) -> Result<bytes::Bytes, BlobError> {
        self.inner.get_range(key, range).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        self.inner.list(prefix).await
    }

    async fn object_size(&self, key: &str) -> Result<Option<u64>, BlobError> {
        self.inner.object_size(key).await
    }

    async fn stat(
        &self,
        key: &str,
    ) -> Result<Option<lodestore_format::store::ObjectMeta>, BlobError> {
        self.inner.stat(key).await
    }

    fn publishes_atomically(&self) -> bool {
        self.atomic
    }
}

impl<S: lodestore_format::store::BlobDelete> lodestore_format::store::BlobDelete for Torn<S> {
    async fn delete(&self, key: &str) -> Result<(), BlobError> {
        self.inner.delete(key).await
    }
}

impl<S: lodestore_format::store::BlobPurge> lodestore_format::store::BlobPurge for Torn<S> {
    async fn purge(&self, key: &str) -> lodestore_format::store::PurgeOutcome {
        self.inner.purge(key).await
    }

    async fn deleted_keys(
        &self,
        prefix: &str,
        older_than_ms: i64,
    ) -> Result<Vec<String>, BlobError> {
        self.inner.deleted_keys(prefix, older_than_ms).await
    }

    async fn rewritten_keys(&self, prefix: &str) -> Result<Vec<String>, BlobError> {
        self.inner.rewritten_keys(prefix).await
    }
}

/// An attestation or a summary that is still being written does not verify yet, but it is not
/// forged: the cleanup must leave it, whatever the store and whoever else holds the repository.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_junk_removal_spares_objects_being_written() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        let keys = env.server_keys().await;
        let root = env.ts.local_repo_root("main");
        let state = env.ts.state();

        // A store without atomic publication: the tick never cleans it.
        let torn = Torn::new(LocalFsStore::new(root.clone()), root.clone(), false);
        let mut entropy = Entropy::os();
        let write = put_attestation(&torn, &keys, &[[1; 32]], &[], Vec::new(), &mut entropy);
        let check = async {
            torn.entered.notified().await;
            let half = read_attestations(&env.store, &keys).await.unwrap();
            assert_eq!(half.rejected.len(), 1, "{}", backend.name());
            let key = half.rejected[0].0.clone();
            let skipped = remove_rejected_repository(state, &env.repo, &torn, &keys).await;
            assert!(matches!(skipped, Ok(None)), "{}", backend.name());
            assert!(root.join(&key).exists());
            torn.release.notify_one();
        };
        let (written, ()) = tokio::join!(write, check);
        written.unwrap();
        let set = read_attestations(&env.store, &keys).await.unwrap();
        assert!(set.rejected.is_empty(), "{}", backend.name());
        assert!(set.shards.contains(&[1; 32]));

        // An atomic store: the fresh half stays for its age, old junk next to it goes.
        let old = env.plant_junk(1, 4096);
        age(&old, 11);
        let torn = Torn::new(LocalFsStore::new(root.clone()), root.clone(), true);
        let mut entropy = Entropy::os();
        let write = put_attestation(&torn, &keys, &[[2; 32]], &[], Vec::new(), &mut entropy);
        let check = async {
            torn.entered.notified().await;
            let outcome = remove_rejected_repository(state, &env.repo, &torn, &keys)
                .await
                .unwrap()
                .expect("the store publishes atomically and nobody holds the mutex");
            assert!(outcome.kept_young >= 1, "{}", backend.name());
            assert_eq!(outcome.removed.len(), 1);
            assert!(!old[0].exists());
            let half = read_attestations(&env.store, &keys).await.unwrap();
            assert_eq!(half.rejected.len(), 1);
            assert!(root.join(&half.rejected[0].0).exists());
            torn.release.notify_one();
        };
        let (written, ()) = tokio::join!(write, check);
        written.unwrap();
        let set = read_attestations(&env.store, &keys).await.unwrap();
        assert!(set.rejected.is_empty(), "{}", backend.name());
        assert!(set.shards.contains(&[2; 32]));
        env.ts.stop().await;

        spares_a_summary_being_written(&backend).await;
    }
}

/// A consolidation holds the mutex of the repository while its summary is half written: the
/// cleanup of the tick stays out, the half summary stays, and nothing the summary replaces is
/// lost once it is whole.
async fn spares_a_summary_being_written(backend: &common::Backend) {
    {
        let env = Env::new(backend).await;
        env.upgrade().await;
        let ids = env.verified(&["one", "two"]).await;
        let keys = env.server_keys().await;
        let root = env.ts.local_repo_root("main");
        let state = env.ts.state();

        let torn = Torn::new(LocalFsStore::new(root.clone()), root.clone(), false);
        let consolidation = consolidate_repository(state, &env.repo, &torn, &keys);
        let check = async {
            torn.entered.notified().await;
            let half = read_attestations(&env.store, &keys).await.unwrap();
            assert_eq!(half.rejected.len(), 1, "{}", backend.name());
            let skipped = remove_rejected_repository(state, &env.repo, &env.store, &keys).await;
            assert!(matches!(skipped, Ok(None)), "{}", backend.name());
            assert!(root.join(&half.rejected[0].0).exists());
            torn.release.notify_one();
        };
        let (consolidated, ()) = tokio::join!(consolidation, check);
        assert!(consolidated.unwrap().is_some());

        let set = read_attestations(&env.store, &keys).await.unwrap();
        assert!(set.rejected.is_empty(), "{}", backend.name());
        assert!(set.markers.contains(&MARKER_LEGACY_SHARDS));
        for id in &ids {
            assert!(env.has_provenance(id).await, "[{}] {id}", backend.name());
        }
        env.ts.stop().await;
    }
}

/// Old planted objects are removed while verifications, consolidations and further cleanups
/// run: no honest attestation is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attest_verify_junk_removal_interleaves_with_verifications() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        env.upgrade().await;
        env.verified(&["base"]).await;
        let junk = env.plant_junk(6, 4096);
        age(&junk, 11);
        env.set_repository_column("attest_rejected_at", Some(now_ms()))
            .await;

        let mut fresh = Vec::new();
        for n in 0..4 {
            let host = format!("host-{n}");
            env.host_named(&host).await;
            let snapshot_id = env
                .snapshot_on(&host, &format!("fresh-{n}"), None, None)
                .await;
            env.job_row(&host, &format!("fresh-{n}"), &snapshot_id, "pending")
                .await;
            fresh.push((format!("fresh-{n}"), snapshot_id));
        }
        let state = env.ts.state().clone();
        let verifications: Vec<_> = fresh
            .iter()
            .map(|(job, _)| tokio::spawn(verify_then_retain(state.clone(), job.clone())))
            .collect();
        let consolidations = async {
            for _ in 0..2 {
                env.consolidate_due().await;
                env.set_repository_column("attest_consolidated_at", None)
                    .await;
            }
        };
        let cleanups = async {
            for _ in 0..3 {
                remove_rejected_due(&state).await.unwrap();
            }
        };
        tokio::join!(consolidations, cleanups);
        for verification in verifications {
            verification.await.unwrap();
        }
        remove_rejected_due(&state).await.unwrap();

        for (job, id) in &fresh {
            assert_eq!(
                env.column(job, "verify_state").await.as_deref(),
                Some("verified"),
                "[{}] {job}: {:?}",
                backend.name(),
                env.column(job, "error_message").await
            );
            assert!(env.has_provenance(id).await, "[{}] {id}", backend.name());
        }
        assert!(junk.iter().all(|p| !p.exists()), "{}", backend.name());
        let set = read_attestations(&env.store, &env.server_keys().await)
            .await
            .unwrap();
        assert!(set.rejected.is_empty(), "{}", backend.name());
        env.ts.stop().await;
    }
}
