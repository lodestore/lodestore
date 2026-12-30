use crate::common;
use crate::gc_cycle::sweep_records;
use crate::pg_window::{SYSID, T0, base_facts, snapshot_row, start_in, wal_facts};
use crate::restore_jobs::outcome_of;
use crate::wal_retention::put_manifest;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use common::{Backend, TestServer, backends, seed_agent, seed_backup_job};
use lodestore_format::attest::{ATTEST_PREFIX, put_attestation};
use lodestore_format::audit::Outcome;
use lodestore_format::crypto::Entropy;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::{KdfCost, MasterKey};
use lodestore_format::locks::read_gc_locks;
use lodestore_format::pack::pack_object_key;
use lodestore_format::pg_physical::Lsn;
use lodestore_format::reader::{Reader, RestoreOptions};
use lodestore_format::repo::{InitOptions, PendingInit, Repository};
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::store::policy::agent_minio_policy_json;
use lodestore_format::store::{
    BlobDelete, BlobError, BlobPurge, BlobStore, RepoLocation, StaticCredentials, Store,
};
use lodestore_format::writer::{BackupOptions, Writer};
use lodestore_server::audit::outcomes;
use lodestore_server::catalog::retention::{ForgetOutcome, bury, forget_snapshot, run_for_pair};
use lodestore_server::catalog::sync_repository;
use lodestore_server::catalog::wal_retention::{
    WalHold, WalPlan, WalUnknown, forget_wal, wal_plan,
};
use lodestore_server::db::{Dialect, now_ms};
use lodestore_server::maintenance::attest::verify::mark_verified;
use lodestore_server::maintenance::attest::{consolidate_due, ensure_upgraded};
use lodestore_server::maintenance::gc::cycle::{StepOutcome, step};
use lodestore_server::maintenance::gc::preflight::run_preflight;
use lodestore_server::maintenance::gc::{
    GcOrigin, GcSettings, GcState, db, run_dry_run_at, start_cycle,
};
use lodestore_server::repos::db::{AccessKey, NewRepository, RepoLocation as DbLocation};
use lodestore_testkit::fault_proxy::{FaultAction, FaultPlan, FaultProxy, FaultRule};
use lodestore_testkit::minio::MinioServer;
use opendal::{Operator, services};
use serde_json::Value;
use sqlx::Row;

const PASSWORD: &[u8] = b"test-password";
const BUCKET: &str = "repo";
const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;
const MINUTE_MS: i64 = 60_000;
const SHARED_SIZE: usize = 64 * 1024;
const UNIQUE_SIZE: usize = 600 * 1024;
const PREFIXES: [&str; 3] = ["packs/", "index/", "snapshots/"];

#[derive(Clone, Copy)]
enum Bucket {
    Versioned,
    VersionedB2,
    ComplianceB2,
    Compliance,
    Governance,
}

struct Cloud {
    minio: MinioServer,
    agent_key: (String, String),
    server_key: (String, String),
    server_store: Store,
    agent_store: Store,
    options: BTreeMap<String, String>,
    format_repo_id: [u8; 16],
    config_hash: [u8; 32],
    master: MasterKey,
}

fn open(options: &BTreeMap<String, String>, key: &(String, String)) -> Store {
    RepoLocation {
        backend: "s3".to_string(),
        options: options.clone(),
    }
    .open(Some(StaticCredentials {
        access_key_id: key.0.clone(),
        secret_access_key: key.1.clone(),
    }))
    .unwrap()
}

impl Cloud {
    async fn start(kind: Bucket) -> Cloud {
        let minio = MinioServer::start().await;
        match kind {
            Bucket::Versioned | Bucket::VersionedB2 => minio.create_versioned_bucket(BUCKET).await,
            Bucket::Compliance | Bucket::ComplianceB2 => minio.create_locked_bucket(BUCKET).await,
            Bucket::Governance => minio.create_governance_bucket(BUCKET).await,
        }
        let agent_key = minio
            .create_user_with_policy(BUCKET, &agent_minio_policy_json(BUCKET, ""))
            .await;
        let server_key = minio.root_credentials();
        let mut options = BTreeMap::from([
            ("bucket".to_string(), BUCKET.to_string()),
            ("endpoint".to_string(), minio.endpoint().to_string()),
            ("path_style".to_string(), "true".to_string()),
        ]);
        if matches!(kind, Bucket::VersionedB2 | Bucket::ComplianceB2) {
            options.insert("provider".to_string(), "b2".to_string());
        }
        let server_store = open(&options, &server_key);
        let agent_store = open(&options, &agent_key);
        let mut entropy = Entropy::os();
        let pending = PendingInit::generate(
            &mut entropy,
            InitOptions {
                kdf: KdfCost {
                    memory_kib: 64,
                    iterations: 1,
                    parallelism: 1,
                },
                ..InitOptions::default()
            },
        )
        .unwrap();
        let keys = pending.read_keys();
        let master = keys.master().clone();
        let format_repo_id = *keys.repo_id();
        let config_hash = lodestore_format::config::config_hash(pending.config_bytes());
        pending
            .commit(&server_store, PASSWORD, &mut entropy)
            .await
            .unwrap();
        Cloud {
            minio,
            agent_key,
            server_key,
            server_store,
            agent_store,
            options,
            format_repo_id,
            config_hash,
            master,
        }
    }

    async fn register(&self, ts: &TestServer) -> String {
        self.register_at(ts, &self.options).await
    }

    async fn register_at(&self, ts: &TestServer, options: &BTreeMap<String, String>) -> String {
        let repo = lodestore_server::repos::db::create_repository(
            ts.state(),
            NewRepository {
                name: "cloud".to_string(),
                location: DbLocation {
                    backend: "s3".to_string(),
                    options: options.clone(),
                },
                format_repo_id: self.format_repo_id,
                config_hash: self.config_hash,
                master: self.master.clone(),
                server_slot_secret: None,
                server_creds: Some(AccessKey {
                    access_key_id: self.server_key.0.clone(),
                    secret_access_key: self.server_key.1.clone(),
                }),
                agent_creds: Some(AccessKey {
                    access_key_id: self.agent_key.0.clone(),
                    secret_access_key: self.agent_key.1.clone(),
                }),
            },
        )
        .await
        .unwrap();
        sync_repository(ts.state(), &repo).await.unwrap();
        repo
    }

    async fn open_writer(&self) -> Writer<&Store> {
        let repo = Repository::open(&self.server_store, PASSWORD)
            .await
            .unwrap();
        let keys = repo.read_keys().write_keys(repo.config_hash());
        Writer::new(&self.agent_store, keys, repo.config())
            .await
            .unwrap()
    }

    async fn backup(&self, tag: &str, unique_seed: u64) -> Backed {
        let writer = self.open_writer().await;
        self.commit(writer, tag, unique_seed).await
    }

    async fn commit(&self, mut writer: Writer<&Store>, tag: &str, unique_seed: u64) -> Backed {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shared.bin"), noise(1, SHARED_SIZE)).unwrap();
        std::fs::write(
            dir.path().join("unique.bin"),
            noise(unique_seed, UNIQUE_SIZE),
        )
        .unwrap();
        let outcome = writer
            .backup(
                &[dir.path().to_path_buf()],
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap_or_else(|e| panic!("backup {tag}: {e}"));
        Backed {
            id: hex32(&outcome.snapshot_id),
            dir,
        }
    }

    async fn forget(&self, snapshot: &Backed) {
        let id = parse_hex32(&snapshot.id).unwrap();
        self.server_store
            .delete(&snapshot_object_key(&id))
            .await
            .unwrap();
    }

    async fn assert_restores(&self, snapshot: &Backed) {
        let repo = Repository::open(&self.server_store, PASSWORD)
            .await
            .unwrap();
        let mut reader = Reader::open(
            &self.server_store,
            repo.read_keys().duplicate(),
            repo.config(),
        )
        .unwrap();
        let target = tempfile::tempdir().unwrap();
        let report = reader
            .restore(
                &parse_hex32(&snapshot.id).unwrap(),
                target.path(),
                &RestoreOptions::default(),
                &|_| {},
            )
            .await
            .unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let root = target.path().join(
            snapshot
                .dir
                .path()
                .canonicalize()
                .unwrap()
                .strip_prefix("/")
                .unwrap(),
        );
        for file in ["shared.bin", "unique.bin"] {
            assert!(
                std::fs::read(root.join(file)).unwrap()
                    == std::fs::read(snapshot.dir.path().join(file)).unwrap(),
                "{file} of snapshot {} was not restored byte for byte",
                snapshot.id
            );
        }
    }

    /// Key to the modification time of every pack, index shard and manifest.
    async fn listing(&self) -> BTreeMap<String, Option<i64>> {
        let mut out = BTreeMap::new();
        for prefix in PREFIXES {
            for entry in self.server_store.list(prefix).await.unwrap() {
                out.insert(entry.key, entry.modified_ms);
            }
        }
        out
    }
}

struct Backed {
    id: String,
    dir: tempfile::TempDir,
}

fn noise(seed: u64, size: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn wall_clock_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn three_days_on() -> i64 {
    wall_clock_ms() + 3 * DAY_MS
}

async fn real_cycle(ts: &TestServer, repo: &str) -> String {
    start_cycle(ts.state(), repo, false, GcOrigin::Manual, "test")
        .await
        .unwrap()
}

/// Steps through the pauses on a clock that starts at `now` until the cycle ends.
async fn finish(ts: &TestServer, id: &str, mut now: i64) -> GcState {
    loop {
        match step(ts.state(), id, now).await.unwrap() {
            StepOutcome::Advanced(_) => {}
            StepOutcome::Waiting { until_ms } => now = until_ms + 1_000,
            StepOutcome::Postponed => panic!("the cycle is postponed"),
            StepOutcome::Finished(state) => return state,
        }
    }
}

async fn report(ts: &TestServer, repo: &str, id: &str) -> Value {
    let response = ts
        .api()
        .await
        .get(&format!(
            "/api/v1/repositories/{repo}/gc/cycles/{id}/report"
        ))
        .await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn failure(ts: &TestServer, id: &str) -> Option<String> {
    db::load_cycle(ts.state(), id).await.unwrap().unwrap().error
}

fn gone(
    before: &BTreeMap<String, Option<i64>>,
    after: &BTreeMap<String, Option<i64>>,
) -> Vec<String> {
    before
        .keys()
        .filter(|key| !after.contains_key(*key))
        .cloned()
        .collect()
}

fn operator_as(minio: &MinioServer, key: &str, secret: &str) -> Operator {
    opendal::install_default();
    Operator::new(
        services::S3::default()
            .endpoint(minio.endpoint())
            .bucket(BUCKET)
            .root("/")
            .region("us-east-1")
            .access_key_id(key)
            .secret_access_key(secret)
            .disable_ec2_metadata(),
    )
    .unwrap()
}

/// A repository with snapshots A, B and C of which A was forgotten.
async fn forgotten_a(cloud: &Cloud) -> (Backed, Backed, BTreeMap<String, Option<i64>>) {
    let a = cloud.backup("a", 11).await;
    let b = cloud.backup("b", 12).await;
    let c = cloud.backup("c", 13).await;
    let before = cloud.listing().await;
    cloud.forget(&a).await;
    (b, c, before)
}

async fn on_each_backend(kind: Bucket, test: impl AsyncFn(&Cloud, &TestServer, &str)) {
    for backend in backends() {
        let cloud = Cloud::start(kind).await;
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register(&ts).await;
        test(&cloud, &ts, &repo).await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_agent_key_denied() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        let (b, c, before) = forgotten_a(cloud).await;
        let pack = before
            .keys()
            .find(|key| key.starts_with("packs/"))
            .unwrap()
            .clone();
        assert!(matches!(
            cloud.agent_store.delete(&pack).await,
            Err(BlobError::Denied { .. })
        ));
        let version = cloud.minio.object_versions_all(BUCKET, &pack).await[0]
            .0
            .clone();
        let refused = operator_as(&cloud.minio, &cloud.agent_key.0, &cloud.agent_key.1)
            .delete_with(&pack)
            .version(&version)
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), opendal::ErrorKind::PermissionDenied);
        assert!(matches!(
            cloud
                .agent_store
                .put_if_absent("locks/gc-x", Bytes::from_static(b"x"))
                .await,
            Err(BlobError::Denied { .. })
        ));
        assert_eq!(
            cloud.minio.object_versions_all(BUCKET, &pack).await.len(),
            1
        );

        let preflight = run_preflight(ts.state(), repo, true).await.unwrap();
        assert!(preflight.problems.is_empty(), "{:?}", preflight.problems);
        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        let removed = gone(&before, &cloud.listing().await);
        assert!(
            removed.iter().any(|key| key.starts_with("packs/")),
            "{removed:?}"
        );
        cloud.assert_restores(&b).await;
        cloud.assert_restores(&c).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_versioned_purge() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        let (b, c, before) = forgotten_a(cloud).await;
        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );

        let removed = gone(&before, &cloud.listing().await);
        assert!(
            removed.iter().any(|key| key.starts_with("packs/")),
            "{removed:?}"
        );
        for key in &removed {
            let versions = cloud.minio.object_versions_all(BUCKET, key).await;
            assert!(versions.is_empty(), "{key} keeps {versions:?}");
        }
        let done = report(ts, repo, &id).await;
        assert_eq!(done["locked_bytes"], 0, "{done}");
        assert!(done["bytes_freed"].as_u64().unwrap() > 0, "{done}");
        cloud.assert_restores(&b).await;
        cloud.assert_restores(&c).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_keeps_objects_hidden_by_someone_else() {
    on_each_backend(Bucket::VersionedB2, async |cloud, ts, repo| {
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        let before = cloud.listing().await;
        let manifest = snapshot_object_key(&parse_hex32(&a.id).unwrap());
        assert!(before.contains_key(&manifest));
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest).await.unwrap();
        assert!(!cloud.listing().await.contains_key(&manifest));
        sync_repository(ts.state(), repo).await.unwrap();

        let id = real_cycle(ts, repo).await;
        assert_eq!(finish(ts, &id, three_days_on()).await, GcState::Failed);
        let error = failure(ts, &id).await.unwrap_or_default();
        assert!(
            error.contains(&manifest) && error.contains("someone other than the server"),
            "{error}"
        );
        assert_eq!(
            gone(&before, &cloud.listing().await),
            vec![manifest.clone()]
        );

        let versions = cloud.minio.object_versions_all(BUCKET, &manifest).await;
        assert!(
            versions.iter().any(|(_, marker)| !marker),
            "the hidden manifest was purged: {versions:?}"
        );
        for (version, marker) in &versions {
            if *marker {
                cloud
                    .minio
                    .delete_version(BUCKET, &manifest, version)
                    .await
                    .unwrap();
            }
        }
        cloud.assert_restores(&a).await;
        cloud.assert_restores(&b).await;
    })
    .await;
}

/// An agent key hides a snapshot before the cycle, puts its manifest back
/// while the cycle marks, and hides it again during the pause. Every check
/// that reads only the current version sees nothing wrong at its moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_refuses_a_snapshot_hidden_again_after_marking() {
    for backend in backends() {
        let cloud = Cloud::start(Bucket::VersionedB2).await;
        let proxy = FaultProxy::start(cloud.minio.endpoint(), FaultPlan::none()).await;
        let mut options = cloud.options.clone();
        options.insert("endpoint".to_string(), proxy.endpoint());
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register_at(&ts, &options).await;

        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        let before = cloud.listing().await;
        let manifest = snapshot_object_key(&parse_hex32(&a.id).unwrap());
        let body = cloud.server_store.get(&manifest).await.unwrap();
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest).await.unwrap();
        sync_repository(ts.state(), &repo).await.unwrap();

        let id = real_cycle(&ts, &repo).await;
        let now = three_days_on();
        let (listed, resume) = proxy.hold("GET", &["versions", "prefix=snapshots"]);
        let (_, ()) = tokio::join!(settle(&ts, &id, now), async {
            listed.await.unwrap();
            cloud
                .agent_store
                .put_if_absent(&manifest, body.clone())
                .await
                .unwrap();
            resume.send(()).unwrap();
        });
        hider.delete(&manifest).await.unwrap();

        assert_eq!(finish(&ts, &id, now).await, GcState::Failed);
        let error = failure(&ts, &id).await.unwrap_or_default();
        assert!(
            error.contains(&manifest) && error.contains("someone other than the server"),
            "{error}"
        );
        assert_eq!(
            gone(&before, &cloud.listing().await),
            vec![manifest.clone()]
        );

        for (version, marker) in cloud.minio.object_versions_all(BUCKET, &manifest).await {
            if marker {
                cloud
                    .minio
                    .delete_version(BUCKET, &manifest, &version)
                    .await
                    .unwrap();
            }
        }
        cloud.assert_restores(&a).await;
        cloud.assert_restores(&b).await;
        ts.stop().await;
    }
}

/// A snapshot the survey saw and an agent key hides during the pause is
/// missing from the listing the sweep relies on, so the cycle stops there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_refuses_a_snapshot_hidden_during_the_pause() {
    on_each_backend(Bucket::VersionedB2, async |cloud, ts, repo| {
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), repo).await.unwrap();
        lodestore_server::catalog::retention::forget_snapshot(ts.state(), repo, &a.id)
            .await
            .unwrap();
        let before = cloud.listing().await;

        let id = real_cycle(ts, repo).await;
        let now = three_days_on();
        assert!(matches!(
            settle(ts, &id, now).await,
            StepOutcome::Waiting { .. }
        ));
        let manifest = snapshot_object_key(&parse_hex32(&b.id).unwrap());
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest).await.unwrap();

        assert_eq!(finish(ts, &id, now).await, GcState::Failed);
        let error = failure(ts, &id).await.unwrap_or_default();
        assert!(error.contains(&manifest), "{error}");
        assert_eq!(
            gone(&before, &cloud.listing().await),
            vec![manifest.clone()]
        );
        for (version, marker) in cloud.minio.object_versions_all(BUCKET, &manifest).await {
            if marker {
                cloud
                    .minio
                    .delete_version(BUCKET, &manifest, &version)
                    .await
                    .unwrap();
            }
        }
        cloud.assert_restores(&b).await;
    })
    .await;
}

/// A forget whose delete failed leaves the snapshot in the bucket, and a
/// later hide of it by someone else must not pass for the server's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_failed_forget_keeps_the_snapshot_protected() {
    for backend in backends() {
        let cloud = Cloud::start(Bucket::VersionedB2).await;
        let plan = FaultPlan::none().with(FaultRule {
            method: "DELETE",
            key_prefix: "snapshots/".to_string(),
            action: FaultAction::NotImplemented,
            times: 1,
        });
        let proxy = FaultProxy::start(cloud.minio.endpoint(), plan).await;
        let mut options = cloud.options.clone();
        options.insert("endpoint".to_string(), proxy.endpoint());
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register_at(&ts, &options).await;

        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), &repo).await.unwrap();
        let forgotten =
            lodestore_server::catalog::retention::forget_snapshot(ts.state(), &repo, &a.id)
                .await
                .unwrap();
        assert!(
            matches!(
                forgotten,
                lodestore_server::catalog::retention::ForgetOutcome::Failed { .. }
            ),
            "{forgotten:?}"
        );
        let before = cloud.listing().await;
        let manifest = snapshot_object_key(&parse_hex32(&a.id).unwrap());
        assert!(before.contains_key(&manifest));
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest).await.unwrap();

        let id = real_cycle(&ts, &repo).await;
        assert_eq!(finish(&ts, &id, three_days_on()).await, GcState::Failed);
        let error = failure(&ts, &id).await.unwrap_or_default();
        assert!(error.contains(&manifest), "{error}");
        assert_eq!(
            gone(&before, &cloud.listing().await),
            vec![manifest.clone()]
        );
        for (version, marker) in cloud.minio.object_versions_all(BUCKET, &manifest).await {
            if marker {
                cloud
                    .minio
                    .delete_version(BUCKET, &manifest, &version)
                    .await
                    .unwrap();
            }
        }
        cloud.assert_restores(&a).await;
        cloud.assert_restores(&b).await;
        ts.stop().await;
    }
}

/// A B2 repository with two backups and a stream of `db1`, so that a sync asks what of the
/// repository is hidden. Once all of it is read, the server reaches the storage through a proxy
/// with `plan`.
async fn faulty_b2(
    backend: &Backend,
    plan: FaultPlan,
) -> (Cloud, FaultProxy, TestServer, String, Backed, Backed) {
    let cloud = Cloud::start(Bucket::VersionedB2).await;
    let ts = TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await;
    let repo = cloud.register(&ts).await;
    let a = cloud.backup("a", 11).await;
    let b = cloud.backup("b", 12).await;
    sync_repository(ts.state(), &repo).await.unwrap();
    seed_agent(&ts, &repo, "db1", r#"["gc_v1","shard_limit_v1"]"#).await;
    sqlx::query(
        "INSERT INTO pg_streams (repository_id, host_id, sysid, facts_version) \
         VALUES ($1, 'db1', $2, 1)",
    )
    .bind(&repo)
    .bind(SYSID.to_string())
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
    let proxy = through_proxy(&cloud, &ts, &repo, plan).await;
    (cloud, proxy, ts, repo, a, b)
}

/// Makes the server reach the storage through a proxy with `plan` from here on.
async fn through_proxy(cloud: &Cloud, ts: &TestServer, repo: &str, plan: FaultPlan) -> FaultProxy {
    let proxy = FaultProxy::start(cloud.minio.endpoint(), plan).await;
    let mut options = cloud.options.clone();
    options.insert("endpoint".to_string(), proxy.endpoint());
    sqlx::query("UPDATE repositories SET location_json = $1 WHERE id = $2")
        .bind(serde_json::to_string(&options).unwrap())
        .bind(repo)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
    proxy
}

fn fails(method: &'static str, action: FaultAction) -> FaultRule {
    FaultRule {
        method,
        key_prefix: "snapshots/".to_string(),
        action,
        times: u32::MAX,
    }
}

async fn forgotten_at(ts: &TestServer, id: &str) -> Option<i64> {
    sqlx::query("SELECT forgotten_at FROM forgotten_snapshots WHERE id = $1")
        .bind(id)
        .fetch_optional(&ts.state().db.pool)
        .await
        .unwrap()
        .map(|row| row.try_get("forgotten_at").unwrap())
}

async fn record_forget(ts: &TestServer, repo: &str, id: &str, at: i64) {
    sqlx::query(
        "INSERT INTO forgotten_snapshots (id, repository_id, forgotten_at) VALUES ($1, $2, $3) \
         ON CONFLICT (repository_id, id) DO UPDATE SET forgotten_at = excluded.forgotten_at",
    )
    .bind(id)
    .bind(repo)
    .bind(at)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

/// The delete is applied and its answer is lost: the hide marker is the server's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_a_delete_with_a_lost_answer_is_the_servers_own() {
    for backend in backends() {
        let plan = FaultPlan::none().with(fails("DELETE", FaultAction::ForwardThenFail));
        let (cloud, _proxy, ts, repo, a, b) = faulty_b2(&backend, plan).await;

        let outcome = forget_snapshot(ts.state(), &repo, &a.id).await.unwrap();
        assert!(
            matches!(outcome, ForgetOutcome::Failed { .. }),
            "{outcome:?}"
        );

        sync_repository(ts.state(), &repo).await.unwrap();
        assert_eq!(cluster_plan(&ts, &repo).await.hold, WalHold::NoBase);
        let id = real_cycle(&ts, &repo).await;
        assert_eq!(
            finish(&ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(&ts, &id).await
        );
        cloud.assert_restores(&b).await;
        ts.stop().await;
    }
}

/// Neither the delete nor the question after it gets through, so the server keeps its record of
/// the forget. An hour later the manifest is still there, and the record goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_takes_back_the_record_of_a_delete_that_did_not_happen() {
    for backend in backends() {
        let plan = FaultPlan::none()
            .with(fails("DELETE", FaultAction::NotImplemented))
            .with(fails("HEAD", FaultAction::NotImplemented));
        let (cloud, _proxy, ts, repo, a, b) = faulty_b2(&backend, plan).await;
        record_forget(&ts, &repo, &a.id, 1).await;

        let outcome = forget_snapshot(ts.state(), &repo, &a.id).await.unwrap();
        assert!(
            matches!(outcome, ForgetOutcome::Failed { .. }),
            "{outcome:?}"
        );
        // the record of the older try starts its hour again
        let at = forgotten_at(&ts, &a.id).await.expect("the record is kept");
        assert!(at > wall_clock_ms() - MINUTE_MS, "{at}");

        record_forget(&ts, &repo, &b.id, wall_clock_ms() - HOUR_MS + MINUTE_MS).await;
        sync_repository(ts.state(), &repo).await.unwrap();
        assert_eq!(forgotten_at(&ts, &a.id).await, Some(at));

        record_forget(&ts, &repo, &a.id, wall_clock_ms() - HOUR_MS - MINUTE_MS).await;
        sync_repository(ts.state(), &repo).await.unwrap();
        assert_eq!(forgotten_at(&ts, &a.id).await, None);
        assert!(forgotten_at(&ts, &b.id).await.is_some());

        let manifest = snapshot_object_key(&parse_hex32(&a.id).unwrap());
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest).await.unwrap();
        sync_repository(ts.state(), &repo).await.unwrap();
        let hidden = WalHold::Unknown {
            why: WalUnknown::HiddenSnapshots,
            snapshot: Some(a.id.clone()),
        };
        assert_eq!(cluster_plan(&ts, &repo).await.hold, hidden);
        ts.stop().await;
    }
}

/// A person removed the server's marker of a forgotten snapshot. From the next sync on, a hide by
/// someone else is not the server's own, and no cleanup removes what it hides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_a_snapshot_a_person_brought_back_is_not_forgotten() {
    for backend in backends() {
        let cloud = Cloud::start(Bucket::VersionedB2).await;
        let mut ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register(&ts).await;
        ts.halt().await;
        let a = cloud.backup("a", 11).await;
        cloud.backup("b", 12).await;
        sync_repository(ts.state(), &repo).await.unwrap();
        forget_snapshot(ts.state(), &repo, &a.id).await.unwrap();
        record_forget(&ts, &repo, &a.id, wall_clock_ms() - HOUR_MS - MINUTE_MS).await;
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        let manifest = manifest_of(&a.id);
        let marker = hider
            .list_with(&manifest)
            .versions(true)
            .deleted(true)
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.metadata().is_deleted())
            .and_then(|e| e.metadata().version().map(str::to_owned))
            .unwrap();
        hider.delete_with(&manifest).version(&marker).await.unwrap();

        sync_repository(ts.state(), &repo).await.unwrap();
        assert_eq!(forgotten_at(&ts, &a.id).await, None);
        hider.delete(&manifest).await.unwrap();
        sqlx::query("DELETE FROM snapshots WHERE id = $1")
            .bind(&a.id)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        let id = real_cycle(&ts, &repo).await;
        assert_eq!(finish(&ts, &id, three_days_on()).await, GcState::Failed);
        assert_eq!(history(&cloud, &a.id).await, [true, false]);
        ts.stop().await;
    }
}

/// Where the server sweeps its markers, nobody asks for the records, so cleanup drops old ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_records_of_forgets_do_not_pile_up() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), repo).await.unwrap();
        for id in [&a.id, &b.id] {
            forget_snapshot(ts.state(), repo, id).await.unwrap();
        }
        record_forget(ts, repo, &b.id, three_days_on() + HOUR_MS).await;

        let id = real_cycle(ts, repo).await;
        assert_eq!(finish(ts, &id, three_days_on()).await, GcState::Done);

        assert_eq!(forget_records(ts).await, [b.id]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_frees_what_the_server_forgot() {
    on_each_backend(Bucket::VersionedB2, async |cloud, ts, repo| {
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), repo).await.unwrap();
        let forgotten =
            lodestore_server::catalog::retention::forget_snapshot(ts.state(), repo, &a.id)
                .await
                .unwrap();
        assert!(
            matches!(
                forgotten,
                lodestore_server::catalog::retention::ForgetOutcome::Deleted
            ),
            "{forgotten:?}"
        );

        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        let done = report(ts, repo, &id).await;
        assert!(done["bytes_freed"].as_u64().unwrap() > 0, "{done}");
        cloud.assert_restores(&b).await;
    })
    .await;
}

async fn forget_records(ts: &TestServer) -> Vec<String> {
    sqlx::query("SELECT id FROM forgotten_snapshots ORDER BY id")
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get("id").unwrap())
        .collect()
}

fn manifest_of(id: &str) -> String {
    snapshot_object_key(&parse_hex32(id).unwrap())
}

/// Versions and delete markers of a snapshot's manifest, as `(is a marker)`.
async fn history(cloud: &Cloud, id: &str) -> Vec<bool> {
    let key = manifest_of(id);
    let versions = cloud.minio.object_versions_all(BUCKET, &key).await;
    versions.iter().map(|(_, marker)| *marker).collect()
}

/// On B2 a delete only hides, so the manifest of everything the server forgot stays in the bucket
/// with its record until a cleanup removes both: one that finds nothing to free and a full one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_removes_what_the_server_forgot_with_all_its_versions() {
    on_each_backend(Bucket::VersionedB2, async |cloud, ts, repo| {
        let stream = cluster_stream(cloud, ts, repo).await;
        sqlx::query("UPDATE agents SET capabilities_json = $1")
            .bind(r#"["gc_v1","shard_limit_v1"]"#)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), repo).await.unwrap();
        let pass = forget_wal(ts.state(), repo, "db1", SYSID, None)
            .await
            .unwrap();
        assert_eq!(pass.forgot, stream.wal[..2]);
        // a delete sent twice leaves two markers
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest_of(&stream.wal[0])).await.unwrap();
        // the other manifests of the stream name trees that are not there
        for entry in cloud.server_store.list("snapshots/").await.unwrap() {
            if ![manifest_of(&a.id), manifest_of(&b.id)].contains(&entry.key) {
                cloud.server_store.purge(&entry.key).await;
            }
        }
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(forget_records(ts).await.len(), 2);

        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        let done = report(ts, repo, &id).await;
        assert_eq!(done["packs_deleted"], 0, "nothing to free: {done}");
        for id in &stream.wal[..2] {
            assert_eq!(history(cloud, id).await, Vec::<bool>::new());
        }
        assert_eq!(forget_records(ts).await, Vec::<String>::new());

        let outcome = forget_snapshot(ts.state(), repo, &a.id).await.unwrap();
        assert!(matches!(outcome, ForgetOutcome::Deleted), "{outcome:?}");
        assert_eq!(history(cloud, &a.id).await, [true, false]);
        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        let done = report(ts, repo, &id).await;
        assert!(done["packs_deleted"].as_u64().unwrap() > 0, "{done}");
        assert_eq!(history(cloud, &a.id).await, Vec::<bool>::new());
        assert_eq!(forget_records(ts).await, Vec::<String>::new());
        cloud.assert_restores(&b).await;
    })
    .await;
}

/// Only a record older than the pause goes, and only with an object that is hidden, forgotten by
/// the server and known neither to the catalog nor to the tombstones. An object hidden without a
/// record keeps all its versions and goes on stopping cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_purges_nothing_the_server_did_not_forget() {
    for backend in backends() {
        let cloud = Cloud::start(Bucket::VersionedB2).await;
        let mut ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register(&ts).await;
        // a background sync would drop what this test hides from the catalog
        ts.halt().await;
        let gone = cloud.backup("gone", 11).await;
        let young = cloud.backup("young", 12).await;
        let cataloged = cloud.backup("cataloged", 13).await;
        let buried = cloud.backup("buried", 14).await;
        let foreign = cloud.backup("foreign", 15).await;
        sync_repository(ts.state(), &repo).await.unwrap();
        let live = cloud.backup("live", 16).await;
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);

        for id in [&gone.id, &young.id] {
            forget_snapshot(ts.state(), &repo, id).await.unwrap();
        }
        record_forget(&ts, &repo, &young.id, three_days_on() + HOUR_MS).await;
        bury(ts.state(), &repo, &buried.id, "denied").await.unwrap();
        for id in [&cataloged.id, &buried.id] {
            hider.delete(&manifest_of(id)).await.unwrap();
        }
        for id in [&cataloged.id, &buried.id, &live.id] {
            record_forget(&ts, &repo, id, 1).await;
        }

        let id = real_cycle(&ts, &repo).await;
        let mut now = three_days_on();
        loop {
            match step(ts.state(), &id, now).await.unwrap() {
                StepOutcome::Advanced(GcState::Sweeping) => break,
                StepOutcome::Advanced(_) => {}
                StepOutcome::Waiting { until_ms } => now = until_ms + 1_000,
                other => panic!("{other:?}: {:?}", failure(&ts, &id).await),
            }
        }
        // hidden after the last check of the cycle
        hider.delete(&manifest_of(&foreign.id)).await.unwrap();
        assert_eq!(finish(&ts, &id, now).await, GcState::Done);

        assert_eq!(history(&cloud, &gone.id).await, Vec::<bool>::new());
        for kept in [&young, &cataloged, &buried, &foreign] {
            assert_eq!(history(&cloud, &kept.id).await, [true, false]);
        }
        assert_eq!(history(&cloud, &live.id).await, [false]);
        let mut records = [&young.id, &cataloged.id, &buried.id, &live.id].map(Clone::clone);
        records.sort();
        assert_eq!(forget_records(&ts).await, records);

        let id = real_cycle(&ts, &repo).await;
        assert_eq!(finish(&ts, &id, three_days_on()).await, GcState::Failed);
        let error = failure(&ts, &id).await.unwrap_or_default();
        let named = format!("{} is hidden", manifest_of(&foreign.id));
        assert!(error.contains(&named), "{error}");
        ts.stop().await;
    }
}

/// A delete that fails keeps the record, and the marker stays over what was not removed. What was
/// removed is not asked for again, also not by the next cycle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_goes_on_after_a_purge_that_failed() {
    on_each_backend(Bucket::VersionedB2, async |cloud, ts, repo| {
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        let c = cloud.backup("c", 13).await;
        sync_repository(ts.state(), repo).await.unwrap();
        for id in [&a.id, &c.id] {
            forget_snapshot(ts.state(), repo, id).await.unwrap();
        }
        let mut once = fails("DELETE", FaultAction::NotImplemented);
        once.times = 1;
        let proxy = through_proxy(cloud, ts, repo, FaultPlan::none().with(once)).await;

        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        let left = forget_records(ts).await;
        assert_eq!(left.len(), 1, "{left:?}");
        let done = if left[0] == a.id { &c.id } else { &a.id };
        assert_eq!(history(cloud, &left[0]).await, [true, false]);
        assert_eq!(history(cloud, done).await, Vec::<bool>::new());
        let warned: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM gc_events WHERE cycle_id = $1 AND kind = 'forgotten_left'",
        )
        .bind(&id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .try_get("n")
        .unwrap();
        assert_eq!(warned, 1);

        let asked = proxy.requests().len();
        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        assert_eq!(forget_records(ts).await, Vec::<String>::new());
        assert_eq!(history(cloud, &left[0]).await, Vec::<bool>::new());
        let again: Vec<_> = proxy.requests()[asked..]
            .iter()
            .filter(|r| format!("{} {:?}", r.path, r.query).contains(done.as_str()))
            .map(|r| r.method.clone())
            .collect();
        assert!(again.is_empty(), "{again:?}");
        cloud.assert_restores(&b).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_a_locked_version_keeps_its_record() {
    on_each_backend(Bucket::ComplianceB2, async |cloud, ts, repo| {
        let a = cloud.backup("a", 11).await;
        let b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), repo).await.unwrap();
        forget_snapshot(ts.state(), repo, &a.id).await.unwrap();

        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        assert_eq!(history(cloud, &a.id).await, [true, false]);
        assert_eq!(forget_records(ts).await, std::slice::from_ref(&a.id));
        let done = report(ts, repo, &id).await;
        assert!(
            done["locked"].to_string().contains(&manifest_of(&a.id)),
            "{done}"
        );
        cloud.assert_restores(&b).await;
    })
    .await;
}

/// A host writes the manifest again while the cleanup purges it: only what the purge had listed
/// goes, so the new version stays and restores.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_a_manifest_written_during_its_purge_stays() {
    for backend in backends() {
        let cloud = Cloud::start(Bucket::VersionedB2).await;
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register(&ts).await;
        let a = cloud.backup("a", 11).await;
        let _b = cloud.backup("b", 12).await;
        sync_repository(ts.state(), &repo).await.unwrap();
        let manifest = manifest_of(&a.id);
        let body = cloud.server_store.get(&manifest).await.unwrap();
        forget_snapshot(ts.state(), &repo, &a.id).await.unwrap();
        let proxy = through_proxy(&cloud, &ts, &repo, FaultPlan::none()).await;

        let versions = cloud.minio.object_versions_all(BUCKET, &manifest).await;
        let (listed, _) = versions.iter().find(|(_, marker)| !marker).unwrap();
        let id = real_cycle(&ts, &repo).await;
        let (deleting, resume) = proxy.hold("DELETE", &[&format!("versionId={listed}")]);
        let (state, ()) = tokio::join!(finish(&ts, &id, three_days_on()), async {
            deleting.await.unwrap();
            cloud
                .agent_store
                .put_if_absent(&manifest, body.clone())
                .await
                .unwrap();
            resume.send(()).unwrap();
        });
        assert_eq!(state, GcState::Done, "{:?}", failure(&ts, &id).await);
        assert_eq!(history(&cloud, &a.id).await, [false]);
        assert_eq!(cloud.server_store.get(&manifest).await.unwrap(), body);
        assert_eq!(forget_records(&ts).await, Vec::<String>::new());
        ts.stop().await;
    }
}

/// A cleanup purges an object and its record while another check lists the bucket: what that
/// listing still shows is not hidden by someone else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_a_record_purged_during_a_listing_is_not_foreign() {
    for backend in backends() {
        let (_cloud, proxy, ts, repo, a, _b) = faulty_b2(&backend, FaultPlan::none()).await;
        forget_snapshot(ts.state(), &repo, &a.id).await.unwrap();

        let (listing, resume) = proxy.hold("GET", &["versions", "prefix=snapshots"]);
        let (synced, ()) = tokio::join!(sync_repository(ts.state(), &repo), async {
            listing.await.unwrap();
            sqlx::query("DELETE FROM forgotten_snapshots WHERE id = $1")
                .bind(&a.id)
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
            resume.send(()).unwrap();
        });
        synced.unwrap();

        assert_eq!(cluster_plan(&ts, &repo).await.hold, WalHold::NoBase);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_object_lock_compliance() {
    on_each_backend(Bucket::Compliance, async |cloud, ts, repo| {
        let (b, c, before) = forgotten_a(cloud).await;
        let id = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &id, three_days_on()).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );

        let removed = gone(&before, &cloud.listing().await);
        assert!(
            removed.iter().any(|key| key.starts_with("packs/")),
            "{removed:?}"
        );
        for key in &removed {
            let versions = cloud.minio.object_versions_all(BUCKET, key).await;
            assert!(
                versions.iter().any(|(_, marker)| !marker),
                "the locked version of {key} is gone: {versions:?}"
            );
        }
        let done = report(ts, repo, &id).await;
        assert!(done["locked_bytes"].as_u64().unwrap() > 0, "{done}");
        assert_eq!(done["locked_until_unknown"], false, "{done}");
        let oldest = removed
            .iter()
            .filter_map(|key| before[key])
            .min()
            .expect("the removed objects have times");
        let until = done["locked_until"].as_i64().expect("a lock end");
        assert!(
            (until - (oldest + DAY_MS)).abs() <= MINUTE_MS,
            "locked_until {until}, expected about {}",
            oldest + DAY_MS
        );
        cloud.assert_restores(&b).await;
        cloud.assert_restores(&c).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_object_lock_expired_purged() {
    on_each_backend(Bucket::Governance, async |cloud, ts, repo| {
        let (b, c, _) = forgotten_a(cloud).await;
        let first = real_cycle(ts, repo).await;
        let now = three_days_on();
        assert_eq!(
            finish(ts, &first, now).await,
            GcState::Done,
            "{:?}",
            failure(ts, &first).await
        );
        let held = report(ts, repo, &first).await;
        assert!(held["locked_bytes"].as_u64().unwrap() > 0, "{held}");
        let locked: BTreeSet<String> = held["locked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["key"].as_str().unwrap().to_string())
            .collect();
        assert!(!locked.is_empty());

        for key in &locked {
            for (version, marker) in cloud.minio.object_versions_all(BUCKET, key).await {
                if !marker {
                    cloud.minio.clear_retention(BUCKET, key, &version).await;
                }
            }
        }
        let settings = GcSettings {
            enabled: true,
            repack_below_pct: 1,
            ..GcSettings::default()
        };
        db::save_settings(ts.state(), repo, &settings)
            .await
            .unwrap();

        let second = real_cycle(ts, repo).await;
        assert_eq!(
            finish(ts, &second, now + 3 * DAY_MS).await,
            GcState::Done,
            "{:?}",
            failure(ts, &second).await
        );
        let freed = report(ts, repo, &second).await;
        assert_eq!(freed["locked_bytes"], 0, "{freed}");
        assert!(freed["bytes_freed"].as_u64().unwrap() > 0, "{freed}");
        for key in &locked {
            let versions = cloud.minio.object_versions_all(BUCKET, key).await;
            assert!(versions.is_empty(), "{key} keeps {versions:?}");
        }
        cloud.assert_restores(&b).await;
        cloud.assert_restores(&c).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_dry_run_object_lock() {
    on_each_backend(Bucket::Compliance, async |cloud, ts, repo| {
        let (_, _, before) = forgotten_a(cloud).await;
        let untouched = cloud.listing().await;
        let id = start_cycle(ts.state(), repo, true, GcOrigin::Manual, "test")
            .await
            .unwrap();
        run_dry_run_at(ts.state(), &id, three_days_on()).await;

        let estimate = report(ts, repo, &id).await;
        assert_eq!(estimate["dry_run"], true, "{estimate}");
        assert!(estimate["locked_bytes"].as_u64().unwrap() > 0, "{estimate}");
        assert_eq!(estimate["bytes_freed"], 0, "{estimate}");
        let until = estimate["locked_until"].as_i64().expect("a lock end");
        let packs = before
            .iter()
            .filter(|(key, _)| key.starts_with("packs/"))
            .filter_map(|(_, modified)| *modified);
        let (oldest, newest) =
            packs.fold((i64::MAX, i64::MIN), |(lo, hi), t| (lo.min(t), hi.max(t)));
        assert!(
            until >= oldest + DAY_MS - MINUTE_MS && until <= newest + DAY_MS + MINUTE_MS,
            "locked_until {until} outside the packs' lock window"
        );
        assert_eq!(cloud.listing().await, untouched);
        assert!(cloud.server_store.list("locks/").await.unwrap().is_empty());
    })
    .await;
}

/// The server's clock jumped two days ahead during the pause while the
/// storage's did not: deletion waits until the storage has seen the pause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_server_clock_ahead_waits() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        let (_, _, before) = forgotten_a(cloud).await;
        let id = real_cycle(ts, repo).await;
        loop {
            match step(ts.state(), &id, three_days_on()).await.unwrap() {
                StepOutcome::Advanced(_) => {}
                StepOutcome::Waiting { .. } => break,
                other => panic!("the cycle must wait, not {other:?}"),
            }
        }
        let now = wall_clock_ms();
        sqlx::query("UPDATE gc_cycles SET published_at = $1, delete_after = $2 WHERE id = $3")
            .bind(now - 2 * DAY_MS)
            .bind(now - DAY_MS)
            .bind(&id)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        let StepOutcome::Waiting { until_ms } = step(ts.state(), &id, now).await.unwrap() else {
            panic!("the cycle went on although the storage has not seen the pause");
        };
        assert!(until_ms > now + DAY_MS - 10 * MINUTE_MS, "{until_ms}");
        let cycle = db::load_cycle(ts.state(), &id).await.unwrap().unwrap();
        assert_eq!(cycle.state, GcState::Waiting);
        assert_eq!(cycle.delete_after, Some(until_ms));
        let packs = |listing: &BTreeMap<String, Option<i64>>| {
            listing
                .keys()
                .filter(|key| key.starts_with("packs/"))
                .count()
        };
        assert!(packs(&cloud.listing().await) >= packs(&before));
        let probes = cloud.server_store.list("locks/clock-").await.unwrap();
        assert!(probes.is_empty(), "{probes:?}");
    })
    .await;
}

/// A backup that opened before the cleanup marker and commits at the very end
/// of its week-long limit keeps the data it deduplicated against. The agent
/// writes no writer marker, so the job's time limit is the only thing that
/// holds the deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_week_long_backup_keeps_its_data() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        let t0 = wall_clock_ms();
        let a = cloud.backup("a", 11).await;
        let a_packs: BTreeSet<String> = pack_keys(&cloud.listing().await);
        let b = cloud.backup("b", 12).await;
        let c = cloud.backup("c", 13).await;
        let before = pack_keys(&cloud.listing().await);
        cloud.forget(&a).await;
        seed_agent(ts, repo, "host-1", r#"["gc_v1"]"#).await;
        seed_backup_job(ts, "host-1", t0, 7 * 86_400).await;
        let writer = cloud.open_writer().await;

        let id = real_cycle(ts, repo).await;
        let StepOutcome::Waiting { until_ms } = settle(ts, &id, t0 + 3 * DAY_MS).await else {
            panic!("the cycle must wait for the week-long backup");
        };
        let limit = t0 + 7 * DAY_MS + HOUR_MS;
        let published = pack_keys(&cloud.listing().await);

        let opened = Repository::open(&cloud.server_store, PASSWORD)
            .await
            .unwrap();
        let locks = read_gc_locks(
            &cloud.server_store,
            opened.read_keys().k_idx(),
            opened.read_keys().repo_id(),
        )
        .await
        .unwrap();
        let candidates: BTreeSet<String> = locks
            .candidate_packs()
            .iter()
            .map(pack_object_key)
            .collect();
        assert!(
            a_packs.iter().any(|key| candidates.contains(key)),
            "the packs of A are not candidates of the marker: the scenario would be empty"
        );

        let mut waits = vec![(
            t0 + 3 * DAY_MS,
            StepOutcome::Waiting { until_ms },
            published.clone(),
        )];
        for t in [
            t0 + 4 * DAY_MS + HOUR_MS,
            t0 + 5 * DAY_MS,
            t0 + 6 * DAY_MS,
            limit - MINUTE_MS,
        ] {
            let outcome = settle(ts, &id, t).await;
            waits.push((t, outcome, pack_keys(&cloud.listing().await)));
        }

        let week = cloud.commit(writer, "week", 11).await;
        let mut added_bytes = 0;
        for key in pack_keys(&cloud.listing().await).difference(&published) {
            added_bytes += cloud.server_store.get(key).await.unwrap().len();
        }
        assert!(
            added_bytes < UNIQUE_SIZE / 2,
            "the week's backup wrote {added_bytes} new bytes: it did not deduplicate against A"
        );

        sqlx::query(
            "UPDATE jobs SET state = 'succeeded', finished_at = $1 WHERE host_id = 'host-1'",
        )
        .bind(limit)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        assert_eq!(
            finish(ts, &id, limit + HOUR_MS).await,
            GcState::Done,
            "{:?}",
            failure(ts, &id).await
        );
        cloud.assert_restores(&week).await;
        cloud.assert_restores(&b).await;
        cloud.assert_restores(&c).await;

        for (t, outcome, seen) in waits {
            let StepOutcome::Waiting { until_ms } = outcome else {
                panic!("at {t} the cycle must wait, not {outcome:?}");
            };
            assert!(until_ms >= limit, "at {t} the pause ends at {until_ms}");
            assert_eq!(seen, published, "packs changed while waiting at {t}");
            assert!(before.is_subset(&seen), "a pack was deleted at {t}");
        }
    })
    .await;
}

fn pack_keys(listing: &BTreeMap<String, Option<i64>>) -> BTreeSet<String> {
    listing
        .keys()
        .filter(|key| key.starts_with("packs/"))
        .cloned()
        .collect()
}

/// Steps while the cycle advances and returns the first outcome that is not an advance.
async fn settle(ts: &TestServer, id: &str, now: i64) -> StepOutcome {
    loop {
        match step(ts.state(), id, now).await.unwrap() {
            StepOutcome::Advanced(_) => {}
            other => return other,
        }
    }
}

/// On a bucket with Object Lock a consolidation of the tick adds at most one summary and
/// never pauses: a delete there puts a marker, which is a success.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_tick_consolidation_under_object_lock() {
    on_each_backend(Bucket::Compliance, async |cloud, ts, repo| {
        let first = cloud.backup("a", 21).await;
        let _second = cloud.backup("b", 22).await;
        sync_repository(ts.state(), repo).await.unwrap();
        ensure_upgraded(ts.state(), repo).await.unwrap();
        let keys = Repository::open(&cloud.server_store, PASSWORD)
            .await
            .unwrap()
            .read_keys()
            .duplicate();
        for _ in 0..2 {
            put_attestation(
                &cloud.server_store,
                &keys,
                &[],
                &[],
                Vec::new(),
                &mut Entropy::os(),
            )
            .await
            .unwrap();
        }
        mark_verified(ts.state(), &first.id, repo, now_ms(), "server")
            .await
            .unwrap();
        let count = async || cloud.server_store.list(ATTEST_PREFIX).await.unwrap().len();
        let before = count().await;
        assert!(before >= 2, "{before}");

        for _ in 0..5 {
            consolidate_due(ts.state(), now_ms(), 1, 0).await.unwrap();
            assert!(count().await <= before + 1);
            sqlx::query("UPDATE repositories SET attest_consolidated_at = NULL WHERE id = $1")
                .bind(repo)
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
        }
        assert!(count().await < before);
        let paused: Option<i64> =
            sqlx::query("SELECT attest_tick_paused_at FROM repositories WHERE id = $1")
                .bind(repo)
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap()
                .try_get("attest_tick_paused_at")
                .unwrap();
        assert_eq!(paused, None);
    })
    .await;
}

/// Bases of a cluster in segments 3 and 9 and its WAL in segments 1, 2, 3 and 9, each with its
/// manifest in the bucket and the facts the server read from it.
struct ClusterStream {
    base: String,
    wal: Vec<String>,
}

async fn cluster_stream(cloud: &Cloud, ts: &TestServer, repo: &str) -> ClusterStream {
    seed_agent(ts, repo, "db1", "[]").await;
    let cluster = format!("postgres-cluster/{SYSID}");
    let mut bases = Vec::new();
    for segno in [3, 9] {
        let id = put_manifest(&cloud.server_store, "db1", &cluster).await;
        snapshot_row(ts, repo, "db1", &id, &cluster, T0).await;
        base_facts(ts, repo, "db1", (SYSID, &id), (start_in(segno), 1, true)).await;
        bases.push(id);
    }
    let archive = format!("postgres-wal/{SYSID}");
    let mut wal = Vec::new();
    for segno in [1, 2, 3, 9] {
        let id = put_manifest(&cloud.server_store, "db1", &archive).await;
        snapshot_row(ts, repo, "db1", &id, &archive, T0).await;
        wal_facts(ts, repo, "db1", (SYSID, &id), 1, &[segno], &[]).await;
        wal.push(id);
    }
    ClusterStream {
        base: bases.remove(0),
        wal,
    }
}

async fn cluster_plan(ts: &TestServer, repo: &str) -> WalPlan {
    wal_plan(ts.state(), repo, "db1", SYSID, &BTreeSet::new())
        .await
        .unwrap()
}

async fn assert_manifests(cloud: &Cloud, ids: &[String]) {
    let listed = cloud.listing().await;
    for id in ids {
        let key = snapshot_object_key(&parse_hex32(id).unwrap());
        assert!(listed.contains_key(&key), "{id} is gone");
    }
}

/// An agent key hides the oldest base backup. The sync takes it out of the catalog, and its WAL
/// stays all the same, until the marker is removed and the base holds it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_keeps_the_wal_of_a_hidden_base() {
    on_each_backend(Bucket::VersionedB2, async |cloud, ts, repo| {
        let stream = cluster_stream(cloud, ts, repo).await;
        sync_repository(ts.state(), repo).await.unwrap();
        let held = WalHold::From {
            base: stream.base.clone(),
            start_lsn: Lsn(start_in(3)),
        };
        assert_eq!(cluster_plan(ts, repo).await.hold, held);
        assert_eq!(cluster_plan(ts, repo).await.forget, stream.wal[..2]);
        let api = ts.api().await;
        // the seeded agent has a map for its labels, which the policy API does not read
        sqlx::query("UPDATE agents SET labels_json = '[]'")
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let yaml = "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  \
                    name: inst\nspec:\n  repository: cloud\n  paths:\n    - /srv\n  \
                    retention:\n    keepLast: 1\n";
        let created = api
            .post("/api/v1/policies", &serde_json::json!({ "yaml": yaml }))
            .await;
        assert_eq!(created.status(), 201);
        let wal_preview = async || {
            let body = serde_json::json!({ "retention": { "keepLast": 1 } });
            let response = api
                .post("/api/v1/policies/inst/retention-preview", &body)
                .await;
            assert_eq!(response.status(), 200);
            let mut body: Value = response.json().await.unwrap();
            body["wal"][0].take()
        };
        assert_eq!(wal_preview().await["forget"], 2);
        let manifest = snapshot_object_key(&parse_hex32(&stream.base).unwrap());
        let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
        hider.delete(&manifest).await.unwrap();
        sync_repository(ts.state(), repo).await.unwrap();
        let shown = wal_preview().await;
        assert_eq!(shown["forget"], 0, "{shown}");
        assert_eq!(shown["unknown"], "hidden_snapshots", "{shown}");
        let policy = lodestore_policy::parse_yaml(yaml).unwrap();
        run_for_pair(ts.state(), &policy, "db1", "no-such-job")
            .await
            .unwrap();
        assert_manifests(cloud, &stream.wal).await;

        // a pass lists the bucket itself before it deletes: the pass lists again before it deletes
        for _ in 0..2 {
            let pass = forget_wal(ts.state(), repo, "db1", SYSID, None)
                .await
                .unwrap();
            assert!(pass.forgot.is_empty(), "{pass:?}");
            assert_manifests(cloud, &stream.wal).await;
            let unknown = WalHold::Unknown {
                why: WalUnknown::HiddenSnapshots,
                snapshot: Some(stream.base.clone()),
            };
            assert_eq!(cluster_plan(ts, repo).await.hold, unknown);
            sync_repository(ts.state(), repo).await.unwrap();
        }

        for (version, marker) in cloud.minio.object_versions_all(BUCKET, &manifest).await {
            if marker {
                cloud
                    .minio
                    .delete_version(BUCKET, &manifest, &version)
                    .await
                    .unwrap();
            }
        }
        sync_repository(ts.state(), repo).await.unwrap();
        // back as an unsigned manifest that claims the cluster
        let unread = WalHold::Unknown {
            why: WalUnknown::LabelUnread,
            snapshot: Some(stream.base.clone()),
        };
        assert_eq!(cluster_plan(ts, repo).await.hold, unread);

        base_facts(
            ts,
            repo,
            "db1",
            (SYSID, &stream.base),
            (start_in(3), 1, true),
        )
        .await;
        let pass = forget_wal(ts.state(), repo, "db1", SYSID, None)
            .await
            .unwrap();
        assert_eq!(pass.forgot, stream.wal[..2]);
        assert_manifests(cloud, &stream.wal[2..]).await;
        // what the server forgot is not hidden by someone else
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(cluster_plan(ts, repo).await.hold, held);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_s3_b2_preset_keeps_the_wal_when_the_history_cannot_be_listed() {
    for backend in backends() {
        let mut cloud = Cloud::start(Bucket::VersionedB2).await;
        // a key of its own, which can be disabled between two requests of a sync
        let policy = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:*"],
                "Resource": [format!("arn:aws:s3:::{BUCKET}"), format!("arn:aws:s3:::{BUCKET}/*")]}],
        });
        cloud.server_key = cloud
            .minio
            .create_user_with_policy(BUCKET, &policy.to_string())
            .await;
        let proxy = FaultProxy::start(cloud.minio.endpoint(), FaultPlan::none()).await;
        let mut options = cloud.options.clone();
        options.insert("endpoint".to_string(), proxy.endpoint());
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = cloud.register_at(&ts, &options).await;
        cluster_stream(&cloud, &ts, &repo).await;

        let (reached, release) = proxy.hold("GET", &["versions"]);
        let (state, id) = (ts.state().clone(), repo.clone());
        let sync = tokio::spawn(async move { sync_repository(&state, &id).await });
        reached.await.unwrap();
        cloud
            .minio
            .mc(&["admin", "user", "disable", "lode", &cloud.server_key.0])
            .await
            .unwrap();
        release.send(()).unwrap();
        sync.await.unwrap().unwrap();

        let unknown = WalHold::Unknown {
            why: WalUnknown::HiddenSnapshots,
            snapshot: None,
        };
        assert_eq!(cluster_plan(&ts, &repo).await.hold, unknown);
        ts.stop().await;
    }
}

/// A pack that was deleted and is only hidden now: a cleanup has nothing to mark, and still
/// erases it.
async fn hidden_pack(cloud: &Cloud, tag: u8) -> String {
    let key = pack_object_key(&[tag; 32]);
    let bytes = Bytes::from_static(b"left behind");
    cloud.server_store.put_if_absent(&key, bytes).await.unwrap();
    cloud.server_store.delete(&key).await.unwrap();
    key
}

async fn versions(cloud: &Cloud, key: &str) -> usize {
    cloud.minio.object_versions_all(BUCKET, key).await.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purging_hidden_versions_is_recorded_first() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        cloud.backup("a", 11).await;
        sync_repository(ts.state(), repo).await.unwrap();
        let key = hidden_pack(cloud, 7).await;
        let hidden = versions(cloud, &key).await;
        assert_eq!(hidden, 2, "a version and its delete marker");

        ts.break_audit_log().await;
        let id = real_cycle(ts, repo).await;
        assert_eq!(finish(ts, &id, three_days_on()).await, GcState::Done);
        assert_eq!(versions(cloud, &key).await, hidden);
        let said = db::count_events(ts.state(), &id, "audit_unavailable").await;
        assert_eq!(said.unwrap(), 1);
        ts.mend_audit_log().await;

        let id = real_cycle(ts, repo).await;
        assert_eq!(finish(ts, &id, three_days_on()).await, GcState::Done);
        assert_eq!(versions(cloud, &key).await, 0);
        let records = sweep_records(ts).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].follow.as_ref().unwrap().id, id);
        let details = serde_json::to_value(&records[0].details).unwrap();
        assert_eq!(details["hidden_only"], true, "{details}");
    })
    .await;
}

/// Aborts the cycle the moment its erasing is recorded, before the first erase.
async fn abort_as_it_erases(ts: &TestServer) {
    let sql = match ts.state().db.dialect {
        Dialect::Sqlite => {
            "CREATE TRIGGER abort_now AFTER INSERT ON audit_events \
             WHEN NEW.action = 'gc.deleted' BEGIN \
             UPDATE gc_cycles SET state = 'aborted' WHERE id = NEW.follow_id; END"
        }
        Dialect::Postgres => {
            "CREATE FUNCTION abort_now() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             IF NEW.action = 'gc.deleted' THEN \
             UPDATE gc_cycles SET state = 'aborted' WHERE id = NEW.follow_id; END IF; \
             RETURN NEW; END $$; \
             CREATE TRIGGER abort_now AFTER INSERT ON audit_events FOR EACH ROW \
             EXECUTE FUNCTION abort_now()"
        }
    };
    sqlx::raw_sql(sql)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_purge_that_stops_midway_is_unknown() {
    on_each_backend(Bucket::Versioned, async |cloud, ts, repo| {
        cloud.backup("a", 11).await;
        sync_repository(ts.state(), repo).await.unwrap();
        let first = hidden_pack(cloud, 7).await;
        let second = hidden_pack(cloud, 9).await;
        let rule = FaultRule {
            method: "DELETE",
            key_prefix: second.clone(),
            action: FaultAction::NotImplemented,
            times: u32::MAX,
        };
        let _proxy = through_proxy(cloud, ts, repo, FaultPlan::none().with(rule)).await;

        let id = real_cycle(ts, repo).await;
        assert_eq!(finish(ts, &id, three_days_on()).await, GcState::Failed);
        assert_eq!(versions(cloud, &first).await, 0);
        assert_eq!(versions(cloud, &second).await, 2);
        outcomes::tick(ts.state()).await.unwrap();
        let failed = (Outcome::Unknown, Some("gc_failed".to_owned()));
        assert_eq!(outcome_of(ts, &id).await, failed);

        abort_as_it_erases(ts).await;
        let _clean = through_proxy(cloud, ts, repo, FaultPlan::none()).await;
        let third = hidden_pack(cloud, 11).await;
        let id = real_cycle(ts, repo).await;
        finish(ts, &id, three_days_on()).await;
        assert_eq!(versions(cloud, &third).await, 0, "the erase went on");
        outcomes::tick(ts.state()).await.unwrap();
        let aborted = (Outcome::Unknown, Some("gc_aborted".to_owned()));
        assert_eq!(outcome_of(ts, &id).await, aborted);
    })
    .await;
}

/// The record of the purge stops being writable after its first page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_purge_that_loses_the_log_says_so() {
    on_each_backend(Bucket::VersionedB2, async |_, ts, repo| {
        for n in 0..300 {
            sqlx::query(
                "INSERT INTO forgotten_snapshots (id, repository_id, forgotten_at) \
                 VALUES ($1, $2, 0)",
            )
            .bind(format!("{n:064x}"))
            .bind(repo)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        }
        let gone = "DELETE FROM audit_events WHERE action = 'gc.deleted'; DELETE FROM audit_head";
        let sql = match ts.state().db.dialect {
            Dialect::Sqlite => format!(
                "CREATE TRIGGER lose_log AFTER DELETE ON forgotten_snapshots BEGIN {gone}; END"
            ),
            Dialect::Postgres => format!(
                "CREATE FUNCTION lose_log() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN {gone}; RETURN NULL; END $$; \
                 CREATE TRIGGER lose_log AFTER DELETE ON forgotten_snapshots \
                 FOR EACH ROW EXECUTE FUNCTION lose_log()"
            ),
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        let id = real_cycle(ts, repo).await;
        finish(ts, &id, three_days_on()).await;
        assert_eq!(forget_records(ts).await.len(), 44);
        let said = db::count_events(ts.state(), &id, "forgotten_left").await;
        assert_eq!(said.unwrap(), 1);
    })
    .await;
}

/// An anchor somebody hid stays, pause or no pause: it is the trace of its removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleanup_leaves_hidden_anchors() {
    let cloud = Cloud::start(Bucket::Versioned).await;
    let mut ts = TestServer::start_with(&Backend::Sqlite, |c| c.schedule_tick_secs = 0).await;
    let repo = cloud.register(&ts).await;
    ts.halt().await;
    let entry = lodestore_server::audit::Entry {
        action: "user.create".into(),
        ..Default::default()
    };
    lodestore_server::audit::log::write(ts.state(), entry)
        .await
        .unwrap();
    lodestore_server::audit::anchor::tick(ts.state(), now_ms())
        .await
        .unwrap();
    let placed = cloud.server_store.list("locks/audit-").await.unwrap();
    let [anchor] = placed.as_slice() else {
        panic!("{placed:?}");
    };
    let hider = operator_as(&cloud.minio, &cloud.server_key.0, &cloud.server_key.1);
    hider.delete(&anchor.key).await.unwrap();

    let id = real_cycle(&ts, &repo).await;
    assert_eq!(finish(&ts, &id, three_days_on()).await, GcState::Done);
    let versions = cloud.minio.object_versions_all(BUCKET, &anchor.key).await;
    assert_eq!(versions.len(), 2, "{versions:?}");
    let records: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'gc.deleted'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
    assert_eq!(records, 0);
    ts.stop().await;
}
