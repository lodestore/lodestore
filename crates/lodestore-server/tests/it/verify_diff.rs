use crate::common;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Backend, TestServer, backends};
use lodestore_format::crypto::BlobId;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::{ReadKeys, WriteKeys};
use lodestore_format::pack::pack_object_key;
use lodestore_format::repo::Repository;
use lodestore_format::store::LocalFsStore;
use lodestore_format::verify_diff::{
    Case, Class, Counting, Fixture, Outcome, apply_step, assert_agrees, budget_bytes,
    case_from_seed, drive_reference, fixed_cases,
};
use lodestore_format::writer::{BackupOptions, Writer};
use lodestore_server::catalog::open_repository;
use lodestore_server::config::Config;
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::attest::ensure_upgraded;
use lodestore_server::maintenance::attest::verify::{
    VERIFICATION_FAILED, VERIFICATION_READ_LIMIT, verify_then_retain,
};
use lodestore_server::state::AppState;
use sqlx::Row;

const PASSWORD: &[u8] = b"test-password";
const HOST: &str = "h1";
const POLICY: &str = "daily";

struct DiffEnv {
    ts: TestServer,
    repo: String,
    store: LocalFsStore,
    root: PathBuf,
    read_keys: ReadKeys,
    write_keys: WriteKeys,
    made: u32,
    jobs: u32,
}

#[derive(Default)]
struct Counters {
    hits: AtomicUsize,
    exhausted: AtomicUsize,
    liars: AtomicUsize,
    exhausted_after_liar: AtomicUsize,
    pack_changes: AtomicUsize,
}

impl Counters {
    fn bump(counter: &AtomicUsize) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn line(&self) -> String {
        let get = |c: &AtomicUsize| c.load(Ordering::Relaxed);
        format!(
            "verify_diff counters: hits={} exhausted={} liars={} exhausted_after_liar={} pack_changes={}",
            get(&self.hits),
            get(&self.exhausted),
            get(&self.liars),
            get(&self.exhausted_after_liar),
            get(&self.pack_changes),
        )
    }

    fn assert_floor(&self, with_budget_after_liar: bool) {
        let get = |c: &AtomicUsize| c.load(Ordering::Relaxed);
        let mut floors = vec![
            ("cache hits", get(&self.hits)),
            ("exhausted budgets", get(&self.exhausted)),
            ("snapshots with liars", get(&self.liars)),
            ("changed packs", get(&self.pack_changes)),
        ];
        if with_budget_after_liar {
            floors.push(("exhausted after a liar", get(&self.exhausted_after_liar)));
        }
        for (what, n) in floors {
            assert!(n >= 1, "no {what}: {}", self.line());
        }
    }
}

fn state_with(state: &AppState, tweak: impl FnOnce(&mut Config)) -> AppState {
    let mut config = (*state.config).clone();
    tweak(&mut config);
    let mut state = state.clone();
    state.config = std::sync::Arc::new(config);
    state
}

fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

impl DiffEnv {
    async fn new(backend: &Backend) -> DiffEnv {
        let ts = TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await;
        let repo = ts.create_local_repository("main").await;
        let root = ts.local_repo_root("main");
        let store = LocalFsStore::new(root.clone());
        sqlx::query(
            "INSERT INTO agents (id, hostname, repository_id, labels_json, os, arch, version, \
             status, enrolled_at, cert_serial, cert_issued_at, cert_not_after, last_seen_at) \
             VALUES ($1, $1, $2, '[]', 'linux', 'x86_64', '0.1.0', 'active', $3, 'serial', $3, $4, $3)",
        )
        .bind(HOST)
        .bind(&repo)
        .bind(now_ms() - 3_600_000)
        .bind(now_ms() + 86_400_000_000)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        let yaml = format!(
            "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {POLICY}\n\
             spec:\n  repository: main\n  selector:\n    hosts: [{HOST}]\n  paths: [/etc]\n"
        );
        let policy = lodestore_policy::parse_yaml(&yaml).unwrap();
        sqlx::query(
            "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
             created_at, updated_at) VALUES ($1, $1, $2, $3, $4, 1, $5, $5)",
        )
        .bind(POLICY)
        .bind(&repo)
        .bind(&yaml)
        .bind(serde_json::to_string(&policy).unwrap())
        .bind(now_ms() - 86_400_000)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        ensure_upgraded(ts.state(), &repo).await.unwrap();
        let read_keys = open_repository(ts.state(), &repo).await.unwrap().keys;
        let write_keys = Self::writer_keys(&store).await;
        DiffEnv {
            ts,
            repo,
            store,
            root,
            read_keys,
            write_keys,
            made: 0,
            jobs: 0,
        }
    }

    async fn writer_keys(store: &LocalFsStore) -> WriteKeys {
        let repo = Repository::open(store, PASSWORD).await.unwrap();
        repo.read_keys().write_keys(repo.config_hash())
    }

    fn pool(&self) -> &sqlx::AnyPool {
        &self.ts.state().db.pool
    }

    async fn column(&self, job: &str, column: &str) -> Option<String> {
        sqlx::query("SELECT verify_state, error_code FROM jobs WHERE id = $1")
            .bind(job)
            .fetch_one(self.pool())
            .await
            .unwrap()
            .try_get(column)
            .unwrap()
    }

    async fn shard_ids(&self, table: &'static str) -> BTreeSet<BlobId> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT shard_id FROM {table} WHERE repository_id = $1"
        )))
        .bind(&self.repo)
        .fetch_all(self.pool())
        .await
        .unwrap()
        .iter()
        .map(|row| parse_hex32(&row.try_get::<String, _>("shard_id").unwrap()).unwrap())
        .collect()
    }

    async fn pack_rows(&self) -> BTreeMap<String, i64> {
        sqlx::query("SELECT pack_id, verified_at FROM verified_packs WHERE repository_id = $1")
            .bind(&self.repo)
            .fetch_all(self.pool())
            .await
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.try_get("pack_id").unwrap(),
                    r.try_get("verified_at").unwrap(),
                )
            })
            .collect()
    }

    async fn snapshot_verified(&self, snapshot: &BlobId) -> Option<bool> {
        sqlx::query("SELECT verified_at FROM snapshots WHERE id = $1 AND repository_id = $2")
            .bind(hex32(snapshot))
            .bind(&self.repo)
            .fetch_optional(self.pool())
            .await
            .unwrap()
            .map(|row| {
                row.try_get::<Option<i64>, _>("verified_at")
                    .unwrap()
                    .is_some()
            })
    }

    async fn events(&self, job: &str, kind: &str) -> usize {
        sqlx::query("SELECT message FROM job_events WHERE job_id = $1 AND kind = $2")
            .bind(job)
            .bind(kind)
            .fetch_all(self.pool())
            .await
            .unwrap()
            .len()
    }

    /// The server's whole path over one snapshot: a job row, then the entry the
    /// verification queue calls. What it decided is read back from the database.
    async fn run_server(&mut self, snapshot: &BlobId, budget: Option<u64>) -> Outcome {
        let verified_before = self.shard_ids("verified_shards").await;
        // A shard distrusted twice keeps its row; start empty to see this run's.
        sqlx::query("DELETE FROM distrusted_shards WHERE repository_id = $1")
            .bind(&self.repo)
            .execute(self.pool())
            .await
            .unwrap();
        let job = format!("j{}", self.jobs);
        self.jobs += 1;
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, state, spec, queued_at, \
             finished_at, snapshot_id, verify_state) \
             VALUES ($1, $2, $3, 'schedule', 'succeeded', $4, $5, $5, $6, 'pending')",
        )
        .bind(&job)
        .bind(HOST)
        .bind(POLICY)
        .bind(Vec::<u8>::new())
        .bind(now_ms())
        .bind(hex32(snapshot))
        .execute(self.pool())
        .await
        .unwrap();
        let state = match budget {
            Some(limit) => state_with(self.ts.state(), |c| c.verify.max_read_bytes = limit),
            None => self.ts.state().clone(),
        };

        verify_then_retain(state, job.clone()).await;

        let verify_state = self.column(&job, "verify_state").await;
        let error_code = self.column(&job, "error_code").await;
        let class = match (verify_state.as_deref(), error_code.as_deref()) {
            (Some("verified"), _) => Class::Verified,
            (Some("failed"), Some(VERIFICATION_READ_LIMIT)) => Class::Limit,
            (Some("failed"), Some(VERIFICATION_FAILED)) => Class::Failed,
            (Some("pending"), _) => {
                assert_eq!(self.events(&job, "verification_retry").await, 1);
                Class::Retry
            }
            other => panic!("job {job}: unexpected end {other:?}"),
        };
        assert_eq!(
            self.events(&job, VERIFICATION_READ_LIMIT).await,
            usize::from(class == Class::Limit),
            "the limit event does not follow the class {class:?}"
        );
        if let Some(signed) = self.snapshot_verified(snapshot).await {
            assert_eq!(signed, class == Class::Verified, "{class:?}");
        }
        let newly_verified = self
            .shard_ids("verified_shards")
            .await
            .difference(&verified_before)
            .copied()
            .collect();
        Outcome {
            class,
            newly_verified,
            lying: BTreeSet::new(),
            lies: self.shard_ids("distrusted_shards").await,
        }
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

    /// One snapshot through the frozen path and the server's.
    async fn compare(
        &mut self,
        snapshot: &BlobId,
        budget: Option<u64>,
        oracle_verified: &mut HashSet<BlobId>,
        counters: &Counters,
        context: &str,
    ) {
        let packs_before = self.pack_rows().await;
        let counting = Counting::new(self.store.clone());
        let oracle = drive_reference(&counting, &self.read_keys, snapshot, oracle_verified).await;
        let reference = counting.take();
        if !oracle.distrusted().is_empty() {
            Counters::bump(&counters.liars);
        }
        let limit = budget.map(|b| budget_bytes(b, reference.bytes()).max(1));

        let subject = self.run_server(snapshot, limit).await;

        let context = format!("{context}, budget {limit:?} of {}", reference.bytes());
        // A verified outcome is never excused by a budget; a refused one is
        // held to the rules for an exhausted run.
        // Planted attestations beyond the ceiling of their own end the check as a retry, with
        // the repository marked for cleanup; the sets hold to the rules of an exhausted run.
        let ceiling = limit.is_some() && subject.class == Class::Retry;
        if ceiling {
            assert!(self.rejected_at().await.is_some(), "{context}");
        }
        let exhausted =
            limit.is_some() && matches!(subject.class, Class::Limit | Class::Failed) || ceiling;
        let judged = Outcome {
            class: if ceiling { Class::Limit } else { subject.class },
            ..subject.clone()
        };
        assert_agrees(&oracle, &judged, exhausted, &context);
        if subject.class == Class::Limit {
            Counters::bump(&counters.exhausted);
        }
        if exhausted && subject.class == Class::Failed && !subject.lies.is_empty() {
            Counters::bump(&counters.exhausted_after_liar);
        }
        if limit.is_none() && subject.class == Class::Verified {
            let packs_after = self.pack_rows().await;
            let reused = packs_before.iter().any(|(pack, at)| {
                packs_after.get(pack) == Some(at)
                    && parse_hex32(pack).is_some_and(|id| {
                        let key = pack_object_key(&id);
                        reference.gets.iter().any(|(k, _)| *k == key)
                    })
            });
            if reused {
                Counters::bump(&counters.hits);
            }
        }
    }
}

impl Fixture for DiffEnv {
    fn store(&self) -> &LocalFsStore {
        &self.store
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn read_keys(&self) -> &ReadKeys {
        &self.read_keys
    }

    fn write_keys(&self) -> &WriteKeys {
        &self.write_keys
    }

    async fn honest_backup(&mut self, label: &str) -> BlobId {
        self.made += 1;
        let seed = label.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        let dir = self.ts.dir.path().join(format!("src-{label}"));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..2 + self.made % 3 {
            let len = 6000 + 1500 * usize::try_from(i % 3).unwrap();
            let bytes = pseudo_random(seed.wrapping_add(u64::from(i)), len);
            std::fs::write(dir.join(format!("file-{i}")), bytes).unwrap();
        }
        let keys = Self::writer_keys(&self.store).await;
        let mut writer = Writer::connect(&self.store, keys).await.unwrap();
        writer
            .backup(
                &[dir],
                BackupOptions {
                    agent_id: Some(HOST.as_bytes().to_vec()),
                    ..BackupOptions::default()
                },
                &|_| {},
            )
            .await
            .expect("backup")
            .snapshot_id
    }
}

async fn run_case(backend: &Backend, case: &Case, counters: &Counters) {
    let mut env = DiffEnv::new(backend).await;
    let mut oracle_verified = HashSet::new();
    for i in 0..case.honest {
        let snapshot = env.honest_backup(&format!("h{i}")).await;
        let context = format!("{} seed {} honest {i}", backend.name(), case.seed);
        env.compare(&snapshot, None, &mut oracle_verified, counters, &context)
            .await;
    }
    for (i, step) in case.steps.iter().enumerate() {
        let snapshot = apply_step(&mut env, step).await.unwrap();
        if !step.between.is_empty() {
            Counters::bump(&counters.pack_changes);
        }
        let budget = if i + 1 == case.steps.len() {
            step.budget
        } else {
            None
        };
        let context = format!("{} seed {} step {i}: {step:?}", backend.name(), case.seed);
        env.compare(&snapshot, budget, &mut oracle_verified, counters, &context)
            .await;
    }
    env.ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_diff_server_agrees_on_fixed_cases() {
    for backend in backends() {
        let counters = Counters::default();
        let cases = fixed_cases();
        assert!(cases.len() >= 10);
        for case in &cases {
            run_case(&backend, case, &counters).await;
        }
        println!("{} ({})", counters.line(), backend.name());
        counters.assert_floor(true);
    }
}

const SEEDS: [u64; 10] = [3, 11, 29, 47, 101, 1009, 4242, 65_537, 90_210, 1_000_003];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_diff_server_agrees_on_seeded_cases() {
    for backend in backends() {
        let counters = Counters::default();
        for seed in SEEDS {
            run_case(&backend, &case_from_seed(seed), &counters).await;
        }
        println!("{} ({})", counters.line(), backend.name());
        counters.assert_floor(false);
    }
}
