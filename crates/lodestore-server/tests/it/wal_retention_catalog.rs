//! What the catalog does not know about the bucket, and who a base backup belongs to: the holders
//! of the WAL that retention reads.

use crate::common::{TestServer, backends};
use crate::gc_support::PASSWORD;
use crate::pg_pitr_plan::{Env, backup_file_of, batch, env, segments};
use crate::pg_window::{SYSID, start_in};
use crate::wal_retention::put_manifest;

use std::collections::BTreeSet;

use lodestore_format::repo::Repository;
use lodestore_format::store::BlobStore;
use lodestore_server::catalog::sync_repository;
use lodestore_server::catalog::wal_retention::{WalHold, WalUnknown, forget_wal, wal_plan};
use lodestore_server::db::now_ms;
use sqlx::Row;

fn cluster() -> String {
    format!("postgres-cluster/{SYSID}")
}

async fn sql(ts: &TestServer, statement: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
    for bind in binds {
        query = query.bind(*bind);
    }
    query.execute(&ts.state().db.pool).await.unwrap();
}

async fn text_of(ts: &TestServer, statement: &str, id: &str) -> Option<String> {
    sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .bind(id)
        .fetch_optional(&ts.state().db.pool)
        .await
        .unwrap()
        .and_then(|row| row.try_get(0).unwrap())
}

async fn row_host(ts: &TestServer, id: &str) -> Option<String> {
    text_of(ts, "SELECT host_id FROM snapshots WHERE id = $1", id).await
}

async fn holder_host(ts: &TestServer, id: &str) -> Option<String> {
    let statement = "SELECT host_id FROM pg_base_backups WHERE snapshot_id = $1";
    text_of(ts, statement, id).await
}

/// The row a sync leaves of a manifest without a job or a signature, received at `at_ms`.
async fn old_row(env: &Env, id: &str, claim: &str, at_ms: i64) {
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, incomplete, errors_total, warnings_total, stats_json, agent_id_claim, \
         discovered_at, received_at, received_exact, source_type, source_ref) \
         VALUES ($1, $2, $3, 'elsewhere', 0, '[]', '[]', 0, 0, 0, '{}', $4, $5, $5, 1, \
         'files', '')",
    )
    .bind(id)
    .bind(&env.pg.repo)
    .bind(&env.pg.host.id)
    .bind(claim)
    .bind(at_ms)
    .execute(&env.pg.ts.state().db.pool)
    .await
    .unwrap();
}

async fn hold_of(env: &Env) -> WalHold {
    let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
    wal_plan(state, repo, host, SYSID, &BTreeSet::new())
        .await
        .unwrap()
        .hold
}

async fn pass_of(env: &Env) -> Vec<String> {
    let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
    forget_wal(state, repo, host, SYSID, None)
        .await
        .unwrap()
        .forgot
}

fn unknown(why: WalUnknown, id: Option<&str>) -> WalHold {
    WalHold::Unknown {
        why,
        snapshot: id.map(str::to_owned),
    }
}

/// One batch of each segment, the one a base starts in with its backup file.
async fn wal_of(env: &Env, segs: &[u64], starts: &[u64]) -> Vec<String> {
    let batches = segs.iter().map(|&seg| {
        let mut files = segments(1, &[seg]);
        if starts.contains(&seg) {
            files.push(backup_file_of(start_in(seg)));
        }
        batch(files)
    });
    env.wal(batches.collect()).await
}

use lodestore_format::crypto::Entropy;
use lodestore_format::index::parse_hex32;
use lodestore_format::pb;

/// A signature of the server: the base backup `id` is of `host`.
async fn sign_base<S: BlobStore>(store: &S, id: &str, host: &str) {
    let repo = Repository::open(store, PASSWORD).await.unwrap();
    let keys = repo.read_keys();
    let record = pb::ProvenanceRecord {
        snapshot_id: parse_hex32(id).unwrap().to_vec(),
        host_id: host.to_owned(),
        hostname: "elsewhere".into(),
        job_id: "a-job".into(),
        verified_at: Some(pb::Timestamp {
            seconds: 1,
            nanos: 0,
        }),
        source: Some(pb::Source {
            key: cluster(),
            meta: Vec::new(),
        }),
    };
    let sealed =
        lodestore_format::attest::seal_provenance(keys, &record, &mut Entropy::os()).unwrap();
    lodestore_format::attest::put_attestation(
        store,
        keys,
        &[],
        &[],
        vec![sealed],
        &mut Entropy::os(),
    )
    .await
    .unwrap();
}

/// A second agent of the repository with the id a manifest already claims, as an enrollment
/// that hands a host its previous id leaves it.
async fn record_agent(env: &Env, id: &str) {
    sql(
        &env.pg.ts,
        "INSERT INTO agents (id, hostname, repository_id, labels_json, os, arch, version, \
         status, enrolled_at, cert_serial, cert_issued_at, cert_not_after) \
         SELECT CAST($1 AS TEXT), hostname, repository_id, labels_json, os, arch, version, \
         status, enrolled_at, CAST($1 AS TEXT), cert_issued_at, cert_not_after \
         FROM agents WHERE id = $2",
        &[id, &env.pg.host.id],
    )
    .await;
}

const LATE: &str = "0192f000-0000-7000-8000-00000000000c";

#[derive(Debug, Clone, Copy)]
struct Came {
    signed: bool,
    /// Its row was bound to a host of the same name, not to no host.
    by_hostname: bool,
    /// That host has a cluster of its own, so it got a holder of the base.
    stream: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_base_holds_on_the_host_its_manifest_claims() {
    for backend in backends() {
        for (signed, by_hostname, stream) in [
            (true, true, false),
            (true, true, true),
            (false, true, true),
            (false, false, false),
            (true, false, false),
        ] {
            let came = Came {
                signed,
                by_hostname,
                stream,
            };
            let case = format!("[{}] {came:?}", backend.name());
            let mut env = env(&backend).await;
            let first = env.pg.host.id.clone();
            if came.by_hostname {
                sql(
                    &env.pg.ts,
                    "UPDATE agents SET hostname = 'elsewhere' WHERE id = $1",
                    &[&first],
                )
                .await;
            }
            if came.stream {
                env.base_in(20).await;
            }
            let old = put_manifest(&env.store, LATE, &cluster()).await;
            if came.signed {
                sign_base(&env.store, &old, LATE).await;
            }
            sync_repository(env.pg.ts.state(), &env.pg.repo)
                .await
                .unwrap();
            let bound = came.by_hostname.then(|| first.clone());
            assert_eq!(row_host(&env.pg.ts, &old).await, bound, "{case}");

            record_agent(&env, LATE).await;
            env.pg.host.id = LATE.to_owned();
            env.base_in(9).await;
            wal_of(&env, &[1, 2, 3, 9], &[9]).await;

            assert_eq!(pass_of(&env).await, Vec::<String>::new(), "{case}");
            // the facts of the signed base cannot be read here: its tree is made up
            let why = if came.signed {
                unknown(WalUnknown::SnapshotsUnread, None)
            } else {
                unknown(WalUnknown::LabelUnread, Some(&old))
            };
            assert_eq!(hold_of(&env).await, why, "{case}");
            let ts = &env.pg.ts;
            assert_eq!(row_host(ts, &old).await.as_deref(), Some(LATE), "{case}");
            let holder = holder_host(ts, &old).await;
            assert!(
                holder.as_deref().is_none_or(|host| host == LATE),
                "{case}: {holder:?}"
            );
            if came.signed {
                let by = "SELECT verified_by FROM snapshots WHERE id = $1";
                let by = text_of(ts, by, &old).await;
                assert_eq!(by.as_deref(), Some("server"), "{case}");
            } else {
                assert_eq!(holder.as_deref(), Some(LATE), "{case}");
            }
            env.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_claim_moves_no_signed_row_and_no_job_row() {
    for backend in backends() {
        let env = env(&backend).await;
        let name = backend.name();
        record_agent(&env, LATE).await;
        let signed = put_manifest(&env.store, LATE, &cluster()).await;
        let of_job = put_manifest(&env.store, LATE, "").await;
        for id in [&signed, &of_job] {
            old_row(&env, id, LATE, now_ms()).await;
        }
        let ts = &env.pg.ts;
        sql(
            ts,
            "UPDATE snapshots SET verified_at = 1, verified_by = 'server' WHERE id = $1",
            &[&signed],
        )
        .await;
        sql(
            ts,
            "UPDATE snapshots SET job_id = 'a-job' WHERE id = $1",
            &[&of_job],
        )
        .await;

        sync_repository(ts.state(), &env.pg.repo).await.unwrap();

        for id in [&signed, &of_job] {
            let host = row_host(ts, id).await;
            assert_eq!(host.as_ref(), Some(&env.pg.host.id), "[{name}] {id}");
        }
        env.pg.ts.stop().await;
    }
}
