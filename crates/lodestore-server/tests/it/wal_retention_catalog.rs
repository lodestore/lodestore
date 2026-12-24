//! What the catalog does not know about the bucket, and who a base backup belongs to: the holders
//! of the WAL that retention reads.

use crate::common::fake_agent::Fake;
use crate::common::{TestServer, backends};
use crate::db_jobs::{
    PG_CAPABILITY, PHYSICAL_CAPABILITY, facts, postgres, seed_facts, seed_policy,
};
use crate::gc_support::PASSWORD;
use crate::pg_pitr_plan::{Env, backup_file_of, batch, env, segments};
use crate::pg_window::{SYSID, start_in};
use crate::wal_jobs::{send_created, send_finished, verdict};
use crate::wal_retention::put_manifest;

use std::collections::BTreeSet;

use lodestore_format::repo::Repository;
use lodestore_format::snapshot::{seal_snapshot, snapshot_object_key};
use lodestore_format::store::{BlobStore, put_named};
use lodestore_proto::agent::v1::JobOutcome;
use lodestore_server::catalog::retention::bury;
use lodestore_server::catalog::wal_retention::{
    WalHold, WalUnknown, forget_wal, hold_with_unread_label, wal_plan,
};
use lodestore_server::catalog::{JobLink, ingest_snapshot, sync_repository};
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

use crate::common::Backend;
use lodestore_format::pg_physical::Lsn;

/// Base backups in segments 3 and 9 and batches of the segments 1, 2, 3 and 9.
struct Stand {
    env: Env,
    oldest: String,
    batches: Vec<String>,
}

async fn stand(backend: &Backend) -> Stand {
    let env = env(backend).await;
    let oldest = env.base().await;
    env.base_in(9).await;
    let batches = wal_of(&env, &[1, 2, 3, 9], &[3, 9]).await;
    sync_repository(env.pg.ts.state(), &env.pg.repo)
        .await
        .unwrap();
    Stand {
        env,
        oldest,
        batches,
    }
}

fn from_segment_3(stand: &Stand) -> WalHold {
    WalHold::From {
        base: stand.oldest.clone(),
        start_lsn: Lsn(start_in(3)),
    }
}

use lodestore_format::crypto::Entropy;
use lodestore_format::index::{hex32, parse_hex32};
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

/// A tombstoned base has no row to rebind, so its holder follows the claim: it was made by the
/// delete the storage refused, or by the sync that found the tombstone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_buried_base_holds_on_the_host_its_manifest_claims() {
    for backend in backends() {
        for buried in [true, false] {
            let case = format!("[{}] buried by a delete: {buried}", backend.name());
            let mut env = env(&backend).await;
            let first = env.pg.host.id.clone();
            sql(
                &env.pg.ts,
                "UPDATE agents SET hostname = 'elsewhere' WHERE id = $1",
                &[&first],
            )
            .await;
            env.base_in(20).await;
            let old = put_manifest(&env.store, LATE, &cluster()).await;
            let (ts, repo) = (&env.pg.ts, &env.pg.repo);
            if buried {
                sync_repository(ts.state(), repo).await.unwrap();
                bury(ts.state(), repo, &old, "denied").await.unwrap();
            } else {
                sql(
                    ts,
                    "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
                     VALUES ($1, $2, 9999999999999, 'denied')",
                    &[&old, repo],
                )
                .await;
                sync_repository(ts.state(), repo).await.unwrap();
            }
            assert_eq!(holder_host(ts, &old).await, Some(first.clone()), "{case}");

            record_agent(&env, LATE).await;
            env.pg.host.id = LATE.to_owned();
            env.base_in(9).await;
            wal_of(&env, &[1, 2, 3, 9], &[9]).await;

            assert_eq!(pass_of(&env).await, Vec::<String>::new(), "{case}");

            assert_eq!(
                hold_of(&env).await,
                unknown(WalUnknown::LabelUnread, Some(&old)),
                "{case}"
            );
            let ts = &env.pg.ts;
            assert_eq!(holder_host(ts, &old).await.as_deref(), Some(LATE), "{case}");
            env.pg.ts.stop().await;
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Stays {
    /// The claim names no agent here, and the hostname alone would pick another host.
    UnknownClaim,
    NoClaim,
    /// The server has read the label, so the host is the one it signed.
    ReadLabel,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_buried_holder_moves_only_on_a_claim_that_names_an_agent() {
    for backend in backends() {
        for stays in [Stays::UnknownClaim, Stays::NoClaim, Stays::ReadLabel] {
            let case = format!("[{}] {stays:?}", backend.name());
            let env = env(&backend).await;
            let (ts, repo, first) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
            record_agent(&env, OTHER).await;
            sql(
                ts,
                "UPDATE agents SET hostname = 'elsewhere' WHERE id = $1",
                &[OTHER],
            )
            .await;
            env.base_in(20).await;
            let claim = match stays {
                Stays::UnknownClaim => LATE,
                Stays::NoClaim => "",
                Stays::ReadLabel => OTHER,
            };
            let old = put_manifest(&env.store, claim, &cluster()).await;
            let mut tx = ts.state().db.pool.begin().await.unwrap();
            hold_with_unread_label(&mut tx, repo, first, &old, SYSID, 0)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            if matches!(stays, Stays::ReadLabel) {
                sql(
                    ts,
                    "UPDATE pg_base_backups SET start_lsn = 1 WHERE snapshot_id = $1",
                    &[&old],
                )
                .await;
            }
            sql(
                ts,
                "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
                 VALUES ($1, $2, 9999999999999, 'denied')",
                &[&old, repo],
            )
            .await;

            sync_repository(ts.state(), repo).await.unwrap();
            sync_repository(ts.state(), repo).await.unwrap();

            assert_eq!(holder_host(ts, &old).await.as_ref(), Some(first), "{case}");
            env.pg.ts.stop().await;
        }
    }
}

/// A holder on the host its claim names stays there, so the manifest is not asked again: one
/// that cannot be read later is no new gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_settled_holder_is_read_once() {
    use std::os::unix::fs::PermissionsExt;
    for backend in backends() {
        let stand = stand(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo) = (&env.pg.ts, &env.pg.repo);
        let old = put_manifest(&env.store, &env.pg.host.id, &cluster()).await;
        sql(
            ts,
            "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
             VALUES ($1, $2, 9999999999999, 'denied')",
            &[&old, repo],
        )
        .await;
        sync_repository(ts.state(), repo).await.unwrap();
        sync_repository(ts.state(), repo).await.unwrap();
        let manifest = ts.local_repo_root("main").join("snapshots").join(&old);
        std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o000)).unwrap();

        sync_repository(ts.state(), repo).await.unwrap();

        assert_eq!(
            hold_of(env).await,
            unknown(WalUnknown::LabelUnread, Some(&old)),
            "[{name}]"
        );
        std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o644)).unwrap();
        stand.env.pg.ts.stop().await;
    }
}

const OTHER: &str = "0192f000-0000-7000-8000-00000000000d";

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

/// Keeps the object readable under its key and out of the listing: a listing of the local store
/// leaves links out, and a look at the key follows them.
fn unlist(root: &std::path::Path, id: &str) {
    let manifest = root.join("snapshots").join(id);
    let aside = root.join(format!("aside-{id}"));
    std::fs::rename(&manifest, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &manifest).unwrap();
}

fn relist(root: &std::path::Path, id: &str) {
    let aside = root.join(format!("aside-{id}"));
    std::fs::rename(aside, root.join("snapshots").join(id)).unwrap();
}

async fn listed(env: &Env) -> BTreeSet<String> {
    env.store
        .list("snapshots/")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.key)
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum Missed {
    /// A base the server knows, next to an older one it has never seen.
    KnownBase,
    /// A row without a job or a signature whose manifest is not read yet.
    UnreadRow,
    Everything,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_listing_known_to_miss_something_stops_the_pass() {
    for backend in backends() {
        for missed in [Missed::KnownBase, Missed::UnreadRow, Missed::Everything] {
            let stand = stand(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {missed:?}", backend.name());
            let (ts, repo) = (&env.pg.ts, &env.pg.repo);
            let root = ts.local_repo_root("main");
            sql(ts, "UPDATE snapshots SET received_at = 1000", &[]).await;
            let gone = match missed {
                Missed::KnownBase => {
                    let older = put_manifest(&env.store, &env.pg.host.id, &cluster()).await;
                    vec![stand.oldest.clone(), older]
                }
                Missed::UnreadRow => {
                    let id = put_manifest(&env.store, &env.pg.host.id, &cluster()).await;
                    old_row(env, &id, &env.pg.host.id, 1000).await;
                    vec![id]
                }
                Missed::Everything => listed(env)
                    .await
                    .iter()
                    .map(|key| key.trim_start_matches("snapshots/").to_owned())
                    .collect(),
            };
            for id in &gone {
                unlist(&root, id);
            }
            let before = listed(env).await;

            assert_eq!(pass_of(env).await, Vec::<String>::new(), "{case}");

            assert_eq!(
                hold_of(env).await,
                unknown(WalUnknown::CatalogSync, None),
                "{case}"
            );
            assert_eq!(listed(env).await, before, "{case}");
            if matches!(missed, Missed::UnreadRow) {
                assert!(row_host(ts, &gone[0]).await.is_some(), "{case}");
            }
            sync_repository(ts.state(), repo).await.unwrap();
            assert_eq!(
                hold_of(env).await,
                unknown(WalUnknown::CatalogSync, None),
                "{case}: the next sync misses it too"
            );
            if matches!(missed, Missed::Everything) {
                for id in &gone {
                    relist(&root, id);
                }
                assert_eq!(pass_of(env).await, stand.batches[..2], "{case}");
                assert_eq!(hold_of(env).await, from_segment_3(&stand), "{case}");
            }
            stand.env.pg.ts.stop().await;
        }
    }
}

/// A tombstone without a holder is a base deleted while its host had no stream yet. Only the
/// store says that its object is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_an_unlisted_tombstone_without_a_holder_waits_for_the_store() {
    for backend in backends() {
        for answers in [true, false] {
            let case = format!("[{}] the store answers: {answers}", backend.name());
            let env = env(&backend).await;
            let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
            let root = ts.local_repo_root("main");
            let old = put_manifest(&env.store, host, &cluster()).await;
            sql(
                ts,
                "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
                 VALUES ($1, $2, 9999999999999, 'denied')",
                &[&old, repo],
            )
            .await;
            unlist(&root, &old);
            let manifest = root.join("snapshots").join(&old);
            if !answers {
                std::fs::remove_file(&manifest).unwrap();
                std::os::unix::fs::symlink(&manifest, &manifest).unwrap();
            }
            env.base_in(9).await;
            wal_of(&env, &[1, 2, 3, 9], &[9]).await;

            assert_eq!(pass_of(&env).await, Vec::<String>::new(), "{case}");

            assert_eq!(
                hold_of(&env).await,
                unknown(WalUnknown::CatalogSync, None),
                "{case}"
            );
            let kept = "SELECT id FROM snapshot_tombstones WHERE id = $1";
            assert_eq!(text_of(ts, kept, &old).await.as_ref(), Some(&old), "{case}");

            std::fs::remove_file(&manifest).unwrap();
            sync_repository(ts.state(), repo).await.unwrap();
            assert_eq!(text_of(ts, kept, &old).await, None, "{case}");
            env.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_corrupt_manifest_that_returns_holds_again() {
    for backend in backends() {
        let stand = stand(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo) = (&env.pg.ts, &env.pg.repo);
        let id = put_manifest(&env.store, &env.pg.host.id, &cluster()).await;
        old_row(env, &id, &env.pg.host.id, now_ms()).await;
        let manifest = ts.local_repo_root("main").join("snapshots").join(&id);
        let bytes = std::fs::read(&manifest).unwrap();
        std::fs::write(&manifest, b"not a snapshot").unwrap();
        sync_repository(ts.state(), repo).await.unwrap();
        // without a signature it is as good as any junk
        assert_eq!(hold_of(env).await, from_segment_3(&stand), "[{name}]");

        std::fs::write(&manifest, bytes).unwrap();
        sync_repository(ts.state(), repo).await.unwrap();

        assert_eq!(
            hold_of(env).await,
            unknown(WalUnknown::LabelUnread, Some(&id)),
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[derive(Debug, Clone, Copy)]
enum Signed {
    /// The catalog has no row of it.
    RowLost,
    /// Its row names another host than the signature, so it stays unsigned.
    RowElsewhere,
    Unreadable,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_corrupt_manifest_of_a_signed_base_stops_the_pass() {
    use std::os::unix::fs::PermissionsExt;
    for backend in backends() {
        for signed in [Signed::RowLost, Signed::RowElsewhere, Signed::Unreadable] {
            let stand = stand(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {signed:?}", backend.name());
            let ts = &env.pg.ts;
            let root = ts.local_repo_root("main");
            let id = put_manifest(&env.store, &env.pg.host.id, &cluster()).await;
            sign_base(&env.store, &id, "another-host").await;
            if matches!(signed, Signed::RowElsewhere) {
                old_row(env, &id, "", now_ms()).await;
            }
            std::fs::write(root.join("snapshots").join(&id), b"not a snapshot").unwrap();
            let locks = root.join("locks");
            if matches!(signed, Signed::Unreadable) {
                for entry in std::fs::read_dir(&locks).unwrap() {
                    let path = entry.unwrap().path();
                    let mode = std::fs::Permissions::from_mode(0o000);
                    std::fs::set_permissions(path, mode).unwrap();
                }
            }

            assert_eq!(pass_of(env).await, Vec::<String>::new(), "{case}");

            assert_eq!(
                hold_of(env).await,
                unknown(WalUnknown::ManifestUnread, Some(&id)),
                "{case}"
            );
            stand.env.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_junk_nobody_signed_stops_nothing() {
    for backend in backends() {
        let stand = stand(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let junk = blake3::hash(b"junk").to_hex().to_string();
        let root = env.pg.ts.local_repo_root("main");
        std::fs::write(root.join("snapshots").join(junk), b"junk").unwrap();

        assert_eq!(pass_of(env).await, stand.batches[..2], "[{name}]");
        stand.env.pg.ts.stop().await;
    }
}

use prost::Message;

#[derive(Debug, Clone, Copy)]
enum Found {
    InTheListing,
    InTheCatalog,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_manifest_excluded_from_cleanup_stops_nothing() {
    for backend in backends() {
        for found in [Found::InTheListing, Found::InTheCatalog] {
            let stand = stand(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {found:?}", backend.name());
            let (ts, repo) = (&env.pg.ts, &env.pg.repo);
            let newer = lodestore_format::pb::SnapshotEnvelope {
                version: 99,
                ..Default::default()
            }
            .encode_to_vec();
            let id = blake3::hash(&newer).to_hex().to_string();
            let root = ts.local_repo_root("main");
            std::fs::write(root.join("snapshots").join(&id), newer).unwrap();
            if matches!(found, Found::InTheCatalog) {
                old_row(env, &id, &env.pg.host.id, now_ms()).await;
            }
            // what a walk of cleanup records of it, before anyone confirms
            sql(
                ts,
                "INSERT INTO gc_quarantine (repository_id, snapshot_id, object_key, reason, \
                 confirmable, detected_at) VALUES ($1, $2, $2, 'newer', 1, 1)",
                &[repo, &id],
            )
            .await;
            sync_repository(ts.state(), repo).await.unwrap();
            let unread = unknown(WalUnknown::ManifestUnread, Some(&id));
            assert_eq!(hold_of(env).await, unread, "{case}");

            sql(
                ts,
                "UPDATE gc_quarantine SET confirmed_at = 2, confirmed_by = 'admin' \
                 WHERE snapshot_id = $1",
                &[&id],
            )
            .await;

            assert_eq!(pass_of(env).await, stand.batches[..2], "{case}");
            assert_eq!(hold_of(env).await, from_segment_3(&stand), "{case}");
            stand.env.pg.ts.stop().await;
        }
    }
}

/// A job of WAL batches that already ended.
async fn wal_job(env: &Env, id: &str) {
    sql(
        &env.pg.ts,
        "INSERT INTO jobs (id, host_id, source, source_ref, state, spec, queued_at, kind) \
         VALUES ($1, $2, 'wal', $3, 'succeeded', '', 1, 'backup')",
        &[id, &env.pg.host.id, &format!("postgres-wal/{SYSID}")],
    )
    .await;
}

/// What a link may change of a row; `None` without a row.
async fn row_of(ts: &TestServer, id: &str) -> Option<String> {
    let statement = "SELECT COALESCE(job_id, '-') || ' ' || COALESCE(host_id, '-') || ' ' \
                     || source_type || ' ' || source_ref || ' ' || COALESCE(verified_by, '-') \
                     FROM snapshots WHERE id = $1";
    text_of(ts, statement, id).await
}

/// `signed`: the server signed the base backup; `synced`: a sync saw it before the job named it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_wal_job_cannot_take_a_base_backup() {
    for backend in backends() {
        for (signed, synced) in [(false, false), (true, false), (true, true), (false, true)] {
            let stand = stand(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] signed: {signed}, synced: {synced}", backend.name());
            let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
            let base = put_manifest(&env.store, host, &cluster()).await;
            if signed {
                sign_base(&env.store, &base, host).await;
            }
            if synced {
                sync_repository(ts.state(), repo).await.unwrap();
            }
            wal_job(env, "evil").await;
            let before = row_of(ts, &base).await;
            let link = JobLink {
                job_id: "evil",
                host_id: host,
            };
            let linked = ingest_snapshot(ts.state(), repo, &base, Some(link)).await;
            let after = row_of(ts, &base).await;

            assert_eq!(pass_of(env).await, Vec::<String>::new(), "{case}");

            let refused = linked.expect_err(&case).to_string();
            assert!(refused.contains("another source"), "{case}: {refused}");
            assert_eq!(after, before, "{case}");
            // the facts of the signed base cannot be read here: its tree is made up
            let why = if signed {
                unknown(WalUnknown::SnapshotsUnread, None)
            } else {
                unknown(WalUnknown::LabelUnread, Some(&base))
            };
            assert_eq!(hold_of(env).await, why, "{case}");
            stand.env.pg.ts.stop().await;
        }
    }
}

/// An older server linked whatever a job named: such a row still holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_base_bound_to_a_wal_job_still_holds() {
    for backend in backends() {
        let stand = stand(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, host) = (&env.pg.ts, &env.pg.host.id);
        let base = put_manifest(&env.store, host, &cluster()).await;
        old_row(env, &base, host, now_ms()).await;
        sql(
            ts,
            "UPDATE snapshots SET job_id = 'evil', source_type = 'postgres-wal', \
             source_ref = $2 WHERE id = $1",
            &[&base, &format!("postgres-wal/{SYSID}")],
        )
        .await;

        assert_eq!(pass_of(env).await, Vec::<String>::new(), "[{name}]");
        assert_eq!(
            hold_of(env).await,
            unknown(WalUnknown::LabelUnread, Some(&base)),
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_the_finish_of_a_wal_job_cannot_take_a_base_backup() {
    for backend in backends() {
        let stand = stand(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host);
        let physical = "    type: postgres\n    mode: physical\n";
        seed_policy(ts, repo, "pgp", host, physical).await;
        let sysid = SYSID.to_string();
        seed_facts(ts, host, &facts(vec![postgres(&sysid, 5432, &["app"])])).await;
        let base = put_manifest(&env.store, &host.id, &cluster()).await;
        sync_repository(ts.state(), repo).await.unwrap();
        let before = row_of(ts, &base).await;
        let mut agent = Fake::connect_with(ts, host, &[PG_CAPABILITY, PHYSICAL_CAPABILITY]).await;

        send_created(&agent, "evil", &format!("postgres-wal/{SYSID}")).await;
        send_finished(&agent, "evil", JobOutcome::Succeeded, &base).await;
        // the agent is not told to drop the files of the batch
        assert_eq!(verdict(&mut agent, "evil").await.0, "forget", "[{name}]");

        assert_eq!(row_of(ts, &base).await, before, "[{name}]");
        assert_eq!(pass_of(env).await, Vec::<String>::new(), "[{name}]");
        assert_eq!(
            hold_of(env).await,
            unknown(WalUnknown::LabelUnread, Some(&base)),
            "[{name}]"
        );
        let job = "SELECT error_message FROM jobs WHERE id = $1";
        let message = text_of(ts, job, "evil").await.unwrap_or_default();
        assert!(message.contains("another source"), "[{name}] {message}");
        drop(agent);
        stand.env.pg.ts.stop().await;
    }
}

/// A base backup of the cluster whose source carries `meta`.
async fn put_with_meta(env: &Env, meta: Vec<pb::SourceMeta>) -> String {
    let repo = Repository::open(&env.store, PASSWORD).await.unwrap();
    let keys = repo.read_keys();
    let snapshot = pb::Snapshot {
        hostname: b"elsewhere".to_vec(),
        agent_id: env.pg.host.id.as_bytes().to_vec(),
        paths: vec![b"/".to_vec()],
        root_tree: vec![1; 32],
        source: Some(pb::Source {
            key: cluster(),
            meta,
        }),
        ..Default::default()
    };
    let (id, bytes) = seal_snapshot(
        &snapshot,
        keys.hpke_public_key(),
        keys.repo_id(),
        &mut Entropy::os(),
    )
    .unwrap();
    put_named(&env.store, &snapshot_object_key(&id), bytes)
        .await
        .unwrap();
    hex32(&id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_manifest_that_names_a_cluster_holds_whatever_its_meta() {
    let meta = |key: &str, value: &str| {
        vec![pb::SourceMeta {
            key: key.to_owned(),
            value: value.to_owned(),
        }]
    };
    for backend in backends() {
        for meta in [
            meta("Server-Version", "17"),
            meta("note", &"x".repeat(300)),
            Vec::new(),
        ] {
            let stand = stand(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {meta:?}", backend.name());
            let base = put_with_meta(env, meta).await;

            assert_eq!(pass_of(env).await, Vec::<String>::new(), "{case}");

            assert_eq!(
                hold_of(env).await,
                unknown(WalUnknown::LabelUnread, Some(&base)),
                "{case}"
            );
            stand.env.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_catalog_a_source_key_the_server_cannot_read_stops_the_pass() {
    for backend in backends() {
        for key in ["postgres-cluster-2/1", "postgres-cluster/07"] {
            let stand = stand(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {key}", backend.name());
            let (ts, repo) = (&env.pg.ts, &env.pg.repo);
            let id = put_manifest(&env.store, &env.pg.host.id, key).await;

            // it is not remembered as read, so the next run misses it too
            for _ in 0..2 {
                assert_eq!(pass_of(env).await, Vec::<String>::new(), "{case}");
                assert_eq!(
                    hold_of(env).await,
                    unknown(WalUnknown::ManifestUnread, Some(&id)),
                    "{case}"
                );
            }

            sql(
                ts,
                "INSERT INTO gc_quarantine (repository_id, snapshot_id, object_key, reason, \
                 confirmable, detected_at, confirmed_at, confirmed_by) \
                 VALUES ($1, $2, $2, 'newer', 1, 1, 2, 'admin')",
                &[repo, &id],
            )
            .await;

            assert_eq!(pass_of(env).await, stand.batches[..2], "{case}");
            assert_eq!(hold_of(env).await, from_segment_3(&stand), "{case}");
            stand.env.pg.ts.stop().await;
        }
    }
}
