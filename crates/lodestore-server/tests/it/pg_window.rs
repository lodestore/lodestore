//! The recovery window of a PostgreSQL stream as the API shows it, the summary it is read from,
//! and the archive facts an agent reports. The facts of the chain are written the way the
//! verification writes them, without a bucket: the window reads rows, never objects.

use crate::common::{self, Backend, TestServer, backends, bearer_client, wait_until};
use crate::guest_restore::enroll;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::Duration;

use common::fake_agent::{Fake, Host};
use lodestore_format::pg_physical::{HistoryEntry, Lsn, walfile_name};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::{Heartbeat, PgArchiveFacts};
use lodestore_server::alerts::inputs::refresh_windows;
use lodestore_server::catalog::pg_chain::{
    self, BackupRow, BaseFacts, Derived, FileKind, HistoryRow, WalFacts, WalFile,
};
use lodestore_server::catalog::wal_retention;
use lodestore_server::db::now_ms;
use serde_json::Value;
use sqlx::Row;

pub const SEG: u64 = 16 << 20;
pub const SYSID: u64 = 7_300_000_000_000_000_001;
pub const T0: i64 = 1_780_315_200_000;
const STATS: &str = r#"{"files_new":0,"files_changed":0,"files_unchanged":0,"dirs":0,"bytes_total":0,"bytes_read":0,"bytes_added":0}"#;

/// The first position of a base that starts in segment `segno`.
pub fn start_in(segno: u64) -> u64 {
    segno * SEG + 0x28
}

/// A snapshot row of the catalog, as a verified job leaves it.
pub async fn snapshot_row(
    ts: &TestServer,
    repo: &str,
    host: &str,
    id: &str,
    source_ref: &str,
    at_ms: i64,
) {
    snapshot_row_received(ts, repo, host, id, source_ref, at_ms, at_ms).await;
}

/// `snapshot_row` of a snapshot that the server received at `received_ms`.
pub async fn snapshot_row_received(
    ts: &TestServer,
    repo: &str,
    host: &str,
    id: &str,
    source_ref: &str,
    at_ms: i64,
    received_ms: i64,
) {
    let source_type = source_ref.split('/').next().unwrap_or("files");
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, policy_name, job_id, incomplete, errors_total, warnings_total, stats_json, \
         discovered_at, received_at, received_exact, verified_at, verified_by, origin, \
         source_type, source_ref) \
         VALUES ($1, $2, $3, 'inserted', $4, '[]', '[]', 'inst', 'seeded', 0, 0, 0, $5, $4, $8, \
         1, $4, 'server', 'schedule', $6, $7)",
    )
    .bind(id)
    .bind(repo)
    .bind(host)
    .bind(at_ms)
    .bind(STATS)
    .bind(source_type)
    .bind(source_ref)
    .bind(received_ms)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

fn digest(tli: u32, segno: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&tli.to_be_bytes());
    out[4..12].copy_from_slice(&segno.to_be_bytes());
    out
}

/// The facts of a WAL batch of timeline `tli` holding `segs` and the `.backup` files `ends`
/// (start, stop).
pub async fn wal_facts(
    ts: &TestServer,
    repo: &str,
    host: &str,
    (sysid, id): (u64, &str),
    tli: u32,
    segs: &[u64],
    ends: &[(u64, u64)],
) {
    wal_facts_paged(ts, repo, host, (sysid, id), tli, (segs, &[]), ends).await;
}

/// As [`wal_facts`], with the first page of the segments in `pages` (segment, timeline) naming
/// another timeline than the file.
pub async fn wal_facts_paged(
    ts: &TestServer,
    repo: &str,
    host: &str,
    (sysid, id): (u64, &str),
    tli: u32,
    (segs, pages): (&[u64], &[(u64, u32)]),
    ends: &[(u64, u64)],
) {
    let files = segs
        .iter()
        .map(|&segno| WalFile {
            name: walfile_name(tli, segno, SEG),
            kind: FileKind::Segment,
            tli,
            segno: Some(segno),
            size: SEG,
            mtime_ms: Some(T0 + i64::try_from(segno).unwrap() * 60_000),
            digest: digest(tli, segno),
            page_tli: Some(
                pages
                    .iter()
                    .find(|(s, _)| *s == segno)
                    .map_or(tli, |(_, p)| *p),
            ),
        })
        .collect();
    let backups = ends
        .iter()
        .map(|&(start, stop)| BackupRow {
            name: lodestore_format::pg_physical::backup_file_name(tli, Lsn(start), SEG),
            digest: digest(tli, start),
            start_lsn: Lsn(start),
            start_tli: tli,
            stop_lsn: Lsn(stop),
            stop_tli: tli,
            stop_time_ms: Some(T0 + 1000),
        })
        .collect();
    let derived = Derived::Wal(WalFacts {
        sysid,
        files,
        histories: Vec::new(),
        backups,
    });
    pg_chain::store_facts(ts.state(), repo, host, id, T0 + 86_400_000, &derived)
        .await
        .unwrap();
}

/// A WAL file named `name` with `digest` as its contents; kind, timeline and segment come from
/// the name (a segment, a `.partial`, a `.history` or a `.backup` file).
pub fn wal_file(name: &str, digest: [u8; 32]) -> WalFile {
    let tli = u32::from_str_radix(&name[..8], 16).unwrap();
    let segment = || {
        let id = u64::from_str_radix(&name[8..16], 16).unwrap();
        let low = u64::from_str_radix(&name[16..24], 16).unwrap();
        Some(id * (0x1_0000_0000 / SEG) + low)
    };
    let (kind, segno) = if name.ends_with(".history") {
        (FileKind::History, None)
    } else if name.ends_with(".backup") {
        (FileKind::Backup, segment())
    } else if name.ends_with(".partial") {
        (FileKind::Partial, segment())
    } else {
        (FileKind::Segment, segment())
    };
    WalFile {
        name: name.to_owned(),
        kind,
        tli,
        segno,
        size: SEG,
        mtime_ms: Some(T0),
        digest,
        page_tli: segno.filter(|_| kind != FileKind::Backup).map(|_| tli),
    }
}

/// A verified WAL batch `id` of the cluster `sysid` holding `files`: its snapshot row and facts.
pub async fn wal_batch(
    ts: &TestServer,
    repo: &str,
    host: &str,
    (sysid, id): (u64, &str),
    files: Vec<WalFile>,
) {
    snapshot_row(ts, repo, host, id, &format!("postgres-wal/{sysid}"), T0).await;
    let derived = Derived::Wal(WalFacts {
        sysid,
        files,
        histories: Vec::new(),
        backups: Vec::new(),
    });
    pg_chain::store_facts(ts.state(), repo, host, id, T0 + 86_400_000, &derived)
        .await
        .unwrap();
}

/// The `.history` file of timeline `tli`, in a batch of its own.
pub async fn history_facts(
    ts: &TestServer,
    repo: &str,
    host: &str,
    (sysid, id): (u64, &str),
    tli: u32,
    (parent, switch): (u32, u64),
) {
    let derived = Derived::Wal(WalFacts {
        sysid,
        files: vec![WalFile {
            name: format!("{tli:08X}.history"),
            kind: FileKind::History,
            tli,
            segno: None,
            size: 64,
            mtime_ms: Some(T0),
            digest: digest(tli, 0),
            page_tli: None,
        }],
        histories: vec![HistoryRow {
            tli,
            digest: digest(tli, 0),
            entries: vec![HistoryEntry {
                parent_tli: parent,
                switch_lsn: Lsn(switch),
                reason: "no recovery target specified".into(),
            }],
        }],
        backups: Vec::new(),
    });
    pg_chain::store_facts(ts.state(), repo, host, id, T0 + 86_400_000, &derived)
        .await
        .unwrap();
}

/// The facts of a base backup that starts at `start`; `complete` is false for one that skipped
/// something.
pub async fn base_facts(
    ts: &TestServer,
    repo: &str,
    host: &str,
    (sysid, id): (u64, &str),
    (start, tli, complete): (u64, u32, bool),
) {
    let derived = Derived::Base(BaseFacts {
        sysid,
        start_lsn: Lsn(start),
        start_tli: tli,
        checkpoint_lsn: Lsn(start + 0x38),
        label_time_ms: Some(T0),
        complete,
    });
    pg_chain::store_facts(ts.state(), repo, host, id, T0 + 86_400_000, &derived)
        .await
        .unwrap();
}

pub struct Pg {
    pub ts: TestServer,
    pub repo: String,
    pub host: Host,
    next: u64,
}

impl Pg {
    pub async fn start(backend: &Backend) -> Pg {
        Pg::on(TestServer::start(backend).await).await
    }

    pub async fn on(ts: TestServer) -> Pg {
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        Pg {
            ts,
            repo,
            host,
            next: 0,
        }
    }

    fn fresh_id(&mut self) -> String {
        self.next += 1;
        format!("{:064x}", self.next + 0xa000)
    }

    /// An object for a row the catalog gets straight: a listing that lacks rows is incomplete.
    fn store(&self, id: &str) {
        let snapshots = self.ts.local_repo_root("main").join("snapshots");
        std::fs::create_dir_all(&snapshots).unwrap();
        std::fs::write(snapshots.join(id), b"seeded").unwrap();
    }

    /// A WAL batch of `files` in the cluster of the stream.
    pub async fn wal_files(&mut self, files: Vec<WalFile>) -> String {
        let id = self.fresh_id();
        self.store(&id);
        wal_batch(&self.ts, &self.repo, &self.host.id, (SYSID, &id), files).await;
        id
    }

    /// A WAL batch of `segs` on `tli`.
    pub async fn wal(&mut self, tli: u32, segs: &[u64], ends: &[(u64, u64)]) -> String {
        self.wal_paged(tli, (segs, &[]), ends).await
    }

    /// A WAL batch of `segs` on `tli`, some of whose first pages name another timeline.
    pub async fn wal_paged(
        &mut self,
        tli: u32,
        segs: (&[u64], &[(u64, u32)]),
        ends: &[(u64, u64)],
    ) -> String {
        let id = self.fresh_id();
        self.store(&id);
        let source = format!("postgres-wal/{SYSID}");
        snapshot_row(&self.ts, &self.repo, &self.host.id, &id, &source, T0).await;
        wal_facts_paged(
            &self.ts,
            &self.repo,
            &self.host.id,
            (SYSID, &id),
            tli,
            segs,
            ends,
        )
        .await;
        id
    }

    /// The `.history` file of `tli`, in a batch of its own.
    pub async fn history(&mut self, tli: u32, parent: (u32, u64)) -> String {
        let id = self.fresh_id();
        self.store(&id);
        let source = format!("postgres-wal/{SYSID}");
        snapshot_row(&self.ts, &self.repo, &self.host.id, &id, &source, T0).await;
        history_facts(
            &self.ts,
            &self.repo,
            &self.host.id,
            (SYSID, &id),
            tli,
            parent,
        )
        .await;
        id
    }

    /// A base backup that starts in segment `segno`, taken at `at_ms`.
    pub async fn base(&mut self, segno: u64, tli: u32, at_ms: i64) -> String {
        let id = self.fresh_id();
        self.store(&id);
        let source = format!("postgres-cluster/{SYSID}");
        snapshot_row(&self.ts, &self.repo, &self.host.id, &id, &source, at_ms).await;
        base_facts(
            &self.ts,
            &self.repo,
            &self.host.id,
            (SYSID, &id),
            (start_in(segno), tli, true),
        )
        .await;
        id
    }

    /// One base backup at segment 3 and the WAL of segments 3 to 10 with its `.backup` file.
    pub async fn restorable(&mut self) -> (String, String) {
        let base = self.base(3, 1, T0).await;
        let wal = self
            .wal(
                1,
                &(3..=10).collect::<Vec<_>>(),
                &[(start_in(3), start_in(3) + 0x200)],
            )
            .await;
        (base, wal)
    }

    pub fn url(&self) -> String {
        format!(
            "{}/api/v1/hosts/{}/postgres/{SYSID}/recovery-window",
            self.ts.rest_url(),
            self.host.id
        )
    }

    pub async fn token(&self, scopes: &[&str]) -> reqwest::Client {
        bearer_client(&self.ts.issue_token(scopes).await)
    }

    pub async fn window(&self) -> Value {
        let reader = self.token(&["snapshots:read"]).await;
        let response = reader.get(self.url()).send().await.unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }

    /// The stored summary of the stream, computed first when the facts moved on.
    async fn stored_summary(&self) -> String {
        pg_chain::window_summary(self.ts.state(), &self.repo, &self.host.id, SYSID)
            .await
            .unwrap();
        sqlx::query("SELECT summary_json FROM pg_windows WHERE host_id = $1")
            .bind(&self.host.id)
            .fetch_one(&self.ts.state().db.pool)
            .await
            .unwrap()
            .try_get("summary_json")
            .unwrap()
    }

    /// When the stored window was computed, and from which version of the facts.
    pub async fn computed(&self) -> (i64, i64) {
        let row = sqlx::query(
            "SELECT computed_at, facts_version FROM pg_windows WHERE host_id = $1 AND sysid = $2",
        )
        .bind(&self.host.id)
        .bind(SYSID.to_string())
        .fetch_one(&self.ts.state().db.pool)
        .await
        .unwrap();
        (
            row.try_get("computed_at").unwrap(),
            row.try_get("facts_version").unwrap(),
        )
    }
}

fn lsn(value: u64) -> String {
    Lsn(value).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_base_with_its_wal_is_restorable() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let (base, _) = pg.restorable().await;

        let window = pg.window().await;

        let name = backend.name();
        assert_eq!(window["sysid"], SYSID.to_string(), "[{name}]");
        assert_eq!(window["seg_size"], SEG, "[{name}]");
        assert_eq!(window["timeline"], 1, "[{name}]");
        assert_eq!(window["ambiguous_timeline"], false, "[{name}]");
        assert_eq!(window["leaves"], serde_json::json!([1]), "[{name}]");
        let intervals = window["intervals"].as_array().unwrap();
        assert_eq!(intervals.len(), 1, "[{name}] {window}");
        assert_eq!(intervals[0]["tli"], 1);
        assert_eq!(intervals[0]["max_target_lsn"], lsn(9 * SEG), "[{name}]");
        assert_eq!(intervals[0]["base_snapshot_id"], base, "[{name}]");
        assert!(
            intervals[0]["start_time"].as_str().unwrap().ends_with('Z'),
            "{}",
            intervals[0]
        );
        assert!(window["gaps"].as_array().unwrap().is_empty(), "[{name}]");
        let bases = window["bases"].as_array().unwrap();
        assert_eq!(bases.len(), 1);
        assert_eq!(bases[0]["snapshot_id"], base);
        assert_eq!(bases[0]["state"], "restorable", "[{name}] {window}");
        assert_eq!(bases[0]["start_lsn"], lsn(start_in(3)));
        assert_eq!(bases[0]["timeline"], 1);
        assert_eq!(
            window["last_segment"]["name"],
            walfile_name(1, 10, SEG),
            "[{name}]"
        );
        assert!(
            window["last_segment"]["time"]
                .as_str()
                .unwrap()
                .ends_with('Z')
        );
        assert_eq!(window["pending_verification"], 0);
        assert!(window["archive"].is_null());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_missing_segment_is_a_gap() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.base(3, 1, T0).await;
        pg.wal(
            1,
            &[3, 4, 5, 6, 8, 9, 10],
            &[(start_in(3), start_in(3) + 0x200)],
        )
        .await;

        let window = pg.window().await;

        let gaps = window["gaps"].as_array().unwrap();
        assert_eq!(gaps.len(), 1, "[{}] {window}", backend.name());
        assert_eq!(gaps[0]["reason"], "missing_segment");
        assert_eq!(gaps[0]["name"], walfile_name(1, 7, SEG));
        assert_eq!(gaps[0]["tli"], 1);
        assert_eq!(window["bases"][0]["state"], "restorable");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_segment_with_a_foreign_page_timeline_is_a_gap() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let name = backend.name();
        pg.base(3, 1, T0).await;
        pg.wal(1, &[3, 4, 5, 6], &[(start_in(3), start_in(3) + 0x200)])
            .await;
        pg.history(2, (1, 6 * SEG + 0x100)).await;
        pg.wal_paged(2, (&[6, 7, 8, 9, 10], &[(6, 1), (8, 1)]), &[])
            .await;

        let window = pg.window().await;

        assert_eq!(window["timeline"], 2, "[{name}] {window}");
        assert_eq!(window["intervals"][0]["end_lsn"], lsn(8 * SEG), "[{name}]");
        let gaps = window["gaps"].as_array().unwrap();
        assert_eq!(gaps.len(), 1, "[{name}] {window}");
        assert_eq!(gaps[0]["reason"], "timeline_mismatch", "[{name}]");
        assert_eq!(gaps[0]["name"], walfile_name(2, 8, SEG), "[{name}]");
        let stored: Vec<(String, Option<i64>)> = sqlx::query(
            "SELECT name, page_tli FROM pg_wal_files WHERE tli = 2 AND kind = 'segment' \
             ORDER BY segno",
        )
        .fetch_all(&pg.ts.state().db.pool)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.try_get("name").unwrap(), r.try_get("page_tli").unwrap()))
        .collect();
        assert_eq!(stored[0], (walfile_name(2, 6, SEG), Some(1)), "[{name}]");
        assert_eq!(stored[1].1, Some(2), "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_base_without_a_segment_waits_for_wal() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.base(3, 1, T0).await;

        let window = pg.window().await;

        assert_eq!(window["seg_size"], 0, "[{}]", backend.name());
        assert_eq!(window["bases"][0]["state"], "waiting_wal", "{window}");
        assert!(window["intervals"].as_array().unwrap().is_empty());
        assert!(window["timeline"].is_null());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_counts_the_wal_batches_still_in_the_check() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;
        for (job, state, source_ref) in [
            ("w-pending", "pending", format!("postgres-wal/{SYSID}")),
            ("w-running", "running", format!("postgres-wal/{SYSID}")),
            ("w-verified", "verified", format!("postgres-wal/{SYSID}")),
            ("w-other", "pending", "postgres-wal/8".to_owned()),
        ] {
            sqlx::query(
                "INSERT INTO jobs (id, host_id, source, source_ref, state, spec, queued_at, \
                 assigned_at, started_at, kind, verify_state) \
                 VALUES ($1, $2, 'wal', $3, 'succeeded', $4, 0, 0, 0, 'backup', $5)",
            )
            .bind(job)
            .bind(&pg.host.id)
            .bind(source_ref)
            .bind(Vec::<u8>::new())
            .bind(state)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();
        }

        let window = pg.window().await;

        assert_eq!(window["pending_verification"], 2, "[{}]", backend.name());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_is_computed_again_only_when_the_facts_move() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;
        let name = backend.name();

        pg.window().await;
        let (_, version) = pg.computed().await;
        assert_eq!(
            version,
            pg_chain::stream_version(pg.ts.state(), &pg.repo, &pg.host.id, SYSID)
                .await
                .unwrap(),
            "[{name}] the reader stored the window of the last facts"
        );
        sqlx::query("UPDATE pg_windows SET computed_at = 1 WHERE host_id = $1")
            .bind(&pg.host.id)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();

        for _ in 0..3 {
            pg.window().await;
        }
        assert_eq!(pg.computed().await.0, 1, "[{name}] a GET computed it again");

        pg.wal(1, &[11, 12], &[]).await;
        assert_eq!(
            pg.computed().await,
            (1, version),
            "[{name}] writing the facts computed the window"
        );
        let window = pg.window().await;
        let (at, moved) = pg.computed().await;
        assert_eq!(moved, version + 1, "[{name}]");
        assert!(at > 1, "[{name}] the reader did not compute the new facts");
        assert_eq!(
            window["intervals"][0]["max_target_lsn"],
            lsn(11 * SEG),
            "[{name}]"
        );

        sqlx::query(
            "UPDATE pg_windows SET summary_json = 'not json', computed_at = 1 WHERE host_id = $1",
        )
        .bind(&pg.host.id)
        .execute(&pg.ts.state().db.pool)
        .await
        .unwrap();
        let repaired = pg.window().await;
        assert_eq!(repaired["bases"][0]["state"], "restorable", "[{name}]");
        assert!(
            pg.computed().await.0 > 1,
            "[{name}] an unreadable summary is replaced"
        );
        pg.ts.stop().await;
    }
}

/// A server without the background passes, with one restorable stream.
async fn quiet(backend: &Backend) -> Pg {
    let ts = TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await;
    let mut pg = Pg::on(ts).await;
    pg.restorable().await;
    pg
}

async fn windows(pg: &Pg) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM pg_windows")
        .fetch_one(&pg.ts.state().db.pool)
        .await
        .unwrap()
        .try_get("n")
        .unwrap()
}

/// More streams than one pass looks at have nothing to compute, and were computed longer ago than
/// the one whose facts moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_idle_streams_do_not_crowd_out_a_stale_one() {
    for backend in backends() {
        let mut pg = quiet(&backend).await;
        refresh_windows(pg.ts.state(), now_ms()).await.unwrap();
        let mut tx = pg.ts.state().db.pool.begin().await.unwrap();
        for n in 0..500 {
            let host = format!("idle-{n}");
            sqlx::query(
                "INSERT INTO pg_streams (repository_id, host_id, sysid, facts_version) \
                 VALUES ($1, $2, '1', 1)",
            )
            .bind(&pg.repo)
            .bind(&host)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO pg_windows (repository_id, host_id, sysid, facts_version, \
                 summary_json, computed_at) SELECT repository_id, $1, '1', 1, summary_json, 1 \
                 FROM pg_windows WHERE host_id = $2",
            )
            .bind(&host)
            .bind(&pg.host.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        pg.wal(1, &[11], &[]).await;
        let (_, before) = pg.computed().await;

        refresh_windows(pg.ts.state(), now_ms() + 60_000)
            .await
            .unwrap();

        assert!(pg.computed().await.1 > before, "[{}]", backend.name());
        pg.ts.stop().await;
    }
}

/// As many streams as one pass computes cannot be computed; the next one gets its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_streams_that_fail_do_not_crowd_out_the_next_one() {
    for backend in backends() {
        let pg = quiet(&backend).await;
        let name = backend.name();
        // their system identifiers sort before the one of the stand
        for sysid in 10..26 {
            let id = format!("{sysid:064x}");
            let file = wal_file(&walfile_name(1, 1, SEG), [1; 32]);
            wal_batch(&pg.ts, &pg.repo, &pg.host.id, (sysid, &id), vec![file]).await;
        }
        let set_segno = async |segno: Option<i64>| {
            sqlx::query("UPDATE pg_wal_files SET segno = $1 WHERE sysid <> $2")
                .bind(segno)
                .bind(SYSID.to_string())
                .execute(&pg.ts.state().db.pool)
                .await
                .unwrap();
        };
        set_segno(None).await;
        let start = now_ms();
        let pass = async |minutes: i64| {
            refresh_windows(pg.ts.state(), start + minutes * 60_000)
                .await
                .unwrap();
            windows(&pg).await
        };

        assert_eq!(pass(0).await, 0, "[{name}]");
        assert_eq!(pass(1).await, 1, "[{name}]");
        set_segno(Some(1)).await;
        assert_eq!(pass(9).await, 1, "[{name}] tried again too soon");
        assert_eq!(pass(10).await, 17, "[{name}]");
        pg.ts.stop().await;
    }
}

/// Readers that find the window stale at the same time compute it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_two_readers_compute_the_window_once() {
    for backend in backends() {
        let name = backend.name();
        // the background alert pass would write the window too
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let mut pg = Pg::on(ts).await;
        pg.restorable().await;
        pg.window().await;
        pg.wal(1, &[11], &[]).await;
        let pool = pg.ts.state().db.pool.clone();
        let (count, hold): (&[&'static str], &'static str) = match backend {
            Backend::Sqlite => (
                &["CREATE TRIGGER count_windows AFTER UPDATE ON pg_windows \
                   BEGIN INSERT INTO window_writes VALUES (1); END"],
                "UPDATE pg_streams SET facts_version = facts_version",
            ),
            Backend::Postgres(_) => (
                &[
                    "CREATE FUNCTION count_window() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN INSERT INTO window_writes VALUES (1); RETURN NULL; END $$",
                    "CREATE TRIGGER count_windows AFTER UPDATE ON pg_windows \
                     FOR EACH ROW EXECUTE FUNCTION count_window()",
                ],
                "LOCK TABLE pg_windows IN EXCLUSIVE MODE",
            ),
        };
        for sql in ["CREATE TABLE window_writes (n INTEGER)"]
            .iter()
            .chain(count)
        {
            sqlx::raw_sql(*sql).execute(&pool).await.unwrap();
        }

        // Holds back the write of the window, so that both readers are inside at once.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(hold).execute(&mut *tx).await.unwrap();
        let readers = [(); 2].map(|()| {
            let (state, repo, host) = (pg.ts.state().clone(), pg.repo.clone(), pg.host.id.clone());
            tokio::spawn(async move {
                pg_chain::window_summary(&state, &repo, &host, SYSID)
                    .await
                    .unwrap()
            })
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        tx.commit().await.unwrap();
        let mut seen = Vec::new();
        for reader in readers {
            let summary = reader.await.unwrap();
            seen.push((
                summary.facts_version,
                summary.gap_seen_at,
                serde_json::to_value(&summary).unwrap(),
            ));
        }
        assert_eq!(seen[0], seen[1], "[{name}]");
        let writes: i64 = sqlx::query("SELECT COUNT(*) AS n FROM window_writes")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get("n")
            .unwrap();
        assert_eq!(writes, 1, "[{name}] the window was computed more than once");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_stale_write_does_not_replace_a_newer_summary() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;
        pg.window().await;
        let (_, version) = pg.computed().await;
        sqlx::query("UPDATE pg_windows SET facts_version = $1 WHERE host_id = $2")
            .bind(version + 5)
            .bind(&pg.host.id)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();

        pg_chain::refresh_window(pg.ts.state(), &pg.repo, &pg.host.id, SYSID)
            .await
            .unwrap();

        assert_eq!(pg.computed().await.1, version + 5, "[{}]", backend.name());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_gap_time_stays_while_the_first_gap_is_the_same() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.base(3, 1, T0).await;
        pg.wal(1, &[3, 4, 5, 6, 8], &[(start_in(3), start_in(3) + 0x200)])
            .await;
        async fn seen(pg: &Pg) -> (Option<i64>, Option<i64>) {
            pg.stored_summary().await;
            let row =
                sqlx::query("SELECT gap_after_lsn, gap_seen_at FROM pg_windows WHERE host_id = $1")
                    .bind(&pg.host.id)
                    .fetch_one(&pg.ts.state().db.pool)
                    .await
                    .unwrap();
            (
                row.try_get("gap_after_lsn").unwrap(),
                row.try_get("gap_seen_at").unwrap(),
            )
        }
        let (after, first) = seen(&pg).await;
        assert!(after.is_some() && first.is_some(), "[{}]", backend.name());
        sqlx::query("UPDATE pg_windows SET gap_seen_at = 5 WHERE host_id = $1")
            .bind(&pg.host.id)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();

        pg.wal(1, &[9], &[]).await;
        assert_eq!(
            seen(&pg).await,
            (after, Some(5)),
            "[{}] the same first gap keeps its time",
            backend.name()
        );

        sqlx::query("UPDATE pg_windows SET summary_json = REPLACE(summary_json, 'chain_gap', 'x')")
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();
        let summary = pg_chain::window_summary(pg.ts.state(), &pg.repo, &pg.host.id, SYSID)
            .await
            .unwrap();
        assert!(
            summary.chain_gap.is_some(),
            "[{}] a summary stored without the gap is computed again",
            backend.name()
        );

        pg.wal(1, &[7], &[]).await;
        assert_eq!(
            seen(&pg).await,
            (None, None),
            "[{}] no gap, nothing to date",
            backend.name()
        );

        pg.wal(1, &[11], &[]).await;
        let (after, at) = seen(&pg).await;
        assert!(after.is_some(), "[{}] a new first gap", backend.name());
        assert!(
            at.is_some_and(|at| at > 5),
            "[{}] dated now",
            backend.name()
        );
        let window = pg.window().await;
        assert_eq!(window["gaps"][0]["name"], walfile_name(1, 10, SEG));

        sqlx::query("UPDATE pg_windows SET gap_seen_at = 5 WHERE host_id = $1")
            .bind(&pg.host.id)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();
        pg.history(2, (1, start_in(9) + 0x100)).await;
        pg.wal(2, &[9, 11], &[]).await;
        let (same, at) = seen(&pg).await;
        assert_eq!(same, after, "[{}] the same position", backend.name());
        assert!(
            at.is_some_and(|at| at > 5),
            "[{}] a gap of another timeline is dated now",
            backend.name()
        );
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_answers_only_what_it_should() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;
        let name = backend.name();

        let reader = pg.token(&["snapshots:read"]).await;
        let other = pg.token(&["hosts:read"]).await;
        let anonymous = reqwest::Client::new();
        for (client, want) in [(&reader, 200), (&other, 403), (&anonymous, 401)] {
            let status = client.get(pg.url()).send().await.unwrap().status();
            assert_eq!(status, want, "[{name}]");
        }

        let base = pg.ts.rest_url();
        for (path, why) in [
            (
                format!("/api/v1/hosts/nobody/postgres/{SYSID}/recovery-window"),
                "unknown host",
            ),
            (
                format!("/api/v1/hosts/{}/postgres/8/recovery-window", pg.host.id),
                "no data of that cluster",
            ),
            (
                format!("/api/v1/hosts/{}/postgres/abc/recovery-window", pg.host.id),
                "a malformed identifier",
            ),
            (
                format!(
                    "/api/v1/hosts/{}/postgres/{}/recovery-window",
                    pg.host.id,
                    u128::from(u64::MAX) + 1
                ),
                "an identifier past u64",
            ),
        ] {
            let status = reader
                .get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, 404, "[{name}] {why}");
        }
        pg.ts.stop().await;
    }
}

pub fn fact(server_id: &str) -> PgArchiveFacts {
    PgArchiveFacts {
        server_id: server_id.to_owned(),
        port: 5432,
        data_dir: "/var/lib/postgresql/data".into(),
        archive_mode_on: true,
        archive_command_ours: true,
        archive_library_empty: true,
        expected_archive_command: "/usr/local/bin/lodestore-agent wal-archive %p %f".into(),
        archive_timeout_s: 60,
        wal_level: "replica".into(),
        oldest_ready_age_s: -1,
        last_archived_age_s: 30,
        last_archived_wal: walfile_name(1, 10, SEG),
        last_failed_age_s: -1,
        pg_wal_bytes: 64 << 20,
        pg_wal_fs_free_bytes: 25,
        pg_wal_fs_total_bytes: 100,
        spool_limit_bytes: 1 << 30,
        spool_oldest_pending_age_s: -1,
        last_refusal_age_s: -1,
        last_accept_age_s: 5,
        ..Default::default()
    }
}

async fn archive_rows(pg: &Pg) -> Vec<String> {
    let mut sysids: Vec<String> =
        sqlx::query("SELECT sysid FROM pg_archive_status WHERE host_id = $1")
            .bind(&pg.host.id)
            .fetch_all(&pg.ts.state().db.pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get("sysid").unwrap())
            .collect();
    sysids.sort();
    sysids
}

pub async fn record(pg: &Pg, facts: &[PgArchiveFacts]) {
    pg_chain::record_archive(pg.ts.state(), &pg.host.id, facts)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_archive_block_comes_from_the_heartbeat() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;
        let agent = Fake::connect_with(&pg.ts, &pg.host, &[]).await;
        let mut ours_not = fact(&SYSID.to_string());
        ours_not.archive_command_ours = false;
        ours_not.spool_same_fs = true;
        ours_not.ready_count = 3;
        ours_not.oldest_ready_age_s = 90;

        agent
            .send(AgentBody::Heartbeat(Heartbeat {
                pg_archive: vec![ours_not],
                ..Default::default()
            }))
            .await;
        let pool = pg.ts.state().db.pool.clone();
        assert!(
            wait_until(Duration::from_secs(10), || async {
                sqlx::query("SELECT 1 FROM pg_archive_status")
                    .fetch_optional(&pool)
                    .await
                    .unwrap()
                    .is_some()
            })
            .await,
            "[{}]",
            backend.name()
        );

        let archive = pg.window().await["archive"].clone();

        let name = backend.name();
        assert_eq!(archive["mode_ok"], true, "[{name}] {archive}");
        assert_eq!(archive["command_ok"], false, "[{name}]");
        assert_eq!(archive["library_ok"], true);
        assert_eq!(archive["spool_same_fs"], true);
        let lines: Vec<&str> = archive["alter_system_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap())
            .collect();
        assert_eq!(lines.len(), 4, "[{name}] {lines:?}");
        assert_eq!(lines[0], "ALTER SYSTEM SET archive_mode = 'on';");
        assert_eq!(
            lines[1],
            "ALTER SYSTEM SET archive_command = '/usr/local/bin/lodestore-agent wal-archive %p %f';"
        );
        assert_eq!(lines[2], "ALTER SYSTEM SET archive_timeout = '60s';");
        assert!(lines[3].contains("restart"), "{}", lines[3]);
        assert_eq!(archive["ready_count"], 3);
        assert_eq!(archive["oldest_ready_age_s"], 90);
        assert!(
            archive["last_archived"]["time"]
                .as_str()
                .unwrap()
                .ends_with('Z')
        );
        assert_eq!(archive["last_archived"]["name"], walfile_name(1, 10, SEG));
        assert_eq!(archive["pg_wal_free_pct"], 25.0);
        assert_eq!(archive["pg_wal_bytes"], 64 << 20);
        assert_eq!(archive["spool_limit_bytes"], 1 << 30);
        assert!(archive["facts_age_s"].as_i64().unwrap() < 60);
        assert!(archive["unavailable_reason"].is_null());
        assert!(archive["last_wal_refusal"].is_null());

        drop(agent);
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_cluster_set_up_needs_no_statements() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;

        record(&pg, &[fact(&SYSID.to_string())]).await;

        let archive = pg.window().await["archive"].clone();
        assert_eq!(archive["command_ok"], true, "[{}]", backend.name());
        assert!(archive["alter_system_lines"].as_array().unwrap().is_empty());
        assert!(archive["oldest_ready_age_s"].is_null());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_archive_facts_are_bounded_and_follow_the_heartbeat() {
    for backend in backends() {
        let pg = Pg::start(&backend).await;
        let name = backend.name();

        let mut huge = fact("77");
        huge.data_dir = "d".repeat(5000);
        huge.expected_archive_command = "e".repeat(5000);
        huge.last_conflict_name = "c".repeat(5000);
        let mut facts = vec![fact("abc"), fact("-5"), fact("1.5"), huge];
        facts.extend((1..=20).map(|n| fact(&n.to_string())));
        record(&pg, &facts).await;
        let rows = archive_rows(&pg).await;
        assert_eq!(rows.len(), 16, "[{name}] {rows:?}");
        assert!(!rows.contains(&"abc".to_owned()) && !rows.contains(&"77".to_owned()));
        assert!(rows.contains(&"1".to_owned()));
        assert!(!rows.contains(&"17".to_owned()), "the 17th is dropped");

        record(&pg, &[fact("3"), fact("3")]).await;
        assert_eq!(
            archive_rows(&pg).await,
            ["3"],
            "[{name}] the others are gone"
        );

        record(&pg, &[]).await;
        assert!(archive_rows(&pg).await.is_empty(), "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_unavailable_since_is_set_once_and_cleared() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.restorable().await;
        let name = backend.name();
        let id = SYSID.to_string();
        let since = |pg: &Pg| {
            let pool = pg.ts.state().db.pool.clone();
            let host = pg.host.id.clone();
            async move {
                sqlx::query("SELECT unavailable_since FROM pg_archive_status WHERE host_id = $1")
                    .bind(host)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
                    .try_get::<Option<i64>, _>("unavailable_since")
                    .unwrap()
            }
        };

        record(&pg, &[fact(&id)]).await;
        assert_eq!(since(&pg).await, None, "[{name}]");

        let mut down = fact(&id);
        down.unavailable_reason = "the login was refused".into();
        down.ready_count = 4;
        down.pg_wal_bytes = 1 << 20;
        record(&pg, &[down.clone()]).await;
        let first = since(&pg).await.expect("set at the first fact");
        sqlx::query("UPDATE pg_archive_status SET unavailable_since = $1 WHERE host_id = $2")
            .bind(first - 1000)
            .bind(&pg.host.id)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();
        record(&pg, &[down]).await;
        assert_eq!(since(&pg).await, Some(first - 1000), "[{name}] not moved");

        let archive = pg.window().await["archive"].clone();
        assert_eq!(archive["unavailable_reason"], "the login was refused");
        assert!(
            archive["unavailable_since"]
                .as_str()
                .unwrap()
                .ends_with('Z')
        );
        assert_eq!(archive["ready_count"], 4, "[{name}] file facts stay");
        assert_eq!(archive["pg_wal_bytes"], 1 << 20);
        assert!(archive["mode_ok"].is_null(), "[{name}] unknown, not false");
        assert!(archive["alter_system_lines"].as_array().unwrap().is_empty());

        record(&pg, &[fact(&id)]).await;
        assert_eq!(since(&pg).await, None, "[{name}] cleared");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_conflict_growth_is_noted_once_per_step() {
    for backend in backends() {
        let pg = Pg::start(&backend).await;
        let name = backend.name();
        let id = SYSID.to_string();
        let seen = |pg: &Pg| {
            let pool = pg.ts.state().db.pool.clone();
            let host = pg.host.id.clone();
            async move {
                sqlx::query("SELECT conflicts_seen_at FROM pg_archive_status WHERE host_id = $1")
                    .bind(host)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
                    .try_get::<Option<i64>, _>("conflicts_seen_at")
                    .unwrap()
            }
        };

        record(&pg, &[fact(&id)]).await;
        assert_eq!(seen(&pg).await, None, "[{name}]");

        let mut grown = fact(&id);
        grown.conflicts_total = 2;
        record(&pg, &[grown.clone()]).await;
        let first = seen(&pg).await.expect("noted when it grew");
        sqlx::query("UPDATE pg_archive_status SET conflicts_seen_at = $1 WHERE host_id = $2")
            .bind(first - 1000)
            .bind(&pg.host.id)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();
        record(&pg, &[grown.clone()]).await;
        assert_eq!(seen(&pg).await, Some(first - 1000), "[{name}] same value");

        grown.conflicts_total = 1;
        record(&pg, &[grown.clone()]).await;
        assert_eq!(
            seen(&pg).await,
            Some(first - 1000),
            "[{name}] an agent restart is not growth"
        );
        grown.conflicts_total = 3;
        record(&pg, &[grown]).await;
        assert!(seen(&pg).await.unwrap() > first - 1000, "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_heartbeat_that_grows_the_conflicts_is_written_at_once() {
    for backend in backends() {
        let pg = Pg::start(&backend).await;
        let agent = Fake::connect_with(&pg.ts, &pg.host, &[]).await;
        let id = SYSID.to_string();
        let pool = pg.ts.state().db.pool.clone();
        let heartbeat = |facts: PgArchiveFacts| {
            agent.send(AgentBody::Heartbeat(Heartbeat {
                pg_archive: vec![facts],
                ..Default::default()
            }))
        };

        heartbeat(fact(&id)).await;
        assert!(
            wait_until(Duration::from_secs(10), || async {
                sqlx::query("SELECT 1 FROM pg_archive_status")
                    .fetch_optional(&pool)
                    .await
                    .unwrap()
                    .is_some()
            })
            .await
        );
        let mut grown = fact(&id);
        grown.conflicts_total = 2;
        heartbeat(grown).await;

        assert!(
            wait_until(Duration::from_secs(10), || async {
                sqlx::query("SELECT conflicts_seen_at FROM pg_archive_status")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
                    .try_get::<Option<i64>, _>("conflicts_seen_at")
                    .unwrap()
                    .is_some()
            })
            .await,
            "[{}] the second heartbeat came within the interval of regular writes",
            backend.name()
        );
        drop(agent);
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_archive_facts_do_not_change_the_window() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        pg.base(3, 1, T0).await;
        pg.wal(
            1,
            &[3, 4, 5, 6, 8, 9],
            &[(start_in(3), start_in(3) + 0x200)],
        )
        .await;
        let mut without = pg.window().await;
        assert!(without["archive"].is_null());

        let mut down = fact(&SYSID.to_string());
        down.unavailable_reason = "no login".into();
        down.archive_mode_on = false;
        record(&pg, &[down]).await;
        let mut with = pg.window().await;

        assert!(!with["archive"].is_null(), "[{}]", backend.name());
        with["archive"] = Value::Null;
        without["archive"] = Value::Null;
        assert_eq!(with, without, "[{}]", backend.name());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_cluster_with_only_facts_of_the_agent_is_known() {
    for backend in backends() {
        let pg = Pg::start(&backend).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;

        let window = pg.window().await;

        assert!(
            window["bases"].as_array().unwrap().is_empty(),
            "[{}]",
            backend.name()
        );
        assert_eq!(window["archive"]["command_ok"], true);
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_summary_does_not_grow_with_the_batches() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let name = backend.name();
        pg.base(3, 1, T0).await;
        let mut batches = vec![pg.wal(1, &[3], &[(start_in(3), start_in(3) + 0x200)]).await];
        batches.push(pg.wal(1, &[4], &[]).await);
        let small = pg.stored_summary().await;
        for segno in 5..203 {
            batches.push(pg.wal(1, &[segno], &[]).await);
        }

        let large = pg.stored_summary().await;

        assert!(
            large.len() < small.len() + 256,
            "[{name}] {} bytes for 2 batches, {} for 200",
            small.len(),
            large.len()
        );
        assert!(
            batches.iter().all(|id| !large.contains(id.as_str())),
            "[{name}] the summary names a batch"
        );
        pg.ts.stop().await;
    }
}

/// One stream of a million segment rows in a thousand batches: a new batch costs what the batch
/// is, and the window is computed by its reader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_scales_to_a_million_wal_rows() {
    const BATCHES: i64 = 1000;
    const PER_BATCH: i64 = 1000;
    // the alert tick would compute the window between the measurements
    let ts = TestServer::start_with(&Backend::Sqlite, |c| c.schedule_tick_secs = 0).await;
    let mut pg = Pg::on(ts).await;
    pg.base(3, 1, T0).await;
    pg.wal(1, &[3], &[(start_in(3), start_in(3) + 0x200)]).await;
    let pool = pg.ts.state().db.pool.clone();
    let segs_per_id = i64::try_from(0x1_0000_0000 / SEG).unwrap();
    let rows_of = |sql: &str| {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < {}) {sql}",
            BATCHES - 1
        )))
    };
    rows_of(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, policy_name, job_id, incomplete, errors_total, warnings_total, stats_json, \
         discovered_at, received_at, received_exact, verified_at, verified_by, origin, \
         source_type, source_ref) \
         SELECT printf('%064x', 1000000 + i), $1, $2, 'inserted', $3, '[]', '[]', 'inst', \
         'seeded', 0, 0, 0, $4, $3, $3, 1, $3, 'server', 'schedule', 'postgres-wal', $5 FROM n",
    )
    .bind(&pg.repo)
    .bind(&pg.host.id)
    .bind(T0)
    .bind(STATS)
    .bind(format!("postgres-wal/{SYSID}"))
    .execute(&pool)
    .await
    .unwrap();
    rows_of(
        "INSERT INTO pg_facts (repository_id, snapshot_id, state, verified_at_ms) \
         SELECT $1, printf('%064x', 1000000 + i), 'done', $2 FROM n",
    )
    .bind(&pg.repo)
    .bind(T0 + 86_400_000)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < {}) \
         INSERT INTO pg_wal_files (repository_id, host_id, sysid, snapshot_id, name, kind, tli, \
         segno, size, mtime_ms, digest, page_tli) \
         SELECT $1, $2, $3, printf('%064x', 1000000 + i / {PER_BATCH}), \
         printf('%08X%08X%08X', 1, (4 + i) / {segs_per_id}, (4 + i) % {segs_per_id}), \
         'segment', 1, 4 + i, $4, $5 + i, zeroblob(32), 1 FROM n",
        BATCHES * PER_BATCH - 1
    )))
    .bind(&pg.repo)
    .bind(&pg.host.id)
    .bind(SYSID.to_string())
    .bind(i64::try_from(SEG).unwrap())
    .bind(T0)
    .execute(&pool)
    .await
    .unwrap();

    let started = std::time::Instant::now();
    let window = pg_chain::refresh_window(pg.ts.state(), &pg.repo, &pg.host.id, SYSID)
        .await
        .unwrap();
    let full = started.elapsed();
    assert!(full < Duration::from_secs(120), "the window took {full:?}");
    assert_eq!(
        window.window.bases[0].state,
        lodestore_format::pg_chain::BaseStateKind::Restorable
    );
    let before = pg.computed().await;

    let next = u64::try_from(4 + BATCHES * PER_BATCH).unwrap();
    let started = std::time::Instant::now();
    pg.wal(1, &[next], &[]).await;
    let batch = started.elapsed();

    assert!(batch < Duration::from_secs(2), "a batch took {batch:?}");
    assert_eq!(
        pg.computed().await,
        before,
        "writing a batch computed the window"
    );
    let plan: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN SELECT 1 FROM jobs j WHERE j.snapshot_id = $1 \
         AND j.verify_state = 'failed'",
    )
    .bind("x")
    .fetch_all(&pool)
    .await
    .unwrap()
    .iter()
    .map(|row| row.try_get("detail").unwrap())
    .collect();
    assert!(
        plan.iter().any(|d| d.contains("jobs_snapshot_verify_idx")),
        "{plan:?}"
    );

    let segno = 4 + 500_000;
    let file = walfile_name(1, segno, SEG);
    let started = std::time::Instant::now();
    let held = pg.wal_files(vec![wal_file(&file, digest(1, segno))]).await;
    let conflict_write = started.elapsed();
    assert!(
        conflict_write < Duration::from_secs(2),
        "a batch with a conflict took {conflict_write:?}"
    );
    let rows = conflict_rows(&pool).await;
    let key = (pg.host.id.clone(), SYSID.to_string());
    assert_eq!(rows[&key], (Some(file.clone()), 0));
    let map = pg_chain::digest_conflicts(pg.ts.state()).await.unwrap();
    assert_eq!(map.get(&key), Some(&file));

    let started = std::time::Instant::now();
    drop_batch(&pg.ts, &pg.repo, &held).await;
    let removal = started.elapsed();
    assert!(
        removal < Duration::from_secs(2),
        "the removal took {removal:?}"
    );
    assert_eq!(conflict_rows(&pool).await[&key], (Some(file.clone()), 1));

    let started = std::time::Instant::now();
    pg_chain::recount_conflicts(pg.ts.state(), 16, now_ms())
        .await
        .unwrap();
    let recount = started.elapsed();
    assert!(
        recount < Duration::from_secs(60),
        "the recount took {recount:?}"
    );
    assert_eq!(conflict_rows(&pool).await[&key], (None, 0));

    for (sql, args) in [
        (pg_chain::CONFLICT_CHECK_SQL, 4),
        (pg_chain::CONFLICT_NAME_SQL, 3),
        (pg_chain::CONFLICT_RECOUNT_SQL, 2),
    ] {
        let mut query = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")));
        for _ in 0..args {
            query = query.bind("x");
        }
        let plan: Vec<String> = query
            .fetch_all(&pool)
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get("detail").unwrap())
            .collect();
        assert!(
            plan.iter()
                .any(|d| d.contains("SEARCH") && d.contains("pg_wal_files_conflict_idx")),
            "{sql}: {plan:?}"
        );
    }
    let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
        "EXPLAIN QUERY PLAN {}",
        pg_chain::SNAPSHOT_CLUSTERS_SQL
    )))
    .bind("x")
    .bind("y")
    .fetch_all(&pool)
    .await
    .unwrap()
    .iter()
    .map(|row| row.try_get("detail").unwrap())
    .collect();
    assert!(
        plan.iter()
            .any(|d| d.contains("SEARCH") && d.contains("snapshot_id=?")),
        "the clusters of a removed snapshot: {plan:?}"
    );
    for table in [
        "pg_wal_files",
        "pg_timelines",
        "pg_backup_ends",
        "pg_base_backups",
    ] {
        let plan = query_plan(&pool, &pg_chain::touch_streams_sql(), 2).await;
        let search = format!("SEARCH {table} ");
        assert!(
            plan.iter()
                .any(|d| d.starts_with(&search) && d.contains("snapshot_id=?")),
            "the streams of a removed snapshot in {table}: {plan:?}"
        );
    }

    // The batches of the stream, as the boundary of retention reads them.
    let started = std::time::Instant::now();
    let batches = wal_retention::wal_batches(pg.ts.state(), &pg.repo, &pg.host.id, SYSID)
        .await
        .unwrap();
    let listed = started.elapsed();
    // the bulk ones, the one of segment 3, the one written after them and the removed one, whose
    // snapshot stays and reads as a batch without facts
    assert_eq!(batches.len(), usize::try_from(BATCHES).unwrap() + 3);
    let without_facts: Vec<&str> = batches
        .iter()
        .filter(|b| b.last_segno.is_none())
        .map(|b| b.id.as_str())
        .collect();
    assert_eq!(without_facts, [held.as_str()]);
    assert_eq!(
        batches.iter().filter_map(|b| b.last_segno).max(),
        Some(next)
    );
    let first = format!("{:064x}", 1_000_000);
    let oldest = batches.iter().find(|b| b.id == first).unwrap();
    assert_eq!(
        oldest.last_segno,
        Some(4 + u64::try_from(PER_BATCH).unwrap() - 1)
    );
    let plan = query_plan(&pool, wal_retention::WAL_BATCHES_SQL, 3).await;
    assert!(
        plan.iter()
            .any(|d| d.starts_with("SEARCH pg_wal_files ") && d.contains("pg_wal_files_stream_idx"))
            && !plan.iter().any(|d| d.starts_with("SCAN pg_wal_files")),
        "the batches of a stream: {plan:?}"
    );
    // one row of each batch, found by the snapshot
    let plan = query_plan(&pool, wal_retention::WAL_SIZES_SQL, 3).await;
    assert!(
        plan.iter()
            .any(|d| d.starts_with("SEARCH f ") && d.contains("snapshot_id=?"))
            && !plan.iter().any(|d| d.starts_with("SCAN f")),
        "the segment sizes of a stream: {plan:?}"
    );

    let started = std::time::Instant::now();
    drop_batch(&pg.ts, &pg.repo, &first).await;
    let ordinary = started.elapsed();
    println!(
        "window of a million rows: {full:?}; one more batch: {batch:?}; a batch with a \
         conflict: {conflict_write:?}; its removal: {removal:?}; the recount: {recount:?}; \
         the batches of the stream: {listed:?}; the removal of an ordinary batch: {ordinary:?}"
    );
    pg.ts.stop().await;
}

/// The steps SQLite plans for `sql` with `args` parameters.
async fn query_plan(pool: &sqlx::AnyPool, sql: &str, args: usize) -> Vec<String> {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")));
    for _ in 0..args {
        query = query.bind("x");
    }
    query
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get("detail").unwrap())
        .collect()
}

/// What the alert pass used to compute from every WAL file: the least file name that each
/// cluster holds with two contents. The least is taken in SQL, in the collation of the database.
async fn full_scan_conflicts(pool: &sqlx::AnyPool) -> BTreeMap<(String, String), String> {
    sqlx::query(
        "SELECT c.host_id, c.sysid, MIN(c.name) AS name FROM (SELECT host_id, sysid, name \
         FROM pg_wal_files GROUP BY host_id, sysid, name HAVING COUNT(DISTINCT digest) > 1) c \
         GROUP BY c.host_id, c.sysid",
    )
    .fetch_all(pool)
    .await
    .unwrap()
    .iter()
    .map(|r| {
        (
            (r.try_get("host_id").unwrap(), r.try_get("sysid").unwrap()),
            r.try_get("name").unwrap(),
        )
    })
    .collect()
}

/// Every row of `pg_wal_conflicts`: (host, sysid) → (name, dirty).
async fn conflict_rows(pool: &sqlx::AnyPool) -> BTreeMap<(String, String), (Option<String>, i64)> {
    sqlx::query("SELECT host_id, sysid, name, dirty FROM pg_wal_conflicts")
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|r| {
            (
                (r.try_get("host_id").unwrap(), r.try_get("sysid").unwrap()),
                (r.try_get("name").unwrap(), r.try_get("dirty").unwrap()),
            )
        })
        .collect()
}

async fn drop_batch(ts: &TestServer, repo: &str, id: &str) {
    let mut tx = ts.state().db.pool.begin().await.unwrap();
    pg_chain::drop_facts(&mut tx, repo, id).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_migration_0054_computes_the_conflicts() {
    for backend in backends() {
        let name = backend.name();
        let dir = tempfile::tempdir().unwrap();
        let (url, mut migrator) = match &backend {
            Backend::Sqlite => (
                format!("sqlite://{}/old.db?mode=rwc", dir.path().display()),
                sqlx::migrate!("./migrations/sqlite"),
            ),
            Backend::Postgres(admin) => (
                common::create_postgres_database(admin).await,
                sqlx::migrate!("./migrations/postgres"),
            ),
        };
        sqlx::any::install_default_drivers();
        let pool = sqlx::AnyPool::connect(&url).await.unwrap();
        let all = migrator.migrations.clone();
        migrator.migrations = all
            .iter()
            .filter(|m| m.version < 54)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        migrator.run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO secrets (id, kind, format, nonce, ciphertext, created_at) \
             VALUES ('sec', 'master', 1, $1, $1, 0)",
        )
        .bind(vec![7u8; 32])
        .execute(&pool)
        .await
        .unwrap();
        for repo in ["r", "s"] {
            sqlx::query(
                "INSERT INTO repositories (id, name, backend, location_json, format_repo_id, \
                 config_hash, master_secret_id, created_at) \
                 VALUES ($1, $1, 'local', '{}', $2, $2, 'sec', 0)",
            )
            .bind(repo)
            .bind(vec![7u8; 32])
            .execute(&pool)
            .await
            .unwrap();
        }
        let seg = |segno| walfile_name(1, segno, SEG);
        let rows = [
            ("r", "1", "a", seg(3), 1u8),
            ("r", "1", "b", seg(3), 2),
            ("r", "1", "a", seg(2), 1),
            ("r", "1", "b", seg(2), 2),
            ("r", "1", "a", seg(4), 1),
            ("r", "2", "c", seg(5), 1),
            ("s", "2", "d", seg(5), 2),
            ("r", "3", "e", "00000002.history".to_owned(), 1),
            ("r", "3", "f", "00000002.history".to_owned(), 2),
            ("r", "4", "g", seg(6), 1),
            ("s", "4", "h", seg(6), 1),
        ];
        for (repo, sysid, snapshot, file, byte) in &rows {
            sqlx::query(
                "INSERT INTO pg_wal_files (repository_id, host_id, sysid, snapshot_id, name, kind, \
                 tli, segno, size, mtime_ms, digest) \
                 VALUES ($1, 'h', $2, $3, $4, 'segment', 1, 3, 16, 0, $5)",
            )
            .bind(*repo)
            .bind(*sysid)
            .bind(*snapshot)
            .bind(file)
            .bind(vec![*byte; 32])
            .execute(&pool)
            .await
            .unwrap();
        }
        migrator.migrations = all;
        migrator.run(&pool).await.unwrap();

        let want = full_scan_conflicts(&pool).await;
        assert_eq!(
            want.values().cloned().collect::<Vec<_>>(),
            [seg(2), seg(5), "00000002.history".to_owned()],
            "[{name}] the oracle"
        );
        let got = conflict_rows(&pool).await;
        assert_eq!(
            got.keys().map(|(_, s)| s.as_str()).collect::<Vec<_>>(),
            ["1", "2", "3", "4"],
            "[{name}] one row per cluster"
        );
        for (key, (stored, dirty)) in &got {
            assert_eq!(stored.as_ref(), want.get(key), "[{name}] {key:?}");
            assert_eq!(*dirty, 0, "[{name}] {key:?}");
        }
        pool.close().await;
    }
}

const NAMES: [&str; 6] = [
    "000000010000000000000003",
    "000000010000000000000004",
    "000000010000000000000005",
    "000000010000000000000006.partial",
    "00000002.history",
    "000000010000000000000003.00000028.backup",
];

#[derive(Debug, Clone)]
struct Batch {
    repo: usize,
    host: usize,
    sysid: usize,
    files: Vec<(usize, u8)>,
}

#[derive(Debug, Clone)]
enum Op {
    Store(Batch),
    Restore {
        pick: usize,
        files: Vec<(usize, u8)>,
    },
    Drop {
        pick: usize,
    },
    Recount {
        checks: usize,
    },
    /// Removals between the read and the write of a recount: one batch, or with `pack` every
    /// batch of the cluster that holds a name of it, in one transaction.
    Race {
        pick: usize,
        pack: bool,
    },
}

#[derive(Debug, Clone)]
struct ConflictCase {
    seeded: Vec<Batch>,
    ops: Vec<Op>,
}

#[derive(Debug, Default)]
struct ConflictCoverage {
    cross_repo: u32,
    cleared_by_drop: u32,
    cleared_by_restore: u32,
    kept_after_drop: u32,
    min_moves: u32,
    history_name: u32,
    backup_name: u32,
    two_clusters: u32,
    dirty_seen: u32,
    seeded: u32,
    race_stored: u32,
    race_missed: u32,
    pack_raced: u32,
}

fn files_strategy() -> impl proptest::strategy::Strategy<Value = Vec<(usize, u8)>> {
    proptest::collection::vec((0..NAMES.len(), 1u8..=3), 1..4)
}

fn batch_strategy() -> impl proptest::strategy::Strategy<Value = Batch> {
    use proptest::prelude::*;
    (0..2usize, 0..2usize, 0..2usize, files_strategy()).prop_map(|(repo, host, sysid, files)| {
        Batch {
            repo,
            host,
            sysid,
            files,
        }
    })
}

fn conflict_case_strategy() -> impl proptest::strategy::Strategy<Value = ConflictCase> {
    use proptest::prelude::*;
    let op = prop_oneof![
        4 => batch_strategy().prop_map(Op::Store),
        2 => (any::<usize>(), files_strategy()).prop_map(|(pick, files)| Op::Restore { pick, files }),
        2 => any::<usize>().prop_map(|pick| Op::Drop { pick }),
        2 => (0..=2usize).prop_map(|checks| Op::Recount { checks }),
        2 => (any::<usize>(), any::<bool>()).prop_map(|(pick, pack)| Op::Race { pick, pack }),
    ];
    (
        prop_oneof![
            Just(Vec::new()),
            proptest::collection::vec(batch_strategy(), 1..5),
        ],
        proptest::collection::vec(op, 1..15),
    )
        .prop_map(|(seeded, ops)| ConflictCase { seeded, ops })
}

fn fixed_conflict_cases() -> Vec<ConflictCase> {
    let batch = |repo, host, sysid, files: &[(usize, u8)]| Batch {
        repo,
        host,
        sysid,
        files: files.to_vec(),
    };
    let store = |repo, files: &[(usize, u8)]| Op::Store(batch(repo, 0, 0, files));
    vec![
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![store(0, &[(1, 1)]), store(1, &[(1, 2)])],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(1, 1)]),
                store(0, &[(1, 2)]),
                Op::Drop { pick: 1 },
                Op::Recount { checks: 1 },
            ],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(1, 1)]),
                store(0, &[(1, 2)]),
                Op::Restore {
                    pick: 1,
                    files: vec![(1, 1)],
                },
            ],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(1, 1)]),
                store(0, &[(1, 2)]),
                store(1, &[(1, 3)]),
                Op::Drop { pick: 1 },
            ],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(2, 1)]),
                store(0, &[(2, 2)]),
                store(0, &[(0, 1)]),
                store(1, &[(0, 2)]),
                Op::Drop { pick: 3 },
                Op::Recount { checks: 0 },
                Op::Recount { checks: 2 },
            ],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![store(0, &[(4, 1), (5, 1)]), store(1, &[(4, 2), (5, 2)])],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![store(0, &[(4, 1), (1, 1)]), store(1, &[(4, 2)])],
        },
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(5, 1)]),
                store(0, &[(5, 3)]),
                Op::Store(batch(1, 1, 1, &[(3, 1)])),
                Op::Store(batch(0, 1, 1, &[(3, 2)])),
            ],
        },
        // A marked cluster: a removal of an unrelated batch does not defeat its recount.
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(0, 1)]),
                store(0, &[(0, 2)]),
                store(0, &[(2, 1)]),
                Op::Drop { pick: 1 },
                Op::Race {
                    pick: 1,
                    pack: false,
                },
            ],
        },
        // Both copies of the name a recount found leave in one transaction.
        ConflictCase {
            seeded: Vec::new(),
            ops: vec![
                store(0, &[(0, 1)]),
                store(0, &[(0, 2)]),
                store(0, &[(1, 1)]),
                store(1, &[(1, 2)]),
                Op::Drop { pick: 1 },
                Op::Race {
                    pick: 1,
                    pack: true,
                },
            ],
        },
        ConflictCase {
            seeded: vec![
                batch(0, 0, 0, &[(0, 1), (1, 1)]),
                batch(1, 0, 0, &[(0, 2)]),
                batch(0, 1, 0, &[(2, 1)]),
            ],
            ops: vec![
                Op::Drop { pick: 1 },
                store(1, &[(1, 3)]),
                Op::Recount { checks: 2 },
            ],
        },
    ]
}

struct ConflictEnv {
    ts: TestServer,
    repos: [String; 2],
    hosts: [String; 2],
    next: u64,
}

const SYSIDS: [u64; 2] = [SYSID, SYSID + 1];

impl ConflictEnv {
    async fn start(backend: &Backend) -> ConflictEnv {
        let mut pg = Pg::start(backend).await;
        let api = pg.ts.api().await;
        let second = pg.ts.create_local_repository("second").await;
        let other = enroll(&pg.ts, &api, &pg.repo, "db2").await;
        // the alert loop recounts conflicts too
        pg.ts.halt().await;
        ConflictEnv {
            hosts: [pg.host.id.clone(), other.id.clone()],
            repos: [pg.repo.clone(), second],
            ts: pg.ts,
            next: 0,
        }
    }

    fn pool(&self) -> &sqlx::AnyPool {
        &self.ts.state().db.pool
    }

    fn files(&self, files: &[(usize, u8)]) -> Vec<WalFile> {
        let mut seen = std::collections::HashSet::new();
        files
            .iter()
            .filter(|(name, _)| seen.insert(*name))
            .map(|&(name, byte)| wal_file(NAMES[name], [byte; 32]))
            .collect()
    }

    async fn reset(&self) {
        for table in [
            "pg_wal_files",
            "pg_timelines",
            "pg_backup_ends",
            "pg_facts",
            "pg_windows",
            "pg_streams",
            "pg_wal_conflicts",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
                .execute(self.pool())
                .await
                .unwrap();
        }
    }

    /// Raw rows and the state the migration computes from them, through the oracle.
    async fn seed(&mut self, batches: &[Batch], live: &mut Vec<(Batch, String)>) {
        for b in batches {
            self.next += 1;
            let id = format!("{:064x}", self.next + 0xc000_0000);
            for file in self.files(&b.files) {
                sqlx::query(
                    "INSERT INTO pg_wal_files (repository_id, host_id, sysid, snapshot_id, name, \
                     kind, tli, segno, size, mtime_ms, digest, page_tli) \
                     VALUES ($1, $2, $3, $4, $5, 'segment', 1, NULL, 16, 0, $6, NULL)",
                )
                .bind(&self.repos[b.repo])
                .bind(&self.hosts[b.host])
                .bind(SYSIDS[b.sysid].to_string())
                .bind(&id)
                .bind(&file.name)
                .bind(file.digest.to_vec())
                .execute(self.pool())
                .await
                .unwrap();
            }
            live.push((b.clone(), id));
        }
        sqlx::query(
            "INSERT INTO pg_wal_conflicts (host_id, sysid, name, dirty, seq, checked_at) \
             SELECT host_id, sysid, NULL, 0, 0, 0 FROM pg_wal_files GROUP BY host_id, sysid",
        )
        .execute(self.pool())
        .await
        .unwrap();
        for ((host, sysid), name) in full_scan_conflicts(self.pool()).await {
            sqlx::query("UPDATE pg_wal_conflicts SET name = $1 WHERE host_id = $2 AND sysid = $3")
                .bind(name)
                .bind(host)
                .bind(sysid)
                .execute(self.pool())
                .await
                .unwrap();
        }
    }

    async fn store(&mut self, b: &Batch, id: Option<&str>) -> String {
        let id = id.map_or_else(
            || {
                self.next += 1;
                format!("{:064x}", self.next + 0xc000_0000)
            },
            str::to_owned,
        );
        let files = self.files(&b.files);
        let (repo, host, sysid) = (&self.repos[b.repo], &self.hosts[b.host], SYSIDS[b.sysid]);
        let derived = Derived::Wal(WalFacts {
            sysid,
            files,
            histories: Vec::new(),
            backups: Vec::new(),
        });
        pg_chain::store_facts(self.ts.state(), repo, host, &id, T0, &derived)
            .await
            .unwrap();
        id
    }

    /// No conflict of the full scan is missing, and an unmarked cluster names exactly what the
    /// full scan names.
    async fn check(&self, step: &str) -> Result<(), String> {
        let want = full_scan_conflicts(self.pool()).await;
        let map = pg_chain::digest_conflicts(self.ts.state()).await.unwrap();
        for key in want.keys() {
            if !map.contains_key(key) {
                return Err(format!(
                    "{step}: a conflict of {key:?} is missing: {want:?}"
                ));
            }
        }
        for (key, (_, dirty)) in conflict_rows(self.pool()).await {
            if dirty == 0 && map.get(&key) != want.get(&key) {
                return Err(format!(
                    "{step}: unmarked {key:?} reads {:?}, the full scan {:?}",
                    map.get(&key),
                    want.get(&key)
                ));
            }
        }
        Ok(())
    }

    async fn play(
        &mut self,
        case: &ConflictCase,
        coverage: &RefCell<ConflictCoverage>,
    ) -> Result<(), String> {
        self.reset().await;
        let mut live: Vec<(Batch, String)> = Vec::new();
        if !case.seeded.is_empty() {
            coverage.borrow_mut().seeded += 1;
            self.seed(&case.seeded, &mut live).await;
        }
        self.check("seed").await?;
        for (n, op) in case.ops.iter().enumerate() {
            let before = full_scan_conflicts(self.pool()).await;
            let mut touched = None;
            match op {
                Op::Store(b) => {
                    let id = self.store(b, None).await;
                    live.push((b.clone(), id));
                }
                Op::Restore { pick, files } if !live.is_empty() => {
                    let i = pick % live.len();
                    let b = Batch {
                        files: files.clone(),
                        ..live[i].0.clone()
                    };
                    let id = live[i].1.clone();
                    self.store(&b, Some(&id)).await;
                    touched = Some(("restore", b.host, b.sysid));
                    live[i].0 = b;
                }
                Op::Drop { pick } if !live.is_empty() => {
                    let (b, id) = live.remove(pick % live.len());
                    drop_batch(&self.ts, &self.repos[b.repo], &id).await;
                    touched = Some(("drop", b.host, b.sysid));
                }
                Op::Recount { checks } => {
                    pg_chain::recount_conflicts(self.ts.state(), *checks, now_ms())
                        .await
                        .unwrap();
                }
                Op::Race { pick, pack } if !live.is_empty() => {
                    let state = self.ts.state();
                    let mut counted = Vec::new();
                    for check in pg_chain::conflicts_to_check(state, 16).await.unwrap() {
                        let name = pg_chain::count_conflict(state, &check).await.unwrap();
                        counted.push((check, name));
                    }
                    let i = pick % live.len();
                    let victim = live[i].0.clone();
                    let name = victim.files[0].0;
                    let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut live)
                        .into_iter()
                        .enumerate()
                        .partition(|(n, (b, _))| {
                            if *pack {
                                (b.host, b.sysid) == (victim.host, victim.sysid)
                                    && b.files.iter().any(|f| f.0 == name)
                            } else {
                                *n == i
                            }
                        });
                    live = kept.into_iter().map(|(_, b)| b).collect();
                    let mut tx = self.pool().begin().await.unwrap();
                    for (_, (b, id)) in &gone {
                        pg_chain::drop_facts(&mut tx, &self.repos[b.repo], id)
                            .await
                            .unwrap();
                    }
                    tx.commit().await.unwrap();
                    if !counted.is_empty() && gone.len() > 1 {
                        coverage.borrow_mut().pack_raced += 1;
                    }
                    for (check, name) in counted {
                        let stored =
                            pg_chain::store_conflict(state, &check, name.as_deref(), now_ms())
                                .await
                                .unwrap();
                        let mut seen = coverage.borrow_mut();
                        if stored {
                            seen.race_stored += 1;
                        } else {
                            seen.race_missed += 1;
                        }
                    }
                }
                Op::Restore { .. } | Op::Drop { .. } | Op::Race { .. } => {}
            }
            self.check(&format!("op {n} {op:?}")).await?;
            let after = full_scan_conflicts(self.pool()).await;
            let dirty = conflict_rows(self.pool())
                .await
                .values()
                .any(|(_, d)| *d == 1);
            let cross = sqlx::query(
                "SELECT host_id FROM pg_wal_files GROUP BY host_id, sysid, name \
                 HAVING COUNT(DISTINCT digest) > 1 AND COUNT(DISTINCT repository_id) > 1 LIMIT 1",
            )
            .fetch_optional(self.pool())
            .await
            .unwrap()
            .is_some();
            let mut seen = coverage.borrow_mut();
            if let Some((kind, host, sysid)) = touched {
                let key = (self.hosts[host].clone(), SYSIDS[sysid].to_string());
                match (before.get(&key), after.get(&key), kind) {
                    (Some(_), None, "drop") => seen.cleared_by_drop += 1,
                    (Some(_), None, _) => seen.cleared_by_restore += 1,
                    (Some(a), Some(b), "drop") if a == b => seen.kept_after_drop += 1,
                    _ => {}
                }
            }
            if before
                .iter()
                .any(|(k, a)| after.get(k).is_some_and(|b| a != b))
            {
                seen.min_moves += 1;
            }
            if after.values().any(|n| n.ends_with(".history")) {
                seen.history_name += 1;
            }
            if after.values().any(|n| n.ends_with(".backup")) {
                seen.backup_name += 1;
            }
            if after.len() >= 2 {
                seen.two_clusters += 1;
            }
            if dirty {
                seen.dirty_seen += 1;
            }
            if cross {
                seen.cross_repo += 1;
            }
        }
        for _ in 0..3 {
            pg_chain::recount_conflicts(self.ts.state(), 16, now_ms())
                .await
                .unwrap();
        }
        let want = full_scan_conflicts(self.pool()).await;
        let rows = conflict_rows(self.pool()).await;
        if rows.values().any(|(_, dirty)| *dirty != 0) {
            return Err(format!("marked after three recounts: {rows:?}"));
        }
        let map: BTreeMap<_, _> = pg_chain::digest_conflicts(self.ts.state())
            .await
            .unwrap()
            .into_iter()
            .collect();
        if map != want {
            return Err(format!(
                "after the recounts {map:?}, the full scan {want:?}"
            ));
        }
        refresh_windows(self.ts.state(), now_ms()).await.unwrap();
        let inputs = lodestore_server::alerts::inputs::gather(self.ts.state(), now_ms())
            .await
            .unwrap();
        for c in &inputs.chains {
            let key = (c.host_id.clone(), c.sysid.clone());
            if c.digest_conflict.as_ref() != want.get(&key) {
                return Err(format!(
                    "gather {key:?}: {:?}, the full scan {:?}",
                    c.digest_conflict,
                    want.get(&key)
                ));
            }
        }
        Ok(())
    }
}

fn multi_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn pg_window_digest_conflicts_agree_with_a_full_scan() {
    use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestRunner};
    let rt = multi_thread();
    for backend in backends() {
        let started = std::time::Instant::now();
        let coverage = RefCell::new(ConflictCoverage::default());
        let env = RefCell::new(rt.block_on(ConflictEnv::start(&backend)));
        let fixed = fixed_conflict_cases();
        for (n, case) in fixed.iter().enumerate() {
            if let Err(e) = rt.block_on(env.borrow_mut().play(case, &coverage)) {
                panic!("[{}] fixed case {}: {e}\n{case:#?}", backend.name(), n + 1);
            }
        }
        let mut runner = TestRunner::new(ProptestConfig {
            cases: 24,
            failure_persistence: None,
            max_shrink_iters: 64,
            ..ProptestConfig::default()
        });
        if let Err(e) = runner.run(&conflict_case_strategy(), |case| {
            rt.block_on(env.borrow_mut().play(&case, &coverage))
                .map_err(|e| TestCaseError::fail(format!("[{}] {e}", backend.name())))
        }) {
            panic!("{e}");
        }
        let seen = coverage.into_inner();
        println!(
            "[{}] {} fixed + 24 generated cases in {:?}: {seen:?}",
            backend.name(),
            fixed.len(),
            started.elapsed()
        );
        for (class, count) in [
            ("cross_repo", seen.cross_repo),
            ("cleared_by_drop", seen.cleared_by_drop),
            ("cleared_by_restore", seen.cleared_by_restore),
            ("kept_after_drop", seen.kept_after_drop),
            ("min_moves", seen.min_moves),
            ("history_name", seen.history_name),
            ("backup_name", seen.backup_name),
            ("two_clusters", seen.two_clusters),
            ("dirty_seen", seen.dirty_seen),
            ("seeded", seen.seeded),
            ("race_stored", seen.race_stored),
            ("race_missed", seen.race_missed),
            ("pack_raced", seen.pack_raced),
        ] {
            assert!(count >= 1, "[{}] no case covered {class}", backend.name());
        }
        rt.block_on(env.into_inner().ts.stop());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_conflict_recount_interleavings() {
    for backend in backends() {
        let name = backend.name();
        let env = ConflictEnv::start(&backend).await;
        let state = env.ts.state();
        let pool = env.pool().clone();
        let host = env.hosts[0].clone();
        let seg = |segno| walfile_name(1, segno, SEG);
        let mark = |sysid: u64| {
            let (pool, host) = (pool.clone(), host.clone());
            async move {
                sqlx::query(
                    "UPDATE pg_wal_conflicts SET dirty = 1 WHERE host_id = $1 AND sysid = $2",
                )
                .bind(host)
                .bind(sysid.to_string())
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        let batch = |repo: usize, sysid: u64, id: &str, file: WalFile| {
            let (ts, repo, host, id) = (
                &env.ts,
                env.repos[repo].clone(),
                host.clone(),
                id.to_owned(),
            );
            async move { wal_batch(ts, &repo, &host, (sysid, &id), vec![file]).await }
        };
        let id = |n: u64| format!("{:064x}", n + 0xd000_0000);

        // (a) A conflict written while a recount that found none was in flight.
        let a = SYSID + 10;
        batch(0, a, &id(1), wal_file(&seg(4), [1; 32])).await;
        mark(a).await;
        let checks = pg_chain::conflicts_to_check(state, 16).await.unwrap();
        assert_eq!(checks.len(), 1, "[{name}] (a)");
        assert_eq!(
            pg_chain::count_conflict(state, &checks[0]).await.unwrap(),
            None
        );
        batch(1, a, &id(2), wal_file(&seg(4), [2; 32])).await;
        assert!(
            !pg_chain::store_conflict(state, &checks[0], None, now_ms())
                .await
                .unwrap(),
            "[{name}] (a) a recount older than the write is not stored"
        );
        let map = pg_chain::digest_conflicts(state).await.unwrap();
        assert_eq!(
            map.get(&(host.clone(), a.to_string())),
            Some(&seg(4)),
            "[{name}] (a)"
        );
        pg_chain::recount_conflicts(state, 16, now_ms())
            .await
            .unwrap();

        // (b) A removal that clears the conflict a recount in flight found.
        let b = SYSID + 11;
        batch(0, b, &id(3), wal_file(&seg(5), [1; 32])).await;
        batch(0, b, &id(4), wal_file(&seg(5), [2; 32])).await;
        mark(b).await;
        let checks = pg_chain::conflicts_to_check(state, 16).await.unwrap();
        assert_eq!(checks.len(), 1, "[{name}] (b)");
        let found = pg_chain::count_conflict(state, &checks[0]).await.unwrap();
        assert_eq!(found, Some(seg(5)), "[{name}] (b)");
        drop_batch(&env.ts, &env.repos[0], &id(4)).await;
        assert!(
            !pg_chain::store_conflict(state, &checks[0], found.as_deref(), now_ms())
                .await
                .unwrap(),
            "[{name}] (b) a recount older than the removal is not stored"
        );
        pg_chain::recount_conflicts(state, 16, now_ms())
            .await
            .unwrap();
        let map = pg_chain::digest_conflicts(state).await.unwrap();
        assert!(
            !map.contains_key(&(host.clone(), b.to_string())),
            "[{name}] (b) {map:?}"
        );

        // (c) A writer of another repository waits for the lock of the cluster.
        let c = SYSID + 12;
        let source = format!("postgres-wal/{c}");
        snapshot_row(&env.ts, &env.repos[1], &host, &id(6), &source, T0).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO pg_wal_conflicts (host_id, sysid, name, dirty, seq, checked_at) \
             VALUES ($1, $2, NULL, 0, 0, 0) ON CONFLICT (host_id, sysid) \
             DO UPDATE SET seq = pg_wal_conflicts.seq",
        )
        .bind(&host)
        .bind(c.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pg_wal_files (repository_id, host_id, sysid, snapshot_id, name, kind, \
             tli, segno, size, mtime_ms, digest, page_tli) \
             VALUES ($1, $2, $3, $4, $5, 'segment', 1, 6, 16, 0, $6, 1)",
        )
        .bind(&env.repos[0])
        .bind(&host)
        .bind(c.to_string())
        .bind(id(5))
        .bind(seg(6))
        .bind(vec![1u8; 32])
        .execute(&mut *tx)
        .await
        .unwrap();
        let writer = {
            let (state, repo, host, snapshot) =
                (state.clone(), env.repos[1].clone(), host.clone(), id(6));
            tokio::spawn(async move {
                let derived = Derived::Wal(WalFacts {
                    sysid: c,
                    files: vec![wal_file(&seg(6), [2; 32])],
                    histories: Vec::new(),
                    backups: Vec::new(),
                });
                pg_chain::store_facts(&state, &repo, &host, &snapshot, T0, &derived).await
            })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !writer.is_finished(),
            "[{name}] (c) the writer did not wait for the cluster"
        );
        tx.commit().await.unwrap();
        writer.await.unwrap().unwrap();
        let map = pg_chain::digest_conflicts(state).await.unwrap();
        assert_eq!(
            map.get(&(host.clone(), c.to_string())),
            Some(&seg(6)),
            "[{name}] (c)"
        );

        // (d) A cluster whose recount misses does not keep its turn.
        let (d1, d2) = (SYSID + 13, SYSID + 14);
        batch(0, d1, &id(7), wal_file(&seg(7), [1; 32])).await;
        batch(0, d2, &id(8), wal_file(&seg(7), [1; 32])).await;
        mark(d1).await;
        mark(d2).await;
        let first = pg_chain::conflicts_to_check(state, 1).await.unwrap();
        assert_eq!(first[0].sysid, d1.to_string(), "[{name}] (d)");
        sqlx::query("UPDATE pg_wal_conflicts SET seq = seq + 1 WHERE host_id = $1 AND sysid = $2")
            .bind(&host)
            .bind(d1.to_string())
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !pg_chain::store_conflict(state, &first[0], None, now_ms())
                .await
                .unwrap(),
            "[{name}] (d)"
        );
        let next = pg_chain::conflicts_to_check(state, 1).await.unwrap();
        assert_eq!(
            next[0].sysid,
            d2.to_string(),
            "[{name}] (d) the missed cluster went to the back"
        );
        env.ts.stop().await;
    }
}

/// A marked cluster under steady removals: the recount ends, so a conflict that no longer holds
/// is not reported for as long as batches keep leaving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_recount_ends_while_batches_are_removed() {
    for backend in backends() {
        let name = backend.name();
        let mut pg = Pg::start(&backend).await;
        // the alert loop recounts conflicts too
        pg.ts.halt().await;
        let seg = |segno| walfile_name(1, segno, SEG);
        let key = (pg.host.id.clone(), SYSID.to_string());

        pg.wal_files(vec![wal_file(&seg(5), [1; 32])]).await;
        let copy = pg.wal_files(vec![wal_file(&seg(5), [2; 32])]).await;
        drop_batch(&pg.ts, &pg.repo, &copy).await;
        // a segment uploaded twice with the same contents: removing one copy changes nothing
        pg.wal_files(vec![wal_file(&seg(6), [1; 32])]).await;
        let mut leaving = Vec::new();
        for segno in 6..26 {
            leaving.push(pg.wal_files(vec![wal_file(&seg(segno), [1; 32])]).await);
        }

        let state = pg.ts.state();
        let pool = &state.db.pool;
        assert_eq!(
            conflict_rows(pool).await[&key],
            (Some(seg(5)), 1),
            "[{name}]"
        );
        let checks = pg_chain::conflicts_to_check(state, 16).await.unwrap();
        assert_eq!(checks.len(), 1, "[{name}]");
        let found = pg_chain::count_conflict(state, &checks[0]).await.unwrap();
        assert_eq!(found, None, "[{name}]");
        for id in &leaving {
            drop_batch(&pg.ts, &pg.repo, id).await;
        }
        assert!(
            pg_chain::store_conflict(state, &checks[0], None, now_ms())
                .await
                .unwrap(),
            "[{name}] removals that touch no conflict defeated the recount"
        );
        assert_eq!(conflict_rows(pool).await[&key], (None, 0), "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_window_a_drop_marks_clusters_written_after_it_read_them() {
    for backend in backends() {
        let name = backend.name();
        let env = ConflictEnv::start(&backend).await;
        let state = env.ts.state();
        let host = env.hosts[0].clone();
        let sysid = SYSID + 20;
        let seg = walfile_name(1, 7, SEG);
        let id = |n: u64| format!("{:064x}", n + 0xe000_0000);
        wal_batch(
            &env.ts,
            &env.repos[0],
            &host,
            (sysid, &id(1)),
            vec![wal_file(&seg, [1; 32])],
        )
        .await;
        wal_batch(
            &env.ts,
            &env.repos[0],
            &host,
            (sysid, &id(2)),
            vec![wal_file(&seg, [2; 32])],
        )
        .await;
        let key = (host.clone(), sysid.to_string());
        assert_eq!(
            pg_chain::digest_conflicts(state).await.unwrap().get(&key),
            Some(&seg)
        );

        // The list a drop read before a writer of the snapshot committed: no cluster.
        let mut tx = env.pool().begin().await.unwrap();
        pg_chain::drop_facts_locked(&mut tx, &env.repos[0], &id(2), Vec::new())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        pg_chain::recount_conflicts(state, 16, now_ms())
            .await
            .unwrap();

        assert!(
            !full_scan_conflicts(env.pool()).await.contains_key(&key),
            "[{name}]"
        );
        assert!(
            !pg_chain::digest_conflicts(state)
                .await
                .unwrap()
                .contains_key(&key),
            "[{name}] a conflict the drop removed is not reported"
        );
    }
}
