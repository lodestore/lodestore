//! The recovery window of a PostgreSQL stream as the API shows it, the summary it is read from,
//! and the archive facts an agent reports. The facts of the chain are written the way the
//! verification writes them, without a bucket: the window reads rows, never objects.

use crate::common::{self, Backend, TestServer, backends, bearer_client, wait_until};
use crate::guest_restore::enroll;

use std::time::Duration;

use common::fake_agent::{Fake, Host};
use lodestore_format::pg_physical::{HistoryEntry, Lsn, walfile_name};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::{Heartbeat, PgArchiveFacts};
use lodestore_server::catalog::pg_chain::{
    self, BackupRow, BaseFacts, Derived, FileKind, HistoryRow, WalFacts, WalFile,
};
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
    let source_type = source_ref.split('/').next().unwrap_or("files");
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, policy_name, job_id, incomplete, errors_total, warnings_total, stats_json, \
         discovered_at, received_at, received_exact, verified_at, verified_by, origin, \
         source_type, source_ref) \
         VALUES ($1, $2, $3, 'inserted', $4, '[]', '[]', 'inst', 'seeded', 0, 0, 0, $5, $4, $4, \
         1, $4, 'server', 'schedule', $6, $7)",
    )
    .bind(id)
    .bind(repo)
    .bind(host)
    .bind(at_ms)
    .bind(STATS)
    .bind(source_type)
    .bind(source_ref)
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
        (FileKind::Backup, None)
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
        page_tli: segno.map(|_| tli),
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
        let ts = TestServer::start(backend).await;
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

    /// A WAL batch of `files` in the cluster of the stream.
    pub async fn wal_files(&mut self, files: Vec<WalFile>) -> String {
        let id = self.fresh_id();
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

    async fn computed(&self) -> (i64, i64) {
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

fn fact(server_id: &str) -> PgArchiveFacts {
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

async fn record(pg: &Pg, facts: &[PgArchiveFacts]) {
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
    let mut pg = Pg::start(&Backend::Sqlite).await;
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
    assert!(full < Duration::from_secs(60), "the window took {full:?}");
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
    println!("window of a million rows: {full:?}; one more batch: {batch:?}");
    pg.ts.stop().await;
}
