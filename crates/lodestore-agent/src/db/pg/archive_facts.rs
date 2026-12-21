//! What the agent knows about the WAL archiving of each PostgreSQL cluster of
//! the host, measured once a minute for the heartbeat.
//!
//! Three sources, each kept apart so that one failing does not blank the
//! others. The files of the cluster (`pg_wal/archive_status`, the size and
//! the filesystem of `pg_wal`) are read without SQL. The spool and the helper
//! counters come from [`Spool`]. The settings and `pg_stat_archiver` need a
//! login; when it fails the facts carry `unavailable_reason` and every number
//! that needs SQL is left unmeasured, never zero.

use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::HEXLOWER;
use lodestore_proto::agent::v1::{DatabaseKind, DatabaseServer, PgArchiveFacts};
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags};
use tokio_util::sync::CancellationToken;

use super::physical::{agent_exe, archive_command_line};
use super::{FindError, QueryError, open_cluster, query, scan, text_of};
use crate::Paths;
use crate::db::DbJobs;
use crate::db::clients::pg_clients;
use crate::discovery::DISCOVERY_EVERY;
use crate::wal::spool::{RegisteredCluster, Spool, now_ms, statvfs_free};

pub const FACTS_EVERY: Duration = Duration::from_secs(60);
pub const FACTS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_CLUSTERS: usize = 16;
const MAX_WAL_ENTRIES: usize = 100_000;
const CLIENTS_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REASON_BYTES: usize = 240;

/// The clock and the limits of one collector; the defaults are the
/// production ones, tests shorten them.
#[derive(Debug, Clone)]
pub struct Timing {
    pub every: Duration,
    pub discovery_every: Duration,
    pub query_timeout: Duration,
    /// The `archive_command` a cluster has to have; the agent's own line
    /// unless a test names another.
    pub expected_command: Option<String>,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            every: FACTS_EVERY,
            discovery_every: DISCOVERY_EVERY,
            query_timeout: FACTS_QUERY_TIMEOUT,
            expected_command: None,
        }
    }
}

/// The facts of the last round, for the heartbeat.
#[derive(Clone, Default)]
pub struct ArchiveFacts {
    current: Arc<Mutex<Vec<PgArchiveFacts>>>,
}

impl ArchiveFacts {
    pub fn current(&self) -> Vec<PgArchiveFacts> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn publish(&self, facts: Vec<PgArchiveFacts>) {
        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = facts;
    }
}

pub fn spawn(
    paths: Paths,
    db: DbJobs,
    spool: Option<Arc<Spool>>,
    shutdown: CancellationToken,
) -> ArchiveFacts {
    spawn_with(paths, db, spool, shutdown, Timing::default())
}

/// A task that measures the clusters of the spool registry every
/// `timing.every` and the other clusters it finds every `discovery_every`.
pub fn spawn_with(
    paths: Paths,
    db: DbJobs,
    spool: Option<Arc<Spool>>,
    shutdown: CancellationToken,
    timing: Timing,
) -> ArchiveFacts {
    let facts = ArchiveFacts::default();
    let out = facts.clone();
    tokio::spawn(async move {
        let per_discovery =
            (timing.discovery_every.as_millis() / timing.every.as_millis().max(1)).max(1) as u64;
        let mut others: Vec<PgArchiveFacts> = Vec::new();
        let mut round = 0u64;
        loop {
            let discover = round.is_multiple_of(per_discovery);
            round += 1;
            let (registry, found) = collect(&paths, &db, spool.as_ref(), &timing, discover).await;
            if let Some(found) = found {
                others = found;
            }
            let mut all = registry;
            all.extend(others.iter().cloned());
            all.truncate(MAX_CLUSTERS);
            out.publish(all);
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(timing.every) => {}
            }
        }
    });
    facts
}

/// One round: the facts of the registry clusters and, when `discover`, of the
/// other clusters the scan finds.
async fn collect(
    paths: &Paths,
    db: &DbJobs,
    spool: Option<&Arc<Spool>>,
    timing: &Timing,
    discover: bool,
) -> (Vec<PgArchiveFacts>, Option<Vec<PgArchiveFacts>>) {
    let registry: Vec<RegisteredCluster> = spool
        .map(|s| s.clusters())
        .unwrap_or_default()
        .into_iter()
        .take(MAX_CLUSTERS)
        .collect();
    let expected = timing
        .expected_command
        .clone()
        .or_else(|| agent_exe().and_then(|exe| archive_command_line(exe).ok()))
        .unwrap_or_default();
    let scanned = if registry.is_empty() && !discover {
        None
    } else {
        let (config, settings, servers, denied) = scan(paths, db).await;
        Some(Scanned {
            config,
            settings,
            servers,
            denied,
        })
    };
    let mut done = Vec::new();
    for cluster in &registry {
        let sysid = cluster.sysid.to_string();
        let (server, sql) = match &scanned {
            Some(scanned) => ask(scanned, db, &sysid, Some(&cluster.data_dir), timing).await,
            None => (None, Err("the SQL facts were not asked".to_string())),
        };
        let base = base_facts(spool, cluster);
        done.push(assemble(
            base.await,
            server.map_or(0, |s| s.port),
            sql,
            &expected,
        ));
    }
    let found = match (&scanned, discover) {
        (Some(scanned), true) => {
            let mut seen: Vec<String> = registry.iter().map(|c| c.sysid.to_string()).collect();
            let mut found = Vec::new();
            for server in scanned.servers.iter().filter(|s| {
                s.kind == DatabaseKind::Postgres as i32 && !s.unreachable && !s.server_id.is_empty()
            }) {
                if done.len() + found.len() >= MAX_CLUSTERS {
                    break;
                }
                if seen.contains(&server.server_id) {
                    continue;
                }
                let sysid = server.server_id.clone();
                seen.push(sysid.clone());
                let (found_server, sql) = ask(scanned, db, &sysid, None, timing).await;
                let data_dir = sql.as_ref().ok().map(|s| s.data_dir.clone());
                let files = match data_dir {
                    Some(dir) => tokio::task::spawn_blocking(move || file_facts(&dir, now_ms()))
                        .await
                        .ok()
                        .and_then(Result::ok),
                    None => None,
                };
                let mut facts = assemble(
                    Base {
                        sysid: sysid.parse().unwrap_or(0),
                        data_dir: None,
                        files,
                        spool: None,
                    },
                    found_server.as_ref().map_or(0, |s| s.port),
                    sql,
                    &expected,
                );
                facts.server_id = sysid;
                found.push(facts);
            }
            Some(found)
        }
        _ => None,
    };
    (done, found)
}

/// The result of one scan of the host's database servers.
struct Scanned {
    config: crate::discovery::Config,
    settings: crate::config::AgentSettings,
    servers: Vec<DatabaseServer>,
    denied: bool,
}

struct Base {
    sysid: u64,
    data_dir: Option<PathBuf>,
    files: Option<FileFacts>,
    spool: Option<SpoolFacts>,
}

async fn base_facts(spool: Option<&Arc<Spool>>, cluster: &RegisteredCluster) -> Base {
    let (spool, sysid, dir) = (spool.cloned(), cluster.sysid, cluster.data_dir.clone());
    let read = dir.clone();
    let (files, spool_facts) = tokio::task::spawn_blocking(move || {
        let files = match file_facts(&read, now_ms()) {
            Ok(files) => Some(files),
            Err(error) => {
                tracing::debug!(%error, "the WAL directory of a cluster could not be read");
                None
            }
        };
        (files, spool.map(|s| spool_facts(&s, sysid, now_ms())))
    })
    .await
    .unwrap_or((None, None));
    Base {
        sysid,
        data_dir: Some(dir),
        files,
        spool: spool_facts,
    }
}

const NOT_FOUND: &str = "no running cluster with this identifier was found by the scan";
const DENIED: &str = "the PostgreSQL server did not let the agent in; name a login in agent.yaml";

/// The server of this host with `sysid` and the SQL facts it gives, or why
/// there are none.
async fn ask(
    scanned: &Scanned,
    db: &DbJobs,
    sysid: &str,
    want: Option<&Path>,
    timing: &Timing,
) -> (Option<DatabaseServer>, Result<SqlFacts, String>) {
    let Scanned {
        config,
        settings,
        servers,
        denied,
    } = scanned;
    let matches: Vec<&DatabaseServer> = servers
        .iter()
        .filter(|s| s.kind == DatabaseKind::Postgres as i32 && !s.unreachable)
        .filter(|s| s.server_id == sysid)
        .collect();
    if matches.is_empty() {
        let any_denied = *denied
            || servers
                .iter()
                .any(|s| s.kind == DatabaseKind::Postgres as i32 && s.unreachable);
        let why = if any_denied { DENIED } else { NOT_FOUND };
        return (None, Err(why.to_string()));
    }
    let mut opened = Vec::new();
    for server in &matches {
        match open_cluster(config, settings, db, server) {
            Ok(cluster) => opened.push(((*server).clone(), cluster)),
            Err(FindError::Denied) => return (None, Err(DENIED.to_string())),
            Err(FindError::NotFound) => return (None, Err(NOT_FOUND.to_string())),
            Err(FindError::Refused(refused)) => {
                return (None, Err(clip(&refused.error_message)));
            }
        }
    }
    let mut first: Option<(DatabaseServer, Result<SqlFacts, String>)> = None;
    for (server, cluster) in opened {
        let Ok(Ok(clients)) = tokio::time::timeout(
            CLIENTS_TIMEOUT,
            pg_clients(&db.clients, cluster.major, cluster.major),
        )
        .await
        else {
            let why = "no PostgreSQL client for this server version is installed".to_string();
            first.get_or_insert((server, Err(why)));
            continue;
        };
        let sql = match query(
            &cluster.login,
            &clients,
            "postgres",
            &sql_text(),
            timing.query_timeout,
        )
        .await
        {
            Ok(fields) => {
                parse_sql(&fields).ok_or_else(|| "the answer was not understood".to_string())
            }
            Err(error) => Err(reason_of(&error)),
        };
        let wanted = match (&sql, want) {
            (Ok(sql), Some(dir)) => same_dir(&sql.data_dir, dir),
            _ => true,
        };
        if wanted {
            return (Some(server), sql);
        }
        first.get_or_insert((server, sql));
    }
    match first {
        Some((server, sql)) => (Some(server), sql),
        None => (None, Err(NOT_FOUND.to_string())),
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn clip(text: &str) -> String {
    let mut end = text.len().min(MAX_REASON_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn reason_of(error: &QueryError) -> String {
    match error {
        QueryError::Denied => DENIED.to_string(),
        QueryError::Failed(why) => {
            if why.contains("superuser")
                || why.contains("pg_read_all_settings")
                || why.contains("permission denied")
            {
                "the login lacks the right to read the archive settings; grant it the pg_monitor role"
                    .to_string()
            } else {
                clip(why)
            }
        }
    }
}

fn hex_of(expr: &str) -> String {
    format!(
        "pg_catalog.encode(pg_catalog.convert_to({expr}, pg_catalog.getdatabaseencoding()), 'hex')"
    )
}

fn sql_text() -> String {
    let cur = |name: &str| format!("pg_catalog.current_setting('{name}')");
    let age = |column: &str| {
        format!(
            "coalesce(pg_catalog.floor(pg_catalog.date_part('epoch', pg_catalog.now() - a.{column}))::bigint::text, '')"
        )
    };
    let fields = [
        "pg_catalog.pg_is_in_recovery()::text".to_string(),
        cur("archive_mode"),
        hex_of(&cur("archive_command")),
        hex_of(&cur("archive_library")),
        "(SELECT setting FROM pg_catalog.pg_settings WHERE name = 'archive_timeout')".to_string(),
        cur("wal_level"),
        "(SELECT pg_catalog.bool_or(pending_restart) FROM pg_catalog.pg_settings WHERE name IN ('archive_mode', 'archive_command', 'archive_library', 'wal_level'))::text".to_string(),
        hex_of(&cur("data_directory")),
        age("last_archived_time"),
        "coalesce(a.last_archived_wal, '')".to_string(),
        age("last_failed_time"),
        "a.failed_count::text".to_string(),
    ];
    format!(
        "SELECT {} FROM pg_catalog.pg_stat_archiver a;\n",
        fields.join(", ")
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SqlFacts {
    standby: bool,
    archive_mode: String,
    archive_command: String,
    archive_library: String,
    archive_timeout_s: u32,
    wal_level: String,
    restart_pending: bool,
    data_dir: PathBuf,
    last_archived_age_s: i64,
    last_archived_wal: String,
    last_failed_age_s: i64,
    failed_count: u64,
}

fn parse_sql(fields: &[Vec<u8>]) -> Option<SqlFacts> {
    let [
        standby,
        mode,
        command,
        library,
        timeout,
        level,
        restart,
        data,
        archived_age,
        archived_wal,
        failed_age,
        failed,
    ] = fields
    else {
        return None;
    };
    let text = |f: &[u8]| text_of(f).map(str::to_string);
    let hex = |f: &[u8]| HEXLOWER.decode(f).ok();
    let age = |f: &[u8]| match text_of(f)? {
        "" => Some(-1),
        n => n.parse::<i64>().ok().map(|n| n.max(0)),
    };
    Some(SqlFacts {
        standby: text_of(standby)? == "true",
        archive_mode: text(mode)?,
        archive_command: String::from_utf8_lossy(&hex(command)?).into_owned(),
        archive_library: String::from_utf8_lossy(&hex(library)?).into_owned(),
        archive_timeout_s: text_of(timeout)?.parse().ok()?,
        wal_level: text(level)?,
        restart_pending: text_of(restart)? == "true",
        data_dir: {
            use std::os::unix::ffi::OsStringExt;
            PathBuf::from(std::ffi::OsString::from_vec(hex(data)?))
        },
        last_archived_age_s: age(archived_age)?,
        last_archived_wal: text(archived_wal)?,
        last_failed_age_s: age(failed_age)?,
        failed_count: text_of(failed)?.parse().ok()?,
    })
}

/// What the files of a cluster say, read without SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFacts {
    pub ready_count: u32,
    pub oldest_ready_age_s: i64,
    pub wal_bytes: u64,
    pub fs_free_bytes: u64,
    pub fs_total_bytes: u64,
}

fn millis(sec: impl TryInto<i64>, nsec: impl TryInto<i64>) -> i64 {
    let sec = sec.try_into().unwrap_or(i64::MAX);
    let nsec = nsec.try_into().unwrap_or(0);
    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// `pg_wal` may be a link to another disk, and that is how it is read: the
/// link is resolved once, then the directory is opened, and `archive_status`
/// under it is opened without following a link. Only sizes and times of
/// regular files are read, never their content.
pub fn file_facts(data_dir: &Path, now: i64) -> io::Result<FileFacts> {
    let wal = std::fs::canonicalize(data_dir.join("pg_wal"))?;
    let wal_fd = rustix::fs::openat(CWD, &wal, DIR_FLAGS, Mode::empty())?;
    let mut wal_bytes = 0u64;
    for (seen, entry) in Dir::read_from(&wal_fd)?.enumerate() {
        if seen >= MAX_WAL_ENTRIES {
            break;
        }
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if let Ok(stat) = rustix::fs::statat(&wal_fd, name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        {
            wal_bytes = wal_bytes.saturating_add(u64::try_from(stat.st_size).unwrap_or(0));
        }
    }
    let (mut ready_count, mut oldest) = (0u32, None::<i64>);
    match rustix::fs::openat(&wal_fd, "archive_status", DIR_FLAGS, Mode::empty()) {
        Ok(status_fd) => {
            for (seen, entry) in Dir::read_from(&status_fd)?.enumerate() {
                if seen >= MAX_WAL_ENTRIES {
                    break;
                }
                let entry = entry?;
                let name = entry.file_name();
                if !name.to_bytes().ends_with(b".ready") {
                    continue;
                }
                if let Ok(stat) = rustix::fs::statat(&status_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                    && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                {
                    ready_count = ready_count.saturating_add(1);
                    let at = millis(stat.st_mtime, stat.st_mtime_nsec);
                    oldest = Some(oldest.map_or(at, |o| o.min(at)));
                }
            }
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    let (free, total) = statvfs_free(wal_fd.as_fd())?;
    Ok(FileFacts {
        ready_count,
        oldest_ready_age_s: oldest.map_or(-1, |at| (now.saturating_sub(at) / 1000).max(0)),
        wal_bytes,
        fs_free_bytes: free,
        fs_total_bytes: total,
    })
}

/// What the spool and the helper counters say of one cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SpoolFacts {
    same_fs: bool,
    bytes: u64,
    limit: u64,
    oldest_pending_age_s: i64,
    conflicts: u64,
    last_conflict: String,
    refusals: u64,
    last_refusal_code: String,
    last_refusal_age_s: i64,
    last_accept_age_s: i64,
}

fn spool_facts(spool: &Spool, sysid: u64, now: i64) -> SpoolFacts {
    let age = |at: Option<i64>| at.map_or(-1, |at| (now.saturating_sub(at) / 1000).max(0));
    let stats = spool.stats(sysid);
    let (conflicts, last_conflict) = spool.conflicts(sysid);
    let refusals = spool.refusals(sysid);
    SpoolFacts {
        same_fs: spool.same_fs(sysid).unwrap_or(false),
        bytes: stats.bytes,
        limit: stats.limit,
        oldest_pending_age_s: stats
            .oldest_pending_age_s
            .map_or(-1, |s| i64::try_from(s).unwrap_or(i64::MAX)),
        conflicts,
        last_conflict: last_conflict.unwrap_or_default(),
        refusals: refusals.total,
        last_refusal_code: refusals.last_code.unwrap_or_default(),
        last_refusal_age_s: age(refusals.last_refusal_ms),
        last_accept_age_s: age(refusals.last_accept_ms),
    }
}

fn assemble(
    base: Base,
    port: u32,
    sql: Result<SqlFacts, String>,
    expected: &str,
) -> PgArchiveFacts {
    let mut facts = PgArchiveFacts {
        server_id: base.sysid.to_string(),
        port,
        data_dir: base
            .data_dir
            .as_ref()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default(),
        expected_archive_command: expected.to_string(),
        oldest_ready_age_s: -1,
        last_archived_age_s: -1,
        last_failed_age_s: -1,
        spool_oldest_pending_age_s: -1,
        last_refusal_age_s: -1,
        last_accept_age_s: -1,
        ..PgArchiveFacts::default()
    };
    match sql {
        Ok(sql) => {
            facts.archive_mode_on = matches!(sql.archive_mode.as_str(), "on" | "always");
            facts.archive_command_ours = !expected.is_empty() && sql.archive_command == expected;
            facts.archive_library_empty = sql.archive_library.is_empty();
            facts.archive_timeout_s = sql.archive_timeout_s;
            facts.restart_pending = sql.restart_pending;
            facts.wal_level = sql.wal_level;
            facts.standby = sql.standby;
            facts.last_archived_age_s = sql.last_archived_age_s;
            facts.last_archived_wal = sql.last_archived_wal;
            facts.last_failed_age_s = sql.last_failed_age_s;
            facts.failed_count = sql.failed_count;
            if facts.data_dir.is_empty() {
                facts.data_dir = sql.data_dir.to_string_lossy().into_owned();
            }
        }
        Err(reason) => facts.unavailable_reason = reason,
    }
    if let Some(files) = base.files {
        facts.oldest_ready_age_s = files.oldest_ready_age_s;
        facts.ready_count = files.ready_count;
        facts.pg_wal_bytes = files.wal_bytes;
        facts.pg_wal_fs_free_bytes = files.fs_free_bytes;
        facts.pg_wal_fs_total_bytes = files.fs_total_bytes;
    }
    if let Some(spool) = base.spool {
        facts.spool_same_fs = spool.same_fs;
        facts.spool_bytes = spool.bytes;
        facts.spool_limit_bytes = spool.limit;
        facts.spool_oldest_pending_age_s = spool.oldest_pending_age_s;
        facts.conflicts_total = spool.conflicts;
        facts.last_conflict_name = spool.last_conflict;
        facts.refusals_total = spool.refusals;
        facts.last_refusal_code = spool.last_refusal_code;
        facts.last_refusal_age_s = spool.last_refusal_age_s;
        facts.last_accept_age_s = spool.last_accept_age_s;
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_wal(root: &Path, ready: &[(&str, u64)], segments: &[(&str, usize)]) -> PathBuf {
        let data = root.join("data");
        let wal = data.join("pg_wal");
        std::fs::create_dir_all(wal.join("archive_status")).unwrap();
        for (name, size) in segments {
            std::fs::write(wal.join(name), vec![0u8; *size]).unwrap();
        }
        let now = std::time::SystemTime::now();
        for (name, age_s) in ready {
            let path = wal.join("archive_status").join(format!("{name}.ready"));
            let file = std::fs::File::create(&path).unwrap();
            file.set_modified(now - Duration::from_secs(*age_s))
                .unwrap();
        }
        std::fs::write(wal.join("archive_status").join("0001.done"), b"").unwrap();
        data
    }

    #[test]
    fn the_files_of_the_wal_directory_are_counted_without_sql() {
        let dir = tempfile::tempdir().unwrap();
        let data = make_wal(
            dir.path(),
            &[
                ("000000010000000000000001", 900),
                ("000000010000000000000002", 100),
            ],
            &[
                ("000000010000000000000001", 4096),
                ("000000010000000000000002", 1024),
            ],
        );
        let facts = file_facts(&data, now_ms()).unwrap();
        assert_eq!(facts.ready_count, 2);
        assert!((899..=905).contains(&facts.oldest_ready_age_s), "{facts:?}");
        assert_eq!(facts.wal_bytes, 4096 + 1024);
        assert!(facts.fs_total_bytes > 0 && facts.fs_free_bytes <= facts.fs_total_bytes);
    }

    #[test]
    fn nothing_waiting_is_minus_one_not_zero() {
        let dir = tempfile::tempdir().unwrap();
        let data = make_wal(dir.path(), &[], &[("000000010000000000000001", 10)]);
        let facts = file_facts(&data, now_ms()).unwrap();
        assert_eq!((facts.ready_count, facts.oldest_ready_age_s), (0, -1));
    }

    #[test]
    fn a_linked_pg_wal_is_read_where_it_leads() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = make_wal(dir.path(), &[("000000010000000000000001", 30)], &[]);
        let data = dir.path().join("cluster");
        std::fs::create_dir_all(&data).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("pg_wal"), data.join("pg_wal")).unwrap();
        assert_eq!(file_facts(&data, now_ms()).unwrap().ready_count, 1);
    }

    #[test]
    fn a_linked_archive_status_and_linked_entries_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let data = make_wal(dir.path(), &[], &[]);
        let wal = data.join("pg_wal");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("x.ready"), b"").unwrap();
        std::fs::remove_dir_all(wal.join("archive_status")).unwrap();
        std::os::unix::fs::symlink(&outside, wal.join("archive_status")).unwrap();
        assert!(file_facts(&data, now_ms()).is_err());

        std::fs::remove_file(wal.join("archive_status")).unwrap();
        std::fs::create_dir_all(wal.join("archive_status")).unwrap();
        std::fs::write(outside.join("big"), vec![0u8; 5000]).unwrap();
        std::os::unix::fs::symlink(outside.join("big"), wal.join("000000010000000000000009"))
            .unwrap();
        std::os::unix::fs::symlink(
            outside.join("x.ready"),
            wal.join("archive_status").join("a.ready"),
        )
        .unwrap();
        let facts = file_facts(&data, now_ms()).unwrap();
        assert_eq!((facts.wal_bytes, facts.ready_count), (0, 0));
    }

    #[test]
    fn a_missing_wal_directory_is_an_error_not_a_zero() {
        let dir = tempfile::tempdir().unwrap();
        assert!(file_facts(dir.path(), now_ms()).is_err());
    }

    fn fields(line: &[&str]) -> Vec<Vec<u8>> {
        line.iter().map(|f| f.as_bytes().to_vec()).collect()
    }

    fn answer() -> Vec<Vec<u8>> {
        let hex = |s: &str| HEXLOWER.encode(s.as_bytes());
        let (cmd, lib, dir) = (hex("a wal-archive %p %f"), hex(""), hex("/var/lib/pg"));
        fields(&[
            "false",
            "on",
            &cmd,
            &lib,
            "60",
            "replica",
            "",
            &dir,
            "12",
            "00000001000000000000000A",
            "",
            "0",
        ])
    }

    #[test]
    fn the_sql_answer_is_read() {
        let sql = parse_sql(&answer()).unwrap();
        assert_eq!(sql.archive_mode, "on");
        assert_eq!(sql.archive_command, "a wal-archive %p %f");
        assert_eq!(sql.last_archived_age_s, 12);
        assert_eq!(sql.last_failed_age_s, -1);
        assert_eq!(sql.data_dir, Path::new("/var/lib/pg"));
        assert!(!sql.restart_pending);
        assert!(parse_sql(&answer()[..11]).is_none());
        let mut bad = answer();
        bad[4] = b"x".to_vec();
        assert!(parse_sql(&bad).is_none());
        let mut skew = answer();
        skew[8] = b"-3".to_vec();
        assert_eq!(parse_sql(&skew).unwrap().last_archived_age_s, 0);
    }

    fn base() -> Base {
        Base {
            sysid: 77,
            data_dir: Some(PathBuf::from("/var/lib/pg")),
            files: Some(FileFacts {
                ready_count: 3,
                oldest_ready_age_s: 500,
                wal_bytes: 4096,
                fs_free_bytes: 10,
                fs_total_bytes: 100,
            }),
            spool: None,
        }
    }

    #[test]
    fn a_broken_sql_login_keeps_the_files_and_says_why() {
        let facts = assemble(base(), 5432, Err(DENIED.to_string()), "a wal-archive %p %f");
        assert_eq!(facts.unavailable_reason, DENIED);
        assert_eq!(facts.ready_count, 3);
        assert_eq!(facts.oldest_ready_age_s, 500);
        assert_eq!(facts.pg_wal_bytes, 4096);
        assert_eq!(facts.pg_wal_fs_total_bytes, 100);
        assert_eq!(facts.data_dir, "/var/lib/pg");
        assert_eq!(facts.server_id, "77");
        assert_eq!(facts.last_archived_age_s, -1);
        assert_eq!(facts.last_failed_age_s, -1);
        assert!(!facts.archive_command_ours);
        assert_eq!(facts.expected_archive_command, "a wal-archive %p %f");
    }

    #[test]
    fn a_cluster_with_the_agents_command_is_ours() {
        let sql = parse_sql(&answer()).unwrap();
        let ours = assemble(base(), 5432, Ok(sql.clone()), "a wal-archive %p %f");
        assert!(ours.archive_command_ours && ours.archive_mode_on && ours.archive_library_empty);
        assert_eq!(ours.unavailable_reason, "");
        assert_eq!(ours.last_archived_age_s, 12);
        let other = assemble(base(), 5432, Ok(sql.clone()), "b wal-archive %p %f");
        assert!(!other.archive_command_ours);
        let unknown = assemble(base(), 5432, Ok(sql), "");
        assert!(!unknown.archive_command_ours);
    }

    #[test]
    fn a_missing_right_is_named() {
        let why = reason_of(&QueryError::Failed(
            "ERROR: must be superuser or have privileges of pg_read_all_settings to examine \"archive_command\"".into(),
        ));
        assert!(why.contains("pg_monitor"), "{why}");
        assert_eq!(reason_of(&QueryError::Denied), DENIED);
        assert!(clip(&"é".repeat(400)).len() <= MAX_REASON_BYTES);
    }

    #[test]
    fn the_query_names_every_field_the_parser_reads() {
        let sql = sql_text();
        assert_eq!(sql.matches("\n").count(), 1);
        for word in [
            "pg_stat_archiver",
            "pending_restart",
            "last_archived_time",
            "last_failed_time",
            "failed_count",
        ] {
            assert!(sql.contains(word), "{word}");
        }
    }
}
