//! The session of a physical backup: one `psql` that holds the backup from
//! `pg_backup_start` to `pg_backup_stop(false)`.
//!
//! A non-exclusive backup lives exactly as long as the session that started
//! it. Anything that ends the session (an SQL error, a terminated backend, an
//! idle timeout, the death of the agent) ends the backup on the server, and
//! this module reports it as `pg_backup_aborted`. Nothing a server answers
//! reaches an argument list: the only text sent is SQL on stdin, and the only
//! text read back is a marker line or hex.

use std::fmt::Display;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use data_encoding::HEXLOWER;
use lodestore_format::pg_physical::{
    BackupLabel, Lsn, end_segment, parse_backup_label, valid_seg_size, walfile_name,
};

use super::{Cluster, PgLogin, QUERY_TIMEOUT, client_refused, find_cluster, login_refused};
use crate::Paths;
use crate::db::clients::{PgClients, pg_clients};
use crate::db::process::{RunError, Session, Spec};
use crate::db::quote::{NameError, pg_text};
use crate::db::{DbJobs, Refused, refuse};

pub const PING_EVERY: Duration = Duration::from_secs(60);
pub const PING_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const FINISH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LABEL_BYTES: usize = 1024;

pub const PG_STANDBY: &str = "pg_standby_not_supported";
pub const PG_ARCHIVE_NOT_CONFIGURED: &str = "pg_archive_not_configured";
pub const PG_WAL_LEVEL_MINIMAL: &str = "pg_wal_level_minimal";
pub const PG_BACKUP_ABORTED: &str = "pg_backup_aborted";
pub const SOURCE_INSTANCE_CHANGED: &str = "source_instance_changed";
const PG_SESSION_FAILED: &str = "pg_session_failed";
const PG_AGENT_PATH: &str = "pg_agent_path_unsupported";

const DELETED_SUFFIX: &str = " (deleted)";

static AGENT_EXE: OnceLock<PathBuf> = OnceLock::new();

fn strip_deleted(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_encoded_bytes();
    match bytes.strip_suffix(DELETED_SUFFIX.as_bytes()) {
        Some(rest) => PathBuf::from(std::ffi::OsString::from_vec(rest.to_vec())),
        None => path.to_path_buf(),
    }
}

/// The path of this binary as the server's `archive_command` has to name it.
/// Taken once at start (from `UpdateRuntime::detect`, which canonicalizes
/// `current_exe`); a binary replaced while it runs reads ` (deleted)` in
/// `/proc`, and the suffix is cut. The first call wins.
pub fn set_agent_exe(detected: &Path) {
    let mut exe = strip_deleted(detected);
    if exe.as_os_str().is_empty() {
        exe = std::env::current_exe()
            .map(|p| strip_deleted(&p))
            .unwrap_or_default();
    }
    if !exe.as_os_str().is_empty() {
        let _ = AGENT_EXE.set(exe);
    }
}

pub fn agent_exe() -> Option<&'static Path> {
    AGENT_EXE.get().map(PathBuf::as_path)
}

/// `<exe> wal-archive %p %f`. The server runs it through a shell, so only a
/// path that needs no quoting can be named.
pub fn archive_command_line(exe: &Path) -> Result<String, Refused> {
    let plain = exe.to_str().filter(|text| {
        text.starts_with('/')
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
    });
    match plain {
        Some(text) => Ok(format!("{text} wal-archive %p %f")),
        None => Err(refuse(
            PG_AGENT_PATH,
            "The agent binary has a path that cannot be written into archive_command without quoting (letters, digits and / . _ - + only). Install the agent under such a path.",
        )),
    }
}

fn alter_lines(command: &str) -> Vec<String> {
    vec![
        "ALTER SYSTEM SET archive_mode = 'on';".to_string(),
        format!(
            "ALTER SYSTEM SET archive_command = '{}';",
            command.replace('\'', "''")
        ),
        "ALTER SYSTEM SET archive_timeout = '60s';".to_string(),
    ]
}

/// The statements that point a cluster at the agent.
pub fn alter_system_lines(exe: &Path) -> Vec<String> {
    alter_lines(&format!("{} wal-archive %p %f", exe.display()))
}

/// What the cluster says about itself before a backup starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preflight {
    pub standby: bool,
    pub archive_mode: String,
    pub archive_command: String,
    pub archive_library: String,
    pub archive_timeout_s: u32,
    pub wal_level: String,
    pub sysid: u64,
    pub data_directory: PathBuf,
    pub seg_size: u64,
    pub checkpoint_timeout_s: u32,
    pub server_version_num: u32,
    pub restart_pending: bool,
    pub log_timezone: String,
    pub config_files: Vec<PathBuf>,
}

fn archive_not_configured(why: &str, command: &str) -> Refused {
    let lines = alter_lines(command).join("\n");
    let mut refused = refuse(
        PG_ARCHIVE_NOT_CONFIGURED,
        &format!(
            "PostgreSQL does not archive its WAL through the agent: {why}. Run as a superuser:\n{lines}\nSELECT pg_reload_conf();\nand restart PostgreSQL: archive_mode takes effect only after a restart."
        ),
    );
    refused.error_detail.insert("alter_system".into(), lines);
    refused
}

/// D-03 and D-04: a primary that archives through this agent, of the cluster
/// the job names.
pub fn check_preflight(
    p: &Preflight,
    expected_sysid: u64,
    expected_command: &str,
) -> Result<(), Refused> {
    if p.sysid != expected_sysid {
        return Err(refuse(
            SOURCE_INSTANCE_CHANGED,
            "The cluster behind this socket is not the one the job names: its system identifier changed.",
        ));
    }
    if p.standby {
        return Err(refuse(
            PG_STANDBY,
            "This PostgreSQL server is a standby. Physical backups run only against a primary.",
        ));
    }
    if p.wal_level == "minimal" {
        return Err(refuse(
            PG_WAL_LEVEL_MINIMAL,
            "wal_level is 'minimal', which cannot be archived. Set wal_level = 'replica' (ALTER SYSTEM SET wal_level = 'replica';) and restart PostgreSQL.",
        ));
    }
    let why = if !matches!(p.archive_mode.as_str(), "on" | "always") {
        format!("archive_mode is '{}'", p.archive_mode)
    } else if p.archive_command != expected_command {
        "archive_command is not the agent's".to_string()
    } else if !p.archive_library.is_empty() {
        "archive_library is set, which replaces archive_command".to_string()
    } else if p.restart_pending {
        "a change of the archive settings waits for a restart".to_string()
    } else {
        return Ok(());
    };
    Err(archive_not_configured(&why, expected_command))
}

/// The end of the last segment a backup needs: the segment that holds the
/// byte before `stop`. `pg_walfile_name(stop)` names the next one on 17 and 18
/// when the stop is on a segment boundary.
fn end_file(tli: u32, stop: Lsn, seg_size: u64) -> Option<String> {
    Some(walfile_name(tli, end_segment(stop, seg_size)?, seg_size))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopResult {
    pub lsn: Lsn,
    pub tli: u32,
    pub end_file: String,
    pub label: Vec<u8>,
    pub spcmap: Vec<u8>,
    pub parsed: BackupLabel,
}

fn session_failed(why: impl Display) -> Refused {
    refuse(
        PG_SESSION_FAILED,
        &format!("The agent could not run its SQL session against PostgreSQL: {why}"),
    )
}

fn open_error(error: RunError) -> Refused {
    if let RunError::Exited { stderr, .. } = &error
        && login_refused(stderr.as_bytes())
    {
        return super::FindError::Denied.refused(("", ""));
    }
    session_failed(error)
}

fn aborted(why: impl Display) -> Refused {
    refuse(
        PG_BACKUP_ABORTED,
        &format!(
            "The SQL session of the backup ended, so PostgreSQL ended the backup and it is void: {why}"
        ),
    )
}

/// An interactive `psql` with the options of discovery, unaligned and
/// without headers, one row a line.
fn session_spec(login: &PgLogin, clients: &PgClients) -> Result<Spec, NameError> {
    let mut args = login.psql_args("postgres")?;
    let conninfo = args.pop();
    args.extend(["-A", "-t", "-q"].map(std::ffi::OsString::from));
    args.extend(conninfo);
    let mut env: Vec<_> = login
        .env()
        .into_iter()
        .filter(|(key, _)| *key != "PGAPPNAME")
        .collect();
    env.push(("PGAPPNAME", "lodestore".into()));
    env.push(("PGOPTIONS", "-c search_path=pg_catalog".into()));
    Ok(Spec {
        program: clients.psql(),
        args,
        env,
        account: login.account(),
    })
}

const HEX_OF: &str =
    "pg_catalog.encode(pg_catalog.convert_to({}, pg_catalog.getdatabaseencoding()), 'hex')";

fn hex_of(expr: &str) -> String {
    HEX_OF.replace("{}", expr)
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    HEXLOWER.decode(text.as_bytes()).ok()
}

fn path_of(text: &str) -> Option<PathBuf> {
    Some(PathBuf::from(std::ffi::OsString::from_vec(unhex(text)?)))
}

fn preflight_sql() -> String {
    let setting =
        |name: &str| format!("(SELECT setting FROM pg_catalog.pg_settings WHERE name = '{name}')");
    let cur = |name: &str| format!("pg_catalog.current_setting('{name}')");
    let fields = [
        "pg_catalog.pg_is_in_recovery()::text".to_string(),
        cur("archive_mode"),
        hex_of(&cur("archive_command")),
        hex_of(&cur("archive_library")),
        setting("archive_timeout"),
        cur("wal_level"),
        "s.system_identifier::text".to_string(),
        hex_of(&cur("data_directory")),
        setting("wal_segment_size"),
        setting("checkpoint_timeout"),
        cur("server_version_num"),
        "(SELECT pg_catalog.bool_or(pending_restart) FROM pg_catalog.pg_settings WHERE name IN ('archive_mode', 'archive_command', 'archive_library', 'wal_level'))::text".to_string(),
        cur("log_timezone"),
        hex_of(&cur("config_file")),
        hex_of(&cur("hba_file")),
        hex_of(&cur("ident_file")),
    ];
    format!(
        "SELECT {} FROM pg_catalog.pg_control_system() s;",
        fields.join(", ")
    )
}

fn parse_preflight(lines: &[String]) -> Option<Preflight> {
    let [line] = lines else { return None };
    let f: Vec<&str> = line.split('|').collect();
    let [
        standby,
        mode,
        command,
        library,
        timeout,
        level,
        sysid,
        data,
        seg,
        checkpoint,
        version,
        restart,
        zone,
        config,
        hba,
        ident,
    ] = f[..]
    else {
        return None;
    };
    let text = |hex: &str| Some(String::from_utf8_lossy(&unhex(hex)?).into_owned());
    let seg_size: u64 = seg.parse().ok()?;
    valid_seg_size(seg_size).then_some(())?;
    Some(Preflight {
        standby: standby == "true",
        archive_mode: mode.to_string(),
        archive_command: text(command)?,
        archive_library: text(library)?,
        archive_timeout_s: timeout.parse().ok()?,
        wal_level: level.to_string(),
        sysid: sysid.parse().ok()?,
        data_directory: path_of(data)?,
        seg_size,
        checkpoint_timeout_s: checkpoint.parse().ok()?,
        server_version_num: version.parse().ok()?,
        restart_pending: restart == "true",
        log_timezone: zone.to_string(),
        config_files: vec![path_of(config)?, path_of(hba)?, path_of(ident)?],
    })
}

/// One `psql` and the markers that cut its answers apart.
struct Steps {
    session: Session,
    nonce: String,
    count: u64,
}

impl Steps {
    async fn run(&mut self, sql: &str, timeout: Duration) -> Result<Vec<String>, RunError> {
        self.count += 1;
        let marker = format!("@@{}-{}", self.nonce, self.count);
        let script = format!("{sql}\n\\echo {marker}\n");
        self.session.step(script.as_bytes(), &marker, timeout).await
    }
}

fn nonce() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        bytes = now.to_le_bytes();
    }
    HEXLOWER.encode(&bytes)
}

/// The session of one physical backup. Dropping it ends the backup.
pub struct BackupSession {
    steps: Steps,
    seg_size: u64,
    checkpoint_timeout: Duration,
}

/// Opens the session of the cluster with `server_id` of this host, the way a
/// dump does, and checks it with [`check_preflight`].
pub async fn open_server(
    paths: &Paths,
    db: &DbJobs,
    server_id: &str,
    expected_command: &str,
) -> Result<(BackupSession, Preflight), Refused> {
    let sysid: u64 = server_id
        .parse()
        .map_err(|_| session_failed("the system identifier is not a number"))?;
    let cluster = find_cluster(paths, db, server_id).await.map_err(|e| {
        e.refused((
            "source_unknown",
            "No PostgreSQL cluster of this host has this system identifier.",
        ))
    })?;
    let clients = pg_clients(&db.clients, cluster.major, cluster.major)
        .await
        .map_err(|e| client_refused(&e))?;
    BackupSession::open(&cluster, &clients, sysid, expected_command).await
}

impl BackupSession {
    pub(crate) async fn open(
        cluster: &Cluster,
        clients: &PgClients,
        expected_sysid: u64,
        expected_command: &str,
    ) -> Result<(BackupSession, Preflight), Refused> {
        let spec = session_spec(&cluster.login, clients).map_err(session_failed)?;
        let session = Session::start(&spec).map_err(open_error)?;
        let mut steps = Steps {
            session,
            nonce: nonce(),
            count: 0,
        };
        steps
            .run(
                "SET idle_session_timeout = 0;\nSET statement_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;",
                QUERY_TIMEOUT,
            )
            .await
            .map_err(open_error)?;
        let lines = steps
            .run(&preflight_sql(), QUERY_TIMEOUT)
            .await
            .map_err(open_error)?;
        let preflight = parse_preflight(&lines)
            .ok_or_else(|| session_failed("the server's answer about itself was not understood"))?;
        check_preflight(&preflight, expected_sysid, expected_command)?;
        let session = BackupSession {
            steps,
            seg_size: preflight.seg_size,
            checkpoint_timeout: Duration::from_secs(u64::from(preflight.checkpoint_timeout_s)),
        };
        Ok((session, preflight))
    }

    pub fn seg_size(&self) -> u64 {
        self.seg_size
    }

    /// `pg_backup_start` with `fast = false` waits for a spread checkpoint.
    pub fn start_timeout(&self) -> Duration {
        self.checkpoint_timeout * 2 + Duration::from_secs(5 * 60)
    }

    pub async fn start(&mut self, label: &str, timeout: Duration) -> Result<Lsn, Refused> {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES || label.contains(['\0', '\n', '\r']) {
            return Err(session_failed("the backup label is not usable"));
        }
        let sql = format!(
            "SELECT pg_catalog.pg_backup_start({}, false)::text;",
            pg_text(label)
        );
        let lines = self.steps.run(&sql, timeout).await.map_err(aborted)?;
        lines
            .first()
            .filter(|_| lines.len() == 1)
            .and_then(|line| Lsn::parse(line))
            .ok_or_else(|| aborted("pg_backup_start did not return a position"))
    }

    /// For tests: sends `sql` and returns the lines it printed. Any failure
    /// ends the session and with it the backup, as in the real steps.
    #[doc(hidden)]
    pub async fn raw(&mut self, sql: &str) -> Result<Vec<String>, Refused> {
        self.steps.run(sql, PING_TIMEOUT).await.map_err(aborted)
    }

    /// Fails when the session is gone, which means the backup is.
    pub async fn ping(&mut self) -> Result<(), Refused> {
        self.steps
            .run("SELECT 1;", PING_TIMEOUT)
            .await
            .map(|_| ())
            .map_err(aborted)
    }

    pub async fn tablespaces(&mut self) -> Result<Vec<(u32, Vec<u8>)>, Refused> {
        let sql = format!(
            "SELECT oid::text, {} FROM pg_catalog.pg_tablespace WHERE spcname NOT IN ('pg_default', 'pg_global') ORDER BY oid;",
            hex_of("pg_catalog.pg_tablespace_location(oid)")
        );
        let lines = self
            .steps
            .run(&sql, PING_TIMEOUT)
            .await
            .map_err(|e| match e {
                RunError::TooLarge => aborted("there are too many tablespaces to list"),
                other => aborted(other),
            })?;
        parse_tablespaces(&lines)
            .ok_or_else(|| aborted("the list of tablespaces was not understood"))
    }

    /// `pg_backup_stop(false)`: never `true`, whose wait for the archive loses
    /// the label when it is cancelled. Waiting for the archive is the caller's.
    pub async fn stop(mut self) -> Result<StopResult, Refused> {
        let sql = format!(
            "SELECT lsn::text, pg_catalog.pg_walfile_name(lsn), {}, {} FROM pg_catalog.pg_backup_stop(false);",
            hex_of("labelfile"),
            hex_of("coalesce(spcmapfile, '')")
        );
        let lines = self
            .steps
            .run(&sql, STOP_TIMEOUT)
            .await
            .map_err(|e| match e {
                RunError::TooLarge => aborted(
                    "the answer of pg_backup_stop is longer than 64 KiB (too many tablespaces)",
                ),
                other => aborted(other),
            })?;
        let result = parse_stop(&lines, self.seg_size)?;
        let _ = self.steps.session.finish(FINISH_TIMEOUT).await;
        Ok(result)
    }
}

fn parse_tablespaces(lines: &[String]) -> Option<Vec<(u32, Vec<u8>)>> {
    lines
        .iter()
        .map(|line| {
            let (oid, path) = line.split_once('|')?;
            Some((oid.parse().ok()?, unhex(path)?))
        })
        .collect()
}

fn parse_stop(lines: &[String], seg_size: u64) -> Result<StopResult, Refused> {
    let unclear = || aborted("the answer of pg_backup_stop was not understood");
    let [line] = lines else {
        return Err(unclear());
    };
    let f: Vec<&str> = line.split('|').collect();
    let [lsn, walfile, label, spcmap] = f[..] else {
        return Err(unclear());
    };
    let lsn = Lsn::parse(lsn).ok_or_else(unclear)?;
    let tli = walfile
        .get(..8)
        .and_then(|head| u32::from_str_radix(head, 16).ok())
        .filter(|tli| *tli != 0)
        .ok_or_else(unclear)?;
    let label = unhex(label).ok_or_else(unclear)?;
    let spcmap = unhex(spcmap).ok_or_else(unclear)?;
    let parsed = parse_backup_label(&label, Some(seg_size))
        .map_err(|e| aborted(format!("the backup label was not understood: {e}")))?;
    if lsn < parsed.start_lsn {
        return Err(aborted("the backup ended before it started"));
    }
    let end_file = end_file(tli, lsn, seg_size).ok_or_else(unclear)?;
    Ok(StopResult {
        lsn,
        tli,
        end_file,
        label,
        spcmap,
        parsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = "/usr/local/bin/lodestore-agent";
    const SYSID: u64 = 7_720_423_136_024_961_062;

    fn good() -> Preflight {
        Preflight {
            standby: false,
            archive_mode: "on".into(),
            archive_command: format!("{EXE} wal-archive %p %f"),
            archive_library: String::new(),
            archive_timeout_s: 60,
            wal_level: "replica".into(),
            sysid: SYSID,
            data_directory: "/var/lib/postgresql/18/main".into(),
            seg_size: 16 << 20,
            checkpoint_timeout_s: 300,
            server_version_num: 180_000,
            restart_pending: false,
            log_timezone: "UTC".into(),
            config_files: Vec::new(),
        }
    }

    fn expected() -> String {
        archive_command_line(Path::new(EXE)).unwrap()
    }

    fn code(p: &Preflight) -> Option<String> {
        check_preflight(p, SYSID, &expected())
            .err()
            .map(|r| r.error_code)
    }

    #[test]
    fn the_command_line_names_the_agent() {
        assert_eq!(
            expected(),
            "/usr/local/bin/lodestore-agent wal-archive %p %f"
        );
        for bad in [
            "/opt/my agent/lodestore-agent",
            "/opt/it's/agent",
            "/opt/a\"b",
            "/opt/$HOME/agent",
            "relative/agent",
            "",
        ] {
            assert_eq!(
                archive_command_line(Path::new(bad)).unwrap_err().error_code,
                PG_AGENT_PATH,
                "{bad:?}"
            );
        }
        let not_utf8 = PathBuf::from(std::ffi::OsString::from_vec(b"/opt/\xff/agent".to_vec()));
        assert!(archive_command_line(&not_utf8).is_err());
    }

    #[test]
    fn a_replaced_binary_loses_the_deleted_suffix() {
        assert_eq!(
            strip_deleted(Path::new("/usr/local/bin/lodestore-agent (deleted)")),
            Path::new(EXE)
        );
        assert_eq!(strip_deleted(Path::new(EXE)), Path::new(EXE));
        set_agent_exe(Path::new("/usr/local/bin/lodestore-agent (deleted)"));
        assert_eq!(agent_exe(), Some(Path::new(EXE)));
        set_agent_exe(Path::new("/elsewhere/agent"));
        assert_eq!(agent_exe(), Some(Path::new(EXE)), "the first call wins");
    }

    #[test]
    fn a_ready_cluster_passes() {
        assert_eq!(code(&good()), None);
        let always = Preflight {
            archive_mode: "always".into(),
            ..good()
        };
        assert_eq!(code(&always), None);
    }

    #[test]
    fn a_standby_a_minimal_wal_and_another_cluster_are_refused() {
        let standby = Preflight {
            standby: true,
            ..good()
        };
        assert_eq!(code(&standby).as_deref(), Some(PG_STANDBY));
        let minimal = Preflight {
            wal_level: "minimal".into(),
            ..good()
        };
        assert_eq!(code(&minimal).as_deref(), Some(PG_WAL_LEVEL_MINIMAL));
        let other = Preflight {
            sysid: SYSID + 1,
            ..good()
        };
        assert_eq!(code(&other).as_deref(), Some(SOURCE_INSTANCE_CHANGED));
    }

    #[test]
    fn every_way_of_not_archiving_names_the_three_statements() {
        let cases = [
            Preflight {
                archive_mode: "off".into(),
                ..good()
            },
            Preflight {
                archive_command: "cp %p /mnt/%f".into(),
                ..good()
            },
            Preflight {
                archive_command: String::new(),
                ..good()
            },
            Preflight {
                archive_library: "basic_archive".into(),
                ..good()
            },
            Preflight {
                restart_pending: true,
                ..good()
            },
        ];
        for case in cases {
            let refused = check_preflight(&case, SYSID, &expected()).unwrap_err();
            assert_eq!(refused.error_code, PG_ARCHIVE_NOT_CONFIGURED);
            let detail = &refused.error_detail["alter_system"];
            assert_eq!(
                detail.lines().collect::<Vec<_>>(),
                [
                    "ALTER SYSTEM SET archive_mode = 'on';",
                    "ALTER SYSTEM SET archive_command = '/usr/local/bin/lodestore-agent wal-archive %p %f';",
                    "ALTER SYSTEM SET archive_timeout = '60s';",
                ]
            );
            assert!(refused.error_message.contains("restart"));
        }
        assert_eq!(alter_system_lines(Path::new(EXE)), alter_lines(&expected()));
    }

    #[test]
    fn the_end_segment_is_the_one_before_a_stop_on_a_boundary() {
        let seg = 16u64 << 20;
        assert_eq!(
            end_file(1, Lsn(3 * seg), seg).as_deref(),
            Some("000000010000000000000002")
        );
        assert_eq!(
            end_file(1, Lsn(3 * seg + 40), seg).as_deref(),
            Some("000000010000000000000003")
        );
        assert_eq!(end_file(1, Lsn(0), seg), None);
    }

    #[test]
    fn tablespace_paths_come_back_as_the_bytes_the_server_holds() {
        let line = |oid: u32, path: &[u8]| format!("{oid}|{}", HEXLOWER.encode(path));
        let lines = [line(16392, b"/ts/one"), line(16393, b"/ts/\xff\xfe two")];
        assert_eq!(
            parse_tablespaces(&lines),
            Some(vec![
                (16392, b"/ts/one".to_vec()),
                (16393, b"/ts/\xff\xfe two".to_vec())
            ])
        );
        assert_eq!(parse_tablespaces(&[]), Some(Vec::new()));
        for bad in ["16392", "x|2f", "16392|zz", "16392|2f|2f"] {
            assert_eq!(parse_tablespaces(&[bad.to_string()]), None, "{bad}");
        }
    }

    #[test]
    fn the_session_pings_well_inside_any_idle_limit() {
        assert_eq!(PING_EVERY, Duration::from_secs(60));
        assert!(PING_TIMEOUT <= Duration::from_secs(30));
    }

    fn preflight_line() -> String {
        let hex = |s: &str| HEXLOWER.encode(s.as_bytes());
        [
            "false".to_string(),
            "on".into(),
            hex("cp %p /a/%f"),
            hex(""),
            "60".into(),
            "replica".into(),
            SYSID.to_string(),
            hex("/var/lib/pg"),
            "16777216".into(),
            "300".into(),
            "180002".into(),
            "".into(),
            "UTC".into(),
            hex("/etc/pg/postgresql.conf"),
            hex("/etc/pg/pg_hba.conf"),
            hex("/etc/pg/pg_ident.conf"),
        ]
        .join("|")
    }

    #[test]
    fn the_preflight_answer_is_read_and_a_bad_one_is_not() {
        let p = parse_preflight(&[preflight_line()]).unwrap();
        assert_eq!(p.sysid, SYSID);
        assert_eq!(p.archive_command, "cp %p /a/%f");
        assert_eq!(p.seg_size, 16 << 20);
        assert!(!p.restart_pending && !p.standby);
        assert_eq!(p.config_files.len(), 3);
        assert_eq!(p.data_directory, Path::new("/var/lib/pg"));
        assert!(parse_preflight(&[]).is_none());
        assert!(parse_preflight(&[preflight_line(), preflight_line()]).is_none());
        assert!(parse_preflight(&["a|b".into()]).is_none());
        assert!(parse_preflight(&[preflight_line().replace("16777216", "12345")]).is_none());
        assert!(parse_preflight(&[preflight_line().replace("60", "x")]).is_none());
    }

    fn label_text() -> String {
        "START WAL LOCATION: 0/2000028 (file 000000010000000000000002)\nCHECKPOINT LOCATION: 0/2000080\nBACKUP METHOD: streamed\nBACKUP FROM: primary\nSTART TIME: 2026-12-17 23:40:05 UTC\nLABEL: lodestore job\nSTART TIMELINE: 1\n".to_string()
    }

    #[test]
    fn the_stop_answer_gives_the_label_the_timeline_and_the_end_file() {
        let seg = 16u64 << 20;
        let line = format!(
            "0/3000000|000000010000000000000003|{}|{}",
            HEXLOWER.encode(label_text().as_bytes()),
            HEXLOWER.encode(b"16392 /ts/one\n")
        );
        let stop = parse_stop(&[line], seg).unwrap();
        assert_eq!(stop.lsn, Lsn(3 * seg));
        assert_eq!(stop.tli, 1);
        assert_eq!(stop.end_file, "000000010000000000000002");
        assert_eq!(stop.spcmap, b"16392 /ts/one\n");
        assert!(stop.parsed.from_primary);
        assert!(stop.parsed.start_lsn <= stop.lsn);
        for bad in [
            "0/3000000|000000010000000000000003|zz|".to_string(),
            "0/1000000|000000010000000000000003|".to_string()
                + &HEXLOWER.encode(label_text().as_bytes())
                + "|",
            "0/3000000|000000000000000000000003|".to_string()
                + &HEXLOWER.encode(label_text().as_bytes())
                + "|",
        ] {
            assert_eq!(
                parse_stop(&[bad], seg).unwrap_err().error_code,
                PG_BACKUP_ABORTED
            );
        }
    }
}
