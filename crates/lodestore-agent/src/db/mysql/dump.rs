//! A MySQL or MariaDB backup: what the server says about the schema, the
//! users with rights on it, and the stream of `mysqldump` or `mariadb-dump`
//! that is accepted only if it ends with the line the client prints last.

use std::ffi::OsString;
use std::io::{self, Cursor, Read};

use lodestore_format::db::{BinlogState, DbEngine, DbMeta, MAX_DB_SMALL_FILE, NonTx, NonTxMode};
use lodestore_format::source::SourceKey;
use lodestore_format::writer::Deadline;
use lodestore_proto::agent::v1::JobSpec;

use super::{
    FindError, MyServer, MyTool, QUERY_TIMEOUT, QueryError, client_refused, client_spec,
    find_server, mysql_key, query, text_of,
};
use crate::db::clients::{MyClients, mysql_clients};
use crate::db::process::{ChildReader, Spec, run_buffered};
use crate::db::quote::{mysql_account, mysql_text};
use crate::db::{Refused, refuse};
use crate::jobs::JobCtx;
use crate::jobs::db_backup::{DbDump, StopFlag, guarded};

const SYSTEM_SCHEMAS: [&str; 4] = ["mysql", "information_schema", "performance_schema", "sys"];
const HEAD_LIMIT: usize = 1 << 20;
const TAIL_WINDOW: usize = 64;
const MAX_NONTX_LISTED: usize = 1000;
const MAX_GRANTEES: usize = 1000;
const MAX_NONTX_TEXT: usize = 256;
const MAX_GTID: usize = 256;
const COMPLETED: &[u8] = b"-- Dump completed";
const GRANTS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The last bytes of a stream, to tell whether its last line is
/// `-- Dump completed`.
#[derive(Default)]
pub(crate) struct Tail {
    window: Vec<u8>,
    dropped: bool,
}

impl Tail {
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        if self.window.len() > TAIL_WINDOW {
            let over = self.window.len() - TAIL_WINDOW;
            self.window.drain(..over);
            self.dropped = true;
        }
    }

    pub(crate) fn completed(&self) -> bool {
        let mut text = &self.window[..];
        while let [rest @ .., b'\n' | b'\r' | b' ' | b'\t'] = text {
            text = rest;
        }
        let line = match text.iter().rposition(|&b| b == b'\n') {
            Some(at) => &text[at + 1..],
            None if self.dropped => return false,
            None => text,
        };
        line == COMPLETED
    }
}

/// `inner`, whose end is reported only if the last line it gave is
/// `-- Dump completed`: a client that exits 0 after a cut stream is no proof.
pub(crate) struct TailCheck<R> {
    inner: R,
    tail: Tail,
}

impl<R> TailCheck<R> {
    pub(crate) fn new(inner: R) -> Self {
        TailCheck {
            inner,
            tail: Tail::default(),
        }
    }
}

impl<R: Read> Read for TailCheck<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.tail.push(&buf[..n]);
        } else if !buf.is_empty() && !self.tail.completed() {
            return Err(io::Error::other(
                "the dump does not end with the line \"-- Dump completed\"",
            ));
        }
        Ok(n)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// What the header says after a key.
enum Quoted {
    /// The key is not there.
    Absent,
    Value(Vec<u8>),
    /// The key is there, but its value is longer than the scan reads or the
    /// header ends before it is closed.
    TooLong,
}

/// The text between the quotes after `key`, up to the `;` outside quotes.
fn quoted_value(text: &[u8], key: &[u8]) -> Quoted {
    let Some(at) = find(text, key) else {
        return Quoted::Absent;
    };
    let mut out = Vec::new();
    let mut quoted = false;
    for &b in &text[at + key.len()..] {
        match b {
            b'\'' => quoted = !quoted,
            b';' if !quoted => return Quoted::Value(out),
            _ if quoted => out.push(b),
            _ => {}
        }
        if out.len() > 8 * MAX_GTID {
            return Quoted::TooLong;
        }
    }
    Quoted::TooLong
}

fn file_name_ok(name: &[u8]) -> bool {
    (1..=255).contains(&name.len())
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The binary log position and GTID a dump says it is consistent with,
/// from what it prints before its first table: `--source-data=2` for MySQL
/// (the GTID from `--set-gtid-purged=COMMENTED`), `--master-data=2` for
/// MariaDB.
pub(crate) fn parse_dump_header(head: &[u8], engine: DbEngine) -> BinlogState {
    let head = &head[..head.len().min(HEAD_LIMIT)];
    let text = &head[..find(head, b"CREATE TABLE").unwrap_or(head.len())];
    let position = text.split(|&b| b == b'\n').find_map(|line| {
        let rest = line
            .strip_prefix(b"-- CHANGE REPLICATION SOURCE TO ")
            .or_else(|| line.strip_prefix(b"-- CHANGE MASTER TO "))?;
        let file = quoted_value_in(rest, b"_LOG_FILE=")?;
        let pos = number_after(rest, b"_LOG_POS=")?;
        Some((file, pos))
    });
    let Some((file, pos)) = position else {
        return BinlogState::Unavailable;
    };
    if !file_name_ok(&file) {
        return BinlogState::Unavailable;
    }
    let key: &[u8] = if engine == DbEngine::Mariadb {
        b"-- SET GLOBAL gtid_slave_pos="
    } else {
        b"GTID_PURGED="
    };
    let gtid: Vec<u8> = match quoted_value(text, key) {
        Quoted::Absent => Vec::new(),
        Quoted::Value(value) => value
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect(),
        Quoted::TooLong => {
            return BinlogState::On {
                file: String::from_utf8_lossy(&file).into_owned(),
                pos,
                gtid: None,
                gtid_in_dump: true,
            };
        }
    };
    let gtid = gtid.strip_prefix(b"+").unwrap_or(&gtid);
    if !gtid
        .iter()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b',' | b'-'))
    {
        return BinlogState::Unavailable;
    }
    let (gtid, gtid_in_dump) = match gtid.len() {
        0 => (None, false),
        n if n > MAX_GTID => (None, true),
        _ => (String::from_utf8(gtid.to_vec()).ok(), false),
    };
    BinlogState::On {
        file: String::from_utf8_lossy(&file).into_owned(),
        pos,
        gtid,
        gtid_in_dump,
    }
}

/// The value of `KEY='...'` on one line.
fn quoted_value_in(line: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let start = find(line, key)? + key.len();
    let rest = line[start..].strip_prefix(b"'")?;
    let end = rest.iter().position(|&b| b == b'\'')?;
    Some(rest[..end].to_vec())
}

fn number_after(line: &[u8], key: &[u8]) -> Option<u64> {
    let start = find(line, key)? + key.len();
    let digits: Vec<u8> = line[start..]
        .iter()
        .copied()
        .take_while(u8::is_ascii_digit)
        .collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

/// The tables the policy talks about: `name(ENGINE)` of as many as fit in
/// `MAX_NONTX_TEXT` bytes, cut at the end of an element; a name the layout
/// cannot hold is left out, and `total` still counts it.
pub(crate) fn nontx_meta(tables: &[(String, String)], total: u32, mode: NonTxMode) -> NonTx {
    let mut listed = Vec::new();
    let mut size = 0;
    for (name, engine) in tables {
        let item = format!("{name}({engine})");
        if item.contains(',') || item.chars().any(char::is_control) || item.len() > MAX_NONTX_TEXT {
            continue;
        }
        let add = item.len() + usize::from(!listed.is_empty());
        if size + add > MAX_NONTX_TEXT {
            break;
        }
        size += add;
        listed.push(item);
    }
    NonTx {
        mode,
        total,
        tables: listed,
    }
}

struct Facts {
    charset: String,
    collation: String,
    size: u64,
    nontx: Vec<(String, String)>,
    nontx_total: u32,
    log_bin: bool,
    reload: bool,
}

fn probe_sql(schema: &str) -> String {
    let s = mysql_text(schema);
    let nontx = format!(
        "FROM information_schema.TABLES t LEFT JOIN information_schema.ENGINES e \
         ON e.ENGINE = t.ENGINE WHERE BINARY t.TABLE_SCHEMA = BINARY {s} \
         AND t.TABLE_TYPE = 'BASE TABLE' AND COALESCE(e.TRANSACTIONS, 'NO') <> 'YES'"
    );
    format!(
        "SELECT 'c', DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME \
         FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = BINARY {s};\n\
         SELECT 'z', COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) \
         FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY {s};\n\
         SELECT 'N', COUNT(*) {nontx};\n\
         SELECT 'n', t.TABLE_NAME, t.ENGINE {nontx} ORDER BY t.TABLE_NAME LIMIT {};\n\
         SELECT 'b', @@log_bin;\n\
         SELECT 'r', COUNT(*) FROM information_schema.USER_PRIVILEGES \
         WHERE PRIVILEGE_TYPE = 'RELOAD' AND GRANTEE = CONCAT('''', \
         SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', \
         SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''');\n",
        MAX_NONTX_LISTED + 1
    )
}

fn number(field: &[u8]) -> Option<u64> {
    text_of(field)?.split('.').next()?.parse().ok()
}

async fn read_facts(
    server: &MyServer,
    clients: &MyClients,
    schema: &str,
) -> Result<Option<Facts>, QueryError> {
    let rows = query(server, clients, &probe_sql(schema), QUERY_TIMEOUT).await?;
    let mut facts = Facts {
        charset: String::new(),
        collation: String::new(),
        size: 0,
        nontx: Vec::new(),
        nontx_total: 0,
        log_bin: false,
        reload: false,
    };
    let mut found = false;
    let odd = || QueryError::Failed {
        code: None,
        text: "the server answered in an unexpected form".into(),
    };
    for row in &rows {
        let field = |i: usize| row.get(i).map(Vec::as_slice);
        match (field(0), row.len()) {
            (Some(b"c"), 3) => {
                found = true;
                facts.charset = text_of(&row[1]).ok_or_else(odd)?.to_string();
                facts.collation = text_of(&row[2]).ok_or_else(odd)?.to_string();
            }
            (Some(b"z"), 2) => facts.size = number(&row[1]).ok_or_else(odd)?,
            (Some(b"N"), 2) => {
                facts.nontx_total = number(&row[1])
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(odd)?;
            }
            (Some(b"n"), 3) => facts.nontx.push((
                text_of(&row[1]).ok_or_else(odd)?.to_string(),
                text_of(&row[2]).ok_or_else(odd)?.to_string(),
            )),
            (Some(b"b"), 2) => facts.log_bin = number(&row[1]) == Some(1),
            (Some(b"r"), 2) => facts.reload = number(&row[1]).is_some_and(|n| n > 0),
            _ => return Err(odd()),
        }
    }
    Ok(found.then_some(facts))
}

/// `SHOW ... STATUS` of the binary log, which the dump's `--source-data`
/// reads too: whether the login may.
async fn binlog_status_readable(server: &MyServer, clients: &MyClients) -> bool {
    let sql = if server.mariadb {
        "SHOW BINLOG STATUS;\n"
    } else {
        "SHOW BINARY LOG STATUS;\n"
    };
    query(server, clients, sql, QUERY_TIMEOUT).await.is_ok()
}

fn create_props(facts: &Facts) -> std::collections::BTreeMap<String, String> {
    let fine = |v: &str| {
        (1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    [("charset", &facts.charset), ("collation", &facts.collation)]
        .into_iter()
        .filter(|(_, v)| fine(v))
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

fn nontx_mode(spec: &JobSpec) -> Result<NonTxMode, Refused> {
    match spec
        .source
        .as_ref()
        .map_or("", |s| s.non_transactional.as_str())
    {
        "" | "warn" => Ok(NonTxMode::Warn),
        "lock" => Ok(NonTxMode::Lock),
        "fail" => Ok(NonTxMode::Fail),
        _ => Err(refuse(
            "source_invalid",
            "nonTransactional is not warn, lock or fail",
        )),
    }
}

fn dump_failed(text: &str) -> Refused {
    refuse("db_dump_failed", text)
}

/// The arguments of the dump client after the login, the schema last behind
/// `--` so that no name can be an option.
fn dump_args(server: &MyServer, schema: &str, lock: bool, binlog_position: bool) -> Vec<OsString> {
    let mut args = server.login.args(MyTool::Dump);
    let mut flags = vec![
        if lock {
            "--lock-tables"
        } else {
            "--single-transaction"
        },
        "--quick",
        "--routines",
        "--events",
        "--triggers",
        "--hex-blob",
        "--no-tablespaces",
        "--skip-dump-date",
        "--default-character-set=utf8mb4",
    ];
    if !server.mariadb {
        flags.push("--set-gtid-purged=COMMENTED");
    }
    if binlog_position {
        flags.push(if server.mariadb {
            "--master-data=2"
        } else {
            "--source-data=2"
        });
    }
    args.extend(flags.into_iter().map(OsString::from));
    args.push("--".into());
    args.push(schema.into());
    args
}

fn read_head<R: Read>(mut reader: R) -> io::Result<(Vec<u8>, R)> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 8192];
    while head.len() < HEAD_LIMIT && find(&head, b"CREATE TABLE").is_none() {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..n]);
    }
    Ok((head, reader))
}

pub(crate) async fn prepare(
    ctx: &JobCtx,
    spec: &JobSpec,
    key: &SourceKey,
    deadline: Deadline,
) -> Result<DbDump, Refused> {
    let db = ctx.db();
    let not_found = (
        "source_not_found",
        "The schema of this instance is not on the server any more.",
    );
    let (server_id, schema) = mysql_key(key).ok_or_else(|| {
        refuse(
            "source_invalid",
            "the job's instance key is not a mysql key",
        )
    })?;
    if SYSTEM_SCHEMAS
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&schema))
    {
        return Err(refuse(not_found.0, not_found.1));
    }
    let mode = nontx_mode(spec)?;
    let server = find_server(ctx.paths(), db, &server_id)
        .await
        .map_err(|e: FindError| {
            e.refused((
                "source_not_found",
                "No MySQL or MariaDB server of this host has the identifier of this instance.",
            ))
        })?;
    let clients = mysql_clients(&db.clients, server.mariadb, &server.version)
        .await
        .map_err(|e| client_refused(&e))?;
    let facts = read_facts(&server, &clients, &schema)
        .await
        .map_err(|e| e.refused("cannot read the schema"))?
        .ok_or_else(|| refuse(not_found.0, not_found.1))?;

    let nontx = (facts.nontx_total > 0).then(|| nontx_meta(&facts.nontx, facts.nontx_total, mode));
    let listed = nontx
        .as_ref()
        .map_or_else(String::new, |n| n.tables.join(", "));
    let mut warnings = Vec::new();
    if let Some(nontx) = &nontx {
        match mode {
            NonTxMode::Fail => {
                return Err(refuse(
                    "db_nontx_tables",
                    &format!(
                        "The schema {schema} has {} table(s) in an engine without transactions ({listed}) and the policy says nonTransactional: fail. Nothing was backed up.",
                        nontx.total
                    ),
                ));
            }
            NonTxMode::Warn => warnings.push((
                "db_nontx_tables".to_string(),
                format!(
                    "The schema {schema} has {} table(s) in an engine without transactions ({listed}). They are not dumped in the same transaction as the rest; set nonTransactional: lock to lock them for the dump.",
                    nontx.total
                ),
            )),
            NonTxMode::Lock => {}
        }
    }
    let lock = mode == NonTxMode::Lock && facts.nontx_total > 0;
    let binlog_position =
        facts.log_bin && facts.reload && !lock && binlog_status_readable(&server, &clients).await;

    let (side, grant_warnings) = grants_sql(&server, &clients, &schema).await;
    warnings.extend(grant_warnings);

    let stop = StopFlag::watch(ctx.cancel_flag(), deadline);
    let dump_spec = Spec {
        program: clients.dump.clone(),
        args: dump_args(&server, &schema, lock, binlog_position),
        env: Vec::new(),
        account: None,
    };
    let reader = ChildReader::spawn(&dump_spec, stop.flag(), None)
        .map_err(|e| dump_failed(&format!("cannot start {}: {e}", clients.tool)))?;
    let reader = TailCheck::new(reader);
    let engine = if server.mariadb {
        DbEngine::Mariadb
    } else {
        DbEngine::Mysql
    };
    let (head, binlog, reader) = if binlog_position {
        let (head, reader) = tokio::task::spawn_blocking(move || read_head(reader))
            .await
            .map_err(|e| dump_failed(&e.to_string()))?
            .map_err(|e| dump_failed(&format!("{} failed: {e}", clients.tool)))?;
        let state = parse_dump_header(&head, engine);
        (head, state, reader)
    } else if facts.log_bin {
        (Vec::new(), BinlogState::Unavailable, reader)
    } else {
        (Vec::new(), BinlogState::Off, reader)
    };
    let meta = DbMeta {
        engine,
        database: schema,
        server_version: server.version.clone(),
        port: 0,
        client_tool: clients.tool.to_string(),
        client_version: clients.version.clone(),
        db_size: facts.size,
        create: create_props(&facts),
        globals: None,
        binlog: Some(binlog),
        nontx,
        owner: None,
        public_privs: None,
        db_extra: Vec::new(),
    };
    Ok(DbDump {
        key: key.clone(),
        meta,
        side,
        dump: guarded(Cursor::new(head).chain(reader), stop),
        warnings,
    })
}

fn parse_grantee(grantee: &str) -> Option<(String, String)> {
    let inner = grantee.strip_prefix('\'')?.strip_suffix('\'')?;
    let (user, host) = inner.split_once("'@'")?;
    (!user.contains('\'') && !host.contains('\'')).then(|| (user.to_string(), host.to_string()))
}

async fn grants_of(
    server: &MyServer,
    clients: &MyClients,
    account: &str,
) -> Result<Vec<u8>, String> {
    let mut sql = String::new();
    if !server.mariadb {
        sql.push_str("SET SESSION print_identified_with_as_hex = ON;\n");
    }
    sql.push_str(&format!(
        "SHOW CREATE USER {account};\nSHOW GRANTS FOR {account};\n"
    ));
    let spec = client_spec(
        server,
        clients,
        &[
            "--default-character-set=utf8mb4",
            "--batch",
            "--skip-column-names",
        ],
    );
    let ran = run_buffered(&spec, GRANTS_TIMEOUT, Some(sql.as_bytes()))
        .await
        .map_err(|e| e.to_string())?;
    if ran.code != Some(0) {
        return Err(ran.excerpt);
    }
    let mut out = Vec::new();
    for line in ran.stdout.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        out.extend(crate::discovery::unescape(line));
        out.extend_from_slice(b";\n");
    }
    Ok(out)
}

/// The users with a right on exactly this schema and what they may do, as
/// SQL for a person to read; the restore never runs it. A user that cannot
/// be read is left out and said so.
pub(crate) async fn grants_sql(
    server: &MyServer,
    clients: &MyClients,
    schema: &str,
) -> (Vec<u8>, Vec<(String, String)>) {
    let s = mysql_text(schema);
    let sql = format!(
        "SELECT DISTINCT GRANTEE FROM (\
         SELECT GRANTEE FROM information_schema.SCHEMA_PRIVILEGES WHERE BINARY TABLE_SCHEMA = BINARY {s} \
         UNION ALL SELECT GRANTEE FROM information_schema.TABLE_PRIVILEGES WHERE BINARY TABLE_SCHEMA = BINARY {s} \
         UNION ALL SELECT GRANTEE FROM information_schema.COLUMN_PRIVILEGES WHERE BINARY TABLE_SCHEMA = BINARY {s}\
         ) g ORDER BY GRANTEE LIMIT {};\n",
        MAX_GRANTEES + 1
    );
    let mut out = format!(
        "-- Users with privileges on {}. Not applied on restore.\n",
        schema.escape_default()
    )
    .into_bytes();
    let mut skipped = 0u32;
    let grantees = match query(server, clients, &sql, QUERY_TIMEOUT).await {
        Ok(rows) => rows,
        Err(e) => {
            out.extend_from_slice(b"-- The users of this schema could not be read.\n");
            let text = format!(
                "The users with privileges on {schema} could not be read ({}); grants.sql is incomplete.",
                e.text()
            );
            return (out, vec![("db_grants_incomplete".into(), text)]);
        }
    };
    if grantees.len() > MAX_GRANTEES {
        skipped += 1;
    }
    for row in grantees.iter().take(MAX_GRANTEES) {
        let account = row
            .first()
            .and_then(|f| text_of(f))
            .and_then(parse_grantee)
            .and_then(|(user, host)| mysql_account(&user, &host).ok());
        let Some(account) = account else {
            skipped += 1;
            continue;
        };
        match grants_of(server, clients, &account).await {
            Ok(text) if out.len() + text.len() <= MAX_DB_SMALL_FILE => out.extend(text),
            _ => {
                skipped += 1;
                out.extend_from_slice(b"-- The grants of one user could not be read.\n");
            }
        }
    }
    let mut warnings = Vec::new();
    if skipped > 0 {
        warnings.push((
            "db_grants_incomplete".to_string(),
            format!(
                "grants.sql of {schema} lacks {skipped} user(s) or part of the list: their names could not be told apart, or the server refused to show them."
            ),
        ));
    }
    (out, warnings)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const MYSQL_HEAD: &str = "-- MySQL dump 10.13\n--\n-- CHANGE REPLICATION SOURCE TO SOURCE_LOG_FILE='binlog.000003', SOURCE_LOG_POS=157;\n\n/* SET @@GLOBAL.GTID_PURGED='+4f0b1e2c-0000-4000-8000-000000000001:1-5,\n4f0b1e2c-0000-4000-8000-000000000002:1-2'*/;\n\nDROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (\n";
    const MARIA_HEAD: &str = "-- CHANGE MASTER TO MASTER_LOG_FILE='mysql-bin.000001', MASTER_LOG_POS=328;\n-- SET GLOBAL gtid_slave_pos='0-1-1';\nCREATE TABLE `t` (\n";

    #[test]
    fn mysql_header_gives_position_and_gtid() {
        assert_eq!(
            parse_dump_header(MYSQL_HEAD.as_bytes(), DbEngine::Mysql),
            BinlogState::On {
                file: "binlog.000003".into(),
                pos: 157,
                gtid: Some(
                    "4f0b1e2c-0000-4000-8000-000000000001:1-5,4f0b1e2c-0000-4000-8000-000000000002:1-2"
                        .into()
                ),
                gtid_in_dump: false,
            }
        );
    }

    #[test]
    fn mysql_8_4_commented_gtid_form() {
        let head = "-- CHANGE REPLICATION SOURCE TO SOURCE_LOG_FILE='b.1', SOURCE_LOG_POS=4;\n/*!80000 SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'abcdef01-0000-4000-8000-000000000001:1-9';*/\nCREATE TABLE";
        let BinlogState::On { gtid, .. } = parse_dump_header(head.as_bytes(), DbEngine::Mysql)
        else {
            panic!("no position");
        };
        assert_eq!(
            gtid.as_deref(),
            Some("abcdef01-0000-4000-8000-000000000001:1-9")
        );
    }

    #[test]
    fn mariadb_header_gives_position_and_gtid() {
        assert_eq!(
            parse_dump_header(MARIA_HEAD.as_bytes(), DbEngine::Mariadb),
            BinlogState::On {
                file: "mysql-bin.000001".into(),
                pos: 328,
                gtid: Some("0-1-1".into()),
                gtid_in_dump: false,
            }
        );
    }

    #[test]
    fn header_without_a_position_or_with_a_bad_one_is_unavailable() {
        for head in [
            "-- nothing here\nCREATE TABLE t",
            "-- CHANGE MASTER TO MASTER_LOG_FILE='a/b', MASTER_LOG_POS=1;",
            "-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=x;",
            "-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=99999999999999999999;",
            "-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=1;\n-- SET GLOBAL gtid_slave_pos='0-1-1;drop';",
            "CREATE TABLE t\n-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=1;",
        ] {
            assert_eq!(
                parse_dump_header(head.as_bytes(), DbEngine::Mariadb),
                BinlogState::Unavailable,
                "{head}"
            );
        }
    }

    #[test]
    fn a_gtid_too_long_for_the_meta_stays_in_the_dump() {
        let gtid = format!("0-1-{}", "1,".repeat(200));
        let head = format!(
            "-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=1;\n-- SET GLOBAL gtid_slave_pos='{}';\n",
            gtid.trim_end_matches(',')
        );
        assert!(matches!(
            parse_dump_header(head.as_bytes(), DbEngine::Mariadb),
            BinlogState::On {
                gtid: None,
                gtid_in_dump: true,
                ..
            }
        ));
    }

    #[test]
    fn a_gtid_longer_than_the_scan_stays_in_the_dump() {
        let on = |head: String, engine| parse_dump_header(head.as_bytes(), engine);
        let long = format!("{}:1-5", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        let long = vec![long; 90].join(",");
        assert!(long.len() > 8 * MAX_GTID);
        let mysql = format!(
            "-- CHANGE REPLICATION SOURCE TO SOURCE_LOG_FILE='a', SOURCE_LOG_POS=1;\n-- SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '{long}';\n"
        );
        assert!(matches!(
            on(mysql, DbEngine::Mysql),
            BinlogState::On {
                gtid: None,
                gtid_in_dump: true,
                ..
            }
        ));
        let unclosed = format!(
            "-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=1;\n-- SET GLOBAL gtid_slave_pos='0-1-{}",
            "1,".repeat(100)
        );
        assert!(matches!(
            on(unclosed, DbEngine::Mariadb),
            BinlogState::On {
                gtid: None,
                gtid_in_dump: true,
                ..
            }
        ));
        let none = "-- CHANGE MASTER TO MASTER_LOG_FILE='a', MASTER_LOG_POS=1;\n".to_string();
        assert!(matches!(
            on(none, DbEngine::Mariadb),
            BinlogState::On {
                gtid: None,
                gtid_in_dump: false,
                ..
            }
        ));
    }

    proptest! {
        #[test]
        fn any_bytes_are_a_header_or_unavailable(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            for engine in [DbEngine::Mysql, DbEngine::Mariadb] {
                let _ = parse_dump_header(&bytes, engine);
            }
        }

        #[test]
        fn a_position_among_random_lines_is_found(
            before in "[ -~\n]{0,200}",
            file in "[A-Za-z0-9._-]{1,40}",
            pos in any::<u64>(),
        ) {
            prop_assume!(!before.contains("CREATE TABLE") && !before.contains("CHANGE"));
            let head = format!("{before}\n-- CHANGE MASTER TO MASTER_LOG_FILE='{file}', MASTER_LOG_POS={pos};\n");
            prop_assert_eq!(
                parse_dump_header(head.as_bytes(), DbEngine::Mariadb),
                BinlogState::On { file, pos, gtid: None, gtid_in_dump: false }
            );
        }
    }

    #[test]
    fn nontx_list_keeps_names_and_cuts_at_an_element() {
        let tables: Vec<(String, String)> = [("a", "MyISAM"), ("b", "Aria"), ("c", "MEMORY")]
            .map(|(n, e)| (n.to_string(), e.to_string()))
            .to_vec();
        let meta = nontx_meta(&tables, 3, NonTxMode::Warn);
        assert_eq!(meta.tables.join(","), "a(MyISAM),b(Aria),c(MEMORY)");

        let many: Vec<(String, String)> = (0..500)
            .map(|i| (format!("table_{i}"), "MyISAM".to_string()))
            .collect();
        let meta = nontx_meta(&many, 500, NonTxMode::Warn);
        assert_eq!(meta.total, 500);
        let joined = meta.tables.join(",");
        assert!(joined.len() <= MAX_NONTX_TEXT, "{}", joined.len());
        assert!(meta.tables.iter().all(|t| t.ends_with("(MyISAM)")));
        assert!(!meta.tables.is_empty() && meta.tables.len() < 500);

        let odd = vec![
            ("a,b".to_string(), "Aria".to_string()),
            ("tab\there".to_string(), "Aria".to_string()),
            ("fine".to_string(), "Aria".to_string()),
        ];
        assert_eq!(nontx_meta(&odd, 3, NonTxMode::Warn).tables, ["fine(Aria)"]);
    }

    #[test]
    fn the_tail_check_accepts_only_a_dump_that_ends_the_client_way() {
        let read = |parts: &[&[u8]]| {
            struct Parts(std::collections::VecDeque<Vec<u8>>);
            impl Read for Parts {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    let Some(mut part) = self.0.pop_front() else {
                        return Ok(0);
                    };
                    let n = part.len().min(buf.len());
                    buf[..n].copy_from_slice(&part[..n]);
                    if n < part.len() {
                        self.0.push_front(part.split_off(n));
                    }
                    Ok(n)
                }
            }
            let mut r = TailCheck::new(Parts(parts.iter().map(|p| p.to_vec()).collect()));
            let mut sink = Vec::new();
            r.read_to_end(&mut sink).map(|_| sink)
        };
        let long = vec![b'x'; 500];
        assert!(read(&[b"-- Dump completed\n"]).is_ok());
        assert!(read(&[&long, b"\n\n-- Dump", b" completed\n\n"]).is_ok());
        assert!(read(&[b"-- Dump completed"]).is_ok());
        assert!(read(&[b""]).is_err());
        assert!(read(&[b"INSERT INTO t VALUES (1);\n"]).is_err());
        assert!(read(&[b"-- Dump completed\nINSERT INTO t VALUES (1);\n"]).is_err());
        assert!(read(&[&long, b"-- Dump completed\n"]).is_err());
        assert!(read(&[b"-- Dump completed on 2026-01-01\n"]).is_err());
    }

    #[test]
    fn grantees_are_taken_apart_only_when_clear() {
        assert_eq!(parse_grantee("'app'@'%'"), Some(("app".into(), "%".into())));
        assert_eq!(
            parse_grantee("''@'localhost'"),
            Some((String::new(), "localhost".into()))
        );
        for bad in ["app@%", "'a'b'@'%'", "'a'@'b'@'c'", "'a'@'%"] {
            assert_eq!(parse_grantee(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_dump_arguments_put_the_schema_last_behind_a_double_dash() {
        use crate::db::credentials::MyAuth;
        let server = MyServer {
            login: super::super::MyLogin {
                socket: "/run/m.sock".into(),
                auth: MyAuth::SocketRoot,
            },
            version: "8.4.3".into(),
            mariadb: false,
        };
        let args = dump_args(&server, "--all-databases", false, true);
        let text: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(&text[text.len() - 2..], ["--", "--all-databases"]);
        for wanted in [
            "--single-transaction",
            "--set-gtid-purged=COMMENTED",
            "--source-data=2",
            "--no-tablespaces",
            "--skip-dump-date",
        ] {
            assert!(text.iter().any(|a| a == wanted), "{wanted}");
        }
        let overrides = text.iter().position(|a| a == "--where=1").unwrap();
        assert!(
            text.iter()
                .position(|a| a == "--single-transaction")
                .unwrap()
                > overrides
        );

        let locked = dump_args(&server, "shop", true, false);
        let text: Vec<String> = locked
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(text.iter().any(|a| a == "--lock-tables"));
        assert!(
            !text
                .iter()
                .any(|a| a == "--single-transaction" || a == "--source-data=2")
        );
    }
}
