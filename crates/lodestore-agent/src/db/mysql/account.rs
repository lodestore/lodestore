//! The temporary account that loads the dump of a restore into a MySQL or
//! MariaDB schema: it has the rights of one schema and nothing else, so the
//! server, not a filter, stops a dump from touching anything outside it.

use std::fmt;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use super::filter::{Definer, DefinerEntry, LINK_ENGINES};
use super::{FindError, MyLogin, MyServer, QUERY_TIMEOUT, QueryError, find_server, query, text_of};
use crate::Paths;
use crate::db::DbJobs;
use crate::db::clients::{MyClients, mysql_clients};
use crate::db::credentials::MyAuth;
use crate::db::quote::{mysql_account, mysql_grant_db, mysql_ident, mysql_text};
use crate::db::recovery::{Outcome, Record, Records, Repair};

const PREFIX: &str = "lodestore_r_";
pub(super) const HOST: &str = "localhost";
const PASSWORD_LEN: usize = 40;
const PASSWORD_ALPHABET: &[u8; 63] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-";
const ER_CANNOT_USER: u32 = 1396;
const ER_NO_SUCH_THREAD: u32 = 1094;
const ER_SPECIFIC_ACCESS_DENIED: u32 = 1227;
/// What `SHOW GRANTS FOR PUBLIC` gets from a server without `PUBLIC`: a
/// syntax error, or no grant for a user of that name.
const NO_PUBLIC: [u32; 2] = [1064, 1141];

/// What the account may do in its one schema: an explicit list, never `ALL`,
/// never a global right, never `GRANT OPTION`.
pub(super) const LOAD_PRIVILEGES: &str = "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES, CREATE VIEW, SHOW VIEW, TRIGGER, CREATE ROUTINE, ALTER ROUTINE, EXECUTE, EVENT, LOCK TABLES";

pub(super) struct LoadAccount {
    pub name: String,
    password: Zeroizing<String>,
}

impl fmt::Debug for LoadAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadAccount")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn strong(password: &str) -> bool {
    password.bytes().any(|b| b.is_ascii_uppercase())
        && password.bytes().any(|b| b.is_ascii_lowercase())
        && password.bytes().any(|b| b.is_ascii_digit())
        && password.contains('-')
}

impl LoadAccount {
    pub(super) fn generate() -> Result<LoadAccount, String> {
        let random = |bytes: &mut [u8]| {
            getrandom::fill(bytes).map_err(|e| format!("no random bytes for the account: {e}"))
        };
        let mut id = [0u8; 10];
        random(&mut id)?;
        let name = format!("{PREFIX}{}", HEXLOWER.encode(&id));
        loop {
            let mut password = Zeroizing::new(String::with_capacity(PASSWORD_LEN));
            while password.len() < PASSWORD_LEN {
                let mut bytes = Zeroizing::new([0u8; 32]);
                random(bytes.as_mut_slice())?;
                for &b in bytes.iter().filter(|&&b| b < 252) {
                    if password.len() < PASSWORD_LEN {
                        password.push(char::from(PASSWORD_ALPHABET[usize::from(b) % 63]));
                    }
                }
            }
            if strong(&password) {
                return Ok(LoadAccount { name, password });
            }
        }
    }
}

/// The names this agent gives to the accounts it makes.
pub(super) fn is_load_account(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|hex| {
        hex.len() == 20 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Everything about the server that decides whether the account gets more
/// than the rights of its schema, and how the scripts for it are written.
#[derive(Debug, Clone, Default)]
pub(super) struct ServerFacts {
    pub mariadb: bool,
    pub log_bin: bool,
    pub binlog_format: String,
    pub trust: bool,
    pub partial_revokes: bool,
    pub mandatory_roles: String,
    pub wsrep_on: bool,
    pub lower_case_table_names: u8,
    /// MySQL writes statements to the general log as they came, passwords
    /// and all, and the general log is on.
    pub raw_general_log: bool,
    pub sees_all_objects: bool,
    pub public_grants: Vec<String>,
    pub anonymous_rows: Vec<String>,
    /// The storage engines of `LINK_ENGINES` the server can make a table of.
    pub link_engines: Vec<String>,
}

pub(super) fn facts_sql() -> String {
    "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('log_bin', 'log_bin_trust_function_creators', 'binlog_format', 'partial_revokes', 'mandatory_roles', 'wsrep_on', 'lower_case_table_names', 'log_raw', 'general_log');\n".to_string()
}

/// The storage engines whose table connects to a server, the server itself
/// among them, that a table of the schema could use.
pub(super) fn link_engines_sql() -> String {
    let names: Vec<String> = LINK_ENGINES.iter().map(|e| format!("'{e}'")).collect();
    format!(
        "SELECT ENGINE FROM information_schema.ENGINES WHERE UPPER(ENGINE) IN ({}) AND SUPPORT IN ('YES', 'DEFAULT');\n",
        names.join(", ")
    )
}

/// The names in the rows of [`link_engines_sql`].
pub(super) fn parse_link_engines(rows: &[Vec<Vec<u8>>]) -> Vec<String> {
    rows.iter().map(|r| field(r, 0)).collect()
}

pub(super) fn public_grants_sql() -> String {
    "SHOW GRANTS FOR PUBLIC;\n".to_string()
}

/// Rows of the privilege tables of an anonymous account that apply to a
/// login from `localhost`: `mysql.db` rows of `User = ''` reach every
/// account, and so do the table, column and routine ones.
pub(super) fn anonymous_rows_sql() -> String {
    let text = |expr: &str| format!("CONVERT({expr} USING utf8mb4)");
    let mut parts = Vec::new();
    for (kind, table, what) in [
        ("db", "db", "Db".to_string()),
        (
            "tables_priv",
            "tables_priv",
            "CONCAT(Db, '.', Table_name)".to_string(),
        ),
        (
            "columns_priv",
            "columns_priv",
            "CONCAT(Db, '.', Table_name, '.', Column_name)".to_string(),
        ),
        (
            "procs_priv",
            "procs_priv",
            "CONCAT(Db, '.', Routine_name)".to_string(),
        ),
    ] {
        parts.push(format!(
            "SELECT '{kind}', {}, {} FROM mysql.{table} WHERE User = '' AND 'localhost' LIKE Host",
            text("Host"),
            text(&what)
        ));
    }
    parts.push(format!(
        "SELECT 'global', {}, {} FROM information_schema.USER_PRIVILEGES WHERE GRANTEE LIKE '''''@%' AND PRIVILEGE_TYPE <> 'USAGE' AND '''localhost''' LIKE SUBSTRING_INDEX(GRANTEE, '@', -1)",
        text("SUBSTRING_INDEX(GRANTEE, '@', -1)"),
        text("PRIVILEGE_TYPE"),
    ));
    format!("{};\n", parts.join("\nUNION ALL "))
}

/// The global rights of the login of the agent that it needs to see every
/// object of every definer.
pub(super) fn visibility_sql() -> String {
    "SELECT PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = CONCAT('''', SUBSTRING_INDEX(CURRENT_USER(), '@', 1), '''@''', SUBSTRING_INDEX(CURRENT_USER(), '@', -1), '''') AND PRIVILEGE_TYPE IN ('SELECT', 'TRIGGER', 'EVENT');\n".to_string()
}

fn field(row: &[Vec<u8>], i: usize) -> String {
    row.get(i)
        .map(|f| String::from_utf8_lossy(f).into_owned())
        .unwrap_or_default()
}

fn on(value: &str) -> bool {
    matches!(value.to_ascii_uppercase().as_str(), "ON" | "1" | "TRUE")
}

pub(super) fn parse_facts(
    mariadb: bool,
    variables: &[Vec<Vec<u8>>],
    visibility: &[Vec<Vec<u8>>],
    public: &[Vec<Vec<u8>>],
    anonymous: &[Vec<Vec<u8>>],
) -> ServerFacts {
    let mut facts = ServerFacts {
        mariadb,
        binlog_format: "ROW".to_string(),
        ..ServerFacts::default()
    };
    let (mut log_raw, mut general_log) = (false, false);
    for row in variables {
        let value = field(row, 1);
        match field(row, 0).as_str() {
            "log_bin" => facts.log_bin = on(&value),
            "log_bin_trust_function_creators" => facts.trust = on(&value),
            "binlog_format" if !value.is_empty() => {
                facts.binlog_format = value.to_ascii_uppercase()
            }
            "partial_revokes" => facts.partial_revokes = on(&value),
            "mandatory_roles" => facts.mandatory_roles = value,
            "wsrep_on" => facts.wsrep_on = on(&value),
            "lower_case_table_names" => facts.lower_case_table_names = value.parse().unwrap_or(0),
            "log_raw" => log_raw = on(&value),
            "general_log" => general_log = on(&value),
            _ => {}
        }
    }
    facts.raw_general_log = !mariadb && log_raw && general_log;
    let seen: Vec<String> = visibility.iter().map(|r| field(r, 0)).collect();
    facts.sees_all_objects = ["SELECT", "TRIGGER", "EVENT"]
        .iter()
        .all(|wanted| seen.iter().any(|s| s == wanted));
    facts.public_grants = public.iter().map(|r| field(r, 0)).collect();
    facts.anonymous_rows = anonymous
        .iter()
        .map(|r| {
            format!(
                "{} of host {} on {}",
                field(r, 0),
                field(r, 1).trim_matches('\''),
                field(r, 2)
            )
        })
        .collect();
    facts
}

/// Reads what [`parse_facts`] needs from the server of the job; a server
/// that cannot answer (the agent's login does not read `mysql.*`) is an
/// error, not a clean bill.
pub(super) async fn facts(
    server: &MyServer,
    clients: &MyClients,
) -> Result<ServerFacts, QueryError> {
    let variables = query(server, clients, &facts_sql(), QUERY_TIMEOUT).await?;
    let visibility = query(server, clients, &visibility_sql(), QUERY_TIMEOUT).await?;
    let anonymous = query(server, clients, &anonymous_rows_sql(), QUERY_TIMEOUT).await?;
    let engines = query(server, clients, &link_engines_sql(), QUERY_TIMEOUT).await?;
    let public = if server.mariadb {
        public_or_none(query(server, clients, &public_grants_sql(), QUERY_TIMEOUT).await)?
    } else {
        Vec::new()
    };
    let mut facts = parse_facts(server.mariadb, &variables, &visibility, &public, &anonymous);
    facts.link_engines = parse_link_engines(&engines);
    Ok(facts)
}

/// The grants of `PUBLIC`, none on a server that has no `PUBLIC`; any other
/// error is not a clean bill.
fn public_or_none(
    read: Result<Vec<Vec<Vec<u8>>>, QueryError>,
) -> Result<Vec<Vec<Vec<u8>>>, QueryError> {
    match read {
        Err(e) if e.code().is_some_and(|c| NO_PUBLIC.contains(&c)) => Ok(Vec::new()),
        other => other,
    }
}

/// Why the account of this server would get more than the rights of one
/// schema, or `None` if it would not.
pub(super) fn isolation_problem(facts: &ServerFacts) -> Option<String> {
    if !facts.mandatory_roles.trim().is_empty() {
        return Some(format!(
            "the server gives every account the roles of mandatory_roles ({}); empty it or restore by hand",
            facts.mandatory_roles
        ));
    }
    let usage = |grant: &str| {
        grant
            .replace('`', "")
            .eq_ignore_ascii_case("GRANT USAGE ON *.* TO PUBLIC")
    };
    if let Some(grant) = facts.public_grants.iter().find(|g| !usage(g)) {
        return Some(format!(
            "the server gives every account the rights of PUBLIC ({grant}); revoke them or restore by hand"
        ));
    }
    if !facts.link_engines.is_empty() {
        return Some(format!(
            "the server has the storage engine {}, whose table connects to a server, this one among them, as an account the table names; uninstall it or restore by hand",
            facts.link_engines.join(", ")
        ));
    }
    facts.anonymous_rows.first().map(|row| {
        format!(
            "an anonymous account (User = '') has rights that every account gets ({row}); drop that account or revoke its rights, or restore by hand"
        )
    })
}

/// Keeps the statements of a script that holds a password out of the logs
/// that would keep its text: on MariaDB the general and the slow log, on
/// MySQL the general log when it is written raw (MySQL hides passwords in
/// the others).
fn log_off_sql(facts: &ServerFacts) -> &'static str {
    if facts.mariadb {
        "SET SESSION sql_log_off = ON;\nSET SESSION log_slow_query = OFF;\n"
    } else if facts.raw_general_log {
        "SET SESSION sql_log_off = ON;\n"
    } else {
        ""
    }
}

/// Keeps a script about the account out of the binary log. The scripts that
/// hold no password stop at this: on MariaDB `sql_log_off` takes `SUPER`.
fn binlog_off_sql(facts: &ServerFacts) -> &'static str {
    if facts.log_bin && !facts.wsrep_on {
        "SET SESSION sql_log_bin = 0;\n"
    } else {
        ""
    }
}

fn session_sql(facts: &ServerFacts) -> String {
    format!("{}{}", binlog_off_sql(facts), log_off_sql(facts))
}

fn account_of(name: &str) -> Result<String, String> {
    if !is_load_account(name) {
        return Err(format!("{name} is not an account the agent makes"));
    }
    mysql_account(name, HOST).map_err(|e| e.to_string())
}

/// The name of the schema the way the server keeps it in a grant: patterns
/// escaped, unless the server reads it literally.
fn wildcards(facts: &ServerFacts) -> bool {
    facts.mariadb || !facts.partial_revokes
}

fn stored_schema(schema: &str, facts: &ServerFacts) -> String {
    if !wildcards(facts) {
        return schema.to_string();
    }
    let mut out = String::with_capacity(schema.len() + 4);
    for c in schema.chars() {
        if matches!(c, '\\' | '_' | '%') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub(super) fn create_sql(
    account: &LoadAccount,
    schema: &str,
    facts: &ServerFacts,
) -> Result<String, String> {
    if !account
        .password
        .bytes()
        .all(|b| PASSWORD_ALPHABET.contains(&b))
    {
        return Err("the password of the account has a character that is not allowed".into());
    }
    let acct = account_of(&account.name)?;
    let db = mysql_grant_db(schema, wildcards(facts)).map_err(|e| e.to_string())?;
    Ok(format!(
        "{}CREATE USER {acct} IDENTIFIED BY '{}' WITH MAX_USER_CONNECTIONS 1;\nGRANT {LOAD_PRIVILEGES} ON {db}.* TO {acct};\n",
        session_sql(facts),
        account.password.as_str(),
    ))
}

/// `(kind, schema-or-object, privilege, grantable)` of every right the
/// account has.
pub(super) fn grants_sql(name: &str) -> String {
    let who = mysql_text(&format!("'{name}'@'{HOST}'"));
    format!(
        "SELECT 'user', '', PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = {who}\n\
         UNION ALL SELECT 'schema', TABLE_SCHEMA, PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE = {who}\n\
         UNION ALL SELECT 'table', CONCAT(TABLE_SCHEMA, '.', TABLE_NAME), PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.TABLE_PRIVILEGES WHERE GRANTEE = {who}\n\
         UNION ALL SELECT 'column', CONCAT(TABLE_SCHEMA, '.', TABLE_NAME, '.', COLUMN_NAME), PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.COLUMN_PRIVILEGES WHERE GRANTEE = {who};\n"
    )
}

/// Ok if the account has `USAGE` and the rights of `expected` (the schema as
/// the server stores it), none of them to give away, and nothing else.
/// `names_ci` is for a server that folds the names of schemas to lower case.
pub(super) fn check_grants(
    rows: &[Vec<Vec<u8>>],
    expected: &str,
    names_ci: bool,
) -> Result<(), String> {
    for row in rows {
        let (kind, what, privilege) = (field(row, 0), field(row, 1), field(row, 2));
        if field(row, 3).eq_ignore_ascii_case("YES") {
            return Err(format!(
                "the right {privilege} on the {kind} {what} with GRANT OPTION"
            ));
        }
        let same = if names_ci {
            what.to_lowercase() == expected.to_lowercase()
        } else {
            what == expected
        };
        match kind.as_str() {
            "user" if privilege == "USAGE" => {}
            "schema" if same => {}
            "user" => return Err(format!("the global right {privilege}")),
            "schema" => return Err(format!("the right {privilege} on the schema {what}")),
            _ => return Err(format!("the right {privilege} on the {kind} {what}")),
        }
    }
    Ok(())
}

pub(super) fn seal_sql(name: &str, facts: &ServerFacts) -> Result<String, String> {
    let acct = account_of(name)?;
    Ok(format!(
        "{}REVOKE ALL PRIVILEGES, GRANT OPTION FROM {acct};\nALTER USER {acct} ACCOUNT LOCK;\n",
        binlog_off_sql(facts)
    ))
}

pub(super) fn sessions_sql(name: &str, schema: &str) -> String {
    format!(
        "SELECT ID FROM information_schema.PROCESSLIST WHERE (USER = {} OR DB = {}) AND ID <> CONNECTION_ID();\n",
        mysql_text(name),
        mysql_text(schema)
    )
}

pub(super) fn kill_sql(ids: &[Vec<Vec<u8>>]) -> Vec<String> {
    ids.iter()
        .filter_map(|row| text_of(row.first()?)?.parse::<u64>().ok())
        .map(|id| format!("KILL CONNECTION {id};\n"))
        .collect()
}

pub(super) fn drop_sql(name: &str, facts: &ServerFacts) -> Result<String, String> {
    Ok(format!(
        "{}DROP USER IF EXISTS {};\n",
        binlog_off_sql(facts),
        account_of(name)?
    ))
}

/// `(kind, schema, name)` of every object of any schema whose definer is the
/// account.
pub(super) fn references_sql(name: &str) -> String {
    let definer = mysql_text(&format!("{name}@{HOST}"));
    format!(
        "SELECT 'routine', ROUTINE_SCHEMA, ROUTINE_NAME FROM information_schema.ROUTINES WHERE DEFINER = {definer}\n\
         UNION ALL SELECT 'trigger', TRIGGER_SCHEMA, TRIGGER_NAME FROM information_schema.TRIGGERS WHERE DEFINER = {definer}\n\
         UNION ALL SELECT 'view', TABLE_SCHEMA, TABLE_NAME FROM information_schema.VIEWS WHERE DEFINER = {definer}\n\
         UNION ALL SELECT 'event', EVENT_SCHEMA, EVENT_NAME FROM information_schema.EVENTS WHERE DEFINER = {definer};\n"
    )
}

pub(super) fn trust_on_sql() -> &'static str {
    "SET GLOBAL log_bin_trust_function_creators = 1;\n"
}

pub(super) fn trust_off_sql() -> &'static str {
    "SET GLOBAL log_bin_trust_function_creators = 0;\n"
}

pub(super) fn options_path(paths: &Paths, job_id: &str) -> PathBuf {
    paths.db_restore_dir().join(format!("{job_id}.cnf"))
}

pub(super) fn write_options(path: &Path, account: &LoadAccount) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        crate::identity::ensure_dir(dir)?;
    }
    let content = Zeroizing::new(format!(
        "[client]\nuser={}\npassword={}\n",
        account.name,
        account.password.as_str()
    ));
    crate::identity::write_atomic(path, content.as_bytes(), 0o600)
}

pub(super) fn remove_options(path: &Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %e, "cannot remove the option file of a restore");
    }
}

pub(super) fn load_server(server: &MyServer, options: PathBuf, name: &str) -> MyServer {
    MyServer {
        login: MyLogin {
            socket: server.login.socket.clone(),
            auth: MyAuth::Load {
                options,
                user: name.to_string(),
            },
        },
        version: server.version.clone(),
        mariadb: server.mariadb,
    }
}

/// An error text of a script that held the password, without the password.
pub(super) fn scrub(text: &str, password: &str) -> String {
    if password.is_empty() {
        text.to_string()
    } else {
        text.replace(password, "***")
    }
}

impl LoadAccount {
    pub(super) fn hide(&self, text: &str) -> String {
        scrub(text, self.password.as_str())
    }
}

pub(super) enum CreateError {
    /// The server has an account of this name already; it is not ours.
    Exists,
    /// The server refused the script and has no account of the name: there
    /// is nothing to remove.
    NotMade(String),
    /// The account may exist.
    Failed(String),
}

pub(super) async fn create(
    server: &MyServer,
    clients: &MyClients,
    account: &LoadAccount,
    schema: &str,
    facts: &ServerFacts,
) -> Result<(), CreateError> {
    let sql = create_sql(account, schema, facts).map_err(CreateError::Failed)?;
    match query(server, clients, &sql, QUERY_TIMEOUT).await {
        Ok(_) => Ok(()),
        Err(e) if e.code() == Some(ER_CANNOT_USER) => Err(CreateError::Exists),
        Err(e) => {
            let why = create_failed(&e, facts);
            // Only an error of the server ends the script for sure; a client
            // that timed out may leave it running.
            if e.code().is_some() && exists(server, clients, &account.name).await == Ok(false) {
                Err(CreateError::NotMade(why))
            } else {
                Err(CreateError::Failed(why))
            }
        }
    }
}

/// How many rows of `mysql.user` (accounts and roles, any host) have the
/// user name `name`.
fn exists_sql(name: &str) -> String {
    format!(
        "SELECT COUNT(*) FROM mysql.user WHERE LOWER(HEX(User)) = '{}';\n",
        HEXLOWER.encode(name.as_bytes())
    )
}

fn parse_exists(rows: &[Vec<Vec<u8>>]) -> Result<bool, String> {
    let count = match rows {
        [row] if row.len() == 1 => text_of(&row[0]).and_then(|t| t.parse::<u64>().ok()),
        _ => None,
    };
    count.map(|n| n > 0).ok_or_else(|| {
        "the server answered the count of accounts in a form the agent does not know".into()
    })
}

/// Whether the server has an account of the name; an error when the login
/// cannot tell.
async fn exists(server: &MyServer, clients: &MyClients, name: &str) -> Result<bool, String> {
    let rows = query(server, clients, &exists_sql(name), QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    parse_exists(&rows)
}

/// Why the script that makes the account failed, by the number of the error
/// only: the text the server quotes back may hold part of the password.
fn create_failed(e: &QueryError, facts: &ServerFacts) -> String {
    match (e, e.code()) {
        (_, Some(ER_SPECIFIC_ACCESS_DENIED)) if facts.raw_general_log => format!(
            "the server writes the general log raw (log_raw is ON), and the login of the agent may not set sql_log_off to keep the password of the account out of it (error {ER_SPECIFIC_ACCESS_DENIED}); turn log_raw or general_log off, or restore by hand"
        ),
        (_, Some(code)) => format!("the server refused it (error {code})"),
        (QueryError::Denied, None) => e.text(),
        (QueryError::Failed { .. }, None) => "the client failed without an error number".into(),
    }
}

/// What the server says the account has, checked against its one schema.
pub(super) async fn verify(
    server: &MyServer,
    clients: &MyClients,
    account: &LoadAccount,
    schema: &str,
    facts: &ServerFacts,
) -> Result<(), String> {
    let rows = query(server, clients, &grants_sql(&account.name), QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    check_grants(
        &rows,
        &stored_schema(schema, facts),
        facts.lower_case_table_names != 0,
    )
}

async fn kill_sessions(
    server: &MyServer,
    clients: &MyClients,
    name: &str,
    schema: &str,
) -> Result<(), String> {
    let sessions = query(server, clients, &sessions_sql(name, schema), QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    for kill in kill_sql(&sessions) {
        match query(server, clients, &kill, QUERY_TIMEOUT).await {
            Ok(_) => {}
            Err(e) if e.code() == Some(ER_NO_SUCH_THREAD) => {}
            Err(e) => return Err(e.text()),
        }
    }
    Ok(())
}

/// No rights, no login, no session: what an account is after its client has
/// gone, before it is dropped or left alone.
pub(super) async fn seal(
    server: &MyServer,
    clients: &MyClients,
    name: &str,
    schema: &str,
    facts: &ServerFacts,
) -> Result<(), String> {
    let sql = seal_sql(name, facts)?;
    query(server, clients, &sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    kill_sessions(server, clients, name, schema).await
}

/// What happened to the account at the end of a successful load.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Removal {
    Dropped,
    /// Objects of this `kind schema.name` still have the account as definer.
    Referenced(Vec<String>),
    /// The login of the agent cannot see every object, so it cannot tell.
    Unproven,
}

pub(super) async fn drop_if_unreferenced(
    server: &MyServer,
    clients: &MyClients,
    name: &str,
    facts: &ServerFacts,
) -> Result<Removal, String> {
    if !facts.sees_all_objects {
        return Ok(Removal::Unproven);
    }
    let rows = query(server, clients, &references_sql(name), QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    if !rows.is_empty() {
        return Ok(Removal::Referenced(
            rows.iter()
                .map(|r| format!("{} {}.{}", field(r, 0), field(r, 1), field(r, 2)))
                .collect(),
        ));
    }
    let sql = drop_sql(name, facts)?;
    query(server, clients, &sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    Ok(Removal::Dropped)
}

/// Removes everything a job left of its account, whatever step it got to:
/// the sessions, the account, the changed trust flag, the option file. Every
/// step is tried; `Ok` means the account is gone. It can be run again.
pub(super) async fn clean_up(
    server: &MyServer,
    clients: &MyClients,
    options: &Path,
    name: &str,
    schema: &str,
    trust_orig: Option<bool>,
    facts: &ServerFacts,
) -> Result<(), String> {
    remove_options(options);
    let mut left = Vec::new();
    if let Ok(sql) = seal_sql(name, facts) {
        let _ = query(server, clients, &sql, QUERY_TIMEOUT).await;
    }
    if let Err(why) = kill_sessions(server, clients, name, schema).await {
        left.push(format!("its sessions could not be ended ({why})"));
    }
    match drop_sql(name, facts) {
        Ok(sql) => {
            if let Err(e) = query(server, clients, &sql, QUERY_TIMEOUT).await {
                left.push(format!(
                    "the account {name} could not be dropped ({})",
                    e.text()
                ));
            }
        }
        Err(why) => left.push(why),
    }
    if trust_orig == Some(false)
        && let Err(e) = query(server, clients, trust_off_sql(), QUERY_TIMEOUT).await
    {
        left.push(format!(
            "log_bin_trust_function_creators could not be set back to 0 ({})",
            e.text()
        ));
    }
    if left.is_empty() {
        Ok(())
    } else {
        Err(left.join("; "))
    }
}

/// Takes away what a restore that stopped left by its record: the sessions
/// and the temporary account, the option file and a raised
/// `log_bin_trust_function_creators`. `Ok` means all of it is gone and the
/// record no longer names it; the objects the account may still define stay
/// in the unfinished schema, which its report tells the operator to drop.
pub(super) async fn repair(paths: &Paths, db: &DbJobs, record: &Record) -> Result<(), Repair> {
    let schema = record
        .created
        .as_deref()
        .or(record.temp.as_deref())
        .unwrap_or(&record.database);
    let by_hand = |why: &str| {
        let account = record
            .account
            .as_deref()
            .map_or_else(String::new, |name| format!(" DROP USER '{name}'@'{HOST}';"));
        let trust = if record.trust_orig.is_some() {
            " SET GLOBAL log_bin_trust_function_creators = 0;"
        } else {
            ""
        };
        format!(
            "The temporary account or the changed setting of the restore into {schema} is still on the server ({why}). Remove it by hand:{account}{trust} Record: {}.",
            record.path.display()
        )
    };
    if let Some(name) = &record.account
        && !is_load_account(name)
    {
        return Err(Repair::Done(Outcome {
            code: "db_restore_interrupted".into(),
            message: format!(
                "The record names the account {name}, which is not one this agent makes, so the agent did not touch it. Check the account and log_bin_trust_function_creators by hand; {schema} is not complete, drop it by hand. Record: {}.",
                record.path.display()
            ),
            replaced: false,
        }));
    }
    let server = match find_server(paths, db, &record.server).await {
        Ok(server) => server,
        Err(FindError::NotFound) => {
            return Err(Repair::Pending(by_hand("the server is not reachable")));
        }
        Err(FindError::Denied) => {
            return Err(Repair::Pending(by_hand(
                "the server did not let the agent in",
            )));
        }
        Err(FindError::Refused(refused)) => {
            return Err(Repair::Pending(by_hand(&refused.error_message)));
        }
    };
    let clients = mysql_clients(&db.clients, server.mariadb, &server.version)
        .await
        .map_err(|e| Repair::Pending(by_hand(&e.to_string())))?;
    let facts = facts(&server, &clients)
        .await
        .map_err(|e| Repair::Pending(by_hand(&e.text())))?;
    let options = options_path(paths, &record.job_id);
    let removed = match &record.account {
        Some(name) => {
            clean_up(
                &server,
                &clients,
                &options,
                name,
                schema,
                record.trust_orig,
                &facts,
            )
            .await
        }
        None => {
            remove_options(&options);
            match record.trust_orig {
                Some(false) => query(&server, &clients, trust_off_sql(), QUERY_TIMEOUT)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.text()),
                _ => Ok(()),
            }
        }
    };
    removed.map_err(|why| Repair::Pending(by_hand(&why)))?;
    Records::new(paths)
        .update(&record.job_id, |r| {
            r.account = None;
            r.trust_orig = None;
        })
        .map_err(|e| Repair::Pending(by_hand(&format!("the record cannot be stored: {e}"))))?;
    Ok(())
}

/// The distinct definers the objects of a dump name.
pub(super) fn definers_of(entries: &[DefinerEntry]) -> Vec<Definer> {
    let mut out: Vec<Definer> = Vec::new();
    for entry in entries {
        if !out.contains(&entry.definer) {
            out.push(entry.definer.clone());
        }
    }
    out
}

fn shown(definer: &Definer) -> String {
    match definer {
        Definer::Account { user, host } => format!("`{user}`@`{host}`"),
        Definer::Role(role) => format!("`{role}`"),
    }
}

/// `(user, host, is a role)` of every row of `mysql.user`, hex-encoded so no
/// byte of a name is read as anything else.
fn users_sql(mariadb: bool) -> String {
    format!(
        "SELECT LOWER(HEX(User)), LOWER(HEX(Host)), {} FROM mysql.user;\n",
        if mariadb { "is_role" } else { "'N'" }
    )
}

/// The definers of `wanted` that the server has no account or role for.
/// A missing account is refused, with nothing made, if creating it would
/// change who an existing login is: the same user name on any other host
/// (a new `app`@`localhost` would catch the local logins of `app`@`%`), or
/// no user name at all.
fn missing_in(
    existing: &[(String, String, bool)],
    wanted: &[Definer],
) -> Result<Vec<Definer>, String> {
    let mut missing = Vec::new();
    for definer in wanted {
        match definer {
            Definer::Role(role) => {
                if !existing.iter().any(|(u, _, is_role)| *is_role && u == role) {
                    missing.push(definer.clone());
                }
            }
            Definer::Account { user, host } => {
                let mut accounts = existing.iter().filter(|(_, _, is_role)| !is_role);
                if accounts
                    .clone()
                    .any(|(u, h, _)| u == user && h.eq_ignore_ascii_case(host))
                {
                    continue;
                }
                if user.is_empty() {
                    return Err(format!(
                        "definer {} is missing and has no user name; creating it would make an account every login could match",
                        shown(definer)
                    ));
                }
                if let Some((_, other, _)) = accounts.find(|(u, _, _)| u == user) {
                    return Err(format!(
                        "definer {} is missing, but `{user}`@`{other}` exists; creating it would take over local logins of `{user}`",
                        shown(definer)
                    ));
                }
                missing.push(definer.clone());
            }
        }
    }
    Ok(missing)
}

/// The definers of `wanted` the server lacks, or why they cannot be made.
pub(super) async fn missing_definers(
    server: &MyServer,
    clients: &MyClients,
    wanted: &[Definer],
) -> Result<Vec<Definer>, String> {
    let rows = query(server, clients, &users_sql(server.mariadb), QUERY_TIMEOUT)
        .await
        .map_err(|e| format!("cannot read the accounts of the server: {}", e.text()))?;
    let odd = || "the server showed its accounts in a form the agent does not know".to_string();
    let decode = |field: &[u8]| -> Result<String, String> {
        String::from_utf8(HEXLOWER.decode(field).map_err(|_| odd())?).map_err(|_| odd())
    };
    let mut existing = Vec::with_capacity(rows.len());
    for row in &rows {
        let [user, host, role] = row.as_slice() else {
            return Err(odd());
        };
        existing.push((decode(user)?, decode(host)?, role.as_slice() == b"Y"));
    }
    missing_in(&existing, wanted)
}

fn create_definer_sql(
    definer: &Definer,
    password: &str,
    facts: &ServerFacts,
) -> Result<String, String> {
    let log_off = log_off_sql(facts);
    match definer {
        Definer::Account { user, host } => {
            if !password.bytes().all(|b| PASSWORD_ALPHABET.contains(&b)) {
                return Err("the password has a character that is not allowed".into());
            }
            let acct = mysql_account(user, host).map_err(|e| e.to_string())?;
            Ok(format!(
                "{log_off}CREATE USER {acct} IDENTIFIED BY '{password}' ACCOUNT LOCK;\n"
            ))
        }
        Definer::Role(role) => Ok(format!(
            "{log_off}CREATE ROLE {};\n",
            mysql_ident(role).map_err(|e| e.to_string())?
        )),
    }
}

/// Makes each definer in `missing`, locked, with a random password that is
/// thrown away: it exists so that an object can name it, not to log in. The
/// binary log is left on, so a replica gets the definers its objects name.
/// Returns what was made, as `user@host` or the name of the role.
pub(super) async fn create_locked_definers(
    server: &MyServer,
    clients: &MyClients,
    missing: &[Definer],
    facts: &ServerFacts,
) -> Result<Vec<String>, String> {
    let mut created = Vec::with_capacity(missing.len());
    for definer in missing {
        let password = LoadAccount::generate()?;
        let sql = create_definer_sql(definer, password.password.as_str(), facts)?;
        query(server, clients, &sql, QUERY_TIMEOUT)
            .await
            .map_err(|e| {
                format!(
                    "the definer {} could not be created: {}",
                    shown(definer),
                    password.hide(&e.text())
                )
            })?;
        created.push(match definer {
            Definer::Account { user, host } => format!("{user}@{host}"),
            Definer::Role(role) => role.clone(),
        });
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(lines: &[&[&str]]) -> Vec<Vec<Vec<u8>>> {
        lines
            .iter()
            .map(|l| l.iter().map(|f| f.as_bytes().to_vec()).collect())
            .collect()
    }

    fn account() -> LoadAccount {
        LoadAccount::generate().unwrap()
    }

    fn mysql_facts() -> ServerFacts {
        ServerFacts {
            log_bin: true,
            ..ServerFacts::default()
        }
    }

    fn account_definer(user: &str, host: &str) -> Definer {
        Definer::Account {
            user: user.into(),
            host: host.into(),
        }
    }

    fn row(user: &str, host: &str, role: bool) -> (String, String, bool) {
        (user.into(), host.into(), role)
    }

    #[test]
    fn missing_definers_names_only_what_the_server_lacks() {
        let existing = [
            row("root", "localhost", false),
            row("app", "%", false),
            row("app_role", "", true),
        ];
        let wanted = [
            account_definer("root", "localhost"),
            account_definer("ROOT", "localhost"),
            account_definer("app", "%"),
            Definer::Role("app_role".into()),
            Definer::Role("other_role".into()),
            account_definer("ghost", "localhost"),
        ];
        let missing = missing_in(&existing, &wanted).unwrap();
        assert_eq!(
            missing,
            vec![
                account_definer("ROOT", "localhost"),
                Definer::Role("other_role".into()),
                account_definer("ghost", "localhost"),
            ]
        );
        assert!(missing_in(&existing, &[]).unwrap().is_empty());
    }

    #[test]
    fn missing_definers_refuses_an_account_that_would_take_over_a_login() {
        let existing = [row("app", "%", false), row("root", "localhost", false)];
        let why = missing_in(
            &existing,
            &[
                account_definer("ghost", "localhost"),
                account_definer("app", "localhost"),
            ],
        )
        .unwrap_err();
        assert!(
            why.contains("`app`@`localhost`")
                && why.contains("`app`@`%`")
                && why.contains("take over"),
            "{why}"
        );
        let why = missing_in(&existing, &[account_definer("", "localhost")]).unwrap_err();
        assert!(why.contains("no user name"), "{why}");
        let existing = [row("app", "", true)];
        assert_eq!(
            missing_in(&existing, &[account_definer("app", "localhost")]).unwrap(),
            vec![account_definer("app", "localhost")],
            "a role of the same name is no login"
        );
    }

    #[test]
    fn a_definer_is_made_locked_with_its_binary_log_on() {
        let maria = ServerFacts {
            mariadb: true,
            log_bin: true,
            ..ServerFacts::default()
        };
        let sql =
            create_definer_sql(&account_definer("ghost", "localhost"), "Pw-1", &maria).unwrap();
        assert_eq!(
            sql,
            "SET SESSION sql_log_off = ON;\nSET SESSION log_slow_query = OFF;\nCREATE USER `ghost`@`localhost` IDENTIFIED BY 'Pw-1' ACCOUNT LOCK;\n"
        );
        let mysql = ServerFacts {
            log_bin: true,
            ..ServerFacts::default()
        };
        let sql = create_definer_sql(&account_definer("g`; DROP", "h"), "Pw-1", &mysql).unwrap();
        assert!(
            sql.starts_with("CREATE USER `g``; DROP`@`h` IDENTIFIED BY"),
            "{sql}"
        );
        assert!(!sql.contains("sql_log_bin") && !sql.contains("IF NOT EXISTS"));
        let sql = create_definer_sql(&Definer::Role("app_role".into()), "", &maria).unwrap();
        assert_eq!(
            sql,
            "SET SESSION sql_log_off = ON;\nSET SESSION log_slow_query = OFF;\nCREATE ROLE `app_role`;\n"
        );
        assert!(create_definer_sql(&account_definer("a", "b"), "x'y", &mysql).is_err());
    }

    #[test]
    fn generated_accounts_are_random_and_keep_their_password_out_of_debug() {
        let (a, b) = (account(), account());
        assert_eq!(a.name.len(), 32);
        assert!(is_load_account(&a.name));
        assert_ne!(a.name, b.name);
        assert_ne!(*a.password, *b.password);
        assert_eq!(a.password.len(), 40);
        assert!(a.password.bytes().all(|c| PASSWORD_ALPHABET.contains(&c)));
        assert!(strong(&a.password));
        let shown = format!("{a:?}");
        assert!(shown.contains(&a.name));
        assert!(!shown.contains(a.password.as_str()));
    }

    #[test]
    fn only_the_format_of_the_agent_is_a_load_account() {
        let good = "lodestore_r_0123456789abcdef0123";
        assert!(is_load_account(good));
        assert!(!is_load_account("lodestore_r_0123456789abcdef012"));
        assert!(!is_load_account("lodestore_r_0123456789abcdef01234"));
        assert!(!is_load_account("lodestore_r_0123456789ABCDEF0123"));
        assert!(!is_load_account("lodestore_x_0123456789abcdef0123"));
        assert!(!is_load_account("lodestore_r_0123456789abcdef012g"));
    }

    #[test]
    fn create_sql_grants_one_schema_only() {
        let account = account();
        let sql = create_sql(&account, "shop_2024", &mysql_facts()).unwrap();
        let lines: Vec<&str> = sql.lines().collect();
        assert_eq!(lines[0], "SET SESSION sql_log_bin = 0;");
        assert!(sql.contains("CREATE USER `lodestore_r_"));
        assert!(!sql.contains("IF NOT EXISTS"));
        assert!(sql.contains("@`localhost` IDENTIFIED BY '"));
        assert!(sql.contains(" WITH MAX_USER_CONNECTIONS 1;"));
        let grant = lines.last().unwrap();
        assert_eq!(
            *grant,
            format!(
                "GRANT {LOAD_PRIVILEGES} ON `shop\\_2024`.* TO `{}`@`localhost`;",
                account.name
            )
        );
        for broad in ["ALL", "*.*", "GRANT OPTION", "SUPER", "SET_ANY_DEFINER"] {
            assert!(!sql.contains(broad), "{broad}");
        }
        assert!(!LOAD_PRIVILEGES.contains("CREATE TEMPORARY TABLES"));
        assert!(!sql.contains("sql_log_off"));
    }

    #[test]
    fn the_session_of_the_script_follows_the_server() {
        let account = account();
        let no_binlog = ServerFacts::default();
        assert!(
            !create_sql(&account, "s", &no_binlog)
                .unwrap()
                .contains("sql_log_bin")
        );
        let galera = ServerFacts {
            log_bin: true,
            wsrep_on: true,
            ..ServerFacts::default()
        };
        let sql = create_sql(&account, "s", &galera).unwrap();
        assert!(!sql.contains("sql_log_bin"));
        let maria = ServerFacts {
            mariadb: true,
            log_bin: true,
            ..ServerFacts::default()
        };
        let sql = create_sql(&account, "s", &maria).unwrap();
        assert!(sql.starts_with(
            "SET SESSION sql_log_bin = 0;\nSET SESSION sql_log_off = ON;\nSET SESSION log_slow_query = OFF;\nCREATE USER "
        ));
        let raw = parse_facts(
            false,
            &rows(&[&["log_raw", "ON"], &["general_log", "ON"]]),
            &[],
            &[],
            &[],
        );
        assert!(raw.raw_general_log);
        let sql = create_sql(&account, "s", &raw).unwrap();
        assert!(
            sql.starts_with("SET SESSION sql_log_off = ON;\nCREATE USER "),
            "{sql}"
        );
        for (log_raw, general_log) in [("ON", "OFF"), ("OFF", "ON")] {
            let vars = rows(&[&["log_raw", log_raw], &["general_log", general_log]]);
            let facts = parse_facts(false, &vars, &[], &[], &[]);
            assert!(!facts.raw_general_log);
            assert!(
                !create_sql(&account, "s", &facts)
                    .unwrap()
                    .contains("sql_log_off")
            );
        }
        let vars = rows(&[&["log_raw", "ON"], &["general_log", "ON"]]);
        assert!(!parse_facts(true, &vars, &[], &[], &[]).raw_general_log);
        // No password in them, so no sql_log_off, which takes SUPER on MariaDB.
        for facts in [&maria, &raw] {
            for sql in [
                seal_sql(&account.name, facts).unwrap(),
                drop_sql(&account.name, facts).unwrap(),
            ] {
                assert_eq!(
                    sql.contains("sql_log_bin = 0"),
                    facts.log_bin && !facts.wsrep_on,
                    "{sql}"
                );
                assert!(
                    !sql.contains("sql_log_off") && !sql.contains("log_slow_query"),
                    "{sql}"
                );
            }
        }
    }

    #[test]
    fn the_account_exists_only_by_a_count_the_agent_reads() {
        let sql = exists_sql("lodestore_r_0123456789abcdef0123");
        assert_eq!(
            sql,
            format!(
                "SELECT COUNT(*) FROM mysql.user WHERE LOWER(HEX(User)) = '{}';\n",
                HEXLOWER.encode(b"lodestore_r_0123456789abcdef0123")
            )
        );
        assert_eq!(parse_exists(&rows(&[&["0"]])), Ok(false));
        assert_eq!(parse_exists(&rows(&[&["1"]])), Ok(true));
        assert_eq!(parse_exists(&rows(&[&["2"]])), Ok(true));
        for odd in [
            rows(&[]),
            rows(&[&["0"], &["0"]]),
            rows(&[&["0", "0"]]),
            rows(&[&["none"]]),
            rows(&[&["-1"]]),
        ] {
            assert!(parse_exists(&odd).is_err(), "{odd:?}");
        }
    }

    #[test]
    fn partial_revokes_keeps_the_name_of_the_schema_as_it_is() {
        let account = account();
        let on = ServerFacts {
            partial_revokes: true,
            ..ServerFacts::default()
        };
        assert!(
            create_sql(&account, "a_b", &on)
                .unwrap()
                .contains(" ON `a_b`.* TO ")
        );
        assert_eq!(stored_schema("a_b%", &on), "a_b%");
        let off = ServerFacts::default();
        assert_eq!(stored_schema("a_b%\\", &off), "a\\_b\\%\\\\");
        let maria = ServerFacts {
            mariadb: true,
            partial_revokes: true,
            ..ServerFacts::default()
        };
        assert_eq!(stored_schema("a_b", &maria), "a\\_b");
    }

    #[test]
    fn seal_and_sessions_end_every_way_in() {
        let name = "lodestore_r_0123456789abcdef0123";
        let sql = seal_sql(name, &ServerFacts::default()).unwrap();
        assert_eq!(
            sql,
            "REVOKE ALL PRIVILEGES, GRANT OPTION FROM `lodestore_r_0123456789abcdef0123`@`localhost`;\nALTER USER `lodestore_r_0123456789abcdef0123`@`localhost` ACCOUNT LOCK;\n"
        );
        let sessions = sessions_sql(name, "shop");
        assert!(sessions.contains("USER = CONVERT(X'"));
        assert!(sessions.contains(" OR DB = CONVERT(X'"));
        assert!(sessions.contains("ID <> CONNECTION_ID()"));
        let kills = kill_sql(&rows(&[&["12"], &["x; DROP USER y"], &["34"]]));
        assert_eq!(kills, ["KILL CONNECTION 12;\n", "KILL CONNECTION 34;\n"]);
    }

    #[test]
    fn references_name_the_account_as_definer_of_every_kind() {
        let sql = references_sql("lodestore_r_0123456789abcdef0123");
        for view in ["ROUTINES", "TRIGGERS", "VIEWS", "EVENTS"] {
            assert!(
                sql.contains(&format!("information_schema.{view} WHERE DEFINER = ")),
                "{view}"
            );
        }
        assert_eq!(sql.matches("DEFINER = CONVERT(X'").count(), 4);
    }

    #[test]
    fn facts_come_from_the_variables_with_defaults() {
        let facts = parse_facts(false, &[], &[], &[], &[]);
        assert_eq!(facts.binlog_format, "ROW");
        assert!(!facts.partial_revokes && !facts.wsrep_on && !facts.log_bin);
        assert_eq!(facts.mandatory_roles, "");
        assert_eq!(facts.lower_case_table_names, 0);
        assert!(!facts.sees_all_objects);

        let vars = rows(&[
            &["log_bin", "ON"],
            &["binlog_format", "STATEMENT"],
            &["log_bin_trust_function_creators", "OFF"],
            &["partial_revokes", "ON"],
            &["mandatory_roles", "r1@%"],
            &["wsrep_on", "ON"],
            &["lower_case_table_names", "2"],
        ]);
        let facts = parse_facts(true, &vars, &[], &[], &[]);
        assert!(facts.mariadb && facts.log_bin && !facts.trust);
        assert_eq!(facts.binlog_format, "STATEMENT");
        assert!(facts.partial_revokes && facts.wsrep_on);
        assert_eq!(facts.mandatory_roles, "r1@%");
        assert_eq!(facts.lower_case_table_names, 2);
    }

    #[test]
    fn the_login_sees_all_objects_only_with_all_three_rights() {
        let visible = |privileges: &[&str]| {
            let seen: Vec<Vec<&str>> = privileges.iter().map(|p| vec![*p]).collect();
            let seen: Vec<&[&str]> = seen.iter().map(Vec::as_slice).collect();
            parse_facts(false, &[], &rows(&seen), &[], &[]).sees_all_objects
        };
        assert!(visible(&["SELECT", "TRIGGER", "EVENT"]));
        assert!(!visible(&["SELECT", "TRIGGER"]));
        assert!(!visible(&["EVENT", "TRIGGER"]));
        assert!(!visible(&[]));
    }

    #[test]
    fn the_server_that_widens_the_account_is_refused_with_the_reason() {
        let clean = parse_facts(true, &[], &[], &[], &[]);
        assert_eq!(isolation_problem(&clean), None);

        let roles = parse_facts(false, &rows(&[&["mandatory_roles", "r1@%"]]), &[], &[], &[]);
        assert!(isolation_problem(&roles).unwrap().contains("r1@%"));

        let usage = rows(&[&["GRANT USAGE ON *.* TO `PUBLIC`"]]);
        assert_eq!(
            isolation_problem(&parse_facts(true, &[], &[], &usage, &[])),
            None
        );
        let usage = rows(&[&["GRANT USAGE ON *.* TO PUBLIC"]]);
        assert_eq!(
            isolation_problem(&parse_facts(true, &[], &[], &usage, &[])),
            None
        );
        let wide = rows(&[
            &["GRANT USAGE ON *.* TO PUBLIC"],
            &["GRANT SELECT ON `other`.* TO PUBLIC"],
        ]);
        let why = isolation_problem(&parse_facts(true, &[], &[], &wide, &[])).unwrap();
        assert!(why.contains("`other`"), "{why}");

        let mut linked = parse_facts(true, &[], &[], &[], &[]);
        linked.link_engines = parse_link_engines(&rows(&[&["FEDERATED"], &["SPIDER"]]));
        let why = isolation_problem(&linked).unwrap();
        assert!(why.contains("FEDERATED, SPIDER"), "{why}");
        let sql = link_engines_sql();
        for name in [
            "'FEDERATED'",
            "'FEDERATEDX'",
            "'CONNECT'",
            "'SPIDER'",
            "'YES', 'DEFAULT'",
        ] {
            assert!(sql.contains(name), "{sql}");
        }

        let anonymous = rows(&[&["db", "'%'", "test\\_%"]]);
        let why = isolation_problem(&parse_facts(false, &[], &[], &[], &anonymous)).unwrap();
        assert!(
            why.contains("db of host %") && why.contains("test\\_%"),
            "{why}"
        );
    }

    #[test]
    fn check_grants_accepts_usage_and_the_one_schema() {
        let ok = rows(&[
            &["user", "", "USAGE"],
            &["schema", "shop\\_2024", "SELECT"],
            &["schema", "shop\\_2024", "INSERT"],
        ]);
        assert!(check_grants(&ok, "shop\\_2024", false).is_ok());
        let other = rows(&[&["user", "", "USAGE"], &["schema", "other", "SELECT"]]);
        assert!(
            check_grants(&other, "shop\\_2024", false)
                .unwrap_err()
                .contains("other")
        );
        let global = rows(&[&["user", "", "SELECT"]]);
        assert!(
            check_grants(&global, "s", false)
                .unwrap_err()
                .contains("global")
        );
        let table = rows(&[&["table", "s.t", "SELECT"]]);
        assert!(check_grants(&table, "s", false).is_err());
        let column = rows(&[&["column", "s.t.c", "SELECT"]]);
        assert!(check_grants(&column, "s", false).is_err());
        let ok = rows(&[
            &["user", "", "USAGE", "NO"],
            &["schema", "s", "SELECT", "NO"],
        ]);
        assert!(check_grants(&ok, "s", false).is_ok());
        for grantable in [
            rows(&[&["user", "", "USAGE", "YES"]]),
            rows(&[&["schema", "s", "SELECT", "YES"]]),
        ] {
            let why = check_grants(&grantable, "s", false).unwrap_err();
            assert!(why.contains("GRANT OPTION"), "{why}");
        }
        assert!(
            grants_sql("lodestore_r_0123456789abcdef0123")
                .matches("IS_GRANTABLE")
                .count()
                == 4
        );
    }

    #[test]
    fn check_grants_follows_lower_case_table_names() {
        let stored = rows(&[&["user", "", "USAGE"], &["schema", "shop\\_2024", "SELECT"]]);
        assert!(check_grants(&stored, "Shop\\_2024", true).is_ok());
        assert!(check_grants(&stored, "Shop\\_2024", false).is_err());
        let other = rows(&[&["schema", "other", "SELECT"]]);
        assert!(check_grants(&other, "Shop\\_2024", true).is_err());
    }

    #[test]
    fn only_a_server_without_public_has_no_public_grants() {
        let failed = |code| QueryError::Failed {
            code,
            text: "x".into(),
        };
        for code in [1064, 1141] {
            assert_eq!(
                public_or_none(Err(failed(Some(code)))).ok().unwrap(),
                Vec::<Vec<Vec<u8>>>::new()
            );
        }
        for err in [
            failed(Some(1227)),
            failed(Some(2013)),
            failed(None),
            QueryError::Denied,
        ] {
            assert!(public_or_none(Err(err)).is_err());
        }
        let grants = rows(&[&["GRANT SELECT ON `o`.* TO PUBLIC"]]);
        assert_eq!(public_or_none(Ok(grants.clone())).ok().unwrap(), grants);
    }

    #[test]
    fn a_failed_create_user_is_told_by_its_number_only() {
        let account = account();
        let text = format!(
            "ERROR 1064 (42000) at line 1: near '{}' WITH MAX_USER_CONNECTIONS 1",
            &account.password.as_str()[..20]
        );
        let failed = |code| QueryError::Failed {
            code,
            text: text.clone(),
        };
        let why = create_failed(&failed(Some(1064)), &mysql_facts());
        assert_eq!(why, "the server refused it (error 1064)");
        let why = create_failed(&failed(None), &mysql_facts());
        assert!(!why.contains("near"), "{why}");
        let raw = ServerFacts {
            raw_general_log: true,
            ..ServerFacts::default()
        };
        let why = create_failed(&failed(Some(1227)), &raw);
        assert!(why.contains("log_raw") && why.contains("1227"), "{why}");
        assert_eq!(
            create_failed(&failed(Some(1227)), &mysql_facts()),
            "the server refused it (error 1227)"
        );
    }

    #[test]
    fn a_password_never_stays_in_a_text() {
        let account = account();
        let text = format!(
            "You have an error near 'IDENTIFIED BY '{}''",
            account.password.as_str()
        );
        assert!(!account.hide(&text).contains(account.password.as_str()));
        assert!(account.hide(&text).contains("***"));
        assert_eq!(scrub("nothing", ""), "nothing");
    }

    #[test]
    fn the_option_file_is_private_and_holds_the_account() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("state"),
        };
        let path = options_path(&paths, "job-1");
        assert_eq!(path.file_name().unwrap(), "job-1.cnf");
        let account = account();
        write_options(&path, &account).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(&format!("[client]\nuser={}\npassword=", account.name)));
        remove_options(&path);
        assert!(!path.exists());
        remove_options(&path);
    }

    #[tokio::test]
    async fn unproven_visibility_keeps_the_account() {
        let server = MyServer {
            login: MyLogin {
                socket: PathBuf::from("/nonexistent/mysqld.sock"),
                auth: MyAuth::SocketRoot,
            },
            version: "11.4".into(),
            mariadb: true,
        };
        let clients = MyClients {
            dump: PathBuf::from("/nonexistent/dump"),
            client: PathBuf::from("/nonexistent/client"),
            tool: "mariadb",
            version: "11.4".into(),
        };
        let blind = ServerFacts::default();
        let kept = drop_if_unreferenced(
            &server,
            &clients,
            "lodestore_r_0123456789abcdef0123",
            &blind,
        )
        .await;
        assert_eq!(kept, Ok(Removal::Unproven));
        let sees = ServerFacts {
            sees_all_objects: true,
            ..ServerFacts::default()
        };
        let asked =
            drop_if_unreferenced(&server, &clients, "lodestore_r_0123456789abcdef0123", &sees)
                .await;
        assert!(asked.is_err());
    }

    /// The tests that need a database server in a container (`docker`).
    mod real_engine {
        use lodestore_testkit::mysql_engine::{Engine, MATRIX};

        use super::super::super::rows as parse_rows;
        use super::*;

        fn start(image: &str) -> Engine {
            let args: &[&str] = if image.starts_with("mariadb") {
                &["--log-bin=binlog", "--server-id=1"]
            } else {
                &["--gtid-mode=ON", "--enforce-gtid-consistency=ON"]
            };
            Engine::start(image, args)
        }

        fn facts_of(engine: &Engine) -> ServerFacts {
            let read = |sql: String| parse_rows(engine.sql(&sql).as_bytes());
            let public = if engine.mariadb() {
                read(public_grants_sql())
            } else {
                Vec::new()
            };
            let mut facts = parse_facts(
                engine.mariadb(),
                &read(facts_sql()),
                &read(visibility_sql()),
                &public,
                &read(anonymous_rows_sql()),
            );
            facts.link_engines = parse_link_engines(&read(link_engines_sql()));
            facts
        }

        #[test]
        #[ignore = "needs docker"]
        fn isolation_facts_see_what_every_account_gets() {
            for image in MATRIX {
                let engine = start(image);
                let problem = || isolation_problem(&facts_of(&engine));
                let clean = facts_of(&engine);
                assert!(clean.log_bin, "{image}");
                assert!(clean.sees_all_objects, "{image}");
                assert_eq!(isolation_problem(&clean), None, "{image}");

                if engine.mariadb() {
                    engine.sql("INSTALL SONAME 'ha_federatedx'");
                    let why = problem().unwrap_or_else(|| panic!("{image}: FederatedX not seen"));
                    assert!(why.contains("FEDERATED"), "{image}: {why}");
                    engine.sql("UNINSTALL SONAME 'ha_federatedx'");
                    assert_eq!(problem(), None, "{image}");
                    engine.sql("CREATE DATABASE other; GRANT SELECT ON other.* TO PUBLIC");
                    let why = problem().unwrap_or_else(|| panic!("{image}: PUBLIC not seen"));
                    assert!(why.contains("other"), "{image}: {why}");
                    engine.sql("REVOKE SELECT ON other.* FROM PUBLIC");
                } else {
                    engine.sql("CREATE ROLE r1; SET GLOBAL mandatory_roles = 'r1'");
                    let why = problem().unwrap_or_else(|| panic!("{image}: roles not seen"));
                    assert!(why.contains("r1"), "{image}: {why}");
                    engine.sql("SET GLOBAL mandatory_roles = ''");
                }
                assert_eq!(problem(), None, "{image}");

                engine.sql("CREATE USER ''@'%'");
                assert_eq!(problem(), None, "{image}: USAGE only");
                engine.sql("GRANT SELECT ON `test\\_%`.* TO ''@'%'");
                let why = problem().unwrap_or_else(|| panic!("{image}: anonymous row not seen"));
                assert!(
                    why.contains("test") && why.contains("host %"),
                    "{image}: {why}"
                );
                engine.sql("DROP USER ''@'%'");
                assert_eq!(problem(), None, "{image}");

                engine.sql("CREATE USER ''@'10.0.0.%'; GRANT PROCESS ON *.* TO ''@'10.0.0.%'");
                assert_eq!(problem(), None, "{image}: another host");
                engine.sql("CREATE USER ''@'localhost'; GRANT PROCESS ON *.* TO ''@'localhost'");
                let why = problem().unwrap_or_else(|| panic!("{image}: global right not seen"));
                assert!(why.contains("PROCESS"), "{image}: {why}");
                engine.sql("DROP USER ''@'localhost'; DROP USER ''@'10.0.0.%'");
                assert_eq!(problem(), None, "{image}");
            }
        }

        const SEER: &str = "Ab3-Seer-Seer-Seer-Seer-Seer-Seer-0";
        const BLIND: &str = "Ab3-Blind-Blind-Blind-Blind-Blind-0";

        fn as_login(engine: &Engine, user: &str, password: &str, sql: &str) -> Vec<Vec<Vec<u8>>> {
            let out = engine.client(
                sql.as_bytes(),
                &[
                    "--batch",
                    "--skip-column-names",
                    &format!("--user={user}"),
                    &format!("--password={password}"),
                ],
            );
            assert!(
                out.status.success(),
                "{user}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            parse_rows(&out.stdout)
        }

        /// The script that makes the account keeps its password out of the
        /// general log that MySQL writes raw and out of the general and slow
        /// logs of MariaDB; a `CREATE USER` without it lands in each.
        #[test]
        #[ignore = "needs docker"]
        fn the_password_of_the_account_stays_out_of_the_logs() {
            use lodestore_testkit::mysql_engine::{IMAGE_MARIADB_11_4, IMAGE_MYSQL_8_4};

            for (image, args, logs) in [
                (
                    IMAGE_MYSQL_8_4,
                    &["--log-output=TABLE", "--general-log=ON", "--log-raw=ON"][..],
                    &["mysql.general_log WHERE LOCATE"][..],
                ),
                (
                    IMAGE_MARIADB_11_4,
                    &[
                        "--log-output=TABLE",
                        "--general-log=ON",
                        "--slow-query-log=ON",
                        "--long-query-time=0",
                    ],
                    &[
                        "mysql.general_log WHERE LOCATE",
                        "mysql.slow_log WHERE LOCATE",
                    ],
                ),
            ] {
                let engine = Engine::start(image, args);
                let facts = facts_of(&engine);
                assert_eq!(facts.raw_general_log, !engine.mariadb(), "{image}");
                let column = |log: &str| {
                    if log.contains("slow_log") {
                        "sql_text"
                    } else {
                        "argument"
                    }
                };
                let seen = |secret: &str| {
                    let hex = data_encoding::HEXUPPER.encode(secret.as_bytes());
                    logs.iter()
                        .map(|log| {
                            let (table, filter) = log.split_once(" WHERE ").unwrap();
                            engine
                                .sql(&format!(
                                    "SELECT COUNT(*) FROM {table} WHERE {filter}(UNHEX('{hex}'), {}) > 0",
                                    column(log)
                                ))
                                .trim()
                                .parse::<u32>()
                                .unwrap()
                        })
                        .collect::<Vec<_>>()
                };
                let made = account();
                engine.sql(&create_sql(&made, "shop", &facts).unwrap());
                assert!(
                    seen(made.password.as_str()).iter().all(|n| *n == 0),
                    "{image}: the password is in a log"
                );
                let canary = "Canary-Pass-0123456789";
                engine.sql(&format!(
                    "CREATE USER canary@localhost IDENTIFIED BY '{canary}'"
                ));
                assert!(
                    seen(canary).iter().all(|n| *n > 0),
                    "{image}: the logs do not show a plain CREATE USER"
                );
            }
        }

        #[test]
        #[ignore = "needs docker"]
        fn visibility_decides_whether_the_account_is_dropped() {
            let name = "lodestore_r_0123456789abcdef0123";
            for image in MATRIX {
                let engine = start(image);
                engine.sql(&format!(
                    "CREATE DATABASE other; CREATE TABLE other.t (a int);\n\
                     CREATE USER '{name}'@'localhost' IDENTIFIED BY 'Ab3-Load-Load-Load-Load-Load-Load-0';\n\
                     CREATE DEFINER='{name}'@'localhost' PROCEDURE other.p() SELECT 1;\n\
                     CREATE DEFINER='{name}'@'localhost' VIEW other.v AS SELECT 1 AS x;\n\
                     CREATE DEFINER='{name}'@'localhost' TRIGGER other.tr BEFORE INSERT ON other.t FOR EACH ROW SET NEW.a = 1;\n\
                     CREATE DEFINER='{name}'@'localhost' EVENT other.ev ON SCHEDULE EVERY 1 DAY DISABLE DO SELECT 1;\n\
                     CREATE USER seer@localhost IDENTIFIED BY '{SEER}';\n\
                     GRANT SELECT, TRIGGER, EVENT ON *.* TO seer@localhost;\n\
                     CREATE USER blind@localhost IDENTIFIED BY '{BLIND}';\n\
                     GRANT SELECT, TRIGGER ON other.* TO blind@localhost;"
                ));
                let sees = |rows: Vec<Vec<Vec<u8>>>| parse_facts(false, &[], &rows, &[], &[]);

                let root = parse_rows(engine.sql(&references_sql(name)).as_bytes());
                assert_eq!(root.len(), 4, "{image}: {root:?}");
                let kinds: Vec<String> = root.iter().map(|r| field(r, 0)).collect();
                for kind in ["routine", "trigger", "view", "event"] {
                    assert!(kinds.iter().any(|k| k == kind), "{image}: {kind}");
                }

                let seer = as_login(&engine, "seer", SEER, &visibility_sql());
                assert!(sees(seer).sees_all_objects, "{image}");
                assert_eq!(
                    as_login(&engine, "seer", SEER, &references_sql(name)),
                    root,
                    "{image}: the login that sees all objects sees fewer"
                );

                let blind = as_login(&engine, "blind", BLIND, &visibility_sql());
                assert!(!sees(blind).sees_all_objects, "{image}");
            }
        }
    }
}
