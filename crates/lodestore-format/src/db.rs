//! Database dump snapshots: the dump of one PostgreSQL database or one
//! MySQL/MariaDB schema as plain files at the root of the snapshot tree, and
//! the typed metadata the source records.
//!
//! ```text
//! PostgreSQL     /database.dump   pg_dump -Fc -Z0 stream
//!                /globals.sql     pg_dumpall --globals-only
//! MySQL/MariaDB  /database.sql    mysqldump / mariadb-dump stream
//!                /grants.sql      SHOW CREATE USER and SHOW GRANTS
//! ```
//!
//! The layout is a one-way decision (`db_layout` = `1`): the names and the
//! meta keys stay in users' buckets, and a change is a new layout version
//! next to this one. Everything read from a snapshot is untrusted.

use std::collections::BTreeMap;

use crate::config::CHUNK_MIN_SIZE;
use crate::error::{Error, Result};
use crate::pb;
use crate::source::{self, MAX_META_VALUE_LEN, Meta, SourceKey, SourceType};

pub const DB_LAYOUT_VERSION: &str = "1";
pub const META_DB_LAYOUT: &str = "db_layout";

pub const PG_DUMP_FILE: &[u8] = b"database.dump";
pub const PG_GLOBALS_FILE: &[u8] = b"globals.sql";
pub const MYSQL_DUMP_FILE: &[u8] = b"database.sql";
pub const MYSQL_GRANTS_FILE: &[u8] = b"grants.sql";

/// The largest `globals.sql` or `grants.sql` a snapshot may hold.
pub const MAX_DB_SMALL_FILE: usize = 16 << 20;
/// The most chunks the dump of one snapshot may have: what one tree entry
/// can list.
pub const MAX_DB_DUMP_CHUNKS: usize = crate::writer::MAX_CONTENT_IDS;
/// A dump this long or shorter always fits: every chunk but the last has the
/// minimum size or more. Longer ones fit when they cut into larger chunks.
pub const GUARANTEED_DUMP_BYTES: u64 = (MAX_DB_DUMP_CHUNKS as u64) * (CHUNK_MIN_SIZE as u64);
/// The text of the error for a dump past [`MAX_DB_DUMP_CHUNKS`]; the agent
/// reports it as `db_dump_too_large`.
pub const DUMP_TOO_LARGE: &str =
    "db_dump_too_large: the dump has more chunks than one snapshot entry can list";

const MAX_VERSION_LEN: usize = 64;
const MAX_OWNER_LEN: usize = 63;
const MAX_CREATE_VALUE_LEN: usize = 64;

const KEY_ENGINE: &str = "engine";
const KEY_DATABASE: &str = "database";
const KEY_SERVER_VERSION: &str = "server_version";
const KEY_PORT: &str = "port";
const KEY_CLIENT_TOOL: &str = "client_tool";
const KEY_CLIENT_VERSION: &str = "client_version";
const KEY_DB_SIZE: &str = "db_size";
const KEY_GLOBALS: &str = "globals";
const KEY_BINLOG: &str = "binlog";
const KEY_BINLOG_FILE: &str = "binlog_file";
const KEY_BINLOG_POS: &str = "binlog_pos";
const KEY_BINLOG_GTID: &str = "binlog_gtid";
const KEY_BINLOG_GTID_IN_DUMP: &str = "binlog_gtid_in_dump";
const KEY_NONTX: &str = "nontx";
const KEY_NONTX_TOTAL: &str = "nontx_total";
const KEY_NONTX_TABLES: &str = "nontx_tables";
const KEY_OWNER: &str = "owner";
const KEY_PUBLIC_PRIVS: &str = "public_privs";
const KEY_DB_EXTRA: &str = "db_extra";
const KEY_LOCALE_PROVIDER: &str = "locale_provider";

const PG_CREATE_KEYS: [&str; 5] = [
    "encoding",
    "lc_collate",
    "lc_ctype",
    KEY_LOCALE_PROVIDER,
    "locale",
];
const MYSQL_CREATE_KEYS: [&str; 2] = ["charset", "collation"];

const OWN_KEYS: [&str; 19] = [
    META_DB_LAYOUT,
    KEY_ENGINE,
    KEY_DATABASE,
    KEY_SERVER_VERSION,
    KEY_PORT,
    KEY_CLIENT_TOOL,
    KEY_CLIENT_VERSION,
    KEY_DB_SIZE,
    KEY_GLOBALS,
    KEY_BINLOG,
    KEY_BINLOG_FILE,
    KEY_BINLOG_POS,
    KEY_BINLOG_GTID,
    KEY_BINLOG_GTID_IN_DUMP,
    KEY_NONTX,
    KEY_NONTX_TOTAL,
    KEY_NONTX_TABLES,
    KEY_OWNER,
    KEY_PUBLIC_PRIVS,
];

fn bad(reason: impl AsRef<str>) -> Error {
    Error::InvalidInput(format!("db: {}", reason.as_ref()))
}

/// A non-empty value of at most `max` bytes without control characters.
fn text(what: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(bad(format!(
            "{what} must be 1 to {max} bytes without control characters"
        )));
    }
    Ok(())
}

/// The same, or empty for a value that is not recorded.
fn text_or_empty(what: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty() {
        Ok(())
    } else {
        text(what, value, max)
    }
}

fn number<T: std::str::FromStr>(what: &str, value: Option<&str>) -> Result<T> {
    value
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| bad(format!("{what} is missing or not a number")))
}

/// The database engine of a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DbEngine {
    Postgres,
    Mysql,
    Mariadb,
}

impl DbEngine {
    pub const ALL: [DbEngine; 3] = [DbEngine::Postgres, DbEngine::Mysql, DbEngine::Mariadb];

    pub fn as_str(self) -> &'static str {
        match self {
            DbEngine::Postgres => "postgres",
            DbEngine::Mysql => "mysql",
            DbEngine::Mariadb => "mariadb",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        DbEngine::ALL.into_iter().find(|e| e.as_str() == text)
    }

    /// The source type whose keys instances of this engine have.
    pub fn source_type(self) -> SourceType {
        match self {
            DbEngine::Postgres => SourceType::Postgres,
            DbEngine::Mysql | DbEngine::Mariadb => SourceType::Mysql,
        }
    }

    /// The name of the file with the dump.
    pub fn dump_file(self) -> &'static [u8] {
        match self {
            DbEngine::Postgres => PG_DUMP_FILE,
            DbEngine::Mysql | DbEngine::Mariadb => MYSQL_DUMP_FILE,
        }
    }

    /// The name of the small file next to the dump: globals or grants.
    pub fn side_file(self) -> &'static [u8] {
        match self {
            DbEngine::Postgres => PG_GLOBALS_FILE,
            DbEngine::Mysql | DbEngine::Mariadb => MYSQL_GRANTS_FILE,
        }
    }

    fn client_tools(self) -> &'static [&'static str] {
        match self {
            DbEngine::Postgres => &["pg_dump"],
            DbEngine::Mysql => &["mysqldump"],
            DbEngine::Mariadb => &["mariadb-dump", "mysqldump"],
        }
    }
}

/// What a file at the root of a snapshot is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRole {
    Dump,
    Globals,
    Grants,
}

pub fn file_role(engine: DbEngine, name: &[u8]) -> Option<FileRole> {
    if name == engine.dump_file() {
        return Some(FileRole::Dump);
    }
    if name != engine.side_file() {
        return None;
    }
    Some(match engine {
        DbEngine::Postgres => FileRole::Globals,
        DbEngine::Mysql | DbEngine::Mariadb => FileRole::Grants,
    })
}

/// Which roles `pg_dumpall --globals-only` was asked to leave out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalsMode {
    Full,
    NoPasswords,
}

impl GlobalsMode {
    fn as_str(self) -> &'static str {
        match self {
            GlobalsMode::Full => "full",
            GlobalsMode::NoPasswords => "no_passwords",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [GlobalsMode::Full, GlobalsMode::NoPasswords]
            .into_iter()
            .find(|m| m.as_str() == text)
    }
}

/// What the policy says to do with tables of an engine without transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonTxMode {
    Warn,
    Lock,
    Fail,
}

impl NonTxMode {
    fn as_str(self) -> &'static str {
        match self {
            NonTxMode::Warn => "warn",
            NonTxMode::Lock => "lock",
            NonTxMode::Fail => "fail",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [NonTxMode::Warn, NonTxMode::Lock, NonTxMode::Fail]
            .into_iter()
            .find(|m| m.as_str() == text)
    }
}

/// Tables of a schema in a non-transactional engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonTx {
    pub mode: NonTxMode,
    /// All such tables of the schema, also those `tables` leaves out.
    pub total: u32,
    /// `name(ENGINE)` of as many of them as fit; a name with a comma or a
    /// control character is left out.
    pub tables: Vec<String>,
}

/// The binary log position the dump is consistent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinlogState {
    On {
        file: String,
        pos: u64,
        gtid: Option<String>,
        gtid_in_dump: bool,
    },
    Off,
    Unavailable,
}

/// What a PostgreSQL database has beyond an owner and the rights of PUBLIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DbExtra {
    Acl,
    Settings,
    Comment,
    Connlimit,
}

impl DbExtra {
    fn as_str(self) -> &'static str {
        match self {
            DbExtra::Acl => "acl",
            DbExtra::Settings => "settings",
            DbExtra::Comment => "comment",
            DbExtra::Connlimit => "connlimit",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            DbExtra::Acl,
            DbExtra::Settings,
            DbExtra::Comment,
            DbExtra::Connlimit,
        ]
        .into_iter()
        .find(|e| e.as_str() == text)
    }
}

/// `none`, or a non-empty subset of `C`, `T` and `c` in that order.
fn public_privs_ok(value: &str) -> bool {
    if value == "none" {
        return true;
    }
    let mut rest = "CTc".chars();
    !value.is_empty() && value.chars().all(|c| rest.any(|r| r == c))
}

/// The metadata of a database snapshot, the keys of `source.meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbMeta {
    pub engine: DbEngine,
    pub database: String,
    pub server_version: String,
    /// 0 when the dump went over a socket.
    pub port: u16,
    pub client_tool: String,
    pub client_version: String,
    pub db_size: u64,
    /// How the database was created: `encoding`, `lc_collate`, `lc_ctype`,
    /// `locale_provider`, `locale` for PostgreSQL, `charset`, `collation`
    /// for MySQL and MariaDB.
    pub create: BTreeMap<String, String>,
    /// PostgreSQL only.
    pub globals: Option<GlobalsMode>,
    /// MySQL and MariaDB only.
    pub binlog: Option<BinlogState>,
    /// MySQL and MariaDB only.
    pub nontx: Option<NonTx>,
    /// PostgreSQL only: the owner of the database, so a restore into a new
    /// database gives it to the same role.
    pub owner: Option<String>,
    /// PostgreSQL only: the rights PUBLIC has on the database.
    pub public_privs: Option<String>,
    /// PostgreSQL only.
    pub db_extra: Vec<DbExtra>,
}

impl DbMeta {
    fn check(&self) -> Result<()> {
        let pg = self.engine == DbEngine::Postgres;
        text(KEY_DATABASE, &self.database, MAX_META_VALUE_LEN)?;
        text_or_empty(KEY_SERVER_VERSION, &self.server_version, MAX_VERSION_LEN)?;
        text_or_empty(KEY_CLIENT_VERSION, &self.client_version, MAX_VERSION_LEN)?;
        if !self.client_tool.is_empty()
            && !self
                .engine
                .client_tools()
                .contains(&self.client_tool.as_str())
        {
            return Err(bad("client_tool does not belong to the engine"));
        }
        let allowed: &[&str] = if pg {
            &PG_CREATE_KEYS
        } else {
            &MYSQL_CREATE_KEYS
        };
        for (key, value) in &self.create {
            if !allowed.contains(&key.as_str()) {
                return Err(bad(format!(
                    "{key} is not a creation property of the engine"
                )));
            }
            let fine = (1..=MAX_CREATE_VALUE_LEN).contains(&value.len())
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'));
            if !fine {
                return Err(bad(format!("{key} must be [A-Za-z0-9_.@-]{{1,64}}")));
            }
            if key == KEY_LOCALE_PROVIDER && !matches!(value.as_str(), "libc" | "icu" | "builtin") {
                return Err(bad("locale_provider is not libc, icu or builtin"));
            }
        }
        if !pg && self.globals.is_some() {
            return Err(bad("globals belongs to PostgreSQL"));
        }
        if pg && (self.binlog.is_some() || self.nontx.is_some()) {
            return Err(bad("binlog and nontx belong to MySQL and MariaDB"));
        }
        if !pg && (self.owner.is_some() || self.public_privs.is_some() || !self.db_extra.is_empty())
        {
            return Err(bad("owner, public_privs and db_extra belong to PostgreSQL"));
        }
        if let Some(BinlogState::On {
            file,
            gtid,
            gtid_in_dump,
            ..
        }) = &self.binlog
        {
            text(KEY_BINLOG_FILE, file, MAX_META_VALUE_LEN)?;
            if let Some(gtid) = gtid {
                text(KEY_BINLOG_GTID, gtid, MAX_META_VALUE_LEN)?;
            } else if *gtid_in_dump {
                return Err(bad("binlog_gtid_in_dump without binlog_gtid"));
            }
        }
        if let Some(nontx) = &self.nontx {
            for table in &nontx.tables {
                text("a nontx table", table, MAX_META_VALUE_LEN)?;
                if table.contains(',') {
                    return Err(bad("a nontx table has no comma"));
                }
            }
            if nontx.tables.join(",").len() > MAX_META_VALUE_LEN {
                return Err(bad("nontx_tables is too long"));
            }
            if u64::try_from(nontx.tables.len()).is_ok_and(|n| n > u64::from(nontx.total)) {
                return Err(bad("nontx lists more tables than its total"));
            }
        }
        if let Some(owner) = &self.owner {
            text(KEY_OWNER, owner, MAX_OWNER_LEN)?;
        }
        if self
            .public_privs
            .as_deref()
            .is_some_and(|p| !public_privs_ok(p))
        {
            return Err(bad(
                "public_privs is not none or a subset of C, T, c in order",
            ));
        }
        if self
            .db_extra
            .windows(2)
            .any(|w| matches!(w, [a, b] if a >= b))
        {
            return Err(bad("db_extra is not in order or repeats an entry"));
        }
        Ok(())
    }

    /// The keys of the layout; empty fields are left out.
    pub fn to_meta(&self) -> Result<Meta> {
        self.check()?;
        let mut meta = Meta::new();
        let mut put = |key: &str, value: String| {
            meta.insert(key.to_owned(), value);
        };
        put(META_DB_LAYOUT, DB_LAYOUT_VERSION.to_owned());
        put(KEY_ENGINE, self.engine.as_str().to_owned());
        put(KEY_DATABASE, self.database.clone());
        for (key, value) in [
            (KEY_SERVER_VERSION, &self.server_version),
            (KEY_CLIENT_TOOL, &self.client_tool),
            (KEY_CLIENT_VERSION, &self.client_version),
        ] {
            if !value.is_empty() {
                put(key, value.clone());
            }
        }
        if self.port != 0 {
            put(KEY_PORT, self.port.to_string());
        }
        if self.db_size != 0 {
            put(KEY_DB_SIZE, self.db_size.to_string());
        }
        for (key, value) in &self.create {
            put(key, value.clone());
        }
        if let Some(globals) = self.globals {
            put(KEY_GLOBALS, globals.as_str().to_owned());
        }
        match &self.binlog {
            Some(BinlogState::On {
                file,
                pos,
                gtid,
                gtid_in_dump,
            }) => {
                put(KEY_BINLOG, "on".to_owned());
                put(KEY_BINLOG_FILE, file.clone());
                put(KEY_BINLOG_POS, pos.to_string());
                if let Some(gtid) = gtid {
                    put(KEY_BINLOG_GTID, gtid.clone());
                }
                if *gtid_in_dump {
                    put(KEY_BINLOG_GTID_IN_DUMP, "1".to_owned());
                }
            }
            Some(BinlogState::Off) => put(KEY_BINLOG, "off".to_owned()),
            Some(BinlogState::Unavailable) => put(KEY_BINLOG, "unavailable".to_owned()),
            None => {}
        }
        if let Some(nontx) = &self.nontx {
            put(KEY_NONTX, nontx.mode.as_str().to_owned());
            put(KEY_NONTX_TOTAL, nontx.total.to_string());
            if !nontx.tables.is_empty() {
                put(KEY_NONTX_TABLES, nontx.tables.join(","));
            }
        }
        if let Some(owner) = &self.owner {
            put(KEY_OWNER, owner.clone());
        }
        if let Some(privs) = &self.public_privs {
            put(KEY_PUBLIC_PRIVS, privs.clone());
        }
        if !self.db_extra.is_empty() {
            let names: Vec<&str> = self.db_extra.iter().map(|e| e.as_str()).collect();
            put(KEY_DB_EXTRA, names.join(","));
        }
        Ok(meta)
    }

    /// Fails closed: a layout other than 1, an unknown key, a value outside
    /// its list and any spelling `to_meta` would not write are errors.
    pub fn from_meta(meta: &Meta) -> Result<Self> {
        let get = |key: &str| meta.get(key).map(String::as_str);
        match get(META_DB_LAYOUT) {
            Some(DB_LAYOUT_VERSION) => {}
            Some(_) => return Err(bad("this build does not read this db_layout")),
            None => return Err(bad("db_layout is missing")),
        }
        let known = |key: &str| {
            OWN_KEYS.contains(&key)
                || PG_CREATE_KEYS.contains(&key)
                || MYSQL_CREATE_KEYS.contains(&key)
                || key == KEY_DB_EXTRA
        };
        if let Some(key) = meta.keys().find(|k| !known(k)) {
            return Err(bad(format!("unknown key {key}")));
        }
        let engine = get(KEY_ENGINE)
            .and_then(DbEngine::parse)
            .ok_or_else(|| bad("engine is missing or unknown"))?;
        let database = get(KEY_DATABASE)
            .ok_or_else(|| bad("database is missing"))?
            .to_owned();
        let owned = |key: &str| get(key).unwrap_or_default().to_owned();
        let optional = |key: &str| get(key).map(str::to_owned);
        let create = PG_CREATE_KEYS
            .iter()
            .chain(&MYSQL_CREATE_KEYS)
            .filter_map(|k| optional(k).map(|v| ((*k).to_owned(), v)))
            .collect();
        let globals = get(KEY_GLOBALS)
            .map(|v| {
                GlobalsMode::parse(v).ok_or_else(|| bad("globals is not full or no_passwords"))
            })
            .transpose()?;
        let binlog = match get(KEY_BINLOG) {
            Some("on") => Some(BinlogState::On {
                file: get(KEY_BINLOG_FILE)
                    .ok_or_else(|| bad("binlog_file is missing"))?
                    .to_owned(),
                pos: number(KEY_BINLOG_POS, get(KEY_BINLOG_POS))?,
                gtid: optional(KEY_BINLOG_GTID),
                gtid_in_dump: match get(KEY_BINLOG_GTID_IN_DUMP) {
                    None => false,
                    Some("1") => true,
                    Some(_) => return Err(bad("binlog_gtid_in_dump is not 1")),
                },
            }),
            Some("off") => Some(BinlogState::Off),
            Some("unavailable") => Some(BinlogState::Unavailable),
            Some(_) => return Err(bad("binlog is not on, off or unavailable")),
            None => None,
        };
        if !matches!(binlog, Some(BinlogState::On { .. }))
            && meta.keys().any(|k| k.starts_with("binlog_"))
        {
            return Err(bad("binlog_ keys without binlog on"));
        }
        let nontx = match get(KEY_NONTX) {
            Some(mode) => Some(NonTx {
                mode: NonTxMode::parse(mode)
                    .ok_or_else(|| bad("nontx is not warn, lock or fail"))?,
                total: number(KEY_NONTX_TOTAL, get(KEY_NONTX_TOTAL))?,
                tables: get(KEY_NONTX_TABLES)
                    .map(|t| t.split(',').map(str::to_owned).collect())
                    .unwrap_or_default(),
            }),
            None if meta.keys().any(|k| k.starts_with("nontx_")) => {
                return Err(bad("nontx_ keys without nontx"));
            }
            None => None,
        };
        let db_extra = match get(KEY_DB_EXTRA) {
            Some(list) => list
                .split(',')
                .map(|e| DbExtra::parse(e).ok_or_else(|| bad("db_extra has an unknown entry")))
                .collect::<Result<_>>()?,
            None => Vec::new(),
        };
        let parsed = DbMeta {
            engine,
            database,
            server_version: owned(KEY_SERVER_VERSION),
            port: get(KEY_PORT)
                .map(|p| number(KEY_PORT, Some(p)))
                .transpose()?
                .unwrap_or(0),
            client_tool: owned(KEY_CLIENT_TOOL),
            client_version: owned(KEY_CLIENT_VERSION),
            db_size: get(KEY_DB_SIZE)
                .map(|p| number(KEY_DB_SIZE, Some(p)))
                .transpose()?
                .unwrap_or(0),
            create,
            globals,
            binlog,
            nontx,
            owner: optional(KEY_OWNER),
            public_privs: optional(KEY_PUBLIC_PRIVS),
            db_extra,
        };
        if parsed.to_meta()? != *meta {
            return Err(bad("the metadata is not in canonical form"));
        }
        Ok(parsed)
    }
}

/// The paths of a database snapshot, in the order of the root tree.
pub(crate) fn paths(engine: DbEngine) -> Vec<Vec<u8>> {
    [engine.dump_file(), engine.side_file()]
        .into_iter()
        .map(|name| [b"/".as_slice(), name].concat())
        .collect()
}

/// What `check_manifest` checks of the two fields the writer also knows
/// before it has a snapshot.
pub(crate) fn check_parts(
    snapshot_paths: &[Vec<u8>],
    claimed: Option<&pb::Source>,
) -> Result<(SourceKey, DbMeta)> {
    let (key, meta) = source::decode(claimed)?;
    let meta = DbMeta::from_meta(&meta)?;
    if key.kind() != meta.engine.source_type() {
        return Err(bad("the source key does not belong to the engine"));
    }
    if key.kind() == SourceType::Mysql && key.segment(2).as_deref() != Some(meta.database.as_str())
    {
        return Err(bad("database is not the schema of the source key"));
    }
    if snapshot_paths != paths(meta.engine) {
        return Err(bad("the paths of a database snapshot are its two files"));
    }
    Ok((key, meta))
}

/// Checks the manifest of a database snapshot: the paths of its two files, a
/// `postgres` or `mysql` source and its metadata.
pub fn check_manifest(snapshot: &pb::Snapshot) -> Result<(SourceKey, DbMeta)> {
    check_parts(&snapshot.paths, snapshot.source.as_ref())
}

/// The two files of a snapshot root.
#[derive(Debug, Clone, Copy)]
pub struct DbFiles<'a> {
    pub dump: &'a pb::Node,
    pub side: &'a pb::Node,
}

/// The root of a database snapshot is the dump and the small file of its
/// engine, both regular files, and nothing else.
pub fn check_top(engine: DbEngine, nodes: &[pb::Node]) -> Result<DbFiles<'_>> {
    let (mut dump, mut side) = (None, None);
    for node in nodes {
        let slot = match file_role(engine, &node.name) {
            Some(FileRole::Dump) => &mut dump,
            Some(FileRole::Globals | FileRole::Grants) => &mut side,
            None => return Err(bad("the root holds a file that is not of the engine")),
        };
        if node.r#type != pb::NodeType::File as i32 || slot.is_some() {
            return Err(bad("the dump files are single regular files"));
        }
        *slot = Some(node);
    }
    let (2, Some(dump), Some(side)) = (nodes.len(), dump, side) else {
        return Err(bad("the root of a database snapshot is its two files"));
    };
    if side.size > MAX_DB_SMALL_FILE as u64 {
        return Err(bad(format!(
            "a globals or grants file is larger than {MAX_DB_SMALL_FILE} bytes"
        )));
    }
    Ok(DbFiles { dump, side })
}
