//! A PostgreSQL backup: which database, what the cluster says about it, the
//! globals of the cluster and the stream of `pg_dump`.

use std::collections::BTreeMap;
use std::io::Read;

use lodestore_format::db::{DbEngine, DbMeta, GlobalsMode, MAX_DB_SMALL_FILE};
use lodestore_format::source::SourceKey;
use lodestore_format::writer::Deadline;

use super::props::read_source_props;
use super::{
    Cluster, PgLogin, QUERY_TIMEOUT, client_refused, client_spec, find_cluster, pg_key, query,
    text_of,
};
use crate::db::clients::{PgClients, pg_clients};
use crate::db::process::ChildReader;
use crate::db::{Refused, refuse};
use crate::jobs::JobCtx;
use crate::jobs::db_backup::{DbDump, StopFlag, guarded};

/// A database dump and what is needed to check, once it is read, that it
/// is still the database the job named.
pub(crate) struct Prepared {
    pub dump: DbDump,
    pub check: Recheck,
}

pub(crate) struct Recheck {
    login: PgLogin,
    clients: PgClients,
    oid: u32,
    name: String,
}

impl Recheck {
    /// The name of the database with this oid is still the name it had when
    /// the dump started: a rename, a drop or a new database under the old
    /// name would leave a dump that is of another database than its key.
    pub(crate) async fn run(&self) -> Result<(), Refused> {
        let changed = || {
            refuse(
                "db_changed_during_dump",
                &format!(
                    "The database {} was renamed or dropped while it was dumped. No snapshot was written.",
                    self.name
                ),
            )
        };
        let rows = name_of(&self.login, &self.clients, self.oid)
            .await
            .map_err(|e| e.refused("cannot check the database after the dump"))?;
        match rows {
            Some(name) if name == self.name => Ok(()),
            _ => Err(changed()),
        }
    }
}

async fn name_of(
    login: &PgLogin,
    clients: &PgClients,
    oid: u32,
) -> Result<Option<String>, super::QueryError> {
    let sql = format!("SELECT datname FROM pg_catalog.pg_database WHERE oid = {oid};\n");
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT).await?;
    Ok(fields.first().and_then(|f| text_of(f)).map(str::to_string))
}

struct Facts {
    name: String,
    encoding: String,
    collate: String,
    ctype: String,
    /// `libc`, `icu` or `builtin`.
    provider: &'static str,
    /// The ICU or builtin locale; empty for `libc`.
    locale: String,
    size: u64,
}

/// The column of `pg_database` that holds the ICU or builtin locale: it was
/// `daticulocale` in 15 and 16 and is `datlocale` from 17.
fn locale_column(major: u32) -> &'static str {
    match major {
        0..=14 => "NULL",
        15..=16 => "d.daticulocale",
        _ => "d.datlocale",
    }
}

fn provider_column(major: u32) -> &'static str {
    if major < 15 {
        "'c'"
    } else {
        "d.datlocprovider"
    }
}

fn provider_name(letter: &str) -> Option<&'static str> {
    match letter {
        "c" => Some("libc"),
        "i" => Some("icu"),
        "b" => Some("builtin"),
        _ => None,
    }
}

async fn read_facts(
    login: &PgLogin,
    clients: &PgClients,
    major: u32,
    oid: u32,
) -> Result<Option<Facts>, super::QueryError> {
    let sql = format!(
        "SELECT d.datname, pg_catalog.pg_encoding_to_char(d.encoding), d.datcollate, d.datctype, \
         {}, coalesce({}, ''), pg_catalog.pg_database_size(d.oid) \
         FROM pg_catalog.pg_database d WHERE d.oid = {oid};\n",
        provider_column(major),
        locale_column(major)
    );
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT).await?;
    if fields.is_empty() {
        return Ok(None);
    }
    let text = |i: usize| fields.get(i).and_then(|f| text_of(f)).map(str::to_string);
    let facts = (fields.len() == 7)
        .then(|| {
            Some(Facts {
                name: text(0)?,
                encoding: text(1)?,
                collate: text(2)?,
                ctype: text(3)?,
                provider: provider_name(&text(4)?)?,
                locale: text(5)?,
                size: text(6)?.parse().ok()?,
            })
        })
        .flatten();
    facts.map(Some).ok_or_else(|| {
        super::QueryError::Failed("the server answered in an unexpected form".into())
    })
}

/// What the database may be created with again: only values the layout
/// accepts, so an exotic locale name is left out and said so.
fn create_props(facts: &Facts) -> (BTreeMap<String, String>, Vec<(String, String)>) {
    let fine = |v: &str| {
        (1..=64).contains(&v.len())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
    };
    let mut create = BTreeMap::new();
    let mut warnings = Vec::new();
    create.insert("locale_provider".to_string(), facts.provider.to_string());
    let locale = (facts.provider != "libc").then_some(&facts.locale);
    for (key, value) in [
        ("encoding", &facts.encoding),
        ("lc_collate", &facts.collate),
        ("lc_ctype", &facts.ctype),
    ]
    .into_iter()
    .chain(locale.map(|l| ("locale", l)))
    {
        if fine(value) {
            create.insert(key.to_string(), value.clone());
        } else {
            warnings.push((
                "db_create_property_not_recorded".to_string(),
                format!(
                    "The {key} of {} is not recorded in the snapshot because its name has characters the layout does not allow; a restore creates the database with the server default.",
                    facts.name
                ),
            ));
        }
    }
    (create, warnings)
}

/// Reads the globals of the cluster, at most `MAX_DB_SMALL_FILE` bytes.
fn read_globals(
    spec: &crate::db::process::Spec,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<Vec<u8>, String> {
    let mut reader = ChildReader::spawn(spec, cancel, None).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    (&mut reader)
        .take(MAX_DB_SMALL_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_DB_SMALL_FILE {
        return Err("the globals of the cluster are larger than the layout allows".into());
    }
    // The limit was not hit, so the reader ran to its end: the client exited 0.
    Ok(bytes)
}

const MAX_OWNER_BYTES: usize = 63;

/// `pg_dumpall --globals-only`; a role that may not read `pg_authid` gets the
/// globals without the password hashes, and the snapshot says so.
async fn read_cluster_globals(
    login: &PgLogin,
    clients: &PgClients,
    stop: &StopFlag,
) -> Result<(Vec<u8>, GlobalsMode), Refused> {
    let attempt = |flags: &'static [&'static str]| {
        let spec = client_spec(clients.pg_dumpall(), login, "postgres", flags)
            .map_err(|e| dump_failed(&e.to_string()));
        let flag = stop.flag();
        async move {
            let spec = spec?;
            tokio::task::spawn_blocking(move || read_globals(&spec, flag))
                .await
                .map_err(|e| dump_failed(&e.to_string()))
        }
    };
    let first = attempt(&["--globals-only"]).await?;
    match first {
        Ok(bytes) => Ok((bytes, GlobalsMode::Full)),
        Err(why) if why.contains("pg_authid") => {
            let bytes = attempt(&["--globals-only", "--no-role-passwords"])
                .await?
                .map_err(|why| dump_failed(&format!("pg_dumpall --globals-only failed: {why}")))?;
            Ok((bytes, GlobalsMode::NoPasswords))
        }
        Err(why) => Err(dump_failed(&format!(
            "pg_dumpall --globals-only failed: {why}"
        ))),
    }
}

fn dump_failed(text: &str) -> Refused {
    refuse("db_dump_failed", text)
}

pub(crate) async fn prepare(
    ctx: &JobCtx,
    key: &SourceKey,
    deadline: Deadline,
) -> Result<Prepared, Refused> {
    let db = ctx.db();
    let (server_id, oid) = pg_key(key).ok_or_else(|| {
        refuse(
            "source_invalid",
            "the job's instance key is not a postgres key",
        )
    })?;
    let Cluster {
        login,
        version,
        major,
        databases,
        ..
    } = find_cluster(ctx.paths(), db, &server_id)
        .await
        .map_err(|e| {
            e.refused((
                "source_not_found",
                "No PostgreSQL cluster of this host has the identifier of this instance.",
            ))
        })?;
    if !databases.iter().any(|d| d.oid == oid) {
        return Err(refuse(
            "source_not_found",
            "The database of this instance is not on the cluster any more.",
        ));
    }
    let clients = pg_clients(&db.clients, major, major)
        .await
        .map_err(|e| client_refused(&e))?;
    let facts = read_facts(&login, &clients, major, oid)
        .await
        .map_err(|e| e.refused("cannot read the database"))?
        .ok_or_else(|| {
            refuse(
                "source_not_found",
                "The database of this instance is not on the cluster any more.",
            )
        })?;
    let (create, mut warnings) = create_props(&facts);
    let props = read_source_props(&login, &clients, oid)
        .await
        .map_err(|e| e.refused("cannot read the properties of the database"))?
        .ok_or_else(|| {
            refuse(
                "source_not_found",
                "The database of this instance is not on the cluster any more.",
            )
        })?;
    let owner = if (1..=MAX_OWNER_BYTES).contains(&props.owner.len())
        && !props.owner.chars().any(char::is_control)
    {
        Some(props.owner)
    } else {
        warnings.push((
            "db_owner_not_recorded".to_string(),
            format!(
                "The owner of {} is not recorded in the snapshot because its name does not fit the layout; a restore leaves the new database to the account of the agent.",
                facts.name
            ),
        ));
        None
    };
    let mut meta = DbMeta {
        engine: DbEngine::Postgres,
        database: facts.name.clone(),
        server_version: version,
        port: 0,
        client_tool: "pg_dump".into(),
        client_version: clients.version.clone(),
        db_size: facts.size,
        create,
        globals: Some(GlobalsMode::Full),
        binlog: None,
        nontx: None,
        owner,
        public_privs: Some(props.public_privs),
        db_extra: props.db_extra,
    };

    let stop = StopFlag::watch(ctx.cancel_flag(), deadline);
    let (side, globals) = read_cluster_globals(&login, &clients, &stop).await?;
    meta.globals = Some(globals);

    let dump_spec = client_spec(
        clients.pg_dump(),
        &login,
        &facts.name,
        &["--format=custom", "--compress=0"],
    )
    .map_err(|e| dump_failed(&e.to_string()))?;
    let reader = ChildReader::spawn(&dump_spec, stop.flag(), None)
        .map_err(|e| dump_failed(&format!("cannot start pg_dump: {e}")))?;
    Ok(Prepared {
        dump: DbDump {
            key: key.clone(),
            meta,
            side,
            dump: guarded(reader, stop),
            warnings,
        },
        check: Recheck {
            login,
            clients,
            oid,
            name: facts.name,
        },
    })
}
