//! What the snapshot page shows of a database snapshot: the engine, the tool that made the dump,
//! its files, the binary log position and the tables without transactions. The agent claims all of
//! it in the metadata of the snapshot; here it is shown, and no right depends on it.

use axum::Json;
use axum::extract::{Path, State};
use lodestore_format::Error as FormatError;
use lodestore_format::db::{
    self, BinlogState, DB_LAYOUT_VERSION, DbEngine, DbFiles, DbMeta, NonTx,
};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pb;
use serde::Serialize;
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::tokens::{Scoped, SnapshotsRead};
use crate::browse::tree::{read_error, reader};
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

/// How many names of tables without transactions the page gets; `total` has the rest.
const MAX_TABLES: usize = 10;

/// The tool that made the dump.
#[derive(Serialize, ToSchema)]
pub struct DbClient {
    /// `pg_dump`, `mysqldump` or `mariadb-dump`.
    pub tool: String,
    pub version: Option<String>,
}

/// A file of the snapshot.
#[derive(Serialize, ToSchema)]
pub struct DbFile {
    pub name: String,
    /// `dump`, `globals` or `grants`.
    pub role: String,
    pub size: u64,
}

/// The binary log position the dump is consistent with.
#[derive(Serialize, ToSchema)]
pub struct DbBinlog {
    /// `on`, `off` or `unavailable`.
    pub state: String,
    pub file: Option<String>,
    pub pos: Option<u64>,
    pub gtid: Option<String>,
    /// The GTID position is also written in the dump.
    pub gtid_in_dump: bool,
}

#[derive(Serialize, ToSchema)]
pub struct DbTable {
    pub name: String,
    /// The storage engine of the table, like `MyISAM`; empty when the agent did not name it.
    pub engine: String,
}

/// The tables of the schema in an engine without transactions, and what the policy did about them.
#[derive(Serialize, ToSchema)]
pub struct DbNonTransactional {
    /// `warn`, `lock` or `fail`.
    pub mode: String,
    /// All such tables of the schema.
    pub total: u32,
    /// The first of them, at most ten.
    pub tables: Vec<DbTable>,
}

#[derive(Serialize, ToSchema)]
pub struct DbSnapshotFacts {
    /// `postgres`, `mysql` or `mariadb`.
    pub engine: String,
    pub database: String,
    pub server_version: Option<String>,
    pub port: Option<u16>,
    pub client: Option<DbClient>,
    /// The size of the dump file, in bytes.
    pub dump_size: u64,
    pub files: Vec<DbFile>,
    /// MySQL and MariaDB only.
    pub binlog: Option<DbBinlog>,
    /// MySQL and MariaDB only.
    pub non_transactional: Option<DbNonTransactional>,
    /// The version of the layout of the snapshot.
    pub layout: u32,
}

fn some(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

fn file_of(node: &pb::Node, role: &str) -> DbFile {
    DbFile {
        name: String::from_utf8_lossy(&node.name).into_owned(),
        role: role.to_owned(),
        size: node.size,
    }
}

/// `name(ENGINE)` of a table; an entry without the engine part is a name alone.
fn table_of(entry: &str) -> Option<DbTable> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    let split = entry
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once('('))
        .filter(|(name, engine)| !name.is_empty() && !engine.is_empty());
    Some(match split {
        Some((name, engine)) => DbTable {
            name: name.to_owned(),
            engine: engine.to_owned(),
        },
        None => DbTable {
            name: entry.to_owned(),
            engine: String::new(),
        },
    })
}

fn non_transactional(nontx: &NonTx) -> DbNonTransactional {
    DbNonTransactional {
        mode: format!("{:?}", nontx.mode).to_lowercase(),
        total: nontx.total,
        tables: nontx
            .tables
            .iter()
            .filter_map(|entry| table_of(entry))
            .take(MAX_TABLES)
            .collect(),
    }
}

fn binlog(state: &BinlogState) -> DbBinlog {
    match state {
        BinlogState::On {
            file,
            pos,
            gtid,
            gtid_in_dump,
        } => DbBinlog {
            state: "on".to_owned(),
            file: Some(file.clone()),
            pos: Some(*pos),
            gtid: gtid.clone(),
            gtid_in_dump: *gtid_in_dump,
        },
        BinlogState::Off | BinlogState::Unavailable => DbBinlog {
            state: if matches!(state, BinlogState::Off) {
                "off"
            } else {
                "unavailable"
            }
            .to_owned(),
            file: None,
            pos: None,
            gtid: None,
            gtid_in_dump: false,
        },
    }
}

/// What the page shows; a pure function of the checked metadata and the two files, whatever the
/// agent put into the metadata.
pub(crate) fn facts_of(meta: &DbMeta, files: &DbFiles<'_>) -> DbSnapshotFacts {
    let side = if meta.engine == DbEngine::Postgres {
        "globals"
    } else {
        "grants"
    };
    DbSnapshotFacts {
        engine: meta.engine.as_str().to_owned(),
        database: meta.database.clone(),
        server_version: some(&meta.server_version),
        port: Some(meta.port).filter(|p| *p != 0),
        client: some(&meta.client_tool).map(|tool| DbClient {
            tool,
            version: some(&meta.client_version),
        }),
        dump_size: files.dump.size,
        files: vec![file_of(files.dump, "dump"), file_of(files.side, side)],
        binlog: meta.binlog.as_ref().map(binlog),
        non_transactional: meta.nontx.as_ref().map(non_transactional),
        layout: DB_LAYOUT_VERSION.parse().unwrap_or(1),
    }
}

pub(crate) fn unreadable(error: &FormatError) -> ApiError {
    ApiError::Unprocessable(
        "db_snapshot_unreadable",
        format!("The database snapshot cannot be read: {error}."),
    )
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "What a database snapshot holds",
    description = "The engine, database, server version and port, the dump tool and its version, the files of the snapshot with their size, the binary log position of a MySQL or MariaDB dump and the tables without transactions. The agent claims all of this when it makes the snapshot; it is shown, and no right depends on it.",
    security(("session" = []), ("bearer" = ["snapshots:read"])),
    path = "/api/v1/restore/snapshots/{id}/database",
    params(("id" = String, Path, description = "Snapshot id")),
    responses(
        (status = 200, description = "The database snapshot", body = DbSnapshotFacts),
        (status = 404, description = "Unknown snapshot, or gone from storage", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_db`: the snapshot is not of a database; `db_snapshot_unreadable`: the snapshot does not have the layout of a database snapshot", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn db_facts(
    State(state): State<AppState>,
    _auth: Scoped<SnapshotsRead>,
    Path(id): Path<String>,
) -> Result<Json<DbSnapshotFacts>, ApiError> {
    let unknown = || ApiError::NotFound("The snapshot was not found.".into());
    let raw = parse_hex32(&id).ok_or_else(unknown)?;
    let id = hex32(&raw);
    let row = sqlx::query("SELECT repository_id, source_type FROM snapshots WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(unknown)?;
    let source_type: String = row.try_get("source_type")?;
    if !matches!(source_type.as_str(), "postgres" | "mysql") {
        return Err(ApiError::Unprocessable(
            "restore_snapshot_not_db",
            "This snapshot is not of a PostgreSQL, MySQL or MariaDB database.".into(),
        ));
    }
    let repository_id: String = row.try_get("repository_id")?;
    let mut repository = reader(&state, &repository_id).await.map_err(read_error)?;
    let manifest = repository.snapshot(&raw).await.map_err(read_error)?;
    let (_, meta) = db::check_manifest(&manifest).map_err(|e| unreadable(&e))?;
    if meta.engine.source_type().as_str() != source_type {
        return Err(unreadable(&FormatError::InvalidInput(
            "the snapshot is not of the type the catalog has for it".into(),
        )));
    }
    let top = repository
        .list_dir(&raw, b"/")
        .await
        .map_err(|error| match error {
            FormatError::Corrupt { .. } => unreadable(&error),
            other => read_error(other),
        })?;
    let files = db::check_top(meta.engine, &top).map_err(|e| unreadable(&e))?;
    Ok(Json(facts_of(&meta, &files)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use lodestore_format::db::NonTxMode;
    use proptest::prelude::*;

    use super::*;

    fn node(name: &[u8], size: u64) -> pb::Node {
        pb::Node {
            name: name.to_vec(),
            r#type: pb::NodeType::File as i32,
            size,
            ..Default::default()
        }
    }

    fn meta(engine: DbEngine) -> DbMeta {
        DbMeta {
            engine,
            database: "d".into(),
            server_version: String::new(),
            port: 0,
            client_tool: String::new(),
            client_version: String::new(),
            db_size: 0,
            create: BTreeMap::new(),
            globals: None,
            binlog: None,
            nontx: None,
            owner: None,
            public_privs: None,
            db_extra: Vec::new(),
        }
    }

    fn entry() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-z]{0,6}\\([A-Za-z]{0,6}\\)",
            "[a-z(),]{0,12}",
            Just(String::new()),
            ".{0,12}",
        ]
    }

    proptest! {
        #[test]
        fn db_facts_any_meta(
            tables in prop::collection::vec(entry(), 0..40),
            total in any::<u32>(),
            server_version in ".{0,20}",
            port in any::<u16>(),
            pos in any::<u64>(),
            on in any::<bool>(),
        ) {
            let mut m = meta(DbEngine::Mariadb);
            m.server_version = server_version;
            m.port = port;
            m.binlog = Some(if on {
                BinlogState::On { file: "f".into(), pos, gtid: None, gtid_in_dump: false }
            } else {
                BinlogState::Unavailable
            });
            m.nontx = Some(NonTx { mode: NonTxMode::Lock, total, tables: tables.clone() });
            let dump = node(b"database.sql", 5);
            let side = node(b"grants.sql", 3);
            let facts = facts_of(&m, &DbFiles { dump: &dump, side: &side });
            let shown = facts.non_transactional.unwrap().tables;
            prop_assert!(shown.len() <= MAX_TABLES);
            for (table, input) in shown.iter().zip(tables.iter().filter(|t| !t.trim().is_empty())) {
                prop_assert!(table.name.len() <= input.len());
                prop_assert!(table.engine.len() <= input.len());
            }
            prop_assert_eq!(facts.files.len(), 2);
            prop_assert_eq!(facts.dump_size, 5);
        }
    }

    #[test]
    fn db_facts_reads_the_two_files_of_each_engine() {
        let dump = node(b"database.dump", 9);
        let side = node(b"globals.sql", 4);
        let facts = facts_of(
            &meta(DbEngine::Postgres),
            &DbFiles {
                dump: &dump,
                side: &side,
            },
        );
        let roles: Vec<_> = facts
            .files
            .iter()
            .map(|f| (f.name.as_str(), f.role.as_str(), f.size))
            .collect();
        assert_eq!(
            roles,
            [("database.dump", "dump", 9), ("globals.sql", "globals", 4)]
        );
        assert!(facts.binlog.is_none() && facts.non_transactional.is_none());
        assert_eq!(
            (facts.port, facts.server_version.is_none(), facts.layout),
            (None, true, 1)
        );
    }

    #[test]
    fn a_table_is_a_name_and_an_engine() {
        let table = table_of("logs(MyISAM)").unwrap();
        assert_eq!(
            (table.name.as_str(), table.engine.as_str()),
            ("logs", "MyISAM")
        );
        let table = table_of("a(b)(MEMORY)").unwrap();
        assert_eq!(
            (table.name.as_str(), table.engine.as_str()),
            ("a(b)", "MEMORY")
        );
        let table = table_of("()").unwrap();
        assert_eq!((table.name.as_str(), table.engine.as_str()), ("()", ""));
        assert!(table_of("  ").is_none());
    }
}
