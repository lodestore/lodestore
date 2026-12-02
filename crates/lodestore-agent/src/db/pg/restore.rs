//! A restore into a new PostgreSQL database: `CREATE DATABASE` without
//! `IF NOT EXISTS`, the dump streamed into `pg_restore`, and on any failure
//! the removal of the one database this job created and no other.

use std::time::Duration;

use lodestore_proto::agent::v1::{
    DatabaseRestoreResult, DatabaseTarget, JobEventLevel, JobFinished,
};

use super::props::{apply_new_props, close_new_database, extra_name};
use super::roles::{ensure_roles, parse_globals_roles, role_exists};
use super::{
    Cluster, PgLogin, QUERY_TIMEOUT, QueryError, client_refused, client_spec, find_cluster,
    major_of, query, text_of,
};
use crate::Paths;
use crate::db::clients::PgClients;
use crate::db::quote::{pg_ident, pg_literal, pg_text};
use crate::db::recovery::{Record, Records, Repair, unrepaired};
use crate::db::{DbJobs, Refused, refuse};
use crate::db::{
    clients::pg_clients,
    process::{ChildWriter, RunError},
};
use crate::jobs::JobCtx;
use crate::jobs::db_restore::PlanFiles;
use crate::jobs::restore::stopped;

const CREATE_TIMEOUT: Duration = Duration::from_secs(120);
const DROP_TIMEOUT: Duration = Duration::from_secs(120);

fn safe_property(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
}

/// `CREATE DATABASE` from `template0` with the properties of the snapshot;
/// only values of the allowed characters ever reach the statement.
fn create_sql(name: &str, files: &PlanFiles<'_>) -> Result<String, Refused> {
    let ident = pg_ident(name).map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let mut sql = format!("CREATE DATABASE {ident} TEMPLATE template0");
    for (key, word) in [
        ("encoding", "ENCODING"),
        ("lc_collate", "LC_COLLATE"),
        ("lc_ctype", "LC_CTYPE"),
    ] {
        let Some(value) = files.meta.create.get(key) else {
            continue;
        };
        if !safe_property(value) {
            return Err(refuse(
                "restore_failed",
                &format!(
                    "The {key} of the snapshot has characters a database property cannot have."
                ),
            ));
        }
        let literal = pg_literal(value).map_err(|e| refuse("restore_failed", &e.to_string()))?;
        sql.push_str(&format!(" {word} {literal}"));
    }
    Ok(sql)
}

async fn exists(login: &PgLogin, clients: &PgClients, name: &str) -> Result<bool, QueryError> {
    let sql = format!(
        "SELECT 1 FROM pg_catalog.pg_database WHERE datname = {};\n",
        pg_text(name)
    );
    Ok(!query(login, clients, "postgres", &sql, QUERY_TIMEOUT)
        .await?
        .is_empty())
}

/// Removes the database `name` if, and only if, it still has the oid it was
/// created with; the check and the drop are one statement of the server.
/// `Ok` means no database with that oid is left.
async fn drop_own(
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
    oid: u32,
) -> Result<(), String> {
    let sql = format!(
        "SELECT pg_catalog.format('DROP DATABASE %I WITH (FORCE)', datname) \
         FROM pg_catalog.pg_database WHERE datname = {} AND oid = {oid} \\gexec\n\
         SELECT pg_catalog.count(*) FROM pg_catalog.pg_database WHERE oid = {oid};\n",
        pg_text(name)
    );
    let fields = query(login, clients, "postgres", &sql, DROP_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    match fields.first().and_then(|f| text_of(f)) {
        Some("0") => Ok(()),
        _ => Err("the database is still there".to_string()),
    }
}

fn already_there(text: &str) -> bool {
    text.contains("already exists")
}

pub(crate) async fn restore_new(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    let db = ctx.db();
    let name = target.database.clone();
    let create = create_sql(&name, &files)?;
    let Cluster { login, major, .. } = find_cluster(ctx.paths(), db, &target.server_id)
        .await
        .map_err(|e| {
            e.refused((
                "db_server_not_found",
                "No PostgreSQL cluster of this host has the identifier the restore names.",
            ))
        })?;
    if target.port != 0 && target.port != u32::from(login.port) {
        return Err(refuse(
            "db_server_not_found",
            "The PostgreSQL cluster with this identifier listens on another port than the restore names.",
        ));
    }
    let dump_major = major_of(&files.meta.client_version).unwrap_or(major);
    let clients = pg_clients(&db.clients, major, dump_major)
        .await
        .map_err(|e| client_refused(&e))?;

    let taken = exists(&login, &clients, &name)
        .await
        .map_err(|e| e.refused("cannot look for the database"))?;
    if taken {
        return Err(refuse(
            "db_exists",
            &format!("A database named {name} already exists on this server; choose another name."),
        ));
    }

    let globals = std::str::from_utf8(&files.side).map_err(|_| {
        refuse(
            "restore_failed",
            "The globals of the snapshot are not text in UTF-8.",
        )
    })?;
    let (roles_created, roles_total) =
        ensure_roles(&login, &clients, &parse_globals_roles(globals)?).await?;
    if roles_total > 0 {
        ctx.event(
            JobEventLevel::Info,
            "db_roles_created",
            b"",
            "",
            &format!(
                "Created {roles_total} roles that the snapshot names and this server lacks, without login, password or attributes: {}.",
                roles_created.join(", ")
            ),
        );
    }
    let owner_exists = match &files.meta.owner {
        Some(owner) => role_exists(&login, &clients, owner).await?,
        None => false,
    };
    if !owner_exists {
        ctx.event(
            JobEventLevel::Warning,
            "db_owner_missing",
            b"",
            "",
            &format!(
                "The owner of the source database is not known on this server; {name} stays with the account of the agent."
            ),
        );
    }
    let closing =
        close_new_database(&name).map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let opening = apply_new_props(&name, &files.meta, owner_exists)
        .map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let not_applied: Vec<String> = files
        .meta
        .db_extra
        .iter()
        .map(|e| extra_name(*e).to_string())
        .collect();

    // Created, closed to PUBLIC and read back by one script: the oid is what
    // makes the cleanup of a failed restore safe.
    let script = format!(
        "{create};\n{closing}SELECT oid FROM pg_catalog.pg_database WHERE datname = {};\n",
        pg_text(&name)
    );
    let created = query(&login, &clients, "postgres", &script, CREATE_TIMEOUT)
        .await
        .map_err(|e| match e {
            QueryError::Failed(why) if already_there(&why) => refuse(
                "db_exists",
                &format!(
                    "A database named {name} already exists on this server; choose another name."
                ),
            ),
            QueryError::Failed(why) => refuse(
                "db_restore_failed",
                &format!("The database {name} could not be created: {why}"),
            ),
            other => other.refused("cannot create the database"),
        })?;
    let oid: u32 = created
        .first()
        .and_then(|f| text_of(f))
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| {
            refuse(
                "db_restore_failed",
                &format!("The database {name} was created but its identity could not be read."),
            )
        })?;

    let records = Records::new(ctx.paths());
    let mut record = Record::new(ctx.job_id(), "postgres", "new", &target.server_id, &name);
    record.port = login.port;
    record.created = Some(name.clone());
    record.created_oid = Some(oid);
    if let Err(e) = records.write(&mut record) {
        let removed = drop_own(&login, &clients, &name, oid).await;
        return Err(refuse(
            "db_restore_failed",
            &format!(
                "The agent cannot record the restore on this host ({e}), so it did not start it.{}",
                match removed {
                    Ok(()) => String::new(),
                    Err(why) => format!(" The empty database {name} could not be removed: {why}"),
                }
            ),
        ));
    }
    if db.hooks.stop_after == Some("restoring") {
        return Err(refuse("agent_stopped", "Stopped by a test hook."));
    }

    let cancel = ctx.cancel_flag();
    if !not_applied.is_empty() {
        ctx.event(
            JobEventLevel::Warning,
            "db_props_not_applied",
            b"",
            "",
            &format!(
                "These properties of the source database are not applied to {name}: {}. They are applied only when a database is replaced under its own name.",
                not_applied.join(", ")
            ),
        );
    }
    let ended = match open_new(&login, &clients, &opening).await {
        Ok(()) => stream_into_client(ctx, &login, &clients, &name, files).await,
        Err(why) => Err(why),
    };
    let failure = match ended {
        Ok(()) => {
            if let Err(e) = records.remove(ctx.job_id()) {
                tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot remove the restore record");
            }
            return Ok(DatabaseRestoreResult {
                database: name,
                replaced: false,
                roles_created,
                roles_created_total: roles_total,
                props_not_applied: not_applied,
                ..Default::default()
            });
        }
        Err(failure) => failure,
    };

    let removal = match drop_own(&login, &clients, &name, oid).await {
        Ok(()) => {
            if let Err(e) = records.remove(ctx.job_id()) {
                tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot remove the restore record");
            }
            format!("The unfinished database {name} was removed.")
        }
        Err(why) => format!(
            "The unfinished database {name} could not be removed ({why}); the agent keeps a record of it and tries again every minute."
        ),
    };
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        let mut finished = stopped(ctx, JobFinished::default());
        finished.error_message = format!("{} {removal}", finished.error_message);
        return Err(Box::new(finished));
    }
    Err(refuse(
        "db_restore_failed",
        &format!("The restore into {name} failed: {failure} {removal}"),
    ))
}

/// The owner and the PUBLIC rights of the source, on the closed database.
async fn open_new(login: &PgLogin, clients: &PgClients, sql: &str) -> Result<(), String> {
    if sql.is_empty() {
        return Ok(());
    }
    query(login, clients, "postgres", sql, CREATE_TIMEOUT)
        .await
        .map(drop)
        .map_err(|e| {
            format!(
                "the owner and rights of the database could not be set: {}",
                e.text()
            )
        })
}

/// Runs `pg_restore` and feeds it the dump; `Ok` only if the whole dump was
/// written and the client exited with code 0.
async fn stream_into_client(
    ctx: &JobCtx,
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
    files: PlanFiles<'_>,
) -> Result<(), String> {
    let spec = client_spec(
        clients.pg_restore(),
        login,
        name,
        &["--single-transaction", "--exit-on-error"],
    )
    .map_err(|e| e.to_string())?;
    let cancel = ctx.cancel_flag();
    let mut writer = ChildWriter::spawn(&spec, cancel.clone(), None)
        .map_err(|e| format!("pg_restore cannot be started: {e}"))?;
    let copied = files.dump.copy_into(&mut writer, &cancel).await;
    verdict(copied, writer.finish())
}

/// A restore went well only if the whole dump was written and the client
/// exited with code 0; a failed copy is a failure whatever the client says.
fn verdict(copied: Result<u64, Refused>, ended: Result<(), RunError>) -> Result<(), String> {
    match (copied, ended) {
        (Ok(_), Ok(())) => Ok(()),
        (Err(copy), Err(client)) => Err(format!("{}: {client}", copy.error_message)),
        (Err(copy), Ok(())) => Err(copy.error_message),
        (Ok(_), Err(client)) => Err(client.to_string()),
    }
}

pub(crate) async fn replace(
    _ctx: &JobCtx,
    _target: &DatabaseTarget,
    _files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    Err(refuse(
        "restore_failed",
        "Replacing a database is not available in this agent build.",
    ))
}

/// Reports what a record left behind; removing the unfinished database is
/// not part of this build.
pub(crate) async fn repair_new(_paths: &Paths, _db: &DbJobs, record: &Record) -> Repair {
    Repair::Done(unrepaired(record))
}

pub(crate) async fn repair_replace(_paths: &Paths, _db: &DbJobs, record: &Record) -> Repair {
    Repair::Done(unrepaired(record))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::db::process::Spec;

    fn client(script: &str) -> ChildWriter {
        let spec = Spec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            env: Vec::new(),
            account: None,
        };
        ChildWriter::spawn(&spec, Arc::new(AtomicBool::new(false)), None).unwrap()
    }

    #[test]
    fn restore_succeeds_only_if_everything_arrived_and_the_client_exited_zero() {
        let mut ok = client("cat > /dev/null");
        ok.write_all(b"dump").unwrap();
        assert!(verdict(Ok(4), ok.finish()).is_ok());

        // The stream was cut short, the client knows nothing of it and exits 0.
        let mut short = client("cat > /dev/null");
        short.write_all(b"du").unwrap();
        let cut = Err(refuse("db_restore_failed", "The dump has 2 bytes, not 4."));
        let why = verdict(cut, short.finish()).unwrap_err();
        assert!(why.contains("2 bytes"), "{why}");

        // Every byte arrived and the client says it failed.
        let mut failing = client("cat > /dev/null; echo 'pg_restore: error: boom' >&2; exit 1");
        failing.write_all(b"dump").unwrap();
        let why = verdict(Ok(4), failing.finish()).unwrap_err();
        assert!(why.contains("boom"), "{why}");
    }

    #[test]
    fn create_statement_takes_only_allowed_property_values() {
        assert!(safe_property("en_US.UTF-8"));
        assert!(safe_property("C"));
        assert!(!safe_property(""));
        assert!(!safe_property("a'b"));
        assert!(!safe_property("a b"));
        assert!(!safe_property(&"x".repeat(65)));
    }
}
