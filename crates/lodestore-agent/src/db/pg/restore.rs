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
    Cluster, FindError, PgLogin, QUERY_TIMEOUT, QueryError, client_refused, client_spec,
    data_dir_of, find_cluster_on, major_of, query, space_ok, text_of,
};
use crate::Paths;
use crate::db::clients::PgClients;
use crate::db::quote::{pg_ident, pg_literal, pg_text};
use crate::db::recovery::{
    Outcome, RESTORE_COMPLETE, Record, Records, Repair, complete, unrepaired,
};
use crate::db::{DbJobs, Refused, refuse};
use crate::db::{
    clients::pg_clients,
    process::{ChildWriter, RunError},
};
use crate::jobs::JobCtx;
use crate::jobs::db_restore::PlanFiles;
use crate::jobs::restore::stopped;

pub(super) const CREATE_TIMEOUT: Duration = Duration::from_secs(120);
const DROP_TIMEOUT: Duration = Duration::from_secs(120);

fn safe_property(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
}

/// `CREATE DATABASE` from `template0` with the properties of the snapshot;
/// only values of the allowed characters ever reach the statement. The
/// database is born with `CONNECTION LIMIT 0`, which keeps every role but a
/// superuser out from the first moment, whatever PUBLIC may connect to.
pub(super) fn create_sql(name: &str, files: &PlanFiles<'_>, major: u32) -> Result<String, Refused> {
    let ident = pg_ident(name).map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let create = &files.meta.create;
    let literal = |key: &str, value: &str| {
        if !safe_property(value) {
            return Err(refuse(
                "restore_failed",
                &format!(
                    "The {key} of the snapshot has characters a database property cannot have."
                ),
            ));
        }
        pg_literal(value).map_err(|e| refuse("restore_failed", &e.to_string()))
    };
    let mut sql = format!("CREATE DATABASE {ident} TEMPLATE template0");
    for (key, word) in [
        ("encoding", "ENCODING"),
        ("lc_collate", "LC_COLLATE"),
        ("lc_ctype", "LC_CTYPE"),
    ] {
        if let Some(value) = create.get(key) {
            sql.push_str(&format!(" {word} {}", literal(key, value)?));
        }
    }
    // The provider is named even for libc: a template0 made by an ICU
    // cluster would otherwise hand ICU to the new database.
    let provider = create.get("locale_provider").map(String::as_str);
    match (provider, major) {
        (None, _) | (Some("libc"), ..15) => {}
        (Some(provider @ ("libc" | "icu" | "builtin")), 15..) => {
            sql.push_str(&format!(" LOCALE_PROVIDER {provider}"));
            if let Some(locale) = create.get("locale") {
                match provider {
                    "icu" => sql.push_str(&format!(" ICU_LOCALE {}", literal("locale", locale)?)),
                    "builtin" => {
                        sql.push_str(&format!(" BUILTIN_LOCALE {}", literal("locale", locale)?));
                    }
                    _ => {}
                }
            }
        }
        (Some(other), _) => {
            return Err(refuse(
                "restore_failed",
                &format!(
                    "The locale provider {other} of the snapshot cannot be used by a PostgreSQL {major} server."
                ),
            ));
        }
    }
    sql.push_str(" CONNECTION LIMIT 0");
    Ok(sql)
}

/// The free space the file system of `data_directory` has, by the agent's own
/// `statvfs`; `None` if the server does not say where the directory is or the
/// agent cannot look at it.
async fn free_space(login: &PgLogin, clients: &PgClients) -> Option<u64> {
    let dir = data_dir_of(login, clients).await?;
    tokio::task::spawn_blocking(move || {
        let stat = rustix::fs::statvfs(&dir).ok()?;
        stat.f_bavail.checked_mul(stat.f_frsize)
    })
    .await
    .ok()
    .flatten()
}

/// Refuses a restore that would fill the disk of the server: a full disk
/// stops the whole cluster, which is worse than a refused restore.
pub(super) async fn check_space(
    ctx: &JobCtx,
    login: &PgLogin,
    clients: &PgClients,
    need: u64,
) -> Result<(), Refused> {
    let free = match ctx.db().hooks.free_bytes {
        Some(free) => Some(free),
        None => free_space(login, clients).await,
    };
    match free {
        Some(free) if !space_ok(free, need) => Err(refuse(
            "db_no_space",
            &format!(
                "The file system of the data directory has {} MiB free; a restore of this snapshot needs about {} MiB and a GiB to spare.",
                free >> 20,
                (u128::from(need) * 11 / 10) >> 20
            ),
        )),
        Some(_) => Ok(()),
        None => {
            ctx.event(
                JobEventLevel::Warning,
                "db_space_unknown",
                b"",
                "",
                "The agent cannot tell how much space the data directory of the server has, so it did not check.",
            );
            Ok(())
        }
    }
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
/// created with and is closed: `CONNECTION LIMIT 0`, the way every database
/// this agent creates is born, or `-2`, which an interrupted `DROP DATABASE`
/// leaves. A database that takes connections is never removed, whatever the
/// caller believes about it. The check and the drop are one statement of the
/// server. `Ok` means no database with that oid is left; a database that
/// opened in the meantime is an `Err`.
pub(super) async fn drop_own(
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
    oid: u32,
) -> Result<(), String> {
    let sql = format!(
        "SELECT pg_catalog.format('DROP DATABASE %I WITH (FORCE)', datname) \
         FROM pg_catalog.pg_database WHERE datname = {} AND oid = {oid} \
         AND datconnlimit IN (0, -2) \\gexec\n\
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

/// The roles of the snapshot's `globals.sql` that the server lacks, created
/// without login; the job tells which.
pub(super) async fn create_roles(
    ctx: &JobCtx,
    login: &PgLogin,
    clients: &PgClients,
    globals: &[u8],
) -> Result<(Vec<String>, u32), Refused> {
    let globals = std::str::from_utf8(globals).map_err(|_| {
        refuse(
            "restore_failed",
            "The globals of the snapshot are not text in UTF-8.",
        )
    })?;
    let (created, total) = ensure_roles(login, clients, &parse_globals_roles(globals)?).await?;
    if total > 0 {
        ctx.event(
            JobEventLevel::Info,
            "db_roles_created",
            b"",
            "",
            &format!(
                "Created {total} roles that the snapshot names and this server lacks, without login, password or attributes: {}.",
                created.join(", ")
            ),
        );
    }
    Ok((created, total))
}

pub(super) fn already_there(text: &str) -> bool {
    text.contains("already exists")
}

pub(crate) async fn restore_new(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    let db = ctx.db();
    let name = target.database.clone();
    let port = u16::try_from(target.port).map_err(|_| {
        refuse(
            "db_server_not_found",
            "The port the restore names is not a port.",
        )
    })?;
    let Cluster {
        login,
        major,
        data_dir,
        ..
    } = find_cluster_on(ctx.paths(), db, &target.server_id, port, None)
        .await
        .map_err(|e| {
            e.refused((
                "db_server_not_found",
                "No PostgreSQL cluster of this host has the identifier and listens on the port the restore names.",
            ))
        })?;
    let dump_major = major_of(&files.meta.client_version).unwrap_or(major);
    let clients = pg_clients(&db.clients, major, dump_major)
        .await
        .map_err(|e| client_refused(&e))?;

    let create = create_sql(&name, &files, major)?;
    let taken = exists(&login, &clients, &name)
        .await
        .map_err(|e| e.refused("cannot look for the database"))?;
    if taken {
        return Err(refuse(
            "db_exists",
            &format!("A database named {name} already exists on this server; choose another name."),
        ));
    }

    check_space(ctx, &login, &clients, files.meta.db_size).await?;
    let (roles_created, roles_total) = create_roles(ctx, &login, &clients, &files.side).await?;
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
    let owner = files.meta.owner.clone().filter(|_| owner_exists);
    let public_privs = files.meta.public_privs.clone();
    let closing =
        close_new_database(&name).map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let opening = apply_new_props(&name, owner.as_deref(), public_privs.as_deref())
        .map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let not_applied: Vec<String> = files
        .meta
        .db_extra
        .iter()
        .map(|e| extra_name(*e).to_string())
        .collect();

    // Created without room for any connection, closed to PUBLIC and read back
    // by one script: the oid is what makes the cleanup of a failed restore
    // safe. The database stays with the account of the agent, and closed,
    // until the dump is in.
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
    record.data_dir = data_dir;
    record.created = Some(name.clone());
    record.created_oid = Some(oid);
    record.owner = owner;
    record.public_privs = public_privs;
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
    let failure = match stream_into_client(ctx, &login, &clients, &name, files).await {
        Ok(()) => {
            return Restored {
                ctx,
                login: &login,
                clients: &clients,
                records,
                record,
                opening,
                result: DatabaseRestoreResult {
                    database: name,
                    replaced: false,
                    roles_created,
                    roles_created_total: roles_total,
                    props_not_applied: not_applied,
                    ..Default::default()
                },
            }
            .finish()
            .await;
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

/// The opening of a restored database: owner, rights of PUBLIC and the end
/// of `CONNECTION LIMIT 0`, as one script that can be run again.
async fn open_new(login: &PgLogin, clients: &PgClients, sql: &str) -> Result<(), String> {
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

/// What the record of a restore says after `pg_restore` ended well.
enum Tracking {
    /// `step = loaded` is on disk.
    Loaded,
    /// The record could not be updated and was removed.
    Gone,
    /// The record could neither be updated nor removed; it still says
    /// `restoring`. The text is why.
    Stale(String),
}

/// A restore into a new database after `pg_restore` exited with 0: the dump
/// is in, and from the first step on the repair never drops the database.
struct Restored<'a> {
    ctx: &'a JobCtx,
    login: &'a PgLogin,
    clients: &'a PgClients,
    records: Records,
    record: Record,
    opening: String,
    result: DatabaseRestoreResult,
}

impl Restored<'_> {
    fn stopped(&self, step: &str) -> Result<(), Refused> {
        if self.ctx.db().hooks.stop_after == Some(step) {
            return Err(refuse("agent_stopped", "Stopped by a test hook."));
        }
        Ok(())
    }

    async fn pause(&self, step: &str) {
        if let Some((at, pause)) = self.ctx.db().hooks.delay_after
            && at == step
        {
            tokio::time::sleep(pause).await;
        }
    }

    fn state_dir_fails(&self) -> std::io::Result<()> {
        if self.ctx.db().hooks.records_fail {
            return Err(std::io::Error::other(
                "a test hook made the state directory fail",
            ));
        }
        Ok(())
    }

    fn mark(&mut self, step: &str) -> std::io::Result<()> {
        self.state_dir_fails()?;
        self.record.step = step.to_string();
        self.records.write(&mut self.record)
    }

    fn forget(&self) -> std::io::Result<()> {
        self.state_dir_fails()?;
        self.records.remove(self.ctx.job_id())
    }

    async fn open(&self) -> Result<(), String> {
        if self.ctx.db().hooks.open_fails {
            return Err("a test hook refused the opening".to_string());
        }
        open_new(self.login, self.clients, &self.opening).await
    }

    fn unmarked(&self, why: &str) {
        let name = &self.result.database;
        self.ctx.event(
            JobEventLevel::Warning,
            "db_restore_unmarked",
            b"",
            "",
            &format!(
                "The restore of {name} is complete, but the agent could not mark it on this host ({why}); delete {} by hand. While this agent runs it does not touch {name}.",
                self.records.path_of(self.ctx.job_id()).display()
            ),
        );
    }

    /// The failure of a restore whose database stays closed.
    fn not_opened(&self, tracking: &Tracking, why: &str) -> Refused {
        let name = &self.result.database;
        let path = self.records.path_of(self.ctx.job_id());
        let manual = self.opening.lines().collect::<Vec<_>>().join(" ");
        let tail = match tracking {
            Tracking::Loaded => format!(
                "and the agent opens it as soon as it can, every minute and before each database job. Record: {}.",
                path.display()
            ),
            Tracking::Gone => {
                format!("and the agent keeps no record of it, so open it by hand with: {manual}")
            }
            Tracking::Stale(why) => {
                self.unmarked(why);
                format!(
                    "and the record {} still says the restore is running, so the agent may remove {name} when it starts again; open it by hand with: {manual} and delete the record.",
                    path.display()
                )
            }
        };
        refuse(
            "db_restore_failed",
            &format!(
                "The database {name} is restored but could not be opened ({why}); it stays closed (CONNECTION LIMIT 0, no rights for PUBLIC) {tail}"
            ),
        )
    }

    async fn finish(mut self) -> Result<DatabaseRestoreResult, Refused> {
        let name = self.result.database.clone();
        let mut tracking = Tracking::Loaded;
        if let Err(e) = self.mark("loaded") {
            tracking = match self.forget() {
                Ok(()) => Tracking::Gone,
                Err(_) => Tracking::Stale(e.to_string()),
            };
        }
        self.pause("loaded").await;
        self.stopped("loaded")?;

        if let Err(why) = self.open().await {
            return Err(self.not_opened(&tracking, &why));
        }
        self.stopped("opened")?;

        match tracking {
            Tracking::Loaded => {
                self.record.outcome = Some(complete(&name));
                match self.mark("done") {
                    Ok(()) => {
                        self.stopped("restored")?;
                        if let Err(e) = self.forget() {
                            tracing::warn!(job_id = self.ctx.job_id(), error = %e, "cannot remove the restore record");
                        }
                    }
                    Err(e) => {
                        if self.forget().is_err() {
                            self.unmarked(&e.to_string());
                        }
                    }
                }
            }
            Tracking::Gone => {}
            Tracking::Stale(why) => self.unmarked(&why),
        }
        Ok(self.result)
    }
}

/// Runs `pg_restore` and feeds it the dump; `Ok` only if the whole dump was
/// written and the client exited with code 0.
pub(super) async fn stream_into_client(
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
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    super::replace::replace(ctx, target, files).await
}

fn interrupted(message: String) -> Repair {
    Repair::Done(Outcome {
        code: "db_restore_interrupted".into(),
        message,
        replaced: false,
    })
}

/// What an interrupted restore into a new database left, by the step its
/// record reached. A restore that ended well (`done`) is only reported; one
/// that loaded the dump (`loaded`) is opened again; only a restore that is
/// still loading (`restoring`) loses its database, and only if it is still the
/// database that restore created: the oid of the record has to match. The
/// server is found as a job finds it, with the credentials of `agent.yaml`
/// read now; a server that cannot be reached, or that refuses the agent,
/// leaves the record for the next try.
pub(crate) async fn repair_new(paths: &Paths, db: &DbJobs, record: &Record) -> Repair {
    let (Some(name), Some(oid)) = (record.created.as_deref(), record.created_oid) else {
        return Repair::Done(unrepaired(record));
    };
    if record.step == "done" {
        return Repair::Done(record.outcome.clone().unwrap_or_else(|| complete(name)));
    }
    let cluster = match find_cluster_on(
        paths,
        db,
        &record.server,
        record.port,
        record.data_dir.as_deref(),
    )
    .await
    {
        Ok(cluster) => cluster,
        Err(FindError::NotFound) => {
            return Repair::Pending(
                "no PostgreSQL cluster of this host has the identifier and data directory of the record".into(),
            );
        }
        Err(FindError::Denied) => {
            return Repair::Pending("the server did not let the agent in".into());
        }
        Err(FindError::Refused(refused)) => return Repair::Pending(refused.error_message),
    };
    let clients = match pg_clients(&db.clients, cluster.major, cluster.major).await {
        Ok(clients) => clients,
        Err(e) => return Repair::Pending(e.to_string()),
    };
    let login = cluster.login;
    let sql =
        format!("SELECT datname, datconnlimit FROM pg_catalog.pg_database WHERE oid = {oid};\n");
    let found = match query(&login, &clients, "postgres", &sql, QUERY_TIMEOUT).await {
        Ok(found) => found,
        Err(e) => return Repair::Pending(e.text()),
    };
    let current = found.first().and_then(|f| text_of(f)).map(str::to_string);
    let open = found
        .get(1)
        .and_then(|f| text_of(f))
        .and_then(|t| t.parse::<i32>().ok())
        .is_some_and(|limit| !matches!(limit, 0 | -2));
    if record.step == "loaded" {
        return match current {
            Some(current) if current == name => {
                let opening = match apply_new_props(
                    name,
                    record.owner.as_deref(),
                    record.public_privs.as_deref(),
                ) {
                    Ok(opening) => opening,
                    Err(_) => return Repair::Done(unrepaired(record)),
                };
                match open_new(&login, &clients, &opening).await {
                    Ok(()) => Repair::Done(complete(name)),
                    Err(why) => Repair::Pending(why),
                }
            }
            Some(current) => interrupted(format!(
                "The agent stopped after {name} was restored. The database is now named {current}; the agent left it alone, and it is still closed. Open it by hand."
            )),
            None => interrupted(format!(
                "The agent stopped after {name} was restored. The database is gone already; a database now named {name}, if there is one, is not the one the restore made and was not touched."
            )),
        };
    }
    match current {
        // Only the agent opens a database it restored, and only after the
        // dump is in; one that takes connections is not the unfinished one.
        Some(current) if current == name && open => Repair::Done(Outcome {
            code: RESTORE_COMPLETE.into(),
            message: format!(
                "The database {name} accepts connections: the agent opens a restored database only after pg_restore has finished, so it left {name} as it is."
            ),
            replaced: false,
        }),
        Some(current) if current == name => match drop_own(&login, &clients, name, oid).await {
            Ok(()) => interrupted(format!(
                "The agent stopped while restoring into {name}. The unfinished database {name} was removed."
            )),
            Err(why) => Repair::Pending(why),
        },
        Some(current) => interrupted(format!(
            "The agent stopped while restoring into {name}. The unfinished database is now named {current}; the agent left it alone. Drop it by hand."
        )),
        None => interrupted(format!(
            "The agent stopped while restoring into {name}. The unfinished database is gone already; a database now named {name}, if there is one, is not the one the restore made and was not touched."
        )),
    }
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
