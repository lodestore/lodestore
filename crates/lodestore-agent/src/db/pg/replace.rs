//! Replacing a live PostgreSQL database. The snapshot is restored into a
//! temporary database first; only when that succeeded, and the agent wrote
//! down what it is about to do, are the sessions of the live database ended
//! and, in one transaction, the live database renamed out of the way, the
//! restored one renamed to its name and the database-level properties of the
//! live one copied over. Nothing is deleted. What the catalog says, never how
//! a session ended, decides what happened.

use std::collections::HashSet;
use std::io;
use std::time::{Duration, Instant};

use lodestore_proto::agent::v1::{
    DatabaseRestoreResult, DatabaseTarget, JobEventLevel, JobFinished,
};

use super::props::{LiveProps, close_new_database, copy_sql, read_live_props};
use super::restore::{
    CREATE_TIMEOUT, already_there, check_space, create_roles, create_sql, drop_own,
    stream_into_client,
};
use super::{
    Cluster, FindError, PgLogin, QUERY_TIMEOUT, QueryError, client_refused, find_cluster_on,
    major_of, pg_key, psql_spec, query, text_of,
};
use crate::Paths;
use crate::db::clients::{PgClients, pg_clients};
use crate::db::process::{Ran, RunError, run_buffered};
use crate::db::quote::{pg_ident, pg_text};
use crate::db::recovery::{Outcome, Record, Records, Repair, finished_for, unrepaired};
use crate::db::{DbHooks, DbJobs, REPLACE_CRITICAL_BUDGET, REPLACE_STEP_TIMEOUT, Refused, refuse};
use crate::jobs::JobCtx;
use crate::jobs::db_restore::{DerivedNames, PlanFiles, derived_names, today_utc};
use crate::jobs::restore::stopped;

const SWAP_ATTEMPTS: u32 = 5;
const SWAP_PAUSE: Duration = Duration::from_secs(1);
const OBJECT_IN_USE: &str = "55006";
const TARGET_CHANGED: &str = "LS001";

/// What the catalog says about the swap of one replacement.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SwapState {
    /// `{db}` is the restored database.
    Swapped,
    /// `{db}` is still the database that was live when the replacement began.
    NotSwapped,
    /// `{db}` is neither; somebody else changed the names.
    Unknown {
        db_oid: Option<u32>,
        temp_oid: Option<u32>,
    },
}

fn oid_of(field: &[u8]) -> Option<u32> {
    text_of(field)?.parse().ok()
}

/// Reads the names `{db}` and `{temp}` and the oids they carry now.
pub(crate) async fn swap_state(
    login: &PgLogin,
    clients: &PgClients,
    record: &Record,
) -> Result<SwapState, QueryError> {
    let (Some(temp), Some(live_oid), Some(temp_oid)) =
        (record.temp.as_deref(), record.live_oid, record.temp_oid)
    else {
        return Err(QueryError::Failed("the record names no replacement".into()));
    };
    let sql = format!(
        "SELECT (SELECT oid FROM pg_catalog.pg_database WHERE datname = {}), \
         (SELECT oid FROM pg_catalog.pg_database WHERE datname = {});\n",
        pg_text(&record.database),
        pg_text(temp)
    );
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT).await?;
    let [db, tmp] = fields.as_slice() else {
        return Err(QueryError::Failed(
            "the server answered in an unexpected form".into(),
        ));
    };
    let (db_oid, temp_now) = (oid_of(db), oid_of(tmp));
    Ok(if db_oid == Some(temp_oid) {
        SwapState::Swapped
    } else if db_oid == Some(live_oid) {
        SwapState::NotSwapped
    } else {
        SwapState::Unknown {
            db_oid,
            temp_oid: temp_now,
        }
    })
}

/// Ends the server process of the swap session of `job_id` (its
/// `application_name`) and waits until it is gone, so that a transaction it
/// had open is either committed or rolled back when this returns.
pub(crate) async fn terminate_swap_backend(
    login: &PgLogin,
    clients: &PgClients,
    job_id: &str,
    wait: Duration,
) -> Result<(), String> {
    let app = pg_text(&format!("lodestore-swap-{job_id}"));
    let kill = format!(
        "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity \
         WHERE application_name = {app} AND pid <> pg_catalog.pg_backend_pid();\n"
    );
    let count = format!(
        "SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity \
         WHERE application_name = {app} AND pid <> pg_catalog.pg_backend_pid();\n"
    );
    let until = Instant::now() + wait;
    loop {
        query(login, clients, "postgres", &kill, QUERY_TIMEOUT)
            .await
            .map_err(|e| e.text())?;
        let left = query(login, clients, "postgres", &count, QUERY_TIMEOUT)
            .await
            .map_err(|e| e.text())?;
        if left.first().and_then(|f| text_of(f)) == Some("0") {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err("the swap session of the agent is still on the server".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Gives the live database back its right to take connections, by the oid it
/// had, wherever it is named now.
async fn reopen(
    login: &PgLogin,
    clients: &PgClients,
    oid: u32,
    timeout: Duration,
) -> Result<(), String> {
    let sql = format!(
        "SELECT pg_catalog.format('ALTER DATABASE %I WITH ALLOW_CONNECTIONS true', datname) \
         FROM pg_catalog.pg_database WHERE oid = {oid} AND NOT datallowconn \\gexec\n\
         SELECT pg_catalog.count(*) FROM pg_catalog.pg_database WHERE oid = {oid} AND NOT datallowconn;\n"
    );
    let fields = query(login, clients, "postgres", &sql, timeout)
        .await
        .map_err(|e| e.text())?;
    match fields.first().and_then(|f| text_of(f)) {
        Some("0") => Ok(()),
        _ => Err("the database still refuses connections".into()),
    }
}

/// Closes the live database to new connections, if it still is the database
/// `name` with `oid`; `Ok(false)` if it is not.
async fn close_live(
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
    oid: u32,
    timeout: Duration,
) -> Result<bool, QueryError> {
    let sql = format!(
        "SELECT pg_catalog.format('ALTER DATABASE %I WITH ALLOW_CONNECTIONS false', datname) \
         FROM pg_catalog.pg_database WHERE oid = {oid} AND datname = {n} \\gexec\n\
         SELECT pg_catalog.count(*) FROM pg_catalog.pg_database \
         WHERE oid = {oid} AND datname = {n} AND NOT datallowconn;\n",
        n = pg_text(name)
    );
    let fields = query(login, clients, "postgres", &sql, timeout).await?;
    Ok(fields.first().and_then(|f| text_of(f)) == Some("1"))
}

/// Ends the sessions of both databases; a session the agent may not end is
/// left, and the rename then tells.
async fn kick(
    login: &PgLogin,
    clients: &PgClients,
    live_oid: u32,
    temp_oid: u32,
    timeout: Duration,
) -> Result<(), QueryError> {
    let sql = format!(
        "DO $lode$ BEGIN \
         PERFORM pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity \
         WHERE datid IN ({live_oid}, {temp_oid}) AND pid <> pg_catalog.pg_backend_pid(); \
         EXCEPTION WHEN insufficient_privilege THEN NULL; END $lode$;\n"
    );
    query(login, clients, "postgres", &sql, timeout)
        .await
        .map(drop)
}

/// The one transaction of the swap.
fn swap_script(
    names: (&str, &str, &str),
    live_oid: u32,
    copy: &str,
    hooks: &DbHooks,
) -> Result<String, Refused> {
    let (live, temp, before) = names;
    let bad = |e: crate::db::quote::NameError| refuse("restore_failed", &e.to_string());
    let (live_i, temp_i, before_i) = (
        pg_ident(live).map_err(bad)?,
        pg_ident(temp).map_err(bad)?,
        pg_ident(before).map_err(bad)?,
    );
    let hook = |sql: &Option<String>| sql.as_ref().map_or_else(String::new, |s| format!("{s}\n"));
    Ok(format!(
        "\\set VERBOSITY sqlstate\n\
         SET standard_conforming_strings = on;\n\
         BEGIN;\n\
         DO $lode$ BEGIN IF (SELECT oid FROM pg_catalog.pg_database WHERE datname = {live_text}) \
         IS DISTINCT FROM {live_oid}::pg_catalog.oid THEN \
         RAISE EXCEPTION 'db_target_changed' USING ERRCODE = '{TARGET_CHANGED}'; END IF; END $lode$;\n\
         ALTER DATABASE {live_i} RENAME TO {before_i};\n\
         {between}\
         ALTER DATABASE {temp_i} RENAME TO {live_i};\n\
         {copy}\
         COMMIT;\n\
         {after}",
        live_text = pg_text(live),
        between = hook(&hooks.sql_between_renames),
        after = hook(&hooks.sql_after_swap),
    ))
}

async fn run_swap(
    login: &PgLogin,
    clients: &PgClients,
    job_id: &str,
    script: &str,
    timeout: Duration,
) -> Result<Ran, RunError> {
    let mut spec = psql_spec(login, clients, "postgres")
        .map_err(|e| RunError::Io(io::Error::other(e.to_string())))?;
    spec.env.retain(|(key, _)| *key != "PGAPPNAME");
    spec.env
        .push(("PGAPPNAME", format!("lodestore-swap-{job_id}").into()));
    run_buffered(&spec, timeout, Some(script.as_bytes())).await
}

fn stopped_by_hook() -> Refused {
    refuse("agent_stopped", "Stopped by a test hook.")
}

/// The state of one replacement while the job runs.
struct Replace<'a> {
    ctx: &'a JobCtx,
    login: PgLogin,
    clients: PgClients,
    records: Records,
    record: Record,
    db: String,
    temp: String,
    before: String,
    live_oid: u32,
    temp_oid: u32,
    /// Set at the point of no return.
    started: Option<Instant>,
}

impl Replace<'_> {
    fn hooks(&self) -> &DbHooks {
        &self.ctx.db().hooks
    }

    /// The time one step may take: its own limit, and after the point of no
    /// return no more than what is left of the whole budget.
    fn step_timeout(&self) -> Duration {
        let step = self.hooks().step_timeout.unwrap_or(REPLACE_STEP_TIMEOUT);
        match self.started {
            Some(at) => step.min(REPLACE_CRITICAL_BUDGET.saturating_sub(at.elapsed())),
            None => step,
        }
    }

    fn save(&mut self, step: &str) -> Result<(), String> {
        self.record.step = step.to_string();
        self.records
            .write(&mut self.record)
            .map_err(|e| format!("the agent cannot record the replacement on this host ({e})"))
    }

    fn hook(&self, step: &str) -> Result<(), Refused> {
        if self.hooks().stop_after == Some(step) {
            return Err(stopped_by_hook());
        }
        Ok(())
    }

    async fn delay(&self, step: &str) {
        if let Some((at, pause)) = self.hooks().delay_after
            && at == step
        {
            tokio::time::sleep(pause).await;
        }
    }

    /// Puts back what the replacement changed before the swap, drops the
    /// temporary database and removes the record, in that order; the text
    /// says what came of it. A step that fails leaves the record for the
    /// repair.
    async fn undo(&mut self) -> String {
        let timeout = self.step_timeout();
        // Only a database the agent closed is the agent's to open again.
        let agent_closed = self.record.allow_conn_orig == Some(true);
        let reopened = if agent_closed {
            reopen(&self.login, &self.clients, self.live_oid, timeout).await
        } else {
            Ok(())
        };
        let dropped = drop_own(&self.login, &self.clients, &self.temp, self.temp_oid).await;
        match (reopened, dropped) {
            (Ok(()), Ok(())) => {
                if let Err(e) = self.records.remove(self.ctx.job_id()) {
                    tracing::warn!(job_id = self.ctx.job_id(), error = %e, "cannot remove the replace record");
                }
                let open = if agent_closed {
                    " and accepts connections"
                } else {
                    ""
                };
                format!(
                    "The database {} is not touched{open}; the temporary database {} was removed.",
                    self.db, self.temp
                )
            }
            (reopened, dropped) => {
                let why = [reopened.err(), dropped.err()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join("; ");
                format!(
                    "The agent could not put everything back ({why}); it keeps a record and tries again every minute. {} may refuse connections until then, and {} may still be there.",
                    self.db, self.temp
                )
            }
        }
    }

    async fn fail(&mut self, code: &str, why: &str) -> Refused {
        let tail = self.undo().await;
        refuse(code, &format!("{why} {tail}"))
    }

    /// The catalog could not be read after the swap session: nothing is
    /// known, nothing is touched, and the repair decides later.
    fn pending(&mut self, why: &str) -> Refused {
        self.record.last_error = Some(why.to_string());
        Box::new(finished_for(&self.record, 0))
    }

    fn incomplete(&mut self, db_oid: Option<u32>, temp_oid: Option<u32>) -> Refused {
        let show = |oid: Option<u32>| {
            oid.map_or_else(|| "no database".to_string(), |o| format!("oid {o}"))
        };
        self.record.outcome = Some(Outcome {
            code: "db_replace_incomplete".into(),
            message: format!(
                "The names of {db} and {temp} do not say whether the replacement happened: {db} is {a}, {temp} is {b}; the live database had oid {live} and the restored one {restored}. The agent changed nothing more. Check by hand.",
                db = self.db,
                temp = self.temp,
                a = show(db_oid),
                b = show(temp_oid),
                live = self.live_oid,
                restored = self.temp_oid,
            ),
            replaced: false,
        });
        if let Err(e) = self.records.write(&mut self.record) {
            tracing::warn!(job_id = self.ctx.job_id(), error = %e, "cannot store the replace record");
        }
        Box::new(finished_for(&self.record, 0))
    }

    /// The transaction of the swap, run until the catalog says it happened or
    /// that it did not.
    async fn swap(&mut self, copy: &str) -> Result<(), Refused> {
        let script = match swap_script(
            (&self.db, &self.temp, &self.before),
            self.live_oid,
            copy,
            self.hooks(),
        ) {
            Ok(script) => script,
            Err(refused) => {
                return Err(self.fail(&refused.error_code, &refused.error_message).await);
            }
        };
        let attempts = self.hooks().swap_attempts.unwrap_or(SWAP_ATTEMPTS).max(1);
        for attempt in 1..=attempts {
            let timeout = self.step_timeout();
            if let Err(e) = kick(
                &self.login,
                &self.clients,
                self.live_oid,
                self.temp_oid,
                timeout,
            )
            .await
            {
                let why = format!(
                    "The sessions of {} could not be ended: {}.",
                    self.db,
                    e.text()
                );
                return Err(self.fail("db_restore_failed", &why).await);
            }
            let ran = run_swap(
                &self.login,
                &self.clients,
                self.ctx.job_id(),
                &script,
                self.step_timeout(),
            )
            .await;
            self.hook("swap_ran")?;
            let (busy, changed, text) = match &ran {
                Ok(ran) if ran.code == Some(0) => (false, false, String::new()),
                Ok(ran) => {
                    let stderr = String::from_utf8_lossy(&ran.stderr);
                    (
                        stderr.contains(OBJECT_IN_USE),
                        stderr.contains(TARGET_CHANGED),
                        ran.excerpt.clone(),
                    )
                }
                Err(e) => (false, false, e.to_string()),
            };
            if let Err(why) = terminate_swap_backend(
                &self.login,
                &self.clients,
                self.ctx.job_id(),
                self.step_timeout(),
            )
            .await
            {
                return Err(self.pending(&why));
            }
            match swap_state(&self.login, &self.clients, &self.record).await {
                Err(e) => return Err(self.pending(&e.text())),
                Ok(SwapState::Swapped) => return Ok(()),
                Ok(SwapState::NotSwapped) => {
                    if busy && attempt < attempts {
                        tokio::time::sleep(SWAP_PAUSE).await;
                        continue;
                    }
                    let (code, why) = if busy {
                        (
                            "db_target_busy",
                            format!(
                                "Sessions or prepared transactions kept {} in use through {attempts} tries.",
                                self.db
                            ),
                        )
                    } else {
                        (
                            "db_restore_failed",
                            format!("The swap of {} did not complete: {text}", self.db),
                        )
                    };
                    return Err(self.fail(code, &why).await);
                }
                Ok(SwapState::Unknown { db_oid, temp_oid }) => {
                    if changed {
                        let why = format!(
                            "The database {} is not the database that was confirmed; another session changed it.",
                            self.db
                        );
                        return Err(self.fail("db_target_changed", &why).await);
                    }
                    return Err(self.incomplete(db_oid, temp_oid));
                }
            }
        }
        unreachable!("the loop runs at least once and ends by returning")
    }
}

/// What the live database is now: its identity, whether it takes
/// connections, its size.
struct Live {
    oid: u32,
    allow_conn: bool,
    size: u64,
}

async fn live_of(
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
) -> Result<Option<Live>, Refused> {
    let sql = format!(
        "SELECT d.oid, CASE WHEN d.datallowconn THEN 't' ELSE 'f' END, \
         pg_catalog.pg_database_size(d.oid) FROM pg_catalog.pg_database d WHERE d.datname = {};\n",
        pg_text(name)
    );
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| e.refused("cannot look at the database"))?;
    let unexpected = || {
        refuse(
            "db_dump_failed",
            "The server answered in an unexpected form.",
        )
    };
    match fields.as_slice() {
        [] => Ok(None),
        [oid, allow, size] => Ok(Some(Live {
            oid: oid_of(oid).ok_or_else(unexpected)?,
            allow_conn: text_of(allow) == Some("t"),
            size: text_of(size)
                .and_then(|t| t.parse().ok())
                .ok_or_else(unexpected)?,
        })),
        _ => Err(unexpected()),
    }
}

async fn names_taken(
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
) -> Result<HashSet<String>, Refused> {
    let sql = format!(
        "SELECT datname FROM pg_catalog.pg_database WHERE pg_catalog.starts_with(datname, {});\n",
        pg_text(&format!("{name}_"))
    );
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| e.refused("cannot list the databases"))?;
    Ok(fields
        .iter()
        .filter_map(|f| text_of(f).map(str::to_string))
        .collect())
}

/// The temporary database of a replacement, under `base` and four random hex
/// digits so that nobody can name it beforehand, created closed (`CONNECTION
/// LIMIT 0`, no rights for PUBLIC). A name that is taken is tried again with
/// other digits, three times.
async fn create_temp(
    login: &PgLogin,
    clients: &PgClients,
    base: &str,
    taken: &HashSet<String>,
    files: &PlanFiles<'_>,
    major: u32,
) -> Result<(String, u32), Refused> {
    for _ in 0..3 {
        let mut bytes = [0u8; 2];
        getrandom::fill(&mut bytes).map_err(|e| {
            refuse(
                "db_restore_failed",
                &format!("The agent cannot get random bytes for a database name: {e}"),
            )
        })?;
        let temp = format!("{base}_{:02x}{:02x}", bytes[0], bytes[1]);
        if taken.contains(&temp) {
            continue;
        }
        let create = create_sql(&temp, files, major)?;
        let closing =
            close_new_database(&temp).map_err(|e| refuse("restore_failed", &e.to_string()))?;
        let script = format!(
            "{create};\n{closing}SELECT oid FROM pg_catalog.pg_database WHERE datname = {};\n",
            pg_text(&temp)
        );
        match query(login, clients, "postgres", &script, CREATE_TIMEOUT).await {
            Ok(created) => {
                let oid = created.first().and_then(|f| oid_of(f)).ok_or_else(|| {
                    refuse(
                        "db_restore_failed",
                        &format!(
                            "The temporary database {temp} was created but its identity could not be read."
                        ),
                    )
                })?;
                return Ok((temp, oid));
            }
            Err(QueryError::Failed(why)) if already_there(&why) => {}
            Err(QueryError::Failed(why)) => {
                return Err(refuse(
                    "db_restore_failed",
                    &format!("The temporary database {temp} could not be created: {why}"),
                ));
            }
            Err(other) => return Err(other.refused("cannot create the temporary database")),
        }
    }
    Err(refuse(
        "db_exists",
        &format!("The names this restore derives from {base} are all taken on this server."),
    ))
}

pub(crate) async fn replace(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    let name = target.database.clone();
    let port = u16::try_from(target.port).map_err(|_| {
        refuse(
            "db_server_not_found",
            "The port the replacement names is not a port.",
        )
    })?;
    let Cluster {
        login,
        major,
        data_dir,
        ..
    } = find_cluster_on(ctx.paths(), ctx.db(), &target.server_id, port, None)
        .await
        .map_err(|e| {
            e.refused((
                "db_server_not_found",
                "No PostgreSQL cluster of this host has the identifier and listens on the port the replacement names.",
            ))
        })?;
    let changed = |why: String| refuse("db_target_changed", &why);
    if !matches!(pg_key(&files.key), Some((id, _)) if id == target.server_id) {
        return Err(changed(
            "The snapshot was not taken on the server this replacement names.".into(),
        ));
    }
    if files.meta.database != name {
        return Err(changed(format!(
            "The snapshot is of the database {}, not of {name}.",
            files.meta.database
        )));
    }
    let dump_major = major_of(&files.meta.client_version).unwrap_or(major);
    let clients = pg_clients(&ctx.db().clients, major, dump_major)
        .await
        .map_err(|e| client_refused(&e))?;

    let Some(live) = live_of(&login, &clients, &name).await? else {
        return Err(changed(format!(
            "This server has no database named {name} any more."
        )));
    };
    if live.oid != target.expected_oid {
        return Err(changed(format!(
            "The database {name} is not the one that was confirmed (its oid is {}, not {}); look at it again before replacing.",
            live.oid, target.expected_oid
        )));
    }
    if !live.allow_conn {
        return Err(refuse(
            "db_restore_pending",
            &format!(
                "The database {name} does not accept connections; an earlier replace may be unfinished. Open it with ALTER DATABASE {} WITH ALLOW_CONNECTIONS true; if nothing else is wrong.",
                pg_ident(&name).unwrap_or_default()
            ),
        ));
    }
    let taken = names_taken(&login, &clients, &name).await?;
    let derived = derived_names(&name, today_utc(), 63, &|n| taken.contains(n))?;
    check_space(ctx, &login, &clients, files.meta.db_size.max(live.size)).await?;
    let (roles_created, roles_total) = create_roles(ctx, &login, &clients, &files.side).await?;

    let (temp, temp_oid) =
        create_temp(&login, &clients, &derived.temp, &taken, &files, major).await?;
    let names = DerivedNames {
        temp,
        before: derived.before,
    };

    let records = Records::new(ctx.paths());
    let mut record = Record::new(
        ctx.job_id(),
        "postgres",
        "replace",
        &target.server_id,
        &name,
    );
    record.port = login.port;
    record.data_dir = data_dir;
    record.temp = Some(names.temp.clone());
    record.temp_oid = Some(temp_oid);
    record.live_oid = Some(live.oid);
    if let Err(e) = records.write(&mut record) {
        let removed = drop_own(&login, &clients, &names.temp, temp_oid).await;
        return Err(refuse(
            "db_restore_failed",
            &format!(
                "The agent cannot record the replacement on this host ({e}), so it did not start it. {name} is not touched.{}",
                match removed {
                    Ok(()) => String::new(),
                    Err(why) => format!(
                        " The empty database {} could not be removed: {why}",
                        names.temp
                    ),
                }
            ),
        ));
    }
    let mut run = Replace {
        ctx,
        login,
        clients,
        records,
        record,
        db: name.clone(),
        temp: names.temp,
        before: names.before,
        live_oid: live.oid,
        temp_oid,
        started: None,
    };
    run.hook("restoring")?;
    run.delay("restoring").await;

    ctx.event(
        JobEventLevel::Info,
        "db_replace_step",
        b"",
        "",
        &format!(
            "Restoring the snapshot into the temporary database {}. {name} is not touched.",
            run.temp
        ),
    );
    let ended = stream_into_client(ctx, &run.login, &run.clients, &run.temp.clone(), files).await;
    if let Err(failure) = ended {
        let tail = run.undo().await;
        if ctx.cancel_flag().load(std::sync::atomic::Ordering::Relaxed) {
            let mut finished = stopped(ctx, JobFinished::default());
            finished.error_message = format!("{} {tail}", finished.error_message);
            return Err(Box::new(finished));
        }
        return Err(refuse(
            "db_restore_failed",
            &format!(
                "The restore into the temporary database {} failed: {failure} {tail}",
                run.temp
            ),
        ));
    }

    let props: LiveProps = match read_live_props(&run.login, &run.clients, live.oid).await {
        Ok(Some(props)) if props.allow_conn => props,
        Ok(Some(_)) => {
            return Err(run
                .fail(
                    "db_restore_pending",
                    &format!(
                        "The database {name} stopped accepting connections while the snapshot was restored."
                    ),
                )
                .await);
        }
        Ok(None) => {
            return Err(run
                .fail(
                    "db_target_changed",
                    &format!("The database {name} was removed while the snapshot was restored."),
                )
                .await);
        }
        Err(e) => {
            return Err(run
                .fail(
                    "db_restore_failed",
                    &format!("The properties of {name} cannot be read: {}.", e.text()),
                )
                .await);
        }
    };
    let copy = match copy_sql(&props, &name) {
        Ok(copy) => copy,
        Err(refused) => return Err(run.fail(&refused.error_code, &refused.error_message).await),
    };
    run.record.allow_conn_orig = Some(props.allow_conn);
    if let Err(why) = run.save("closing") {
        return Err(run.fail("db_restore_failed", &why).await);
    }
    run.hook("closing")?;

    let _critical = match ctx.db().enter_critical() {
        Ok(guard) => guard,
        Err(refused) => {
            return Err(run.fail(&refused.error_code, &refused.error_message).await);
        }
    };
    run.started = Some(Instant::now());
    ctx.event(
        JobEventLevel::Warning,
        "db_replace_started",
        b"",
        "",
        &format!(
            "Closing the sessions to {name} and renaming it to {}. From here the replacement cannot be cancelled; nothing is deleted.",
            run.before
        ),
    );

    let timeout = run.step_timeout();
    match close_live(&run.login, &run.clients, &name, live.oid, timeout).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(run
                .fail(
                    "db_target_changed",
                    &format!(
                        "The database {name} is not the database that was confirmed any more."
                    ),
                )
                .await);
        }
        Err(e) => {
            let why = format!(
                "The database {name} could not be closed to new connections: {}.",
                e.text()
            );
            return Err(run.fail("db_restore_failed", &why).await);
        }
    }
    if let Err(why) = run.save("closed") {
        return Err(run.fail("db_restore_failed", &why).await);
    }
    run.hook("closed")?;
    run.delay("closed").await;
    run.record.before = Some(run.before.clone());
    if let Err(why) = run.save("swapping") {
        return Err(run.fail("db_restore_failed", &why).await);
    }
    run.hook("swapping")?;
    run.swap(&copy).await?;
    run.hook("committed")?;
    if let Err(e) = run.records.remove(ctx.job_id()) {
        tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot remove the replace record");
    }
    ctx.event(
        JobEventLevel::Info,
        "db_replace_step",
        b"",
        "",
        &format!(
            "Renamed {name} to {} and the restored database to {name}. Nothing is deleted; {} stays closed to connections.",
            run.before, run.before
        ),
    );
    Ok(DatabaseRestoreResult {
        database: name,
        replaced: true,
        before_name: run.before.clone(),
        roles_created,
        roles_created_total: roles_total,
        ..Default::default()
    })
}

/// The repair of a replacement the agent did not finish: what the catalog
/// says decides. A cluster that cannot be reached leaves the record for the
/// next try.
pub(crate) async fn repair(paths: &Paths, db: &DbJobs, record: &Record) -> Repair {
    let (Some(temp), Some(temp_oid), Some(live_oid)) =
        (record.temp.as_deref(), record.temp_oid, record.live_oid)
    else {
        return Repair::Done(unrepaired(record));
    };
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
    let wait = db.hooks.step_timeout.unwrap_or(REPLACE_STEP_TIMEOUT);
    if let Err(why) = terminate_swap_backend(&login, &clients, &record.job_id, wait).await {
        return Repair::Pending(why);
    }
    let state = match swap_state(&login, &clients, record).await {
        Ok(state) => state,
        Err(e) => return Repair::Pending(e.text()),
    };
    let name = &record.database;
    match state {
        SwapState::Swapped => Repair::Done(Outcome {
            code: "agent_restarted".into(),
            message: format!(
                "The agent stopped after {name} was replaced. {name} is the restored database; the previous one is {}, closed to connections, and nothing was deleted.",
                record.before.as_deref().unwrap_or("not recorded")
            ),
            replaced: true,
        }),
        SwapState::NotSwapped => {
            // Only a database the agent closed is the agent's to open again.
            let agent_closed = record.allow_conn_orig == Some(true);
            if agent_closed && let Err(why) = reopen(&login, &clients, live_oid, wait).await {
                return Repair::Pending(why);
            }
            if let Err(why) = drop_own(&login, &clients, temp, temp_oid).await {
                return Repair::Pending(why);
            }
            let open = if agent_closed {
                " and accepts connections again"
            } else {
                ""
            };
            Repair::Done(Outcome {
                code: "db_replace_interrupted".into(),
                message: format!(
                    "The agent stopped before {name} was replaced. {name} is not touched{open}; the temporary copy was dropped."
                ),
                replaced: false,
            })
        }
        SwapState::Unknown {
            db_oid,
            temp_oid: now,
        } => {
            let show = |oid: Option<u32>| {
                oid.map_or_else(|| "no database".to_string(), |o| format!("oid {o}"))
            };
            Repair::Done(Outcome {
                code: "db_replace_incomplete".into(),
                message: format!(
                    "The agent stopped while replacing {name} and the names do not say what happened: {name} is {}, {temp} is {}; the live database had oid {live_oid} and the restored one {temp_oid}. The agent changed nothing. Check by hand. Record: {}.",
                    show(db_oid),
                    show(now),
                    record.path.display()
                ),
                replaced: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_swap_is_one_transaction_that_checks_the_target_first() {
        let copy = "ALTER DATABASE \"shop\" OWNER TO \"o\";\n";
        let sql = swap_script(
            (
                "shop",
                "shop_restoring_2026_12_02",
                "shop_before_restore_2026_12_02",
            ),
            17,
            copy,
            &DbHooks {
                sql_between_renames: Some("SELECT 1/0;".into()),
                sql_after_swap: Some("SELECT pg_sleep(1);".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let at = |needle: &str| {
            sql.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {sql}"))
        };
        assert!(at("BEGIN;") < at("RAISE EXCEPTION"));
        assert!(at("RAISE EXCEPTION") < at("RENAME TO \"shop_before_restore_2026_12_02\""));
        assert!(at("RENAME TO \"shop_before_restore_2026_12_02\"") < at("SELECT 1/0;"));
        assert!(at("SELECT 1/0;") < at("RENAME TO \"shop\""));
        assert!(at("RENAME TO \"shop\"") < at("OWNER TO"));
        assert!(at("OWNER TO") < at("COMMIT;"));
        assert!(at("COMMIT;") < at("pg_sleep"));
        assert!(sql.starts_with("\\set VERBOSITY sqlstate\n"));
        assert!(sql.contains("17::pg_catalog.oid"));
    }

    #[test]
    fn hostile_names_stay_inside_their_quotes() {
        let sql = swap_script(
            ("we\"ird 'db'; DROP DATABASE x", "t", "b"),
            1,
            "",
            &DbHooks::default(),
        )
        .unwrap();
        assert!(
            sql.contains("ALTER DATABASE \"we\"\"ird 'db'; DROP DATABASE x\" RENAME TO \"b\";")
        );
        assert!(
            swap_script(
                ("x".repeat(64).as_str(), "t", "b"),
                1,
                "",
                &DbHooks::default()
            )
            .is_err()
        );
    }
}
