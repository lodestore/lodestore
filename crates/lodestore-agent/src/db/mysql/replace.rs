//! Replacing a live MySQL or MariaDB schema with a snapshot. There is no
//! `RENAME DATABASE`, and triggers and views do not move with their tables,
//! so the order is fixed: the snapshot is loaded into a temporary schema first
//! and nothing live is touched until it is whole and the journal is on disk.
//! Then, in one client session, the triggers of both schemas go, the tables of
//! the live schema move to `{db}_before_restore_{date}` and those of the
//! temporary schema to `{db}` in one `RENAME TABLE`, and the triggers come
//! back on their tables. Views, routines and events follow one by one. It is
//! not one transaction; what a crash can leave is reported with the journal.
//! After a crash the agent puts back the triggers and nothing else: the rest
//! is finished by hand from the journal.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use lodestore_proto::agent::v1::{
    DatabaseRestoreResult, DatabaseTarget, JobEventLevel, JobFinished, RestoreStats,
};

use super::objects::{
    Catalog, Def, Kind, MAX_OBJECTS, Objects, Side, definer_clause, drop_triggers, journal, read,
    recreate,
};
use super::restore::{
    CREATE_TIMEOUT, create_sql, drop_own, preflight, query_failed, safe_property,
    stream_into_client,
};
use super::{
    FindError, MyServer, QUERY_TIMEOUT, QueryError, client_spec, find_server, mysql_key, query,
    query_raw, text_of,
};
use crate::Paths;
use crate::db::clients::{MyClients, mysql_clients};
use crate::db::pg::space_ok;
use crate::db::process::Session;
use crate::db::quote::{mysql_ident, mysql_text};
use crate::db::recovery::{Outcome, Record, Records, Repair, unrepaired};
use crate::db::{DbJobs, REPLACE_CRITICAL_BUDGET, REPLACE_STEP_TIMEOUT, Refused, refuse};
use crate::identity::write_atomic;
use crate::jobs::JobCtx;
use crate::jobs::db_restore::{PlanFiles, derived_names, today_utc};
use crate::jobs::restore::stopped;

const READ_TIMEOUT: Duration = Duration::from_secs(120);
const LOCK_WAIT_STEPS: u32 = 40;
const LOCK_WAIT: Duration = Duration::from_millis(250);
const MARKER: &str = "lodestore-step:";
const SCRIPT_OPTIONS: [&str; 2] = ["--default-character-set=utf8mb4", "--binary-mode"];
const INCOMPLETE: &str = "db_replace_incomplete";

struct Names {
    db: String,
    temp: String,
    before: String,
}

/// The default collation each schema keeps once its objects are created.
struct Finals {
    before: String,
    db: String,
}

/// The one lock a replacement's session holds, as long as its session lives;
/// MySQL limits a lock name to 64 characters.
fn lock_name(job_id: &str) -> String {
    let id: String = job_id.chars().take(46).collect();
    format!("lodestore-replace-{id}")
}

fn journal_path(paths: &Paths, job_id: &str) -> std::path::PathBuf {
    paths.db_restore_dir().join(format!("{job_id}.sql"))
}

/// How long one step may take, and how long all of them together.
struct Budget {
    started: Instant,
    step: Duration,
}

impl Budget {
    fn new(db: &DbJobs) -> Budget {
        Budget {
            started: Instant::now(),
            step: db.hooks.step_timeout.unwrap_or(REPLACE_STEP_TIMEOUT),
        }
    }

    fn slice(&self) -> Result<Duration, Halt> {
        REPLACE_CRITICAL_BUDGET
            .checked_sub(self.started.elapsed())
            .filter(|left| !left.is_zero())
            .map(|left| left.min(self.step))
            .ok_or_else(|| {
                Halt::Failed("the steps used more time than a replacement may take".into())
            })
    }
}

/// Why the steps after the point of no return ended.
enum Halt {
    /// A test hook ended the job as a killed agent would.
    Stopped(Refused),
    Failed(String),
}

fn halt(e: impl std::fmt::Display) -> Halt {
    Halt::Failed(e.to_string())
}

fn sql_error(e: &QueryError) -> Halt {
    Halt::Failed(e.text())
}

/// Whether `column` is one of `names`, compared as bytes.
fn in_list(column: &str, names: &[&str]) -> String {
    let list: Vec<String> = names
        .iter()
        .map(|n| format!("BINARY {}", mysql_text(n)))
        .collect();
    format!("BINARY {column} IN ({})", list.join(", "))
}

struct Run<'a> {
    ctx: &'a JobCtx,
    server: &'a MyServer,
    clients: &'a MyClients,
    records: &'a Records,
    names: &'a Names,
    budget: Budget,
}

impl Run<'_> {
    /// Notes a step in the record and the events; a test hook may end the
    /// job right here.
    fn mark(&self, step: &'static str) -> Result<(), Halt> {
        if let Err(e) = self
            .records
            .update(self.ctx.job_id(), |r| r.step = step.to_string())
        {
            tracing::warn!(job_id = self.ctx.job_id(), error = %e, "cannot note the step of a replacement");
        }
        self.ctx.event(
            JobEventLevel::Info,
            "db_replace_step",
            b"",
            "",
            &format!("Replacement of {}: {step}.", self.names.db),
        );
        if self.ctx.db().hooks.stop_after == Some(step) {
            return Err(Halt::Stopped(refuse(
                "agent_stopped",
                "Stopped by a test hook.",
            )));
        }
        Ok(())
    }

    async fn marked(&self, session: &mut Session, step: &'static str) -> Result<(), Halt> {
        let noted = self.mark(step);
        if noted.is_err() {
            session.kill().await;
        }
        noted
    }

    async fn script(&self, sql: &[u8]) -> Result<Vec<Vec<Vec<u8>>>, Halt> {
        query_raw(
            self.server,
            self.clients,
            sql,
            &SCRIPT_OPTIONS,
            self.budget.slice()?,
        )
        .await
        .map_err(|e| sql_error(&e))
    }

    async fn run(&self, sql: &str) -> Result<(), Halt> {
        self.script(sql.as_bytes()).await.map(|_| ())
    }

    /// Creates `defs` in `schema`; a definition that needs another one that is
    /// not there yet waits for the next pass, and a pass that creates nothing
    /// is the end.
    async fn create_all(&self, schema: &str, final_coll: &str, defs: &[&Def]) -> Result<(), Halt> {
        let mut pending: Vec<&Def> = defs.to_vec();
        while !pending.is_empty() {
            let mut left = Vec::new();
            let mut why = String::new();
            for def in &pending {
                let script = recreate(schema, final_coll, &[def]).map_err(halt)?;
                if let Err(Halt::Failed(e)) = self.script(&script).await {
                    why = format!("{}: {e}", def.name);
                    left.push(*def);
                }
            }
            if left.len() == pending.len() {
                return Err(Halt::Failed(format!(
                    "{} could not be created in {schema} ({why})",
                    left.iter()
                        .map(|d| d.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            pending = left;
        }
        Ok(())
    }

    /// Moves views, procedures or functions: the ones of `from` are created
    /// in `to` and then dropped from `from`.
    async fn move_defs(
        &self,
        kind: Kind,
        defs: &[&Def],
        from: &str,
        to: &str,
        final_coll: &str,
    ) -> Result<(), Halt> {
        if defs.is_empty() {
            return Ok(());
        }
        self.create_all(to, final_coll, defs).await?;
        let word = match kind {
            Kind::View => "VIEW",
            Kind::Procedure => "PROCEDURE",
            _ => "FUNCTION",
        };
        let from = mysql_ident(from).map_err(halt)?;
        let mut sql = String::new();
        for def in defs {
            sql.push_str(&format!(
                "DROP {word} {from}.{};\n",
                mysql_ident(&def.name).map_err(halt)?
            ));
        }
        self.run(&sql).await
    }

    /// Step 8: one session. The lock of the session is how a repair finds the
    /// session again if the agent dies and the client does not.
    async fn swap(&self, live: &Catalog, restored: &Catalog, finals: &Finals) -> Result<(), Halt> {
        let (db, temp, before) = (&self.names.db, &self.names.temp, &self.names.before);
        let q = |name: &str| mysql_ident(name).map_err(halt);
        let spec = client_spec(
            self.server,
            self.clients,
            &[
                "--binary-mode",
                "--default-character-set=utf8mb4",
                "--batch",
                "--skip-column-names",
                "--unbuffered",
            ],
        );
        let mut session = Session::start(&spec).map_err(halt)?;
        let marker = |name: &str| format!("SELECT '{MARKER}{name}';\n");
        let wait = |name: &str| format!("{MARKER}{name}");

        let first = format!(
            "SELECT GET_LOCK({}, 0);\n{}",
            mysql_text(&lock_name(self.ctx.job_id())),
            marker("locked")
        );
        let lines = session
            .step(first.as_bytes(), &wait("locked"), self.budget.slice()?)
            .await
            .map_err(halt)?;
        if lines.first().map(String::as_str) != Some("1") {
            session.kill().await;
            return Err(Halt::Failed(
                "another session holds the lock of this replacement".into(),
            ));
        }
        self.marked(&mut session, "locked").await?;

        let (qdb, qtemp, qbefore) = (q(db)?, q(temp)?, q(before)?);
        let mut drop = String::new();
        if !self.server.mariadb {
            let locks: Vec<String> = live
                .tables
                .iter()
                .map(|t| q(t).map(|t| format!("{qdb}.{t} WRITE")))
                .chain(
                    restored
                        .tables
                        .iter()
                        .map(|t| q(t).map(|t| format!("{qtemp}.{t} WRITE"))),
                )
                .collect::<Result<_, _>>()?;
            if !locks.is_empty() {
                drop.push_str(&format!("LOCK TABLES {};\n", locks.join(", ")));
            }
        }
        drop.push_str(&drop_triggers(&[live, restored]).map_err(halt)?);
        drop.push_str(&marker("triggers_dropped"));
        session
            .step(
                drop.as_bytes(),
                &wait("triggers_dropped"),
                self.budget.slice()?,
            )
            .await
            .map_err(halt)?;
        self.marked(&mut session, "triggers_dropped").await?;

        let mut renames = Vec::new();
        for t in &live.tables {
            renames.push(format!("{qdb}.{} TO {qbefore}.{}", q(t)?, q(t)?));
        }
        for t in &restored.tables {
            renames.push(format!("{qtemp}.{} TO {qdb}.{}", q(t)?, q(t)?));
        }
        let mut rename = String::new();
        if !renames.is_empty() {
            rename.push_str(&format!("RENAME TABLE {};\n", renames.join(", ")));
        }
        rename.push_str(&marker("tables_renamed"));
        session
            .step(
                rename.as_bytes(),
                &wait("tables_renamed"),
                self.budget.slice()?,
            )
            .await
            .map_err(halt)?;
        self.marked(&mut session, "tables_renamed").await?;

        let old: Vec<&Def> = live.of(Kind::Trigger).collect();
        let new: Vec<&Def> = restored.of(Kind::Trigger).collect();
        let mut create = recreate(before, &finals.before, &old).map_err(halt)?;
        create.extend(recreate(db, &finals.db, &new).map_err(halt)?);
        if !self.server.mariadb {
            create.extend_from_slice(b"UNLOCK TABLES;\n");
        }
        create.extend_from_slice(marker("triggers_created").as_bytes());
        session
            .step(&create, &wait("triggers_created"), self.budget.slice()?)
            .await
            .map_err(halt)?;
        self.marked(&mut session, "triggers_created").await?;
        session.finish(self.budget.slice()?).await.map_err(halt)
    }

    /// Steps 7 to 12, the ones that cannot be stopped.
    async fn steps(
        &self,
        live: &Catalog,
        restored: &Catalog,
        enabled: &HashSet<String>,
        schema: &SchemaProps,
    ) -> Result<(), Halt> {
        let (db, temp, before) = (&self.names.db, &self.names.temp, &self.names.before);
        let q = |name: &str| mysql_ident(name).map_err(halt);
        let (qdb, qtemp, qbefore) = (q(db)?, q(temp)?, q(before)?);

        let mut setup = format!(
            "CREATE DATABASE {qbefore} CHARACTER SET {} COLLATE {};\n",
            schema.charset, schema.collation
        );
        for (word, value) in [
            ("CHARACTER SET", &schema.snapshot_charset),
            ("COLLATE", &schema.snapshot_collation),
        ] {
            if let Some(value) = value {
                setup.push_str(&format!("ALTER DATABASE {qdb} {word} {value};\n"));
            }
        }
        setup.push_str(&format!(
            "SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE {};\n",
            in_list("SCHEMA_NAME", &[db])
        ));
        let rows = self.script(setup.as_bytes()).await?;
        let db_final = rows
            .first()
            .and_then(|r| r.first())
            .and_then(|f| text_of(f))
            .filter(|c| safe_property(c))
            .ok_or_else(|| {
                Halt::Failed("the server did not name the collation of the schema".into())
            })?
            .to_string();
        let finals = Finals {
            before: schema.collation.clone(),
            db: db_final,
        };

        self.swap(live, restored, &finals).await?;
        self.mark("tables_moved")?;

        if let Some(sql) = &self.ctx.db().hooks.sql_after_swap {
            self.run(sql).await?;
        }
        let views_old: Vec<&Def> = live.of(Kind::View).collect();
        let views_new: Vec<&Def> = restored.of(Kind::View).collect();
        self.move_defs(Kind::View, &views_old, db, before, &finals.before)
            .await?;
        self.move_defs(Kind::View, &views_new, temp, db, &finals.db)
            .await?;
        for kind in [Kind::Procedure, Kind::Function] {
            let old: Vec<&Def> = live.of(kind).collect();
            let new: Vec<&Def> = restored.of(kind).collect();
            self.move_defs(kind, &old, db, before, &finals.before)
                .await?;
            self.move_defs(kind, &new, temp, db, &finals.db).await?;
        }

        let mut events = String::new();
        let mut disabled = 0usize;
        // An ALTER EVENT without DEFINER makes the account that runs it the
        // definer, so every one of them names the definer the event has.
        for def in live.of(Kind::Event) {
            let n = q(&def.name)?;
            let after = if def.enabled { " DISABLE" } else { "" };
            events.push_str(&format!(
                "ALTER {}EVENT {qdb}.{n} RENAME TO {qbefore}.{n}{after};\n",
                definer_clause(&def.stmt)
            ));
            disabled += usize::from(def.enabled);
        }
        for def in restored.of(Kind::Event) {
            let n = q(&def.name)?;
            let after = if enabled.contains(&def.name) {
                " ENABLE"
            } else {
                ""
            };
            events.push_str(&format!(
                "ALTER {}EVENT {qtemp}.{n} RENAME TO {qdb}.{n}{after};\n",
                definer_clause(&def.stmt)
            ));
        }
        if !events.is_empty() {
            self.run(&events).await?;
        }
        if disabled > 0 {
            self.ctx.event(
                JobEventLevel::Info,
                "db_events_disabled",
                b"",
                "",
                &format!(
                    "{disabled} event(s) of the old schema were disabled in {before}, so they do not run beside {db}."
                ),
            );
        }
        self.mark("objects_moved")?;

        let left = format!(
            "SELECT (SELECT COUNT(*) FROM information_schema.TABLES WHERE {t}) \
             + (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE {r}) \
             + (SELECT COUNT(*) FROM information_schema.EVENTS WHERE {e}) \
             + (SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE {g});\n",
            t = in_list("TABLE_SCHEMA", &[temp]),
            r = in_list("ROUTINE_SCHEMA", &[temp]),
            e = in_list("EVENT_SCHEMA", &[temp]),
            g = in_list("TRIGGER_SCHEMA", &[temp]),
        );
        let rows = self.script(left.as_bytes()).await?;
        let count = rows
            .first()
            .and_then(|r| r.first())
            .and_then(|f| text_of(f))
            .unwrap_or("?");
        if count != "0" {
            return Err(Halt::Failed(format!(
                "{temp} still holds {count} object(s) after the move"
            )));
        }
        self.run(&format!("DROP DATABASE {qtemp};\n")).await
    }
}

/// What the live schema and the snapshot say about the default of a schema.
struct SchemaProps {
    charset: String,
    collation: String,
    snapshot_charset: Option<String>,
    snapshot_collation: Option<String>,
}

fn free_text(rows: &[Vec<Vec<u8>>], i: usize) -> Option<&str> {
    rows.get(i).and_then(|r| r.first()).and_then(|f| text_of(f))
}

/// The free bytes of the file system of `@@datadir`, by the agent's own
/// `statvfs`.
async fn free_space(server: &MyServer, clients: &MyClients) -> Option<u64> {
    let rows = query(server, clients, "SELECT @@datadir;\n", QUERY_TIMEOUT)
        .await
        .ok()?;
    let dir = std::path::PathBuf::from(free_text(&rows, 0)?);
    tokio::task::spawn_blocking(move || {
        let stat = rustix::fs::statvfs(&dir).ok()?;
        stat.f_bavail.checked_mul(stat.f_frsize)
    })
    .await
    .ok()
    .flatten()
}

async fn check_space(
    ctx: &JobCtx,
    server: &MyServer,
    clients: &MyClients,
    need: u64,
) -> Result<(), Refused> {
    let free = match ctx.db().hooks.free_bytes {
        Some(free) => Some(free),
        None => free_space(server, clients).await,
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

/// The restored copy goes, the record and the journal with it: nothing of
/// the live schema was touched, so nothing is left to finish.
async fn clean_up(
    paths: &Paths,
    records: &Records,
    server: &MyServer,
    clients: &MyClients,
    names: &Names,
    job_id: &str,
) -> String {
    match drop_own(server, clients, &names.temp).await {
        Ok(()) => {
            if let Err(e) = records.remove(job_id) {
                tracing::warn!(job_id, error = %e, "cannot remove the restore record");
            }
            let journal = journal_path(paths, job_id);
            let _ = std::fs::remove_file(journal.with_extension("objects"));
            let _ = std::fs::remove_file(journal);
            format!("{} was removed.", names.temp)
        }
        Err(why) => format!(
            "{} could not be removed ({why}); the agent keeps a record of it.",
            names.temp
        ),
    }
}

fn row_text(row: &[Vec<u8>], i: usize) -> Option<String> {
    row.get(i).and_then(|f| text_of(f)).map(str::to_string)
}

pub(crate) async fn replace(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    let live = files.meta.database.clone();
    let changed = |why: &str| refuse("db_target_changed", why);
    let (key_server, key_schema) = mysql_key(&files.key).ok_or_else(|| {
        refuse(
            "restore_failed",
            "The snapshot names no MySQL or MariaDB schema.",
        )
    })?;
    if key_server != target.server_id || key_schema != live || target.database != live {
        return Err(changed(
            "A replacement writes only the schema the snapshot was taken from, on the server it was taken on.",
        ));
    }
    let (server, clients) = preflight(ctx, target, &files).await?;
    let schemata = query(
        &server,
        &clients,
        "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA;\n",
        QUERY_TIMEOUT,
    )
    .await
    .map_err(|e| query_failed(e, "cannot list the schemas"))?;
    let taken: HashSet<String> = schemata.iter().filter_map(|r| row_text(r, 0)).collect();
    let Some(row) = schemata
        .iter()
        .find(|r| row_text(r, 0).as_deref() == Some(&live))
    else {
        return Err(changed(&format!(
            "The schema {live} is not on this server, so there is nothing to replace; restore into a new schema instead."
        )));
    };
    let (Some(charset), Some(collation)) = (
        row_text(row, 1).filter(|c| safe_property(c)),
        row_text(row, 2).filter(|c| safe_property(c)),
    ) else {
        return Err(refuse(
            "restore_failed",
            "The server named the default character set of the schema in a form the agent does not accept.",
        ));
    };
    let props = SchemaProps {
        charset,
        collation,
        snapshot_charset: files.meta.create.get("charset").cloned(),
        snapshot_collation: files.meta.create.get("collation").cloned(),
    };

    let derived = derived_names(&live, today_utc(), 64, &|n| taken.contains(n))?;
    let names = Names {
        db: live.clone(),
        temp: derived.temp,
        before: derived.before,
    };
    check_space(ctx, &server, &clients, files.dump.size()).await?;
    let create = create_sql(&names.temp, &files)?;

    query(&server, &clients, &create, CREATE_TIMEOUT)
        .await
        .map_err(|e| {
            query_failed(
                e,
                &format!("The schema {} could not be created", names.temp),
            )
        })?;
    let records = Records::new(ctx.paths());
    let mut record = Record::new(
        ctx.job_id(),
        server.engine(),
        "replace",
        &target.server_id,
        &live,
    );
    record.socket = Some(server.login.socket.clone());
    record.temp = Some(names.temp.clone());
    record.before = Some(names.before.clone());
    record.keep = true;
    if let Err(e) = records.write(&mut record) {
        let removed = drop_own(&server, &clients, &names.temp).await;
        return Err(refuse(
            "db_restore_failed",
            &format!(
                "The agent cannot record the replacement on this host ({e}), so it did not start it.{}",
                match removed {
                    Ok(()) => String::new(),
                    Err(why) => format!(
                        " The empty schema {} could not be removed: {why}",
                        names.temp
                    ),
                }
            ),
        ));
    }
    if ctx.db().hooks.stop_after == Some("restoring") {
        return Err(refuse("agent_stopped", "Stopped by a test hook."));
    }

    let source = files.meta.database.clone();
    let cancel = ctx.cancel_flag();
    let report = match stream_into_client(ctx, &server, &clients, &source, &names.temp, files).await
    {
        Ok(report) => report,
        Err(why) => {
            let removal = clean_up(
                ctx.paths(),
                &records,
                &server,
                &clients,
                &names,
                ctx.job_id(),
            )
            .await;
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                let mut finished = stopped(ctx, JobFinished::default());
                finished.error_message = format!(
                    "{} {live} is not touched. {removal}",
                    finished.error_message
                );
                return Err(Box::new(finished));
            }
            return Err(refuse(
                "db_restore_failed",
                &format!(
                    "The restore into {} failed: {why} {live} is not touched. {removal}",
                    names.temp
                ),
            ));
        }
    };

    let give_up = async |why: String| {
        let removal = clean_up(
            ctx.paths(),
            &records,
            &server,
            &clients,
            &names,
            ctx.job_id(),
        )
        .await;
        refuse(
            "db_restore_failed",
            &format!("{why} {live} is not touched. {removal}"),
        )
    };
    let journal_file = journal_path(ctx.paths(), ctx.job_id());
    let (live_catalog, restored) = match (
        read(&server, &clients, &names.db, READ_TIMEOUT).await,
        read(&server, &clients, &names.temp, READ_TIMEOUT).await,
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(why), _) | (_, Err(why)) => return Err(give_up(why).await),
    };
    let count = |c: &Catalog| c.tables.len() + c.defs.len();
    if count(&live_catalog) + count(&restored) > MAX_OBJECTS {
        return Err(give_up(format!(
            "The two schemas hold more than {MAX_OBJECTS} objects together."
        ))
        .await);
    }
    let finals = (
        props.collation.as_str(),
        props
            .snapshot_collation
            .as_deref()
            .unwrap_or(&props.collation),
    );
    let written = journal(
        ctx.job_id(),
        (&names.db, &names.temp, &names.before),
        finals,
        &live_catalog,
        &restored,
    )
    .and_then(|journal| {
        let objects = Objects::new(
            (&names.db, &names.temp, &names.before),
            &live_catalog,
            &restored,
        )
        .to_bytes()?;
        write_atomic(&journal_file.with_extension("objects"), &objects, 0o600)
            .and_then(|()| write_atomic(&journal_file, &journal, 0o600))
            .map_err(|e| e.to_string())
    })
    .and_then(|()| {
        records
            .update(ctx.job_id(), |r| {
                r.journal = Some(journal_file.clone());
                r.step = "moving".to_string();
            })
            .map_err(|e| e.to_string())
    });
    if let Err(why) = written {
        return Err(give_up(format!(
            "The agent cannot write the journal of the replacement ({why})."
        ))
        .await);
    }
    if ctx.db().hooks.stop_after == Some("moving") {
        return Err(refuse("agent_stopped", "Stopped by a test hook."));
    }

    let _critical = match ctx.db().enter_critical() {
        Ok(guard) => guard,
        Err(refused) => {
            let removal = clean_up(
                ctx.paths(),
                &records,
                &server,
                &clients,
                &names,
                ctx.job_id(),
            )
            .await;
            let mut refused = refused;
            refused.error_message = format!("{} {removal}", refused.error_message);
            return Err(refused);
        }
    };
    ctx.event(
        JobEventLevel::Info,
        "db_replace_started",
        b"",
        "",
        &format!(
            "The restored copy {} is complete and the journal {} is written. From here {live} is replaced and the job does not stop for cancel or deadline; the old schema becomes {}.",
            names.temp,
            journal_file.display(),
            names.before
        ),
    );
    if server.mariadb {
        ctx.event(
            JobEventLevel::Warning,
            "db_replace_unlocked",
            b"",
            "",
            "MariaDB does not allow RENAME TABLE under LOCK TABLES, so the tables are not locked during the swap: a writer that runs just then can write to a table without its triggers. Stop writers first.",
        );
    }
    if let Some((step, pause)) = ctx.db().hooks.delay_after
        && step == "db_replace_started"
    {
        tokio::time::sleep(pause).await;
    }

    let run = Run {
        ctx,
        server: &server,
        clients: &clients,
        records: &records,
        names: &names,
        budget: Budget::new(ctx.db()),
    };
    let enabled: HashSet<String> = report.enabled_events.iter().cloned().collect();
    match run.steps(&live_catalog, &restored, &enabled, &props).await {
        Ok(()) => {}
        Err(Halt::Stopped(refused)) => return Err(refused),
        Err(Halt::Failed(why)) => return Err(incomplete(ctx, &records, &names, &why).await),
    }
    if let Err(e) = records.remove(ctx.job_id()) {
        tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot remove the restore record");
    }
    let _ = std::fs::remove_file(journal_file.with_extension("objects"));
    let _ = std::fs::remove_file(&journal_file);
    Ok(DatabaseRestoreResult {
        database: live,
        replaced: true,
        before_name: names.before,
        ..Default::default()
    })
}

/// A step after the point of no return failed: the repair of the record runs
/// at once, with its own session of the job gone, and the report carries what
/// it did and where the journal is.
async fn incomplete(ctx: &JobCtx, records: &Records, names: &Names, why: &str) -> Refused {
    let db = ctx.db();
    let mut text = String::new();
    let mut journal = String::new();
    let mut step = String::new();
    if let Some(record) = records.load(ctx.job_id()) {
        journal = record
            .journal
            .as_ref()
            .map_or_else(String::new, |j| j.display().to_string());
        step.clone_from(&record.step);
        match repair(ctx.paths(), db, &record).await {
            Repair::Done(outcome) => {
                text.clone_from(&outcome.message);
                let kept = outcome.clone();
                if let Err(e) = records.update(ctx.job_id(), |r| r.outcome = Some(kept)) {
                    tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot store the outcome of a replacement");
                }
            }
            Repair::Pending(pending) => {
                text = format!(
                    "The agent could not reach the server to put the triggers back ({pending}); it tries again every minute. Finish the rest by the journal {journal}. Record: {}.",
                    record.path.display()
                );
            }
        }
    }
    let mut finished = *refuse(
        INCOMPLETE,
        &format!(
            "The replacement of {} did not finish: {why}. {text}",
            names.db
        ),
    );
    finished.error_detail.insert("step".into(), step);
    finished
        .error_detail
        .insert("journal".into(), journal.clone());
    finished.restore = Some(RestoreStats {
        database: Some(DatabaseRestoreResult {
            database: names.db.clone(),
            replaced: false,
            before_name: names.before.clone(),
            journal,
            ..Default::default()
        }),
        ..Default::default()
    });
    Box::new(finished)
}

/// Where the tables are, by what the objects file says they were.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    NotMoved,
    Moved,
    Unknown,
}

fn placement(objects: &Objects, in_temp: &HashSet<&str>, in_before: &HashSet<&str>) -> Placement {
    let live = &objects.tables.live;
    let temp = &objects.tables.temp;
    let at_start = temp.iter().all(|t| in_temp.contains(t.as_str()))
        && !live.iter().any(|t| in_before.contains(t.as_str()));
    let at_end = !temp.iter().any(|t| in_temp.contains(t.as_str()))
        && live.iter().all(|t| in_before.contains(t.as_str()));
    match (at_start, at_end) {
        (true, _) => Placement::NotMoved,
        (false, true) => Placement::Moved,
        (false, false) => Placement::Unknown,
    }
}

fn manual(record: &Record, text: &str) -> Repair {
    let journal = record
        .journal
        .as_ref()
        .map_or_else(String::new, |j| j.display().to_string());
    Repair::Done(Outcome {
        code: INCOMPLETE.into(),
        message: format!(
            "The agent stopped while replacing {}. {text} Finish the rest by the journal {journal}, then delete the record {}.",
            record.database,
            record.path.display()
        ),
        replaced: false,
    })
}

/// Ends the session of the replacement that outlived the agent, if there is
/// one: the lock it took first is how it is found.
async fn free_lock(server: &MyServer, clients: &MyClients, job_id: &str) -> Result<(), String> {
    let sql = format!("SELECT IS_USED_LOCK({});\n", mysql_text(&lock_name(job_id)));
    for step in 0..LOCK_WAIT_STEPS {
        let rows = query(server, clients, &sql, QUERY_TIMEOUT)
            .await
            .map_err(|e| e.text())?;
        let Some(id) = free_text(&rows, 0).and_then(|t| t.parse::<u64>().ok()) else {
            return Ok(());
        };
        if step % 8 == 0 {
            // The id is a number the server printed; nothing else is in the statement.
            let kill = format!("KILL CONNECTION {id};\n");
            let _ = query(server, clients, &kill, QUERY_TIMEOUT).await;
        }
        tokio::time::sleep(LOCK_WAIT).await;
    }
    Err("a session of the replacement still holds its lock".into())
}

struct Found {
    tables: HashSet<(String, String)>,
    triggers: HashSet<(String, String)>,
    collations: HashMap<String, String>,
}

async fn look(
    server: &MyServer,
    clients: &MyClients,
    schemas: &[&str],
) -> Result<Found, QueryError> {
    let c = |column: &str| format!("CONVERT({column} USING utf8mb4)");
    let sql = format!(
        "SELECT 'table', {a}, {b} FROM information_schema.TABLES WHERE {t} AND TABLE_TYPE <> 'VIEW' \
         UNION ALL SELECT 'trigger', {ta}, {tb} FROM information_schema.TRIGGERS WHERE {g} \
         UNION ALL SELECT 'schema', {sa}, {sb} FROM information_schema.SCHEMATA WHERE {s};\n",
        a = c("TABLE_SCHEMA"),
        b = c("TABLE_NAME"),
        t = in_list("TABLE_SCHEMA", schemas),
        ta = c("TRIGGER_SCHEMA"),
        tb = c("TRIGGER_NAME"),
        g = in_list("TRIGGER_SCHEMA", schemas),
        sa = c("SCHEMA_NAME"),
        sb = c("DEFAULT_COLLATION_NAME"),
        s = in_list("SCHEMA_NAME", schemas),
    );
    let rows = query(server, clients, &sql, QUERY_TIMEOUT).await?;
    let mut found = Found {
        tables: HashSet::new(),
        triggers: HashSet::new(),
        collations: HashMap::new(),
    };
    for row in &rows {
        let (Some(kind), Some(a), Some(b)) = (row_text(row, 0), row_text(row, 1), row_text(row, 2))
        else {
            continue;
        };
        match kind.as_str() {
            "table" => found.tables.insert((a, b)),
            "trigger" => found.triggers.insert((a, b)),
            _ => found.collations.insert(a, b).is_some(),
        };
    }
    Ok(found)
}

/// Whether a failure is the server saying no to a statement, as opposed to
/// the agent not reaching it.
fn refused_by_server(e: &QueryError) -> bool {
    matches!(e, QueryError::Failed { code: Some(c), .. } if *c < 2000)
}

/// Puts back the triggers that the session of step 8 took away and did not
/// create again, each on its table wherever the tables are now. It does
/// nothing else, and nothing twice: a trigger that is there is left alone.
pub(crate) async fn repair(paths: &Paths, db: &DbJobs, record: &Record) -> Repair {
    let Some(journal) = record
        .journal
        .clone()
        .filter(|_| record.step != "restoring")
    else {
        return Repair::Done(unrepaired(record));
    };
    let objects = match std::fs::read(journal.with_extension("objects"))
        .map_err(|e| e.to_string())
        .and_then(|bytes| Objects::from_bytes(&bytes))
    {
        Ok(objects) => objects,
        Err(why) => return manual(record, &format!("The object list is unusable ({why}).")),
    };
    let pending = |text: String| Repair::Pending(text);
    let server = match find_server(paths, db, &record.server).await {
        Ok(server) => server,
        Err(FindError::NotFound) => return pending("the server is not reachable".into()),
        Err(FindError::Denied) => return pending("the server did not let the agent in".into()),
        Err(FindError::Refused(refused)) => return pending(refused.error_message),
    };
    let clients = match mysql_clients(&db.clients, server.mariadb, &server.version).await {
        Ok(clients) => clients,
        Err(e) => return pending(e.to_string()),
    };
    if let Err(why) = free_lock(&server, &clients, &record.job_id).await {
        return pending(why);
    }
    let schemas = [
        objects.db.as_str(),
        objects.temp.as_str(),
        objects.before.as_str(),
    ];
    let found = match look(&server, &clients, &schemas).await {
        Ok(found) => found,
        Err(e) if refused_by_server(&e) => {
            return manual(
                record,
                &format!("The server refused to list the schemas ({}).", e.text()),
            );
        }
        Err(e) => return pending(e.text()),
    };
    let in_schema = |schema: &str| -> HashSet<&str> {
        found
            .tables
            .iter()
            .filter(|(s, _)| s == schema)
            .map(|(_, t)| t.as_str())
            .collect()
    };
    let moved = match placement(
        &objects,
        &in_schema(&objects.temp),
        &in_schema(&objects.before),
    ) {
        Placement::NotMoved => false,
        Placement::Moved => true,
        Placement::Unknown => {
            return manual(
                record,
                "The tables are not all in the schemas of the start or all of the end, so the agent put nothing back.",
            );
        }
    };

    let mut restored = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for entry in &objects.triggers {
        let schema = objects.schema_of(entry.side, moved);
        if found
            .triggers
            .contains(&(schema.to_string(), entry.name.clone()))
        {
            continue;
        }
        let Some(collation) = found.collations.get(schema) else {
            failed.push(format!("{} ({schema} does not exist)", entry.name));
            continue;
        };
        let script = match entry
            .def(schema)
            .and_then(|def| recreate(schema, collation, &[&def]))
        {
            Ok(script) => script,
            Err(why) => {
                failed.push(format!("{} ({why})", entry.name));
                continue;
            }
        };
        match query_raw(&server, &clients, &script, &SCRIPT_OPTIONS, QUERY_TIMEOUT).await {
            Ok(_) => restored += 1,
            Err(e) if refused_by_server(&e) => {
                failed.push(format!("{} ({})", entry.name, e.text()))
            }
            Err(e) => return pending(e.text()),
        }
    }
    let side_of = |side: Side| {
        if side == Side::Live {
            "live"
        } else {
            "restored"
        }
    };
    let mut text = format!(
        "It put back {restored} trigger(s) on their tables: those of the {} schema are in {}, those of the {} schema in {}.",
        side_of(Side::Live),
        objects.schema_of(Side::Live, moved),
        side_of(Side::Temp),
        objects.schema_of(Side::Temp, moved),
    );
    if !failed.is_empty() {
        text.push_str(&format!(" It could not put back: {}.", failed.join("; ")));
    }
    manual(record, &text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::mysql::objects::{Catalog, Def, Kind};

    fn objects(live: &[&str], temp: &[&str]) -> Objects {
        let cat = |tables: &[&str]| Catalog {
            tables: tables.iter().map(ToString::to_string).collect(),
            defs: Vec::<Def>::new(),
        };
        Objects::new(("shop", "tmp", "bef"), &cat(live), &cat(temp))
    }

    fn set<'a>(items: &[&'a str]) -> HashSet<&'a str> {
        items.iter().copied().collect()
    }

    #[test]
    fn the_tables_say_whether_the_rename_happened() {
        let o = objects(&["a", "b"], &["a", "c"]);
        assert_eq!(
            placement(&o, &set(&["a", "c"]), &set(&[])),
            Placement::NotMoved
        );
        assert_eq!(
            placement(&o, &set(&[]), &set(&["a", "b"])),
            Placement::Moved
        );
        // The rename is one statement: a mix means someone else changed things.
        assert_eq!(
            placement(&o, &set(&["a"]), &set(&["a", "b"])),
            Placement::Unknown
        );
        assert_eq!(
            placement(&o, &set(&["a", "c"]), &set(&["a"])),
            Placement::Unknown
        );
        assert_eq!(placement(&o, &set(&[]), &set(&["a"])), Placement::Unknown);
        let none = objects(&[], &[]);
        assert_eq!(placement(&none, &set(&[]), &set(&[])), Placement::NotMoved);
    }

    #[test]
    fn the_budget_is_never_longer_than_a_step_or_what_is_left() {
        let budget = Budget {
            started: Instant::now(),
            step: Duration::from_secs(5),
        };
        assert!(budget.slice().ok().unwrap() <= Duration::from_secs(5));
        let spent = Budget {
            started: Instant::now() - REPLACE_CRITICAL_BUDGET - Duration::from_secs(1),
            step: Duration::from_secs(5),
        };
        assert!(matches!(spent.slice(), Err(Halt::Failed(_))));
    }

    #[test]
    fn a_lock_name_fits_the_limit_of_the_server() {
        assert!(lock_name(&"x".repeat(64)).len() <= 64);
        assert_eq!(lock_name("job-1"), "lodestore-replace-job-1");
    }

    #[test]
    fn names_reach_a_list_only_as_hex() {
        let sql = in_list("SCHEMA_NAME", &["a'b", "c"]);
        assert!(!sql.contains("a'b"));
        assert!(sql.starts_with("BINARY SCHEMA_NAME IN ("));
        let _ = Kind::View;
    }
}
