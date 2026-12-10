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

use super::account::{self, LoadAccount, Removal};
use super::filter::{Client, session_charset_ok};
use super::objects::{
    Catalog, Def, DefinerFacts, Kind, MAX_OBJECTS, Objects, Side, check_definers, definer_clause,
    definer_facts, drop_triggers, journal, read, recreate, recreate_locked, refuse_client_commands,
    script_text, trigger_collation,
};
use super::restore::{
    CREATE_TIMEOUT, LoadError, create_sql, drop_own, dump_creates_functions, judge_objects,
    load_refused, preflight, query_failed, safe_property, stream_into_client,
    tables_inside_datadir,
};
use super::{
    FindError, MyServer, QUERY_TIMEOUT, QueryError, client_spec, find_server, mysql_key, query,
    query_raw, text_of,
};
use crate::Paths;
use crate::db::clients::{MyClients, mysql_clients};
use crate::db::pg::roles::REPORTED_ROLES;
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
const BUDGET_SPENT: &str = "the steps used more time than a replacement may take";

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
            .ok_or_else(|| Halt::Failed(BUDGET_SPENT.into()))
    }
}

/// The steps up to the one that noted `dropping_triggers` in the record can
/// be undone; the ones after it cannot.
const POINT_OF_NO_RETURN: &str = "dropping_triggers";

/// The steps whose record a repair undoes: nothing was lost yet.
const UNDOABLE: [&str; 5] = ["moving", "locked", "probed", "prepared", "tables_locked"];

/// Why the steps ended.
enum Halt {
    /// A test hook ended the job as a killed agent would.
    Stopped(Refused),
    /// After the point of no return.
    Failed(String),
    /// Before it: the live schema and its triggers are as they were, except
    /// for the default of the schemas, which `touched` says may have changed.
    Early {
        why: String,
        touched: bool,
        busy: bool,
    },
}

fn early(why: impl std::fmt::Display, touched: bool) -> Halt {
    Halt::Early {
        why: why.to_string(),
        touched,
        busy: false,
    }
}

fn halt(e: impl std::fmt::Display) -> Halt {
    Halt::Failed(e.to_string())
}

fn sql_error(e: &QueryError) -> Halt {
    Halt::Failed(e.text())
}

/// One piece of the script of step 8; what it sends ends with the line that
/// prints `marker`.
struct Part {
    marker: &'static str,
    sql: Vec<u8>,
}

/// The lock of the session of a replacement and how long the session waits
/// for any other lock.
struct Lock {
    name: String,
    timeout: u64,
}

fn part(marker: &'static str, mut sql: Vec<u8>) -> Part {
    sql.extend_from_slice(format!("SELECT '{MARKER}{marker}';\n").as_bytes());
    Part { marker, sql }
}

const MAX_NAMED_OBJECTS: usize = 16;

/// The objects of the live schema and of the snapshot that step 8 would create
/// in a character set outside `SESSION_CHARSETS`, named, for the refusal.
fn foreign_charsets(live: &Catalog, restored: &Catalog) -> Option<String> {
    let foreign: Vec<String> = [(live, ""), (restored, " in the snapshot")]
        .into_iter()
        .flat_map(|(catalog, place)| {
            catalog
                .defs
                .iter()
                .filter(|d| !session_charset_ok(&d.cs_client))
                .map(move |d| format!("`{}` ({}{place})", d.name, d.cs_client))
        })
        .collect();
    if foreign.is_empty() {
        return None;
    }
    let shown = foreign[..foreign.len().min(MAX_NAMED_OBJECTS)].join(", ");
    let more = foreign.len().saturating_sub(MAX_NAMED_OBJECTS);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Some(format!(
        "{} objects were created in a character set the replacement cannot run them in (big5, cp932, gbk, sjis, gb18030 or one it does not know): {shown}{more}. The replacement stops before anything changes; recreate them under utf8mb4, or restore into a new schema.",
        foreign.len()
    ))
}

/// The objects whose text `build` would refuse for a command of the `mysql`
/// client, named, for the refusal before anything changes. It reads the bytes
/// `build` writes: the schema each object is created in, the trigger after
/// `requalify`. Events move by rename and reach the journal only as comments.
fn client_command_objects(live: &Catalog, restored: &Catalog, names: &Names) -> Option<String> {
    let offends = |def: &Def, schema: &str| {
        def.kind != Kind::Event
            && script_text(def, schema).is_ok_and(|text| refuse_client_commands(&text).is_err())
    };
    let found: Vec<String> = [
        (live, names.before.as_str(), ""),
        (restored, names.db.as_str(), " in the snapshot"),
    ]
    .into_iter()
    .flat_map(|(catalog, schema, place)| {
        catalog
            .defs
            .iter()
            .filter(move |d| offends(d, schema))
            .map(move |d| format!("`{}`{place}", d.name))
    })
    .collect();
    if found.is_empty() {
        return None;
    }
    let shown = found[..found.len().min(MAX_NAMED_OBJECTS)].join(", ");
    let more = found.len().saturating_sub(MAX_NAMED_OBJECTS);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Some(format!(
        "{} objects have a command of the mysql client in their text, which the replacement cannot run as root: {shown}{more}. The replacement stops before anything changes; restore into a new schema or recreate these objects by hand (see the by-hand recovery of the MySQL guide).",
        found.len()
    ))
}

/// The pieces of step 8, in the order they are sent. The caller sends each,
/// waits for its marker and notes the step.
fn step8_script(
    mariadb: bool,
    live: &Catalog,
    restored: &Catalog,
    names: &Names,
    props: &SchemaProps,
    finals: &Finals,
    lock: &Lock,
) -> Result<Vec<Part>, String> {
    let q = |name: &str| mysql_ident(name).map_err(|e| e.to_string());
    let (qdb, qtemp, qbefore) = (q(&names.db)?, q(&names.temp)?, q(&names.before)?);

    // MySQL cannot change the default of a schema while its tables are
    // locked, so the default the triggers of a schema need is set before the
    // lock and the final one after it. MariaDB locks nothing.
    let (live_coll, new_coll) = if mariadb {
        (None, None)
    } else {
        (
            trigger_collation(live, &names.db, &names.db)?,
            trigger_collation(
                restored,
                &format!("the snapshot of {}", names.db),
                &names.db,
            )?,
        )
    };

    let locked = part(
        "locked",
        format!(
            "SET SESSION lock_wait_timeout = {};\nSELECT GET_LOCK({}, 0);\n",
            lock.timeout,
            mysql_text(&lock.name)
        )
        .into_bytes(),
    );

    let mut locks = String::new();
    if !mariadb {
        let tables: Vec<String> = live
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
        if !tables.is_empty() {
            locks = format!("LOCK TABLES {};\n", tables.join(", "));
        }
    }
    let probe = if locks.is_empty() {
        String::new()
    } else {
        format!("{locks}UNLOCK TABLES;\n")
    };
    let probed = part("probed", probe.into_bytes());

    let mut setup = format!(
        "CREATE DATABASE {qbefore} CHARACTER SET {} COLLATE {};\n",
        props.charset, props.collation
    );
    for (word, value) in [
        ("CHARACTER SET", &props.snapshot_charset),
        ("COLLATE", &props.snapshot_collation),
    ] {
        if let Some(value) = value {
            setup.push_str(&format!("ALTER DATABASE {qdb} {word} {value};\n"));
        }
    }
    let mut after_unlock = String::new();
    for (schema, wanted, kept) in [
        (&qbefore, live_coll, &finals.before),
        (&qdb, new_coll, &finals.db),
    ] {
        if let Some(wanted) = wanted.filter(|w| *w != kept.as_str()) {
            setup.push_str(&format!("ALTER DATABASE {schema} COLLATE {wanted};\n"));
            after_unlock.push_str(&format!("ALTER DATABASE {schema} COLLATE {kept};\n"));
        }
    }
    let prepared = part("prepared", setup.into_bytes());

    let tables_locked = part("tables_locked", locks.into_bytes());
    let dropped = part(
        "triggers_dropped",
        drop_triggers(&[live, restored])?.into_bytes(),
    );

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
    let renamed = part("tables_renamed", rename.into_bytes());

    let old: Vec<&Def> = live.of(Kind::Trigger).collect();
    let new: Vec<&Def> = restored.of(Kind::Trigger).collect();
    let create = if mariadb {
        let mut create = recreate(&names.before, &finals.before, &old)?;
        create.extend(recreate(&names.db, &finals.db, &new)?);
        create
    } else {
        let mut create = recreate_locked(&names.before, &old)?;
        create.extend(recreate_locked(&names.db, &new)?);
        create.extend_from_slice(b"UNLOCK TABLES;\n");
        create.extend_from_slice(after_unlock.as_bytes());
        create
    };
    let created = part("triggers_created", create);
    Ok(vec![
        locked,
        probed,
        prepared,
        tables_locked,
        dropped,
        renamed,
        created,
    ])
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
        let stored = if step == POINT_OF_NO_RETURN && self.ctx.db().hooks.records_fail {
            Err(std::io::Error::other(
                "a test hook made the state directory fail",
            ))
        } else {
            self.records
                .update(self.ctx.job_id(), |r| r.step = step.to_string())
        };
        if step == POINT_OF_NO_RETURN {
            // Without this on disk a repair would take what the batch that
            // follows does for a failure that lost nothing.
            match stored {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(early("the record of the replacement is gone", true));
                }
                Err(e) => {
                    return Err(early(
                        format!("the agent cannot note the step in its record ({e})"),
                        true,
                    ));
                }
            }
        } else if let Err(e) = stored {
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
                    "The objects {} could not be created in {schema} ({why})",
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

    /// The default collation `{db}` has once it is switched to the one of
    /// the snapshot.
    async fn snapshot_default(&self, props: &SchemaProps) -> Result<String, String> {
        if let Some(collation) = &props.snapshot_collation {
            return Ok(collation.clone());
        }
        let Some(charset) = &props.snapshot_charset else {
            return Ok(props.collation.clone());
        };
        let sql = format!(
            "SELECT DEFAULT_COLLATE_NAME FROM information_schema.CHARACTER_SETS WHERE CHARACTER_SET_NAME = {};\n",
            mysql_text(charset)
        );
        let rows = query_raw(
            self.server,
            self.clients,
            sql.as_bytes(),
            &SCRIPT_OPTIONS,
            self.budget.slice().map_err(|_| BUDGET_SPENT.to_string())?,
        )
        .await
        .map_err(|e| e.text())?;
        free_text(&rows, 0)
            .filter(|c| safe_property(c))
            .map(str::to_string)
            .ok_or_else(|| "the server did not name the collation of the schema".to_string())
    }

    /// Step 8: one session. The lock of the session is how a repair finds the
    /// session again if the agent dies and the client does not.
    async fn swap(&self, parts: Vec<Part>) -> Result<(), Halt> {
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
        let mut session = Session::start(&spec).map_err(|e| early(e, false))?;
        let (mut touched, mut past) = (false, false);
        let ended = |past: bool, touched: bool, why: String| {
            if past {
                Halt::Failed(why)
            } else {
                early(why, touched)
            }
        };
        for part in &parts {
            let mut sql = part.sql.clone();
            if part.marker == "prepared" {
                touched = true;
            }
            if part.marker == "triggers_dropped" {
                if let Err(halted) = self.mark(POINT_OF_NO_RETURN) {
                    session.kill().await;
                    return Err(halted);
                }
                past = true;
                if let Some(extra) = &self.ctx.db().hooks.sql_in_trigger_drop
                    && let Some(at) = sql.iter().position(|&b| b == b'\n')
                {
                    let hook = format!("{};\n", extra.replace("{temp}", &self.names.temp));
                    sql.splice(at + 1..at + 1, hook.into_bytes());
                }
            }
            let slice = match self.budget.slice() {
                Ok(slice) => slice,
                Err(_) => {
                    session.kill().await;
                    return Err(ended(past, touched, BUDGET_SPENT.into()));
                }
            };
            let marker = format!("{MARKER}{}", part.marker);
            let sent = session.step(&sql, &marker, slice);
            let killed_after = self
                .ctx
                .db()
                .hooks
                .kill_in_trigger_drop
                .filter(|_| part.marker == "triggers_dropped");
            let stepped = match killed_after {
                Some(after) => match tokio::time::timeout(after, sent).await {
                    Ok(stepped) => stepped,
                    Err(_) => {
                        // A killed agent leaves its client behind, still
                        // holding the lock and running the batch.
                        std::mem::forget(session);
                        return Err(Halt::Stopped(refuse(
                            "agent_stopped",
                            "Stopped by a test hook.",
                        )));
                    }
                },
                None => sent.await,
            };
            let lines = match stepped {
                Ok(lines) => lines,
                Err(e) => return Err(ended(past, touched, e.to_string())),
            };
            if part.marker == "locked" && lines.first().map(String::as_str) != Some("1") {
                session.kill().await;
                return Err(Halt::Early {
                    why: "another session holds the lock of this replacement".into(),
                    touched: false,
                    busy: true,
                });
            }
            self.marked(&mut session, part.marker).await?;
        }
        let slice = self.budget.slice()?;
        session.finish(slice).await.map_err(halt)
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

        let finals = Finals {
            before: schema.collation.clone(),
            db: self
                .snapshot_default(schema)
                .await
                .map_err(|why| early(why, false))?,
        };
        let lock = Lock {
            name: lock_name(self.ctx.job_id()),
            timeout: self
                .budget
                .slice()
                .map_err(|_| early(BUDGET_SPENT, false))?
                .as_secs()
                .max(1),
        };
        let parts = step8_script(
            self.server.mariadb,
            live,
            restored,
            self.names,
            schema,
            &finals,
            &lock,
        )
        .map_err(|why| early(why, false))?;

        self.swap(parts).await?;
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
                definer_clause(&def.stmt).map_err(halt)?
            ));
            disabled += usize::from(def.enabled);
        }
        for def in restored.of(Kind::Event) {
            let n = q(&def.name)?;
            let after = if enabled.contains(&def.name) {
                " ENABLE"
            } else {
                " DISABLE"
            };
            events.push_str(&format!(
                "ALTER {}EVENT {qtemp}.{n} RENAME TO {qdb}.{n}{after};\n",
                definer_clause(&def.stmt).map_err(halt)?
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
                "The schema {temp} still holds {count} object(s) after the move"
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

/// Takes the account of the load and a raised trust flag away, by what the
/// record says of them. `Ok` also when it says nothing.
async fn release(ctx: &JobCtx, records: &Records) -> Result<(), String> {
    let Some(record) = records.load(ctx.job_id()) else {
        return Ok(());
    };
    if record.account.is_none() && record.trust_orig.is_none() {
        account::remove_options(&account::options_path(ctx.paths(), ctx.job_id()));
        return Ok(());
    }
    match account::repair(ctx.paths(), ctx.db(), &record).await {
        Ok(()) => Ok(()),
        Err(Repair::Pending(why)) => Err(why),
        Err(Repair::Done(outcome)) => Err(outcome.message),
    }
}

/// The restored copy goes, the account of the load with it, then the record
/// and the journal: nothing of the live schema was touched, so nothing is
/// left to finish.
async fn clean_up(
    ctx: &JobCtx,
    records: &Records,
    server: &MyServer,
    clients: &MyClients,
    names: &Names,
) -> String {
    let job_id = ctx.job_id();
    let schema = drop_own(server, clients, &names.temp).await;
    let account = release(ctx, records).await;
    match (schema, account) {
        (Ok(()), Ok(())) => {
            if let Err(e) = records.remove(job_id) {
                tracing::warn!(job_id, error = %e, "cannot remove the restore record");
            }
            let journal = journal_path(ctx.paths(), job_id);
            let _ = std::fs::remove_file(journal.with_extension("objects"));
            let _ = std::fs::remove_file(journal);
            format!("{} was removed.", names.temp)
        }
        (schema, account) => {
            let mut text = match schema {
                Ok(()) => format!("{} was removed.", names.temp),
                Err(why) => format!("{} could not be removed ({why}).", names.temp),
            };
            if let Err(why) = account {
                text.push_str(&format!(
                    " The temporary account of the load could not be removed ({why})."
                ));
            }
            text.push_str(" The agent keeps a record of it.");
            text
        }
    }
}

/// The functions of `temp` the server would refuse to make again while it
/// writes a binary log and the trust flag is 0 (error 1418): not declared
/// DETERMINISTIC, and not NO SQL or READS SQL DATA. Root gets the error as well.
async fn nondeterministic_functions(
    server: &MyServer,
    clients: &MyClients,
    temp: &str,
) -> Result<Vec<String>, String> {
    let sql = format!(
        "SELECT CONVERT(ROUTINE_NAME USING utf8mb4) FROM information_schema.ROUTINES WHERE {} \
         AND ROUTINE_TYPE = 'FUNCTION' AND IS_DETERMINISTIC = 'NO' \
         AND SQL_DATA_ACCESS NOT IN ('NO SQL', 'READS SQL DATA') ORDER BY ROUTINE_NAME;\n",
        in_list("ROUTINE_SCHEMA", &[temp])
    );
    let rows = query(server, clients, &sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    Ok(rows.iter().filter_map(|r| row_text(r, 0)).collect())
}

/// Creating a function or a trigger while the server writes a binary log and
/// the trust flag is 0 takes SUPER (error 1419).
fn lacks_super(facts: &DefinerFacts) -> bool {
    !facts.privileges.contains("SUPER")
}

/// The refusals that step 8 would otherwise meet after the point of no
/// return: it makes the functions and triggers of the snapshot again with the
/// flag at its own value, which the load no longer holds up.
async fn recreation_problem(
    server: &MyServer,
    clients: &MyClients,
    temp: &str,
    restored: &Catalog,
) -> Result<(), String> {
    let functions = restored.of(Kind::Function).next().is_some();
    if !functions && restored.of(Kind::Trigger).next().is_none() {
        return Ok(());
    }
    let facts = definer_facts(server, clients, READ_TIMEOUT).await?;
    if lacks_super(&facts) {
        return Err("The server writes a binary log and log_bin_trust_function_creators is 0, so the account of the agent needs SUPER to make the functions and triggers of the snapshot again, and it has not. Grant it SUPER, or set log_bin_trust_function_creators to 1 yourself.".into());
    }
    if !functions {
        return Ok(());
    }
    let bad = nondeterministic_functions(server, clients, temp).await?;
    if bad.is_empty() {
        return Ok(());
    }
    let shown: Vec<String> = bad
        .iter()
        .take(MAX_NAMED_OBJECTS)
        .map(|n| {
            format!(
                "`{}`",
                n.chars().filter(|c| !c.is_control()).collect::<String>()
            )
        })
        .collect();
    let more = bad.len().saturating_sub(MAX_NAMED_OBJECTS);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Err(format!(
        "The server writes a binary log and log_bin_trust_function_creators is 0, so it refuses to create these functions again (error 1418): {}{more}. Declare them DETERMINISTIC, NO SQL or READS SQL DATA, or set log_bin_trust_function_creators to 1 yourself, and run the replacement again.",
        shown.join(", ")
    ))
}

fn row_text(row: &[Vec<u8>], i: usize) -> Option<String> {
    row.get(i).and_then(|f| text_of(f)).map(str::to_string)
}

pub(crate) async fn replace(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    let mut files = files;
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
    let facts = account::facts(&server, &clients)
        .await
        .map_err(|e| query_failed(e, "cannot read the settings of the server"))?;
    if let Some(why) = account::isolation_problem(&facts) {
        return Err(refuse(
            "db_restore_isolation",
            &format!(
                "The server would give the account that loads the dump more than the temporary schema of the replacement of {live}: {why}. Nothing was changed."
            ),
        ));
    }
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

    let source = files.meta.database.clone();
    let statement = facts.binlog_format.eq_ignore_ascii_case("STATEMENT");
    // The flag is raised only for a dump that makes a function or a trigger.
    let mut window = false;
    if facts.log_bin && !facts.trust {
        let client = if server.mariadb {
            Client::Mariadb
        } else {
            Client::Mysql
        };
        let first =
            dump_creates_functions(&mut files, &source, &names.temp, client, &ctx.cancel_flag())
                .await
                .map_err(|why| {
                    refuse(
                        "db_restore_failed",
                        &format!(
                            "The restore into {} failed: {why} {live} is not touched.",
                            names.temp
                        ),
                    )
                })?;
        window = first.is_some() && !statement;
        if let Some(object) = first.filter(|_| statement) {
            return Err(refuse(
                "db_binlog_statement",
                &format!(
                    "The dump creates the {object}, and this server writes a binary log with binlog_format STATEMENT and log_bin_trust_function_creators 0, so the account that loads the dump cannot create it and the agent does not raise the flag in this mode. Set binlog_format to ROW or MIXED, or load the dump by hand (#recovery-by-hand). Nothing was restored; {live} is not touched."
                ),
            ));
        }
    }
    let acct = LoadAccount::generate().map_err(|e| refuse("db_restore_failed", &e))?;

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
    record.account = Some(acct.name.clone());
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
    let give_up = async |code: &str, why: String| {
        let removal = clean_up(ctx, &records, &server, &clients, &names).await;
        refuse(code, &format!("{why} {live} is not touched. {removal}"))
    };
    if window {
        // The record names the value to put back before the server changes.
        record.trust_orig = Some(false);
        if let Err(e) = records.write(&mut record) {
            return Err(give_up(
                "db_restore_failed",
                format!(
                    "The agent cannot record the replacement on this host ({e}), so it did not start it."
                ),
            )
            .await);
        }
        if let Err(e) = query(&server, &clients, account::trust_on_sql(), QUERY_TIMEOUT).await {
            return Err(give_up(
                "db_restore_failed",
                format!(
                    "log_bin_trust_function_creators could not be raised for the load: {}",
                    e.text()
                ),
            )
            .await);
        }
        ctx.event(
            JobEventLevel::Warning,
            "db_function_creators_trusted",
            b"",
            "",
            &format!(
                "binary logging is on, so the agent set log_bin_trust_function_creators to 1 for the load of {} and sets it back to 0 before the replacement of {live} starts; while it is 1, accounts without SUPER may create functions and triggers on this server.",
                names.temp
            ),
        );
    }
    if facts.wsrep_on {
        ctx.event(
            JobEventLevel::Warning,
            "db_galera_accounts",
            b"",
            "",
            &format!(
                "wsrep_on is ON, so the temporary account {} for loading the dump, its grant and its removal replicate to every node of the cluster, and the account with its password exists on every node until the job ends.",
                acct.name
            ),
        );
    }
    match account::create(&server, &clients, &acct, &names.temp, &facts).await {
        Ok(()) => {}
        Err(account::CreateError::Exists) => {
            let _ = records.update(ctx.job_id(), |r| r.account = None);
            return Err(give_up(
                "db_restore_failed",
                "The server has an account of the name the agent chose for loading the dump; the agent does not use an account it did not make.".into(),
            )
            .await);
        }
        Err(account::CreateError::NotMade(why)) => {
            let _ = records.update(ctx.job_id(), |r| r.account = None);
            return Err(give_up(
                "db_restore_failed",
                format!("The account that loads the dump could not be created: {why}"),
            )
            .await);
        }
        Err(account::CreateError::Failed(why)) => {
            return Err(give_up(
                "db_restore_failed",
                format!("The account that loads the dump could not be created: {why}"),
            )
            .await);
        }
    }
    if let Err(why) = account::verify(&server, &clients, &acct, &names.temp, &facts).await {
        return Err(give_up(
            "db_restore_isolation",
            format!(
                "The account that loads the dump would have more than the schema {} ({why}).",
                names.temp
            ),
        )
        .await);
    }
    let options = account::options_path(ctx.paths(), ctx.job_id());
    if let Err(e) = account::write_options(&options, &acct) {
        return Err(give_up(
            "db_restore_failed",
            format!("The agent cannot write the option file of the restore ({e})."),
        )
        .await);
    }
    if ctx.db().hooks.stop_after == Some("restoring") {
        return Err(refuse("agent_stopped", "Stopped by a test hook."));
    }

    let cancel = ctx.cancel_flag();
    let loader = account::load_server(&server, options.clone(), &acct.name);
    let ended = stream_into_client(ctx, &loader, &clients, &source, &names.temp, files).await;
    let judged = match &ended {
        Ok(report) => {
            judge_objects(
                &server,
                &loader,
                &clients,
                &names.temp,
                &acct.name,
                &report.definers,
            )
            .await
        }
        Err(_) => Err("the dump was not loaded".to_string()),
    };
    let sealed = account::seal(&server, &clients, &acct.name, &names.temp, &facts).await;
    account::remove_options(&options);
    let ended = match (ended, sealed) {
        (Ok(report), Ok(())) => Ok(report),
        (Ok(_), Err(why)) => Err(LoadError::plain(format!(
            "The account that loaded the dump could not be sealed ({why})."
        ))),
        (Err(why), _) => Err(why),
    };
    let report = match ended {
        Ok(report) => report,
        Err(why) => {
            let removal = clean_up(ctx, &records, &server, &clients, &names).await;
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                let mut finished = stopped(ctx, JobFinished::default());
                finished.error_message = format!(
                    "{} {live} is not touched. {removal}",
                    finished.error_message
                );
                return Err(Box::new(finished));
            }
            let (code, message) = load_refused(&why, &live).unwrap_or_else(|| {
                (
                    "db_restore_failed",
                    format!("The restore into {} failed: {why}", names.temp),
                )
            });
            return Err(refuse(
                code,
                &format!("{} {live} is not touched. {removal}", acct.hide(&message)),
            ));
        }
    };
    if let Err(why) = tables_inside_datadir(&server, &clients, &names.temp).await {
        return Err(give_up(
            "db_restore_failed",
            format!(
                "The restore into {} failed: {}",
                names.temp,
                super::sentence(why)
            ),
        )
        .await);
    }
    let restored = match judged {
        Ok(catalog) => catalog,
        Err(why) => {
            return Err(give_up(
                "db_definer_not_restored",
                format!(
                    "The objects of {} did not get the definers the dump had: {}",
                    names.temp,
                    super::sentence(acct.hide(&why))
                ),
            )
            .await);
        }
    };
    if window {
        if let Err(e) = query(&server, &clients, account::trust_off_sql(), QUERY_TIMEOUT).await {
            return Err(give_up(
                "db_restore_failed",
                format!(
                    "log_bin_trust_function_creators could not be set back to 0: {}",
                    e.text()
                ),
            )
            .await);
        }
        if let Err(e) = records.update(ctx.job_id(), |r| r.trust_orig = None) {
            tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot note that the trust flag is back");
        }
    }

    let journal_file = journal_path(ctx.paths(), ctx.job_id());
    let live_catalog = match read(&server, &clients, &names.db, READ_TIMEOUT).await {
        Ok(catalog) => catalog,
        Err(why) => return Err(give_up("db_restore_failed", why).await),
    };
    let count = |c: &Catalog| c.tables.len() + c.defs.len();
    if count(&live_catalog) + count(&restored) > MAX_OBJECTS {
        return Err(give_up(
            "db_restore_failed",
            format!("The two schemas hold more than {MAX_OBJECTS} objects together."),
        )
        .await);
    }
    if facts.log_bin
        && !facts.trust
        && let Err(why) = recreation_problem(&server, &clients, &names.temp, &restored).await
    {
        return Err(give_up("db_restore_failed", why).await);
    }
    if !server.mariadb
        && let Err(why) = trigger_collation(&live_catalog, &live, &live)
            .and_then(|_| trigger_collation(&restored, &format!("the snapshot of {live}"), &live))
    {
        let removal = clean_up(ctx, &records, &server, &clients, &names).await;
        return Err(refuse("db_restore_failed", &format!("{why} {removal}")));
    }
    if let Some(why) = foreign_charsets(&live_catalog, &restored) {
        return Err(give_up("db_restore_failed", why).await);
    }
    if let Some(why) = client_command_objects(&live_catalog, &restored, &names) {
        return Err(give_up("db_restore_failed", why).await);
    }
    let wanted = account::definers_of(&report.definers);
    let made = match account::missing_definers(&server, &clients, &wanted).await {
        Ok(missing) => account::create_locked_definers(&server, &clients, &missing, &facts).await,
        Err(why) => Err(why),
    };
    let created = match made {
        Ok(created) => created,
        Err(why) => {
            return Err(give_up(
                "db_definer_not_restored",
                format!(
                    "The objects of {} did not get the definers the dump had: {}",
                    names.temp,
                    super::sentence(acct.hide(&why))
                ),
            )
            .await);
        }
    };
    let created_total = u32::try_from(created.len()).unwrap_or(u32::MAX);
    if created_total > 0 {
        ctx.event(
            JobEventLevel::Info,
            "db_roles_created",
            b"",
            "",
            &format!(
                "Created {created_total} locked accounts that the definers of the dump name and this server lacks, with a random password nobody knows: {}.",
                created.join(", ")
            ),
        );
    }
    if let Err(why) =
        check_definers(&server, &clients, [&live_catalog, &restored], READ_TIMEOUT).await
    {
        return Err(give_up("db_restore_failed", why).await);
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
        .with_live_default(&props.charset, &props.collation)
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
        return Err(give_up(
            "db_restore_failed",
            format!("The agent cannot write the journal of the replacement ({why})."),
        )
        .await);
    }
    if ctx.db().hooks.stop_after == Some("moving") {
        return Err(refuse("agent_stopped", "Stopped by a test hook."));
    }

    let _critical = match ctx.db().enter_critical() {
        Ok(guard) => guard,
        Err(refused) => {
            let removal = clean_up(ctx, &records, &server, &clients, &names).await;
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
        Err(Halt::Early { why, touched, busy }) => {
            return Err(undo(
                ctx,
                &records,
                (&server, &clients),
                &names,
                &props,
                (why, touched, busy),
            )
            .await);
        }
    }
    let kept = match account::drop_if_unreferenced(&server, &clients, &acct.name, &facts).await {
        Ok(Removal::Dropped) => None,
        Ok(Removal::Referenced(objects)) => {
            let shown = objects.iter().take(10).cloned().collect::<Vec<_>>();
            let more = objects.len().saturating_sub(shown.len());
            Some(format!(
                "these objects still name it as their definer: {}{}",
                shown.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            ))
        }
        Ok(Removal::Unproven) => Some(
            "the login of the agent cannot see every object of the server, so it cannot prove that no object names the account as its definer".to_string(),
        ),
        Err(why) => Some(format!("it could not be dropped ({why})")),
    };
    // Whatever became of the account, the record no longer names it: a repair
    // would drop it without looking at who still names it.
    if let Err(e) = records.update(ctx.job_id(), |r| r.account = None) {
        tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot release the account in the restore record");
    }
    if let Some(why) = kept {
        ctx.event(
            JobEventLevel::Warning,
            "db_load_account_kept",
            b"",
            "",
            &format!(
                "The account {} that loaded the dump was kept: {}. It has no privileges and is locked; drop it with DROP USER '{}'@'localhost' once no object names it as its definer.",
                acct.name,
                acct.hide(&why),
                acct.name
            ),
        );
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
        roles_created: created.into_iter().take(REPORTED_ROLES).collect(),
        roles_created_total: created_total,
        ..Default::default()
    })
}

/// A step before the point of no return failed: the default of the live
/// schema goes back, the empty schema for the old tables goes, and the copy,
/// the record and the journal with them. The live schema and its triggers
/// were never touched.
async fn undo(
    ctx: &JobCtx,
    records: &Records,
    (server, clients): (&MyServer, &MyClients),
    names: &Names,
    props: &SchemaProps,
    (why, touched, busy): (String, bool, bool),
) -> Refused {
    let live = &names.db;
    let rolled = if touched {
        roll_back(
            server,
            clients,
            live,
            &names.before,
            Some((&props.charset, &props.collation)),
        )
        .await
    } else {
        Ok(String::new())
    };
    match rolled {
        Ok(note) => {
            let removal = clean_up(ctx, records, server, clients, names).await;
            let code = if busy {
                "db_target_busy"
            } else {
                "db_restore_failed"
            };
            refuse(
                code,
                &format!("{why} {live} is not touched. {note} {removal}"),
            )
        }
        Err(e) => refuse(
            "db_restore_failed",
            &format!(
                "{why} The agent could not put the default of {live} back ({}); it tries again every minute. Record: {}.",
                e.text(),
                records.path_of(ctx.job_id()).display()
            ),
        ),
    }
}

/// Undoes what the preparation of step 8 did to the server: the default
/// character set and collation of the live schema go back to what the
/// schema had, and the schema for the old tables is dropped if it holds
/// nothing. Safe to run again and when nothing was done.
async fn roll_back(
    server: &MyServer,
    clients: &MyClients,
    db: &str,
    before: &str,
    default: Option<(&str, &str)>,
) -> Result<String, QueryError> {
    let name = |n: &str| {
        mysql_ident(n).map_err(|e| QueryError::Failed {
            code: Some(1064),
            text: e.to_string(),
        })
    };
    if let Some((charset, collation)) = default {
        let sql = format!(
            "ALTER DATABASE {} CHARACTER SET {charset} COLLATE {collation};\n",
            name(db)?
        );
        query(server, clients, &sql, QUERY_TIMEOUT).await?;
    }
    let sql = format!(
        "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE {s}), \
         (SELECT COUNT(*) FROM information_schema.TABLES WHERE {t}) \
         + (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE {r}) \
         + (SELECT COUNT(*) FROM information_schema.EVENTS WHERE {e}) \
         + (SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE {g});\n",
        s = in_list("SCHEMA_NAME", &[before]),
        t = in_list("TABLE_SCHEMA", &[before]),
        r = in_list("ROUTINE_SCHEMA", &[before]),
        e = in_list("EVENT_SCHEMA", &[before]),
        g = in_list("TRIGGER_SCHEMA", &[before]),
    );
    let rows = query(server, clients, &sql, QUERY_TIMEOUT).await?;
    let count = |i: usize| rows.first().and_then(|r| row_text(r, i));
    match (count(0).as_deref(), count(1).as_deref()) {
        (Some("0"), _) => Ok(String::new()),
        (Some(_), Some("0")) => {
            query(
                server,
                clients,
                &format!("DROP DATABASE {};\n", name(before)?),
                QUERY_TIMEOUT,
            )
            .await?;
            Ok(format!("{before} was removed."))
        }
        _ => Ok(format!("{before} holds objects, so the agent left it.")),
    }
}

/// A step after the point of no return failed: the repair of the record runs
/// at once, with its own session of the job gone, and the report carries what
/// it did and where the journal is.
async fn incomplete(ctx: &JobCtx, records: &Records, names: &Names, why: &str) -> Refused {
    let db = ctx.db();
    let mut text = String::new();
    let mut journal = String::new();
    let mut step = String::new();
    // The objects the account made can only be left in the temporary schema,
    // which the journal tells to drop.
    let released = release(ctx, records).await;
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
    if let Err(why) = released {
        text.push_str(&format!(
            " The temporary account of the load could not be removed ({why})."
        ));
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
        // Nothing of the live schema was touched while restoring, so nothing is kept.
        if record.step == "restoring"
            && let Err(e) = Records::new(paths).update(&record.job_id, |r| r.keep = false)
        {
            tracing::warn!(job_id = %record.job_id, error = %e, "cannot release the restore record");
        }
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
    if UNDOABLE.contains(&record.step.as_str()) {
        let note = match roll_back(
            &server,
            &clients,
            &objects.db,
            &objects.before,
            objects.live_default(),
        )
        .await
        {
            Ok(note) => note,
            Err(e) if refused_by_server(&e) => {
                return manual(
                    record,
                    &format!("The server refused to undo the preparation ({}).", e.text()),
                );
            }
            Err(e) => return pending(e.text()),
        };
        if let Err(e) = Records::new(paths).update(&record.job_id, |r| r.keep = false) {
            tracing::warn!(job_id = %record.job_id, error = %e, "cannot release the restore record");
        }
        return Repair::Done(Outcome {
            code: "db_replace_interrupted".into(),
            message: format!(
                "The agent stopped while it prepared the replacement of {}, before it dropped a trigger. {} and its triggers are as they were and the default of the schema is back. {note} The restored copy {} is still on the server; drop it by hand. Record: {}.",
                record.database,
                record.database,
                objects.temp,
                record.path.display()
            ),
            replaced: false,
        });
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
            .def()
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
    if !moved && failed.is_empty() {
        match roll_back(
            &server,
            &clients,
            &objects.db,
            &objects.before,
            objects.live_default(),
        )
        .await
        {
            Ok(note) => text.push_str(&format!(
                " The tables were not moved, so the default of {} is back. {note}",
                objects.db
            )),
            Err(e) if refused_by_server(&e) => text.push_str(&format!(
                " The server refused to put the default of {} back ({}).",
                objects.db,
                e.text()
            )),
            Err(e) => return pending(e.text()),
        }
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

    fn trigger(schema: &str, name: &str, table: &str, collation: &str) -> Def {
        Def {
            kind: Kind::Trigger,
            schema: schema.into(),
            name: name.into(),
            table: table.into(),
            sql_mode: Some("STRICT_TRANS_TABLES".into()),
            cs_client: "utf8mb4".into(),
            coll_conn: DEFAULT.into(),
            db_coll: Some(collation.into()),
            enabled: false,
            order: 0,
            stmt: format!(
                "CREATE TRIGGER `{name}` AFTER INSERT ON `{table}` FOR EACH ROW SET @a = 1"
            )
            .into_bytes(),
        }
    }

    fn catalog(schema: &str, tables: &[&str], triggers: &[(&str, &str, &str)]) -> Catalog {
        Catalog {
            tables: tables.iter().map(ToString::to_string).collect(),
            defs: triggers
                .iter()
                .map(|(name, table, coll)| trigger(schema, name, table, coll))
                .collect(),
        }
    }

    const DEFAULT: &str = "utf8mb4_0900_ai_ci";

    fn names() -> Names {
        Names {
            db: "shop".into(),
            temp: "shop_restoring_x".into(),
            before: "shop_before_restore_x".into(),
        }
    }

    fn props() -> SchemaProps {
        SchemaProps {
            charset: "utf8mb4".into(),
            collation: DEFAULT.into(),
            snapshot_charset: None,
            snapshot_collation: None,
        }
    }

    fn parts_of(mariadb: bool, live: &Catalog, restored: &Catalog) -> Result<Vec<Part>, String> {
        let finals = Finals {
            before: DEFAULT.into(),
            db: DEFAULT.into(),
        };
        let lock = Lock {
            name: "lodestore-replace-j1".into(),
            timeout: 30,
        };
        step8_script(mariadb, live, restored, &names(), &props(), &finals, &lock)
    }

    fn script(
        mariadb: bool,
        live: &Catalog,
        restored: &Catalog,
    ) -> Result<Vec<(&'static str, String)>, String> {
        parts_of(mariadb, live, restored).map(|parts| {
            parts
                .into_iter()
                .map(|p| (p.marker, String::from_utf8_lossy(&p.sql).into_owned()))
                .collect()
        })
    }

    fn whole(parts: &[(&'static str, String)]) -> String {
        parts.iter().map(|(_, sql)| sql.as_str()).collect()
    }

    fn two_schemas() -> (Catalog, Catalog) {
        (
            catalog(
                "shop",
                &["t", "u"],
                &[
                    ("t_ai", "t", "utf8mb4_general_ci"),
                    ("u_ai", "u", "utf8mb4_general_ci"),
                ],
            ),
            catalog(
                "shop_restoring_x",
                &["t", "u"],
                &[
                    ("t_ai", "t", "utf8mb4_unicode_ci"),
                    ("u_ai", "u", "utf8mb4_unicode_ci"),
                ],
            ),
        )
    }

    #[test]
    fn the_locked_part_has_no_alter_database() {
        let (live, restored) = two_schemas();
        let parts = script(false, &live, &restored).unwrap();
        let mut locked = false;
        for line in whole(&parts).lines() {
            if line.starts_with("LOCK TABLES") {
                locked = true;
            } else if line.starts_with("UNLOCK TABLES") {
                locked = false;
            }
            assert!(
                !(locked && line.starts_with("ALTER DATABASE")),
                "{line} runs under LOCK TABLES"
            );
        }
        let text = whole(&parts);
        let first = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {text}"))
        };
        let last = |needle: &str| {
            text.rfind(needle)
                .unwrap_or_else(|| panic!("{needle} in {text}"))
        };
        assert!(first("ALTER DATABASE `shop` COLLATE utf8mb4_unicode_ci") < last("LOCK TABLES"));
        assert!(
            first("ALTER DATABASE `shop_before_restore_x` COLLATE utf8mb4_general_ci")
                < last("LOCK TABLES")
        );
        assert!(last("UNLOCK TABLES") < last(&format!("ALTER DATABASE `shop` COLLATE {DEFAULT}")));
        assert!(
            last("UNLOCK TABLES")
                < last(&format!(
                    "ALTER DATABASE `shop_before_restore_x` COLLATE {DEFAULT}"
                ))
        );

        let maria = whole(&script(true, &live, &restored).unwrap());
        assert!(!maria.contains("LOCK TABLES"));
        assert!(maria.contains("ALTER DATABASE `shop` COLLATE utf8mb4_unicode_ci"));
    }

    #[test]
    fn the_lock_is_taken_before_anything_changes() {
        let (live, restored) = two_schemas();
        let parts = script(false, &live, &restored).unwrap();
        let markers: Vec<&str> = parts.iter().map(|(m, _)| *m).collect();
        assert_eq!(
            markers,
            [
                "locked",
                "probed",
                "prepared",
                "tables_locked",
                "triggers_dropped",
                "tables_renamed",
                "triggers_created"
            ]
        );
        let text = whole(&parts);
        let first = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle} in {text}"))
        };
        assert!(first("lock_wait_timeout = 30") < first("GET_LOCK"));
        assert!(first("GET_LOCK") < first("LOCK TABLES"));
        assert!(first("LOCK TABLES") < first("UNLOCK TABLES"));
        assert!(first("UNLOCK TABLES") < first("CREATE DATABASE"));
        assert!(first("UNLOCK TABLES") < first("ALTER DATABASE"));
        let part = |marker: &str| &parts.iter().find(|(m, _)| *m == marker).unwrap().1;
        assert!(part("prepared").contains("CREATE DATABASE"));
        assert!(part("tables_locked").contains("LOCK TABLES"));
        let dropped = part("triggers_dropped");
        assert!(dropped.contains("DROP TRIGGER"));
        assert!(!dropped.contains("LOCK TABLES"));
        assert!(dropped.ends_with(&format!("SELECT '{MARKER}triggers_dropped';\n")));
    }

    #[test]
    fn client_command_objects_names_the_offenders() {
        let object = |kind, schema: &str, name: &str, stmt: &str| Def {
            kind,
            stmt: stmt.as_bytes().to_vec(),
            ..trigger(schema, name, "t", DEFAULT)
        };
        let mut live = catalog("shop", &["t"], &[("fine", "t", DEFAULT)]);
        let mut restored = catalog("shop_restoring_x", &["t"], &[("also_fine", "t", DEFAULT)]);
        live.defs.push(object(
            Kind::Procedure,
            "shop",
            "ok",
            "CREATE PROCEDURE ok() SELECT 1",
        ));
        assert_eq!(client_command_objects(&live, &restored, &names()), None);

        live.defs.push(object(
            Kind::Procedure,
            "shop",
            "evil",
            "CREATE PROCEDURE evil() SELECT 1 \\d ;",
        ));
        live.defs.push(object(
            Kind::Event,
            "shop",
            "evil_event",
            "CREATE EVENT evil_event ON SCHEDULE EVERY 1 DAY DO SELECT 1 \\C x",
        ));
        restored.defs.push(object(
            Kind::View,
            "shop_restoring_x",
            "evil_view",
            "CREATE VIEW evil_view AS SELECT 1 --\x01 x",
        ));
        let why = client_command_objects(&live, &restored, &names()).unwrap();
        assert!(why.starts_with("2 objects"), "{why}");
        assert!(why.contains("`evil`,"), "{why}");
        assert!(!why.contains("evil_event"), "{why}");
        assert!(why.contains("`evil_view` in the snapshot"), "{why}");
        assert!(!why.contains("fine") && !why.contains("`ok`"), "{why}");
        assert!(why.contains("stops before anything changes"), "{why}");
    }

    #[test]
    fn client_command_objects_checks_the_requalified_trigger() {
        let stmt =
            "CREATE TRIGGER `shop`.`t_ai` AFTER INSERT ON `shop`.`t` FOR EACH ROW SET @a = 1";
        let qualified = |schema: &str| Def {
            stmt: stmt.as_bytes().to_vec(),
            ..trigger(schema, "t_ai", "t", DEFAULT)
        };
        assert_eq!(refuse_client_commands(stmt.as_bytes()), Ok(()));
        let live = Catalog {
            tables: vec!["t".into()],
            defs: vec![qualified("shop")],
        };
        let none = Catalog {
            tables: Vec::new(),
            defs: Vec::new(),
        };
        assert_eq!(client_command_objects(&live, &none, &names()), None);

        let hostile = Names {
            before: "shop_before\\d".into(),
            ..names()
        };
        let why = client_command_objects(&live, &none, &hostile).unwrap();
        assert!(why.contains("`t_ai`"), "{why}");
    }

    #[test]
    fn only_super_lets_an_account_make_functions_under_a_binary_log() {
        let mut facts = DefinerFacts::default();
        assert!(lacks_super(&facts));
        facts.privileges.insert("SET USER".into());
        facts.privileges.insert("CREATE ROUTINE".into());
        assert!(lacks_super(&facts));
        facts.privileges.insert("SUPER".into());
        assert!(!lacks_super(&facts));
    }

    #[test]
    fn foreign_charsets_name_the_objects() {
        let mut live = catalog("shop", &["t"], &[]);
        let mut restored = catalog("shop_restoring_x", &["t"], &[]);
        for (n, cs) in ["utf8mb4", "latin1", "binary", "cp1251", "ujis"]
            .into_iter()
            .enumerate()
        {
            let mut def = trigger("shop", &format!("ok{n}"), "t", DEFAULT);
            def.cs_client = cs.into();
            live.defs.push(def);
        }
        assert_eq!(foreign_charsets(&live, &restored), None);

        let mut def = trigger("shop", "bad", "t", DEFAULT);
        def.cs_client = "gbk".into();
        live.defs.push(def);
        let mut def = trigger("shop_restoring_x", "worse", "t", DEFAULT);
        def.cs_client = "cp932".into();
        restored.defs.push(def);
        let mut def = trigger("shop_restoring_x", "odd", "t", DEFAULT);
        def.cs_client = "ucs2".into();
        restored.defs.push(def);
        let why = foreign_charsets(&live, &restored).unwrap();
        for needle in [
            "`bad` (gbk)",
            "`worse` (cp932 in the snapshot)",
            "`odd` (ucs2 in the snapshot)",
            "3 objects",
        ] {
            assert!(why.contains(needle), "{needle} in {why}");
        }

        for n in 0..20 {
            let mut def = trigger("shop", &format!("many{n}"), "t", DEFAULT);
            def.cs_client = "sjis".into();
            live.defs.push(def);
        }
        let why = foreign_charsets(&live, &restored).unwrap();
        assert!(
            why.contains("23 objects") && why.contains("and 7 more"),
            "{why}"
        );
        assert_eq!(why.matches('`').count(), 2 * 16, "{why}");
    }

    #[test]
    fn mixed_trigger_collations_are_refused() {
        let (live, restored) = two_schemas();
        let mixed_live = catalog(
            "shop",
            &["t", "u"],
            &[
                ("a", "t", "utf8mb4_general_ci"),
                ("b", "u", "utf8mb4_unicode_ci"),
            ],
        );
        let why = script(false, &mixed_live, &restored).unwrap_err();
        for needle in [
            "`a`",
            "`b`",
            "utf8mb4_general_ci",
            "utf8mb4_unicode_ci",
            "shop is not touched",
        ] {
            assert!(why.contains(needle), "{needle} in {why}");
        }
        let mixed_restored = catalog(
            "shop_restoring_x",
            &["t"],
            &[
                ("c", "t", "utf8mb4_general_ci"),
                ("d", "t", "utf8mb4_unicode_ci"),
            ],
        );
        let why = script(false, &live, &mixed_restored).unwrap_err();
        assert!(
            why.contains("snapshot") && why.contains("`c`") && why.contains("`d`"),
            "{why}"
        );
        assert!(script(false, &live, &restored).is_ok());
        assert!(script(true, &mixed_live, &mixed_restored).is_ok());
    }

    /// The tests that need a database server in a container (`docker`).
    mod real_engine {
        use std::process::Output;

        use lodestore_testkit::mysql_engine::{Engine, IMAGE_MARIADB_11_4, IMAGE_MYSQL_8_4};

        use super::*;
        use crate::db::mysql::objects::{Listed, parse_row};
        use crate::db::mysql::rows;

        fn schema(name: &str, table_engine: &str, trigger_collation: &str) -> String {
            format!(
                "CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE {DEFAULT};\n\
                 USE `{name}`;\n\
                 CREATE TABLE t (id INT PRIMARY KEY, v INT) ENGINE={table_engine};\n\
                 CREATE TABLE u (id INT PRIMARY KEY) ENGINE=InnoDB;\n\
                 ALTER DATABASE `{name}` COLLATE {trigger_collation};\n\
                 CREATE TRIGGER t_ai AFTER INSERT ON t FOR EACH ROW SET @a = 1;\n\
                 CREATE TRIGGER u_ai AFTER INSERT ON u FOR EACH ROW SET @a = 2;\n\
                 ALTER DATABASE `{name}` COLLATE {DEFAULT};\n"
            )
        }

        fn catalog_of(engine: &Engine, schema: &str) -> Catalog {
            let tables = engine
                .sql(&format!(
                    "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{schema}' AND TABLE_TYPE <> 'VIEW' ORDER BY 1"
                ))
                .lines()
                .map(str::to_string)
                .collect();
            let listed = engine.sql(&format!(
                "SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '{schema}' ORDER BY 1"
            ));
            let mut defs = Vec::new();
            for line in listed.lines() {
                let (name, table) = line.split_once('\t').unwrap();
                let shown = engine.client(
                    format!("USE `{schema}`;\nSHOW CREATE TRIGGER `{name}`;\n").as_bytes(),
                    &[
                        "--batch",
                        "--skip-column-names",
                        "--default-character-set=binary",
                    ],
                );
                assert!(shown.status.success());
                let row = rows(&shown.stdout).remove(0);
                let listed = Listed {
                    name: name.into(),
                    extra: table.into(),
                    ..Listed::default()
                };
                defs.push(parse_row(Kind::Trigger, schema, &listed, &row).unwrap());
            }
            Catalog { tables, defs }
        }

        fn run(engine: &Engine, parts: &[Part]) -> Output {
            let sql: Vec<u8> = parts.iter().flat_map(|p| p.sql.clone()).collect();
            engine.client(
                &sql,
                &[
                    "--binary-mode",
                    "--default-character-set=utf8mb4",
                    "--batch",
                    "--skip-column-names",
                ],
            )
        }

        fn parts_for(engine: &Engine) -> Vec<Part> {
            let live = catalog_of(engine, "shop");
            let restored = catalog_of(engine, "shop_restoring_x");
            parts_of(false, &live, &restored).unwrap()
        }

        #[test]
        #[ignore = "needs Docker and the pinned mysql:8.4 image"]
        fn step8_runs_on_mysql_8_4() {
            let engine = Engine::start(IMAGE_MYSQL_8_4, &[]);
            engine.sql(&schema("shop", "InnoDB", "utf8mb4_general_ci"));
            engine.sql(&schema("shop_restoring_x", "InnoDB", "utf8mb4_unicode_ci"));
            let out = run(&engine, &parts_for(&engine));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!stderr.contains("ERROR 1192"), "{stderr}");
            assert!(out.status.success(), "{stderr}");
            assert_eq!(
                engine.sql(
                    "SELECT TRIGGER_SCHEMA, EVENT_OBJECT_TABLE, TRIGGER_NAME, DATABASE_COLLATION FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA LIKE 'shop%' ORDER BY 1, 2, 3"
                ),
                "shop\tt\tt_ai\tutf8mb4_unicode_ci\n\
                 shop\tu\tu_ai\tutf8mb4_unicode_ci\n\
                 shop_before_restore_x\tt\tt_ai\tutf8mb4_general_ci\n\
                 shop_before_restore_x\tu\tu_ai\tutf8mb4_general_ci\n"
            );
            assert_eq!(
                engine.sql(
                    "SELECT SCHEMA_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'shop%' ORDER BY 1"
                ),
                format!(
                    "shop\t{DEFAULT}\nshop_before_restore_x\t{DEFAULT}\nshop_restoring_x\t{DEFAULT}\n"
                )
            );
            assert_eq!(
                engine.sql(
                    "SELECT TABLE_SCHEMA, COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA LIKE 'shop%' GROUP BY 1 ORDER BY 1"
                ),
                "shop\t2\nshop_before_restore_x\t2\n"
            );
        }

        #[test]
        #[ignore = "needs Docker and the pinned mysql:8.4 image"]
        fn step8_runs_on_mysql_8_4_stops_on_myisam_under_gtid_consistency() {
            let engine = Engine::start(
                IMAGE_MYSQL_8_4,
                &["--gtid-mode=ON", "--enforce-gtid-consistency=ON"],
            );
            engine.sql(&schema("shop", "MyISAM", "utf8mb4_general_ci"));
            engine.sql(&schema("shop_restoring_x", "InnoDB", "utf8mb4_unicode_ci"));
            let before = engine.sql(
                "SELECT SCHEMA_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'shop%' ORDER BY 1",
            );
            let out = run(&engine, &parts_for(&engine));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{stderr}");
            assert!(stderr.contains("1785"), "{stderr}");
            assert_eq!(
                engine.sql(
                    "SELECT SCHEMA_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'shop%' ORDER BY 1"
                ),
                before
            );
        }

        /// The server reads `--` and a control byte as a comment to the end of
        /// the line; the client does not, and takes the `\d` for a command.
        const CLIENT_COMMAND_BODY: &[u8] =
            b"SELECT 1 --\x01 \\d ;\n--\x01 ; SELECT 2 ;\n--\x01 end";

        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02X}")).collect()
        }

        fn show_create(engine: &Engine, name: &str) -> Def {
            let shown = engine.client(
                format!("USE shop;\nSHOW CREATE PROCEDURE `{name}`;\n").as_bytes(),
                &[
                    "--batch",
                    "--skip-column-names",
                    "--default-character-set=binary",
                ],
            );
            assert!(shown.status.success());
            let row = rows(&shown.stdout).remove(0);
            let listed = Listed {
                name: name.into(),
                ..Listed::default()
            };
            parse_row(Kind::Procedure, "shop", &listed, &row).unwrap()
        }

        fn contains(haystack: &[u8], needle: &[u8]) -> bool {
            haystack.windows(needle.len()).any(|w| w == needle)
        }

        #[test]
        #[ignore = "needs Docker and the pinned mariadb:11.4 image"]
        fn an_object_with_client_commands_is_refused_on_mariadb_11_4() {
            let engine = Engine::start(IMAGE_MARIADB_11_4, &[]);
            engine.sql("CREATE DATABASE shop; CREATE DATABASE shop_before;");
            let coll = engine
                .sql(
                    "SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'shop_before'",
                )
                .trim()
                .to_string();
            let mut planted = b"CREATE PROCEDURE shop.p() ".to_vec();
            planted.extend_from_slice(CLIENT_COMMAND_BODY);
            engine.sql(&format!(
                "SET @q = 0x{}; PREPARE s FROM @q; EXECUTE s;",
                hex(&planted)
            ));
            engine.sql("CREATE PROCEDURE shop.q() SELECT 1");

            let hostile = show_create(&engine, "p");
            assert!(
                contains(&hostile.stmt, CLIENT_COMMAND_BODY),
                "{:?}",
                String::from_utf8_lossy(&hostile.stmt)
            );
            let honest = show_create(&engine, "q");
            let mut options = vec!["--batch", "--skip-column-names"];
            options.extend(SCRIPT_OPTIONS);
            options.extend(crate::db::mysql::CLIENT_OVERRIDES);
            let control = engine.client(
                &recreate("shop_before", &coll, &[&honest]).unwrap(),
                &options,
            );
            assert!(
                control.status.success(),
                "{}",
                String::from_utf8_lossy(&control.stderr)
            );
            assert_eq!(
                engine.sql(
                    "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = 'shop_before'"
                ),
                "q\n"
            );

            let why = recreate("shop_before", &coll, &[&hostile]).unwrap_err();
            assert!(why.contains("procedure p of shop"), "{why}");
            let live = Catalog {
                tables: Vec::new(),
                defs: vec![hostile],
            };
            let none = Catalog {
                tables: Vec::new(),
                defs: Vec::new(),
            };
            let named = Names {
                db: "shop".into(),
                temp: "shop_restoring_x".into(),
                before: "shop_before".into(),
            };
            let why = client_command_objects(&live, &none, &named).unwrap();
            assert!(why.contains("`p`"), "{why}");
            assert_eq!(
                engine.sql(
                    "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = 'shop_before'"
                ),
                "q\n"
            );
        }
    }
}
