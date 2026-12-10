//! A restore into a new MySQL or MariaDB schema: `CREATE DATABASE` without
//! `IF NOT EXISTS`, the dump streamed through the filter into the client, and
//! on any failure the removal of the one schema this job created.

use std::fmt;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use lodestore_format::db::DbEngine;
use lodestore_proto::agent::v1::{
    DatabaseRestoreResult, DatabaseTarget, JobEventLevel, JobFinished,
};

use super::account::{self, LoadAccount, Removal, ServerFacts};
use super::filter::{Client, DefinerEntry, FilterReport, RestoreFilter};
use super::objects::{self, Kind, SCRIPT_OPTIONS};
use super::{
    MyServer, QUERY_TIMEOUT, QueryError, client_refused, client_spec, find_server, query,
    query_raw, text_of,
};
use crate::db::clients::{MyClients, mysql_clients};
use crate::db::pg::roles::REPORTED_ROLES;
use crate::db::process::{ChildWriter, RunError};
use crate::db::quote::{mysql_ident, mysql_text};
use crate::db::recovery::{Record, Records, complete};
use crate::db::{Refused, refuse};
use crate::jobs::JobCtx;
use crate::jobs::db_restore::PlanFiles;
use crate::jobs::restore::stopped;

pub(super) const CREATE_TIMEOUT: Duration = Duration::from_secs(120);
const DROP_TIMEOUT: Duration = Duration::from_secs(300);
const ER_DB_CREATE_EXISTS: u32 = 1007;

pub(super) fn safe_property(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `CREATE DATABASE` with the character set and collation of the snapshot;
/// only values of the allowed characters ever reach the statement.
pub(super) fn create_sql(name: &str, files: &PlanFiles<'_>) -> Result<String, Refused> {
    let ident = mysql_ident(name).map_err(|e| refuse("restore_failed", &e.to_string()))?;
    let mut sql = format!("CREATE DATABASE {ident}");
    for (key, words) in [("charset", "CHARACTER SET"), ("collation", "COLLATE")] {
        let Some(value) = files.meta.create.get(key) else {
            continue;
        };
        if !safe_property(value) {
            return Err(refuse(
                "restore_failed",
                &format!("The {key} of the snapshot has characters a schema property cannot have."),
            ));
        }
        sql.push_str(&format!(" {words} {value}"));
    }
    sql.push_str(";\n");
    Ok(sql)
}

pub(super) fn query_failed(e: QueryError, what: &str) -> Refused {
    match e {
        QueryError::Denied => e.refused(what),
        QueryError::Failed { text, .. } => refuse("db_restore_failed", &format!("{what}: {text}")),
    }
}

/// Removes the schema this job created; `Ok` means it is gone.
pub(super) async fn drop_own(
    server: &MyServer,
    clients: &MyClients,
    name: &str,
) -> Result<(), String> {
    let ident = mysql_ident(name).map_err(|e| e.to_string())?;
    let sql = format!("DROP DATABASE IF EXISTS {ident};\n");
    query(server, clients, &sql, DROP_TIMEOUT)
        .await
        .map(|_| ())
        .map_err(|e| e.text())
}

/// The server of the job and the client that fits it, after the checks that
/// every restore into a MySQL or MariaDB server makes first.
pub(super) async fn preflight(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: &PlanFiles<'_>,
) -> Result<(MyServer, MyClients), Refused> {
    let db = ctx.db();
    let server = find_server(ctx.paths(), db, &target.server_id)
        .await
        .map_err(|e| {
            e.refused((
                "db_server_not_found",
                "No MySQL or MariaDB server of this host has the identifier the restore names.",
            ))
        })?;
    let wrote_mariadb = files.meta.engine == DbEngine::Mariadb;
    if wrote_mariadb != server.mariadb {
        return Err(refuse(
            "db_engine_mismatch",
            &format!(
                "The snapshot was written by {} and the server of this host is {}; a dump is restored only into a server of the same product.",
                if wrote_mariadb { "MariaDB" } else { "MySQL" },
                if server.mariadb { "MariaDB" } else { "MySQL" },
            ),
        ));
    }
    let clients = mysql_clients(&db.clients, server.mariadb, &server.version)
        .await
        .map_err(|e| client_refused(&e))?;
    Ok((server, clients))
}

/// What a restore into a new schema has made on the server so far, and how
/// to take it away again.
struct Unwind<'a> {
    ctx: &'a JobCtx,
    server: &'a MyServer,
    clients: &'a MyClients,
    records: &'a Records,
    name: &'a str,
    facts: &'a ServerFacts,
    options: PathBuf,
    /// The temporary account, once the record names it as the job's own.
    account: Option<&'a str>,
    /// `Some(false)` while the agent has `log_bin_trust_function_creators`
    /// raised: the value to put back.
    trust_orig: Option<bool>,
}

impl Unwind<'_> {
    /// Removes the schema and the account of the job; the record goes only if
    /// both are gone. Ends the job with `message` and what was left.
    async fn refused(&self, code: &str, message: &str) -> Refused {
        let schema = drop_own(self.server, self.clients, self.name).await;
        let account = match self.account {
            Some(account) => {
                account::clean_up(
                    self.server,
                    self.clients,
                    &self.options,
                    account,
                    self.name,
                    self.trust_orig,
                    self.facts,
                )
                .await
            }
            None => {
                account::remove_options(&self.options);
                match self.trust_orig {
                    Some(false) => query(
                        self.server,
                        self.clients,
                        account::trust_off_sql(),
                        QUERY_TIMEOUT,
                    )
                    .await
                    .map(|_| ())
                    .map_err(|e| {
                        format!(
                            "log_bin_trust_function_creators could not be set back to 0 ({})",
                            e.text()
                        )
                    }),
                    _ => Ok(()),
                }
            }
        };
        let name = self.name;
        let removal = match (&schema, &account) {
            (Ok(()), Ok(())) => {
                if let Err(e) = self.records.remove(self.ctx.job_id()) {
                    tracing::warn!(job_id = self.ctx.job_id(), error = %e, "cannot remove the restore record");
                }
                format!("The unfinished schema {name} was removed.")
            }
            _ => {
                let mut text = match &schema {
                    Ok(()) => format!("The unfinished schema {name} was removed."),
                    Err(why) => {
                        format!("The unfinished schema {name} could not be removed ({why}).")
                    }
                };
                if let Err(why) = &account {
                    text.push_str(&format!(
                        " The temporary account of the restore could not be removed ({why})."
                    ));
                }
                text.push_str(" The agent keeps a record of it.");
                text
            }
        };
        if self
            .ctx
            .cancel_flag()
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let mut finished = stopped(self.ctx, JobFinished::default());
            finished.error_message = format!("{} {removal}", finished.error_message);
            return Box::new(finished);
        }
        refuse(code, &format!("{message} {removal}"))
    }
}

/// The first trigger or function of the dump, as the filter sees it, read
/// through the filter into nothing. The dump is read once more, and only
/// where a load could not be allowed to start before this is known.
pub(super) async fn dump_creates_functions(
    files: &mut PlanFiles<'_>,
    source: &str,
    name: &str,
    client: Client,
    cancel: &AtomicBool,
) -> Result<Option<String>, String> {
    let mut filter =
        RestoreFilter::new(std::io::sink(), source, name, client).map_err(|e| e.to_string())?;
    let read = files.dump.read_into(&mut filter, cancel, false).await;
    let filtered = filter.finish();
    if let Err(copy) = read {
        return Err(copy.error_message);
    }
    let report = filtered.map_err(|e| e.to_string())?;
    Ok(report
        .definers
        .iter()
        .find(|e| matches!(e.kind, Kind::Trigger | Kind::Function))
        .map(|e| {
            let name: String = e
                .name
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect();
            format!("{} {name}", e.kind.show().to_lowercase())
        }))
}

/// The tables of `schema` and their options: every type but a view, so a
/// system-versioned table or a sequence of MariaDB is read too.
pub(super) fn table_options_sql(schema: &str) -> String {
    format!(
        "SELECT TABLE_NAME, CREATE_OPTIONS FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY {} AND TABLE_TYPE <> 'VIEW';\n",
        mysql_text(schema)
    )
}

fn names_a_directory(text: &[u8]) -> bool {
    let upper = text.to_ascii_uppercase();
    [&b"DATA DIRECTORY"[..], b"INDEX DIRECTORY"]
        .iter()
        .any(|words| upper.windows(words.len()).any(|w| w == *words))
}

fn name_of(row: &[Vec<u8>]) -> String {
    row.first()
        .map(|f| {
            String::from_utf8_lossy(f)
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect()
        })
        .unwrap_or_default()
}

/// From the rows of [`table_options_sql`]: the tables whose options put
/// their files outside the data directory, and the partitioned ones, whose
/// options do not say where their partitions are.
pub(super) fn split_options(rows: &[Vec<Vec<u8>>]) -> (Vec<String>, Vec<String>) {
    let option = |row: &[Vec<u8>]| row.get(1).cloned().unwrap_or_default();
    let outside = rows
        .iter()
        .filter(|r| names_a_directory(&option(r)))
        .map(|r| name_of(r))
        .collect();
    let partitioned = rows
        .iter()
        .filter(|r| {
            option(r)
                .to_ascii_lowercase()
                .windows(11)
                .any(|w| w == b"partitioned")
        })
        .map(|r| name_of(r))
        .collect();
    (outside, partitioned)
}

pub(super) fn show_tables_sql(schema: &str, tables: &[String]) -> Result<String, String> {
    let db = mysql_ident(schema).map_err(|e| e.to_string())?;
    let mut sql = String::new();
    for table in tables {
        let table = mysql_ident(table).map_err(|e| e.to_string())?;
        sql.push_str(&format!("SHOW CREATE TABLE {db}.{table};\n"));
    }
    Ok(sql)
}

/// From the rows of `SHOW CREATE TABLE`: the tables whose text names a
/// directory, in a partition or anywhere else.
pub(super) fn shown_outside(rows: &[Vec<Vec<u8>>]) -> Vec<String> {
    rows.iter()
        .filter(|r| r.get(1).is_some_and(|text| names_a_directory(text)))
        .map(|r| name_of(r))
        .collect()
}

/// Refuses a schema the load left with a table, or a partition of one, whose
/// files are outside the data directory of the server: MariaDB lets an
/// account with the rights of the schema do that, and the filter reads the
/// dump by words, so this looks at what the server made instead.
pub(super) async fn tables_inside_datadir(
    server: &MyServer,
    clients: &MyClients,
    schema: &str,
) -> Result<(), String> {
    let rows = query(server, clients, &table_options_sql(schema), QUERY_TIMEOUT)
        .await
        .map_err(|e| format!("cannot read the tables of {schema}: {}", e.text()))?;
    let (mut outside, partitioned) = split_options(&rows);
    if !partitioned.is_empty() {
        let sql = show_tables_sql(schema, &partitioned)?;
        let rows = query(server, clients, &sql, CREATE_TIMEOUT)
            .await
            .map_err(|e| format!("cannot read the tables of {schema}: {}", e.text()))?;
        outside.extend(shown_outside(&rows));
    }
    if outside.is_empty() {
        return Ok(());
    }
    let more = outside.len().saturating_sub(10);
    outside.truncate(10);
    Err(format!(
        "the dump put the files of these tables of {schema} outside the data directory of the server (DATA DIRECTORY or INDEX DIRECTORY): {}{}",
        outside.join(", "),
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        }
    ))
}

/// What the load made, as the server shows it, judged against what the
/// filter let through; the definers the dump had are put in the definitions.
/// Runs while the account of the load still has its rights, so that a view
/// the server prints other than the filter passed it is made again by that
/// account and compared in the state it was read in. Nothing here changes
/// an object but a view, and only under the account of the load.
pub(super) async fn judge_objects(
    server: &MyServer,
    load_server: &MyServer,
    clients: &MyClients,
    name: &str,
    load: &str,
    definers: &[DefinerEntry],
) -> Result<objects::Catalog, String> {
    let views_before =
        objects::recreate_views(server, load_server, clients, name, definers).await?;
    let mut catalog = objects::read(server, clients, name, CREATE_TIMEOUT).await?;
    objects::restore_definers(&mut catalog.defs, definers, load, &views_before)?;
    Ok(catalog)
}

/// Makes the objects of the schema again, by the login of the agent, with
/// the definers `judge_objects` put in them.
async fn redefine_objects(
    server: &MyServer,
    clients: &MyClients,
    name: &str,
    catalog: &objects::Catalog,
) -> Result<(), String> {
    let sql = format!(
        "SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = BINARY {};\n",
        mysql_text(name)
    );
    let rows = query(server, clients, &sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| e.text())?;
    let collation = rows
        .first()
        .and_then(|r| r.first())
        .and_then(|f| text_of(f))
        .filter(|c| safe_property(c))
        .ok_or_else(|| "the server did not name the collation of the schema".to_string())?;
    let defs: Vec<&objects::Def> = catalog.defs.iter().collect();
    let script = objects::redefine(name, collation, &defs)?;
    query_raw(server, clients, &script, &SCRIPT_OPTIONS, CREATE_TIMEOUT)
        .await
        .map(|_| ())
        .map_err(|e| e.text())
}

pub(crate) async fn restore_new(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    let mut files = files;
    let db = ctx.db();
    let name = target.database.clone();
    let create = create_sql(&name, &files)?;
    let (server, clients) = preflight(ctx, target, &files).await?;

    let taken_sql = format!(
        "SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = BINARY {};\n",
        mysql_text(&name)
    );
    let taken = !query(&server, &clients, &taken_sql, QUERY_TIMEOUT)
        .await
        .map_err(|e| query_failed(e, "cannot look for the schema"))?
        .is_empty();
    let exists = || {
        refuse(
            "db_exists",
            &format!("A schema named {name} already exists on this server; choose another name."),
        )
    };
    if taken {
        return Err(exists());
    }
    let facts = account::facts(&server, &clients)
        .await
        .map_err(|e| query_failed(e, "cannot read the settings of the server"))?;
    if let Some(why) = account::isolation_problem(&facts) {
        return Err(refuse(
            "db_restore_isolation",
            &format!(
                "The server would give the account that loads the dump more than the schema {name}: {why}. Nothing was restored."
            ),
        ));
    }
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
        let first = dump_creates_functions(&mut files, &source, &name, client, &ctx.cancel_flag())
            .await
            .map_err(|why| {
                refuse(
                    "db_restore_failed",
                    &format!("The restore into {name} failed: {why}"),
                )
            })?;
        window = first.is_some() && !statement;
        if let Some(object) = first.filter(|_| statement) {
            return Err(refuse(
                "db_binlog_statement",
                &format!(
                    "The dump creates the {object}, and this server writes a binary log with binlog_format STATEMENT and log_bin_trust_function_creators 0, so the account that loads the dump cannot create it and the agent does not raise the flag in this mode. Set binlog_format to ROW or MIXED, or load the dump by hand (#recovery-by-hand). Nothing was restored."
                ),
            ));
        }
    }
    let acct = LoadAccount::generate().map_err(|e| refuse("db_restore_failed", &e))?;
    query(&server, &clients, &create, CREATE_TIMEOUT)
        .await
        .map_err(|e| {
            if e.code() == Some(ER_DB_CREATE_EXISTS) {
                exists()
            } else {
                query_failed(e, &format!("The schema {name} could not be created"))
            }
        })?;

    let records = Records::new(ctx.paths());
    let mut record = Record::new(
        ctx.job_id(),
        server.engine(),
        "new",
        &target.server_id,
        &name,
    );
    record.socket = Some(server.login.socket.clone());
    record.created = Some(name.clone());
    record.account = Some(acct.name.clone());
    if let Err(e) = records.write(&mut record) {
        let removed = drop_own(&server, &clients, &name).await;
        return Err(refuse(
            "db_restore_failed",
            &format!(
                "The agent cannot record the restore on this host ({e}), so it did not start it.{}",
                match removed {
                    Ok(()) => String::new(),
                    Err(why) => format!(" The empty schema {name} could not be removed: {why}"),
                }
            ),
        ));
    }
    let options = account::options_path(ctx.paths(), ctx.job_id());
    let mut unwind = Unwind {
        ctx,
        server: &server,
        clients: &clients,
        records: &records,
        name: &name,
        facts: &facts,
        options: options.clone(),
        account: Some(&acct.name),
        trust_orig: None,
    };
    if window {
        // The record names the value to put back before the server changes.
        record.trust_orig = Some(false);
        if let Err(e) = records.write(&mut record) {
            return Err(unwind
                .refused(
                    "db_restore_failed",
                    &format!("The agent cannot record the restore on this host ({e}), so it did not start it."),
                )
                .await);
        }
        unwind.trust_orig = Some(false);
        if let Err(e) = query(&server, &clients, account::trust_on_sql(), QUERY_TIMEOUT).await {
            return Err(unwind
                .refused(
                    "db_restore_failed",
                    &format!(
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
                "binary logging is on, so the agent set log_bin_trust_function_creators to 1 for the load and the re-creation of the objects of {name} and sets it back to 0 after; while it is 1, accounts without SUPER may create functions and triggers on this server."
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
    match account::create(&server, &clients, &acct, &name, &facts).await {
        Ok(()) => {}
        Err(account::CreateError::Exists) => {
            let _ = records.update(ctx.job_id(), |r| r.account = None);
            unwind.account = None;
            return Err(unwind
                .refused(
                    "db_restore_failed",
                    "The server has an account of the name the agent chose for loading the dump; the agent does not use an account it did not make.",
                )
                .await);
        }
        Err(account::CreateError::NotMade(why)) => {
            let _ = records.update(ctx.job_id(), |r| r.account = None);
            unwind.account = None;
            return Err(unwind
                .refused(
                    "db_restore_failed",
                    &format!("The account that loads the dump could not be created: {why}"),
                )
                .await);
        }
        Err(account::CreateError::Failed(why)) => {
            return Err(unwind
                .refused(
                    "db_restore_failed",
                    &format!("The account that loads the dump could not be created: {why}"),
                )
                .await);
        }
    }
    if let Err(why) = account::verify(&server, &clients, &acct, &name, &facts).await {
        return Err(unwind
            .refused(
                "db_restore_isolation",
                &format!(
                    "The account that loads the dump would have more than the schema {name} ({why})."
                ),
            )
            .await);
    }
    if let Err(e) = account::write_options(&options, &acct) {
        return Err(unwind
            .refused(
                "db_restore_failed",
                &format!("The agent cannot write the option file of the restore ({e})."),
            )
            .await);
    }
    if db.hooks.stop_after == Some("restoring") {
        return Err(refuse("agent_stopped", "Stopped by a test hook."));
    }
    if let Some((step, pause)) = db.hooks.delay_after
        && step == "db_load_started"
    {
        tokio::time::sleep(pause).await;
    }

    let loader = account::load_server(&server, options.clone(), &acct.name);
    let ended = stream_into_client(ctx, &loader, &clients, &source, &name, files).await;
    let judged = match &ended {
        Ok(report) => {
            judge_objects(
                &server,
                &loader,
                &clients,
                &name,
                &acct.name,
                &report.definers,
            )
            .await
        }
        Err(_) => Err("the dump was not loaded".to_string()),
    };
    let sealed = account::seal(&server, &clients, &acct.name, &name, &facts).await;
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
        Err(failure) => {
            let (code, message) = load_refused(&failure, &name).unwrap_or_else(|| {
                (
                    "db_restore_failed",
                    format!("The restore into {name} failed: {failure}"),
                )
            });
            return Err(unwind.refused(code, &acct.hide(&message)).await);
        }
    };
    if let Err(why) = tables_inside_datadir(&server, &clients, &name).await {
        return Err(unwind
            .refused(
                "db_restore_failed",
                &format!("The restore into {name} failed: {}", super::sentence(why)),
            )
            .await);
    }

    let not_restored = |why: String| {
        format!(
            "The objects of {name} did not get the definers the dump had: {}",
            super::sentence(acct.hide(&why))
        )
    };
    let catalog = match judged {
        Ok(catalog) => catalog,
        Err(why) => {
            return Err(unwind
                .refused("db_definer_not_restored", &not_restored(why))
                .await);
        }
    };
    let wanted = account::definers_of(&report.definers);
    let made = match account::missing_definers(&server, &clients, &wanted).await {
        Ok(missing) => account::create_locked_definers(&server, &clients, &missing, &facts).await,
        Err(why) => Err(why),
    };
    let created = match made {
        Ok(created) => created,
        Err(why) => {
            return Err(unwind
                .refused("db_definer_not_restored", &not_restored(why))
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
    if let Err(why) = redefine_objects(&server, &clients, &name, &catalog).await {
        return Err(unwind
            .refused("db_definer_not_restored", &not_restored(why))
            .await);
    }

    let removal = account::drop_if_unreferenced(&server, &clients, &acct.name, &facts).await;
    let kept = match removal {
        Ok(Removal::Dropped) => None,
        Ok(Removal::Referenced(objects)) => {
            let shown = objects.iter().take(10).cloned().collect::<Vec<_>>();
            let more = objects.len().saturating_sub(shown.len());
            return Err(unwind
                .refused(
                    "db_definer_not_restored",
                    &format!(
                        "These objects still name the account that loaded the dump as their definer: {}{}.",
                        shown.join(", "),
                        if more > 0 {
                            format!(" and {more} more")
                        } else {
                            String::new()
                        }
                    ),
                )
                .await);
        }
        Ok(Removal::Unproven) => Some(
            "the login of the agent cannot see every object of the server, so it cannot prove that no object names the account as its definer".to_string(),
        ),
        Err(why) => Some(format!("the account could not be dropped ({why})")),
    };
    if let Some(why) = kept {
        ctx.event(
            JobEventLevel::Warning,
            "db_load_account_kept",
            b"",
            "",
            &format!(
                "The account {} that loaded the dump was kept: {}. It has no privileges and is locked; drop it with DROP USER once no object names it as its definer.",
                acct.name,
                acct.hide(&why)
            ),
        );
    }

    if unwind.trust_orig.is_some() {
        match query(&server, &clients, account::trust_off_sql(), QUERY_TIMEOUT).await {
            Ok(_) => {
                unwind.trust_orig = None;
                record.trust_orig = None;
            }
            Err(e) => {
                return Err(unwind
                    .refused(
                        "db_restore_failed",
                        &format!(
                            "log_bin_trust_function_creators could not be set back to 0: {}",
                            e.text()
                        ),
                    )
                    .await);
            }
        }
    }

    // The dump went in whole. The record says so before it goes, so that an
    // agent that stops now is not taken for one that stopped in the middle
    // of the load.
    record.account = None;
    record.step = "done".to_string();
    record.outcome = Some(complete(&name));
    let marked = if db.hooks.records_fail {
        Err(std::io::Error::other(
            "a test hook made the state directory fail",
        ))
    } else {
        records.write(&mut record)
    };
    match marked {
        Ok(()) => {
            if db.hooks.stop_after == Some("restored") {
                return Err(refuse("agent_stopped", "Stopped by a test hook."));
            }
            if let Err(e) = records.remove(ctx.job_id()) {
                tracing::warn!(job_id = ctx.job_id(), error = %e, "cannot remove the restore record");
            }
        }
        Err(e) => {
            let removed = if db.hooks.records_fail {
                Err(std::io::Error::other(
                    "a test hook made the state directory fail",
                ))
            } else {
                records.remove(ctx.job_id())
            };
            if removed.is_err() {
                ctx.event(
                    JobEventLevel::Warning,
                    "db_restore_unmarked",
                    b"",
                    "",
                    &format!(
                        "The restore of {name} is complete, but the agent could not mark it on this host ({e}); delete {} by hand. While this agent runs it does not touch {name}.",
                        records.path_of(ctx.job_id()).display()
                    ),
                );
            }
        }
    }
    if !report.source_refs.is_empty() {
        let more = report
            .source_ref_total
            .saturating_sub(report.source_refs.len());
        ctx.event(
            JobEventLevel::Warning,
            "db_source_referenced",
            b"",
            "",
            &format!(
                "These objects of {name} name the source schema {source} in their bodies and read or write it when they run: {}{}.",
                report.source_refs.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            ),
        );
    }
    let disabled = report.enabled_events.len();
    if disabled > 0 {
        ctx.event(
            JobEventLevel::Info,
            "db_events_disabled",
            b"",
            "",
            &format!(
                "{disabled} event(s) of the restored schema {name} were created disabled, so the restore does not run them beside the live schema. Enable them with ALTER EVENT ... ENABLE when {name} takes over."
            ),
        );
    }
    Ok(DatabaseRestoreResult {
        database: name,
        replaced: false,
        events_disabled: u32::try_from(disabled).unwrap_or(u32::MAX),
        roles_created: created.into_iter().take(REPORTED_ROLES).collect(),
        roles_created_total: created_total,
        ..Default::default()
    })
}

/// Why a load did not end well: the text of the job, and what the client
/// said of the statement it stopped at.
#[derive(Debug)]
pub(super) struct LoadError {
    text: String,
    code: Option<u32>,
    line: Option<u64>,
    /// The object of the statement on `line`, as the filter read the dump.
    object: Option<String>,
}

impl LoadError {
    pub(super) fn plain(text: String) -> LoadError {
        LoadError {
            text,
            code: None,
            line: None,
            object: None,
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The first error line of a client that read an option file: its excerpt
/// has the fixed shape `{tool}: error {code} ({state}) at line {n}: ...`.
fn client_error(stderr: &str) -> Option<(u32, Option<u64>)> {
    let rest = &stderr[stderr.find(": error ")? + ": error ".len()..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let code = rest[..digits].parse().ok()?;
    let rest = rest[digits..].strip_prefix(" (")?;
    let rest = rest.get(6..)?;
    let line = rest.strip_prefix(" at line ").and_then(|r| {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        r[..n].parse().ok()
    });
    Some((code, line))
}

const ER_DBACCESS_DENIED: u32 = 1044;
const ER_TABLEACCESS_DENIED: u32 = 1142;
const ER_COLUMNACCESS_DENIED: u32 = 1143;
const ER_ACCESS_DENIED: u32 = 1045;
const ER_SPECIFIC_ACCESS_DENIED: u32 = 1227;
const LOGIN_REFUSED: [u32; 5] = [1045, 1698, 3118, 4151, 1226];

/// The refusal a load error stands for, as the code and the text of the job,
/// when it is one the user can act on: the dump asks for more than the
/// rights of the load account on `schema`, or that account could not log in.
pub(super) fn load_refused(err: &LoadError, schema: &str) -> Option<(&'static str, String)> {
    let code = err.code?;
    let Some(line) = err.line else {
        return LOGIN_REFUSED.contains(&code).then(|| {
            (
                "db_restore_failed",
                format!(
                    "The restore into {schema} failed: the temporary account could not log in (error {code})."
                ),
            )
        });
    };
    let at = match &err.object {
        Some(object) => format!("The statement at line {line} of the dump (looks like {object})"),
        None => format!("The statement at line {line} of the dump"),
    };
    match code {
        ER_DBACCESS_DENIED | ER_TABLEACCESS_DENIED | ER_COLUMNACCESS_DENIED => Some((
            "db_cross_schema_reference",
            format!(
                "{at} refers to a schema other than {schema} (error {code}); the restore gives the dump rights only on {schema}. Restore such a dump by hand: lode dump ... | mysql, see the guide."
            ),
        )),
        ER_ACCESS_DENIED | ER_SPECIFIC_ACCESS_DENIED => Some((
            "db_restore_failed",
            format!(
                "The restore into {schema} failed: {at} needs rights beyond the schema {schema} (error {code})."
            ),
        )),
        _ => None,
    }
}

/// Runs the client and feeds it the dump through the filter; `Ok` only if the
/// whole dump was written and ended with the line the dump client prints
/// last, and the client exited with code 0.
pub(super) async fn stream_into_client(
    ctx: &JobCtx,
    server: &MyServer,
    clients: &MyClients,
    source: &str,
    name: &str,
    files: PlanFiles<'_>,
) -> Result<FilterReport, LoadError> {
    let database = format!("--database={name}");
    let spec = client_spec(
        server,
        clients,
        &[
            "--binary-mode",
            "--default-character-set=utf8mb4",
            "--init-command=SET NAMES utf8mb4, SESSION sql_mode = ''",
            &database,
        ],
    );
    let cancel = ctx.cancel_flag();
    let mut writer = ChildWriter::spawn(&spec, cancel.clone(), None).map_err(|e| {
        LoadError::plain(format!(
            "{} cannot be started: {e}",
            clients.client.display()
        ))
    })?;
    let client = if server.mariadb {
        Client::Mariadb
    } else {
        Client::Mysql
    };
    let mut filter = RestoreFilter::new(&mut writer, source, name, client)
        .map_err(|e| LoadError::plain(e.to_string()))?;
    let copied = files.dump.copy_into(&mut filter, &cancel).await;
    let (filtered, map) = filter.finish_mapped();
    if let (Some(sql), Ok(_)) = (&ctx.db().hooks.sql_past_filter, &filtered) {
        let _ = writer.write_all(format!("\n{sql}\n").as_bytes());
    }
    let mut ended = verdict(copied, filtered, writer.finish());
    if let Err(err) = &mut ended {
        err.object = err.line.and_then(|line| map.object_at(line));
    }
    ended
}

fn verdict(
    copied: Result<u64, Refused>,
    filtered: std::io::Result<FilterReport>,
    ended: Result<(), RunError>,
) -> Result<FilterReport, LoadError> {
    let fail = |text: String, client: &RunError| {
        let said = match client {
            RunError::Exited { stderr, .. } => client_error(stderr),
            _ => None,
        };
        LoadError {
            text,
            code: said.map(|(code, _)| code),
            line: said.and_then(|(_, line)| line),
            object: None,
        }
    };
    match (copied, filtered, ended) {
        (Ok(_), Ok(report), Ok(())) if report.completed => Ok(report),
        (Ok(_), Ok(_), Ok(())) => Err(LoadError::plain(
            "The dump does not end with the line \"-- Dump completed\", so it may be cut short."
                .to_string(),
        )),
        (Err(copy), _, Err(client)) => {
            Err(fail(format!("{}: {client}", copy.error_message), &client))
        }
        (Err(copy), _, Ok(())) => Err(LoadError::plain(copy.error_message)),
        (Ok(_), Err(filter), _) => Err(LoadError::plain(filter.to_string())),
        (Ok(_), Ok(_), Err(client)) => Err(fail(client.to_string(), &client)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(completed: bool) -> FilterReport {
        FilterReport {
            completed,
            ..FilterReport::default()
        }
    }

    #[test]
    fn a_restore_goes_well_only_if_the_dump_arrived_whole_and_the_client_said_zero() {
        assert!(verdict(Ok(4), Ok(report(true)), Ok(())).is_ok());
        let why = verdict(Ok(4), Ok(report(false)), Ok(()))
            .unwrap_err()
            .to_string();
        assert!(why.contains("Dump completed"), "{why}");
        let cut = Err(refuse("db_restore_failed", "The dump has 2 bytes, not 4."));
        let why = verdict(cut, Ok(report(false)), Ok(()))
            .unwrap_err()
            .to_string();
        assert!(why.contains("2 bytes"), "{why}");
        let why = verdict(
            Ok(4),
            Ok(report(true)),
            Err(RunError::Exited {
                code: Some(1),
                stderr: "boom".into(),
            }),
        )
        .unwrap_err()
        .to_string();
        assert!(why.contains("boom"), "{why}");
    }

    fn exited(stderr: &str) -> RunError {
        RunError::Exited {
            code: Some(1),
            stderr: stderr.into(),
        }
    }

    fn loaded(stderr: &str, object: Option<&str>) -> LoadError {
        let mut err = verdict(Ok(4), Ok(report(true)), Err(exited(stderr))).unwrap_err();
        err.object = object.map(str::to_string);
        err
    }

    #[test]
    fn load_errors_are_classified() {
        let denied = loaded(
            "mysql: error 1142 (42000) at line 57: a table of another schema",
            Some("table `child`"),
        );
        let (code, text) = load_refused(&denied, "xref").unwrap();
        assert_eq!(code, "db_cross_schema_reference");
        for want in ["line 57", "looks like table `child`", "1142", "lode dump"] {
            assert!(text.contains(want), "{text}");
        }
        for number in [1143, 1044] {
            let err = loaded(&format!("mysql: error {number} (42000) at line 9: x"), None);
            let (code, text) = load_refused(&err, "xref").unwrap();
            assert_eq!(code, "db_cross_schema_reference");
            assert!(
                text.contains("line 9") && !text.contains("looks like"),
                "{text}"
            );
        }
        for number in [1045, 1698, 3118, 4151, 1226] {
            let err = loaded(&format!("mysql: error {number} (28000): x"), None);
            let (code, text) = load_refused(&err, "xref").unwrap();
            assert_eq!(code, "db_restore_failed");
            assert!(
                text.contains("the temporary account could not log in"),
                "{text}"
            );
        }
        for number in [1045, 1227] {
            let err = loaded(
                &format!("mysql: error {number} (42000) at line 12: x"),
                Some("table `t`"),
            );
            let (code, text) = load_refused(&err, "xref").unwrap();
            assert_eq!(code, "db_restore_failed");
            assert!(
                text.contains("line 12") && text.contains("table `t`") && text.contains("beyond"),
                "{text}"
            );
            assert!(!text.contains("could not log in"), "{text}");
        }
        assert!(
            load_refused(&loaded("mysql: error 1064 (42000) at line 3: x", None), "s").is_none()
        );
        let cut = verdict(Ok(4), Ok(report(false)), Ok(())).unwrap_err();
        assert!(load_refused(&cut, "s").is_none());
        let gone = verdict(Ok(4), Ok(report(true)), Err(RunError::Timeout)).unwrap_err();
        assert!(load_refused(&gone, "s").is_none());
    }

    #[test]
    fn property_values_are_names_of_a_character_set() {
        assert!(safe_property("utf8mb4_0900_ai_ci"));
        assert!(!safe_property(""));
        assert!(!safe_property("a b"));
        assert!(!safe_property("a;drop"));
        assert!(!safe_property(&"x".repeat(65)));
    }

    fn rows(lines: &[&[&str]]) -> Vec<Vec<Vec<u8>>> {
        lines
            .iter()
            .map(|l| l.iter().map(|f| f.as_bytes().to_vec()).collect())
            .collect()
    }

    #[test]
    fn a_table_outside_the_data_directory_is_found_by_its_options() {
        let (outside, partitioned) = split_options(&rows(&[
            &["a", "DATA DIRECTORY='/tmp/a/'"],
            &["b", "INDEX DIRECTORY='/tmp/b/'"],
            &["c", "partitioned"],
            &["d", ""],
            &["e", "row_format=DYNAMIC"],
            &["f\nx"],
        ]));
        assert_eq!(outside, ["a", "b"]);
        assert_eq!(partitioned, ["c"]);
        let sql = show_tables_sql("s`1", &partitioned).unwrap();
        assert_eq!(sql, "SHOW CREATE TABLE `s``1`.`c`;\n");
        let shown = shown_outside(&rows(&[
            &[
                "c",
                "CREATE TABLE `c` (\n  `id` int\n) PARTITION BY HASH (`id`)\n(PARTITION `p0` DATA DIRECTORY = '/tmp' ENGINE = InnoDB)",
            ],
            &["g", "CREATE TABLE `g` (\n  `id` int\n) ENGINE=InnoDB"],
        ]));
        assert_eq!(shown, ["c"]);
        assert!(table_options_sql("shop").contains("TABLE_SCHEMA = BINARY CONVERT(X'"));
    }

    /// The tests that need a database server in a container (`docker`).
    mod real_engine {
        use lodestore_testkit::mysql_engine::{Engine, IMAGE_MARIADB_11_4};

        use super::super::super::rows as parse_rows;
        use super::*;

        /// MariaDB lets an account with the rights of one schema put a table
        /// outside the data directory; the check after the load sees it,
        /// whatever the filter did, in a plain, a partitioned and a system-versioned table.
        #[test]
        #[ignore = "needs docker"]
        fn a_table_the_load_account_put_outside_the_data_directory_is_seen() {
            let engine = Engine::start(IMAGE_MARIADB_11_4, &[]);
            let facts = account::ServerFacts {
                mariadb: true,
                ..account::ServerFacts::default()
            };
            let schema = "dd_restoring";
            engine.sql(&format!("CREATE DATABASE {schema}"));
            let made = LoadAccount::generate().unwrap();
            let sql = account::create_sql(&made, schema, &facts).unwrap();
            let password = sql
                .split("IDENTIFIED BY '")
                .nth(1)
                .and_then(|rest| rest.split('\'').next())
                .unwrap()
                .to_string();
            engine.sql(&sql);
            let check = |engine: &Engine| {
                let read = |sql: &str| parse_rows(engine.sql(sql).as_bytes());
                let (mut outside, partitioned) = split_options(&read(&table_options_sql(schema)));
                if !partitioned.is_empty() {
                    outside.extend(shown_outside(&read(
                        &show_tables_sql(schema, &partitioned).unwrap(),
                    )));
                }
                outside
            };
            let plant = |sql: &str| {
                let out = engine.client_as(
                    &made.name,
                    &password,
                    sql.as_bytes(),
                    &[&format!("--database={schema}")],
                );
                assert!(
                    out.status.success(),
                    "{sql}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            };
            plant(
                "CREATE TABLE inside (id INT) ENGINE=InnoDB; CREATE TABLE parts (id INT) PARTITION BY HASH (id) PARTITIONS 2;",
            );
            assert!(check(&engine).is_empty());
            plant("CREATE TABLE a (id INT) ENGINE=InnoDB DATA DIRECTORY='/tmp';");
            plant(
                "CREATE TABLE p (id INT) ENGINE=InnoDB PARTITION BY HASH (id) (PARTITION p0 DATA DIRECTORY = '/tmp', PARTITION p1);",
            );
            plant(
                "CREATE TABLE v (id INT) ENGINE=InnoDB WITH SYSTEM VERSIONING DATA DIRECTORY='/tmp';",
            );
            let mut found = check(&engine);
            found.sort();
            assert_eq!(found, ["a", "p", "v"]);
        }
    }
}
