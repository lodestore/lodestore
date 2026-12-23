//! The restore of a database snapshot. The dump goes from the repository to
//! the stdin of the restore client without a file in between; the job
//! succeeds only if every byte of the dump file arrived and the client
//! exited with code 0. The engine, the source server and the database name
//! come from the manifest of the snapshot, which the agent checks itself, not
//! from the other fields of the job.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lodestore_format::db::{
    DbEngine, DbMeta, FileRole, MAX_DB_DUMP_CHUNKS, MAX_DB_SMALL_FILE, check_manifest, file_role,
};
use lodestore_format::pb::{Node, NodeType, Snapshot};
use lodestore_format::source::SourceKey;
use lodestore_proto::agent::v1::plan_item::Kind as ItemKind;
use lodestore_proto::agent::v1::{
    ChunkLoc, DatabaseKind, DatabaseRestoreResult, DatabaseTarget, JobEventLevel, JobFinished,
    JobOutcome, JobPhaseKind, RestoreSpec, RestoreStats,
};
use prost::Message;

use super::fetch::{PackAccess, PackFetcher, Span, coalesce};
use super::restore::{
    ChunkReader, PlanError, PlanSource, RestoreOptions, Stop, repo_keys, stopped, unless_cancelled,
};
use super::{JobCtx, ProgressCell};
use crate::config::AgentSettings;
use crate::db::recovery::{
    BoxFuture, REPAIR_BEFORE_JOB, Record, Repair, engine_branch, gate, open_records, pass_with,
};
use crate::db::{Refused, mysql, pg, refuse};

const MAX_MANIFEST_BYTES: usize = 64 << 10;

type PlainSpan<'s> = Pin<Box<dyn Future<Output = Result<Vec<Vec<u8>>, Stop>> + 's>>;

trait Chunks {
    fn plain_span<'s>(&'s mut self, span: &'s Span, locs: &'s [ChunkLoc]) -> PlainSpan<'s>;
}

impl<F: PackFetcher> Chunks for ChunkReader<'_, F> {
    fn plain_span<'s>(&'s mut self, span: &'s Span, locs: &'s [ChunkLoc]) -> PlainSpan<'s> {
        Box::pin(ChunkReader::plain_span(self, span, locs))
    }
}

/// The dump file of the snapshot, read from the repository as it is
/// written to the client.
pub(crate) struct DumpStream<'a> {
    node: Node,
    locs: Vec<ChunkLoc>,
    chunks: Box<dyn Chunks + 'a>,
    cell: Arc<ProgressCell>,
}

impl DumpStream<'_> {
    /// The size the snapshot records for the dump.
    pub(crate) fn size(&self) -> u64 {
        self.node.size
    }

    /// Writes the dump to `w` and returns the number of bytes, which is
    /// the size of the file; a stream that is shorter or longer, a chunk
    /// that fails its check and a write that fails are all errors.
    pub(crate) async fn copy_into(
        mut self,
        w: &mut dyn std::io::Write,
        cancel: &AtomicBool,
    ) -> Result<u64, Refused> {
        self.read_into(w, cancel, true).await
    }

    /// `copy_into` that leaves the stream readable again; only a read that
    /// `count`s moves the progress of the job.
    pub(crate) async fn read_into(
        &mut self,
        w: &mut dyn std::io::Write,
        cancel: &AtomicBool,
        count: bool,
    ) -> Result<u64, Refused> {
        let mut written = 0u64;
        for span in coalesce(&self.locs) {
            if cancel.load(Ordering::Relaxed) {
                return Err(refuse("db_restore_failed", "The restore was cancelled."));
            }
            let plains = self
                .chunks
                .plain_span(&span, &self.locs)
                .await
                .map_err(stop_refused)?;
            for plain in plains {
                w.write_all(&plain).map_err(|e| {
                    refuse(
                        "db_restore_failed",
                        &format!("The database client stopped reading the dump: {e}"),
                    )
                })?;
                written += plain.len() as u64;
                if count {
                    self.cell
                        .bytes_processed
                        .fetch_add(plain.len() as u64, Ordering::Relaxed);
                }
            }
        }
        if written != self.node.size {
            return Err(refuse(
                "db_restore_failed",
                &format!(
                    "The dump read from the repository has {written} bytes, but the snapshot records {}.",
                    self.node.size
                ),
            ));
        }
        Ok(written)
    }
}

fn stop_refused(stop: Stop) -> Refused {
    match stop {
        Stop::Abort(a) => refuse(a.code, &a.message),
        Stop::Cancelled => refuse("db_restore_failed", "The restore was cancelled."),
        Stop::Restart(why) => refuse("restore_failed", &why),
    }
}

/// What the plan of a database snapshot holds, with the manifest checked.
pub(crate) struct PlanFiles<'a> {
    pub key: SourceKey,
    pub meta: DbMeta,
    pub side: Vec<u8>,
    pub dump: DumpStream<'a>,
}

enum Walk {
    Restart(String),
    Refused(Refused),
}

impl From<Refused> for Walk {
    fn from(refused: Refused) -> Self {
        Walk::Refused(refused)
    }
}

struct Found {
    dump: Option<(Node, Vec<ChunkLoc>)>,
    side: Option<Vec<u8>>,
}

fn not_a_dump(text: &str) -> Refused {
    refuse(
        "restore_failed",
        &format!("The snapshot is not a database dump: {text}."),
    )
}

/// Takes one file of the plan: the dump is kept as locations to read while
/// it is written to the client, the small file is read at once.
async fn take_file<F: PackFetcher>(
    engine: DbEngine,
    reader: &mut ChunkReader<'_, F>,
    found: &mut Found,
    node: Node,
    locs: Vec<ChunkLoc>,
) -> Result<(), Walk> {
    if node.r#type != NodeType::File as i32 {
        return Err(not_a_dump("it holds something that is not a file").into());
    }
    if locs.iter().any(|l| l.id.len() != 32 || l.enc_len == 0) {
        return Err(refuse("restore_failed", "The plan has a malformed chunk.").into());
    }
    match file_role(engine, &node.name) {
        Some(FileRole::Dump) if found.dump.is_none() => {
            if locs.len() > MAX_DB_DUMP_CHUNKS {
                return Err(not_a_dump("the dump has more chunks than a snapshot can hold").into());
            }
            found.dump = Some((node, locs));
            Ok(())
        }
        Some(FileRole::Globals | FileRole::Grants) if found.side.is_none() => {
            if node.size > MAX_DB_SMALL_FILE as u64 {
                return Err(not_a_dump("the globals or grants file is too large").into());
            }
            let mut bytes = Vec::new();
            for span in coalesce(&locs) {
                for plain in reader
                    .plain_span(&span, &locs)
                    .await
                    .map_err(|stop| match stop {
                        Stop::Restart(why) => Walk::Restart(why),
                        other => Walk::Refused(stop_refused(other)),
                    })?
                {
                    bytes.extend_from_slice(&plain);
                    if bytes.len() > MAX_DB_SMALL_FILE {
                        return Err(not_a_dump("the globals or grants file is too large").into());
                    }
                }
            }
            if bytes.len() as u64 != node.size {
                return Err(
                    not_a_dump("the globals or grants file is not as large as recorded").into(),
                );
            }
            found.side = Some(bytes);
            Ok(())
        }
        _ => Err(not_a_dump("it holds a file that is not part of the layout").into()),
    }
}

fn decode(raw: &[u8]) -> Result<Node, Refused> {
    Node::decode(raw).map_err(|_| refuse("restore_failed", "The plan has an unreadable entry."))
}

async fn walk<P: PlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    engine: DbEngine,
    plan: &mut P,
    reader: &mut ChunkReader<'_, F>,
) -> Result<Found, Walk> {
    let cancel = ctx.cancel_flag();
    let cell = ctx.progress_cell();
    let mut found = Found {
        dump: None,
        side: None,
    };
    let mut pending: Option<(Node, Vec<ChunkLoc>)> = None;
    let mut first = true;
    loop {
        let batch = match unless_cancelled(&cancel, plan.next()).await {
            None => return Err(stopped_refused(ctx).into()),
            Some(Err(PlanError::Transport(why))) => return Err(Walk::Restart(why)),
            Some(Err(PlanError::Fatal(why))) => {
                return Err(refuse("restore_failed", &why).into());
            }
            Some(Ok(None)) => return Err(Walk::Restart("the plan ended early".into())),
            Some(Ok(Some(batch))) => batch,
        };
        if first {
            first = false;
            if let Some(totals) = &batch.totals {
                cell.files_total.store(totals.files, Ordering::Relaxed);
                cell.bytes_total.store(totals.bytes, Ordering::Relaxed);
            }
            cell.scan_done.store(true, Ordering::Relaxed);
            ctx.phase(JobPhaseKind::RestoreFiles, "");
        }
        for access in batch.packs {
            let access = PackAccess::from_proto(access)
                .map_err(|m| Walk::Refused(refuse("restore_failed", &m)))?;
            reader.insert(access);
        }
        for item in batch.items {
            match item.kind {
                Some(ItemKind::Entry(e)) => {
                    if pending.is_some() {
                        return Err(refuse("restore_failed", "The plan broke off a file.").into());
                    }
                    let node = decode(&e.node)?;
                    if e.more {
                        pending = Some((node, e.chunks));
                    } else {
                        take_file(engine, reader, &mut found, node, e.chunks).await?;
                    }
                }
                Some(ItemKind::Chunks(c)) => {
                    let Some((_, locs)) = pending.as_mut() else {
                        return Err(
                            refuse("restore_failed", "The plan sent chunks of no file.").into()
                        );
                    };
                    locs.extend(c.chunks);
                    if !c.more
                        && let Some((node, locs)) = pending.take()
                    {
                        take_file(engine, reader, &mut found, node, locs).await?;
                    }
                }
                Some(ItemKind::Enter(_) | ItemKind::Leave(_)) => {
                    return Err(not_a_dump("it has folders").into());
                }
                None => {}
            }
        }
        if batch.last {
            break;
        }
    }
    if pending.is_some() {
        return Err(refuse("restore_failed", "The plan ended in the middle of a file.").into());
    }
    Ok(found)
}

fn stopped_refused(ctx: &JobCtx) -> Refused {
    Box::new(stopped(ctx, JobFinished::default()))
}

/// The files of the snapshot, from the plan; a plan that breaks is opened
/// again after the pauses of `options`.
async fn collect_files<'a, P: PlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    plan: &mut P,
    mut reader: ChunkReader<'a, F>,
    key: SourceKey,
    meta: DbMeta,
    options: &RestoreOptions,
) -> Result<PlanFiles<'a>, Refused> {
    ctx.phase(JobPhaseKind::RestorePlan, "");
    let mut restarts = 0;
    let found = loop {
        match walk(ctx, meta.engine, plan, &mut reader).await {
            Ok(found) => break found,
            Err(Walk::Refused(refused)) => return Err(refused),
            Err(Walk::Restart(why)) => {
                let Some(&pause) = options.plan_pauses.get(restarts) else {
                    return Err(refuse(
                        "restore_failed",
                        &format!("The plan stream broke too many times: {why}"),
                    ));
                };
                restarts += 1;
                ctx.event(
                    JobEventLevel::Warning,
                    "plan_restarted",
                    b"",
                    "",
                    &format!("the plan stream broke ({why}); opening it again"),
                );
                let flag = ctx.cancel_flag();
                if unless_cancelled(&flag, tokio::time::sleep(pause))
                    .await
                    .is_none()
                {
                    return Err(stopped_refused(ctx));
                }
                match plan.reopen().await {
                    Ok(()) => {}
                    Err(PlanError::Transport(why)) => {
                        // Counts as another break of the same plan.
                        ctx.event(JobEventLevel::Warning, "plan_restarted", b"", "", &why);
                    }
                    Err(PlanError::Fatal(why)) => return Err(refuse("restore_failed", &why)),
                }
            }
        }
    };
    let (Some((node, locs)), Some(side)) = (found.dump, found.side) else {
        return Err(not_a_dump("it does not hold both files of the layout"));
    };
    Ok(PlanFiles {
        key,
        meta,
        side,
        dump: DumpStream {
            node,
            locs,
            cell: ctx.progress_cell(),
            chunks: Box::new(reader),
        },
    })
}

/// The engine, the source and the database of the snapshot, from its
/// manifest; the other fields of the job may only agree with it.
fn manifest_of(target: &DatabaseTarget) -> Result<(SourceKey, DbMeta), Refused> {
    let bad = |text: &str| refuse("restore_failed", text);
    if target.manifest.is_empty() || target.manifest.len() > MAX_MANIFEST_BYTES {
        return Err(bad("The job carries no usable manifest of the snapshot."));
    }
    let snapshot = Snapshot::decode(target.manifest.as_slice())
        .map_err(|_| bad("The manifest of the snapshot cannot be read."))?;
    let (key, meta) = check_manifest(&snapshot)
        .map_err(|e| bad(&format!("The snapshot is not a database dump: {e}.")))?;
    if target.source_engine != meta.engine.as_str() {
        return Err(bad(&format!(
            "The job says the snapshot was written by {}, but its manifest says {}.",
            target.source_engine,
            meta.engine.as_str()
        )));
    }
    let kind_ok = match DatabaseKind::try_from(target.kind) {
        Ok(DatabaseKind::Postgres) => meta.engine == DbEngine::Postgres,
        Ok(DatabaseKind::Mysql) => meta.engine != DbEngine::Postgres,
        _ => false,
    };
    if !kind_ok {
        return Err(bad("The job's server kind does not fit the snapshot."));
    }
    Ok((key, meta))
}

pub(crate) async fn run<P: PlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    spec: &RestoreSpec,
    target: &DatabaseTarget,
    plan: &mut P,
    fetch: &F,
    options: &RestoreOptions,
) -> JobFinished {
    let branch = engine_branch(ctx.paths().clone(), ctx.db().clone());
    match restore(ctx, spec, target, plan, fetch, options, &branch).await {
        Ok((result, bytes)) => JobFinished {
            outcome: JobOutcome::Succeeded as i32,
            restore: Some(RestoreStats {
                files: 2,
                bytes,
                database: Some(result),
                ..Default::default()
            }),
            ..Default::default()
        },
        Err(refused) => *refused,
    }
}

async fn restore<P: PlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    spec: &RestoreSpec,
    target: &DatabaseTarget,
    plan: &mut P,
    fetch: &F,
    options: &RestoreOptions,
    branch: &(dyn Fn(Record) -> BoxFuture<Repair> + Sync),
) -> Result<(DatabaseRestoreResult, u64), Refused> {
    if !spec.destination.is_empty() || spec.in_place {
        return Err(refuse(
            "restore_failed",
            "A database restore takes neither a destination nor a files restore in place.",
        ));
    }
    if target.in_place && !AgentSettings::load(ctx.paths()).restore.allow_db_in_place {
        return Err(refuse(
            "db_in_place_disabled",
            "Replacing a database is turned off on this host; set restore.allow_db_in_place: true in agent.yaml.",
        ));
    }
    let (key, meta) = manifest_of(target)?;
    let (repo_id, k_id) = repo_keys(spec).map_err(|a| refuse(a.code, &a.message))?;

    pass_with(
        ctx.paths(),
        REPAIR_BEFORE_JOB,
        Some(ctx.job_id()),
        &|id| ctx.job_state(id),
        branch,
    )
    .await;
    let names = [target.database.as_str(), meta.database.as_str()];
    if let Some(refused) = gate(&open_records(ctx.paths()), &target.server_id, &names) {
        return Err(refused);
    }

    let reader = ChunkReader::new(
        fetch,
        ctx.cancel_flag(),
        ctx.progress_cell(),
        repo_id,
        &k_id,
    );
    let files = collect_files(ctx, plan, reader, key, meta, options).await?;
    let bytes = files.dump.size();
    let engine = files.meta.engine;
    let result = match (engine, target.in_place) {
        (DbEngine::Postgres, false) => pg::restore::restore_new(ctx, target, files).await?,
        (DbEngine::Postgres, true) => pg::restore::replace(ctx, target, files).await?,
        (DbEngine::Mysql | DbEngine::Mariadb, _) => mysql::restore(ctx, target, files).await?,
    };
    Ok((result, bytes))
}

pub(crate) struct DerivedNames {
    pub temp: String,
    pub before: String,
}

/// `{db}_restoring_{date}` and `{db}_before_restore_{date}`, with `_2` to
/// `_9` when either is taken; names that do not fit `max_bytes` or are all
/// taken are refused.
pub(crate) fn derived_names(
    db: &str,
    (year, month, day): (i32, u32, u32),
    max_bytes: usize,
    taken: &dyn Fn(&str) -> bool,
) -> Result<DerivedNames, Refused> {
    let date = format!("{year:04}_{month:02}_{day:02}");
    let base = (
        format!("{db}_restoring_{date}"),
        format!("{db}_before_restore_{date}"),
    );
    let fits = |name: &str| name.len() <= max_bytes;
    let mut tried = std::iter::once(base.clone())
        .chain((2..=9).map(|n| (format!("{}_{n}", base.0), format!("{}_{n}", base.1))));
    let mut too_long = false;
    for (temp, before) in tried.by_ref() {
        if !(fits(&temp) && fits(&before)) {
            too_long = true;
            break;
        }
        if !taken(&temp) && !taken(&before) {
            return Ok(DerivedNames { temp, before });
        }
    }
    if too_long {
        return Err(refuse(
            "db_name_too_long",
            &format!(
                "The names this restore derives from {db} do not fit in {max_bytes} bytes; use a shorter database name."
            ),
        ));
    }
    Err(refuse(
        "db_exists",
        &format!("The names this restore derives from {db} are all taken on this server."),
    ))
}

/// Today in UTC as year, month and day.
pub(crate) fn today_utc() -> (i32, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    civil_from_days(i64::try_from(secs / 86_400).unwrap_or(0))
}

/// Howard Hinnant's days-to-civil conversion.
pub(super) fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = i32::try_from(yoe + era * 400 + i64::from(month <= 2)).unwrap_or(1970);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    use lodestore_format::db::GlobalsMode;
    use lodestore_format::source::encode;
    use lodestore_proto::agent::v1::RestorePlanBatch;

    use super::*;
    use crate::db::DbJobs;
    use crate::db::recovery::{BoxFuture, Record, Records, Repair};
    use crate::db::testing::tempdir;
    use crate::jobs::fetch::{FetchError, PackAccess};
    use crate::jobs::restore::PlanError;

    fn names(taken: &[&str]) -> impl Fn(&str) -> bool + use<> {
        let taken: Vec<String> = taken.iter().map(ToString::to_string).collect();
        move |name| taken.iter().any(|t| t == name)
    }

    #[test]
    fn derived_names_are_dated_and_numbered() {
        let day = (2026, 12, 2);
        let free = names(&[]);
        let n = derived_names("orders", day, 63, &free).ok().unwrap();
        assert_eq!(n.temp, "orders_restoring_2026_12_02");
        assert_eq!(n.before, "orders_before_restore_2026_12_02");

        let taken = names(&["orders_before_restore_2026_12_02"]);
        let n = derived_names("orders", day, 63, &taken).ok().unwrap();
        assert_eq!(n.temp, "orders_restoring_2026_12_02_2");
        assert_eq!(n.before, "orders_before_restore_2026_12_02_2");

        let all: Vec<String> = (2..=9)
            .map(|n| format!("orders_restoring_2026_12_02_{n}"))
            .chain(["orders_restoring_2026_12_02".to_string()])
            .collect();
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        let err = derived_names("orders", day, 63, &names(&refs))
            .err()
            .unwrap();
        assert_eq!(err.error_code, "db_exists");

        let long = "x".repeat(60);
        let err = derived_names(&long, day, 63, &free).err().unwrap();
        assert_eq!(err.error_code, "db_name_too_long");
        let edge = "y".repeat(63 - "_before_restore_2026_12_02".len());
        assert!(derived_names(&edge, day, 63, &free).is_ok());
        let taken_edge = names(&[&format!("{edge}_restoring_2026_12_02")]);
        let err = derived_names(&edge, day, 63, &taken_edge).err().unwrap();
        assert_eq!(err.error_code, "db_name_too_long");
    }

    #[test]
    fn civil_days_match_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_424), (2025, 12, 2));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    static NEXT_JOB: AtomicUsize = AtomicUsize::new(1);

    struct CountingPlan(Arc<AtomicUsize>);

    impl PlanSource for CountingPlan {
        async fn next(&mut self) -> Result<Option<RestorePlanBatch>, PlanError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(PlanError::Fatal("not expected".into()))
        }

        async fn reopen(&mut self) -> Result<(), PlanError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct NoFetch;

    impl PackFetcher for NoFetch {
        async fn fetch(&self, _: &PackAccess, _: u64, _: u64) -> Result<Vec<u8>, FetchError> {
            Err(FetchError::Failed("not expected".into()))
        }

        async fn refresh(&self, _: &[u32]) -> Result<Vec<PackAccess>, FetchError> {
            Err(FetchError::Failed("not expected".into()))
        }
    }

    fn meta(engine: DbEngine) -> DbMeta {
        DbMeta {
            engine,
            database: "shop".into(),
            server_version: "16.4".into(),
            port: 0,
            client_tool: "pg_dump".into(),
            client_version: "16.4".into(),
            db_size: 1,
            create: BTreeMap::new(),
            globals: Some(GlobalsMode::Full),
            binlog: None,
            nontx: None,
            owner: None,
            public_privs: None,
            db_extra: Vec::new(),
        }
    }

    fn manifest(meta: &DbMeta) -> Vec<u8> {
        let key = SourceKey::postgres(7_301_234_567_890_123_456, 16384).unwrap();
        let snapshot = Snapshot {
            paths: vec![b"/database.dump".to_vec(), b"/globals.sql".to_vec()],
            source: encode(&key, &meta.to_meta().unwrap()).unwrap(),
            ..Default::default()
        };
        snapshot.encode_to_vec()
    }

    fn target(manifest: Vec<u8>, engine: &str) -> DatabaseTarget {
        DatabaseTarget {
            database: "shop_copy".into(),
            kind: DatabaseKind::Postgres as i32,
            server_id: "7301234567890123456".into(),
            source_engine: engine.into(),
            manifest,
            ..Default::default()
        }
    }

    fn spec() -> RestoreSpec {
        RestoreSpec {
            snapshot_id: "s".into(),
            source_repo_id: vec![1; 16],
            k_id: vec![2; 32],
            ..Default::default()
        }
    }

    async fn run_with(
        dir: &std::path::Path,
        spec: RestoreSpec,
        target: DatabaseTarget,
    ) -> (JobFinished, usize) {
        let paths = crate::Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        };
        let id = format!("job-{}", NEXT_JOB.fetch_add(1, Ordering::SeqCst));
        let (_hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), &id);
        let asked = Arc::new(AtomicUsize::new(0));
        let mut plan = CountingPlan(Arc::clone(&asked));
        let finished = run(
            &ctx,
            &spec,
            &target,
            &mut plan,
            &NoFetch,
            &RestoreOptions {
                plan_pauses: Vec::new(),
                ..Default::default()
            },
        )
        .await;
        (finished, asked.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn db_restore_rejects_destination() {
        let (_tmp, dir) = tempdir();
        let good = target(manifest(&meta(DbEngine::Postgres)), "postgres");
        let with_destination = RestoreSpec {
            destination: "/tmp/x".into(),
            ..spec()
        };
        let (done, asked) = run_with(&dir, with_destination, good.clone()).await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32);
        assert_eq!(done.error_code, "restore_failed");
        assert_eq!(asked, 0);
        let in_place = RestoreSpec {
            in_place: true,
            ..spec()
        };
        let (done, asked) = run_with(&dir, in_place, good).await;
        assert_eq!(done.error_code, "restore_failed");
        assert_eq!(asked, 0);
    }

    #[tokio::test]
    async fn db_restore_in_place_disabled_before_anything() {
        let (_tmp, dir) = tempdir();
        let mut replace = target(manifest(&meta(DbEngine::Postgres)), "postgres");
        replace.in_place = true;
        replace.database = "shop".into();
        let (done, asked) = run_with(&dir, spec(), replace.clone()).await;
        assert_eq!(done.error_code, "db_in_place_disabled");
        assert_eq!(asked, 0, "the plan was not asked for");
        assert!(!dir.join("var/db-restore").exists());

        // Without a manifest the flag still answers first.
        replace.manifest.clear();
        let (done, _) = run_with(&dir, spec(), replace).await;
        assert_eq!(done.error_code, "db_in_place_disabled");
    }

    #[tokio::test]
    async fn db_restore_engine_must_match_manifest() {
        let (_tmp, dir) = tempdir();
        let bytes = manifest(&meta(DbEngine::Postgres));
        let (done, asked) = run_with(&dir, spec(), target(bytes.clone(), "mysql")).await;
        assert_eq!(done.error_code, "restore_failed");
        assert!(
            done.error_message.contains("manifest says postgres"),
            "{done:?}"
        );
        assert_eq!(asked, 0);

        let mut kind = target(bytes, "postgres");
        kind.kind = DatabaseKind::Mysql as i32;
        let (done, _) = run_with(&dir, spec(), kind).await;
        assert_eq!(done.error_code, "restore_failed");

        for broken in [Vec::new(), b"not a snapshot".to_vec(), vec![0xff; 8]] {
            let (done, asked) = run_with(&dir, spec(), target(broken, "postgres")).await;
            assert_eq!(done.error_code, "restore_failed");
            assert_eq!(asked, 0);
        }
        let wrong_paths = Snapshot {
            paths: vec![b"/other".to_vec()],
            ..Snapshot::decode(manifest(&meta(DbEngine::Postgres)).as_slice()).unwrap()
        };
        let (done, _) = run_with(
            &dir,
            spec(),
            target(wrong_paths.encode_to_vec(), "postgres"),
        )
        .await;
        assert_eq!(done.error_code, "restore_failed");
    }

    struct Fake(Vec<Vec<u8>>);

    impl Chunks for Fake {
        fn plain_span<'s>(&'s mut self, span: &'s Span, _: &'s [ChunkLoc]) -> PlainSpan<'s> {
            let plains = self.0[span.chunks.clone()].to_vec();
            Box::pin(async move { Ok(plains) })
        }
    }

    fn stream(chunks: &[&[u8]], size: u64) -> DumpStream<'static> {
        let locs = (0..chunks.len())
            .map(|i| ChunkLoc {
                pack: 0,
                offset: u32::try_from(i * 100).unwrap(),
                enc_len: 50,
                ulen: 10,
                id: vec![0; 32],
            })
            .collect();
        DumpStream {
            node: Node {
                name: b"database.dump".to_vec(),
                size,
                ..Default::default()
            },
            locs,
            chunks: Box::new(Fake(chunks.iter().map(|c| c.to_vec()).collect())),
            cell: Arc::default(),
        }
    }

    #[tokio::test]
    async fn read_into_reads_twice() {
        let never = AtomicBool::new(false);
        let mut dump = stream(&[b"hello ", b"world"], 11);
        let (mut first, mut second) = (Vec::new(), Vec::new());
        dump.read_into(&mut first, &never, false)
            .await
            .ok()
            .unwrap();
        assert_eq!(dump.cell.bytes_processed.load(Ordering::Relaxed), 0);
        dump.read_into(&mut second, &never, true)
            .await
            .ok()
            .unwrap();
        assert_eq!(
            (first.as_slice(), second.as_slice()),
            (b"hello world".as_slice(), b"hello world".as_slice())
        );
        assert_eq!(dump.cell.bytes_processed.load(Ordering::Relaxed), 11);
    }

    struct Broken;

    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn copy_into_counts_bytes() {
        let never = AtomicBool::new(false);
        let mut out = Vec::new();
        let n = stream(&[b"hello ", b"world"], 11)
            .copy_into(&mut out, &never)
            .await
            .ok()
            .unwrap();
        assert_eq!((n, out.as_slice()), (11, b"hello world".as_slice()));

        // The last chunk is missing: shorter than the file.
        let short = stream(&[b"hello "], 11)
            .copy_into(&mut Vec::new(), &never)
            .await
            .err()
            .unwrap();
        assert_eq!(short.error_code, "db_restore_failed");
        assert!(short.error_message.contains("6 bytes"), "{short:?}");

        // More than the file records.
        let long = stream(&[b"hello ", b"world!"], 11)
            .copy_into(&mut Vec::new(), &never)
            .await
            .err()
            .unwrap();
        assert_eq!(long.error_code, "db_restore_failed");

        let pipe = stream(&[b"hello "], 6)
            .copy_into(&mut Broken, &never)
            .await
            .err()
            .unwrap();
        assert_eq!(pipe.error_code, "db_restore_failed");

        let stopped = AtomicBool::new(true);
        let cancelled = stream(&[b"hello "], 6)
            .copy_into(&mut Vec::new(), &stopped)
            .await
            .err()
            .unwrap();
        assert_eq!(cancelled.error_code, "db_restore_failed");
    }

    fn pending_branch(_: Record) -> BoxFuture<Repair> {
        Box::pin(async { Repair::Pending("connection refused".into()) })
    }

    async fn gated(records: Vec<Record>) -> (JobFinished, usize) {
        let (_tmp, dir) = tempdir();
        let paths = crate::Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        };
        for mut record in records {
            Records::new(&paths).write(&mut record).unwrap();
        }
        let (_hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), "job-1");
        let asked = Arc::new(AtomicUsize::new(0));
        let mut plan = CountingPlan(Arc::clone(&asked));
        let result = restore(
            &ctx,
            &spec(),
            &target(manifest(&meta(DbEngine::Postgres)), "postgres"),
            &mut plan,
            &NoFetch,
            &RestoreOptions {
                plan_pauses: Vec::new(),
                ..Default::default()
            },
            &pending_branch,
        )
        .await;
        (*result.err().unwrap(), asked.load(Ordering::SeqCst))
    }

    fn old_record(server: &str) -> Record {
        let mut record = Record::new("old-job", "postgres", "replace", server, "shop");
        record.step = "closed".into();
        record
    }

    #[tokio::test]
    async fn db_job_repairs_first_then_gates() {
        let server = "7301234567890123456";
        let (done, asked) = gated(vec![old_record(server)]).await;
        assert_eq!(done.error_code, "db_restore_pending", "{done:?}");
        assert!(done.error_message.contains("old-job.json"));
        assert_eq!(asked, 0, "the plan was not asked for");

        let mut by_temp = old_record(server);
        by_temp.database = "other".into();
        by_temp.temp = Some("shop_copy".into());
        let (done, asked) = gated(vec![by_temp]).await;
        assert_eq!(done.error_code, "db_restore_pending");
        assert_eq!(asked, 0);

        let outcome = crate::db::recovery::Outcome {
            code: "agent_restarted".into(),
            message: "done".into(),
            replaced: false,
        };
        let mut kept = old_record(server);
        kept.keep = true;
        kept.outcome = Some(outcome.clone());
        let (done, asked) = gated(vec![kept]).await;
        assert_eq!(done.error_code, "db_restore_pending");
        assert_eq!(asked, 0);

        let mut finished = old_record(server);
        finished.outcome = Some(outcome);
        let (done, asked) = gated(vec![finished]).await;
        assert_ne!(done.error_code, "db_restore_pending", "{done:?}");
        assert!(asked > 0);

        let (done, asked) = gated(vec![old_record("1")]).await;
        assert_ne!(done.error_code, "db_restore_pending", "{done:?}");
        assert!(asked > 0);
    }
}
