//! Point-in-time restore of a PostgreSQL cluster on this host.

pub mod config;
pub mod launch;
pub mod layout;
pub mod prove;
pub mod record;

use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use lodestore_format::fs::restore::SpaceReserve;
use lodestore_format::pg_physical::Lsn;
use lodestore_proto::agent::v1::{
    JobEventLevel, JobFinished, JobOutcome, JobPhaseKind, PgPitrResult, PgPitrState, PgPitrTarget,
    PgPitrTargetKind, RestoreSpec, RestoreStats,
};
use tokio_util::sync::CancellationToken;

use self::config::{argv_settings, settings};
use self::launch::{Cluster, Launch, StartError, Systemd, probe, unit_name, unused};
use self::layout::{
    FIRST_PORT, Host, NOT_ALLOWED, PitrDir, Place, choose_port, control_data, finish_layout,
    lay_out, preflight, seal, source_port,
};
use self::prove::{LogState, Seen, Verdict, judge, log_tail, wal_end};
use self::record::{PitrRecord, PitrRecords, Proved, RECORD_VERSION, Unusable};
use crate::Paths;
use crate::config::AgentSettings;
use crate::db::clients::PgClients;
use crate::db::credentials::PgAuth;
use crate::db::pg::{PgLogin, login_refused, psql_spec};
use crate::db::process::run_buffered;
use crate::db::{Refused, refuse};
use crate::jobs::db_restore::civil_from_days;
use crate::jobs::fetch::PackFetcher;
use crate::jobs::restore::{PlanSource, RestoreOptions, stopped, unless_cancelled};
use crate::jobs::{JobCtx, now_ms};

const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Settings of the source, its roles and its databases that would refuse or
/// break off the question; options of a connection win over all of them. Hot
/// standby has no serializable transactions.
const OWN_SESSION: &str =
    r" -c default_transaction_isolation=read\ committed -c statement_timeout=0";
/// How much of the log one step reads, and how much of it is kept for the tail.
const LOG_STEP: usize = 1 << 20;
/// How many steps are read before something else has its turn, and how many
/// from the end of the log once the copy has stopped. The copy can give its log
/// any length without writing it.
const LOG_STEPS: u64 = 64;
const LOG_KEPT: usize = 64 << 10;
/// What replay may write between two checks of the free space: the copy is
/// stopped this far above the reserve, so that the reserve itself stays free.
pub const SPACE_HEADROOM: u64 = 512 << 20;
// shortcut: what replay writes between two checks has to fit into the
// headroom, about 2 GB/s; a quota on the folder would be the hard limit.
const SPACE_POLL: Duration = Duration::from_millis(100);
/// How often a copy that would not stop is tried again.
pub(crate) const STOP_RETRY: Duration = Duration::from_secs(60);

/// How a point-in-time restore is run beyond what the spec says.
#[derive(Debug, Clone)]
pub struct PitrOptions {
    /// How often the copy is asked and the free space measured.
    pub poll: Duration,
    /// How long replay may stand still before the target.
    pub stall: Duration,
    /// The same after recovery stopped: the checkpoint that ends it is slow
    /// on a slow disk.
    pub finish: Duration,
    pub reserve: SpaceReserve,
    pub first_port: u16,
    pub systemd: Systemd,
}

impl Default for PitrOptions {
    fn default() -> Self {
        PitrOptions {
            poll: Duration::from_secs(1),
            stall: Duration::from_secs(600),
            finish: Duration::from_secs(1800),
            reserve: SpaceReserve::DEFAULT,
            first_port: FIRST_PORT,
            systemd: Systemd::default(),
        }
    }
}

/// Restores the cluster, starts it, and succeeds only once it has proved that
/// it reached the target.
pub(crate) async fn run<P: PlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    spec: &RestoreSpec,
    target: &PgPitrTarget,
    plan: &mut P,
    fetch: &F,
    options: &RestoreOptions,
) -> JobFinished {
    if !spec.destination.is_empty() || spec.in_place {
        return *refuse(
            "restore_failed",
            "A point-in-time restore takes neither a destination nor a files restore in place.",
        );
    }
    let o = &options.pitr;
    // The defaults would allow what a file that cannot be read may forbid.
    let settings = match AgentSettings::try_load(ctx.paths()) {
        Ok(settings) => settings,
        Err(why) => {
            return *refuse(
                NOT_ALLOWED,
                &format!(
                    "The settings file {} of the agent cannot be used: {why}. It may forbid the \
                     restore of a cluster, so none is made until the file is corrected or removed.",
                    ctx.paths().agent_yaml().display()
                ),
            );
        }
    };
    let mut taken: Vec<u16> = settings.databases.postgres.iter().map(|c| c.port).collect();
    taken.extend(
        ctx.sources()
            .iter()
            .flat_map(|facts| &facts.databases)
            .filter_map(|server| u16::try_from(server.port).ok()),
    );
    let host = Host {
        systemd: &o.systemd,
        roots: &settings.restore.pitr_roots(),
        state_dir: &ctx.paths().state_dir,
        taken_ports: &taken,
        first_port: o.first_port,
        clients: &ctx.db().clients,
        account: &ctx.db().discovery.pg_user,
    };
    let mut place = match preflight(target, &host).await {
        Ok(place) => place,
        Err(refused) => return *refused,
    };
    let mut result = PgPitrResult {
        directory: place.dir.display().to_string(),
        port: place.port.into(),
        timeline: target.timeline,
        state: PgPitrState::NotStarted as i32,
        ..Default::default()
    };
    let job = Job {
        ctx,
        spec,
        target,
        options,
        settings: &settings,
        taken: &taken,
    };
    let mut done = match job.restore(&mut place, &mut result, plan, fetch).await {
        Ok(done) => done,
        Err(done) => *done,
    };
    done.restore.get_or_insert_default().pitr = Some(result);
    done
}

/// The report of a job the agent did not live to end. `stopped`: systemd said
/// the unit had ended. A copy that had proved its target makes a success;
/// without that knowledge no copy is called stopped.
pub(crate) fn finished_for(record: &PitrRecord, stopped: bool, seq: u64) -> JobFinished {
    let mut result = PgPitrResult {
        directory: record.dir.display().to_string(),
        port: record.port.into(),
        state: PgPitrState::Running as i32,
        ..Default::default()
    };
    let mut done = JobFinished {
        finished_at_ms: now_ms(),
        last_event_seq: seq,
        ..Default::default()
    };
    if let Some(proved) = &record.proved {
        result.reached_lsn = proved.reached_lsn.clone();
        result.reached_time = proved.reached_time.clone();
        result.timeline = proved.timeline;
        result.state = proved.state;
        done.outcome = JobOutcome::Succeeded as i32;
    } else {
        done.outcome = JobOutcome::Interrupted as i32;
        done.error_code = "agent_restarted".into();
        done.error_message = "the agent stopped while the job was running".into();
    }
    if stopped {
        result.state = PgPitrState::Stopped as i32;
    }
    done.restore = Some(RestoreStats {
        pitr: Some(result),
        ..Default::default()
    });
    done
}

/// What is left of a record once the report of its job is stored: nothing,
/// unless the copy may still run and has to be stopped.
pub(crate) fn settle(paths: &Paths, job_id: &str, finished: &JobFinished) {
    let records = PitrRecords::new(paths);
    let mut record = match records.look(job_id) {
        Ok(record) => record,
        Err(Unusable::Missing) => return,
        Err(_) => match PitrRecord::of_unit(job_id) {
            Some(record) => record,
            None => return,
        },
    };
    let result = finished.restore.as_ref().and_then(|r| r.pitr.as_ref());
    let done = match result {
        Some(result) => result.state() != PgPitrState::Running,
        // A job that broke off says nothing about its copy.
        None => record.proved.is_some(),
    };
    let saved = if done {
        records.remove(job_id)
    } else {
        record.reported = true;
        records.write(&record)
    };
    if let Err(e) = saved {
        tracing::warn!(job_id, error = %e, "cannot update the record of a restored cluster");
    }
}

/// Tries again to stop the copies a report left running, and forgets each once
/// systemd says nothing of it runs.
pub async fn keep_stopping(paths: Paths, shutdown: CancellationToken, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        let records = PitrRecords::new(&paths);
        for record in records.load_all().into_iter().filter(|r| r.reported) {
            let stopped = record.cluster(&Systemd::default()).stop().await;
            if let Err(e) = stopped.and_then(|()| {
                records
                    .remove(&record.job_id)
                    .map_err(|e| format!("cannot remove its record: {e}"))
            }) {
                tracing::warn!(unit = %record.unit, error = %e, "cannot stop the restored cluster; trying again");
            }
        }
    }
}

struct Job<'a> {
    ctx: &'a JobCtx,
    spec: &'a RestoreSpec,
    target: &'a PgPitrTarget,
    options: &'a RestoreOptions,
    settings: &'a AgentSettings,
    taken: &'a [u16],
}

impl Job<'_> {
    /// Ends the job before its next step once it was told to.
    fn go_on(&self, done: &JobFinished) -> Result<(), Refused> {
        if self.ctx.cancel_flag().load(Ordering::Relaxed) {
            return Err(Box::new(stopped(self.ctx, done.clone())));
        }
        Ok(())
    }

    /// Everything from the folder on; `result` says how far it got.
    async fn restore<P: PlanSource, F: PackFetcher>(
        &self,
        place: &mut Place,
        result: &mut PgPitrResult,
        plan: &mut P,
        fetch: &F,
    ) -> Result<JobFinished, Refused> {
        let (ctx, target, o) = (self.ctx, self.target, &self.options.pitr);
        let unit = unit_name(ctx.job_id())
            .ok_or_else(|| refuse("restore_failed", "The job id cannot name a unit."))?;
        let dir = PitrDir::create(&place.dir, &place.account)?;
        let mut launch = Launch {
            unit,
            dir: place.dir.clone(),
            bin_dir: place.bin.clone(),
            account: place.account.name.clone(),
            hidden: ctx.paths().state_dir.clone(),
            settings: vec![("port".into(), place.port.to_string())],
            systemd: o.systemd.clone(),
        };
        // A host that cannot keep the copy inside its folder is told before
        // the first byte is downloaded.
        probe(&launch).await.map_err(start_refused)?;

        let done = lay_out(ctx, self.spec, &dir, o.reserve, plan, fetch, self.options).await?;
        self.go_on(&done)?;
        for warning in finish_layout(&dir, place)? {
            ctx.event(
                JobEventLevel::Warning,
                "pitr_config_incomplete",
                b"",
                "",
                &warning,
            );
        }
        let control = control_data(place).await?;
        let wal_end = match target.kind() {
            PgPitrTargetKind::Latest => Some(self.end_of_archive(place).await?),
            _ => None,
        };
        let source_port = source_port(&dir);
        place.port = choose_port(target.port, o.first_port, self.taken)?;
        result.port = place.port.into();
        let all = settings(target, place, &control);
        // The last writes of root into the folder.
        seal(&dir, place, &all)?;
        self.go_on(&done)?;
        unused(&launch.unit, &o.systemd)
            .await
            .map_err(start_refused)?;
        let records = PitrRecords::new(ctx.paths());
        let mut record = PitrRecord {
            v: RECORD_VERSION,
            job_id: ctx.job_id().to_string(),
            unit: launch.unit.clone(),
            dir: place.dir.clone(),
            port: place.port,
            proved: None,
            reported: false,
        };
        records.write(&record).map_err(|e| {
            refuse(
                "pitr_start_failed",
                &format!("The cluster cannot be recorded, so it is not started: {e}."),
            )
        })?;
        launch.settings = argv_settings(&all, target.kind());

        ctx.phase(JobPhaseKind::PgReplay, "");
        let mut watch = Watch::new(
            &dir,
            Cluster {
                unit: launch.unit.clone(),
                dir: launch.dir.clone(),
                systemd: launch.systemd.clone(),
            },
            self.logins(place, source_port),
            PgClients {
                dir: place.bin.clone(),
                major: target.major,
                version: String::new(),
            },
            source_port,
        );
        let cancel = ctx.cancel_flag();
        match unless_cancelled(&cancel, Cluster::start(&launch)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                // The second probe refused before `postgres` was started.
                if e.code == "pitr_start_failed" {
                    watch.stop(result).await;
                }
                return Err(failed(done, e.code, e.message));
            }
            // Told to end while starting: it may have started all the same.
            None => {
                watch.stop(result).await;
                return Err(Box::new(stopped(ctx, done)));
            }
        }

        let verdict = unless_cancelled(&cancel, async {
            tokio::select! {
                biased;
                full = watch_space(&dir, o) => Err(("pitr_no_space", full)),
                verdict = watch.wait(target, wal_end, o) => verdict,
            }
        })
        .await;
        let Some(verdict) = verdict else {
            watch.stop(result).await;
            return Err(Box::new(stopped(ctx, done)));
        };
        match verdict {
            // From here on a cancel changes nothing.
            Ok((state, lsn)) => {
                result.state = state as i32;
                watch.describe(result);
                result.reached_lsn = lsn.to_string();
                record.proved = Some(Proved {
                    reached_lsn: result.reached_lsn.clone(),
                    reached_time: result.reached_time.clone(),
                    timeline: result.timeline,
                    state: result.state,
                });
                if let Err(e) = records.write(&record) {
                    tracing::warn!(error = %e, "cannot record that the restored cluster reached its target");
                }
                Ok(done)
            }
            Err((code, message)) => {
                if code == "pitr_no_space" {
                    watch.cluster.kill().await;
                }
                watch.stop(result).await;
                Err(failed(done, code, message))
            }
        }
    }

    /// Where the last WAL file of the plan ends: a restore to the latest
    /// position has to replay that far.
    async fn end_of_archive(&self, place: &Place) -> Result<Lsn, Refused> {
        let wal = place.dir.join("wal");
        let broken = |e: io::Error| {
            refuse(
                "pitr_short_recovery",
                &format!("The restored WAL cannot be listed: {e}."),
            )
        };
        let Some(last) = last_segment(&wal, self.target.timeline).map_err(broken)? else {
            return Err(refuse(
                "pitr_short_recovery",
                "The plan holds no WAL file of the timeline.",
            ));
        };
        wal_end(&place.bin, &place.account, &wal, &last.name)
            .await
            .map_err(|why| {
                tracing::warn!(file = %last.name, %why, "the last WAL file cannot be read");
                refuse(
                    "pitr_short_recovery",
                    &format!(
                        "The last WAL file {} is damaged, or one record longer than a WAL segment \
                         fills it. Choose a moment before {}, or try Latest again after more WAL \
                         is archived.",
                        last.name,
                        utc_minute(last.covered_before)
                    ),
                )
            })
    }

    /// The roles the copy may be asked as: the one the agent has for the
    /// cluster the copy was made of, then `postgres`.
    fn logins(&self, place: &Place, source_port: u16) -> Vec<PgLogin> {
        let mut roles: Vec<String> = self
            .settings
            .databases
            .pg(source_port)
            .map(|c| c.user.clone())
            .into_iter()
            .collect();
        if !roles.iter().any(|r| r == "postgres") {
            roles.push("postgres".into());
        }
        roles
            .into_iter()
            .map(|user| PgLogin {
                socket_dir: place.dir.join("run"),
                port: place.port,
                // The copy trusts its socket, which only its account reaches.
                auth: PgAuth::Peer {
                    account: (place.account.uid, place.account.gid),
                    user,
                },
                os_user: place.account.name.clone(),
            })
            .collect()
    }
}

fn start_refused(e: StartError) -> Refused {
    refuse(e.code, &e.message)
}

/// The result of the files, turned into a failed job.
fn failed(mut done: JobFinished, code: &str, message: String) -> Refused {
    done.outcome = JobOutcome::Failed as i32;
    done.error_code = code.into();
    done.error_message = message;
    Box::new(done)
}

struct LastSegment {
    name: String,
    /// When the segment before it was written: everything up to then is in
    /// the files before the last.
    covered_before: i64,
}

fn last_segment(wal: &Path, timeline: u32) -> io::Result<Option<LastSegment>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(wal)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let tli = name.get(..8).and_then(|t| u32::from_str_radix(t, 16).ok());
        let Some(tli) = tli.filter(|t| *t <= timeline) else {
            continue;
        };
        if name.len() == 24 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            found.push((name[8..].to_string(), tli, name, entry.metadata()?.mtime()));
        }
    }
    found.sort();
    let Some((position, _, name, mtime)) = found.pop() else {
        return Ok(None);
    };
    let before = found.iter().rev().find(|(p, ..)| *p != position);
    Ok(Some(LastSegment {
        name,
        covered_before: before.map_or(mtime, |(.., mtime)| *mtime),
    }))
}

/// `YYYY-MM-DD HH:MM UTC` of a time in seconds since the epoch.
fn utc_minute(seconds: i64) -> String {
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let minute = seconds.rem_euclid(86_400) / 60;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minute / 60,
        minute % 60
    )
}

/// Returns once the free space is down to the reserve. It has a timer of its
/// own: a query that hangs must not delay it.
async fn watch_space(dir: &PitrDir, o: &PitrOptions) -> String {
    let mut tick = tokio::time::interval(o.poll.min(SPACE_POLL));
    loop {
        tick.tick().await;
        if let Err(e) = dir.check_space(o.reserve, SPACE_HEADROOM) {
            return format!(
                "Replay was stopped before it filled the disk the restore folder is on: {e}. \
                 Free space there, or restore somewhere larger."
            );
        }
    }
}

enum Answer {
    Seen(Seen),
    /// The server did not let this role in, or the role may not ask.
    Denied,
    /// No answer: the server does not take connections yet.
    Silent,
}

/// The running copy: its log, its answers and its processes.
struct Watch<'a> {
    dir: &'a PitrDir,
    cluster: Cluster,
    logins: Vec<PgLogin>,
    clients: PgClients,
    source_port: u16,
    offset: u64,
    lines: prove::Lines,
    log: LogState,
    tail: String,
    seen: Option<Seen>,
    /// A role that may not turn login triggers off connects without that.
    event_triggers_off: bool,
}

impl<'a> Watch<'a> {
    fn new(
        dir: &'a PitrDir,
        cluster: Cluster,
        logins: Vec<PgLogin>,
        clients: PgClients,
        source_port: u16,
    ) -> Self {
        Watch {
            dir,
            cluster,
            logins,
            event_triggers_off: clients.major >= 17,
            clients,
            source_port,
            offset: 0,
            lines: Default::default(),
            log: LogState::default(),
            tail: String::new(),
            seen: None,
        }
    }

    /// Reads what the log gained, a step at most; false while there is more.
    fn read_log(&mut self) -> bool {
        let mut chunk = vec![0; LOG_STEP];
        let mut read = 0;
        while read < chunk.len() {
            match self.dir.log().read_at(&mut chunk[read..], self.offset) {
                Ok(0) => break,
                Ok(n) => {
                    read += n;
                    self.offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    tracing::warn!(error = %e, "cannot read the log of the restored cluster");
                    break;
                }
            }
        }
        let (log, tail) = (&mut self.log, &mut self.tail);
        self.lines.push(&chunk[..read], |line| {
            log.feed(line);
            if prove::kept(line) {
                tail.push_str(line);
                tail.push('\n');
            }
        });
        if tail.len() > LOG_KEPT {
            let cut = tail.len() - LOG_KEPT;
            let cut = tail.ceil_char_boundary(cut);
            tail.drain(..cut);
        }
        read < LOG_STEP
    }

    /// Reads on, letting the rest of the job run in between; false while there
    /// is more.
    async fn read_on(&mut self) -> bool {
        for _ in 0..LOG_STEPS {
            if self.read_log() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        false
    }

    /// Reads the log to its end, leaving out all but the last steps of a part
    /// that is longer.
    fn read_rest(&mut self) {
        let end = self.dir.log().metadata().map_or(0, |meta| meta.len());
        let from = end.saturating_sub(LOG_STEPS * LOG_STEP as u64);
        if from > self.offset {
            self.offset = from;
            self.lines.skip();
        }
        for _ in 0..=LOG_STEPS {
            if self.read_log() {
                break;
            }
        }
    }

    /// Waits until the target is proved, refused, or nothing moves any more.
    async fn wait(
        &mut self,
        target: &PgPitrTarget,
        wal_end: Option<Lsn>,
        o: &PitrOptions,
    ) -> Result<(PgPitrState, Lsn), (&'static str, String)> {
        let mut last = None;
        let mut since = Instant::now();
        loop {
            // A role the copy does not know yet may still be replayed; after
            // recovery stopped it never will be.
            let stopped = self.log.promoted || self.log.paused_at_end;
            let answer = self.ask().await;
            let drained = self.read_on().await;
            let running = self.cluster.running().await;
            if let Answer::Seen(seen) = answer {
                self.seen = Some(seen);
            }
            if !running {
                self.read_rest();
            }
            if drained || !running {
                let seen = match answer {
                    Answer::Seen(seen) if running => Some(seen),
                    _ => None,
                };
                match judge(target, wal_end, &self.log, seen.as_ref()) {
                    Verdict::Reached { state, lsn } => return Ok((state, lsn)),
                    Verdict::Refused { code, message } => return Err((code, message)),
                    Verdict::Wait => {}
                }
                if running && stopped && matches!(answer, Answer::Denied) {
                    return Err(("pitr_role_refused", self.role_refused()));
                }
            }
            if !running {
                return Err((
                    "pitr_start_failed",
                    match &self.log.fatal {
                        Some(why) => format!("PostgreSQL stopped: {why}"),
                        None => "PostgreSQL stopped and its log does not say why.".to_string(),
                    },
                ));
            }
            // Replay moves, or the processes that do it work. The log does not
            // count: any client makes it grow.
            // A paused process still wakes up every second, so after the pause
            // nothing counts any more. Neither does anything while the log
            // cannot be read to its end.
            let paused = self.log.paused_at_end;
            let now = (!paused).then(|| {
                (
                    self.log.replay_lsn,
                    self.seen.and_then(|s| s.replay_lsn),
                    self.log.startup_pid.and_then(|pid| self.work(pid)),
                    self.log.checkpointer_pid.and_then(|pid| self.work(pid)),
                )
            });
            if drained && last != Some(now) {
                last = Some(now);
                since = Instant::now();
            }
            let ended = self.log.stopped.is_some() || self.log.redo_done;
            let limit = if ended && !paused { o.finish } else { o.stall };
            if since.elapsed() >= limit {
                let seconds = limit.as_secs();
                return Err((
                    "pitr_stalled",
                    if !drained {
                        format!(
                            "For {seconds} seconds the log of the copy grew faster than the \
                             agent could read it, so the target could not be checked."
                        )
                    } else if paused {
                        format!(
                            "PostgreSQL says that it paused at the target, but for {seconds} \
                             seconds the agent could not confirm it with a query to the copy."
                        )
                    } else {
                        format!("Replay made no progress for {seconds} seconds.")
                    },
                ));
            }
            if drained {
                tokio::time::sleep(o.poll).await;
            }
        }
    }

    fn role_refused(&self) -> String {
        let roles: Vec<&str> = self.logins.iter().map(PgLogin::user).collect();
        format!(
            "Recovery reached the target, but the agent cannot log in to the copy as {} to check \
             it. Name a superuser role of the source cluster for port {} in databases.postgres of \
             agent.yaml.",
            roles.join(" or "),
            self.source_port
        )
    }

    /// The processor time and the bytes read and written of one process of
    /// the copy.
    fn work(&self, pid: u32) -> Option<u64> {
        let read = |name: &str| std::fs::read_to_string(format!("/proc/{pid}/{name}")).ok();
        // A number from the log is trusted only inside the unit of the copy.
        if !read("cgroup")?.contains(&format!("/{}.service", self.cluster.unit)) {
            return None;
        }
        let stat = read("stat")?;
        // The fields after the name; user and system time are the 14th and
        // 15th of the line.
        let ticks = stat
            .rsplit_once(") ")?
            .1
            .split(' ')
            .skip(11)
            .take(2)
            .filter_map(|v| v.parse::<u64>().ok());
        let io = read("io").unwrap_or_default();
        let bytes = io
            .lines()
            .filter_map(|line| line.split_once(": ")?.1.parse::<u64>().ok());
        Some(ticks.chain(bytes).fold(0, u64::wrapping_add))
    }

    async fn ask(&mut self) -> Answer {
        let mut denied = false;
        for login in 0..self.logins.len() {
            match self.ask_as(login, "postgres").await {
                Answer::Denied => denied = true,
                answer => return answer,
            }
        }
        if denied {
            Answer::Denied
        } else {
            Answer::Silent
        }
    }

    async fn ask_as(&mut self, login: usize, dbname: &str) -> Answer {
        const SQL: &str = "SELECT pg_is_in_recovery(), \
            CASE WHEN pg_is_in_recovery() THEN pg_get_wal_replay_pause_state() = 'paused' \
            ELSE false END, \
            coalesce(pg_last_wal_replay_lsn()::text, ''), \
            CASE WHEN pg_is_in_recovery() THEN '' \
            ELSE substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8) END;\n";
        let Ok(mut spec) = psql_spec(&self.logins[login], &self.clients, dbname) else {
            return Answer::Silent;
        };
        for (name, value) in &mut spec.env {
            if *name == "PGOPTIONS" {
                value.push(OWN_SESSION);
                if self.event_triggers_off {
                    // Login triggers of the source must not run for the agent.
                    value.push(" -c event_triggers=off");
                }
            }
        }
        let Ok(ran) = run_buffered(&spec, QUERY_TIMEOUT, Some(SQL.as_bytes())).await else {
            return Answer::Silent;
        };
        if ran.code == Some(0) {
            return seen(&ran.stdout).map_or(Answer::Silent, Answer::Seen);
        }
        let said = String::from_utf8_lossy(&ran.stderr);
        if self.event_triggers_off && said.contains("event_triggers") {
            self.event_triggers_off = false;
            return Box::pin(self.ask_as(login, dbname)).await;
        }
        if dbname == "postgres" && said.contains("database \"postgres\" does not exist") {
            return Box::pin(self.ask_as(login, "template1")).await;
        }
        if login_refused(&ran.stderr) || said.contains("permission denied for function") {
            Answer::Denied
        } else {
            Answer::Silent
        }
    }

    /// What the result says about the copy from the log and its answers.
    fn describe(&mut self, result: &mut PgPitrResult) {
        self.read_rest();
        let replayed = self
            .seen
            .and_then(|s| s.replay_lsn)
            .max(self.log.replay_lsn);
        result.reached_lsn = replayed.map_or_else(String::new, |l| l.to_string());
        if let Some(timeline) = self.seen.map(|s| s.timeline).filter(|t| *t != 0) {
            result.timeline = timeline;
        }
        result.reached_time = self.log.stopped_at_time.clone().unwrap_or_default();
        result.log_tail = log_tail(self.tail.as_bytes());
    }

    /// Stops the copy, keeping its files, and says what was last seen of it.
    async fn stop(&mut self, result: &mut PgPitrResult) {
        result.state = match self.cluster.stop().await {
            Ok(()) => PgPitrState::Stopped,
            Err(e) => {
                tracing::warn!(unit = %self.cluster.unit, error = %e, "cannot stop the restored cluster");
                PgPitrState::Running
            }
        } as i32;
        self.describe(result);
    }
}

/// The four fields of the question; `psql` separates them with NUL.
fn seen(stdout: &[u8]) -> Option<Seen> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut fields = text.split(['\0', '\n']);
    let flag = |field: &str| matches!(field, "t" | "f").then_some(field == "t");
    Some(Seen {
        in_recovery: flag(fields.next()?)?,
        paused: flag(fields.next()?)?,
        replay_lsn: Lsn::parse(fields.next()?),
        timeline: u32::from_str_radix(fields.next()?, 16).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_in_utc() {
        for (seconds, text) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_827_696, "2000-02-29 12:34 UTC"),
            (1_798_761_599, "2026-12-31 23:59 UTC"),
            (1_798_761_600, "2027-01-01 00:00 UTC"),
        ] {
            assert_eq!(utc_minute(seconds), text);
        }
    }

    #[test]
    fn the_last_segment_is_the_highest_position_of_the_timeline() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "000000010000000000000009",
            "00000002000000000000000A",
            "00000001000000000000000A",
            "000000030000000100000000",
            "000000020000000000000008.00000028.backup",
            "00000002.history",
        ] {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        let last = |tli| last_segment(dir.path(), tli).unwrap().map(|l| l.name);
        assert_eq!(last(1).unwrap(), "00000001000000000000000A");
        assert_eq!(last(2).unwrap(), "00000002000000000000000A");
        assert_eq!(last(3).unwrap(), "000000030000000100000000");
    }

    #[test]
    fn the_answer_of_the_copy_is_four_fields() {
        let paused = Seen {
            in_recovery: true,
            paused: true,
            replay_lsn: Some(Lsn(0x300_0060)),
            timeline: 0,
        };
        assert_eq!(seen(b"t\0t\x000/3000060\0\0"), Some(paused));
        let promoted = Seen {
            in_recovery: false,
            paused: false,
            replay_lsn: Some(Lsn(0x300_0060)),
            timeline: 10,
        };
        assert_eq!(seen(b"f\0f\x000/3000060\x000000000A\0"), Some(promoted));
        assert_eq!(seen(b""), None);
    }
}
