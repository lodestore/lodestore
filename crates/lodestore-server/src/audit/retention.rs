//! How long the log is kept, and the only thing that deletes from it: the start
//! of the log, older than the period, a batch at a time, each batch with a
//! sealed record of itself in the same transaction.
//!
//! The columns are not believed. Before the first batch the whole log is read
//! and checked from its bodies, and what is appended meanwhile is checked before
//! each batch.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Instant;

use lodestore_format::audit::{
    Detail, Envelope, GENESIS, Outcome, Record, RecordKind, record_hash,
};
use sqlx::any::AnyRow;
use sqlx::{AnyConnection, Row};

use super::seal::{self, Keys};
use super::{Entry, log};
use crate::state::AppState;

pub const DEFAULT_DAYS: i64 = 365;
pub const MIN_DAYS: i64 = 90;
pub const MAX_DAYS: i64 = 3650;
/// Between noting what has expired and deleting it, so that a wrong clock has to
/// stay wrong this long to delete anything.
pub const SETTLE_MS: i64 = 86_400_000;
/// A batch holds no more records than this, nor more bytes of bodies, so that
/// the others write between batches.
pub const BATCH_ROWS: i64 = 10_000;
pub const BATCH_BYTES: i64 = 16 * 1024 * 1024;
const DAY_MS: i64 = 86_400_000;
/// The wall clock may run this much ahead of the monotonic one before it counts
/// as set forward.
const STEP_MS: i64 = 3_600_000;
/// Records read at a time, and the most a batch checks in its transaction.
const PAGE: i64 = 500;

pub(super) const CHANGE: &str = "audit.change_retention";
const EXPIRED: &str = "audit.expired";

pub const UNVERIFIED: &str = "The record that sets the period can't be verified, so nothing is \
                              deleted. Set the period again. If the log then does not match itself, its \
                              start can no longer be accounted for and is not cleaned.";

/// What the log says about how long it is kept.
pub enum Period {
    /// No record sets it: `DEFAULT_DAYS`.
    Default,
    Set {
        seq: i64,
        days: i64,
        set_by: Option<String>,
    },
    /// The latest record that sets it does not check out. An earlier one is not
    /// taken in its place: a forgery would then bring a shorter period back.
    Unverified,
}

impl Period {
    pub fn days(&self) -> Option<i64> {
        match self {
            Period::Default => Some(DEFAULT_DAYS),
            Period::Set { days, .. } => Some(*days),
            Period::Unverified => None,
        }
    }

    fn seq(&self) -> i64 {
        match self {
            Period::Set { seq, .. } => *seq,
            Period::Default | Period::Unverified => 0,
        }
    }
}

/// The period of the latest record that sets it, if its hash, its place and one
/// of its seals check out.
pub async fn period(conn: &mut AnyConnection, keys: &Keys) -> sqlx::Result<Period> {
    let Some(row) = sqlx::query(
        "SELECT seq, hash, body, seals, action FROM audit_events WHERE kind = 'event' \
         AND outcome = 'done' AND action IN ($1, $2) ORDER BY seq DESC LIMIT 1",
    )
    .bind(CHANGE)
    .bind(EXPIRED)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(Period::Default);
    };
    let log: String = sqlx::query_scalar("SELECT log_id FROM audit_head WHERE id = 1")
        .fetch_one(&mut *conn)
        .await?;
    let seq: i64 = row.try_get("seq")?;
    // SQLite keeps a value of any type in any column.
    let (Ok(body), Ok(seals)) = (
        row.try_get::<String, _>("body"),
        row.try_get::<String, _>("seals"),
    ) else {
        return Ok(Period::Unverified);
    };
    let hash = record_hash(body.as_bytes());
    let set = Record::parse(&body).ok().filter(|record| {
        row.try_get::<String, _>("hash")
            .is_ok_and(|stored| stored == data_encoding::HEXLOWER.encode(&hash))
            && record.log == log
            && i64::try_from(record.seq) == Ok(seq)
            && row
                .try_get::<String, _>("action")
                .is_ok_and(|action| action == record.action)
    });
    let Some(record) = set else {
        return Ok(Period::Unverified);
    };
    let days = match record.details.get("days") {
        Some(Detail::Int(days)) if (MIN_DAYS..=MAX_DAYS).contains(days) => *days,
        _ => return Ok(Period::Unverified),
    };
    if !seal::is_sealed(keys, &hash, &seals) {
        return Ok(Period::Unverified);
    }
    let set_by = if record.action == CHANGE {
        record.actor.and_then(|actor| actor.name)
    } else {
        match record.details.get("days_set_by") {
            Some(Detail::Text(name)) => Some(name.clone()),
            _ => None,
        }
    };
    Ok(Period::Set {
        seq,
        days,
        set_by: set_by.map(|name| name.as_str().into()),
    })
}

/// What `expire` remembers between calls.
#[derive(Clone, Default)]
pub struct Retention {
    /// Held by the pass that is running.
    sweep: Arc<tokio::sync::Mutex<Option<Sweep>>>,
    /// When a pass found the log wrong, by the clock it was given, and what it
    /// found.
    blocked: Arc<Mutex<Option<(i64, String)>>>,
    /// Whether the latest pass ended in an error.
    failed: Arc<AtomicBool>,
    /// The monotonic and the wall clock at the latest note, or at the first pass
    /// of this process.
    anchor: Arc<Mutex<Option<(i64, i64)>>>,
    /// Added to the monotonic clock, for tests that move the time.
    #[cfg(feature = "test-hooks")]
    pub slept_ms: Arc<std::sync::atomic::AtomicI64>,
}

impl Retention {
    fn blocked(&self) -> Option<(i64, String)> {
        self.blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_blocked(&self, blocked: Option<(i64, String)>) {
        *self.blocked.lock().unwrap_or_else(PoisonError::into_inner) = blocked;
    }

    /// What the last pass of this process found wrong.
    pub fn problem(&self) -> Option<String> {
        self.blocked().map(|(_, problem)| problem).or_else(|| {
            self.failed.load(Ordering::Relaxed).then(|| {
                "The last pass failed before it was done. The log of the server says why.".into()
            })
        })
    }

    /// Milliseconds on a clock that nobody sets. It may stand still while the
    /// machine sleeps, which only puts a deletion off: for good on a machine that
    /// sleeps more than an hour every day.
    fn monotonic_ms(&self) -> i64 {
        static START: LazyLock<Instant> = LazyLock::new(Instant::now);
        let passed = i64::try_from(START.elapsed().as_millis()).unwrap_or(i64::MAX);
        #[cfg(feature = "test-hooks")]
        let passed = passed.saturating_add(self.slept_ms.load(Ordering::SeqCst));
        passed
    }

    fn anchor(&self, now: i64) {
        *self.anchor.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((self.monotonic_ms(), now));
    }

    /// Whether the wall clock was set forward since the anchor.
    fn stepped(&self, now: i64) -> bool {
        let anchor = *self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((monotonic, wall)) = anchor else {
            self.anchor(now);
            return false;
        };
        let passed = self.monotonic_ms().saturating_sub(monotonic);
        now.saturating_sub(wall) > passed.saturating_add(STEP_MS)
    }

    /// The next pass starts over: an administrator has set the period.
    pub fn clear(&self) {
        self.set_blocked(None);
    }

    fn block(&self, now: i64, seq: i64) {
        let problem =
            format!("The audit log doesn't match itself at record {seq}, so nothing is deleted.");
        tracing::warn!(seq, "{problem}");
        self.set_blocked(Some((now, problem)));
    }
}

/// A clean-up under way: what the walk allowed and how far it has checked.
struct Sweep {
    /// The last record that may be deleted.
    target: i64,
    /// The record that set the period this clean-up works by, 0 if none.
    period: i64,
    cutoff: i64,
    days: i64,
    set_by: Option<String>,
    walk: Walk,
}

/// The log as read so far, record by record from its bodies.
struct Walk {
    log: String,
    /// The number and hash of the last record checked.
    seq: i64,
    hash: String,
    /// The number and `prev` of the first record.
    first: Option<(i64, String)>,
    /// The latest record that sets the period, 0 while there is none.
    period: i64,
    /// Up to which number and hash the latest sealed `audit.expired` says the
    /// log was deleted.
    start: Option<(i64, String)>,
    /// No record up to `target` may have a time in `[cutoff, now]`.
    target: i64,
    cutoff: i64,
    now: i64,
}

impl Walk {
    /// Takes the next record; `false` if it does not follow from the one before
    /// or its columns do not say what its body says.
    fn check(&mut self, row: &AnyRow, keys: &Keys) -> sqlx::Result<bool> {
        let seq: i64 = row.try_get("seq")?;
        let at: i64 = row.try_get("at")?;
        let body: String = row.try_get("body")?;
        let digest = record_hash(body.as_bytes());
        let hash = data_encoding::HEXLOWER.encode(&digest);
        let Ok(record) = Record::parse(&body) else {
            return Ok(false);
        };
        if hash != row.try_get::<String, _>("hash")?
            || i64::try_from(record.seq) != Ok(seq)
            || record.log != self.log
            || record.at != at
            || record.action != row.try_get::<String, _>("action")?
        {
            return Ok(false);
        }
        match &self.first {
            None => self.first = Some((seq, record.prev.clone())),
            Some(_) if seq == self.seq + 1 && record.prev == self.hash => {}
            Some(_) => return Ok(false),
        }
        if seq <= self.target && (self.cutoff..=self.now).contains(&at) {
            return Ok(false);
        }
        // A refused attempt to set the period sets nothing.
        if record.kind == RecordKind::Event
            && record.outcome == Outcome::Done
            && (record.action == CHANGE || record.action == EXPIRED)
        {
            self.period = seq;
            if record.action == EXPIRED
                && seal::is_sealed(keys, &digest, &row.try_get::<String, _>("seals")?)
                && let (Some(Detail::Int(through)), Some(Detail::Text(last))) = (
                    record.details.get("through_seq"),
                    record.details.get("through_hash"),
                )
            {
                self.start = Some((*through, last.as_str().into()));
            }
        }
        self.seq = seq;
        self.hash = hash;
        Ok(true)
    }

    /// Checks up to `limit` records after the last one. `Ok(Err(seq))` names the
    /// record that is wrong; `Ok(Ok(read))` says how many there were.
    async fn follow(
        &mut self,
        conn: &mut AnyConnection,
        keys: &Keys,
        limit: i64,
    ) -> sqlx::Result<Result<i64, i64>> {
        let rows = sqlx::query(
            "SELECT seq, hash, body, seals, at, action FROM audit_events \
             WHERE seq > $1 ORDER BY seq LIMIT $2",
        )
        .bind(self.seq)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
        for row in &rows {
            // A column of the wrong type is as wrong as one that says something else.
            if !self.check(row, keys).unwrap_or(false) {
                return Ok(Err(row.try_get("seq")?));
            }
        }
        Ok(Ok(rows.len() as i64))
    }

    /// Whether the records checked are the whole log, up to its head:
    /// `Ok(true)` if it has grown past them meanwhile.
    async fn end(&self, conn: &mut AnyConnection) -> sqlx::Result<Result<bool, i64>> {
        let row = sqlx::query(
            "SELECT h.seq, h.hash, (SELECT MAX(seq) FROM audit_events) AS last \
             FROM audit_head h WHERE h.id = 1",
        )
        .fetch_one(&mut *conn)
        .await?;
        let head: i64 = row.try_get("seq")?;
        Ok(if row.try_get::<Option<i64>, _>("last")? != Some(head) {
            Err(self.seq)
        } else if head > self.seq {
            Ok(true)
        } else if head == self.seq && row.try_get::<String, _>("hash")? == self.hash {
            Ok(false)
        } else {
            Err(self.seq)
        })
    }

    /// The first record of the log is record 1, or follows what a sealed
    /// `audit.expired` says was deleted.
    fn start_is_accounted_for(&self) -> Result<(), i64> {
        let Some((seq, prev)) = &self.first else {
            return Err(0);
        };
        let known = if *seq == 1 {
            prev == GENESIS
        } else {
            self.start
                .as_ref()
                .is_some_and(|(through, hash)| *through == seq - 1 && hash == prev)
        };
        known.then_some(()).ok_or(*seq)
    }
}

/// The start of today in UTC, `days` ago.
fn cutoff(now: i64, days: i64) -> i64 {
    now.div_euclid(DAY_MS)
        .saturating_sub(days)
        .saturating_mul(DAY_MS)
}

/// The last record of the start of the log that has expired: older than
/// `cutoff`, and before the first record from `cutoff` to `now`. A record from
/// the future bounds nothing.
async fn expirable(conn: &mut AnyConnection, cutoff: i64, now: i64) -> sqlx::Result<Option<i64>> {
    let young: Option<i64> =
        sqlx::query_scalar("SELECT MIN(seq) FROM audit_events WHERE at >= $1 AND at <= $2")
            .bind(cutoff)
            .bind(now)
            .fetch_one(&mut *conn)
            .await?;
    sqlx::query_scalar("SELECT MAX(seq) FROM audit_events WHERE at < $1 AND seq < $2")
        .bind(cutoff)
        .bind(young.unwrap_or(i64::MAX))
        .fetch_one(&mut *conn)
        .await
}

/// How many records a period of `days` would delete now, and the time before
/// which they are.
pub async fn preview(state: &AppState, days: i64, now: i64) -> sqlx::Result<(u64, i64)> {
    let mut conn = state.db.pool.acquire().await?;
    let before = cutoff(now, days);
    let records: i64 = match expirable(&mut conn, before, now).await? {
        Some(last) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE seq <= $1")
                .bind(last)
                .fetch_one(&mut *conn)
                .await?
        }
        None => 0,
    };
    Ok((u64::try_from(records).unwrap_or_default(), before))
}

/// Notes what has expired and when; `None` forgets it.
async fn note(conn: &mut AnyConnection, mark: Option<(i64, i64)>) -> sqlx::Result<()> {
    sqlx::query("UPDATE audit_head SET expire_seq = $1, expire_noted_at = $2 WHERE id = 1")
        .bind(mark.map(|(seq, _)| seq))
        .bind(mark.map(|(_, at)| at))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Whether there is anything to delete, and the walk that allows it. Nothing is
/// deleted before it was noted a day earlier.
async fn prepare(state: &AppState, keys: &Keys, now: i64) -> sqlx::Result<Option<Sweep>> {
    let retention = &state.audit.retention;
    let mut conn = state.db.pool.acquire().await?;
    let period = period(&mut conn, keys).await?;
    let Some(days) = period.days() else {
        tracing::warn!("{UNVERIFIED}");
        return Ok(None);
    };
    let cutoff = cutoff(now, days);
    let head =
        sqlx::query("SELECT expire_seq, expire_noted_at, log_id FROM audit_head WHERE id = 1")
            .fetch_one(&mut *conn)
            .await?;
    let mark: Option<i64> = head.try_get("expire_seq")?;
    let noted: Option<i64> = head.try_get("expire_noted_at")?;
    // A day on the wall clock is no day if somebody set the clock forward.
    let stepped = retention.stepped(now);
    let Some(expired) = expirable(&mut conn, cutoff, now).await? else {
        // What a wrong clock noted does not count once it is right again.
        if mark.is_some() {
            note(&mut conn, None).await?;
        }
        if stepped {
            retention.anchor(now);
        }
        return Ok(None);
    };
    let target = match mark.zip(noted) {
        Some((mark, noted)) if now >= noted && !stepped => {
            if now - noted < SETTLE_MS {
                return Ok(None);
            }
            expired.min(mark)
        }
        _ => {
            note(&mut conn, Some((expired, now))).await?;
            retention.anchor(now);
            return Ok(None);
        }
    };
    if retention
        .blocked()
        .is_some_and(|(at, _)| (at..at.saturating_add(DAY_MS)).contains(&now))
    {
        return Ok(None);
    }
    let first: Option<i64> = sqlx::query_scalar("SELECT MIN(seq) FROM audit_events")
        .fetch_one(&mut *conn)
        .await?;
    if first.is_none_or(|first| target < first) {
        note(&mut conn, Some((expired, now))).await?;
        retention.anchor(now);
        return Ok(None);
    }
    let mut walk = Walk {
        log: head.try_get("log_id")?,
        seq: 0,
        hash: String::new(),
        first: None,
        period: 0,
        start: None,
        target,
        cutoff,
        now,
    };
    let checked = loop {
        match walk.follow(&mut conn, keys, PAGE).await? {
            Err(seq) => break Err(seq),
            Ok(PAGE) => continue,
            Ok(_) => {}
        }
        match walk.end(&mut conn).await? {
            Ok(true) => continue,
            Ok(false) => break walk.start_is_accounted_for(),
            Err(seq) => break Err(seq),
        }
    };
    // The record that the columns name must be the one the bodies name.
    let checked = checked.and_then(|()| {
        (walk.period == period.seq())
            .then_some(())
            .ok_or(walk.period.max(period.seq()))
    });
    if let Err(seq) = checked {
        retention.block(now, seq);
        return Ok(None);
    }
    retention.clear();
    let set_by = match period {
        Period::Set { set_by, .. } => set_by,
        Period::Default | Period::Unverified => None,
    };
    Ok(Some(Sweep {
        target,
        period: walk.period,
        cutoff,
        days,
        set_by,
        walk,
    }))
}

/// Deletes the next batch of `sweep` and records it, in one transaction.
/// Returns the sweep while it has more to do.
async fn batch(
    state: &AppState,
    keys: &Keys,
    mut sweep: Sweep,
    now: i64,
) -> sqlx::Result<Option<Sweep>> {
    let retention = &state.audit.retention;
    // What was appended since the walk: most of it here, the rest under the lock.
    {
        let mut conn = state.db.pool.acquire().await?;
        loop {
            match sweep.walk.follow(&mut conn, keys, PAGE).await? {
                Err(seq) => {
                    retention.block(now, seq);
                    return Ok(None);
                }
                Ok(PAGE) => continue,
                Ok(_) => break,
            }
        }
    }
    let mut tx = state.db.begin_write().await?;
    // The head first: nobody appends until this batch is committed.
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *tx)
        .await?;
    match sweep.walk.follow(&mut tx, keys, PAGE + 1).await? {
        Err(seq) => {
            retention.block(now, seq);
            return Ok(None);
        }
        // Too much arrived meanwhile: check it outside the lock next time.
        Ok(read) if read > PAGE => return Ok(Some(sweep)),
        Ok(_) => {}
    }
    match sweep.walk.end(&mut tx).await? {
        Ok(false) => {}
        Ok(true) => return Ok(Some(sweep)),
        Err(seq) => {
            retention.block(now, seq);
            return Ok(None);
        }
    }
    // A new period, or a start that somebody else moved: start over.
    let first: Option<i64> = sqlx::query_scalar("SELECT MIN(seq) FROM audit_events")
        .fetch_one(&mut *tx)
        .await?;
    let started_at = sweep.walk.first.as_ref().map(|(seq, _)| *seq);
    if sweep.walk.period != sweep.period || first != started_at {
        return Ok(None);
    }
    let (max_rows, max_bytes) = state.audit.batch_limits();
    let sizes = sqlx::query(
        "SELECT seq, CAST(octet_length(body) AS BIGINT) AS size FROM audit_events \
         WHERE seq <= $1 ORDER BY seq LIMIT $2",
    )
    .bind(sweep.target)
    .bind(max_rows)
    .fetch_all(&mut *tx)
    .await?;
    let (mut last, mut count, mut bytes) = (0, 0i64, 0i64);
    for row in &sizes {
        bytes = bytes.saturating_add(row.try_get("size")?);
        if count > 0 && bytes > max_bytes {
            break;
        }
        (last, count) = (row.try_get("seq")?, count + 1);
    }
    if count == 0 {
        return Ok(None);
    }
    let through_hash: String = sqlx::query_scalar("SELECT hash FROM audit_events WHERE seq = $1")
        .bind(last)
        .fetch_one(&mut *tx)
        .await?;
    let next: Option<String> = sqlx::query_scalar("SELECT body FROM audit_events WHERE seq = $1")
        .bind(last + 1)
        .fetch_optional(&mut *tx)
        .await?;
    let follows = match next {
        Some(body) => Envelope::parse(&body).is_ok_and(|next| next.prev == through_hash),
        None => last == sweep.walk.seq && through_hash == sweep.walk.hash,
    };
    if !follows {
        retention.block(now, last);
        return Ok(None);
    }
    sqlx::query("DELETE FROM audit_events WHERE seq <= $1")
        .bind(last)
        .execute(&mut *tx)
        .await?;
    let mut entry = Entry {
        at: now,
        action: EXPIRED.into(),
        actor: Some(lodestore_format::audit::Actor {
            kind: lodestore_format::audit::ActorKind::System,
            ..Default::default()
        }),
        outcome: Outcome::Done,
        ..Entry::default()
    };
    let mut details = vec![
        ("through_seq", Detail::Int(last)),
        ("through_hash", through_hash.clone().into()),
        ("cutoff", sweep.cutoff.into()),
        ("count", count.into()),
        ("days", sweep.days.into()),
    ];
    if let Some(name) = &sweep.set_by {
        details.push(("days_set_by", name.clone().into()));
    }
    entry.details = details
        .into_iter()
        .map(|(name, value)| (name.into(), value))
        .collect();
    let appended = log::append_sealed(&mut tx, entry, keys).await?;
    let hash: String = sqlx::query_scalar("SELECT hash FROM audit_head WHERE id = 1")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(count, through = last, "expired audit records deleted");

    // The record just written is the last one checked, so that the next batch
    // does not take it for a new period.
    sweep.walk.seq = appended;
    sweep.walk.hash = hash;
    sweep.walk.period = appended;
    sweep.period = appended;
    sweep.walk.first = Some((last + 1, through_hash.clone()));
    sweep.walk.start = Some((last, through_hash));
    if last < sweep.target {
        return Ok(Some(sweep));
    }
    let mut conn = state.db.pool.acquire().await?;
    let next = expirable(&mut conn, sweep.cutoff, now).await?;
    note(&mut conn, next.map(|seq| (seq, now))).await?;
    retention.anchor(now);
    Ok(None)
}

/// One step of retention at `now`: notes what has expired, or, a day after that,
/// deletes one batch of it. Returns whether more batches are waiting.
pub async fn expire(state: &AppState, now: i64) -> anyhow::Result<bool> {
    let result = step(state, now).await;
    let failed = &state.audit.retention.failed;
    failed.store(result.is_err(), Ordering::Relaxed);
    result
}

async fn step(state: &AppState, now: i64) -> anyhow::Result<bool> {
    let mut running = state.audit.retention.sweep.lock().await;
    let keys = seal::keys(state).await?;
    // Without a repository there is no key to seal the deletion with.
    if keys.is_empty() {
        *running = None;
        return Ok(false);
    }
    // Dropped on an error: the next pass walks the log again.
    let sweep = match running.take() {
        Some(sweep) => Some(sweep),
        None => prepare(state, &keys, now).await?,
    };
    if let Some(sweep) = sweep {
        *running = batch(state, &keys, sweep, now).await?;
    }
    Ok(running.is_some())
}
