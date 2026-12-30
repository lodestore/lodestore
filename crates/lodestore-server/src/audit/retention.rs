//! How long the log is kept, and the only thing that deletes from it: the start
//! of the log, older than the period, a batch at a time, each batch with a
//! sealed record of itself in the same transaction.
//!
//! Nothing is deleted unless a fresh check confirmed the log against its
//! anchors. And the columns are not believed: before the first batch the whole
//! log is read again from its bodies, and what is appended meanwhile is read
//! before each batch.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use lodestore_format::audit::anchor::Anchor;
use lodestore_format::audit::verify::Verifier;
use lodestore_format::audit::{
    ACKNOWLEDGE_GAP, Detail, Envelope, Outcome, Record, RecordKind, is_sealed, is_service,
    record_hash,
};
use sqlx::any::AnyRow;
use sqlx::{AnyConnection, Row};

use super::integrity::{self, Uncovered};
use super::seal::{self, Keys};
use super::stores::{self, Kept, Memory};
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
                              deleted. Set the period again.";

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
    if !is_sealed(keys, seq, &hash, &seal::parse(&seals)) {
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
    /// The record a check was last asked about, so that a pass and a check
    /// that disagree do not call each other without end.
    asked: Arc<Mutex<Option<i64>>>,
    /// The monotonic and the wall clock at the latest note, or at the first pass
    /// of this process.
    anchor: Arc<Mutex<Option<(i64, i64)>>>,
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

    fn anchor(&self, monotonic: i64, now: i64) {
        *self.anchor.lock().unwrap_or_else(PoisonError::into_inner) = Some((monotonic, now));
    }

    /// Whether the wall clock was set forward since the anchor, `monotonic`
    /// being the clock nobody sets.
    fn stepped(&self, monotonic: i64, now: i64) -> bool {
        let anchor = *self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((then, wall)) = anchor else {
            self.anchor(monotonic, now);
            return false;
        };
        let passed = monotonic.saturating_sub(then);
        now.saturating_sub(wall) > passed.saturating_add(STEP_MS)
    }

    /// The next pass starts over: an administrator has set the period.
    pub fn clear(&self) {
        self.set_blocked(None);
    }
}

/// The log was found wrong at record `seq`: nothing is deleted for a day, and
/// the log is to be checked.
fn block(state: &AppState, now: i64, seq: i64) {
    let problem =
        format!("The audit log doesn't match itself at record {seq}, so nothing is deleted.");
    tracing::warn!(seq, "{problem}");
    state.audit.retention.set_blocked(Some((now, problem)));
    ask_check(state, seq);
}

/// Asks for a check of the log, once for each record that was found wrong.
fn ask_check(state: &AppState, seq: i64) {
    let retention = &state.audit.retention;
    let mut asked = retention
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if asked.replace(seq) != Some(seq) {
        state.audit.want_check();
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
    /// Holds the rows against each other, the anchors and what was
    /// acknowledged.
    verifier: Verifier,
    keys: Keys,
    /// The anchor the check confirmed the log with: the rows must meet it.
    anchor: Option<Anchor>,
    /// The number of the last row read; the smallest there is before the first.
    seq: i64,
    /// The number of the first row.
    first: Option<i64>,
    /// The latest record that sets the period, 0 while there is none.
    period: i64,
    /// No record up to `target` may have a time in `[cutoff, now]`.
    target: i64,
    cutoff: i64,
    now: i64,
}

impl Walk {
    /// Takes the next row; `false` if its columns do not say what its body says,
    /// or it is too young to go. What does not follow from the row before is
    /// for `end` to say.
    fn check(&mut self, row: &AnyRow) -> sqlx::Result<bool> {
        let seq: i64 = row.try_get("seq")?;
        // A body of the wrong type is a body that says nothing.
        let text = |column: &str| row.try_get::<String, _>(column).unwrap_or_default();
        let (body, seals) = (text("body"), seal::parse(&text("seals")));
        self.verifier.push(seq, &text("hash"), &body, &seals);
        self.first.get_or_insert(seq);
        self.seq = seq;
        if let Ok(envelope) = Envelope::parse(&body) {
            let young = seq <= self.target && (self.cutoff..=self.now).contains(&envelope.at);
            if young || row.try_get::<i64, _>("at").ok() != Some(envelope.at) {
                return Ok(false);
            }
        }
        let Ok(record) = Record::parse(&body) else {
            return Ok(true);
        };
        if row.try_get::<String, _>("action").ok().as_ref() != Some(&record.action) {
            return Ok(false);
        }
        let digest = record_hash(body.as_bytes());
        if is_service(&record) && !is_sealed(&self.keys, seq, &digest, &seals) {
            self.verifier.mark_unsealed(seq, &digest);
        }
        // A refused attempt to set the period sets nothing.
        if record.kind == RecordKind::Event
            && record.outcome == Outcome::Done
            && (record.action == CHANGE || record.action == EXPIRED)
        {
            self.period = seq;
        }
        Ok(true)
    }

    /// Reads up to `limit` rows after the last one. `Ok(Err(seq))` names the
    /// record that is wrong; `Ok(Ok(read))` says how many there were.
    async fn follow(
        &mut self,
        conn: &mut AnyConnection,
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
            if !self.check(row)? {
                return Ok(Err(row.try_get("seq")?));
            }
        }
        Ok(Ok(rows.len() as i64))
    }

    /// Whether the rows read are the whole log, up to its head, and nothing in
    /// them is wrong: `Ok(true)` if it has grown past them meanwhile.
    async fn end(&self, conn: &mut AnyConnection) -> sqlx::Result<Result<bool, i64>> {
        let row = sqlx::query(
            "SELECT h.seq, h.hash, (SELECT MAX(seq) FROM audit_events) AS last \
             FROM audit_head h WHERE h.id = 1",
        )
        .fetch_one(&mut *conn)
        .await?;
        let head: i64 = row.try_get("seq")?;
        if row.try_get::<Option<i64>, _>("last")? != Some(head) {
            return Ok(Err(self.seq));
        }
        if head > self.seq {
            return Ok(Ok(true));
        }
        let hash: String = row.try_get("hash")?;
        let report = self.verifier.finish(Some((head, &hash)));
        if let Some(problem) = report.problems.first() {
            return Ok(Err(problem.from));
        }
        let met = self.anchor.is_none_or(|anchor| report.confirms(&anchor));
        Ok((!report.overflow && met).then_some(false).ok_or(self.seq))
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
async fn prepare(state: &AppState, keys: &Keys, now: i64) -> anyhow::Result<Option<Sweep>> {
    let retention = &state.audit.retention;
    let mut conn = state.db.pool.acquire().await?;
    let period = period(&mut conn, keys).await?;
    let Some(days) = period.days() else {
        tracing::warn!("{UNVERIFIED}");
        ask_check(state, period.seq());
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
    let stepped = retention.stepped(state.audit.monotonic_ms(), now);
    let Some(expired) = expirable(&mut conn, cutoff, now).await? else {
        // What a wrong clock noted does not count once it is right again.
        if mark.is_some() {
            note(&mut conn, None).await?;
        }
        if stepped {
            retention.anchor(state.audit.monotonic_ms(), now);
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
            retention.anchor(state.audit.monotonic_ms(), now);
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
        retention.anchor(state.audit.monotonic_ms(), now);
        return Ok(None);
    }
    // The mark above needs no check; what is deleted by it does.
    let Ok(covered) = integrity::covers(state, 0).await? else {
        return Ok(None);
    };
    let memory = stores::current(state);
    let log: String = head.try_get("log_id")?;
    let mut walk = Walk {
        verifier: verifier(state, &memory, &log, keys, covered.anchor),
        keys: keys.clone(),
        anchor: covered.anchor,
        seq: i64::MIN,
        first: None,
        period: 0,
        target,
        cutoff,
        now,
    };
    let checked = loop {
        match walk.follow(&mut conn, PAGE).await? {
            Err(seq) => break Err(seq),
            Ok(PAGE) => continue,
            Ok(_) => {}
        }
        match walk.end(&mut conn).await? {
            Ok(true) => continue,
            Ok(false) => break Ok(()),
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
        block(state, now, seq);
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

/// The reader of a walk: against the anchors the server remembers, the one the
/// check confirmed the log with, and what was acknowledged and deleted since.
fn verifier(
    state: &AppState,
    memory: &Memory,
    log: &str,
    keys: &Keys,
    covered: Option<Anchor>,
) -> Verifier {
    let points: Vec<Anchor> = memory.points().chain(covered).collect();
    let log = integrity::hex_bytes(log).unwrap_or_default();
    Verifier::for_log(log, points, keys.clone(), memory.acknowledged())
        .with_max_breaks(state.audit.break_limit())
}

/// The last record of a batch: after it the log has to stay one that proves
/// itself. It is a record that reads, has expired by its own body, sits where
/// it says it does and is followed by the one that names it. The farthest such
/// one of the batch, or else the first one after it up to `target`.
async fn boundary(
    conn: &mut AnyConnection,
    batch: i64,
    target: i64,
    cutoff: i64,
) -> sqlx::Result<Option<(i64, String)>> {
    let row = async |conn: &mut AnyConnection, seq: i64| {
        let body: Option<AnyRow> = sqlx::query("SELECT body FROM audit_events WHERE seq = $1")
            .bind(seq)
            .fetch_optional(&mut *conn)
            .await?;
        Ok::<_, sqlx::Error>(body.map(|row| row.try_get::<String, _>("body").unwrap_or_default()))
    };
    // Whether the batch may end with `seq`, and the hash it would end with.
    let whole = async |conn: &mut AnyConnection, seq: i64| {
        let Some(body) = row(conn, seq).await? else {
            return Ok::<_, sqlx::Error>(None);
        };
        let hash = data_encoding::HEXLOWER.encode(&record_hash(body.as_bytes()));
        let expired = Record::parse(&body)
            .is_ok_and(|record| i64::try_from(record.seq) == Ok(seq) && record.at < cutoff);
        if seq < 1 || !expired {
            return Ok(None);
        }
        let follows = match seq.checked_add(1) {
            Some(next) => row(conn, next).await?,
            None => None,
        };
        let follows =
            follows.is_none_or(|next| Envelope::parse(&next).is_ok_and(|next| next.prev == hash));
        Ok(follows.then_some((seq, hash)))
    };
    let before = sqlx::query_scalar::<_, i64>(
        "SELECT seq FROM audit_events WHERE seq <= $1 AND seq >= 1 ORDER BY seq DESC LIMIT $2",
    );
    let before = before.bind(batch).bind(PAGE).fetch_all(&mut *conn).await?;
    for seq in before {
        if let Some(found) = whole(conn, seq).await? {
            return Ok(Some(found));
        }
    }
    let mut after = batch;
    loop {
        let next = sqlx::query_scalar::<_, i64>(
            "SELECT seq FROM audit_events WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3",
        )
        .bind(after)
        .bind(target)
        .bind(PAGE)
        .fetch_all(&mut *conn)
        .await?;
        let Some(&last) = next.last() else {
            return Ok(None);
        };
        for seq in next {
            if let Some(found) = whole(conn, seq).await? {
                return Ok(Some(found));
            }
        }
        after = last;
    }
}

/// The acknowledgements in force up to record `through` that are not kept yet,
/// and `Err` with the first that no longer fits.
async fn to_keep(
    conn: &mut AnyConnection,
    memory: &Memory,
    keys: &Keys,
    through: i64,
    limit: usize,
) -> sqlx::Result<Result<Vec<Kept>, i64>> {
    let rows = sqlx::query(
        "SELECT seq, body, seals FROM audit_events WHERE seq <= $1 AND action = $2 ORDER BY seq",
    )
    .bind(through)
    .bind(ACKNOWLEDGE_GAP)
    .fetch_all(&mut *conn)
    .await?;
    let mut bytes: usize = memory.kept.iter().map(|kept| kept.body.len()).sum();
    let mut keep = Vec::new();
    for row in rows {
        let seq: i64 = row.try_get("seq")?;
        let (Ok(body), Ok(seals)) = (
            row.try_get::<String, _>("body"),
            row.try_get::<String, _>("seals"),
        ) else {
            continue;
        };
        // One without force goes without a copy.
        let in_force = Record::parse(&body).is_ok_and(|record| is_service(&record))
            && is_sealed(
                keys,
                seq,
                &record_hash(body.as_bytes()),
                &seal::parse(&seals),
            );
        if !in_force || memory.kept.iter().any(|kept| kept.body == body) {
            continue;
        }
        bytes = bytes.saturating_add(body.len());
        if bytes > limit {
            return Ok(Err(seq));
        }
        keep.push(Kept { seq, body });
    }
    Ok(Ok(keep))
}

/// Deletes the next batch of `sweep` and records it, in one transaction.
/// Returns the sweep while it has more to do.
async fn batch(state: &AppState, mut sweep: Sweep, now: i64) -> anyhow::Result<Option<Sweep>> {
    let retention = &state.audit.retention;
    // What was appended since the walk: most of it here, the rest under the lock.
    {
        let mut conn = state.db.pool.acquire().await?;
        loop {
            match sweep.walk.follow(&mut conn, PAGE).await? {
                Err(seq) => {
                    block(state, now, seq);
                    return Ok(None);
                }
                Ok(PAGE) => continue,
                Ok(_) => break,
            }
        }
    }
    let mut memory = stores::change(state).await;
    let Ok(covered) = integrity::covers(state, 0).await? else {
        return Ok(None);
    };
    let keys = memory.keys();
    let mut tx = log::begin(state).await?;
    // The head first: nobody appends until this batch is committed.
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *tx)
        .await?;
    match sweep.walk.follow(&mut tx, PAGE + 1).await? {
        Err(seq) => {
            block(state, now, seq);
            return Ok(None);
        }
        // Too much arrived meanwhile: read it outside the lock next time.
        Ok(read) if read > PAGE => return Ok(Some(sweep)),
        Ok(_) => {}
    }
    match sweep.walk.end(&mut tx).await? {
        Ok(false) => {}
        Ok(true) => return Ok(Some(sweep)),
        Err(seq) => {
            block(state, now, seq);
            return Ok(None);
        }
    }
    // A new period, or a start that somebody else moved: start over.
    let first: Option<i64> = sqlx::query_scalar("SELECT MIN(seq) FROM audit_events")
        .fetch_one(&mut *tx)
        .await?;
    let in_force = period(&mut tx, &keys).await?;
    if sweep.walk.period != sweep.period
        || in_force.seq() != sweep.period
        || first != sweep.walk.first
    {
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
    let (mut end, mut bytes) = (None, 0i64);
    for row in &sizes {
        bytes = bytes.saturating_add(row.try_get("size")?);
        if end.is_some() && bytes > max_bytes {
            break;
        }
        end = Some(row.try_get::<i64, _>("seq")?);
    }
    let Some(end) = end else {
        return Ok(None);
    };
    let Some(mut found) = boundary(&mut tx, end, sweep.target, sweep.cutoff).await? else {
        return Ok(None);
    };
    let limit = state.audit.kept_limit();
    let keep = loop {
        match to_keep(&mut tx, &memory, &keys, found.0, limit).await? {
            Ok(keep) => break keep,
            Err(full) => {
                let shorter = boundary(&mut tx, full - 1, full - 1, sweep.cutoff).await?;
                let Some(shorter) = shorter else {
                    retention.set_blocked(Some((
                        now,
                        format!(
                            "There is no room left to keep the acknowledgement in record {full}, \
                             so nothing more is deleted."
                        ),
                    )));
                    return Ok(None);
                };
                found = shorter;
            }
        }
    };
    let (last, through_hash) = found;
    if last > covered.confirmed_to {
        return Ok(None);
    }
    let count = sqlx::query("DELETE FROM audit_events WHERE seq <= $1")
        .bind(last)
        .execute(&mut *tx)
        .await?
        .rows_affected();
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
        ("through_hash", through_hash.into()),
        ("cutoff", sweep.cutoff.into()),
        ("count", i64::try_from(count).unwrap_or(i64::MAX).into()),
        ("days", sweep.days.into()),
    ];
    if let Some(name) = &sweep.set_by {
        details.push(("days_set_by", name.clone().into()));
    }
    entry.details = details
        .into_iter()
        .map(|(name, value)| (name.into(), value))
        .collect();
    let appended = log::append_sealed(&mut tx, entry, &keys).await?;
    memory.kept.extend(keep);
    memory.commit(state, tx).await?;
    tracing::info!(count, through = last, "expired audit records deleted");

    // The record just written is not a new period, and the next row read is it.
    sweep.walk.period = appended;
    sweep.period = appended;
    let mut conn = state.db.pool.acquire().await?;
    sweep.walk.first = sqlx::query_scalar("SELECT MIN(seq) FROM audit_events")
        .fetch_one(&mut *conn)
        .await?;
    if last < sweep.target {
        return Ok(Some(sweep));
    }
    let next = expirable(&mut conn, sweep.cutoff, now).await?;
    note(&mut conn, next.map(|seq| (seq, now))).await?;
    retention.anchor(state.audit.monotonic_ms(), now);
    Ok(None)
}

/// One step of retention at `now`: notes what has expired, or, a day after that,
/// deletes one batch of it. Returns whether more batches are waiting.
pub async fn expire(state: &AppState, now: i64) -> anyhow::Result<bool> {
    // Not while a check reads the log.
    let _running = state.audit.integrity.lock().await;
    let result = step(state, now).await;
    let failed = &state.audit.retention.failed;
    failed.store(result.is_err(), Ordering::Relaxed);
    result
}

async fn step(state: &AppState, now: i64) -> anyhow::Result<bool> {
    let mut running = state.audit.retention.sweep.lock().await;
    let keys = seal::keys(state);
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
        *running = batch(state, sweep, now).await?;
    }
    Ok(running.is_some())
}

/// Why nothing is deleted, or what the last pass ran into.
pub(super) async fn problem(
    state: &AppState,
    keys: &Keys,
    days: Option<i64>,
) -> anyhow::Result<Option<String>> {
    let covered = integrity::covers(state, 0).await?;
    let text = match (covered, days) {
        (Err(Uncovered::Lost), _) => {
            "The server lost its list of repositories, so nothing is deleted. Accept or stop \
             using every repository first."
        }
        _ if keys.is_empty() => {
            "No repository with a key that opens is connected, so nothing is deleted."
        }
        (Err(Uncovered::Overflow), _) => {
            "More was found wrong than the server can remember: over 100,000 breaks, or over 5,000 \
             anchors that don't match. Acknowledging alone does not end this: after too many \
             anchors, every repository used for the log also has to be read whole. Until then \
             nothing is deleted from the audit log."
        }
        (Err(Uncovered::Mismatch), _) => {
            "The audit log doesn't match its anchors, so nothing is deleted. Acknowledge the gap \
             first."
        }
        (_, None) => UNVERIFIED,
        (Err(Uncovered::NotChecked), _) => "The log has not been checked since the server started.",
        (Err(Uncovered::Unconfirmed(why)), _) => {
            return Ok(Some(format!(
                "Nothing is deleted from the audit log until a check confirms it. {why}"
            )));
        }
        (Ok(_), Some(_)) => return Ok(state.audit.retention.problem()),
    };
    Ok(Some(text.into()))
}
