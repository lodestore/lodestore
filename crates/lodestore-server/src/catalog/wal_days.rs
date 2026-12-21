use std::collections::BTreeSet;

use lodestore_policy::jiff::Timestamp;
use lodestore_policy::jiff::civil::Date;
use lodestore_policy::jiff::tz::TimeZone;
use serde::Serialize;
use sqlx::{AnyPool, Row};
use utoipa::ToSchema;

use crate::error::ApiError;

const DAY_MS: i64 = 86_400_000;
const TIME_LIMIT_MS: i64 = 32_503_680_000_000;

/// The WAL batches of one cluster in one calendar day.
#[derive(Serialize, ToSchema)]
pub struct WalDay {
    /// The instance key of the cluster, like `postgres-wal/<sysid>`.
    pub source_ref: String,
    /// The system identifier of the cluster.
    pub sysid: String,
    /// The calendar day, `YYYY-MM-DD`, in the requested time zone.
    pub day: String,
    /// Start of the day in milliseconds; with `to`, the range to expand the day.
    pub from: i64,
    /// Start of the next day in milliseconds; the day is 23 or 25 hours long across a clock change.
    pub to: i64,
    /// Time of the earliest batch of the day, in milliseconds.
    pub first_time: i64,
    /// Time of the latest batch of the day, in milliseconds.
    pub last_time: i64,
    /// When the server received the last batch of the day, in milliseconds.
    pub last_received_at: i64,
    /// Number of batches in the whole day.
    pub batches: u64,
    /// Sum of the sizes of the batches of the day, in bytes.
    pub bytes_total: u64,
    pub policy_name: Option<String>,
}

struct Segment {
    lo: i64,
    hi: i64,
    len: i64,
}

fn day_start(tz: &TimeZone, date: Date) -> Option<i64> {
    let zoned = date.to_zoned(tz.clone()).ok()?;
    Some(zoned.timestamp().as_millisecond())
}

fn date_of(tz: &TimeZone, ms: i64) -> Option<Date> {
    let ts = Timestamp::from_millisecond(ms).ok()?;
    Some(ts.to_zoned(tz.clone()).date())
}

// Days between clock changes are 24 hours and share one bucket formula; a day that
// holds a change, or whose length otherwise differs, is a segment of its own.
fn segments(tz: &TimeZone, min: i64, max: i64) -> Option<Vec<Segment>> {
    let first = date_of(tz, min)?;
    let last = date_of(tz, max)?;
    let after_last = last.tomorrow().ok()?;
    let end = day_start(tz, after_last)?;
    let begin = day_start(tz, first)?;
    let mut irregular = BTreeSet::new();
    let from = Timestamp::from_millisecond(begin.saturating_sub(1)).ok()?;
    for change in tz.following(from) {
        let at = change.timestamp().as_millisecond();
        if at >= end {
            break;
        }
        irregular.extend(date_of(tz, at));
        irregular.extend(date_of(tz, at - 1));
    }
    let mut out = Vec::new();
    let mut run = first;
    let mut push = |from: Date, to: Date, regular: bool| -> Option<()> {
        let (lo, hi) = (day_start(tz, from)?, day_start(tz, to)?);
        if hi > lo {
            out.push(Segment {
                lo,
                hi,
                len: if regular { DAY_MS } else { hi - lo },
            });
        }
        Some(())
    };
    for day in irregular.range(first..=last) {
        let next = day.tomorrow().ok()?;
        let len = day_start(tz, next)? - day_start(tz, *day)?;
        if len == DAY_MS {
            continue;
        }
        if *day > run {
            push(run, *day, true)?;
        }
        push(*day, next, false)?;
        run = next;
    }
    if run <= last {
        push(run, after_last, true)?;
    }
    Some(out)
}

/// The WAL days of a host whose last batch was received in `[lo, hi)`; an absent bound is open.
pub(super) async fn wal_days(
    pool: &AnyPool,
    host_id: &str,
    tz: &TimeZone,
    lo: Option<i64>,
    hi: Option<i64>,
) -> Result<Vec<WalDay>, ApiError> {
    let mut window = String::new();
    let mut bounds = Vec::new();
    for (sql, bound) in [(" AND received_at >= $", lo), (" AND received_at < $", hi)] {
        if let Some(bound) = bound {
            bounds.push(bound);
            window.push_str(&format!("{sql}{}", bounds.len() + 1));
        }
    }
    let mut range = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT MIN(time_ms) AS first_time, MAX(time_ms) AS last_time FROM snapshots \
         WHERE host_id = $1 AND source_type = 'postgres-wal'{window}"
    )))
    .bind(host_id);
    for bound in &bounds {
        range = range.bind(*bound);
    }
    let range = range.fetch_one(pool).await?;
    let (Some(min), Some(max)) = (
        range.try_get::<Option<i64>, _>("first_time")?,
        range.try_get::<Option<i64>, _>("last_time")?,
    ) else {
        return Ok(Vec::new());
    };
    // shortcut: a batch timed outside 1970..3000 gets no day row, until such times are rejected at ingest.
    let (min, max) = (min.clamp(0, TIME_LIMIT_MS), max.clamp(0, TIME_LIMIT_MS));
    let Some(segments) = segments(tz, min, max) else {
        return Ok(Vec::new());
    };
    let mut days = Vec::new();
    for segment in segments {
        let rows = sqlx::query(
            "SELECT source_ref, CAST((time_ms - $2) / $3 AS BIGINT) AS bucket, \
             COUNT(*) AS batches, MIN(time_ms) AS first_time, MAX(time_ms) AS last_time, \
             MAX(received_at) AS last_received_at, \
             CAST(COALESCE(SUM(bytes_total), 0) AS BIGINT) AS bytes_total, \
             MAX(policy_name) AS policy_name \
             FROM snapshots WHERE host_id = $1 AND source_type = 'postgres-wal' \
             AND time_ms >= $2 AND time_ms < $4 GROUP BY source_ref, bucket",
        )
        .bind(host_id)
        .bind(segment.lo)
        .bind(segment.len)
        .bind(segment.hi)
        .fetch_all(pool)
        .await?;
        for row in rows {
            let last_received_at: i64 = row.try_get("last_received_at")?;
            if lo.is_some_and(|lo| last_received_at < lo)
                || hi.is_some_and(|hi| last_received_at >= hi)
            {
                continue;
            }
            let source_ref: String = row.try_get("source_ref")?;
            let from = segment.lo + row.try_get::<i64, _>("bucket")? * segment.len;
            days.push(WalDay {
                sysid: source_ref
                    .strip_prefix("postgres-wal/")
                    .unwrap_or(&source_ref)
                    .to_string(),
                source_ref,
                day: date_of(tz, from).map(|d| d.to_string()).unwrap_or_default(),
                from,
                to: from + segment.len,
                first_time: row.try_get("first_time")?,
                last_time: row.try_get("last_time")?,
                last_received_at,
                batches: row.try_get::<i64, _>("batches")?.max(0) as u64,
                bytes_total: row.try_get::<i64, _>("bytes_total")?.max(0) as u64,
                policy_name: row.try_get("policy_name")?,
            });
        }
    }
    days.sort_by(|a, b| {
        b.last_received_at
            .cmp(&a.last_received_at)
            .then_with(|| a.source_ref.cmp(&b.source_ref))
            .then_with(|| b.from.cmp(&a.from))
    });
    Ok(days)
}
