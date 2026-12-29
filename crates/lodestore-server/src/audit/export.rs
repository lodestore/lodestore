//! Taking records out of the log: the filters the list shares, the stretch of
//! numbers a period covers, and the three kinds of file.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;

use axum::body::{Body, Bytes};
use lodestore_format::audit::anchor::Anchor;
use lodestore_format::audit::verify::{Acknowledgement, Id, break_id};
use lodestore_format::audit::{
    EXPORT_VERSION, Envelope, ExportHeader, MAX_HEADER, Record, Seal, export_line, is_sealed,
    record_hash,
};
use lodestore_policy::jiff::Timestamp;
use serde::Deserialize;
use sqlx::Row;
use sqlx::any::AnyRow;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tracing::Instrument;
use utoipa::{IntoParams, ToSchema};

use super::api::{self, AuditItem};
use super::{ACTIONS, integrity, seal, stores};
use crate::error::ApiError;
use crate::state::AppState;

/// Records read at a time.
const PAGE: i64 = 500;
/// How many records a file of a period may be lengthened by to reach an anchor.
const TO_AN_ANCHOR: i64 = 10_000;

const OUTCOMES: [&str; 6] = ["started", "running", "done", "refused", "failed", "unknown"];

const COLUMNS: [&str; 17] = [
    "seq",
    "time",
    "actor_kind",
    "actor",
    "actor_id",
    "token_owner",
    "address",
    "action",
    "object_kind",
    "object",
    "object_id",
    "outcome",
    "code",
    "changes",
    "details",
    "count",
    "first_at",
];

/// Which events are asked for. Every field narrows.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Filter {
    /// Text in the names, addresses, ids, paths and other values of a record.
    pub q: Option<String>,
    /// The id of a user, a token or a host that acted.
    pub actor: Option<String>,
    /// A group of actions: `deletions`, `downloads`, `hosts`, `jobs`, `policies`,
    /// `repositories`, `restores`, `settings`, `sign_ins` or `users`.
    pub group: Option<String>,
    /// `started`, `running`, `done`, `refused`, `failed` or `unknown`.
    pub outcome: Option<String>,
    pub object_kind: Option<String>,
    pub object_id: Option<String>,
    /// From this moment on, in milliseconds since the Unix epoch.
    pub from: Option<i64>,
    /// Before this moment.
    pub to: Option<i64>,
}

impl Filter {
    /// The filter without its empty fields, or why it asks for nothing sensible.
    pub fn checked(mut self) -> Result<Filter, ApiError> {
        for field in [
            &mut self.q,
            &mut self.actor,
            &mut self.group,
            &mut self.outcome,
            &mut self.object_kind,
            &mut self.object_id,
        ] {
            field.take_if(|value| value.is_empty());
        }
        let invalid = |message: &str| Err(ApiError::Validation(message.into()));
        // PostgreSQL takes no NUL in a value to compare with.
        if [&self.q, &self.actor, &self.object_kind, &self.object_id]
            .into_iter()
            .flatten()
            .any(|value| value.contains('\0'))
        {
            return invalid("A filter can't hold the character U+0000.");
        }
        if let Some(group) = &self.group
            && !ACTIONS.iter().any(|(_, known)| known == group)
        {
            return invalid("There is no such group of actions.");
        }
        if let Some(outcome) = &self.outcome
            && !OUTCOMES.contains(&outcome.as_str())
        {
            return invalid("There is no such outcome.");
        }
        if self.from.zip(self.to).is_some_and(|(from, to)| from > to) {
            return invalid("The period ends before it starts.");
        }
        Ok(self)
    }

    /// Whether anything but the period narrows.
    pub fn narrows(&self) -> bool {
        [
            &self.q,
            &self.actor,
            &self.group,
            &self.outcome,
            &self.object_kind,
            &self.object_id,
        ]
        .iter()
        .any(|field| field.is_some())
    }

    /// The condition on the events `e`; the values to bind go to `binds`.
    pub(super) fn condition(&self, binds: &mut Vec<String>) -> String {
        let mut place = |value: String| {
            binds.push(value);
            format!("${}", binds.len())
        };
        let mut clauses = vec!["e.kind = 'event'".to_string()];
        if let Some(q) = &self.q {
            // Much of what a record says is in its outcome.
            let pattern = like_pattern(q);
            let own = place(pattern.clone());
            let outcome = place(pattern);
            clauses.push(format!(
                "(e.search LIKE {own} ESCAPE '\\' OR EXISTS (SELECT 1 FROM audit_events o \
                 WHERE o.of_seq = e.seq AND o.search LIKE {outcome} ESCAPE '\\'))"
            ));
        }
        for (column, value) in [
            ("actor_id", &self.actor),
            ("outcome", &self.outcome),
            ("object_kind", &self.object_kind),
            ("object_id", &self.object_id),
        ] {
            if let Some(value) = value {
                clauses.push(format!("e.{column} = {}", place(value.clone())));
            }
        }
        if let Some(group) = &self.group {
            // Our own codes, so they go into the statement as they are.
            let actions: Vec<String> = ACTIONS
                .iter()
                .filter(|(_, known)| known == group)
                .map(|(action, _)| format!("'{action}'"))
                .collect();
            clauses.push(format!("e.action IN ({})", actions.join(", ")));
        }
        if let Some(from) = self.from {
            clauses.push(format!("e.at >= {from}"));
        }
        if let Some(to) = self.to {
            clauses.push(format!("e.at < {to}"));
        }
        clauses.join(" AND ")
    }
}

fn like_pattern(part: &str) -> String {
    let mut out = String::from("%");
    for c in part.to_lowercase().chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Every record of a period, as a file whose completeness can be checked.
    #[default]
    All,
    /// The events a filter selects. Such a file cannot be checked.
    Filtered,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Jsonl,
    Csv,
}

/// The first and the last number up to `upto` whose time is in `[from, to)`.
/// The clock may have gone back, so records between them may lie outside.
pub struct Span {
    pub first: Option<i64>,
    pub last: Option<i64>,
}

impl Span {
    pub async fn of(
        state: &AppState,
        from: Option<i64>,
        to: Option<i64>,
        upto: i64,
    ) -> sqlx::Result<Span> {
        let mut sql = format!(
            "SELECT MIN(seq) AS first, MAX(seq) AS last FROM audit_events \
             WHERE seq >= 1 AND seq <= {upto}"
        );
        if let Some(from) = from {
            sql.push_str(&format!(" AND at >= {from}"));
        }
        if let Some(to) = to {
            sql.push_str(&format!(" AND at < {to}"));
        }
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_one(&state.db.pool)
            .await?;
        Ok(Span {
            first: row.try_get("first")?,
            last: row.try_get("last")?,
        })
    }

    /// How many records there are from the start of the period, or of the log
    /// without one, to its end.
    pub async fn records(
        state: &AppState,
        from: Option<i64>,
        to: Option<i64>,
    ) -> sqlx::Result<u64> {
        let span = Span::of(state, from, to, i64::MAX).await?;
        let first = match from {
            Some(_) => span.first,
            None => Some(0),
        };
        let Some((first, last)) = first.zip(span.last) else {
            return Ok(0);
        };
        count(state, first, last).await
    }
}

async fn count(state: &AppState, first: i64, last: i64) -> sqlx::Result<u64> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE seq >= $1 AND seq <= $2")
            .bind(first)
            .bind(last)
            .fetch_one(&state.db.pool)
            .await?;
    Ok(u64::try_from(count).unwrap_or_default())
}

/// What is asked for of an export of all records.
#[derive(Debug, Clone, Copy)]
pub enum Wanted {
    Period {
        from: Option<i64>,
        to: Option<i64>,
    },
    /// Every record after this number.
    After(u64),
}

/// A file being written, a page of records at a time.
pub struct Export {
    state: AppState,
    /// The number the next line must have, or where the next events are looked for.
    next: i64,
    end: i64,
    /// What goes before the first record.
    head: Option<String>,
    /// `None` is every record; otherwise the events of a filter.
    filtered: Option<(Filter, Format)>,
    log: Id,
    /// The breaks somebody acknowledged: the file may go across them.
    forgiven: HashSet<Id>,
    /// The number and the hash of the body of the last line.
    before: (i64, [u8; 32]),
    /// How many records the file holds.
    pub records: u64,
    pub file_name: String,
}

impl Export {
    /// Every record that was asked for, up to the record `upto`, which is the
    /// one that tells of this export and bounds the file on the right.
    pub async fn all(state: &AppState, wanted: Wanted, upto: i64) -> Result<Export, ApiError> {
        let pool = &state.db.pool;
        let now = at_of(state, upto).await?;
        // A row below 1 is no record: a header cannot name it.
        let log_first: i64 = sqlx::query_scalar("SELECT MIN(seq) FROM audit_events WHERE seq >= 1")
            .fetch_one(pool)
            .await?;
        let mut header = ExportHeader {
            lodestore_audit: EXPORT_VERSION,
            log: sqlx::query_scalar("SELECT log_id FROM audit_head WHERE id = 1")
                .fetch_one(pool)
                .await?,
            ..ExportHeader::default()
        };
        // The number of the first line and of the last one.
        let (start, through, first, last) = match wanted {
            Wanted::Period { from, to } => {
                let to = to.map_or(now, |to| to.min(now));
                (header.from, header.to) = (from, Some(to));
                let span = Span::of(state, from, Some(to), upto).await?;
                // The record before the period that is older than it, or the
                // start of the log.
                let before: Option<i64> = match from {
                    Some(from) => {
                        sqlx::query_scalar(
                            "SELECT MAX(seq) FROM audit_events \
                             WHERE seq >= 1 AND seq < $1 AND at < $2",
                        )
                        .bind(span.first.unwrap_or(upto + 1))
                        .bind(from)
                        .fetch_one(pool)
                        .await?
                    }
                    None => None,
                };
                let start = before.unwrap_or(log_first);
                // The record after the period that is not older than its end.
                let after: Option<i64> = sqlx::query_scalar(
                    "SELECT MIN(seq) FROM audit_events \
                     WHERE at >= $1 AND seq >= $2 AND seq > $3 AND seq <= $4",
                )
                .bind(to)
                .bind(start)
                .bind(span.last.unwrap_or(0))
                .bind(upto)
                .fetch_one(pool)
                .await?;
                let edge = after.unwrap_or(upto);
                let through = anchored_edge(state, &header.log, to, edge, upto).await?;
                (start, through, span.first, span.last)
            }
            Wanted::After(asked) => {
                let after = i64::try_from(asked).unwrap_or(i64::MAX);
                if after >= upto {
                    return Err(ApiError::Validation(format!(
                        "The log has no record {after} yet, so it holds fewer records than you have."
                    )));
                }
                // Where the record asked for is gone, the file is after the last
                // one before it: an acknowledged gap is then seen whole. With none
                // before it, deleted or missing, the file starts with the log.
                let before: Option<i64> = sqlx::query_scalar(
                    "SELECT MAX(seq) FROM audit_events WHERE seq >= 1 AND seq <= $1",
                )
                .bind(after)
                .fetch_one(pool)
                .await?;
                header.after = Some(before.and_then(|n| u64::try_from(n).ok()).unwrap_or(asked));
                let start = before.unwrap_or(log_first);
                let first = before.map_or(log_first, |n| n + 1);
                let first = (first < upto).then_some(first);
                (start, upto, first, first.map(|_| upto - 1))
            }
        };
        let number = |seq: i64| u64::try_from(seq).unwrap_or_default();
        header.first = first.map(number);
        header.last = last.map(number);
        header.through = number(through);
        if log_first > 1 {
            header.service.extend(last_expiry(state, upto).await?);
        }
        let acknowledged = acknowledgements(state, &header.log, upto).await?;
        let forgiven = acknowledged
            .iter()
            .flat_map(|ack| ack.breaks.iter().copied())
            .collect();
        let outside = acknowledged
            .into_iter()
            .filter(|ack| ack.seq < start || ack.seq > through)
            .map(|ack| ack.line);
        fill(&mut header, outside.collect())?;
        let log = integrity::hex_bytes(&header.log).unwrap_or_default();
        let head = header.line().map_err(anyhow::Error::from)? + "\n";
        let from = match header.from {
            Some(from) => from,
            None => at_of(state, start).await?,
        };
        Ok(Export {
            state: state.clone(),
            next: start,
            end: through,
            head: Some(head),
            filtered: None,
            log,
            forgiven,
            before: (0, [0; 32]),
            records: count(state, start, through).await?,
            file_name: file_name(from, header.to.unwrap_or(now), Format::Jsonl),
        })
    }

    /// The events of `filter` up to the record `upto`, as JSON Lines or CSV.
    pub async fn filtered(
        state: &AppState,
        filter: Filter,
        format: Format,
        upto: i64,
    ) -> Result<Export, ApiError> {
        let mut binds = Vec::new();
        let condition = filter.condition(&mut binds);
        let sql =
            format!("SELECT COUNT(*) FROM audit_events e WHERE {condition} AND e.seq <= {upto}");
        let mut query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
        for value in &binds {
            query = query.bind(value.as_str());
        }
        let records = query.fetch_one(&state.db.pool).await?;
        let from = match filter.from {
            Some(from) => from,
            None => {
                sqlx::query_scalar("SELECT MIN(at) FROM audit_events")
                    .fetch_one(&state.db.pool)
                    .await?
            }
        };
        let to = match filter.to {
            Some(to) => to,
            None => at_of(state, upto).await?,
        };
        Ok(Export {
            state: state.clone(),
            next: 0,
            end: upto,
            head: (format == Format::Csv).then(|| csv_row(&COLUMNS)),
            filtered: Some((filter, format)),
            log: Id::default(),
            forgiven: HashSet::new(),
            before: (0, [0; 32]),
            records: u64::try_from(records).unwrap_or_default(),
            file_name: file_name(from, to, format),
        })
    }

    /// The next part of the file; `None` after the last one. An export of all
    /// records fails rather than leave a gap: retention may delete the start of
    /// the log while the file is being read.
    pub async fn next_chunk(&mut self) -> io::Result<Option<String>> {
        let mut out = self.head.take().unwrap_or_default();
        if self.next <= self.end {
            match self.filtered.clone() {
                None => self.lines(&mut out).await?,
                Some((filter, format)) => self.events(&filter, format, &mut out).await?,
            }
        }
        Ok((!out.is_empty()).then_some(out))
    }

    async fn lines(&mut self, out: &mut String) -> io::Result<()> {
        let rows = sqlx::query(
            "SELECT seq, hash, seals, body FROM audit_events \
             WHERE seq >= $1 AND seq <= $2 ORDER BY seq LIMIT $3",
        )
        .bind(self.next)
        .bind(self.end)
        .bind(PAGE)
        .fetch_all(&self.state.db.pool)
        .await
        .map_err(io::Error::other)?;
        let gone = |seq: i64| {
            io::Error::other(format!(
                "record {seq} left the audit log during the export; ask for it again"
            ))
        };
        if rows.is_empty() {
            return Err(gone(self.next));
        }
        for row in &rows {
            let seq = row.try_get::<i64, _>("seq").map_err(io::Error::other)?;
            let body: String = row.try_get("body").map_err(io::Error::other)?;
            if seq != self.next && !self.across(seq, &body) {
                return Err(gone(self.next));
            }
            out.push_str(&line(row).map_err(io::Error::other)?);
            out.push('\n');
            self.before = (seq, record_hash(body.as_bytes()));
            self.next = seq.saturating_add(1);
        }
        Ok(())
    }

    /// Whether the numbers that are missing before the row `seq` were
    /// acknowledged.
    fn across(&self, seq: i64, body: &str) -> bool {
        let named = Envelope::parse(body).ok().map(|e| e.prev);
        let named = named.and_then(|prev| integrity::hex_bytes(&prev));
        let log = self.log;
        let (left, hash) = &self.before;
        let id = break_id(&log, *left, hash, seq, &named.unwrap_or_default());
        self.forgiven.contains(&id)
    }

    async fn events(
        &mut self,
        filter: &Filter,
        format: Format,
        out: &mut String,
    ) -> io::Result<()> {
        let mut binds = Vec::new();
        let condition = filter.condition(&mut binds);
        let sql = format!(
            "SELECT e.seq, e.at, e.action, e.body FROM audit_events e \
             WHERE {condition} AND e.seq >= {} AND e.seq <= {} ORDER BY e.seq LIMIT {PAGE}",
            self.next, self.end
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for value in &binds {
            query = query.bind(value.as_str());
        }
        let rows = query
            .fetch_all(&self.state.db.pool)
            .await
            .map_err(io::Error::other)?;
        self.next = match rows.last() {
            Some(row) if rows.len() as i64 == PAGE => {
                row.try_get::<i64, _>("seq").map_err(io::Error::other)? + 1
            }
            _ => self.end + 1,
        };
        for item in api::items(&self.state, &rows)
            .await
            .map_err(io::Error::other)?
        {
            match format {
                Format::Jsonl => {
                    out.push_str(&serde_json::to_string(&item).map_err(io::Error::other)?);
                    out.push('\n');
                }
                Format::Csv => out.push_str(&csv_item(&item)),
            }
        }
        Ok(())
    }

    /// The file as a response body, read as fast as the client takes it.
    pub fn into_body(mut self) -> Body {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(
            async move {
                loop {
                    let chunk = match self.next_chunk().await {
                        Ok(Some(chunk)) => Ok(Bytes::from(chunk)),
                        Ok(None) => return,
                        Err(error) => {
                            tracing::warn!(%error, "an export of the audit log failed");
                            Err(error)
                        }
                    };
                    let failed = chunk.is_err();
                    // A client that left takes no more.
                    if tx.send(chunk).await.is_err() || failed {
                        return;
                    }
                }
            }
            .in_current_span(),
        );
        Body::from_stream(ReceiverStream::new(rx))
    }
}

/// A row of `seq, hash, seals, body` as a line of an export.
fn line(row: &AnyRow) -> sqlx::Result<String> {
    let seals: String = row.try_get("seals")?;
    let seals: Vec<Seal> = match seals.as_str() {
        "" => Vec::new(),
        json => serde_json::from_str(json).unwrap_or_else(|error| {
            tracing::warn!(%error, "the seals of an audit record cannot be read");
            Vec::new()
        }),
    };
    Ok(export_line(
        row.try_get::<String, _>("hash")?.as_str(),
        &seals,
        row.try_get::<String, _>("body")?.as_str(),
    ))
}

/// The record that says where a log whose start was deleted begins.
async fn last_expiry(state: &AppState, upto: i64) -> sqlx::Result<Option<String>> {
    let row = sqlx::query(
        "SELECT hash, seals, body FROM audit_events WHERE action = 'audit.expired' \
         AND kind = 'event' AND outcome = 'done' AND seq >= 1 AND seq <= $1 \
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(upto)
    .fetch_optional(&state.db.pool)
    .await?;
    row.as_ref().map(line).transpose()
}

/// An acknowledgement in force, and its record as a line of an export.
struct Acknowledged {
    seq: i64,
    breaks: Vec<Id>,
    line: String,
}

/// Those of the log `log`, by number: the records there are up to `upto`, and
/// those kept after theirs expired, sealed again for a reader of a file.
async fn acknowledgements(
    state: &AppState,
    log: &str,
    upto: i64,
) -> sqlx::Result<Vec<Acknowledged>> {
    let memory = stores::current(state);
    let keys = memory.keys();
    let ack = |body: &str| {
        let record = Record::parse(body).ok()?;
        let ack = Acknowledgement::from_record(&record)?;
        (ack.log == log).then_some(ack)
    };
    let rows = sqlx::query(
        "SELECT seq, hash, seals, body FROM audit_events \
         WHERE action = 'audit.acknowledge_gap' AND kind = 'event' AND outcome = 'done' \
         AND seq >= 1 AND seq <= $1 ORDER BY seq",
    )
    .bind(upto)
    .fetch_all(&state.db.pool)
    .await?;
    let mut found = BTreeMap::new();
    for kept in &memory.kept {
        if let Some(said) = ack(&kept.body) {
            let digest = record_hash(kept.body.as_bytes());
            let seals = seal::missing(&keys, &digest, &[]);
            let hash = data_encoding::HEXLOWER.encode(&digest);
            let line = export_line(&hash, &seals, &kept.body);
            found.insert(kept.seq, (said.gap.breaks, line));
        }
    }
    for row in &rows {
        let seq: i64 = row.try_get("seq")?;
        let body: String = row.try_get("body")?;
        let seals = seal::parse(&row.try_get::<String, _>("seals")?);
        let digest = record_hash(body.as_bytes());
        if let Some(said) = ack(&body)
            && is_sealed(&keys, seq, &digest, &seals)
        {
            found.insert(seq, (said.gap.breaks, line(row)?));
        }
    }
    Ok(found
        .into_iter()
        .map(|(seq, (breaks, line))| Acknowledged { seq, breaks, line })
        .collect())
}

/// Adds `lines` to the header, the latest ones if not all of them fit. A reader
/// then finds a gap nothing covers, and says so.
fn fill(header: &mut ExportHeader, lines: Vec<String>) -> anyhow::Result<()> {
    let size = |line: &String| serde_json::to_string(line).map(|json| json.len() + 1);
    let room = MAX_HEADER.saturating_sub(header.line()?.len());
    let mut taken = 0;
    let mut first = lines.len();
    for (index, line) in lines.iter().enumerate().rev() {
        taken += size(line)?;
        if taken > room {
            break;
        }
        first = index;
    }
    header.service.extend(lines.into_iter().skip(first));
    Ok(())
}

/// The right edge of a file of a period that ends at `to`: `base`, or a later
/// record an anchor signs, so that a reader can tell the end was not cut. It
/// never leaves beyond it an anchor the server knows that was made before `to`:
/// a reader takes that for a cut end.
async fn anchored_edge(
    state: &AppState,
    log: &str,
    to: i64,
    base: i64,
    upto: i64,
) -> sqlx::Result<i64> {
    let log: Id = integrity::hex_bytes(log).unwrap_or_default();
    let memory = stores::current(state);
    let mut stores: BTreeMap<String, Vec<Anchor>> = BTreeMap::new();
    if let Some(read) = integrity::last_read(state) {
        for (id, anchor) in read.matched() {
            stores.entry(id.into()).or_default().push(anchor);
        }
    }
    for (id, known) in &memory.stores {
        let held = [known.placed, known.matched].into_iter().flatten();
        let anchors = stores.entry(id.clone()).or_default();
        anchors.extend(held.chain(known.former.iter().copied()));
    }
    let known: Vec<Anchor> = stores
        .values()
        .flatten()
        .copied()
        .chain(memory.gone.iter().map(|gone| gone.anchor))
        .chain(state.audit.anchors.puts())
        .filter(|anchor| anchor.log == log)
        .collect();
    let last = upto.min(base.saturating_add(TO_AN_ANCHOR));
    let numbers: BTreeSet<i64> = known
        .iter()
        .map(|anchor| anchor.seq)
        .filter(|seq| (base..=last).contains(seq))
        .collect();
    if numbers.is_empty() {
        return Ok(base);
    }
    let list: Vec<String> = numbers.iter().map(i64::to_string).collect();
    let sql = format!(
        "SELECT seq FROM audit_events WHERE seq IN ({}) AND at >= {to}",
        list.join(", ")
    );
    let reached: BTreeSet<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_all(&state.db.pool)
        .await?
        .into_iter()
        .collect();
    // The farthest of the nearest ones of the repositories.
    let nearest = stores.values().filter_map(|anchors| {
        let own = anchors.iter().filter(|a| a.log == log);
        own.map(|a| a.seq).filter(|seq| reached.contains(seq)).min()
    });
    let early = known.iter().filter(|a| a.created < to).map(|a| a.seq);
    let least = nearest.chain(early).fold(base, i64::max);
    Ok(reached.range(least..).next().copied().unwrap_or(base))
}

async fn at_of(state: &AppState, seq: i64) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT at FROM audit_events WHERE seq = $1")
        .bind(seq)
        .fetch_one(&state.db.pool)
        .await
}

fn file_name(from: i64, to: i64, format: Format) -> String {
    let date = |ms: i64| {
        Timestamp::from_millisecond(ms)
            .map(|at| at.to_string().chars().take(10).collect::<String>())
            .unwrap_or_else(|_| "unknown".into())
    };
    let extension = match format {
        Format::Jsonl => "jsonl",
        Format::Csv => "csv",
    };
    format!("lodestore-audit-{}-{}.{extension}", date(from), date(to))
}

/// A quoted CSV cell that a spreadsheet shows and does not run: a value that
/// starts like a formula gets an apostrophe.
pub fn csv_cell(value: &str) -> String {
    let formula = value.starts_with([
        '=', '+', '-', '@', '\t', '\r', '\n', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
    ]);
    let guard = if formula { "'" } else { "" };
    format!("\"{guard}{}\"", value.replace('"', "\"\""))
}

fn csv_row(cells: &[impl AsRef<str>]) -> String {
    let cells: Vec<String> = cells.iter().map(|cell| csv_cell(cell.as_ref())).collect();
    cells.join(",") + "\r\n"
}

fn json_or_nothing(value: &impl serde::Serialize, empty: bool) -> String {
    if empty {
        return String::new();
    }
    serde_json::to_string(value).unwrap_or_default()
}

fn csv_item(item: &AuditItem) -> String {
    let time = |ms: i64| {
        Timestamp::from_millisecond(ms).map_or_else(|_| ms.to_string(), |at| at.to_string())
    };
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    let actor = item.actor.as_ref();
    let object = item.object.as_ref();
    let cells = [
        item.seq.to_string(),
        time(item.at),
        actor.map_or_else(String::new, |actor| actor.kind.clone()),
        actor.map_or_else(String::new, |actor| text(&actor.name)),
        actor.map_or_else(String::new, |actor| text(&actor.id)),
        actor
            .and_then(|actor| actor.owner.as_ref())
            .map_or_else(String::new, |owner| owner.name.clone()),
        text(&item.address),
        item.action.clone(),
        object.map_or_else(String::new, |object| object.kind.clone()),
        object.map_or_else(String::new, |object| text(&object.name)),
        object.map_or_else(String::new, |object| text(&object.id)),
        item.outcome.clone(),
        text(&item.code),
        json_or_nothing(&item.changes, item.changes.is_empty()),
        json_or_nothing(&item.details, item.details.is_empty()),
        item.count
            .map_or_else(String::new, |count| count.to_string()),
        item.first_at.map_or_else(String::new, time),
    ];
    csv_row(&cells)
}

#[cfg(test)]
mod tests {
    use super::csv_cell;

    #[test]
    fn a_formula_gets_an_apostrophe() {
        for value in ["=1", "+1", "-1", "@a", "\ta", "\ra", "\na", "\u{ff1d}1"] {
            assert_eq!(csv_cell(value), format!("\"'{value}\""));
        }
        assert_eq!(csv_cell("a=\"b\",c"), "\"a=\"\"b\"\",c\"");
        assert_eq!(csv_cell(""), "\"\"");
    }
}
