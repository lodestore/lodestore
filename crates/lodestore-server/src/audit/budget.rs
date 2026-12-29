//! How much one account may add to the log, and the room left on the disk under
//! it. Both are asked before an action's intent is written, so the log grows by
//! a bounded amount however much somebody does.
//!
//! An account is the sessions of a user, the tokens of a user, or all visitors
//! of the demo; one token and one address of the demo may take at most half of
//! theirs. Accounts live in memory, one set per process.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sqlx::Row;

use super::Entry;
use crate::auth::access::Role;
use crate::auth::limits::bucket;
use crate::auth::tokens::Principal;
use crate::db::{Dialect, now_ms};
use crate::error::ApiError;
use crate::state::AppState;

/// What an account holds when nothing was taken from it.
pub const ACCOUNT_BYTES: i64 = 8 * 1024 * 1024;
/// What an account gets back in an hour.
pub const ACCOUNT_BYTES_PER_HOUR: i64 = 512 * 1024;
/// Reserved for an action until the size of its records is known.
pub const HOLD_BYTES: i64 = 8 * 1024;
/// Below this much room for a SQLite database, only what restores access or the
/// hosts may add to the log.
pub const RESERVE_BYTES: u64 = 256 * 1024 * 1024;

/// The code of a refusal for an empty account.
pub(crate) const LOG_BUDGET: &str = "log_budget";

/// How long an empty account takes to fill.
const FILL_MS: f64 = (ACCOUNT_BYTES / ACCOUNT_BYTES_PER_HOUR) as f64 * 3_600_000.0;
/// How long one look at the disk is believed.
const DISK_CHECKED_FOR: Duration = Duration::from_secs(10);
const PRUNE_ABOVE: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Account {
    Sessions(String),
    Tokens(String),
    /// One token's share of its owner's account.
    Token(String),
    Demo,
    /// One address's share of the demo's account.
    DemoAddress(IpAddr),
}

impl Account {
    /// What it holds when full; every account fills in 16 hours.
    fn size(&self, account: i64) -> f64 {
        match self {
            Account::Token(_) | Account::DemoAddress(_) => account as f64 / 2.0,
            Account::Sessions(_) | Account::Tokens(_) | Account::Demo => account as f64,
        }
    }
}

struct Level {
    left: f64,
    at: i64,
}

/// An account that is not here is full.
#[derive(Default)]
struct Levels(HashMap<Account, Level>);

impl Levels {
    fn left(&self, account: &Account, size: i64, now: i64) -> f64 {
        let full = account.size(size);
        self.0.get(account).map_or(full, |level| {
            let back = full * (now - level.at).max(0) as f64 / FILL_MS;
            (level.left + back).min(full)
        })
    }

    fn add(&mut self, account: &Account, bytes: f64, size: i64, now: i64) {
        let full = account.size(size);
        // The floor: what an account owes is cleared within one refill.
        let left = (self.left(account, size, now) + bytes).max(-full);
        if left >= full {
            self.0.remove(account);
        } else {
            self.0.insert(account.clone(), Level { left, at: now });
        }
    }

    /// Takes `bytes` from each of `accounts` if all have that much, else says
    /// in how many seconds they will.
    fn hold(&mut self, accounts: &[Account], bytes: i64, size: i64, now: i64) -> Result<(), u64> {
        if self.0.len() > PRUNE_ABOVE {
            let full: Vec<Account> = (self.0.keys())
                .filter(|account| self.left(account, size, now) >= account.size(size))
                .cloned()
                .collect();
            for account in full {
                self.0.remove(&account);
            }
        }
        let wait = accounts
            .iter()
            .filter_map(|account| {
                let short = bytes as f64 - self.left(account, size, now);
                let seconds = short * FILL_MS / account.size(size) / 1000.0;
                (short > 0.0).then(|| seconds.ceil() as u64)
            })
            .max();
        if let Some(wait) = wait {
            return Err(wait.max(1));
        }
        for account in accounts {
            self.add(account, -(bytes as f64), size, now);
        }
        Ok(())
    }
}

/// A logout or a revocation that runs without limit, of which there is one at a
/// time for a session or a token.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Once {
    SignOut(Vec<u8>),
    Revoke(String),
}

#[derive(Clone, Default)]
pub struct Budget {
    levels: Arc<Mutex<Levels>>,
    running: Arc<Mutex<HashSet<Once>>>,
    disk: Arc<Mutex<Option<(Instant, bool)>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Held while an exempt logout or revocation runs.
pub(crate) struct Alone {
    running: Arc<Mutex<HashSet<Once>>>,
    once: Once,
}

impl Drop for Alone {
    fn drop(&mut self) {
        lock(&self.running).remove(&self.once);
    }
}

/// The place an action has on its accounts. Dropping it replaces what was
/// reserved with what was written.
pub struct Permit {
    budget: Budget,
    accounts: Vec<Account>,
    size: i64,
    held: i64,
    /// What the permit costs if it is dropped as it is.
    charged: i64,
    spent: i64,
    /// Never refused.
    exempt: bool,
    _alone: Option<Alone>,
}

impl Permit {
    /// The action starts: from here what is held is charged, unless the size of
    /// its records is read.
    pub fn started(&mut self) {
        self.charged = self.held;
    }

    /// Before a transaction that brings the records of the action to `bytes`
    /// commits: takes what that is beyond the hold, or says why it may not.
    pub(crate) fn cover(&mut self, bytes: i64) -> Result<(), ApiError> {
        let extra = bytes - self.held;
        if self.exempt || extra <= 0 {
            return Ok(());
        }
        let now = now_ms();
        let mut levels = lock(&self.budget.levels);
        let smallest = (self.accounts.iter())
            .map(|account| account.size(self.size))
            .fold(f64::INFINITY, f64::min);
        if bytes as f64 > smallest {
            return Err(ApiError::TooManyRuns {
                message: "This writes more to the audit log than the limit allows at once. \
                          Make the change in smaller parts."
                    .into(),
                retry_after_s: (FILL_MS / 1000.0) as u64,
            });
        }
        if (levels.hold(&self.accounts, extra, self.size, now)).is_err() {
            // The refused attempt is charged too, so there must be room for both.
            let both = extra + HOLD_BYTES;
            let wait = levels.hold(&self.accounts, both, self.size, now);
            return Err(too_many(wait.err().unwrap_or(1)));
        }
        self.held = bytes;
        self.charged = bytes;
        Ok(())
    }

    /// Counts records the request wrote besides its own.
    pub fn spend(&mut self, bytes: i64) {
        self.spent += bytes;
    }

    /// Reads what the event `event` and its outcomes came to.
    pub async fn settle(mut self, state: &AppState, event: i64) {
        self.started();
        match bytes_of(&state.db.pool, event).await {
            Ok(bytes) => self.charged = bytes + self.spent,
            Err(error) => tracing::warn!(%error, "reading the size of an audit record failed"),
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut levels = lock(&self.budget.levels);
        let back = (self.held - self.charged) as f64;
        for account in &self.accounts {
            levels.add(account, back, self.size, now_ms());
        }
    }
}

/// The size of the records of the event `event`.
pub(crate) async fn bytes_of<'e>(
    on: impl sqlx::Executor<'e, Database = sqlx::Any>,
    event: i64,
) -> sqlx::Result<i64> {
    sqlx::query(
        "SELECT CAST(COALESCE(SUM(octet_length(body)), 0) AS BIGINT) AS n FROM audit_events \
         WHERE seq = $1 OR of_seq = $1",
    )
    .bind(event)
    .fetch_one(on)
    .await?
    .try_get("n")
}

/// The size of the records `first` to `last`.
pub(crate) async fn bytes_between(
    conn: &mut sqlx::AnyConnection,
    first: i64,
    last: i64,
) -> sqlx::Result<i64> {
    sqlx::query(
        "SELECT CAST(COALESCE(SUM(octet_length(body)), 0) AS BIGINT) AS n FROM audit_events \
         WHERE seq BETWEEN $1 AND $2",
    )
    .bind(first)
    .bind(last)
    .fetch_one(conn)
    .await?
    .try_get("n")
}

/// The accounts of `principal`; `None` is a visitor of the demo.
fn accounts(principal: Option<&Principal>, address: Option<IpAddr>) -> Vec<Account> {
    match principal {
        Some(Principal::Session(user)) if user.role != Role::Demo => {
            vec![Account::Sessions(user.user_id.clone())]
        }
        Some(Principal::Token { id, owner_id, .. }) => vec![
            Account::Tokens(owner_id.clone()),
            Account::Token(id.clone()),
        ],
        Some(Principal::Session(_)) | None => {
            let mut accounts = vec![Account::Demo];
            accounts.extend(address.map(|ip| Account::DemoAddress(bucket(ip))));
            accounts
        }
    }
}

fn permit(state: &AppState, accounts: Vec<Account>, held: i64, alone: Option<Alone>) -> Permit {
    Permit {
        budget: state.audit.budget.clone(),
        accounts,
        size: state.audit.account_bytes(),
        held,
        charged: 0,
        spent: 0,
        exempt: false,
        _alone: alone,
    }
}

/// Reserves a place for one action of `principal`, `None` for a visitor of the
/// demo, or says in how many seconds there will be one.
pub fn take(
    state: &AppState,
    principal: Option<&Principal>,
    address: Option<IpAddr>,
    now: i64,
) -> Result<Permit, u64> {
    let accounts = accounts(principal, address);
    let size = state.audit.account_bytes();
    lock(&state.audit.budget.levels).hold(&accounts, HOLD_BYTES, size, now)?;
    Ok(permit(state, accounts, HOLD_BYTES, None))
}

/// Takes the size of record `record` from the account of the sessions of
/// `user_id`, for a sign-in or a password change, which no limit stops. Not
/// for an administrator, whom none does.
pub async fn charge(state: &AppState, user_id: &str, record: i64) {
    let bytes = bytes_of(&state.db.pool, record)
        .await
        .inspect_err(|error| tracing::warn!(%error, "reading the size of an audit record failed"))
        .unwrap_or(HOLD_BYTES);
    let size = state.audit.account_bytes();
    let account = Account::Sessions(user_id.into());
    lock(&state.audit.budget.levels).add(&account, -(bytes as f64), size, now_ms());
}

/// Whether neither limit stops this action: `Some` for an administrator's
/// session, and for a user signing out or revoking a live token of their own,
/// so that whoever fills an account cannot keep its owner from closing the
/// door. A visitor of the demo may only sign out. The one place that decides.
async fn exempt(
    state: &AppState,
    principal: Option<&Principal>,
    action: &str,
    object: Option<&str>,
) -> Option<Option<Alone>> {
    // A token is stopped like anything else.
    let Some(Principal::Session(user)) = principal else {
        return None;
    };
    if user.role == Role::Admin {
        return Some(None);
    }
    let once = match action {
        "auth.sign_out" => Once::SignOut(user.id_hash.clone()),
        "token.revoke" if user.role != Role::Demo => Once::Revoke(object?.into()),
        _ => return None,
    };
    if !lock(&state.audit.budget.running).insert(once.clone()) {
        return None;
    }
    let alone = Alone {
        running: state.audit.budget.running.clone(),
        once,
    };
    // Read only now: whoever ran before this has already ended the session or the token.
    let live = match &alone.once {
        Once::SignOut(session) => {
            sqlx::query("SELECT 1 FROM sessions WHERE id_hash = $1")
                .bind(session.clone())
                .fetch_optional(&state.db.pool)
                .await
        }
        Once::Revoke(token) => {
            sqlx::query(
                "SELECT 1 FROM api_tokens WHERE id = $1 AND owner_user_id = $2 \
                 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $3)",
            )
            .bind(token.clone())
            .bind(user.user_id.clone())
            .bind(now_ms())
            .fetch_optional(&state.db.pool)
            .await
        }
    };
    matches!(live, Ok(Some(_))).then_some(Some(alone))
}

/// Asked before the intent of `action`: its place in the log, or why it may not
/// start. `entry` is who asks and from where, for the record of a refusal.
pub(crate) async fn admit(
    state: &AppState,
    action: &'static str,
    principal: Option<&Principal>,
    object: Option<&str>,
    mut entry: Entry,
) -> Result<Permit, ApiError> {
    let address = entry.address.as_deref().and_then(|a| a.parse().ok());
    if let Some(alone) = exempt(state, principal, action, object).await {
        // An administrator's records count against nothing, so that a demotion
        // does not find the account empty.
        let admin = matches!(principal, Some(Principal::Session(u)) if u.role == Role::Admin);
        let accounts = match admin {
            true => Vec::new(),
            false => accounts(principal, address),
        };
        let mut permit = permit(state, accounts, 0, alone);
        permit.exempt = true;
        return Ok(permit);
    }
    if disk_is_low(state).await {
        return Err(ApiError::AuditUnavailable {
            action,
            disk_full: true,
        });
    }
    match take(state, principal, address, now_ms()) {
        Ok(permit) => Ok(permit),
        Err(retry_after_s) => {
            entry.outcome = lodestore_format::audit::Outcome::Refused;
            entry.code = Some(LOG_BUDGET.into());
            super::refusals::refused(state, entry).await;
            Err(too_many(retry_after_s))
        }
    }
}

fn too_many(retry_after_s: u64) -> ApiError {
    let minutes = retry_after_s.div_ceil(60);
    let unit = if minutes == 1 { "minute" } else { "minutes" };
    ApiError::TooManyRuns {
        message: format!("Too many actions in a short time. Try again in {minutes} {unit}."),
        retry_after_s,
    }
}

/// Whether a SQLite database has less than `RESERVE_BYTES` to grow into: the
/// free space of its disk and the pages it has free inside. `false` on
/// PostgreSQL, whose disk the server does not see, and when it cannot be told.
pub async fn disk_is_low(state: &AppState) -> bool {
    if state.db.dialect != Dialect::Sqlite {
        return false;
    }
    let substitute = state.audit.free_disk_bytes();
    if substitute.is_none()
        && let Some((at, low)) = *lock(&state.audit.budget.disk)
        && at.elapsed() < DISK_CHECKED_FOR
    {
        return low;
    }
    let low = match room(state, substitute).await {
        Ok(room) => room < RESERVE_BYTES,
        Err(error) => {
            tracing::warn!(%error, "reading the free space of the database failed");
            false
        }
    };
    *lock(&state.audit.budget.disk) = Some((Instant::now(), low));
    low
}

/// The bytes the database can still grow by; `free` stands for the disk's.
async fn room(state: &AppState, free: Option<u64>) -> anyhow::Result<u64> {
    let row = sqlx::query(
        "SELECT d.file AS file, f.freelist_count * p.page_size AS inside \
         FROM pragma_database_list AS d, pragma_freelist_count() AS f, pragma_page_size() AS p \
         WHERE d.name = 'main'",
    )
    .fetch_one(&state.db.pool)
    .await?;
    let inside = u64::try_from(row.try_get::<i64, _>("inside")?)?;
    let free = match free {
        Some(free) => free,
        None => {
            let file: String = row.try_get("file")?;
            let disk = rustix::fs::statvfs(Path::new(&file))?;
            disk.f_bavail.saturating_mul(disk.f_frsize)
        }
    };
    Ok(free.saturating_add(inside))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000;

    fn left(levels: &Levels, account: &Account, now: i64) -> i64 {
        levels.left(account, ACCOUNT_BYTES, now) as i64
    }

    #[test]
    fn an_account_fills_again_at_its_rate() {
        let (user, token) = (Account::Sessions("u".into()), Account::Token("t".into()));
        let mut levels = Levels::default();
        for account in [&user, &token] {
            let all = account.size(ACCOUNT_BYTES);
            levels.add(account, -all, ACCOUNT_BYTES, 0);
            assert_eq!(left(&levels, account, 0), 0);
        }
        assert_eq!(left(&levels, &user, HOUR), ACCOUNT_BYTES_PER_HOUR);
        // A share is half as large and fills half as fast.
        assert_eq!(left(&levels, &token, HOUR), ACCOUNT_BYTES_PER_HOUR / 2);
        assert_eq!(left(&levels, &user, 1000 * HOUR), ACCOUNT_BYTES);
        assert_eq!(left(&levels, &token, 1000 * HOUR), ACCOUNT_BYTES / 2);

        // 8 KiB come back in 56.25 seconds.
        let wait = levels.hold(std::slice::from_ref(&user), HOLD_BYTES, ACCOUNT_BYTES, 0);
        assert_eq!(wait, Err(57));
        assert!(
            levels
                .hold(&[user], HOLD_BYTES, ACCOUNT_BYTES, 57_000)
                .is_ok()
        );
    }

    /// A client that waits as long as it is told has room for the same change,
    /// though the refused attempt was charged too.
    #[test]
    fn the_wait_covers_the_refused_attempt() {
        let user = Account::Sessions("u".into());
        let budget = Budget::default();
        lock(&budget.levels).add(
            &user,
            -(ACCOUNT_BYTES as f64) / 2.0,
            ACCOUNT_BYTES,
            now_ms(),
        );
        let hold = |now| {
            lock(&budget.levels).hold(std::slice::from_ref(&user), HOLD_BYTES, ACCOUNT_BYTES, now)
        };
        hold(now_ms()).unwrap();
        let mut permit = Permit {
            budget: budget.clone(),
            accounts: vec![user.clone()],
            size: ACCOUNT_BYTES,
            held: HOLD_BYTES,
            charged: HOLD_BYTES,
            spent: 0,
            exempt: false,
            _alone: None,
        };
        let change = ACCOUNT_BYTES / 2 + 64 * 1024;
        let Err(ApiError::TooManyRuns { retry_after_s, .. }) = permit.cover(change) else {
            panic!("there was room");
        };
        drop(permit);
        let later = now_ms() + retry_after_s as i64 * 1000;
        assert!(left(&lock(&budget.levels), &user, later) >= change);
    }

    #[test]
    fn a_debt_is_cleared_within_one_refill() {
        let user = Account::Sessions("u".into());
        let mut levels = Levels::default();
        levels.add(&user, -10.0 * ACCOUNT_BYTES as f64, ACCOUNT_BYTES, 0);
        assert_eq!(left(&levels, &user, 0), -ACCOUNT_BYTES);
        assert_eq!(left(&levels, &user, 16 * HOUR), 0);
    }

    #[test]
    fn a_place_is_reserved_before_the_size_is_known() {
        let user = [Account::Sessions("u".into())];
        let mut levels = Levels::default();
        let room = ACCOUNT_BYTES / HOLD_BYTES;
        for _ in 0..room {
            levels.hold(&user, HOLD_BYTES, ACCOUNT_BYTES, 0).unwrap();
        }
        assert!(levels.hold(&user, HOLD_BYTES, ACCOUNT_BYTES, 0).is_err());
        // What was given back in full leaves nothing to remember.
        levels.add(&user[0], ACCOUNT_BYTES as f64, ACCOUNT_BYTES, 0);
        assert!(levels.0.is_empty());
    }
}
