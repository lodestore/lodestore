//! What the server remembers about the repositories of the audit log: which it
//! trusted, where they were, the key each had then and the anchors it put
//! there. The row is sealed with the unlock key, so writing the database does
//! not change what the log trusts.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, PoisonError, RwLock};

use anyhow::Context;
use lodestore_format::audit::Record;
use lodestore_format::audit::SealKey;
use lodestore_format::audit::anchor::Anchor;
use lodestore_format::audit::verify::Acknowledgement;
use lodestore_format::crypto::Key32;
use lodestore_format::keys::{MasterKey, ReadKeys};
use serde::{Deserialize, Serialize};
use sqlx::{Any, Row, Transaction};
use tokio::sync::OwnedMutexGuard;
use zeroize::{Zeroize, Zeroizing};

use crate::catalog::{self, OpenRepository, RepositoryUnavailable};
use crate::db::{Dialect, now_ms};
use crate::repos::db::{ServerAccess, server_access};
use crate::state::AppState;

const VERSION: u32 = 1;
/// The most anchors remembered as gone, and the most that contradict the log,
/// until somebody acknowledges them. Ten years of one repository are 4,400.
pub(super) const MAX_HELD: usize = 5000;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Memory {
    version: u32,
    /// The list was lost, and not every repository has been decided on since.
    pub lost: bool,
    /// By the id of the repository.
    pub stores: BTreeMap<String, Known>,
    /// In the order their repositories were connected.
    pub witnesses: Vec<Witness>,
    /// Anchors that were put and are not there any more, until an
    /// administrator has acknowledged them.
    #[serde(default)]
    pub gone: Vec<Held>,
    /// The anchors that contradict the log: the log has to meet them, or an
    /// administrator to acknowledge them, wherever they were seen and whether
    /// they are still there. Of another log, one is enough.
    #[serde(default)]
    pub contrary: Vec<Held>,
    /// There were more of them than fit, and since then either a problem was
    /// open or a repository in use could not be read whole.
    #[serde(default)]
    pub incomplete: bool,
    /// The acknowledgements whose records have been deleted as expired.
    #[serde(default)]
    pub kept: Vec<Kept>,
}

/// A record as it was, and its number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    pub seq: i64,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Held {
    /// The repository it was put into.
    pub store: String,
    pub anchor: Anchor,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Known {
    pub name: String,
    pub place: Place,
    /// Whether the log still writes anchors there and waits for them.
    pub used: bool,
    /// The anchor the server put there last.
    pub placed: Option<Anchor>,
    /// The latest anchor a check found there and matched with the log.
    pub matched: Option<Anchor>,
    /// When the repository last answered for an anchor.
    pub alive_at: i64,
    /// Its place in `witnesses`; none while its key never opened.
    pub witness: Option<usize>,
    /// The anchors remembered of where it was, or of the key it had, before an
    /// administrator accepted a new one: the log still has to meet them.
    #[serde(default)]
    pub former: Vec<Anchor>,
    /// The latest decision of an administrator about it.
    #[serde(default)]
    pub decision: Option<Decision>,
}

impl Known {
    pub(super) fn points(&self) -> impl Iterator<Item = Anchor> {
        let held = [self.placed, self.matched].into_iter().flatten();
        held.chain(self.former.iter().copied())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub accepted: bool,
    pub name: String,
    pub at: i64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub backend: String,
    /// The options of the location without the pinned host key, as JSON.
    pub address: String,
    pub format_repo_id: [u8; 16],
    pub config_hash: [u8; 32],
}

/// A key that seals service records: of every repository the log ever trusted.
#[derive(Clone, Serialize, Deserialize)]
pub struct Witness {
    pub store: String,
    format_repo_id: [u8; 16],
    k_srv: [u8; 32],
    /// The last record there was when the repository was connected.
    since: i64,
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.k_srv.zeroize();
    }
}

/// A repository as the database names it now.
pub struct Found {
    pub name: String,
    pub place: Place,
    /// The pinned key of an SFTP host.
    pub(super) host_key: Option<String>,
    /// Of the master key in the same row; none if it does not open.
    k_srv: Option<Key32>,
}

impl Found {
    pub(crate) fn new(
        name: String,
        backend: String,
        location_json: &str,
        format_repo_id: [u8; 16],
        config_hash: [u8; 32],
        master: Option<MasterKey>,
    ) -> Found {
        let mut host_key = None;
        let address = serde_json::from_str::<BTreeMap<String, String>>(location_json)
            .ok()
            .and_then(|mut options| {
                host_key = options.remove("host_key");
                serde_json::to_string(&options).ok()
            })
            .unwrap_or_else(|| location_json.to_string());
        Found {
            name,
            place: Place {
                backend,
                address,
                format_repo_id,
                config_hash,
            },
            host_key,
            k_srv: master
                .map(|master| Zeroizing::new(*ReadKeys::derive(master, format_repo_id).k_srv())),
        }
    }

    fn from_access(name: String, access: &ServerAccess) -> Found {
        let master = <[u8; 32]>::try_from(access.master.as_slice()).ok();
        Found::new(
            name,
            access.location.backend.clone(),
            &access.location_json,
            access.format_repo_id,
            access.config_hash,
            master.map(MasterKey::from_bytes),
        )
    }
}

/// How a repository differs from what the log remembers of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Differs {
    Moved,
    Contents,
    Key,
    Missing,
    Unknown,
    Lost,
}

impl Differs {
    pub fn code(self) -> &'static str {
        match self {
            Differs::Moved => "moved",
            Differs::Contents => "contents",
            Differs::Key => "key",
            Differs::Missing => "missing",
            Differs::Unknown => "unknown",
            Differs::Lost => "lost",
        }
    }
}

fn differs(memory: &Memory, id: &str, found: Option<&Found>) -> Option<Differs> {
    let Some(known) = memory.stores.get(id) else {
        return Some(if memory.lost {
            Differs::Lost
        } else {
            Differs::Unknown
        });
    };
    let Some(found) = found else {
        return Some(Differs::Missing);
    };
    if (known.place.format_repo_id, known.place.config_hash)
        != (found.place.format_repo_id, found.place.config_hash)
    {
        return Some(Differs::Contents);
    }
    let witness = known.witness.and_then(|index| memory.witnesses.get(index));
    // `blake3::Hash` compares in constant time.
    let same = witness.zip(found.k_srv.as_ref()).is_some_and(|(w, k_srv)| {
        blake3::Hash::from_bytes(w.k_srv) == blake3::Hash::from_bytes(**k_srv)
    });
    if !same {
        return Some(Differs::Key);
    }
    // Last, so that another address does not hide the rest.
    let here = (&found.place.backend, &found.place.address);
    ((&known.place.backend, &known.place.address) != here).then_some(Differs::Moved)
}

/// A repository the log knows of or finds in the database.
pub struct Listed {
    pub id: String,
    pub name: String,
    pub differs: Option<Differs>,
    /// Where the database says it is now; none if it has no row, or one that
    /// does not say.
    pub place: Option<Place>,
    pub(super) host_key: Option<String>,
}

/// Every repository the log remembers or the database has, and how each
/// differs. The only list of repositories the log works from.
pub fn compare(memory: &Memory, found: &BTreeMap<String, Found>) -> Vec<Listed> {
    let mut ids: Vec<&String> = memory.stores.keys().chain(found.keys()).collect();
    ids.sort();
    ids.dedup();
    ids.into_iter()
        .map(|id| {
            let now = found.get(id);
            let known = memory.stores.get(id);
            Listed {
                id: id.clone(),
                name: now
                    .map(|f| f.name.clone())
                    .or_else(|| known.map(|k| k.name.clone()))
                    .unwrap_or_default(),
                differs: differs(memory, id, now),
                place: now
                    .map(|f| f.place.clone())
                    .filter(|p| !p.backend.is_empty()),
                host_key: now.and_then(|f| f.host_key.clone()),
            }
        })
        .collect()
}

/// Whether the database failed, rather than answered with a value that says
/// nothing: SQLite takes any type into any column.
pub(super) fn database_failed(error: &anyhow::Error) -> bool {
    use sqlx::Error::{ColumnDecode, Decode};
    let error = error.downcast_ref::<sqlx::Error>();
    error.is_some_and(|error| !matches!(error, ColumnDecode { .. } | Decode(_)))
}

/// The row of a repository without its secrets; none if there is no row. A
/// value that cannot be read is an empty one, and the id stands for the name.
async fn row_facts(state: &AppState, id: &str) -> anyhow::Result<Option<Found>> {
    let row = sqlx::query(
        "SELECT name, backend, location_json, format_repo_id, config_hash \
         FROM repositories WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db.pool)
    .await;
    // Text that is not UTF-8 spoils the whole row.
    let row = match row {
        Err(sqlx::Error::Decode(_)) => return Ok(Some(unreadable(id))),
        row => row?,
    };
    Ok(row.map(|row| {
        let bytes = |column: &str| row.try_get::<Vec<u8>, _>(column).unwrap_or_default();
        Found::new(
            row.try_get("name").unwrap_or_else(|_| id.to_string()),
            row.try_get("backend").unwrap_or_default(),
            &row.try_get::<String, _>("location_json")
                .unwrap_or_default(),
            bytes("format_repo_id").try_into().unwrap_or_default(),
            bytes("config_hash").try_into().unwrap_or_default(),
            None,
        )
    }))
}

/// A repository of whose row nothing can be read.
fn unreadable(id: &str) -> Found {
    Found::new(id.into(), String::new(), "", [0; 16], [0; 32], None)
}

/// One repository and, if its secrets open, the access they give.
async fn find(state: &AppState, id: &str) -> anyhow::Result<Option<(Found, Option<ServerAccess>)>> {
    let access = server_access(state, id).await;
    let row = row_facts(state, id).await?;
    Ok(match (row, access) {
        (Some(row), Ok(access)) => Some((Found::from_access(row.name, &access), Some(access))),
        (Some(row), Err(error)) => {
            // A failing database is not a changed repository.
            if database_failed(&error) {
                return Err(error);
            }
            tracing::warn!(repository = id, %error, "the access to a repository does not open");
            Some((row, None))
        }
        (None, _) => None,
    })
}

async fn found(state: &AppState) -> anyhow::Result<BTreeMap<String, Found>> {
    // In SQLite an id can be anything, and one that is not text would spoil the
    // list; such a row is known by its bytes.
    let query = match state.db.dialect {
        Dialect::Sqlite => "SELECT hex(id) AS id, typeof(id) = 'text' AS is_text FROM repositories",
        Dialect::Postgres => "SELECT id, 1 AS is_text FROM repositories",
    };
    let rows = sqlx::query(query).fetch_all(&state.db.pool).await?;
    let mut found = BTreeMap::new();
    for row in rows {
        let mut id: String = row.try_get("id")?;
        if state.db.dialect == Dialect::Sqlite {
            let text = data_encoding::HEXUPPER.decode(id.as_bytes()).ok();
            let text = text.filter(|_| row.try_get::<i64, _>("is_text").is_ok_and(|t| t == 1));
            match text.and_then(|bytes| String::from_utf8(bytes).ok()) {
                Some(text) => id = text,
                None => {
                    let id = format!("x'{id}'");
                    found.insert(id.clone(), unreadable(&id));
                    continue;
                }
            }
        }
        if let Some((facts, _)) = find(state, &id).await? {
            found.insert(id, facts);
        }
    }
    Ok(found)
}

/// [`compare`] against the database as it is now.
pub async fn list(state: &AppState) -> anyhow::Result<Vec<Listed>> {
    list_of(state, &current(state)).await
}

/// [`list`] for a memory somebody holds on to.
pub async fn list_of(state: &AppState, memory: &Memory) -> anyhow::Result<Vec<Listed>> {
    let mut found = found(state).await?;
    // One the server connected after `memory` was taken is not one added past
    // it. Asked after the rows, and `coming` before the memory: an id leaves
    // the first only once it is in the second. Takes no lock of the writer:
    // some callers hold it.
    if found.keys().any(|id| !memory.stores.contains_key(id)) {
        let coming = state.audit.stores.coming();
        let now = current(state);
        found.retain(|id, _| {
            memory.stores.contains_key(id) || !(coming.contains(id) || now.stores.contains_key(id))
        });
    }
    Ok(compare(memory, &found))
}

/// The repository the database names now, if it opens with its own key: one an
/// administrator can accept in place of what the log remembers. `Err` says why
/// it cannot be.
pub(super) async fn acceptable(state: &AppState, id: &str) -> Result<Found, String> {
    tokio::time::timeout(state.audit.store_wait(), opens(state, id))
        .await
        .unwrap_or_else(|_| Err("It did not answer in time.".into()))
}

async fn opens(state: &AppState, id: &str) -> Result<Found, String> {
    let found = find(state, id)
        .await
        .map_err(|error| format!("{error:#}"))?;
    let Some((found, access)) = found else {
        return Err("It is not connected any more.".into());
    };
    let Some(access) = access else {
        return Err("The server's access to it does not open.".into());
    };
    let opened = catalog::open_with_access(state, id, access)
        .await
        .map_err(|error| format!("{error:#}"))?;
    if !own_key(&opened) {
        return Err("The server does not have its key.".into());
    }
    Ok(found)
}

/// The repository as the database names it now, without its secrets.
pub(super) async fn facts(state: &AppState, id: &str) -> anyhow::Result<Option<Found>> {
    Ok(found(state).await?.remove(id))
}

/// Whether the key opened is the one the repository says it has.
fn own_key(opened: &OpenRepository) -> bool {
    let public_key = opened.config.hpke.as_ref().map(|h| &h.public_key);
    public_key == Some(&opened.keys.public_key_bytes())
}

pub enum OpenError {
    Differs(Differs),
    Failed(anyhow::Error),
}

/// Opens a repository for the log, only if it is the one the log remembers:
/// what is compared is what is opened.
pub async fn open(state: &AppState, id: &str) -> Result<OpenRepository, OpenError> {
    let memory = current(state);
    if !memory.stores.contains_key(id) {
        return Err(OpenError::Differs(if memory.lost {
            Differs::Lost
        } else {
            Differs::Unknown
        }));
    }
    let found = find(state, id).await.map_err(OpenError::Failed)?;
    if let Some(change) = differs(&memory, id, found.as_ref().map(|(f, _)| f)) {
        return Err(OpenError::Differs(change));
    }
    let Some(access) = found.and_then(|(_, access)| access) else {
        return Err(OpenError::Differs(Differs::Key));
    };
    let opened = catalog::open_with_access(state, id, access)
        .await
        .map_err(|error| match error.downcast::<RepositoryUnavailable>() {
            Ok(_) => OpenError::Differs(Differs::Contents),
            Err(error) => OpenError::Failed(error),
        })?;
    if !own_key(&opened) {
        return Err(OpenError::Differs(Differs::Key));
    }
    Ok(opened)
}

impl Memory {
    /// What the kept records acknowledge.
    pub fn acknowledged(&self) -> Vec<Acknowledgement> {
        self.kept
            .iter()
            .filter_map(|kept| Acknowledgement::from_record(&Record::parse(&kept.body).ok()?))
            .collect()
    }

    /// Takes in a repository connected when record `since` was the last one.
    pub(crate) fn enter(&mut self, id: &str, found: Found, since: i64, now: i64) {
        let witness = found.k_srv.map(|k_srv| {
            self.witnesses.push(Witness {
                store: id.to_string(),
                format_repo_id: found.place.format_repo_id,
                k_srv: *k_srv,
                since,
            });
            self.witnesses.len() - 1
        });
        let known = Known {
            name: found.name,
            place: found.place,
            used: true,
            placed: None,
            matched: None,
            alive_at: now,
            witness,
            former: Vec::new(),
            decision: None,
        };
        self.stores.insert(id.to_string(), known);
    }

    /// Every anchor remembered: the log has to meet each.
    pub(super) fn points(&self) -> impl Iterator<Item = Anchor> {
        let known = self.stores.values().flat_map(Known::points);
        known.chain(self.contrary.iter().map(|held| held.anchor))
    }

    /// Accepts a repository as `found` names it now, when record `head` is the
    /// last one. While the list is lost its key counts for every record.
    pub(super) fn accept(&mut self, id: &str, found: Found, head: i64, now: i64) {
        let since = if self.lost { 0 } else { head };
        if !self.stores.contains_key(id) {
            return self.enter(id, found, since, now);
        }
        let Some(k_srv) = found.k_srv.as_ref() else {
            return;
        };
        // `blake3::Hash` compares in constant time.
        let own = self.witnesses.iter().position(|w| {
            w.store == id
                && w.format_repo_id == found.place.format_repo_id
                && blake3::Hash::from_bytes(w.k_srv) == blake3::Hash::from_bytes(**k_srv)
        });
        let witness = own.unwrap_or_else(|| {
            self.witnesses.push(Witness {
                store: id.to_string(),
                format_repo_id: found.place.format_repo_id,
                k_srv: **k_srv,
                since,
            });
            self.witnesses.len() - 1
        });
        let Some(known) = self.stores.get_mut(id) else {
            return;
        };
        if known.place != found.place || known.witness != Some(witness) {
            let old = [known.placed.take(), known.matched.take()];
            for anchor in old.into_iter().flatten() {
                if !known.former.contains(&anchor) {
                    known.former.push(anchor);
                }
            }
        }
        known.name = found.name;
        known.place = found.place;
        known.witness = Some(witness);
        (known.used, known.alive_at) = (true, now);
    }

    /// Stops waiting for a repository and writing to it; its key still seals.
    pub(super) fn decline(&mut self, id: &str, found: Option<Found>, now: i64) {
        if let Some(known) = self.stores.get_mut(id) {
            known.used = false;
            return;
        }
        let Some(found) = found else {
            return;
        };
        let known = Known {
            name: found.name,
            place: found.place,
            used: false,
            placed: None,
            matched: None,
            alive_at: now,
            witness: None,
            former: Vec::new(),
            decision: None,
        };
        self.stores.insert(id.to_string(), known);
    }

    /// No key is said to have come after record `head`: the log may have been
    /// cut short since it was connected.
    pub(super) fn lower_witnesses(&mut self, head: i64) {
        for witness in &mut self.witnesses {
            witness.since = witness.since.min(head);
        }
    }

    /// The keys that seal service records; none while the list is lost.
    pub fn keys(&self) -> Vec<SealKey> {
        if self.lost {
            return Vec::new();
        }
        self.witnesses
            .iter()
            .map(|w| SealKey {
                repo_id: w.format_repo_id,
                k_srv: Zeroizing::new(w.k_srv),
                since: w.since,
            })
            .collect()
    }
}

type Sealed = (Vec<u8>, Vec<u8>);

/// The memory of this process.
#[derive(Clone, Default)]
pub struct Stores {
    /// Held by whoever changes the memory: the row this process wrote last, and
    /// whether the memory has moved on since.
    writer: Arc<tokio::sync::Mutex<(Option<Sealed>, bool)>>,
    current: Arc<RwLock<Arc<Memory>>>,
    /// Repositories being connected: the row of one may be seen before the
    /// memory is published.
    coming: Arc<RwLock<BTreeSet<String>>>,
}

impl Stores {
    fn publish(&self, memory: Memory) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(memory);
    }

    fn coming(&self) -> BTreeSet<String> {
        let coming = self.coming.read();
        coming.unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// Says that the server itself is connecting a repository, until dropped: also
/// when the commit fails or is abandoned.
pub(crate) struct Coming<'a>(&'a Stores, String);

pub(crate) fn announce<'a>(state: &'a AppState, id: &str) -> Coming<'a> {
    let stores = &state.audit.stores;
    let mut coming = stores
        .coming
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    coming.insert(id.to_string());
    Coming(stores, id.to_string())
}

impl Drop for Coming<'_> {
    fn drop(&mut self) {
        let mut coming = self
            .0
            .coming
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        coming.remove(&self.1);
    }
}

pub fn current(state: &AppState) -> Arc<Memory> {
    let current = state.audit.stores.current.read();
    current.unwrap_or_else(PoisonError::into_inner).clone()
}

/// The memory, being changed. Dropped without [`Change::commit`], nothing changed.
pub struct Change {
    memory: Memory,
    writer: OwnedMutexGuard<(Option<Sealed>, bool)>,
}

impl Deref for Change {
    type Target = Memory;

    fn deref(&self) -> &Memory {
        &self.memory
    }
}

impl DerefMut for Change {
    fn deref_mut(&mut self) -> &mut Memory {
        &mut self.memory
    }
}

/// The only way to change the memory. Taken before any transaction.
pub async fn change(state: &AppState) -> Change {
    let writer = state.audit.stores.writer.clone().lock_owned().await;
    let memory = (*current(state)).clone();
    Change { memory, writer }
}

impl Change {
    /// Saves the memory as the last statement of `tx`, commits and publishes.
    pub async fn commit(
        mut self,
        state: &AppState,
        mut tx: Transaction<'_, Any>,
    ) -> anyhow::Result<()> {
        let sealed = seal(state, &self.memory)?;
        upsert(&mut *tx, &sealed).await?;
        if let Err(error) = tx.commit().await
            // The commit may have happened all the same.
            && read_row(state).await? != Some(sealed.clone())
        {
            return Err(error.into());
        }
        state.audit.stores.publish(self.memory);
        *self.writer = (Some(sealed), false);
        Ok(())
    }
}

/// A change that no record of the log depends on: the process works by it at
/// once, and [`sync`] saves it.
pub(crate) async fn update(state: &AppState, apply: impl FnOnce(&mut Memory)) {
    let mut change = change(state).await;
    apply(&mut change.memory);
    state.audit.stores.publish(change.memory);
    change.writer.1 = true;
}

/// Writes the row if the memory has changed, or the row is not the one this
/// process wrote.
pub(crate) async fn sync(state: &AppState) -> anyhow::Result<()> {
    let mut writer = state.audit.stores.writer.clone().lock_owned().await;
    let (written, changed) = &*writer;
    let stored = read_row(state).await?;
    if !changed && stored == *written {
        return Ok(());
    }
    if stored != *written {
        tracing::warn!("the memory of the audit log was changed in the database; restoring it");
    }
    let sealed = seal(state, &current(state))?;
    upsert(&state.db.pool, &sealed).await?;
    *writer = (Some(sealed), false);
    Ok(())
}

fn seal(state: &AppState, memory: &Memory) -> anyhow::Result<Sealed> {
    let json = Zeroizing::new(serde_json::to_vec(memory)?);
    state.sealer.seal_audit_memory(&json)
}

fn unseal(state: &AppState, (nonce, ciphertext): &Sealed) -> anyhow::Result<Memory> {
    let json = state.sealer.open_audit_memory(nonce, ciphertext)?;
    let memory: Memory = serde_json::from_slice(&json).context("the memory of the audit log")?;
    anyhow::ensure!(memory.version == VERSION, "a memory of an unknown version");
    Ok(memory)
}

/// A row whose values are not bytes reads as empty ones, which do not open.
async fn read_row(state: &AppState) -> sqlx::Result<Option<Sealed>> {
    let row = sqlx::query("SELECT nonce, ciphertext FROM audit_memory WHERE id = 1")
        .fetch_optional(&state.db.pool)
        .await?;
    Ok(row.map(|row| {
        let bytes = |column: &str| row.try_get::<Vec<u8>, _>(column).unwrap_or_default();
        (bytes("nonce"), bytes("ciphertext"))
    }))
}

async fn upsert<'c>(
    conn: impl sqlx::Executor<'c, Database = Any>,
    (nonce, ciphertext): &Sealed,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO audit_memory (id, nonce, ciphertext) VALUES (1, $1, $2) \
         ON CONFLICT (id) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
    )
    .bind(nonce.clone())
    .bind(ciphertext.clone())
    .execute(conn)
    .await?;
    Ok(())
}

/// Reads the memory, or makes one, at start and before anything is recorded.
pub async fn init(state: &AppState) -> anyhow::Result<()> {
    let mut writer = state.audit.stores.writer.clone().lock_owned().await;
    let now = now_ms();
    let row = read_row(state).await?;
    let opened = row.as_ref().and_then(|row| {
        unseal(state, row)
            .inspect_err(|error| tracing::error!(%error, "the memory of the audit log is lost"))
            .ok()
    });
    let (memory, changed) = match opened {
        Some(mut memory) => {
            let mut changed = false;
            for known in memory.stores.values_mut() {
                // A wrong clock must not make a repository look alive for years.
                if known.alive_at > now {
                    (known.alive_at, changed) = (now, true);
                }
            }
            (memory, changed)
        }
        None => (fresh(state, now).await?, true),
    };
    let row = if changed {
        let sealed = seal(state, &memory)?;
        upsert(&state.db.pool, &sealed).await?;
        Some(sealed)
    } else {
        row
    };
    state.audit.stores.publish(memory);
    *writer = (row, false);
    Ok(())
}

/// The memory of a server that has none. With an empty log it takes in the
/// repositories there are; with records it cannot know which to trust.
async fn fresh(state: &AppState, now: i64) -> anyhow::Result<Memory> {
    let row = sqlx::query(
        "SELECT seq, (SELECT COUNT(*) FROM audit_events) AS records FROM audit_head WHERE id = 1",
    )
    .fetch_one(&state.db.pool)
    .await?;
    let empty = row.try_get::<i64, _>("seq")? == 0 && row.try_get::<i64, _>("records")? == 0;
    let found = found(state).await?;
    let mut memory = Memory {
        version: VERSION,
        lost: !empty && !found.is_empty(),
        ..Memory::default()
    };
    if empty {
        for (id, facts) in found {
            memory.enter(&id, facts, 0, now);
        }
    }
    Ok(memory)
}
