//! Audit log records, shared by the server and `lode`: the bytes the hash chain
//! covers, how they are kept small, the seal of a service record, and the header
//! and lines of an export.
//!
//! A body is serialised once. Its hash and every later check are of those exact
//! bytes. `v` grows only when the meaning of `v`, `log`, `seq`, `prev`, `at`
//! or of the hash changes; a new field or value leaves it alone, so an older
//! reader can still check the chain (`Envelope`).

pub mod anchor;
pub mod verify;

use std::collections::{BTreeMap, HashMap};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::crypto::{Key32, RepoId, audit_seal_mac};
use crate::error::{Error, Result};

pub const RECORD_VERSION: u32 = 1;
/// The `prev` of record 1.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// The largest body of a record.
pub const MAX_BODY: usize = 32 * 1024;
/// The largest line of an export: a body with its hash and seals.
pub const MAX_LINE: usize = 64 * 1024;
pub const MAX_CHANGES: usize = 48;
pub const MAX_DETAILS: usize = 24;
pub const MAX_SEALS: usize = 128;
/// Grows when the form of a line or of a seal, the rules that say a file is
/// complete, or the meaning of a header field changes.
pub const EXPORT_VERSION: u32 = 1;
/// The largest first line of an export.
pub const MAX_HEADER: usize = 1024 * 1024;

/// The actions of the service records.
pub const CHANGE_RETENTION: &str = "audit.change_retention";
pub const EXPIRED: &str = "audit.expired";
pub const ACKNOWLEDGE_GAP: &str = "audit.acknowledge_gap";
const SERVICE_ACTIONS: [&str; 3] = [CHANGE_RETENTION, EXPIRED, ACKNOWLEDGE_GAP];

const HASH_CONTEXT: &str = "lodestore v1 audit record";
/// How many items of a list and how many bytes of a string, as JSON writes it,
/// `encode` keeps. It takes the first level at which the body fits, for the
/// whole record.
const LEVELS: [(usize, usize); 4] = [(10, 512), (5, 256), (2, 128), (0, 64)];
const OBJECT: &str = "audit record";
const EXPORT: &str = "audit export";

/// One record. The field order is the order of the bytes, so it never changes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub v: u32,
    /// Which log this is, 32 hex characters.
    pub log: String,
    pub seq: u64,
    /// The hash of record `seq - 1`, in hex.
    pub prev: String,
    /// Milliseconds since the Unix epoch.
    pub at: i64,
    pub kind: RecordKind,
    /// The event an outcome belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<Object>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The rights a refusal asked for, any one of which would have done.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow: Option<Follow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<Change>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, Detail>,
}

/// An enum written as the names the records hold; a name of a later version is
/// kept as it is.
macro_rules! codes {
    ($name:ident { $first:ident = $first_text:literal $(, $variant:ident = $text:literal)* }) => {
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(from = "String", into = "String")]
        pub enum $name {
            #[default]
            $first,
            $($variant,)*
            Other(String),
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $name::$first => $first_text,
                    $($name::$variant => $text,)*
                    $name::Other(name) => name,
                }
            }
        }

        impl From<String> for $name {
            fn from(name: String) -> $name {
                match name.as_str() {
                    $first_text => $name::$first,
                    $($text => $name::$variant,)*
                    _ => $name::Other(name),
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                match value {
                    $name::Other(name) => name,
                    known => known.as_str().to_string(),
                }
            }
        }
    };
}

codes!(RecordKind {
    Event = "event",
    Outcome = "outcome"
});
codes!(ActorKind {
    User = "user",
    Token = "token",
    Host = "host",
    System = "system",
    Unknown = "unknown"
});
codes!(Outcome {
    Started = "started",
    Running = "running",
    Done = "done",
    Refused = "refused",
    Failed = "failed",
    Unknown = "unknown"
});

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Text>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The user a token belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub id: String,
    pub name: Text,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Object {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Text>,
}

/// The job that carries an action on after its request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Follow {
    pub kind: String,
    pub id: String,
}

/// A string as a record holds it: whole, or its start with the length and the
/// digest of all of it, so that two different values never look the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Text {
    Whole(String),
    Part {
        part: String,
        bytes: u64,
        digest: String,
    },
}

impl Text {
    /// A value that need not be UTF-8, such as a path.
    pub fn from_bytes(value: &[u8]) -> Text {
        match std::str::from_utf8(value) {
            Ok(text) => Text::from(text),
            Err(_) => Text::Part {
                part: String::from_utf8_lossy(value).into_owned(),
                bytes: value.len() as u64,
                digest: digest(value),
            },
        }
    }

    /// The string, or the start of it that was kept.
    pub fn as_str(&self) -> &str {
        match self {
            Text::Whole(text) => text,
            Text::Part { part, .. } => part,
        }
    }

    /// Keeps as much of the start as takes `max` bytes in JSON.
    fn cut(&mut self, max: usize) {
        let Some(end) = overflow_at(self.as_str(), max) else {
            return;
        };
        match self {
            Text::Whole(whole) => {
                let (bytes, digest) = (whole.len() as u64, digest(whole.as_bytes()));
                let mut part = std::mem::take(whole);
                part.truncate(end);
                *self = Text::Part {
                    part,
                    bytes,
                    digest,
                };
            }
            Text::Part { part, .. } => part.truncate(end),
        }
    }
}

/// 128 bits: nobody finds two values with the same one.
fn digest(value: &[u8]) -> String {
    blake3::hash(value).to_hex().chars().take(32).collect()
}

/// The first character of `text` that no longer fits into `max` bytes of a
/// JSON string; `None` if all of it fits.
fn overflow_at(text: &str, max: usize) -> Option<usize> {
    let mut used = 0;
    text.char_indices()
        .find(|&(_, c)| {
            used += match c {
                '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
                c if c < ' ' => 6,
                c => c.len_utf8(),
            };
            used > max
        })
        .map(|(at, _)| at)
}

impl From<&str> for Text {
    fn from(text: &str) -> Text {
        Text::Whole(text.to_string())
    }
}

impl From<String> for Text {
    fn from(text: String) -> Text {
        Text::Whole(text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    Bool(bool),
    Int(i64),
    Text(Text),
    /// What a later version writes.
    Other(serde_json::Value),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Change {
    /// The value changed and neither side of it may be written down.
    Secret { field: String, secret: bool },
    /// What a list gained and lost. Both totals 0: only the order changed.
    List {
        field: String,
        added: Vec<Text>,
        removed: Vec<Text>,
        added_total: u64,
        removed_total: u64,
        /// The items come from a closed set, such as scopes, and are never cut.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        codes: bool,
    },
    Value {
        field: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        was: Option<Scalar>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        now: Option<Scalar>,
    },
    /// A form of a later version, or a known one with a field it added.
    Other(serde_json::Value),
}

impl Change {
    /// How the list `old` became `new`.
    pub fn list(field: &str, old: Vec<Text>, new: Vec<Text>) -> Change {
        let added = not_in(&new, &old);
        let removed = not_in(&old, &new);
        Change::List {
            field: field.into(),
            added_total: added.len() as u64,
            removed_total: removed.len() as u64,
            added,
            removed,
            codes: false,
        }
    }

    /// `list` for codes from a closed set.
    pub fn codes(field: &str, old: Vec<Text>, new: Vec<Text>) -> Change {
        let mut change = Change::list(field, old, new);
        if let Change::List { codes, .. } = &mut change {
            *codes = true;
        }
        change
    }
}

/// The items of `items` that `others` does not hold as often.
fn not_in(items: &[Text], others: &[Text]) -> Vec<Text> {
    let mut left: HashMap<&Text, usize> = HashMap::new();
    for other in others {
        *left.entry(other).or_default() += 1;
    }
    items
        .iter()
        .filter(|item| match left.get_mut(item) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
        .cloned()
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Detail {
    Bool(bool),
    Int(i64),
    Text(Text),
    List {
        items: Vec<Text>,
        total: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        codes: bool,
    },
    /// What a later version writes.
    Other(serde_json::Value),
}

macro_rules! from {
    ($target:ident: $($source:ty => $variant:ident),*) => {$(
        impl From<$source> for $target {
            fn from(value: $source) -> $target {
                $target::$variant(value.into())
            }
        }
    )*};
}

from!(Scalar: bool => Bool, i64 => Int, &str => Text, String => Text);
from!(Detail: bool => Bool, i64 => Int, &str => Text, String => Text);

/// The bytes of a record and their hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    pub body: String,
    pub hash: [u8; 32],
}

/// Of the exact bytes of a body; a record is never serialised again to check it.
pub fn record_hash(body: &[u8]) -> [u8; 32] {
    blake3::derive_key(HASH_CONTEXT, body)
}

impl Record {
    /// The record's body, with lists and long strings cut as far as it takes to
    /// fit `MAX_BODY`. Numbers, flags, ids and codes are never cut.
    pub fn encode(&self) -> Result<Encoded> {
        self.check_counts()?;
        let mut result = Err(too_long());
        for (items, bytes) in LEVELS {
            result = self.cut(items, bytes).serialise();
            if result.is_ok() {
                break;
            }
        }
        result
    }

    /// The record's body with nothing cut; an error if that is over `MAX_BODY`.
    /// A sealed record is written this way.
    pub fn encode_whole(&self) -> Result<Encoded> {
        self.check_counts()?;
        self.serialise()
    }

    pub fn parse(body: &str) -> Result<Record> {
        check_version(body)?;
        from_json(body)
    }

    /// More changes or details than this come only from a wrong list of fields.
    fn check_counts(&self) -> Result<()> {
        if self.changes.len() > MAX_CHANGES || self.details.len() > MAX_DETAILS {
            return Err(Error::InvalidInput(format!(
                "audit record: at most {MAX_CHANGES} changes and {MAX_DETAILS} details"
            )));
        }
        Ok(())
    }

    fn serialise(&self) -> Result<Encoded> {
        let body = serde_json::to_string(self)
            .map_err(|error| Error::InvalidInput(format!("audit record: {error}")))?;
        if body.len() > MAX_BODY {
            return Err(too_long());
        }
        let hash = record_hash(body.as_bytes());
        Ok(Encoded { body, hash })
    }

    fn cut(&self, items: usize, bytes: usize) -> Record {
        let mut record = self.clone();
        if let Some(actor) = &mut record.actor {
            actor.name.iter_mut().for_each(|name| name.cut(bytes));
            actor
                .owner
                .iter_mut()
                .for_each(|owner| owner.name.cut(bytes));
        }
        if let Some(object) = &mut record.object {
            object.name.iter_mut().for_each(|name| name.cut(bytes));
        }
        let cut_list = |list: &mut Vec<Text>| {
            list.truncate(items);
            list.iter_mut().for_each(|item| item.cut(bytes));
        };
        for change in &mut record.changes {
            match change {
                Change::Value { was, now, .. } => {
                    for value in [was, now] {
                        if let Some(Scalar::Text(text)) = value {
                            text.cut(bytes);
                        }
                    }
                }
                Change::List {
                    added,
                    removed,
                    codes: false,
                    ..
                } => {
                    cut_list(added);
                    cut_list(removed);
                }
                Change::List { .. } | Change::Secret { .. } | Change::Other(_) => {}
            }
        }
        for detail in record.details.values_mut() {
            match detail {
                Detail::Text(text) => text.cut(bytes),
                Detail::List {
                    items,
                    codes: false,
                    ..
                } => cut_list(items),
                Detail::List { .. } | Detail::Bool(_) | Detail::Int(_) | Detail::Other(_) => {}
            }
        }
        record
    }
}

fn too_long() -> Error {
    Error::InvalidInput(format!("audit record: longer than {MAX_BODY} bytes"))
}

fn from_json<'a, T: Deserialize<'a>>(body: &'a str) -> Result<T> {
    serde_json::from_str(body).map_err(|error| Error::corrupt(OBJECT, error.to_string()))
}

/// The version first: what else a newer record holds may mean something else.
fn check_version(body: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct Version {
        v: u32,
    }
    if body.len() > MAX_BODY {
        return Err(Error::corrupt(
            OBJECT,
            format!("longer than {MAX_BODY} bytes"),
        ));
    }
    match from_json::<Version>(body)?.v {
        RECORD_VERSION => Ok(()),
        0 => Err(Error::corrupt(OBJECT, "version 0")),
        newer => Err(Error::UnsupportedVersion {
            what: OBJECT,
            required: newer,
            supported: RECORD_VERSION,
        }),
    }
}

/// The part of a record that checking a chain needs, whatever else it holds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub log: String,
    pub seq: u64,
    pub prev: String,
    pub at: i64,
}

impl Envelope {
    pub fn parse(body: &str) -> Result<Envelope> {
        check_version(body)?;
        from_json(body)
    }
}

/// The mark of a service record: a MAC of its hash under a repository's server
/// key. The hash covers the log, the number, the record before and every field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seal {
    /// The repository whose key made it, in hex.
    pub repo: String,
    pub mac: String,
}

pub fn seal(k_srv: &[u8; 32], repo_id: &RepoId, hash: &[u8; 32]) -> Seal {
    Seal {
        repo: HEXLOWER.encode(repo_id),
        mac: HEXLOWER.encode(&audit_seal_mac(k_srv, repo_id, hash)),
    }
}

pub fn seal_is_valid(k_srv: &[u8; 32], repo_id: &RepoId, hash: &[u8; 32], seal: &Seal) -> bool {
    let expected = audit_seal_mac(k_srv, repo_id, hash);
    seal.repo == HEXLOWER.encode(repo_id)
        && HEXLOWER
            .decode(seal.mac.as_bytes())
            .is_ok_and(|mac| bool::from(expected.ct_eq(mac.as_slice())))
}

/// The key of one repository that seals service records.
#[derive(Clone)]
pub struct SealKey {
    pub repo_id: RepoId,
    pub k_srv: Key32,
    /// The number the log ended at when the repository was connected: it sealed
    /// none of the records up to there.
    pub since: i64,
}

/// A service record is what the server itself did to the log. A refusal under
/// the same action is an ordinary record.
pub fn is_service(record: &Record) -> bool {
    record.kind == RecordKind::Event
        && record.outcome == Outcome::Done
        && SERVICE_ACTIONS.contains(&record.action.as_str())
}

/// Whether the seals give the service record `seq` with this hash its force:
/// every repository connected before it has sealed it, the first `MAX_SEALS`
/// of them, and there is at least one. `keys` are in the order the repositories
/// were connected.
pub fn is_sealed(keys: &[SealKey], seq: i64, hash: &[u8; 32], seals: &[Seal]) -> bool {
    let mut needed = keys
        .iter()
        .filter(|key| key.since < seq)
        .take(MAX_SEALS)
        .peekable();
    needed.peek().is_some()
        && needed.all(|key| {
            let repo = HEXLOWER.encode(&key.repo_id);
            seals
                .iter()
                .filter(|seal| seal.repo == repo)
                .any(|seal| seal_is_valid(&key.k_srv, &key.repo_id, hash, seal))
        })
}

/// The first line of an export of all records. A reader skips a field it does
/// not know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportHeader {
    /// `EXPORT_VERSION`; the name also says what kind of file this is.
    pub lodestore_audit: u32,
    pub log: String,
    /// The period asked for, `[from, to)` in milliseconds since the Unix epoch.
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// The number the export continues after, when it was asked for by number.
    pub after: Option<u64>,
    /// The first and the last record that belong to what was asked for.
    pub first: Option<u64>,
    pub last: Option<u64>,
    /// The number of the last line of the file.
    pub through: u64,
    /// Lines of the export that a reader needs and the file may not hold.
    pub service: Vec<String>,
}

impl ExportHeader {
    pub fn line(&self) -> Result<String> {
        let line = serde_json::to_string(self)
            .map_err(|error| Error::InvalidInput(format!("{EXPORT}: {error}")))?;
        if line.len() > MAX_HEADER {
            return Err(Error::InvalidInput(format!(
                "{EXPORT}: the header is longer than {MAX_HEADER} bytes"
            )));
        }
        Ok(line)
    }

    /// The version first: a newer header may hold other things under the same names.
    pub fn parse(line: &str) -> Result<ExportHeader> {
        #[derive(Deserialize)]
        struct Version {
            lodestore_audit: u32,
        }
        let corrupt = |reason: String| Error::corrupt(EXPORT, reason);
        if line.len() > MAX_HEADER {
            return Err(corrupt(format!(
                "the header is longer than {MAX_HEADER} bytes"
            )));
        }
        let version: Version =
            serde_json::from_str(line).map_err(|error| corrupt(error.to_string()))?;
        match version.lodestore_audit {
            EXPORT_VERSION => {
                serde_json::from_str(line).map_err(|error| corrupt(error.to_string()))
            }
            0 => Err(corrupt("version 0".into())),
            newer => Err(Error::UnsupportedVersion {
                what: EXPORT,
                required: newer,
                supported: EXPORT_VERSION,
            }),
        }
    }
}

/// One record of an export: its hash, the seals if it has any, and the exact
/// text of its body, which is not parsed.
pub fn export_line(hash: &str, seals: &[Seal], body: &str) -> String {
    let seals = match serde_json::to_string(seals) {
        Ok(json) if !seals.is_empty() => format!(r#""seals":{json},"#),
        _ => String::new(),
    };
    format!(r#"{{"hash":"{hash}",{seals}"record":{body}}}"#)
}
