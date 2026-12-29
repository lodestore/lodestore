//! Audit log records: the bytes the hash chain covers, shared by the server and `lode`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const RECORD_VERSION: u32 = 1;
/// The `prev` of record 1.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const HASH_CONTEXT: &str = "lodestore v1 audit record";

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

/// An enum written as the lowercase names the records hold.
macro_rules! codes {
    ($name:ident { $first:ident = $first_text:literal $(, $variant:ident = $text:literal)* }) => {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $name {
            #[default]
            #[serde(rename = $first_text)]
            $first,
            $(#[serde(rename = $text)] $variant,)*
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $name::$first => $first_text,
                    $($name::$variant => $text,)*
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
/// digest of all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The string, or the start of it that was kept.
    pub fn as_str(&self) -> &str {
        match self {
            Text::Whole(text) => text,
            Text::Part { part, .. } => part,
        }
    }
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
}

impl From<bool> for Scalar {
    fn from(value: bool) -> Scalar {
        Scalar::Bool(value)
    }
}

impl From<i64> for Scalar {
    fn from(value: i64) -> Scalar {
        Scalar::Int(value)
    }
}

impl From<&str> for Scalar {
    fn from(value: &str) -> Scalar {
        Scalar::Text(value.into())
    }
}

impl From<String> for Scalar {
    fn from(value: String) -> Scalar {
        Scalar::Text(value.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Change {
    /// The value changed and neither side of it may be written down.
    Secret { field: String, secret: bool },
    Value {
        field: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        was: Option<Scalar>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        now: Option<Scalar>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Detail {
    Bool(bool),
    Int(i64),
    Text(Text),
}

impl From<bool> for Detail {
    fn from(value: bool) -> Detail {
        Detail::Bool(value)
    }
}

impl From<i64> for Detail {
    fn from(value: i64) -> Detail {
        Detail::Int(value)
    }
}

impl From<&str> for Detail {
    fn from(value: &str) -> Detail {
        Detail::Text(value.into())
    }
}

impl From<String> for Detail {
    fn from(value: String) -> Detail {
        Detail::Text(value.into())
    }
}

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
    pub fn encode(&self) -> Result<Encoded> {
        let body = serde_json::to_string(self)
            .map_err(|error| Error::InvalidInput(format!("audit record: {error}")))?;
        let hash = record_hash(body.as_bytes());
        Ok(Encoded { body, hash })
    }

    pub fn parse(body: &str) -> Result<Record> {
        serde_json::from_str(body)
            .map_err(|error| Error::corrupt("audit record", error.to_string()))
    }
}
