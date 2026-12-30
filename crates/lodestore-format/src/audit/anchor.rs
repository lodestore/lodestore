//! An anchor of the audit log is an empty object whose name says which log, up
//! to which record, with which hash and when, under a MAC of the server key:
//!
//! `locks/audit-v1-<log>-<seq>-<created>-<hash>-<mac>`
//!
//! Every field has a fixed length and is written in lower case base32hex:
//! the log 16 bytes, the number 8, the time in milliseconds 6, the hash 32 and
//! the MAC 16, all integers big-endian. Reading anchors is listing names; no
//! object is ever read, so a planted one costs its name and nothing else.

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::time::Duration;

use bytes::Bytes;
use data_encoding::BASE32_DNSSEC;
use subtle::ConstantTimeEq;

use crate::crypto::{CTX_AUDIT_POINT, RepoId, audit_anchor_mac, audit_digest};
use crate::error::{Error, Result};
use crate::store::{BlobError, BlobStore, NameView, Store};

pub use crate::store::{Progress, Versions};

/// The prefix of an anchor of any version.
pub const ANCHOR_PREFIX: &str = "locks/audit-";
pub const ANCHOR_V1: &str = "locks/audit-v1-";
/// The most anchor names looked at in one repository.
pub const MAX_NAMES: usize = 1_000_000;
/// Every anchor is kept this long; an older one only if it is the last of its
/// day (UTC).
pub const KEEP_ALL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The planted names kept for the server to delete.
const MAX_REJECTED_KEYS: usize = 10_000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// The largest time the six bytes of a name hold.
const MAX_CREATED: i64 = (1 << 48) - 1;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Anchor {
    pub log: [u8; 16],
    /// The number of the record the log ended at.
    pub seq: i64,
    /// Milliseconds since the Unix epoch.
    pub created: i64,
    /// The hash of that record.
    pub hash: [u8; 32],
}

fn field<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0; N];
    if text.len() != BASE32_DNSSEC.encode_len(N) {
        return None;
    }
    // The decoder wants a buffer of exactly this length.
    if BASE32_DNSSEC.decode_len(text.len()).ok()? != N {
        return None;
    }
    (BASE32_DNSSEC.decode_mut(text.as_bytes(), &mut out).ok()? == N).then_some(out)
}

impl Anchor {
    /// The name of the object. A number below 1 and a time that does not fit
    /// six bytes are refused, never cut.
    pub fn key(&self, k_srv: &[u8; 32], repo_id: &RepoId) -> Result<String> {
        if self.seq < 1 || !(0..=MAX_CREATED).contains(&self.created) {
            return Err(Error::InvalidInput(format!(
                "audit anchor: record {} at time {} cannot be named",
                self.seq, self.created
            )));
        }
        let seq = self.seq.to_be_bytes();
        let created = &self.created.to_be_bytes()[2..];
        let mac = audit_anchor_mac(
            k_srv,
            repo_id,
            &[&self.log[..], &seq, created, &self.hash].concat(),
        );
        Ok(format!(
            "{ANCHOR_V1}{}-{}-{}-{}-{}",
            BASE32_DNSSEC.encode(&self.log),
            BASE32_DNSSEC.encode(&seq),
            BASE32_DNSSEC.encode(created),
            BASE32_DNSSEC.encode(&self.hash),
            BASE32_DNSSEC.encode(&mac),
        ))
    }

    /// The anchor `key` names, if the server made it for this repository.
    pub fn open(k_srv: &[u8; 32], repo_id: &RepoId, key: &str) -> Option<Anchor> {
        let mut fields = key.strip_prefix(ANCHOR_V1)?.split('-');
        let log = field(fields.next()?)?;
        let seq = i64::from_be_bytes(field(fields.next()?)?);
        let mut created = [0; 8];
        created[2..].copy_from_slice(&field::<6>(fields.next()?)?);
        let hash = field(fields.next()?)?;
        let anchor = Anchor {
            log,
            seq,
            created: i64::from_be_bytes(created),
            hash,
        };
        // The whole name is built again: a wrong MAC, another spelling of the
        // same fields and anything added to them are all refused here.
        let expected = anchor.key(k_srv, repo_id).ok()?;
        bool::from(expected.as_bytes().ct_eq(key.as_bytes())).then_some(anchor)
    }

    /// The name of this point in an acknowledgement.
    pub fn point_id(&self) -> [u8; 16] {
        let created = self.created.to_be_bytes();
        // Six bytes as in the name; a time that does not fit them is taken
        // whole rather than cut.
        let created = match (0..=MAX_CREATED).contains(&self.created) {
            true => &created[2..],
            false => &created[..],
        };
        audit_digest(
            CTX_AUDIT_POINT,
            &[&self.log, &self.seq.to_be_bytes(), created, &self.hash],
        )
    }
}

/// Writes the anchor and returns its name. The name says everything, so an
/// object that is already there is this anchor, whatever its body.
pub async fn put_anchor<S: BlobStore>(
    store: &S,
    k_srv: &[u8; 32],
    repo_id: &RepoId,
    anchor: &Anchor,
) -> Result<String> {
    let key = anchor.key(k_srv, repo_id)?;
    match store.put_if_absent(&key, Bytes::new()).await {
        Ok(()) | Err(BlobError::AlreadyExists) => Ok(key),
        Err(e) => Err(e.into()),
    }
}

/// The anchors of one repository.
#[derive(Debug, Clone, Default)]
pub struct AnchorSet {
    pub live: Vec<Anchor>,
    /// Seen only in earlier versions: deleted or hidden behind a delete marker.
    pub hidden: Vec<Anchor>,
    /// Names that are there now and fail the MAC.
    pub rejected: u64,
    /// The first of those names.
    pub rejected_keys: Vec<String>,
    /// There are anchors of a later version.
    pub newer: bool,
    pub versions: Versions,
    /// More names than the limit: the set is not complete.
    pub truncated: bool,
}

/// Lists the anchors, the ones that are there and then, where the store can,
/// the ones that were.
pub async fn read_anchors(
    store: &Store,
    k_srv: &[u8; 32],
    repo_id: &RepoId,
    limit: usize,
    progress: &Progress,
) -> Result<AnchorSet> {
    let mut set = AnchorSet::default();
    let mut live = HashSet::new();
    let scan = store
        .scan_audit_names(NameView::Current, limit, progress, |name| {
            match Anchor::open(k_srv, repo_id, name.key) {
                Some(anchor) => {
                    live.insert(anchor);
                }
                None => {
                    set.rejected += 1;
                    if set.rejected_keys.len() < MAX_REJECTED_KEYS {
                        set.rejected_keys.push(name.key.to_owned());
                    }
                }
            }
            ControlFlow::Continue(())
        })
        .await?;
    let (mut hidden, mut listed) = (HashSet::new(), false);
    let earlier = store
        .scan_audit_names(NameView::Versions, limit, progress, |name| {
            listed = true;
            if let Some(anchor) = Anchor::open(k_srv, repo_id, name.key) {
                // An anchor written between the two listings is current, not hidden.
                match name.current {
                    true => live.insert(anchor),
                    false => hidden.insert(anchor),
                };
            }
            ControlFlow::Continue(())
        })
        .await?;
    hidden.retain(|anchor| !live.contains(anchor));
    set.live = live.into_iter().collect();
    set.live.sort_unstable();
    set.hidden = hidden.into_iter().collect();
    set.hidden.sort_unstable();
    set.newer = scan.newer;
    // A listing of versions without even the anchors that are there tells nothing
    // of the deleted ones.
    set.versions = match earlier.versions {
        Versions::Read if !listed && !set.live.is_empty() => Versions::Unsupported,
        versions => versions,
    };
    set.truncated = scan.truncated || earlier.truncated;
    Ok(set)
}

/// Whether thinning keeps `anchor`: it is younger than [`KEEP_ALL`], or no
/// other anchor of its log in `set` is later on the same UTC day. A live one
/// yields only to a live one, since a hidden one may soon be gone for good. The
/// server deletes only what this refuses, so a hidden anchor this keeps was
/// deleted by somebody else.
pub fn stays(anchor: &Anchor, set: &AnchorSet, now: i64) -> bool {
    let keep_all = i64::try_from(KEEP_ALL.as_millis()).unwrap_or(i64::MAX);
    if now.saturating_sub(anchor.created) < keep_all {
        return true;
    }
    let day = |at: i64| at.div_euclid(DAY_MS);
    // shortcut: a pass over the whole set for each anchor; index the days if
    // thinning tens of thousands of anchors gets slow.
    let hidden: &[Anchor] = match set.live.contains(anchor) {
        true => &[],
        false => set.hidden.as_slice(),
    };
    !set.live.iter().chain(hidden).any(|other| {
        other.log == anchor.log
            && day(other.created) == day(anchor.created)
            && (other.created, other.seq) > (anchor.created, anchor.seq)
    })
}
