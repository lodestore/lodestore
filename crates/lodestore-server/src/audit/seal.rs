//! The keys that seal a service record: the server key of every repository the
//! log has trusted, from the sealed memory of [`super::stores`]. Writing the
//! database does not give them.

use lodestore_format::audit::{MAX_SEALS, Seal, SealKey, seal};

use super::stores;
use crate::state::AppState;

/// The seal keys, in the order their repositories were connected.
pub type Keys = Vec<SealKey>;

/// The keys of this process. None while the list of repositories is lost.
pub fn keys(state: &AppState) -> Keys {
    stores::current(state).keys()
}

/// The seals of record number `seq`: one of every repository connected before it.
pub fn seals(keys: &[SealKey], seq: i64, hash: &[u8; 32]) -> Vec<Seal> {
    keys.iter()
        .filter(|key| key.since < seq)
        .take(MAX_SEALS)
        .map(|key| seal(&key.k_srv, &key.repo_id, hash))
        .collect()
}

/// The column `seals`; none for one that does not read.
pub fn parse(column: &str) -> Vec<Seal> {
    serde_json::from_str(column).unwrap_or_default()
}
