//! The keys that seal a service record: the server key of every connected
//! repository. Writing the database does not give them.

use lodestore_format::audit::{Seal, seal_is_valid};
use lodestore_format::crypto::RepoId;
use lodestore_format::keys::{MasterKey, ReadKeys};
use zeroize::Zeroizing;

use crate::repos::db::server_access;
use crate::state::AppState;

/// The seal key of each repository, in the order of their ids.
pub type Keys = Vec<(RepoId, Zeroizing<[u8; 32]>)>;

/// Reads the keys without touching storage. A repository whose key does not
/// open is left out.
pub async fn keys(state: &AppState) -> sqlx::Result<Keys> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM repositories ORDER BY id")
        .fetch_all(&state.db.pool)
        .await?;
    let mut keys = Keys::new();
    for id in ids {
        let opened = server_access(state, &id).await.and_then(|access| {
            let mut master = Zeroizing::new([0u8; 32]);
            anyhow::ensure!(
                access.master.len() == master.len(),
                "the master key has the wrong length"
            );
            master.copy_from_slice(&access.master);
            let read = ReadKeys::derive(MasterKey::from_bytes(*master), access.format_repo_id);
            Ok((access.format_repo_id, Zeroizing::new(*read.k_srv())))
        });
        match opened {
            Ok(key) => keys.push(key),
            Err(error) => {
                tracing::warn!(%error, repository = %id, "the audit seal key did not open");
            }
        }
    }
    Ok(keys)
}

/// Whether one of the seals in the column `seals` was made with one of `keys`
/// for the record with this hash.
pub fn is_sealed(keys: &Keys, hash: &[u8; 32], seals: &str) -> bool {
    let Ok(seals) = serde_json::from_str::<Vec<Seal>>(seals) else {
        return false;
    };
    seals.iter().any(|seal| {
        keys.iter()
            .any(|(repo, k_srv)| seal_is_valid(k_srv, repo, hash, seal))
    })
}
