//! The keys that seal a service record: the server key of every repository the
//! log has trusted, from the sealed memory of [`super::stores`]. Writing the
//! database does not give them.

use lodestore_format::audit::{
    MAX_SEALS, Record, Seal, SealKey, is_sealed, is_service, record_hash, seal, seal_is_valid,
};
use sqlx::Row;

use super::{log, stores};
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

/// The seals a record in force still lacks: of the repositories connected after
/// it, so that any of them can vouch for it in a file of the log.
pub(super) fn missing(keys: &[SealKey], hash: &[u8; 32], seals: &[Seal]) -> Vec<Seal> {
    let room = MAX_SEALS.saturating_sub(seals.len());
    keys.iter()
        .filter(|key| {
            !seals
                .iter()
                .any(|s| seal_is_valid(&key.k_srv, &key.repo_id, hash, s))
        })
        .take(room)
        .map(|key| seal(&key.k_srv, &key.repo_id, hash))
        .collect()
}

/// Appends those seals to the records `numbers`, each read again under the head
/// of the log; one that is not in force by now is left as it is.
pub(super) async fn extend(state: &AppState, numbers: &[i64]) -> anyhow::Result<()> {
    for &seq in numbers {
        let memory = stores::change(state).await;
        let keys = memory.keys();
        let mut tx = log::begin(state).await?;
        sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
            .execute(&mut *tx)
            .await?;
        let Some(row) = sqlx::query("SELECT body, seals FROM audit_events WHERE seq = $1")
            .bind(seq)
            .fetch_optional(&mut *tx)
            .await?
        else {
            continue;
        };
        let body: String = row.try_get("body")?;
        let mut seals = parse(&row.try_get::<String, _>("seals")?);
        let digest = record_hash(body.as_bytes());
        if !Record::parse(&body).is_ok_and(|record| is_service(&record))
            || !is_sealed(&keys, seq, &digest, &seals)
        {
            continue;
        }
        seals.extend(missing(&keys, &digest, &seals));
        sqlx::query("UPDATE audit_events SET seals = $1 WHERE seq = $2")
            .bind(serde_json::to_string(&seals)?)
            .bind(seq)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}
