//! What the verification remembers between passes, kept in the catalog
//! database. A database failure is a store error, never a data error: it
//! says nothing about the bucket and must not distrust a shard.

use std::collections::HashSet;

use lodestore_format::crypto::BlobId;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::store::BlobError;
use lodestore_format::verify_snapshot::{PackFrames, VerifyMemo};
use sqlx::Row;

use super::record_verified;
use crate::db::now_ms;
use crate::state::AppState;

const BATCH: usize = 500;

pub struct DbMemo<'a> {
    state: &'a AppState,
    repository_id: &'a str,
}

impl<'a> DbMemo<'a> {
    pub fn new(state: &'a AppState, repository_id: &'a str) -> Self {
        Self {
            state,
            repository_id,
        }
    }
}

fn unavailable(error: impl std::fmt::Display) -> lodestore_format::Error {
    BlobError::Backend {
        message: format!("the verification cache is unavailable: {error}"),
        temporary: true,
    }
    .into()
}

impl VerifyMemo for DbMemo<'_> {
    async fn verified_among(&self, ids: &[BlobId]) -> lodestore_format::Result<HashSet<BlobId>> {
        let mut out = HashSet::new();
        for chunk in ids.chunks(BATCH) {
            let marks = (2..chunk.len() + 2)
                .map(|n| format!("${n}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT shard_id FROM verified_shards \
                 WHERE repository_id = $1 AND shard_id IN ({marks})"
            );
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(self.repository_id);
            for id in chunk {
                query = query.bind(hex32(id));
            }
            let rows = query
                .fetch_all(&self.state.db.pool)
                .await
                .map_err(unavailable)?;
            for row in rows {
                let hex: String = row.try_get("shard_id").map_err(unavailable)?;
                match parse_hex32(&hex) {
                    Some(id) => {
                        out.insert(id);
                    }
                    None => tracing::warn!(
                        repository = self.repository_id,
                        shard = %hex,
                        "skipping a malformed verified shard id"
                    ),
                }
            }
        }
        Ok(out)
    }

    async fn record_verified(&self, ids: &[BlobId]) -> lodestore_format::Result<()> {
        record_verified(self.state, self.repository_id, ids)
            .await
            .map_err(unavailable)
    }

    async fn pack_frames(&self, pack: &BlobId) -> lodestore_format::Result<Option<PackFrames>> {
        let row = sqlx::query(
            "SELECT pack_size, key_digest, modified_ms, etag, frames FROM verified_packs \
             WHERE repository_id = $1 AND pack_id = $2",
        )
        .bind(self.repository_id)
        .bind(hex32(pack))
        .fetch_optional(&self.state.db.pool)
        .await
        .map_err(unavailable)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let pack_size: i64 = row.try_get("pack_size").map_err(unavailable)?;
        let key_digest: Vec<u8> = row.try_get("key_digest").map_err(unavailable)?;
        let modified_ms: i64 = row.try_get("modified_ms").map_err(unavailable)?;
        let etag: Option<String> = row.try_get("etag").map_err(unavailable)?;
        let frames: Vec<u8> = row.try_get("frames").map_err(unavailable)?;
        let decoded = u64::try_from(pack_size).ok().zip(
            <[u8; 32]>::try_from(key_digest.as_slice())
                .ok()
                .zip(PackFrames::decode_entries(&frames)),
        );
        let Some((pack_size, (key_digest, entries))) = decoded else {
            tracing::warn!(
                repository = self.repository_id,
                pack = %hex32(pack),
                "ignoring a malformed verified pack row"
            );
            return Ok(None);
        };
        Ok(Some(PackFrames {
            pack_size,
            key_digest,
            modified_ms,
            etag,
            entries,
        }))
    }

    async fn add_pack_frames(
        &self,
        pack: &BlobId,
        frames: PackFrames,
    ) -> lodestore_format::Result<()> {
        let pack_size = i64::try_from(frames.pack_size).map_err(unavailable)?;
        let encoded = frames.encode();
        sqlx::query(
            "INSERT INTO verified_packs \
             (repository_id, pack_id, pack_size, key_digest, modified_ms, etag, frames, verified_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (repository_id, pack_id) DO UPDATE SET \
             pack_size = excluded.pack_size, key_digest = excluded.key_digest, \
             modified_ms = excluded.modified_ms, etag = excluded.etag, \
             frames = excluded.frames, verified_at = excluded.verified_at",
        )
        .bind(self.repository_id)
        .bind(hex32(pack))
        .bind(pack_size)
        .bind(frames.key_digest.to_vec())
        .bind(frames.modified_ms)
        .bind(frames.etag)
        .bind(encoded)
        .bind(now_ms())
        .execute(&self.state.db.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

/// Drops the cached frames of packs a cleanup is about to delete.
pub async fn forget_verified_packs(
    state: &AppState,
    repository_id: &str,
    packs: &HashSet<BlobId>,
) -> anyhow::Result<()> {
    let ids: Vec<String> = packs.iter().map(hex32).collect();
    for chunk in ids.chunks(BATCH) {
        let marks = (2..chunk.len() + 2)
            .map(|n| format!("${n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql =
            format!("DELETE FROM verified_packs WHERE repository_id = $1 AND pack_id IN ({marks})");
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(repository_id);
        for id in chunk {
            query = query.bind(id);
        }
        query.execute(&state.db.pool).await?;
    }
    Ok(())
}
