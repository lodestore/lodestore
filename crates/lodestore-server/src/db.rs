use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use sqlx::any::{AnyPoolOptions, install_default_drivers};
use sqlx::{AnyPool, Row};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

#[derive(Clone)]
pub struct Db {
    pub pool: AnyPool,
    pub dialect: Dialect,
}

const REBIND_PENDING_SQL: &str = "SELECT COUNT(*) AS n FROM snapshots WHERE (\
    job_id IS NOT NULL AND EXISTS (\
        SELECT 1 FROM jobs j WHERE j.id = snapshots.job_id AND (\
            (j.policy_name IS NULL) <> (snapshots.policy_name IS NULL) \
            OR j.policy_name <> snapshots.policy_name \
            OR (j.stdin_name IS NULL) <> (snapshots.stdin_name IS NULL) \
            OR j.stdin_name <> snapshots.stdin_name \
            OR snapshots.agent_id_claim IS NULL OR snapshots.agent_id_claim <> snapshots.host_id))\
    ) OR (\
    job_id IS NOT NULL AND (origin IS NULL OR origin <> 'stdin') AND EXISTS (\
        SELECT 1 FROM jobs j WHERE j.id = snapshots.job_id AND j.source = 'cli'))";

pub async fn pending_policy_rebind(pool: &AnyPool) -> Option<i64> {
    let applied = sqlx::query("SELECT 1 FROM _sqlx_migrations WHERE version = 32")
        .fetch_optional(pool)
        .await
        .ok()?;
    if applied.is_some() {
        return None;
    }
    sqlx::query(REBIND_PENDING_SQL)
        .fetch_one(pool)
        .await
        .ok()?
        .try_get::<i64, _>("n")
        .ok()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Db {
    pub async fn connect(url: &str) -> anyhow::Result<Db> {
        install_default_drivers();
        let dialect = if url.starts_with("sqlite:") {
            Dialect::Sqlite
        } else if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            Dialect::Postgres
        } else {
            anyhow::bail!("unsupported database URL scheme: use sqlite: or postgres:");
        };
        let sqlite = dialect == Dialect::Sqlite;
        let pool = AnyPoolOptions::new()
            .max_connections(if sqlite { 4 } else { 10 })
            .after_connect(|conn, _| {
                Box::pin(async move {
                    // The audit log's intent must be on disk before its action
                    // starts: a power cut can undo a commit that was not flushed,
                    // but not what the action did to storage.
                    if conn.backend_name() == "SQLite" {
                        sqlx::query("PRAGMA synchronous = FULL")
                            .execute(&mut *conn)
                            .await?;
                    } else {
                        let commit: String = sqlx::query_scalar("SHOW synchronous_commit")
                            .fetch_one(&mut *conn)
                            .await?;
                        if commit == "off" {
                            sqlx::query("SET synchronous_commit = on")
                                .execute(&mut *conn)
                                .await?;
                        }
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .context("connecting to the database")?;
        if sqlite {
            sqlx::raw_sql("PRAGMA journal_mode = WAL")
                .execute(&pool)
                .await
                .context("enabling WAL")?;
        }
        let migrator = if sqlite {
            sqlx::migrate!("./migrations/sqlite")
        } else {
            sqlx::migrate!("./migrations/postgres")
        };
        let rebind = pending_policy_rebind(&pool).await;
        migrator
            .run(&pool)
            .await
            .context("applying database migrations")?;
        if let Some(n) = rebind.filter(|n| *n > 0) {
            tracing::warn!(
                snapshots = n,
                "took catalog snapshots that disagreed with their job out of retention"
            );
        }
        Ok(Db { pool, dialect })
    }

    /// A transaction that holds the write lock from its first statement. A deferred SQLite
    /// transaction that reads first fails with "database is locked" when another connection
    /// commits before its first write (as `take_write_lock` in `repos/db.rs` avoids).
    pub async fn begin_write(&self) -> sqlx::Result<sqlx::Transaction<'static, sqlx::Any>> {
        match self.dialect {
            Dialect::Sqlite => self.pool.begin_with("BEGIN IMMEDIATE").await,
            Dialect::Postgres => self.pool.begin().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn db(dir: &tempfile::TempDir) -> Db {
        let url = format!("sqlite://{}/t.db?mode=rwc", dir.path().display());
        let db = Db::connect(&url).await.unwrap();
        sqlx::query("CREATE TABLE t (x INTEGER)")
            .execute(&db.pool)
            .await
            .unwrap();
        db
    }

    #[tokio::test]
    async fn deferred_transaction_is_refused_after_a_foreign_commit() {
        let dir = tempfile::tempdir().unwrap();
        let db = db(&dir).await;
        let mut tx = db.pool.begin().await.unwrap();
        sqlx::query("SELECT COUNT(*) FROM t")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO t VALUES (1)")
            .execute(&db.pool)
            .await
            .unwrap();
        let error = sqlx::query("INSERT INTO t VALUES (2)")
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("database is locked"), "{error}");
    }

    #[tokio::test]
    async fn begin_write_makes_a_foreign_writer_wait() {
        let dir = tempfile::tempdir().unwrap();
        let db = db(&dir).await;
        let mut tx = db.begin_write().await.unwrap();
        sqlx::query("SELECT COUNT(*) FROM t")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let pool = db.pool.clone();
        let writer =
            tokio::spawn(
                async move { sqlx::query("INSERT INTO t VALUES (1)").execute(&pool).await },
            );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!writer.is_finished(), "the foreign writer did not wait");
        sqlx::query("INSERT INTO t VALUES (2)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        writer.await.unwrap().unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM t")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(n, 2);
    }
}
