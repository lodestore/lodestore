//! Backs up the dump of a database as a snapshot of two files; see
//! [`crate::db`] for the layout. The snapshot is written in a second step, so
//! the caller can check how the dump tool ended first.

use std::io::Read;

use super::{
    BackupOptions, BackupOutcome, BackupProgress, Deadline, Session, Writer, hostname, now,
};
use crate::chunker::Chunker;
use crate::crypto::{BLOB_TYPE_DATA, BlobId};
use crate::db::{self, DUMP_TOO_LARGE, DbMeta, MAX_DB_SMALL_FILE};
use crate::error::{Error, Result};
use crate::fs::meta;
use crate::pb;
use crate::source::{self, SourceKey};
use crate::store::BlobStore;

/// What a database backup records besides the dump.
#[derive(Debug, Clone)]
pub struct DbBackup {
    /// A `postgres` or `mysql` key of the engine in `meta`.
    pub key: SourceKey,
    pub meta: DbMeta,
    /// `globals.sql` or `grants.sql`, at most [`MAX_DB_SMALL_FILE`] bytes.
    pub side: Vec<u8>,
}

/// An uploaded dump whose snapshot is not written yet. The snapshot is
/// written only by [`PendingDb::commit`]; dropping it writes none.
#[derive(Debug)]
pub struct PendingDb {
    snapshot: pb::Snapshot,
    deadline: Option<Deadline>,
    root_tree: BlobId,
    time: pb::Timestamp,
    stats: pb::SnapshotStats,
}

impl PendingDb {
    pub fn stats(&self) -> &pb::SnapshotStats {
        &self.stats
    }

    pub async fn commit<S: BlobStore>(self, writer: &mut Writer<S>) -> Result<BackupOutcome> {
        Deadline::check(self.deadline)?;
        let snapshot_id = writer.put_snapshot(&self.snapshot).await?;
        Ok(BackupOutcome {
            snapshot_id,
            root_tree: self.root_tree,
            time: self.time,
            stats: self.stats,
            incomplete: false,
            errors_total: 0,
            warnings_total: 0,
        })
    }
}

impl<S: BlobStore> Writer<S> {
    /// Uploads what `dump` yields as the dump file of the snapshot and
    /// `db.side` as the other, cut by the same chunker as a file. A failing
    /// `dump`, `options.cancel`, the deadline and a dump of more than
    /// [`db::MAX_DB_DUMP_CHUNKS`] chunks upload what was read, return the
    /// error and leave no snapshot: a truncated dump must never look like a
    /// good backup.
    pub async fn backup_db(
        &mut self,
        db: DbBackup,
        dump: &mut dyn Read,
        options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
    ) -> Result<PendingDb> {
        self.backup_db_capped(db, dump, options, progress, db::MAX_DB_DUMP_CHUNKS)
            .await
    }

    /// [`Writer::backup_db`] with a lower chunk limit.
    #[cfg(feature = "test-hooks")]
    pub async fn backup_db_with_limit(
        &mut self,
        db: DbBackup,
        dump: &mut dyn Read,
        options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
        max_chunks: usize,
    ) -> Result<PendingDb> {
        self.backup_db_capped(
            db,
            dump,
            options,
            progress,
            max_chunks.min(db::MAX_DB_DUMP_CHUNKS),
        )
        .await
    }

    async fn backup_db_capped(
        &mut self,
        db: DbBackup,
        dump: &mut dyn Read,
        mut options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
        max_chunks: usize,
    ) -> Result<PendingDb> {
        if options.source.is_some() {
            return Err(Error::InvalidInput(
                "a database backup takes its source from DbBackup".into(),
            ));
        }
        if db.side.len() > MAX_DB_SMALL_FILE {
            return Err(Error::InvalidInput(format!(
                "the globals or grants file is larger than {MAX_DB_SMALL_FILE} bytes"
            )));
        }
        let engine = db.meta.engine;
        let recorded = source::encode(&db.key, &db.meta.to_meta()?)?;
        let paths = db::paths(engine);
        db::check_parts(&paths, recorded.as_ref())?;
        let dump_path = [b"/".as_slice(), engine.dump_file()].concat();

        let started = options.time.unwrap_or_else(now);
        let parent_id = options.parent.as_ref().map(|p| p.id().to_vec());
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        let (user, group) = meta::owner_names(uid, gid);
        let mut dump_node = pb::Node {
            name: engine.dump_file().to_vec(),
            r#type: pb::NodeType::File as i32,
            mode: 0o600,
            uid,
            gid,
            user: user.clone(),
            group: group.clone(),
            mtime: Some(started),
            ..Default::default()
        };

        let mut run = Session::new(self, progress);
        run.apply(&mut options);
        let chunker = Chunker::new(dump, &run.w.keys.k_id, run.w.keys.cdc_seed);
        let mut total = 0u64;
        let mut content = Vec::new();
        let mut failure = None;
        for chunk in chunker {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            };
            if let Some(e) = run.stopped() {
                failure = Some(e);
                break;
            }
            total = total.saturating_add(chunk.data.len() as u64);
            run.add_blob(BLOB_TYPE_DATA, chunk.id, &chunk.data).await?;
            content.push(chunk.id.to_vec());
            if content.len() > max_chunks {
                failure = Some(Error::InvalidInput(DUMP_TOO_LARGE.into()));
                break;
            }
            run.stats.bytes_read = total;
            run.cur_read = total;
            run.report(false, &dump_path);
        }
        if let Some(e) = failure {
            run.wind_down().await?;
            return Err(e);
        }
        dump_node.size = total;
        dump_node.content = content;
        run.cur_read = 0;
        run.stats.files_new = 1;
        run.stats.bytes_total = total;
        run.files_done = 1;
        run.report(false, &dump_path);

        let mut side = run
            .config_file(engine.side_file(), &db.side, started)
            .await?;
        side.uid = uid;
        side.gid = gid;
        side.user = user;
        side.group = group;
        run.files_done = 2;
        if let Some(e) = run.stopped() {
            run.wind_down().await?;
            return Err(e);
        }

        let mut nodes = vec![dump_node, side];
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        db::check_top(engine, &nodes)?;
        let root_tree = run.write_root(nodes).await?;
        run.wind_down().await?;

        let stats = run.stats;
        let snapshot = pb::Snapshot {
            time: Some(started),
            hostname: options.hostname.unwrap_or_else(hostname),
            paths,
            tags: options.tags,
            parent: parent_id.unwrap_or_default(),
            root_tree: root_tree.to_vec(),
            stats: Some(stats),
            index_refs: run.refs.iter().map(|r| r.to_vec()).collect(),
            agent_id: options.agent_id.unwrap_or_default(),
            source: recorded,
            program_version: format!("lodestore-format {}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        Ok(PendingDb {
            snapshot,
            deadline: options.deadline,
            root_tree,
            time: started,
            stats,
        })
    }
}
