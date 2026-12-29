pub mod azure_sas;
mod local;
pub mod location;
pub mod metered;
pub mod opendal;
pub mod policy;
pub mod probe;
pub mod purge;
pub mod s3;
pub mod sftp;
mod transport;
mod url;

use std::fmt;
use std::future::Future;
use std::ops::{ControlFlow, Range};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;

use crate::audit::anchor::{ANCHOR_PREFIX, ANCHOR_V1};
use crate::error::{Error, Result};

pub use local::LocalFsStore;
pub use location::RepoLocation;
pub use metered::{Metered, READ_BUDGET_REACHED, ReadBudget};
pub use opendal::OpendalStore;
pub use purge::{BlobPurge, PurgeOutcome, RetainedVersion};
pub use s3::{S3Options, S3Provider, S3Store, S3Url, StaticCredentials};
pub use sftp::SftpStore;

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("object already exists")]
    AlreadyExists,
    #[error("object not found")]
    NotFound,
    #[error("access denied: {message}")]
    Denied { message: String },
    #[error("backend error: {message}")]
    Backend { message: String, temporary: bool },
    #[error("the SFTP server's host key changed: pinned {pinned}, offered {offered}")]
    HostKeyMismatch { pinned: String, offered: String },
}

impl BlobError {
    pub fn backend(message: impl Into<String>) -> Self {
        BlobError::Backend {
            message: message.into(),
            temporary: false,
        }
    }
}

/// A signed, time-limited GET URL for one object. The URL grants read access,
/// so it stays out of `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct Presigned {
    pub url: String,
    pub expires_at_ms: i64,
}

impl fmt::Debug for Presigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presigned")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub key: String,
    pub size: u64,
    /// When the store last wrote the object, in unix milliseconds; `None`
    /// when the backend does not report it.
    pub modified_ms: Option<i64>,
}

/// What one point query learns about an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    /// The store's last-modified time in unix milliseconds; `None` when the
    /// backend does not report it.
    pub modified_ms: Option<i64>,
    pub etag: Option<String>,
}

/// Create-only object storage. There is deliberately no unconditional write
/// and no delete here: every object is written once under a name derived from
/// its content, and a second write of the same key reports `AlreadyExists`.
pub trait BlobStore: Send + Sync {
    fn put_if_absent(
        &self,
        key: &str,
        data: Bytes,
    ) -> impl Future<Output = std::result::Result<(), BlobError>> + Send;

    fn get(&self, key: &str) -> impl Future<Output = std::result::Result<Bytes, BlobError>> + Send;

    fn get_range(
        &self,
        key: &str,
        range: Range<u64>,
    ) -> impl Future<Output = std::result::Result<Bytes, BlobError>> + Send;

    fn list(
        &self,
        prefix: &str,
    ) -> impl Future<Output = std::result::Result<Vec<ListEntry>, BlobError>> + Send;

    /// Makes sure the given key prefixes exist as containers. Object stores
    /// have no directories, so the default does nothing.
    fn ensure_prefixes(
        &self,
        _prefixes: &[&str],
    ) -> impl Future<Output = std::result::Result<(), BlobError>> + Send {
        async { Ok(()) }
    }

    /// The size of the object, `None` when it is not there. The default asks
    /// the listing for the exact key; a store with a cheaper stat overrides it.
    fn object_size(
        &self,
        key: &str,
    ) -> impl Future<Output = std::result::Result<Option<u64>, BlobError>> + Send {
        async move {
            let listed = self.list(key).await?;
            Ok(listed.into_iter().find(|e| e.key == key).map(|e| e.size))
        }
    }

    /// Size, time and ETag of one object, `None` when it is not there. The
    /// default asks the listing for the exact key; a store that can ask for one
    /// key overrides it, so a check never lists a directory for one object.
    fn stat(
        &self,
        key: &str,
    ) -> impl Future<Output = std::result::Result<Option<ObjectMeta>, BlobError>> + Send {
        async move {
            let listed = self.list(key).await?;
            Ok(listed
                .into_iter()
                .find(|e| e.key == key)
                .map(|e| ObjectMeta {
                    size: e.size,
                    modified_ms: e.modified_ms,
                    etag: None,
                }))
        }
    }

    /// Whether an object becomes visible only once it is complete. A store
    /// that can leave a torn object under the final name (a direct SFTP write)
    /// returns `false`, and then a name it may not stat is never trusted. No
    /// default: a wrapper that forgot to forward the answer would trust a torn
    /// object it cannot see.
    fn publishes_atomically(&self) -> bool;
}

/// Deletion, kept apart from [`BlobStore`] so that code which only needs to
/// write (the backup `Writer`) cannot be handed a way to remove anything.
pub trait BlobDelete: Send + Sync {
    /// Removes the object; `NotFound` when it is not there.
    fn delete(&self, key: &str) -> impl Future<Output = std::result::Result<(), BlobError>> + Send;
}

/// Writes an object whose name is derived from its bytes. `AlreadyExists`
/// counts as success only when the object under the name is the one written;
/// otherwise the name is burned and the caller must pick another.
pub async fn put_named<S: BlobStore>(store: &S, key: &str, bytes: Vec<u8>) -> Result<()> {
    put_named_bytes(store, key, &Bytes::from(bytes)).await
}

/// [`put_named`] for bytes the caller keeps, so that a burned name can be
/// retried without a copy.
pub async fn put_named_bytes<S: BlobStore>(store: &S, key: &str, bytes: &Bytes) -> Result<()> {
    match store.put_if_absent(key, bytes.clone()).await {
        Ok(()) => Ok(()),
        Err(BlobError::AlreadyExists) => match store.object_size(key).await {
            Ok(Some(size)) => confirm_present(store, key, bytes, size).await,
            Ok(None) => Err(BlobError::backend(format!(
                "{key} reported as existing, then not found"
            ))
            .into()),
            // An atomic store never shows an incomplete object, and a
            // write-only key may not stat what it just created.
            Err(BlobError::Denied { .. }) if store.publishes_atomically() => Ok(()),
            Err(e) => Err(e.into()),
        },
        // A key that may not overwrite can be refused instead of told the
        // object exists; that is a presence only if the object is seen.
        Err(denied @ BlobError::Denied { .. }) => match store.object_size(key).await {
            Ok(Some(size)) => confirm_present(store, key, bytes, size).await,
            _ => Err(denied.into()),
        },
        Err(e) => Err(e.into()),
    }
}

/// An object of `size` bytes holds the name. It is the one written only when
/// the bytes agree: pack names come from the server, not from the content, so
/// a matching size proves nothing, and a direct write can leave a full-size
/// object with a hole. The read is capped at one byte past what was written.
async fn confirm_present<S: BlobStore>(
    store: &S,
    key: &str,
    bytes: &Bytes,
    size: u64,
) -> Result<()> {
    let len = bytes.len() as u64;
    if size != len {
        return Err(Error::NameBurned { key: key.into() });
    }
    let seen = store.get_range(key, 0..len + 1).await?;
    if seen == *bytes {
        Ok(())
    } else {
        Err(Error::NameBurned { key: key.into() })
    }
}

/// Reads an object of at most `max` bytes with one ranged read. With the size
/// the listing showed it reads exactly that many bytes, so an object swapped
/// for a larger one after the listing is never downloaded beyond it; without
/// one it asks for a byte more than `max` to recognise an excess. The body is
/// checked again, for a store that returned more than was asked.
pub async fn read_bounded<S: BlobStore>(
    store: &S,
    key: &str,
    listed: Option<u64>,
    max: u64,
    what: &str,
) -> Result<Bytes> {
    match listed {
        Some(size) => {
            crate::error::within_size(key, size, max, what)?;
            // An empty range is answered without asking the store; one byte
            // makes a vanished object a `NotFound`.
            let bytes = store.get_range(key, 0..size.max(1)).await?;
            if bytes.len() as u64 > size {
                return Err(Error::corrupt(key, "longer than the listing"));
            }
            Ok(bytes)
        }
        None => {
            let bytes = store.get_range(key, 0..max.saturating_add(1)).await?;
            crate::error::within_size(key, bytes.len() as u64, max, what)?;
            Ok(bytes)
        }
    }
}

impl<T: BlobStore> BlobStore for &T {
    fn put_if_absent(
        &self,
        key: &str,
        data: Bytes,
    ) -> impl Future<Output = std::result::Result<(), BlobError>> + Send {
        (**self).put_if_absent(key, data)
    }

    fn get(&self, key: &str) -> impl Future<Output = std::result::Result<Bytes, BlobError>> + Send {
        (**self).get(key)
    }

    fn get_range(
        &self,
        key: &str,
        range: Range<u64>,
    ) -> impl Future<Output = std::result::Result<Bytes, BlobError>> + Send {
        (**self).get_range(key, range)
    }

    fn list(
        &self,
        prefix: &str,
    ) -> impl Future<Output = std::result::Result<Vec<ListEntry>, BlobError>> + Send {
        (**self).list(prefix)
    }

    fn ensure_prefixes(
        &self,
        prefixes: &[&str],
    ) -> impl Future<Output = std::result::Result<(), BlobError>> + Send {
        (**self).ensure_prefixes(prefixes)
    }

    fn object_size(
        &self,
        key: &str,
    ) -> impl Future<Output = std::result::Result<Option<u64>, BlobError>> + Send {
        (**self).object_size(key)
    }

    fn stat(
        &self,
        key: &str,
    ) -> impl Future<Output = std::result::Result<Option<ObjectMeta>, BlobError>> + Send {
        (**self).stat(key)
    }

    fn publishes_atomically(&self) -> bool {
        (**self).publishes_atomically()
    }
}

impl<T: BlobDelete> BlobDelete for &T {
    fn delete(&self, key: &str) -> impl Future<Output = std::result::Result<(), BlobError>> + Send {
        (**self).delete(key)
    }
}

/// Which names [`Store::scan_audit_names`] passes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameView {
    /// The objects that are there now.
    Current,
    /// Every version and delete marker the store kept.
    Versions,
}

/// One name of a scan. `current` is false for a version that was deleted or
/// replaced by a delete marker.
#[derive(Debug, Clone, Copy)]
pub struct AuditName<'a> {
    pub key: &'a str,
    pub current: bool,
}

/// Whether a scan of [`NameView::Versions`] saw what was deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Versions {
    Read,
    /// The store keeps no versions or cannot list them.
    #[default]
    Unsupported,
    /// The key may not list versions.
    Refused,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scan {
    /// More anchor names than the limit: the rest was not looked at.
    pub truncated: bool,
    /// Only of a scan of [`NameView::Versions`].
    pub versions: Versions,
    /// There are anchor names of a later version.
    pub newer: bool,
}

/// How far the scans got, kept by the caller so that it can say so when it
/// gives up on one.
#[derive(Debug, Default)]
pub struct Progress {
    pub scanned: AtomicU64,
    /// Of `scanned`, the names that are not anchors of this version.
    pub other: AtomicU64,
}

/// What the backends feed their listing to: it counts, applies the limit and
/// passes the anchor names on.
struct NameScan<'a, F> {
    limit: usize,
    counted: usize,
    progress: &'a Progress,
    visit: F,
    scan: Scan,
}

impl<F: FnMut(AuditName<'_>) -> ControlFlow<()>> NameScan<'_, F> {
    /// A delete marker does not count towards the limit, so that a name costs
    /// the same before and after it is deleted.
    fn offer(&mut self, key: &str, current: bool, marker: bool) -> ControlFlow<()> {
        self.progress.scanned.fetch_add(1, Ordering::Relaxed);
        if !key.starts_with(ANCHOR_V1) {
            self.progress.other.fetch_add(1, Ordering::Relaxed);
            self.scan.newer |= is_newer_anchor(key);
            return ControlFlow::Continue(());
        }
        if !marker {
            if self.counted >= self.limit {
                self.scan.truncated = true;
                return ControlFlow::Break(());
            }
            self.counted += 1;
        }
        (self.visit)(AuditName { key, current })
    }
}

/// `locks/audit-v2-…` to `locks/audit-v9-…`.
fn is_newer_anchor(key: &str) -> bool {
    matches!(
        key.strip_prefix(ANCHOR_PREFIX).map(str::as_bytes),
        Some([b'v', b'2'..=b'9', b'-', ..])
    )
}

pub enum Store {
    Local(LocalFsStore),
    S3(S3Store),
    Opendal(OpendalStore),
    Sftp(SftpStore),
}

impl Store {
    pub fn conditional_write_supported(&self) -> bool {
        match self {
            Store::Local(_) => true,
            Store::S3(s) => s.conditional_write_supported(),
            Store::Opendal(s) => s.conditional_write_supported(),
            Store::Sftp(_) => true,
        }
    }

    /// Whether a delete marker may be swept as a removal. False on B2, where a
    /// host's hide marker is the only trace of its delete.
    pub fn sweeps_delete_markers(&self) -> bool {
        match self {
            Store::S3(s) => s.sweeps_delete_markers(),
            Store::Local(_) | Store::Opendal(_) | Store::Sftp(_) => true,
        }
    }

    /// [`BlobPurge::purge`] for a manifest the server forgot on a store whose
    /// markers are not swept. `None`, with nothing removed, when no delete
    /// marker is current while versions exist, and on a store other than S3.
    pub async fn purge_hidden(&self, key: &str) -> Option<PurgeOutcome> {
        match self {
            Store::S3(s) => s.purge_hidden(key).await,
            Store::Local(_) | Store::Opendal(_) | Store::Sftp(_) => None,
        }
    }

    /// A URL that serves `key` to whoever holds it, for `ttl`. `None` when the
    /// store cannot sign URLs (a local folder). Not part of [`BlobStore`]: the
    /// trait stays what a writer may be handed.
    pub async fn presign_read(
        &self,
        key: &str,
        ttl: Duration,
    ) -> std::result::Result<Option<Presigned>, BlobError> {
        match self {
            Store::Local(_) => Ok(None),
            Store::S3(s) => s.presign_read(key, ttl).await,
            Store::Opendal(s) => s.presign_read(key, ttl).await,
            Store::Sftp(_) => Ok(None),
        }
    }

    /// The store's own last-modified time for `key` in unix milliseconds;
    /// `None` when the backend does not report one. Not part of [`BlobStore`].
    pub async fn modified_ms(&self, key: &str) -> std::result::Result<Option<i64>, BlobError> {
        match self {
            Store::Local(s) => s.modified_ms(key).await,
            Store::S3(s) => s.modified_ms(key).await,
            Store::Opendal(s) => s.modified_ms(key).await,
            Store::Sftp(s) => s.modified_ms(key).await,
        }
    }

    /// The names of the audit anchors, one at a time: nothing but the names is
    /// read and none is kept here. `visit` may stop the scan.
    pub async fn scan_audit_names<F>(
        &self,
        view: NameView,
        limit: usize,
        progress: &Progress,
        visit: F,
    ) -> std::result::Result<Scan, BlobError>
    where
        F: FnMut(AuditName<'_>) -> ControlFlow<()> + Send,
    {
        let mut names = NameScan {
            limit,
            counted: 0,
            progress,
            visit,
            scan: Scan::default(),
        };
        match (self, view) {
            (Store::Local(s), NameView::Current) => s.scan_locks(&mut names).await?,
            (Store::Sftp(s), NameView::Current) => s.scan_locks(&mut names).await?,
            (Store::Local(_) | Store::Sftp(_), NameView::Versions) => {}
            (Store::S3(s), NameView::Current) => s3::scan_current(&s.op, &mut names).await?,
            (Store::S3(s), NameView::Versions) => s3::scan_versions(&s.op, &mut names).await?,
            (Store::Opendal(s), NameView::Current) => s3::scan_current(&s.op, &mut names).await?,
            (Store::Opendal(s), NameView::Versions) => s3::scan_versions(&s.op, &mut names).await?,
        }
        Ok(names.scan)
    }

    fn probe_op(&self, key: &str) -> std::result::Result<Option<&::opendal::Operator>, BlobError> {
        if !probe::is_probe_key(key) {
            return Err(BlobError::backend(format!("{key:?} is not a probe object")));
        }
        Ok(match self {
            Store::Local(_) => None,
            Store::S3(s) => Some(&s.op),
            Store::Opendal(s) => Some(&s.op),
            Store::Sftp(_) => None,
        })
    }

    /// The versions of a probe object as (id, size); `None` when the store
    /// keeps no versions.
    async fn versions_for_probe(
        &self,
        key: &str,
    ) -> std::result::Result<Option<Vec<(String, u64)>>, BlobError> {
        match self.probe_op(key)? {
            Some(op) => purge::versions_op(op, key).await,
            None => Ok(None),
        }
    }

    async fn read_version_for_probe(
        &self,
        key: &str,
        version: &str,
        size: u64,
    ) -> std::result::Result<Bytes, BlobError> {
        match self.probe_op(key)? {
            Some(op) => purge::read_version_op(op, key, version, size).await,
            None => Err(BlobError::backend("not supported on a local folder")),
        }
    }

    async fn delete_version_for_probe(
        &self,
        key: &str,
        version: &str,
    ) -> std::result::Result<(), BlobError> {
        match self.probe_op(key)? {
            Some(op) => purge::delete_version_op(op, key, version).await,
            None => Err(BlobError::backend("not supported on a local folder")),
        }
    }

    /// The directories a probe writes into, made with these credentials. Object
    /// stores have none.
    async fn ensure_dirs_for_probe(&self, prefixes: &[&str]) -> std::result::Result<(), BlobError> {
        match self {
            Store::Local(s) => s.ensure_prefixes(prefixes).await,
            Store::S3(_) | Store::Opendal(_) => Ok(()),
            Store::Sftp(s) => s.ensure_probe_dirs(prefixes).await,
        }
    }

    async fn overwrite_for_probe(
        &self,
        key: &str,
        data: Bytes,
    ) -> std::result::Result<(), BlobError> {
        if !probe::is_probe_key(key) {
            return Err(BlobError::backend(format!("{key:?} is not a probe object")));
        }
        match self {
            Store::Local(_) => Err(BlobError::backend("not supported on a local folder")),
            Store::S3(s) => s.overwrite_for_probe(key, data).await,
            Store::Opendal(s) => s.overwrite_for_probe(key, data).await,
            Store::Sftp(s) => s.overwrite_for_probe(key, data).await,
        }
    }
}

impl BlobStore for Store {
    async fn put_if_absent(&self, key: &str, data: Bytes) -> std::result::Result<(), BlobError> {
        match self {
            Store::Local(s) => s.put_if_absent(key, data).await,
            Store::S3(s) => s.put_if_absent(key, data).await,
            Store::Opendal(s) => s.put_if_absent(key, data).await,
            Store::Sftp(s) => s.put_if_absent(key, data).await,
        }
    }

    async fn get(&self, key: &str) -> std::result::Result<Bytes, BlobError> {
        match self {
            Store::Local(s) => s.get(key).await,
            Store::S3(s) => s.get(key).await,
            Store::Opendal(s) => s.get(key).await,
            Store::Sftp(s) => s.get(key).await,
        }
    }

    async fn get_range(
        &self,
        key: &str,
        range: Range<u64>,
    ) -> std::result::Result<Bytes, BlobError> {
        match self {
            Store::Local(s) => s.get_range(key, range).await,
            Store::S3(s) => s.get_range(key, range).await,
            Store::Opendal(s) => s.get_range(key, range).await,
            Store::Sftp(s) => s.get_range(key, range).await,
        }
    }

    async fn list(&self, prefix: &str) -> std::result::Result<Vec<ListEntry>, BlobError> {
        match self {
            Store::Local(s) => s.list(prefix).await,
            Store::S3(s) => s.list(prefix).await,
            Store::Opendal(s) => s.list(prefix).await,
            Store::Sftp(s) => s.list(prefix).await,
        }
    }

    async fn ensure_prefixes(&self, prefixes: &[&str]) -> std::result::Result<(), BlobError> {
        match self {
            Store::Local(s) => s.ensure_prefixes(prefixes).await,
            Store::S3(s) => s.ensure_prefixes(prefixes).await,
            Store::Opendal(s) => s.ensure_prefixes(prefixes).await,
            Store::Sftp(s) => s.ensure_prefixes(prefixes).await,
        }
    }

    async fn object_size(&self, key: &str) -> std::result::Result<Option<u64>, BlobError> {
        match self {
            Store::Local(s) => s.object_size(key).await,
            Store::S3(s) => s.object_size(key).await,
            Store::Opendal(s) => s.object_size(key).await,
            Store::Sftp(s) => s.object_size(key).await,
        }
    }

    async fn stat(&self, key: &str) -> std::result::Result<Option<ObjectMeta>, BlobError> {
        match self {
            Store::Local(s) => s.stat(key).await,
            Store::S3(s) => s.stat(key).await,
            Store::Opendal(s) => s.stat(key).await,
            Store::Sftp(s) => s.stat(key).await,
        }
    }

    fn publishes_atomically(&self) -> bool {
        match self {
            Store::Local(s) => s.publishes_atomically(),
            Store::S3(s) => s.publishes_atomically(),
            Store::Opendal(s) => s.publishes_atomically(),
            Store::Sftp(s) => s.publishes_atomically(),
        }
    }
}

impl BlobDelete for Store {
    async fn delete(&self, key: &str) -> std::result::Result<(), BlobError> {
        match self {
            Store::Local(s) => s.delete(key).await,
            Store::S3(s) => s.delete(key).await,
            Store::Opendal(s) => s.delete(key).await,
            Store::Sftp(s) => s.delete(key).await,
        }
    }
}

/// Opens a repository location: a folder path, absolute or relative, or
/// `s3:http(s)://host[:port]/bucket[/prefix]`, `azblob://`, `gcs://` or `sftp://`.
/// An `s3:` URL is signed with the standard AWS chain of this process, so this
/// is only for `lode`, whose user owns those credentials.
pub fn open_url_ambient(url: &str) -> Result<Store> {
    if url.is_empty() {
        return Err(Error::InvalidInput("repository location is empty".into()));
    }
    if url.starts_with("s3:") {
        return Ok(Store::S3(S3Store::open_ambient(url)?));
    }
    if ["azblob://", "gcs://", "sftp://"]
        .iter()
        .any(|scheme| url.starts_with(scheme))
    {
        return RepoLocation::from_url(url)?.open(None);
    }
    let root = std::path::absolute(url)?;
    Ok(Store::Local(LocalFsStore::new(root)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeps_delete_markers_is_false_only_for_b2() {
        let s3 = |provider| {
            Store::S3(
                S3Store::with_options(
                    &S3Options {
                        endpoint: Some("http://127.0.0.1:9".into()),
                        bucket: "b".into(),
                        prefix: String::new(),
                        region: "us-east-1".into(),
                        virtual_host_style: false,
                        provider,
                    },
                    StaticCredentials {
                        access_key_id: "a".into(),
                        secret_access_key: "s".into(),
                    },
                )
                .unwrap(),
            )
        };
        assert!(s3(S3Provider::Default).sweeps_delete_markers());
        assert!(s3(S3Provider::Default).conditional_write_supported());
        assert!(!s3(S3Provider::B2).sweeps_delete_markers());
        assert!(!s3(S3Provider::B2).conditional_write_supported());
        let dir = tempfile::tempdir().unwrap();
        let local = Store::Local(LocalFsStore::new(dir.path().to_path_buf()));
        assert!(local.sweeps_delete_markers());
    }

    struct Generous(Bytes);

    impl BlobStore for Generous {
        async fn put_if_absent(&self, _: &str, _: Bytes) -> std::result::Result<(), BlobError> {
            Ok(())
        }
        async fn get(&self, _: &str) -> std::result::Result<Bytes, BlobError> {
            Ok(self.0.clone())
        }
        async fn get_range(&self, _: &str, _: Range<u64>) -> std::result::Result<Bytes, BlobError> {
            Ok(self.0.clone())
        }
        async fn list(&self, _: &str) -> std::result::Result<Vec<ListEntry>, BlobError> {
            Ok(Vec::new())
        }

        fn publishes_atomically(&self) -> bool {
            true
        }
    }

    /// Answers an empty range without asking the store, as `get_range_op` does.
    struct EmptyRangeUnasked(LocalFsStore);

    impl BlobStore for EmptyRangeUnasked {
        async fn put_if_absent(&self, k: &str, d: Bytes) -> std::result::Result<(), BlobError> {
            self.0.put_if_absent(k, d).await
        }
        async fn get(&self, k: &str) -> std::result::Result<Bytes, BlobError> {
            self.0.get(k).await
        }
        async fn get_range(&self, k: &str, r: Range<u64>) -> std::result::Result<Bytes, BlobError> {
            if r.is_empty() {
                return Ok(Bytes::new());
            }
            self.0.get_range(k, r).await
        }
        async fn list(&self, p: &str) -> std::result::Result<Vec<ListEntry>, BlobError> {
            self.0.list(p).await
        }

        fn publishes_atomically(&self) -> bool {
            true
        }
    }

    /// Refuses every write and holds these bytes under every name, as a key without
    /// the right to overwrite does on a store that publishes atomically.
    struct Refusing(Bytes);

    impl BlobStore for Refusing {
        async fn put_if_absent(&self, _: &str, _: Bytes) -> std::result::Result<(), BlobError> {
            Err(BlobError::Denied {
                message: "refused".into(),
            })
        }
        async fn get(&self, _: &str) -> std::result::Result<Bytes, BlobError> {
            Ok(self.0.clone())
        }
        async fn get_range(&self, _: &str, r: Range<u64>) -> std::result::Result<Bytes, BlobError> {
            let end = (r.end as usize).min(self.0.len());
            Ok(self.0.slice((r.start as usize).min(end)..end))
        }
        async fn list(&self, p: &str) -> std::result::Result<Vec<ListEntry>, BlobError> {
            Ok(vec![ListEntry {
                key: p.to_owned(),
                size: self.0.len() as u64,
                modified_ms: None,
            }])
        }

        fn publishes_atomically(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_refused_write_is_present_only_for_the_same_bytes() {
        let store = Refusing(Bytes::from_static(b"abcd"));
        put_named(&store, "packs/k", b"abcd".to_vec())
            .await
            .unwrap();
        assert!(matches!(
            put_named(&store, "packs/k", b"abce".to_vec()).await,
            Err(Error::NameBurned { .. })
        ));
    }

    async fn local(body: &[u8]) -> (tempfile::TempDir, LocalFsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsStore::new(dir.path().to_path_buf());
        store
            .put_if_absent("obj", Bytes::copy_from_slice(body))
            .await
            .unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn read_bounded_accepts_a_body_of_exactly_max() {
        let (_d, store) = local(&[7; 16]).await;
        assert_eq!(
            read_bounded(&store, "obj", None, 16, "x")
                .await
                .unwrap()
                .len(),
            16
        );
        assert_eq!(
            read_bounded(&store, "obj", Some(16), 16, "x")
                .await
                .unwrap()
                .len(),
            16
        );
    }

    #[tokio::test]
    async fn read_bounded_refuses_one_byte_over_without_a_listing() {
        let (_d, store) = local(&[7; 17]).await;
        assert!(matches!(
            read_bounded(&store, "obj", None, 16, "x").await,
            Err(Error::Corrupt { .. })
        ));
    }

    #[tokio::test]
    async fn read_bounded_refuses_a_listing_over_max_and_a_longer_body() {
        let (_d, store) = local(&[7; 8]).await;
        assert!(matches!(
            read_bounded(&store, "obj", Some(17), 16, "x").await,
            Err(Error::Corrupt { .. })
        ));
        let greedy = Generous(Bytes::from_static(&[1; 32]));
        assert!(matches!(
            read_bounded(&greedy, "obj", Some(8), 16, "x").await,
            Err(Error::Corrupt { .. })
        ));
    }

    #[tokio::test]
    async fn read_bounded_reports_a_missing_object() {
        let (_d, store) = local(&[]).await;
        assert!(matches!(
            read_bounded(&store, "absent", None, 16, "x").await,
            Err(Error::Store(BlobError::NotFound))
        ));
        let store = EmptyRangeUnasked(store);
        assert!(matches!(
            read_bounded(&store, "absent", Some(0), 16, "x").await,
            Err(Error::Store(BlobError::NotFound))
        ));
        assert!(
            read_bounded(&store, "obj", Some(0), 16, "x")
                .await
                .unwrap()
                .is_empty()
        );
        let greedy = Generous(Bytes::from_static(&[1]));
        assert!(matches!(
            read_bounded(&greedy, "obj", Some(0), 16, "x").await,
            Err(Error::Corrupt { .. })
        ));
    }
}
