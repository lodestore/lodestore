use std::fmt;
use std::ops::{ControlFlow, Range};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::StreamExt;
use opendal::layers::{RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, Operator, services};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::purge::{
    BlobPurge, PurgeOutcome, deleted_keys_op, purge_hidden_op, purge_op, rewritten_keys_op,
};
use super::transport::stay_on_endpoint;
use super::{
    AuditName, BlobDelete, BlobError, BlobStore, ListEntry, NameScan, ObjectMeta, Presigned,
    Versions,
};
use crate::audit::anchor::{ANCHOR_PREFIX, ANCHOR_V1};
use crate::error::{Error, Result};

pub(crate) const DEFAULT_REGION: &str = "us-east-1";
const RETRY_ATTEMPTS: usize = 6;

/// A parsed `s3:http(s)://host[:port]/bucket[/prefix]` location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Url {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
}

impl S3Url {
    pub fn parse(url: &str) -> Result<Self> {
        let bad = |why: &str| Error::InvalidInput(format!("invalid s3 repository location: {why}"));
        let rest = url
            .strip_prefix("s3:")
            .ok_or_else(|| bad("it must start with s3:"))?;
        let (scheme, rest) = if let Some(r) = rest.strip_prefix("https://") {
            ("https", r)
        } else if let Some(r) = rest.strip_prefix("http://") {
            ("http", r)
        } else {
            return Err(bad(
                "expected s3:http://host/bucket or s3:https://host/bucket",
            ));
        };
        if rest.contains(['?', '#', '@']) {
            return Err(bad(
                "credentials, query and fragment are not allowed; use the AWS credential chain",
            ));
        }
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        if host.is_empty() {
            return Err(bad("the host is empty"));
        }
        let (bucket, prefix) = path.split_once('/').unwrap_or((path, ""));
        if bucket.is_empty() {
            return Err(bad("the bucket is missing"));
        }
        let prefix = prefix.trim_matches('/');
        if prefix.split('/').any(|c| c == "." || c == "..") {
            return Err(bad("the prefix must not contain . or .. components"));
        }
        Ok(S3Url {
            endpoint: format!("{scheme}://{host}"),
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
        })
    }
}

fn endpoint_host(endpoint: &str) -> &str {
    let authority = endpoint.split_once("://").map_or("", |(_, h)| h);
    authority.split(':').next().unwrap_or(authority)
}

/// The key a store signs with. The default is empty, which every opener refuses.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct StaticCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl fmt::Debug for StaticCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticCredentials").finish_non_exhaustive()
    }
}

/// OpenDAL takes an empty half of a key for a missing key and signs with the
/// credentials of the host instead, so a key is refused before it gets there.
pub fn require_key(access_key_id: &str, secret_access_key: &str) -> Result<()> {
    if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
        return Err(Error::InvalidInput(
            "an S3 repository needs an access key ID and a secret access key, and neither may be empty"
                .into(),
        ));
    }
    Ok(())
}

/// Which S3-compatible service the bucket lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3Provider {
    Default,
    B2,
}

/// Repository in an S3 bucket, path-style addressing. Every write carries
/// `If-None-Match: *` except on the B2 preset, which first checks that the
/// object is absent because B2 does not apply that header; there is no
/// delete on the write path.
pub struct S3Store {
    pub(super) op: Operator,
    conditional: bool,
    sweeps_delete_markers: bool,
}

impl fmt::Debug for S3Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Store").finish_non_exhaustive()
    }
}

fn region_from_env() -> String {
    ["AWS_REGION", "AWS_DEFAULT_REGION"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| DEFAULT_REGION.to_owned())
}

/// Query parameters whose value is a credential, lowercase.
const SECRET_PARAMS: [&str; 8] = [
    "sig",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "x-goog-signature",
    "x-goog-credential",
    "access_token",
    "token",
];

/// Drops every URL query string from `text`, then blanks the value of every
/// credential parameter left anywhere in it, plain or URL-encoded: SAS
/// tokens, S3 presigned parameters and GCS signatures travel there, and a
/// transport error carries the full request URL. A query ends at whitespace
/// or at the `, name:` that separates OpenDAL's context fields, never at a
/// bare comma, because an Azure SAS holds `spr=https,http`.
pub(super) fn redact_query_strings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('?') {
        out.push_str(&rest[..=i]);
        let tail = &rest[i + 1..];
        let end = query_end(tail);
        if end > 0 {
            out.push_str("<redacted>");
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    blank_secret_params(&out)
}

fn query_end(tail: &str) -> usize {
    for (i, c) in tail.char_indices() {
        if c.is_whitespace() {
            return i;
        }
        if c == ',' && starts_context_field(&tail[i + 1..]) {
            return i;
        }
    }
    tail.len()
}

/// Whether `text` starts with ` name:`, the next field of an OpenDAL context.
fn starts_context_field(text: &str) -> bool {
    let Some(text) = text.strip_prefix(' ') else {
        return false;
    };
    let name = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    name > 0 && text[name..].starts_with(':')
}

fn blank_secret_params(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut cut: Vec<(usize, usize)> = Vec::new();
    for name in SECRET_PARAMS {
        for (at, _) in lower.match_indices(name) {
            let before = &lower[..at];
            let bounded = before
                .bytes()
                .next_back()
                .is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
                || before.ends_with("%26")
                || before.ends_with("%3f");
            let after = at + name.len();
            let value = if lower[after..].starts_with('=') {
                after + 1
            } else if lower[after..].starts_with("%3d") {
                after + 3
            } else {
                continue;
            };
            if !bounded {
                continue;
            }
            let mut end = value;
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b'&' | b'"' | b'\'' | b')' | b'}' | b'>' | b'<' | b',' | b';'
                )
                && !bytes[end].is_ascii_whitespace()
                && !bytes[end..].starts_with(b"%26")
            {
                end += 1;
            }
            if end > value {
                cut.push((value, end));
            }
        }
    }
    cut.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for (from, to) in cut {
        if to <= pos {
            continue;
        }
        out.push_str(&text[pos..from.max(pos)]);
        out.push_str("<redacted>");
        pos = to;
    }
    out.push_str(&text[pos..]);
    out
}

pub(super) fn map_err(e: opendal::Error) -> BlobError {
    let message = redact_query_strings(&e.to_string());
    match e.kind() {
        ErrorKind::NotFound => BlobError::NotFound,
        ErrorKind::PermissionDenied => BlobError::Denied { message },
        _ => BlobError::Backend {
            message,
            temporary: e.is_temporary(),
        },
    }
}

/// A range that runs past the end of the object reads as the bytes that
/// exist, possibly none, as on a local store: the caller sees a short read,
/// not a backend failure. OpenDAL refuses such a read, so a refusal is
/// followed by a HEAD that tells it apart from a real failure.
pub(super) async fn get_range_op(
    op: &Operator,
    key: &str,
    range: Range<u64>,
) -> std::result::Result<Bytes, BlobError> {
    check_key(key)?;
    if range.is_empty() {
        return Ok(Bytes::new());
    }
    let e = match op.read_with(key).range(range.clone()).await {
        Ok(buf) => return Ok(buf.to_bytes()),
        Err(e) => e,
    };
    if e.is_temporary()
        || !matches!(
            e.kind(),
            ErrorKind::RangeNotSatisfied | ErrorKind::Unexpected
        )
    {
        return Err(map_err(e));
    }
    let size = op.stat(key).await.map_err(map_err)?.content_length();
    if range.end <= size {
        return Err(map_err(e));
    }
    if range.start >= size {
        return Ok(Bytes::new());
    }
    let buf = op
        .read_with(key)
        .range(range.start..size)
        .await
        .map_err(map_err)?;
    Ok(buf.to_bytes())
}

pub(super) fn check_key(key: &str) -> std::result::Result<(), BlobError> {
    let bad = key.is_empty()
        || key.contains('\0')
        || key
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..");
    if bad {
        return Err(BlobError::backend(format!("invalid object key {key:?}")));
    }
    Ok(())
}

/// Everything needed to address a bucket, independent of the URL syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Options {
    pub endpoint: Option<String>,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub virtual_host_style: bool,
    pub provider: S3Provider,
}

/// The timeout sits inside the retry, so a timed-out attempt is retried.
/// Bodies are handed over as whole `Bytes`, which keeps a PUT replayable.
pub(super) fn layered(op: Operator) -> Operator {
    stay_on_endpoint(op)
        .layer(
            TimeoutLayer::new()
                .with_timeout(Duration::from_secs(60))
                .with_io_timeout(Duration::from_secs(120)),
        )
        .layer(
            RetryLayer::new()
                .with_jitter()
                .with_min_delay(Duration::from_millis(200))
                .with_max_delay(Duration::from_secs(10))
                .with_max_times(RETRY_ATTEMPTS),
        )
}

pub(super) async fn presign_op(
    op: &Operator,
    key: &str,
    ttl: Duration,
) -> std::result::Result<Option<Presigned>, BlobError> {
    check_key(key)?;
    if !op.info().capability().presign_read {
        return Ok(None);
    }
    let request = op.presign_read(key, ttl).await.map_err(map_err)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Ok(Some(Presigned {
        url: request.uri().to_string(),
        expires_at_ms: i64::try_from((now + ttl).as_millis()).unwrap_or(i64::MAX),
    }))
}

pub(super) fn timestamp_ms(t: opendal::raw::Timestamp) -> i64 {
    t.into_inner().as_millisecond()
}

pub(super) async fn modified_op(
    op: &Operator,
    key: &str,
) -> std::result::Result<Option<i64>, BlobError> {
    check_key(key)?;
    let meta = op.stat(key).await.map_err(map_err)?;
    Ok(meta.last_modified().map(timestamp_ms))
}

pub(super) async fn stat_op(
    op: &Operator,
    key: &str,
) -> std::result::Result<Option<ObjectMeta>, BlobError> {
    check_key(key)?;
    match op.stat(key).await {
        Ok(meta) => Ok(Some(ObjectMeta {
            size: meta.content_length(),
            modified_ms: meta.last_modified().map(timestamp_ms),
            etag: meta.etag().map(str::to_owned),
        })),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(map_err(e)),
    }
}

/// Lists by directory-like prefix; the rest of `prefix` is a plain string
/// filter, which matches what the local store does.
pub(super) async fn list_op(
    op: &Operator,
    prefix: &str,
) -> std::result::Result<Vec<ListEntry>, BlobError> {
    let dir = prefix.rsplit_once('/').map_or("", |(d, _)| d);
    let dir = if dir.is_empty() {
        "/".to_owned()
    } else {
        format!("{dir}/")
    };
    let entries = op.list_with(&dir).recursive(true).await.map_err(map_err)?;
    let mut out = Vec::new();
    for e in entries {
        let meta = e.metadata();
        if !meta.is_file() {
            continue;
        }
        let key = e.path().trim_start_matches('/');
        if key.starts_with(prefix) {
            out.push(ListEntry {
                key: key.to_owned(),
                size: meta.content_length(),
                modified_ms: meta.last_modified().map(timestamp_ms),
            });
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

/// Offers every object under the anchor prefix, a page at a time, then asks
/// for one name of each later version.
pub(super) async fn scan_current<F>(
    op: &Operator,
    names: &mut NameScan<'_, F>,
) -> std::result::Result<(), BlobError>
where
    F: FnMut(AuditName<'_>) -> ControlFlow<()> + Send,
{
    let mut entries = op
        .lister_with(ANCHOR_V1)
        .recursive(true)
        .await
        .map_err(map_err)?;
    while let Some(entry) = entries.next().await {
        let entry = entry.map_err(map_err)?;
        let key = entry.path().trim_start_matches('/');
        if entry.metadata().is_file() && names.offer(key, true, false).is_break() {
            break;
        }
    }
    for version in 2..=9 {
        let mut newer = op
            .lister_with(&format!("{ANCHOR_PREFIX}v{version}-"))
            .recursive(true)
            .limit(1)
            .await
            .map_err(map_err)?;
        if let Some(entry) = newer.next().await {
            entry.map_err(map_err)?;
            names.scan.newer = true;
            break;
        }
    }
    Ok(())
}

/// What a failed listing of versions means; `None` for a failure to read.
fn versions_answer(error: &opendal::Error) -> Option<Versions> {
    const NOT_THERE: [&str; 4] = [
        "status: 501",
        "status: 405",
        r#"code: "NotImplemented""#,
        r#"code: "MethodNotAllowed""#,
    ];
    match error.kind() {
        ErrorKind::PermissionDenied => Some(Versions::Refused),
        ErrorKind::Unsupported => Some(Versions::Unsupported),
        _ => {
            let text = error.to_string();
            NOT_THERE
                .iter()
                .any(|mark| text.contains(mark))
                .then_some(Versions::Unsupported)
        }
    }
}

/// Offers every version and delete marker under the anchor prefix. A store
/// whose version ids are all `null` keeps no versions.
pub(super) async fn scan_versions<F>(
    op: &Operator,
    names: &mut NameScan<'_, F>,
) -> std::result::Result<(), BlobError>
where
    F: FnMut(AuditName<'_>) -> ControlFlow<()> + Send,
{
    let capability = op.info().capability();
    if !(capability.list_with_versions && capability.list_with_deleted) {
        return Ok(());
    }
    let failed = |names: &mut NameScan<'_, F>, error: opendal::Error| match versions_answer(&error)
    {
        Some(answer) => {
            names.scan.versions = answer;
            Ok(())
        }
        None => Err(map_err(error)),
    };
    let mut entries = match op
        .lister_with(ANCHOR_V1)
        .recursive(true)
        .versions(true)
        .deleted(true)
        .await
    {
        Ok(entries) => entries,
        Err(error) => return failed(names, error),
    };
    let (mut listed, mut versioned) = (false, false);
    while let Some(entry) = entries.next().await {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return failed(names, error),
        };
        let meta = entry.metadata();
        if !meta.is_file() {
            continue;
        }
        listed = true;
        versioned |= meta.version().is_some_and(|id| id != "null");
        let current = meta.is_current() == Some(true) && !meta.is_deleted();
        let key = entry.path().trim_start_matches('/');
        if names.offer(key, current, meta.is_deleted()).is_break() {
            break;
        }
    }
    names.scan.versions = if listed && !versioned {
        Versions::Unsupported
    } else {
        Versions::Read
    };
    Ok(())
}

fn url_options(url: &str) -> Result<S3Options> {
    let url = S3Url::parse(url)?;
    Ok(S3Options {
        endpoint: Some(url.endpoint),
        bucket: url.bucket,
        prefix: url.prefix,
        region: region_from_env(),
        virtual_host_style: false,
        provider: S3Provider::Default,
    })
}

impl S3Store {
    pub fn open(url: &str, creds: StaticCredentials) -> Result<Self> {
        Self::with_options(&url_options(url)?, creds)
    }

    /// Signs with the standard AWS chain of this process: environment, shared
    /// config files, instance role. Only for `lode`, whose user owns them.
    pub(super) fn open_ambient(url: &str) -> Result<Self> {
        Self::build(&url_options(url)?, None)
    }

    pub fn with_options(opts: &S3Options, creds: StaticCredentials) -> Result<Self> {
        require_key(&creds.access_key_id, &creds.secret_access_key)?;
        Self::build(opts, Some(creds))
    }

    fn build(opts: &S3Options, creds: Option<StaticCredentials>) -> Result<Self> {
        // Idempotent; installs the reqwest transport that is not auto-registered.
        opendal::install_default();
        let endpoint = opts
            .endpoint
            .clone()
            .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", opts.region));
        let mut builder = services::S3::default()
            .endpoint(&endpoint)
            .bucket(&opts.bucket)
            .root(&format!("/{}", opts.prefix.trim_matches('/')))
            .region(&opts.region);
        if opts.virtual_host_style {
            builder = builder.enable_virtual_host_style();
        }
        if !endpoint_host(&endpoint).ends_with("amazonaws.com")
            && std::env::var_os("AWS_EC2_METADATA_DISABLED").is_none()
        {
            builder = builder.disable_ec2_metadata();
        }
        if let Some(c) = &creds {
            builder = builder
                .access_key_id(&c.access_key_id)
                .secret_access_key(&c.secret_access_key);
        }
        let op = Operator::new(builder)
            .map_err(|e| Error::InvalidInput(format!("cannot configure the s3 backend: {e}")))?;
        let b2 = opts.provider == S3Provider::B2;
        Ok(S3Store {
            op: layered(op),
            conditional: !b2,
            sweeps_delete_markers: !b2,
        })
    }

    pub fn conditional_write_supported(&self) -> bool {
        self.conditional
    }

    /// Whether a delete marker left by a host may be swept by the server's
    /// garbage collection. On B2 the host's hide marker is the only trace of
    /// a delete, so it must not be turned into a removal.
    pub fn sweeps_delete_markers(&self) -> bool {
        self.sweeps_delete_markers
    }

    pub(super) async fn purge_hidden(&self, key: &str) -> Option<PurgeOutcome> {
        purge_hidden_op(&self.op, key).await
    }
}

impl S3Store {
    pub(super) async fn modified_ms(
        &self,
        key: &str,
    ) -> std::result::Result<Option<i64>, BlobError> {
        modified_op(&self.op, key).await
    }

    pub async fn presign_read(
        &self,
        key: &str,
        ttl: Duration,
    ) -> std::result::Result<Option<Presigned>, BlobError> {
        presign_op(&self.op, key, ttl).await
    }

    /// Replaces the object without `If-None-Match`. Only the capability probe
    /// uses this, to find out whether a key could overwrite existing data.
    pub(super) async fn overwrite_for_probe(
        &self,
        key: &str,
        data: Bytes,
    ) -> std::result::Result<(), BlobError> {
        check_key(key)?;
        self.op.write(key, data).await.map(|_| ()).map_err(map_err)
    }
}

impl BlobStore for S3Store {
    async fn put_if_absent(&self, key: &str, data: Bytes) -> std::result::Result<(), BlobError> {
        check_key(key)?;
        if !self.conditional {
            // A write-only key may not stat; its write goes through and on B2 a repeat only adds a version of the same bytes.
            match self.op.stat(key).await {
                Ok(_) => return Err(BlobError::AlreadyExists),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => {
                }
                Err(e) => return Err(map_err(e)),
            }
            return self.op.write(key, data).await.map(|_| ()).map_err(map_err);
        }
        match self.op.write_with(key, data).if_not_exists(true).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::ConditionNotMatch => Err(BlobError::AlreadyExists),
            // shortcut: R2 reports a bucket lock as 409 with this code in the body; match the code, not the status, until OpenDAL classifies it
            Err(e) if e.to_string().contains("ObjectLockedByBucketPolicy") => {
                Err(BlobError::Denied {
                    message: redact_query_strings(&e.to_string()),
                })
            }
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get(&self, key: &str) -> std::result::Result<Bytes, BlobError> {
        check_key(key)?;
        let buf = self.op.read(key).await.map_err(map_err)?;
        Ok(buf.to_bytes())
    }

    async fn get_range(
        &self,
        key: &str,
        range: Range<u64>,
    ) -> std::result::Result<Bytes, BlobError> {
        get_range_op(&self.op, key, range).await
    }

    async fn list(&self, prefix: &str) -> std::result::Result<Vec<ListEntry>, BlobError> {
        list_op(&self.op, prefix).await
    }

    async fn stat(&self, key: &str) -> std::result::Result<Option<ObjectMeta>, BlobError> {
        stat_op(&self.op, key).await
    }

    fn publishes_atomically(&self) -> bool {
        true
    }
}

impl BlobDelete for S3Store {
    async fn delete(&self, key: &str) -> std::result::Result<(), BlobError> {
        check_key(key)?;
        self.op.delete(key).await.map_err(map_err)
    }
}

impl BlobPurge for S3Store {
    async fn purge(&self, key: &str) -> PurgeOutcome {
        purge_op(&self.op, key).await
    }

    async fn deleted_keys(
        &self,
        prefix: &str,
        older_than_ms: i64,
    ) -> std::result::Result<Vec<String>, BlobError> {
        deleted_keys_op(&self.op, prefix, older_than_ms).await
    }

    async fn rewritten_keys(&self, prefix: &str) -> std::result::Result<Vec<String>, BlobError> {
        rewritten_keys_op(&self.op, prefix).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_signed_query_strings() {
        for (secret, text) in [
            (
                "SECRETSIG",
                "context: { url: http://h/c/k?sv=1&sig=SECRETSIG, called: x }",
            ),
            (
                "SECRETSIG",
                "url: https://b.s3.amazonaws.com/k?X-Amz-Credential=a&X-Amz-Signature=SECRETSIG&X-Amz-Security-Token=SECRETSIG",
            ),
            (
                "SECRETSIG",
                "GET \"https://storage.googleapis.com/b/o?X-Goog-Signature=SECRETSIG\" failed",
            ),
        ] {
            let out = redact_query_strings(text);
            assert!(!out.contains(secret), "{out}");
        }
        let azure = "sv=2022-11-02&ss=b&srt=sco&sp=rwdlac&se=2030-01-01T00:00:00Z&st=2024-01-01T00:00:00Z&spr=https,http";
        for text in [
            format!(
                "Unexpected (temporary) at write, context: {{ url: http://127.0.0.1:1/c/k?{azure}&sig=SECRETSIG, called: http_util::Client::send, service: azblob }} => send http request, source: error sending request for url (http://127.0.0.1:1/c/k?{azure}&sig=SECRETSIG)"
            ),
            format!("context: {{ url: http://h/c/k?sv=1&sig=SECRETSIG&{azure}, called: x }}"),
            format!("context: {{ url: http://h/c/k?{azure}&sig=SECRETSIG }}"),
            format!("url: http://h/c/k?{azure}&sig=SECRETSIG"),
            "uri: http://h/k?spr=https,http&SIG=SECRETSIG".to_string(),
            "body: sv=1&spr=https,http&sig=SECRETSIG".to_string(),
            "body: sv%3D1%26spr%3Dhttps%2Chttp%26sig%3DSECRETSIG%26se%3D2030".to_string(),
            "token=SECRETSIG; X-Amz-Security-Token=SECRETSIG x-goog-credential=SECRETSIG"
                .to_string(),
            r#"{"q":"access_token=SECRETSIG"}"#.to_string(),
        ] {
            let out = redact_query_strings(&text);
            assert!(!out.contains("SECRETSIG"), "{out}");
        }
        assert_eq!(
            redact_query_strings("context: { url: http://h/c/k?a=1, called: x, service: s }"),
            "context: { url: http://h/c/k?<redacted>, called: x, service: s }"
        );
        assert_eq!(
            redact_query_strings("a tokenizer=1 and mytoken=2"),
            "a tokenizer=1 and mytoken=2"
        );
        assert_eq!(
            redact_query_strings("url: http://h/k?a=1, :b"),
            "url: http://h/k?<redacted> :b"
        );
        assert_eq!(
            redact_query_strings("url: http://h/k?a=1, b"),
            "url: http://h/k?<redacted> b"
        );
        assert_eq!(
            redact_query_strings("a%26sig%3DSECRET x"),
            "a%26sig%3D<redacted> x"
        );
        assert_eq!(redact_query_strings("sig= x"), "sig= x");
        assert_eq!(
            redact_query_strings("sig=SECRETü x ü?ü token%3Dü"),
            "sig=<redacted> x ü?<redacted> token%3D<redacted>"
        );
        assert_eq!(redact_query_strings("what? no"), "what? no");
        assert_eq!(redact_query_strings("plain"), "plain");
    }

    #[test]
    fn a_version_listing_failure_is_told_apart() {
        let answer =
            |kind, message: &str| versions_answer(&opendal::Error::new(kind, message.to_string()));
        for (text, expected) in [
            (
                "Parts { status: 501, version: HTTP/1.1 }",
                Some(Versions::Unsupported),
            ),
            (
                "Parts { status: 405, version: HTTP/1.1 }",
                Some(Versions::Unsupported),
            ),
            (
                r#"S3Error { code: "NotImplemented" }"#,
                Some(Versions::Unsupported),
            ),
            (
                r#"S3Error { code: "MethodNotAllowed" }"#,
                Some(Versions::Unsupported),
            ),
            ("Parts { status: 500, version: HTTP/1.1 }", None),
            ("Parts { status: 503 } S3Error { code: \"SlowDown\" }", None),
            ("connection reset", None),
        ] {
            assert_eq!(answer(ErrorKind::Unexpected, text), expected, "{text}");
        }
        assert_eq!(
            answer(ErrorKind::PermissionDenied, ""),
            Some(Versions::Refused)
        );
        assert_eq!(
            answer(ErrorKind::Unsupported, ""),
            Some(Versions::Unsupported)
        );
        assert_eq!(answer(ErrorKind::NotFound, ""), None);
    }

    #[test]
    fn store_s3_url_parsing() {
        let u = S3Url::parse("s3:http://127.0.0.1:9000/bkt/a/b/").unwrap();
        assert_eq!(u.endpoint, "http://127.0.0.1:9000");
        assert_eq!(u.bucket, "bkt");
        assert_eq!(u.prefix, "a/b");
        assert_eq!(endpoint_host(&u.endpoint), "127.0.0.1");

        let u = S3Url::parse("s3:https://s3.eu-west-1.amazonaws.com/bkt").unwrap();
        assert_eq!(u.endpoint, "https://s3.eu-west-1.amazonaws.com");
        assert_eq!(u.prefix, "");
        assert!(endpoint_host(&u.endpoint).ends_with("amazonaws.com"));

        for bad in [
            "s3:http://host",
            "s3:http://host/",
            "s3:///bkt",
            "s3:host/bkt",
            "s3:ftp://host/bkt",
            "s3:http://key:secret@host/bkt",
            "s3:http://host/bkt?x=1",
            "s3:http://host/bkt/../x",
            "http://host/bkt",
        ] {
            assert!(
                matches!(S3Url::parse(bad), Err(Error::InvalidInput(_))),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn b2_put_surfaces_a_failed_stat_and_writes_nothing() {
        use lodestore_testkit::fault_proxy::{FaultAction, FaultPlan, FaultProxy, FaultRule};

        let rule = |method| FaultRule {
            method,
            key_prefix: String::new(),
            action: FaultAction::NotImplemented,
            times: u32::MAX,
        };
        let proxy = FaultProxy::start(
            "http://127.0.0.1:1",
            FaultPlan::none().with(rule("HEAD")).with(rule("PUT")),
        )
        .await;
        let store = S3Store::with_options(
            &S3Options {
                endpoint: Some(proxy.endpoint()),
                bucket: "b".into(),
                prefix: String::new(),
                region: "us-east-1".into(),
                virtual_host_style: false,
                provider: S3Provider::B2,
            },
            StaticCredentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "SECRETEXAMPLE".into(),
            },
        )
        .unwrap();
        assert!(!store.conditional_write_supported());

        let err = store
            .put_if_absent("data/k", Bytes::from_static(b"x"))
            .await
            .unwrap_err();
        assert!(!matches!(err, BlobError::AlreadyExists), "{err}");
        let counters = proxy.counters();
        assert!(counters.accepted("HEAD", "data") >= 1);
        assert_eq!(counters.accepted("PUT", "data"), 0);
    }
}
