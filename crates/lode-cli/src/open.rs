use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use lodestore_format::Error;
use lodestore_format::attest::{
    AttestedSet, MARKER_LEGACY_SHARDS, UnverifiedAttestations, peek_attestations,
    read_attestations_complete,
};
use lodestore_format::config::MAX_CONFIG_SIZE;
use lodestore_format::crypto::{BlobId, Entropy, RepoId};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::{ReadKeys, WriteKeys};
use lodestore_format::locks::{
    LockId, UNMARKED_WRITER_LIMIT, close_writer_marker, put_writer_marker, writer_marker_key,
};
use lodestore_format::provenance::{ATTESTATIONS_MISSING, ProvenanceSet};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::store::{BlobError, RepoLocation, Store, open_url_ambient, read_bounded};
use lodestore_format::writer::{Deadline, Writer};

use crate::cli::{SecretArgs, UnlockError, UsageError};
use crate::output::warn_skipped;
use crate::profile::Profile;
use crate::secrets::{Purpose, Secret, resolve_secret};
use zeroize::Zeroizing;

/// `-r/--repo`, then `LODE_REPOSITORY`, then the profile's `repository`.
pub fn resolve_repository(flag: Option<String>, profile: Option<&Profile>) -> Result<String> {
    flag.or_else(|| {
        std::env::var("LODE_REPOSITORY")
            .ok()
            .filter(|v| !v.is_empty())
    })
    .or_else(|| profile.and_then(|p| p.repository.clone()))
    .ok_or_else(|| {
        UsageError(
            "no repository: pass -r/--repo <URL>, set LODE_REPOSITORY, or select a profile with a repository using --profile <NAME>"
                .into(),
        )
        .into()
    })
}

fn is_remote_scheme(url: &str) -> bool {
    ["azblob://", "gcs://", "sftp://"]
        .iter()
        .any(|scheme| url.starts_with(scheme))
}

/// A non-empty environment variable, kept out of plain `String`s that outlive
/// the call.
fn env_secret(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .map(Zeroizing::new)
}

fn env_required(name: &str, what: &str) -> Result<Zeroizing<String>> {
    env_secret(name).ok_or_else(|| anyhow::anyhow!("set {name} to {what}"))
}

fn azblob_options(location: &mut RepoLocation) -> Result<()> {
    let account = env_required("LODE_AZBLOB_ACCOUNT_NAME", "the storage account name")?;
    if !account.bytes().all(|b| b.is_ascii_alphanumeric()) {
        anyhow::bail!("LODE_AZBLOB_ACCOUNT_NAME must be letters and digits only");
    }
    match (
        env_secret("LODE_AZBLOB_ACCOUNT_KEY"),
        env_secret("LODE_AZBLOB_SAS_TOKEN"),
    ) {
        (Some(key), None) => location
            .options
            .insert("account_key".into(), key.to_string()),
        (None, Some(sas)) => location.options.insert("sas_token".into(), sas.to_string()),
        (Some(_), Some(_)) => {
            anyhow::bail!("set only one of LODE_AZBLOB_ACCOUNT_KEY and LODE_AZBLOB_SAS_TOKEN")
        }
        (None, None) => anyhow::bail!(
            "set LODE_AZBLOB_ACCOUNT_KEY or LODE_AZBLOB_SAS_TOKEN to authenticate to Azure Blob Storage"
        ),
    };
    let endpoint = env_secret("LODE_AZBLOB_ENDPOINT").map_or_else(
        || format!("https://{}.blob.core.windows.net", *account),
        |e| e.to_string(),
    );
    location.options.insert("endpoint".into(), endpoint);
    location
        .options
        .insert("account_name".into(), account.to_string());
    Ok(())
}

fn read_secret_file(var: &str, path: &str) -> Result<Zeroizing<String>> {
    std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .with_context(|| format!("cannot read the file named by {var}: {path}"))
}

fn gcs_options(location: &mut RepoLocation) -> Result<()> {
    let credential_file = env_secret("LODE_GCS_CREDENTIAL_FILE");
    if let Some(path) = &credential_file {
        let json = read_secret_file("LODE_GCS_CREDENTIAL_FILE", path)?;
        let encoded = data_encoding::BASE64.encode(json.as_bytes());
        location.options.insert("credential".into(), encoded);
        location.validate_new().context(
            r#"LODE_GCS_CREDENTIAL_FILE must name a service account key file (JSON with "type": "service_account")"#,
        )?;
    }
    if let Some(endpoint) = env_secret("LODE_GCS_ENDPOINT") {
        location
            .options
            .insert("endpoint".into(), endpoint.to_string());
        if credential_file.is_none() {
            // An emulator needs no credentials; the standard chain is skipped
            // only when an endpoint is set and no key file is.
            for flag in [
                "skip_signature",
                "disable_vm_metadata",
                "disable_config_load",
            ] {
                location.options.insert(flag.into(), "true".into());
            }
        }
    }
    Ok(())
}

/// `host` and `port` of an `endpoint` option, for the `ssh-keyscan` hint.
fn host_and_port(endpoint: &str) -> (&str, &str) {
    if let Some(rest) = endpoint.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        return (host, tail.strip_prefix(':').unwrap_or("22"));
    }
    match endpoint.split_once(':') {
        Some((host, port)) if !port.contains(':') => (host, port),
        _ => (endpoint, "22"),
    }
}

/// The one key line to pin. An `ssh-keyscan` line (`host ssh-ed25519 AAAA...`)
/// is accepted as it is printed.
fn host_key_line(text: &str) -> Result<String> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        anyhow::bail!("LODE_SFTP_HOST_KEY must hold exactly one host key line");
    };
    let fields: Vec<&str> = line.split_whitespace().collect();
    let algorithm_first = fields
        .first()
        .is_some_and(|f| f.starts_with("ssh-") || f.starts_with("ecdsa-") || f.starts_with("sk-"));
    let key = if algorithm_first {
        &fields[..]
    } else {
        fields.get(1..).unwrap_or_default()
    };
    Ok(key.join(" "))
}

fn sftp_options(location: &mut RepoLocation) -> Result<()> {
    let endpoint = location
        .options
        .get("endpoint")
        .cloned()
        .unwrap_or_default();
    let host_key = env_secret("LODE_SFTP_HOST_KEY").ok_or_else(|| {
        let (host, port) = host_and_port(&endpoint);
        anyhow::anyhow!(
            "set LODE_SFTP_HOST_KEY to the server's host key, for example the matching line of `ssh-keyscan -p {port} {host}`; lode does not trust a host key on first use"
        )
    })?;
    let key_file = env_required("LODE_SFTP_KEY_FILE", "the path of the OpenSSH private key")?;
    let key = read_secret_file("LODE_SFTP_KEY_FILE", &key_file)?;
    location
        .options
        .insert("host_key".into(), host_key_line(&host_key)?);
    location.options.insert("key".into(), key.to_string());
    if let Some(publish) = env_secret("LODE_SFTP_PUBLISH") {
        location
            .options
            .insert("publish".into(), publish.to_string());
    }
    Ok(())
}

/// Secrets come from the environment only; the URL carries none.
fn remote_location(url: &str) -> Result<RepoLocation> {
    let mut location = RepoLocation::from_url(url)?;
    match location.backend.as_str() {
        "azblob" => azblob_options(&mut location)?,
        "gcs" => gcs_options(&mut location)?,
        "sftp" => sftp_options(&mut location)?,
        _ => {}
    }
    location.validate_new()?;
    Ok(location)
}

/// The location to show for `url` once it has opened: a remote one without
/// anything a mistake may have put next to it.
pub fn shown_location(url: &str) -> Result<String> {
    match is_remote_scheme(url) {
        true => Ok(remote_location(url)?.display()),
        false => Ok(url.to_string()),
    }
}

pub fn open_store(url: &str) -> Result<Store> {
    if is_remote_scheme(url) {
        // The URL is not echoed here: a mistake in it may sit next to a secret.
        let location = remote_location(url)?;
        return location
            .open(None)
            .with_context(|| format!("cannot open repository {}", location.display()));
    }
    if url.starts_with("s3:") && url.contains(['?', '#', '@']) {
        // Refused by the parser; the URL is not echoed: it may carry a secret.
        return open_url_ambient(url).context("cannot open repository");
    }
    open_url_ambient(url).with_context(|| format!("cannot open repository {url}"))
}

/// Opens with a password or recovery key. Every command that reads goes
/// through here, so writer keys are refused for all of them.
pub(crate) async fn open_repository(url: &str, args: &SecretArgs) -> Result<(Store, Repository)> {
    if args.writer_keys.is_some() {
        return Err(UnlockError(
            "writer keys can only back up; reading needs a password or recovery key".into(),
        )
        .into());
    }
    let secret = resolve_secret(args, Purpose::Open)?;
    let store = open_store(url)?;
    let repo = match &secret {
        Secret::Password(password) => Repository::open(&store, password).await,
        Secret::Recovery(key) => Repository::open_recovery(&store, key).await,
    }
    .with_context(|| format!("cannot open repository {url}"))?;
    warn_skipped(repo.skipped_slots());
    Ok((store, repo))
}

pub async fn open_for_read(url: &str, args: &SecretArgs) -> Result<Reader<Store>> {
    let (store, repo) = open_repository(url, args).await?;
    Ok(Reader::open(
        store,
        repo.read_keys().duplicate(),
        repo.config(),
    )?)
}

/// The writer marker this run holds in `locks/`: while it is open a cleanup
/// cycle deletes nothing. Without one, the run gets the fallback time limit,
/// counted from before the marker was attempted: from then on the writer may
/// read `locks/` and the index, which is when a cleanup cycle starts to count it.
pub enum Marker {
    Written(Store, LockId),
    Denied(Deadline),
}

impl Marker {
    pub fn unmarked_deadline(&self) -> Option<Deadline> {
        match self {
            Marker::Denied(deadline) => Some(*deadline),
            Marker::Written(..) => None,
        }
    }

    /// Closes the marker; a failure only delays cleanup, so it is a warning.
    pub async fn close(self) {
        let Marker::Written(store, id) = self else {
            return;
        };
        if let Err(e) = close_writer_marker(&store, &id).await {
            eprintln!(
                "warning: the cleanup marker {} stays open; cleanup waits for it until an admin runs lode gc unlock ({e})",
                writer_marker_key(&id)
            );
        }
    }
}

pub struct Opened {
    pub repo_id: RepoId,
    pub writer: Writer<Store>,
    /// `Some` when the repository was opened with a secret, so the caller can
    /// read the parent snapshot; with writer keys it is `None`.
    pub reader: Option<Reader<Store>>,
    pub marker: Marker,
    /// `Some` when the repository is upgraded for server signatures and the
    /// backup deduplicates and checks itself accordingly.
    pub strict: Option<Strict>,
}

const WRITER_KEYS_UPGRADED: &str = "this repository is upgraded for server signatures, and writer keys cannot check a backup here. Back up through the agent (`lode backup --stdin` over its socket) or with the repository password or recovery key.";
const WRITER_KEYS_DENIED: &str = "cannot read locks/ in the repository (access denied), so writer keys cannot tell whether a server has upgraded it for signatures. Update the key policy (see https://lodestore.dev/docs/guides/gc/) or pass --no-gc-check if no Lodestore server manages this repository.";

pub const MAX_CACHED_SHARDS: usize = 262_144;
const VERIFIED_FILE: &str = "verified-shards";
const DISTRUSTED_FILE: &str = "distrusted-shards";
const UPGRADED_FILE: &str = "upgraded";

/// Index shards this machine has opened itself or caught lying, kept between
/// runs in `$XDG_CACHE_HOME/lode/<repo id>/`. Losing the files only makes the
/// next strict backup download packs again. `upgraded` is the mark that this
/// machine has seen the repository carry server signatures: a bucket that
/// loses its attestations afterwards must not fall back to the unsigned rules.
#[derive(Default)]
pub struct ShardCache {
    dir: Option<PathBuf>,
    pub upgraded: bool,
    pub verified: HashSet<BlobId>,
    pub distrusted: HashSet<BlobId>,
    verified_order: Vec<BlobId>,
    distrusted_order: Vec<BlobId>,
}

fn cache_base() -> Option<PathBuf> {
    std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".cache"))
        })
}

pub(crate) fn cache_dir(repo_id: &[u8]) -> Option<PathBuf> {
    cache_base().map(|base| {
        base.join("lode")
            .join(data_encoding::HEXLOWER.encode(repo_id))
    })
}

/// This machine has seen the repository carry server signatures.
fn upgrade_marked(repo_id: &[u8]) -> bool {
    cache_dir(repo_id).is_some_and(|dir| dir.join(UPGRADED_FILE).exists())
}

fn read_ids(path: &Path) -> Vec<BlobId> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut ids: Vec<BlobId> = text
        .lines()
        .filter_map(|line| parse_hex32(line.trim()))
        .collect();
    if ids.len() > MAX_CACHED_SHARDS {
        ids.drain(..ids.len() - MAX_CACHED_SHARDS);
    }
    ids
}

fn write_ids(dir: &Path, name: &str, ids: &[BlobId]) -> Result<()> {
    let ids = &ids[ids.len().saturating_sub(MAX_CACHED_SHARDS)..];
    let mut text = String::with_capacity(ids.len() * 65);
    for id in ids {
        text.push_str(&hex32(id));
        text.push('\n');
    }
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(text.as_bytes())?;
    tmp.persist(dir.join(name))?;
    Ok(())
}

impl ShardCache {
    pub fn load(repo_id: &[u8]) -> Self {
        let Some(dir) = cache_dir(repo_id) else {
            eprintln!(
                "warning: no cache folder (set HOME or XDG_CACHE_HOME); every backup in this repository downloads the packs of its signed shards again"
            );
            return Self::default();
        };
        let verified_order = read_ids(&dir.join(VERIFIED_FILE));
        let distrusted_order = read_ids(&dir.join(DISTRUSTED_FILE));
        Self {
            upgraded: dir.join(UPGRADED_FILE).exists(),
            verified: verified_order.iter().copied().collect(),
            distrusted: distrusted_order.iter().copied().collect(),
            verified_order,
            distrusted_order,
            dir: Some(dir),
        }
    }

    pub fn add_verified(&mut self, ids: impl IntoIterator<Item = BlobId>) {
        for id in ids {
            if self.verified.insert(id) {
                self.verified_order.push(id);
            }
        }
    }

    pub fn add_distrusted(&mut self, id: BlobId) {
        if self.distrusted.insert(id) {
            self.distrusted_order.push(id);
        }
    }

    fn save_upgraded(&self, dir: &Path) -> Result<()> {
        if !self.upgraded {
            return Ok(());
        }
        std::fs::create_dir_all(dir)?;
        let tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.persist(dir.join(UPGRADED_FILE))?;
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        write_ids(dir, VERIFIED_FILE, &self.verified_order)
            .and_then(|()| write_ids(dir, DISTRUSTED_FILE, &self.distrusted_order))
            .and_then(|()| self.save_upgraded(dir))
            .with_context(|| format!("cannot save the shard cache in {}", dir.display()))
    }
}

pub struct Strict {
    pub store: Store,
    pub keys: ReadKeys,
    pub attested: HashSet<BlobId>,
    pub provenance: ProvenanceSet,
    pub cache: ShardCache,
}

async fn put_marker(url: &str, keys: &WriteKeys, hostname: &[u8]) -> Result<Marker> {
    let started = Deadline::starting_now(UNMARKED_WRITER_LIMIT);
    let store = open_store(url)?;
    match put_writer_marker(
        &store,
        &keys.k_idx,
        &keys.repo_id,
        hostname,
        &mut Entropy::os(),
    )
    .await
    {
        Ok(id) => Ok(Marker::Written(store, id)),
        Err(Error::Store(BlobError::Denied { .. })) => Ok(Marker::Denied(started)),
        Err(e) => Err(e).with_context(|| format!("cannot write the cleanup marker in {url}")),
    }
}

fn check_locks_readable(writer: &Writer<Store>, no_gc_check: bool) -> Result<()> {
    if !writer.gc_locks_denied() {
        return Ok(());
    }
    if no_gc_check {
        eprintln!(
            "warning: cannot read locks/ in the repository (access denied); not checking for cleanup cycles (--no-gc-check)"
        );
        return Ok(());
    }
    anyhow::bail!(
        "cannot read locks/ in the repository (access denied); a cleanup cycle could delete data this backup reuses. Update the key policy (see https://lodestore.dev/docs/guides/gc/) or pass --no-gc-check if no server cleans up this repository."
    )
}

/// The attestations, read whole, and whether the upgrade marker is among them.
async fn read_upgraded(store: &Store, keys: &ReadKeys) -> Result<(bool, AttestedSet)> {
    let set = read_attestations_complete(store, keys).await?;
    Ok((set.markers.contains(&MARKER_LEGACY_SHARDS), set))
}

/// Writes the writer marker before anything is read from the repository, so a
/// manifest published after that is seen by the writer or held back by the
/// marker. Whatever fails afterwards closes the marker again.
pub async fn open_for_write(
    url: &str,
    args: &SecretArgs,
    hostname: &[u8],
    no_gc_check: bool,
) -> Result<Opened> {
    if let Some(path) = &args.writer_keys {
        return open_with_writer_keys(url, path, hostname, no_gc_check).await;
    }
    let (store, repo) = open_repository(url, args).await?;
    let keys = repo.read_keys().write_keys(repo.config_hash());
    // Checked before the marker so a refused run writes nothing, and again
    // after it, from the read the backup then relies on.
    let marked = upgrade_marked(repo.read_keys().repo_id());
    if marked && !read_upgraded(&store, repo.read_keys()).await?.0 {
        anyhow::bail!(ATTESTATIONS_MISSING);
    }
    let marker = put_marker(url, &keys, hostname).await?;
    let opened = async {
        let (is_upgraded, attestations) = read_upgraded(&store, repo.read_keys()).await?;
        if marked && !is_upgraded {
            anyhow::bail!(ATTESTATIONS_MISSING);
        }
        let strict = if is_upgraded {
            let mut cache = ShardCache::load(repo.read_keys().repo_id());
            cache.upgraded = true;
            Some(Strict {
                store: open_store(url)?,
                keys: repo.read_keys().duplicate(),
                provenance: ProvenanceSet::from_attested(&attestations, repo.read_keys()),
                cache,
                attested: attestations.shards,
            })
        } else {
            None
        };
        let mut writer = match &strict {
            Some(s) => {
                Writer::new_attested(store, keys, repo.config(), &s.attested, &s.cache.distrusted)
                    .await?
            }
            None => Writer::new(store, keys, repo.config()).await?,
        };
        check_locks_readable(&writer, no_gc_check)?;
        warn_skipped(writer.skipped_index_shards());
        let dropped = writer.drop_unbacked_packs().await?;
        if dropped > 0 {
            eprintln!(
                "warning: {dropped} packs named by the index are missing or have the wrong size; their blobs are uploaded again"
            );
        }
        let reader = Reader::open(
            open_store(url)?,
            repo.read_keys().duplicate(),
            repo.config(),
        )?;
        anyhow::Ok((writer, Some(reader), strict))
    }
    .await;
    match opened {
        Ok((writer, reader, strict)) => Ok(Opened {
            repo_id: *repo.read_keys().repo_id(),
            writer,
            reader,
            marker,
            strict,
        }),
        Err(e) => {
            marker.close().await;
            Err(e)
        }
    }
}

async fn open_with_writer_keys(
    url: &str,
    path: &Path,
    hostname: &[u8],
    no_gc_check: bool,
) -> Result<Opened> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("cannot read writer keys {}", path.display()))?,
    );
    let keys = WriteKeys::from_file_text(&text)
        .with_context(|| format!("cannot use writer keys {}", path.display()))?;
    let store = open_store(url)?;
    let config = match read_bounded(&store, "config", None, MAX_CONFIG_SIZE, "config").await {
        Ok(bytes) => bytes,
        Err(Error::Store(BlobError::NotFound)) => return Err(Error::NotInitialized.into()),
        Err(e) => return Err(e.into()),
    };
    keys.verify_config(&config)
        .with_context(|| format!("cannot back up to {url}"))?;
    let hints = peek_attestations(&store)
        .await
        .with_context(|| format!("cannot back up to {url}"))?;
    if let Some(refusal) = writer_keys_refusal(&hints, upgrade_marked(&keys.repo_id), no_gc_check) {
        anyhow::bail!(refusal);
    }
    let repo_id = keys.repo_id;
    let marker = put_marker(url, &keys, hostname).await?;
    let opened = async {
        let writer = Writer::connect(store, keys)
            .await
            .with_context(|| format!("cannot back up to {url}"))?;
        check_locks_readable(&writer, no_gc_check)?;
        warn_skipped(writer.skipped_index_shards());
        anyhow::Ok(writer)
    }
    .await;
    match opened {
        Ok(writer) => Ok(Opened {
            repo_id,
            writer,
            reader: None,
            marker,
            strict: None,
        }),
        Err(e) => {
            marker.close().await;
            Err(e)
        }
    }
}

/// Writer keys cannot check a backup in an upgraded repository (D-32). One
/// they cannot tell about counts as upgraded unless `--no-gc-check` says no
/// server manages it, and only a server upgrades a repository.
fn writer_keys_refusal(
    hints: &UnverifiedAttestations,
    marked: bool,
    no_gc_check: bool,
) -> Option<&'static str> {
    if marked || hints.markers.contains(&MARKER_LEGACY_SHARDS) {
        Some(WRITER_KEYS_UPGRADED)
    } else if hints.denied && !no_gc_check {
        Some(WRITER_KEYS_DENIED)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_line_takes_an_ssh_keyscan_line() {
        assert_eq!(
            host_key_line("# h:22 SSH-2.0\n[h]:22 ssh-ed25519 AAAA\n").unwrap(),
            "ssh-ed25519 AAAA"
        );
        assert_eq!(
            host_key_line("ssh-ed25519 AAAA comment").unwrap(),
            "ssh-ed25519 AAAA comment"
        );
        assert!(host_key_line("").is_err());
        assert!(host_key_line("h ssh-ed25519 AAAA\nh ecdsa-sha2-nistp256 BBBB").is_err());
    }

    #[test]
    fn host_and_port_of_an_endpoint() {
        assert_eq!(host_and_port("h"), ("h", "22"));
        assert_eq!(host_and_port("h:2222"), ("h", "2222"));
        assert_eq!(host_and_port("[::1]:2200"), ("::1", "2200"));
        assert_eq!(host_and_port("[::1]"), ("::1", "22"));
    }

    #[test]
    fn writer_keys_refuse_when_locks_cannot_be_read() {
        let mut hints = UnverifiedAttestations::default();
        assert_eq!(writer_keys_refusal(&hints, false, false), None);
        assert_eq!(
            writer_keys_refusal(&hints, true, true),
            Some(WRITER_KEYS_UPGRADED)
        );
        hints.denied = true;
        assert_eq!(
            writer_keys_refusal(&hints, false, false),
            Some(WRITER_KEYS_DENIED)
        );
        assert_eq!(writer_keys_refusal(&hints, false, true), None);
        hints.markers.insert(MARKER_LEGACY_SHARDS);
        assert_eq!(
            writer_keys_refusal(&hints, false, true),
            Some(WRITER_KEYS_UPGRADED)
        );
    }
}
