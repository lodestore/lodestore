//! The WAL archive path of a PostgreSQL cluster: `archive_command` runs
//! `lodestore-agent wal-archive %p %f` as the `postgres` account (see
//! [`helper`]), which hands the file to this root agent over `wal.sock`.
//! The agent finds the cluster by itself (see [`peer`]), checks the file and
//! keeps it in the [`spool`] until the batcher uploads it. The helper holds no
//! key and reads no configuration.

pub mod batch;
pub mod helper;
pub mod peer;
pub mod spool;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use lodestore_format::pg_physical::{
    MAX_SEG_SIZE, MIN_SEG_SIZE, WalName, parse_wal_name, valid_seg_size,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

use crate::config::WalSettings;
pub use peer::{PeerCluster, Resolver};
pub use spool::{PutOutcome, Spool};

pub const WAL_SOCKET: &str = "/run/lodestore/wal.sock";
pub const WAL_PROTOCOL: u32 = 1;
pub const OP_WAL_ARCHIVE: &str = "wal_archive";
pub const MAX_WAL_HANDLERS: usize = 8;
const MAX_HEADER: u64 = 1024;
const FIRST_LINE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than the helper's own 60 s, so the agent never gives up first.
const BODY_DEADLINE: Duration = Duration::from_secs(120);
const DRAIN_LIMIT: Duration = Duration::from_secs(2);
const POSTGRES_ACCOUNT: &str = "postgres";

/// The refusal codes of the protocol.
pub mod code {
    pub const SPOOL_FULL: &str = "spool_full";
    pub const BAD_NAME: &str = "bad_name";
    pub const BAD_SIZE: &str = "bad_size";
    pub const BAD_HEADER: &str = "bad_header";
    pub const CONFLICT: &str = "conflict";
    pub const CLUSTER_MISMATCH: &str = "cluster_mismatch";
    pub const UNKNOWN_CLUSTER: &str = "unknown_cluster";
    pub const BUSY: &str = "busy";
    pub const IO: &str = "io";
    pub const VERSION: &str = "version";
}

/// The first line of a connection. There is no cluster identifier in it: the
/// agent reads the caller's cluster itself and takes no one's word for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalHeader {
    pub v: u32,
    pub op: String,
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
}

#[derive(Debug)]
pub struct Rejection {
    pub code: &'static str,
    pub message: String,
}

pub fn rejection(code: &'static str, message: impl Into<String>) -> Rejection {
    Rejection {
        code,
        message: message.into(),
    }
}

/// What the parts of the listener that touch the host are, so a test can
/// replace them.
#[derive(Clone)]
pub struct Hooks {
    pub resolver: Resolver,
    /// The primary group of the `postgres` account; `None` while there is none.
    pub postgres_group: Arc<dyn Fn() -> Option<u32> + Send + Sync>,
    pub free_space: spool::FreeSpace,
    pub body_deadline: Duration,
}

impl Default for Hooks {
    fn default() -> Hooks {
        Hooks {
            resolver: Arc::new(peer::resolve),
            postgres_group: Arc::new(|| {
                crate::discovery::database::account(POSTGRES_ACCOUNT).map(|(_, gid)| gid)
            }),
            free_space: Arc::new(spool::statvfs_free),
            body_deadline: BODY_DEADLINE,
        }
    }
}

impl Hooks {
    pub fn with_resolver(
        mut self,
        f: impl Fn(u32, u32) -> Result<PeerCluster, peer::Unresolved> + Send + Sync + 'static,
    ) -> Hooks {
        self.resolver = Arc::new(f);
        self
    }
}

/// What the rest of the agent holds of the archive path.
#[derive(Clone)]
pub struct WalHandle {
    pub spool: Arc<Spool>,
}

/// Opens the spool and keeps `socket` bound until `shutdown`. A socket that
/// cannot be bound (no `postgres` account yet, a missing directory) is tried
/// again every `rebind_every`.
pub fn serve(
    settings: WalSettings,
    socket: PathBuf,
    rebind_every: Duration,
    shutdown: CancellationToken,
) -> std::io::Result<WalHandle> {
    serve_with(settings, socket, rebind_every, shutdown, Hooks::default())
}

pub fn serve_with(
    settings: WalSettings,
    socket: PathBuf,
    rebind_every: Duration,
    shutdown: CancellationToken,
    hooks: Hooks,
) -> std::io::Result<WalHandle> {
    let spool = Arc::new(Spool::open_with(
        &settings.spool_dir,
        settings.spool_max_bytes,
        Arc::clone(&hooks.free_space),
    )?);
    tokio::spawn(supervise(
        Arc::clone(&spool),
        socket,
        rebind_every,
        shutdown,
        hooks,
    ));
    Ok(WalHandle { spool })
}

fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

async fn supervise(
    spool: Arc<Spool>,
    socket: PathBuf,
    rebind_every: Duration,
    shutdown: CancellationToken,
    hooks: Hooks,
) {
    let mut serving: Option<CancellationToken> = None;
    loop {
        if let Some(stop) = &serving
            && !is_socket(&socket)
        {
            stop.cancel();
            serving = None;
        }
        if serving.is_none() {
            match (hooks.postgres_group)() {
                None => tracing::debug!("no postgres account yet; the WAL socket is not bound"),
                Some(gid) => match crate::socket::bind_group(&socket, Some(gid)) {
                    Ok(listener) => {
                        tracing::info!(socket = %socket.display(), "WAL archive socket ready");
                        let stop = shutdown.child_token();
                        tokio::spawn(accept_loop(
                            listener,
                            Arc::clone(&spool),
                            hooks.clone(),
                            stop.clone(),
                        ));
                        serving = Some(stop);
                    }
                    Err(error) => {
                        tracing::warn!(socket = %socket.display(), %error, "cannot open the WAL archive socket; will try again");
                    }
                },
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(rebind_every) => {}
        }
    }
    if let Some(stop) = serving {
        stop.cancel();
        let _ = std::fs::remove_file(&socket);
    }
}

struct HandlerGuard(Arc<AtomicUsize>);

impl Drop for HandlerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn accept_loop(
    listener: tokio::net::UnixListener,
    spool: Arc<Spool>,
    hooks: Hooks,
    stop: CancellationToken,
) {
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "cannot accept a WAL connection");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let cred = match stream.peer_cred() {
            Ok(cred) => cred,
            Err(error) => {
                tracing::warn!(%error, "cannot read the caller of a WAL connection");
                continue;
            }
        };
        if live.fetch_add(1, Ordering::AcqRel) >= MAX_WAL_HANDLERS {
            live.fetch_sub(1, Ordering::AcqRel);
            tokio::spawn(refuse_quietly(
                stream,
                rejection(code::BUSY, "too many connections; try again later"),
            ));
            continue;
        }
        let guard = HandlerGuard(Arc::clone(&live));
        let (spool, hooks) = (Arc::clone(&spool), hooks.clone());
        let caller = Caller {
            uid: cred.uid(),
            pid: cred.pid().and_then(|p| u32::try_from(p).ok()),
        };
        tokio::spawn(async move {
            handle(stream, caller, &spool, &hooks).await;
            drop(guard);
        });
    }
}

#[derive(Clone, Copy)]
struct Caller {
    uid: u32,
    pid: Option<u32>,
}

async fn refuse_quietly(mut stream: UnixStream, r: Rejection) {
    let _ = tokio::time::timeout(Duration::from_secs(1), reply(&mut stream, Err(&r))).await;
}

async fn reply<W: AsyncWriteExt + Unpin>(
    out: &mut W,
    result: Result<(), &Rejection>,
) -> std::io::Result<()> {
    let line = match result {
        Ok(()) => serde_json::json!({"ok": true}),
        Err(r) => serde_json::json!({"ok": false, "code": r.code, "message": r.message}),
    };
    let mut bytes = line.to_string().into_bytes();
    bytes.push(b'\n');
    out.write_all(&bytes).await?;
    out.flush().await
}

/// A refusal before the cluster is known goes to the log only, and not more
/// often than every ten seconds: anyone in the socket group can cause it.
fn log_unresolved(why: &str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LAST.load(Ordering::Relaxed);
    if now >= last.saturating_add(10)
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(%why, "a WAL archive caller is not a PostgreSQL cluster of its own uid");
    }
}

async fn read_header(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
) -> Result<WalHeader, Rejection> {
    let mut line = Vec::new();
    let read = tokio::time::timeout(
        FIRST_LINE_TIMEOUT,
        (&mut *reader)
            .take(MAX_HEADER + 1)
            .read_until(b'\n', &mut line),
    )
    .await;
    match read {
        Ok(Ok(_)) if line.last() == Some(&b'\n') && (line.len() as u64) <= MAX_HEADER => {}
        _ => return Err(rejection(code::IO, "the header did not arrive in time")),
    }
    line.pop();
    // A version number we do not know may come with fields we do not know.
    #[derive(Deserialize)]
    struct Probe {
        v: u32,
    }
    match serde_json::from_slice::<Probe>(&line) {
        Ok(probe) if probe.v != WAL_PROTOCOL => {
            return Err(rejection(
                code::VERSION,
                format!("protocol version {} is not supported", probe.v),
            ));
        }
        Err(e) => return Err(rejection(code::IO, format!("the header is not valid: {e}"))),
        Ok(_) => {}
    }
    let header: WalHeader = serde_json::from_slice(&line)
        .map_err(|e| rejection(code::IO, format!("the header is not valid: {e}")))?;
    if header.op != OP_WAL_ARCHIVE {
        return Err(rejection(
            code::VERSION,
            format!("the only operation is {OP_WAL_ARCHIVE}"),
        ));
    }
    Ok(header)
}

/// The name of an archive file. A cluster with no segment size pinned yet
/// reads a segment name with the size of the file; a `.backup` name, which is
/// small, takes the first segment size it fits.
fn parse_name(name: &str, pinned: Option<u64>, size: u64) -> Option<WalName> {
    if let Some(seg_size) = pinned {
        return parse_wal_name(name.as_bytes(), seg_size);
    }
    if valid_seg_size(size)
        && let Some(parsed) = parse_wal_name(name.as_bytes(), size)
    {
        return Some(parsed);
    }
    (MIN_SEG_SIZE.trailing_zeros()..=MAX_SEG_SIZE.trailing_zeros())
        .filter_map(|p| parse_wal_name(name.as_bytes(), 1u64 << p))
        .find(|n| matches!(n, WalName::History { .. } | WalName::Backup { .. }))
}

async fn handle(stream: UnixStream, caller: Caller, spool: &Spool, hooks: &Hooks) {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let header = match read_header(&mut reader).await {
        Ok(header) => header,
        Err(r) => {
            let _ = reply(&mut write, Err(&r)).await;
            return;
        }
    };
    let resolved = match caller.pid {
        Some(pid) => (hooks.resolver)(pid, caller.uid),
        None => Err(peer::Unresolved("the caller's pid is unknown".into())),
    };
    let cluster = match resolved {
        Ok(cluster) => cluster,
        Err(unresolved) => {
            log_unresolved(&unresolved.0);
            let r = rejection(
                code::UNKNOWN_CLUSTER,
                "the caller's working directory is not a PostgreSQL data directory of its own",
            );
            let _ = reply(&mut write, Err(&r)).await;
            return;
        }
    };
    let result = tokio::time::timeout(
        hooks.body_deadline,
        archive(spool, &cluster, &header, &mut reader),
    )
    .await
    .unwrap_or_else(|_| Err(rejection(code::IO, "the file did not arrive in time")));
    match &result {
        Ok(_) => spool.note_accept(cluster.sysid),
        Err(r) => {
            spool.note_refusal(cluster.sysid, r.code);
            tracing::warn!(sysid = cluster.sysid, name = %header.name, code = r.code, message = %r.message, "WAL file refused");
        }
    }
    let _ = reply(&mut write, result.as_ref().map(|_| ())).await;
    if result.is_err() {
        // A sender still writing the body would lose the answer to a reset.
        let mut rest = (&mut reader).take(header.size);
        let _ = tokio::time::timeout(
            DRAIN_LIMIT,
            tokio::io::copy(&mut rest, &mut tokio::io::sink()),
        )
        .await;
    }
}

async fn archive(
    spool: &Spool,
    cluster: &PeerCluster,
    header: &WalHeader,
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
) -> Result<PutOutcome, Rejection> {
    let pinned = spool.seg_size(cluster.sysid);
    let name = parse_name(&header.name, pinned, header.size)
        .ok_or_else(|| rejection(code::BAD_NAME, "not a name of a WAL archive file"))?;
    spool
        .put(
            cluster,
            &name,
            &header.name,
            (&mut *reader).take(header.size),
            header.size,
            header.mtime_ms,
        )
        .await
}
