//! The `pve_*` operations of the agent's local socket. The Perl provider of
//! the Proxmox VE storage plugin is only a transport: it forwards what vzdump
//! and `pct restore` tell it, and the agent does the work. Every operation
//! needs a peer with the required uid (root in production), the token of a job
//! the agent started and, for the processes the agent spawned, a peer that
//! descends from that process.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use lodestore_format::image::MAX_IMAGE_SIZE;
use lodestore_format::vm::{self, MAX_VM_DISKS};
use lodestore_format::vm_binding::VmBitmapMode;
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};

use super::{
    MIN_PROVIDER_PROTOCOL, MIN_VM_PROVIDER_PROTOCOL, MIN_VM_RESTORE_PROVIDER_PROTOCOL,
    PROVIDER_PROTOCOL, STORAGE_ID, VERIFY_STORAGE_ID,
};
use crate::socket::FIRST_LINE_TIMEOUT;

pub const MAX_PVE_LINE: usize = 256 << 10;
pub const MAX_PVE_SESSIONS: usize = 8;
const TOKEN_BYTES: usize = 32;
const TOKEN_HEX: usize = TOKEN_BYTES * 2;
const MAX_ANCESTORS: usize = 16;
const MAX_PATH: usize = 4096;
const REPLY_WAIT: Duration = Duration::from_secs(10);
/// How long the provider waits for the job to attach or release a volume.
pub const VOLUME_WAIT: Duration = Duration::from_secs(60);
const PROVIDER_UPDATE_HINT: &str = "run lodestore-agent pve install on this node";

pub const DEFAULT_RUN_ROOT: &str = "/run/qemu-server";

const OPS: [&str; 15] = [
    "pve_job_check",
    "pve_ct_open",
    "pve_ct_data",
    "pve_ct_finish",
    "pve_vm_open",
    "pve_vm_data",
    "pve_vm_finish",
    "pve_restore_config",
    "pve_restore_open",
    "pve_restore_close",
    "pve_restore_kind",
    "pve_restore_vm_init",
    "pve_restore_vm_volume_init",
    "pve_restore_vm_volume_cleanup",
    "pve_restore_vm_cleanup",
];

/// The secret that ties a provider call to a job the agent started. It is
/// never printed.
#[derive(Clone)]
pub struct Token(String);

impl Token {
    fn generate() -> Token {
        let mut bytes = [0u8; TOKEN_BYTES];
        getrandom::fill(&mut bytes).expect("the operating system has no random bytes");
        Token(data_encoding::HEXLOWER.encode(&bytes))
    }

    /// The value for the job's environment. Callers must not log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

/// What vzdump passes to the provider as `$info`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Info {
    pub directory: String,
    pub sources: Vec<String>,
    pub backup_user_id: Option<u32>,
    pub bandwidth_limit: Option<u64>,
    pub firewall_config: Option<String>,
    pub guest_uid: Option<String>,
    pub guest_rtime: Option<i64>,
    pub cluster_id: Option<String>,
}

/// A disk of a virtual machine as `backup_vm_query_incremental` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmDevice {
    /// The name Proxmox VE uses, such as `drive-scsi0`.
    pub pve: String,
    /// The canonical name, such as `scsi0`.
    pub device: String,
    pub size: u64,
}

/// A disk of a virtual machine as `backup_vm` receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmVolume {
    pub pve: String,
    pub device: String,
    pub size: u64,
    pub bitmap_mode: VmBitmapMode,
    pub bitmap_name: Option<String>,
    pub nbd_path: PathBuf,
}

/// An event of one guest backup, in the order vzdump produces them. The
/// agent answers the provider when the receiver sends on `reply`.
#[derive(Debug)]
pub enum BackupEvent {
    Open {
        info: Info,
        peer_pid: u32,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Data {
        config: Vec<u8>,
        excludes: Vec<String>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Finish {
        success: bool,
        error: Option<String>,
        reply: oneshot::Sender<Result<u64, String>>,
    },
    /// `backup_vm_query_incremental`. The reply maps canonical device names to
    /// `use` or `new`; a device left out gets no bitmap.
    VmOpen {
        storeid: String,
        devices: Vec<VmDevice>,
        peer_pid: u32,
        reply: oneshot::Sender<Result<BTreeMap<String, String>, String>>,
    },
    /// `backup_vm`. The reply comes after the job has read every disk.
    VmData {
        config: Vec<u8>,
        firewall: Option<Vec<u8>>,
        volumes: Vec<VmVolume>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// The provider's connection ended before `Finish`.
    Aborted,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RestoreEvent {
    Opened,
    Closed,
}

pub struct BackupSession {
    pub events: mpsc::Receiver<BackupEvent>,
    _registration: Registration,
}

/// An event of one virtual machine restore, in the order `qm` produces them.
/// The provider waits for `reply` before it answers `qm`.
#[derive(Debug)]
pub enum VmRestoreEvent {
    /// `device` is the name PVE uses. The reply is the `/dev/nbdN` path, or the
    /// code and text of the refusal.
    VolumeInit {
        device: String,
        reply: oneshot::Sender<Result<PathBuf, (String, String)>>,
    },
    VolumeCleanup {
        device: String,
        reply: oneshot::Sender<()>,
    },
    Cleanup {
        reply: oneshot::Sender<()>,
    },
}

pub struct RestoreSession {
    pub events: mpsc::Receiver<RestoreEvent>,
    _registration: Registration,
}

pub struct VmRestoreSession {
    pub events: mpsc::Receiver<VmRestoreEvent>,
    _registration: Registration,
}

struct Registration {
    sessions: Arc<PveSessions>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.sessions.state().entries.remove(&self.id);
    }
}

#[derive(Clone)]
enum Kind {
    Backup {
        vmid: u32,
        opened: bool,
        tx: mpsc::Sender<BackupEvent>,
    },
    Restore {
        restore_id: String,
        config: Arc<Vec<u8>>,
        guest: RestoreGuest,
    },
}

#[derive(Clone)]
enum RestoreGuest {
    Ct {
        directory: PathBuf,
        tx: mpsc::Sender<RestoreEvent>,
    },
    Vm(VmRestore),
}

#[derive(Clone)]
struct VmRestore {
    /// The disks to restore: the name PVE uses and the size in bytes.
    disks: Arc<Vec<(String, u64)>>,
    /// The device whose volume is open; PVE restores one disk at a time.
    open: Arc<Mutex<Option<String>>>,
    tx: mpsc::Sender<VmRestoreEvent>,
}

#[derive(Clone)]
struct Entry {
    token: [u8; TOKEN_HEX],
    spawned: Option<u32>,
    kind: Kind,
}

#[derive(Default)]
struct State {
    next: u64,
    entries: HashMap<u64, Entry>,
}

pub struct PveSessions {
    required_uid: u32,
    first_line: Duration,
    volume_wait: Duration,
    run_root: PathBuf,
    live: AtomicUsize,
    state: Mutex<State>,
}

pub(crate) struct Peer {
    pub uid: u32,
    pub pid: Option<u32>,
}

struct Slot(Arc<PveSessions>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct Rejection {
    code: &'static str,
    message: String,
}

fn reject(code: &'static str, message: impl Into<String>) -> Rejection {
    Rejection {
        code,
        message: message.into(),
    }
}

enum Flow {
    Continue,
    Close,
}

impl PveSessions {
    /// Operations are served only to peers whose uid is `required_uid`.
    pub fn new(required_uid: u32) -> PveSessions {
        PveSessions {
            required_uid,
            first_line: FIRST_LINE_TIMEOUT,
            volume_wait: VOLUME_WAIT,
            run_root: PathBuf::from(DEFAULT_RUN_ROOT),
            live: AtomicUsize::new(0),
            state: Mutex::new(State::default()),
        }
    }

    #[must_use]
    pub fn with_first_line_timeout(mut self, wait: Duration) -> PveSessions {
        self.first_line = wait;
        self
    }

    #[must_use]
    pub fn with_volume_wait(mut self, wait: Duration) -> PveSessions {
        self.volume_wait = wait;
        self
    }

    /// The directory under which qemu-server puts the backup access of a VM.
    #[must_use]
    pub fn with_run_root(mut self, root: impl Into<PathBuf>) -> PveSessions {
        self.run_root = root.into();
        self
    }

    pub(crate) fn required_uid(&self) -> u32 {
        self.required_uid
    }

    pub(crate) fn first_line_timeout(&self) -> Duration {
        self.first_line
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert(self: &Arc<Self>, kind: Kind) -> (Token, Registration) {
        let token = Token::generate();
        let mut bytes = [0u8; TOKEN_HEX];
        bytes.copy_from_slice(token.0.as_bytes());
        let mut state = self.state();
        state.next += 1;
        let id = state.next;
        state.entries.insert(
            id,
            Entry {
                token: bytes,
                spawned: None,
                kind,
            },
        );
        drop(state);
        (
            token,
            Registration {
                sessions: Arc::clone(self),
                id,
            },
        )
    }

    /// A backup of guest `vmid`. The token lives as long as the session.
    pub fn register_backup(self: &Arc<Self>, vmid: u32) -> (Token, BackupSession) {
        let (tx, events) = mpsc::channel(4);
        let (token, registration) = self.insert(Kind::Backup {
            vmid,
            opened: false,
            tx,
        });
        (
            token,
            BackupSession {
                events,
                _registration: registration,
            },
        )
    }

    /// A restore: the provider hands PVE exactly `config` and `directory`.
    pub fn register_restore(
        self: &Arc<Self>,
        restore_id: &str,
        config: Vec<u8>,
        directory: PathBuf,
    ) -> (Token, RestoreSession) {
        let (tx, events) = mpsc::channel(8);
        let (token, registration) = self.insert(Kind::Restore {
            restore_id: restore_id.to_string(),
            config: Arc::new(config),
            guest: RestoreGuest::Ct { directory, tx },
        });
        (
            token,
            RestoreSession {
                events,
                _registration: registration,
            },
        )
    }

    /// A restore of a virtual machine: the provider hands PVE exactly `config`
    /// and, for each of `disks` (the name PVE uses and the size in bytes), the
    /// device the job attaches.
    pub fn register_vm_restore(
        self: &Arc<Self>,
        restore_id: &str,
        config: Vec<u8>,
        disks: Vec<(String, u64)>,
    ) -> (Token, VmRestoreSession) {
        let (tx, events) = mpsc::channel(8);
        let (token, registration) = self.insert(Kind::Restore {
            restore_id: restore_id.to_string(),
            config: Arc::new(config),
            guest: RestoreGuest::Vm(VmRestore {
                disks: Arc::new(disks),
                open: Arc::new(Mutex::new(None)),
                tx,
            }),
        });
        (
            token,
            VmRestoreSession {
                events,
                _registration: registration,
            },
        )
    }

    /// Records the process the agent started for this job; the provider's
    /// peers must descend from it.
    pub fn set_spawned_pid(&self, token: &Token, pid: u32) {
        if let Some(id) = self.find(token.expose()).map(|(id, _)| id)
            && let Some(entry) = self.state().entries.get_mut(&id)
        {
            entry.spawned = Some(pid);
        }
    }

    /// Looks the token up without stopping at the first match.
    fn find(&self, token: &str) -> Option<(u64, Entry)> {
        if !is_token(token) {
            return None;
        }
        let state = self.state();
        let mut found = None;
        for (id, entry) in &state.entries {
            if token_eq(token, &entry.token) {
                found = Some((*id, entry.clone()));
            }
        }
        found
    }

    fn mark_opened(&self, id: u64) -> bool {
        let mut state = self.state();
        match state.entries.get_mut(&id).map(|e| &mut e.kind) {
            Some(Kind::Backup { opened, .. }) if !*opened => {
                *opened = true;
                true
            }
            _ => false,
        }
    }

    fn acquire(self: &Arc<Self>) -> Option<Slot> {
        if self.live.fetch_add(1, Ordering::AcqRel) >= MAX_PVE_SESSIONS {
            self.live.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Slot(Arc::clone(self)))
    }

    /// Serves one provider connection whose first line is `first`. Blocks
    /// until the connection ends.
    pub(crate) fn serve_connection(
        self: &Arc<Self>,
        stream: UnixStream,
        first: Vec<u8>,
        peer: Peer,
    ) {
        let _ = stream.set_write_timeout(Some(REPLY_WAIT));
        if peer.uid != self.required_uid {
            tracing::warn!(
                code = "forbidden",
                uid = peer.uid,
                pid = peer.pid,
                "refused a Proxmox provider request"
            );
            send(
                &stream,
                &failure("forbidden", "only root may use this operation"),
            );
            return;
        }
        let Some(_slot) = self.acquire() else {
            send(
                &stream,
                &failure("busy", "too many provider sessions; try again later"),
            );
            return;
        };
        let Ok(read) = stream.try_clone() else {
            return;
        };
        let _ = stream.set_read_timeout(None);
        let mut conn = Conn {
            sessions: self,
            stream,
            reader: BufReader::new(read),
            peer,
            backup: None,
        };
        conn.run(first);
    }
}

pub(crate) fn is_token(text: &str) -> bool {
    text.len() == TOKEN_HEX && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compares in constant time for a candidate of the right length.
pub(crate) fn token_eq(candidate: &str, token: &[u8; TOKEN_HEX]) -> bool {
    candidate.len() == TOKEN_HEX && bool::from(candidate.as_bytes().ct_eq(token))
}

/// Whether `pid` is `ancestor` or one of its descendants, by the parent
/// chain in `/proc`.
fn descends(mut pid: u32, ancestor: u32) -> bool {
    for _ in 0..MAX_ANCESTORS {
        if pid == ancestor {
            return true;
        }
        if pid <= 1 {
            return false;
        }
        let Some(parent) = parent_of(pid) else {
            return false;
        };
        pid = parent;
    }
    false
}

fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = &stat[stat.rfind(')')? + 1..];
    after_name.split_whitespace().nth(1)?.parse().ok()
}

fn failure(code: &str, message: &str) -> Value {
    json!({"ok": false, "code": code, "message": message})
}

fn send(mut stream: &UnixStream, value: &Value) {
    let mut line = value.to_string();
    line.push('\n');
    let _ = stream.write_all(line.as_bytes());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Guest {
    Ct,
    Vm,
}

impl Guest {
    fn open_op(self) -> &'static str {
        match self {
            Guest::Ct => "pve_ct_open",
            Guest::Vm => "pve_vm_open",
        }
    }

    fn data_op(self) -> &'static str {
        match self {
            Guest::Ct => "pve_ct_data",
            Guest::Vm => "pve_vm_data",
        }
    }
}

struct VmLink {
    vmid: u32,
    storeid: String,
    devices: BTreeSet<String>,
}

enum LinkKind {
    Ct,
    Vm(VmLink),
}

impl LinkKind {
    fn guest(&self) -> Guest {
        match self {
            LinkKind::Ct => Guest::Ct,
            LinkKind::Vm(_) => Guest::Vm,
        }
    }
}

struct Link {
    id: u64,
    tx: mpsc::Sender<BackupEvent>,
    kind: LinkKind,
    data_seen: bool,
    finished: bool,
}

struct Conn<'a> {
    sessions: &'a Arc<PveSessions>,
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    peer: Peer,
    backup: Option<Link>,
}

impl Conn<'_> {
    fn run(&mut self, first: Vec<u8>) {
        let mut line = first;
        while let Flow::Continue = self.message(&line) {
            line = match self.next_line() {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(r) => {
                    send(&self.stream, &failure(r.code, &r.message));
                    break;
                }
            };
        }
        if let Some(link) = &self.backup
            && !link.finished
        {
            let _ = link.tx.try_send(BackupEvent::Aborted);
        }
    }

    fn next_line(&mut self) -> Result<Option<Vec<u8>>, Rejection> {
        let mut line = Vec::new();
        let mut limited = (&mut self.reader).take(MAX_PVE_LINE as u64 + 1);
        let read = limited.read_until(b'\n', &mut line);
        match read {
            Ok(0) | Err(_) => return Ok(None),
            Ok(_) => {}
        }
        if line.last() == Some(&b'\n') {
            line.pop();
            return Ok(Some(line));
        }
        if line.len() > MAX_PVE_LINE {
            return Err(reject(
                "bad_request",
                format!("a line is longer than {MAX_PVE_LINE} bytes"),
            ));
        }
        Ok(None)
    }

    fn message(&mut self, line: &[u8]) -> Flow {
        match self.dispatch(line) {
            Ok(flow) => flow,
            Err(r) => {
                if matches!(
                    r.code,
                    "forbidden" | "bad_token" | "wrong_guest" | "wrong_process"
                ) {
                    tracing::warn!(
                        code = r.code,
                        uid = self.peer.uid,
                        pid = self.peer.pid,
                        "refused a Proxmox provider request"
                    );
                }
                send(&self.stream, &failure(r.code, &r.message));
                Flow::Close
            }
        }
    }

    fn dispatch(&mut self, line: &[u8]) -> Result<Flow, Rejection> {
        if self.peer.uid != self.sessions.required_uid {
            return Err(reject("forbidden", "only root may use this operation"));
        }
        let value: Value = serde_json::from_slice(line)
            .map_err(|e| reject("bad_request", format!("the request is not valid: {e}")))?;
        let version = value
            .get("v")
            .and_then(Value::as_u64)
            .ok_or_else(|| reject("bad_request", "the request has no protocol version v"))?;
        if !(u64::from(MIN_PROVIDER_PROTOCOL)..=u64::from(PROVIDER_PROTOCOL)).contains(&version) {
            return Err(reject(
                "protocol_mismatch",
                format!(
                    "the provider speaks protocol {version}, this agent supports {MIN_PROVIDER_PROTOCOL} to {PROVIDER_PROTOCOL}: {PROVIDER_UPDATE_HINT}"
                ),
            ));
        }
        let op = value.get("op").and_then(Value::as_str).unwrap_or_default();
        if !OPS.contains(&op) {
            return Err(reject("unsupported", "unknown operation"));
        }
        let request: Request = serde_json::from_value(value)
            .map_err(|e| reject("bad_request", format!("the request is not valid: {e}")))?;
        self.handle(request, version)
    }

    fn authorize(&self, token: &str) -> Result<(u64, Entry), Rejection> {
        let (id, entry) = self
            .sessions
            .find(token)
            .ok_or_else(|| reject("bad_token", "the job token is not valid"))?;
        let process_ok = match entry.spawned {
            Some(ancestor) => self.peer.pid.is_some_and(|pid| descends(pid, ancestor)),
            None => self.sessions.required_uid != super::ROOT_UID,
        };
        if !process_ok {
            return Err(reject("wrong_process", "the caller is not part of the job"));
        }
        Ok((id, entry))
    }

    fn handle(&mut self, request: Request, version: u64) -> Result<Flow, Rejection> {
        let needed = match request {
            Request::PveVmOpen { .. } | Request::PveVmData { .. } | Request::PveVmFinish { .. } => {
                MIN_VM_PROVIDER_PROTOCOL
            }
            Request::PveRestoreVmInit { .. }
            | Request::PveRestoreVmVolumeInit { .. }
            | Request::PveRestoreVmVolumeCleanup { .. }
            | Request::PveRestoreVmCleanup { .. } => MIN_VM_RESTORE_PROVIDER_PROTOCOL,
            _ => MIN_PROVIDER_PROTOCOL,
        };
        if version < u64::from(needed) {
            return Err(reject(
                "protocol_mismatch",
                format!(
                    "the provider speaks protocol {version}, virtual machines need {needed}: {PROVIDER_UPDATE_HINT}"
                ),
            ));
        }
        match request {
            Request::PveJobCheck { token } => {
                self.authorize(&token)?;
                send(&self.stream, &json!({"ok": true}));
                Ok(Flow::Close)
            }
            Request::PveCtOpen { token, vmid, info } => self.open(&token, vmid, info),
            Request::PveCtData {
                token,
                config,
                excludes,
            } => self.data(&token, config, excludes),
            Request::PveCtFinish {
                token,
                success,
                error,
            } => self.finish(&token, Guest::Ct, success, error),
            Request::PveVmOpen {
                token,
                vmid,
                storeid,
                devices,
            } => self.vm_open(&token, vmid, &storeid, devices),
            Request::PveVmData {
                token,
                config,
                firewall,
                volumes,
            } => self.vm_data(&token, config, firewall, volumes),
            Request::PveVmFinish {
                token,
                success,
                error,
            } => self.finish(&token, Guest::Vm, success, error),
            Request::PveRestoreConfig { token, restore_id } => {
                let (_, entry) = self.authorize(&token)?;
                let (config, _) = restore_of(&entry, &restore_id)?;
                let text = std::str::from_utf8(config)
                    .map_err(|_| reject("bad_request", "the configuration is not UTF-8 text"))?;
                send(&self.stream, &json!({"ok": true, "config": text}));
                Ok(Flow::Close)
            }
            Request::PveRestoreOpen { token, restore_id } => {
                let (_, entry) = self.authorize(&token)?;
                let (directory, tx) = ct_parts(&entry, &restore_id)?;
                let _ = tx.try_send(RestoreEvent::Opened);
                send(
                    &self.stream,
                    &json!({"ok": true, "directory": directory.to_string_lossy()}),
                );
                Ok(Flow::Close)
            }
            Request::PveRestoreClose { token, restore_id } => {
                let (_, entry) = self.authorize(&token)?;
                let (_, tx) = ct_parts(&entry, &restore_id)?;
                let _ = tx.try_send(RestoreEvent::Closed);
                send(&self.stream, &json!({"ok": true}));
                Ok(Flow::Close)
            }
            Request::PveRestoreKind { token, restore_id } => {
                let (_, entry) = self.authorize(&token)?;
                let (_, guest) = restore_of(&entry, &restore_id)?;
                let kind = match guest {
                    RestoreGuest::Ct { .. } => "lxc",
                    RestoreGuest::Vm(_) => "qemu",
                };
                send(&self.stream, &json!({"ok": true, "kind": kind}));
                Ok(Flow::Close)
            }
            Request::PveRestoreVmInit { token, restore_id } => {
                let (_, entry) = self.authorize(&token)?;
                let vm = vm_parts(&entry, &restore_id)?;
                let disks: serde_json::Map<String, Value> = vm
                    .disks
                    .iter()
                    .map(|(name, size)| (name.clone(), json!({"size": size})))
                    .collect();
                send(&self.stream, &json!({"ok": true, "disks": disks}));
                Ok(Flow::Close)
            }
            Request::PveRestoreVmVolumeInit {
                token,
                restore_id,
                device,
            } => self.vm_volume_init(&token, &restore_id, &device),
            Request::PveRestoreVmVolumeCleanup {
                token,
                restore_id,
                device,
            } => {
                let (_, entry) = self.authorize(&token)?;
                let vm = vm_parts(&entry, &restore_id)?;
                vm.check_device(&device)?;
                let (reply, answer) = oneshot::channel();
                let asked = vm.ask(VmRestoreEvent::VolumeCleanup {
                    device: device.clone(),
                    reply,
                });
                let done = asked.and_then(|()| wait_for(answer, self.sessions.volume_wait));
                vm.release(&device);
                done?;
                send(&self.stream, &json!({"ok": true}));
                Ok(Flow::Close)
            }
            Request::PveRestoreVmCleanup { token, restore_id } => {
                let (_, entry) = self.authorize(&token)?;
                let vm = vm_parts(&entry, &restore_id)?;
                let (reply, answer) = oneshot::channel();
                vm.ask(VmRestoreEvent::Cleanup { reply })?;
                wait_for(answer, self.sessions.volume_wait)?;
                *vm.open() = None;
                send(&self.stream, &json!({"ok": true}));
                Ok(Flow::Close)
            }
        }
    }

    fn vm_volume_init(
        &mut self,
        token: &str,
        restore_id: &str,
        device: &str,
    ) -> Result<Flow, Rejection> {
        let (_, entry) = self.authorize(token)?;
        let vm = vm_parts(&entry, restore_id)?;
        vm.check_device(device)?;
        {
            let mut open = vm.open();
            if open.is_some() {
                return Err(reject(
                    "restore_volume_busy",
                    "a volume of this restore is still open",
                ));
            }
            *open = Some(device.to_string());
        }
        let attached = self.attach_volume(&vm, device);
        if attached.is_err() {
            vm.release(device);
        }
        let path = attached?;
        send(&self.stream, &json!({"ok": true, "path": path}));
        Ok(Flow::Close)
    }

    fn attach_volume(&self, vm: &VmRestore, device: &str) -> Result<String, Rejection> {
        let (reply, answer) = oneshot::channel();
        vm.ask(VmRestoreEvent::VolumeInit {
            device: device.to_string(),
            reply,
        })?;
        match wait_for(answer, self.sessions.volume_wait)? {
            Ok(path) => path
                .to_str()
                .filter(|p| is_nbd_device(p))
                .map(str::to_string)
                .ok_or_else(|| reject("refused", "the job returned an unusable device")),
            Err((code, message)) => Err(reject(job_code(&code), message)),
        }
    }

    /// The backup session of `token` for guest `vmid`, for a connection that is
    /// not open yet.
    fn claim(&self, token: &str, vmid: u32) -> Result<(u64, mpsc::Sender<BackupEvent>), Rejection> {
        if self.backup.is_some() {
            return Err(reject("bad_request", "this connection is already open"));
        }
        let (id, entry) = self.authorize(token)?;
        let Kind::Backup {
            vmid: owned, tx, ..
        } = entry.kind
        else {
            return Err(reject("wrong_guest", "the token is not for a backup"));
        };
        if owned != vmid {
            return Err(reject("wrong_guest", "the token is for another guest"));
        }
        Ok((id, tx))
    }

    fn open(&mut self, token: &str, vmid: u32, info: Info) -> Result<Flow, Rejection> {
        let (id, tx) = self.claim(token, vmid)?;
        check_info(&info)?;
        let peer_pid = self
            .peer
            .pid
            .ok_or_else(|| reject("wrong_process", "the caller's process is unknown"))?;
        if !self.sessions.mark_opened(id) {
            return Err(reject("bad_token", "the job token was already used"));
        }
        let (reply, answer) = oneshot::channel();
        tx.blocking_send(BackupEvent::Open {
            info,
            peer_pid,
            reply,
        })
        .map_err(|_| reject("aborted", "the backup is no longer running"))?;
        wait(answer)?.map_err(|m| reject("refused", m))?;
        self.backup = Some(Link {
            id,
            tx,
            kind: LinkKind::Ct,
            data_seen: false,
            finished: false,
        });
        send(&self.stream, &json!({"ok": true}));
        Ok(Flow::Continue)
    }

    fn vm_open(
        &mut self,
        token: &str,
        vmid: u32,
        storeid: &str,
        devices: BTreeMap<String, DeviceIn>,
    ) -> Result<Flow, Rejection> {
        let (id, tx) = self.claim(token, vmid)?;
        if storeid != STORAGE_ID && storeid != VERIFY_STORAGE_ID {
            return Err(reject(
                "wrong_storage",
                "virtual machines are backed up to the storages lodestore and lodestore-verify",
            ));
        }
        let devices = check_vm_devices(devices)?;
        let peer_pid = self
            .peer
            .pid
            .ok_or_else(|| reject("wrong_process", "the caller's process is unknown"))?;
        if !self.sessions.mark_opened(id) {
            return Err(reject("bad_token", "the job token was already used"));
        }
        let pve_names: BTreeMap<String, String> = devices
            .iter()
            .map(|d| (d.device.clone(), d.pve.clone()))
            .collect();
        let (reply, answer) = oneshot::channel();
        tx.blocking_send(BackupEvent::VmOpen {
            storeid: storeid.to_string(),
            devices,
            peer_pid,
            reply,
        })
        .map_err(|_| reject("aborted", "the backup is no longer running"))?;
        let modes = wait(answer)?.map_err(|m| reject("refused", m))?;
        let mut answered = serde_json::Map::new();
        for (device, mode) in modes {
            let Some(pve) = pve_names.get(&device) else {
                return Err(reject(
                    "bad_request",
                    "the job answered for an unknown disk",
                ));
            };
            if mode != "use" && mode != "new" {
                return Err(reject(
                    "bad_request",
                    "the job answered with an unknown mode",
                ));
            }
            answered.insert(pve.clone(), Value::String(mode));
        }
        self.backup = Some(Link {
            id,
            tx,
            kind: LinkKind::Vm(VmLink {
                vmid,
                storeid: storeid.to_string(),
                devices: pve_names.into_keys().collect(),
            }),
            data_seen: false,
            finished: false,
        });
        send(&self.stream, &json!({"ok": true, "modes": answered}));
        Ok(Flow::Continue)
    }

    fn vm_data(
        &mut self,
        token: &str,
        config: String,
        firewall: Option<String>,
        volumes: BTreeMap<String, VolumeIn>,
    ) -> Result<Flow, Rejection> {
        let tx = self.link_for(token, Guest::Vm, true)?;
        let Some(Link {
            kind: LinkKind::Vm(link),
            ..
        }) = &self.backup
        else {
            return Err(reject("bad_request", "pve_vm_open must come first"));
        };
        let volumes = check_vm_volumes(volumes, link, &self.sessions.run_root)?;
        let (reply, answer) = oneshot::channel();
        tx.blocking_send(BackupEvent::VmData {
            config: config.into_bytes(),
            firewall: firewall.map(String::into_bytes),
            volumes,
            reply,
        })
        .map_err(|_| reject("aborted", "the backup is no longer running"))?;
        wait(answer)?.map_err(|m| reject("refused", m))?;
        if let Some(link) = &mut self.backup {
            link.data_seen = true;
        }
        send(&self.stream, &json!({"ok": true}));
        Ok(Flow::Continue)
    }

    fn data(
        &mut self,
        token: &str,
        config: String,
        excludes: Vec<String>,
    ) -> Result<Flow, Rejection> {
        let tx = self.link_for(token, Guest::Ct, true)?;
        let (reply, answer) = oneshot::channel();
        tx.blocking_send(BackupEvent::Data {
            config: config.into_bytes(),
            excludes,
            reply,
        })
        .map_err(|_| reject("aborted", "the backup is no longer running"))?;
        wait(answer)?.map_err(|m| reject("refused", m))?;
        if let Some(link) = &mut self.backup {
            link.data_seen = true;
        }
        send(&self.stream, &json!({"ok": true}));
        Ok(Flow::Continue)
    }

    fn finish(
        &mut self,
        token: &str,
        guest: Guest,
        success: bool,
        error: Option<String>,
    ) -> Result<Flow, Rejection> {
        let tx = self.link_for(token, guest, false)?;
        if let Some(link) = &mut self.backup {
            link.finished = true;
        }
        let (reply, answer) = oneshot::channel();
        tx.blocking_send(BackupEvent::Finish {
            success,
            error,
            reply,
        })
        .map_err(|_| reject("aborted", "the backup is no longer running"))?;
        let size = wait(answer)?.map_err(|m| reject("refused", m))?;
        send(&self.stream, &json!({"ok": true, "archive_size": size}));
        Ok(Flow::Close)
    }

    /// The channel of the open backup, after checking that this message
    /// belongs to it and arrives in order.
    fn link_for(
        &self,
        token: &str,
        guest: Guest,
        data: bool,
    ) -> Result<mpsc::Sender<BackupEvent>, Rejection> {
        let Some(link) = &self.backup else {
            return Err(reject(
                "bad_request",
                format!("{} must come first", guest.open_op()),
            ));
        };
        if link.kind.guest() != guest {
            return Err(reject(
                "bad_request",
                format!(
                    "this connection was opened by {}",
                    link.kind.guest().open_op()
                ),
            ));
        }
        let (id, _) = self.authorize(token)?;
        if id != link.id {
            return Err(reject("bad_token", "the token is not for this connection"));
        }
        if data && link.data_seen {
            return Err(reject(
                "bad_request",
                format!("{} was already sent", guest.data_op()),
            ));
        }
        Ok(link.tx.clone())
    }
}

fn wait<T>(answer: oneshot::Receiver<T>) -> Result<T, Rejection> {
    answer
        .blocking_recv()
        .map_err(|_| reject("aborted", "the backup is no longer running"))
}

/// Waits for `answer`, which another thread sends, for at most `limit`.
fn wait_for<T>(mut answer: oneshot::Receiver<T>, limit: Duration) -> Result<T, Rejection> {
    let deadline = Instant::now() + limit;
    loop {
        match answer.try_recv() {
            Ok(value) => return Ok(value),
            Err(oneshot::error::TryRecvError::Closed) => {
                return Err(reject("aborted", "the restore is no longer running"));
            }
            Err(oneshot::error::TryRecvError::Empty) => {}
        }
        if Instant::now() >= deadline {
            return Err(reject(
                "restore_volume_timeout",
                "the restore did not answer in time",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `/dev/nbd` and one to three digits: the only path `qm` may be given.
fn is_nbd_device(path: &str) -> bool {
    path.strip_prefix("/dev/nbd")
        .is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The codes of the job that the provider's caller may see as they are.
fn job_code(code: &str) -> &'static str {
    match code {
        "restore_nbd_unavailable" => "restore_nbd_unavailable",
        _ => "refused",
    }
}

impl VmRestore {
    fn open(&self) -> MutexGuard<'_, Option<String>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn release(&self, device: &str) {
        let mut open = self.open();
        if open.as_deref() == Some(device) {
            *open = None;
        }
    }

    fn check_device(&self, device: &str) -> Result<(), Rejection> {
        if self.disks.iter().any(|(name, _)| name == device) {
            return Ok(());
        }
        Err(reject(
            "bad_request",
            "the device is not a disk of this restore",
        ))
    }

    fn ask(&self, event: VmRestoreEvent) -> Result<(), Rejection> {
        self.tx
            .try_send(event)
            .map_err(|_| reject("aborted", "the restore is no longer running"))
    }
}

fn restore_of<'e>(
    entry: &'e Entry,
    restore_id: &str,
) -> Result<(&'e Arc<Vec<u8>>, &'e RestoreGuest), Rejection> {
    match &entry.kind {
        Kind::Restore {
            restore_id: owned,
            config,
            guest,
        } if owned == restore_id => Ok((config, guest)),
        _ => Err(reject("wrong_guest", "the token is not for this restore")),
    }
}

fn ct_parts(
    entry: &Entry,
    restore_id: &str,
) -> Result<(PathBuf, mpsc::Sender<RestoreEvent>), Rejection> {
    match restore_of(entry, restore_id)?.1 {
        RestoreGuest::Ct { directory, tx } => Ok((directory.clone(), tx.clone())),
        RestoreGuest::Vm(_) => Err(reject("wrong_guest", "the token is not for a container")),
    }
}

fn vm_parts(entry: &Entry, restore_id: &str) -> Result<VmRestore, Rejection> {
    match restore_of(entry, restore_id)?.1 {
        RestoreGuest::Vm(vm) => Ok(vm.clone()),
        RestoreGuest::Ct { .. } => Err(reject(
            "wrong_guest",
            "the token is not for a virtual machine",
        )),
    }
}

fn check_info(info: &Info) -> Result<(), Rejection> {
    let relative = |p: &str| {
        p.len() <= MAX_PATH
            && !p.contains('\0')
            && !p.starts_with('/')
            && !p.split('/').any(|c| c == "..")
    };
    let absolute = |p: &str| {
        p.len() <= MAX_PATH
            && p.starts_with('/')
            && !p.contains('\0')
            && !p.split('/').any(|c| c == "..")
    };
    if !absolute(&info.directory)
        || info.sources.is_empty()
        || !info.sources.iter().all(|s| relative(s))
    {
        return Err(reject(
            "bad_request",
            "directory must be an absolute path and sources relative paths, without ..",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct DeviceIn {
    size: u64,
}

#[derive(Deserialize)]
struct VolumeIn {
    size: u64,
    bitmap_mode: String,
    #[serde(default)]
    bitmap_name: Option<String>,
    nbd_path: String,
}

fn canonical_device(pve: &str) -> Result<String, Rejection> {
    vm::device_from_pve(pve)
        .ok_or_else(|| reject("bad_volume", "a device is not a disk of a virtual machine"))
}

fn check_size(size: u64) -> Result<(), Rejection> {
    if size == 0 || size > MAX_IMAGE_SIZE {
        return Err(reject(
            "bad_volume",
            "a disk has a size that cannot be backed up",
        ));
    }
    Ok(())
}

fn check_vm_devices(devices: BTreeMap<String, DeviceIn>) -> Result<Vec<VmDevice>, Rejection> {
    if devices.len() > MAX_VM_DISKS {
        return Err(reject("bad_volume", "the machine has too many disks"));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(devices.len());
    for (pve, device) in devices {
        let canonical = canonical_device(&pve)?;
        check_size(device.size)?;
        if !seen.insert(canonical.clone()) {
            return Err(reject("bad_volume", "a disk is listed twice"));
        }
        out.push(VmDevice {
            pve,
            device: canonical,
            size: device.size,
        });
    }
    Ok(out)
}

/// The socket of the backup access of machine `vmid`, which qemu-server puts at
/// `{run_root}/{vmid}.backup-access.{pid}/{vmid}-nbd.backup-access`, with a
/// double slash in front of the last part. Anything else is refused.
fn check_nbd_path(run_root: &Path, vmid: u32, raw: &str) -> Result<PathBuf, Rejection> {
    let bad = || {
        reject(
            "bad_volume",
            "a disk has an NBD path outside the backup access of this machine",
        )
    };
    if raw.len() > MAX_PATH || raw.contains('\0') || raw.split('/').any(|c| c == "." || c == "..") {
        return Err(bad());
    }
    let mut parts = Path::new(raw).components();
    for want in run_root.components() {
        if parts.next() != Some(want) {
            return Err(bad());
        }
    }
    let (Some(Component::Normal(dir)), Some(Component::Normal(file)), None) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let (Some(dir), Some(file)) = (dir.to_str(), file.to_str()) else {
        return Err(bad());
    };
    let pid = dir.strip_prefix(&format!("{vmid}.backup-access."));
    if !pid.is_some_and(|p| (1..=10).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        || file != format!("{vmid}-nbd.backup-access")
    {
        return Err(bad());
    }
    Ok(run_root.join(dir).join(file))
}

fn check_vm_volumes(
    volumes: BTreeMap<String, VolumeIn>,
    link: &VmLink,
    run_root: &Path,
) -> Result<Vec<VmVolume>, Rejection> {
    if volumes.len() > MAX_VM_DISKS {
        return Err(reject("bad_volume", "the machine has too many disks"));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(volumes.len());
    for (pve, volume) in volumes {
        let device = canonical_device(&pve)?;
        check_size(volume.size)?;
        let bitmap_mode = VmBitmapMode::parse(&volume.bitmap_mode)
            .ok_or_else(|| reject("bad_volume", "a disk has an unknown bitmap mode"))?;
        let want = format!("snapshot-access:{}", link.storeid);
        match (bitmap_mode, volume.bitmap_name.as_deref()) {
            (VmBitmapMode::None, None) => {}
            (VmBitmapMode::New | VmBitmapMode::Reuse, Some(name)) if name == want => {}
            _ => {
                return Err(reject(
                    "bad_volume",
                    "a disk has a bitmap name other than the one of this storage",
                ));
            }
        }
        let nbd_path = check_nbd_path(run_root, link.vmid, &volume.nbd_path)?;
        if !seen.insert(device.clone()) {
            return Err(reject("bad_volume", "a disk is listed twice"));
        }
        out.push(VmVolume {
            pve,
            device,
            size: volume.size,
            bitmap_mode,
            bitmap_name: volume.bitmap_name,
            nbd_path,
        });
    }
    if seen != link.devices {
        return Err(reject(
            "bad_volume",
            "the disks differ from those of pve_vm_open",
        ));
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
enum Request {
    PveJobCheck {
        token: String,
    },
    PveCtOpen {
        token: String,
        vmid: u32,
        info: Info,
    },
    PveCtData {
        token: String,
        config: String,
        #[serde(default)]
        excludes: Vec<String>,
    },
    PveCtFinish {
        token: String,
        success: bool,
        #[serde(default)]
        error: Option<String>,
    },
    PveVmOpen {
        token: String,
        vmid: u32,
        storeid: String,
        devices: BTreeMap<String, DeviceIn>,
    },
    PveVmData {
        token: String,
        config: String,
        #[serde(default)]
        firewall: Option<String>,
        volumes: BTreeMap<String, VolumeIn>,
    },
    PveVmFinish {
        token: String,
        success: bool,
        #[serde(default)]
        error: Option<String>,
    },
    PveRestoreConfig {
        token: String,
        restore_id: String,
    },
    PveRestoreOpen {
        token: String,
        restore_id: String,
    },
    PveRestoreClose {
        token: String,
        restore_id: String,
    },
    PveRestoreKind {
        token: String,
        restore_id: String,
    },
    PveRestoreVmInit {
        token: String,
        restore_id: String,
    },
    PveRestoreVmVolumeInit {
        token: String,
        restore_id: String,
        device: String,
    },
    PveRestoreVmVolumeCleanup {
        token: String,
        restore_id: String,
        device: String,
    },
    PveRestoreVmCleanup {
        token: String,
        restore_id: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_bytes(text: &str) -> [u8; TOKEN_HEX] {
        let mut bytes = [0u8; TOKEN_HEX];
        bytes.copy_from_slice(text.as_bytes());
        bytes
    }

    #[test]
    fn token_eq_compares_whole_tokens() {
        let token = "ab".repeat(32);
        assert!(token_eq(&token, &token_bytes(&token)));
        let near = format!("{}c", &token[..63]);
        assert!(!token_eq(&near, &token_bytes(&token)));
        assert!(!token_eq(&token[..63], &token_bytes(&token)));
        assert!(!token_eq("", &token_bytes(&token)));
    }

    #[test]
    fn is_token_wants_64_lowercase_hex() {
        assert!(is_token(&"0f".repeat(32)));
        assert!(!is_token(&"0f".repeat(31)));
        assert!(!is_token(&"0F".repeat(32)));
        assert!(!is_token(&"zz".repeat(32)));
    }

    #[test]
    fn debug_hides_the_token() {
        let token = Token::generate();
        assert!(!format!("{token:?}").contains(token.expose()));
        assert!(is_token(token.expose()));
    }

    #[test]
    fn non_root_is_refused_before_taking_a_slot() {
        let sessions = Arc::new(PveSessions::new(0));
        sessions.live.store(MAX_PVE_SESSIONS, Ordering::Release);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let first = br#"{"v":1,"op":"pve_job_check","token":"x"}"#.to_vec();
        sessions.serve_connection(ours, first, Peer { uid: 1, pid: None });
        let mut reply = String::new();
        BufReader::new(theirs).read_line(&mut reply).unwrap();
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["code"], "forbidden", "{reply}");
        assert_eq!(sessions.live.load(Ordering::Acquire), MAX_PVE_SESSIONS);
    }

    #[test]
    fn info_rejects_paths_that_leave_the_snapshot() {
        let info = |dir: &str, src: &str| Info {
            directory: dir.into(),
            sources: vec![src.into()],
            backup_user_id: None,
            bandwidth_limit: None,
            firewall_config: None,
            guest_uid: None,
            guest_rtime: None,
            cluster_id: None,
        };
        assert!(check_info(&info("/mnt/vzsnap0", "./")).is_ok());
        assert!(check_info(&info("mnt/vzsnap0", "./")).is_err());
        assert!(check_info(&info("/mnt/../etc", "./")).is_err());
        assert!(check_info(&info("/mnt/vzsnap0", "/etc")).is_err());
        assert!(check_info(&info("/mnt/vzsnap0", "../x")).is_err());
    }
}
