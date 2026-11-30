//! A narrow client of the QEMU monitor of one virtual machine. The agent uses
//! it for one purpose: to read which dirty bitmaps a disk node holds and to
//! add and remove its own disabled marker bitmaps (ADR 0009, "VM state from a
//! snapshot or hibernation"). Nothing else is ever sent: every command goes
//! through [`ALLOWED`], and a marker bitmap must carry one of the two prefixes
//! of the format crate.

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use lodestore_format::vm::{MARKER_PREFIX, PENDING_MARKER_PREFIX};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

pub const ALLOWED: [&str; 4] = [
    "qmp_capabilities",
    "query-named-block-nodes",
    "block-dirty-bitmap-add",
    "block-dirty-bitmap-remove",
];

pub const MAX_REPLY: usize = 4 << 20;
pub const MAX_NODES: usize = 4096;
pub const MAX_BITMAPS: usize = 256;
pub const MAX_NAME: usize = 1023;
pub const COMMAND_WAIT: Duration = Duration::from_secs(10);
pub const MARKER_GRANULARITY: u64 = 2 << 30;

const MAX_EVENTS: usize = 64;
const MAX_CHAIN: usize = MAX_NODES;
const RETRY: Duration = Duration::from_millis(100);
const FILE_CHILD: &str = "file";
const THROTTLE: &str = "throttle";

#[derive(Debug, thiserror::Error)]
pub enum QmpError {
    #[error("cannot reach the QEMU monitor: {0}")]
    Connect(#[source] io::Error),
    #[error("the QEMU monitor did not answer in time")]
    Timeout,
    #[error("the QEMU monitor closed the connection")]
    Closed,
    #[error("the QEMU monitor sent more than {MAX_REPLY} bytes in one line")]
    TooLarge,
    #[error("the QEMU monitor sent {0}")]
    Invalid(String),
    #[error("QEMU refused the command: {0}")]
    Qemu(String),
    #[error("{0}")]
    Refused(&'static str),
    #[error("block node {0} is not there")]
    NoNode(String),
    #[error("cannot talk to the QEMU monitor: {0}")]
    Io(#[source] io::Error),
}

pub type Result<T> = std::result::Result<T, QmpError>;

/// The main bitmap of a disk as QEMU reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitmapInfo {
    pub recording: bool,
    pub busy: bool,
    /// QEMU reports it `inconsistent` or `readonly`: it cannot be used.
    pub unusable: bool,
}

/// What the node that holds the main bitmap of a disk carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeBitmaps {
    pub node: String,
    pub main: Option<BitmapInfo>,
    pub markers: Vec<String>,
}

#[derive(Deserialize)]
struct Child {
    child: String,
    #[serde(rename = "node-name")]
    node_name: String,
}

#[derive(Deserialize)]
struct Bitmap {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    recording: bool,
    #[serde(default)]
    busy: bool,
    #[serde(default)]
    inconsistent: bool,
    #[serde(default)]
    readonly: bool,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "node-name")]
    node_name: String,
    #[serde(default)]
    drv: String,
    #[serde(default)]
    children: Vec<Child>,
    #[serde(default, rename = "dirty-bitmaps")]
    dirty_bitmaps: Vec<Bitmap>,
}

impl Node {
    fn bitmap(&self, name: &str) -> Option<&Bitmap> {
        self.dirty_bitmaps
            .iter()
            .find(|b| b.name.as_deref() == Some(name))
    }

    fn file_child(&self) -> Option<&str> {
        self.children
            .iter()
            .find(|c| c.child == FILE_CHILD)
            .map(|c| c.node_name.as_str())
    }

    fn markers(&self) -> Vec<String> {
        self.dirty_bitmaps
            .iter()
            .filter_map(|b| b.name.as_deref())
            .filter(|n| is_marker(n))
            .map(str::to_owned)
            .collect()
    }
}

fn is_marker(name: &str) -> bool {
    name.starts_with(MARKER_PREFIX) || name.starts_with(PENDING_MARKER_PREFIX)
}

/// A connection to `{run_root}/{vmid}.qmp`.
pub struct Qmp {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    wait: Duration,
}

impl Qmp {
    /// Connects and negotiates capabilities. QEMU serves one client of the
    /// monitor at a time, so while another one is connected the greeting does
    /// not come; this gives up at `deadline`.
    pub async fn connect(run_root: &Path, vmid: u32, deadline: Instant) -> Result<Qmp> {
        let path = run_root.join(format!("{vmid}.qmp"));
        let deadline = tokio::time::Instant::from_std(deadline);
        let stream = loop {
            match UnixStream::connect(&path).await {
                Ok(stream) => break stream,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) && tokio::time::Instant::now() + RETRY < deadline =>
                {
                    tokio::time::sleep(RETRY).await;
                }
                Err(e) => return Err(QmpError::Connect(e)),
            }
        };
        let (read, writer) = stream.into_split();
        let mut qmp = Qmp {
            reader: BufReader::new(read),
            writer,
            wait: COMMAND_WAIT,
        };
        let greeting = tokio::time::timeout_at(deadline, qmp.read_message())
            .await
            .map_err(|_| QmpError::Timeout)??;
        if greeting.get("QMP").is_none() {
            return Err(QmpError::Invalid("no greeting".into()));
        }
        qmp.command("qmp_capabilities", None).await?;
        Ok(qmp)
    }

    #[must_use]
    pub fn with_command_wait(mut self, wait: Duration) -> Qmp {
        self.wait = wait;
        self
    }

    async fn read_message(&mut self) -> Result<Value> {
        let mut line = Vec::new();
        let read = (&mut self.reader)
            .take(MAX_REPLY as u64 + 1)
            .read_until(b'\n', &mut line)
            .await
            .map_err(QmpError::Io)?;
        if read == 0 {
            return Err(QmpError::Closed);
        }
        if line.len() > MAX_REPLY {
            return Err(QmpError::TooLarge);
        }
        if line.last() != Some(&b'\n') {
            return Err(QmpError::Closed);
        }
        serde_json::from_slice(&line)
            .map_err(|_| QmpError::Invalid("a line that is not JSON".into()))
    }

    async fn exchange(&mut self, name: &str, arguments: Option<Value>) -> Result<Value> {
        let mut request = json!({"execute": name});
        if let Some(arguments) = arguments {
            request["arguments"] = arguments;
        }
        let mut line = request.to_string();
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(QmpError::Io)?;
        for _ in 0..MAX_EVENTS {
            let mut message = self.read_message().await?;
            if message.get("event").is_some() {
                continue;
            }
            if let Some(error) = message.get("error") {
                let text = error
                    .get("desc")
                    .and_then(Value::as_str)
                    .unwrap_or("no reason given");
                return Err(QmpError::Qemu(text.chars().take(200).collect()));
            }
            return message
                .get_mut("return")
                .map(Value::take)
                .ok_or_else(|| QmpError::Invalid("a reply without return".into()));
        }
        Err(QmpError::Invalid("too many events".into()))
    }

    /// Sends one command. Every send in this module goes through here.
    async fn command(&mut self, name: &str, arguments: Option<Value>) -> Result<Value> {
        if !ALLOWED.contains(&name) {
            return Err(QmpError::Refused("this command is not allowed"));
        }
        let wait = self.wait;
        tokio::time::timeout(wait, self.exchange(name, arguments))
            .await
            .map_err(|_| QmpError::Timeout)?
    }

    async fn nodes(&mut self) -> Result<Vec<Node>> {
        let reply = self.command("query-named-block-nodes", None).await?;
        let nodes: Vec<Node> = serde_json::from_value(reply)
            .map_err(|_| QmpError::Invalid("a list of block nodes that cannot be read".into()))?;
        if nodes.len() > MAX_NODES {
            return Err(QmpError::Invalid("too many block nodes".into()));
        }
        for node in &nodes {
            let names = std::iter::once(node.node_name.len()).chain(
                node.dirty_bitmaps
                    .iter()
                    .map(|b| b.name.as_deref().map_or(0, str::len)),
            );
            if node.dirty_bitmaps.len() > MAX_BITMAPS || names.into_iter().any(|n| n > MAX_NAME) {
                return Err(QmpError::Invalid(
                    "a node with too many or too long names".into(),
                ));
            }
        }
        Ok(nodes)
    }

    /// The node of `device` (`drive-scsi0`) on which the main bitmap
    /// `main_name` lives: the first node down the `file` chain below the
    /// throttle node that carries it, or, when none does, the node directly
    /// under the throttle (the top node itself when it is no throttle).
    pub async fn bitmap_state(&mut self, device: &str, main_name: &str) -> Result<NodeBitmaps> {
        let nodes = self.nodes().await?;
        let top = nodes
            .iter()
            .find(|n| n.node_name == device)
            .ok_or_else(|| QmpError::NoNode(device.to_owned()))?;
        let first = if top.drv == THROTTLE {
            let name = top
                .file_child()
                .ok_or_else(|| QmpError::NoNode(format!("{device} {FILE_CHILD}")))?;
            nodes
                .iter()
                .find(|n| n.node_name == name)
                .ok_or_else(|| QmpError::NoNode(name.to_owned()))?
        } else {
            top
        };
        let mut found = first;
        let mut seen = HashSet::new();
        let mut at = first;
        loop {
            if at.bitmap(main_name).is_some() {
                found = at;
                break;
            }
            if seen.len() >= MAX_CHAIN || !seen.insert(at.node_name.as_str()) {
                break;
            }
            let next = at
                .file_child()
                .and_then(|name| nodes.iter().find(|n| n.node_name == name));
            match next {
                Some(next) => at = next,
                None => break,
            }
        }
        Ok(NodeBitmaps {
            node: found.node_name.clone(),
            main: found.bitmap(main_name).map(|b| BitmapInfo {
                recording: b.recording,
                busy: b.busy,
                unusable: b.inconsistent || b.readonly,
            }),
            markers: found.markers(),
        })
    }

    async fn node(&mut self, node: &str) -> Result<Node> {
        if node.is_empty() || node.len() > MAX_NAME || node.starts_with('#') {
            return Err(QmpError::Refused(
                "the bitmap must be on the node that holds the main bitmap",
            ));
        }
        let mut nodes = self.nodes().await?;
        nodes
            .iter()
            .position(|n| n.node_name == node)
            .map(|at| nodes.swap_remove(at))
            .ok_or_else(|| QmpError::NoNode(node.to_owned()))
    }

    /// Adds the disabled bitmap `marker` of the largest granularity to `node`,
    /// which must hold `main_name` and be a node PVE named.
    pub async fn add_marker(&mut self, node: &str, main_name: &str, marker: &str) -> Result<()> {
        if !is_marker(marker) || marker.len() > MAX_NAME {
            return Err(QmpError::Refused("this is not the name of a marker bitmap"));
        }
        if self.node(node).await?.bitmap(main_name).is_none() {
            return Err(QmpError::Refused("the node holds no main bitmap"));
        }
        self.command(
            "block-dirty-bitmap-add",
            Some(json!({
                "node": node,
                "name": marker,
                "granularity": MARKER_GRANULARITY,
                "persistent": false,
                "disabled": true,
            })),
        )
        .await
        .map(drop)
    }

    /// Removes every marker bitmap of both prefixes from `node` except those
    /// named in `keep`. A marker that is enabled is not ours: nothing is
    /// removed then.
    pub async fn drop_markers(&mut self, node: &str, keep: &[&str]) -> Result<()> {
        let held = self.node(node).await?;
        let doomed: Vec<&Bitmap> = held
            .dirty_bitmaps
            .iter()
            .filter(|b| {
                b.name
                    .as_deref()
                    .is_some_and(|n| is_marker(n) && !keep.contains(&n))
            })
            .collect();
        if doomed.iter().any(|b| b.recording) {
            return Err(QmpError::Refused("a marker bitmap is enabled"));
        }
        for bitmap in doomed {
            let Some(name) = bitmap.name.as_deref() else {
                continue;
            };
            self.command(
                "block-dirty-bitmap-remove",
                Some(json!({"node": node, "name": name})),
            )
            .await?;
        }
        Ok(())
    }
}
