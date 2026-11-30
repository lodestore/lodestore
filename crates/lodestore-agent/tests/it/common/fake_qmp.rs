//! A stand-in for the QEMU monitor of one VM on a Unix socket, with the block
//! graph of Proxmox VE: a throttle node `drive-{dev}` over the node that holds
//! the main bitmap, and the copy-before-write filter that backup access inserts
//! between them for the length of a backup.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

pub const MAIN_BITMAP: &str = "snapshot-access:lodestore";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hostile {
    None,
    Events,
    Huge,
    ManyNodes,
    ManyBitmaps,
    LongName,
    NotJson,
    ErrorReply,
    Silent,
}

#[derive(Debug, Clone)]
pub struct FakeBitmap {
    pub name: String,
    pub recording: bool,
    pub busy: bool,
    /// Fields reported as `true`, such as `inconsistent`.
    pub flags: Vec<String>,
}

#[derive(Debug, Clone)]
struct FakeNode {
    name: String,
    drv: String,
    file: Option<String>,
    bitmaps: Vec<FakeBitmap>,
}

struct State {
    nodes: Vec<FakeNode>,
    log: Vec<(String, Value)>,
    hostile: Hostile,
    cbw_on_setup: bool,
    set_up: bool,
    next_filter: u32,
    saved: Vec<(String, String)>,
    failing: Vec<String>,
}

impl State {
    fn node_mut(&mut self, name: &str) -> Option<&mut FakeNode> {
        self.nodes.iter_mut().find(|n| n.name == name)
    }

    fn setup_access(&mut self) {
        if self.set_up {
            return;
        }
        self.set_up = true;
        let throttles: Vec<(String, String)> = self
            .nodes
            .iter()
            .filter(|n| n.drv == "throttle")
            .filter_map(|n| n.file.clone().map(|f| (n.name.clone(), f)))
            .collect();
        for (throttle, fmt) in throttles {
            self.next_filter += 1;
            let filter = format!("#block{}", self.next_filter + 100);
            self.nodes.push(FakeNode {
                name: filter.clone(),
                drv: "copy-before-write".into(),
                file: Some(fmt.clone()),
                bitmaps: Vec::new(),
            });
            if let Some(node) = self.node_mut(&throttle) {
                node.file = Some(filter);
            }
            self.saved.push((throttle, fmt));
        }
    }

    fn teardown_access(&mut self) {
        if !self.set_up {
            return;
        }
        self.set_up = false;
        for (throttle, fmt) in std::mem::take(&mut self.saved) {
            if let Some(node) = self.node_mut(&throttle) {
                node.file = Some(fmt);
            }
        }
        self.nodes.retain(|n| n.drv != "copy-before-write");
    }

    fn nodes_json(&self) -> Vec<Value> {
        self.nodes.iter().map(node_json).collect()
    }
}

fn bitmap_json(name: &str, recording: bool, busy: bool) -> Value {
    json!({"name": name, "recording": recording, "busy": busy, "granularity": 65536,
        "count": 0, "persistent": false})
}

fn node_json(node: &FakeNode) -> Value {
    let mut value = json!({"node-name": node.name, "drv": node.drv, "ro": false,
        "file": node.name, "children": []});
    if let Some(file) = &node.file {
        value["children"] = json!([{"child": "file", "node-name": file}]);
    }
    if !node.bitmaps.is_empty() {
        value["dirty-bitmaps"] = Value::Array(
            node.bitmaps
                .iter()
                .map(|b| {
                    let mut value = bitmap_json(&b.name, b.recording, b.busy);
                    for flag in &b.flags {
                        value[flag.as_str()] = json!(true);
                    }
                    value
                })
                .collect(),
        );
    }
    value
}

pub struct FakeQmp {
    state: Arc<Mutex<State>>,
    path: PathBuf,
    task: JoinHandle<()>,
}

impl Drop for FakeQmp {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl FakeQmp {
    /// Listens on `{run_root}/{vmid}.qmp`. Like QEMU, it serves one client at
    /// a time: the next one is not greeted before the previous one is gone.
    pub fn start(run_root: &Path, vmid: u32) -> FakeQmp {
        let path = run_root.join(format!("{vmid}.qmp"));
        let listener = UnixListener::bind(&path).expect("binding the fake QMP socket");
        let state = Arc::new(Mutex::new(State {
            nodes: Vec::new(),
            log: Vec::new(),
            hostile: Hostile::None,
            cbw_on_setup: false,
            set_up: false,
            next_filter: 0,
            saved: Vec::new(),
            failing: Vec::new(),
        }));
        let task = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    serve(stream, &state).await;
                }
            }
        });
        FakeQmp { state, path, task }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The throttle node `drive-{device}` over the node `fmt-{device}`, which
    /// holds the main bitmap when `main` is true.
    pub fn add_disk(&self, device: &str, main: bool) {
        let mut state = self.state();
        state.nodes.push(FakeNode {
            name: format!("drive-{device}"),
            drv: "throttle".into(),
            file: Some(format!("fmt-{device}")),
            bitmaps: Vec::new(),
        });
        state.nodes.push(FakeNode {
            name: format!("fmt-{device}"),
            drv: "qcow2".into(),
            file: None,
            bitmaps: if main {
                vec![FakeBitmap {
                    name: MAIN_BITMAP.into(),
                    recording: true,
                    busy: false,
                    flags: Vec::new(),
                }]
            } else {
                Vec::new()
            },
        });
    }

    /// A node without a throttle on top.
    pub fn add_plain_node(&self, name: &str, main: bool) {
        let mut state = self.state();
        state.nodes.push(FakeNode {
            name: name.into(),
            drv: "qcow2".into(),
            file: None,
            bitmaps: if main {
                vec![FakeBitmap {
                    name: MAIN_BITMAP.into(),
                    recording: true,
                    busy: false,
                    flags: Vec::new(),
                }]
            } else {
                Vec::new()
            },
        });
    }

    pub fn add_bitmap(&self, node: &str, name: &str, recording: bool, busy: bool) {
        let mut state = self.state();
        let node = state.node_mut(node).expect("a node of the fake");
        node.bitmaps.push(FakeBitmap {
            name: name.into(),
            recording,
            busy,
            flags: Vec::new(),
        });
    }

    /// Reports `flag: true` on bitmap `name` of `node` from now on.
    pub fn flag_bitmap(&self, node: &str, name: &str, flag: &str) {
        let mut state = self.state();
        let node = state.node_mut(node).expect("a node of the fake");
        for bitmap in node.bitmaps.iter_mut().filter(|b| b.name == name) {
            bitmap.flags.push(flag.into());
        }
    }

    pub fn remove_bitmap(&self, node: &str, name: &str) {
        let mut state = self.state();
        let node = state.node_mut(node).expect("a node of the fake");
        node.bitmaps.retain(|b| b.name != name);
    }

    pub fn bitmaps(&self, node: &str) -> Vec<FakeBitmap> {
        let mut state = self.state();
        state
            .node_mut(node)
            .map(|n| n.bitmaps.clone())
            .unwrap_or_default()
    }

    pub fn bitmap_names(&self, node: &str) -> Vec<String> {
        self.bitmaps(node).into_iter().map(|b| b.name).collect()
    }

    pub fn set_hostile(&self, mode: Hostile) {
        self.state().hostile = mode;
    }

    /// Backup access inserts a copy-before-write filter between each throttle
    /// node and the node below it.
    pub fn setup_access(&self) {
        self.state().setup_access();
    }

    /// Teardown removes the filters with every bitmap on them.
    pub fn teardown_access(&self) {
        self.state().teardown_access();
    }

    /// Calls [`setup_access`](Self::setup_access) itself when the first client
    /// of the monitor disconnects, the way PVE sets up backup access right
    /// after `backup_vm_query_incremental`.
    pub fn cbw_on_setup(&self) {
        self.state().cbw_on_setup = true;
    }

    /// Answers `command` with an error from now on.
    pub fn fail_command(&self, command: &str) {
        self.state().failing.push(command.to_owned());
    }

    /// The names of the nodes that sit directly under the throttle of `device`.
    pub fn node_under_throttle(&self, device: &str) -> Option<String> {
        let mut state = self.state();
        state
            .node_mut(&format!("drive-{device}"))
            .and_then(|n| n.file.clone())
    }

    /// Every command received, with its arguments.
    pub fn log(&self) -> Vec<(String, Value)> {
        self.state().log.clone()
    }

    pub fn commands(&self) -> Vec<String> {
        self.log().into_iter().map(|(name, _)| name).collect()
    }
}

async fn serve(stream: UnixStream, state: &Mutex<State>) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let greeting = json!({"QMP": {"version": {"qemu": {"major": 10, "minor": 0, "micro": 0}},
        "capabilities": []}});
    if send(&mut write, &greeting.to_string()).await.is_err() {
        return;
    }
    let mut line = String::new();
    loop {
        line.clear();
        match read.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        let name = request["execute"].as_str().unwrap_or_default().to_string();
        let arguments = request["arguments"].clone();
        let replies = reply(state, &name, &arguments);
        for text in replies {
            if send(&mut write, &text).await.is_err() {
                return;
            }
        }
    }
    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
    if state.cbw_on_setup {
        state.setup_access();
    }
}

async fn send(write: &mut tokio::net::unix::OwnedWriteHalf, text: &str) -> std::io::Result<()> {
    write.write_all(text.as_bytes()).await?;
    write.write_all(b"\n").await
}

fn error(desc: &str) -> String {
    json!({"error": {"class": "GenericError", "desc": desc}}).to_string()
}

fn reply(state: &Mutex<State>, name: &str, arguments: &Value) -> Vec<String> {
    let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
    state.log.push((name.to_string(), arguments.clone()));
    let hostile = state.hostile;
    if state.failing.iter().any(|c| c == name) {
        return vec![error("the command was made to fail")];
    }
    if hostile == Hostile::Silent && name != "qmp_capabilities" {
        return Vec::new();
    }
    match name {
        "qmp_capabilities" => vec![json!({"return": {}}).to_string()],
        "query-named-block-nodes" => match hostile {
            Hostile::Huge => {
                let padding = "x".repeat(5 << 20);
                vec![json!({"return": [], "padding": padding}).to_string()]
            }
            Hostile::ManyNodes => {
                let nodes: Vec<Value> = (0..4097)
                    .map(|n| json!({"node-name": format!("n{n}"), "drv": "raw"}))
                    .collect();
                vec![json!({"return": nodes}).to_string()]
            }
            Hostile::ManyBitmaps => {
                let bitmaps: Vec<Value> = (0..257)
                    .map(|n| bitmap_json(&format!("b{n}"), false, false))
                    .collect();
                vec![
                    json!({"return": [{"node-name": "drive-scsi0", "drv": "raw",
                        "dirty-bitmaps": bitmaps}]})
                    .to_string(),
                ]
            }
            Hostile::LongName => {
                let long = "b".repeat(1024);
                vec![
                    json!({"return": [{"node-name": "drive-scsi0", "drv": "raw",
                        "dirty-bitmaps": [bitmap_json(&long, false, false)]}]})
                    .to_string(),
                ]
            }
            Hostile::NotJson => vec!["this is not JSON".to_string()],
            Hostile::ErrorReply => vec![error("the monitor is broken")],
            Hostile::Events => {
                let mut lines: Vec<String> = (0..3)
                    .map(|n| json!({"event": "RESUME", "data": {}, "n": n}).to_string())
                    .collect();
                lines.push(json!({"return": state.nodes_json()}).to_string());
                lines
            }
            Hostile::None | Hostile::Silent => {
                vec![json!({"return": state.nodes_json()}).to_string()]
            }
        },
        "block-dirty-bitmap-add" => {
            let (node, bitmap) = (
                arguments["node"].as_str().unwrap_or_default(),
                arguments["name"].as_str().unwrap_or_default().to_string(),
            );
            let disabled = arguments["disabled"].as_bool().unwrap_or(false);
            let Some(node) = state.node_mut(node) else {
                return vec![error("Cannot find node")];
            };
            if node.bitmaps.iter().any(|b| b.name == bitmap) {
                return vec![error("Bitmap already exists")];
            }
            node.bitmaps.push(FakeBitmap {
                name: bitmap,
                recording: !disabled,
                busy: false,
                flags: Vec::new(),
            });
            vec![json!({"return": {}}).to_string()]
        }
        "block-dirty-bitmap-remove" => {
            let (node, bitmap) = (
                arguments["node"].as_str().unwrap_or_default(),
                arguments["name"].as_str().unwrap_or_default().to_string(),
            );
            let Some(node) = state.node_mut(node) else {
                return vec![error("Cannot find node")];
            };
            let before = node.bitmaps.len();
            node.bitmaps.retain(|b| b.name != bitmap);
            if node.bitmaps.len() == before {
                return vec![error("Dirty bitmap not found")];
            }
            vec![json!({"return": {}}).to_string()]
        }
        _ => vec![error("The command is not found")],
    }
}
