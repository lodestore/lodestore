//! Seed inputs for the fuzz corpora, cut from the golden fixtures. Fixture
//! files are only read.

use std::fs;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use lodestore_format::crypto::{BLOB_TYPE_TREE, BlobId};
use lodestore_format::db::{BinlogState, DbEngine, DbMeta, GlobalsMode, NonTx, NonTxMode};
use lodestore_format::image::{FullReason, ImageState, ReadMode};
use lodestore_format::index::open_shard;
use lodestore_format::pack::{ENTRY_LEN, PACK_MAGIC, PACK_PREFIX_LEN, read_pack_header};
use lodestore_format::pb::{Node, NodeType, Snapshot, Tree};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::source::{self, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::tree::decode_tree;
use lodestore_format::vm::{
    DiskVerification, FsFreeze, VerificationResult, VmDiskInfo, VmMeta, VmMode, encode_disks,
};
use lodestore_nbd::{Client, serve};
use lodestore_proto::agent::v1::plan_item::Kind;
use lodestore_proto::agent::v1::restore_image_plan_batch::Body as ImageBody;
use lodestore_proto::agent::v1::{
    ChunkLoc, ImageChunkRun, ImagePlanHead, PackAccess, PlanChunks, PlanEnter, PlanEntry, PlanItem,
    PlanLeave, RestoreImagePlanBatch, RestorePlanBatch, RestoreTotals,
};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex};

use crate::stores;
use crate::{
    NBD_BITMAPS, NBD_READ_LEN, NBD_STATUS_LEN, nbd_export, nbd_extents, nbd_limits, nbd_runtime,
};

type Seeds = Vec<(&'static str, Vec<u8>)>;

const MAX_SEED_LEN: usize = 1 << 20;

const TRAILER_LEN: usize = 4 + PACK_MAGIC.len();

type ListingSeedEntry<'a> = (u8, Option<u64>, Option<u32>, &'a [u8]);

fn listing_seed(prefix: &[u8], dir: &[u8], entries: &[ListingSeedEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for text in [prefix, dir] {
        out.push(text.len() as u8);
        out.extend_from_slice(text);
    }
    for (kind, size, mtime, name) in entries {
        let has = |present: bool, bit: u8| if present { bit } else { 0 };
        out.push(kind | has(size.is_some(), 4) | has(mtime.is_some(), 8));
        out.extend(size.map(u64::to_le_bytes).into_iter().flatten());
        out.extend(mtime.map(u32::to_le_bytes).into_iter().flatten());
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out
}

fn listing_seeds() -> Seeds {
    let entries: [ListingSeedEntry; 9] = [
        (0, Some(1 << 20), Some(1_700_000_000), b"obj"),
        (0, None, None, b"bare"),
        (1, Some(0), Some(7), b"ab"),
        (2, Some(3), Some(7), b"link"),
        (0, Some(u64::MAX), Some(u32::MAX), b"max"),
        (0, Some(1), Some(1), b".."),
        (0, Some(1), Some(1), b"a/b"),
        (0, Some(1), Some(1), b"a\0b"),
        (1, Some(0), Some(1), b"."),
    ];
    vec![
        ("sftp_listing", listing_seed(b"packs/", b"packs/", &entries)),
        ("sftp_listing", listing_seed(b"", b"", &entries)),
        (
            "sftp_listing",
            listing_seed(b"tmp/", b"tmp/", &entries[..2]),
        ),
        (
            "sftp_listing",
            listing_seed(b"", b"a/", &[(0, None, None, b"")]),
        ),
    ]
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(digits, 16).ok()
        })
        .collect()
}

fn hex_fields(text: &str, field: &str) -> Result<Vec<Vec<u8>>, String> {
    let needle = format!("\"{field}\": \"");
    text.match_indices(&needle)
        .map(|(at, _)| {
            let rest = &text[at + needle.len()..];
            let end = rest.find('"').ok_or("unterminated string")?;
            unhex(&rest[..end]).ok_or_else(|| format!("{field} is not hex"))
        })
        .collect()
}

fn string_fields(text: &str, field: &str) -> Result<Vec<String>, String> {
    let needle = format!("\"{field}\": \"");
    text.match_indices(&needle)
        .map(|(at, _)| {
            let rest = &text[at + needle.len()..];
            let end = rest.find('"').ok_or("unterminated string")?;
            Ok(rest[..end].to_owned())
        })
        .collect()
}

fn vectors(fixtures: &Path, name: &str) -> Result<String, String> {
    fs::read_to_string(fixtures.join(name)).map_err(|e| format!("{name}: {e}"))
}

fn plan_node(name: &[u8], kind: NodeType, size: u64, link: &[u8]) -> Vec<u8> {
    Node {
        name: name.to_vec(),
        r#type: kind as i32,
        mode: 0o640,
        size,
        link_target: link.to_vec(),
        ..Default::default()
    }
    .encode_to_vec()
}

fn item(kind: Kind) -> PlanItem {
    PlanItem { kind: Some(kind) }
}

fn enter(name: &[u8], ancestor: bool) -> PlanItem {
    item(Kind::Enter(PlanEnter {
        node: plan_node(name, NodeType::Dir, 0, b""),
        ancestor,
    }))
}

fn entry(name: &[u8], kind: NodeType, size: u64, chunks: Vec<ChunkLoc>, more: bool) -> PlanItem {
    item(Kind::Entry(PlanEntry {
        node: plan_node(name, kind, size, b"f"),
        chunks,
        more,
    }))
}

fn chunk(offset: u32) -> ChunkLoc {
    ChunkLoc {
        pack: 0,
        offset,
        enc_len: 64,
        ulen: 3,
        id: vec![9; 32],
    }
}

fn plan_input(flags: u8, batches: &[RestorePlanBatch]) -> Vec<u8> {
    let mut out = vec![flags];
    for batch in batches {
        let body = batch.encode_to_vec();
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(&body);
    }
    out
}

fn image_batch(body: ImageBody, last: bool) -> RestoreImagePlanBatch {
    RestoreImagePlanBatch {
        body: Some(body),
        last,
    }
}

fn image_loc(offset: u32, ulen: u32) -> ChunkLoc {
    ChunkLoc {
        pack: 0,
        offset,
        enc_len: 64,
        ulen,
        id: vec![9; 32],
    }
}

fn image_hole(ulen: u32) -> ChunkLoc {
    ChunkLoc {
        ulen,
        ..Default::default()
    }
}

fn image_plan_seeds() -> Vec<Vec<u8>> {
    const FULL: u32 = 4 << 20;
    let head = |size: u64, chunks: u64| ImagePlanHead {
        disk: "scsi0".to_owned(),
        size,
        chunks,
        first_chunk: 0,
    };
    let run = |first: u64, locs: Vec<ChunkLoc>| ImageChunkRun { first, locs };
    let input = |batches: &[RestoreImagePlanBatch]| {
        let mut out = vec![0u8];
        for batch in batches {
            let body = batch.encode_to_vec();
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(&body);
        }
        out
    };
    let size = 3 * u64::from(FULL) + 5;
    let two_runs = [
        image_batch(ImageBody::Head(head(size, 4)), false),
        image_batch(
            ImageBody::Run(run(0, vec![image_loc(2048, FULL), image_hole(FULL)])),
            false,
        ),
        image_batch(
            ImageBody::Run(run(2, vec![image_loc(4096, FULL), image_loc(6144, 5)])),
            true,
        ),
    ];
    let gap = [
        image_batch(ImageBody::Head(head(size, 4)), false),
        image_batch(ImageBody::Run(run(0, vec![image_loc(2048, FULL)])), false),
        image_batch(ImageBody::Run(run(2, vec![image_hole(FULL)])), true),
    ];
    let empty = [image_batch(ImageBody::Head(head(0, 0)), true)];
    vec![input(&two_runs), input(&gap), input(&empty)]
}

fn restore_plan_seeds() -> Vec<Vec<u8>> {
    let leave = || item(Kind::Leave(PlanLeave {}));
    let access = PackAccess {
        pack: 0,
        pack_id: vec![1; 32],
        key: vec![2; 32],
        url: String::new(),
        expires_at_ms: 0,
    };
    let tree = RestorePlanBatch {
        totals: Some(RestoreTotals { files: 1, bytes: 3 }),
        packs: vec![access.clone()],
        items: vec![
            enter(b"a", false),
            entry(b"f", NodeType::File, 3, vec![chunk(0)], false),
            entry(b"l", NodeType::Symlink, 0, Vec::new(), false),
            entry(b"p", NodeType::Fifo, 0, Vec::new(), false),
            leave(),
        ],
        last: true,
    };
    let unsafe_names = RestorePlanBatch {
        items: vec![
            enter(b"..", false),
            leave(),
            enter(b"x", true),
            entry(b"../../outside", NodeType::Fifo, 0, Vec::new(), false),
            entry(b"..", NodeType::Symlink, 0, Vec::new(), false),
            entry(b"", NodeType::File, 0, Vec::new(), false),
            leave(),
        ],
        last: true,
        ..Default::default()
    };
    let split = [
        RestorePlanBatch {
            totals: Some(RestoreTotals { files: 1, bytes: 9 }),
            packs: vec![access],
            items: vec![
                enter(b"d", true),
                entry(b"g", NodeType::File, 9, vec![chunk(0)], true),
            ],
            ..Default::default()
        },
        RestorePlanBatch {
            items: vec![
                item(Kind::Chunks(PlanChunks {
                    chunks: vec![chunk(64), chunk(128)],
                    more: false,
                })),
                leave(),
            ],
            last: true,
            ..Default::default()
        },
    ];
    vec![
        plan_input(0b01001, std::slice::from_ref(&tree)),
        plan_input(0b11001, std::slice::from_ref(&tree)),
        plan_input(0, &[unsafe_names]),
        plan_input(0b01001, &split),
    ]
}

struct Tap {
    inner: DuplexStream,
    log: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &polled {
            let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
            log.extend_from_slice(buf.get(..*n).unwrap_or_default());
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn nbd_transcripts() -> Result<Seeds, String> {
    let (client_end, server_end) = duplex(64 << 10);
    let from_client = Arc::new(Mutex::new(Vec::new()));
    let from_server = Arc::new(Mutex::new(Vec::new()));
    let client_end = Tap {
        inner: client_end,
        log: Arc::clone(&from_client),
    };
    let server_end = Tap {
        inner: server_end,
        log: Arc::clone(&from_server),
    };
    let limits = nbd_limits();
    let mut export = nbd_export();
    let (served, client) = nbd_runtime().block_on(async {
        tokio::join!(serve(server_end, &mut export, &limits), async {
            let mut client = Client::handshake(client_end, "", &NBD_BITMAPS, limits).await?;
            client.read(0, NBD_READ_LEN as u32).await?;
            client.block_status(0, NBD_STATUS_LEN as u32).await?;
            let (client, found) = nbd_extents(client).await;
            let found = found.map_err(|e| lodestore_nbd::Error::Protocol(e.to_string()))?;
            if !found.iter().any(|e| e.dirty) {
                return Err(lodestore_nbd::Error::Protocol(
                    "the NBD seed saw no dirty extent".into(),
                ));
            }
            client.disconnect().await
        })
    });
    served.map_err(|e| format!("the NBD seed server: {e}"))?;
    client.map_err(|e| format!("the NBD seed client: {e}"))?;
    let take = |log: &Arc<Mutex<Vec<u8>>>| log.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut out: Seeds = Vec::new();
    for (name, bytes) in [
        ("nbd_client", take(&from_server)),
        ("nbd_server", take(&from_client)),
    ] {
        out.push((
            name,
            bytes.get(..bytes.len() / 2).unwrap_or_default().to_vec(),
        ));
        out.push((name, bytes));
    }
    Ok(out)
}

fn vm_file(name: &[u8]) -> Node {
    Node {
        name: name.to_vec(),
        r#type: NodeType::File as i32,
        size: 8,
        ..Default::default()
    }
}

fn vm_dir(name: &[u8]) -> Node {
    Node {
        name: name.to_vec(),
        r#type: NodeType::Dir as i32,
        ..Default::default()
    }
}

fn db_file(name: &[u8]) -> Node {
    Node {
        name: name.to_vec(),
        r#type: NodeType::File as i32,
        mode: 0o600,
        size: 1 << 20,
        ..Default::default()
    }
}

/// The manifest, the source and the root of a PostgreSQL and of a MariaDB
/// snapshot, as `Writer::backup_db` writes them.
fn db_layout_seeds() -> lodestore_format::Result<Seeds> {
    let mut out = Seeds::new();
    let postgres = DbMeta {
        engine: DbEngine::Postgres,
        database: "app".to_owned(),
        server_version: "16.4".to_owned(),
        port: 5432,
        client_tool: "pg_dump".to_owned(),
        client_version: "16.4".to_owned(),
        db_size: 1 << 30,
        create: [("encoding".to_owned(), "UTF8".to_owned())].into(),
        globals: Some(GlobalsMode::Full),
        binlog: None,
        nontx: None,
        owner: Some("app".to_owned()),
        public_privs: Some("CTc".to_owned()),
        db_extra: Vec::new(),
    };
    let maria = DbMeta {
        engine: DbEngine::Mariadb,
        database: "shop".to_owned(),
        server_version: "11.4.2".to_owned(),
        port: 3306,
        client_tool: "mariadb-dump".to_owned(),
        client_version: "11.4.2".to_owned(),
        db_size: 1 << 20,
        create: [("charset".to_owned(), "utf8mb4".to_owned())].into(),
        globals: None,
        binlog: Some(BinlogState::On {
            file: "mysql-bin.000001".to_owned(),
            pos: 4,
            gtid: Some("0-1-2".to_owned()),
            gtid_in_dump: true,
        }),
        nontx: Some(NonTx {
            mode: NonTxMode::Warn,
            total: 1,
            tables: vec!["logs(MyISAM)".to_owned()],
        }),
        owner: None,
        public_privs: None,
        db_extra: Vec::new(),
    };
    let cases = [
        (
            SourceKey::postgres(7_300_000_000_000_000_001, 16384)?,
            postgres,
            [b"/database.dump".to_vec(), b"/globals.sql".to_vec()],
            [b"database.dump".as_slice(), b"globals.sql".as_slice()],
        ),
        (
            SourceKey::mysql("0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d", "shop")?,
            maria,
            [b"/database.sql".to_vec(), b"/grants.sql".to_vec()],
            [b"database.sql".as_slice(), b"grants.sql".as_slice()],
        ),
    ];
    for (key, meta, paths, names) in cases {
        if let Some(source) = source::encode(&key, &meta.to_meta()?)? {
            out.push(("db_layout", source.encode_to_vec()));
            let snapshot = Snapshot {
                paths: paths.to_vec(),
                source: Some(source),
                ..Default::default()
            };
            out.push(("db_layout", snapshot.encode_to_vec()));
        }
        let root = Tree {
            nodes: names.iter().map(|name| db_file(name)).collect(),
        };
        out.push(("db_layout", root.encode_to_vec()));
    }
    Ok(out)
}

/// The label, the `.backup` file, the segment header and the history of the
/// spike on real PostgreSQL, a tablespace map, and the roots of a WAL batch
/// and of a base.
fn pg_seeds() -> Seeds {
    const LABEL: &str = "START WAL LOCATION: 0/13000028 (file 000000010000000000000013)\nCHECKPOINT LOCATION: 0/13000080\nBACKUP METHOD: streamed\nBACKUP FROM: primary\nSTART TIME: 2026-12-17 23:40:05 UTC\nLABEL: lodestore-spike\nSTART TIMELINE: 1\n";
    const BACKUP: &str = "START WAL LOCATION: 0/D000028 (file 00000001000000000000000D)\nSTOP WAL LOCATION: 0/D012838 (file 00000001000000000000000D)\nCHECKPOINT LOCATION: 0/D000080\nBACKUP METHOD: streamed\nBACKUP FROM: primary\nSTART TIME: 2026-12-17 23:38:20 UTC\nLABEL: lodestore-spike\nSTART TIMELINE: 1\nSTOP TIME: 2026-12-17 23:38:28 UTC\nSTOP TIMELINE: 1\n";
    const HEADER: [u8; 40] = [
        0x13, 0xd1, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x26, 0xa0, 0x79, 0x0a, 0xf0, 0x73,
        0x24, 0x6b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x00,
    ];
    let with = |first: u8, body: &[u8]| [&[first][..], body].concat();
    let mut name_and_page = with(6, b"000000010000000000000001\0");
    name_and_page.extend(HEADER);
    let file = |name: &[u8], size: u64| Node {
        name: name.to_vec(),
        r#type: NodeType::File as i32,
        mode: 0o600,
        size,
        content: vec![vec![1u8; 32]],
        ..Default::default()
    };
    let dir = |name: &[u8]| Node {
        name: name.to_vec(),
        r#type: NodeType::Dir as i32,
        mode: 0o700,
        ..Default::default()
    };
    let tree = |nodes: Vec<Node>| Tree { nodes }.encode_to_vec();
    vec![
        ("pg_names", name_and_page),
        ("pg_names", with(6, b"00000002.history")),
        (
            "pg_names",
            with(6, b"00000001000000000000000D.00000028.backup"),
        ),
        ("pg_names", with(6, b"0/D012838")),
        ("pg_label", with(1, LABEL.as_bytes())),
        ("pg_label", with(0, BACKUP.as_bytes())),
        ("pg_label", with(1, BACKUP.as_bytes())),
        (
            "pg_history",
            with(5, b"1\t0/14005210\tbefore 2026-12-17 23:40:08.35983+00\n"),
        ),
        (
            "pg_history",
            with(1, b"16392 /tsdir/ts1\n16393 /a b\\\\c\n"),
        ),
        ("pg_history", with(1, b"base/1/t3_16384")),
        (
            "pg_layout",
            tree(vec![
                file(b"000000010000000000000001", 16 << 20),
                file(b"000000010000000000000002", 16 << 20),
                file(b"00000002.history", 90),
            ]),
        ),
        ("pg_layout", tree(vec![dir(b"wal")])),
        (
            "pg_layout",
            tree(vec![
                dir(b"data"),
                dir(b"tablespaces"),
                file(b"tablespace_map", 20),
                dir(b"config"),
            ]),
        ),
        (
            "pg_layout",
            tree(vec![dir(b"16392"), file(b"backup_label", 300)]),
        ),
    ]
}

/// A manifest, its source, a top tree, a `/config` listing and a disk list
/// that a snapshot of a VM holds.
fn vm_layout_seeds() -> lodestore_format::Result<Seeds> {
    let key = SourceKey::proxmox_vm("cluster", "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11")?;
    let meta = VmMeta {
        mode: VmMode::Snapshot,
        fs_freeze: FsFreeze::Frozen,
        vm_uuid: Some("0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11".to_owned()),
        vmgenid: Some("5d8f5c0e-7b35-4c0d-9d5c-0d1f0e6f9a42".to_owned()),
    }
    .to_meta()?;
    let mut out = Seeds::new();
    if let Some(source) = source::encode(&key, &meta)? {
        out.push(("vm_layout", source.encode_to_vec()));
        let snapshot = Snapshot {
            paths: vec![b"/disks".to_vec()],
            source: Some(source),
            ..Default::default()
        };
        out.push(("vm_layout", snapshot.encode_to_vec()));
    }
    let top = Tree {
        nodes: vec![vm_dir(b"config"), vm_dir(b"disks")],
    };
    let config = Tree {
        nodes: vec![
            vm_file(b"disks"),
            vm_file(b"qemu-server.conf"),
            vm_file(b"qemu-server.fw"),
        ],
    };
    out.push(("vm_layout", top.encode_to_vec()));
    out.push(("vm_layout", config.encode_to_vec()));
    let disk = |name: &str, read_mode, full_reason, verification| VmDiskInfo {
        name: name.to_owned(),
        size: 6 << 20,
        read_mode,
        full_reason,
        bytes_read: 6 << 20,
        bytes_new: 1 << 20,
        verification,
    };
    let disks = [
        disk(
            "scsi0",
            ReadMode::Incremental,
            None,
            Some(DiskVerification {
                result: VerificationResult::Matched,
                snapshot: [7; 32],
                checked: 1,
                total: 2,
            }),
        ),
        disk("efidisk0", ReadMode::Full, Some(FullReason::NoParent), None),
    ];
    out.push(("vm_layout", encode_disks(&disks)?));
    Ok(out)
}

pub fn seeds(fixtures: &Path) -> Seeds {
    try_seeds(fixtures).unwrap_or_else(|e| panic!("seed inputs: {e}"))
}

pub fn try_seeds(fixtures: &Path) -> Result<Seeds, String> {
    let io = |what: &str, e: std::io::Error| format!("{what}: {e}");
    let password = fs::read_to_string(fixtures.join("PASSWORD")).map_err(|e| io("PASSWORD", e))?;
    let repo_dir = fixtures.join("repo");
    let store = LocalFsStore::new(repo_dir.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| io("runtime", e))?;
    let repo = rt
        .block_on(Repository::open(&store, password.trim_end().as_bytes()))
        .map_err(|e| format!("open the fixture repository: {e}"))?;

    let mut out: Seeds = Vec::new();
    for shard in fs::read_dir(repo_dir.join("packs")).map_err(|e| io("packs", e))? {
        let shard = shard.map_err(|e| io("packs", e))?;
        for pack in fs::read_dir(shard.path()).map_err(|e| io("packs", e))? {
            let path = pack.map_err(|e| io("packs", e))?.path();
            let bytes = fs::read(&path).map_err(|e| io("pack", e))?;
            let size = bytes.len();
            let prefix = bytes
                .get(..PACK_PREFIX_LEN)
                .ok_or("pack shorter than a prefix")?;
            let trailer = bytes
                .get(size.saturating_sub(TRAILER_LEN)..)
                .ok_or("pack shorter than a trailer")?;
            out.push(("pack_prefix", prefix.to_vec()));
            out.push((
                "pack_trailer",
                [&(size as u64).to_le_bytes()[..], trailer].concat(),
            ));

            let key = format!(
                "packs/{}/{}",
                shard.file_name().to_string_lossy(),
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            let header = rt
                .block_on(read_pack_header(
                    &store,
                    &key,
                    size as u64,
                    repo.read_keys(),
                ))
                .map_err(|e| format!("read the header of {key}: {e}"))?;
            let mut records = Vec::with_capacity(header.entries.len() * ENTRY_LEN);
            for e in &header.entries {
                records.extend_from_slice(&e.blob_id);
                records.push(e.blob_type);
                records.extend_from_slice(&e.offset.to_le_bytes());
                records.extend_from_slice(&e.enc_len.to_le_bytes());
                records.extend_from_slice(&e.ulen.to_le_bytes());
            }
            out.push(("pack_entries", records));
        }
    }

    for entry in fs::read_dir(repo_dir.join("index")).map_err(|e| io("index", e))? {
        let bytes =
            fs::read(entry.map_err(|e| io("index", e))?.path()).map_err(|e| io("shard", e))?;
        let shard_id = *blake3::hash(&bytes).as_bytes();
        let shard = open_shard(
            repo.read_keys().k_idx(),
            repo.read_keys().repo_id(),
            &shard_id,
            &bytes,
        )
        .map_err(|e| format!("open a fixture shard: {e}"))?;
        let plain = shard.encode_to_vec();
        out.push(("verify_shard", [&[1u8][..], &plain].concat()));
        out.push(("snapshot_resolves", [&[1u8, 0][..], &plain].concat()));
        out.push(("snapshot_resolves", [&[2u8, 0][..], &plain].concat()));
        out.push(("index_shard", plain));
    }
    for (at, key) in stores::shard_keys().iter().enumerate() {
        let bytes = fs::read(repo_dir.join(key)).map_err(|e| io("shard", e))?;
        out.push(("verify_shard", [&[2u8, at as u8][..], &bytes].concat()));
    }
    for (at, key) in stores::pack_keys().iter().enumerate() {
        let bytes = fs::read(repo_dir.join(key)).map_err(|e| io("pack", e))?;
        if bytes.len() > MAX_SEED_LEN {
            continue;
        }
        for target in ["verify_shard", "snapshot_resolves"] {
            out.push((target, [&[0u8, at as u8][..], &bytes].concat()));
        }
    }
    for plain in hex_fields(&vectors(fixtures, "index-vectors.json")?, "plaintext")? {
        out.push(("index_shard", plain));
    }

    let gc = vectors(fixtures, "gc-vectors.json")?;
    let (manifest, marker) = gc
        .split_once("\"writer_marker\"")
        .ok_or("gc-vectors.json has no writer_marker")?;
    for plain in hex_fields(manifest, "plaintext")? {
        out.push(("gc_manifest", [&[0u8][..], &[0x11; 16], &plain].concat()));
    }
    for plain in hex_fields(marker, "plaintext")? {
        out.push(("writer_marker", [&[0u8][..], &[0x22; 16], &plain].concat()));
    }

    let attest = vectors(fixtures, "attest-vectors.json")?;
    for body in hex_fields(&attest, "plaintext")? {
        out.push(("attest_open", [&[0x44u8; 16][..], &body].concat()));
    }
    for frame in hex_fields(&attest, "frame")? {
        out.push(("attest_peek", [&[0x44u8; 16][..], &frame].concat()));
    }
    for record in hex_fields(&attest, "record_plaintext")? {
        out.push(("provenance_open", record));
    }

    for body in hex_fields(&vectors(fixtures, "audit-vectors.json")?, "body")? {
        out.push(("audit_record", body));
    }
    for header in hex_fields(&vectors(fixtures, "audit-export-vectors.json")?, "header")? {
        out.push(("audit_record", header));
    }
    let anchors = vectors(fixtures, "audit-anchor-vectors.json")?;
    for name in string_fields(&anchors, "name")? {
        out.push(("audit_anchor_key", name.into_bytes()));
    }
    for file in hex_fields(&anchors, "file")? {
        out.push(("audit_export", file));
    }
    let export = vectors(fixtures, "audit-export-vectors.json")?;
    let lines = hex_fields(&export, "line")?.join(&b'\n');
    for header in hex_fields(&export, "header")? {
        out.push(("audit_export", [&header[..], &lines, b""].join(&b'\n')));
    }
    // An acknowledgement, with changes of a later version.
    let ack = r#"{"v":1,"log":"","seq":1,"prev":"","at":0,"kind":"event","action":"audit.acknowledge_gap","outcome":"done","changes":[{"field":"a","was":1.5},{"field":"b","mood":1}],"details":{"breaks":{"items":["22222222222222222222222222222222"],"total":1,"codes":true},"from":1,"kind":"changed","problem":"02020202020202020202020202020202","reason":"restored","to":2}}"#;
    out.push(("audit_record", ack.into()));

    let source = vectors(fixtures, "source-vectors.json")?;
    let encoded = source
        .split_once("\"encoded\"")
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(section, _)| section)
        .ok_or("source-vectors.json has no encoded section")?;
    for field in ["guest", "database"] {
        for claimed in hex_fields(encoded, field)? {
            out.push(("source_decode", claimed));
        }
    }

    let image = vectors(fixtures, "image-vectors.json")?;
    for tree in hex_fields(&image, "tree")? {
        out.push(("image_layout", tree));
    }
    for claimed in hex_fields(&image, "claimed")? {
        out.push(("image_layout", claimed.clone()));
        out.push(("source_decode", claimed));
    }
    for key in string_fields(&image, "key")? {
        out.push(("source_decode", key.into_bytes()));
    }

    let ct = vectors(fixtures, "ct-vectors.json")?;
    for field in [
        "tree",
        "config_tree",
        "claimed",
        "snapshot",
        "acl_in",
        "acl_out",
        "caps_in",
        "caps_out",
    ] {
        for bytes in hex_fields(&ct, field)? {
            out.push(("ct_layout", bytes));
        }
    }
    for field in ["default", "through", "from_config"] {
        for text in string_fields(&ct, field)? {
            out.push(("ct_layout", text.into_bytes()));
        }
    }
    out.push((
        "ct_layout",
        b"unprivileged: 1\nlxc.idmap: u 0 100000 65536\n".to_vec(),
    ));
    let planted: &[u8] =
        b"# web\narch: amd64\nlxc.hook.pre-start: /x\nmp0: mp=/host,volume=/,size=1G\n\
        mp1: local-lvm:vm-1-disk-1,mp=/data,backup=1,size=32G\nhookscript: local:snippets/x.sh\n\
        dev0: /dev/sda\nunprivileged: 0\nfeatures: nesting=1,keyctl=1\n\
        rootfs: volume=local-lvm:vm-1-disk-0,size=8G\n\
        net0: name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:00:00:01,firewall=1,link_down=1\n\
        meta: ctime=1,rtime=2,uid=abcdefghijklmnopqrst\n[snap]\nlxc.hook.mount: /x\n";
    for mode in 0u8..4 {
        let mut seed = vec![mode];
        seed.extend_from_slice(planted);
        if mode & 1 == 1 {
            seed.extend_from_slice(b"\0net0: name=eth0,hwaddr=BC:24:11:00:00:99,firewall=1\n");
        }
        out.push(("guest_config", seed));
    }
    let planted_vm: &[u8] = b"# web\nboot: order=scsi0;ide2\ncores: 2\nmemory: 2048\nname: web\n\
        args: -no-reboot\nhookscript: local:snippets/x.pl\ncicustom: user=local:snippets/u.yaml\n\
        hostpci0: 01:00.0\nusb0: host=1-1\nserial0: /dev/ttyS0\nrng0: source=/dev/sda\n\
        net0: virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1\n\
        smbios1: uuid=0a1b2c3d-0000-4000-8000-000000000001\nonboot: 1\n\
        scsi0: local-lvm:vm-104-disk-0,backup=0,vendor=A B,iothread=1,size=32G\n\
        efidisk0: /dev/sdb,efitype=4m,size=4M\nide0: local-lvm:vm-104-cloudinit,media=cdrom\n\
        ide2: local:iso/debian.iso,media=cdrom\nide3: /dev/sr0,media=cdrom\n\
        #qmdump#map:scsi0:drive-scsi0:evil:raw:\n[snap]\nargs: -x\n";
    for mode in [0u8, 1, 2, 4, 6, 7, 8, 12, 16, 20, 23, 31] {
        let mut seed = vec![mode];
        seed.extend_from_slice(planted_vm);
        if mode & 1 == 1 {
            seed.extend_from_slice(
                b"\0net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0\n\
                smbios1: uuid=0a1b2c3d-0000-4000-8000-0000000000aa\n",
            );
        }
        out.push(("guest_config_vm", seed));
    }

    let vm = vectors(fixtures, "vm-vectors.json")?;
    for field in ["claimed", "encoded"] {
        for bytes in hex_fields(&vm, field)? {
            out.push(("vm_layout", bytes));
        }
    }
    for record in hex_fields(&vm, "bytes")? {
        out.push(("vm_record", record));
    }

    let binding = vectors(fixtures, "image-binding-vectors.json")?;
    for claimed in hex_fields(&binding, "claimed")? {
        out.push(("image_layout", claimed));
    }
    for field in ["name", "input"] {
        for text in string_fields(&binding, field)? {
            out.push(("image_state", text.into_bytes()));
        }
    }
    if let Ok(key) = SourceKey::image("disk") {
        let state = ImageState {
            parent: [0x22; 32],
            bitmap_gen: 3,
            disk_size: 20 << 20,
            source: [0x33; 32],
        };
        let good = state.encode(&[0x11; 16], b"host-a", &key);
        let text = String::from_utf8_lossy(&good).into_owned();
        out.push(("image_state", good));
        out.push((
            "image_state",
            text.replace("\"version\":1", "\"version\":2").into_bytes(),
        ));
        out.push((
            "image_state",
            text.replace("\"bitmap_gen\":3", "\"bitmap_gen\":0")
                .into_bytes(),
        ));
        out.push(("image_state", text.replace("host", "hosts").into_bytes()));
    }

    let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config())
        .map_err(|e| format!("open a reader: {e}"))?;
    let mut pending = Vec::new();
    for entry in fs::read_dir(repo_dir.join("snapshots")).map_err(|e| io("snapshots", e))? {
        let name = entry.map_err(|e| io("snapshots", e))?.file_name();
        let id: BlobId = unhex(&name.to_string_lossy())
            .and_then(|b| b.try_into().ok())
            .ok_or("snapshot name is not a blob id")?;
        let snapshot = rt
            .block_on(reader.snapshot(&id))
            .map_err(|e| format!("read a fixture snapshot: {e}"))?;
        pending.extend(BlobId::try_from(snapshot.root_tree.as_slice()).ok());
        out.push((
            "snapshot_resolves",
            [&[3u8][..], &snapshot.encode_to_vec()].concat(),
        ));
        let raw = fs::read(repo_dir.join(format!("snapshots/{}", name.to_string_lossy())))
            .map_err(|e| io("snapshot", e))?;
        out.push(("snapshot_resolves", [&[4u8][..], &raw].concat()));
        out.push(("snapshot_open", snapshot.encode_to_vec()));
        out.push(("snapshot_open", raw));
    }
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            continue;
        }
        let bytes = rt
            .block_on(reader.read_blob(&id, BLOB_TYPE_TREE))
            .map_err(|e| format!("read a fixture tree: {e}"))?;
        let nodes = decode_tree(&bytes, None).map_err(|e| format!("decode a fixture tree: {e}"))?;
        for node in &nodes {
            pending.extend(
                node.subtrees
                    .iter()
                    .filter_map(|s| BlobId::try_from(s.as_slice()).ok()),
            );
        }
        for target in ["tree_decode", "tree_count", "tree_cursor"] {
            out.push((target, bytes.clone()));
        }
    }
    for entry in fs::read_dir(repo_dir.join("keys")).map_err(|e| io("keys", e))? {
        let slot = fs::read(entry.map_err(|e| io("keys", e))?.path()).map_err(|e| io("slot", e))?;
        out.push(("key_slot", slot));
    }
    out.push((
        "writer_keys",
        fs::read(fixtures.join("writer-keys.txt")).map_err(|e| io("writer-keys.txt", e))?,
    ));
    out.push((
        "recovery_key",
        fs::read(fixtures.join("RECOVERY_KEY")).map_err(|e| io("RECOVERY_KEY", e))?,
    ));
    let signed =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../lodestore-agent/tests/fixtures/minisign");
    for entry in fs::read_dir(&signed).map_err(|e| io("minisign fixtures", e))? {
        let path = entry.map_err(|e| io("minisign fixtures", e))?.path();
        if path.extension().is_some_and(|e| e != "bin") {
            out.push((
                "minisign_signature",
                fs::read(&path).map_err(|e| io("minisign", e))?,
            ));
        }
    }
    out.push((
        "minisign_signature",
        b"lodestore-agent 1.2.3 x86_64".to_vec(),
    ));
    out.extend(listing_seeds());
    out.extend(vm_layout_seeds().map_err(|e| format!("VM layout seeds: {e}"))?);
    out.extend(db_layout_seeds().map_err(|e| format!("database layout seeds: {e}"))?);
    out.extend(pg_seeds());
    out.extend(nbd_transcripts()?);
    out.extend(
        restore_plan_seeds()
            .into_iter()
            .map(|seed| ("restore_plan", seed)),
    );
    out.extend(
        image_plan_seeds()
            .into_iter()
            .map(|seed| ("image_plan", seed)),
    );
    Ok(out)
}
