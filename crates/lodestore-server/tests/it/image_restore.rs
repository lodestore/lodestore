use crate::common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use common::fake_agent::{Host, channel};
use common::{AgentEnv, TestServer, backends};
use lodestore_format::attest::{put_attestation, seal_provenance};
use lodestore_format::crypto::{BlobId, Entropy, Key32};
use lodestore_format::fs::raw::FileSource;
use lodestore_format::image::{
    ChunkRef, FullReason, ImageExtent, ImageMeta, ImageSource, ReadMode, segment_nodes,
};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pb;
use lodestore_format::provenance::owner_record;
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::restore_table::chunk_len;
use lodestore_format::selection::Selection;
use lodestore_format::source::{self, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::tree::encode_tree;
use lodestore_format::writer::{BackupOptions, ImageOptions, Writer};
use lodestore_proto::agent::v1::agent_client::AgentClient;
use lodestore_proto::agent::v1::restore_image_plan_batch::Body as PlanBody;
use lodestore_proto::agent::v1::{
    ChunkLoc, ConflictPolicy, ImageChunkRun, ImagePlanHead, RefreshPackAccessRequest,
    RestoreImagePlanRequest, RestoreSpec,
};
use lodestore_server::browse::tree::reader;
use lodestore_server::catalog::{open_repository, sync_repository};
use lodestore_server::db::now_ms;
use lodestore_server::download::archive::{ArchiveFormat, write_archive};
use lodestore_server::error::ApiError;
use lodestore_server::grpc::restore::BATCH_LIMIT;
use lodestore_server::jobs::restore::{
    GuestRestoreKind, GuestRestoreRecord, IMAGE_ENQUEUE_LIMIT, RestoreRecord, RestoreRequest,
    enqueue_restore,
};
use prost::Message;
use serde_json::{Value, json};
use sqlx::Row;
use tonic::Code;

use crate::vm_parent_table::{Env as VmEnv, Snap, VM_A, vm_backup};

const PASSWORD: &[u8] = b"test-password";
const CHUNK: usize = 4 << 20;
const MIB: usize = 1 << 20;

/// Chunks 0, 2, 3 and the short last one are holes; the rest is data.
fn image_bytes() -> Vec<u8> {
    let mut data = vec![0u8; 6 * CHUNK + MIB];
    for chunk in [1usize, 4, 5] {
        let mut state = chunk as u64 + 1;
        for byte in &mut data[chunk * CHUNK..(chunk + 1) * CHUNK] {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 33) as u8;
        }
    }
    data
}

/// Signs `snapshot` as the repository owner does, with `source` as the claim.
async fn owner_sign(ts: &TestServer, snapshot: &str, source: Option<lodestore_format::pb::Source>) {
    let store = LocalFsStore::new(ts.local_repo_root("main"));
    let repo = Repository::open(&store, PASSWORD).await.unwrap();
    let record = owner_record(
        &parse_hex32(snapshot).unwrap(),
        b"owner",
        source,
        SystemTime::now(),
    );
    let mut entropy = Entropy::os();
    let sealed = seal_provenance(repo.read_keys(), &record, &mut entropy).unwrap();
    put_attestation(
        &store,
        repo.read_keys(),
        &[],
        &[],
        vec![sealed],
        &mut entropy,
    )
    .await
    .unwrap();
}

/// Writes a disk image snapshot the way `lode backup --image` does and signs it as the owner.
pub(crate) async fn write_image_snapshot(ts: &TestServer, file: &Path, hostname: &str) -> String {
    let store = LocalFsStore::new(ts.local_repo_root("main"));
    let repo = Repository::open(&store, PASSWORD).await.unwrap();
    let keys = repo.read_keys().write_keys(repo.config_hash());
    let mut writer = Writer::new(&store, keys, repo.config()).await.unwrap();
    let mut source = FileSource::open(file).unwrap();
    let options = BackupOptions {
        hostname: Some(hostname.as_bytes().to_vec()),
        ..BackupOptions::default()
    };
    let done = writer
        .backup_image(
            "disk",
            &mut source,
            None,
            options,
            ImageOptions {
                segment_chunks: 2,
                ..Default::default()
            },
            &|_| {},
        )
        .await
        .unwrap();
    let id = hex32(&done.outcome.snapshot_id);
    owner_sign(ts, &id, Some(done.source)).await;
    id
}

fn request(
    host: &str,
    snapshot: &str,
    items: Vec<Vec<u8>>,
    destination: &Path,
    conflict: ConflictPolicy,
) -> RestoreRequest {
    RestoreRequest {
        snapshot_id: snapshot.to_string(),
        items,
        target_host_id: host.to_string(),
        destination: destination.to_string_lossy().into_owned(),
        in_place: false,
        conflict,
        restore_owners: false,
        accept_unverified: false,
    }
}

async fn source_type(ts: &TestServer, snapshot: &str) -> String {
    sqlx::query("SELECT source_type FROM snapshots WHERE id = $1")
        .bind(snapshot)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .try_get("source_type")
        .unwrap()
}

#[cfg(target_os = "linux")]
fn assert_holes_stay_holes(path: &Path) {
    use lodestore_format::fs::walk::data_extents;
    let file = fs::File::open(path).unwrap();
    let size = file.metadata().unwrap().len();
    let extents = data_extents(&file.into(), size).expect("a sparse restore");
    let in_hole = |chunk: usize| {
        let (from, to) = (chunk * CHUNK, ((chunk + 1) * CHUNK).min(size as usize));
        extents
            .iter()
            .any(|&(o, l)| (o as usize) < to && (o + l) as usize > from)
    };
    for chunk in [0, 2, 3, 6] {
        assert!(!in_hole(chunk), "chunk {chunk} holds data");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_e2e_through_the_server() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let ts = env.ts();
        let original = image_bytes();
        let file = env.work.path().join("source.raw");
        fs::write(&file, &original).unwrap();
        let snapshot = write_image_snapshot(ts, &file, &env.hostname).await;
        sync_repository(ts.state(), &env.repo).await.unwrap();
        assert_eq!(source_type(ts, &snapshot).await, "image");

        let out = env.work.path().join("out");
        let id = enqueue_restore(
            ts.state(),
            request(
                &env.host,
                &snapshot,
                vec![b"/".to_vec()],
                &out,
                ConflictPolicy::StopIfNotEmpty,
            ),
            "admin",
        )
        .await
        .expect("queue an image restore");
        let job = env.wait_job(&id).await;

        assert_eq!(job["state"], "succeeded", "[{}] {job}", backend.name());
        let restored = out.join("disk.img");
        assert!(
            fs::read(&restored).unwrap() == original,
            "the restored image differs"
        );
        #[cfg(target_os = "linux")]
        assert_holes_stay_holes(&restored);
        env.stop().await;
    }
}

/// A snapshot of `nodes` as the segments of `/disks/disk`, which the manifest and the owner both claim as `source`.
async fn raw_image_snapshot(ts: &TestServer, nodes: Vec<pb::Node>, source: pb::Source) -> String {
    let store = LocalFsStore::new(ts.local_repo_root("main"));
    let repo = Repository::open(&store, PASSWORD).await.unwrap();
    let keys = repo.read_keys().write_keys(repo.config_hash());
    let mut writer = Writer::new(&store, keys, repo.config()).await.unwrap();
    let dir = |name: &str, tree: BlobId| pb::Node {
        name: name.as_bytes().to_vec(),
        r#type: pb::NodeType::Dir as i32,
        subtrees: vec![tree.to_vec()],
        ..Default::default()
    };
    let disk = writer.put_tree_raw(&encode_tree(nodes)).unwrap();
    let disks = writer
        .put_tree_raw(&encode_tree(vec![dir("disk", disk)]))
        .unwrap();
    let root = writer
        .put_tree_raw(&encode_tree(vec![dir("disks", disks)]))
        .unwrap();
    let id = writer
        .commit_snapshot_raw_with(root, vec![b"/".to_vec()], Some(source.clone()))
        .await
        .unwrap();
    let id = hex32(&id);
    owner_sign(ts, &id, Some(source)).await;
    id
}

fn image_claim(layout: Option<&str>, size: u64) -> pb::Source {
    let mut meta = ImageMeta {
        read_mode: ReadMode::Full,
        disk_size: size,
    }
    .to_meta("disk");
    if let Some(layout) = layout {
        meta.insert("image_layout".into(), layout.into());
    }
    source::encode(&SourceKey::image("disk").unwrap(), &meta)
        .unwrap()
        .unwrap()
}

/// Three segments of holes, `skip` of them left out of the tree.
fn hole_segments(skip: Option<usize>) -> Vec<pb::Node> {
    let size = 6 * CHUNK as u64;
    let chunks = vec![ChunkRef::Zero; 6];
    let mut nodes = segment_nodes(size, &chunks, 2).unwrap();
    if let Some(at) = skip {
        nodes.remove(at);
    }
    nodes
}

async fn jobs_queued(ts: &TestServer) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM jobs WHERE kind = 'restore'")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .try_get("n")
        .unwrap()
}

async fn queue_whole(env: &AgentEnv, snapshot: &str, out: &Path) -> Result<String, ApiError> {
    enqueue_restore(
        env.ts().state(),
        request(
            &env.host,
            snapshot,
            vec![b"/".to_vec()],
            out,
            ConflictPolicy::StopIfNotEmpty,
        ),
        "admin",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_of_segments_works_as_files() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let ts = env.ts();
        let original = image_bytes();
        let file = env.work.path().join("source.raw");
        fs::write(&file, &original).unwrap();
        let snapshot = write_image_snapshot(ts, &file, &env.hostname).await;
        sync_repository(ts.state(), &env.repo).await.unwrap();

        let out = env.work.path().join("out");
        let id = enqueue_restore(
            ts.state(),
            request(
                &env.host,
                &snapshot,
                vec![b"/disks/disk".to_vec()],
                &out,
                ConflictPolicy::StopIfNotEmpty,
            ),
            "admin",
        )
        .await
        .expect("queue a restore of the segments");
        let job = env.wait_job(&id).await;

        assert_eq!(job["state"], "succeeded", "[{}] {job}", backend.name());
        let dir = out.join("disks/disk");
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names.len(), 4, "{names:?}");
        let joined: Vec<u8> = names
            .iter()
            .flat_map(|name| fs::read(dir.join(name)).unwrap())
            .collect();
        assert!(joined == original, "the segments differ from the image");
        assert!(!out.join("disk.img").exists());
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_of_a_guest_is_still_refused() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let ts = env.ts();
        let file = env.work.path().join("source.raw");
        fs::write(&file, image_bytes()).unwrap();
        let snapshot = write_image_snapshot(ts, &file, &env.hostname).await;
        sync_repository(ts.state(), &env.repo).await.unwrap();
        let guest = "proxmox-vm/pve1/11111111-1111-4111-8111-111111111111";
        sqlx::query(
            "UPDATE snapshots SET source_type = 'proxmox-vm', source_ref = $1 WHERE id = $2",
        )
        .bind(guest)
        .bind(&snapshot)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();

        for items in [vec![b"/".to_vec()], vec![b"/disks/disk".to_vec()]] {
            let err = enqueue_restore(
                ts.state(),
                request(
                    &env.host,
                    &snapshot,
                    items,
                    &env.work.path().join("out"),
                    ConflictPolicy::StopIfNotEmpty,
                ),
                "admin",
            )
            .await
            .unwrap_err();
            let ApiError::Validation(message) = err else {
                panic!("[{}] {err:?}", backend.name());
            };
            assert!(message.contains("cannot be restored as files"), "{message}");
        }
        assert_eq!(jobs_queued(ts).await, 0);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_refuses_a_damaged_layout() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let ts = env.ts();
        let damaged = raw_image_snapshot(
            ts,
            hole_segments(Some(1)),
            image_claim(None, 6 * CHUNK as u64),
        )
        .await;
        let file = env.work.path().join("source.raw");
        fs::write(&file, image_bytes()).unwrap();
        let good = write_image_snapshot(ts, &file, &env.hostname).await;
        sync_repository(ts.state(), &env.repo).await.unwrap();
        assert_eq!(source_type(ts, &damaged).await, "image");
        let out = env.work.path().join("out");

        for _ in 0..=IMAGE_ENQUEUE_LIMIT {
            let err = queue_whole(&env, &damaged, &out).await.unwrap_err();
            assert!(
                matches!(err, ApiError::Validation(_) | ApiError::Backend(_)),
                "[{}] {err:?}",
                backend.name()
            );
        }
        assert_eq!(jobs_queued(ts).await, 0);

        let id = queue_whole(&env, &good, &out)
            .await
            .expect("the permits are released on the error path");
        let job = env.wait_job(&id).await;
        assert_eq!(job["state"], "succeeded", "{job}");
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_refuses_a_newer_layout() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let ts = env.ts();
        let newer = raw_image_snapshot(
            ts,
            hole_segments(None),
            image_claim(Some("2"), 6 * CHUNK as u64),
        )
        .await;
        sync_repository(ts.state(), &env.repo).await.unwrap();
        assert_eq!(source_type(ts, &newer).await, "image");

        let err = queue_whole(&env, &newer, &env.work.path().join("out"))
            .await
            .unwrap_err();

        let ApiError::Validation(message) = err else {
            panic!("[{}] {err:?}", backend.name());
        };
        assert!(message.contains("newer"), "{message}");
        assert_eq!(jobs_queued(ts).await, 0);
        env.stop().await;
    }
}

/// A running agent and a signed two-chunk image snapshot, synced into the catalog.
async fn small_image(backend: &common::Backend) -> (AgentEnv, String) {
    let env = AgentEnv::start(backend).await;
    let mut data = vec![0u8; 3 * CHUNK];
    data[CHUNK..CHUNK + 4096].fill(0x5a);
    let file = env.work.path().join("small.raw");
    fs::write(&file, data).unwrap();
    let snapshot = write_image_snapshot(env.ts(), &file, &env.hostname).await;
    sync_repository(env.ts().state(), &env.repo).await.unwrap();
    (env, snapshot)
}

fn restore_body(
    env: &AgentEnv,
    snapshot: &str,
    item: &str,
    destination: &Path,
    in_place: bool,
    conflict: &str,
) -> Value {
    json!({
        "snapshot_id": snapshot,
        "items": [data_encoding::BASE64URL_NOPAD.encode(item.as_bytes())],
        "target_host_id": env.host,
        "destination": destination.to_string_lossy(),
        "in_place": in_place,
        "conflict": conflict,
        "restore_owners": false,
    })
}

async fn post_as(env: &AgentEnv, scopes: &[&str], body: &Value) -> (u16, Value) {
    let client = common::bearer_client(&env.ts().issue_token(scopes).await);
    let response = client
        .post(format!("{}/api/v1/restores", env.ts().rest_url()))
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap())
}

async fn finish(env: &AgentEnv, queued: &[Value]) {
    for body in queued {
        let id = body["job_id"].as_str().unwrap();
        let job = env.wait_job(id).await;
        assert_eq!(job["state"], "succeeded", "{job}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_in_place_is_refused() {
    for backend in backends() {
        let (env, snapshot) = small_image(&backend).await;
        let root = Path::new("/");
        for item in ["/", "/disks/disk"] {
            let body = restore_body(&env, &snapshot, item, root, true, "skip_existing");
            let (status, answer) =
                post_as(&env, &["restore:host", "restore:in-place"], &body).await;
            assert_eq!(status, 422, "[{}] {answer}", backend.name());
            let message = answer["message"].as_str().unwrap();
            assert!(
                message.contains("A disk image cannot be restored in place"),
                "{message}"
            );
            let (status, _) = post_as(&env, &["restore:host"], &body).await;
            assert_eq!(status, 403);
        }
        assert_eq!(jobs_queued(env.ts()).await, 0);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_overwrite_needs_the_in_place_scope() {
    for backend in backends() {
        let (env, snapshot) = small_image(&backend).await;
        let out = |name: &str| env.work.path().join(name);
        let host = ["restore:host"];
        let whole = |name: &str, conflict: &str| {
            restore_body(&env, &snapshot, "/", &out(name), false, conflict)
        };

        let (status, answer) = post_as(&env, &host, &whole("a", "overwrite_changed")).await;
        assert_eq!(status, 403, "[{}] {answer}", backend.name());
        assert_eq!(
            answer["message"],
            "The token needs the restore:in-place scope to replace existing files."
        );
        assert_eq!(jobs_queued(env.ts()).await, 0);

        let mut queued = Vec::new();
        for (name, conflict) in [("b", "stop_if_not_empty"), ("c", "skip_existing")] {
            let (status, answer) = post_as(&env, &host, &whole(name, conflict)).await;
            assert_eq!(status, 201, "{conflict}: {answer}");
            queued.push(answer);
        }
        let both = ["restore:host", "restore:in-place"];
        let (status, answer) = post_as(&env, &both, &whole("d", "overwrite_changed")).await;
        assert_eq!(status, 201, "{answer}");
        queued.push(answer);
        let segments = |name: &str, conflict: &str| {
            restore_body(&env, &snapshot, "/disks/disk", &out(name), false, conflict)
        };
        let (status, answer) = post_as(&env, &host, &segments("e", "overwrite_changed")).await;
        assert_eq!(status, 403, "{answer}");
        assert_eq!(
            answer["message"],
            "The token needs the restore:in-place scope to replace existing files."
        );
        let (status, answer) = post_as(&env, &host, &segments("e", "skip_existing")).await;
        assert_eq!(status, 201, "{answer}");
        queued.push(answer);

        finish(&env, &queued).await;
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_restore_session_overwrite_needs_a_recent_password() {
    for backend in backends() {
        let (env, snapshot) = small_image(&backend).await;
        sqlx::query("UPDATE sessions SET authenticated_at = $1")
            .bind(lodestore_server::db::now_ms() - 16 * 60_000)
            .execute(&env.ts().state().db.pool)
            .await
            .unwrap();
        let out = env.work.path().join("out");

        let body = restore_body(&env, &snapshot, "/", &out, false, "overwrite_changed");
        let response = env.api.post("/api/v1/restores", &body).await;
        assert_eq!(response.status(), 403, "[{}]", backend.name());
        let answer: Value = response.json().await.unwrap();
        assert_eq!(answer["code"], "step_up_required");
        assert_eq!(jobs_queued(env.ts()).await, 0);

        let body = restore_body(&env, &snapshot, "/", &out, false, "stop_if_not_empty");
        let response = env.api.post("/api/v1/restores", &body).await;
        assert_eq!(response.status(), 201);
        let answer: Value = response.json().await.unwrap();
        finish(&env, &[answer]).await;
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_download_lists_segments() {
    for backend in backends() {
        let (env, snapshot) = small_image(&backend).await;
        let ts = env.ts();
        let mut reader = reader(ts.state(), &env.repo).await.unwrap();
        let id = parse_hex32(&snapshot).unwrap();
        let selection = Selection::from_paths([b"/".to_vec()]).unwrap();

        let handle = tokio::runtime::Handle::current();
        let names = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            write_archive(
                &handle,
                &mut reader,
                &id,
                &selection,
                ArchiveFormat::Zip,
                &mut out,
            )
            .unwrap();
            let archive = zip::ZipArchive::new(std::io::Cursor::new(out)).unwrap();
            archive
                .file_names()
                .map(|name| name.unwrap().into_owned())
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();

        for segment in ["000000", "000001"] {
            let wanted = format!("disks/disk/{segment}");
            assert!(
                names.iter().any(|n| n.ends_with(&wanted)),
                "[{}] {names:?}",
                backend.name()
            );
        }
        assert!(!names.iter().any(|n| n.ends_with(".img")), "{names:?}");
        env.stop().await;
    }
}

struct Planted {
    size: u64,
    data: BTreeMap<u64, Vec<u8>>,
}

impl ImageSource for Planted {
    fn size(&self) -> u64 {
        self.size
    }

    async fn extents(
        &mut self,
        offset: u64,
        len: u64,
    ) -> Result<Vec<ImageExtent>, lodestore_format::Error> {
        Ok(vec![ImageExtent {
            len,
            zero: !self.data.contains_key(&(offset / CHUNK as u64)),
            dirty: false,
        }])
    }

    async fn read(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, lodestore_format::Error> {
        let from = (offset % CHUNK as u64) as usize;
        Ok(match self.data.get(&(offset / CHUNK as u64)) {
            Some(bytes) => bytes[from..from + len].to_vec(),
            None => vec![0; len],
        })
    }
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((state >> 33) as u8) | 1
        })
        .collect()
}

/// A disk of `chunks` chunks and a last one of 1 MiB; the chunks of `planted` hold data.
fn planted(chunks: u64, at: &[u64]) -> Planted {
    let last = chunks;
    let data = at
        .iter()
        .map(|&index| {
            let len = if index == last { MIB } else { CHUNK };
            (index, noise(index + 1, len))
        })
        .collect();
    Planted {
        size: chunks * CHUNK as u64 + MIB as u64,
        data,
    }
}

const SEGMENT: u64 = lodestore_format::image::SEGMENT_CHUNKS;
const BIG_CHUNKS: u64 = SEGMENT + 6;

/// Two segments, with data on both sides of the border.
fn big_disk() -> Planted {
    planted(
        BIG_CHUNKS,
        &[0, 1, 2, 3, SEGMENT - 1, SEGMENT, SEGMENT + 1, BIG_CHUNKS],
    )
}

fn small_disk() -> Planted {
    planted(3, &[0, 2])
}

static RESTORES: AtomicU64 = AtomicU64::new(0);

/// A running restore job of `host` for `snapshot`, of a guest or of files.
async fn restore_job(env: &VmEnv, host: &Host, snapshot: &str, guest: bool) -> String {
    let id = format!("restore-{}", RESTORES.fetch_add(1, Ordering::Relaxed));
    let record = RestoreRecord {
        started_by_id: None,
        snapshot_id: snapshot.to_string(),
        source_repository_id: env.repo.clone(),
        source_host_id: Some(host.id.clone()),
        source_hostname: "pve1".to_string(),
        items_b64: Vec::new(),
        destination: String::new(),
        in_place: false,
        conflict: "skip".to_string(),
        restore_owners: false,
        started_by: "test".to_string(),
        image: None,
        guest: guest.then(|| GuestRestoreRecord {
            kind: GuestRestoreKind::Vm,
            node: "pve1".to_string(),
            vmid: 100,
            storage: "local-lvm".to_string(),
            replace: false,
            expected: None,
            confirm_other_guest: None,
        }),
        database: None,
        pitr: None,
    };
    sqlx::query(
        "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, restore_json) \
         VALUES ($1, $2, 'manual', 'running', $3, $4, 'restore', $5)",
    )
    .bind(&id)
    .bind(&host.id)
    .bind(RestoreSpec::default().encode_to_vec())
    .bind(now_ms())
    .bind(serde_json::to_string(&record).unwrap())
    .execute(env.pool())
    .await
    .unwrap();
    id
}

/// A VM snapshot of `disks` written by the host of `env`, in the catalog.
async fn vm_snapshot(env: &VmEnv, disks: Vec<(&'static str, Planted)>) -> String {
    let (store, keys) = env.writer_parts().await;
    let mut writer = Writer::connect(&store, keys).await.unwrap();
    let mut outcomes = Vec::new();
    for (name, mut disk) in disks {
        outcomes.push(
            writer
                .vm_disk(
                    name,
                    &mut disk,
                    None,
                    Some(FullReason::NoParent),
                    BackupOptions::default(),
                    &|_| {},
                )
                .await
                .unwrap(),
        );
    }
    let options = BackupOptions {
        agent_id: Some(env.host.id.as_bytes().to_vec()),
        ..BackupOptions::default()
    };
    let outcome = writer
        .backup_vm(vm_backup(VM_A), outcomes, options, &|_| {})
        .await
        .unwrap()
        .commit(&mut writer)
        .await
        .unwrap();
    env.record(&env.host, &Snap::new(VM_A, 1), hex32(&outcome.snapshot_id))
        .await
        .id
}

#[derive(Default)]
struct Planned {
    head: Option<ImagePlanHead>,
    runs: Vec<ImageChunkRun>,
    sizes: Vec<usize>,
    last: Vec<bool>,
}

impl Planned {
    fn locs(&self) -> Vec<ChunkLoc> {
        let first = self.head.as_ref().expect("a head").first_chunk;
        let mut next = first;
        let mut out = Vec::new();
        for run in &self.runs {
            assert_eq!(run.first, next, "runs follow each other");
            assert!(!run.locs.is_empty() && run.locs.len() <= 4096);
            next += run.locs.len() as u64;
            out.extend(run.locs.iter().cloned());
        }
        out
    }

    fn assert_ends_once(&self) {
        assert_eq!(self.last.iter().filter(|last| **last).count(), 1);
        assert_eq!(self.last.last(), Some(&true), "last is on the final batch");
    }
}

async fn plan_as(
    env: &VmEnv,
    host: &Host,
    request: RestoreImagePlanRequest,
) -> Result<Planned, tonic::Status> {
    let mut client = AgentClient::new(channel(&env.ts, &host.paths).await);
    let mut stream = client.restore_image_plan(request).await?.into_inner();
    let mut planned = Planned::default();
    while let Some(batch) = stream.message().await? {
        planned.sizes.push(batch.encoded_len());
        planned.last.push(batch.last);
        match batch.body.expect("a body") {
            PlanBody::Head(head) => {
                assert!(planned.head.replace(head).is_none(), "one head");
                assert!(planned.runs.is_empty(), "the head comes first");
            }
            PlanBody::Run(run) => planned.runs.push(run),
        }
    }
    Ok(planned)
}

fn plan_request(job: &str, disk: &str, first: u64, max: u64) -> RestoreImagePlanRequest {
    RestoreImagePlanRequest {
        job_id: job.to_string(),
        disk: disk.to_string(),
        first_chunk: first,
        max_chunks: max,
    }
}

async fn plan(
    env: &VmEnv,
    job: &str,
    disk: &str,
    first: u64,
    max: u64,
) -> Result<Planned, tonic::Status> {
    plan_as(env, &env.host, plan_request(job, disk, first, max)).await
}

async fn open_reader(env: &VmEnv) -> Reader<lodestore_format::store::Store> {
    let source = open_repository(env.ts.state(), &env.repo).await.unwrap();
    Reader::open(source.store, source.keys, &source.config).unwrap()
}

/// The locations of the data chunks of `table` as the index holds them.
async fn expected_locs(env: &VmEnv, table: &[ChunkRef], size: u64) -> Vec<(ChunkLoc, BlobId)> {
    let mut reader = open_reader(env).await;
    let mut out = Vec::new();
    for (index, chunk) in table.iter().enumerate() {
        let ulen = chunk_len(size, index as u64).unwrap();
        match chunk {
            ChunkRef::Zero => out.push((
                ChunkLoc {
                    ulen,
                    ..Default::default()
                },
                [0; 32],
            )),
            ChunkRef::Data(id) => {
                let probe = pb::Node {
                    content: vec![id.to_vec()],
                    ..Default::default()
                };
                let found = reader.chunk_locations(&probe).await.unwrap().remove(0);
                out.push((
                    ChunkLoc {
                        pack: 0,
                        offset: found.offset,
                        enc_len: found.enc_len,
                        ulen: found.ulen,
                        id: id.to_vec(),
                    },
                    found.pack_id,
                ));
            }
        }
    }
    out
}

async fn refresh(
    env: &VmEnv,
    job: &str,
    packs: Vec<u32>,
) -> Result<Vec<lodestore_proto::agent::v1::PackAccess>, tonic::Status> {
    let mut client = AgentClient::new(channel(&env.ts, &env.host.paths).await);
    let response = client
        .refresh_pack_access(RefreshPackAccessRequest {
            job_id: job.to_string(),
            packs,
        })
        .await?;
    Ok(response.into_inner().packs)
}

fn distinct_packs(locs: &[ChunkLoc]) -> BTreeSet<u32> {
    locs.iter()
        .filter(|loc| !loc.id.is_empty())
        .map(|loc| loc.pack)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_image_plan_stream_equals_layout() {
    for backend in backends() {
        let env = VmEnv::new(&backend).await;
        let snapshot =
            vm_snapshot(&env, vec![("scsi0", big_disk()), ("scsi1", small_disk())]).await;
        let job = restore_job(&env, &env.host, &snapshot, true).await;
        for disk in ["scsi0", "scsi1"] {
            let table = env.chunk_refs(&snapshot, disk).await;
            let planned = plan(&env, &job, disk, 0, 0).await.unwrap();
            planned.assert_ends_once();
            let size = if disk == "scsi0" {
                big_disk().size
            } else {
                small_disk().size
            };
            let head = planned.head.as_ref().unwrap();
            assert_eq!(head.disk, disk);
            assert_eq!(head.size, size);
            assert_eq!(head.chunks, table.len() as u64);
            assert_eq!(head.first_chunk, 0);
            assert!(planned.runs.iter().all(|run| run.first % 4096 == 0));

            let locs = planned.locs();
            let expected = expected_locs(&env, &table, size).await;
            assert_eq!(locs.len(), table.len(), "{disk}");
            let numbers: Vec<u32> = distinct_packs(&locs).into_iter().collect();
            let access = refresh(&env, &job, numbers).await.unwrap();
            let mut reader = open_reader(&env).await;
            for ((got, (want, pack_id)), chunk) in locs.iter().zip(&expected).zip(&table) {
                match chunk {
                    ChunkRef::Zero => assert_eq!(got, want, "a hole"),
                    ChunkRef::Data(id) => {
                        assert_eq!(got.id, id.to_vec());
                        assert_eq!(
                            (got.offset, got.enc_len, got.ulen),
                            (want.offset, want.enc_len, want.ulen)
                        );
                        let issued = access.iter().find(|a| a.pack == got.pack).unwrap();
                        assert_eq!(
                            issued.pack_id,
                            pack_id.to_vec(),
                            "the number opens its pack"
                        );
                        let key = reader.pack_key(pack_id).await.unwrap();
                        assert_eq!(issued.key, key.to_vec());
                    }
                }
            }
        }
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_image_plan_resume() {
    for backend in backends() {
        let env = VmEnv::new(&backend).await;
        let snapshot = vm_snapshot(&env, vec![("scsi0", big_disk())]).await;
        let job = restore_job(&env, &env.host, &snapshot, true).await;
        let chunks = BIG_CHUNKS + 1;
        let full = plan(&env, &job, "scsi0", 0, 0).await.unwrap().locs();
        assert_eq!(full.len() as u64, chunks);
        let cases = [
            (4096 + 100, 1000),
            (SEGMENT - 3, 10),
            (SEGMENT - 3, 0),
            (SEGMENT, 0),
            (SEGMENT, 2),
            (chunks - 1, 5),
            (chunks, 0),
            (chunks, 5),
            (0, 4096),
            (0, 4097),
        ];
        for (first, max) in cases {
            let planned = plan(&env, &job, "scsi0", first, max).await.unwrap();
            planned.assert_ends_once();
            assert_eq!(planned.head.as_ref().unwrap().first_chunk, first);
            let end = if max == 0 {
                chunks
            } else {
                chunks.min(first + max)
            };
            assert_eq!(
                planned.locs(),
                &full[first as usize..end as usize],
                "first {first} max {max}"
            );
            if first < end {
                assert_eq!(planned.runs[0].first, first);
            } else {
                assert!(planned.runs.is_empty());
            }
        }
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_image_plan_numbers_stable() {
    for backend in backends() {
        let env = VmEnv::new(&backend).await;
        let mut first = planted(9, &[0, 1, 2, 3, 4, 5, 6, 7, 9]);
        let mut second = planted(9, &[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        // the same chunks in both disks share their packs
        for index in 0..8 {
            second.data.insert(index, first.data[&index].clone());
        }
        first.data.insert(8, noise(100, CHUNK));
        let snapshot = vm_snapshot(&env, vec![("scsi0", first), ("scsi1", second)]).await;
        let job = restore_job(&env, &env.host, &snapshot, true).await;
        let registry = &env.ts.state().registry;

        let mut pack_of = HashMap::new();
        let mut all = BTreeSet::new();
        for disk in ["scsi0", "scsi1"] {
            let table = env.chunk_refs(&snapshot, disk).await;
            let size = 9 * CHUNK as u64 + MIB as u64;
            let expected = expected_locs(&env, &table, size).await;
            let locs = plan(&env, &job, disk, 0, 0).await.unwrap().locs();
            for (got, (_, pack_id)) in locs.iter().zip(&expected) {
                if got.id.is_empty() {
                    continue;
                }
                let number = *pack_of.entry(*pack_id).or_insert(got.pack);
                assert_eq!(number, got.pack, "one pack, one number");
                all.insert(*pack_id);
            }
        }
        assert!(all.len() >= 2, "the disks hold more than one pack");
        assert_eq!(registry.issued_count(&job), all.len());
        let numbers: BTreeSet<u32> = pack_of.values().copied().collect();
        assert_eq!(numbers.len(), all.len(), "numbers are distinct");

        let again = plan(&env, &job, "scsi0", 5, 0).await.unwrap();
        for loc in again.locs().iter().filter(|loc| !loc.id.is_empty()) {
            assert!(numbers.contains(&loc.pack));
        }
        assert_eq!(registry.issued_count(&job), all.len(), "a resume adds none");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_image_plan_refuses() {
    for backend in backends() {
        let env = VmEnv::new(&backend).await;
        let snapshot = vm_snapshot(&env, vec![("scsi0", small_disk())]).await;
        let files = restore_job(&env, &env.host, &snapshot, false).await;
        let other = env.second_host("pve2", "other-cluster").await;

        let code = |result: Result<Planned, tonic::Status>| result.err().map(|s| s.code());
        assert_eq!(
            code(plan(&env, &files, "scsi0", 0, 0).await),
            Some(Code::PermissionDenied),
            "a restore of files"
        );
        sqlx::query("UPDATE jobs SET state = 'succeeded' WHERE id = $1")
            .bind(&files)
            .execute(env.pool())
            .await
            .unwrap();
        let job = restore_job(&env, &env.host, &snapshot, true).await;
        assert_eq!(
            code(plan_as(&env, &other, plan_request(&job, "scsi0", 0, 0)).await),
            Some(Code::PermissionDenied),
            "another agent"
        );
        assert_eq!(
            code(plan(&env, "no-such-job", "scsi0", 0, 0).await),
            Some(Code::PermissionDenied),
            "no such job"
        );
        assert_eq!(
            code(plan(&env, &job, "scsi7", 0, 0).await),
            Some(Code::FailedPrecondition),
            "a disk the snapshot lacks"
        );
        assert_eq!(
            code(plan(&env, &job, "drive-scsi0", 0, 0).await),
            Some(Code::InvalidArgument),
            "a PVE device name"
        );
        assert_eq!(
            code(plan(&env, &job, "scsi0", 5, 0).await),
            Some(Code::InvalidArgument),
            "past the end"
        );
        assert!(plan(&env, &job, "scsi0", 4, 0).await.is_ok(), "at the end");

        let slot = env.ts.state().registry.claim_plan(&job).unwrap();
        assert_eq!(
            code(plan(&env, &job, "scsi0", 0, 0).await),
            Some(Code::Aborted),
            "a plan of the job runs"
        );
        drop(slot);
        assert!(plan(&env, &job, "scsi0", 0, 0).await.is_ok());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_image_plan_batches_bounded() {
    for backend in backends() {
        let env = VmEnv::new(&backend).await;
        let snapshot = vm_snapshot(&env, vec![("scsi0", big_disk())]).await;
        let job = restore_job(&env, &env.host, &snapshot, true).await;
        let planned = plan(&env, &job, "scsi0", 0, 0).await.unwrap();
        assert!(planned.runs.len() > 16);
        assert!(planned.sizes.iter().all(|&size| size <= BATCH_LIMIT));
        assert!(planned.runs.iter().all(|run| run.locs.len() <= 4096));
        assert!(planned.runs.iter().any(|run| run.locs.len() == 4096));
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_image_plan_many_packs() {
    for backend in backends() {
        let env = VmEnv::new(&backend).await;
        let snapshot = vm_snapshot(&env, vec![("scsi0", small_disk())]).await;
        let job = restore_job(&env, &env.host, &snapshot, true).await;
        let registry = &env.ts.state().registry;
        // a disk of 5000 packs of one chunk each is not writable: packs hold 32 MiB, so the
        // registry takes the packs a plan of such a disk would issue before the plan runs
        let key = Key32::new([7; 32]);
        for i in 0..5000u64 {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&i.to_le_bytes());
            assert_eq!(
                registry.issue_image_pack(&job, id, key.clone()),
                Some(i as u32)
            );
        }
        assert_eq!(registry.issued_count(&job), 5000);

        let planned = plan(&env, &job, "scsi0", 0, 0).await.unwrap();
        planned.assert_ends_once();
        let packs = distinct_packs(&planned.locs());
        assert!(packs.iter().all(|&number| number >= 5000));
        let issued = registry.issued_count(&job);
        assert_eq!(issued, 5000 + packs.len());
        plan(&env, &job, "scsi0", 1, 0).await.unwrap();
        assert_eq!(registry.issued_count(&job), issued, "a resume adds none");

        let last = *packs.iter().next_back().unwrap();
        let access = refresh(&env, &job, vec![last, 4999]).await.unwrap();
        assert_eq!(access.len(), 2);
        assert!(refresh(&env, &job, vec![issued as u32]).await.is_err());
        env.ts.stop().await;
    }
}
