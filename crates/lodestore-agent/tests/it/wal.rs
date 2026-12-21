use crate::common::{TestAgent, local_agent, short_socket_dir};

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use lodestore_agent::config::WalSettings;
use lodestore_agent::db::DbJobs;
use lodestore_agent::jobs::JobHub;
use lodestore_agent::wal::batch::{WaitError, WalBatcher};
use lodestore_agent::wal::spool::{FreeSpace, Pin, PutOutcome, Spool};
use lodestore_agent::wal::{Hooks, PeerCluster, helper, peer};
use lodestore_format::index::parse_hex32;
use lodestore_format::pg_physical::{WalName, walfile_name};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::store::LocalFsStore;
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    AgentMessage, JobCreated, JobFinished, JobFinishedAck, JobForget, JobOutcome,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const SEG: u64 = 1 << 20;
const SYSID: u64 = 7_720_423_136_024_961_062;

fn segment(sysid: u64, tli: u32, segno: u64, size: u64) -> Vec<u8> {
    let mut v = vec![0u8; usize::try_from(size).unwrap()];
    v[0..2].copy_from_slice(&0xD118u16.to_le_bytes());
    v[2..4].copy_from_slice(&2u16.to_le_bytes());
    v[4..8].copy_from_slice(&tli.to_le_bytes());
    v[8..16].copy_from_slice(&(segno * size).to_le_bytes());
    v[24..32].copy_from_slice(&sysid.to_le_bytes());
    v[32..36].copy_from_slice(&u32::try_from(size).unwrap().to_le_bytes());
    v[36..40].copy_from_slice(&8192u32.to_le_bytes());
    for (i, b) in v[40..].iter_mut().enumerate() {
        *b = u8::try_from(i % 251).unwrap();
    }
    v
}

fn seg_name(tli: u32, segno: u64) -> String {
    walfile_name(tli, segno, SEG)
}

fn make_pgdata(root: &Path, sysid: u64) -> PathBuf {
    let data = root.join("pgdata");
    std::fs::create_dir_all(data.join("global")).unwrap();
    std::fs::create_dir_all(data.join("pg_wal")).unwrap();
    std::fs::write(data.join("PG_VERSION"), "18\n").unwrap();
    let mut control = sysid.to_le_bytes().to_vec();
    control.resize(8192, 0);
    std::fs::write(data.join("global/pg_control"), control).unwrap();
    data
}

fn generous() -> FreeSpace {
    Arc::new(|_| Ok((100 << 30, 100 << 30)))
}

fn hooks_for(data: &Path) -> Hooks {
    let data = data.to_path_buf();
    let mut hooks = Hooks::default().with_resolver(move |_pid, uid| peer::resolve_dir(&data, uid));
    hooks.postgres_group = Arc::new(|| Some(0));
    hooks.free_space = generous();
    hooks
}

struct Rig {
    _dir: tempfile::TempDir,
    root: PathBuf,
    pub socket: PathBuf,
    pub data: PathBuf,
    pub spool: Arc<Spool>,
    stop: CancellationToken,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Rig {
    async fn start() -> Rig {
        Rig::start_with(|_| {}).await
    }

    async fn start_with(tune: impl FnOnce(&mut Hooks)) -> Rig {
        let dir = short_socket_dir();
        let data = make_pgdata(dir.path(), SYSID);
        let mut hooks = hooks_for(&data);
        tune(&mut hooks);
        Rig::start_in(dir, data, hooks, 1 << 30).await
    }

    async fn start_in(dir: tempfile::TempDir, data: PathBuf, hooks: Hooks, max: u64) -> Rig {
        let socket = dir.path().join("wal.sock");
        let root = dir.path().join("spool");
        let stop = CancellationToken::new();
        let handle = lodestore_agent::wal::serve_with(
            WalSettings {
                spool_dir: root.clone(),
                spool_max_bytes: max,
            },
            socket.clone(),
            Duration::from_millis(100),
            stop.clone(),
            hooks,
        )
        .unwrap();
        let rig = Rig {
            _dir: dir,
            root,
            socket,
            data,
            spool: handle.spool,
            stop,
        };
        rig.wait_for_socket().await;
        rig
    }

    async fn wait_for_socket(&self) {
        for _ in 0..100 {
            if UnixStream::connect(&self.socket).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the WAL socket did not come up");
    }

    fn cluster_dir(&self) -> PathBuf {
        self.root.join(SYSID.to_string())
    }

    async fn helper(&self, path: &Path, name: &str) -> bool {
        let (socket, path, name) = (self.socket.clone(), path.to_path_buf(), name.to_string());
        let code =
            tokio::task::spawn_blocking(move || helper::run(&socket, path.as_ref(), name.as_ref()))
                .await
                .unwrap();
        is_success(code)
    }

    async fn raw(&self, header: Value, body: Vec<u8>) -> Value {
        let socket = self.socket.clone();
        tokio::task::spawn_blocking(move || raw(&socket, &header, &body))
            .await
            .unwrap()
    }

    async fn put_segment(&self, tli: u32, segno: u64) -> Value {
        let body = segment(SYSID, tli, segno, SEG);
        self.raw(header(&seg_name(tli, segno), body.len()), body)
            .await
    }

    async fn settle(&self, what: &str, done: impl Fn(&Rig) -> bool) {
        for _ in 0..100 {
            if done(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{what} did not happen");
    }
}

fn is_success(code: ExitCode) -> bool {
    format!("{code:?}") == format!("{:?}", ExitCode::SUCCESS)
}

fn header(name: &str, size: usize) -> Value {
    json!({"v": 1, "op": "wal_archive", "name": name, "size": size, "mtime_ms": 1_700_000_000_123i64})
}

fn raw(socket: &Path, header: &Value, body: &[u8]) -> Value {
    let stream = UnixStream::connect(socket).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut write = stream.try_clone().unwrap();
    let _ = write.write_all(format!("{header}\n").as_bytes());
    let _ = write.write_all(body);
    let _ = write.shutdown(std::net::Shutdown::Write);
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

fn code_of(answer: &Value) -> &str {
    assert_eq!(answer["ok"], false, "{answer}");
    answer["code"].as_str().unwrap()
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test]
async fn segment_goes_from_helper_to_spool() {
    let rig = Rig::start().await;
    let name = seg_name(1, 3);
    let body = segment(SYSID, 1, 3, SEG);
    std::fs::write(rig.data.join("pg_wal").join(&name), &body).unwrap();

    assert!(
        rig.helper(&rig.data.join("pg_wal").join(&name), &name)
            .await
    );

    let stored = rig.cluster_dir().join(&name);
    assert_eq!(std::fs::read(&stored).unwrap(), body);
    assert!(listing(&rig.cluster_dir().join(".tmp")).is_empty());
    assert!(rig.cluster_dir().join("cluster.json").is_file());
    let clusters = rig.spool.clusters();
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].sysid, SYSID);
    assert_eq!(clusters[0].seg_size, Some(SEG));
    assert_eq!(clusters[0].data_dir, rig.data);
    let pending = rig.spool.pending(SYSID);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].name, name);
    assert_eq!(pending[0].size, SEG);
    let source = std::fs::metadata(rig.data.join("pg_wal").join(&name)).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        pending[0].mtime_ms,
        source.mtime() * 1000 + source.mtime_nsec() / 1_000_000
    );
}

#[tokio::test]
async fn helper_without_a_socket_fails_and_writes_nothing() {
    let rig = Rig::start().await;
    let name = seg_name(1, 3);
    let path = rig.data.join("pg_wal").join(&name);
    std::fs::write(&path, segment(SYSID, 1, 3, SEG)).unwrap();
    let missing = rig.data.join("nothing.sock");
    let code =
        tokio::task::spawn_blocking(move || helper::run(&missing, path.as_ref(), name.as_ref()))
            .await
            .unwrap();
    assert!(!is_success(code));
    assert!(listing(&rig.cluster_dir()).is_empty());
}

#[tokio::test]
async fn helper_refuses_a_link_and_a_directory() {
    let rig = Rig::start().await;
    let name = seg_name(1, 3);
    let real = rig.data.join("pg_wal").join(&name);
    std::fs::write(&real, segment(SYSID, 1, 3, SEG)).unwrap();
    let link = rig.data.join("pg_wal").join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(!rig.helper(&link, &name).await);
    assert!(!rig.helper(&rig.data.join("pg_wal"), &name).await);
    assert!(rig.spool.pending(SYSID).is_empty());
}

#[tokio::test]
async fn the_answer_comes_after_the_file_is_visible() {
    let rig = Rig::start().await;
    let answer = rig.put_segment(1, 5).await;
    assert_eq!(answer, json!({"ok": true}));
    assert!(rig.cluster_dir().join(seg_name(1, 5)).is_file());
    assert_eq!(rig.spool.pending(SYSID)[0].mtime_ms, 1_700_000_000_123);
    assert!(listing(&rig.cluster_dir().join(".tmp")).is_empty());
}

#[tokio::test]
async fn a_big_segment_streams_through_a_fixed_buffer() {
    let size = 64u64 << 20;
    let rig = Rig::start().await;
    let name = walfile_name(1, 2, size);
    let body = segment(SYSID, 1, 2, size);
    let answer = rig.raw(header(&name, body.len()), body.clone()).await;
    assert_eq!(answer, json!({"ok": true}));
    assert_eq!(std::fs::read(rig.cluster_dir().join(&name)).unwrap(), body);
    assert_eq!(rig.spool.seg_size(SYSID), Some(size));
}

#[tokio::test]
async fn history_and_backup_files_are_taken() {
    let rig = Rig::start().await;
    assert_eq!(rig.put_segment(1, 3).await, json!({"ok": true}));
    let history = b"1\t0/3000000\tno recovery target specified\n".to_vec();
    let answer = rig
        .raw(header("00000002.history", history.len()), history)
        .await;
    assert_eq!(answer, json!({"ok": true}));
    let label = b"START WAL LOCATION: 0/3000028\n".to_vec();
    let name = "000000010000000000000003.00000028.backup";
    assert_eq!(
        rig.raw(header(name, label.len()), label).await,
        json!({"ok": true})
    );
    let names: Vec<_> = rig
        .spool
        .pending(SYSID)
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&name.to_string()));
}

#[test]
fn a_cluster_is_found_without_sql_and_without_trust() {
    let dir = tempfile::tempdir().unwrap();
    let data = make_pgdata(dir.path(), SYSID);
    let uid = rustix::process::geteuid().as_raw();
    let found = peer::resolve_dir(&data, uid).unwrap();
    assert_eq!(found.sysid, SYSID);
    assert_eq!(found.owner_uid, uid);
    assert_eq!(found.data_dir, data);
    {
        use std::os::unix::fs::MetadataExt;
        let st = std::fs::metadata(&data).unwrap();
        assert_eq!((found.dev, found.ino), (st.dev(), st.ino()));
    }
    assert!(peer::resolve_dir(&data, uid.wrapping_add(1)).is_err());

    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&data, &link).unwrap();
    assert!(peer::resolve_dir(&link, uid).is_err());

    std::fs::remove_file(data.join("PG_VERSION")).unwrap();
    assert!(peer::resolve_dir(&data, uid).is_err());
    std::fs::write(data.join("PG_VERSION"), "18\n").unwrap();
    assert!(peer::resolve_dir(&data, uid).is_ok());

    let control = data.join("global/pg_control");
    std::fs::remove_file(&control).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", &control).unwrap();
    assert!(peer::resolve_dir(&data, uid).is_err());
    std::fs::remove_file(&control).unwrap();
    std::fs::write(&control, [0u8; 64]).unwrap();
    assert!(
        peer::resolve_dir(&data, uid).is_err(),
        "a zero sysid is no cluster"
    );
    std::fs::write(&control, [1u8; 4]).unwrap();
    assert!(peer::resolve_dir(&data, uid).is_err(), "too short");
}

#[tokio::test]
async fn nothing_but_a_cluster_of_the_callers_uid_archives() {
    let uid_off = Rig::start_with(|hooks| {
        let dir = tempfile::tempdir().unwrap().keep();
        let data = make_pgdata(&dir, SYSID);
        *hooks = hooks_for(&data)
            .with_resolver(move |_, uid| peer::resolve_dir(&data, uid.wrapping_add(1)));
    })
    .await;
    let body = segment(SYSID, 1, 3, SEG);
    let answer = uid_off.raw(header(&seg_name(1, 3), body.len()), body).await;
    assert_eq!(code_of(&answer), "unknown_cluster");
    assert!(uid_off.spool.pending(SYSID).is_empty());
    assert!(!uid_off.cluster_dir().exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_real_helper_is_found_by_its_working_directory() {
    let dir = short_socket_dir();
    let data = make_pgdata(dir.path(), SYSID);
    let hooks = Hooks {
        postgres_group: Arc::new(|| Some(0)),
        free_space: generous(),
        ..Hooks::default()
    };
    let rig = Rig::start_in(dir, data, hooks, 1 << 30).await;
    let name = seg_name(1, 3);
    std::fs::write(
        rig.data.join("pg_wal").join(&name),
        segment(SYSID, 1, 3, SEG),
    )
    .unwrap();
    let status = tokio::process::Command::new(crate::common::agent_bin())
        .args(["wal-archive", "--socket"])
        .arg(&rig.socket)
        .arg(format!("pg_wal/{name}"))
        .arg(&name)
        .current_dir(&rig.data)
        .status()
        .await
        .unwrap();
    assert!(status.success());
    assert!(rig.cluster_dir().join(&name).is_file());
}

fn peer_cluster(sysid: u64) -> PeerCluster {
    PeerCluster {
        sysid,
        data_dir: PathBuf::from("/var/lib/postgresql/18/main"),
        owner_uid: 0,
        dev: 1,
        ino: 2,
    }
}

async fn put(
    spool: &Spool,
    sysid: u64,
    tli: u32,
    segno: u64,
    body: &[u8],
) -> Result<PutOutcome, String> {
    put_as(spool, &peer_cluster(sysid), tli, segno, body).await
}

async fn put_as(
    spool: &Spool,
    cluster: &PeerCluster,
    tli: u32,
    segno: u64,
    body: &[u8],
) -> Result<PutOutcome, String> {
    let name = WalName::Segment { tli, segno };
    let file = seg_name(tli, segno);
    spool
        .put(
            cluster,
            &name,
            &file,
            body,
            body.len() as u64,
            1_700_000_000_000,
        )
        .await
        .map_err(|r| r.code.to_string())
}

fn open_spool(root: &Path, max: u64) -> Spool {
    Spool::open_with(root, max, generous()).unwrap()
}

#[tokio::test]
async fn a_repeat_is_a_success_and_other_bytes_are_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let spool = open_spool(&dir.path().join("spool"), 1 << 30);
    let body = segment(SYSID, 1, 3, SEG);
    assert_eq!(
        put(&spool, SYSID, 1, 3, &body).await,
        Ok(PutOutcome::Stored)
    );
    assert_eq!(
        put(&spool, SYSID, 1, 3, &body).await,
        Ok(PutOutcome::Duplicate)
    );

    let mut other = body.clone();
    other[SEG as usize - 1] ^= 0xff;
    assert_eq!(
        put(&spool, SYSID, 1, 3, &other).await,
        Err("conflict".into())
    );
    assert_eq!(spool.conflicts(SYSID), (1, Some(seg_name(1, 3))));
    let on_disk = std::fs::read(
        dir.path()
            .join("spool")
            .join(SYSID.to_string())
            .join(seg_name(1, 3)),
    )
    .unwrap();
    assert_eq!(on_disk, body);

    let hash = *blake3::hash(&body).as_bytes();
    spool
        .mark_committed(SYSID, &[(seg_name(1, 3), hash)])
        .unwrap();
    assert!(spool.pending(SYSID).is_empty());
    assert!(spool.is_committed(SYSID, &seg_name(1, 3)));
    assert_eq!(
        put(&spool, SYSID, 1, 3, &body).await,
        Ok(PutOutcome::Duplicate)
    );
    assert!(
        spool.pending(SYSID).is_empty(),
        "a repeat after the commit stores nothing"
    );
    assert_eq!(
        put(&spool, SYSID, 1, 3, &other).await,
        Err("conflict".into())
    );
    assert_eq!(spool.conflicts(SYSID).0, 2);

    let again = open_spool(&dir.path().join("spool"), 1 << 30);
    assert_eq!(again.conflicts(SYSID), (2, Some(seg_name(1, 3))));
    assert!(again.is_committed(SYSID, &seg_name(1, 3)));
}

fn peer_cluster_at(sysid: u64, data_dir: &Path) -> PeerCluster {
    use std::os::unix::fs::MetadataExt;
    let st = std::fs::metadata(data_dir).unwrap();
    PeerCluster {
        sysid,
        data_dir: data_dir.to_path_buf(),
        owner_uid: st.uid(),
        dev: st.dev(),
        ino: st.ino(),
    }
}

#[tokio::test]
async fn a_cluster_is_pinned_to_its_user_and_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let data = make_pgdata(dir.path(), SYSID);
    let ours = peer_cluster_at(SYSID, &data);
    let spool = open_spool(&root, 1 << 30);
    assert_eq!(
        put_as(&spool, &ours, 1, 3, &segment(SYSID, 1, 3, SEG)).await,
        Ok(PutOutcome::Stored)
    );
    let pinned = Pin {
        uid: ours.owner_uid,
        dev: ours.dev,
        ino: ours.ino,
    };
    assert_eq!(spool.pin(SYSID), Some(pinned));
    let spool = open_spool(&root, 1 << 30);
    assert_eq!(spool.pin(SYSID), Some(pinned), "the pin is on disk");

    let elsewhere = dir.path().join("clone");
    let clone = PeerCluster {
        data_dir: elsewhere.clone(),
        ino: ours.ino + 1,
        ..ours.clone()
    };
    let stranger = PeerCluster {
        data_dir: elsewhere.clone(),
        owner_uid: ours.owner_uid.wrapping_add(1),
        ..ours.clone()
    };
    for (who, caller) in [("a clone", &clone), ("another uid", &stranger)] {
        assert_eq!(
            put_as(&spool, caller, 1, 4, &segment(SYSID, 1, 4, SEG)).await,
            Err("cluster_mismatch".into()),
            "{who}"
        );
        assert!(
            !root.join(SYSID.to_string()).join(seg_name(1, 4)).exists(),
            "{who}"
        );
        assert_eq!(spool.clusters()[0].data_dir, data, "{who}");
        assert_eq!(spool.pin(SYSID), Some(pinned), "{who}");
    }

    let renamed = PeerCluster {
        data_dir: elsewhere.clone(),
        ..ours.clone()
    };
    assert_eq!(
        put_as(&spool, &renamed, 1, 4, &segment(SYSID, 1, 4, SEG)).await,
        Ok(PutOutcome::Stored)
    );
    assert_eq!(spool.clusters()[0].data_dir, elsewhere);
    assert_eq!(spool.pin(SYSID), Some(pinned));

    let remounted = PeerCluster {
        dev: ours.dev.wrapping_add(1),
        ..renamed.clone()
    };
    assert_eq!(
        put_as(&spool, &remounted, 1, 5, &segment(SYSID, 1, 5, SEG)).await,
        Ok(PutOutcome::Stored),
        "a reboot or a remount changes the device number"
    );
    let repinned = Pin {
        dev: remounted.dev,
        ..pinned
    };
    assert_eq!(spool.pin(SYSID), Some(repinned));
    let spool = open_spool(&root, 1 << 30);
    assert_eq!(
        spool.pin(SYSID),
        Some(repinned),
        "the new device is on disk"
    );

    let snapshot_clone = PeerCluster {
        data_dir: dir.path().join("snapshot-clone"),
        dev: remounted.dev.wrapping_add(1),
        ..remounted.clone()
    };
    assert_eq!(
        put_as(&spool, &snapshot_clone, 1, 6, &segment(SYSID, 1, 6, SEG)).await,
        Err("cluster_mismatch".into()),
        "a clone made by a filesystem snapshot keeps the inode, but not the device and the path"
    );
    assert_eq!(spool.pin(SYSID), Some(repinned));
}

#[tokio::test]
async fn a_spool_from_before_the_pin_pins_on_the_next_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let data = make_pgdata(dir.path(), SYSID);
    let ours = peer_cluster_at(SYSID, &data);
    let spool = open_spool(&root, 1 << 30);
    assert_eq!(
        put_as(&spool, &ours, 1, 3, &segment(SYSID, 1, 3, SEG)).await,
        Ok(PutOutcome::Stored)
    );
    drop(spool);
    let meta_path = root.join(SYSID.to_string()).join("cluster.json");
    let mut meta: Value = serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta.as_object_mut().unwrap().remove("pin");
    std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

    let spool = open_spool(&root, 1 << 30);
    assert_eq!(spool.pin(SYSID), None);
    assert_eq!(
        put_as(&spool, &ours, 1, 4, &segment(SYSID, 1, 4, SEG)).await,
        Ok(PutOutcome::Stored)
    );
    assert_eq!(
        spool.pin(SYSID),
        Some(Pin {
            uid: ours.owner_uid,
            dev: ours.dev,
            ino: ours.ino,
        })
    );
    let clone = PeerCluster {
        ino: ours.ino + 1,
        ..ours.clone()
    };
    assert_eq!(
        put_as(&spool, &clone, 1, 5, &segment(SYSID, 1, 5, SEG)).await,
        Err("cluster_mismatch".into())
    );
}

fn segment_with(tweak: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut body = segment(SYSID, 1, 4, SEG);
    tweak(&mut body);
    body
}

#[tokio::test]
async fn hostile_input_is_refused_and_leaves_nothing_behind() {
    let rig = Rig::start().await;
    assert_eq!(rig.put_segment(1, 3).await, json!({"ok": true}));

    let name = seg_name(1, 4);
    let size = usize::try_from(SEG).unwrap();
    let good = segment(SYSID, 1, 4, SEG);
    let cases: Vec<(&str, Value, Vec<u8>, &str)> = vec![
        (
            "lower case",
            header(&name.to_lowercase().replace("00000001", "0000000a"), size),
            good.clone(),
            "bad_name",
        ),
        (
            "a path",
            header(&format!("../{name}"), size),
            good.clone(),
            "bad_name",
        ),
        (
            "a directory in the name",
            header(&format!("a/{name}"), size),
            good.clone(),
            "bad_name",
        ),
        ("an empty name", header("", size), good.clone(), "bad_name"),
        (
            "a name with a suffix",
            header(&format!("{name}.tmp"), size),
            good.clone(),
            "bad_name",
        ),
        (
            "another segment size",
            header(&name, size * 2),
            good.clone(),
            "bad_size",
        ),
        (
            "a history over 1 MiB",
            header("00000002.history", (1 << 20) + 1),
            vec![b'1'; 64],
            "bad_size",
        ),
        (
            "an empty history",
            header("00000002.history", 0),
            vec![],
            "bad_size",
        ),
        (
            "a backup file over 64 KiB",
            header("000000010000000000000003.00000028.backup", (64 << 10) + 1),
            vec![b'x'; 64],
            "bad_size",
        ),
        (
            "another cluster",
            header(&name, size),
            segment_with(|b| b[24..32].copy_from_slice(&(SYSID + 1).to_le_bytes())),
            "bad_header",
        ),
        (
            "a later timeline on the page",
            header(&name, size),
            segment_with(|b| b[4..8].copy_from_slice(&2u32.to_le_bytes())),
            "bad_header",
        ),
        (
            "another address",
            header(&name, size),
            segment_with(|b| b[8..16].copy_from_slice(&(5 * SEG).to_le_bytes())),
            "bad_header",
        ),
        (
            "another segment size in the header",
            header(&name, size),
            segment_with(|b| b[32..36].copy_from_slice(&(2 * SEG as u32).to_le_bytes())),
            "bad_header",
        ),
        (
            "a short page header",
            header(&name, size),
            segment_with(|b| b[2..4].copy_from_slice(&0u16.to_le_bytes())),
            "bad_header",
        ),
        (
            "a body that stops short",
            header(&name, size),
            good[..1000].to_vec(),
            "io",
        ),
        (
            "a field of someone's own",
            json!({"v": 1, "op": "wal_archive", "name": name, "size": size, "mtime_ms": 0, "sysid": SYSID}),
            good.clone(),
            "io",
        ),
        (
            "another version",
            json!({"v": 2, "op": "wal_archive", "name": name, "size": size, "mtime_ms": 0}),
            good.clone(),
            "version",
        ),
        (
            "another operation",
            json!({"v": 1, "op": "backup_stdin", "name": name, "size": size, "mtime_ms": 0}),
            good.clone(),
            "version",
        ),
    ];
    let refused = cases.len() as u64;
    for (what, head, body, code) in cases {
        let answer = rig.raw(head, body).await;
        assert_eq!(code_of(&answer), code, "{what}: {answer}");
    }

    assert_eq!(
        listing(&rig.cluster_dir()),
        vec![
            ".tmp".to_string(),
            "000000010000000000000003".to_string(),
            "cluster.json".to_string()
        ]
    );
    assert!(listing(&rig.cluster_dir().join(".tmp")).is_empty());
    let stats = rig.spool.refusals(SYSID);
    assert_eq!(
        stats.total,
        refused - 3,
        "the three refusals before the cluster is read are not counted"
    );
    assert!(stats.last_accept_ms.is_some());
    assert_eq!(stats.last_code.as_deref(), Some("io"));
    assert_eq!(rig.put_segment(1, 4).await, json!({"ok": true}));
}

#[tokio::test]
async fn a_file_that_takes_too_long_is_dropped() {
    let rig = Rig::start_with(|hooks| hooks.body_deadline = Duration::from_millis(300)).await;
    let name = seg_name(1, 3);
    let body = segment(SYSID, 1, 3, SEG);
    let socket = rig.socket.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let stream = UnixStream::connect(&socket).unwrap();
        let mut write = stream.try_clone().unwrap();
        write
            .write_all(format!("{}\n", header(&name, body.len())).as_bytes())
            .unwrap();
        write.write_all(&body[..100_000]).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(code_of(&answer), "io");
    assert!(listing(&rig.cluster_dir().join(".tmp")).is_empty());
    assert!(rig.spool.pending(SYSID).is_empty());
}

#[tokio::test]
async fn the_ninth_connection_is_busy() {
    let rig = Rig::start().await;
    let mut idle = Vec::new();
    for _ in 0..8 {
        idle.push(UnixStream::connect(&rig.socket).unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let socket = rig.socket.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let stream = UnixStream::connect(&socket).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(code_of(&answer), "busy");
    drop(idle);
    rig.settle("a free slot", |rig| {
        UnixStream::connect(&rig.socket)
            .and_then(|mut s| s.write_all(b"\n"))
            .is_ok()
    })
    .await;
}

#[tokio::test]
async fn the_spool_refuses_what_it_cannot_hold() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let spool = open_spool(&root, 3 * SEG);
    for segno in 3..6 {
        let body = segment(SYSID, 1, segno, SEG);
        assert_eq!(
            put(&spool, SYSID, 1, segno, &body).await,
            Ok(PutOutcome::Stored)
        );
    }
    let body = segment(SYSID, 1, 6, SEG);
    assert_eq!(
        put(&spool, SYSID, 1, 6, &body).await,
        Err("spool_full".into())
    );
    assert!(!root.join(SYSID.to_string()).join(seg_name(1, 6)).exists());
    assert_eq!(spool.stats(SYSID).bytes, 3 * SEG);
    assert_eq!(spool.stats(SYSID).limit, 3 * SEG);
    assert!(spool.stats(SYSID).oldest_pending_age_s.is_some());

    let hash = *blake3::hash(&segment(SYSID, 1, 3, SEG)).as_bytes();
    spool
        .mark_committed(SYSID, &[(seg_name(1, 3), hash)])
        .unwrap();
    assert_eq!(spool.stats(SYSID).bytes, 2 * SEG);
    assert_eq!(
        put(&spool, SYSID, 1, 6, &body).await,
        Ok(PutOutcome::Stored)
    );

    for (free, total) in [
        (1u64 << 30, 100u64 << 30),
        (10 << 30, 100 << 30),
        (2 << 30, 8 << 30),
    ] {
        let tight = Spool::open_with(
            &dir.path().join("tight"),
            1 << 40,
            Arc::new(move |_| Ok((free, total))),
        )
        .unwrap();
        let what = format!("{free} free of {total}");
        assert_eq!(
            put(&tight, SYSID, 1, 3, &segment(SYSID, 1, 3, SEG)).await,
            Err("spool_full".into()),
            "{what}"
        );
    }
    let roomy = Spool::open_with(
        &dir.path().join("roomy"),
        1 << 40,
        Arc::new(|_| Ok((13 << 30, 100 << 30))),
    )
    .unwrap();
    assert_eq!(
        put(&roomy, SYSID, 1, 3, &segment(SYSID, 1, 3, SEG)).await,
        Ok(PutOutcome::Stored)
    );
}

fn cluster_dirs(root: &Path) -> Vec<String> {
    listing(root)
        .into_iter()
        .filter(|n| n.parse::<u64>().is_ok())
        .collect()
}

#[tokio::test]
async fn a_refused_header_leaves_no_cluster_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let spool = open_spool(&root, 1 << 30);
    for i in 0..64 {
        let sysid = SYSID + i;
        let wrong = segment(sysid + 1000, 1, 3, SEG);
        assert_eq!(
            put(&spool, sysid, 1, 3, &wrong).await,
            Err("bad_header".into())
        );
    }
    assert_eq!(cluster_dirs(&root), Vec::<String>::new());
    let sysid = SYSID + 64;
    assert_eq!(
        put(&spool, sysid, 1, 3, &segment(sysid, 1, 3, SEG)).await,
        Ok(PutOutcome::Stored)
    );
}

#[tokio::test]
async fn every_cluster_directory_is_loaded_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let spool = open_spool(&root, 1 << 30);
    for i in 0..64 {
        let sysid = SYSID + i;
        assert_eq!(
            put(&spool, sysid, 1, 3, &segment(sysid, 1, 3, SEG)).await,
            Ok(PutOutcome::Stored)
        );
    }
    drop(spool);
    let by_hand = |sysid: u64, archived: bool| {
        let cluster = root.join(sysid.to_string());
        std::fs::create_dir(&cluster).unwrap();
        let meta = json!({"data_dir": "/srv/pg", "seg_size": SEG, "archived": archived});
        std::fs::write(cluster.join("cluster.json"), meta.to_string()).unwrap();
        cluster
    };
    for i in 64..70 {
        let sysid = SYSID + i;
        let cluster = by_hand(sysid, true);
        std::fs::write(cluster.join(seg_name(1, 3)), segment(sysid, 1, 3, SEG)).unwrap();
    }
    let empty = SYSID + 100;
    by_hand(empty, false);
    let unaccepted_file = SYSID + 101;
    std::fs::write(
        by_hand(unaccepted_file, false).join(seg_name(1, 3)),
        segment(unaccepted_file, 1, 3, SEG),
    )
    .unwrap();
    let unaccepted_batch = SYSID + 102;
    let held = by_hand(unaccepted_batch, false).join("inflight");
    std::fs::create_dir(&held).unwrap();
    std::fs::write(held.join("job-1.json"), "{}").unwrap();

    let spool = open_spool(&root, 1 << 30);
    for i in 0..70 {
        assert_eq!(spool.pending(SYSID + i).len(), 1, "cluster {i}");
    }
    assert_eq!(
        spool.clusters().len(),
        70,
        "every archived cluster is known"
    );
    assert!(!root.join(empty.to_string()).exists(), "the empty one goes");
    assert_eq!(spool.pending(unaccepted_file).len(), 1, "a file stays");
    assert!(
        root.join(unaccepted_batch.to_string()).is_dir(),
        "a batch stays"
    );

    let new = SYSID + 200;
    assert_eq!(
        put(&spool, new, 1, 3, &segment(new, 1, 3, SEG)).await,
        Err("spool_full".into())
    );
    assert_eq!(
        put(&spool, SYSID + 69, 1, 4, &segment(SYSID + 69, 1, 4, SEG)).await,
        Ok(PutOutcome::Stored)
    );
}

#[tokio::test]
async fn strangers_in_the_spool_are_a_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let spool = open_spool(&root, 1 << 30);
    let cluster = root.join(SYSID.to_string());
    let body = segment(SYSID, 1, 3, SEG);
    assert_eq!(
        put(&spool, SYSID, 1, 3, &body).await,
        Ok(PutOutcome::Stored)
    );

    let next = segment(SYSID, 1, 4, SEG);
    std::fs::write(cluster.join("evil"), b"x").unwrap();
    assert_eq!(put(&spool, SYSID, 1, 4, &next).await, Err("io".into()));
    std::fs::remove_file(cluster.join("evil")).unwrap();

    std::os::unix::fs::symlink("/etc/hosts", cluster.join(seg_name(1, 9))).unwrap();
    assert_eq!(put(&spool, SYSID, 1, 4, &next).await, Err("io".into()));
    assert!(
        spool.pending(SYSID).is_empty(),
        "a listing refuses what it cannot trust"
    );
    std::fs::remove_file(cluster.join(seg_name(1, 9))).unwrap();

    std::fs::write(cluster.join(".tmp-not"), b"x").unwrap();
    assert_eq!(put(&spool, SYSID, 1, 4, &next).await, Err("io".into()));
    std::fs::remove_file(cluster.join(".tmp-not")).unwrap();
    assert_eq!(
        put(&spool, SYSID, 1, 4, &next).await,
        Ok(PutOutcome::Stored)
    );

    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("42")).unwrap();
    assert_eq!(
        put(&spool, 42, 1, 3, &segment(42, 1, 3, SEG)).await,
        Err("io".into())
    );
    assert!(
        listing(&elsewhere).is_empty(),
        "nothing is written through a link"
    );

    std::fs::remove_dir_all(cluster.join(".tmp")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, cluster.join(".tmp")).unwrap();
    let third = segment(SYSID, 1, 5, SEG);
    assert_eq!(put(&spool, SYSID, 1, 5, &third).await, Err("io".into()));
    assert!(listing(&elsewhere).is_empty());
}

fn journal_lines(root: &Path) -> usize {
    std::fs::read_to_string(root.join(SYSID.to_string()).join("committed.idx"))
        .unwrap()
        .lines()
        .count()
}

async fn commit_many(spool: &Spool, count: u64, batch: u64) {
    for first in (0..count).step_by(usize::try_from(batch).unwrap()) {
        let files: Vec<(String, [u8; 32])> = (first..(first + batch).min(count))
            .map(|i| (seg_name(1, i), [u8::try_from(i % 251).unwrap(); 32]))
            .collect();
        spool.mark_committed(SYSID, &files).unwrap();
    }
}

#[tokio::test]
async fn the_commit_journal_stays_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let spool = open_spool(&root, 1 << 30);
    let first = segment(SYSID, 1, 0, SEG);
    assert_eq!(
        put(&spool, SYSID, 1, 0, &first).await,
        Ok(PutOutcome::Stored)
    );

    commit_many(&spool, 10_000, 100).await;

    assert!(journal_lines(&root) <= 8192, "{}", journal_lines(&root));
    assert!(spool.committed_in_memory(SYSID) <= 4096);
    assert!(spool.is_committed(SYSID, &seg_name(1, 9_999)));
    assert!(!spool.is_committed(SYSID, &seg_name(1, 0)));
    assert!(
        spool.pending(SYSID).is_empty(),
        "the committed file left the spool"
    );
    assert_eq!(
        put(&spool, SYSID, 1, 0, &first).await,
        Ok(PutOutcome::Stored),
        "older than the horizon: a new file"
    );

    let again = open_spool(&root, 1 << 30);
    assert!(again.is_committed(SYSID, &seg_name(1, 9_999)));
    assert!(again.committed_in_memory(SYSID) <= 4096);
}

#[tokio::test]
async fn an_interrupted_journal_rewrite_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let spool = open_spool(&root, 1 << 30);
    let first = segment(SYSID, 1, 0, SEG);
    assert_eq!(
        put(&spool, SYSID, 1, 0, &first).await,
        Ok(PutOutcome::Stored)
    );

    spool.fail_next_journal_rewrites(true);
    commit_many(&spool, 9_000, 100).await;
    assert_eq!(journal_lines(&root), 9_000, "the old journal is whole");
    assert!(spool.committed_in_memory(SYSID) <= 4096);
    assert!(spool.is_committed(SYSID, &seg_name(1, 8_999)));
    assert!(listing(&root.join(SYSID.to_string()).join(".tmp")).is_empty());

    let reopened = open_spool(&root, 1 << 30);
    assert!(reopened.is_committed(SYSID, &seg_name(1, 8_999)));

    spool.fail_next_journal_rewrites(false);
    spool
        .mark_committed(SYSID, &[(seg_name(1, 9_000), [7; 32])])
        .unwrap();
    assert_eq!(journal_lines(&root), 4096);
    assert!(spool.is_committed(SYSID, &seg_name(1, 9_000)));
    let reopened = open_spool(&root, 1 << 30);
    assert!(reopened.is_committed(SYSID, &seg_name(1, 9_000)));
    assert!(reopened.is_committed(SYSID, &seg_name(1, 8_999)));
}

#[tokio::test]
async fn the_agent_remembers_its_clusters_and_their_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("spool");
    let data = make_pgdata(dir.path(), SYSID);
    let spool = open_spool(&root, 1 << 30);
    assert!(spool.clusters().is_empty());
    assert_eq!(spool.refusals(SYSID).total, 0);

    let name = WalName::Segment { tli: 1, segno: 3 };
    let body = segment(SYSID, 1, 3, SEG);
    spool
        .put(
            &peer_cluster_at(SYSID, &data),
            &name,
            &seg_name(1, 3),
            body.as_slice(),
            SEG,
            0,
        )
        .await
        .unwrap();
    spool.note_accept(SYSID);
    spool.note_refusal(SYSID, "spool_full");
    spool.note_refusal(SYSID, "conflict");
    let stats = spool.refusals(SYSID);
    assert_eq!(stats.total, 2);
    assert_eq!(stats.last_code.as_deref(), Some("conflict"));
    assert!(stats.last_refusal_ms.is_some() && stats.last_accept_ms.is_some());

    let again = open_spool(&root, 1 << 30);
    let clusters = again.clusters();
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].sysid, SYSID);
    assert_eq!(clusters[0].data_dir, data);
    assert_eq!(clusters[0].seg_size, Some(SEG));
    assert_eq!(again.pending(SYSID).len(), 1);
    assert_eq!(again.stats(SYSID).bytes, SEG);
}

#[tokio::test]
async fn the_spool_knows_whether_it_shares_a_filesystem_with_pg_wal() {
    let dir = tempfile::tempdir().unwrap();
    let data = make_pgdata(dir.path(), SYSID);
    let spool = open_spool(&dir.path().join("spool"), 1 << 30);
    assert_eq!(spool.same_fs(SYSID), None, "no cluster yet");
    let body = segment(SYSID, 1, 3, SEG);
    spool
        .put(
            &peer_cluster_at(SYSID, &data),
            &WalName::Segment { tli: 1, segno: 3 },
            &seg_name(1, 3),
            body.as_slice(),
            SEG,
            0,
        )
        .await
        .unwrap();
    assert_eq!(spool.same_fs(SYSID), Some(true));

    let moved = dir.path().join("wal-elsewhere");
    std::fs::rename(data.join("pg_wal"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, data.join("pg_wal")).unwrap();
    assert_eq!(spool.same_fs(SYSID), Some(true), "through the link");
    std::fs::remove_file(data.join("pg_wal")).unwrap();
    assert_eq!(spool.same_fs(SYSID), None);
}

#[tokio::test]
async fn the_socket_is_bound_again_when_it_can_be() {
    let dir = short_socket_dir();
    let data = make_pgdata(dir.path(), SYSID);
    let account = Arc::new(AtomicBool::new(false));
    let mut hooks = hooks_for(&data);
    let flag = Arc::clone(&account);
    hooks.postgres_group = Arc::new(move || flag.load(Ordering::Relaxed).then_some(0));
    let socket = dir.path().join("wal.sock");
    let stop = CancellationToken::new();
    let _handle = lodestore_agent::wal::serve_with(
        WalSettings {
            spool_dir: dir.path().join("spool"),
            spool_max_bytes: 1 << 30,
        },
        socket.clone(),
        Duration::from_millis(100),
        stop.clone(),
        hooks,
    )
    .unwrap();

    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(!socket.exists(), "no postgres account, no socket");
    account.store(true, Ordering::Relaxed);
    for _ in 0..40 {
        if UnixStream::connect(&socket).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        UnixStream::connect(&socket).is_ok(),
        "bound after the account appeared"
    );

    std::fs::remove_file(&socket).unwrap();
    for _ in 0..40 {
        if UnixStream::connect(&socket).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        UnixStream::connect(&socket).is_ok(),
        "bound again after the file was removed"
    );
    stop.cancel();
}

#[cfg(target_os = "linux")]
fn account_gid() -> u32 {
    if rustix::process::geteuid().is_root() {
        65534
    } else {
        rustix::process::getegid().as_raw()
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root"]
async fn the_socket_belongs_to_the_group_and_a_foreign_uid_is_refused() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;

    if !rustix::process::geteuid().is_root() {
        return;
    }
    const OTHER: u32 = 65533;
    let dir = short_socket_dir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let data = make_pgdata(dir.path(), SYSID);
    let bin = crate::common::agent_bin_in(dir.path());
    let hooks = Hooks {
        postgres_group: Arc::new(|| Some(OTHER)),
        free_space: generous(),
        ..Hooks::default()
    };
    let rig = Rig::start_in(dir, data, hooks, 1 << 30).await;

    let meta = std::fs::metadata(&rig.socket).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o660);
    assert_eq!((meta.uid(), meta.gid()), (0, OTHER));

    let name = seg_name(1, 3);
    let source = rig.data.join("pg_wal").join(&name);
    std::fs::write(&source, segment(SYSID, 1, 3, SEG)).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o644)).unwrap();
    let run = |data: PathBuf| {
        let mut cmd = std::process::Command::new(&bin);
        cmd.args(["wal-archive", "--socket"])
            .arg(&rig.socket)
            .arg(format!("pg_wal/{name}"))
            .arg(&name)
            .current_dir(data)
            .uid(OTHER)
            .gid(OTHER);
        cmd
    };

    let refused = run(rig.data.clone()).output().unwrap();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("working directory"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(!rig.cluster_dir().exists());

    std::os::unix::fs::chown(&rig.data, Some(OTHER), Some(OTHER)).unwrap();
    let accepted = run(rig.data.clone()).output().unwrap();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(rig.cluster_dir().join(&name).is_file());
}

#[cfg(target_os = "linux")]
mod real_engine {
    use super::*;
    use crate::db_pg::{PgOptions, TempPg};

    struct Listener {
        spool: Arc<Spool>,
        stop: CancellationToken,
    }

    impl Listener {
        fn start(dir: &Path) -> Listener {
            let stop = CancellationToken::new();
            let hooks = Hooks {
                postgres_group: Arc::new(|| Some(account_gid())),
                free_space: generous(),
                ..Hooks::default()
            };
            let handle = lodestore_agent::wal::serve_with(
                WalSettings {
                    spool_dir: dir.join("spool"),
                    spool_max_bytes: 1 << 30,
                },
                dir.join("wal.sock"),
                Duration::from_millis(200),
                stop.clone(),
                hooks,
            )
            .unwrap();
            Listener {
                spool: handle.spool,
                stop,
            }
        }

        async fn stop(self, dir: &Path) {
            self.stop.cancel();
            until("the socket to go", || !dir.join("wal.sock").exists()).await;
        }
    }

    fn open_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = short_socket_dir();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn archiving(dir: &Path, hba: &[&str]) -> PgOptions {
        PgOptions {
            settings: vec![
                "archive_mode=on".to_string(),
                format!(
                    "archive_command={} wal-archive --socket {} %p %f",
                    crate::common::agent_bin_in(dir).display(),
                    dir.join("wal.sock").display()
                ),
            ],
            hba_rules: hba.iter().map(ToString::to_string).collect(),
            ..PgOptions::default()
        }
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..600 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what} did not happen in 60 s");
    }

    fn switch(pg: &TempPg, table: &str) {
        pg.psql(
            "postgres",
            &format!("CREATE TABLE {table} AS SELECT generate_series(1, 1000) AS n"),
        );
        pg.psql("postgres", "SELECT pg_switch_wal()");
    }

    fn failed(pg: &TempPg) -> u64 {
        pg.psql("postgres", "SELECT failed_count FROM pg_stat_archiver")
            .parse()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn archive_command_spools_segments() {
        let dir = open_dir();
        let listener = Listener::start(dir.path());
        let pg = TempPg::start_with(archiving(dir.path(), &[]));
        let sysid: u64 = pg.sysid().parse().unwrap();

        switch(&pg, "first");
        until("a segment in the spool", || {
            !listener.spool.pending(sysid).is_empty()
        })
        .await;

        let pending = listener.spool.pending(sysid);
        assert!(pending.iter().all(|p| p.size == 16 << 20), "{pending:?}");
        let clusters = listener.spool.clusters();
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].sysid, sysid);
        assert_eq!(
            std::fs::canonicalize(&clusters[0].data_dir).unwrap(),
            std::fs::canonicalize(pg.data_dir()).unwrap()
        );
        until("the archiver to count the files", || {
            pg.psql("postgres", "SELECT archived_count FROM pg_stat_archiver") != "0"
        })
        .await;
        assert_eq!(failed(&pg), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn archives_without_sql_login() {
        let dir = open_dir();
        let pg = TempPg::start_with(archiving(dir.path(), &["local all lodestore_agent reject"]));
        let sysid: u64 = pg.sysid().parse().unwrap();
        let first = Listener::start(dir.path());
        until("the socket", || dir.path().join("wal.sock").exists()).await;
        switch(&pg, "one");
        until("the first segment", || {
            !first.spool.pending(sysid).is_empty()
        })
        .await;
        first.stop(dir.path()).await;

        let second = Listener::start(dir.path());
        assert_eq!(
            second.spool.clusters().len(),
            1,
            "the registry survives the restart"
        );
        until("the socket again", || dir.path().join("wal.sock").exists()).await;
        switch(&pg, "two");
        until("the second segment", || {
            second.spool.pending(sysid).len() >= 2
        })
        .await;
        assert_eq!(failed(&pg), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_stopped_listener_keeps_the_wal_in_pg_wal() {
        let dir = open_dir();
        let pg = TempPg::start_with(archiving(dir.path(), &[]));
        let sysid: u64 = pg.sysid().parse().unwrap();
        switch(&pg, "kept");
        until("a failed archive attempt", || failed(&pg) > 0).await;
        assert_eq!(
            pg.psql("postgres", "SELECT count(*) FROM kept"),
            "1000",
            "the server runs on"
        );
        let status = pg.data_dir().join("pg_wal/archive_status");
        let ready = |dir: &Path| {
            listing(dir)
                .into_iter()
                .filter(|n| n.ends_with(".ready"))
                .collect::<Vec<_>>()
        };
        let waiting = ready(&status);
        assert!(!waiting.is_empty());
        for name in &waiting {
            let segment = name.trim_end_matches(".ready");
            assert!(pg.data_dir().join("pg_wal").join(segment).is_file());
        }

        let listener = Listener::start(dir.path());
        until("the kept segment in the spool", || {
            !listener.spool.pending(sysid).is_empty()
        })
        .await;
    }
}

struct Batching {
    dir: tempfile::TempDir,
    agent: TestAgent,
    hub: Arc<JobHub>,
    spool: Arc<Spool>,
    batcher: Arc<WalBatcher>,
    stop: CancellationToken,
    _guard: tokio_util::sync::DropGuard,
    seen: Vec<AgentMessage>,
    read: usize,
}

fn tuned(tune: impl FnOnce(&mut lodestore_agent::db::DbHooks)) -> DbJobs {
    let mut db = DbJobs::system();
    tune(&mut db.hooks);
    db
}

impl Batching {
    async fn start(tune: impl FnOnce(&mut lodestore_agent::db::DbHooks)) -> Batching {
        Batching::start_limited(1 << 30, tune).await
    }

    async fn start_limited(
        max: u64,
        tune: impl FnOnce(&mut lodestore_agent::db::DbHooks),
    ) -> Batching {
        let dir = tempfile::tempdir().unwrap();
        let agent = local_agent(dir.path()).await;
        Batching::open(dir, agent, max, tune)
    }

    fn open(
        dir: tempfile::TempDir,
        agent: TestAgent,
        max: u64,
        tune: impl FnOnce(&mut lodestore_agent::db::DbHooks),
    ) -> Batching {
        let spool = Arc::new(open_spool(&dir.path().join("spool"), max));
        let hub = JobHub::open(&agent.paths, &agent.agent_id).unwrap();
        hub.set_db(tuned(tune));
        let stop = CancellationToken::new();
        let batcher = WalBatcher::spawn(Arc::clone(&hub), Arc::clone(&spool), stop.clone());
        Batching {
            dir,
            agent,
            hub,
            spool,
            batcher,
            _guard: stop.clone().drop_guard(),
            stop,
            seen: Vec::new(),
            read: 0,
        }
    }

    /// The agent is killed and started again over the same directories.
    fn restart(self, tune: impl FnOnce(&mut lodestore_agent::db::DbHooks)) -> Batching {
        self.stop.cancel();
        let Batching {
            dir,
            agent,
            spool,
            hub,
            ..
        } = self;
        drop((spool, hub));
        Batching::open(dir, agent, 1 << 30, tune)
    }

    async fn next<T>(&mut self, what: &str, pick: impl Fn(&AgentMessage) -> Option<T>) -> T {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            self.seen.extend(self.hub.outbound());
            while self.read < self.seen.len() {
                let at = self.read;
                self.read += 1;
                if let Some(found) = pick(&self.seen[at]) {
                    return found;
                }
            }
            assert!(tokio::time::Instant::now() < deadline, "no {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn created(&mut self) -> JobCreated {
        self.next("JobCreated", |m| match &m.body {
            Some(AgentBody::JobCreated(c)) => Some(c.clone()),
            _ => None,
        })
        .await
    }

    async fn finished(&mut self) -> JobFinished {
        self.next("JobFinished", |m| match &m.body {
            Some(AgentBody::JobFinished(f)) => Some(f.clone()),
            _ => None,
        })
        .await
    }

    fn ack(&self, job: &str) {
        self.hub.handle(ServerBody::JobFinishedAck(JobFinishedAck {
            job_id: job.to_string(),
        }));
    }

    fn forget(&self, job: &str, reason: &str) {
        self.hub.handle(ServerBody::JobForget(JobForget {
            job_id: job.to_string(),
            reason: reason.to_string(),
        }));
    }

    async fn put_all(&self, segnos: std::ops::Range<u64>) {
        for segno in segnos {
            let body = segment(SYSID, 1, segno, SEG);
            assert_eq!(
                put(&self.spool, SYSID, 1, segno, &body).await,
                Ok(PutOutcome::Stored)
            );
        }
    }

    fn pending(&self) -> Vec<String> {
        self.spool
            .pending(SYSID)
            .into_iter()
            .map(|p| p.name)
            .collect()
    }

    fn cluster(&self) -> PathBuf {
        self.dir.path().join("spool").join(SYSID.to_string())
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(self.cluster().join("committed.idx")).unwrap_or_default()
    }

    fn inflight(&self) -> Vec<String> {
        listing(&self.cluster().join("inflight"))
    }

    async fn reader(&self) -> Reader<LocalFsStore> {
        let store = LocalFsStore::new(self.agent.repo_root.clone());
        let repo = Repository::open(&store, self.agent.password.as_bytes())
            .await
            .unwrap();
        Reader::open(store, repo.read_keys().duplicate(), repo.config()).unwrap()
    }
}

async fn settle<F: FnMut() -> bool>(what: &str, mut done: F) {
    for _ in 0..600 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never saw {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_commits_spooled_segments() {
    let mut rig = Batching::start(|h| h.wal_batch_age = Some(Duration::from_secs(1))).await;
    rig.put_all(1..4).await;
    let wanted: Vec<Vec<u8>> = (1..4).map(|n| segment(SYSID, 1, n, SEG)).collect();

    let created = rig.created().await;
    let spec = created.spec.clone().unwrap();
    assert_eq!(
        spec.instance.as_ref().map(|i| i.key.as_str()),
        Some(format!("postgres-wal/{SYSID}").as_str())
    );
    let selector = spec.source.unwrap();
    assert_eq!(
        (selector.r#type.as_str(), selector.mode.as_str()),
        ("postgres", "physical")
    );
    assert!(spec.stdin_name.is_empty() && spec.tags.is_empty() && spec.policy_name.is_empty());

    let finished = rig.finished().await;
    assert_eq!(finished.job_id, created.job_id);
    assert_eq!(
        finished.outcome,
        JobOutcome::Succeeded as i32,
        "{finished:?}"
    );
    assert_eq!(
        rig.pending().len(),
        3,
        "the files stay until the server answers"
    );
    assert_eq!(rig.inflight().len(), 1);
    assert_eq!(rig.journal(), "");

    let id = parse_hex32(&finished.snapshot_id).unwrap();
    let mut reader = rig.reader().await;
    let manifest = reader.snapshot(&id).await.unwrap();
    assert!(manifest.tags.is_empty(), "{:?}", manifest.tags);
    let source = manifest.source.unwrap();
    assert_eq!(source.key, format!("postgres-wal/{SYSID}"));
    let top = reader.list_dir(&id, b"/").await.unwrap();
    assert_eq!(
        top.iter().map(|n| n.name.clone()).collect::<Vec<_>>(),
        [b"wal".to_vec()]
    );
    let files = reader.list_dir(&id, b"/wal").await.unwrap();
    assert_eq!(files.len(), 3);
    for (node, want) in files.iter().zip(&wanted) {
        let mut got = Vec::new();
        let path = [b"/wal/".as_slice(), &node.name].concat();
        reader.dump_file(&id, &path, &mut got).await.unwrap();
        assert_eq!(&got, want);
        assert!(node.xattrs.is_empty() && node.sparse_extents.is_empty());
    }

    rig.ack(&created.job_id);
    settle("the spool emptied", || rig.pending().is_empty()).await;
    assert!(rig.inflight().is_empty());
    assert_eq!(rig.journal().lines().count(), 3);
    for n in 1..4 {
        assert!(rig.spool.is_committed(SYSID, &seg_name(1, n)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_refused_keeps_spool() {
    let mut rig = Batching::start(|h| {
        h.wal_batch_age = Some(Duration::from_secs(1));
        h.wal_min_interval = Some(Duration::from_millis(100));
        h.wal_backoff = Some(Duration::from_millis(200));
    })
    .await;
    rig.put_all(1..3).await;
    let first = rig.created().await;
    let finished = rig.finished().await;
    assert_eq!(finished.outcome, JobOutcome::Succeeded as i32);
    let before = rig.pending();
    let journal = rig.journal();

    rig.forget(&first.job_id, "wal_not_linked");
    assert_eq!(rig.pending(), before);
    assert_eq!(rig.journal(), journal, "the journal did not change");
    assert!(rig.inflight().is_empty());
    assert!(rig.batcher.backoff(SYSID).is_some());

    let second = rig.created().await;
    assert_ne!(second.job_id, first.job_id);
    settle("the batch on record", || rig.inflight().len() == 1).await;
    let records = rig.spool.load_inflight(SYSID).unwrap();
    assert_eq!(
        records[0].names, before,
        "the same files go in the next batch"
    );
    let again = rig.finished().await;
    assert_eq!(again.job_id, second.job_id);
    rig.ack(&second.job_id);
    settle("the spool emptied", || rig.pending().is_empty()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_waits_grow_for_refusals_and_not_for_rate_limits() {
    let mut rig = Batching::start(|h| {
        h.wal_batch_age = Some(Duration::from_secs(1));
        h.wal_min_interval = Some(Duration::from_millis(100));
        h.wal_backoff = Some(Duration::from_millis(400));
    })
    .await;
    rig.put_all(1..3).await;
    let answered = |rig: &Batching, job: &str, reason: &str| rig.forget(job, reason);

    let first = rig.created().await;
    rig.finished().await;
    answered(&rig, &first.job_id, "wal_no_physical_policy");
    assert_eq!(rig.batcher.backoff(SYSID), Some(Duration::from_millis(400)));
    let told = std::time::Instant::now();
    let second = rig.created().await;
    assert!(
        told.elapsed() >= Duration::from_millis(350),
        "{:?}",
        told.elapsed()
    );

    rig.finished().await;
    answered(&rig, &second.job_id, "wal_rate_limited");
    assert_eq!(
        rig.batcher.backoff(SYSID),
        Some(Duration::from_millis(400)),
        "a rate limit does not lengthen the wait"
    );
    let third = rig.created().await;

    rig.finished().await;
    answered(&rig, &third.job_id, "wal_unknown_cluster");
    assert_eq!(rig.batcher.backoff(SYSID), Some(Duration::from_millis(800)));
    let fourth = rig.created().await;

    rig.finished().await;
    rig.ack(&fourth.job_id);
    settle("the spool emptied", || rig.pending().is_empty()).await;
    assert_eq!(
        rig.batcher.backoff(SYSID),
        None,
        "a batch that went through resets the wait"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_rate_stays_bounded_while_wal_pours_in() {
    let mut rig = Batching::start(|h| {
        h.wal_batch_age = Some(Duration::from_secs(1));
        h.wal_min_interval = Some(Duration::from_secs(1));
    })
    .await;
    let total = 100u64;
    let feeder = {
        let spool = Arc::clone(&rig.spool);
        tokio::spawn(async move {
            for segno in 1..=total {
                let body = segment(SYSID, 1, segno, SEG);
                assert_eq!(
                    put(&spool, SYSID, 1, segno, &body).await,
                    Ok(PutOutcome::Stored)
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    let mut stamps = Vec::new();
    let mut sizes = Vec::new();
    let mut forgotten = 0;
    let started = std::time::Instant::now();
    while rig.journal().lines().count() < usize::try_from(total).unwrap() {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the spool never drained"
        );
        rig.seen.extend(rig.hub.outbound());
        let mut acks = Vec::new();
        for m in &rig.seen[rig.read..] {
            match &m.body {
                Some(AgentBody::JobCreated(_)) => stamps.push(std::time::Instant::now()),
                Some(AgentBody::JobFinished(f)) => acks.push(f.job_id.clone()),
                Some(AgentBody::JobRejected(_)) => forgotten += 1,
                _ => {}
            }
        }
        rig.read = rig.seen.len();
        for job in acks {
            sizes.push(
                rig.spool
                    .load_inflight(SYSID)
                    .unwrap()
                    .iter()
                    .map(|r| r.names.len())
                    .sum::<usize>(),
            );
            rig.ack(&job);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    feeder.await.unwrap();
    assert_eq!(forgotten, 0);
    assert!(
        stamps.len() <= 12,
        "{} batches in ~5 s at one per second",
        stamps.len()
    );
    assert!(stamps.len() >= 2, "the batches were not cut at all");
    for pair in stamps.windows(2) {
        assert!(
            pair[1].duration_since(pair[0]) >= Duration::from_millis(900),
            "two batches {:?} apart",
            pair[1].duration_since(pair[0])
        );
    }
    assert!(sizes.iter().all(|n| *n <= 256));
    assert!(rig.pending().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_survives_a_restart_between_finished_and_ack() {
    let mut rig = Batching::start(|h| h.wal_batch_age = Some(Duration::from_secs(1))).await;
    rig.put_all(1..3).await;
    let created = rig.created().await;
    rig.finished().await;
    assert_eq!(rig.pending().len(), 2);

    let mut rig = rig.restart(|h| h.wal_batch_age = Some(Duration::from_secs(1)));
    assert_eq!(rig.pending().len(), 2, "a restart drops nothing");
    let reports = rig.hub.session_reset();
    assert!(
        reports
            .iter()
            .any(|r| r.job_id == created.job_id && r.finished.is_some())
    );
    let again = rig.finished().await;
    assert_eq!(
        again.job_id, created.job_id,
        "the existing synchronisation sends it again"
    );
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        rig.seen.iter().all(
            |m| !matches!(&m.body, Some(AgentBody::JobCreated(c)) if c.job_id != created.job_id)
        ),
        "no second batch while the first is unanswered"
    );

    rig.ack(&created.job_id);
    settle("the spool emptied", || rig.pending().is_empty()).await;
    assert!(rig.inflight().is_empty());
    assert_eq!(rig.journal().lines().count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_restart_after_the_journal_drops_only_what_it_confirms() {
    let rig = Batching::start(|h| h.wal_batch_age = Some(Duration::from_secs(3600))).await;
    rig.put_all(1..4).await;
    let names: Vec<String> = (1..4).map(|n| seg_name(1, n)).collect();
    let digest = |n: u64| blake3::hash(&segment(SYSID, 1, n, SEG));
    let record = lodestore_agent::wal::spool::Inflight {
        job_id: "gone-job".into(),
        names: names.clone(),
        digests: Some(
            names
                .iter()
                .zip(1u64..)
                .map(|(name, n)| (name.clone(), digest(n).to_hex().to_string()))
                .collect(),
        ),
    };
    rig.spool.save_inflight(SYSID, &record).unwrap();
    let journal = format!(
        "{} {}\n{} {}\n",
        names[0],
        digest(1).to_hex(),
        names[1],
        digest(3).to_hex()
    );
    std::fs::write(rig.cluster().join("committed.idx"), journal).unwrap();

    let rig = rig.restart(|h| h.wal_batch_age = Some(Duration::from_secs(3600)));
    assert_eq!(
        rig.pending(),
        [names[1].clone(), names[2].clone()],
        "the journal confirms the first file only: the second has other bytes there, the third is not in it"
    );
    assert!(rig.inflight().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_a_full_spool_refuses_until_the_ack_frees_it() {
    let mut rig = Batching::start_limited((3 << 20) + 1024, |h| {
        h.wal_batch_age = Some(Duration::from_secs(1));
    })
    .await;
    rig.put_all(1..4).await;
    let fourth = segment(SYSID, 1, 4, SEG);
    assert_eq!(
        put(&rig.spool, SYSID, 1, 4, &fourth).await,
        Err("spool_full".to_string())
    );
    let created = rig.created().await;
    rig.finished().await;
    assert_eq!(
        put(&rig.spool, SYSID, 1, 4, &fourth).await,
        Err("spool_full".to_string()),
        "an unanswered batch holds its room"
    );
    rig.ack(&created.job_id);
    settle("the room", || rig.pending().is_empty()).await;
    assert_eq!(
        put(&rig.spool, SYSID, 1, 4, &fourth).await,
        Ok(PutOutcome::Stored)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_flush_now_cuts_a_batch_and_wait_committed_sees_the_answer() {
    let mut rig = Batching::start(|h| h.wal_batch_age = Some(Duration::from_secs(3600))).await;
    rig.put_all(1..3).await;
    let names = vec![seg_name(1, 1), seg_name(1, 2)];
    let stop = lodestore_agent::jobs::StopFlag::watch(
        Arc::default(),
        lodestore_format::writer::Deadline::starting_now(Duration::from_secs(600)),
    );

    let early = Instant::now() + Duration::from_millis(300);
    assert_eq!(
        rig.batcher
            .wait_committed(SYSID, &names, early, &stop)
            .await,
        Err(WaitError::Deadline)
    );

    rig.batcher.flush_now(SYSID);
    let created = rig.created().await;
    rig.finished().await;
    let waiter = {
        let (batcher, names) = (Arc::clone(&rig.batcher), names.clone());
        tokio::spawn(async move {
            let stop = lodestore_agent::jobs::StopFlag::watch(
                Arc::default(),
                lodestore_format::writer::Deadline::starting_now(Duration::from_secs(600)),
            );
            batcher
                .wait_committed(
                    SYSID,
                    &names,
                    Instant::now() + Duration::from_secs(30),
                    &stop,
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !waiter.is_finished(),
        "nothing is archived before the answer"
    );
    rig.ack(&created.job_id);
    assert_eq!(waiter.await.unwrap(), Ok(()));

    let cancelled: Arc<std::sync::atomic::AtomicBool> = Arc::default();
    let stop = lodestore_agent::jobs::StopFlag::watch(
        Arc::clone(&cancelled),
        lodestore_format::writer::Deadline::starting_now(Duration::from_secs(600)),
    );
    cancelled.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        rig.batcher
            .wait_committed(
                SYSID,
                &[seg_name(1, 9)],
                Instant::now() + Duration::from_secs(30),
                &stop
            )
            .await,
        Err(WaitError::Stopped)
    );
}
