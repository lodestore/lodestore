use crate::common::short_socket_dir;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lodestore_agent::config::WalSettings;
use lodestore_agent::wal::spool::{FreeSpace, PutOutcome, Spool};
use lodestore_agent::wal::{Hooks, PeerCluster, helper, peer};
use lodestore_format::pg_physical::{WalName, walfile_name};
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
    assert_eq!(pending[0].mtime_ms, source.mtime() * 1000 + source.mtime_nsec() / 1_000_000);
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
    let mut hooks = Hooks::default();
    hooks.postgres_group = Arc::new(|| Some(0));
    hooks.free_space = generous();
    let rig = Rig::start_in(dir, data, hooks, 1 << 30).await;
    let name = seg_name(1, 3);
    std::fs::write(
        rig.data.join("pg_wal").join(&name),
        segment(SYSID, 1, 3, SEG),
    )
    .unwrap();
    let status = tokio::process::Command::new(env!("CARGO_BIN_EXE_lodestore-agent"))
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
    }
}

async fn put(
    spool: &Spool,
    sysid: u64,
    tli: u32,
    segno: u64,
    body: &[u8],
) -> Result<PutOutcome, String> {
    let name = WalName::Segment { tli, segno };
    let file = seg_name(tli, segno);
    spool
        .put(
            &peer_cluster(sysid),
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
