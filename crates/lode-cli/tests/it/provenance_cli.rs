use crate::common;

use std::path::{Path, PathBuf};

use common::{PASSWORD, assert_trees_equal, init_repo, lode, make_tree, restored_path, stdout_of};
use lodestore_format::attest::{ensure_upgraded, put_attestation, seal_provenance};
use lodestore_format::crypto::{BlobId, Entropy};
use lodestore_format::index::parse_hex32;
use lodestore_format::pb;
use lodestore_format::repo::Repository;
use lodestore_format::source::{self, Meta, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::{BackupOptions, Writer};

const YEAR_9999: i64 = 253_370_764_800;

fn backup(repo: &Path, src: &Path) -> BlobId {
    let saved = stdout_of(lode(repo).arg("backup").arg(src));
    let id = saved
        .strip_prefix("snapshot ")
        .and_then(|s| s.split_whitespace().next())
        .expect("backup prints the snapshot id");
    parse_hex32(id).unwrap()
}

fn record(id: BlobId, host: &str, job: &str) -> pb::ProvenanceRecord {
    pb::ProvenanceRecord {
        snapshot_id: id.to_vec(),
        host_id: host.into(),
        hostname: "h".into(),
        job_id: job.into(),
        verified_at: Some(pb::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        source: None,
    }
}

/// Upgrades the repository and signs `records` the way the server would.
async fn sign(repo: &Path, records: &[pb::ProvenanceRecord]) {
    let store = LocalFsStore::new(repo.to_path_buf());
    let repository = Repository::open(&store, PASSWORD.as_bytes()).await.unwrap();
    let keys = repository.read_keys();
    ensure_upgraded(&store, keys, &mut Entropy::os())
        .await
        .unwrap();
    let sealed = records
        .iter()
        .map(|r| seal_provenance(keys, r, &mut Entropy::os()).unwrap())
        .collect();
    put_attestation(&store, keys, &[], &[], sealed, &mut Entropy::os())
        .await
        .unwrap();
}

/// A snapshot written with the writer keys every backing-up host holds.
async fn plant_forged(repo: &Path, src: &Path) -> BlobId {
    let store = LocalFsStore::new(repo.to_path_buf());
    let repository = Repository::open(&store, PASSWORD.as_bytes()).await.unwrap();
    let keys = repository.read_keys().write_keys(repository.config_hash());
    let mut writer = Writer::new(&store, keys, repository.config())
        .await
        .unwrap();
    let options = BackupOptions {
        time: Some(pb::Timestamp {
            seconds: YEAR_9999,
            nanos: 0,
        }),
        ..Default::default()
    };
    writer
        .backup(&[src.to_path_buf()], options, &|_| {})
        .await
        .unwrap()
        .snapshot_id
}

struct Fx {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    src: PathBuf,
    forged_src: PathBuf,
    target: PathBuf,
}

fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let (repo, src, forged_src) = (root.join("repo"), root.join("src"), root.join("forged"));
    std::fs::create_dir(&src).unwrap();
    make_tree(&src);
    std::fs::create_dir(&forged_src).unwrap();
    std::fs::write(forged_src.join("evil"), b"forged").unwrap();
    init_repo(&repo);
    Fx {
        target: root.join("out"),
        _tmp: tmp,
        repo,
        src,
        forged_src,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_latest_strict_skips_forged_and_warns() {
    let fx = fixture();
    let honest = backup(&fx.repo, &fx.src);
    sign(&fx.repo, &[record(honest, "host", "job")]).await;
    plant_forged(&fx.repo, &fx.forged_src).await;

    let listed = lode(&fx.repo)
        .args(["ls", "latest"])
        .assert()
        .success()
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&listed.stderr);
    assert!(stderr.contains("claim a time in the future"), "{stderr}");
    assert!(stderr.contains("unsigned snapshot"), "{stderr}");
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("evil"));

    lode(&fx.repo)
        .args(["restore", "latest", "--target"])
        .arg(&fx.target)
        .assert()
        .success();
    assert_trees_equal(&fx.src, &restored_path(&fx.target, &fx.src));
    assert!(!restored_path(&fx.target, &fx.forged_src).exists());
}

#[test]
fn cli_latest_legacy_warns_on_v1_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../lodestore-format/tests/fixtures/v1");
    let repo = tmp.path().join("repo");
    copy_dir(&fixtures.join("repo"), &repo);
    let password = std::fs::read_to_string(fixtures.join("PASSWORD")).unwrap();

    let out = assert_cmd::Command::cargo_bin("lode")
        .unwrap()
        .env("LODE_PASSWORD", password.trim_end())
        .env_remove("LODE_PASSWORD_FILE")
        .arg("-r")
        .arg(&repo)
        .args(["ls", "latest"])
        .assert()
        .success()
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no server signatures yet"), "{stderr}");
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn snapshots_json(cmd: &mut assert_cmd::Command) -> Vec<serde_json::Value> {
    let out = stdout_of(cmd.args(["snapshots", "--json"]));
    let doc: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    doc["snapshots"].as_array().unwrap().clone()
}

fn short(id: BlobId) -> String {
    lodestore_format::index::hex32(&id)[..8].to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_snapshots_json_reports_verified_by() {
    let fx = fixture();
    let second_src = fx.src.with_file_name("second");
    std::fs::create_dir(&second_src).unwrap();
    std::fs::write(second_src.join("f"), b"second").unwrap();
    let server = backup(&fx.repo, &fx.src);
    let owner = backup(&fx.repo, &second_src);
    sign(
        &fx.repo,
        &[record(server, "host", "job"), record(owner, "", "")],
    )
    .await;
    let forged = plant_forged(&fx.repo, &fx.forged_src).await;

    let listed = snapshots_json(&mut lode(&fx.repo));
    let of = |id: BlobId| {
        let id = lodestore_format::index::hex32(&id);
        let snap = listed.iter().find(|s| s["id"] == id.as_str()).unwrap();
        snap["verified_by"].as_str().map(str::to_owned)
    };
    assert_eq!(of(server).as_deref(), Some("server"));
    assert_eq!(of(owner).as_deref(), Some("owner"));
    assert_eq!(of(forged), None);

    let text = stdout_of(lode(&fx.repo).arg("snapshots"));
    let line = |id: BlobId| {
        let short = short(id);
        text.lines()
            .find(|l| l.starts_with(&short))
            .unwrap()
            .to_owned()
    };
    assert!(line(forged).ends_with("  unverified"), "{text}");
    assert!(line(owner).ends_with("  owner"), "{text}");
    let server_line = line(server);
    assert!(!server_line.contains("unverified") && !server_line.ends_with("owner"));
}

#[test]
fn cli_snapshots_legacy_repo_has_no_verified_by() {
    let tmp = tempfile::tempdir().unwrap();
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../lodestore-format/tests/fixtures/v1");
    let repo = tmp.path().join("repo");
    copy_dir(&fixtures.join("repo"), &repo);
    let password = std::fs::read_to_string(fixtures.join("PASSWORD")).unwrap();
    let cmd = || {
        let mut cmd = assert_cmd::Command::cargo_bin("lode").unwrap();
        cmd.env("LODE_PASSWORD", password.trim_end())
            .env_remove("LODE_PASSWORD_FILE")
            .arg("-r")
            .arg(&repo);
        cmd
    };
    let snaps = snapshots_json(&mut cmd());
    assert!(!snaps.is_empty());
    assert!(snaps.iter().all(|s| s["verified_by"].is_null()));
    let text = stdout_of(cmd().arg("snapshots"));
    assert!(
        !text.contains("unverified") && !text.contains("owner"),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_latest_without_signed_snapshot_asks_for_id() {
    let fx = fixture();
    backup(&fx.repo, &fx.src);
    sign(&fx.repo, &[]).await;

    let latest = lode(&fx.repo)
        .args(["restore", "latest", "--target"])
        .arg(&fx.target)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&latest.get_output().stderr).into_owned();
    assert!(stderr.contains("Name one by id"), "{stderr}");
    let unknown = lode(&fx.repo)
        .args(["restore", "00000000", "--target"])
        .arg(&fx.target)
        .assert()
        .failure();
    assert_eq!(
        latest.get_output().status.code(),
        unknown.get_output().status.code()
    );
    assert!(!fx.target.exists());
}

fn upgrade_marks(repo: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(common::cache_dir_of(repo).join("lode"))
        .unwrap()
        .map(|e| e.unwrap().path().join("upgraded"))
        .filter(|p| p.is_file())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_latest_refuses_when_attestations_vanish() {
    let fx = fixture();
    let honest = backup(&fx.repo, &fx.src);
    sign(&fx.repo, &[record(honest, "host", "job")]).await;

    lode(&fx.repo)
        .args(["restore", "latest", "--target"])
        .arg(&fx.target)
        .assert()
        .success();
    assert_trees_equal(&fx.src, &restored_path(&fx.target, &fx.src));
    assert_eq!(upgrade_marks(&fx.repo).len(), 1, "no upgrade mark");

    for entry in std::fs::read_dir(fx.repo.join("locks")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("attest-"))
        {
            std::fs::remove_file(path).unwrap();
        }
    }

    let t2 = fx.target.with_file_name("out2");
    let refused = lode(&fx.repo)
        .args(["restore", "latest", "--target"])
        .arg(&t2)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    assert!(stderr.contains("may have been deleted"), "{stderr}");
    assert!(!t2.exists());
    let unknown = lode(&fx.repo)
        .args(["restore", "00000000", "--target"])
        .arg(fx.target.with_file_name("out3"))
        .assert()
        .failure();
    assert_eq!(
        refused.get_output().status.code(),
        unknown.get_output().status.code()
    );

    let legacy = lode(&fx.repo)
        .env("XDG_CACHE_HOME", fx.target.with_file_name("fresh-cache"))
        .args(["restore", "latest", "--target"])
        .arg(fx.target.with_file_name("out4"))
        .assert()
        .success();
    let stderr = String::from_utf8_lossy(&legacy.get_output().stderr).into_owned();
    assert!(stderr.contains("no server signatures yet"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_strict_backup_sets_upgrade_mark() {
    let fx = fixture();
    sign(&fx.repo, &[]).await;
    backup(&fx.repo, &fx.src);
    assert_eq!(upgrade_marks(&fx.repo).len(), 1, "no upgrade mark");
}

fn repo_files(dir: &Path) -> std::collections::BTreeSet<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(repo_files(&path));
        } else {
            out.insert(path);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_backup_refuses_when_attestations_vanish() {
    let fx = fixture();
    sign(&fx.repo, &[]).await;
    backup(&fx.repo, &fx.src);
    assert_eq!(upgrade_marks(&fx.repo).len(), 1, "no upgrade mark");
    for path in repo_files(&fx.repo.join("locks")) {
        if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("attest-"))
        {
            std::fs::remove_file(path).unwrap();
        }
    }
    let before = repo_files(&fx.repo);

    for args in [
        vec!["backup", fx.src.to_str().unwrap()],
        vec!["backup", "--parent", "latest", fx.src.to_str().unwrap()],
        vec!["backup", "--stdin", "--name", "x"],
    ] {
        let refused = lode(&fx.repo)
            .args(&args)
            .write_stdin("some data")
            .assert()
            .failure();
        let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
        assert!(
            stderr.contains("may have been deleted"),
            "{args:?}: {stderr}"
        );
        assert_eq!(repo_files(&fx.repo), before, "{args:?} wrote to the bucket");
    }
}

const GUEST: &str = "proxmox-vm/pve1/0b6f1a2c-3d4e-4f50-8a9b-1c2d3e4f5a6b";

fn from_source(
    mut r: pb::ProvenanceRecord,
    key: &str,
    meta: &[(&str, &str)],
) -> pb::ProvenanceRecord {
    let key = SourceKey::parse(key).unwrap();
    let meta: Meta = meta
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    r.source = source::encode(&key, &meta).unwrap();
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_latest_of_a_source_instance() {
    let fx = fixture();
    let dirs: Vec<PathBuf> = (1..=4)
        .map(|i| {
            let dir = fx.src.with_file_name(format!("d{i}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(format!("marker{i}")), b"x").unwrap();
            dir.canonicalize().unwrap()
        })
        .collect();
    let ids: Vec<BlobId> = dirs.iter().map(|d| backup(&fx.repo, d)).collect();
    sign(
        &fx.repo,
        &[
            record(ids[0], "h1", "job"),
            from_source(record(ids[1], "h1", "job"), GUEST, &[]),
            from_source(record(ids[2], "h1", "job"), GUEST, &[]),
            from_source(record(ids[3], "h2", "job"), GUEST, &[]),
        ],
    )
    .await;

    let spec = format!("latest@{GUEST}");
    let refused = lode(&fx.repo)
        .args(["ls", &spec])
        .assert()
        .failure()
        .code(1);
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    assert!(stderr.contains("more than one host"), "{stderr}");
    assert!(
        stderr.contains(r#"("h1")"#) && stderr.contains(r#"("h2")"#),
        "{stderr}"
    );
    assert!(stderr.contains("--host"), "{stderr}");

    let on = |host: &str, spec: &str| stdout_of(lode(&fx.repo).args(["ls", "--host", host, spec]));
    let h2 = on("h2", &spec);
    assert!(h2.contains("marker4") && !h2.contains("marker3"), "{h2}");
    let h1 = on("h1", &spec);
    assert!(h1.contains("marker3") && !h1.contains("marker4"), "{h1}");
    let path = dirs[3].to_str().unwrap();
    let narrowed = on("h2", &format!("{spec}:{path}"));
    assert!(narrowed.contains("marker4"), "{narrowed}");

    lode(&fx.repo)
        .args(["restore", "--host", "h1", &spec, "--target"])
        .arg(&fx.target)
        .assert()
        .success();
    assert!(restored_path(&fx.target, &dirs[2]).join("marker3").exists());
    assert!(!restored_path(&fx.target, &dirs[3]).exists());

    let shared = lode(&fx.repo)
        .args(["ls", "--host", "h", &spec])
        .assert()
        .failure()
        .code(1);
    let stderr = String::from_utf8_lossy(&shared.get_output().stderr).into_owned();
    assert!(stderr.contains("names more than one host"), "{stderr}");

    let files = stdout_of(lode(&fx.repo).args(["ls", "latest"]));
    assert!(
        files.contains("marker1") && !files.contains("marker4"),
        "{files}"
    );
    let files = stdout_of(lode(&fx.repo).args(["ls", &format!("latest:{}", dirs[0].display())]));
    assert!(files.contains("marker1"), "{files}");

    lode(&fx.repo)
        .args(["ls", "latest@bogus"])
        .assert()
        .failure()
        .code(2);
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_host_without_latest_key_is_a_usage_error() {
    let fx = fixture();
    let id = backup(&fx.repo, &fx.src);
    sign(&fx.repo, &[record(id, "", "")]).await;
    let guest = format!("latest@{GUEST}");
    let short = lodestore_format::index::hex32(&id)[..8].to_owned();
    for (args, want) in [
        (
            vec!["--host", "h1", "latest"],
            "--host only applies to latest@<source key>",
        ),
        (
            vec!["--host", "h1", short.as_str()],
            "--host only applies to latest@<source key>",
        ),
        (vec!["latest@"], "needs a source key"),
        (vec!["--host", "h1", "latest@"], "needs a source key"),
        (
            vec!["--host", "", guest.as_str()],
            "--host needs a host id or name",
        ),
    ] {
        let refused = lode(&fx.repo)
            .arg("ls")
            .args(&args)
            .assert()
            .failure()
            .code(2);
        let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
        assert!(stderr.contains(want), "{args:?}: {stderr}");
    }
}

async fn claiming_backup(repo: &Path, src: &Path, claim: &str) -> BlobId {
    claiming_backup_with(repo, src, claim, &[]).await
}

async fn claiming_backup_with(
    repo: &Path,
    src: &Path,
    claim: &str,
    claimed_meta: &[(&str, &str)],
) -> BlobId {
    let store = LocalFsStore::new(repo.to_path_buf());
    let repository = Repository::open(&store, PASSWORD.as_bytes()).await.unwrap();
    let keys = repository.read_keys().write_keys(repository.config_hash());
    let mut writer = Writer::new(&store, keys, repository.config())
        .await
        .unwrap();
    let key = SourceKey::parse(claim).unwrap();
    let options = BackupOptions {
        source: source::encode(
            &key,
            &claimed_meta
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
        .unwrap(),
        ..Default::default()
    };
    writer
        .backup(&[src.to_path_buf()], options, &|_| {})
        .await
        .unwrap()
        .snapshot_id
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_snapshots_filter_by_signed_source_type() {
    let fx = fixture();
    let second = fx.src.with_file_name("second");
    std::fs::create_dir(&second).unwrap();
    std::fs::write(second.join("f"), b"second").unwrap();
    let first = backup(&fx.repo, &fx.src);
    let vm = backup(&fx.repo, &second);
    let claimed = claiming_backup(&fx.repo, &fx.forged_src, GUEST).await;
    let third = fx.src.with_file_name("third");
    std::fs::create_dir(&third).unwrap();
    std::fs::write(third.join("f"), b"third").unwrap();
    let unknown = backup(&fx.repo, &third);
    let mut unreadable = record(unknown, "host", "job");
    unreadable.source = Some(pb::Source {
        key: "zfs/pool/x".into(),
        meta: Vec::new(),
    });
    sign(
        &fx.repo,
        &[
            unreadable,
            record(first, "host", "job"),
            from_source(
                record(vm, "host", "job"),
                GUEST,
                &[("vmid", "101"), ("name", "web")],
            ),
        ],
    )
    .await;

    let list = |args: &[&str]| -> Vec<serde_json::Value> {
        let mut cmd = lode(&fx.repo);
        let out = stdout_of(cmd.args(["snapshots", "--json"]).args(args));
        let doc: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
        doc["snapshots"].as_array().unwrap().clone()
    };
    let hex = lodestore_format::index::hex32;
    let only_vm = list(&["--source-type", "proxmox-vm"]);
    assert_eq!(only_vm.len(), 1);
    assert_eq!(only_vm[0]["id"], hex(&vm).as_str());
    assert_eq!(only_vm[0]["source_type"], "proxmox-vm");
    assert_eq!(only_vm[0]["source_label"], "VM 101 · web");

    let mut files: Vec<_> = list(&["--source-type", "files"])
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    files.sort();
    let mut want = vec![hex(&first), hex(&claimed), hex(&unknown)];
    want.sort();
    assert_eq!(files, want, "an unsigned claim counted as a guest");

    let all = list(&[]);
    assert_eq!(all.len(), 4);
    assert!(all.iter().all(|s| s["source_type"].is_string()));
    let unread = all
        .iter()
        .find(|s| s["id"] == hex(&unknown).as_str())
        .unwrap();
    assert!(unread["verified_by"].is_null(), "{unread}");

    lode(&fx.repo)
        .args(["snapshots", "--source-type", "oracle"])
        .assert()
        .failure()
        .code(2);
}

#[tokio::test(flavor = "multi_thread")]
async fn snapshots_text_names_the_source() {
    const PG: &str = "postgres/7301234567890123456/16384";
    const PG_ODD: &str = "postgres/7301234567890123456/16385";
    let fx = fixture();
    let mut ids = Vec::new();
    for name in ["vm", "pg", "odd"] {
        let dir = fx.src.with_file_name(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f"), name.as_bytes()).unwrap();
        ids.push(if name == "pg" {
            claiming_backup_with(
                &fx.repo,
                &dir,
                PG,
                &[("lc_collate", "C"), ("encoding", "LATIN1")],
            )
            .await
        } else {
            backup(&fx.repo, &dir)
        });
    }
    let plain = backup(&fx.repo, &fx.src);
    sign(
        &fx.repo,
        &[
            from_source(
                record(ids[0], "host", "job"),
                GUEST,
                &[("vmid", "101"), ("name", "web")],
            ),
            from_source(
                record(ids[1], "host", "job"),
                PG,
                &[
                    ("database", "shop"),
                    ("server_version", "18.1"),
                    ("encoding", "UTF8"),
                ],
            ),
            from_source(
                record(ids[2], "host", "job"),
                PG_ODD,
                &[("database", "sh\nop"), ("server_version", "18.1")],
            ),
            record(plain, "host", "job"),
        ],
    )
    .await;

    let text = stdout_of(lode(&fx.repo).arg("snapshots"));
    let line = |id: BlobId| {
        let prefix = short(id);
        text.lines()
            .find(|l| l.starts_with(&prefix))
            .unwrap_or_else(|| panic!("no line for {prefix}: {text}"))
            .to_owned()
    };
    assert!(line(ids[0]).ends_with(&format!("  {GUEST}  VM 101 · web")));
    assert!(line(ids[1]).ends_with(&format!("  {PG}  shop · PostgreSQL 18")));
    assert!(line(ids[2]).ends_with(&format!("  {PG_ODD}  sh?op · PostgreSQL 18")));
    let src_name = fx.src.file_name().unwrap().to_str().unwrap();
    assert!(line(plain).ends_with(src_name), "{text}");
    assert_eq!(text.lines().count(), 4, "a label broke the line: {text}");

    let json = snapshots_json(&mut lode(&fx.repo));
    let meta_of = |id: BlobId| {
        json.iter()
            .find(|s| s["id"] == lodestore_format::index::hex32(&id).as_str())
            .unwrap()["source_meta"]
            .clone()
    };
    assert_eq!(
        meta_of(ids[1])["encoding"],
        "UTF8",
        "the signed record wins"
    );
    assert_eq!(
        meta_of(ids[1])["lc_collate"],
        "C",
        "the snapshot's own property"
    );
    assert_eq!(meta_of(ids[1])["database"], "shop");
    assert!(meta_of(plain).is_null());
}
