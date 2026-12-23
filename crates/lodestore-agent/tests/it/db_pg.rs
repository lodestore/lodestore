#![cfg(target_os = "linux")]

use crate::common::{TestAgent, local_agent, snapshots};
use crate::ct_restore::{MemPlan, StoreFetch};

use std::collections::HashMap;

use proptest::arbitrary::any;
use proptest::strategy::{Strategy, ValueTree};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use lodestore_agent::db::{ClientRoots, DbHooks, DbJobs, FilePolicy};
use lodestore_agent::discovery::Config;
use lodestore_agent::jobs::JobHub;
use lodestore_agent::jobs::restore::{RestoreOptions, run_restore_with};
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::db::{DbEngine, GlobalsMode, check_manifest, check_top};
use lodestore_format::pb::{Node, NodeType, Snapshot};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::selection::Selection;
use lodestore_format::store::LocalFsStore;
use lodestore_format::tree::{PlanStep, SelectionWalk};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::plan_item::Kind;
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    AgentMessage, ChunkLoc, DatabaseKind, DatabaseTarget, JobAssign, JobCancel, JobFinished,
    JobOutcome, JobSpec, PlanEntry, PlanItem, RestorePlanBatch, RestoreSpec, RestoreTotals,
    SourceInstance, SourceSelector,
};
use prost::Message;

const WAIT: Duration = Duration::from_secs(180);
const PAUSE: Duration = Duration::from_millis(20);

fn finished(msgs: &[AgentMessage], id: &str) -> Option<JobFinished> {
    msgs.iter().find_map(|m| match &m.body {
        Some(AgentBody::JobFinished(f)) if f.job_id == id => Some(f.clone()),
        _ => None,
    })
}

pub(crate) async fn wait(hub: &JobHub, id: &str) -> JobFinished {
    wait_all(hub, id).await.0
}

/// The end of the job and everything the agent sent about it.
pub(crate) async fn wait_all(hub: &JobHub, id: &str) -> (JobFinished, Vec<AgentMessage>) {
    let mut all = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        all.extend(hub.outbound());
        if let Some(done) = finished(&all, id) {
            return (done, all);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{id} did not finish"
        );
        tokio::select! {
            () = hub.changed() => {}
            () = tokio::time::sleep(PAUSE) => {}
        }
    }
}

/// A PostgreSQL cluster of its own in a temporary directory, reached only
/// over a socket as the account that started it.
pub(crate) struct TempPg {
    _dir: tempfile::TempDir,
    pub socket_dir: PathBuf,
    pub port: u16,
    pub account: String,
    bin: PathBuf,
    data: PathBuf,
    child: Option<Child>,
    ids: Option<(u32, u32)>,
    settings: Vec<String>,
}

/// What a cluster needs beyond the defaults of `TempPg::start`.
#[derive(Default)]
pub(crate) struct PgOptions {
    /// `key=value` server settings, each passed as `-c`.
    pub settings: Vec<String>,
    /// Lines placed before the first rule of `pg_hba.conf`.
    pub hba_rules: Vec<String>,
    /// The encoding `initdb` is given; UTF8 when empty.
    pub encoding: Option<String>,
    /// `initdb --waldir`: `pg_wal` is a link to a directory next to the data.
    pub waldir: bool,
}

fn spawn_postgres(
    bin: &Path,
    data: &Path,
    socket_dir: &Path,
    port: u16,
    ids: Option<(u32, u32)>,
    settings: &[String],
) -> Child {
    let mut cmd = Command::new(bin.join("postgres"));
    cmd.args(["-D"])
        .arg(data)
        .arg("-k")
        .arg(socket_dir)
        .args(["-p", &port.to_string()])
        .args(["-c", "listen_addresses=", "-c", "fsync=off"])
        .args(["-c", "max_prepared_transactions=5"])
        .args(settings.iter().flat_map(|s| ["-c", s.as_str()]))
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some((uid, gid)) = ids {
        cmd.uid(uid).gid(gid);
    }
    cmd.spawn().unwrap()
}

pub(crate) fn newest_bin() -> PathBuf {
    let mut versions: Vec<(u32, PathBuf)> = std::fs::read_dir("/usr/lib/postgresql")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let major = e.file_name().to_str()?.parse().ok()?;
            let bin = e.path().join("bin");
            bin.join("initdb").exists().then_some((major, bin))
        })
        .collect();
    versions.sort();
    versions
        .pop()
        .unwrap_or_else(|| {
            panic!("no PostgreSQL server binaries under /usr/lib/postgresql: apt-get install postgresql")
        })
        .1
}

impl TempPg {
    pub fn start() -> TempPg {
        TempPg::start_with(PgOptions::default())
    }

    pub fn start_with(options: PgOptions) -> TempPg {
        let bin = newest_bin();
        let dir = tempfile::Builder::new()
            .prefix("lspg")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().to_path_buf();
        let (account, ids) = if rustix::process::geteuid().is_root() {
            ("nobody".to_string(), Some((65534, 65534)))
        } else {
            let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
                .unwrap()
                .trim()
                .to_string();
            (user, None)
        };
        let (data, socket_dir) = (root.join("data"), root.join("sock"));
        std::fs::create_dir_all(&socket_dir).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Some((uid, gid)) = ids {
            for path in [&root, &socket_dir] {
                std::os::unix::fs::chown(path, Some(uid), Some(gid)).unwrap();
            }
        }
        let run = |program: PathBuf, args: &[&str]| {
            let mut cmd = Command::new(program);
            cmd.args(args)
                .env_clear()
                .env("LC_ALL", "C")
                .env("PATH", "/usr/bin:/bin");
            if let Some((uid, gid)) = ids {
                cmd.uid(uid).gid(gid);
            }
            cmd
        };
        let mut initdb = vec![
            "-D".to_string(),
            data.display().to_string(),
            "--auth-local=peer".to_string(),
            "--auth-host=reject".to_string(),
            "-U".to_string(),
            account.clone(),
            "-E".to_string(),
            options.encoding.as_deref().unwrap_or("UTF8").to_string(),
        ];
        if options.waldir {
            initdb.push(format!("--waldir={}", root.join("waldir").display()));
        }
        let initdb: Vec<&str> = initdb.iter().map(String::as_str).collect();
        let status = run(bin.join("initdb"), &initdb)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "initdb failed");
        let hba = data.join("pg_hba.conf");
        let rules = std::fs::read_to_string(&hba).unwrap();
        let extra: String = options.hba_rules.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(
            &hba,
            format!(
                "{extra}local all backup scram-sha-256\nlocal all limited scram-sha-256\n{rules}"
            ),
        )
        .unwrap();
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let child = spawn_postgres(&bin, &data, &socket_dir, port, ids, &options.settings);
        let pg = TempPg {
            _dir: dir,
            socket_dir,
            port,
            account,
            bin,
            data,
            child: Some(child),
            ids,
            settings: options.settings,
        };
        pg.wait_ready();
        pg
    }

    fn wait_ready(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while self.try_psql("postgres", "SELECT 1").is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "PostgreSQL did not start"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// A clean shutdown, as `systemctl stop`.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::INT);
            }
            let _ = child.wait();
        }
    }

    /// A standby of this cluster on a port and a socket of its own, made by
    /// `pg_basebackup -R`; it has the system identifier of the primary.
    pub fn standby(&self) -> TempPg {
        let dir = tempfile::Builder::new()
            .prefix("lspg")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().to_path_buf();
        let (data, socket_dir) = (root.join("data"), root.join("sock"));
        std::fs::create_dir_all(&socket_dir).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Some((uid, gid)) = self.ids {
            for path in [&root, &socket_dir] {
                std::os::unix::fs::chown(path, Some(uid), Some(gid)).unwrap();
            }
        }
        let mut cmd = Command::new(self.bin.join("pg_basebackup"));
        cmd.arg("-h")
            .arg(&self.socket_dir)
            .args(["-p", &self.port.to_string(), "-U", &self.account])
            .arg("-D")
            .arg(&data)
            .args(["-R", "-X", "stream"])
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin");
        if let Some((uid, gid)) = self.ids {
            cmd.uid(uid).gid(gid);
        }
        assert!(cmd.status().unwrap().success(), "pg_basebackup failed");
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let settings = vec!["hot_standby=on".to_string()];
        let child = spawn_postgres(&self.bin, &data, &socket_dir, port, self.ids, &settings);
        let standby = TempPg {
            _dir: dir,
            socket_dir,
            port,
            account: self.account.clone(),
            bin: self.bin.clone(),
            data,
            child: Some(child),
            ids: self.ids,
            settings,
        };
        standby.wait_ready();
        standby
    }

    /// The same cluster again: same data, socket and port.
    pub fn restart(&mut self) {
        self.stop();
        self.child = Some(spawn_postgres(
            &self.bin,
            &self.data,
            &self.socket_dir,
            self.port,
            self.ids,
            &self.settings,
        ));
        self.wait_ready();
    }

    pub fn data_dir(&self) -> &Path {
        &self.data
    }

    /// The uid and gid the server runs as; `None` when it runs as the caller.
    pub fn account_ids(&self) -> Option<(u32, u32)> {
        self.ids
    }

    /// `psql` that keeps running after this call; the caller kills it.
    pub fn psql_background(&self, db: &str, sql: &str) -> Child {
        let mut cmd = Command::new(self.bin.join("psql"));
        cmd.args(["-X", "-A", "-t", "-q", "-h"])
            .arg(&self.socket_dir)
            .args(["-p", &self.port.to_string(), "-U", &self.account])
            .args(["-d", db, "-c", sql])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some((uid, gid)) = self.ids {
            cmd.uid(uid).gid(gid);
        }
        cmd.spawn().unwrap()
    }

    /// An empty directory the server may use as a tablespace.
    pub fn tablespace_dir(&self, name: &str) -> PathBuf {
        let dir = self.data.parent().unwrap().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if let Some((uid, gid)) = self.ids {
            std::os::unix::fs::chown(&dir, Some(uid), Some(gid)).unwrap();
        }
        dir
    }

    pub fn major(&self) -> u32 {
        self.psql("postgres", "SHOW server_version_num")
            .parse::<u32>()
            .unwrap()
            / 10000
    }

    fn try_psql(&self, db: &str, sql: &str) -> Result<String, String> {
        let mut cmd = Command::new(self.bin.join("psql"));
        cmd.args(["-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1", "-h"])
            .arg(&self.socket_dir)
            .args([
                "-p",
                &self.port.to_string(),
                "-U",
                &self.account,
                "-d",
                &format!("dbname='{}'", db.replace('\\', "\\\\").replace('\'', "\\'")),
                "-c",
                sql,
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        if let Some((uid, gid)) = self.ids {
            cmd.uid(uid).gid(gid);
        }
        let out = cmd.output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    pub fn psql(&self, db: &str, sql: &str) -> String {
        self.try_psql(db, sql)
            .unwrap_or_else(|e| panic!("psql {db}: {e}"))
    }

    pub fn jobs(&self) -> DbJobs {
        TempPg::jobs_for(&[self], FilePolicy::system())
    }

    /// The jobs of an agent whose host runs all of `clusters`.
    pub fn jobs_for(clusters: &[&TempPg], file_policy: FilePolicy) -> DbJobs {
        let mut discovery = Config::system();
        discovery.pg_socket_dirs = clusters.iter().map(|c| c.socket_dir.clone()).collect();
        discovery.pg_user = clusters[0].account.clone();
        DbJobs {
            discovery,
            clients: ClientRoots::system(),
            file_policy,
            hooks: DbHooks::default(),
            ..DbJobs::system()
        }
    }

    pub fn sysid(&self) -> String {
        self.psql(
            "postgres",
            "SELECT system_identifier FROM pg_control_system()",
        )
    }

    pub fn oid(&self, db: &str) -> String {
        self.psql(
            "postgres",
            &format!(
                "SELECT oid FROM pg_database WHERE datname = convert_from(decode('{}', 'hex'), 'UTF8')",
                hex(db.as_bytes())
            ),
        )
    }

    /// The role `role` (`backup` or `limited`, the two the cluster lets in by
    /// password), created with `attrs`, a password file for it and the
    /// `agent.yaml` that names the file. Returns the policy under which the
    /// agent accepts the file, and the file.
    pub fn password_login(
        &self,
        secrets: &Path,
        agent: &TestAgent,
        (role, attrs): (&str, &str),
        password: &str,
    ) -> (FilePolicy, PathBuf) {
        self.psql(
            "postgres",
            &format!("CREATE ROLE {role} LOGIN {attrs} PASSWORD '{password}'"),
        );
        std::fs::create_dir_all(secrets).unwrap();
        std::fs::set_permissions(secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        let secrets = secrets.canonicalize().unwrap();
        let file = secrets.join("pgpass");
        write_pgpass(&file, &format!("*:*:*:{role}:{password}\n"));
        std::fs::create_dir_all(&agent.paths.config_dir).unwrap();
        let yaml = agent.paths.agent_yaml();
        std::fs::write(
            &yaml,
            format!(
                "databases:\n  postgres:\n    - port: {}\n      user: {role}\n      password_file: {}\n",
                self.port,
                file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
        let policy = FilePolicy {
            owner: rustix::process::geteuid().as_raw(),
            trust_from: secrets,
        };
        (policy, file)
    }
}

fn write_pgpass(file: &Path, content: &str) {
    std::fs::write(file, content).unwrap();
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

impl Drop for TempPg {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(crate) struct Plan {
    pub(crate) globals: Vec<u8>,
    pub(crate) repo_id: [u8; 16],
    pub(crate) k_id: [u8; 32],
    pub(crate) batches: Vec<RestorePlanBatch>,
    pub(crate) manifest: Vec<u8>,
}

/// What the server sends for the two files of a database snapshot.
pub(crate) async fn plan_of(agent: &TestAgent, id: &BlobId, snapshot: &Snapshot) -> Plan {
    let store = LocalFsStore::new(agent.repo_root.clone());
    let repo = Repository::open(&store, agent.password.as_bytes())
        .await
        .unwrap();
    let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
    let ids = (*reader.keys().repo_id(), *reader.keys().k_id());
    let selection = Selection::from_paths([b"/".to_vec()]).unwrap();
    let mut walk = SelectionWalk::start(&mut reader, id, &selection)
        .await
        .unwrap();
    let mut packs = Vec::new();
    let mut index: HashMap<BlobId, u32> = HashMap::new();
    let mut items = Vec::new();
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut globals = Vec::new();
    while let Some(step) = walk.next(&mut reader).await.unwrap() {
        let PlanStep::Entry(mut node) = step else {
            continue;
        };
        let mut locs = Vec::new();
        assert_eq!(node.r#type, NodeType::File as i32);
        files += 1;
        bytes += node.size;
        let found = reader.chunk_locations(&node).await.unwrap();
        if node.name == b"globals.sql" {
            for cid in &node.content {
                let id: BlobId = cid.as_slice().try_into().unwrap();
                globals.extend(reader.read_blob(&id, BLOB_TYPE_DATA).await.unwrap());
            }
        }
        for (cid, loc) in node.content.iter().zip(&found) {
            let pack = match index.get(&loc.pack_id) {
                Some(p) => *p,
                None => {
                    let pack = packs.len() as u32;
                    let key = reader.pack_key(&loc.pack_id).await.unwrap();
                    packs.push(lodestore_proto::agent::v1::PackAccess {
                        pack,
                        pack_id: loc.pack_id.to_vec(),
                        key: key.to_vec(),
                        ..Default::default()
                    });
                    index.insert(loc.pack_id, pack);
                    pack
                }
            };
            locs.push(ChunkLoc {
                pack,
                offset: loc.offset,
                enc_len: loc.enc_len,
                ulen: loc.ulen,
                id: cid.clone(),
            });
        }
        node.content.clear();
        node.subtrees.clear();
        items.push(PlanItem {
            kind: Some(Kind::Entry(PlanEntry {
                node: node.encode_to_vec(),
                chunks: locs,
                more: false,
            })),
        });
    }
    let manifest = Snapshot {
        paths: snapshot.paths.clone(),
        source: snapshot.source.clone(),
        ..Default::default()
    };
    Plan {
        globals,
        repo_id: ids.0,
        k_id: ids.1,
        batches: vec![RestorePlanBatch {
            items,
            packs,
            totals: Some(RestoreTotals { files, bytes }),
            last: true,
        }],
        manifest: manifest.encode_to_vec(),
    }
}

pub(crate) async fn restore_into(
    agent: &TestAgent,
    hub: &Arc<JobHub>,
    id: &str,
    plan: &Plan,
    target: DatabaseTarget,
) -> JobFinished {
    start_restore(agent, hub, id, plan, target);
    wait(hub, id).await
}

/// Starts the restore and returns at once.
fn start_restore(
    agent: &TestAgent,
    hub: &Arc<JobHub>,
    id: &str,
    plan: &Plan,
    target: DatabaseTarget,
) {
    let spec = RestoreSpec {
        snapshot_id: "db-snapshot".into(),
        source_repo_id: plan.repo_id.to_vec(),
        k_id: plan.k_id.to_vec(),
        target: Some(Target::Database(target)),
        ..Default::default()
    };
    let (batches, root) = (plan.batches.clone(), agent.repo_root.clone());
    let options = RestoreOptions {
        plan_pauses: vec![PAUSE; 3],
        ..Default::default()
    };
    hub.start_restore_with(id.into(), spec, move |ctx, spec| {
        run_restore_with(
            &ctx,
            spec,
            MemPlan(batches, 0),
            StoreFetch(LocalFsStore::new(root)),
            &options,
        );
    });
}

fn db_target(plan: &Plan, name: &str, sysid: &str) -> DatabaseTarget {
    DatabaseTarget {
        database: name.into(),
        kind: DatabaseKind::Postgres as i32,
        server_id: sysid.into(),
        source_engine: "postgres".into(),
        manifest: plan.manifest.clone(),
        ..Default::default()
    }
}

async fn backup(hub: &Arc<JobHub>, id: &str, sysid: &str, oid: &str) -> JobFinished {
    hub.handle(ServerBody::JobAssign(JobAssign {
        job_id: id.into(),
        spec: Some(JobSpec {
            policy_name: "db".into(),
            source: Some(SourceSelector {
                r#type: "postgres".into(),
                ..Default::default()
            }),
            instance: Some(SourceInstance {
                key: format!("postgres/{sysid}/{oid}"),
                vmid: 0,
            }),
            max_runtime_s: 600,
            ..Default::default()
        }),
        restore: None,
    }));
    wait(hub, id).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_backup_restore_roundtrip() {
    let pg = TempPg::start();
    pg.psql("postgres", "CREATE DATABASE shop");
    pg.psql(
        "shop",
        "CREATE TABLE items (id int PRIMARY KEY, name text, data bytea); \
         CREATE TABLE notes (id serial PRIMARY KEY, body text); \
         INSERT INTO items SELECT g, 'item ' || g || ' ünï©ødé ✓', decode(md5(g::text), 'hex') \
           FROM generate_series(1, 10000) g; \
         INSERT INTO notes (body) VALUES ('привет'), ('日本語'), ('');",
    );
    let sysid = pg.psql(
        "postgres",
        "SELECT system_identifier FROM pg_control_system()",
    );
    let oid = pg.psql(
        "postgres",
        "SELECT oid FROM pg_database WHERE datname = 'shop'",
    );

    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = JobHub::open_with_tick(&agent.paths, &agent.agent_id, PAUSE).unwrap();
    hub.set_db(pg.jobs());

    hub.handle(ServerBody::JobAssign(JobAssign {
        job_id: "backup-1".into(),
        spec: Some(JobSpec {
            policy_name: "db".into(),
            source: Some(SourceSelector {
                r#type: "postgres".into(),
                ..Default::default()
            }),
            instance: Some(SourceInstance {
                key: format!("postgres/{sysid}/{oid}"),
                vmid: 0,
            }),
            max_runtime_s: 600,
            ..Default::default()
        }),
        restore: None,
    }));
    let done = wait(&hub, "backup-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");

    let listed = snapshots(&agent).await;
    assert_eq!(listed.len(), 1);
    let entry = &listed[0];
    let (key, meta) = check_manifest(&entry.snapshot).unwrap();
    assert_eq!(key.as_str(), format!("postgres/{sysid}/{oid}"));
    assert_eq!(meta.engine, DbEngine::Postgres);
    assert_eq!(meta.database, "shop");
    assert!(meta.db_size > 0);
    let plan = plan_of(&agent, &entry.id, &entry.snapshot).await;
    let nodes: Vec<Node> = plan
        .batches
        .iter()
        .flat_map(|b| &b.items)
        .filter_map(|i| match &i.kind {
            Some(Kind::Entry(e)) => Some(Node::decode(e.node.as_slice()).unwrap()),
            _ => None,
        })
        .collect();
    let top = check_top(DbEngine::Postgres, &nodes).unwrap();
    assert_eq!(top.dump.name, b"database.dump");
    assert_eq!(top.side.name, b"globals.sql");

    let target = db_target(&plan, "shop_copy", &sysid);
    let done = restore_into(&agent, &hub, "restore-1", &plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let result = done.restore.unwrap().database.unwrap();
    assert_eq!(result.database, "shop_copy");
    assert!(!result.replaced);

    for table in ["items", "notes"] {
        let sql = format!("SELECT md5(string_agg(t::text, ',' ORDER BY t::text)) FROM {table} t");
        let (a, b) = (pg.psql("shop", &sql), pg.psql("shop_copy", &sql));
        assert!(!a.is_empty());
        assert_eq!(a, b, "table {table} differs");
    }
    assert_eq!(pg.psql("shop_copy", "SELECT count(*) FROM items"), "10000");

    let records = agent.paths.state_dir.join("db-restore");
    let left = std::fs::read_dir(&records).map_or(0, Iterator::count);
    assert_eq!(left, 0, "the record of a finished restore is removed");

    let again = db_target(&plan, "shop_copy", &sysid);
    let refused = restore_into(&agent, &hub, "restore-2", &plan, again).await;
    assert_eq!(refused.outcome, JobOutcome::Failed as i32);
    assert_eq!(refused.error_code, "db_exists", "{refused:?}");
    assert_eq!(pg.psql("shop_copy", "SELECT count(*) FROM items"), "10000");

    // A dump that stops short fails the restore, and only the database this
    // job created is removed with it.
    pg.psql("postgres", "CREATE DATABASE keepme");
    pg.psql(
        "keepme",
        "CREATE TABLE t (x int); INSERT INTO t VALUES (1), (2)",
    );
    let mut cut = Plan {
        globals: plan.globals.clone(),
        batches: plan.batches.clone(),
        manifest: plan.manifest.clone(),
        ..plan
    };
    for item in cut.batches.iter_mut().flat_map(|b| &mut b.items) {
        if let Some(Kind::Entry(entry)) = &mut item.kind
            && Node::decode(entry.node.as_slice()).unwrap().name == b"database.dump"
        {
            entry.chunks.pop();
        }
    }
    let target = db_target(&cut, "shop_cut", &sysid);
    let failed = restore_into(&agent, &hub, "restore-3", &cut, target).await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert!(
        failed.error_message.contains("shop_cut was removed"),
        "{failed:?}"
    );
    let names = pg.psql(
        "postgres",
        "SELECT string_agg(datname, ',' ORDER BY datname) FROM pg_database",
    );
    assert!(!names.contains("shop_cut"), "{names}");
    assert!(
        names.contains("keepme") && names.contains("shop_copy"),
        "{names}"
    );
    assert_eq!(pg.psql("keepme", "SELECT count(*) FROM t"), "2");
    assert_eq!(std::fs::read_dir(&records).map_or(0, Iterator::count), 0);
}

fn table_md5(pg: &TempPg, db: &str, table: &str) -> String {
    pg.psql(
        db,
        &format!("SELECT md5(string_agg(t::text, ',' ORDER BY t::text)) FROM {table} t"),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_new_database_keeps_owner_and_closed_public() {
    let (source, target) = (TempPg::start(), TempPg::start());
    source.psql(
        "postgres",
        "CREATE ROLE app_owner LOGIN PASSWORD 'owner-secret'; CREATE ROLE app_user LOGIN",
    );
    source.psql("postgres", "CREATE DATABASE shop OWNER app_owner");
    source.psql(
        "shop",
        "SET ROLE app_owner; \
         CREATE TABLE items (id int PRIMARY KEY, name text); \
         CREATE TABLE notes (id serial PRIMARY KEY, body text); \
         INSERT INTO items SELECT g, 'item ' || g FROM generate_series(1, 500) g; \
         INSERT INTO notes (body) VALUES ('привет'), ('')",
    );
    source.psql(
        "postgres",
        "REVOKE CONNECT, TEMP ON DATABASE shop FROM PUBLIC; \
         GRANT CONNECT ON DATABASE shop TO app_user",
    );
    source.psql("postgres", "ALTER DATABASE shop SET work_mem = '64MB'");
    source.psql("postgres", "COMMENT ON DATABASE shop IS 'x'");

    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let (policy, _) = source.password_login(
        &dir.path().join("secrets"),
        &agent,
        ("backup", "SUPERUSER"),
        "canary-9f2c",
    );
    let hub = JobHub::open_with_tick(&agent.paths, &agent.agent_id, PAUSE).unwrap();
    hub.set_db(TempPg::jobs_for(&[&source, &target], policy));

    let done = backup(&hub, "backup-1", &source.sysid(), &source.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let listed = snapshots(&agent).await;
    let entry = &listed[0];
    let (_, meta) = check_manifest(&entry.snapshot).unwrap();
    assert_eq!(meta.owner.as_deref(), Some("app_owner"));
    assert_eq!(meta.public_privs.as_deref(), Some("none"));
    assert_eq!(
        meta.db_extra
            .iter()
            .map(|e| format!("{e:?}"))
            .collect::<Vec<_>>(),
        ["Acl", "Settings", "Comment"]
    );

    let plan = plan_of(&agent, &entry.id, &entry.snapshot).await;
    let done = restore_into(
        &agent,
        &hub,
        "restore-1",
        &plan,
        db_target(&plan, "shop_copy", &target.sysid()),
    )
    .await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let result = done.restore.unwrap().database.unwrap();
    assert_eq!(result.props_not_applied, ["acl", "settings", "comment"]);
    assert!(result.roles_created.iter().any(|r| r == "app_owner"));
    assert!(result.roles_created.iter().any(|r| r == "app_user"));
    assert_eq!(
        usize::try_from(result.roles_created_total).unwrap(),
        result.roles_created.len()
    );

    // The roles of the source exist as roles nobody can log in with.
    assert_eq!(
        target.psql(
            "postgres",
            "SELECT rolcanlogin, rolpassword IS NULL, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls \
             FROM pg_authid WHERE rolname = 'app_owner'"
        ),
        "f|t|f|f|f|f|f"
    );
    assert_eq!(
        target.psql(
            "postgres",
            "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member WHERE r.rolname IN ('app_owner', 'app_user')"
        ),
        "0"
    );
    assert_eq!(
        target.psql(
            "postgres",
            "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'shop_copy'"
        ),
        "app_owner"
    );
    assert_eq!(
        target.psql(
            "postgres",
            "SELECT count(*) FROM pg_database d, aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a \
             WHERE d.datname = 'shop_copy' AND a.grantee = 0"
        ),
        "0",
        "PUBLIC holds a right on the new database"
    );
    assert_eq!(
        target.psql(
            "shop_copy",
            "SELECT string_agg(DISTINCT tableowner, ',') FROM pg_tables WHERE schemaname = 'public'"
        ),
        "app_owner"
    );
    for table in ["items", "notes"] {
        assert_eq!(
            table_md5(&source, "shop", table),
            table_md5(&target, "shop_copy", table)
        );
    }
}

fn hub_for(agent: &TestAgent, jobs: DbJobs) -> Arc<JobHub> {
    let hub = JobHub::open_with_tick(&agent.paths, &agent.agent_id, PAUSE).unwrap();
    hub.set_db(jobs);
    hub
}

/// The plan of the snapshot of the database `db`.
async fn plan_named(agent: &TestAgent, db: &str) -> Plan {
    for entry in snapshots(agent).await {
        if check_manifest(&entry.snapshot).unwrap().1.database == db {
            return plan_of(agent, &entry.id, &entry.snapshot).await;
        }
    }
    panic!("no snapshot of {db}");
}

fn shop(pg: &TempPg) {
    pg.psql("postgres", "CREATE DATABASE shop");
    pg.psql(
        "shop",
        "CREATE TABLE items (id int PRIMARY KEY, name text); \
         INSERT INTO items SELECT g, 'item ' || g FROM generate_series(1, 200) g",
    );
}

fn databases(pg: &TempPg) -> String {
    pg.psql(
        "postgres",
        "SELECT string_agg(datname, ',' ORDER BY datname) FROM pg_database",
    )
}

fn open_records(agent: &TestAgent) -> usize {
    std::fs::read_dir(agent.paths.state_dir.join("db-restore")).map_or(0, Iterator::count)
}

fn record_of(agent: &TestAgent, job: &str) -> serde_json::Value {
    let path = agent.paths.state_dir.join(format!("db-restore/{job}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Whether a `tool` of this cluster (named by its socket directory in the
/// command line) is running.
fn client_running(pg: &TempPg, tool: &str) -> bool {
    let socket = pg.socket_dir.to_string_lossy().into_owned();
    std::fs::read_dir("/proc").unwrap().flatten().any(|e| {
        let Ok(cmd) = std::fs::read(e.path().join("cmdline")) else {
            return false;
        };
        let text = String::from_utf8_lossy(&cmd);
        text.split('\0')
            .next()
            .is_some_and(|a| a.rsplit('/').next() == Some(tool))
            && text.contains(&socket)
    })
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until `pg_dump` of the job runs; a job that ends first is a failure.
async fn until_dump_runs(pg: &TempPg, hub: &JobHub, id: &str) {
    let mut seen = Vec::new();
    until("pg_dump did not start", || {
        seen.extend(hub.outbound());
        assert!(
            finished(&seen, id).is_none(),
            "the job ended before pg_dump ran: {seen:?}"
        );
        client_running(pg, "pg_dump")
    })
    .await;
}

fn assign_backup(hub: &Arc<JobHub>, id: &str, sysid: &str, oid: &str) {
    hub.handle(ServerBody::JobAssign(JobAssign {
        job_id: id.into(),
        spec: Some(JobSpec {
            policy_name: "db".into(),
            source: Some(SourceSelector {
                r#type: "postgres".into(),
                ..Default::default()
            }),
            instance: Some(SourceInstance {
                key: format!("postgres/{sysid}/{oid}"),
                vmid: 0,
            }),
            max_runtime_s: 600,
            ..Default::default()
        }),
        restore: None,
    }));
}

/// A session that holds `items` of `shop` locked until it is killed, so that
/// `pg_dump` of `shop` connects and then waits.
struct Blocker(Child);

impl Blocker {
    async fn lock_items(pg: &TempPg) -> Blocker {
        let child = pg.psql_background(
            "shop",
            "BEGIN; LOCK TABLE items IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(600)",
        );
        until("the lock was not taken", || {
            pg.psql(
                "postgres",
                "SELECT count(*) > 0 FROM pg_locks WHERE locktype = 'relation' AND granted \
                 AND mode = 'AccessExclusiveLock' \
                 AND database = (SELECT oid FROM pg_database WHERE datname = 'shop')",
            ) == "t"
        })
        .await;
        Blocker(child)
    }
}

impl Blocker {
    /// The session ends only when the server is told to end it: a backend in
    /// `pg_sleep` does not notice that its client is gone.
    fn release(self, pg: &TempPg) {
        pg.psql(
            "postgres",
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE query LIKE '%pg_sleep(600)%' AND pid <> pg_backend_pid()",
        );
    }
}

impl Drop for Blocker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_backup_unknown_oid() {
    let pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let done = backup(&hub, "backup-1", &pg.sysid(), "999999").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "source_not_found", "{done:?}");
    assert!(snapshots(&agent).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_backup_cancel_leaves_no_snapshot() {
    let pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let _blocker = Blocker::lock_items(&pg).await;

    assign_backup(&hub, "backup-1", &pg.sysid(), &pg.oid("shop"));
    until_dump_runs(&pg, &hub, "backup-1").await;
    hub.handle(ServerBody::JobCancel(JobCancel {
        job_id: "backup-1".into(),
    }));
    let done = wait(&hub, "backup-1").await;
    assert_eq!(done.outcome, JobOutcome::Cancelled as i32, "{done:?}");
    until("pg_dump is still running", || {
        !client_running(&pg, "pg_dump")
    })
    .await;
    assert!(snapshots(&agent).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_backup_renamed_during_dump() {
    let pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let mut jobs = pg.jobs();
    jobs.hooks.delay_after = Some(("dumped", Duration::from_secs(5)));
    let hub = hub_for(&agent, jobs);
    let blocker = Blocker::lock_items(&pg).await;

    assign_backup(&hub, "backup-1", &pg.sysid(), &pg.oid("shop"));
    until_dump_runs(&pg, &hub, "backup-1").await;
    blocker.release(&pg);
    // Refused for as long as pg_dump is connected; allowed once it is done,
    // while the agent waits before it looks at the database again.
    until("the database could not be renamed", || {
        pg.try_psql("postgres", "ALTER DATABASE shop RENAME TO shop_renamed")
            .is_ok()
    })
    .await;
    let done = wait(&hub, "backup-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_changed_during_dump", "{done:?}");
    assert!(snapshots(&agent).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_existing_name() {
    let pg = TempPg::start();
    shop(&pg);
    pg.psql("postgres", "CREATE DATABASE other");
    pg.psql("other", "CREATE TABLE t (x int); INSERT INTO t VALUES (7)");
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let done = backup(&hub, "backup-1", &pg.sysid(), &pg.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;
    let (before, names) = (table_md5(&pg, "shop", "items"), databases(&pg));
    for (n, name) in ["other", "shop"].into_iter().enumerate() {
        let id = format!("restore-{n}");
        let done = restore_into(
            &agent,
            &hub,
            &id,
            &plan,
            db_target(&plan, name, &pg.sysid()),
        )
        .await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
        assert_eq!(done.error_code, "db_exists", "{done:?}");
    }
    assert_eq!(databases(&pg), names);
    assert_eq!(table_md5(&pg, "shop", "items"), before);
    assert_eq!(pg.psql("other", "SELECT x FROM t"), "7");
    assert_eq!(open_records(&agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_in_place_disabled() {
    let pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let done = backup(&hub, "backup-1", &pg.sysid(), &pg.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;
    let (before, names) = (table_md5(&pg, "shop", "items"), databases(&pg));
    let target = DatabaseTarget {
        in_place: true,
        ..db_target(&plan, "shop", &pg.sysid())
    };
    let done = restore_into(&agent, &hub, "restore-1", &plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_in_place_disabled", "{done:?}");
    assert_eq!(databases(&pg), names);
    assert_eq!(table_md5(&pg, "shop", "items"), before);
    assert_eq!(open_records(&agent), 0);
    assert!(!client_running(&pg, "pg_restore"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_failure_drops_only_own_database() {
    let (source, target) = (TempPg::start(), TempPg::start());
    // The target has no tablespace `lonely`, so pg_restore fails after the
    // whole dump arrived and the client exits non-zero.
    let place = source.tablespace_dir("lonely_place");
    source.psql(
        "postgres",
        &format!("CREATE TABLESPACE lonely LOCATION '{}'", place.display()),
    );
    source.psql("postgres", "CREATE DATABASE shop");
    source.psql(
        "shop",
        "CREATE TABLE t (x int) TABLESPACE lonely; INSERT INTO t VALUES (1)",
    );
    target.psql("postgres", "CREATE DATABASE shop");
    target.psql("postgres", "CREATE DATABASE keepme");
    target.psql(
        "keepme",
        "CREATE TABLE t (x int); INSERT INTO t VALUES (1), (2)",
    );
    let names = databases(&target);

    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(
        &agent,
        TempPg::jobs_for(&[&source, &target], FilePolicy::system()),
    );
    let done = backup(&hub, "backup-1", &source.sysid(), &source.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;

    let target_db = db_target(&plan, "shop_failed", &target.sysid());
    let done = restore_into(&agent, &hub, "restore-1", &plan, target_db).await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        done.error_message.contains("shop_failed was removed"),
        "{done:?}"
    );
    assert_eq!(databases(&target), names);
    assert_eq!(target.psql("keepme", "SELECT count(*) FROM t"), "2");
    assert_eq!(
        target.psql(
            "shop",
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
        ),
        "0"
    );
    assert_eq!(source.psql("shop", "SELECT count(*) FROM t"), "1");
    assert_eq!(open_records(&agent), 0);
}

fn outcome_code(record: &serde_json::Value) -> Option<&str> {
    record["outcome"]["code"].as_str()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_crash_repaired_at_start() {
    let mut pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let (policy, _) = pg.password_login(
        &dir.path().join("secrets"),
        &agent,
        ("backup", "SUPERUSER"),
        "Canary-Crash-77",
    );
    let jobs = TempPg::jobs_for(&[&pg], policy);
    let hub = hub_for(&agent, jobs.clone());
    let sysid = pg.sysid();
    let done = backup(&hub, "backup-1", &sysid, &pg.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;

    // The agent stops right after the database was created and recorded.
    let mut crashing = jobs.clone();
    crashing.hooks.stop_after = Some("restoring");
    let crash_hub = hub_for(&agent, crashing);
    let crash = async |id: &str, name: &str| {
        let done = restore_into(
            &agent,
            &crash_hub,
            id,
            &plan,
            db_target(&plan, name, &sysid),
        )
        .await;
        assert_eq!(done.error_code, "agent_stopped", "{done:?}");
        assert!(databases(&pg).contains(name), "{name} was not created");
    };
    let repair =
        || lodestore_agent::db::repair_at_start(&agent.paths, &jobs, Duration::from_secs(60));

    crash("crash-1", "shop_a").await;
    repair().await;
    assert!(!databases(&pg).contains("shop_a"));
    let record = record_of(&agent, "crash-1");
    assert_eq!(
        outcome_code(&record),
        Some("db_restore_interrupted"),
        "{record}"
    );
    assert!(
        record["outcome"]["message"]
            .as_str()
            .unwrap()
            .contains("was removed"),
        "{record}"
    );

    // A database of the same name but another identity is not ours to drop.
    crash("crash-2", "shop_b").await;
    pg.psql("postgres", "DROP DATABASE shop_b");
    pg.psql("postgres", "CREATE DATABASE shop_b");
    pg.psql("shop_b", "CREATE TABLE mine (x int)");
    repair().await;
    assert!(databases(&pg).contains("shop_b"));
    assert_eq!(
        pg.psql(
            "shop_b",
            "SELECT count(*) FROM pg_tables WHERE tablename = 'mine'"
        ),
        "1"
    );
    let record = record_of(&agent, "crash-2");
    assert_eq!(
        outcome_code(&record),
        Some("db_restore_interrupted"),
        "{record}"
    );
    let message = record["outcome"]["message"].as_str().unwrap();
    assert!(
        message.contains("shop_b") && message.contains("was not touched"),
        "{message}"
    );

    // The server is down while the agent starts: the record waits, and the
    // next pass, with the server up, removes the database.
    crash("crash-3", "shop_c").await;
    pg.stop();
    repair().await;
    let waiting = record_of(&agent, "crash-3");
    assert!(waiting["outcome"].is_null(), "{waiting}");
    assert!(waiting["attempts"].as_u64().unwrap() >= 1, "{waiting}");
    pg.restart();
    repair().await;
    assert!(!databases(&pg).contains("shop_c"));
    let record = record_of(&agent, "crash-3");
    assert_eq!(
        outcome_code(&record),
        Some("db_restore_interrupted"),
        "{record}"
    );
}

fn create_props_of(pg: &TempPg, db: &str) -> String {
    let locale = if pg.major() >= 17 {
        "datlocale"
    } else {
        "daticulocale"
    };
    pg.psql(
        db,
        &format!(
            "SELECT pg_encoding_to_char(encoding), datcollate, datctype, datlocprovider, coalesce({locale}, '') \
             FROM pg_database WHERE datname = current_database()"
        ),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_meta_locale() {
    let pg = TempPg::start();
    shop(&pg);
    let icu = pg
        .try_psql(
            "postgres",
            "CREATE DATABASE shop_icu TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER icu \
             ICU_LOCALE 'en-US' LC_COLLATE 'C' LC_CTYPE 'C'",
        )
        .is_ok();
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let sysid = pg.sysid();
    let mut wanted = vec!["shop"];
    wanted.extend(icu.then_some("shop_icu"));
    for (n, db) in wanted.iter().enumerate() {
        let done = backup(&hub, &format!("backup-{n}"), &sysid, &pg.oid(db)).await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    }
    for (n, db) in wanted.into_iter().enumerate() {
        let entry = snapshots(&agent)
            .await
            .into_iter()
            .find(|e| check_manifest(&e.snapshot).unwrap().1.database == db)
            .unwrap();
        let (_, meta) = check_manifest(&entry.snapshot).unwrap();
        let provider = if db == "shop" { "libc" } else { "icu" };
        assert_eq!(meta.create["encoding"], "UTF8");
        assert_eq!(meta.create["lc_collate"], "C");
        assert_eq!(meta.create["lc_ctype"], "C");
        assert_eq!(meta.create["locale_provider"], provider);
        assert_eq!(meta.create.contains_key("locale"), provider == "icu");
        let plan = plan_of(&agent, &entry.id, &entry.snapshot).await;
        let copy = format!("{db}_copy");
        let done = restore_into(
            &agent,
            &hub,
            &format!("restore-{n}"),
            &plan,
            db_target(&plan, &copy, &sysid),
        )
        .await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        assert_eq!(create_props_of(&pg, &copy), create_props_of(&pg, db));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_globals_without_superuser() {
    let pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let (policy, _) = pg.password_login(
        &dir.path().join("secrets"),
        &agent,
        ("limited", ""),
        "Canary-Limited-4",
    );
    pg.psql(
        "shop",
        "GRANT SELECT ON ALL TABLES IN SCHEMA public TO limited",
    );
    let hub = hub_for(&agent, TempPg::jobs_for(&[&pg], policy));
    let done = backup(&hub, "backup-1", &pg.sysid(), &pg.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let entry = snapshots(&agent).await.remove(0);
    let (_, meta) = check_manifest(&entry.snapshot).unwrap();
    assert_eq!(meta.globals, Some(GlobalsMode::NoPasswords));
    let plan = plan_of(&agent, &entry.id, &entry.snapshot).await;
    let globals = String::from_utf8(plan.globals.clone()).unwrap();
    assert!(globals.contains("CREATE ROLE limited"), "{globals}");
    assert!(!globals.contains("PASSWORD"), "{globals}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_two_clusters() {
    let (first, second) = (TempPg::start(), TempPg::start());
    for (pg, marker) in [(&first, "first"), (&second, "second")] {
        shop(pg);
        pg.psql(
            "shop",
            &format!("CREATE TABLE marker AS SELECT '{marker}' AS which"),
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(
        &agent,
        TempPg::jobs_for(&[&first, &second], FilePolicy::system()),
    );
    let done = backup(&hub, "backup-1", &second.sysid(), &second.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;
    let done = restore_into(
        &agent,
        &hub,
        "restore-1",
        &plan,
        db_target(&plan, "shop_copy", &first.sysid()),
    )
    .await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_eq!(
        first.psql("shop_copy", "SELECT which FROM marker"),
        "second"
    );
    assert_eq!(first.psql("shop", "SELECT which FROM marker"), "first");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_no_space() {
    let (source, target) = (TempPg::start(), TempPg::start());
    source.psql("postgres", "CREATE ROLE only_here");
    shop(&source);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let mut jobs = TempPg::jobs_for(&[&source, &target], FilePolicy::system());
    let hub = hub_for(&agent, jobs.clone());
    let done = backup(&hub, "backup-1", &source.sysid(), &source.oid("shop")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;

    jobs.hooks.free_bytes = Some(1 << 20);
    let tight = hub_for(&agent, jobs);
    let names = databases(&target);
    let done = restore_into(
        &agent,
        &tight,
        "restore-1",
        &plan,
        db_target(&plan, "shop_copy", &target.sysid()),
    )
    .await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_no_space", "{done:?}");
    assert_eq!(databases(&target), names);
    assert_eq!(
        target.psql(
            "postgres",
            "SELECT count(*) FROM pg_roles WHERE rolname = 'only_here'"
        ),
        "0"
    );
    assert_eq!(open_records(&agent), 0);
}

/// What the agent and its clients let out, collected while a job runs.
struct Leaks {
    stop: Arc<std::sync::atomic::AtomicBool>,
    sampler: std::thread::JoinHandle<std::collections::HashSet<Vec<u8>>>,
    log: Log,
}

#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Leaks {
    fn start() -> Leaks {
        use std::sync::atomic::Ordering;
        static LOG: std::sync::OnceLock<Log> = std::sync::OnceLock::new();
        let log = LOG
            .get_or_init(|| {
                let log = Log::default();
                let sink = log.clone();
                tracing::subscriber::set_global_default(
                    tracing_subscriber::fmt()
                        .with_max_level(tracing::Level::TRACE)
                        .with_writer(move || sink.clone())
                        .with_ansi(false)
                        .finish(),
                )
                .unwrap();
                log
            })
            .clone();
        log.0.lock().unwrap().clear();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let sampler = std::thread::spawn(move || {
            let mut seen = std::collections::HashSet::new();
            while !flag.load(Ordering::Relaxed) {
                for entry in std::fs::read_dir("/proc").unwrap().flatten() {
                    if let Ok(cmd) = std::fs::read(entry.path().join("cmdline")) {
                        seen.insert(cmd);
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            seen
        });
        Leaks { stop, sampler, log }
    }

    /// Every command line seen, and the log, as text.
    fn finish(self) -> (String, String) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let seen = self.sampler.join().unwrap();
        let cmdlines: Vec<String> = seen
            .iter()
            .map(|c| String::from_utf8_lossy(c).replace('\0', " "))
            .collect();
        let log = String::from_utf8_lossy(&self.log.0.lock().unwrap()).into_owned();
        (cmdlines.join("\n"), log)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_password_file_canary() {
    let pg = TempPg::start();
    shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let password = "Canary-Password-91e7";
    let (policy, file) = pg.password_login(
        &dir.path().join("secrets"),
        &agent,
        ("backup", "SUPERUSER"),
        password,
    );
    // A line that is no entry, an entry that matches nothing with a canary
    // in each field, and the entry that works.
    let canaries = [
        password,
        "Canary-Broken-line",
        "Canary-Host",
        "Canary-Port",
        "Canary-Db",
        "Canary-User",
        "Canary-Other-Pw",
    ];
    write_pgpass(
        &file,
        &format!(
            "Canary-Broken-line without colons\nCanary-Host:Canary-Port:Canary-Db:Canary-User:Canary-Other-Pw\n*:*:*:backup:{password}\n"
        ),
    );
    let hub = hub_for(&agent, TempPg::jobs_for(&[&pg], policy.clone()));
    let sysid = pg.sysid();

    let leaks = Leaks::start();
    assign_backup(&hub, "backup-1", &sysid, &pg.oid("shop"));
    let (done, mut messages) = wait_all(&hub, "backup-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;
    let target = db_target(&plan, "shop_copy", &sysid);
    let spec = RestoreSpec {
        snapshot_id: "db-snapshot".into(),
        source_repo_id: plan.repo_id.to_vec(),
        k_id: plan.k_id.to_vec(),
        target: Some(Target::Database(target)),
        ..Default::default()
    };
    let (batches, root) = (plan.batches.clone(), agent.repo_root.clone());
    let options = RestoreOptions {
        plan_pauses: vec![PAUSE; 3],
        ..Default::default()
    };
    hub.start_restore_with("restore-1".into(), spec, move |ctx, spec| {
        run_restore_with(
            &ctx,
            spec,
            MemPlan(batches, 0),
            StoreFetch(LocalFsStore::new(root)),
            &options,
        );
    });
    let (done, more) = wait_all(&hub, "restore-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    messages.extend(more);
    let (cmdlines, log) = leaks.finish();
    assert!(
        cmdlines.contains("pg_dump") && cmdlines.contains("pg_restore"),
        "the sampler saw no client"
    );
    let events = format!("{messages:?}");
    for canary in canaries {
        for (what, text) in [
            ("a command line", &cmdlines),
            ("an event", &events),
            ("the log", &log),
        ] {
            assert!(!text.contains(canary), "{canary} is in {what}");
        }
    }

    // A wrong password: refused, and neither password is told.
    let wrong = "Canary-Wrong-3c";
    write_pgpass(
        &file,
        &format!("Canary-Broken-line\n*:*:*:backup:{wrong}\n"),
    );
    let leaks = Leaks::start();
    assign_backup(&hub, "backup-2", &sysid, &pg.oid("shop"));
    let (done, messages) = wait_all(&hub, "backup-2").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_access_denied", "{done:?}");
    let (cmdlines, log) = leaks.finish();
    let told = format!("{done:?} {messages:?} {cmdlines} {log}");
    for canary in canaries.into_iter().chain([wrong]) {
        assert!(!told.contains(canary), "{canary} was told");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

impl TempPg {
    /// `pg_dump --schema-only` of `db`, without what differs between two
    /// dumps of the same schema: comments, `SET`s and blank lines.
    fn schema_dump(&self, db: &str) -> String {
        let mut cmd = Command::new(self.bin.join("pg_dump"));
        cmd.args(["--schema-only", "-h"])
            .arg(&self.socket_dir)
            .args(["-p", &self.port.to_string(), "-U", &self.account])
            .arg("-d")
            .arg(format!(
                "dbname='{}'",
                db.replace('\\', "\\\\").replace('\'', "\\'")
            ))
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        if let Some((uid, gid)) = self.ids {
            cmd.uid(uid).gid(gid);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "pg_dump {db}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter(|l| {
                !(l.is_empty()
                    || l.starts_with("--")
                    || l.starts_with("\\restrict")
                    || l.starts_with("\\unrestrict")
                    || l.starts_with("SET ")
                    || l.starts_with("SELECT pg_catalog.set_config"))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Everything about a database that a restore into a new database must
/// reproduce, as named sections so a difference says where it is.
fn pg_fingerprint(pg: &TempPg, db: &str) -> Vec<(&'static str, String)> {
    let tables = pg.psql(
        db,
        "SELECT coalesce(string_agg(quote_ident(tablename), ',' ORDER BY tablename), '') \
         FROM pg_tables WHERE schemaname = 'public'",
    );
    let mut data = String::new();
    for table in tables.split(',').filter(|t| !t.is_empty()) {
        let md5 = pg.psql(
            db,
            &format!(
                "SELECT coalesce(md5(string_agg(x::text, ',' ORDER BY x::text)), '') FROM {table} x"
            ),
        );
        data.push_str(&format!("{table}={md5}\n"));
    }
    vec![
        ("schema", pg.schema_dump(db)),
        ("tables", data),
        (
            "sequences",
            pg.psql(
                db,
                "SELECT coalesce(string_agg(schemaname || '.' || sequencename || '=' || \
                 coalesce(last_value::text, 'null'), ',' ORDER BY schemaname, sequencename), '') \
                 FROM pg_sequences",
            ),
        ),
        (
            "large objects",
            pg.psql(
                db,
                "SELECT coalesce(string_agg(oid || ':' || md5(lo_get(oid)) || ':' || \
                 pg_get_userbyid(lomowner), ',' ORDER BY oid), '') FROM pg_largeobject_metadata",
            ),
        ),
        (
            "owner and PUBLIC",
            pg.psql(
                db,
                "SELECT pg_get_userbyid(datdba) || '/' || coalesce((SELECT string_agg(privilege_type, ',' \
                 ORDER BY privilege_type) FROM aclexplode(coalesce(datacl, acldefault('d', datdba))) a \
                 WHERE a.grantee = 0), 'none') FROM pg_database WHERE datname = current_database()",
            ),
        ),
        ("creation", create_props_of(pg, db)),
    ]
}

/// Backs up `source`, restores it as `copy` and compares the two with the
/// fingerprint; what the restore says it did not carry over is left out of
/// the comparison by name, and here nothing is.
async fn check_equal(
    pg: &TempPg,
    agent: &TestAgent,
    hub: &Arc<JobHub>,
    tag: &str,
    source: &str,
    copy: &str,
) {
    let sysid = pg.sysid();
    let done = backup(hub, &format!("backup-{tag}"), &sysid, &pg.oid(source)).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(agent, source).await;
    let target = db_target(&plan, copy, &sysid);
    let done = restore_into(agent, hub, &format!("restore-{tag}"), &plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let result = done.restore.unwrap().database.unwrap();
    assert!(
        result.props_not_applied.is_empty(),
        "{:?}",
        result.props_not_applied
    );
    let (from, to) = (pg_fingerprint(pg, source), pg_fingerprint(pg, copy));
    for ((section, a), (_, b)) in from.iter().zip(&to) {
        assert_eq!(a, b, "{section} of {source} and {copy} differ");
    }
}

#[derive(Debug, Clone)]
struct Cell {
    null: bool,
    n: i32,
    s: String,
    b: Vec<u8>,
}

#[derive(Debug, Clone)]
struct GenTable {
    kinds: Vec<u8>,
    rows: Vec<Vec<Cell>>,
    indexed: bool,
}

#[derive(Debug, Clone)]
struct GenDb {
    tables: Vec<GenTable>,
    sequence: i64,
    objects: Vec<Vec<u8>>,
    comment: String,
}

const KINDS: [&str; 5] = ["int", "text", "bytea", "jsonb", "timestamptz"];

fn sql_value(kind: u8, cell: &Cell) -> String {
    if cell.null {
        return "NULL".into();
    }
    let text = format!(
        "convert_from(decode('{}', 'hex'), 'UTF8')",
        hex(cell.s.as_bytes())
    );
    match kind {
        0 => cell.n.to_string(),
        1 => text,
        2 => format!("decode('{}', 'hex')", hex(&cell.b)),
        3 => format!("jsonb_build_object('k', {}, 's', {text})", cell.n),
        _ => format!("to_timestamp({})", cell.n.unsigned_abs()),
    }
}

impl GenDb {
    fn statements(&self) -> String {
        let mut sql = String::new();
        for (i, table) in self.tables.iter().enumerate() {
            let columns: Vec<String> = table
                .kinds
                .iter()
                .enumerate()
                .map(|(c, k)| format!("c{c} {}", KINDS[usize::from(*k)]))
                .collect();
            sql.push_str(&format!(
                "CREATE TABLE t{i} (id serial PRIMARY KEY, {});\n",
                columns.join(", ")
            ));
            if table.indexed {
                sql.push_str(&format!("CREATE INDEX t{i}_idx ON t{i} (c0);\n"));
            }
            let names: Vec<String> = (0..table.kinds.len()).map(|c| format!("c{c}")).collect();
            let rows: Vec<String> = table
                .rows
                .iter()
                .map(|row| {
                    let values: Vec<String> = table
                        .kinds
                        .iter()
                        .zip(row)
                        .map(|(k, cell)| sql_value(*k, cell))
                        .collect();
                    format!("({})", values.join(", "))
                })
                .collect();
            if !rows.is_empty() {
                sql.push_str(&format!(
                    "INSERT INTO t{i} ({}) VALUES {};\n",
                    names.join(", "),
                    rows.join(", ")
                ));
            }
        }
        sql.push_str("CREATE VIEW v0 AS SELECT * FROM t0;\n");
        sql.push_str(&format!(
            "CREATE SEQUENCE s0; SELECT setval('s0', {});\n",
            self.sequence
        ));
        sql.push_str(&format!("COMMENT ON TABLE t0 IS '{}';\n", self.comment));
        for object in &self.objects {
            sql.push_str(&format!(
                "SELECT lo_from_bytea(0, decode('{}', 'hex'));\n",
                hex(object)
            ));
        }
        if !self.objects.is_empty() {
            sql.push_str(
                "DO $$ BEGIN EXECUTE format('ALTER LARGE OBJECT %s OWNER TO lo_owner', \
                 (SELECT min(oid) FROM pg_largeobject_metadata)); END $$;\n",
            );
        }
        sql
    }
}

fn gen_db() -> impl Strategy<Value = GenDb> {
    let cell = (
        any::<bool>(),
        any::<i32>(),
        "\\PC{0,12}",
        proptest::collection::vec(any::<u8>(), 0..24),
    )
        .prop_map(|(null, n, s, b)| Cell { null, n, s, b });
    let table = (
        proptest::collection::vec(0u8..5, 1..4),
        proptest::collection::vec(proptest::collection::vec(cell, 3), 0..15),
        any::<bool>(),
    )
        .prop_map(|(kinds, rows, indexed)| GenTable {
            rows: rows
                .into_iter()
                .map(|r| r.into_iter().take(kinds.len()).collect())
                .collect(),
            kinds,
            indexed,
        });
    (
        proptest::collection::vec(table, 1..6),
        1i64..1_000_000,
        proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..4),
        "[a-z ]{1,10}",
    )
        .prop_map(|(tables, sequence, objects, comment)| GenDb {
            tables,
            sequence,
            objects,
            comment,
        })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_new_equals_source() {
    let pg = TempPg::start();
    pg.psql("postgres", "CREATE ROLE lo_owner");
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 4,
        ..Default::default()
    });
    for case in 0..4 {
        let generated = gen_db().new_tree(&mut runner).unwrap().current();
        let source = format!("gen{case}");
        pg.psql("postgres", &format!("CREATE DATABASE {source}"));
        pg.psql(&source, &generated.statements());
        let tag = format!("gen{case}");
        let copy = format!("gen{case}_copy");
        eprintln!("the generated database is {generated:#?}");
        check_equal(&pg, &agent, &hub, &tag, &source, &copy).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_new_equals_source_hostile_names() {
    let pg = TempPg::start();
    let icu = pg
        .try_psql(
            "postgres",
            "CREATE DATABASE icu_db TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER icu \
             ICU_LOCALE 'en-US' LC_COLLATE 'C' LC_CTYPE 'C'",
        )
        .is_ok();
    let long = ("a".repeat(63), "b".repeat(63));
    let mut names = vec![
        (
            "we\"ird 'db' =x".to_string(),
            "copy \"of\" 'it' =y".to_string(),
        ),
        ("база_данных".to_string(), "копия_базы".to_string()),
        long,
    ];
    names.extend(icu.then(|| ("icu_db".to_string(), "icu_copy".to_string())));
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let hub = hub_for(&agent, pg.jobs());
    let sample = "CREATE TABLE items (id serial PRIMARY KEY, name text, data bytea); \
         INSERT INTO items (name, data) SELECT 'item ' || g, decode(md5(g::text), 'hex') \
         FROM generate_series(1, 50) g; \
         CREATE SEQUENCE s0; SELECT setval('s0', 41); \
         SELECT lo_from_bytea(0, decode('00ff10', 'hex'))";
    for (n, (source, copy)) in names.iter().enumerate() {
        if source != "icu_db" {
            pg.psql("postgres", &format!("CREATE DATABASE {}", ident(source)));
        }
        pg.psql(source, sample);
        check_equal(&pg, &agent, &hub, &format!("h{n}"), source, copy).await;
    }
}

/// Lets the agent replace databases: `restore.allow_db_in_place` in
/// `agent.yaml`, next to whatever the file already says.
fn allow_in_place(agent: &TestAgent) {
    std::fs::create_dir_all(&agent.paths.config_dir).unwrap();
    let yaml = agent.paths.agent_yaml();
    let mut text = std::fs::read_to_string(&yaml).unwrap_or_default();
    text.push_str("restore:\n  allow_db_in_place: true\n");
    std::fs::write(&yaml, text).unwrap();
    std::fs::set_permissions(&yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn replace_target(plan: &Plan, name: &str, sysid: &str, oid: &str) -> DatabaseTarget {
    DatabaseTarget {
        in_place: true,
        expected_oid: oid.parse().unwrap(),
        ..db_target(plan, name, sysid)
    }
}

fn today(pg: &TempPg) -> String {
    pg.psql(
        "postgres",
        "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY_MM_DD')",
    )
}

/// The database-level properties a replacement has to carry over, as one
/// line: owner, access list, connection limit, comment, settings and
/// whether it takes connections.
fn db_props(pg: &TempPg, db: &str) -> String {
    pg.psql(
        "postgres",
        &format!(
            "SELECT pg_get_userbyid(d.datdba) || '|' || \
             coalesce((SELECT string_agg(CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END \
               || ':' || a.privilege_type || ':' || a.is_grantable::text, ',' \
               ORDER BY CASE WHEN a.grantee = 0 THEN '' ELSE pg_get_userbyid(a.grantee) END, a.privilege_type) \
               FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a), '') || '|' || \
             d.datconnlimit || '|' || coalesce(shobj_description(d.oid, 'pg_database'), '') || '|' || \
             coalesce((SELECT string_agg(CASE WHEN s.setrole = 0 THEN 'ALL' ELSE pg_get_userbyid(s.setrole) END \
               || '=' || array_to_string(s.setconfig, ';'), ',' ORDER BY s.setrole) \
               FROM pg_db_role_setting s WHERE s.setdatabase = d.oid), '') || '|' || d.datallowconn \
             FROM pg_database d WHERE d.datname = convert_from(decode('{}', 'hex'), 'UTF8')",
            hex(db.as_bytes())
        ),
    )
}

/// `shop` with an owner, a closed PUBLIC, a grant with grant option, a
/// connection limit, a comment and settings: everything a replacement has to
/// give the new database.
fn tuned_shop(pg: &TempPg) {
    pg.psql("postgres", "CREATE ROLE app_owner; CREATE ROLE app_user");
    shop(pg);
    pg.psql(
        "postgres",
        "ALTER DATABASE shop OWNER TO app_owner; \
         REVOKE CONNECT ON DATABASE shop FROM PUBLIC; \
         GRANT CONNECT ON DATABASE shop TO app_user WITH GRANT OPTION; \
         ALTER DATABASE shop CONNECTION LIMIT 7; \
         COMMENT ON DATABASE shop IS 'the shop''s database'; \
         ALTER DATABASE shop SET search_path = app, public; \
         ALTER ROLE app_user IN DATABASE shop SET work_mem = '64MB'",
    );
}

/// The databases the agent would offer for a backup on this cluster.
async fn visible_databases(pg: &TempPg, agent: &TestAgent) -> Vec<String> {
    let stop = tokio_util::sync::CancellationToken::new();
    let found = lodestore_agent::discovery::Discovery::spawn(
        pg.jobs().discovery,
        agent.paths.clone(),
        stop.clone(),
    );
    let mut facts = None;
    until("discovery found nothing", || {
        facts = found.current();
        facts.is_some()
    })
    .await;
    stop.cancel();
    facts
        .unwrap()
        .databases
        .iter()
        .flat_map(|server| server.databases.iter().map(|d| d.name.clone()))
        .collect()
}

/// A cluster with `shop` backed up once, an agent that may replace
/// databases, and the plan of that snapshot.
struct Rig {
    pg: TempPg,
    _dir: tempfile::TempDir,
    agent: TestAgent,
    jobs: DbJobs,
    sysid: String,
    plan: Plan,
    pgpass: Option<PathBuf>,
}

impl Rig {
    /// With `password`, the agent logs in only by the password file named in
    /// `agent.yaml`.
    async fn start(password: bool) -> Rig {
        Rig::start_with(password, shop).await
    }

    /// `prepare` makes the database `shop` the snapshot is taken of.
    async fn start_with(password: bool, prepare: fn(&TempPg)) -> Rig {
        let pg = TempPg::start();
        prepare(&pg);
        let dir = tempfile::tempdir().unwrap();
        let agent = local_agent(&dir.path().join("agent")).await;
        let (jobs, pgpass) = if password {
            let (policy, file) = pg.password_login(
                &dir.path().join("secrets"),
                &agent,
                ("backup", "SUPERUSER"),
                "Replace-Pw-77",
            );
            (TempPg::jobs_for(&[&pg], policy), Some(file))
        } else {
            (pg.jobs(), None)
        };
        allow_in_place(&agent);
        let sysid = pg.sysid();
        let hub = hub_for(&agent, jobs.clone());
        let done = backup(&hub, "backup-1", &sysid, &pg.oid("shop")).await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        let plan = plan_named(&agent, "shop").await;
        Rig {
            pg,
            _dir: dir,
            agent,
            jobs,
            sysid,
            plan,
            pgpass,
        }
    }

    fn hub(&self, hooks: DbHooks) -> Arc<JobHub> {
        hub_for(
            &self.agent,
            DbJobs {
                hooks,
                ..self.jobs.clone()
            },
        )
    }

    fn target(&self) -> DatabaseTarget {
        replace_target(&self.plan, "shop", &self.sysid, &self.pg.oid("shop"))
    }

    async fn replace(&self, hub: &Arc<JobHub>, id: &str) -> JobFinished {
        restore_into(&self.agent, hub, id, &self.plan, self.target()).await
    }

    async fn repair(&self) {
        lodestore_agent::db::repair_at_start(
            &self.agent.paths,
            &self.jobs,
            Duration::from_secs(60),
        )
        .await;
    }

    fn allows_connections(&self, db: &str) -> bool {
        self.pg.psql(
            "postgres",
            &format!(
                "SELECT datallowconn FROM pg_database WHERE datname = convert_from(decode('{}', 'hex'), 'UTF8')",
                hex(db.as_bytes())
            ),
        ) == "t"
    }

    /// `shop` is as it was: the same database, open, with its data, and no
    /// other database came or went.
    fn assert_untouched(&self, oid: &str, md5: &str) {
        assert_eq!(self.pg.oid("shop"), oid);
        assert!(self.allows_connections("shop"));
        assert_eq!(table_md5(&self.pg, "shop", "items"), md5);
        assert_eq!(databases(&self.pg), "postgres,shop,template0,template1");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_swaps_names() {
    let pg = TempPg::start();
    tuned_shop(&pg);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    allow_in_place(&agent);
    let hub = hub_for(&agent, pg.jobs());
    let (sysid, live_oid) = (pg.sysid(), pg.oid("shop"));
    let done = backup(&hub, "backup-1", &sysid, &live_oid).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;
    pg.psql(
        "shop",
        "INSERT INTO items VALUES (1000, 'after the snapshot')",
    );
    let props = db_props(&pg, "shop");
    assert!(
        props.contains("app_owner") && props.contains("64MB"),
        "{props}"
    );

    let mut session = pg.psql_background("shop", "SELECT pg_sleep(600)");
    until("the session is not connected", || {
        pg.psql(
            "postgres",
            "SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(600)%' \
             AND pid <> pg_backend_pid()",
        ) == "1"
    })
    .await;

    let target = replace_target(&plan, "shop", &sysid, &live_oid);
    let done = restore_into(&agent, &hub, "replace-1", &plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let result = done.restore.unwrap().database.unwrap();
    let before = format!("shop_before_restore_{}", today(&pg));
    assert!(result.replaced);
    assert_eq!(result.database, "shop");
    assert_eq!(result.before_name, before);

    until("the session to the old shop is still there", || {
        session.try_wait().unwrap().is_some()
    })
    .await;
    assert_ne!(pg.oid("shop"), live_oid);
    assert_eq!(pg.psql("shop", "SELECT count(*) FROM items"), "200");
    assert_eq!(db_props(&pg, "shop"), props);

    assert_eq!(pg.oid(&before), live_oid);
    assert_eq!(
        pg.psql(
            "postgres",
            &format!("SELECT datallowconn FROM pg_database WHERE datname = '{before}'")
        ),
        "f"
    );
    assert_eq!(
        databases(&pg),
        format!("postgres,shop,{before},template0,template1")
    );
    let offered = visible_databases(&pg, &agent).await;
    assert!(offered.contains(&"shop".to_string()), "{offered:?}");
    assert!(!offered.contains(&before), "{offered:?}");
    pg.psql(
        "postgres",
        &format!("ALTER DATABASE {before} WITH ALLOW_CONNECTIONS true"),
    );
    assert_eq!(pg.psql(&before, "SELECT count(*) FROM items"), "201");
    assert_eq!(open_records(&agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_restore_fails_live_untouched() {
    let rig = Rig::start(false).await;
    rig.pg
        .psql("shop", "INSERT INTO items VALUES (1000, 'changed')");
    let (oid, md5) = (rig.pg.oid("shop"), table_md5(&rig.pg, "shop", "items"));
    let mut cut = Plan {
        globals: rig.plan.globals.clone(),
        batches: rig.plan.batches.clone(),
        manifest: rig.plan.manifest.clone(),
        ..rig.plan
    };
    for item in cut.batches.iter_mut().flat_map(|b| &mut b.items) {
        if let Some(Kind::Entry(entry)) = &mut item.kind
            && Node::decode(entry.node.as_slice()).unwrap().name == b"database.dump"
        {
            entry.chunks.pop();
        }
    }
    let hub = rig.hub(DbHooks::default());
    let done = restore_into(&rig.agent, &hub, "replace-1", &cut, rig.target()).await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        done.error_message.contains("shop is not touched"),
        "{done:?}"
    );
    rig.assert_untouched(&oid, &md5);
    assert_eq!(open_records(&rig.agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_failure_between_renames() {
    let rig = Rig::start(false).await;
    rig.pg
        .psql("shop", "INSERT INTO items VALUES (1000, 'changed')");
    let (oid, md5) = (rig.pg.oid("shop"), table_md5(&rig.pg, "shop", "items"));
    let failing = |stop: Option<&'static str>| DbHooks {
        sql_between_renames: Some("SELECT 1/0;".into()),
        stop_after: stop,
        ..Default::default()
    };

    // The session fails after the first rename and the agent stops before it
    // cleans up: the server rolled the transaction back, so both names are
    // as they were.
    let done = rig
        .replace(&rig.hub(failing(Some("swap_ran"))), "replace-1")
        .await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    assert_eq!(rig.pg.oid("shop"), oid);
    assert!(!rig.allows_connections("shop"));
    let temp = temp_database(&rig.pg, "shop").unwrap();
    assert_ne!(rig.pg.oid(&temp), "");
    assert_eq!(
        databases(&rig.pg),
        format!("postgres,shop,{temp},template0,template1")
    );
    rig.repair().await;
    rig.assert_untouched(&oid, &md5);
    assert_eq!(
        outcome_code(&record_of(&rig.agent, "replace-1")),
        Some("db_replace_interrupted")
    );

    // The same failure with the agent alive: it puts everything back itself.
    let done = rig.replace(&rig.hub(failing(None)), "replace-2").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        done.error_message.contains("shop is not touched"),
        "{done:?}"
    );
    rig.assert_untouched(&oid, &md5);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_busy() {
    let rig = Rig::start(false).await;
    let (oid, md5) = (rig.pg.oid("shop"), table_md5(&rig.pg, "shop", "items"));
    // A prepared transaction belongs to no session, so ending sessions does
    // not release the database for the rename.
    rig.pg.psql(
        "shop",
        "BEGIN; INSERT INTO items VALUES (5000, 'held'); PREPARE TRANSACTION 'held'",
    );
    let hub = rig.hub(DbHooks {
        swap_attempts: Some(2),
        ..Default::default()
    });
    let done = rig.replace(&hub, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_target_busy", "{done:?}");
    rig.pg.psql("shop", "ROLLBACK PREPARED 'held'");
    rig.assert_untouched(&oid, &md5);
    assert_eq!(open_records(&rig.agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_target_changed() {
    let rig = Rig::start(false).await;
    rig.pg.psql("postgres", "CREATE DATABASE other");
    let (oid, md5) = (rig.pg.oid("shop"), table_md5(&rig.pg, "shop", "items"));
    let all = "other,postgres,shop,template0,template1";
    let hub = rig.hub(DbHooks::default());
    let sorted = || databases(&rig.pg);

    // Another database than the one that was confirmed.
    let target = replace_target(&rig.plan, "shop", &rig.sysid, &rig.pg.oid("other"));
    let done = restore_into(&rig.agent, &hub, "replace-1", &rig.plan, target).await;
    assert_eq!(done.error_code, "db_target_changed", "{done:?}");
    // A snapshot of another database than the one named.
    let target = replace_target(&rig.plan, "other", &rig.sysid, &rig.pg.oid("other"));
    let done = restore_into(&rig.agent, &hub, "replace-2", &rig.plan, target).await;
    assert_eq!(done.error_code, "db_target_changed", "{done:?}");
    // No oid at all.
    let target = replace_target(&rig.plan, "shop", &rig.sysid, "0");
    let done = restore_into(&rig.agent, &hub, "replace-3", &rig.plan, target).await;
    assert_eq!(done.error_code, "db_target_changed", "{done:?}");
    assert_eq!(sorted(), all);
    assert_eq!(open_records(&rig.agent), 0);
    assert_eq!(rig.pg.oid("shop"), oid);

    // The name moves to another database between the check and the swap: the
    // transaction notices, nothing is renamed, and the database that was
    // closed is opened again wherever it is named now.
    let hub = rig.hub(DbHooks {
        delay_after: Some(("closed", Duration::from_secs(5))),
        ..Default::default()
    });
    start_restore(&rig.agent, &hub, "replace-4", &rig.plan, rig.target());
    until("the live database was not closed", || {
        rig.pg.psql(
            "postgres",
            "SELECT count(*) FROM pg_database WHERE datname = 'shop' AND NOT datallowconn",
        ) == "1"
    })
    .await;
    rig.pg
        .psql("postgres", "ALTER DATABASE shop RENAME TO shop_moved");
    rig.pg.psql("postgres", "CREATE DATABASE shop");
    let impostor = rig.pg.oid("shop");
    let done = wait(&hub, "replace-4").await;
    assert_eq!(done.error_code, "db_target_changed", "{done:?}");
    assert_eq!(rig.pg.oid("shop_moved"), oid);
    assert!(rig.allows_connections("shop_moved"));
    assert_eq!(rig.pg.oid("shop"), impostor);
    assert!(rig.allows_connections("shop"));
    assert_eq!(table_md5(&rig.pg, "shop_moved", "items"), md5);
    assert_eq!(
        sorted(),
        "other,postgres,shop,shop_moved,template0,template1"
    );
    assert_eq!(open_records(&rig.agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_crash_at_every_step() {
    let rig = Rig::start(false).await;
    rig.pg
        .psql("shop", "INSERT INTO items VALUES (1000, 'changed')");
    let md5 = table_md5(&rig.pg, "shop", "items");
    for (n, step) in [
        "restoring",
        "closing",
        "closed",
        "swapping",
        "swap_ran",
        "committed",
    ]
    .into_iter()
    .enumerate()
    {
        let oid = rig.pg.oid("shop");
        let mut hooks = DbHooks {
            stop_after: Some(step),
            ..Default::default()
        };
        if step == "swap_ran" {
            // The session sleeps inside the transaction and the agent gives
            // up on it, as if the agent had died with the session open.
            hooks.sql_between_renames = Some("SELECT pg_sleep(60);".into());
            hooks.step_timeout = Some(Duration::from_secs(2));
        }
        let id = format!("crash-{n}");
        let done = rig.replace(&rig.hub(hooks), &id).await;
        assert_eq!(done.error_code, "agent_stopped", "{step}: {done:?}");
        let closed = matches!(step, "closed" | "swapping" | "swap_ran");
        if step != "committed" {
            assert_eq!(rig.allows_connections("shop"), !closed, "{step}");
            assert_eq!(rig.pg.oid("shop"), oid, "{step}");
        }
        let record = record_of(&rig.agent, &id);
        assert!(record["outcome"].is_null(), "{step}: {record}");

        rig.repair().await;
        let record = record_of(&rig.agent, &id);
        if step == "committed" {
            assert_eq!(outcome_code(&record), Some("agent_restarted"), "{record}");
            assert_eq!(record["outcome"]["replaced"], true, "{record}");
            assert_ne!(rig.pg.oid("shop"), oid);
            assert_eq!(rig.pg.psql("shop", "SELECT count(*) FROM items"), "200");
            assert!(rig.allows_connections("shop"));
        } else {
            assert_eq!(
                outcome_code(&record),
                Some("db_replace_interrupted"),
                "{step}: {record}"
            );
            rig.assert_untouched(&oid, &md5);
        }
        // Whatever the step, the swap session of the dead job is gone.
        assert_eq!(
            rig.pg.psql(
                "postgres",
                "SELECT count(*) FROM pg_stat_activity WHERE application_name LIKE 'lodestore-swap-%'"
            ),
            "0",
            "{step}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_ignores_a_cancel_after_the_point_of_no_return() {
    let rig = Rig::start(false).await;
    let oid = rig.pg.oid("shop");
    let hub = rig.hub(DbHooks {
        delay_after: Some(("closed", Duration::from_secs(3))),
        ..Default::default()
    });
    start_restore(&rig.agent, &hub, "replace-1", &rig.plan, rig.target());
    until("the live database was not closed", || {
        !rig.allows_connections("shop")
    })
    .await;
    hub.handle(ServerBody::JobCancel(JobCancel {
        job_id: "replace-1".into(),
    }));
    let done = wait(&hub, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_ne!(rig.pg.oid("shop"), oid);
    assert!(rig.allows_connections("shop"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_default_acl() {
    let rig = Rig::start(false).await;
    assert_eq!(
        rig.pg.psql(
            "postgres",
            "SELECT datacl IS NULL FROM pg_database WHERE datname = 'shop'"
        ),
        "t"
    );
    rig.pg.psql("postgres", "CREATE ROLE plain");
    let props = db_props(&rig.pg, "shop");
    let oid = rig.pg.oid("shop");
    let done = rig.replace(&rig.hub(DbHooks::default()), "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_ne!(rig.pg.oid("shop"), oid);
    for privilege in ["CONNECT", "TEMPORARY"] {
        for role in ["public", "plain"] {
            assert_eq!(
                rig.pg.psql(
                    "postgres",
                    &format!("SELECT has_database_privilege('{role}', 'shop', '{privilege}')")
                ),
                "t",
                "{role} {privilege}"
            );
        }
    }
    assert_eq!(
        rig.pg.psql(
            "postgres",
            "SELECT has_database_privilege('plain', 'shop', 'CREATE')"
        ),
        "f"
    );
    assert_eq!(db_props(&rig.pg, "shop"), props);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_timeout_after_commit() {
    let rig = Rig::start(false).await;
    rig.pg
        .psql("shop", "INSERT INTO items VALUES (1000, 'changed')");
    let oid = rig.pg.oid("shop");
    let day = today(&rig.pg);
    let hub = rig.hub(DbHooks {
        sql_after_swap: Some("SELECT pg_sleep(30);".into()),
        step_timeout: Some(Duration::from_secs(4)),
        ..Default::default()
    });
    let done = rig.replace(&hub, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert!(done.restore.unwrap().database.unwrap().replaced);
    let before = format!("shop_before_restore_{day}");
    assert_ne!(rig.pg.oid("shop"), oid);
    assert_eq!(rig.pg.psql("shop", "SELECT count(*) FROM items"), "200");
    assert_eq!(rig.pg.oid(&before), oid);
    assert_eq!(
        databases(&rig.pg),
        format!("postgres,shop,{before},template0,template1")
    );
    assert_eq!(open_records(&rig.agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_repair_terminates_orphan_swap() {
    let rig = Rig::start(false).await;
    let (oid, md5) = (rig.pg.oid("shop"), table_md5(&rig.pg, "shop", "items"));
    let hub = rig.hub(DbHooks {
        stop_after: Some("swapping"),
        ..Default::default()
    });
    let done = rig.replace(&hub, "replace-1").await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    // The swap session the dead agent left: inside its transaction it renamed
    // `shop` and it sleeps.
    let mut orphan = rig.pg.psql_background(
        "postgres",
        "SET application_name = 'lodestore-swap-replace-1'; \
         ALTER DATABASE shop RENAME TO shop_orphan; SELECT pg_sleep(600)",
    );
    until("the orphan session is not there", || {
        rig.pg.psql(
            "postgres",
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'lodestore-swap-replace-1'",
        ) == "1"
    })
    .await;
    rig.repair().await;
    assert_eq!(
        outcome_code(&record_of(&rig.agent, "replace-1")),
        Some("db_replace_interrupted")
    );
    rig.assert_untouched(&oid, &md5);
    let _ = orphan.kill();
    let _ = orphan.wait();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_after_replace() {
    let rig = Rig::start(false).await;
    let day = today(&rig.pg);
    let hub = rig.hub(DbHooks::default());
    let a = rig.pg.oid("shop");
    rig.pg
        .psql("shop", "INSERT INTO items VALUES (1000, 'changed')");

    let done = rig.replace(&hub, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let b = rig.pg.oid("shop");
    assert_ne!(a, b);
    rig.pg
        .psql("shop", "INSERT INTO items VALUES (2000, 'changed again')");
    let first = format!("shop_before_restore_{day}");
    assert_eq!(rig.pg.oid(&first), a);

    // The second replace is of the database that is named `shop` now.
    let done = rig.replace(&hub, "replace-2").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let result = done.restore.unwrap().database.unwrap();
    let second = format!("shop_before_restore_{day}_2");
    assert_eq!(result.before_name, second);
    let c = rig.pg.oid("shop");
    assert!(c != a && c != b);
    assert_eq!(rig.pg.oid(&second), b);
    assert_eq!(rig.pg.oid(&first), a);
    assert!(!rig.allows_connections(&first) && !rig.allows_connections(&second));
    assert_eq!(rig.pg.psql("shop", "SELECT count(*) FROM items"), "200");

    // A job that still names the first database finds another one there.
    let stale = replace_target(&rig.plan, "shop", &rig.sysid, &a);
    let done = restore_into(&rig.agent, &hub, "replace-3", &rig.plan, stale).await;
    assert_eq!(done.error_code, "db_target_changed", "{done:?}");
    assert_eq!(rig.pg.oid("shop"), c);
    assert_eq!(rig.pg.oid(&first), a);
    assert_eq!(
        databases(&rig.pg),
        format!("postgres,shop,{first},{second},template0,template1")
    );
    assert_eq!(open_records(&rig.agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_equals_source() {
    let pg = TempPg::start();
    pg.psql("postgres", "CREATE ROLE lo_owner");
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    allow_in_place(&agent);
    let hub = hub_for(&agent, pg.jobs());
    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 4,
        ..Default::default()
    });
    for case in 0..4 {
        let generated = gen_db().new_tree(&mut runner).unwrap().current();
        let db = format!("rgen{case}");
        pg.psql("postgres", &format!("CREATE DATABASE {db}"));
        pg.psql(&db, &generated.statements());
        pg.psql(
            "postgres",
            &format!(
                "COMMENT ON DATABASE {db} IS 'generated'; ALTER DATABASE {db} CONNECTION LIMIT 9"
            ),
        );
        eprintln!("the generated database is {generated:#?}");
        let sysid = pg.sysid();
        let done = backup(&hub, &format!("backup-{case}"), &sysid, &pg.oid(&db)).await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        // The source, as it was when the snapshot was taken.
        let source = pg_fingerprint(&pg, &db);

        pg.psql(
            &db,
            "INSERT INTO t0 DEFAULT VALUES; CREATE TABLE late (x int); INSERT INTO late VALUES (1), (2); \
             SELECT nextval('s0'); SELECT lo_from_bytea(0, decode('ff00', 'hex'))",
        );
        let live = db_props(&pg, &db);
        let plan = plan_named(&agent, &db).await;
        let target = replace_target(&plan, &db, &sysid, &pg.oid(&db));
        let done = restore_into(&agent, &hub, &format!("replace-{case}"), &plan, target).await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");

        for ((section, a), (_, b)) in source.iter().zip(&pg_fingerprint(&pg, &db)) {
            assert_eq!(a, b, "{section} of {db} differs from its snapshot");
        }
        assert_eq!(db_props(&pg, &db), live, "properties of {db}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_names() {
    let pg = TempPg::start();
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    allow_in_place(&agent);
    let hub = hub_for(&agent, pg.jobs());
    let sysid = pg.sysid();
    let day = today(&pg);
    // `_before_restore_YYYY_MM_DD` takes 26 of the 63 bytes of a name.
    // 37 bytes fit once; a second replace the same day adds `_2` and does not.
    let too_long = "n".repeat(38);
    let names = [
        "we\"ird 'db' =x".to_string(),
        "база_данных".to_string(),
        "m".repeat(35),
        "n".repeat(37),
        too_long.clone(),
    ];
    for (n, name) in names.iter().enumerate() {
        pg.psql("postgres", &format!("CREATE DATABASE {}", ident(name)));
        pg.psql(
            name,
            "CREATE TABLE items (id int PRIMARY KEY, name text); \
             INSERT INTO items SELECT g, 'item ' || g FROM generate_series(1, 50) g",
        );
        let done = backup(&hub, &format!("backup-{n}"), &sysid, &pg.oid(name)).await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        let (plan, md5) = (
            plan_named(&agent, name).await,
            table_md5(&pg, name, "items"),
        );
        pg.psql(name, "INSERT INTO items VALUES (1000, 'changed')");
        let live = pg.oid(name);
        let target = replace_target(&plan, name, &sysid, &live);
        let done = restore_into(&agent, &hub, &format!("replace-{n}"), &plan, target).await;
        if *name == too_long {
            assert_eq!(done.error_code, "db_name_too_long", "{done:?}");
            assert_eq!(pg.oid(name), live);
            continue;
        }
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        let before = format!("{name}_before_restore_{day}");
        assert_eq!(done.restore.unwrap().database.unwrap().before_name, before);
        assert_ne!(pg.oid(name), live);
        assert_eq!(pg.oid(&before), live);
        assert_eq!(table_md5(&pg, name, "items"), md5);

        // The same day again: the next free derived names.
        let target = replace_target(&plan, name, &sysid, &pg.oid(name));
        let done = restore_into(&agent, &hub, &format!("again-{n}"), &plan, target).await;
        let second = format!("{before}_2");
        if second.len() > 63 {
            assert_eq!(done.error_code, "db_name_too_long", "{done:?}");
            assert_eq!(pg.oid(&before), live);
            assert_eq!(
                pg.psql(
                    "postgres",
                    &format!("SELECT count(*) FROM pg_database WHERE datname LIKE '{name}%'")
                ),
                "2",
                "only the database and its first before-copy exist"
            );
            continue;
        }
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        assert_eq!(done.restore.unwrap().database.unwrap().before_name, second);
        assert_eq!(pg.oid(&before), live);
    }
    assert_eq!(open_records(&agent), 0);
}

fn crash_as_running(agent: &TestAgent, job: &str) {
    let path = agent.paths.jobs_dir().join(format!("{job}.json"));
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["state"] = "running".into();
    record.as_object_mut().unwrap().remove("finished");
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_repair_waits_for_cluster() {
    let mut rig = Rig::start(true).await;
    let (oid, md5) = (rig.pg.oid("shop"), table_md5(&rig.pg, "shop", "items"));
    let hub = rig.hub(DbHooks {
        stop_after: Some("closed"),
        ..Default::default()
    });
    let done = rig.replace(&hub, "replace-1").await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    crash_as_running(&rig.agent, "replace-1");
    assert!(!rig.allows_connections("shop"));

    rig.pg.stop();
    rig.repair().await;
    let record = record_of(&rig.agent, "replace-1");
    assert!(record["outcome"].is_null(), "{record}");
    assert!(record["attempts"].as_u64().unwrap() >= 1, "{record}");

    // The restarted agent tells the server what is left and what to do.
    let reopened = hub_for(&rig.agent, rig.jobs.clone());
    let report = reopened
        .reports()
        .into_iter()
        .find(|r| r.job_id == "replace-1")
        .and_then(|r| r.finished)
        .unwrap();
    assert_eq!(report.error_code, "db_replace_incomplete", "{report:?}");
    assert!(
        report.error_message.contains("datallowconn = false"),
        "{report:?}"
    );
    assert_eq!(report.error_detail["pending"], "true");
    assert!(
        report.error_detail["rollback"].contains("ALLOW_CONNECTIONS true"),
        "{report:?}"
    );
    assert!(report.error_detail["record"].ends_with("db-restore/replace-1.json"));

    // The cluster comes back later; the loop of the running agent reopens the
    // database without a restart.
    rig.pg.restart();
    let stop = tokio_util::sync::CancellationToken::new();
    let looping = tokio::spawn(lodestore_agent::db::repair_loop(
        rig.agent.paths.clone(),
        Arc::clone(&reopened),
        stop.clone(),
        Duration::from_millis(100),
    ));
    until("the database was not reopened", || {
        rig.allows_connections("shop")
    })
    .await;
    stop.cancel();
    looping.await.unwrap();
    rig.assert_untouched(&oid, &md5);
    assert_eq!(open_records(&rig.agent), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_blocked_while_record_open() {
    let rig = Rig::start(true).await;
    let oid = rig.pg.oid("shop");
    let pgpass = rig.pgpass.clone().unwrap();
    let good = std::fs::read_to_string(&pgpass).unwrap();
    let hub = rig.hub(DbHooks {
        stop_after: Some("closed"),
        ..Default::default()
    });
    let done = rig.replace(&hub, "replace-1").await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    let temp = temp_database(&rig.pg, "shop").unwrap();
    let leftovers = format!("postgres,shop,{temp},template0,template1");
    assert_eq!(databases(&rig.pg), leftovers);

    // The repair cannot log in, so the record stays and blocks a new replace.
    std::fs::write(&pgpass, good.replace("Replace-Pw-77", "wrong")).unwrap();
    let done = rig.replace(&rig.hub(DbHooks::default()), "replace-2").await;
    assert_eq!(done.error_code, "db_restore_pending", "{done:?}");
    assert!(
        done.error_message.contains("db-restore/replace-1.json"),
        "{done:?}"
    );
    assert_eq!(databases(&rig.pg), leftovers);
    assert!(!rig.allows_connections("shop"));
    assert_eq!(rig.pg.oid("shop"), oid);

    // The record is gone but the database is still closed.
    std::fs::write(&pgpass, &good).unwrap();
    std::fs::remove_file(rig.agent.paths.state_dir.join("db-restore/replace-1.json")).unwrap();
    let done = rig.replace(&rig.hub(DbHooks::default()), "replace-3").await;
    assert_eq!(done.error_code, "db_restore_pending", "{done:?}");
    assert!(
        done.error_message.contains("does not accept connections"),
        "{done:?}"
    );
    assert_eq!(databases(&rig.pg), leftovers);
    assert_eq!(rig.pg.oid("shop"), oid);
}

/// `shop` owned by the login role `limited`, the one role the cluster lets in
/// by password without being a superuser.
fn limited_shop(pg: &TempPg) {
    pg.psql(
        "postgres",
        "CREATE ROLE limited LOGIN PASSWORD 'pw-limited'",
    );
    pg.psql("postgres", "CREATE DATABASE shop OWNER limited");
    pg.psql(
        "shop",
        "CREATE TABLE items (id int PRIMARY KEY, name text); \
         INSERT INTO items SELECT g, 'item ' || g FROM generate_series(1, 200) g",
    );
}

impl TempPg {
    /// `psql` as the password role `limited`.
    fn try_psql_limited(&self, db: &str, sql: &str) -> Result<String, String> {
        let mut cmd = Command::new(self.bin.join("psql"));
        cmd.args(["-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1", "-w", "-h"])
            .arg(&self.socket_dir)
            .args([
                "-p",
                &self.port.to_string(),
                "-U",
                "limited",
                "-d",
                db,
                "-c",
                sql,
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("PGPASSWORD", "pw-limited");
        if let Some((uid, gid)) = self.ids {
            cmd.uid(uid).gid(gid);
        }
        let out = cmd.output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }
}

fn db_conn_limit(pg: &TempPg, db: &str) -> String {
    pg.psql(
        "postgres",
        &format!("SELECT datconnlimit FROM pg_database WHERE datname = '{db}'"),
    )
}

fn public_rights(pg: &TempPg, db: &str) -> String {
    pg.psql(
        "postgres",
        &format!(
            "SELECT coalesce(string_agg(a.privilege_type, ',' ORDER BY a.privilege_type), 'none') \
             FROM pg_database d, aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a \
             WHERE d.datname = '{db}' AND a.grantee = 0"
        ),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_done_survives_repair() {
    let rig = Rig::start_with(false, limited_shop).await;
    let source = pg_fingerprint(&rig.pg, "shop");
    for (n, hook) in ["loaded", "opened", "restored"].into_iter().enumerate() {
        let (id, name) = (format!("crash-{n}"), format!("shop_copy_{hook}"));
        let hub = rig.hub(DbHooks {
            stop_after: Some(hook),
            ..Default::default()
        });
        let target = db_target(&rig.plan, &name, &rig.sysid);
        let done = restore_into(&rig.agent, &hub, &id, &rig.plan, target).await;
        assert_eq!(done.error_code, "agent_stopped", "{hook}: {done:?}");
        crash_as_running(&rig.agent, &id);
        let mut session = rig.pg.psql_background(&name, "SELECT pg_sleep(600)");
        until("the session is not connected", || {
            rig.pg.psql(
                "postgres",
                &format!("SELECT count(*) FROM pg_stat_activity WHERE datname = '{name}' AND query LIKE '%pg_sleep(600)%'"),
            ) == "1"
        })
        .await;

        rig.repair().await;
        assert!(databases(&rig.pg).contains(&name), "{hook}: {name} is gone");
        assert_eq!(pg_fingerprint(&rig.pg, &name), source, "{hook}");
        assert_eq!(db_conn_limit(&rig.pg, &name), "-1", "{hook}");
        assert!(
            session.try_wait().unwrap().is_none(),
            "{hook}: the repair ended a session"
        );

        let reopened = hub_for(&rig.agent, rig.jobs.clone());
        let report = reopened
            .reports()
            .into_iter()
            .find(|r| r.job_id == id)
            .and_then(|r| r.finished)
            .unwrap();
        assert_eq!(
            report.outcome,
            JobOutcome::Succeeded as i32,
            "{hook}: {report:?}"
        );

        rig.repair().await;
        assert!(databases(&rig.pg).contains(&name), "{hook}");
        assert_eq!(pg_fingerprint(&rig.pg, &name), source, "{hook}");
        assert!(session.try_wait().unwrap().is_none(), "{hook}");
        let _ = session.kill();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_new_database_closed_until_restored() {
    let rig = Rig::start_with(false, limited_shop).await;
    let public = public_rights(&rig.pg, "shop");
    let hub = rig.hub(DbHooks {
        delay_after: Some(("loaded", Duration::from_secs(8))),
        ..Default::default()
    });
    let target = db_target(&rig.plan, "shop_copy", &rig.sysid);
    start_restore(&rig.agent, &hub, "restore-1", &rig.plan, target);
    until("the dump was not loaded", || {
        rig.pg
            .try_psql(
                "shop_copy",
                "SELECT to_regclass('public.items') IS NOT NULL",
            )
            .is_ok_and(|t| t == "t")
    })
    .await;

    assert_eq!(db_conn_limit(&rig.pg, "shop_copy"), "0");
    assert_eq!(
        rig.pg.psql(
            "postgres",
            "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'shop_copy'"
        ),
        rig.pg.account
    );
    assert_eq!(public_rights(&rig.pg, "shop_copy"), "none");
    assert!(
        rig.pg.try_psql_limited("shop_copy", "SELECT 1").is_err(),
        "the owner of the source got into the new database"
    );
    assert!(
        rig.pg
            .try_psql_limited("postgres", "ALTER DATABASE shop_copy CONNECTION LIMIT -1")
            .is_err(),
        "a role without SUPERUSER lifted the limit"
    );

    let done = wait(&hub, "restore-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_eq!(db_conn_limit(&rig.pg, "shop_copy"), "-1");
    assert_eq!(
        rig.pg.psql(
            "postgres",
            "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'shop_copy'"
        ),
        "limited"
    );
    assert_eq!(public_rights(&rig.pg, "shop_copy"), public);
    assert_eq!(
        rig.pg
            .try_psql_limited("shop_copy", "SELECT current_database()"),
        Ok("shop_copy".to_string())
    );
}

fn events_of(agent: &TestAgent, job: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(agent.paths.jobs_dir().join(format!("{job}.events")))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn unmarked_event(agent: &TestAgent, job: &str) -> String {
    events_of(agent, job)
        .into_iter()
        .find(|e| e["kind"] == "db_restore_unmarked")
        .unwrap_or_else(|| panic!("no db_restore_unmarked event of {job}"))["message"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_unmarked_open_failure_is_not_success() {
    let rig = Rig::start(false).await;
    let hub = rig.hub(DbHooks {
        records_fail: true,
        open_fails: true,
        ..Default::default()
    });
    let target = db_target(&rig.plan, "shop_copy", &rig.sysid);
    let done = restore_into(&rig.agent, &hub, "restore-1", &rig.plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        unmarked_event(&rig.agent, "restore-1").contains("db-restore/restore-1.json"),
        "the event does not name the record"
    );
    assert!(
        done.error_message.contains("db-restore/restore-1.json"),
        "{done:?}"
    );
    assert_eq!(record_of(&rig.agent, "restore-1")["step"], "restoring");

    // The record may remove the closed copy; no job told the user it worked.
    rig.repair().await;
    let reopened = hub_for(&rig.agent, rig.jobs.clone());
    let report = reopened
        .reports()
        .into_iter()
        .find(|r| r.job_id == "restore-1")
        .and_then(|r| r.finished)
        .unwrap();
    assert_eq!(report.outcome, JobOutcome::Failed as i32, "{report:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_unmarked_success_survives_repair() {
    let rig = Rig::start(false).await;
    let source = pg_fingerprint(&rig.pg, "shop");
    let hooks = DbHooks {
        records_fail: true,
        ..Default::default()
    };

    // The agent runs on: the repair loop knows the job from the hub.
    let hub = rig.hub(hooks.clone());
    let target = db_target(&rig.plan, "shop_copy", &rig.sysid);
    let done = restore_into(&rig.agent, &hub, "restore-1", &rig.plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert!(
        unmarked_event(&rig.agent, "restore-1").contains("db-restore/restore-1.json"),
        "the event does not name the record"
    );
    assert_eq!(record_of(&rig.agent, "restore-1")["step"], "restoring");
    let stop = tokio_util::sync::CancellationToken::new();
    let looping = tokio::spawn(lodestore_agent::db::repair_loop(
        rig.agent.paths.clone(),
        Arc::clone(&hub),
        stop.clone(),
        Duration::from_millis(100),
    ));
    until("the repair did not look at the record", || {
        !record_of(&rig.agent, "restore-1")["outcome"].is_null()
    })
    .await;
    stop.cancel();
    looping.await.unwrap();
    assert!(databases(&rig.pg).contains("shop_copy"));
    assert_eq!(pg_fingerprint(&rig.pg, "shop_copy"), source);
    assert_eq!(
        outcome_code(&record_of(&rig.agent, "restore-1")),
        Some("db_restore_complete")
    );

    // The agent was restarted: only the job store of the agent knows.
    let target = db_target(&rig.plan, "shop_again", &rig.sysid);
    let done = restore_into(&rig.agent, &rig.hub(hooks), "restore-2", &rig.plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    rig.repair().await;
    assert!(databases(&rig.pg).contains("shop_again"));
    assert_eq!(pg_fingerprint(&rig.pg, "shop_again"), source);
    assert_eq!(
        outcome_code(&record_of(&rig.agent, "restore-2")),
        Some("db_restore_complete")
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_restore_open_database_survives_repair_without_state() {
    let rig = Rig::start(false).await;
    let source = pg_fingerprint(&rig.pg, "shop");

    // The state directory of the agent kept nothing: the record still says the
    // restore is running and the job store knows no job. The database is open.
    let hub = rig.hub(DbHooks {
        records_fail: true,
        ..Default::default()
    });
    let target = db_target(&rig.plan, "shop_copy", &rig.sysid);
    let done = restore_into(&rig.agent, &hub, "restore-1", &rig.plan, target).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_eq!(record_of(&rig.agent, "restore-1")["step"], "restoring");
    assert_eq!(db_conn_limit(&rig.pg, "shop_copy"), "-1");
    std::fs::remove_dir_all(rig.agent.paths.jobs_dir()).unwrap();
    rig.repair().await;
    assert!(databases(&rig.pg).contains("shop_copy"));
    assert_eq!(pg_fingerprint(&rig.pg, "shop_copy"), source);
    assert_eq!(db_conn_limit(&rig.pg, "shop_copy"), "-1");
    assert_eq!(
        outcome_code(&record_of(&rig.agent, "restore-1")),
        Some("db_restore_complete")
    );

    // A database a `DROP DATABASE` left half dropped (`datconnlimit = -2`) is
    // still the agent's to remove.
    let hub = rig.hub(DbHooks {
        stop_after: Some("restoring"),
        ..Default::default()
    });
    let target = db_target(&rig.plan, "shop_half", &rig.sysid);
    let done = restore_into(&rig.agent, &hub, "restore-2", &rig.plan, target).await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    rig.pg.psql(
        "postgres",
        "UPDATE pg_catalog.pg_database SET datconnlimit = -2 WHERE datname = 'shop_half'",
    );
    rig.repair().await;
    assert!(!databases(&rig.pg).contains("shop_half"));
    let record = record_of(&rig.agent, "restore-2");
    assert_eq!(
        outcome_code(&record),
        Some("db_restore_interrupted"),
        "{record}"
    );
}

/// The name of the temporary database of a replacement of `db`, if one exists.
fn temp_database(pg: &TempPg, db: &str) -> Option<String> {
    let found = pg.psql(
        "postgres",
        &format!(
            "SELECT coalesce(string_agg(datname, ','), '') FROM pg_database WHERE datname LIKE '{db}\\_restoring\\_%'"
        ),
    );
    (!found.is_empty()).then_some(found)
}

/// `{db}_restoring_YYYY_MM_DD`, an optional `_2` to `_9`, and four hex digits.
fn is_unguessable_temp(name: &str, db: &str) -> bool {
    let Some(rest) = name.strip_prefix(&format!("{db}_restoring_")) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('_').collect();
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &str| {
        s.len() == 4
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    match parts.as_slice() {
        [y, m, d, h] => digits(y, 4) && digits(m, 2) && digits(d, 2) && hex(h),
        [y, m, d, n, h] => {
            digits(y, 4)
                && digits(m, 2)
                && digits(d, 2)
                && n.len() == 1
                && ('2'..='9').contains(&n.chars().next().unwrap_or('0'))
                && hex(h)
        }
        _ => false,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_temp_closed_and_unguessable() {
    let rig = Rig::start_with(false, limited_shop).await;
    let hub = rig.hub(DbHooks {
        delay_after: Some(("restoring", Duration::from_secs(8))),
        ..Default::default()
    });
    start_restore(&rig.agent, &hub, "replace-1", &rig.plan, rig.target());
    until("the temporary database was not created", || {
        temp_database(&rig.pg, "shop").is_some()
    })
    .await;
    let temp = temp_database(&rig.pg, "shop").unwrap();
    assert!(is_unguessable_temp(&temp, "shop"), "{temp}");
    assert_eq!(db_conn_limit(&rig.pg, &temp), "0");
    assert_eq!(public_rights(&rig.pg, &temp), "none");
    assert!(
        rig.pg.try_psql_limited(&temp, "SELECT 1").is_err(),
        "a role without SUPERUSER got into the temporary database"
    );

    let done = wait(&hub, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_eq!(db_conn_limit(&rig.pg, "shop"), "-1");
    assert!(rig.allows_connections("shop"));
    assert!(temp_database(&rig.pg, "shop").is_none());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_replace_leaves_a_database_the_dba_closed() {
    let rig = Rig::start(false).await;
    let oid = rig.pg.oid("shop");

    // The DBA closes `shop` while the snapshot is restored: the job gives up
    // and does not open what it did not close.
    let hub = rig.hub(DbHooks {
        delay_after: Some(("restoring", Duration::from_secs(6))),
        ..Default::default()
    });
    start_restore(&rig.agent, &hub, "replace-1", &rig.plan, rig.target());
    until("the temporary database was not created", || {
        temp_database(&rig.pg, "shop").is_some()
    })
    .await;
    rig.pg.psql(
        "postgres",
        "ALTER DATABASE shop WITH ALLOW_CONNECTIONS false",
    );
    let done = wait(&hub, "replace-1").await;
    assert_eq!(done.error_code, "db_restore_pending", "{done:?}");
    assert!(!rig.allows_connections("shop"), "{done:?}");
    assert!(
        !done.error_message.contains("accepts connections"),
        "{done:?}"
    );
    assert_eq!(databases(&rig.pg), "postgres,shop,template0,template1");
    assert_eq!(rig.pg.oid("shop"), oid);

    // The agent stops while it restores, the DBA closes `shop`, the repair
    // removes the temporary database and leaves `shop` as the DBA left it.
    rig.pg.psql(
        "postgres",
        "ALTER DATABASE shop WITH ALLOW_CONNECTIONS true",
    );
    let hub = rig.hub(DbHooks {
        stop_after: Some("restoring"),
        ..Default::default()
    });
    let done = rig.replace(&hub, "replace-2").await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    rig.pg.psql(
        "postgres",
        "ALTER DATABASE shop WITH ALLOW_CONNECTIONS false",
    );
    rig.repair().await;
    assert!(!rig.allows_connections("shop"));
    assert_eq!(databases(&rig.pg), "postgres,shop,template0,template1");
    assert_eq!(rig.pg.oid("shop"), oid);
    let record = record_of(&rig.agent, "replace-2");
    assert_eq!(
        outcome_code(&record),
        Some("db_replace_interrupted"),
        "{record}"
    );
    assert!(
        !record["outcome"]["message"]
            .as_str()
            .unwrap()
            .contains("accepts connections"),
        "{record}"
    );
}

impl TempPg {
    /// A second cluster that is a copy of this one: the same
    /// `system_identifier`, a directory, a socket and a port of its own.
    fn clone_cluster(&mut self) -> TempPg {
        self.stop();
        let dir = tempfile::Builder::new()
            .prefix("lspg")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().to_path_buf();
        let (data, socket_dir) = (root.join("data"), root.join("sock"));
        std::fs::create_dir_all(&socket_dir).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Some((uid, gid)) = self.ids {
            for path in [&root, &socket_dir] {
                std::os::unix::fs::chown(path, Some(uid), Some(gid)).unwrap();
            }
        }
        let status = Command::new("cp")
            .arg("-a")
            .arg(&self.data)
            .arg(&data)
            .status()
            .unwrap();
        assert!(status.success(), "cp of the data directory failed");
        self.restart();
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let child = spawn_postgres(&self.bin, &data, &socket_dir, port, self.ids, &[]);
        let pg = TempPg {
            _dir: dir,
            socket_dir,
            port,
            account: self.account.clone(),
            bin: self.bin.clone(),
            data,
            child: Some(child),
            ids: self.ids,
            settings: Vec::new(),
        };
        pg.wait_ready();
        pg
    }
}

/// The PostgreSQL servers the listing of the agent shows: port and identifier.
async fn listed_servers(jobs: &DbJobs, agent: &TestAgent) -> Vec<(u32, String)> {
    let stop = tokio_util::sync::CancellationToken::new();
    let found = lodestore_agent::discovery::Discovery::spawn(
        jobs.discovery.clone(),
        agent.paths.clone(),
        stop.clone(),
    );
    let mut facts = None;
    until("discovery found nothing", || {
        facts = found.current();
        facts.is_some()
    })
    .await;
    stop.cancel();
    facts
        .unwrap()
        .databases
        .iter()
        .map(|server| (server.port, server.server_id.clone()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL server binaries"]
async fn db_pg_cluster_by_identifier_and_port() {
    let mut first = TempPg::start();
    shop(&first);
    let dir = tempfile::tempdir().unwrap();
    let agent = local_agent(&dir.path().join("agent")).await;
    let sysid = first.sysid();
    let done = backup(
        &hub_for(&agent, first.jobs()),
        "backup-1",
        &sysid,
        &first.oid("shop"),
    )
    .await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let plan = plan_named(&agent, "shop").await;

    let second = first.clone_cluster();
    assert_eq!(second.sysid(), sysid);
    let jobs = TempPg::jobs_for(&[&first, &second], FilePolicy::system());
    let listed = listed_servers(&jobs, &agent).await;
    assert_eq!(
        listed,
        [(u32::from(first.port), sysid.clone())],
        "the listing shows one server of this identifier"
    );

    let on_second = |name: &str| DatabaseTarget {
        port: u32::from(second.port),
        ..db_target(&plan, name, &sysid)
    };
    let hub = hub_for(&agent, jobs.clone());
    let done = restore_into(&agent, &hub, "restore-1", &plan, on_second("shop_second")).await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert!(
        databases(&second).contains("shop_second"),
        "second: {}, first: {}",
        databases(&second),
        databases(&first)
    );
    assert!(!databases(&first).contains("shop_second"));

    // The agent stops while it restores into the second cluster: the record
    // names that cluster, and the repair works there only.
    let crashing = hub_for(
        &agent,
        DbJobs {
            hooks: DbHooks {
                stop_after: Some("restoring"),
                ..Default::default()
            },
            ..jobs.clone()
        },
    );
    let done = restore_into(&agent, &crashing, "crash-1", &plan, on_second("shop_half")).await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    assert!(databases(&second).contains("shop_half"));
    let record = record_of(&agent, "crash-1");
    assert_eq!(
        record["data_dir"],
        second.data.to_str().unwrap(),
        "{record}"
    );
    first.psql("postgres", "CREATE DATABASE shop_half");
    lodestore_agent::db::repair_at_start(&agent.paths, &jobs, Duration::from_secs(60)).await;
    assert!(!databases(&second).contains("shop_half"));
    assert!(databases(&first).contains("shop_half"));
    let record = record_of(&agent, "crash-1");
    assert_eq!(
        outcome_code(&record),
        Some("db_restore_interrupted"),
        "{record}"
    );
}
