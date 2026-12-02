#![cfg(target_os = "linux")]

use crate::common::{TestAgent, local_agent, snapshots};
use crate::ct_restore::{MemPlan, StoreFetch};

use std::collections::HashMap;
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
use lodestore_format::crypto::BlobId;
use lodestore_format::db::{DbEngine, check_manifest, check_top};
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
    AgentMessage, ChunkLoc, DatabaseKind, DatabaseTarget, JobAssign, JobFinished, JobOutcome,
    JobSpec, PlanEntry, PlanItem, RestorePlanBatch, RestoreSpec, RestoreTotals, SourceInstance,
    SourceSelector,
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

async fn wait(hub: &JobHub, id: &str) -> JobFinished {
    let mut all = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        all.extend(hub.outbound());
        if let Some(done) = finished(&all, id) {
            return done;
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
    child: Child,
    ids: Option<(u32, u32)>,
}

fn newest_bin() -> PathBuf {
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
        let status = run(
            bin.join("initdb"),
            &[
                "-D",
                data.to_str().unwrap(),
                "--auth-local=peer",
                "--auth-host=reject",
                "-U",
                &account,
                "-E",
                "UTF8",
            ],
        )
        .stdout(Stdio::null())
        .status()
        .unwrap();
        assert!(status.success(), "initdb failed");
        let hba = data.join("pg_hba.conf");
        let rules = std::fs::read_to_string(&hba).unwrap();
        std::fs::write(&hba, format!("local all backup scram-sha-256\n{rules}")).unwrap();
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let child = run(
            bin.join("postgres"),
            &[
                "-D",
                data.to_str().unwrap(),
                "-k",
                socket_dir.to_str().unwrap(),
                "-p",
                &port.to_string(),
                "-c",
                "listen_addresses=",
                "-c",
                "fsync=off",
            ],
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
        let pg = TempPg {
            _dir: dir,
            socket_dir,
            port,
            account,
            bin,
            child,
            ids,
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while pg.try_psql("postgres", "SELECT 1").is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "PostgreSQL did not start"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        pg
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
                db,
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
            &format!("SELECT oid FROM pg_database WHERE datname = '{db}'"),
        )
    }

    /// A superuser `backup` that the cluster lets in only with a password
    /// from a file, the file, and the `agent.yaml` that names it. Returns the
    /// policy under which the agent accepts the file.
    pub fn password_login(&self, secrets: &Path, agent: &TestAgent, password: &str) -> FilePolicy {
        self.psql(
            "postgres",
            &format!("CREATE ROLE backup LOGIN SUPERUSER PASSWORD '{password}'"),
        );
        std::fs::create_dir_all(secrets).unwrap();
        std::fs::set_permissions(secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        let secrets = secrets.canonicalize().unwrap();
        let file = secrets.join("pgpass");
        std::fs::write(&file, format!("*:*:*:backup:{password}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::create_dir_all(&agent.paths.config_dir).unwrap();
        let yaml = agent.paths.agent_yaml();
        std::fs::write(
            &yaml,
            format!(
                "databases:\n  postgres:\n    - port: {}\n      user: backup\n      password_file: {}\n",
                self.port,
                file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
        FilePolicy {
            owner: rustix::process::geteuid().as_raw(),
            trust_from: secrets,
        }
    }
}

impl Drop for TempPg {
    fn drop(&mut self) {
        if let Some(pid) = rustix::process::Pid::from_raw(self.child.id() as i32) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::INT);
        }
        let _ = self.child.wait();
    }
}

struct Plan {
    repo_id: [u8; 16],
    k_id: [u8; 32],
    batches: Vec<RestorePlanBatch>,
    manifest: Vec<u8>,
}

/// What the server sends for the two files of a database snapshot.
async fn plan_of(agent: &TestAgent, id: &BlobId, snapshot: &Snapshot) -> Plan {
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
    while let Some(step) = walk.next(&mut reader).await.unwrap() {
        let PlanStep::Entry(mut node) = step else {
            continue;
        };
        let mut locs = Vec::new();
        assert_eq!(node.r#type, NodeType::File as i32);
        files += 1;
        bytes += node.size;
        let found = reader.chunk_locations(&node).await.unwrap();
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

async fn restore_into(
    agent: &TestAgent,
    hub: &Arc<JobHub>,
    id: &str,
    plan: &Plan,
    target: DatabaseTarget,
) -> JobFinished {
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
    wait(hub, id).await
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
    let policy = source.password_login(&dir.path().join("secrets"), &agent, "canary-9f2c");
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
