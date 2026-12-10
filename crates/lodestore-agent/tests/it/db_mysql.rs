#![cfg(target_os = "linux")]

use crate::common::{TestAgent, local_agent, snapshots};
use crate::db_pg::{Plan, plan_of, restore_into};

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lodestore_agent::db::{ClientRoots, DbHooks, DbJobs, FilePolicy};
use lodestore_agent::discovery::Config;
use lodestore_agent::jobs::JobHub;
use lodestore_format::crypto::BlobId;
use lodestore_format::db::{BinlogState, DbEngine, DbMeta, NonTxMode, check_manifest, check_top};
use lodestore_format::pb::Node;
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::store::LocalFsStore;
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::plan_item::Kind;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    AgentMessage, DatabaseKind, DatabaseTarget, JobAssign, JobFinished, JobOutcome, JobSpec,
    SourceInstance, SourceSelector,
};
use proptest::arbitrary::any;
use proptest::strategy::{Strategy, ValueTree};
use prost::Message;

const WAIT: Duration = Duration::from_secs(180);
const PAUSE: Duration = Duration::from_millis(20);
const CANARY: &str = "CANARY-pw-4711";

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A MariaDB server of its own in a temporary directory, reached only over
/// a socket as the account that started it.
pub(crate) struct TempMaria {
    _dir: tempfile::TempDir,
    pub socket: PathBuf,
    pub account: String,
    child: Child,
}

impl TempMaria {
    pub fn start(extra: &[&str]) -> TempMaria {
        let dir = tempfile::Builder::new()
            .prefix("lsmy")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (account, ids) = if rustix::process::geteuid().is_root() {
            ("nobody".to_string(), Some((65534, 65534)))
        } else {
            let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
                .unwrap()
                .trim()
                .to_string();
            (user, None)
        };
        if let Some((uid, gid)) = ids {
            std::os::unix::fs::chown(&root, Some(uid), Some(gid)).unwrap();
        }
        let (data, socket) = (root.join("data"), root.join("s.sock"));
        let run = |program: &str, args: Vec<String>| {
            let mut cmd = Command::new(program);
            cmd.args(args)
                .env_clear()
                .env("LC_ALL", "C")
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
            if let Some((uid, gid)) = ids {
                cmd.uid(uid).gid(gid);
            }
            cmd
        };
        let status = run(
            "mariadb-install-db",
            vec![
                "--no-defaults".into(),
                format!("--datadir={}", data.display()),
                "--auth-root-authentication-method=normal".into(),
                "--skip-test-db".into(),
                format!("--tmpdir={}", root.display()),
            ],
        )
        .output()
        .expect("mariadb-install-db: apt-get install mariadb-server");
        assert!(
            status.status.success(),
            "mariadb-install-db failed: {}{}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
        let mut args = vec![
            "--no-defaults".to_string(),
            format!("--datadir={}", data.display()),
            format!("--socket={}", socket.display()),
            format!("--pid-file={}", root.join("pid").display()),
            format!("--log-error={}", root.join("error.log").display()),
            format!("--tmpdir={}", root.display()),
            "--skip-networking".into(),
            "--performance-schema=OFF".into(),
            "--innodb-buffer-pool-size=64M".into(),
        ];
        args.extend(
            extra
                .iter()
                .map(|a| a.replace("{dir}", &root.display().to_string())),
        );
        let child = run("mariadbd", args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("mariadbd: apt-get install mariadb-server");
        let maria = TempMaria {
            _dir: dir,
            socket,
            account,
            child,
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(90);
        while maria.try_sql("SELECT 1").is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "MariaDB did not start: {}",
                std::fs::read_to_string(root.join("error.log")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        maria
    }

    fn client(&self) -> Command {
        let mut cmd = Command::new("mariadb");
        cmd.args([
            "--no-defaults",
            "--user=root",
            "--batch",
            "--skip-column-names",
            "--default-character-set=utf8mb4",
        ])
        .arg(format!("--socket={}", self.socket.display()))
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        if rustix::process::geteuid().is_root() {
            cmd.uid(65534).gid(65534);
        }
        cmd
    }

    fn try_sql(&self, sql: &str) -> Result<String, String> {
        let out = self
            .client()
            .args(["-e", sql])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    pub fn sql(&self, sql: &str) -> String {
        self.try_sql(sql)
            .unwrap_or_else(|e| panic!("mariadb {sql}: {e}"))
    }

    /// A script on stdin, so that `DELIMITER` works and no value reaches an argv.
    pub fn script(&self, sql: &str) {
        self.script_in("utf8mb4", sql);
    }

    /// The same, from a session in the character set `charset`.
    pub fn script_in(&self, charset: &str, sql: &str) {
        use std::io::Write;
        let mut child = self
            .client()
            .arg(format!("--default-character-set={charset}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(sql.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for TempMaria {
    fn drop(&mut self) {
        if let Some(pid) = rustix::process::Pid::from_raw(self.child.id() as i32) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let _ = self.child.wait();
    }
}

struct Opts<'a> {
    server: &'a [&'a str],
    /// The content of the option file of the agent; none: the agent logs in as root.
    option_file: Option<String>,
    /// The body of the `mariadb-dump` the agent starts; none: the real one.
    dump: Option<&'a str>,
    /// `restore.allow_db_in_place` of `agent.yaml`.
    in_place: bool,
}

impl Default for Opts<'_> {
    fn default() -> Self {
        Opts {
            server: &[],
            option_file: Some(format!("[client]\nuser=backup\npassword={CANARY}\n")),
            dump: None,
            in_place: true,
        }
    }
}

struct Env {
    maria: TempMaria,
    dir: tempfile::TempDir,
    agent: TestAgent,
    hub: Arc<JobHub>,
    jobs: DbJobs,
    uuid: String,
    log: PathBuf,
}

fn private(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn wrapper(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

impl Env {
    async fn start(opts: Opts<'_>) -> Env {
        let maria = TempMaria::start(opts.server);
        maria.script(&format!(
            "CREATE USER backup@localhost IDENTIFIED BY '{CANARY}'; \
             GRANT ALL ON *.* TO backup@localhost WITH GRANT OPTION;"
        ));
        let dir = tempfile::Builder::new()
            .prefix("lsagent")
            .tempdir_in("/tmp")
            .unwrap();
        let agent = local_agent(&dir.path().join("agent")).await;
        let log = dir.path().join("clients.log");
        let bin = dir.path().join("clients/usr/bin");
        std::fs::create_dir_all(&bin).unwrap();
        for dir in [
            dir.path().join("clients"),
            dir.path().join("clients/usr"),
            bin.clone(),
        ] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        wrapper(
            &bin.join("mariadb"),
            &format!(
                "echo \"mariadb $*\" >> {}\nexec /usr/bin/mariadb \"$@\"",
                log.display()
            ),
        );
        let dump = opts.dump.unwrap_or("exec /usr/bin/mariadb-dump \"$@\"");
        wrapper(
            &bin.join("mariadb-dump"),
            &format!(
                "echo \"mariadb-dump $*\" >> {}\ncase \"$1\" in --version) exec /usr/bin/mariadb-dump \"$@\";; esac\n{dump}",
                log.display()
            ),
        );
        let mut yaml = String::new();
        if opts.in_place {
            yaml.push_str("restore:\n  allow_db_in_place: true\n");
        }
        if let Some(content) = &opts.option_file {
            let file = dir.path().join("my.cnf");
            private(&file, content);
            yaml.push_str(&format!(
                "databases:\n  mysql:\n    - {{socket: {}, options_file: {}}}\n",
                maria.socket.display(),
                file.display()
            ));
        }
        if !yaml.is_empty() {
            std::fs::create_dir_all(&agent.paths.config_dir).unwrap();
            private(&agent.paths.agent_yaml(), &yaml);
        }
        let hub = JobHub::open_with_tick(&agent.paths, &agent.agent_id, PAUSE).unwrap();
        let jobs = DbJobs {
            discovery: Config {
                mysql_sockets: vec![maria.socket.clone()],
                mysql_user: maria.account.clone(),
                ..Config::proxmox_only(PathBuf::from("/nonexistent"))
            },
            clients: ClientRoots {
                root: dir.path().join("clients"),
                owner: euid(),
            },
            file_policy: FilePolicy {
                owner: euid(),
                trust_from: dir.path().to_path_buf(),
            },
            hooks: DbHooks::default(),
            ..DbJobs::system()
        };
        hub.set_db(jobs.clone());
        let mut env = Env {
            maria,
            dir,
            agent,
            hub,
            jobs,
            uuid: String::new(),
            log,
        };
        env.uuid = env.discover().await;
        env
    }

    /// The agent makes up the identifier of a MariaDB server the first time
    /// it looks at it; a job for a key that does not exist makes it look.
    async fn discover(&self) -> String {
        let done = self
            .backup_key(
                "mysql/00000000-0000-4000-8000-000000000001/none",
                "prime",
                "",
            )
            .await
            .0;
        assert_eq!(done.error_code, "source_not_found", "{done:?}");
        let text = std::fs::read_to_string(self.agent.paths.mariadb_ids()).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        json["servers"][0]["uuid"].as_str().unwrap().to_string()
    }

    async fn backup_key(
        &self,
        key: &str,
        id: &str,
        non_transactional: &str,
    ) -> (JobFinished, Vec<AgentMessage>) {
        self.hub.handle(ServerBody::JobAssign(JobAssign {
            job_id: id.into(),
            spec: Some(JobSpec {
                policy_name: "db".into(),
                source: Some(SourceSelector {
                    r#type: "mysql".into(),
                    non_transactional: non_transactional.into(),
                    ..Default::default()
                }),
                instance: Some(SourceInstance {
                    key: key.into(),
                    vmid: 0,
                }),
                max_runtime_s: 600,
                ..Default::default()
            }),
            restore: None,
        }));
        wait_all(&self.hub, id).await
    }

    async fn backup(&self, schema: &str, id: &str) -> (JobFinished, Vec<AgentMessage>) {
        let encoded: String = schema
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    char::from(b).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect();
        self.backup_key(&format!("mysql/{}/{encoded}", self.uuid), id, "")
            .await
    }

    fn clients_log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn latest(&self) -> (BlobId, Plan, DbMeta) {
        let listed = snapshots(&self.agent).await;
        let entry = listed.last().expect("a snapshot");
        let (_, meta) = check_manifest(&entry.snapshot).unwrap();
        (
            entry.id,
            plan_of(&self.agent, &entry.id, &entry.snapshot).await,
            meta,
        )
    }

    async fn file(&self, id: &BlobId, name: &str) -> String {
        let store = LocalFsStore::new(self.agent.repo_root.clone());
        let repo = Repository::open(&store, self.agent.password.as_bytes())
            .await
            .unwrap();
        let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
        let mut out = Vec::new();
        reader
            .dump_file(id, format!("/{name}").as_bytes(), &mut out)
            .await
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    async fn restore(&self, plan: &Plan, name: &str, id: &str) -> JobFinished {
        restore_into(&self.agent, &self.hub, id, plan, self.target(plan, name)).await
    }

    fn target(&self, plan: &Plan, name: &str) -> DatabaseTarget {
        DatabaseTarget {
            database: name.into(),
            kind: DatabaseKind::Mysql as i32,
            server_id: self.uuid.clone(),
            source_engine: "mariadb".into(),
            manifest: plan.manifest.clone(),
            ..Default::default()
        }
    }

    fn checksum(&self, schema: &str, table: &str) -> String {
        let row = self
            .maria
            .sql(&format!("CHECKSUM TABLE `{schema}`.`{table}`"));
        row.split('\t').nth(1).unwrap().to_string()
    }
}

async fn wait_all(hub: &JobHub, id: &str) -> (JobFinished, Vec<AgentMessage>) {
    let mut all = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        all.extend(hub.outbound());
        let done = all.iter().find_map(|m| match &m.body {
            Some(AgentBody::JobFinished(f)) if f.job_id == id => Some(f.clone()),
            _ => None,
        });
        if let Some(done) = done {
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

fn text_of(messages: &[AgentMessage]) -> String {
    messages.iter().map(|m| format!("{m:?}\n")).collect()
}

fn succeeded(done: &JobFinished) {
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
}

/// Whether `needle` shows up in the command line of any process while `stop` is not set.
fn watch_cmdlines(
    needle: impl Into<String>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<bool> {
    let needle: String = needle.into();
    std::thread::spawn(move || {
        let mut seen = false;
        while !stop.load(Ordering::Relaxed) {
            for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
                let name = entry.file_name();
                if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) {
                    seen |= cmdline
                        .windows(needle.len())
                        .any(|w| w == needle.as_bytes());
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        seen
    })
}

fn top_names(plan: &Plan) -> Vec<Node> {
    plan.batches
        .iter()
        .flat_map(|b| &b.items)
        .filter_map(|i| match &i.kind {
            Some(Kind::Entry(e)) => Some(Node::decode(e.node.as_slice()).unwrap()),
            _ => None,
        })
        .collect()
}

const SHOP: &str = "CREATE DATABASE shop; USE shop; \
    CREATE TABLE items (id int PRIMARY KEY, name text, data blob) ENGINE=InnoDB; \
    CREATE TABLE notes (id int AUTO_INCREMENT PRIMARY KEY, body text) ENGINE=InnoDB; \
    INSERT INTO items SELECT seq, CONCAT('item ', seq, ' ünï©ødé ✓'), UNHEX(MD5(seq)) \
      FROM seq_1_to_5000; \
    INSERT INTO notes (body) VALUES ('привет'), ('日本語'), (''); \
    CREATE VIEW item_names AS SELECT id, name FROM items WHERE id % 2 = 0;";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_backup_restore_roundtrip() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(SHOP);

    let stop = Arc::new(AtomicBool::new(false));
    let watcher = watch_cmdlines(CANARY, Arc::clone(&stop));
    let (done, messages) = env.backup("shop", "backup-1").await;
    stop.store(true, Ordering::Relaxed);
    assert!(
        !watcher.join().unwrap(),
        "the password of the option file was in a command line"
    );
    succeeded(&done);
    assert!(!text_of(&messages).contains(CANARY));
    assert!(!env.clients_log().contains(CANARY));

    let (id, plan, meta) = env.latest().await;
    assert_eq!(meta.engine, DbEngine::Mariadb);
    assert_eq!(meta.database, "shop");
    assert_eq!(meta.client_tool, "mariadb-dump");
    assert_eq!(meta.binlog, Some(BinlogState::Off));
    assert_eq!(meta.nontx, None);
    assert!(meta.db_size > 0);
    assert_eq!(meta.create["charset"], "utf8mb4");
    let nodes = top_names(&plan);
    let top = check_top(DbEngine::Mariadb, &nodes).unwrap();
    assert_eq!(top.dump.name, b"database.sql");
    assert_eq!(top.side.name, b"grants.sql");
    let dump = env.file(&id, "database.sql").await;
    assert_eq!(dump.lines().last(), Some("-- Dump completed"));

    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    let result = done.restore.unwrap().database.unwrap();
    assert_eq!(result.database, "shop_copy");
    assert!(!result.replaced);
    for table in ["items", "notes"] {
        let (a, b) = (
            env.checksum("shop", table),
            env.checksum("shop_copy", table),
        );
        assert_eq!(a, b, "table {table} differs");
    }
    let view = |db: &str| {
        env.maria
            .sql(&format!("SELECT COUNT(*), SUM(id) FROM `{db}`.item_names"))
    };
    assert_eq!(view("shop"), view("shop_copy"));
    assert_eq!(
        env.maria.sql("SELECT COUNT(*) FROM shop_copy.items"),
        "5000"
    );
    assert_eq!(
        env.maria
            .sql("SELECT body FROM shop_copy.notes WHERE id = 2"),
        "日本語"
    );
    let records = env.agent.paths.state_dir.join("db-restore");
    assert_eq!(std::fs::read_dir(&records).map_or(0, Iterator::count), 0);

    let refused = env.restore(&plan, "shop_copy", "restore-2").await;
    assert_eq!(refused.outcome, JobOutcome::Failed as i32);
    assert_eq!(refused.error_code, "db_exists", "{refused:?}");

    // A cut dump fails the restore and only the schema this job made is removed.
    env.maria.sql("CREATE DATABASE keepme");
    let mut cut = Plan {
        batches: plan.batches.clone(),
        manifest: plan.manifest.clone(),
        ..plan
    };
    for item in cut.batches.iter_mut().flat_map(|b| &mut b.items) {
        if let Some(Kind::Entry(entry)) = &mut item.kind
            && Node::decode(entry.node.as_slice()).unwrap().name == b"database.sql"
        {
            entry.chunks.pop();
        }
    }
    let failed = env.restore(&cut, "shop_cut", "restore-3").await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    let names = env.maria.sql("SHOW DATABASES");
    assert!(!names.contains("shop_cut"), "{names}");
    assert!(
        names.contains("keepme") && names.contains("shop_copy"),
        "{names}"
    );
    assert_eq!(std::fs::read_dir(&records).map_or(0, Iterator::count), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_sandbox_line_passes() {
    let maria = TempMaria::start(&[]);
    maria.script(SHOP);
    let dump = Command::new("mariadb-dump")
        .args([
            "--no-defaults",
            "--user=root",
            "--single-transaction",
            "--routines",
            "--events",
        ])
        .arg(format!("--socket={}", maria.socket.display()))
        .args(["--skip-dump-date", "--", "shop"])
        .output()
        .unwrap();
    assert!(dump.status.success());
    let first = String::from_utf8_lossy(&dump.stdout)
        .lines()
        .next()
        .unwrap()
        .to_string();
    eprintln!("first line of the dump: {first}");
    maria.sql("CREATE DATABASE sandboxed");
    let mut client = maria
        .client_with(["--binary-mode", "--database=sandboxed"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        client
            .stdin
            .take()
            .unwrap()
            .write_all(&dump.stdout)
            .unwrap();
    }
    let out = client.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(maria.sql("SELECT COUNT(*) FROM sandboxed.items"), "5000");
}

impl TempMaria {
    fn client_with<const N: usize>(&self, extra: [&str; N]) -> Command {
        let mut cmd = self.client();
        cmd.args(extra);
        cmd
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_nontx_warn() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(SHOP);
    env.maria
        .sql("CREATE TABLE shop.legacy (id int) ENGINE=Aria");
    let (done, messages) = env.backup("shop", "backup-1").await;
    assert_eq!(done.outcome, JobOutcome::Warnings as i32, "{done:?}");
    assert!(text_of(&messages).contains("db_nontx_tables"));
    let (_, _, meta) = env.latest().await;
    let nontx = meta.nontx.unwrap();
    assert_eq!(nontx.mode, NonTxMode::Warn);
    assert_eq!(
        (nontx.total, nontx.tables),
        (1, vec!["legacy(Aria)".to_string()])
    );
    assert!(env.clients_log().contains("--single-transaction"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_nontx_fail() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(SHOP);
    env.maria
        .sql("CREATE TABLE shop.legacy (id int) ENGINE=MyISAM");
    let (done, _) = env
        .backup_key(&format!("mysql/{}/shop", env.uuid), "backup-1", "fail")
        .await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_nontx_tables");
    assert!(done.error_message.contains("legacy(MyISAM)"), "{done:?}");
    assert!(snapshots(&env.agent).await.is_empty());
    assert!(!env.clients_log().contains("mariadb-dump --defaults"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_nontx_lock() {
    let env = Env::start(Opts {
        server: &["--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria.script(SHOP);
    env.maria
        .sql("CREATE TABLE shop.legacy (id int) ENGINE=Aria");
    let (done, _) = env
        .backup_key(&format!("mysql/{}/shop", env.uuid), "backup-1", "lock")
        .await;
    succeeded(&done);
    let log = env.clients_log();
    let dump_line = log
        .lines()
        .find(|l| l.starts_with("mariadb-dump --defaults"))
        .unwrap();
    assert!(dump_line.contains("--lock-tables"), "{dump_line}");
    assert!(!dump_line.contains("--single-transaction"), "{dump_line}");
    assert!(!dump_line.contains("--master-data"), "{dump_line}");
    let (_, _, meta) = env.latest().await;
    assert_eq!(meta.binlog, Some(BinlogState::Unavailable));
    assert_eq!(meta.nontx.unwrap().mode, NonTxMode::Lock);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_binlog_on() {
    let env = Env::start(Opts {
        server: &["--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria.script(SHOP);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (id, _, meta) = env.latest().await;
    let dump = env.file(&id, "database.sql").await;
    let line = dump
        .lines()
        .find(|l| l.starts_with("-- CHANGE MASTER TO MASTER_LOG_FILE="))
        .expect("the position in the header of the dump");
    let Some(BinlogState::On { file, pos, .. }) = meta.binlog else {
        panic!("binlog: {:?}", meta.binlog);
    };
    assert!(
        line.contains(&format!("MASTER_LOG_FILE='{file}', MASTER_LOG_POS={pos};")),
        "{line}"
    );
    assert!(env.clients_log().contains("--master-data=2"));

    // A login without RELOAD cannot take the position: unavailable, no flag.
    env.maria.script(&format!(
        "CREATE USER limited@localhost IDENTIFIED BY '{CANARY}'; \
         GRANT SELECT, SHOW VIEW, TRIGGER, EVENT, LOCK TABLES, SHOW CREATE ROUTINE ON *.* TO limited@localhost;"
    ));
    private(
        &env.dir.path().join("my.cnf"),
        &format!("[client]\nuser=limited\npassword={CANARY}\n"),
    );
    let before = env.clients_log().lines().count();
    let (done, _) = env.backup("shop", "backup-2").await;
    succeeded(&done);
    let (_, _, meta) = env.latest().await;
    assert_eq!(meta.binlog, Some(BinlogState::Unavailable));
    let log = env.clients_log();
    let new: Vec<&str> = log.lines().skip(before).collect();
    let dump_line = new
        .iter()
        .find(|l| l.starts_with("mariadb-dump --defaults"))
        .unwrap();
    assert!(!dump_line.contains("--master-data"), "{dump_line}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_binlog_off() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(SHOP);
    let (done, messages) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    assert_eq!(done.warnings_total, 0);
    assert!(!text_of(&messages).contains("binlog"));
    let (_, _, meta) = env.latest().await;
    assert_eq!(meta.binlog, Some(BinlogState::Off));
    assert!(!env.clients_log().contains("--master-data"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_grants_file() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(SHOP);
    env.maria.script(
        "CREATE DATABASE other; CREATE TABLE other.t (id int);\
         CREATE USER app@'%' IDENTIFIED BY 'x1'; GRANT SELECT, INSERT ON shop.* TO app@'%';\
         CREATE USER rpt@localhost IDENTIFIED BY 'x2'; GRANT SELECT ON shop.notes TO rpt@localhost;\
         CREATE USER other@'%' IDENTIFIED BY 'x3'; GRANT SELECT ON other.* TO other@'%';",
    );
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (id, plan, _) = env.latest().await;
    let grants = env.file(&id, "grants.sql").await;
    assert!(grants.contains("CREATE USER `app`@`%`"), "{grants}");
    assert!(grants.contains("CREATE USER `rpt`@`localhost`"), "{grants}");
    assert!(
        grants.contains("GRANT SELECT, INSERT ON `shop`.* TO `app`@`%`"),
        "{grants}"
    );
    assert!(
        grants.contains("GRANT SELECT ON `shop`.`notes` TO `rpt`@`localhost`"),
        "{grants}"
    );
    assert!(!grants.contains("other"), "{grants}");

    env.maria.sql("DROP USER app@'%', rpt@localhost");
    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    assert_eq!(
        env.maria
            .sql("SELECT COUNT(*) FROM mysql.global_priv WHERE User IN ('app', 'rpt')"),
        "0"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_truncated_dump_rejected() {
    let env = Env::start(Opts {
        dump: Some("/usr/bin/mariadb-dump \"$@\" | head -n -3\nexit 0"),
        ..Opts::default()
    })
    .await;
    env.maria.script(SHOP);
    let (done, _) = env.backup("shop", "backup-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_dump_failed", "{done:?}");
    assert!(snapshots(&env.agent).await.is_empty());
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_option_file_echo_never_leaves() {
    let buf = LogBuf::default();
    let writer = buf.clone();
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );
    // The client of the probes reads [client] and [mariadb] and is content; the
    // dump client also reads its own group, where the canary is.
    let cases = [
        ("pasword", "[mariadb-dump]\npasword=CANARY-echo-1\n"),
        ("user", "[mariadb-dump]\nuser=CANARY-echo-2\n"),
        ("host", "[mariadb-dump]\nhost=CANARY-echo-3\n"),
        ("ssl-mode", "[mariadb-dump]\nssl-mode=CANARY-echo-4\n"),
    ];
    let env = Env::start(Opts::default()).await;
    env.maria.script(SHOP);
    let option_file = env.dir.path().join("my.cnf");
    for (i, (name, group)) in cases.iter().enumerate() {
        private(
            &option_file,
            &format!("[client]\nuser=backup\npassword={CANARY}\n{group}"),
        );
        let (done, messages) = env.backup("shop", &format!("backup-{i}")).await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{name}: {done:?}");
        assert_eq!(done.error_code, "db_dump_failed", "{name}: {done:?}");
        eprintln!("{name}: error_message = {}", done.error_message);
        let shown = format!("{}\n{}", text_of(&messages), done.error_message);
        for secret in [CANARY, "CANARY-echo"] {
            assert!(!shown.contains(secret), "{name}: {shown}");
        }
        assert!(snapshots(&env.agent).await.is_empty());
    }
    let logs =
        String::from_utf8_lossy(&buf.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    for secret in [CANARY, "CANARY-echo"] {
        assert!(!logs.contains(secret), "{logs}");
    }
}

const LATIN1_OBJECTS: &str = "CREATE DATABASE shop; USE shop; \
    CREATE TABLE log (t datetime(6)); \
    CREATE TABLE items (id int PRIMARY KEY) ENGINE=InnoDB; INSERT INTO items VALUES (1), (2); \
    ALTER DATABASE shop CHARACTER SET latin1; \
    CREATE PROCEDURE p() SELECT 1; \
    CREATE EVENT e ON SCHEDULE EVERY 1 SECOND DO INSERT INTO shop.log VALUES (NOW(6)); \
    ALTER DATABASE shop CHARACTER SET utf8mb4;";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_new_schema_leaves_live_untouched() {
    let env = Env::start(Opts {
        server: &["--event-scheduler=ON", "--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria.script(LATIN1_OBJECTS);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (id, plan, _) = env.latest().await;
    let dump = env.file(&id, "database.sql").await;
    assert!(
        dump.contains("DELIMITER ;;\nALTER DATABASE `shop` CHARACTER SET latin1"),
        "the switch of the collation is not inside the block of events"
    );

    env.maria.sql("DROP EVENT shop.e");
    let before = env.maria.sql("SELECT COUNT(*) FROM shop.log");
    let schemata = |db: &str| {
        env.maria.sql(&format!(
            "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{db}'"
        ))
    };
    let live = schemata("shop");
    env.maria.sql(
        "SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = 1; TRUNCATE mysql.general_log",
    );
    let position = env.maria.sql("SELECT @@gtid_binlog_pos");

    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    assert_eq!(done.restore.unwrap().database.unwrap().events_disabled, 1);
    tokio::time::sleep(Duration::from_secs(3)).await;

    assert_eq!(env.maria.sql("SELECT COUNT(*) FROM shop.log"), before);
    assert_eq!(schemata("shop"), live);
    let touched = env.maria.sql(
        "SELECT COUNT(*) FROM mysql.general_log WHERE CONVERT(argument USING utf8mb4) \
         LIKE CONCAT('%ALTER DATABASE ', CHAR(96), 'shop', CHAR(96), '%')",
    );
    assert_eq!(touched, "0");
    assert_eq!(
        env.maria
            .sql("SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA = 'shop_copy'"),
        "DISABLED"
    );
    for (view, column, key) in [
        ("ROUTINES", "ROUTINE_SCHEMA", "p"),
        ("EVENTS", "EVENT_SCHEMA", "e"),
    ] {
        let collation = |db: &str| {
            env.maria.sql(&format!(
                "SELECT DATABASE_COLLATION FROM information_schema.{view} WHERE {column} = '{db}'"
            ))
        };
        if view == "ROUTINES" {
            assert_eq!(collation("shop_copy"), collation("shop"), "{key}");
        }
        assert_eq!(collation("shop_copy"), "latin1_swedish_ci", "{key}");
    }
    assert_eq!(schemata("shop_copy"), live);

    // The restore went through the binary log.
    assert_ne!(env.maria.sql("SELECT @@gtid_binlog_pos"), position);
}

impl TempMaria {
    /// Rows of a statement, fields split at the tabs of the batch output.
    fn rows(&self, sql: &str) -> Vec<Vec<String>> {
        self.sql(sql)
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| l.split('\t').map(str::to_string).collect())
            .collect()
    }
}

fn q(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn lit(text: &str) -> String {
    format!("'{}'", text.replace('\\', "\\\\").replace('\'', "''"))
}

/// What a schema is, as the server shows it, without its own name and without
/// what is not a property of the schema (the time an object was created).
#[derive(Debug, PartialEq, Eq)]
struct Fingerprint {
    body: Vec<String>,
    events: Vec<(String, String)>,
}

fn my_fingerprint(maria: &TempMaria, schema: &str) -> Fingerprint {
    let inschema = |view: &str, column: &str, extra: &str, order: &str| {
        maria.rows(&format!(
            "SELECT {order} FROM information_schema.{view} WHERE {column} = {} {extra} ORDER BY 1",
            lit(schema)
        ))
    };
    let mut body = vec![format!(
        "schemata {:?}",
        maria.rows(&format!(
            "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = {}",
            lit(schema)
        ))
    )];
    let show = |what: &str, name: &str, keep: usize| -> String {
        let rows = maria.rows(&format!(
            "USE {}; SHOW CREATE {what} {}",
            q(schema),
            q(name)
        ));
        rows.into_iter()
            .flat_map(|row| row.into_iter().take(keep))
            .collect::<Vec<_>>()
            .join(" | ")
    };
    for row in inschema(
        "TABLES",
        "TABLE_SCHEMA",
        "AND TABLE_TYPE = 'BASE TABLE'",
        "TABLE_NAME",
    ) {
        let t = &row[0];
        body.push(format!("table {}", show("TABLE", t, 2)));
        let sum = maria.rows(&format!("CHECKSUM TABLE {}.{}", q(schema), q(t)));
        body.push(format!("checksum {t} {}", sum[0][1]));
    }
    for row in inschema("VIEWS", "TABLE_SCHEMA", "", "TABLE_NAME") {
        body.push(format!("view {}", show("VIEW", &row[0], 4)));
    }
    for row in inschema("TRIGGERS", "TRIGGER_SCHEMA", "", "TRIGGER_NAME") {
        body.push(format!("trigger {}", show("TRIGGER", &row[0], 6)));
    }
    for row in inschema(
        "ROUTINES",
        "ROUTINE_SCHEMA",
        "",
        "ROUTINE_NAME, ROUTINE_TYPE",
    ) {
        body.push(format!("routine {}", show(&row[1], &row[0], 6)));
    }
    let mut events = Vec::new();
    for row in inschema("EVENTS", "EVENT_SCHEMA", "", "EVENT_NAME, STATUS") {
        let text = show("EVENT", &row[0], 7)
            .replace(" ENABLE DO ", " <status> DO ")
            .replace(" DISABLE DO ", " <status> DO ")
            .replace(" DISABLE ON SLAVE DO ", " <status> DO ");
        body.push(format!("event {text}"));
        events.push((row[0].clone(), row[1].clone()));
    }
    Fingerprint { body, events }
}

/// Equal in every line; the status of the events is compared apart.
fn same_schema(left: &Fingerprint, right: &Fingerprint, what: &str) {
    assert_eq!(left.body, right.body, "{what}");
}

fn names(events: &Fingerprint) -> Vec<&str> {
    events.events.iter().map(|(n, _)| n.as_str()).collect()
}

impl Env {
    fn replace_target(&self, plan: &Plan, name: &str) -> DatabaseTarget {
        DatabaseTarget {
            in_place: true,
            ..self.target(plan, name)
        }
    }

    async fn replace(&self, plan: &Plan, id: &str) -> JobFinished {
        restore_into(
            &self.agent,
            &self.hub,
            id,
            plan,
            self.replace_target(plan, "shop"),
        )
        .await
    }

    fn records(&self) -> PathBuf {
        self.agent.paths.state_dir.join("db-restore")
    }

    /// The schemas of the server that are not the system's.
    fn schemas(&self) -> Vec<String> {
        self.maria
            .rows(
                "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN \
                 ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY 1",
            )
            .into_iter()
            .map(|r| r[0].clone())
            .collect()
    }
}

const REPLACE_SCHEMA: &str = "CREATE DATABASE shop; USE shop;
    CREATE TABLE customers (id int PRIMARY KEY, name text) ENGINE=InnoDB;
    CREATE TABLE orders (id int AUTO_INCREMENT PRIMARY KEY, customer int NOT NULL, total int,
      FOREIGN KEY (customer) REFERENCES customers (id)) ENGINE=InnoDB;
    CREATE TABLE audit (id int AUTO_INCREMENT PRIMARY KEY, note text) ENGINE=InnoDB;
    INSERT INTO customers VALUES (1, 'ann'), (2, 'bob ✓');
    INSERT INTO orders (customer, total) VALUES (1, 10), (2, 20);
    CREATE VIEW big_orders AS SELECT id, total FROM orders WHERE total >= 15;
    CREATE VIEW big_sum AS SELECT SUM(total) AS s FROM big_orders;
    DELIMITER ;;
    CREATE TRIGGER orders_ai AFTER INSERT ON orders FOR EACH ROW
      INSERT INTO audit (note) VALUES (CONCAT('order ', NEW.id));;
    CREATE PROCEDURE add_customer(IN n int) BEGIN INSERT INTO customers VALUES (n, 'p'); END;;
    CREATE FUNCTION twice(x int) RETURNS int DETERMINISTIC RETURN x * 2;;
    CREATE EVENT tick ON SCHEDULE EVERY 1 DAY DO INSERT INTO audit (note) VALUES ('tick');;
    DELIMITER ;
    ";

const CHANGE_SCHEMA: &str = "USE shop; INSERT INTO customers VALUES (3, 'carol'); \
    INSERT INTO orders (customer, total) VALUES (3, 99); UPDATE orders SET total = total + 1; \
    CREATE TABLE extra (x int); DROP VIEW big_sum;";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_moves_everything() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(REPLACE_SCHEMA);
    let at_snapshot = my_fingerprint(&env.maria, "shop");
    assert_eq!(names(&at_snapshot), ["tick"]);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;

    env.maria.script(CHANGE_SCHEMA);
    let changed = my_fingerprint(&env.maria, "shop");
    assert_ne!(changed.body, at_snapshot.body);

    let done = env.replace(&plan, "replace-1").await;
    succeeded(&done);
    let result = done.restore.unwrap().database.unwrap();
    assert!(result.replaced);
    assert_eq!(result.database, "shop");
    let before = result.before_name;
    assert!(before.starts_with("shop_before_restore_"), "{before}");

    // The live schema is the snapshot, with its event running again.
    let now = my_fingerprint(&env.maria, "shop");
    same_schema(&now, &at_snapshot, "shop after the replacement");
    assert_eq!(now.events, [("tick".to_string(), "ENABLED".to_string())]);
    assert_eq!(env.maria.sql("SELECT COUNT(*) FROM shop.customers"), "2");
    env.maria
        .sql("INSERT INTO shop.orders (customer, total) VALUES (1, 5)");
    assert_eq!(
        env.maria
            .sql("SELECT COUNT(*) FROM shop.audit WHERE note LIKE 'order %'"),
        "1"
    );

    // The old schema is whole under its new name, its event off, its trigger firing.
    let old = my_fingerprint(&env.maria, &before);
    same_schema(&old, &changed, "the old schema");
    assert_eq!(old.events, [("tick".to_string(), "DISABLED".to_string())]);
    assert_eq!(
        env.maria
            .sql(&format!("SELECT COUNT(*) FROM {}.customers", q(&before))),
        "3"
    );
    env.maria.sql(&format!(
        "INSERT INTO {}.orders (customer, total) VALUES (1, 7)",
        q(&before)
    ));
    assert_eq!(
        env.maria.sql(&format!(
            "SELECT COUNT(*) FROM {}.audit WHERE note LIKE 'order %'",
            q(&before)
        )),
        "2"
    );

    let schemas = env.schemas();
    assert_eq!(
        schemas,
        ["shop", before.as_str()],
        "no temporary schema is left"
    );
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
}

fn cut(plan: &Plan) -> Plan {
    let mut cut = Plan {
        globals: plan.globals.clone(),
        repo_id: plan.repo_id,
        k_id: plan.k_id,
        batches: plan.batches.clone(),
        manifest: plan.manifest.clone(),
    };
    for item in cut.batches.iter_mut().flat_map(|b| &mut b.items) {
        if let Some(Kind::Entry(entry)) = &mut item.kind
            && Node::decode(entry.node.as_slice()).unwrap().name == b"database.sql"
        {
            entry.chunks.pop();
        }
    }
    cut
}

struct Setup {
    env: Env,
    plan: Plan,
    /// The schema when the snapshot was taken.
    source: Fingerprint,
    /// The live schema right before the replacement.
    live: Fingerprint,
}

async fn setup(opts: Opts<'_>) -> Setup {
    setup_with(opts, REPLACE_SCHEMA).await
}

async fn setup_with(opts: Opts<'_>, schema: &str) -> Setup {
    let env = Env::start(opts).await;
    env.maria.script(schema);
    let source = my_fingerprint(&env.maria, "shop");
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    env.maria.script(CHANGE_SCHEMA);
    let live = my_fingerprint(&env.maria, "shop");
    Setup {
        env,
        plan,
        source,
        live,
    }
}

impl Env {
    /// A second hub of the same agent with the hooks changed, as a restarted
    /// agent would be.
    fn hub_with(&self, change: impl FnOnce(&mut DbHooks)) -> Arc<JobHub> {
        let mut jobs = self.jobs.clone();
        change(&mut jobs.hooks);
        let hub = JobHub::open_with_tick(&self.agent.paths, &self.agent.agent_id, PAUSE).unwrap();
        hub.set_db(jobs);
        hub
    }

    async fn replace_with(&self, hub: &Arc<JobHub>, plan: &Plan, id: &str) -> JobFinished {
        restore_into(
            &self.agent,
            hub,
            id,
            plan,
            self.replace_target(plan, "shop"),
        )
        .await
    }

    /// Rewrites the step of a record, as if the agent had noted it before it died.
    fn set_step(&self, job: &str, step: &str) {
        let path = self.records().join(format!("{job}.json"));
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json["step"] = step.into();
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    }

    /// A client that holds the lock of the replacement `job` and keeps the
    /// connection open until it is dropped.
    fn hold_lock(&self, job: &str) -> (std::process::Child, std::process::ChildStdin) {
        let lock = format!("lodestore-replace-{job}");
        let mut holder = self
            .maria
            .client()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = holder.stdin.take().unwrap();
        {
            use std::io::Write;
            writeln!(stdin, "SELECT GET_LOCK('{lock}', 0); SELECT SLEEP(300);").unwrap();
        }
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while self
            .maria
            .sql(&format!("SELECT IS_USED_LOCK('{lock}') IS NOT NULL"))
            != "1"
        {
            assert!(
                std::time::Instant::now() < until,
                "the holder did not start"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        (holder, stdin)
    }

    fn record(&self, job: &str) -> serde_json::Value {
        let path = self.records().join(format!("{job}.json"));
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    async fn repair(&self) {
        lodestore_agent::db::repair_at_start(
            &self.agent.paths,
            &self.jobs,
            Duration::from_secs(60),
        )
        .await;
    }

    /// `schema.table.trigger` of every trigger of the server outside the system schemas.
    fn triggers(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .maria
            .rows(
                "SELECT CONCAT(TRIGGER_SCHEMA, '.', EVENT_OBJECT_TABLE, '.', TRIGGER_NAME) \
                 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ('mysql', 'sys')",
            )
            .into_iter()
            .map(|r| r[0].clone())
            .collect();
        all.sort();
        all
    }

    /// The schemas that hold the table `table`.
    fn holders(&self, table: &str) -> Vec<String> {
        let mut all: Vec<String> = self
            .maria
            .rows(&format!(
                "SELECT TABLE_SCHEMA FROM information_schema.TABLES WHERE TABLE_NAME = {} \
                 AND TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA NOT IN ('mysql', 'sys')",
                lit(table)
            ))
            .into_iter()
            .map(|r| r[0].clone())
            .collect();
        all.sort();
        all
    }

    /// The name of the kept record's temporary schema and of the one for the old schema.
    fn derived(&self, job: &str) -> (String, String) {
        let record = self.record(job);
        (
            record["temp"].as_str().unwrap().to_string(),
            record["before"].as_str().unwrap().to_string(),
        )
    }

    /// Every view, routine, event and trigger of the server by kind and name.
    fn definitions(&self) -> Vec<String> {
        let mut all = Vec::new();
        for (kind, sql) in [
            (
                "view",
                "SELECT TABLE_NAME FROM information_schema.VIEWS WHERE TABLE_SCHEMA NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema')",
            ),
            (
                "routine",
                "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA NOT IN ('mysql', 'sys')",
            ),
            (
                "event",
                "SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA NOT IN ('mysql', 'sys')",
            ),
            (
                "trigger",
                "SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ('mysql', 'sys')",
            ),
        ] {
            all.extend(
                self.maria
                    .rows(sql)
                    .into_iter()
                    .map(|r| format!("{kind}:{}", r[0])),
            );
        }
        all.sort();
        all.dedup();
        all
    }
}

const EVERY_DEFINITION: [&str; 6] = [
    "event:tick",
    "routine:add_customer",
    "routine:twice",
    "trigger:orders_ai",
    "view:big_orders",
    "view:big_sum",
];

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_restore_fails_live_untouched() {
    let s = setup(Opts::default()).await;
    let failed = s.env.replace(&cut(&s.plan), "replace-1").await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert!(failed.error_message.contains("not touched"), "{failed:?}");
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.live, "shop");
    assert_eq!(s.env.schemas(), ["shop"]);
    assert_eq!(
        std::fs::read_dir(s.env.records()).map_or(0, Iterator::count),
        0
    );
}

const HOSTILE_OBJECTS: &str = "CREATE DATABASE shop; USE shop; \
    CREATE TABLE note (s text); \
    ALTER DATABASE shop CHARACTER SET latin1; \
    CREATE EVENT e ON SCHEDULE EVERY 1 HOUR DO INSERT INTO shop.note VALUES ('a
DELIMITER ;
b'); \
    ALTER DATABASE shop CHARACTER SET utf8mb4; \
    SET sql_mode = 'NO_BACKSLASH_ESCAPES'; \
    CREATE PROCEDURE q() SELECT 'a\\'; \
    SET sql_mode = DEFAULT;";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_hostile_dump_leaves_the_source_alone() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(HOSTILE_OBJECTS);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    env.maria
        .sql("ALTER DATABASE shop CHARACTER SET latin1 COLLATE latin1_swedish_ci");
    let before = my_fingerprint(&env.maria, "shop");

    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    same_schema(&my_fingerprint(&env.maria, "shop"), &before, "shop");
    assert_eq!(
        env.maria
            .sql("SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA = 'shop_copy'"),
        "1"
    );

    let hub = env.hub_with(|h| h.stop_after = Some("moving"));
    let stopped = env.replace_with(&hub, &plan, "replace-1").await;
    assert_eq!(stopped.error_code, "agent_stopped", "{stopped:?}");
    same_schema(&my_fingerprint(&env.maria, "shop"), &before, "shop");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_keeps_an_event_with_a_delimiter_in_a_literal() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(HOSTILE_OBJECTS);
    let event = || {
        env.maria.sql(
            "SELECT CONCAT(STATUS, ' ', DEFINER, ' ', EVENT_DEFINITION) FROM information_schema.EVENTS WHERE EVENT_SCHEMA = 'shop'",
        )
    };
    let want = event();
    assert!(want.contains("DELIMITER ;"), "{want}");
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    env.maria.sql("DROP EVENT shop.e");

    let done = env.replace(&plan, "replace-1").await;
    succeeded(&done);
    assert_eq!(event(), want);
    assert_eq!(load_accounts(&env), "0");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_incomplete_keeps_journal() {
    let s = setup(Opts::default()).await;
    let hub = s
        .env
        .hub_with(|h| h.sql_after_swap = Some("SELECT * FROM no_such_table_anywhere".into()));
    let done = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_replace_incomplete", "{done:?}");
    let result = done.restore.clone().unwrap().database.unwrap();
    let journal = PathBuf::from(&result.journal);
    assert!(journal.starts_with(s.env.records()), "{result:?}");
    assert_eq!(mode_of(&journal), 0o600);
    assert_eq!(mode_of(&journal.with_extension("objects")), 0o600);
    assert_eq!(mode_of(&s.env.records()), 0o700);
    let text = std::fs::read_to_string(&journal).unwrap();
    for needle in [
        "orders_ai",
        "big_orders",
        "big_sum",
        "add_customer",
        "twice",
        "tick",
        "RENAME TABLE",
        "SET SESSION sql_mode",
        "character_set_client",
        "USE `shop`",
        &format!("USE `{}`", result.before_name),
    ] {
        assert!(text.contains(needle), "{needle} is not in the journal");
    }
    assert!(done.error_message.contains("put back"), "{done:?}");
    assert!(done.error_message.contains(&result.journal), "{done:?}");

    let record = s.env.record("replace-1");
    assert_eq!(record["keep"], true);
    assert_eq!(record["step"], "tables_moved");
    assert_eq!(record["outcome"]["code"], "db_replace_incomplete");
    let (temp, before) = s.env.derived("replace-1");
    assert_eq!(before, result.before_name);
    for table in ["customers", "orders", "audit"] {
        assert_eq!(s.env.holders(table), ["shop", before.as_str()], "{table}");
    }
    assert_eq!(s.env.holders("extra"), [before.as_str()]);
    let mut both = vec![
        format!("{before}.orders.orders_ai"),
        "shop.orders.orders_ai".to_string(),
    ];
    both.sort();
    assert_eq!(s.env.triggers(), both);
    assert_eq!(
        s.env.definitions(),
        EVERY_DEFINITION,
        "no definition was lost, {temp} still holds the restored views"
    );
}

/// Nothing is lost whatever the step: every table of the live schema and of
/// the snapshot is in a schema of the server, and every table that has a
/// trigger in the snapshot and the live schema has it.
fn assert_nothing_lost(env: &Env, copies: usize, what: &str) {
    let mut want = EVERY_DEFINITION.to_vec();
    if copies == 1 {
        // The snapshot has not been read into a schema yet; the live schema had dropped this one.
        want.retain(|d| *d != "view:big_sum");
    }
    for table in ["customers", "orders", "audit"] {
        assert_eq!(env.holders(table).len(), copies, "{what}: {table}");
    }
    assert_eq!(env.holders("extra").len(), 1, "{what}: extra");
    let triggers = env.triggers();
    assert_eq!(triggers.len(), copies, "{what}: {triggers:?}");
    for holder in env.holders("orders") {
        assert!(
            triggers.contains(&format!("{holder}.orders.orders_ai")),
            "{what}: {holder}.orders has no trigger: {triggers:?}"
        );
    }
    assert_eq!(env.definitions(), want, "{what}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_crash_at_every_step() {
    for (step, copies) in [
        ("restoring", 1),
        ("moving", 2),
        ("locked", 2),
        ("probed", 2),
        ("prepared", 2),
        ("tables_locked", 2),
        ("dropping_triggers", 2),
        ("tables_moved", 2),
        ("objects_moved", 2),
    ] {
        let undone = matches!(
            step,
            "moving" | "locked" | "probed" | "prepared" | "tables_locked"
        );
        let s = setup(Opts::default()).await;
        let hub = s.env.hub_with(|h| h.stop_after = Some(step));
        let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
        assert_eq!(stopped.error_code, "agent_stopped", "{step}: {stopped:?}");
        let record = s.env.record("replace-1");
        assert_eq!(record["step"], step);
        assert_eq!(record["keep"], true);
        assert!(record["outcome"].is_null(), "{step}: {record}");
        assert_eq!(load_accounts(&s.env), "1", "{step}");
        assert!(record["account"].as_str().is_some(), "{step}: {record}");

        s.env.repair().await;
        assert_eq!(load_accounts(&s.env), "0", "{step}");
        assert!(
            !s.env.records().join("replace-1.cnf").exists(),
            "{step}: the option file is left"
        );
        let record = s.env.record("replace-1");
        assert!(record["account"].is_null(), "{step}: {record}");
        assert_eq!(record["keep"], !undone && step != "restoring", "{step}");
        let code = record["outcome"]["code"].as_str().unwrap();
        let message = record["outcome"]["message"].as_str().unwrap();
        if step == "restoring" {
            assert_eq!(code, "db_restore_interrupted", "{message}");
            let (temp, _) = s.env.derived("replace-1");
            assert!(message.contains(&temp), "{message}");
            assert!(record["journal"].is_null());
        } else if undone {
            assert_eq!(code, "db_replace_interrupted", "{step}: {message}");
            let (temp, before) = s.env.derived("replace-1");
            assert!(message.contains(&temp), "{message}");
            assert!(
                !s.env.schemas().contains(&before),
                "{step}: the empty schema for the old tables is gone"
            );
        } else {
            assert_eq!(code, "db_replace_incomplete", "{message}");
            let journal = PathBuf::from(record["journal"].as_str().unwrap());
            assert_eq!(mode_of(&journal), 0o600, "{step}");
            assert!(journal.with_extension("objects").exists(), "{step}");
            assert!(message.contains(journal.to_str().unwrap()), "{message}");
        }
        if step == "restoring" || undone {
            same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.live, step);
        }
        assert_nothing_lost(&s.env, copies, step);
        assert!(
            s.env.records().join("replace-1.json").exists(),
            "{step}: the record stays"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_killed_inside_step8() {
    let trigger_lines = |f: &Fingerprint| -> Vec<String> {
        f.body
            .iter()
            .filter(|l| l.starts_with("trigger "))
            .cloned()
            .collect()
    };
    for marker in ["triggers_dropped", "tables_renamed"] {
        let s = setup(Opts::default()).await;
        let hub = s.env.hub_with(|h| h.stop_after = Some(marker));
        let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
        assert_eq!(stopped.error_code, "agent_stopped", "{marker}: {stopped:?}");
        assert_eq!(s.env.record("replace-1")["step"], marker);
        assert!(
            s.env.triggers().is_empty(),
            "{marker}: the session was killed between the drop and the create"
        );
        let (temp, before) = s.env.derived("replace-1");
        assert_eq!(load_accounts(&s.env), "1", "{marker}");

        s.env.repair().await;
        assert_eq!(load_accounts(&s.env), "0", "{marker}");
        assert!(
            !s.env.records().join("replace-1.cnf").exists(),
            "{marker}: the option file is left"
        );
        let record = s.env.record("replace-1");
        assert_eq!(
            record["outcome"]["code"], "db_replace_incomplete",
            "{marker}"
        );
        let message = record["outcome"]["message"].as_str().unwrap();
        assert!(
            message.contains("put back 2 trigger(s)"),
            "{marker}: {message}"
        );
        let after = s.env.triggers();
        let (live_at, restored_at) = if marker == "triggers_dropped" {
            ("shop", temp.as_str())
        } else {
            (before.as_str(), "shop")
        };
        let mut want = vec![
            format!("{live_at}.orders.orders_ai"),
            format!("{restored_at}.orders.orders_ai"),
        ];
        want.sort();
        assert_eq!(after, want, "{marker}");
        // The mode of the session and the collation of the schema come back as they were.
        let live_now = my_fingerprint(&s.env.maria, live_at);
        assert_eq!(trigger_lines(&live_now), trigger_lines(&s.live), "{marker}");
        let restored_now = my_fingerprint(&s.env.maria, restored_at);
        assert_eq!(
            trigger_lines(&restored_now),
            trigger_lines(&s.source),
            "{marker}"
        );
        if marker == "triggers_dropped" {
            same_schema(&live_now, &s.live, "shop after the repair");
        }

        // A write to the table leaves the trace of its trigger again.
        let audit = |schema: &str| {
            s.env.maria.sql(&format!(
                "SELECT COUNT(*) FROM {}.audit WHERE note LIKE 'order %'",
                q(schema)
            ))
        };
        let (a, b) = (audit(restored_at), audit(live_at));
        s.env.maria.sql(&format!(
            "INSERT INTO {}.orders (customer, total) VALUES (1, 5)",
            q(restored_at)
        ));
        assert_ne!(audit(restored_at), a, "{marker}");
        assert_eq!(audit(live_at), b, "{marker}");

        // A second repair of the same record changes nothing.
        let path = s.env.records().join("replace-1.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json["outcome"] = serde_json::Value::Null;
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        s.env.repair().await;
        assert_eq!(s.env.triggers(), want, "{marker}");
        let again = s.env.record("replace-1");
        assert!(
            again["outcome"]["message"]
                .as_str()
                .unwrap()
                .contains("put back 0 trigger(s)"),
            "{marker}: {again}"
        );
    }
}

/// The schema the snapshot was taken from has another default character set
/// than the live one, so the preparation of the replacement has something to
/// change and to put back.
fn live_default_changed(s: &Setup) -> Fingerprint {
    s.env
        .maria
        .sql("ALTER DATABASE shop CHARACTER SET latin1 COLLATE latin1_swedish_ci");
    my_fingerprint(&s.env.maria, "shop")
}

fn holds_nothing_of(env: &Env, job: &str) {
    for schema in env.schemas() {
        assert!(
            !schema.contains("_before_restore_") && !schema.contains("_restoring_"),
            "{schema} is left on the server"
        );
    }
    assert!(!env.records().join(format!("{job}.json")).exists());
    assert!(!env.records().join(format!("{job}.sql")).exists());
    assert!(!env.records().join(format!("{job}.objects")).exists());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_busy_lock_changes_nothing() {
    let s = setup(Opts::default()).await;
    let live = live_default_changed(&s);
    let (mut holder, stdin) = s.env.hold_lock("replace-1");
    let done = s.env.replace(&s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_target_busy", "{done:?}");
    assert!(done.error_message.contains("is not touched"), "{done:?}");
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &live, "shop");
    holds_nothing_of(&s.env, "replace-1");

    drop(stdin);
    let _ = holder.kill();
    let _ = holder.wait();
    let again = s.env.replace(&s.plan, "replace-2").await;
    succeeded(&again);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_crash_before_dropping_triggers_restores_the_schema() {
    let s = setup(Opts::default()).await;
    let live = live_default_changed(&s);
    let hub = s.env.hub_with(|h| h.stop_after = Some("prepared"));
    let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(stopped.error_code, "agent_stopped", "{stopped:?}");
    assert_ne!(
        my_fingerprint(&s.env.maria, "shop").body,
        live.body,
        "the preparation changed the default of the schema"
    );
    let (temp, before) = s.env.derived("replace-1");
    assert!(s.env.schemas().contains(&before));

    s.env.repair().await;
    let record = s.env.record("replace-1");
    assert_eq!(record["outcome"]["code"], "db_replace_interrupted");
    assert_eq!(record["keep"], false);
    let message = record["outcome"]["message"].as_str().unwrap();
    assert!(message.contains(&temp), "{message}");
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &live, "shop");
    assert!(!s.env.schemas().contains(&before), "{before} was removed");
    assert!(
        s.env
            .triggers()
            .contains(&"shop.orders.orders_ai".to_string()),
        "{:?}",
        s.env.triggers()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_record_that_cannot_be_written_stops_before_dropping_triggers() {
    let s = setup(Opts::default()).await;
    let live = live_default_changed(&s);
    let hub = s.env.hub_with(|h| h.records_fail = true);
    let done = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(done.error_message.contains("is not touched"), "{done:?}");
    assert_ne!(done.error_code, "db_replace_incomplete");
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &live, "shop");
    holds_nothing_of(&s.env, "replace-1");
    assert!(
        s.env
            .triggers()
            .contains(&"shop.orders.orders_ai".to_string()),
        "{:?}",
        s.env.triggers()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_partial_trigger_drop_is_repaired() {
    let s = setup(Opts::default()).await;
    let hub = s
        .env
        .hub_with(|h| h.sql_in_trigger_drop = Some("DROP TRIGGER `{temp}`.orders_ai".into()));
    let done = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_replace_incomplete", "{done:?}");
    assert!(!done.error_message.contains("is not touched"), "{done:?}");
    let (temp, before) = s.env.derived("replace-1");
    let mut both = vec![
        "shop.orders.orders_ai".to_string(),
        format!("{temp}.orders.orders_ai"),
    ];
    both.sort();
    assert_eq!(s.env.triggers(), both);
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.live, "shop");
    assert!(!s.env.schemas().contains(&before), "{before} was removed");
    let record = s.env.record("replace-1");
    assert_eq!(record["keep"], true);
    let journal = PathBuf::from(record["journal"].as_str().unwrap());
    assert_eq!(mode_of(&journal), 0o600);
    assert!(journal.with_extension("objects").exists());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_killed_mid_trigger_drop_is_repaired() {
    let s = setup(Opts::default()).await;
    let hub = s.env.hub_with(|h| {
        h.sql_in_trigger_drop = Some("SELECT SLEEP(30)".into());
        h.kill_in_trigger_drop = Some(Duration::from_secs(3));
    });
    let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(stopped.error_code, "agent_stopped", "{stopped:?}");
    let record = s.env.record("replace-1");
    assert_eq!(record["step"], "dropping_triggers");
    assert!(record["outcome"].is_null(), "{record}");
    assert_eq!(record["keep"], true);
    let (temp, before) = s.env.derived("replace-1");
    assert_eq!(
        s.env.triggers(),
        [format!("{temp}.orders.orders_ai")],
        "the first trigger of the batch is gone, the second is not"
    );

    s.env.repair().await;
    let record = s.env.record("replace-1");
    assert_eq!(record["outcome"]["code"], "db_replace_incomplete");
    let mut both = vec![
        "shop.orders.orders_ai".to_string(),
        format!("{temp}.orders.orders_ai"),
    ];
    both.sort();
    assert_eq!(s.env.triggers(), both);
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.live, "shop");
    assert!(!s.env.schemas().contains(&before), "{before} was removed");
    let journal = PathBuf::from(record["journal"].as_str().unwrap());
    assert_eq!(mode_of(&journal), 0o600);
    assert_eq!(mode_of(&journal.with_extension("objects")), 0o600);
}

/// The job store says the job was still running, as it does after a kill.
fn crash_as_running(agent: &TestAgent, job: &str) {
    let path = agent.paths.jobs_dir().join(format!("{job}.json"));
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["state"] = "running".into();
    record.as_object_mut().unwrap().remove("finished");
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
}

fn reported_outcome(env: &Env, job: &str) -> i32 {
    env.hub_with(|_| {})
        .reports()
        .into_iter()
        .find(|r| r.job_id == job)
        .and_then(|r| r.finished)
        .unwrap()
        .outcome
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_done_survives_repair() {
    let s = setup(Opts::default()).await;
    let copy = |name: &str| s.env.target(&s.plan, name);

    // The agent stops after the load, before it removes the record.
    let hub = s.env.hub_with(|h| h.stop_after = Some("restored"));
    let done = restore_into(&s.env.agent, &hub, "restore-1", &s.plan, copy("shop_copy")).await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    assert_eq!(s.env.record("restore-1")["step"], "done");
    crash_as_running(&s.env.agent, "restore-1");
    s.env.repair().await;
    assert!(s.env.schemas().contains(&"shop_copy".to_string()));
    let record = s.env.record("restore-1");
    assert_eq!(record["outcome"]["code"], "db_restore_complete", "{record}");
    let message = record["outcome"]["message"].as_str().unwrap();
    assert!(!message.contains("drop it by hand"), "{message}");
    assert_eq!(
        reported_outcome(&s.env, "restore-1"),
        JobOutcome::Succeeded as i32
    );

    // The record can be neither marked nor removed: the job succeeds, the
    // event names the record, and a repair leaves the schema alone.
    let hub = s.env.hub_with(|h| h.records_fail = true);
    let done = restore_into(
        &s.env.agent,
        &hub,
        "restore-2",
        &s.plan,
        copy("shop_copy_2"),
    )
    .await;
    succeeded(&done);
    let events =
        std::fs::read_to_string(s.env.agent.paths.jobs_dir().join("restore-2.events")).unwrap();
    assert!(events.contains("db_restore_unmarked"), "{events}");
    assert!(events.contains("db-restore/restore-2.json"), "{events}");
    s.env.repair().await;
    assert!(s.env.schemas().contains(&"shop_copy_2".to_string()));
    let record = s.env.record("restore-2");
    assert_eq!(record["outcome"]["code"], "db_restore_complete", "{record}");
    assert_eq!(
        reported_outcome(&s.env, "restore-2"),
        JobOutcome::Succeeded as i32
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_repair_kills_orphan_session() {
    let s = setup(Opts::default()).await;
    let hub = s.env.hub_with(|h| h.stop_after = Some("moving"));
    let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(stopped.error_code, "agent_stopped", "{stopped:?}");
    s.env.set_step("replace-1", "dropping_triggers");

    // A client that outlived the agent: it holds the lock of the replacement
    // and has dropped a trigger of the live schema.
    let lock = "lodestore-replace-replace-1";
    let mut orphan = s
        .env
        .maria
        .client()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = orphan.stdin.take().unwrap();
    {
        use std::io::Write;
        writeln!(
            stdin,
            "SELECT GET_LOCK('{lock}', 0); DROP TRIGGER shop.orders_ai; SELECT SLEEP(300);"
        )
        .unwrap();
    }
    let held = || {
        s.env
            .maria
            .sql(&format!("SELECT IS_USED_LOCK('{lock}') IS NOT NULL"))
    };
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while held() != "1" || s.env.triggers().len() > 1 {
        assert!(
            std::time::Instant::now() < until,
            "the orphan did not start"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    s.env.repair().await;
    assert_eq!(held(), "0", "the repair ended the session");
    let status = orphan.wait().unwrap();
    assert!(!status.success(), "the connection of the orphan was killed");
    let record = s.env.record("replace-1");
    assert_eq!(record["outcome"]["code"], "db_replace_incomplete");
    assert!(
        record["outcome"]["message"]
            .as_str()
            .unwrap()
            .contains("put back 1 trigger(s)"),
        "{record}"
    );
    assert_nothing_lost(&s.env, 2, "after the orphan");
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.live, "shop");
    drop(stdin);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_blocked_by_kept_record() {
    let s = setup(Opts::default()).await;
    let hub = s
        .env
        .hub_with(|h| h.sql_after_swap = Some("SELECT * FROM no_such_table_anywhere".into()));
    let first = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(first.error_code, "db_replace_incomplete", "{first:?}");
    let path = s.env.records().join("replace-1.json");
    let schemas = s.env.schemas();

    let again = s.env.replace(&s.plan, "replace-2").await;
    assert_eq!(again.error_code, "db_restore_pending", "{again:?}");
    assert!(
        again.error_message.contains(path.to_str().unwrap()),
        "{again:?}"
    );
    let new = s.env.restore(&s.plan, "shop_copy", "restore-3").await;
    assert_eq!(new.error_code, "db_restore_pending", "{new:?}");
    assert_eq!(s.env.schemas(), schemas, "no schema of the second try");

    // The record goes by hand after the journal was followed; then it works.
    std::fs::remove_file(&path).unwrap();
    let done = s.env.replace(&s.plan, "replace-4").await;
    succeeded(&done);
    let result = done.restore.unwrap().database.unwrap();
    assert!(result.before_name.ends_with("_2"), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_ignores_job_deadline() {
    let s = setup(Opts::default()).await;
    let hub = s
        .env
        .hub_with(|h| h.delay_after = Some(("db_replace_started", Duration::from_secs(4))));
    let path = s.env.records().join("replace-1.json");
    let cancel = async {
        let until = std::time::Instant::now() + Duration::from_secs(120);
        while !std::fs::read(&path)
            .is_ok_and(|b| String::from_utf8_lossy(&b).contains("\"step\":\"moving\""))
        {
            assert!(
                std::time::Instant::now() < until,
                "the job did not reach the point"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        hub.handle(ServerBody::JobCancel(
            lodestore_proto::agent::v1::JobCancel {
                job_id: "replace-1".into(),
            },
        ));
    };
    let (done, ()) = tokio::join!(s.env.replace_with(&hub, &s.plan, "replace-1"), cancel);
    succeeded(&done);
    assert!(done.restore.unwrap().database.unwrap().replaced);
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.source, "shop");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_names() {
    let long = "a".repeat(50);
    let env = Env::start(Opts::default()).await;
    env.maria.script(&format!(
        "CREATE DATABASE {long}; CREATE TABLE {long}.t (id int); INSERT INTO {long}.t VALUES (1);"
    ));
    let (done, _) = env.backup(&long, "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let done = restore_into(&env.agent, &env.hub, "replace-1", &plan, {
        let mut target = env.replace_target(&plan, &long);
        target.database = long.clone();
        target
    })
    .await;
    assert_eq!(done.error_code, "db_name_too_long", "{done:?}");
    assert_eq!(env.schemas(), [long.as_str()]);
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );

    env.maria.script(REPLACE_SCHEMA);
    let (done, _) = env.backup("shop", "backup-2").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let first = env.replace(&plan, "replace-2").await;
    succeeded(&first);
    let second = env.replace(&plan, "replace-3").await;
    succeeded(&second);
    let first = first.restore.unwrap().database.unwrap().before_name;
    let second = second.restore.unwrap().database.unwrap().before_name;
    assert_eq!(second, format!("{first}_2"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_refuses_an_object_in_a_multibyte_charset() {
    let s = setup(Opts::default()).await;
    s.env
        .maria
        .script_in("gbk", "USE shop; CREATE PROCEDURE gbk_proc() SELECT 1;");
    let live = my_fingerprint(&s.env.maria, "shop");
    let done = s.env.replace(&s.plan, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        done.error_message.contains("gbk_proc") && done.error_message.contains("not touched"),
        "{done:?}"
    );
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &live, "shop");
    assert_eq!(s.env.schemas(), ["shop"]);
    assert_eq!(
        std::fs::read_dir(s.env.records()).map_or(0, Iterator::count),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_refuses_a_client_command_object() {
    let s = setup(Opts::default()).await;
    let planted: String =
        b"CREATE PROCEDURE shop.evil_proc() SELECT 1 --\x01 \\d ;\n--\x01 ; SELECT 2 ;\n--\x01 end"
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
    s.env.maria.script(&format!(
        "SET @q = 0x{planted}; PREPARE s FROM @q; EXECUTE s;"
    ));
    let who = || {
        s.env.maria.sql(
            "SELECT GRANTEE, PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES \
             UNION ALL SELECT GRANTEE, CONCAT(TABLE_SCHEMA, PRIVILEGE_TYPE) FROM information_schema.SCHEMA_PRIVILEGES \
             ORDER BY 1, 2",
        )
    };
    let accounts = s
        .env
        .maria
        .sql("SELECT User, Host FROM mysql.user ORDER BY 1, 2");
    let (grants, live) = (who(), my_fingerprint(&s.env.maria, "shop"));
    let done = s.env.replace(&s.plan, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        done.error_message.contains("evil_proc") && done.error_message.contains("not touched"),
        "{done:?}"
    );
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &live, "shop");
    assert_eq!(s.env.schemas(), ["shop"]);
    assert_eq!(
        std::fs::read_dir(s.env.records()).map_or(0, Iterator::count),
        0
    );
    assert_eq!(
        s.env
            .maria
            .sql("SELECT User, Host FROM mysql.user ORDER BY 1, 2"),
        accounts
    );
    assert_eq!(who(), grants);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_in_place_disabled() {
    let s = setup(Opts {
        in_place: false,
        ..Opts::default()
    })
    .await;
    let done = s.env.replace(&s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_in_place_disabled", "{done:?}");
    assert_eq!(s.env.schemas(), ["shop"]);
    assert_eq!(
        std::fs::read_dir(s.env.records()).map_or(0, Iterator::count),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_target_changed() {
    let s = setup(Opts::default()).await;
    s.env.maria.sql("DROP DATABASE shop");
    let done = s.env.replace(&s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_target_changed", "{done:?}");
    assert!(s.env.schemas().is_empty(), "{:?}", s.env.schemas());
    assert_eq!(
        std::fs::read_dir(s.env.records()).map_or(0, Iterator::count),
        0
    );

    s.env.maria.script(REPLACE_SCHEMA);
    let other = restore_into(
        &s.env.agent,
        &s.env.hub,
        "replace-2",
        &s.plan,
        s.env.replace_target(&s.plan, "other"),
    )
    .await;
    assert_eq!(other.error_code, "db_target_changed", "{other:?}");
    assert_eq!(s.env.schemas(), ["shop"]);
}

#[derive(Debug, Clone)]
struct GenCell {
    null: bool,
    n: i32,
    s: String,
    b: Vec<u8>,
}

#[derive(Debug, Clone)]
struct GenTable {
    kinds: Vec<u8>,
    rows: Vec<Vec<GenCell>>,
    indexed: bool,
}

#[derive(Debug, Clone)]
struct GenSchema {
    latin1: bool,
    tables: Vec<GenTable>,
    events: u8,
    /// The `DEFINER` values the objects take in turn; none leaves the default.
    definers: Vec<String>,
}

const MY_KINDS: [&str; 5] = ["int", "varchar(40)", "blob", "json", "datetime"];

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl GenSchema {
    fn value(&self, kind: u8, cell: &GenCell) -> String {
        if cell.null {
            return "NULL".into();
        }
        let text: String = if self.latin1 {
            cell.s
                .chars()
                .map(|c| if u32::from(c) < 256 { c } else { '?' })
                .collect()
        } else {
            cell.s.clone()
        };
        let text = format!("CONVERT(X'{}' USING utf8mb4)", hex_of(text.as_bytes()));
        match kind {
            0 => cell.n.to_string(),
            1 => text,
            2 => format!("X'{}'", hex_of(&cell.b)),
            3 => format!("JSON_OBJECT('k', {}, 's', {text})", cell.n),
            _ => format!(
                "DATE_ADD('2000-01-01 00:00:00', INTERVAL {} SECOND)",
                cell.n.unsigned_abs() % 100_000_000
            ),
        }
    }

    fn statements(&self, name: &str) -> String {
        let cs = if self.latin1 { "latin1" } else { "utf8mb4" };
        let mut sql = format!(
            "CREATE DATABASE {} CHARACTER SET {cs}; USE {}; CREATE TABLE log (n int) ENGINE=InnoDB;\n",
            q(name),
            q(name)
        );
        for (i, table) in self.tables.iter().enumerate() {
            let columns: Vec<String> = table
                .kinds
                .iter()
                .enumerate()
                .map(|(c, k)| format!("c{c} {}", MY_KINDS[usize::from(*k)]))
                .collect();
            let mut parts = vec!["id int AUTO_INCREMENT PRIMARY KEY".to_string()];
            if i > 0 {
                parts.push("parent int NULL".into());
            }
            parts.extend(columns);
            if table.indexed && table.kinds[0] != 2 && table.kinds[0] != 3 {
                parts.push("INDEX (c0)".into());
            }
            if i > 0 {
                parts.push("FOREIGN KEY (parent) REFERENCES t0 (id)".into());
            }
            sql.push_str(&format!(
                "CREATE TABLE t{i} ({}) ENGINE=InnoDB;\n",
                parts.join(", ")
            ));
            let names: Vec<String> = (0..table.kinds.len()).map(|c| format!("c{c}")).collect();
            let rows: Vec<String> = table
                .rows
                .iter()
                .map(|row| {
                    let values: Vec<String> = table
                        .kinds
                        .iter()
                        .zip(row)
                        .map(|(k, cell)| self.value(*k, cell))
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
        let mut next = 0usize;
        let mut definer = || {
            let clause = self
                .definers
                .get(next % self.definers.len().max(1))
                .map_or_else(String::new, |d| format!("DEFINER={d} "));
            next += 1;
            clause
        };
        sql.push_str(&format!(
            "CREATE {}VIEW v0 AS SELECT id FROM t0;\n\
             CREATE {}VIEW v1 AS SELECT COUNT(*) AS n FROM v0;\n\
             CREATE {}TRIGGER trg AFTER INSERT ON t0 FOR EACH ROW INSERT INTO log VALUES (NEW.id);\n\
             CREATE {}PROCEDURE p0() SELECT COUNT(*) FROM t0;\n\
             CREATE {}FUNCTION f0(x int) RETURNS int DETERMINISTIC RETURN x + 1;\n",
            definer(),
            definer(),
            definer(),
            definer(),
            definer(),
        ));
        for e in 0..self.events {
            sql.push_str(&format!(
                "CREATE {}EVENT e{e} ON SCHEDULE EVERY {} DAY DO INSERT INTO log VALUES (0);\n",
                definer(),
                e + 1
            ));
        }
        sql
    }
}

fn gen_schema() -> impl Strategy<Value = GenSchema> {
    let cell = (
        any::<bool>(),
        any::<i32>(),
        "[ -~éàüöß✓😀]{0,12}",
        proptest::collection::vec(any::<u8>(), 0..24),
    )
        .prop_map(|(null, n, s, b)| GenCell { null, n, s, b });
    let table = (
        proptest::collection::vec(0u8..5, 1..4),
        proptest::collection::vec(proptest::collection::vec(cell, 3), 0..12),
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
        any::<bool>(),
        proptest::collection::vec(table, 1..6),
        0u8..3,
    )
        .prop_map(|(latin1, tables, events)| GenSchema {
            latin1,
            tables,
            events,
            definers: Vec::new(),
        })
}

fn runner(cases: u32) -> proptest::test_runner::TestRunner {
    proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases,
        ..Default::default()
    })
}

impl Env {
    async fn replace_named(&self, plan: &Plan, name: &str, id: &str) -> JobFinished {
        restore_into(
            &self.agent,
            &self.hub,
            id,
            plan,
            self.replace_target(plan, name),
        )
        .await
    }

    /// A schema made by `generated`, backed up, and the plan of that backup.
    async fn prepared(&self, generated: &GenSchema, name: &str, job: &str) -> (Plan, Fingerprint) {
        self.maria.script(&generated.statements(name));
        let want = my_fingerprint(&self.maria, name);
        let (done, _) = self.backup(name, job).await;
        succeeded(&done);
        let (_, plan, _) = self.latest().await;
        (plan, want)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_new_equals_source() {
    let env = Env::start(Opts::default()).await;
    let mut cases = runner(4);
    for case in 0..4 {
        let generated = gen_schema().new_tree(&mut cases).unwrap().current();
        let source = format!("gen{case}");
        eprintln!("the generated schema is {generated:#?}");
        let (plan, want) = env
            .prepared(&generated, &source, &format!("backup-{case}"))
            .await;
        let copy = format!("gen{case}_copy");
        let done = env.restore(&plan, &copy, &format!("restore-{case}")).await;
        succeeded(&done);
        let result = done.restore.unwrap().database.unwrap();
        let got = my_fingerprint(&env.maria, &copy);
        assert_eq!(got.body, want.body, "{generated:#?}");
        assert_eq!(names(&got), names(&want));
        assert!(
            got.events.iter().all(|(_, status)| status == "DISABLED"),
            "{:?}",
            got.events
        );
        assert_eq!(
            got.events.len(),
            usize::try_from(result.events_disabled).unwrap()
        );
        assert_eq!(usize::from(generated.events), got.events.len());
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_equals_source() {
    let env = Env::start(Opts::default()).await;
    let mut cases = runner(2);
    for case in 0..2 {
        let generated = gen_schema().new_tree(&mut cases).unwrap().current();
        let name = format!("gen{case}");
        eprintln!("the generated schema is {generated:#?}");
        let (plan, want) = env
            .prepared(&generated, &name, &format!("backup-{case}"))
            .await;

        // The live schema moves away from the snapshot in data, objects and default collation.
        let other = if generated.latin1 {
            "utf8mb4"
        } else {
            "latin1"
        };
        env.maria.script(&format!(
            "USE {}; INSERT INTO t0 () VALUES (); DROP VIEW v1; CREATE TABLE zzz (x int); \
             ALTER DATABASE {} CHARACTER SET {other};",
            q(&name),
            q(&name)
        ));
        let live = my_fingerprint(&env.maria, &name);
        assert_ne!(live.body, want.body);

        let done = env
            .replace_named(&plan, &name, &format!("replace-{case}"))
            .await;
        succeeded(&done);
        let result = done.restore.unwrap().database.unwrap();
        let got = my_fingerprint(&env.maria, &name);
        assert_eq!(got.body, want.body, "{generated:#?}");
        assert_eq!(got.events, want.events, "events are on as in the snapshot");
        let old = my_fingerprint(&env.maria, &result.before_name);
        assert_eq!(names(&old), names(&want));
        assert!(old.events.iter().all(|(_, status)| status == "DISABLED"));
        // The old schema keeps what it had, apart from the default of the schema
        // that was changed after the snapshot.
        let tables = |f: &Fingerprint| -> Vec<String> {
            f.body
                .iter()
                .filter(|l| l.starts_with("table "))
                .cloned()
                .collect()
        };
        assert_eq!(tables(&old), tables(&live));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_names() {
    let env = Env::start(Opts::default()).await;
    let mut cases = runner(2);
    for (n, (source, copy)) in [("we`ird db", "copy `of` it"), ("схема", "копия схемы")]
        .into_iter()
        .enumerate()
    {
        let generated = gen_schema().new_tree(&mut cases).unwrap().current();
        let (plan, want) = env
            .prepared(&generated, source, &format!("backup-{n}"))
            .await;

        let done = env.restore(&plan, copy, &format!("restore-{n}")).await;
        succeeded(&done);
        let got = my_fingerprint(&env.maria, copy);
        assert_eq!(got.body, want.body, "{source}: {generated:#?}");

        let done = env
            .replace_named(&plan, source, &format!("replace-{n}"))
            .await;
        succeeded(&done);
        let again = my_fingerprint(&env.maria, source);
        assert_eq!(again.body, want.body, "{source} after the replacement");
        assert_eq!(again.events, want.events);
    }
}

/// The run that decides the branch of MariaDB: `RENAME TABLE` is refused under
/// `LOCK TABLES`, so on MariaDB the swap runs in one session without the lock
/// and the dialog says to stop writers first. MySQL 8.0.13+ allows it; that
/// branch is covered by fixtures and by the end-to-end run of 27-15.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_mariadb_rejects_rename_under_lock() {
    let maria = TempMaria::start(&[]);
    maria.script(
        "CREATE DATABASE a; CREATE DATABASE b; CREATE DATABASE c;
         CREATE TABLE a.t (id int PRIMARY KEY); CREATE TABLE b.u (id int PRIMARY KEY);
         CREATE TABLE a.log (m text);
         CREATE TRIGGER a.t_ai AFTER INSERT ON a.t FOR EACH ROW INSERT INTO a.log VALUES ('live');",
    );
    let mut client = maria
        .client()
        .arg("--skip-force")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        client
            .stdin
            .take()
            .unwrap()
            .write_all(
                b"LOCK TABLES a.t WRITE, a.log WRITE, b.u WRITE;
                  DROP TRIGGER a.t_ai;
                  RENAME TABLE a.t TO c.t, a.log TO c.log, b.u TO a.u;
                  CREATE TRIGGER c.t_ai AFTER INSERT ON c.t FOR EACH ROW INSERT INTO c.log VALUES ('live');
                  UNLOCK TABLES;\n",
            )
            .unwrap();
    }
    let out = client.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("RENAME TABLE under LOCK TABLES on MariaDB: {stderr}");
    assert!(!out.status.success());
    assert!(stderr.contains("ERROR 1192"), "{stderr}");
    assert_eq!(
        maria.sql("SELECT GROUP_CONCAT(CONCAT(TABLE_SCHEMA, '.', TABLE_NAME) ORDER BY 1) FROM information_schema.TABLES WHERE TABLE_SCHEMA IN ('a', 'b', 'c')"),
        "a.log,a.t,b.u",
        "nothing was renamed"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_no_space() {
    let s = setup(Opts::default()).await;
    let hub = s.env.hub_with(|h| h.free_bytes = Some(1 << 20));
    let done = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(done.error_code, "db_no_space", "{done:?}");
    assert_eq!(s.env.schemas(), ["shop"]);
    same_schema(&my_fingerprint(&s.env.maria, "shop"), &s.live, "shop");
    assert_eq!(
        std::fs::read_dir(s.env.records()).map_or(0, Iterator::count),
        0
    );
}

const QUALIFIED_TRIGGER: &str = "CREATE DATABASE shop; USE shop;
    CREATE TABLE t (a int) ENGINE=InnoDB;
    CREATE TABLE trace (who text) ENGINE=InnoDB;
    DELIMITER ;;
    CREATE TRIGGER shop.t_ai AFTER INSERT ON shop.t FOR EACH ROW
      INSERT INTO trace VALUES ('trigger');;
    DELIMITER ;
    ";

fn count(env: &Env, schema: &str, table: &str) -> String {
    env.maria
        .sql(&format!("SELECT COUNT(*) FROM {}.{}", q(schema), q(table)))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_requalifies_triggers() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(QUALIFIED_TRIGGER);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;

    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    assert_eq!(
        env.triggers(),
        ["shop.t.t_ai".to_string(), "shop_copy.t.t_ai".to_string()],
        "each table has its own trigger"
    );
    env.maria.sql("INSERT INTO shop.t VALUES (1)");
    assert_eq!(count(&env, "shop", "trace"), "1");
    assert_eq!(count(&env, "shop_copy", "trace"), "0");
    env.maria.sql("INSERT INTO shop_copy.t VALUES (1)");
    assert_eq!(count(&env, "shop", "trace"), "1");
    assert_eq!(count(&env, "shop_copy", "trace"), "1");
}

fn qualified_replace_schema() -> String {
    REPLACE_SCHEMA.replace(
        "CREATE TRIGGER orders_ai AFTER INSERT ON orders",
        "CREATE TRIGGER shop.orders_ai AFTER INSERT ON shop.orders",
    )
}

fn audit_notes(env: &Env, schema: &str) -> i64 {
    env.maria
        .sql(&format!(
            "SELECT COUNT(*) FROM {}.audit WHERE note LIKE 'order %'",
            q(schema)
        ))
        .parse()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_requalifies_triggers() {
    let s = setup_with(Opts::default(), &qualified_replace_schema()).await;
    let done = s.env.replace(&s.plan, "replace-1").await;
    succeeded(&done);
    let before = done.restore.unwrap().database.unwrap().before_name;
    let mut both = vec![
        "shop.orders.orders_ai".to_string(),
        format!("{before}.orders.orders_ai"),
    ];
    both.sort();
    assert_eq!(s.env.triggers(), both);

    let (new, old) = (audit_notes(&s.env, "shop"), audit_notes(&s.env, &before));
    s.env
        .maria
        .sql("INSERT INTO shop.orders (customer, total) VALUES (1, 5)");
    assert_eq!(audit_notes(&s.env, "shop"), new + 1);
    assert_eq!(audit_notes(&s.env, &before), old);
    s.env.maria.sql(&format!(
        "INSERT INTO {}.orders (customer, total) VALUES (1, 6)",
        q(&before)
    ));
    assert_eq!(audit_notes(&s.env, "shop"), new + 1);
    assert_eq!(audit_notes(&s.env, &before), old + 1);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_repair_requalifies_triggers() {
    let s = setup_with(Opts::default(), &qualified_replace_schema()).await;
    let hub = s.env.hub_with(|h| h.stop_after = Some("tables_renamed"));
    let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(stopped.error_code, "agent_stopped", "{stopped:?}");
    assert_eq!(s.env.triggers(), Vec::<String>::new());
    let (_, before) = s.env.derived("replace-1");

    s.env.repair().await;
    let mut both = vec![
        "shop.orders.orders_ai".to_string(),
        format!("{before}.orders.orders_ai"),
    ];
    both.sort();
    assert_eq!(s.env.triggers(), both);
    let (new, old) = (audit_notes(&s.env, "shop"), audit_notes(&s.env, &before));
    s.env
        .maria
        .sql("INSERT INTO shop.orders (customer, total) VALUES (1, 5)");
    assert_eq!(audit_notes(&s.env, "shop"), new + 1);
    assert_eq!(audit_notes(&s.env, &before), old);
}

/// `REPLACE_SCHEMA` with `extra` created before its last `DELIMITER ;` and `before` ahead of it all.
fn replace_schema_with(before: &str, extra: &str) -> String {
    let at = REPLACE_SCHEMA.rfind("DELIMITER ;\n").unwrap();
    format!(
        "{before}\n{}{extra}\n    {}",
        &REPLACE_SCHEMA[..at],
        &REPLACE_SCHEMA[at..]
    )
}

fn event_definers(env: &Env, schema: &str) -> Vec<String> {
    env.maria
        .rows(&format!(
            "SELECT CONCAT(EVENT_NAME, '=', DEFINER) FROM information_schema.EVENTS WHERE EVENT_SCHEMA = {} ORDER BY 1",
            lit(schema)
        ))
        .into_iter()
        .map(|r| r[0].clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_keeps_role_definers() {
    let schema = replace_schema_with(
        "CREATE ROLE app_role;",
        "CREATE DEFINER = app_role EVENT role_tick ON SCHEDULE EVERY 1 DAY DO INSERT INTO audit (note) VALUES ('role');;",
    );
    let s = setup_with(Opts::default(), &schema).await;
    let mut want = vec![
        "role_tick=app_role@".to_string(),
        "tick=root@localhost".to_string(),
    ];
    want.sort();
    assert_eq!(event_definers(&s.env, "shop"), want);

    let done = s.env.replace(&s.plan, "replace-1").await;
    succeeded(&done);
    let before = done.restore.unwrap().database.unwrap().before_name;
    assert_eq!(event_definers(&s.env, "shop"), want);
    assert_eq!(event_definers(&s.env, &before), want);

    let done = s.env.restore(&s.plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    assert_eq!(event_definers(&s.env, "shop_copy"), want);
}

const ORDERED_TRIGGERS: &str = "CREATE TRIGGER o_z BEFORE INSERT ON orders FOR EACH ROW INSERT INTO audit (note) VALUES ('ord-z');;
    CREATE TRIGGER o_a BEFORE INSERT ON orders FOR EACH ROW FOLLOWS o_z INSERT INTO audit (note) VALUES ('ord-a');;
    CREATE TRIGGER o_m BEFORE INSERT ON orders FOR EACH ROW PRECEDES o_z INSERT INTO audit (note) VALUES ('ord-m');;";

/// The BEFORE INSERT triggers of the orders of `schema` in the order they fire.
fn firing_order(env: &Env, schema: &str) -> Vec<String> {
    env.maria
        .rows(&format!(
            "SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = {} \
             AND EVENT_OBJECT_TABLE = 'orders' AND ACTION_TIMING = 'BEFORE' ORDER BY ACTION_ORDER",
            lit(schema)
        ))
        .into_iter()
        .map(|r| r[0].clone())
        .collect()
}

/// What the triggers of `schema` do on one insert, in the order they did it.
fn fired(env: &Env, schema: &str) -> String {
    let last = env.maria.sql(&format!(
        "SELECT COALESCE(MAX(id), 0) FROM {}.audit",
        q(schema)
    ));
    env.maria.sql(&format!(
        "INSERT INTO {}.orders (customer, total) VALUES (1, 1)",
        q(schema)
    ));
    env.maria.sql(&format!(
        "SELECT GROUP_CONCAT(note ORDER BY id) FROM {}.audit WHERE id > {last} AND note LIKE 'ord-%'",
        q(schema)
    ))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_keeps_trigger_order() {
    let schema = replace_schema_with("", ORDERED_TRIGGERS);
    let s = setup_with(Opts::default(), &schema).await;
    let source: Vec<String> = ["o_m", "o_z", "o_a"].map(String::from).into();
    assert_eq!(firing_order(&s.env, "shop"), source);

    let done = s.env.replace(&s.plan, "replace-1").await;
    succeeded(&done);
    let before = done.restore.unwrap().database.unwrap().before_name;
    for schema in ["shop", before.as_str()] {
        assert_eq!(firing_order(&s.env, schema), source, "{schema}");
        assert_eq!(fired(&s.env, schema), "ord-m,ord-z,ord-a", "{schema}");
    }

    let done = s.env.restore(&s.plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    assert_eq!(firing_order(&s.env, "shop_copy"), source);
    assert_eq!(fired(&s.env, "shop_copy"), "ord-m,ord-z,ord-a");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_repair_keeps_trigger_order() {
    let schema = replace_schema_with("", ORDERED_TRIGGERS);
    let s = setup_with(Opts::default(), &schema).await;
    let source: Vec<String> = ["o_m", "o_z", "o_a"].map(String::from).into();
    let hub = s.env.hub_with(|h| h.stop_after = Some("tables_renamed"));
    let stopped = s.env.replace_with(&hub, &s.plan, "replace-1").await;
    assert_eq!(stopped.error_code, "agent_stopped", "{stopped:?}");
    let (_, before) = s.env.derived("replace-1");

    s.env.repair().await;
    for schema in ["shop", before.as_str()] {
        assert_eq!(firing_order(&s.env, schema), source, "{schema}");
        assert_eq!(fired(&s.env, schema), "ord-m,ord-z,ord-a", "{schema}");
    }
}

const PLAIN: &str = "CREATE DATABASE plain; USE plain; \
    CREATE TABLE parents (id int PRIMARY KEY, name text) ENGINE=InnoDB; \
    CREATE TABLE children (id int AUTO_INCREMENT PRIMARY KEY, parent int NOT NULL, \
      FOREIGN KEY (parent) REFERENCES parents (id)) ENGINE=InnoDB; \
    INSERT INTO parents SELECT seq, CONCAT('parent ', seq, ' ✓') FROM seq_1_to_500; \
    INSERT INTO children (parent) SELECT seq FROM seq_1_to_200; \
    CREATE DATABASE bystander; \
    CREATE TABLE bystander.t (x int); INSERT INTO bystander.t VALUES (1), (2);";

fn load_accounts(env: &Env) -> String {
    env.maria
        .sql(r"SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'lodestore\_r\_%'")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_loads_under_a_temporary_account() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(PLAIN);
    let (done, _) = env.backup("plain", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;

    let schemas = |env: &Env| -> Vec<(String, Fingerprint)> {
        env.schemas()
            .into_iter()
            .filter(|s| s != "plain_copy")
            .map(|s| {
                let fingerprint = my_fingerprint(&env.maria, &s);
                (s, fingerprint)
            })
            .collect()
    };
    let users = |env: &Env| {
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2")
    };
    let (schemas_before, users_before) = (schemas(&env), users(&env));

    let stop = Arc::new(AtomicBool::new(false));
    let account = watch_cmdlines("--user=lodestore_r_", Arc::clone(&stop));
    let file = watch_cmdlines("--defaults-file=", Arc::clone(&stop));
    let canary = watch_cmdlines(CANARY, Arc::clone(&stop));
    let done = env.restore(&plan, "plain_copy", "restore-1").await;
    stop.store(true, Ordering::Relaxed);
    let (account, file, canary) = (
        account.join().unwrap(),
        file.join().unwrap(),
        canary.join().unwrap(),
    );
    succeeded(&done);
    assert!(account, "the dump was not loaded under a temporary account");
    assert!(file, "the client of the load did not read its option file");
    assert!(
        !canary,
        "the password of the option file was in a command line"
    );

    for table in ["parents", "children"] {
        assert_eq!(
            env.checksum("plain", table),
            env.checksum("plain_copy", table),
            "table {table} differs"
        );
    }
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
    assert_eq!(users(&env), users_before);
    for (schema, before) in schemas_before {
        same_schema(&my_fingerprint(&env.maria, &schema), &before, &schema);
    }

    let failed = env.restore(&cut(&plan), "plain_cut", "restore-2").await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert!(!env.maria.sql("SHOW DATABASES").contains("plain_cut"));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
    assert_eq!(users(&env), users_before);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_refuses_isolation_breakers() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(PLAIN);
    let (done, _) = env.backup("plain", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;

    let refused = |done: &JobFinished, name: &str, what: &str| {
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
        assert_eq!(done.error_code, "db_restore_isolation", "{done:?}");
        assert!(done.error_message.contains(what), "{done:?}");
        assert!(!env.maria.sql("SHOW DATABASES").contains(name));
        assert_eq!(load_accounts(&env), "0");
        assert_eq!(
            std::fs::read_dir(env.records()).map_or(0, Iterator::count),
            0
        );
    };

    env.maria.sql("CREATE DATABASE other");
    match env.maria.try_sql("GRANT SELECT ON other.* TO PUBLIC") {
        Ok(_) => {
            let done = env.restore(&plan, "public_copy", "restore-1").await;
            refused(&done, "public_copy", "PUBLIC");
            env.maria.sql("REVOKE SELECT ON other.* FROM PUBLIC");
        }
        Err(why) => eprintln!(
            "PUBLIC is not supported by MariaDB {}: {why}",
            env.maria.sql("SELECT VERSION()")
        ),
    }
    let done = env.restore(&plan, "public_copy", "restore-2").await;
    succeeded(&done);

    env.maria
        .sql("CREATE USER ''@'localhost'; GRANT SELECT ON `test\\_%`.* TO ''@'localhost'");
    let done = env.restore(&plan, "anonymous_copy", "restore-3").await;
    refused(&done, "anonymous_copy", "anonymous");
    env.maria.sql("DROP USER ''@'localhost'");
    let done = env.restore(&plan, "anonymous_copy", "restore-4").await;
    succeeded(&done);
}

fn job_events(env: &Env, job: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(env.agent.paths.jobs_dir().join(format!("{job}.events")))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn has_event(env: &Env, job: &str, kind: &str) -> bool {
    job_events(env, job).iter().any(|e| e["kind"] == kind)
}

fn trust_flag(env: &Env) -> String {
    env.maria
        .sql("SELECT @@GLOBAL.log_bin_trust_function_creators")
}

const FUNCTIONS: &str = "CREATE DATABASE shop; USE shop; \
    CREATE USER app@localhost; \
    CREATE TABLE t (id int PRIMARY KEY, n int) ENGINE=InnoDB; \
    CREATE VIEW v AS SELECT id FROM t; \
    CREATE PROCEDURE p() SELECT 1; \
    CREATE DEFINER=app@localhost PROCEDURE pa() SELECT 2; \
    CREATE FUNCTION f_det() RETURNS int DETERMINISTIC RETURN 1; \
    CREATE FUNCTION f_plain() RETURNS int RETURN (SELECT COUNT(*) FROM t); \
    CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.n = f_det(); \
    CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO SELECT 1;";

const NO_FUNCTIONS: &str = "CREATE DATABASE lite; USE lite; \
    CREATE TABLE t (id int PRIMARY KEY) ENGINE=InnoDB; INSERT INTO t VALUES (1); \
    CREATE PROCEDURE p() SELECT 1;";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_trust_window() {
    let env = Env::start(Opts {
        server: &["--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 1");
    env.maria.script(FUNCTIONS);
    env.maria.script(NO_FUNCTIONS);
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 0");
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let (done, _) = env.backup("lite", "backup-2").await;
    succeeded(&done);
    let (_, lite, _) = env.latest().await;
    assert_eq!(trust_flag(&env), "0");

    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    assert_eq!(trust_flag(&env), "0");
    assert!(has_event(&env, "restore-1", "db_function_creators_trusted"));
    same_schema(
        &my_fingerprint(&env.maria, "shop_copy"),
        &my_fingerprint(&env.maria, "shop"),
        "shop_copy",
    );
    assert_eq!(
        env.maria.sql(
            "SELECT DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = 'shop_copy' AND ROUTINE_NAME = 'pa'"
        ),
        "app@localhost"
    );
    assert_eq!(
        env.maria
            .sql("SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA = 'shop_copy'"),
        "DISABLED"
    );
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );

    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 1");
    let done = env.restore(&plan, "shop_trusted", "restore-2").await;
    succeeded(&done);
    assert_eq!(trust_flag(&env), "1");
    assert!(!has_event(
        &env,
        "restore-2",
        "db_function_creators_trusted"
    ));
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 0");

    env.maria.sql("SET GLOBAL binlog_format = 'STATEMENT'");
    let users = || {
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2")
    };
    let before = users();
    let stop = Arc::new(AtomicBool::new(false));
    // the option file of this agent's restores, so a load of another test running beside it does not count
    let loader = watch_cmdlines(
        format!("--defaults-file={}", env.records().display()),
        Arc::clone(&stop),
    );
    let done = env.restore(&plan, "shop_statement", "restore-3").await;
    stop.store(true, Ordering::Relaxed);
    assert!(!loader.join().unwrap(), "a client loaded the dump");
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_binlog_statement", "{done:?}");
    assert!(
        done.error_message.contains("trigger tr")
            && done.error_message.contains("binlog_format")
            && done.error_message.contains("ROW"),
        "{done:?}"
    );
    assert!(!env.maria.sql("SHOW DATABASES").contains("shop_statement"));
    assert_eq!(users(), before);
    assert_eq!(trust_flag(&env), "0");
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );

    let done = env.restore(&lite, "lite_copy", "restore-4").await;
    succeeded(&done);
    assert_eq!(trust_flag(&env), "0");
    assert!(!has_event(
        &env,
        "restore-4",
        "db_function_creators_trusted"
    ));
    assert_eq!(env.checksum("lite", "t"), env.checksum("lite_copy", "t"));
    assert_eq!(load_accounts(&env), "0");

    env.maria.sql("SET GLOBAL binlog_format = 'ROW'");
    let done = env.restore(&lite, "lite_row", "restore-5").await;
    succeeded(&done);
    assert_eq!(trust_flag(&env), "0");
    assert!(!has_event(
        &env,
        "restore-5",
        "db_function_creators_trusted"
    ));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_refuses_client_commands_in_object_text() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(
        "CREATE DATABASE cmd; USE cmd; \
         CREATE TABLE t (id int PRIMARY KEY) ENGINE=InnoDB;\n\
         DELIMITER //\n\
         CREATE PROCEDURE pd() BEGIN SELECT 'a\\\\d'; END//\n\
         DELIMITER ;\n",
    );
    let (done, _) = env.backup("cmd", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let users = env
        .maria
        .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2");

    let done = env.restore(&plan, "cmd_copy", "restore-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_definer_not_restored", "{done:?}");
    assert!(
        done.error_message.contains("procedure pd of cmd_copy")
            && done.error_message.contains("mysql client"),
        "{done:?}"
    );
    assert!(!env.maria.sql("SHOW DATABASES").contains("cmd_copy"));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2"),
        users
    );
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_crash_mid_load_drops_the_account() {
    let env = Env::start(Opts {
        server: &["--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 1");
    env.maria.script(FUNCTIONS);
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 0");
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;

    let hub = env.hub_with(|h| h.stop_after = Some("restoring"));
    let done = restore_into(
        &env.agent,
        &hub,
        "restore-1",
        &plan,
        env.target(&plan, "shop_copy"),
    )
    .await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    let options = env.records().join("restore-1.cnf");
    assert_eq!(load_accounts(&env), "1");
    assert!(options.exists());
    assert_eq!(trust_flag(&env), "1");
    let record = env.record("restore-1");
    let account = record["account"].as_str().unwrap().to_string();
    assert!(account.starts_with("lodestore_r_"), "{record}");
    assert_eq!(record["trust_orig"], false, "{record}");

    crash_as_running(&env.agent, "restore-1");
    env.repair().await;
    assert_eq!(load_accounts(&env), "0");
    assert!(!options.exists());
    assert_eq!(trust_flag(&env), "0");
    assert!(env.schemas().contains(&"shop_copy".to_string()));
    let record = env.record("restore-1");
    assert_eq!(
        record["outcome"]["code"], "db_restore_interrupted",
        "{record}"
    );
    assert!(record["account"].is_null() && record["trust_orig"].is_null());
    let message = record["outcome"]["message"].as_str().unwrap();
    assert!(
        message.contains("drop it by hand") && message.contains(&account),
        "{message}"
    );
    assert_eq!(
        reported_outcome(&env, "restore-1"),
        JobOutcome::Interrupted as i32
    );

    let again = env.restore(&plan, "shop_again", "restore-2").await;
    succeeded(&again);
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(trust_flag(&env), "0");
}

/// `kind schema.name definer` of every view, routine, trigger and event of `schema`.
fn definers_in(env: &Env, schema: &str) -> Vec<String> {
    let at = lit(schema);
    let mut all: Vec<String> = env
        .maria
        .rows(&format!(
            "SELECT CONCAT('routine ', ROUTINE_TYPE, ' ', ROUTINE_NAME, ' ', DEFINER) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = {at} \
             UNION ALL SELECT CONCAT('trigger ', TRIGGER_NAME, ' ', DEFINER) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = {at} \
             UNION ALL SELECT CONCAT('view ', TABLE_NAME, ' ', DEFINER) FROM information_schema.VIEWS WHERE TABLE_SCHEMA = {at} \
             UNION ALL SELECT CONCAT('event ', EVENT_NAME, ' ', DEFINER) FROM information_schema.EVENTS WHERE EVENT_SCHEMA = {at}"
        ))
        .into_iter()
        .map(|r| r[0].clone())
        .collect();
    all.sort();
    all
}

fn account_exists(env: &Env, user: &str, host: &str) -> bool {
    env.maria.sql(&format!(
        "SELECT COUNT(*) FROM mysql.user WHERE User = {} AND Host = {}",
        lit(user),
        lit(host)
    )) != "0"
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_keeps_definers() {
    let env = Env::start(Opts::default()).await;
    env.maria
        .script("CREATE USER app@'%'; CREATE ROLE app_role;");
    let mut cases = runner(8);
    for case in 0..8 {
        let mut generated = gen_schema().new_tree(&mut cases).unwrap().current();
        generated.definers = vec![
            "`root`@`localhost`".into(),
            "`app`@`%`".into(),
            format!("`ghost_{case}`@`localhost`"),
            "`app_role`".into(),
        ];
        let source = format!("gen{case}");
        let (plan, _) = env
            .prepared(&generated, &source, &format!("backup-{case}"))
            .await;
        let copy = format!("gen{case}_copy");
        let ghost = format!("ghost_{case}");
        assert!(!account_exists(&env, &ghost, "localhost"));
        let done = env.restore(&plan, &copy, &format!("restore-{case}")).await;
        succeeded(&done);
        let result = done.restore.unwrap().database.unwrap();
        let want = definers_in(&env, &source);
        assert!(
            want.iter()
                .any(|d| d.ends_with(&format!(" {ghost}@localhost"))),
            "{want:?}"
        );
        assert_eq!(definers_in(&env, &copy), want, "{generated:#?}");
        assert!(account_exists(&env, &ghost, "localhost"));
        assert!(
            env.maria
                .sql(&format!("SHOW CREATE USER {ghost}@localhost"))
                .contains("ACCOUNT LOCK")
        );
        assert_eq!(result.roles_created, vec![format!("{ghost}@localhost")]);
        assert_eq!(result.roles_created_total, 1);
        assert_eq!(load_accounts(&env), "0");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_creates_locked_definers() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(
        "CREATE USER app@'%'; \
         CREATE DATABASE dfn; USE dfn; \
         CREATE TABLE t (id int PRIMARY KEY) ENGINE=InnoDB; \
         CREATE DEFINER=`ghost`@`localhost` PROCEDURE pg() SELECT 1; \
         CREATE DEFINER=`app`@`%` PROCEDURE pa() SELECT 2; \
         CREATE DATABASE hijack; USE hijack; \
         CREATE DEFINER=`app`@`localhost` PROCEDURE ph() SELECT 3;",
    );
    let app_before = env.maria.sql("SHOW CREATE USER app@'%'");
    let (done, _) = env.backup("dfn", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let (done, _) = env.backup("hijack", "backup-2").await;
    succeeded(&done);
    let (_, hijack, _) = env.latest().await;
    let users = || {
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2")
    };

    let done = env.restore(&plan, "dfn_copy", "restore-1").await;
    succeeded(&done);
    let result = done.restore.unwrap().database.unwrap();
    assert_eq!(result.roles_created, vec!["ghost@localhost".to_string()]);
    assert_eq!(result.roles_created_total, 1);
    let created = job_events(&env, "restore-1")
        .into_iter()
        .find(|e| e["kind"] == "db_roles_created")
        .unwrap();
    assert!(
        created["message"]
            .as_str()
            .unwrap()
            .contains("ghost@localhost"),
        "{created}"
    );
    assert!(
        env.maria
            .sql("SHOW CREATE USER ghost@localhost")
            .contains("ACCOUNT LOCK")
    );
    assert_eq!(env.maria.sql("SHOW CREATE USER app@'%'"), app_before);
    assert_eq!(definers_in(&env, "dfn_copy"), definers_in(&env, "dfn"));
    assert_eq!(load_accounts(&env), "0");

    let before = users();
    let done = env.restore(&hijack, "hijack_copy", "restore-2").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_definer_not_restored", "{done:?}");
    assert!(
        done.error_message.contains("`app`@`localhost`")
            && done.error_message.contains("`app`@`%`"),
        "{done:?}"
    );
    assert!(!account_exists(&env, "app", "localhost"));
    assert_eq!(users(), before);
    assert!(!env.maria.sql("SHOW DATABASES").contains("hijack_copy"));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(env.maria.sql("SHOW CREATE USER app@'%'"), app_before);
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
}

const TABLES_ONLY: &str = "CREATE DATABASE shop; USE shop; \
    CREATE TABLE customers (id int PRIMARY KEY, name text) ENGINE=InnoDB; \
    CREATE TABLE orders (id int AUTO_INCREMENT PRIMARY KEY, customer int NOT NULL, total int) ENGINE=InnoDB; \
    INSERT INTO customers VALUES (1, 'ann'), (2, 'bob'); \
    INSERT INTO orders (customer, total) VALUES (1, 10), (2, 20);";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_loads_under_a_temporary_account() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(TABLES_ONLY);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let at_snapshot = my_fingerprint(&env.maria, "shop");
    env.maria
        .script("USE shop; INSERT INTO customers VALUES (3, 'carol'); CREATE TABLE extra (x int);");
    let users = || {
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2")
    };
    let users_before = users();
    let flag = trust_flag(&env);

    let stop = Arc::new(AtomicBool::new(false));
    let account = watch_cmdlines("--user=lodestore_r_", Arc::clone(&stop));
    let file = watch_cmdlines("--defaults-file=", Arc::clone(&stop));
    let canary = watch_cmdlines(CANARY, Arc::clone(&stop));
    let done = env.replace(&plan, "replace-1").await;
    stop.store(true, Ordering::Relaxed);
    let (account, file, canary) = (
        account.join().unwrap(),
        file.join().unwrap(),
        canary.join().unwrap(),
    );
    succeeded(&done);
    assert!(account, "the dump was not loaded under a temporary account");
    assert!(file, "the client of the load did not read its option file");
    assert!(
        !canary,
        "the password of the option file was in a command line"
    );
    same_schema(
        &my_fingerprint(&env.maria, "shop"),
        &at_snapshot,
        "shop after the replacement",
    );
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(users(), users_before);
    assert_eq!(trust_flag(&env), flag);
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );

    env.maria
        .script("USE shop; INSERT INTO customers VALUES (3, 'carol');");
    let failed = env.replace(&cut(&plan), "replace-2").await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert!(failed.error_message.contains("not touched"), "{failed:?}");
    assert_eq!(env.maria.sql("SELECT COUNT(*) FROM shop.customers"), "3");
    assert!(
        env.schemas().iter().all(|s| !s.contains("_restoring_")),
        "{:?}",
        env.schemas()
    );
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(users(), users_before);
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
}

/// The login of the option file gets exactly the list of the guide for a
/// restore on MariaDB, with or without `SUPER`.
fn grant_the_guide(env: &Env, with_super: bool) {
    env.maria.script(
        "REVOKE ALL PRIVILEGES, GRANT OPTION FROM backup@localhost; \
         GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES, CREATE VIEW, \
         SHOW VIEW, TRIGGER, CREATE ROUTINE, ALTER ROUTINE, EXECUTE, EVENT, LOCK TABLES \
         ON *.* TO backup@localhost WITH GRANT OPTION; \
         GRANT CREATE USER, BINLOG ADMIN, CONNECTION ADMIN, SET USER ON *.* TO backup@localhost;",
    );
    if with_super {
        env.maria.script("GRANT SUPER ON *.* TO backup@localhost;");
    }
}

fn record_count(env: &Env) -> usize {
    std::fs::read_dir(env.records()).map_or(0, Iterator::count)
}

/// A snapshot of `TABLES_ONLY` taken with the full login, on a server that
/// writes a binary log.
async fn tables_only_snapshot() -> (Env, Plan, Fingerprint) {
    let env = Env::start(Opts {
        server: &["--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria.script(TABLES_ONLY);
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let at_snapshot = my_fingerprint(&env.maria, "shop");
    (env, plan, at_snapshot)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_under_the_login_of_the_guide() {
    let (env, plan, at_snapshot) = tables_only_snapshot().await;
    grant_the_guide(&env, true);

    let done = env.restore(&plan, "shop_copy", "restore-1").await;
    succeeded(&done);
    same_schema(
        &my_fingerprint(&env.maria, "shop_copy"),
        &at_snapshot,
        "shop_copy",
    );
    assert!(!has_event(&env, "restore-1", "db_load_account_kept"));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(record_count(&env), 0);

    env.maria
        .script("USE shop; INSERT INTO customers VALUES (3, 'carol');");
    let done = env.replace(&plan, "replace-1").await;
    succeeded(&done);
    same_schema(
        &my_fingerprint(&env.maria, "shop"),
        &at_snapshot,
        "shop after the replacement",
    );
    assert!(!has_event(&env, "replace-1", "db_load_account_kept"));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(record_count(&env), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_without_super_leaves_nothing_pending() {
    let (env, plan, _) = tables_only_snapshot().await;
    grant_the_guide(&env, false);

    let failed = env.restore(&plan, "shop_copy", "restore-1").await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert!(failed.error_message.contains("1227"), "{failed:?}");
    assert!(!env.schemas().contains(&"shop_copy".to_string()));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(record_count(&env), 0);

    let failed = env.replace(&plan, "replace-1").await;
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert!(failed.error_message.contains("not touched"), "{failed:?}");
    assert!(
        env.schemas().iter().all(|s| !s.contains("_restoring_")),
        "{:?}",
        env.schemas()
    );
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(record_count(&env), 0);

    env.maria.script("GRANT SUPER ON *.* TO backup@localhost;");
    let done = env.restore(&plan, "shop_copy", "restore-2").await;
    succeeded(&done);
    assert_eq!(load_accounts(&env), "0");

    // An account left by a stopped agent goes with a login that has no SUPER.
    let hub = env.hub_with(|h| h.stop_after = Some("restoring"));
    let done = restore_into(
        &env.agent,
        &hub,
        "restore-3",
        &plan,
        env.target(&plan, "shop_stopped"),
    )
    .await;
    assert_eq!(done.error_code, "agent_stopped", "{done:?}");
    assert_eq!(load_accounts(&env), "1");
    env.maria
        .script("REVOKE SUPER ON *.* FROM backup@localhost;");
    crash_as_running(&env.agent, "restore-3");
    env.repair().await;
    assert_eq!(load_accounts(&env), "0");
    let record = env.record("restore-3");
    assert!(record["account"].is_null(), "{record}");

    let failed = env.restore(&plan, "shop_next", "restore-4").await;
    assert_eq!(failed.error_code, "db_restore_failed", "{failed:?}");
    assert_eq!(load_accounts(&env), "0");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_refuses_a_nondeterministic_function_under_binlog() {
    let env = Env::start(Opts {
        server: &["--log-bin={dir}/binlog"],
        ..Opts::default()
    })
    .await;
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 1");
    env.maria.script(FUNCTIONS);
    env.maria.script(NO_FUNCTIONS);
    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 0");
    let (done, _) = env.backup("shop", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let (done, _) = env.backup("lite", "backup-2").await;
    succeeded(&done);
    let (_, lite, _) = env.latest().await;
    let live = my_fingerprint(&env.maria, "shop");
    let users = || {
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2")
    };
    let users_before = users();
    let untouched = |what: &str| {
        same_schema(&my_fingerprint(&env.maria, "shop"), &live, what);
        assert_eq!(env.schemas(), ["lite", "shop"], "{what}");
        assert_eq!(load_accounts(&env), "0", "{what}");
        assert_eq!(users(), users_before, "{what}");
        assert_eq!(trust_flag(&env), "0", "{what}");
        assert_eq!(
            std::fs::read_dir(env.records()).map_or(0, Iterator::count),
            0,
            "{what}"
        );
    };

    let done = env.replace(&plan, "replace-1").await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
    assert!(
        done.error_message.contains("f_plain") && done.error_message.contains("DETERMINISTIC"),
        "{done:?}"
    );
    assert!(has_event(&env, "replace-1", "db_function_creators_trusted"));
    untouched("a nondeterministic function");

    env.maria.sql("SET GLOBAL binlog_format = 'STATEMENT'");
    let stop = Arc::new(AtomicBool::new(false));
    // the option file of this agent's restores, so a load of another test running beside it does not count
    let loader = watch_cmdlines(
        format!("--defaults-file={}", env.records().display()),
        Arc::clone(&stop),
    );
    let done = env.replace(&plan, "replace-2").await;
    stop.store(true, Ordering::Relaxed);
    assert!(!loader.join().unwrap(), "a client loaded the dump");
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "db_binlog_statement", "{done:?}");
    assert!(
        done.error_message.contains("trigger tr") && done.error_message.contains("ROW"),
        "{done:?}"
    );
    untouched("binlog_format STATEMENT");

    let done = env.replace_named(&lite, "lite", "replace-3").await;
    succeeded(&done);
    assert_eq!(load_accounts(&env), "0");
    assert!(!has_event(
        &env,
        "replace-3",
        "db_function_creators_trusted"
    ));
    env.maria.sql("SET GLOBAL binlog_format = 'ROW'");
    let done = env.replace_named(&lite, "lite", "replace-5").await;
    succeeded(&done);
    assert_eq!(trust_flag(&env), "0");
    assert!(!has_event(
        &env,
        "replace-5",
        "db_function_creators_trusted"
    ));

    env.maria
        .sql("SET GLOBAL log_bin_trust_function_creators = 1");
    let done = env.replace(&plan, "replace-4").await;
    succeeded(&done);
    assert_eq!(trust_flag(&env), "1");
    assert_eq!(load_accounts(&env), "0");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_replace_keeps_definers() {
    let env = Env::start(Opts::default()).await;
    env.maria
        .script("CREATE USER app@'%'; CREATE ROLE app_role;");
    let mut cases = runner(6);
    for case in 0..6 {
        let mut generated = gen_schema().new_tree(&mut cases).unwrap().current();
        generated.definers = vec![
            "`root`@`localhost`".into(),
            "`app`@`%`".into(),
            format!("`ghost_{case}`@`localhost`"),
            "`app_role`".into(),
        ];
        let name = format!("gen{case}");
        let (plan, _) = env
            .prepared(&generated, &name, &format!("backup-{case}"))
            .await;
        let ghost = format!("ghost_{case}");
        let want = definers_in(&env, &name);
        assert!(
            want.iter()
                .any(|d| d.ends_with(&format!(" {ghost}@localhost"))),
            "{want:?}"
        );
        assert!(!account_exists(&env, &ghost, "localhost"));

        let done = env
            .replace_named(&plan, &name, &format!("replace-{case}"))
            .await;
        succeeded(&done);
        let result = done.restore.unwrap().database.unwrap();
        assert_eq!(definers_in(&env, &name), want, "{generated:#?}");
        assert_eq!(definers_in(&env, &result.before_name), want);
        assert!(account_exists(&env, &ghost, "localhost"));
        assert!(
            env.maria
                .sql(&format!("SHOW CREATE USER {ghost}@localhost"))
                .contains("ACCOUNT LOCK")
        );
        assert_eq!(result.roles_created, vec![format!("{ghost}@localhost")]);
        assert_eq!(result.roles_created_total, 1);
        assert_eq!(load_accounts(&env), "0");
    }
}

const CROSS_SCHEMA: &str = "CREATE DATABASE other; \
    CREATE TABLE other.parent (id int PRIMARY KEY) ENGINE=InnoDB; \
    CREATE DATABASE xref; USE xref; \
    CREATE TABLE child (id int PRIMARY KEY, p int, \
      FOREIGN KEY (p) REFERENCES other.parent (id)) ENGINE=InnoDB; \
    CREATE VIEW v AS SELECT id FROM other.parent;";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_restore_cross_schema_reference() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(CROSS_SCHEMA);
    let (done, _) = env.backup("xref", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let users = || {
        env.maria
            .rows("SELECT User, Host FROM mysql.user ORDER BY 1, 2")
    };
    let users_before = users();

    let failed = env.restore(&plan, "xref_copy", "restore-1").await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_cross_schema_reference", "{failed:?}");
    for want in ["child", "lode dump", "line "] {
        assert!(failed.error_message.contains(want), "{failed:?}");
    }
    assert!(!env.schemas().contains(&"xref_copy".to_string()));
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(users(), users_before);

    let before = my_fingerprint(&env.maria, "xref");
    let failed = restore_into(
        &env.agent,
        &env.hub,
        "replace-1",
        &plan,
        env.replace_target(&plan, "xref"),
    )
    .await;
    assert_eq!(failed.outcome, JobOutcome::Failed as i32, "{failed:?}");
    assert_eq!(failed.error_code, "db_cross_schema_reference", "{failed:?}");
    assert!(failed.error_message.contains("not touched"), "{failed:?}");
    same_schema(&my_fingerprint(&env.maria, "xref"), &before, "xref");
    assert!(
        env.schemas().iter().all(|s| !s.contains("_restoring_")),
        "{:?}",
        env.schemas()
    );
    assert_eq!(load_accounts(&env), "0");
    assert_eq!(users(), users_before);
    assert_eq!(
        std::fs::read_dir(env.records()).map_or(0, Iterator::count),
        0
    );
}

/// Every distinct command line of the host seen while `stop` is not set.
fn collect_cmdlines(stop: Arc<AtomicBool>) -> std::thread::JoinHandle<Vec<Vec<String>>> {
    std::thread::spawn(move || {
        let mut seen = std::collections::BTreeSet::new();
        while !stop.load(Ordering::Relaxed) {
            for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
                let name = entry.file_name();
                if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) {
                    seen.insert(
                        cmdline
                            .split(|&b| b == 0)
                            .map(|a| String::from_utf8_lossy(a).into_owned())
                            .collect::<Vec<_>>(),
                    );
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        seen.into_iter().collect()
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_load_account_password_never_leaves() {
    let buf = LogBuf::default();
    let writer = buf.clone();
    let _ = tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );
    let env = Env::start(Opts {
        server: &["--general-log=1", "--general-log-file={dir}/general.log"],
        ..Opts::default()
    })
    .await;
    env.maria.script(PLAIN);
    let (done, _) = env.backup("plain", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let general = env.maria._dir.path().join("general.log");
    let hub = env.hub_with(|h| h.delay_after = Some(("db_load_started", Duration::from_secs(3))));

    let cut_plan = cut(&plan);
    for (case, plan) in [("whole", &plan), ("cut", &cut_plan)] {
        let job = format!("restore-{case}");
        let copy = format!("plain_{case}");
        let options = env.records().join(format!("{job}.cnf"));
        let stop = Arc::new(AtomicBool::new(false));
        let seen = collect_cmdlines(Arc::clone(&stop));
        let read_options = async {
            let until = std::time::Instant::now() + Duration::from_secs(120);
            while !options.exists() {
                assert!(std::time::Instant::now() < until, "{case}: no option file");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(mode_of(&options), 0o600, "{case}");
            let text = std::fs::read_to_string(&options).unwrap();
            text.lines()
                .find_map(|l| l.strip_prefix("password=").map(str::to_string))
                .unwrap_or_else(|| panic!("{case}: no password in {text:?}"))
        };
        let (done, password) = tokio::join!(
            restore_into(&env.agent, &hub, &job, plan, env.target(plan, &copy)),
            read_options
        );
        stop.store(true, Ordering::Relaxed);
        let seen = seen.join().unwrap();
        assert!(password.len() >= 16, "{case}");
        if case == "whole" {
            succeeded(&done);
        } else {
            assert_eq!(done.error_code, "db_restore_failed", "{done:?}");
        }

        let loads: Vec<_> = seen
            .iter()
            .filter(|args| args.iter().any(|a| a.starts_with("--user=lodestore_r_")))
            .collect();
        assert!(!loads.is_empty(), "{case}: the load was not seen");
        for args in loads {
            assert!(
                args.iter().any(|a| a.starts_with("--defaults-file=")),
                "{case}: {args:?}"
            );
            assert!(
                !args
                    .iter()
                    .any(|a| a.starts_with("--password") || (a.starts_with("-p") && a.len() > 2)),
                "{case}: {args:?}"
            );
        }
        for args in &seen {
            assert!(
                !args.iter().any(|a| a.contains(&password)),
                "{case}: the password was in a command line: {args:?}"
            );
        }
        assert!(!options.exists(), "{case}");
        let events =
            std::fs::read_to_string(env.agent.paths.jobs_dir().join(format!("{job}.events")))
                .unwrap_or_default();
        let record =
            std::fs::read_to_string(env.records().join(format!("{job}.json"))).unwrap_or_default();
        let logs = buf.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let general_log = std::fs::read(&general).unwrap();
        assert!(
            String::from_utf8_lossy(&general_log).contains("lodestore_r_"),
            "{case}: the general log did not see the load"
        );
        for (what, text) in [
            ("the result", format!("{done:?}")),
            ("the events", events),
            ("the record", record),
            (
                "the logs of the agent",
                String::from_utf8_lossy(&logs).into_owned(),
            ),
            (
                "the general log",
                String::from_utf8_lossy(&general_log).into_owned(),
            ),
        ] {
            assert!(!text.contains(&password), "{case}: {what}: {text}");
        }
        assert_eq!(load_accounts(&env), "0", "{case}");
    }
}

const SMUGGLE: &str = "CREATE DATABASE other; \
    CREATE TABLE other.orders (id int) ENGINE=InnoDB; \
    CREATE USER app@localhost; \
    GRANT ALL ON victim.* TO app@localhost; \
    GRANT ALL ON victim_copy.* TO app@localhost; \
    CREATE DATABASE victim; USE victim; \
    CREATE TABLE t (id int PRIMARY KEY) ENGINE=InnoDB; \
    CREATE TABLE trail (n int) ENGINE=InnoDB; \
    INSERT INTO t VALUES (1); \
    DELIMITER ;;
    CREATE DEFINER=`root`@`localhost` PROCEDURE p() SQL SECURITY DEFINER INSERT INTO trail VALUES (-1);;
    CREATE DEFINER=`root`@`localhost` PROCEDURE q() SQL SECURITY INVOKER INSERT INTO trail VALUES (-2);;
    CREATE DEFINER=`root`@`localhost` TRIGGER tr BEFORE INSERT ON t FOR EACH ROW INSERT INTO trail VALUES (NEW.id);;
    CREATE DEFINER=`root`@`localhost` EVENT dba_event ON SCHEDULE EVERY 1 HOUR ENABLE DO INSERT INTO trail VALUES (-9);;
    DELIMITER ;
    CREATE DEFINER=`root`@`localhost` SQL SECURITY DEFINER VIEW v AS SELECT id FROM t;";

const SMUGGLED: [(&str, &str); 8] = [
    (
        "a procedure made again",
        "DROP PROCEDURE p; CREATE PROCEDURE p() SQL SECURITY DEFINER INSERT INTO other.orders VALUES (666);",
    ),
    (
        "an event with another body",
        "ALTER EVENT dba_event DO INSERT INTO other.orders VALUES (666);",
    ),
    (
        "a procedure made to run as its definer",
        "ALTER PROCEDURE q SQL SECURITY DEFINER;",
    ),
    (
        "a trigger made again",
        "DROP TRIGGER tr; CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW INSERT INTO other.orders VALUES (666);",
    ),
    ("an event enabled", "ALTER EVENT dba_event ENABLE;"),
    (
        "one more procedure",
        "CREATE PROCEDURE extra() INSERT INTO other.orders VALUES (666);",
    ),
    (
        "a view over the process list",
        "ALTER VIEW v AS SELECT ID FROM information_schema.PROCESSLIST;",
    ),
    (
        "a view with another body over its own schema",
        "ALTER VIEW v AS SELECT COUNT(*) AS n FROM t;",
    ),
];

impl TempMaria {
    fn try_sql_as(&self, user: &str, sql: &str) -> Result<String, String> {
        let out = self
            .client()
            .arg(format!("--user={user}"))
            .args(["-e", sql])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }
}

/// What a server holds outside the schemas in `skip`: every other schema,
/// the privilege tables and the global variables.
fn outside(env: &Env, skip: &[&str]) -> Vec<String> {
    let mut all: Vec<String> = env
        .schemas()
        .into_iter()
        .filter(|s| !skip.contains(&s.as_str()))
        .map(|s| format!("{s}: {:?}", my_fingerprint(&env.maria, &s)))
        .collect();
    let skipped = skip.iter().map(|s| lit(s)).collect::<Vec<_>>().join(", ");
    for (table, filter) in [
        ("global_priv", String::new()),
        ("proxies_priv", String::new()),
        ("roles_mapping", String::new()),
        ("db", format!("WHERE Db NOT IN ({skipped})")),
        ("tables_priv", format!("WHERE Db NOT IN ({skipped})")),
        ("columns_priv", format!("WHERE Db NOT IN ({skipped})")),
        ("procs_priv", format!("WHERE Db NOT IN ({skipped})")),
    ] {
        all.push(format!(
            "{table}: {:?}",
            env.maria.rows(&format!(
                "SELECT * FROM mysql.{table} {filter} ORDER BY 1, 2, 3"
            ))
        ));
    }
    all.push(format!(
        "variables: {:?}",
        env.maria.rows(
            "SHOW GLOBAL VARIABLES WHERE Variable_name NOT LIKE 'gtid%' \
             AND Variable_name NOT IN ('timestamp', 'server_uuid')"
        )
    ));
    all
}

/// The text the general log got after `from`, with the quotes of names gone.
fn logged_since(general: &Path, from: u64) -> String {
    let bytes = std::fs::read(general).unwrap();
    String::from_utf8_lossy(&bytes[usize::try_from(from).unwrap()..])
        .replace(['`', '\''], "")
        .to_uppercase()
}

const ROOT_DEFINER: &str = "DEFINER=ROOT@LOCALHOST";

/// A table that the load account puts outside the data directory, past the
/// filter, is seen after the load, in a restore into a new schema and in a
/// replace, whatever the filter read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_a_table_outside_the_data_directory_stops_the_restore() {
    let env = Env::start(Opts::default()).await;
    env.maria.script(SMUGGLE);
    let place = env.maria._dir.path().join("outside");
    std::fs::create_dir(&place).unwrap();
    let probe = format!(
        "CREATE TABLE victim.dd_probe (id int) ENGINE=InnoDB DATA DIRECTORY='{}'",
        place.display()
    );
    if env.maria.try_sql_as("app", &probe).is_err() {
        eprintln!("this MariaDB does not let an account of one schema use DATA DIRECTORY");
        return;
    }
    env.maria.sql("DROP TABLE victim.dd_probe");
    let (done, _) = env.backup("victim", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let sql = format!(
        "CREATE TABLE dd (id int) ENGINE=InnoDB DATA DIRECTORY='{}';",
        place.display()
    );
    let hub = env.hub_with(|h| h.sql_past_filter = Some(sql));
    let live = my_fingerprint(&env.maria, "victim");
    for (path, schema) in [("new", "victim_copy"), ("replace", "victim")] {
        let before = outside(&env, &[schema]);
        let target = if path == "new" {
            env.target(&plan, schema)
        } else {
            env.replace_target(&plan, schema)
        };
        let done = restore_into(&env.agent, &hub, &format!("{path}-dd"), &plan, target).await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{path}: {done:?}");
        assert_eq!(done.error_code, "db_restore_failed", "{path}: {done:?}");
        assert!(
            done.error_message.contains("outside the data directory")
                && done.error_message.contains("dd"),
            "{path}: {done:?}"
        );
        assert!(
            env.schemas()
                .iter()
                .all(|s| s != "victim_copy" && !s.contains("_restoring_")),
            "{path}: {:?}",
            env.schemas()
        );
        assert_eq!(load_accounts(&env), "0", "{path}");
        assert_eq!(outside(&env, &[schema]), before, "{path}");
    }
    same_schema(&my_fingerprint(&env.maria, "victim"), &live, "replace");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs MariaDB server binaries"]
async fn db_mysql_smuggled_sql_never_gets_a_definer() {
    let env = Env::start(Opts {
        server: &["--general-log=1", "--general-log-file={dir}/general.log"],
        ..Opts::default()
    })
    .await;
    env.maria.script(SMUGGLE);
    let (done, _) = env.backup("victim", "backup-1").await;
    succeeded(&done);
    let (_, plan, _) = env.latest().await;
    let general = env.maria._dir.path().join("general.log");
    let size = || std::fs::metadata(&general).unwrap().len();
    let hub = |sql: &str| env.hub_with(|h| h.sql_past_filter = Some(sql.to_string()));

    for (i, (what, sql)) in SMUGGLED.iter().enumerate() {
        let before = outside(&env, &["victim_copy"]);
        let from = size();
        let done = restore_into(
            &env.agent,
            &hub(sql),
            &format!("new-{i}"),
            &plan,
            env.target(&plan, "victim_copy"),
        )
        .await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{what}: {done:?}");
        assert_eq!(
            done.error_code, "db_definer_not_restored",
            "{what}: {done:?}"
        );
        assert!(
            !env.schemas().contains(&"victim_copy".to_string()),
            "{what}"
        );
        assert_eq!(load_accounts(&env), "0", "{what}");
        let logged = logged_since(&general, from);
        assert!(!logged.contains(ROOT_DEFINER), "{what}");
        assert_eq!(outside(&env, &["victim_copy"]), before, "{what}");
    }

    for (i, (what, sql)) in SMUGGLED.iter().take(2).enumerate() {
        let before = outside(&env, &["victim"]);
        let live = my_fingerprint(&env.maria, "victim");
        let from = size();
        let done = restore_into(
            &env.agent,
            &hub(sql),
            &format!("replace-{i}"),
            &plan,
            env.replace_target(&plan, "victim"),
        )
        .await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{what}: {done:?}");
        assert_eq!(
            done.error_code, "db_definer_not_restored",
            "{what}: {done:?}"
        );
        same_schema(&my_fingerprint(&env.maria, "victim"), &live, what);
        assert!(
            env.schemas().iter().all(|s| !s.contains("_restoring_")),
            "{what}: {:?}",
            env.schemas()
        );
        assert_eq!(load_accounts(&env), "0", "{what}");
        assert!(
            !logged_since(&general, from).contains(ROOT_DEFINER),
            "{what}"
        );
        assert_eq!(outside(&env, &["victim"]), before, "{what}");
    }

    let harmless = "INSERT INTO t VALUES (2);";
    let source_definers = definers_in(&env, "victim");
    let wait_ok = |done: &JobFinished| succeeded(done);
    for (path, schema) in [("new", "victim_copy"), ("replace", "victim")] {
        let before = outside(&env, &[schema]);
        let from = size();
        let target = if path == "new" {
            env.target(&plan, schema)
        } else {
            env.replace_target(&plan, schema)
        };
        let done = restore_into(
            &env.agent,
            &hub(harmless),
            &format!("{path}-ok"),
            &plan,
            target,
        )
        .await;
        wait_ok(&done);
        assert_eq!(
            env.maria
                .sql(&format!("SELECT GROUP_CONCAT(id) FROM {schema}.t")),
            "1,2",
            "{path}: the smuggled statement did not reach the server"
        );
        assert_eq!(definers_in(&env, schema), source_definers, "{path}");
        assert!(
            logged_since(&general, from).contains(ROOT_DEFINER),
            "{path}"
        );
        let status = env.maria.sql(&format!(
            "SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA = {}",
            lit(schema)
        ));
        assert_eq!(
            status,
            if path == "new" { "DISABLED" } else { "ENABLED" },
            "{path}"
        );

        let app = |sql: &str| {
            env.maria
                .try_sql_as("app", sql)
                .unwrap_or_else(|e| panic!("{path}: app: {sql}: {e}"))
        };
        app(&format!("CALL {schema}.p()"));
        app(&format!("CALL {schema}.q()"));
        app(&format!("INSERT INTO {schema}.t VALUES (5)"));
        app(&format!("SELECT * FROM {schema}.v"));
        assert_eq!(
            env.maria.sql(&format!(
                "SELECT GROUP_CONCAT(n ORDER BY n) FROM {schema}.trail"
            )),
            "-2,-1,2,5",
            "{path}"
        );
        assert_eq!(load_accounts(&env), "0", "{path}");
        let kept = env
            .schemas()
            .into_iter()
            .find(|s| s.starts_with("victim_before_restore"));
        assert_eq!(kept.is_some(), path == "replace", "{path}");
        let skip: Vec<&str> = [Some(schema), kept.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(outside(&env, &skip), before, "{path}");
    }
}
