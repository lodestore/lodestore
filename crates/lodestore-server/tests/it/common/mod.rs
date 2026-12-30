#![allow(dead_code)]

pub mod audit;
pub mod fake_agent;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lodestore_agent::update::UpdateRuntime;
use lodestore_agent::{AgentError, EnrollArgs, NetOptions, Paths, RunArgs};
use lodestore_format::crypto::Entropy;
use lodestore_format::keys::KdfCost;
use lodestore_format::repo::{InitOptions, PendingInit};
use lodestore_format::store::LocalFsStore;
use lodestore_server::config::{Config, GrpcConfig, NotificationsConfig, Secret};
use lodestore_server::db::Dialect;
use lodestore_server::repos::db::{AccessKey, NewRepository, RepoLocation, create_repository};
use lodestore_server::state::AppState;
use lodestore_server::{Listeners, ServerHandle, serve};
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::{AnyConnection, Connection, Row};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub const ADMIN_PASSWORD: &str = "test-admin-password";
pub const LOW_KDF: KdfCost = KdfCost {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

#[derive(Clone)]
pub enum Backend {
    Sqlite,
    Postgres(String),
}

impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::Postgres(_) => "postgres",
        }
    }
}

pub fn backends() -> Vec<Backend> {
    let mut all = vec![Backend::Sqlite];
    match std::env::var("LODESTORE_TEST_POSTGRES_URL") {
        Ok(url) if !url.is_empty() => all.push(Backend::Postgres(url)),
        _ => {
            if std::env::var("LODESTORE_TEST_REQUIRE_POSTGRES").as_deref() == Ok("1") {
                panic!("LODESTORE_TEST_POSTGRES_URL is required");
            }
        }
    }
    all
}

pub async fn create_postgres_database(admin_url: &str) -> String {
    sqlx::any::install_default_drivers();
    let name = format!(
        "t_{}",
        data_encoding::HEXLOWER.encode(&Entropy::os().bytes::<8>())
    );
    let mut conn = AnyConnection::connect(admin_url)
        .await
        .expect("connecting to the PostgreSQL admin database");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut conn)
        .await
        .expect("creating a test database");
    let (base, _) = admin_url
        .rsplit_once('/')
        .expect("a database URL with a path");
    format!("{base}/{name}")
}

pub struct TestServer {
    pub dir: TempDir,
    pub config: Config,
    handle: Option<ServerHandle>,
    halted: Option<AppState>,
}

async fn bind(addr: SocketAddr) -> TcpListener {
    for _ in 0..50 {
        if let Ok(l) = TcpListener::bind(addr).await {
            return l;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("could not bind {addr}");
}

impl TestServer {
    pub async fn start(backend: &Backend) -> TestServer {
        Self::start_with(backend, |_| {}).await
    }

    pub async fn start_with(backend: &Backend, tweak: impl FnOnce(&mut Config)) -> TestServer {
        let dir = tempfile::tempdir().expect("tempdir");
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let rest = bind(loopback).await;
        let grpc = bind(loopback).await;
        let rest_addr = rest.local_addr().unwrap();
        let grpc_addr = grpc.local_addr().unwrap();

        let data_dir = dir.path().join("data");
        let database_url = match backend {
            Backend::Sqlite => format!("sqlite://{}/lodestore.db?mode=rwc", data_dir.display()),
            Backend::Postgres(admin) => create_postgres_database(admin).await,
        };
        let mut config = Config {
            listen: rest_addr,
            public_url: format!("http://{rest_addr}"),
            grpc: GrpcConfig {
                listen: grpc_addr,
                public_address: grpc_addr.to_string(),
                ..GrpcConfig::default()
            },
            grpc_public_address_defaulted: false,
            database_url: Secret::new(database_url),
            data_dir,
            unlock_key: Some(Secret::new(data_encoding::HEXLOWER.encode(&[7u8; 32]))),
            admin_password: Some(Secret::new(ADMIN_PASSWORD)),
            agent_dir: dir.path().join("agents"),
            notifications: NotificationsConfig {
                allow_private_targets: true,
                ..NotificationsConfig::default()
            },
            ..Config::default()
        };
        tweak(&mut config);

        let handle = serve(config.clone(), Listeners { rest, grpc })
            .await
            .expect("starting the server");
        TestServer {
            dir,
            config,
            handle: Some(handle),
            halted: None,
        }
    }

    pub async fn restart(&mut self) {
        self.handle
            .take()
            .expect("server is running")
            .shutdown()
            .await;
        let rest = bind(self.config.listen).await;
        let grpc = bind(self.config.grpc.listen).await;
        self.handle = Some(
            serve(self.config.clone(), Listeners { rest, grpc })
                .await
                .expect("restarting the server"),
        );
    }

    pub async fn stop(mut self) {
        if let Some(h) = self.handle.take() {
            h.shutdown().await;
        }
    }

    /// Stops the listeners and every background task and keeps the state, for a test that has
    /// to be the only one to sync.
    pub async fn halt(&mut self) {
        let handle = self.handle.take().expect("server is running");
        self.halted = Some(handle.state().clone());
        handle.shutdown().await;
    }

    /// The REST router the running server serves.
    pub fn router(&self) -> axum::Router {
        self.handle.as_ref().expect("server is running").router()
    }

    pub fn state(&self) -> &AppState {
        match &self.handle {
            Some(handle) => handle.state(),
            None => self.halted.as_ref().expect("server is running"),
        }
    }

    pub fn rest_url(&self) -> String {
        self.config.public_url.clone()
    }

    pub fn grpc_address(&self) -> String {
        self.config.grpc.public_address.clone()
    }

    pub async fn api(&self) -> Api {
        Api::login(&self.rest_url(), "admin", ADMIN_PASSWORD).await
    }

    /// A signed-in user with `role` and the administrator's password.
    pub async fn user(&self, name: &str, role: &str) -> Api {
        sqlx::query(
            "INSERT INTO admin_users (id, username, password_hash, role, created_at, joined_at) \
             SELECT $1, $2, password_hash, $3, $4, $4 FROM admin_users WHERE username = 'admin'",
        )
        .bind(format!("user-{name}"))
        .bind(name)
        .bind(role)
        .bind(lodestore_server::db::now_ms())
        .execute(&self.state().db.pool)
        .await
        .expect("adding a user");
        Api::login(&self.rest_url(), name, ADMIN_PASSWORD).await
    }

    pub async fn set_role(&self, name: &str, role: &str) {
        let changed = sqlx::query("UPDATE admin_users SET role = $1 WHERE username = $2")
            .bind(role)
            .bind(name)
            .execute(&self.state().db.pool)
            .await
            .expect("changing a role")
            .rows_affected();
        assert_eq!(changed, 1, "no user {name}");
    }

    /// Runs `request` while another transaction holds `users_lock`, applies `change_sql` in
    /// that transaction and returns the answer the request gets after the commit.
    pub async fn while_users_are_locked(
        &self,
        request: impl Future<Output = reqwest::Response>,
        change_sql: &str,
    ) -> reqwest::Response {
        let lock = "UPDATE settings SET value = value WHERE key = 'users_lock'";
        self.while_row_is_locked(lock, request, change_sql).await
    }

    /// The same with the one row that `lock_sql` updates.
    // On SQLite this proves only the answer after the change, not that the handler waits.
    pub async fn while_row_is_locked(
        &self,
        lock_sql: &str,
        request: impl Future<Output = reqwest::Response>,
        change_sql: &str,
    ) -> reqwest::Response {
        let db = &self.state().db;
        let mut holder = db.begin_write().await.expect("the holding transaction");
        let pid: Option<i32> = match db.dialect {
            Dialect::Sqlite => None,
            Dialect::Postgres => Some(
                sqlx::query("SELECT pg_backend_pid() AS pid")
                    .fetch_one(&mut *holder)
                    .await
                    .and_then(|row| row.try_get("pid"))
                    .expect("the holder's backend pid"),
            ),
        };
        let locked = sqlx::query(sqlx::AssertSqlSafe(lock_sql.to_string()))
            .execute(&mut *holder)
            .await
            .expect("taking the lock")
            .rows_affected();
        assert_eq!(locked, 1, "no row to lock: {lock_sql}");

        let waiting = async {
            let Some(pid) = pid else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let blocked: i64 = sqlx::query(
                    "SELECT COUNT(*) AS n FROM pg_stat_activity \
                     WHERE $1 = ANY(pg_blocking_pids(pid))",
                )
                .bind(pid)
                .fetch_one(&db.pool)
                .await
                .and_then(|row| row.try_get("n"))
                .expect("reading pg_stat_activity");
                if blocked > 0 {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "no backend waits for: {lock_sql}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::pin!(request);
        let early = tokio::select! {
            response = &mut request => Some(response),
            () = waiting => None,
        };
        if let (Some(_), Some(response)) = (pid, &early) {
            panic!(
                "the request finished without waiting for {lock_sql}: {}",
                response.status()
            );
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(change_sql.to_string()))
            .execute(&mut *holder)
            .await
            .expect("the change made under the lock");
        holder.commit().await.expect("releasing the lock");
        match early {
            Some(response) => response,
            None => request.await,
        }
    }

    async fn sql(&self, sql: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
            .execute(&self.state().db.pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// Makes every write to the audit log fail until `mend_audit_log`.
    pub async fn break_audit_log(&self) {
        self.sql("ALTER TABLE audit_events RENAME TO audit_events_broken")
            .await;
    }

    pub async fn mend_audit_log(&self) {
        self.sql("ALTER TABLE audit_events_broken RENAME TO audit_events")
            .await;
    }

    /// Makes the database refuse, with `sqlstate` on PostgreSQL, every new audit
    /// record that `when` is true of.
    pub async fn refuse_audit_records(&self, when: &str, sqlstate: &str) {
        match self.state().db.dialect {
            Dialect::Sqlite => {
                self.sql(&format!(
                    "CREATE TRIGGER refuse_audit BEFORE INSERT ON audit_events WHEN {when} \
                     BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
                ))
                .await
            }
            Dialect::Postgres => {
                self.sql(&format!(
                    "CREATE FUNCTION refuse_audit() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN RAISE EXCEPTION 'refused by the test' \
                     USING ERRCODE = '{sqlstate}'; END $$; \
                     CREATE TRIGGER refuse_audit BEFORE INSERT ON audit_events \
                     FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION refuse_audit()"
                ))
                .await
            }
        }
    }

    pub async fn accept_audit_records(&self) {
        match self.state().db.dialect {
            Dialect::Sqlite => self.sql("DROP TRIGGER refuse_audit").await,
            Dialect::Postgres => self.sql("DROP FUNCTION refuse_audit CASCADE").await,
        }
    }

    pub async fn issue_token(&self, scopes: &[&str]) -> String {
        let response = self
            .api()
            .await
            .post(
                "/api/v1/tokens",
                &json!({ "name": "test", "scopes": scopes, "expires_in_days": null }),
            )
            .await;
        assert_eq!(response.status(), 201, "issuing a token");
        let body: Value = response.json().await.expect("token body");
        body["token"].as_str().expect("a token").to_string()
    }

    pub fn agent_paths(&self, name: &str) -> Paths {
        let root = self.dir.path().join(format!("agent-{name}"));
        Paths {
            config_dir: root.join("etc"),
            state_dir: root.join("var"),
        }
    }

    pub fn local_repo_root(&self, name: &str) -> PathBuf {
        self.dir.path().join(format!("repo-{name}"))
    }

    pub async fn create_local_repository(&self, name: &str) -> String {
        let root = self.local_repo_root(name);
        let store = LocalFsStore::new(root.clone());
        let mut entropy = Entropy::os();
        let pending = PendingInit::generate(
            &mut entropy,
            InitOptions {
                kdf: LOW_KDF,
                ..InitOptions::default()
            },
        )
        .expect("generating a repository");
        let keys = pending.read_keys();
        let master = keys.master().clone();
        let format_repo_id = *keys.repo_id();
        let config_hash = lodestore_format::config::config_hash(pending.config_bytes());
        pending
            .commit(&store, b"test-password", &mut entropy)
            .await
            .expect("committing the repository");
        create_repository(
            self.state(),
            NewRepository {
                name: name.to_string(),
                location: RepoLocation {
                    backend: "local".to_string(),
                    options: BTreeMap::from([("path".to_string(), root.display().to_string())]),
                },
                format_repo_id,
                config_hash,
                master,
                server_slot_secret: None,
                server_creds: None,
                agent_creds: None,
            },
        )
        .await
        .expect("registering the repository")
    }

    /// Stores an S3 repository without the checks of the API; nothing is
    /// written to the bucket. Returns its id and the bytes of its `config`.
    pub async fn stored_s3(&self, endpoint: &str, server: &str, agent: &str) -> (String, Vec<u8>) {
        let pending = PendingInit::generate(&mut Entropy::os(), InitOptions::default())
            .expect("generating a repository");
        let keys = pending.read_keys();
        let key = |id: &str| {
            Some(AccessKey {
                access_key_id: id.into(),
                secret_access_key: id.into(),
            })
        };
        let id = create_repository(
            self.state(),
            NewRepository {
                name: format!("stored-{}-{}", server.len(), agent.len()),
                location: RepoLocation {
                    backend: "s3".into(),
                    options: BTreeMap::from([
                        ("bucket".into(), "b".into()),
                        ("endpoint".into(), endpoint.into()),
                    ]),
                },
                format_repo_id: *keys.repo_id(),
                config_hash: lodestore_format::config::config_hash(pending.config_bytes()),
                master: keys.master().clone(),
                server_slot_secret: None,
                server_creds: key(server),
                agent_creds: key(agent),
            },
        )
        .await
        .expect("registering the repository");
        (id, pending.config_bytes().to_vec())
    }
}

/// Gives this process AWS credentials of its own, as a host with a role has.
/// They come first in the standard AWS chain, so no test reads `~/.aws`.
pub fn set_host_aws_credentials() {
    // SAFETY: nextest runs each test in its own process and nothing reads the environment yet.
    unsafe {
        std::env::set_var("AWS_ACCESS_KEY_ID", "HOSTKEYID");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "host-secret");
        std::env::set_var("AWS_SESSION_TOKEN", "HOSTSESSIONTOKEN");
    }
}

pub fn bearer_client(token: &str) -> reqwest::Client {
    let mut value =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).expect("a header value");
    value.set_sensitive(true);
    reqwest::Client::builder()
        .default_headers(reqwest::header::HeaderMap::from_iter([(
            reqwest::header::AUTHORIZATION,
            value,
        )]))
        .build()
        .expect("a client")
}

#[derive(Clone, Default)]
pub struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    pub fn take(&self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut *self.0.lock().unwrap())).into_owned()
    }
}

pub fn capture_logs() -> LogBuffer {
    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("one capture per test process");
    logs
}

pub fn setup_lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|l| l.contains("/setup?token="))
        .collect()
}

pub fn setup_token(line: &str) -> String {
    line.split("token=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("a token in the setup line")
        .to_string()
}

pub struct Api {
    client: reqwest::Client,
    base: String,
    cookie: String,
    pub csrf: String,
}

impl Api {
    pub async fn login(base: &str, username: &str, password: &str) -> Api {
        let client = reqwest::Client::new();
        let response = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("login request");
        assert_eq!(response.status(), 204, "login failed");
        let set_cookie = response
            .headers()
            .get("set-cookie")
            .expect("a session cookie")
            .to_str()
            .unwrap()
            .to_string();
        let cookie = set_cookie.split(';').next().unwrap();
        Api::with_cookie(base, cookie).await
    }

    /// The client of a session cookie that was already issued.
    pub async fn with_cookie(base: &str, cookie: &str) -> Api {
        let client = reqwest::Client::new();
        let cookie = cookie.to_string();
        let session: Value = client
            .get(format!("{base}/api/v1/auth/session"))
            .header("cookie", &cookie)
            .send()
            .await
            .expect("session request")
            .json()
            .await
            .expect("session body");
        Api {
            client,
            base: base.to_string(),
            cookie,
            csrf: session["csrf_token"]
                .as_str()
                .expect("a csrf token")
                .to_string(),
        }
    }

    pub fn cookie(&self) -> &str {
        &self.cookie
    }

    /// Any method, signed in and with the CSRF token.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> reqwest::Response {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf);
        if let Some(body) = body {
            request = request.json(body);
        }
        request.send().await.unwrap()
    }

    pub fn csrf(&self) -> &str {
        &self.csrf
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .send()
            .await
            .expect("GET request")
    }

    pub async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .json(body)
            .send()
            .await
            .expect("POST request")
    }

    pub async fn put(&self, path: &str, body: &Value) -> reqwest::Response {
        self.client
            .put(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .json(body)
            .send()
            .await
            .expect("PUT request")
    }

    pub async fn delete(&self, path: &str) -> reqwest::Response {
        self.client
            .delete(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .send()
            .await
            .expect("DELETE request")
    }

    pub async fn join_token(&self, repository_id: &str, labels: Value) -> String {
        let response = self
            .post(
                "/api/v1/join-tokens",
                &json!({ "repository_id": repository_id, "labels": labels }),
            )
            .await;
        assert_eq!(response.status(), 201);
        let body: Value = response.json().await.expect("token body");
        body["token"].as_str().expect("a token").to_string()
    }

    pub async fn hosts(&self) -> Vec<Value> {
        let response = self.get("/api/v1/hosts").await;
        assert_eq!(response.status(), 200);
        response.json().await.expect("hosts body")
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub text: String,
}

impl Reply {
    pub async fn of(response: reqwest::Response) -> Reply {
        let (status, headers) = (response.status().as_u16(), response.headers().clone());
        Reply {
            status,
            headers,
            text: response.text().await.unwrap_or_default(),
        }
    }

    pub fn code(&self) -> Option<String> {
        serde_json::from_str::<Value>(&self.text)
            .ok()?
            .get("code")?
            .as_str()
            .map(str::to_string)
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("not JSON: {}", self.text))
    }
}

pub struct Visitor {
    client: reqwest::Client,
    pub base: String,
    pub cookie: String,
    pub csrf: String,
}

impl Visitor {
    async fn establish(base: &str, path: &str, body: Option<Value>) -> Visitor {
        let client = reqwest::Client::new();
        let mut request = client.post(format!("{base}{path}"));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 204, "signing in at {path}");
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let mut visitor = Visitor::with_cookie(base, &cookie);
        let session = visitor
            .call(Method::GET, "/api/v1/auth/session", None)
            .await;
        assert_eq!(session.status, 200, "{}", session.text);
        visitor.csrf = session.json()["csrf_token"].as_str().unwrap().to_string();
        visitor
    }

    pub async fn demo(ts: &TestServer) -> Visitor {
        Visitor::establish(&ts.rest_url(), "/api/v1/auth/demo", None).await
    }

    pub async fn password(ts: &TestServer) -> Visitor {
        let body = json!({ "username": "admin", "password": ADMIN_PASSWORD });
        Visitor::establish(&ts.rest_url(), "/api/v1/auth/login", Some(body)).await
    }

    pub fn with_cookie(base: &str, cookie: &str) -> Visitor {
        Visitor {
            client: reqwest::Client::new(),
            base: base.to_string(),
            cookie: cookie.to_string(),
            csrf: String::new(),
        }
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        csrf: bool,
    ) -> reqwest::Response {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .header("cookie", &self.cookie);
        if csrf {
            request = request.header("x-csrf-token", &self.csrf);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.unwrap()
    }

    pub async fn send(&self, method: Method, path: &str, body: Option<Value>, csrf: bool) -> Reply {
        Reply::of(self.request(method, path, body, csrf).await).await
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        self.send(method, path, body, true).await
    }

    pub async fn get(&self, path: &str) -> Reply {
        self.call(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Reply {
        self.call(Method::POST, path, Some(body)).await
    }
}

pub fn operations() -> Vec<(String, String)> {
    let spec = serde_json::to_value(lodestore_server::api::openapi()).unwrap();
    let mut out = Vec::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in ["get", "post", "put", "delete", "patch", "head", "options"] {
            if item.get(method).is_some() {
                out.push((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    out
}

pub fn concrete(template: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for c in template.chars() {
        match c {
            '{' => {
                skipping = true;
                out.push('x');
            }
            '}' => skipping = false,
            _ if !skipping => out.push(c),
            _ => {}
        }
    }
    out
}

pub async fn wait_until<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if f().await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub const WAIT: Duration = Duration::from_secs(90);

const FINAL_STATES: [&str; 6] = [
    "succeeded",
    "warnings",
    "failed",
    "cancelled",
    "interrupted",
    "not_started",
];

type AgentTask = (CancellationToken, JoinHandle<Result<(), AgentError>>);

pub struct AgentEnv {
    server: Option<TestServer>,
    pub api: Api,
    pub host: String,
    pub hostname: String,
    pub repo: String,
    pub repo_name: String,
    pub paths: Paths,
    pub work: TempDir,
    agent: Option<AgentTask>,
    policies: AtomicUsize,
}

impl AgentEnv {
    pub async fn start(backend: &Backend) -> AgentEnv {
        let mut env = Self::enrolled(backend).await;
        env.start_agent().await;
        env
    }

    pub async fn enrolled(backend: &Backend) -> AgentEnv {
        let ts = TestServer::start(backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let labels = json!([
            { "key": "env", "value": "e2e" },
            { "key": "agent", "value": "host-e2e" },
        ]);
        let mut env = Self::enroll(&ts, api, &repo, "main", "host-e2e", "e2e", labels).await;
        env.server = Some(ts);
        env
    }

    pub async fn start_on(
        ts: &TestServer,
        repo: &str,
        repo_name: &str,
        hostname: &str,
    ) -> AgentEnv {
        let labels = json!([{ "key": "agent", "value": hostname }]);
        let api = ts.api().await;
        let mut env = Self::enroll(ts, api, repo, repo_name, hostname, hostname, labels).await;
        env.start_agent().await;
        env
    }

    async fn enroll(
        ts: &TestServer,
        api: Api,
        repo: &str,
        repo_name: &str,
        hostname: &str,
        dir: &str,
        labels: Value,
    ) -> AgentEnv {
        let token = api.join_token(repo, labels).await;
        let paths = ts.agent_paths(dir);
        lodestore_agent::enroll(EnrollArgs {
            token,
            paths: paths.clone(),
            hostname: Some(hostname.to_string()),
            net: NetOptions::default(),
        })
        .await
        .expect("enroll");
        let host = api
            .hosts()
            .await
            .into_iter()
            .find(|h| h["hostname"] == hostname)
            .expect("the enrolled host is listed")["id"]
            .as_str()
            .unwrap()
            .to_string();
        let work = tempfile::tempdir().unwrap();
        let yaml = paths.agent_yaml();
        std::fs::write(
            &yaml,
            format!(
                "restore:\n  allowed_restore_roots: [\"{}\"]\n  allow_in_place: true\n",
                work.path().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&yaml, std::fs::Permissions::from_mode(0o600)).unwrap();
        AgentEnv {
            server: None,
            api,
            host,
            hostname: hostname.to_string(),
            repo: repo.to_string(),
            repo_name: repo_name.to_string(),
            paths,
            work,
            agent: None,
            policies: AtomicUsize::new(0),
        }
    }

    pub fn ts(&self) -> &TestServer {
        self.server
            .as_ref()
            .expect("this host does not own the server")
    }

    pub fn ts_mut(&mut self) -> &mut TestServer {
        self.server
            .as_mut()
            .expect("this host does not own the server")
    }

    pub async fn start_agent(&mut self) {
        self.start_agent_with(UpdateRuntime::detect()).await;
    }

    pub async fn start_agent_with(&mut self, runtime: UpdateRuntime) {
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(lodestore_agent::run_with(
            RunArgs {
                paths: self.paths.clone(),
                net: NetOptions::default(),
                heartbeat: Duration::from_secs(1),
                shutdown: shutdown.clone(),
            },
            runtime,
            lodestore_agent::discovery::Config::system(),
        ));
        self.agent = Some((shutdown, handle));
        let (api, host) = (&self.api, &self.host);
        assert!(
            wait_until(WAIT, || async {
                api.hosts()
                    .await
                    .iter()
                    .any(|h| h["id"] == host.as_str() && h["status"] == "online")
            })
            .await,
            "the agent never became online"
        );
    }

    pub async fn wait_agent_exit(&mut self) {
        let (_, handle) = self.agent.take().expect("the agent is running");
        tokio::time::timeout(WAIT, handle)
            .await
            .expect("the agent exits in time")
            .unwrap()
            .expect("the agent exits cleanly");
    }

    pub async fn stop_agent(&mut self) {
        let (shutdown, handle) = self.agent.take().expect("the agent is running");
        shutdown.cancel();
        tokio::time::timeout(WAIT, handle)
            .await
            .expect("the agent stops in time")
            .unwrap()
            .expect("the agent stops cleanly");
    }

    pub async fn stop(mut self) {
        if self.agent.is_some() {
            self.stop_agent().await;
        }
        if let Some(ts) = self.server.take() {
            ts.stop().await;
        }
    }

    pub async fn json(&self, path: &str) -> Value {
        let response = self.api.get(path).await;
        assert_eq!(response.status(), 200, "GET {path}");
        response.json().await.unwrap()
    }

    pub async fn wait_for(&self, id: &str, states: &[&str]) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let job = self.json(&format!("/api/v1/jobs/{id}")).await;
            if states.contains(&job["state"].as_str().unwrap()) {
                return job;
            }
            assert!(Instant::now() < deadline, "job {id} stuck: {job}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn wait_job(&self, id: &str) -> Value {
        self.wait_for(id, &FINAL_STATES).await
    }

    /// Waits until the job failed, or succeeded with retention decided, which on 0.2 happens only after the server verified it.
    pub async fn wait_job_settled(&self, id: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let job = self.json(&format!("/api/v1/jobs/{id}")).await;
            let state = job["state"].as_str().unwrap();
            let ok = state == "succeeded" || state == "warnings";
            let retention = job["retention"]["state"].as_str();
            if (!ok && FINAL_STATES.contains(&state))
                || matches!(retention, Some("done" | "skipped"))
            {
                return job;
            }
            assert!(Instant::now() < deadline, "job {id} not settled: {job}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn events(&self, id: &str, query: &str) -> Vec<Value> {
        self.json(&format!("/api/v1/jobs/{id}/events{query}")).await["events"]
            .as_array()
            .unwrap()
            .clone()
    }

    pub async fn backup(&self, paths: &[&Path]) -> String {
        let n = self.policies.fetch_add(1, Ordering::Relaxed);
        let name = format!("backup-{}-{n}", self.hostname);
        let listed: String = paths
            .iter()
            .map(|p| format!("    - {}\n", p.display()))
            .collect();
        let yaml = format!(
            "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
             spec:\n  repository: {}\n  selector:\n    matchLabels:\n      agent: {}\n  \
             paths:\n{listed}",
            self.repo_name, self.hostname
        );
        let response = self
            .api
            .post("/api/v1/policies", &json!({ "yaml": yaml }))
            .await;
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, 201, "{body}");
        let response = self
            .api
            .post(&format!("/api/v1/policies/{name}/run"), &json!({}))
            .await;
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["jobs"][0]["created"], true, "{body}");
        let job = self.wait_job(body["jobs"][0]["id"].as_str().unwrap()).await;
        assert!(
            job["state"] == "succeeded" || job["state"] == "warnings",
            "{job}"
        );
        job["snapshot_id"]
            .as_str()
            .expect("a snapshot id")
            .to_string()
    }
}

/// Writes an object for every snapshot row that has none in the local repository `main`. A sync
/// takes a listing that lacks rows of the catalog for an incomplete one, and keeps all WAL.
pub async fn store_rows(ts: &TestServer) {
    let snapshots = ts.local_repo_root("main").join("snapshots");
    std::fs::create_dir_all(&snapshots).unwrap();
    let rows = sqlx::query("SELECT id FROM snapshots")
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
    for row in rows {
        let path = snapshots.join(row.try_get::<String, _>("id").unwrap());
        if !path.exists() {
            std::fs::write(path, b"seeded").unwrap();
        }
    }
}

pub async fn seed_agent(ts: &TestServer, repo: &str, id: &str, capabilities: &str) {
    sqlx::query(
        "INSERT INTO agents (id, hostname, repository_id, labels_json, os, arch, version, status, \
         enrolled_at, cert_serial, cert_issued_at, cert_not_after, capabilities_json) \
         VALUES ($1, $1, $2, '{}', 'linux', 'x86_64', 'test', 'active', 0, $1, 0, 0, $3)",
    )
    .bind(id)
    .bind(repo)
    .bind(capabilities)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

pub async fn seed_backup_job(ts: &TestServer, host: &str, began_ms: i64, max_runtime_s: u64) {
    use prost::Message;
    let spec = lodestore_proto::agent::v1::JobSpec {
        max_runtime_s,
        ..Default::default()
    };
    sqlx::query(
        "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, assigned_at, started_at, kind) \
         VALUES ($1, $1, 'manual', 'running', $2, $3, $3, $3, 'backup')",
    )
    .bind(host)
    .bind(spec.encode_to_vec())
    .bind(began_ms)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}
