use crate::common;

use std::path::Path;

use common::{Backend, TestServer, Visitor, backends, bearer_client, create_postgres_database};
use data_encoding::BASE64URL_NOPAD;
use lodestore_agent::{EnrollArgs, NetOptions};
use lodestore_server::auth::SESSION_COOKIE;
use lodestore_server::config::Secret;
use lodestore_server::db::now_ms;
use lodestore_server::hosts::tokens::{TOKEN_PREFIX, hash_secret};
use serde_json::{Value, json};
use sqlx::{AnyConnection, Connection, Row};

fn migration_sql(backend: &Backend) -> &'static str {
    match backend {
        Backend::Sqlite => include_str!("../../migrations/sqlite/0025_restore_scopes.sql"),
        Backend::Postgres(_) => include_str!("../../migrations/postgres/0025_restore_scopes.sql"),
    }
}

async fn set_scopes(ts: &TestServer, name: &str, scopes_json: &str) {
    sqlx::query("UPDATE api_tokens SET scopes_json = $1 WHERE name = $2")
        .bind(scopes_json)
        .bind(name)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn token_named(ts: &TestServer, name: &str, scopes: &[&str]) -> String {
    let response = ts
        .api()
        .await
        .post(
            "/api/v1/tokens",
            &json!({ "name": name, "scopes": scopes, "expires_in_days": null }),
        )
        .await;
    assert_eq!(response.status(), 201);
    let body: Value = response.json().await.unwrap();
    body["token"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_upgraded_token_downloads_only() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let old = token_named(&ts, "old", &["hosts:read"]).await;
        token_named(&ts, "new", &["snapshots:read", "restore:host"]).await;
        set_scopes(&ts, "old", r#"["hosts:read","restore"]"#).await;

        let before = ts.api().await.get("/api/v1/tokens").await;
        assert_eq!(before.status(), 200, "[{}]", backend.name());

        for statement in migration_sql(&backend)
            .split(';')
            .filter(|s| !s.trim().is_empty())
        {
            sqlx::query(sqlx::AssertSqlSafe(statement.to_string()))
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
        }

        let response = ts.api().await.get("/api/v1/tokens").await;
        assert_eq!(response.status(), 200, "[{}]", backend.name());
        let tokens: Vec<Value> = response.json().await.unwrap();
        let scopes =
            |name: &str| tokens.iter().find(|t| t["name"] == name).unwrap()["scopes"].clone();
        assert_eq!(scopes("old"), json!(["hosts:read", "restore:download"]));
        assert_eq!(scopes("new"), json!(["snapshots:read", "restore:host"]));

        let client = bearer_client(&old);
        let base = ts.rest_url();
        let download = client
            .post(format!("{base}/api/v1/downloads"))
            .json(&json!({ "snapshot_id": "0".repeat(64), "items": [], "format": "zip" }))
            .send()
            .await
            .unwrap();
        let status = download.status().as_u16();
        assert!(
            status != 401 && status != 403,
            "[{}] {status}",
            backend.name()
        );

        let restore = client
            .post(format!("{base}/api/v1/restores"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(restore.status(), 403, "[{}]", backend.name());
        let body: Value = restore.json().await.unwrap();
        assert_eq!(
            body["message"],
            "The token needs the restore:host or restore:in-place scope."
        );
        ts.stop().await;
    }
}

/// Argon2id of `ADMIN_PASSWORD` with the parameters v0.2.0 used.
const V02_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$bG9kZXN0b3JldGVzdHNhbHQ$8tvrgygbE/2nL9RjEfTQneCHpdqbC5vP60zWRTzEQWs";

/// A database with the schema of v0.2.0: the real migrations up to the last one of that release.
async fn v02_database(backend: &Backend, dir: &Path) -> (String, AnyConnection) {
    sqlx::any::install_default_drivers();
    let (url, migrator) = match backend {
        Backend::Sqlite => (
            format!("sqlite://{}/v02.db?mode=rwc", dir.display()),
            sqlx::migrate!("./migrations/sqlite"),
        ),
        Backend::Postgres(admin) => (
            create_postgres_database(admin).await,
            sqlx::migrate!("./migrations/postgres"),
        ),
    };
    let mut conn = AnyConnection::connect(&url).await.unwrap();
    migrator.run_to(31, &mut conn).await.unwrap();
    (url, conn)
}

/// Today's server on that database, which migrates it as an upgrade does.
async fn upgraded(url: &str) -> TestServer {
    TestServer::start_with(&Backend::Sqlite, |c| {
        c.database_url = Secret::new(url.to_string());
    })
    .await
}

/// A session row with the columns v0.2.0 wrote.
async fn v02_session(
    conn: &mut AnyConnection,
    cookie: &str,
    user_id: &str,
    authenticated_at: Option<i64>,
) {
    let now = now_ms();
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at, \
         authenticated_at) VALUES ($1, $2, 'csrf', $3, $4, $3, $5)",
    )
    .bind(hash_secret(cookie.as_bytes()))
    .bind(user_id)
    .bind(now)
    .bind(now + 86_400_000)
    .bind(authenticated_at)
    .execute(conn)
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_from_v02_keeps_the_administrator_and_tokens() {
    // Name, scope, route the scope opens, `created_by`, and the owner it gets.
    const TOKENS: [(&str, &str, &str, &str, &str); 3] = [
        ("lsk_first", "hosts:read", "/api/v1/hosts", "admin", "u-z"),
        (
            "lsk_second",
            "policies:read",
            "/api/v1/policies",
            "second",
            "u-a",
        ),
        ("lsk_gone", "jobs:read", "/api/v1/jobs", "gone", "u-z"),
    ];
    const JOIN_SECRET: [u8; 32] = [9; 32];

    for backend in backends() {
        let name = backend.name();
        let dir = tempfile::tempdir().unwrap();
        let (url, mut old) = v02_database(&backend, dir.path()).await;
        // The oldest user sorts last by id, so only `created_at` can pick them.
        for (id, username, created_at) in [("u-z", "admin", 1000_i64), ("u-a", "second", 2000)] {
            sqlx::query(
                "INSERT INTO admin_users (id, username, password_hash, created_at) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(username)
            .bind(V02_PASSWORD_HASH)
            .bind(created_at)
            .execute(&mut old)
            .await
            .unwrap();
        }
        v02_session(&mut old, "with-password", "u-z", Some(now_ms())).await;
        v02_session(&mut old, "without-password", "u-z", None).await;
        for (secret, scope, _, created_by, _) in TOKENS {
            sqlx::query(
                "INSERT INTO api_tokens (id, name, prefix, token_hash, scopes_json, created_by, \
                 created_at) VALUES ($1, $1, $1, $2, $3, $4, 3000)",
            )
            .bind(secret)
            .bind(hash_secret(secret.as_bytes()))
            .bind(format!("[\"{scope}\"]"))
            .bind(created_by)
            .execute(&mut old)
            .await
            .unwrap();
        }
        // A join token needs a repository; its real one is made after the upgrade.
        sqlx::query(
            "INSERT INTO secrets (id, kind, format, nonce, ciphertext, created_at) \
             VALUES ('old', 'old', 2, $1, $1, 0)",
        )
        .bind(vec![0_u8; 24])
        .execute(&mut old)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO repositories (id, name, backend, location_json, format_repo_id, \
             config_hash, master_secret_id, created_at) \
             VALUES ('old', 'old', 'local', '{}', $1, $1, 'old', 0)",
        )
        .bind(vec![0_u8; 32])
        .execute(&mut old)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO join_tokens (id, token_hash, repository_id, labels_json, created_at, \
             expires_at) VALUES ('join', $1, 'old', '[]', $2, $3)",
        )
        .bind(hash_secret(&JOIN_SECRET))
        .bind(now_ms())
        .bind(now_ms() + 3_600_000)
        .execute(&mut old)
        .await
        .unwrap();
        old.close().await.unwrap();

        let ts = upgraded(&url).await;
        let base = ts.rest_url();
        let pool = &ts.state().db.pool;

        let users = sqlx::query(
            "SELECT role, created_at, joined_at, auth_source, external_subject FROM admin_users",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(users.len(), 2, "[{name}]");
        for user in users {
            assert_eq!(user.get::<String, _>("role"), "admin", "[{name}]");
            assert_eq!(
                user.get::<i64, _>("joined_at"),
                user.get::<i64, _>("created_at"),
                "[{name}]"
            );
            assert_eq!(user.get::<String, _>("auth_source"), "local", "[{name}]");
            assert_eq!(
                user.get::<Option<String>, _>("external_subject"),
                None,
                "[{name}]"
            );
        }

        let session = async |cookie: &str| {
            let visitor = Visitor::with_cookie(&base, &format!("{SESSION_COOKIE}={cookie}"));
            visitor.get("/api/v1/auth/session").await
        };
        let kept = session("with-password").await;
        assert_eq!(kept.status, 200, "[{name}] {}", kept.text);
        assert_eq!(kept.json()["role"], "admin", "[{name}]");
        assert_eq!(session("without-password").await.status, 401, "[{name}]");
        // A v0.2.0 server still running on this database signs someone in.
        let mut conn = pool.acquire().await.unwrap();
        v02_session(&mut conn, "from-the-old-server", "u-z", Some(now_ms())).await;
        drop(conn);
        let status = session("from-the-old-server").await.status;
        assert_eq!(status, 401, "[{name}]");

        for (secret, scope, route, _, owner) in TOKENS {
            let row =
                sqlx::query("SELECT owner_user_id, scopes_json FROM api_tokens WHERE id = $1")
                    .bind(secret)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(row.get::<String, _>("owner_user_id"), owner, "[{name}]");
            assert_eq!(
                row.get::<String, _>("scopes_json"),
                format!("[\"{scope}\"]"),
                "[{name}]"
            );
            let response = bearer_client(secret)
                .get(format!("{base}{route}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "[{name}] {secret}");
        }

        let repository = ts.create_local_repository("main").await;
        sqlx::query("UPDATE join_tokens SET repository_id = $1")
            .bind(&repository)
            .execute(pool)
            .await
            .unwrap();
        let payload = json!({
            "s": BASE64URL_NOPAD.encode(&JOIN_SECRET),
            "u": ts.rest_url(),
            "g": ts.grpc_address(),
            "f": ts.state().pki.trust_pin(),
        });
        lodestore_agent::enroll(EnrollArgs {
            token: format!(
                "{TOKEN_PREFIX}{}",
                BASE64URL_NOPAD.encode(payload.to_string().as_bytes())
            ),
            paths: ts.agent_paths("upgraded"),
            hostname: Some("host-upgraded".to_string()),
            net: NetOptions::default(),
        })
        .await
        .expect("enrolling with a join token of v0.2.0");
        // Also signs in with the password v0.2.0 stored.
        let hosts = ts.api().await.hosts().await;
        assert_eq!(hosts.len(), 1, "[{name}]");
        assert_eq!(hosts[0]["hostname"], "host-upgraded", "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_from_v02_of_an_empty_database_creates_the_administrator() {
    for backend in backends() {
        let dir = tempfile::tempdir().unwrap();
        let (url, old) = v02_database(&backend, dir.path()).await;
        old.close().await.unwrap();

        let ts = upgraded(&url).await;
        let session: Value = ts
            .api()
            .await
            .get("/api/v1/auth/session")
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(session["role"], "admin", "[{}]", backend.name());
        ts.stop().await;
    }
}
