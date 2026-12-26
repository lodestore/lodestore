use crate::common;

use std::time::Duration;

use common::{ADMIN_PASSWORD, Api, Backend, Reply, TestServer, backends};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;

const PASSWORD: &str = "a passphrase of their own";
const HOUR_MS: i64 = 3_600_000;

async fn public(ts: &TestServer, route: &str, body: Value) -> Reply {
    let url = format!("{}/api/v1/auth/{route}", ts.rest_url());
    let response = reqwest::Client::new().post(url).json(&body).send().await;
    Reply::of(response.expect("a public request")).await
}

async fn verify(ts: &TestServer, token: &str) -> Reply {
    public(ts, "link/verify", json!({ "token": token })).await
}

async fn accept(ts: &TestServer, token: &str, password: &str) -> Reply {
    let body = json!({ "token": token, "password": password });
    public(ts, "link/accept", body).await
}

async fn login(ts: &TestServer, username: &str, password: &str) -> Reply {
    let body = json!({ "username": username, "password": password });
    public(ts, "login", body).await
}

async fn post(api: &Api, path: &str, body: Value) -> Reply {
    Reply::of(api.post(path, &body).await).await
}

async fn create(api: &Api, username: &str, role: &str) -> Value {
    let body = json!({ "username": username, "role": role });
    let reply = post(api, "/api/v1/users", body).await;
    assert_eq!(reply.status, 201, "{}", reply.text);
    reply.json()
}

/// The secret of a link as the server returned it.
fn token_of(link: &Value) -> String {
    let url = link["url"].as_str().expect("a link");
    url.split_once('#').expect("a fragment").1.to_string()
}

async fn invite(api: &Api, username: &str) -> String {
    token_of(&create(api, username, "viewer").await["link"])
}

async fn signed_in(ts: &TestServer, reply: &Reply) -> Api {
    assert_eq!(reply.status, 204, "{}", reply.text);
    let cookie = reply.headers["set-cookie"].to_str().unwrap();
    Api::with_cookie(&ts.rest_url(), cookie.split(';').next().unwrap()).await
}

async fn execute(ts: &TestServer, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn count(ts: &TestServer, from: &str) -> i64 {
    let sql = format!("SELECT COUNT(*) AS n FROM {from}");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("n")
}

async fn text_of(ts: &TestServer, column: &str, username: &str) -> String {
    let sql = format!("SELECT {column} AS v FROM admin_users WHERE username = $1");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(username)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("v")
}

/// Runs `request` with every Argon2 slot taken, so that it has looked the link
/// up and waits to hash, and runs `meanwhile` before letting it go on.
async fn while_hashing_waits<T>(
    ts: &TestServer,
    request: impl Future<Output = T>,
    meanwhile: impl Future<Output = ()>,
) -> T {
    let argon = &ts.state().auth.argon;
    let held: Vec<_> = (0..argon.available())
        .map(|_| {
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let argon = argon.clone();
            let task = tokio::spawn(async move { argon.run(move || wait.recv()).await });
            (release, task)
        })
        .collect();
    while argon.available() > 0 {
        tokio::task::yield_now().await;
    }
    let release = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        meanwhile.await;
        for (release, _) in &held {
            release.send(()).unwrap();
        }
    };
    tokio::join!(request, release).0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invited_user_joins_with_the_given_role() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;

        let before = lodestore_server::db::now_ms();
        let body = json!({ "username": "iryna", "role": "viewer" });
        let reply = post(&admin, "/api/v1/users", body).await;
        let after = lodestore_server::db::now_ms();
        assert_eq!(reply.status, 201, "[{name}] {}", reply.text);
        assert_eq!(reply.headers["cache-control"], "no-store", "[{name}]");
        let created = reply.json();
        assert_eq!(created["user"]["state"], "invited", "[{name}]");
        assert_eq!(created["user"]["role"], "viewer", "[{name}]");
        let expires_at = created["link"]["expires_at"].as_i64().unwrap();
        let ttl = 72 * HOUR_MS;
        assert!(
            (before + ttl..=after + ttl).contains(&expires_at),
            "[{name}] {expires_at}"
        );
        let prefix = format!("{}/join#lsi_", ts.rest_url());
        let url = created["link"]["url"].as_str().unwrap();
        assert!(url.starts_with(&prefix), "[{name}] {url}");
        let token = token_of(&created["link"]);
        let stored: Vec<u8> =
            sqlx::query("SELECT link_hash FROM admin_users WHERE username = 'iryna'")
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap()
                .get("link_hash");
        assert_eq!(stored, Sha256::digest(&token).to_vec(), "[{name}]");

        for password in ["", PASSWORD, ADMIN_PASSWORD] {
            assert_eq!(login(&ts, "iryna", password).await.status, 401, "[{name}]");
        }

        let expected = json!({
            "kind": "invite",
            "username": "iryna",
            "role": "viewer",
            "invited_by": "admin",
            "expires_at": expires_at,
        });
        for _ in 0..2 {
            let seen = verify(&ts, &token).await;
            assert_eq!(seen.status, 200, "[{name}] {}", seen.text);
            assert_eq!(seen.json(), expected, "[{name}]");
        }

        let short = accept(&ts, &token, "too short").await;
        assert_eq!(short.status, 422, "[{name}] {}", short.text);

        let user = signed_in(&ts, &accept(&ts, &token, PASSWORD).await).await;
        let session: Value = user.get("/api/v1/auth/session").await.json().await.unwrap();
        assert_eq!(session["username"], "iryna", "[{name}]");
        assert_eq!(session["role"], "viewer", "[{name}]");
        let joined = "admin_users WHERE username = 'iryna' AND joined_at IS NOT NULL \
            AND last_sign_in_at IS NOT NULL AND link_hash IS NULL \
            AND link_expires_at IS NULL AND link_created_by IS NULL";
        assert_eq!(count(&ts, joined).await, 1, "[{name}]");
        assert_eq!(login(&ts, "iryna", PASSWORD).await.status, 204, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_used_once() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let token = invite(&ts.api().await, "iryna").await;
        let passwords = ["the first passphrase", "the second passphrase"];

        // Both have found the link before either uses it.
        let both = async {
            tokio::join!(
                accept(&ts, &token, passwords[0]),
                accept(&ts, &token, passwords[1])
            )
        };
        let (first, second) = while_hashing_waits(&ts, both, async {}).await;
        let mut statuses = [first.status, second.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [204, 404], "[{name}]");
        for (password, reply) in passwords.into_iter().zip([&first, &second]) {
            let expected = if reply.status == 204 { 204 } else { 401 };
            assert_eq!(
                login(&ts, "iryna", password).await.status,
                expected,
                "[{name}]"
            );
        }

        let again = accept(&ts, &token, PASSWORD).await;
        assert_eq!(again.status, 404, "[{name}] {}", again.text);
        assert_eq!(verify(&ts, &token).await.status, 404, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unusable_link_answers_the_same_404() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let used = invite(&admin, "used").await;
        assert_eq!(accept(&ts, &used, PASSWORD).await.status, 204, "[{name}]");
        let expired = invite(&admin, "expired").await;
        execute(
            &ts,
            "UPDATE admin_users SET link_expires_at = 1 WHERE username = 'expired'",
        )
        .await;
        let made_up = format!("lsi_{}", "A".repeat(43));
        let long = format!("lsi_{}", "A".repeat(200));

        let expected = json!({
            "code": "not_found",
            "message": "This link doesn't work: it was already used, has expired or was withdrawn.",
        });
        let mut bodies = Vec::new();
        for token in [&used, &expired, &made_up, "", &long] {
            for reply in [verify(&ts, token).await, accept(&ts, token, PASSWORD).await] {
                assert_eq!(reply.status, 404, "[{name}] {token:?}: {}", reply.text);
                assert_eq!(reply.json(), expected, "[{name}] {token:?}");
                bodies.push(reply.text);
            }
        }
        bodies.dedup();
        assert_eq!(bodies.len(), 1, "[{name}] {bodies:?}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_never_replaces_a_password() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let token = invite(&ts.api().await, "iryna").await;
        execute(
            &ts,
            "UPDATE admin_users SET password_hash = 'a stored hash' WHERE username = 'iryna'",
        )
        .await;
        assert_eq!(verify(&ts, &token).await.status, 404, "[{name}]");
        assert_eq!(accept(&ts, &token, PASSWORD).await.status, 404, "[{name}]");
        let stored = text_of(&ts, "password_hash", "iryna").await;
        assert_eq!(stored, "a stored hash", "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_dies_with_its_creator() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let token = invite(&ts.user("boss", "admin").await, "iryna").await;
        for (change, undo) in [
            ("role = 'operator'", "role = 'admin'"),
            ("disabled_at = 1", "disabled_at = NULL"),
        ] {
            let update =
                |set: &str| format!("UPDATE admin_users SET {set} WHERE username = 'boss'");
            execute(&ts, &update(change)).await;
            assert_eq!(verify(&ts, &token).await.status, 404, "[{name}] {change}");
            let refused = accept(&ts, &token, PASSWORD).await;
            assert_eq!(refused.status, 404, "[{name}] {change}");
            execute(&ts, &update(undo)).await;
            assert_eq!(verify(&ts, &token).await.status, 200, "[{name}] {undo}");
        }
        execute(&ts, "DELETE FROM sessions WHERE user_id = 'user-boss'").await;
        execute(&ts, "DELETE FROM admin_users WHERE username = 'boss'").await;
        assert_eq!(verify(&ts, &token).await.status, 404, "[{name}] deleted");
        let refused = accept(&ts, &token, PASSWORD).await;
        assert_eq!(refused.status, 404, "[{name}] deleted");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accept_reads_the_link_again_when_it_writes() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let boss = ts.user("boss", "admin").await;
        for (user, change) in [
            ("taken", "password_hash = 'a stored hash'"),
            ("late", "link_expires_at = 1"),
            ("off", "disabled_at = 1"),
            ("replaced", "link_hash = NULL"),
            ("orphaned", "link_created_by = 'nobody'"),
        ] {
            let token = invite(&boss, user).await;
            let update = format!("UPDATE admin_users SET {change} WHERE username = '{user}'");
            let reply =
                while_hashing_waits(&ts, accept(&ts, &token, PASSWORD), execute(&ts, &update))
                    .await;
            assert_eq!(reply.status, 404, "[{name}] {change}: {}", reply.text);
            let joined = format!("admin_users WHERE username = '{user}' AND joined_at IS NOT NULL");
            assert_eq!(count(&ts, &joined).await, 0, "[{name}] {change}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_links_that_do_not_work_count_against_an_address() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let token = invite(&ts.api().await, "iryna").await;
    let setup = || public_setup(&ts);

    for _ in 0..15 {
        assert_eq!(verify(&ts, &token).await.status, 200);
    }
    for _ in 0..10 {
        assert_eq!(setup().await.status, 404);
    }
    assert_eq!(setup().await.status, 429);
    for attempt in 0..10 {
        let reply = verify(&ts, "lsi_wrong").await;
        assert_eq!(reply.status, 404, "attempt {attempt}");
    }
    for reply in [
        verify(&ts, "lsi_wrong").await,
        accept(&ts, "lsi_wrong", PASSWORD).await,
    ] {
        assert_eq!(reply.status, 429, "{}", reply.text);
        assert!(reply.headers.contains_key("retry-after"));
    }
    ts.stop().await;

    let ts = TestServer::start(&Backend::Sqlite).await;
    for _ in 0..10 {
        assert_eq!(accept(&ts, "lsi_wrong", PASSWORD).await.status, 404);
    }
    assert_eq!(public_setup(&ts).await.status, 404);
    ts.stop().await;
}

async fn public_setup(ts: &TestServer) -> Reply {
    let url = format!("{}/api/v1/setup/verify", ts.rest_url());
    let body = json!({ "token": "wrong" });
    let response = reqwest::Client::new().post(url).json(&body).send().await;
    Reply::of(response.unwrap()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creating_access_needs_a_live_session() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        for (user, change, status) in [
            (
                "closed",
                "DELETE FROM sessions WHERE user_id = 'user-closed'",
                401,
            ),
            (
                "demoted",
                "UPDATE admin_users SET role = 'viewer' WHERE username = 'demoted'",
                403,
            ),
        ] {
            let api = ts.user(user, "admin").await;
            let users = count(&ts, "admin_users").await;
            let body = json!({ "username": "spare", "role": "admin" });
            let response = ts
                .while_users_are_locked(api.post("/api/v1/users", &body), change)
                .await;
            assert_eq!(response.status(), status, "[{name}] {change}");
            assert_eq!(count(&ts, "admin_users").await, users, "[{name}] {change}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_username_is_checked() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let admin = ts.api().await;
    let invisible = "A username can't start or end with a space or contain invisible characters.";
    let length = "Username must be 1 to 64 characters.";
    let long = "a".repeat(65);
    for (username, message) in [
        ("", length),
        (long.as_str(), length),
        ("iryna ", invisible),
        (" iryna", invisible),
        ("\u{a0}iryna", invisible),
        ("iry\nna", invisible),
        ("iry\u{200b}na", invisible),
        ("iry\u{202e}na", invisible),
        ("iry\u{2066}na", invisible),
        ("iryna\u{feff}", invisible),
    ] {
        let body = json!({ "username": username, "role": "viewer" });
        let reply = post(&admin, "/api/v1/users", body).await;
        assert_eq!(reply.status, 422, "{username:?}: {}", reply.text);
        assert_eq!(reply.json()["message"], message, "{username:?}");
    }
    create(&admin, "Iryna K", "operator").await;

    for role in ["demo", "root"] {
        let body = json!({ "username": "someone", "role": role });
        let reply = post(&admin, "/api/v1/users", body).await;
        assert_eq!(reply.status, 422, "{role}: {}", reply.text);
    }
    for username in ["admin", "Iryna K"] {
        let body = json!({ "username": username, "role": "viewer" });
        let reply = post(&admin, "/api/v1/users", body).await;
        assert_eq!(reply.status, 409, "{username}: {}", reply.text);
        assert_eq!(reply.code().as_deref(), Some("username_taken"));
    }
    assert_eq!(count(&ts, "admin_users").await, 2);
    // Taking a name over must not touch the account that has it.
    assert_ne!(text_of(&ts, "password_hash", "admin").await, "");

    // A name from before the check still signs in.
    ts.user(" spaced ", "viewer").await;
    ts.stop().await;
}
