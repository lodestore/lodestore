use crate::common;
use crate::db_facts::db_snapshot;
use crate::db_jobs::{pg_backup, server};
use crate::guest_restore::{
    CONFIG, SAME_UID, assigned_restore, files_snapshot, replace_facts, set_capabilities, target,
    write_ct,
};
use crate::image_restore::write_image_snapshot;
use crate::pg_pitr::cluster_base;
use crate::pg_window::{Pg, SYSID, start_in};

use std::time::Duration;

use common::fake_agent::Fake;
use common::{ADMIN_PASSWORD, Api, Backend, Reply, TestServer, backends};
use lodestore_proto::agent::v1::{DatabaseKind, SourceFacts};
use lodestore_server::auth::access::UserRole;
use lodestore_server::db::now_ms;
use lodestore_server::jobs::restore::RestoreRecord;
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
    let reserved = "Lodestore uses this name itself. Choose another one.";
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
        ("admin\u{3164}", invisible),
        ("admin\u{61c}", invisible),
        ("admin\u{fe0f}", invisible),
        ("adm\u{e0020}in", invisible),
        ("admin\u{1d173}", invisible),
        ("token:ci", reserved),
        ("Token:ci", reserved),
        ("anomaly", reserved),
        ("schedule", reserved),
        ("server", reserved),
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
    create(&admin, "Žofie", "viewer").await;
    for username in ["admin", "Admin", "Iryna K", "iryna k", "žofie"] {
        let body = json!({ "username": username, "role": "viewer" });
        let reply = post(&admin, "/api/v1/users", body).await;
        assert_eq!(reply.status, 409, "{username}: {}", reply.text);
        assert_eq!(reply.code().as_deref(), Some("username_taken"));
    }
    assert_eq!(count(&ts, "admin_users").await, 3);
    // Taking a name over must not touch the account that has it.
    assert_ne!(text_of(&ts, "password_hash", "admin").await, "");

    // A name from before the check still signs in.
    ts.user(" spaced ", "viewer").await;
    ts.stop().await;
}

fn id_of(username: &str) -> String {
    format!("user-{username}")
}

async fn renew(api: &Api, id: &str) -> Reply {
    post(api, &format!("/api/v1/users/{id}/invite"), json!({})).await
}

async fn reset(api: &Api, id: &str) -> Reply {
    post(
        api,
        &format!("/api/v1/users/{id}/password-reset"),
        json!({}),
    )
    .await
}

async fn session_status(api: &Api) -> u16 {
    api.get("/api/v1/auth/session").await.status().as_u16()
}

async fn sessions_of(ts: &TestServer, id: &str) -> i64 {
    count(ts, &format!("sessions WHERE user_id = '{id}'")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_ends_sessions_and_the_old_password() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let first = ts.user("olga", "operator").await;
        let second = Api::login(&ts.rest_url(), "olga", ADMIN_PASSWORD).await;
        let body = json!({ "name": "ci", "scopes": ["hosts:read"], "expires_in_days": null });
        let token = post(&first, "/api/v1/tokens", body).await.json();
        let client = common::bearer_client(token["token"].as_str().unwrap());
        assert_eq!(sessions_of(&ts, &id_of("olga")).await, 2, "[{name}]");

        let before = lodestore_server::db::now_ms();
        let reply = reset(&admin, &id_of("olga")).await;
        let after = lodestore_server::db::now_ms();
        assert_eq!(reply.status, 200, "[{name}] {}", reply.text);
        assert_eq!(reply.headers["cache-control"], "no-store", "[{name}]");
        let expires_at = reply.json()["expires_at"].as_i64().unwrap();
        let ttl = 24 * HOUR_MS;
        assert!(
            (before + ttl..=after + ttl).contains(&expires_at),
            "[{name}] {expires_at}"
        );

        // The rows, not only the answers: a session left behind would come back
        // with the next password.
        assert_eq!(sessions_of(&ts, &id_of("olga")).await, 0, "[{name}]");
        for api in [&first, &second] {
            assert_eq!(session_status(api).await, 401, "[{name}]");
        }
        let old = login(&ts, "olga", ADMIN_PASSWORD).await;
        assert_eq!(old.status, 401, "[{name}]");
        let hosts = format!("{}/api/v1/hosts", ts.rest_url());
        let by_token = client.get(&hosts).send().await.unwrap();
        assert_eq!(by_token.status(), 200, "[{name}] the API token");

        let link = token_of(&reply.json());
        let seen = verify(&ts, &link).await.json();
        assert_eq!(seen["kind"], "password_reset", "[{name}]");
        assert_eq!(seen["role"], "operator", "[{name}]");
        let joined = text_of(&ts, "CAST(joined_at AS TEXT)", "olga").await;
        let user = signed_in(&ts, &accept(&ts, &link, PASSWORD).await).await;
        let session: Value = user.get("/api/v1/auth/session").await.json().await.unwrap();
        assert_eq!(session["role"], "operator", "[{name}]");
        assert_eq!(
            text_of(&ts, "CAST(joined_at AS TEXT)", "olga").await,
            joined,
            "[{name}] a reset is no new join"
        );
        assert_eq!(session_status(&first).await, 401, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_link_replaces_the_old_one() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;

        let created = create(&admin, "iryna", "viewer").await;
        let invited = created["user"]["id"].as_str().unwrap();
        let first = token_of(&created["link"]);
        let renewed = renew(&admin, invited).await;
        assert_eq!(renewed.status, 200, "[{name}] {}", renewed.text);
        assert_eq!(renewed.headers["cache-control"], "no-store", "[{name}]");
        let second = token_of(&renewed.json());

        ts.user("olga", "operator").await;
        let third = token_of(&reset(&admin, &id_of("olga")).await.json());
        let fourth = token_of(&reset(&admin, &id_of("olga")).await.json());

        for (old, new) in [(first, second), (third, fourth)] {
            assert_eq!(verify(&ts, &old).await.status, 404, "[{name}]");
            assert_eq!(accept(&ts, &old, PASSWORD).await.status, 404, "[{name}]");
            assert_eq!(accept(&ts, &new, PASSWORD).await.status, 204, "[{name}]");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_never_lands_on_a_joined_account() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let created = create(&admin, "iryna", "viewer").await;
        let id = created["user"]["id"].as_str().unwrap();

        let path = format!("/api/v1/users/{id}/invite");
        let body = json!({});
        // What `accept` writes, which does not wait for the lock.
        let response = ts
            .while_users_are_locked(
                admin.post(&path, &body),
                "UPDATE admin_users SET password_hash = 'a stored hash', joined_at = 1, \
                 link_hash = NULL, link_expires_at = NULL, link_created_by = NULL \
                 WHERE username = 'iryna'",
            )
            .await;
        assert_eq!(response.status(), 409, "[{name}]");
        let refused: Value = response.json().await.unwrap();
        assert_eq!(refused["code"], "already_joined", "[{name}]");
        let untouched = "admin_users WHERE username = 'iryna' AND link_hash IS NULL \
            AND password_hash = 'a stored hash'";
        assert_eq!(count(&ts, untouched).await, 1, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_in_progress_loses_to_a_reset() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        ts.user("olga", "operator").await;
        let id = id_of("olga");

        // A sign-in holds the user's row and writes its session before it commits.
        let path = format!("/api/v1/users/{id}/password-reset");
        let body = json!({});
        let response = ts
            .while_row_is_locked(
                "UPDATE admin_users SET last_sign_in_at = 1 WHERE username = 'olga'",
                admin.post(&path, &body),
                "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, \
                 last_seen_at, demo) SELECT id_hash || id_hash, user_id, 'late', created_at, \
                 expires_at, last_seen_at, 0 FROM sessions WHERE user_id = 'user-olga'",
            )
            .await;
        assert_eq!(response.status(), 200, "[{name}]");
        assert_eq!(sessions_of(&ts, &id).await, 0, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_cannot_outrun_a_reset() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        ts.user("olga", "operator").await;
        let id = id_of("olga");
        let hash = text_of(&ts, "password_hash", "olga").await;
        for round in 0..50 {
            sqlx::query("UPDATE admin_users SET password_hash = $1 WHERE username = 'olga'")
                .bind(&hash)
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
            let sign_in = lodestore_server::auth::insert_session(ts.state(), &id, &hash);
            // Each of the two goes first every other round.
            let (cookie, reply) = if round % 2 == 0 {
                tokio::join!(sign_in, reset(&admin, &id))
            } else {
                let (reply, cookie) = tokio::join!(reset(&admin, &id), sign_in);
                (cookie, reply)
            };
            assert_eq!(reply.status, 200, "[{name}] round {round}: {}", reply.text);
            assert_eq!(sessions_of(&ts, &id).await, 0, "[{name}] round {round}");
            if let Some(cookie) = cookie.unwrap() {
                let url = format!("{}/api/v1/auth/session", ts.rest_url());
                let held = reqwest::Client::new()
                    .get(url)
                    .header("cookie", format!("lodestore_session={cookie}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(held.status(), 401, "[{name}] round {round}");
            }
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_needs_a_live_session() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        ts.user("olga", "operator").await;
        let hash = text_of(&ts, "password_hash", "olga").await;
        invite(&admin, "iryna").await;
        let invited: String = sqlx::query("SELECT id FROM admin_users WHERE username = 'iryna'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("id");
        let link = "SELECT link_expires_at AS v FROM admin_users WHERE username = 'iryna'";
        let link_of_invited = || async {
            sqlx::query(link)
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap()
                .get::<i64, _>("v")
        };
        execute(
            &ts,
            "UPDATE admin_users SET link_expires_at = 1 WHERE username = 'iryna'",
        )
        .await;

        for (boss, path) in [
            (
                "first",
                format!("/api/v1/users/{}/password-reset", id_of("olga")),
            ),
            ("second", format!("/api/v1/users/{invited}/invite")),
        ] {
            let api = ts.user(boss, "admin").await;
            let body = json!({});
            let closed = format!("DELETE FROM sessions WHERE user_id = 'user-{boss}'");
            let response = ts
                .while_users_are_locked(api.post(&path, &body), &closed)
                .await;
            assert_eq!(response.status(), 401, "[{name}] {path}");
        }
        assert_eq!(
            text_of(&ts, "password_hash", "olga").await,
            hash,
            "[{name}]"
        );
        let linked = "admin_users WHERE username = 'olga' AND link_hash IS NOT NULL";
        assert_eq!(count(&ts, linked).await, 0, "[{name}]");
        assert_eq!(link_of_invited().await, 1, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_of_an_admin_withdraws_their_invitations() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let theirs = invite(&ts.user("boss", "admin").await, "theirs").await;
        let mine = invite(&admin, "mine").await;

        assert_eq!(reset(&admin, &id_of("boss")).await.status, 200, "[{name}]");
        let linked = "admin_users WHERE username = 'theirs' AND link_hash IS NOT NULL";
        assert_eq!(count(&ts, linked).await, 0, "[{name}]");
        assert_eq!(verify(&ts, &theirs).await.status, 404, "[{name}]");
        assert_eq!(verify(&ts, &mine).await.status, 200, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_refused_for_the_wrong_state() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let admin_id: String = sqlx::query("SELECT id FROM admin_users WHERE username = 'admin'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("id");
        let created = create(&admin, "iryna", "viewer").await;
        let invited = created["user"]["id"].as_str().unwrap().to_string();
        ts.user("olga", "operator").await;
        ts.user("off", "operator").await;
        execute(
            &ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE username = 'off'",
        )
        .await;

        for (reply, status, code) in [
            (renew(&admin, &id_of("olga")).await, 409, "already_joined"),
            (renew(&admin, &id_of("off")).await, 409, "user_disabled"),
            (renew(&admin, "nobody").await, 404, "not_found"),
            (reset(&admin, &invited).await, 409, "not_joined"),
            (reset(&admin, &id_of("off")).await, 409, "user_disabled"),
            (reset(&admin, &admin_id).await, 409, "own_account"),
            (reset(&admin, "nobody").await, 404, "not_found"),
        ] {
            assert_eq!(reply.status, status, "[{name}] {code}: {}", reply.text);
            assert_eq!(reply.code().as_deref(), Some(code), "[{name}]");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_user_list_shows_states_and_live_links() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let invited = create(&admin, "invited", "viewer").await;
        create(&admin, "lapsed", "viewer").await;
        execute(
            &ts,
            "UPDATE admin_users SET link_expires_at = 1 WHERE username = 'lapsed'",
        )
        .await;
        ts.user("pending", "operator").await;
        let renewed = reset(&admin, &id_of("pending")).await.json();
        ts.user("off", "operator").await;
        execute(
            &ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE username = 'off'",
        )
        .await;
        // Its creator is gone, so the link does not work.
        create(&ts.user("boss", "admin").await, "orphan", "viewer").await;
        execute(
            &ts,
            "UPDATE admin_users SET role = 'viewer' WHERE username = 'boss'",
        )
        .await;

        let holder = ts.user("holder", "operator").await;
        let mut ids = Vec::new();
        for token in ["kept", "revoked", "expired"] {
            let body = json!({ "name": token, "scopes": ["hosts:read"], "expires_in_days": null });
            let created = post(&holder, "/api/v1/tokens", body).await.json();
            ids.push(created["item"]["id"].as_str().unwrap().to_string());
        }
        let path = format!("/api/v1/tokens/{}/revoke", ids[1]);
        assert_eq!(
            post(&holder, &path, json!({})).await.status,
            204,
            "[{name}]"
        );
        let expire = format!(
            "UPDATE api_tokens SET expires_at = 1 WHERE id = '{}'",
            ids[2]
        );
        execute(&ts, &expire).await;

        let reply = Reply::of(admin.get("/api/v1/users").await).await;
        assert_eq!(reply.status, 200, "[{name}] {}", reply.text);
        for secret in ["hash", "lsi_", "url", "$argon2"] {
            assert!(
                !reply.text.contains(secret),
                "[{name}] {secret}: {}",
                reply.text
            );
        }
        let listed = reply.json();
        let rows: Vec<(&str, &str, &str, Option<i64>, i64)> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|user| {
                (
                    user["username"].as_str().unwrap(),
                    user["role"].as_str().unwrap(),
                    user["state"].as_str().unwrap(),
                    user["link_expires_at"].as_i64(),
                    user["api_tokens"].as_i64().unwrap(),
                )
            })
            .collect();
        let live = |link: &Value| link["expires_at"].as_i64();
        assert_eq!(
            rows,
            [
                ("admin", "admin", "active", None, 0),
                ("boss", "viewer", "active", None, 0),
                ("holder", "operator", "active", None, 1),
                ("invited", "viewer", "invited", live(&invited["link"]), 0),
                ("lapsed", "viewer", "invited", None, 0),
                ("off", "operator", "disabled", None, 0),
                ("orphan", "viewer", "invited", None, 0),
                ("pending", "operator", "reset_pending", live(&renewed), 0),
            ],
            "[{name}]"
        );
        assert!(listed[0]["last_sign_in_at"].is_i64(), "[{name}]");
        assert!(listed[3]["last_sign_in_at"].is_null(), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_admins_cannot_reset_each_other() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.user("first", "admin").await;
        ts.user("second", "admin").await;
        execute(
            &ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE username = 'admin'",
        )
        .await;
        let hash = text_of(&ts, "password_hash", "first").await;
        let session = async |user: &str| {
            let cookie = lodestore_server::auth::insert_session(ts.state(), &id_of(user), &hash)
                .await
                .unwrap()
                .expect("a session");
            Api::with_cookie(&ts.rest_url(), &format!("lodestore_session={cookie}")).await
        };
        for round in 0..50 {
            sqlx::query(
                "UPDATE admin_users SET password_hash = $1 WHERE username IN ('first', 'second')",
            )
            .bind(&hash)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
            let (first, second) = (session("first").await, session("second").await);
            let password_entered = format!(
                "UPDATE sessions SET authenticated_at = {}",
                lodestore_server::db::now_ms()
            );
            execute(&ts, &password_entered).await;
            let (second_id, first_id) = (id_of("second"), id_of("first"));
            let (a, b) = tokio::join!(reset(&first, &second_id), reset(&second, &first_id));
            let mut statuses = [a.status, b.status];
            statuses.sort_unstable();
            assert_eq!(
                statuses,
                [200, 401],
                "[{name}] round {round}: {} {}",
                a.text,
                b.text
            );
            let left = "admin_users WHERE role = 'admin' AND disabled_at IS NULL \
                AND password_hash <> ''";
            assert_eq!(count(&ts, left).await, 1, "[{name}] round {round}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_management_asks_scope_then_password_then_body() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let admin = ts.api().await;
    let operator = ts.user("olga", "operator").await;
    execute(&ts, "UPDATE sessions SET authenticated_at = 0").await;
    let bad = json!({ "username": "", "role": "admin" });
    let paths = [
        "/api/v1/users",
        "/api/v1/users/nobody/invite",
        "/api/v1/users/nobody/password-reset",
    ];
    for path in paths {
        let reply = post(&operator, path, bad.clone()).await;
        assert_eq!(reply.status, 403, "{path}: {}", reply.text);
        assert_eq!(
            reply.json()["message"],
            "Your role does not include the users:write scope.",
            "{path}"
        );
        let reply = post(&admin, path, bad.clone()).await;
        assert_eq!(reply.status, 403, "{path}: {}", reply.text);
        assert_eq!(reply.code().as_deref(), Some("step_up_required"), "{path}");
    }
    for what in [
        Change::Role("admin"),
        Change::Disable,
        Change::Enable,
        Change::Delete,
    ] {
        let reply = change(&operator, "nobody", what).await;
        assert_eq!(reply.status, 403, "{what:?}: {}", reply.text);
        assert_eq!(
            reply.json()["message"],
            "Your role does not include the users:write scope.",
            "{what:?}"
        );
        let reply = change(&admin, "nobody", what).await;
        assert_eq!(reply.status, 403, "{what:?}: {}", reply.text);
        assert_eq!(
            reply.code().as_deref(),
            Some("step_up_required"),
            "{what:?}"
        );
    }
    // Resetting yourself is refused too, but only after the password.
    let own: String = sqlx::query("SELECT id FROM admin_users WHERE username = 'admin'")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("id");
    let reply = reset(&admin, &own).await;
    assert_eq!(reply.code().as_deref(), Some("step_up_required"));

    let entered = json!({ "password": ADMIN_PASSWORD });
    let reply = post(&admin, "/api/v1/auth/step-up", entered).await;
    assert_eq!(reply.status, 204, "{}", reply.text);
    let reply = post(&admin, "/api/v1/users", bad).await;
    assert_eq!(reply.status, 422, "{}", reply.text);
    ts.stop().await;
}

/// What an administrator does to an account besides inviting and resetting.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Change {
    Role(&'static str),
    Disable,
    Enable,
    Delete,
    Reset,
}

async fn change(api: &Api, id: &str, what: Change) -> Reply {
    let user = format!("/api/v1/users/{id}");
    let response = match what {
        Change::Role(role) => {
            let body = json!({ "role": role });
            api.put(&format!("{user}/role"), &body).await
        }
        Change::Disable => api.post(&format!("{user}/disable"), &json!({})).await,
        Change::Enable => api.post(&format!("{user}/enable"), &json!({})).await,
        Change::Delete => api.delete(&user).await,
        Change::Reset => {
            api.post(&format!("{user}/password-reset"), &json!({}))
                .await
        }
    };
    Reply::of(response).await
}

async fn changed(api: &Api, id: &str, what: Change) {
    let reply = change(api, id, what).await;
    assert_eq!(reply.status, 204, "{what:?} {id}: {}", reply.text);
}

/// An invited user's id and the secret of their link.
async fn invitation(api: &Api, username: &str, role: &str) -> (String, String) {
    let created = create(api, username, role).await;
    let id = created["user"]["id"].as_str().unwrap().to_string();
    (id, token_of(&created["link"]))
}

async fn create_token(api: &Api, scopes: &[&str]) -> String {
    let body = json!({ "name": "t", "scopes": scopes, "expires_in_days": null });
    let reply = post(api, "/api/v1/tokens", body).await;
    assert_eq!(reply.status, 201, "{}", reply.text);
    reply.json()["token"].as_str().unwrap().to_string()
}

async fn token_post(ts: &TestServer, token: &str, path: &str) -> u16 {
    let url = format!("{}{path}", ts.rest_url());
    let request = common::bearer_client(token).post(url).json(&json!({}));
    request.send().await.unwrap().status().as_u16()
}

async fn token_get(ts: &TestServer, token: &str) -> u16 {
    let url = format!("{}/api/v1/hosts", ts.rest_url());
    let response = common::bearer_client(token).get(url).send().await;
    response.unwrap().status().as_u16()
}

async fn enrolls(ts: &TestServer, join_token: &str, host: &str) -> bool {
    lodestore_agent::enroll(lodestore_agent::EnrollArgs {
        token: join_token.to_string(),
        paths: ts.agent_paths(host),
        hostname: Some(host.to_string()),
        net: lodestore_agent::NetOptions::default(),
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_reaches_open_sessions() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let olga = ts.user("olga", "operator").await;
        let token = create_token(&olga, &["restore:download"]).await;
        let id = id_of("olga");
        let download = "/api/v1/downloads";
        let session = async || post(&olga, download, json!({})).await.status;

        for (role, open) in [("viewer", false), ("operator", true), ("operator", true)] {
            changed(&admin, &id, Change::Role(role)).await;
            assert_eq!(text_of(&ts, "role", "olga").await, role, "[{name}]");
            for status in [session().await, token_post(&ts, &token, download).await] {
                assert_eq!(status != 403, open, "{role} {status} [{name}]");
                assert_ne!(status, 401, "{role} [{name}]");
            }
            assert_eq!(sessions_of(&ts, &id).await, 1, "{role} [{name}]");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_stay_dead_when_their_creator_returns() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let boss = ts.user("boss", "admin").await;
        let id = id_of("boss");

        let (_, demoted) = invitation(&boss, "one", "viewer").await;
        changed(&admin, &id, Change::Role("operator")).await;
        changed(&admin, &id, Change::Role("admin")).await;
        assert_eq!(verify(&ts, &demoted).await.status, 404, "[{name}] demoted");

        let boss = Api::login(&ts.rest_url(), "boss", ADMIN_PASSWORD).await;
        let (_, disabled) = invitation(&boss, "two", "viewer").await;
        changed(&admin, &id, Change::Disable).await;
        changed(&admin, &id, Change::Enable).await;
        assert_eq!(
            verify(&ts, &disabled).await.status,
            404,
            "[{name}] disabled"
        );
        let left = "admin_users WHERE link_hash IS NOT NULL";
        assert_eq!(count(&ts, left).await, 0, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_withdraws_the_link() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let boss = ts.user("boss", "admin").await;
        let (invited, first) = invitation(&admin, "iryna", "viewer").await;
        ts.user("olga", "viewer").await;
        let reset_id = id_of("olga");
        let reply = reset(&admin, &reset_id).await;
        assert_eq!(reply.status, 200, "[{name}] {}", reply.text);
        let pending = token_of(&reply.json());

        for (id, link, username, state) in [
            (&invited, &first, "iryna", "invited"),
            (&reset_id, &pending, "olga", "reset_pending"),
        ] {
            changed(&boss, id, Change::Role("viewer")).await;
            assert_eq!(verify(&ts, link).await.status, 200, "[{name}] same role");
            changed(&boss, id, Change::Role("admin")).await;
            assert_eq!(verify(&ts, link).await.status, 404, "[{name}] {username}");
            let users: Value = admin.get("/api/v1/users").await.json().await.unwrap();
            let listed = users.as_array().unwrap().iter();
            let item = listed.clone().find(|u| u["username"] == username).unwrap();
            assert_eq!(item["state"], state, "[{name}]");
            assert_eq!(item["link_expires_at"], Value::Null, "[{name}]");
        }

        let send = async |id: &str, route: &str| {
            let path = format!("/api/v1/users/{id}/{route}");
            let reply = post(&boss, &path, json!({})).await;
            assert_eq!(reply.status, 200, "[{name}] {}", reply.text);
            token_of(&reply.json())
        };
        let link = send(&invited, "invite").await;
        let user = signed_in(&ts, &accept(&ts, &link, PASSWORD).await).await;
        let session: Value = user.get("/api/v1/auth/session").await.json().await.unwrap();
        assert_eq!(session["role"], "admin", "[{name}]");

        let link = send(&reset_id, "password-reset").await;
        changed(&admin, &reset_id, Change::Role("viewer")).await;
        assert_eq!(accept(&ts, &link, PASSWORD).await.status, 404, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabling_stops_everything_and_enabling_resumes() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let boss = ts.user("boss", "admin").await;
        let id = id_of("boss");
        let token = create_token(&boss, &["hosts:read"]).await;
        let join = boss.join_token(&repo, json!([])).await;

        changed(&admin, &id, Change::Disable).await;
        assert_eq!(sessions_of(&ts, &id).await, 0, "[{name}]");
        assert_eq!(session_status(&boss).await, 401, "[{name}]");
        let signed = login(&ts, "boss", ADMIN_PASSWORD).await;
        assert_eq!(signed.status, 401, "[{name}]");
        assert_eq!(token_get(&ts, &token).await, 401, "[{name}]");
        assert!(!enrolls(&ts, &join, "while-disabled").await, "[{name}]");
        let users: Value = admin.get("/api/v1/users").await.json().await.unwrap();
        let listed = users.as_array().unwrap().iter();
        let item = listed.clone().find(|u| u["username"] == "boss").unwrap();
        assert_eq!(item["state"], "disabled", "[{name}]");

        let since = text_of(&ts, "CAST(disabled_at AS TEXT)", "boss").await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        changed(&admin, &id, Change::Disable).await;
        let again = text_of(&ts, "CAST(disabled_at AS TEXT)", "boss").await;
        assert_eq!(again, since, "[{name}]");

        changed(&admin, &id, Change::Enable).await;
        changed(&admin, &id, Change::Enable).await;
        assert_eq!(session_status(&boss).await, 401, "[{name}] old cookie");
        assert_eq!(sessions_of(&ts, &id).await, 0, "[{name}]");
        let signed = login(&ts, "boss", ADMIN_PASSWORD).await;
        assert_eq!(signed.status, 204, "[{name}]");
        assert_eq!(token_get(&ts, &token).await, 200, "[{name}]");
        assert!(enrolls(&ts, &join, "enabled-again").await, "[{name}]");

        // Disabled in the middle of a reset: the link does not come back.
        ts.user("olga", "operator").await;
        let olga = id_of("olga");
        let link = token_of(&reset(&admin, &olga).await.json());
        changed(&admin, &olga, Change::Disable).await;
        assert_eq!(verify(&ts, &link).await.status, 404, "[{name}]");
        changed(&admin, &olga, Change::Enable).await;
        assert_eq!(verify(&ts, &link).await.status, 404, "[{name}]");
        assert_eq!(accept(&ts, &link, PASSWORD).await.status, 404, "[{name}]");

        let (invited, _) = invitation(&admin, "iryna", "viewer").await;
        let reply = change(&admin, &invited, Change::Disable).await;
        assert_eq!(reply.status, 409, "[{name}] {}", reply.text);
        assert_eq!(reply.code().as_deref(), Some("not_joined"), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_revokes_and_frees_the_name() {
    const POLICY: &str = "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\n\
        metadata:\n  name: nightly\nspec:\n  repository: main\n  selector:\n    \
        matchLabels:\n      role: db\n  paths:\n    - /etc\n";
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let boss = ts.user("boss", "admin").await;
        let id = id_of("boss");
        let token = create_token(&boss, &["hosts:read"]).await;
        let join = boss.join_token(&repo, json!([])).await;
        let created = post(&boss, "/api/v1/policies", json!({ "yaml": POLICY })).await;
        assert_eq!(created.status, 201, "[{name}] {}", created.text);
        common::seed_agent(&ts, &repo, "host", "[]").await;
        common::seed_backup_job(&ts, "host", 1, 60).await;
        let (_, link) = invitation(&boss, "guest", "viewer").await;

        changed(&admin, &id, Change::Delete).await;
        assert_eq!(session_status(&boss).await, 401, "[{name}]");
        assert_eq!(sessions_of(&ts, &id).await, 0, "[{name}]");
        assert_eq!(token_get(&ts, &token).await, 401, "[{name}]");
        assert!(!enrolls(&ts, &join, "after-delete").await, "[{name}]");
        assert_eq!(verify(&ts, &link).await.status, 404, "[{name}]");
        let created = "admin_users WHERE link_created_by = 'user-boss' OR link_hash IS NOT NULL";
        assert_eq!(count(&ts, created).await, 0, "[{name}]");
        let unused = format!(
            "join_tokens WHERE used_at IS NULL AND expires_at > {}",
            lodestore_server::db::now_ms()
        );
        assert_eq!(count(&ts, &unused).await, 0, "[{name}]");
        let tokens: Value = admin
            .get("/api/v1/tokens?owner=all&state=revoked")
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(tokens.as_array().unwrap().len(), 1, "[{name}] {tokens}");
        assert_eq!(tokens[0]["owner"], Value::Null, "[{name}]");
        assert_eq!(tokens[0]["created_by"], "boss", "[{name}]");
        assert_eq!(count(&ts, "policies").await, 1, "[{name}]");
        assert_eq!(count(&ts, "jobs").await, 1, "[{name}]");

        let (again, link) = invitation(&admin, "boss", "admin").await;
        assert_ne!(again, id, "[{name}]");
        let new = signed_in(&ts, &accept(&ts, &link, PASSWORD).await).await;
        let own: Value = new.get("/api/v1/tokens").await.json().await.unwrap();
        assert_eq!(own, json!([]), "[{name}]");
        assert_eq!(token_get(&ts, &token).await, 401, "[{name}]");

        // Deleting someone who has not joined withdraws the invitation.
        let (invited, link) = invitation(&admin, "iryna", "viewer").await;
        changed(&admin, &invited, Change::Delete).await;
        assert_eq!(verify(&ts, &link).await.status, 404, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_administrator_stays() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let id: String = sqlx::query("SELECT id FROM admin_users WHERE username = 'admin'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("id");
        // Administrators who cannot sign in do not count.
        invitation(&admin, "iryna", "admin").await;
        ts.user("olga", "admin").await;
        assert_eq!(reset(&admin, &id_of("olga")).await.status, 200, "[{name}]");

        let before = access_rows(&ts).await;
        for what in [Change::Role("operator"), Change::Disable, Change::Delete] {
            let reply = change(&admin, &id, what).await;
            assert_eq!(reply.status, 409, "[{name}] {what:?}: {}", reply.text);
            assert_eq!(reply.code().as_deref(), Some("last_admin"), "[{name}]");
            assert_eq!(access_rows(&ts).await, before, "[{name}] {what:?}");
        }
        changed(&admin, &id, Change::Role("admin")).await;

        let all = [
            Change::Role("viewer"),
            Change::Disable,
            Change::Enable,
            Change::Delete,
        ];
        for what in all {
            let reply = change(&admin, "nobody", what).await;
            assert_eq!(reply.status, 404, "[{name}] {what:?}: {}", reply.text);
        }
        ts.stop().await;
    }
}

/// Every row that gives access, as text.
async fn access_rows(ts: &TestServer) -> Vec<String> {
    let mut rows = Vec::new();
    for sql in [
        "SELECT 'user ' || id || ' ' || role || ' ' || password_hash || ' ' \
         || COALESCE(CAST(disabled_at AS TEXT), '-') || ' ' \
         || COALESCE(CAST(link_expires_at AS TEXT), '-') || ' ' \
         || COALESCE(link_created_by, '-') AS v FROM admin_users",
        "SELECT 'session ' || user_id || ' ' || csrf_token AS v FROM sessions",
        "SELECT 'token ' || id || ' ' || COALESCE(CAST(revoked_at AS TEXT), '-') AS v \
         FROM api_tokens",
        "SELECT 'join ' || id || ' ' || CAST(expires_at AS TEXT) AS v FROM join_tokens",
    ] {
        for row in sqlx::query(sql)
            .fetch_all(&ts.state().db.pool)
            .await
            .unwrap()
        {
            rows.push(row.get("v"));
        }
    }
    rows.sort();
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_access_change_waits_for_the_lock() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        create_token(&admin, &["hosts:read"]).await;
        ts.user("boss", "admin").await;
        ts.user("olga", "admin").await;
        ts.user("off", "viewer").await;
        changed(&admin, &id_of("off"), Change::Disable).await;
        let (invited, _) = invitation(&admin, "iryna", "viewer").await;
        let olga = format!("/api/v1/users/{}", id_of("olga"));
        let off = format!("/api/v1/users/{}", id_of("off"));

        // Every handler that changes who has access; `None` sends a DELETE.
        let handlers: [(&str, String, Option<Value>); 10] = [
            (
                "post",
                "/api/v1/users".into(),
                Some(json!({ "username": "new", "role": "admin" })),
            ),
            (
                "post",
                format!("/api/v1/users/{invited}/invite"),
                Some(json!({})),
            ),
            ("post", format!("{olga}/password-reset"), Some(json!({}))),
            (
                "put",
                format!("{olga}/role"),
                Some(json!({ "role": "viewer" })),
            ),
            ("post", format!("{olga}/disable"), Some(json!({}))),
            ("post", format!("{off}/enable"), Some(json!({}))),
            ("delete", olga.clone(), None),
            (
                "post",
                "/api/v1/tokens".into(),
                Some(json!({ "name": "t", "scopes": ["hosts:read"], "expires_in_days": null })),
            ),
            (
                "post",
                "/api/v1/join-tokens".into(),
                Some(json!({ "repository_id": repo, "labels": [] })),
            ),
            (
                "post",
                "/api/v1/account/password".into(),
                Some(json!({
                    "current_password": ADMIN_PASSWORD,
                    "new_password": PASSWORD,
                    "revoke_tokens": true,
                })),
            ),
        ];
        for (method, path, body) in &handlers {
            let asker = Api::login(&ts.rest_url(), "boss", ADMIN_PASSWORD).await;
            let password = path.ends_with("/password");
            let meanwhile = if password {
                "UPDATE admin_users SET password_hash = password_hash || ' ' \
                 WHERE username = 'boss'"
            } else {
                "DELETE FROM sessions WHERE user_id = 'user-boss'"
            };
            let mut expected = access_rows(&ts).await;
            let request = async {
                match (*method, body) {
                    ("put", Some(body)) => asker.put(path, body).await,
                    (_, Some(body)) => asker.post(path, body).await,
                    (_, None) => asker.delete(path).await,
                }
            };
            let response = ts.while_users_are_locked(request, meanwhile).await;
            let status = if password { 422 } else { 401 };
            assert_eq!(response.status(), status, "[{name}] {method} {path}");
            // Nothing but what the holder of the lock changed.
            if password {
                let hash = text_of(&ts, "password_hash", "boss").await;
                for row in &mut expected {
                    if row.starts_with("user user-boss ") {
                        *row = row.replace(hash.trim_end(), &hash);
                    }
                }
                expected.sort();
            } else {
                expected.retain(|row| !row.starts_with("session user-boss "));
            }
            assert_eq!(access_rows(&ts).await, expected, "[{name}] {method} {path}");
            execute(&ts, "DELETE FROM sessions WHERE user_id = 'user-boss'").await;
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_count_of_administrators_sees_the_change_it_waited_for() {
    for backend in backends() {
        let name = backend.name();
        for what in [Change::Role("viewer"), Change::Disable, Change::Delete] {
            let ts = TestServer::start(&backend).await;
            let first = ts.user("first", "admin").await;
            ts.user("second", "admin").await;
            execute(
                &ts,
                "UPDATE admin_users SET disabled_at = 1 WHERE username = 'admin'",
            )
            .await;
            let id = id_of("first");
            let request = async {
                match what {
                    Change::Role(role) => {
                        let path = format!("/api/v1/users/{id}/role");
                        first.put(&path, &json!({ "role": role })).await
                    }
                    Change::Disable => {
                        let path = format!("/api/v1/users/{id}/disable");
                        first.post(&path, &json!({})).await
                    }
                    _ => first.delete(&format!("/api/v1/users/{id}")).await,
                }
            };
            let demote = "UPDATE admin_users SET role = 'viewer' WHERE username = 'second'";
            let reply = Reply::of(ts.while_users_are_locked(request, demote).await).await;
            assert_eq!(reply.status, 409, "[{name}] {what:?}: {}", reply.text);
            assert_eq!(reply.code().as_deref(), Some("last_admin"), "[{name}]");
            ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_always_remains() {
    // (what, on the actor themselves)
    const ACTIONS: [(Change, bool); 5] = [
        (Change::Role("viewer"), true),
        (Change::Role("viewer"), false),
        (Change::Disable, false),
        (Change::Delete, false),
        (Change::Reset, false),
    ];
    const LEFT: &str =
        "admin_users WHERE role = 'admin' AND disabled_at IS NULL AND password_hash <> ''";
    const USERS: [&str; 2] = ["first", "second"];
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        for user in USERS {
            ts.user(user, "admin").await;
        }
        execute(
            &ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE username = 'admin'",
        )
        .await;
        let hash = text_of(&ts, "password_hash", "first").await;
        let session = async |user: &str| {
            let cookie = lodestore_server::auth::insert_session(ts.state(), &id_of(user), &hash)
                .await
                .unwrap()
                .expect("a session");
            Api::with_cookie(&ts.rest_url(), &format!("lodestore_session={cookie}")).await
        };
        for mine in ACTIONS {
            for theirs in ACTIONS {
                for round in 0..20 {
                    execute(
                        &ts,
                        "DELETE FROM sessions; \
                         DELETE FROM admin_users WHERE username IN ('first', 'second')",
                    )
                    .await;
                    for user in USERS {
                        sqlx::query(
                            "INSERT INTO admin_users (id, username, password_hash, role, \
                             created_at, joined_at) VALUES ($1, $2, $3, 'admin', 1, 1)",
                        )
                        .bind(id_of(user))
                        .bind(user)
                        .bind(&hash)
                        .execute(&ts.state().db.pool)
                        .await
                        .unwrap();
                    }
                    let (first, second) = (session("first").await, session("second").await);
                    let password_entered = format!(
                        "UPDATE sessions SET authenticated_at = {}",
                        lodestore_server::db::now_ms()
                    );
                    execute(&ts, &password_entered).await;
                    let target =
                        |actor: usize, own: bool| id_of(USERS[if own { actor } else { 1 - actor }]);
                    let (of_first, of_second) = (target(0, mine.1), target(1, theirs.1));
                    let a = change(&first, &of_first, mine.0);
                    let b = change(&second, &of_second, theirs.0);
                    // Each of the two goes first every other round.
                    let (a, b) = if round % 2 == 0 {
                        tokio::join!(a, b)
                    } else {
                        let (b, a) = tokio::join!(b, a);
                        (a, b)
                    };
                    let what = format!("[{name}] {mine:?} {theirs:?} round {round}");
                    for reply in [a, b] {
                        assert!(
                            matches!(reply.status, 200..=299 | 401 | 403 | 404 | 409),
                            "{what}: {} {}",
                            reply.status,
                            reply.text
                        );
                    }
                    assert!(count(&ts, LEFT).await >= 1, "{what}");
                }
            }
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_cannot_outrun_a_delete() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        ts.user("olga", "operator").await;
        let id = id_of("olga");
        let hash = text_of(&ts, "password_hash", "olga").await;
        for round in 0..50 {
            execute(
                &ts,
                "DELETE FROM sessions WHERE user_id = 'user-olga'; \
                 DELETE FROM admin_users WHERE username = 'olga'; \
                 INSERT INTO admin_users (id, username, password_hash, role, created_at, \
                 joined_at) SELECT 'user-olga', 'olga', password_hash, 'operator', 1, 1 \
                 FROM admin_users WHERE username = 'admin'",
            )
            .await;
            let sign_in = lodestore_server::auth::insert_session(ts.state(), &id, &hash);
            let delete = change(&admin, &id, Change::Delete);
            // Each of the two goes first every other round.
            let (cookie, reply) = if round % 2 == 0 {
                tokio::join!(sign_in, delete)
            } else {
                let (reply, cookie) = tokio::join!(delete, sign_in);
                (cookie, reply)
            };
            assert_eq!(reply.status, 204, "[{name}] round {round}: {}", reply.text);
            assert_eq!(sessions_of(&ts, &id).await, 0, "[{name}] round {round}");
            // Whatever cookie the sign-in got is one of no session.
            cookie.unwrap_or_else(|e| panic!("[{name}] round {round}: {e:?}"));
        }
        ts.stop().await;
    }
}

const CAPS: [&str; 6] = [
    "restore_v1",
    "restore_roots_v1",
    "guest_restore_ct_v1",
    "source:proxmox-ct",
    "db_restore_v1",
    "pg_pitr_v1",
];

/// One host that takes every kind of restore, with a snapshot for each.
struct Stand {
    pg: Pg,
    /// Each kind: its name, the route and the request.
    kinds: Vec<(&'static str, &'static str, Value)>,
}

async fn stand(backend: &Backend) -> Stand {
    let mut pg = Pg::start(backend).await;
    let (ts, repo, host) = (&pg.ts, pg.repo.clone(), pg.host.id.clone());
    set_capabilities(ts, &pg.host, &json!(CAPS).to_string()).await;
    let server = server(
        DatabaseKind::Postgres,
        (&SYSID.to_string(), 5432, "16.4"),
        false,
        &["app"],
    );
    let facts = SourceFacts {
        proxmox: Some(replace_facts(target(SAME_UID))),
        databases: vec![server],
        db_in_place_allowed: true,
        ..Default::default()
    };
    lodestore_server::sources::record(ts.state(), &host, &facts, &mut None, now_ms())
        .await
        .unwrap();
    sqlx::query("UPDATE agents SET facts_json = $1 WHERE id = $2")
        .bind(json!({ "restore": { "pitr_roots": ["/var/lib/lodestore-pitr"] } }).to_string())
        .bind(&host)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();

    let disk = ts.dir.path().join("disk.raw");
    std::fs::write(&disk, vec![0x5a; 8192]).unwrap();
    let image = write_image_snapshot(ts, &disk, "db1").await;
    lodestore_server::catalog::sync_repository(ts.state(), &repo)
        .await
        .unwrap();
    let files = files_snapshot(ts, &repo).await;
    execute(
        ts,
        &format!(
            "UPDATE snapshots SET verified_at = 1, verified_by = 'owner' WHERE id = '{files}'"
        ),
    )
    .await;
    let config = format!("{CONFIG}meta: uid={SAME_UID}\n");
    let ct = write_ct(ts, &repo, &pg.host, 200, &config, None).await;
    let dumped = ("postgres", pg_backup(SYSID, 16384));
    let db = db_snapshot(ts, &repo, &pg.host, dumped).await;
    cluster_base(&pg, 3, 1).await;
    pg.wal(1, &[3, 4, 5], &[(start_in(3), start_in(3) + 0x200)])
        .await;

    let file = |snapshot: &str, in_place: bool, owners: bool, conflict: &str| {
        json!({
            "snapshot_id": snapshot,
            "items": ["Lw"],
            "target_host_id": host,
            "destination": if in_place { "/" } else { "/srv/out" },
            "in_place": in_place,
            "conflict": conflict,
            "restore_owners": owners,
        })
    };
    let guest = |vmid: &str, id: u32| {
        let mut body = json!({ "snapshot_id": ct, "target_host_id": host, "storage": "local-lvm" });
        body[vmid] = json!(id);
        body
    };
    let database = |mode: &str, extra: (&str, Value)| {
        let mut body = json!({
            "snapshot_id": db,
            "target_host_id": host,
            "server_id": SYSID.to_string(),
            "mode": mode,
        });
        body[extra.0] = extra.1;
        body
    };
    let pitr =
        json!({ "host_id": host, "sysid": SYSID.to_string(), "target": { "kind": "latest" } });
    let (files_url, guest_url) = ("/api/v1/restores", "/api/v1/restores/guest");
    let db_url = "/api/v1/restores/database";
    let kinds = vec![
        (
            "files",
            files_url,
            file(&files, false, false, "skip_existing"),
        ),
        (
            "in place",
            files_url,
            file(&files, true, false, "skip_existing"),
        ),
        (
            "owners",
            files_url,
            file(&files, false, true, "skip_existing"),
        ),
        (
            "overwrite",
            files_url,
            file(&files, false, false, "overwrite_changed"),
        ),
        (
            "image",
            files_url,
            file(&image, false, false, "overwrite_changed"),
        ),
        ("new guest", guest_url, guest("vmid", 105)),
        ("replace guest", guest_url, guest("replace_vmid", 200)),
        (
            "new database",
            db_url,
            database("new", ("name", json!("app_new"))),
        ),
        (
            "replace database",
            db_url,
            database("replace", ("expected_oid", json!(16384))),
        ),
        ("point in time", "/api/v1/restores/postgres-pitr", pitr),
    ];
    Stand { pg, kinds }
}

async fn queue(api: &Api, (name, url, body): &(&str, &str, Value)) -> String {
    let reply = post(api, url, body.clone()).await;
    assert_eq!(reply.status, 201, "{name}: {}", reply.text);
    reply.json()["job_id"].as_str().unwrap().to_string()
}

/// The state of a job and why it ended.
async fn job_state(ts: &TestServer, id: &str) -> (String, Option<String>) {
    let row = sqlx::query("SELECT state, error_code, finished_at FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    let code: Option<String> = row.get("error_code");
    let finished: Option<i64> = row.get("finished_at");
    let state: String = row.get("state");
    assert_eq!(
        finished.is_some(),
        state != "queued" && code.is_some(),
        "{id} {state}"
    );
    (state, code)
}

async fn record_of(ts: &TestServer, id: &str) -> RestoreRecord {
    let json: String = sqlx::query("SELECT restore_json FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("restore_json");
    serde_json::from_str(&json).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_restores_end_with_the_right_of_their_author() {
    // What each role keeps, written by hand from what the handlers ask for.
    const OPERATOR_KEEPS: [&str; 4] = ["files", "new guest", "new database", "point in time"];
    let changes: [(Change, &[&str]); 4] = [
        (Change::Role("operator"), &OPERATOR_KEEPS),
        (Change::Role("viewer"), &[]),
        (Change::Disable, &[]),
        (Change::Delete, &[]),
    ];
    for backend in backends() {
        let name = backend.name();
        let Stand { pg, kinds } = stand(&backend).await;
        let ts = &pg.ts;
        let admin = ts.api().await;
        common::seed_agent(ts, &pg.repo, "busy", "[]").await;
        common::seed_backup_job(ts, "busy", 1, 60).await;
        let lost = Some("author_lost_access".to_string());

        for (what, keeps) in changes {
            execute(
                ts,
                "DELETE FROM jobs WHERE kind = 'restore'; \
                 DELETE FROM sessions WHERE user_id = 'user-boss'; \
                 DELETE FROM admin_users WHERE username = 'boss'",
            )
            .await;
            let boss = ts.user("boss", "admin").await;
            let token = create_token(&boss, &["restore:in-place"]).await;
            let other = queue(&admin, &kinds[1]).await;
            let started = queue(&boss, &kinds[1]).await;
            execute(
                ts,
                &format!("UPDATE jobs SET state = 'running' WHERE id = '{started}'"),
            )
            .await;
            let mut queued = Vec::new();
            for kind in &kinds {
                queued.push((kind.0, queue(&boss, kind).await));
            }
            let url = format!("{}{}", ts.rest_url(), kinds[1].1);
            let request = common::bearer_client(&token).post(url).json(&kinds[1].2);
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 201, "[{name}] by token");
            let by_token: Value = response.json().await.unwrap();
            let by_token = by_token["job_id"].as_str().unwrap().to_string();

            // Revoking a token takes nothing from its owner.
            execute(ts, "UPDATE api_tokens SET revoked_at = 1").await;
            changed(&admin, "user-boss", what).await;

            for (kind, id) in queued.iter().chain([&("by token", by_token)]) {
                let expected = if keeps.contains(kind) {
                    ("queued".to_string(), None)
                } else {
                    ("cancelled".to_string(), lost.clone())
                };
                assert_eq!(
                    job_state(ts, id).await,
                    expected,
                    "[{name}] {what:?} {kind}"
                );
            }
            assert_eq!(job_state(ts, &other).await.0, "queued", "[{name}] {what:?}");
            assert_eq!(
                job_state(ts, &started).await.0,
                "running",
                "[{name}] {what:?}"
            );
            assert_eq!(
                job_state(ts, "busy").await.0,
                "running",
                "[{name}] {what:?}"
            );
            if what == Change::Disable {
                changed(&admin, "user-boss", Change::Enable).await;
                let cancelled = job_state(ts, &queued[0].1).await.0;
                assert_eq!(cancelled, "cancelled", "[{name}] enabled again");
            }
        }
        pg.ts.stop().await;
    }
}

/// `allowed_to` and the handlers say the same about every role and kind of restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_is_kept_exactly_by_a_role_that_could_start_it() {
    for backend in backends() {
        let name = backend.name();
        let Stand { pg, kinds } = stand(&backend).await;
        let ts = &pg.ts;
        let admin = ts.api().await;
        let boss = ts.user("boss", "admin").await;
        for kind in &kinds {
            let record = record_of(ts, &queue(&admin, kind).await).await;
            for role in [UserRole::Viewer, UserRole::Operator, UserRole::Admin] {
                ts.set_role("boss", role.as_str()).await;
                let reply = post(&boss, kind.1, kind.2.clone()).await;
                let what = format!("[{name}] {} {role:?}: {}", kind.0, reply.text);
                assert!(matches!(reply.status, 201 | 403), "{what}");
                assert_eq!(reply.status == 201, record.allowed_to(role), "{what}");
            }
        }
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_takes_no_right_cancels_nothing() {
    for backend in backends() {
        let name = backend.name();
        let Stand { pg, kinds } = stand(&backend).await;
        let ts = &pg.ts;
        let admin = ts.api().await;
        let boss = ts.user("boss", "admin").await;
        let mut queued = Vec::new();
        for kind in &kinds {
            queued.push(queue(&boss, kind).await);
        }
        changed(&admin, "user-boss", Change::Role("admin")).await;
        assert_eq!(reset(&admin, "user-boss").await.status, 200, "[{name}]");
        // A promotion: the operator's jobs stay.
        ts.user("olga", "operator").await;
        let olga = Api::login(&ts.rest_url(), "olga", ADMIN_PASSWORD).await;
        queued.push(queue(&olga, &kinds[0]).await);
        changed(&admin, "user-olga", Change::Role("admin")).await;
        for id in &queued {
            assert_eq!(job_state(ts, id).await.0, "queued", "[{name}]");
        }
        pg.ts.stop().await;
    }
}

/// The access of the author changes in the moment the restore is claimed, after the first
/// checks. An operator's restore needs an agent that checks restore folders; an administrator's
/// does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_claimed_while_its_author_loses_access_is_not_sent() {
    let old_agent: &[&str] = &["restore_v1"];
    for (change, caps, kind, state, code) in [
        (
            "disabled_at = 1",
            &CAPS[..],
            1,
            "cancelled",
            "author_lost_access",
        ),
        (
            "role = 'operator'",
            old_agent,
            0,
            "failed",
            "restore_agent_outdated",
        ),
    ] {
        for backend in backends() {
            let name = backend.name();
            let Stand { pg, kinds } = stand(&backend).await;
            let ts = &pg.ts;
            let gone = ts.user("gone", "admin").await;
            let lost = queue(&gone, &kinds[kind]).await;
            let sent = queue(&ts.api().await, &kinds[kind]).await;
            let disable = format!("UPDATE admin_users SET {change} WHERE username = 'gone';");
            let when = "AFTER UPDATE ON jobs FOR EACH ROW WHEN (NEW.state = 'assigned')";
            let trigger = match backend {
                Backend::Sqlite => format!("CREATE TRIGGER claimed {when} BEGIN {disable} END"),
                _ => format!(
                    "CREATE FUNCTION claimed() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN {disable} RETURN NULL; END $$; \
                 CREATE TRIGGER claimed {when} EXECUTE FUNCTION claimed()"
                ),
            };
            execute(ts, &trigger).await;

            let mut agent = Fake::connect_with(ts, &pg.host, caps).await;
            assert_eq!(
                agent.recv(assigned_restore).await.0,
                sent,
                "[{name}] {change}"
            );
            let ended = (state.to_string(), Some(code.to_string()));
            assert_eq!(job_state(ts, &lost).await, ended, "[{name}] {change}");
            drop(agent);
            pg.ts.stop().await;
        }
    }
}

/// A restore that a disable or demotion missed does not start once the right is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_right_that_returns_revives_no_restore() {
    for backend in backends() {
        let name = backend.name();
        let Stand { pg, kinds } = stand(&backend).await;
        let ts = &pg.ts;
        let admin = ts.api().await;
        for (user, missed, back) in [
            ("off", "disabled_at = 1", Change::Enable),
            ("less", "role = 'operator'", Change::Role("admin")),
        ] {
            let api = ts.user(user, "admin").await;
            let kept = queue(&api, &kinds[0]).await;
            let lost = queue(&api, &kinds[1]).await;
            // Behind the API's back, as when the cancellation after the commit fails.
            execute(
                ts,
                &format!("UPDATE admin_users SET {missed} WHERE username = '{user}'"),
            )
            .await;
            // Handed to an agent that never answered; it would go back to the queue.
            let assigned = queue(&admin, &kinds[1]).await;
            let mut record = serde_json::to_value(record_of(ts, &assigned).await).unwrap();
            record["started_by_id"] = json!(id_of(user));
            execute(
                ts,
                &format!(
                    "UPDATE jobs SET state = 'assigned', assigned_at = 1, restore_json = '{record}' \
                     WHERE id = '{assigned}'"
                ),
            )
            .await;
            changed(&admin, &id_of(user), back).await;
            assert_eq!(job_state(ts, &lost).await.0, "cancelled", "[{name}] {user}");
            let requested = format!("jobs WHERE id = '{assigned}' AND cancel_requested = 1");
            assert_eq!(count(ts, &requested).await, 1, "[{name}] {user}");
            execute(ts, &format!("DELETE FROM jobs WHERE id = '{assigned}'")).await;
            let expected = if user == "off" { "cancelled" } else { "queued" };
            assert_eq!(job_state(ts, &kept).await.0, expected, "[{name}] {user}");
        }
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_is_sent_only_while_its_author_may_start_it() {
    for backend in backends() {
        let name = backend.name();
        let Stand { pg, kinds } = stand(&backend).await;
        let ts = &pg.ts;
        let admin = ts.api().await;
        let gone = ts.user("gone", "admin").await;
        let less = ts.user("less", "admin").await;
        let disabled = queue(&gone, &kinds[0]).await;
        let demoted = queue(&less, &kinds[1]).await;
        let old = queue(&gone, &kinds[0]).await;
        // Changed behind the API's back, so nothing was cancelled.
        execute(
            ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE username = 'gone'; \
             UPDATE admin_users SET role = 'operator' WHERE username = 'less'",
        )
        .await;
        // Queued by a version that did not record the author's id.
        let mut record = serde_json::to_value(record_of(ts, &old).await).unwrap();
        record.as_object_mut().unwrap().remove("started_by_id");
        sqlx::query("UPDATE jobs SET restore_json = $1 WHERE id = $2")
            .bind(record.to_string())
            .bind(&old)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        let mut agent = Fake::connect_with(ts, &pg.host, &CAPS).await;
        assert_eq!(agent.recv(assigned_restore).await.0, old, "[{name}]");
        for id in [&disabled, &demoted] {
            let cancelled = (
                "cancelled".to_string(),
                Some("author_lost_access".to_string()),
            );
            assert_eq!(job_state(ts, id).await, cancelled, "[{name}]");
        }
        drop(agent);

        // An agent that writes anywhere takes a restore only from who may overwrite.
        execute(ts, "DELETE FROM jobs WHERE kind = 'restore'").await;
        ts.user("op", "operator").await;
        let op = Api::login(&ts.rest_url(), "op", ADMIN_PASSWORD).await;
        let by_operator = queue(&op, &kinds[0]).await;
        let by_admin = queue(&admin, &kinds[0]).await;
        let mut agent = Fake::connect_with(ts, &pg.host, &["restore_v1"]).await;
        assert_eq!(agent.recv(assigned_restore).await.0, by_admin, "[{name}]");
        let row = sqlx::query("SELECT state, error_code, error_message FROM jobs WHERE id = $1")
            .bind(&by_operator)
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("state"), "failed", "[{name}]");
        assert_eq!(
            row.get::<String, _>("error_code"),
            "restore_agent_outdated",
            "[{name}]"
        );
        let message: String = row.get("error_message");
        assert!(
            message.ends_with("Only an administrator can restore to an agent this old."),
            "[{name}] {message}"
        );
        drop(agent);
        pg.ts.stop().await;
    }
}
