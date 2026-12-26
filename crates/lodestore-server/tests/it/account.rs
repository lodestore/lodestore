use crate::common;

use std::time::Duration;

use common::{ADMIN_PASSWORD, Api, TestServer, backends, bearer_client};
use serde_json::{Value, json};
use sqlx::Row;

const NEW_PASSWORD: &str = "a brand new passphrase";

fn account_url(ts: &TestServer, tail: &str) -> String {
    format!("{}/api/v1/account{tail}", ts.rest_url())
}

async fn put_account(ts: &TestServer, api: &Api, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .put(account_url(ts, ""))
        .header("cookie", api.cookie())
        .header("x-csrf-token", &api.csrf)
        .json(body)
        .send()
        .await
        .unwrap()
}

async fn change_password(
    ts: &TestServer,
    api: &Api,
    current: &str,
    new: &str,
) -> reqwest::Response {
    reqwest::Client::new()
        .post(account_url(ts, "/password"))
        .header("cookie", api.cookie())
        .header("x-csrf-token", &api.csrf)
        .json(&json!({ "current_password": current, "new_password": new }))
        .send()
        .await
        .unwrap()
}

async fn session_status(api: &Api) -> u16 {
    api.get("/api/v1/auth/session").await.status().as_u16()
}

/// The session a password change answers with.
async fn renewed(ts: &TestServer, response: reqwest::Response) -> Api {
    let set_cookie = response.headers()["set-cookie"].to_str().unwrap();
    let cookie = set_cookie.split(';').next().unwrap();
    Api::with_cookie(&ts.rest_url(), cookie).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_email_roundtrip() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        let shown: Value = api.get("/api/v1/account").await.json().await.unwrap();
        assert_eq!(shown, json!({ "username": "admin", "email": null }));

        let saved = put_account(&ts, &api, &json!({ "email": " ops@example.com " })).await;
        assert_eq!(saved.status(), 200, "[{}]", backend.name());
        let saved: Value = saved.json().await.unwrap();
        assert_eq!(saved["email"], "ops@example.com");
        let shown: Value = api.get("/api/v1/account").await.json().await.unwrap();
        assert_eq!(shown["email"], "ops@example.com");
        assert_eq!(
            lodestore_server::auth::account::admin_email(ts.state())
                .await
                .unwrap()
                .as_deref(),
            Some("ops@example.com")
        );

        for cleared in [json!({ "email": null }), json!({ "email": "" })] {
            put_account(&ts, &api, &json!({ "email": "ops@example.com" })).await;
            let response = put_account(&ts, &api, &cleared).await;
            assert_eq!(response.status(), 200);
            let body: Value = response.json().await.unwrap();
            assert!(body["email"].is_null(), "{body}");
        }
        assert_eq!(
            lodestore_server::auth::account::admin_email(ts.state())
                .await
                .unwrap(),
            None
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_email_invalid() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        put_account(&ts, &api, &json!({ "email": "ops@example.com" })).await;

        let response = put_account(&ts, &api, &json!({ "email": "nope" })).await;
        assert_eq!(response.status(), 422, "[{}]", backend.name());
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["errors"][0]["path"], "email");
        assert_eq!(
            body["errors"][0]["message"],
            "Enter an address such as admin@example.com."
        );
        let shown: Value = api.get("/api/v1/account").await.json().await.unwrap();
        assert_eq!(shown["email"], "ops@example.com");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_wrong_password_keeps_session() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        let response = change_password(&ts, &api, "not the password", NEW_PASSWORD).await;
        assert_eq!(response.status(), 422, "[{}]", backend.name());
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "wrong_password");
        assert_eq!(body["message"], "Current password is wrong.");
        assert_eq!(session_status(&api).await, 200);
        Api::login(&ts.rest_url(), "admin", ADMIN_PASSWORD).await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_weak_password() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        let response = change_password(&ts, &api, ADMIN_PASSWORD, "short").await;
        assert_eq!(response.status(), 422, "[{}]", backend.name());
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "weak_password");
        assert_eq!(session_status(&api).await, 200);
        Api::login(&ts.rest_url(), "admin", ADMIN_PASSWORD).await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_password_rate_limited() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        let second = ts.api().await;
        for _ in 0..4 {
            let wrong = change_password(&ts, &api, "guess", NEW_PASSWORD).await;
            assert_eq!(wrong.status(), 422, "[{}]", backend.name());
        }
        let wrong = change_password(&ts, &second, "guess", NEW_PASSWORD).await;
        assert_eq!(wrong.status(), 422, "[{}]", backend.name());
        let limited = change_password(&ts, &second, "guess", NEW_PASSWORD).await;
        assert_eq!(limited.status(), 429, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_password_signs_out_other_sessions() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let first = ts.api().await;
        let second = Api::login(&ts.rest_url(), "admin", ADMIN_PASSWORD).await;
        assert_eq!(session_status(&second).await, 200);

        let response = change_password(&ts, &first, ADMIN_PASSWORD, NEW_PASSWORD).await;
        assert_eq!(response.status(), 204, "[{}]", backend.name());
        let current = renewed(&ts, response).await;
        assert_eq!(session_status(&current).await, 200);
        assert_eq!(session_status(&first).await, 401);
        assert_eq!(session_status(&second).await, 401);

        let client = reqwest::Client::new();
        let login = |password: &'static str| {
            let url = format!("{}/api/v1/auth/login", ts.rest_url());
            let client = client.clone();
            async move {
                client
                    .post(url)
                    .json(&json!({ "username": "admin", "password": password }))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        };
        assert_eq!(login(NEW_PASSWORD).await, 204);
        assert_eq!(login(ADMIN_PASSWORD).await, 401);
        let left: i64 = sqlx::query("SELECT COUNT(*) AS n FROM sessions")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(left, 2);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_session_only() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let token = ts
            .issue_token(&["policies:write", "jobs:run", "jobs:read"])
            .await;
        let client = bearer_client(&token);

        for request in [
            client.get(account_url(&ts, "")),
            client
                .put(account_url(&ts, ""))
                .json(&json!({ "email": "ops@example.com" })),
            client
                .post(account_url(&ts, "/password"))
                .json(&json!({ "current_password": ADMIN_PASSWORD, "new_password": NEW_PASSWORD })),
        ] {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 403, "[{}]", backend.name());
            let refused: Value = response.json().await.unwrap();
            assert_eq!(refused["code"], "forbidden");
            assert_eq!(
                refused["message"],
                "An API token cannot be used here. Sign in to do this."
            );
        }
        let anonymous = reqwest::get(account_url(&ts, "")).await.unwrap();
        assert_eq!(anonymous.status(), 401, "[{}]", backend.name());
        let still_the_old_one = reqwest::Client::new()
            .post(format!("{}/api/v1/auth/login", ts.rest_url()))
            .json(&json!({ "username": "admin", "password": ADMIN_PASSWORD }))
            .send()
            .await
            .unwrap();
        assert_eq!(still_the_old_one.status(), 204, "[{}]", backend.name());
        assert_eq!(
            lodestore_server::auth::account::admin_email(ts.state())
                .await
                .unwrap(),
            None
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_password_change_beats_pending_sign_in() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let pool = &ts.state().db.pool;
        let hash_of = || async {
            let row = sqlx::query("SELECT id, password_hash FROM admin_users")
                .fetch_one(pool)
                .await
                .unwrap();
            (
                row.get::<String, _>("id"),
                row.get::<String, _>("password_hash"),
            )
        };
        let sessions = || async {
            sqlx::query("SELECT COUNT(*) AS n FROM sessions")
                .fetch_one(pool)
                .await
                .unwrap()
                .get::<i64, _>("n")
        };
        let (id, old_hash) = hash_of().await;

        let response = change_password(&ts, &api, ADMIN_PASSWORD, NEW_PASSWORD).await;
        assert_eq!(response.status(), 204, "[{}]", backend.name());
        let before = sessions().await;

        let stale = lodestore_server::auth::insert_session(ts.state(), &id, &old_hash)
            .await
            .unwrap();
        assert!(stale.is_none(), "[{}]", backend.name());
        assert_eq!(sessions().await, before, "[{}]", backend.name());

        let (_, new_hash) = hash_of().await;
        let fresh = lodestore_server::auth::insert_session(ts.state(), &id, &new_hash)
            .await
            .unwrap();
        assert!(fresh.is_some(), "[{}]", backend.name());
        assert_eq!(sessions().await, before + 1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_rejects_new_password_over_1024_bytes() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        for new in ["a".repeat(1025), "ж".repeat(513)] {
            let response = change_password(&ts, &api, ADMIN_PASSWORD, &new).await;
            assert_eq!(response.status(), 422, "[{name}]");
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["code"], "weak_password");
            assert_eq!(body["message"], "At most 1024 bytes.");
        }

        let response = change_password(&ts, &api, &"a".repeat(4097), NEW_PASSWORD).await;
        assert_eq!(response.status(), 422, "[{name}]");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "wrong_password");

        let ok = change_password(&ts, &api, ADMIN_PASSWORD, &"a".repeat(1024)).await;
        assert_eq!(ok.status(), 204, "[{name}]");
        ts.stop().await;
    }
}

async fn change_password_with(
    ts: &TestServer,
    api: &Api,
    current: &str,
    revoke_tokens: Option<bool>,
) -> reqwest::Response {
    let mut body = json!({ "current_password": current, "new_password": NEW_PASSWORD });
    if let Some(revoke) = revoke_tokens {
        body["revoke_tokens"] = json!(revoke);
    }
    reqwest::Client::new()
        .post(account_url(ts, "/password"))
        .header("cookie", api.cookie())
        .header("x-csrf-token", &api.csrf)
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn hosts_status(client: &reqwest::Client, ts: &TestServer) -> u16 {
    client
        .get(format!("{}/api/v1/hosts", ts.rest_url()))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn live_join_tokens(ts: &TestServer) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM join_tokens WHERE used_at IS NULL AND expires_at > $1")
        .bind(lodestore_server::db::now_ms())
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_revokes_tokens_when_asked() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let other = ts.api().await;
        let first = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        let second = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        let repo = ts.create_local_repository("main").await;
        api.join_token(&repo, json!([])).await;
        assert_eq!(live_join_tokens(&ts).await, 1, "[{name}]");
        assert_eq!(hosts_status(&first, &ts).await, 200);

        let wrong = change_password_with(&ts, &api, "not the password", Some(true)).await;
        assert_eq!(wrong.status(), 422, "[{name}]");
        assert_eq!(hosts_status(&first, &ts).await, 200, "[{name}]");
        assert_eq!(live_join_tokens(&ts).await, 1, "[{name}]");

        let ok = change_password_with(&ts, &api, ADMIN_PASSWORD, Some(true)).await;
        assert_eq!(ok.status(), 204, "[{name}]");
        assert_eq!(hosts_status(&first, &ts).await, 401, "[{name}]");
        assert_eq!(hosts_status(&second, &ts).await, 401, "[{name}]");
        assert_eq!(live_join_tokens(&ts).await, 0, "[{name}]");
        assert_eq!(session_status(&other).await, 401, "[{name}]");
        let api = renewed(&ts, ok).await;
        assert_eq!(session_status(&api).await, 200, "[{name}]");
        let created = api
            .post(
                "/api/v1/tokens",
                &json!({ "name": "n", "scopes": ["hosts:read"], "expires_in_days": null }),
            )
            .await;
        assert_eq!(created.status(), 201, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_keeps_tokens_by_default() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let other = ts.api().await;
        let token = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        let repo = ts.create_local_repository("main").await;
        api.join_token(&repo, json!([])).await;

        let ok = change_password_with(&ts, &api, ADMIN_PASSWORD, None).await;
        assert_eq!(ok.status(), 204, "[{name}]");
        assert_eq!(hosts_status(&token, &ts).await, 200, "[{name}]");
        assert_eq!(live_join_tokens(&ts).await, 1, "[{name}]");
        let api = renewed(&ts, ok).await;
        let again = change_password_with(&ts, &api, NEW_PASSWORD, Some(false)).await;
        assert_eq!(again.status(), 204, "[{name}]");
        assert_eq!(hosts_status(&token, &ts).await, 200, "[{name}]");
        assert_eq!(live_join_tokens(&ts).await, 1, "[{name}]");
        assert_eq!(session_status(&other).await, 401, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_wrong_current_passwords_end_the_session() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for attempt in 1..=5 {
            let wrong = change_password(&ts, &api, "not the password", NEW_PASSWORD).await;
            assert_eq!(wrong.status(), 422, "attempt {attempt} [{name}]");
        }
        assert_eq!(session_status(&api).await, 401, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_correct_current_password_resets_the_failure_count() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for _ in 0..3 {
            let wrong = change_password(&ts, &api, "not the password", NEW_PASSWORD).await;
            assert_eq!(wrong.status(), 422, "[{name}]");
        }
        let changed = change_password(&ts, &api, ADMIN_PASSWORD, NEW_PASSWORD).await;
        assert_eq!(changed.status(), 204, "[{name}]");
        let api = renewed(&ts, changed).await;
        for _ in 0..2 {
            let wrong = change_password(&ts, &api, "not the password", ADMIN_PASSWORD).await;
            assert_eq!(wrong.status(), 422, "[{name}]");
        }
        assert_eq!(session_status(&api).await, 200, "[{name}]");
        ts.stop().await;
    }
}

async fn run_sql(ts: &TestServer, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn count(ts: &TestServer, sql: &str) -> i64 {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("n")
}

async fn hash_of_admin(ts: &TestServer) -> String {
    sqlx::query("SELECT password_hash FROM admin_users WHERE username = 'admin'")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("password_hash")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_spares_the_tokens_of_others() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let admin = ts.api().await;
        let operator = ts.user("olga", "operator").await;
        let repo = ts.create_local_repository("main").await;
        admin.join_token(&repo, json!([])).await;
        admin.join_token(&repo, json!([])).await;
        // An operator cannot create a join token; one was made before a demotion.
        run_sql(
            &ts,
            "UPDATE join_tokens SET owner_user_id = 'user-olga' \
             WHERE id = (SELECT MIN(id) FROM join_tokens)",
        )
        .await;
        let of_admin = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        let created = operator
            .post(
                "/api/v1/tokens",
                &json!({ "name": "ci", "scopes": ["hosts:read"], "expires_in_days": null }),
            )
            .await;
        assert_eq!(created.status(), 201, "[{name}]");
        let created: Value = created.json().await.unwrap();
        let of_operator = bearer_client(created["token"].as_str().unwrap());

        let ok = change_password_with(&ts, &operator, ADMIN_PASSWORD, Some(true)).await;
        assert_eq!(ok.status(), 204, "[{name}]");
        assert_eq!(hosts_status(&of_operator, &ts).await, 401, "[{name}]");
        assert_eq!(hosts_status(&of_admin, &ts).await, 200, "[{name}]");
        assert_eq!(live_join_tokens(&ts).await, 1, "[{name}]");
        let of_olga = "SELECT COUNT(*) AS n FROM join_tokens \
             WHERE owner_user_id = 'user-olga' AND expires_at > created_at + 60000";
        assert_eq!(count(&ts, of_olga).await, 0, "[{name}]");
        assert_eq!(session_status(&admin).await, 200, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_replaces_the_session() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        run_sql(&ts, "UPDATE admin_users SET last_sign_in_at = 1").await;
        run_sql(&ts, "UPDATE sessions SET authenticated_at = 1").await;

        for (current, new) in [
            ("not the password", NEW_PASSWORD),
            (ADMIN_PASSWORD, "short"),
        ] {
            let refused = change_password(&ts, &api, current, new).await;
            assert_eq!(refused.status(), 422, "[{name}]");
            assert!(refused.headers().get("set-cookie").is_none(), "[{name}]");
        }
        assert_eq!(session_status(&api).await, 200, "[{name}]");

        let ok = change_password(&ts, &api, ADMIN_PASSWORD, NEW_PASSWORD).await;
        assert_eq!(ok.status(), 204, "[{name}]");
        let new = renewed(&ts, ok).await;

        let token = json!({ "name": "ci", "scopes": ["hosts:read"], "expires_in_days": null });
        let join = json!({ "repository_id": repo, "labels": [] });
        assert_eq!(session_status(&api).await, 401, "[{name}]");
        assert_eq!(api.post("/api/v1/tokens", &token).await.status(), 401);
        assert_eq!(api.post("/api/v1/join-tokens", &join).await.status(), 401);

        assert_ne!(new.cookie(), api.cookie(), "[{name}]");
        assert_ne!(new.csrf, api.csrf, "[{name}]");
        assert_eq!(new.post("/api/v1/tokens", &token).await.status(), 201);
        let sessions = "SELECT COUNT(*) AS n FROM sessions";
        assert_eq!(count(&ts, sessions).await, 1, "[{name}]");
        let own = "SELECT COUNT(*) AS n FROM sessions WHERE demo = 0";
        assert_eq!(count(&ts, own).await, 1, "[{name}]");
        let signed_in = "SELECT last_sign_in_at AS n FROM admin_users";
        assert_eq!(count(&ts, signed_in).await, 1, "[{name}] not a sign-in");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_does_not_undo_a_reset() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        // With every Argon2 slot taken the handler has read the hash and waits.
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
        let reset = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            run_sql(&ts, "UPDATE admin_users SET password_hash = ''").await;
            for (release, _) in &held {
                release.send(()).unwrap();
            }
        };
        let (response, ()) = tokio::join!(
            change_password(&ts, &api, ADMIN_PASSWORD, NEW_PASSWORD),
            reset
        );
        assert_eq!(response.status(), 422, "[{name}]");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "wrong_password", "[{name}]");
        assert_eq!(hash_of_admin(&ts).await, "", "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_withdraws_the_links_it_created() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let _boss = ts.user("boss", "admin").await;
        let admin_id: String = sqlx::query("SELECT id FROM admin_users WHERE username = 'admin'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("id");
        for (invited, by) in [("mine", admin_id.as_str()), ("theirs", "user-boss")] {
            sqlx::query(
                "INSERT INTO admin_users (id, username, password_hash, role, created_at, \
                 link_hash, link_expires_at, link_created_by) VALUES ($1, $1, '', 'viewer', 1, \
                 $2, $3, $4)",
            )
            .bind(invited)
            .bind(invited.as_bytes().to_vec())
            .bind(i64::MAX)
            .bind(by)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        }

        let ok = change_password_with(&ts, &api, ADMIN_PASSWORD, Some(false)).await;
        assert_eq!(ok.status(), 204, "[{name}]");
        let linked = |user: &str| {
            format!(
                "SELECT COUNT(*) AS n FROM admin_users WHERE username = '{user}' AND \
                 (link_hash IS NOT NULL OR link_expires_at IS NOT NULL \
                 OR link_created_by IS NOT NULL)"
            )
        };
        assert_eq!(count(&ts, &linked("mine")).await, 0, "[{name}]");
        assert_eq!(count(&ts, &linked("theirs")).await, 1, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_password_waits_for_the_users_lock() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;

        let response = ts
            .while_users_are_locked(
                change_password(&ts, &api, ADMIN_PASSWORD, NEW_PASSWORD),
                "UPDATE admin_users SET password_hash = ''",
            )
            .await;
        assert_eq!(response.status(), 422, "[{name}]");
        assert!(response.headers().get("set-cookie").is_none(), "[{name}]");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "wrong_password", "[{name}]");
        assert_eq!(hash_of_admin(&ts).await, "", "[{name}]");
        let sessions = "SELECT COUNT(*) AS n FROM sessions";
        assert_eq!(count(&ts, sessions).await, 1, "[{name}] no new session");
        ts.stop().await;
    }
}
