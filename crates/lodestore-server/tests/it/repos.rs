use crate::common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::agent_options_differential::serve_refusals;
use common::{Api, Backend, TestServer, backends, wait_until};
use lodestore_agent::{EnrollArgs, NetOptions};
use lodestore_format::keys::{MasterKey, WriteKeys};
use lodestore_format::repo::Repository;
use lodestore_format::store::{BlobStore, LocalFsStore};
use lodestore_server::repos::db::{
    NewRepository, RepoExtras, RepoLocation, create_repository_ext, server_access,
};
use lodestore_testkit::fault_proxy::{FaultAction, FaultPlan, FaultProxy, FaultRule};
use lodestore_testkit::misdirect::Misdirect;
use serde_json::{Value, json};
use sqlx::Row;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse battery";

async fn body(response: reqwest::Response) -> Value {
    response.json().await.expect("a JSON body")
}

fn local_draft(root: &std::path::Path, name: &str) -> Value {
    json!({
        "name": name,
        "location": { "backend": "local", "options": { "path": root.display().to_string() } },
        "accept_weaker_guarantee": true,
    })
}

fn last_group(recovery_key: &str) -> String {
    recovery_key.rsplit('-').next().unwrap().to_string()
}

fn other_group(group: &str) -> &'static str {
    if group.eq_ignore_ascii_case("AAAA") {
        "BBBB"
    } else {
        "AAAA"
    }
}

async fn age_session(ts: &TestServer) {
    sqlx::query("UPDATE sessions SET authenticated_at = $1")
        .bind(lodestore_server::db::now_ms() - 16 * 60_000)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

struct Created {
    id: String,
    root: PathBuf,
    recovery_key: String,
}

async fn create_local(ts: &TestServer, api: &Api, name: &str) -> Created {
    let root = ts.local_repo_root(name);
    let draft = local_draft(&root, name);
    let started = api.post("/api/v1/repositories/wizard", &draft).await;
    assert_eq!(started.status(), 201);
    let started = body(started).await;
    let recovery_key = started["recovery_key"].as_str().unwrap().to_string();
    let committed = api
        .post(
            &format!(
                "/api/v1/repositories/wizard/{}/commit",
                started["wizard_id"].as_str().unwrap()
            ),
            &json!({ "password": PASSWORD, "recovery_key_last_group": last_group(&recovery_key) }),
        )
        .await;
    assert_eq!(committed.status(), 201);
    let committed = body(committed).await;
    Created {
        id: committed["id"].as_str().unwrap().to_string(),
        root,
        recovery_key,
    }
}

async fn enroll(ts: &TestServer, api: &Api, repository: &Created, name: &str) -> (Value, String) {
    let token = api.join_token(&repository.id, json!([])).await;
    let paths = ts.agent_paths(name);
    lodestore_agent::enroll(EnrollArgs {
        token,
        paths: paths.clone(),
        hostname: Some(format!("host-{name}")),
        net: NetOptions::default(),
    })
    .await
    .expect("enroll");
    let keys_text = std::fs::read_to_string(paths.writer_keys()).unwrap();
    let repository_json: Value =
        serde_json::from_slice(&std::fs::read(paths.repository_json()).unwrap()).unwrap();
    (repository_json, keys_text)
}

async fn assert_keys_match(root: &std::path::Path, keys_text: &str) {
    let keys = WriteKeys::from_file_text(keys_text).expect("a valid writer keys file");
    let config = LocalFsStore::new(root.to_path_buf())
        .get("config")
        .await
        .expect("repository config");
    keys.verify_config(&config)
        .expect("the keys match this repository's config");
}

async fn local_wizard_creates_repository(backend: &Backend) {
    let ts = TestServer::start(backend).await;
    let api = ts.api().await;
    let root = ts.local_repo_root("main");
    let draft = local_draft(&root, "main");

    let checked = api.post("/api/v1/repositories/check", &draft).await;
    assert_eq!(checked.status(), 200);
    let checked = body(checked).await;
    let rows: Vec<(String, String)> = checked["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_string(),
                c["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let expected = [
        ("write", "pass"),
        ("list", "pass"),
        ("conditional_write", "pass"),
        ("agent_delete", "neutral"),
        ("object_lock", "neutral"),
    ];
    assert_eq!(
        rows,
        expected.map(|(a, b)| (a.to_string(), b.to_string())),
        "[{}]",
        backend.name()
    );
    assert_eq!(checked["blocking"], false);
    assert_eq!(checked["existing_repository"], false);

    let started = api.post("/api/v1/repositories/wizard", &draft).await;
    assert_eq!(started.status(), 201);
    assert_eq!(started.headers()["cache-control"], "no-store");
    let started = body(started).await;
    let recovery_key = started["recovery_key"].as_str().unwrap().to_string();
    assert!(recovery_key.starts_with("lode-rk1-"), "{recovery_key}");
    let commit_path = format!(
        "/api/v1/repositories/wizard/{}/commit",
        started["wizard_id"].as_str().unwrap()
    );
    assert!(
        !root.join("config").exists(),
        "nothing is written before the key is confirmed"
    );

    let group = last_group(&recovery_key);
    let wrong = api
        .post(
            &commit_path,
            &json!({ "password": PASSWORD, "recovery_key_last_group": other_group(&group) }),
        )
        .await;
    assert_eq!(wrong.status(), 422);
    assert!(
        !root.join("config").exists(),
        "a wrong group writes nothing"
    );

    let short = api
        .post(
            &commit_path,
            &json!({ "password": "elevenchars", "recovery_key_last_group": group }),
        )
        .await;
    assert_eq!(short.status(), 422);
    assert!(!root.join("config").exists());

    let spaced = format!("  {}  ", group.to_ascii_lowercase());
    let created = api
        .post(
            &commit_path,
            &json!({ "password": PASSWORD, "recovery_key_last_group": spaced }),
        )
        .await;
    assert_eq!(created.status(), 201);
    let created = body(created).await;
    assert_eq!(created["name"], "main");
    assert_eq!(created["agent_key_state"], "unchecked");

    assert!(root.join("config").is_file());
    assert_eq!(std::fs::read_dir(root.join("keys")).unwrap().count(), 3);
    let repository = Repository::open(&LocalFsStore::new(root.clone()), PASSWORD.as_bytes()).await;
    assert!(
        repository.is_ok(),
        "the admin password opens the repository"
    );

    let list = body(api.get("/api/v1/repositories").await).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], created["id"]);
    assert_eq!(list[0]["agent_key_state"], "unchecked");
    assert_eq!(list[0]["backend"], "local");

    let again = api
        .post(
            &commit_path,
            &json!({ "password": PASSWORD, "recovery_key_last_group": group }),
        )
        .await;
    assert_eq!(again.status(), 404, "a wizard session is single use");

    let repo = Created {
        id: created["id"].as_str().unwrap().to_string(),
        root: root.clone(),
        recovery_key,
    };
    let (repository_json, keys_text) = enroll(&ts, &api, &repo, "one").await;
    assert_eq!(repository_json["repository_id"], created["id"]);
    assert_keys_match(&root, &keys_text).await;
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wizard_local_creates_repository() {
    for backend in backends() {
        local_wizard_creates_repository(&backend).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wizard_local_folder_needs_consent() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let mut draft = local_draft(&ts.local_repo_root("main"), "main");
        draft["accept_weaker_guarantee"] = json!(false);

        let refused = api.post("/api/v1/repositories/wizard", &draft).await;
        assert_eq!(refused.status(), 409, "[{}]", backend.name());
        let refused = body(refused).await;
        assert_eq!(refused["code"], "weaker_guarantee");
        assert_eq!(
            refused["check"]["guarantee_level"],
            "host_can_overwrite_or_delete"
        );
        assert!(
            refused["message"]
                .as_str()
                .unwrap()
                .contains("Every host that writes to this folder"),
            "{refused}"
        );
        let list = body(api.get("/api/v1/repositories").await).await;
        assert_eq!(list.as_array().unwrap().len(), 0);

        draft["accept_weaker_guarantee"] = json!(true);
        let started = api.post("/api/v1/repositories/wizard", &draft).await;
        assert_eq!(started.status(), 201);
        let started = body(started).await;
        let key = started["recovery_key"].as_str().unwrap();
        let committed = api
            .post(
                &format!(
                    "/api/v1/repositories/wizard/{}/commit",
                    started["wizard_id"].as_str().unwrap()
                ),
                &json!({ "password": PASSWORD, "recovery_key_last_group": last_group(key) }),
            )
            .await;
        assert_eq!(committed.status(), 201);

        let list = body(api.get("/api/v1/repositories").await).await;
        assert_eq!(list[0]["guarantee_level"], "host_can_overwrite_or_delete");
        assert_eq!(
            list[0]["guarantee_accepted"],
            "host_can_overwrite_or_delete"
        );
        assert!(list[0]["guarantee_checked_at"].is_i64());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_existing_needs_consent() {
    for backend in backends() {
        let first = TestServer::start(&backend).await;
        first.create_local_repository("existing").await;
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let mut request = json!({
            "draft": {
                "name": "existing",
                "location": {
                    "backend": "local",
                    "options": { "path": first.local_repo_root("existing").display().to_string() },
                },
            },
            "password": "test-password",
            "recovery_key": null,
        });

        let refused = api.post("/api/v1/repositories/connect", &request).await;
        assert_eq!(refused.status(), 409, "[{}]", backend.name());
        let refused = body(refused).await;
        assert_eq!(refused["code"], "weaker_guarantee");
        assert!(
            refused["message"]
                .as_str()
                .unwrap()
                .contains("connect the repository anyway"),
            "{refused}"
        );
        let list = body(api.get("/api/v1/repositories").await).await;
        assert_eq!(list.as_array().unwrap().len(), 0);

        request["draft"]["accept_weaker_guarantee"] = json!(true);
        let connected = api.post("/api/v1/repositories/connect", &request).await;
        assert_eq!(connected.status(), 201, "[{}]", backend.name());
        let connected = body(connected).await;
        assert_eq!(
            connected["guarantee_accepted"],
            "host_can_overwrite_or_delete"
        );
        ts.stop().await;
        first.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repository_get_does_not_touch_storage() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = create_local(&ts, &api, "main").await;
        let path = format!("/api/v1/repositories/{}", repo.id);

        std::fs::remove_dir_all(&repo.root).unwrap();
        let detail = body(api.get(&path).await).await;
        assert_eq!(detail["unlocked"], true, "[{}]", backend.name());

        let rechecked = api.post(&format!("{path}/check"), &json!({})).await;
        assert_eq!(rechecked.status(), 200);
        let detail = body(api.get(&path).await).await;
        assert_eq!(detail["unlocked"], false, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wizard_restart_unlocks() {
    for backend in backends() {
        let mut ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = create_local(&ts, &api, "main").await;

        ts.restart().await;
        let api = ts.api().await;
        let path = format!("/api/v1/repositories/{}", repo.id);
        let detail = body(api.get(&path).await).await;
        assert_eq!(detail["unlocked"], Value::Null, "[{}]", backend.name());

        let rechecked = api.post(&format!("{path}/check"), &json!({})).await;
        assert_eq!(rechecked.status(), 200);
        let detail = body(api.get(&path).await).await;
        assert_eq!(detail["unlocked"], true, "[{}]", backend.name());

        let list = body(api.get("/api/v1/repositories").await).await;
        assert_eq!(list[0]["unlocked"], true);

        let (_, keys_text) = enroll(&ts, &api, &repo, "after-restart").await;
        assert_keys_match(&repo.root, &keys_text).await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repos_multiple_repositories() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let first = create_local(&ts, &api, "first").await;
        let second = create_local(&ts, &api, "second").await;
        assert_ne!(first.id, second.id);

        let (json_a, keys_a) = enroll(&ts, &api, &first, "a").await;
        let (json_b, keys_b) = enroll(&ts, &api, &second, "b").await;
        assert_eq!(json_a["repository_id"], first.id);
        assert_eq!(json_b["repository_id"], second.id);
        assert_keys_match(&first.root, &keys_a).await;
        assert_keys_match(&second.root, &keys_b).await;
        assert!(
            WriteKeys::from_file_text(&keys_a)
                .unwrap()
                .verify_config(&std::fs::read(second.root.join("config")).unwrap())
                .is_err(),
            "the first repository's keys must not fit the second"
        );

        let list = body(api.get("/api/v1/repositories").await).await;
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|r| r["hosts_count"] == 1));

        let duplicate = api
            .post(
                "/api/v1/repositories/wizard",
                &local_draft(&ts.local_repo_root("third"), "first"),
            )
            .await;
        assert_eq!(duplicate.status(), 409);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repos_no_secrets_in_responses() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = create_local(&ts, &api, "main").await;

        let access = server_access(ts.state(), &repo.id).await.unwrap();
        let slot = access.server_slot_secret.expect("a server slot secret");
        let needles = [
            PASSWORD.to_string(),
            repo.recovery_key.clone(),
            repo.recovery_key.to_ascii_lowercase(),
            "recovery_key".to_string(),
            data_encoding::HEXLOWER.encode(&slot),
            data_encoding::HEXLOWER.encode(&access.master),
            data_encoding::BASE64.encode(&slot),
            data_encoding::BASE64.encode(&access.master),
        ];
        for path in [
            "/api/v1/repositories".to_string(),
            format!("/api/v1/repositories/{}", repo.id),
        ] {
            let text = api.get(&path).await.text().await.unwrap();
            for needle in &needles {
                assert!(!text.contains(needle.as_str()), "{path} leaks a secret");
            }
        }

        let upper = api
            .post(
                "/api/v1/repositories/wizard",
                &local_draft(&ts.local_repo_root("upper"), "Main-Repo"),
            )
            .await;
        assert_eq!(upper.status(), 422);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repos_refuse_unknown_location_options() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let keys = json!({ "access_key_id": "AKID", "secret_access_key": "KEYSECRET" });
    let cases = [
        (
            "azblob",
            json!({ "container": "c", "account_name": "acct", "account_key": "a2V5", "sas_key": "SECRET" }),
            "sas_key",
        ),
        ("gcs", json!({ "bucket": "b", "Token": "SECRET" }), "Token"),
        (
            "s3",
            json!({ "bucket": "b", "secret_access_key": "SECRET" }),
            "secret_access_key",
        ),
        (
            "sftp",
            json!({ "endpoint": "h", "user": "u", "key": "k", "host_key": "h", "password": "SECRET" }),
            "password",
        ),
        (
            "local",
            json!({ "path": "/srv/repo", "Path": "/x" }),
            "Path",
        ),
    ];
    for (backend, options, unknown) in cases {
        let draft = json!({
            "name": "unknown",
            "location": { "backend": backend, "options": options },
            "server_credentials": keys,
            "agent_credentials": keys,
            "accept_weaker_guarantee": true,
        });
        let connect = json!({ "draft": draft, "password": PASSWORD, "recovery_key": null });
        for (path, request) in [
            ("/api/v1/repositories/check", &draft),
            ("/api/v1/repositories/wizard", &draft),
            ("/api/v1/repositories/connect", &connect),
        ] {
            let response = api.post(path, request).await;
            assert_eq!(response.status(), 422, "{backend} {path}");
            let message = body(response).await["message"].as_str().unwrap().to_owned();
            assert!(
                message.contains(&format!("`{unknown}`")),
                "{backend} {path}: {message}"
            );
            assert!(!message.contains("SECRET"), "{message}");
        }
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repos_refuse_a_gcs_credential_of_another_type() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let external = |source: Value| {
        json!({
            "type": "external_account",
            "audience": "SECRET",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": url,
            "credential_source": source,
        })
    };
    let user =
        json!({ "client_id": "SECRET", "client_secret": "SECRET", "refresh_token": "SECRET" });
    let mut authorized = user.clone();
    authorized["type"] = json!("authorized_user");
    // The order matters: only an external account asks an address of its own
    // choosing first, so without the check the test stops at the listener.
    let documents = [
        external(json!({ "url": url, "format": { "type": "text" } })),
        external(json!({ "file": "/SECRET", "format": { "type": "text" } })),
        json!({
            "type": "impersonated_service_account",
            "service_account_impersonation_url": url,
            "source_credentials": user,
        }),
        authorized,
    ];
    for document in documents {
        let kind = &document["type"];
        let credential = data_encoding::BASE64.encode(document.to_string().as_bytes());
        for of_agents in [false, true] {
            let mut draft = json!({
                "name": "wrong-type",
                "location": { "backend": "gcs", "options": { "bucket": "b", "endpoint": url } },
                "accept_weaker_guarantee": true,
            });
            if of_agents {
                draft["location"]["options"]["token"] = json!("t");
                draft["agent_options"] = json!({ "credential": credential });
            } else {
                draft["location"]["options"]["credential"] = json!(credential);
            }
            let connect = json!({ "draft": draft, "password": PASSWORD, "recovery_key": null });
            for (path, request) in [
                ("/api/v1/repositories/check", &draft),
                ("/api/v1/repositories/wizard", &draft),
                ("/api/v1/repositories/connect", &connect),
            ] {
                let response = api.post(path, request).await;
                let connected =
                    tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                        .await;
                assert!(
                    connected.is_err(),
                    "{kind} {path}: the server opened a connection, agents: {of_agents}"
                );
                assert_eq!(response.status(), 422, "{kind} {path}, agents: {of_agents}");
                assert_eq!(
                    body(response).await["message"],
                    r#"invalid input: the gcs option `credential` must be a service account key: the JSON key file with "type": "service_account", encoded in base64"#,
                    "{kind} {path}, agents: {of_agents}"
                );
            }
        }
    }
    ts.stop().await;
}

/// An S3 endpoint that refuses everything and records what reaches it, in a
/// process whose environment holds AWS credentials of its own.
async fn s3_beside_host_credentials() -> FaultProxy {
    common::set_host_aws_credentials();
    let mut plan = FaultPlan::none();
    for method in ["GET", "HEAD", "PUT", "POST", "DELETE"] {
        plan = plan.with(FaultRule {
            method,
            key_prefix: String::new(),
            action: FaultAction::Respond {
                status: 403,
                body: "",
            },
            times: u32::MAX,
        });
    }
    FaultProxy::start("http://127.0.0.1:1", plan).await
}

const EMPTY_S3_KEY: &str = "invalid input: an S3 repository needs an access key ID and a secret access key, and neither may be empty";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repos_refuse_an_s3_key_with_an_empty_half() {
    let storage = s3_beside_host_credentials().await;
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let (id, _) = ts
        .stored_s3(&storage.endpoint(), "SERVERKEYID", "AGENTKEYID")
        .await;
    let good = json!({ "access_key_id": "GOODKEYID", "secret_access_key": "secret" });
    for (key_id, secret) in [
        ("", ""),
        ("", "secret"),
        ("KEYID", ""),
        (" ", "secret"),
        ("KEYID", "\t"),
    ] {
        let bad = json!({ "access_key_id": key_id, "secret_access_key": secret });
        let draft = |server: &Value, agent: &Value| {
            json!({
                "name": "empty-key",
                "location": {
                    "backend": "s3",
                    "options": { "bucket": "b", "endpoint": storage.endpoint() },
                },
                "server_credentials": server,
                "agent_credentials": agent,
                "accept_weaker_guarantee": true,
            })
        };
        let mut requests = Vec::new();
        for (whose, draft) in [
            ("server", draft(&bad, &good)),
            ("agent", draft(&good, &bad)),
        ] {
            let connect = json!({ "draft": draft, "password": PASSWORD, "recovery_key": null });
            requests.push((
                whose,
                "/api/v1/repositories/check".to_owned(),
                draft.clone(),
            ));
            requests.push((whose, "/api/v1/repositories/wizard".to_owned(), draft));
            requests.push((whose, "/api/v1/repositories/connect".to_owned(), connect));
        }
        requests.push((
            "agent",
            format!("/api/v1/repositories/{id}/agent-key/verify"),
            bad.clone(),
        ));
        for (whose, path, request) in &requests {
            let response = api.post(path, request).await;
            assert_eq!(storage.requests(), [], "{bad} {path}: a request was sent");
            assert_eq!(response.status(), 422, "{bad} {path}");
            assert_eq!(
                body(response).await["message"],
                format!("{whose} key: {EMPTY_S3_KEY}"),
                "{bad} {path}"
            );
        }
        let replaced = api
            .put(&format!("/api/v1/repositories/{id}/agent-key"), &bad)
            .await;
        assert_eq!(storage.requests(), [], "{bad}: a request was sent");
        assert_eq!(replaced.status(), 422, "{bad}");
        assert_eq!(
            body(replaced).await["message"],
            format!("agent key: {EMPTY_S3_KEY}"),
            "{bad}"
        );
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_s3_repository_without_a_key_stays_closed() {
    let storage = s3_beside_host_credentials().await;
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;

    let (keyless, _) = ts.stored_s3(&storage.endpoint(), "", "").await;
    let checked = api
        .post(&format!("/api/v1/repositories/{keyless}/check"), &json!({}))
        .await;
    assert_eq!(storage.requests(), [], "a request was sent");
    assert_eq!(checked.status(), 422);
    assert_eq!(
        body(checked).await["message"],
        format!("server key: {EMPTY_S3_KEY}")
    );
    for path in [
        "/api/v1/repositories".to_owned(),
        format!("/api/v1/repositories/{keyless}"),
    ] {
        assert_eq!(api.get(&path).await.status(), 200, "{path}");
    }
    let Err(error) = lodestore_server::catalog::open_repository(ts.state(), &keyless).await else {
        panic!("a repository without a key opened");
    };
    let shown = lodestore_server::browse::tree::read_error(error);
    assert!(
        matches!(&shown, lodestore_server::error::ApiError::Backend(m) if m.contains(EMPTY_S3_KEY)),
        "{shown:?}"
    );

    let (no_agent_key, _) = ts.stored_s3(&storage.endpoint(), "SERVERKEYID", "").await;
    let checked = api
        .post(
            &format!("/api/v1/repositories/{no_agent_key}/check"),
            &json!({}),
        )
        .await;
    assert_eq!(checked.status(), 422);
    assert_eq!(
        body(checked).await["message"],
        format!("agent key: {EMPTY_S3_KEY}")
    );
    assert_eq!(storage.requests(), [], "a request was sent");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_without_an_s3_key_does_not_enrol() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let (no_agent_key, _) = ts.stored_s3("http://127.0.0.1:1", "SERVERKEYID", "").await;
    let paths = ts.agent_paths("keyless");
    let error = lodestore_agent::enroll(EnrollArgs {
        token: api.join_token(&no_agent_key, json!([])).await,
        paths: paths.clone(),
        hostname: Some("host-keyless".into()),
        net: NetOptions::default(),
    })
    .await
    .expect_err("an agent without a key does not enrol")
    .to_string();
    assert!(
        error.contains("the server sent no usable S3 key"),
        "{error}"
    );
    assert!(!paths.repository_json().exists() && !paths.key().exists());
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sftp_offer_without_an_address_is_refused() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    for (options, needle, secret) in [
        (json!({ "root": "/srv" }), "address", None),
        (
            json!({ "endpoint": "127.0.0.1:9", "password": "SECRET" }),
            "password",
            Some("SECRET"),
        ),
    ] {
        let draft = json!({ "location": { "backend": "sftp", "options": options } });
        let response = api.post("/api/v1/repositories/check", &draft).await;
        assert_eq!(response.status(), 422, "{options}");
        let message = body(response).await["message"].as_str().unwrap().to_owned();
        assert!(message.contains(needle), "{message}");
        if let Some(secret) = secret {
            assert!(!message.contains(secret), "{message}");
        }
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sftp_full_check_still_needs_user_and_key() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let host_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    for (options, needle) in [
        (
            json!({ "endpoint": "127.0.0.1:9", "key": "k", "host_key": host_key }),
            "`user`",
        ),
        (
            json!({ "endpoint": "127.0.0.1:9", "user": "u", "host_key": host_key }),
            "`key`",
        ),
    ] {
        let draft = json!({ "location": { "backend": "sftp", "options": options } });
        let response = api.post("/api/v1/repositories/check", &draft).await;
        assert_eq!(response.status(), 422, "{options}");
        let message = body(response).await["message"].as_str().unwrap().to_owned();
        assert!(message.contains(needle), "{message}");
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_key_replacement_needs_a_recent_password() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = create_local(&ts, &api, "main").await;
        let key = json!({ "access_key_id": "AKIDNEW", "secret_access_key": "SECRETNEW" });
        let path = format!("/api/v1/repositories/{}/agent-key", repo.id);

        let fresh = api.put(&path, &key).await;
        assert_eq!(fresh.status(), 409, "[{}]", backend.name());

        age_session(&ts).await;
        for target in [path.as_str(), "/api/v1/repositories/missing/agent-key"] {
            let refused = api.put(target, &key).await;
            assert_eq!(refused.status(), 403, "{target} [{}]", backend.name());
            assert_eq!(body(refused).await["code"], "step_up_required");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_changes_need_a_recent_password() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let name = backend.name();
        let repo = create_local(&ts, &api, "main").await;
        let level = body(api.get(&format!("/api/v1/repositories/{}", repo.id)).await).await
            ["guarantee_level"]
            .clone();
        let started = api
            .post(
                "/api/v1/repositories/wizard",
                &local_draft(&ts.local_repo_root("late"), "late"),
            )
            .await;
        assert_eq!(started.status(), 201, "[{name}]");
        let started = body(started).await;

        let fresh = local_draft(&ts.local_repo_root("next"), "next");
        let connect = json!({ "draft": fresh, "password": PASSWORD });
        let key = json!({ "access_key_id": "AKIDNEW", "secret_access_key": "SECRETNEW" });
        let accept = json!({ "expected_level": level });
        let of = |id: &str, action: &str| format!("/api/v1/repositories/{id}/{action}");
        let requests = [
            ("/api/v1/repositories/wizard".to_owned(), &fresh, 201),
            ("/api/v1/repositories/connect".to_owned(), &connect, 409),
            (of(&repo.id, "agent-key/verify"), &key, 409),
            (of("missing", "agent-key/verify"), &key, 404),
            (of(&repo.id, "guarantee/accept"), &accept, 200),
            (of("missing", "guarantee/accept"), &accept, 404),
        ];

        age_session(&ts).await;
        for (path, request, _) in &requests {
            let refused = api.post(path, request).await;
            assert_eq!(refused.status(), 403, "{path} [{name}]");
            assert_eq!(body(refused).await["code"], "step_up_required", "{path}");
        }
        let committed = api
            .post(
                &format!(
                    "/api/v1/repositories/wizard/{}/commit",
                    started["wizard_id"].as_str().unwrap()
                ),
                &json!({
                    "password": PASSWORD,
                    "recovery_key_last_group": last_group(started["recovery_key"].as_str().unwrap()),
                }),
            )
            .await;
        assert_eq!(committed.status(), 201, "[{name}]");

        let stepped = api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": common::ADMIN_PASSWORD }),
            )
            .await;
        assert_eq!(stepped.status(), 204, "[{name}]");
        for (path, request, expected) in &requests {
            let response = api.post(path, request).await;
            assert_eq!(response.status(), *expected, "{path} [{name}]");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_checks_need_no_password() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let repo = create_local(&ts, &api, "main").await;
    age_session(&ts).await;
    let draft = local_draft(&ts.local_repo_root("next"), "next");
    for (path, request, expected) in [
        ("/api/v1/repositories/check".to_owned(), &draft, 200),
        (
            format!("/api/v1/repositories/{}/check", repo.id),
            &json!({}),
            200,
        ),
        (
            format!("/api/v1/repositories/{}/host-key/check", repo.id),
            &json!({}),
            409,
        ),
    ] {
        assert_eq!(api.post(&path, request).await.status(), expected, "{path}");
    }
    ts.stop().await;
}

fn closed_address() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn sftp_draft(address: &str) -> Value {
    json!({
        "name": "probe",
        "location": { "backend": "sftp", "options": { "endpoint": address } },
    })
}

/// A stored repository whose agents have options of their own, on storage that
/// refuses every request.
async fn stored_azblob(ts: &TestServer) -> String {
    let endpoint = serve_refusals().await;
    create_repository_ext(
        ts.state(),
        NewRepository {
            name: "stored-azblob".into(),
            location: RepoLocation {
                backend: "azblob".into(),
                options: [
                    ("container", "c"),
                    ("account_name", "a"),
                    ("endpoint", endpoint.as_str()),
                    ("sas_token", "sv=1&sig=server"),
                ]
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .into(),
            },
            format_repo_id: [3; 16],
            config_hash: [4; 32],
            master: MasterKey::from_bytes([5; 32]),
            server_slot_secret: None,
            server_creds: None,
            agent_creds: None,
        },
        RepoExtras {
            agent_options: [(
                "sas_token".to_owned(),
                Zeroizing::new("sv=1&sig=a".to_owned()),
            )]
            .into(),
            ..RepoExtras::default()
        },
    )
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_probes_are_limited_per_session() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let stored = stored_azblob(&ts).await;
    let check = "/api/v1/repositories/check";
    let sftp = sftp_draft(&closed_address());

    let mut with_password = sftp.clone();
    with_password["location"]["options"]["password"] = json!("x");
    let no_path = json!({ "name": "probe", "location": { "backend": "local", "options": {} } });
    for _ in 0..20 {
        for draft in [&with_password, &no_path] {
            assert_eq!(api.post(check, draft).await.status(), 422, "{draft}");
        }
    }
    for n in 0..30 {
        assert_eq!(api.post(check, &sftp).await.status(), 200, "check {n}");
    }

    let limited = api.post(check, &sftp).await;
    assert_eq!(limited.status(), 429);
    let wait: u64 = limited.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&wait), "{wait}");
    let limited = body(limited).await;
    assert_eq!(limited["code"], "rate_limited");
    assert_eq!(
        limited["message"],
        "Too many connection checks in a minute. Try again shortly."
    );

    let draft = local_draft(&ts.local_repo_root("next"), "next");
    for (path, request) in [
        (check, &draft),
        ("/api/v1/repositories/wizard", &draft),
        (
            "/api/v1/repositories/connect",
            &json!({ "draft": draft, "password": PASSWORD }),
        ),
    ] {
        assert_eq!(api.post(path, request).await.status(), 429, "{path}");
    }
    let options = json!({ "agent_options": { "sas_token": "sv=1&sig=new" } });
    let path = format!("/api/v1/repositories/{stored}/agent-options");
    assert_eq!(api.put(&path, &options).await.status(), 429);

    let other = ts.api().await;
    assert_eq!(other.post(check, &sftp).await.status(), 200);
    assert_eq!(other.put(&path, &options).await.status(), 422);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_storage_check_frees_its_place() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let draft = sftp_draft(&listener.local_addr().unwrap().to_string());
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let reached = |n| {
        let accepted = accepted.clone();
        wait_until(Duration::from_secs(5), move || {
            std::future::ready(accepted.load(Ordering::SeqCst) >= n)
        })
    };
    let check = || api.post("/api/v1/repositories/check", &draft);

    let mut first = Box::pin(check());
    let mut second = Box::pin(check());
    tokio::select! {
        _ = &mut first => panic!("a silent server answered"),
        _ = &mut second => panic!("a silent server answered"),
        both = reached(2) => assert!(both),
    }
    let third = check().await;
    assert_eq!(third.status(), 429);
    assert_eq!(third.headers()["retry-after"], "5");
    assert_eq!(
        body(third).await["message"],
        "Two connection checks are already running in this session. Wait for one to finish."
    );
    drop((first, second));

    let started = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                refused = check() => assert_eq!(refused.status(), 429),
                new = reached(3) => break assert!(new),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(started.is_ok(), "the dropped checks kept their places");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storage_check_does_not_go_where_the_storage_points() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    for status in [200, 303, 307] {
        let storage = Misdirect::start(status).await;
        let endpoint = storage.endpoint();
        let key = json!({ "access_key_id": "id", "secret_access_key": "secret" });
        let drafts = [
            json!({
                "name": "s3",
                "location": { "backend": "s3", "options": { "bucket": "b", "endpoint": endpoint } },
                "server_credentials": key,
                "agent_credentials": key,
            }),
            json!({
                "name": "gcs",
                "location": { "backend": "gcs", "options": {
                    "bucket": "b", "endpoint": endpoint, "skip_signature": "true",
                } },
            }),
        ];
        for draft in drafts {
            // Only a GCS upload takes an address from a successful answer.
            if status == 200 && draft["name"] != "gcs" {
                continue;
            }
            let before = storage.asked();
            let checked = api.post("/api/v1/repositories/check", &draft).await;
            let answer = body(checked).await;
            assert_eq!(answer["blocking"], true, "{status}: {answer}");
            assert!(storage.asked() > before, "nothing was asked: {answer}");
            assert_eq!(storage.reached(), 0, "{answer}");
        }
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_0037_carries_the_current_level_as_accepted() {
    let cases = [
        ("loc", "local", "unchecked", "host_can_overwrite_or_delete"),
        ("ver", "s3", "verified", "create_only_enforced"),
        ("ovr", "s3", "can_overwrite", "host_can_overwrite_or_delete"),
        ("unc", "s3", "unchecked", "unchecked"),
    ];
    for backend in backends() {
        let mut ts = TestServer::start(&backend).await;
        let pool = ts.state().db.pool.clone();
        let name = backend.name();
        for (repo, kind, state, _) in cases {
            ts.create_local_repository(repo).await;
            sqlx::query(
                "UPDATE repositories SET backend = $1, agent_key_state = $2 WHERE name = $3",
            )
            .bind(kind)
            .bind(state)
            .bind(repo)
            .execute(&pool)
            .await
            .unwrap();
        }
        for statement in [
            "ALTER TABLE repositories DROP COLUMN guarantee_level",
            "ALTER TABLE repositories DROP COLUMN guarantee_accepted",
            "ALTER TABLE repositories DROP COLUMN guarantee_notes_json",
            "ALTER TABLE repositories DROP COLUMN guarantee_checked_at",
            "DELETE FROM _sqlx_migrations WHERE version = 37",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }

        ts.restart().await;
        let pool = ts.state().db.pool.clone();

        for (repo, _, _, accepted) in cases {
            let row = sqlx::query(
                "SELECT guarantee_level, guarantee_accepted, guarantee_notes_json, \
                 guarantee_checked_at FROM repositories WHERE name = $1",
            )
            .bind(repo)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                row.try_get::<String, _>("guarantee_accepted").unwrap(),
                accepted,
                "[{name}] {repo}"
            );
            assert_eq!(
                row.try_get::<String, _>("guarantee_level").unwrap(),
                "unchecked",
                "[{name}] {repo}"
            );
            assert_eq!(
                row.try_get::<String, _>("guarantee_notes_json").unwrap(),
                "[]",
                "[{name}] {repo}"
            );
            assert_eq!(
                row.try_get::<Option<i64>, _>("guarantee_checked_at")
                    .unwrap(),
                None,
                "[{name}] {repo}"
            );
        }
        let verified = sqlx::query(
            "SELECT guarantee_level, guarantee_accepted FROM repositories WHERE name = 'ver'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            verified.try_get::<String, _>("guarantee_level").unwrap(),
            "unchecked"
        );
        assert_eq!(
            verified.try_get::<String, _>("guarantee_accepted").unwrap(),
            "create_only_enforced"
        );
        ts.stop().await;
    }
}

async fn accepted(ts: &TestServer, id: &str) -> String {
    sqlx::query("SELECT guarantee_accepted FROM repositories WHERE id = $1")
        .bind(id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .try_get("guarantee_accepted")
        .unwrap()
}

async fn accept_now(ts: &TestServer, id: &str, level: &str) {
    sqlx::query("UPDATE repositories SET guarantee_accepted = $1 WHERE id = $2")
        .bind(level)
        .bind(id)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

/// A check reads the accepted level, someone accepts another one, and then
/// the check stores what it decided from the old value: the accept stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guarantee_write_never_overwrites_an_accept_in_between() {
    use lodestore_server::repos::db::{
        AccessKey, CheckWrite, GuaranteeWrite, Stored, replace_agent_creds, update_checks,
    };
    fn write(g: &GuaranteeWrite) -> CheckWrite<'_> {
        CheckWrite {
            generation: 0,
            at_ms: lodestore_server::db::now_ms(),
            now_ms: lodestore_server::db::now_ms(),
            checks_json: "[]",
            agent_key_state: "verified",
            guarantee: Some(g),
            daily: false,
            host_key_mismatch: None,
        }
    }
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let id = ts.create_local_repository("raced").await;
        let decided = || GuaranteeWrite {
            level: "create_only_enforced".into(),
            notes_json: "[]".into(),
            accepted: "create_only_enforced".into(),
            read_accepted: "overwrite_keeps_old_version".into(),
        };

        accept_now(&ts, &id, "host_can_overwrite_or_delete").await;
        let stored = update_checks(ts.state(), &id, &write(&decided()))
            .await
            .unwrap();
        assert_eq!(stored, Stored::AcceptedChanged, "[{}]", backend.name());
        assert_eq!(accepted(&ts, &id).await, "host_can_overwrite_or_delete");

        let key = AccessKey {
            access_key_id: "new".into(),
            secret_access_key: "new-secret".into(),
        };
        let stored = replace_agent_creds(ts.state(), &id, &key, "verified", "[]", &decided())
            .await
            .unwrap();
        assert!(!stored, "[{}]", backend.name());
        assert_eq!(accepted(&ts, &id).await, "host_can_overwrite_or_delete");

        accept_now(&ts, &id, "overwrite_keeps_old_version").await;
        assert_eq!(
            update_checks(ts.state(), &id, &write(&decided()))
                .await
                .unwrap(),
            Stored::Written
        );
        assert_eq!(accepted(&ts, &id).await, "create_only_enforced");
        ts.stop().await;
    }
}

/// The host key mismatch of a probe is written together with the check, under
/// the access generation it was measured with and only when no newer check
/// was stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_key_mismatch_is_written_with_its_check() {
    use lodestore_format::store::probe::HostKeyChange;
    use lodestore_server::repos::db::{CheckWrite, Stored, mismatch_update, update_checks};
    let change = HostKeyChange {
        pinned: "SHA256:old".into(),
        offered: "SHA256:new".into(),
    };
    let write = |generation: i64, at_ms: i64, mismatch: Option<Option<String>>| CheckWrite {
        generation,
        at_ms,
        now_ms: lodestore_server::db::now_ms(),
        checks_json: "[]",
        agent_key_state: "unchecked",
        guarantee: None,
        daily: false,
        host_key_mismatch: mismatch,
    };
    let now = lodestore_server::db::now_ms();
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let id = ts.create_local_repository("keyed").await;
        let column = || async {
            sqlx::query("SELECT host_key_mismatch_json FROM repositories WHERE id = $1")
                .bind(&id)
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap()
                .try_get::<Option<String>, _>("host_key_mismatch_json")
                .unwrap()
        };
        let store = |w: CheckWrite<'static>| {
            let (state, id) = (ts.state(), id.clone());
            async move { update_checks(state, &id, &w).await.unwrap() }
        };
        sqlx::query(
            "UPDATE repositories SET access_generation = 1, checked_at = NULL WHERE id = $1",
        )
        .bind(&id)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        let seen = mismatch_update(Some(&change), false);

        assert_eq!(
            store(write(0, now, seen.clone())).await,
            Stored::Stale,
            "[{}]",
            backend.name()
        );
        assert_eq!(column().await, None);

        assert_eq!(store(write(1, now, seen.clone())).await, Stored::Written);
        let json: Value = serde_json::from_str(&column().await.unwrap()).unwrap();
        assert_eq!(
            json,
            json!({ "pinned": "SHA256:old", "offered": "SHA256:new" })
        );

        let cleared = mismatch_update(None, true);
        assert_eq!(cleared, Some(None));
        assert_eq!(
            store(write(1, now - 1, cleared.clone())).await,
            Stored::Stale
        );
        assert!(column().await.is_some(), "an older probe cleared it");
        assert_eq!(
            store(write(1, now + 1, mismatch_update(None, false))).await,
            Stored::Written
        );
        assert!(column().await.is_some());
        assert_eq!(store(write(1, now + 2, cleared)).await, Stored::Written);
        assert_eq!(column().await, None);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_replacements_survive_concurrent_writes() {
    use lodestore_server::repos::db::{
        AccessKey, GuaranteeWrite, Stored, replace_agent_creds, replace_host_key,
    };
    let ts = TestServer::start(&Backend::Sqlite).await;
    let id = ts.create_local_repository("busy").await;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writers: Vec<_> = (0..2)
        .map(|_| {
            let (pool, stop) = (ts.state().db.pool.clone(), stop.clone());
            tokio::spawn(async move {
                let mut n = 0i64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    n += 1;
                    sqlx::query(
                        "INSERT INTO settings (key, value) VALUES ('busy-test', $1) \
                         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    )
                    .bind(n.to_string())
                    .execute(&pool)
                    .await
                    .unwrap();
                }
            })
        })
        .collect();
    let key = AccessKey {
        access_key_id: "a".into(),
        secret_access_key: "b".into(),
    };
    for round in 0..1000 {
        let row = sqlx::query(
            "SELECT access_generation, guarantee_accepted FROM repositories WHERE id = $1",
        )
        .bind(&id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        let accepted: String = row.get("guarantee_accepted");
        let guarantee = GuaranteeWrite {
            level: accepted.clone(),
            notes_json: "[]".into(),
            accepted: accepted.clone(),
            read_accepted: accepted,
        };
        let generation: i64 = row.get("access_generation");
        let pinned = replace_host_key(
            ts.state(),
            &id,
            generation,
            "ssh-ed25519 AAAA",
            "unchecked",
            "[]",
            &guarantee,
        )
        .await
        .unwrap_or_else(|e| panic!("round {round}: {e:#}"));
        assert_eq!(pinned, Stored::Written);
        assert!(
            replace_agent_creds(ts.state(), &id, &key, "unchecked", "[]", &guarantee)
                .await
                .unwrap_or_else(|e| panic!("round {round}: {e:#}"))
        );
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for writer in writers {
        writer.await.unwrap();
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sas_vending_material_carries_a_sas_and_no_account_key() {
    use lodestore_format::crypto::Entropy;
    use lodestore_format::repo::{InitOptions, PendingInit};
    use lodestore_server::repos::db::{
        NewRepository, RepoExtras, RepoLocation, create_repository_ext, record_sas_issued,
        writer_material,
    };
    use std::collections::BTreeMap;

    let account_key = data_encoding::BASE64.encode(&[9u8; 64]);
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let pending = PendingInit::generate(&mut Entropy::os(), InitOptions::default())
            .expect("generating a repository");
        let keys = pending.read_keys();
        let id = create_repository_ext(
            ts.state(),
            NewRepository {
                name: "vended".into(),
                location: RepoLocation {
                    backend: "azblob".into(),
                    options: BTreeMap::from([
                        ("account_name".into(), "lodeacct".into()),
                        ("endpoint".into(), "http://127.0.0.1:9/lodeacct".into()),
                        ("container".into(), "vended".into()),
                    ]),
                },
                format_repo_id: *keys.repo_id(),
                config_hash: lodestore_format::config::config_hash(pending.config_bytes()),
                master: keys.master().clone(),
                server_slot_secret: None,
                server_creds: None,
                agent_creds: None,
            },
            RepoExtras {
                secret_options: BTreeMap::from([("account_key".into(), account_key.clone())]),
                agent_sas_vending: true,
                ..RepoExtras::default()
            },
        )
        .await
        .unwrap();

        let material = writer_material(ts.state(), &id).await.unwrap();
        let options = &material.location.options;
        let sas = &options["sas_token"];
        assert!(sas.contains("sp=rcl"), "{sas}");
        assert!(!options.contains_key("account_key"), "{options:?}");
        let left = material.sas_expires_at_ms.unwrap() - lodestore_server::db::now_ms();
        let minute = 60_000;
        assert!(
            (23 * 60 * minute + 44 * minute..=23 * 60 * minute + 46 * minute).contains(&left),
            "[{}] {left}",
            backend.name()
        );
        let shown = format!("{:?}", material.location);
        let sig = sas
            .split('&')
            .find_map(|p| p.strip_prefix("sig="))
            .expect("a signature");
        assert!(
            !shown.contains(&account_key) && !shown.contains(sig),
            "{shown}"
        );

        sqlx::query(
            "INSERT INTO agents (id, hostname, repository_id, labels_json, os, arch, version, \
             status, enrolled_at, cert_serial, cert_issued_at, cert_not_after) \
             VALUES ('host-1', 'h', $1, '[]', 'linux', 'x86_64', '0.1.0', 'active', 1, 's', 1, 2)",
        )
        .bind(&id)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        let stored = || async {
            sqlx::query("SELECT sas_expires_at FROM agents WHERE id = 'host-1'")
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap()
                .get::<Option<i64>, _>(0)
        };
        assert_eq!(stored().await, None);
        record_sas_issued(ts.state(), "host-1", 2000).await.unwrap();
        record_sas_issued(ts.state(), "host-1", 1000).await.unwrap();
        assert_eq!(stored().await, Some(2000));
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sas_vending_cap_makes_an_in_flight_check_stale() {
    use lodestore_server::repos::db::{
        CheckWrite, GuaranteeWrite, Stored, cap_guarantee_shared, update_checks,
    };
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let id = ts.create_local_repository("capped").await;
        assert!(
            !cap_guarantee_shared(ts.state(), &id).await.unwrap(),
            "an unchecked level stays"
        );
        sqlx::query(
            "UPDATE repositories SET guarantee_level = 'create_only_enforced', \
             guarantee_accepted = 'create_only_enforced' WHERE id = $1",
        )
        .bind(&id)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        let generation = server_access(ts.state(), &id).await.unwrap().generation;

        assert!(cap_guarantee_shared(ts.state(), &id).await.unwrap());
        assert!(!cap_guarantee_shared(ts.state(), &id).await.unwrap());
        let row = sqlx::query(
            "SELECT guarantee_level, guarantee_notes_json, access_generation \
             FROM repositories WHERE id = $1",
        )
        .bind(&id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        assert_eq!(
            row.get::<String, _>("guarantee_level"),
            "host_can_overwrite_or_delete"
        );
        assert_eq!(
            row.get::<String, _>("guarantee_notes_json"),
            r#"["shared_credentials"]"#
        );
        assert_eq!(row.get::<i64, _>("access_generation"), generation + 1);

        let older = GuaranteeWrite {
            level: "create_only_enforced".into(),
            notes_json: "[]".into(),
            accepted: "create_only_enforced".into(),
            read_accepted: "create_only_enforced".into(),
        };
        let now = lodestore_server::db::now_ms();
        let stored = update_checks(
            ts.state(),
            &id,
            &CheckWrite {
                generation,
                at_ms: now,
                now_ms: now,
                checks_json: "[]",
                agent_key_state: "verified",
                guarantee: Some(&older),
                daily: false,
                host_key_mismatch: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(stored, Stored::Stale, "[{}]", backend.name());
        let level: String = sqlx::query("SELECT guarantee_level FROM repositories WHERE id = $1")
            .bind(&id)
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get(0);
        assert_eq!(level, "host_can_overwrite_or_delete");
        ts.stop().await;
    }
}
