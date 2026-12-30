//! What the audit log says about a change, and what it never says.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::Ordering::SeqCst;

use data_encoding::BASE64URL_NOPAD;
use lodestore_format::audit::MAX_CHANGES;
use lodestore_format::index::hex32;
use lodestore_format::repo::Repository;
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::{BackupOptions, Writer};
use lodestore_policy::source::{
    DatabaseSource, FilesSource, NonTransactional, PgMode, ProxmoxGuests, Source,
};
use lodestore_policy::{
    Alerts, Hook, Hooks, IoniceClass, Limits, PolicySpec, Retention, Schedule, Selector,
};
use lodestore_server::audit::{self, Class, integrity};
use lodestore_server::catalog::ingest_snapshot;
use lodestore_server::db::{Dialect, now_ms};
use lodestore_testkit::minio::MinioServer;
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::{Column, Row};

use crate::common::audit::{event, write};
use crate::common::{
    ADMIN_PASSWORD, Api, TestServer, backends, concrete, operations, seed_agent, setup_lines,
    setup_token,
};
use crate::db_facts::db_snapshot;
use crate::db_jobs;
use crate::guest_restore::{
    CONFIG, enroll, node_facts, seed_facts, set_capabilities, write_ct, write_vm,
};
use crate::pg_pitr::cluster_base;
use crate::pg_window::{Pg, SEG, SYSID};

const RECORDS: &str = "/api/v1/audit/records";

/// The newest records, newest first.
async fn records(api: &Api) -> Vec<Value> {
    let response = api.get(RECORDS).await;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await.expect("a page of records");
    page["items"].as_array().unwrap().clone()
}

/// The newest record of `action`.
async fn newest(api: &Api, action: &str) -> Value {
    let found = records(api)
        .await
        .into_iter()
        .find(|i| i["action"] == action);
    found.unwrap_or_else(|| panic!("no record of {action}"))
}

async fn count_of(api: &Api, action: &str) -> usize {
    let items = records(api).await;
    items.iter().filter(|i| i["action"] == action).count()
}

async fn sql(ts: &TestServer, statement: impl Into<String>) {
    let statement = statement.into();
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement.clone()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

/// A host `web-01` without labels.
async fn seed_host(ts: &TestServer, repo: &str) {
    seed_agent(ts, repo, "web-01", "[]").await;
    sql(
        ts,
        "UPDATE agents SET labels_json = '[]' WHERE id = 'web-01'",
    )
    .await;
}

/// The change of `field` in a record; null if there is none.
fn change(item: &Value, field: &str) -> Value {
    let changes = item["changes"].as_array().into_iter().flatten();
    let found = changes.into_iter().find(|c| c["field"] == field);
    found.cloned().unwrap_or(Value::Null)
}

fn yaml(name: &str, spec: &str) -> String {
    format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: main\n{spec}"
    )
}

async fn ok(response: reqwest::Response, status: u16) -> Value {
    let got = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    assert_eq!(got, status, "{text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shorter_retention_shows_who_and_what() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.create_local_repository("main").await;
        let paths: Vec<String> = (0..300).map(|i| format!("/srv/p{i:03}")).collect();
        let spec = |daily: u32, paths: &[String]| {
            let spec = format!(
                "  paths: {}\n  retention: {{ keepDaily: {daily} }}\n",
                json!(paths)
            );
            yaml("nightly", &spec)
        };
        let update = async |revision: i64, yaml: String| {
            let body = json!({ "base_revision": revision, "yaml": yaml });
            ok(api.put("/api/v1/policies/nightly", &body).await, 200).await;
            newest(&api, "policy.update").await
        };
        let body = json!({ "yaml": spec(90, &paths) });
        ok(api.post("/api/v1/policies", &body).await, 201).await;
        let created = newest(&api, "policy.create").await;
        assert_eq!(created["object"]["name"], "nightly", "[{name}] {created}");
        assert_eq!(
            change(&created, "retention.keepDaily"),
            json!({ "field": "retention.keepDaily", "now": 90 }),
            "[{name}] {created}"
        );

        let item = update(1, spec(1, &paths)).await;
        assert_eq!(
            item["changes"],
            json!([{ "field": "retention.keepDaily", "was": 90, "now": 1 }]),
            "[{name}] {item}"
        );
        assert_eq!(item["actor"]["name"], "admin", "[{name}]");
        assert_eq!(item["outcome"], "done", "[{name}]");

        let item = update(2, spec(1, &paths[..299])).await;
        assert_eq!(
            change(&item, "paths")["removed"],
            json!(["/srv/p299"]),
            "[{name}] {item}"
        );

        let many: Vec<String> = (0..5000).map(|i| format!("/data/n{i:05}")).collect();
        let item = update(3, spec(90, &many)).await;
        assert_eq!(
            change(&item, "retention.keepDaily"),
            json!({ "field": "retention.keepDaily", "was": 1, "now": 90 }),
            "[{name}]"
        );
        assert_eq!(change(&item, "paths")["added_total"], 5000, "[{name}]");
        // What a record cuts off is in no column either.
        let longest: i64 = sqlx::query_scalar(
            "SELECT CAST(MAX(octet_length(search)) AS BIGINT) FROM audit_events",
        )
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        assert!(longest < 40_000, "[{name}] {longest}");

        // A process that dies right after the commit.
        ts.state().audit.hooks.skip_finish.store(true, SeqCst);
        let item = update(4, spec(7, &many)).await;
        assert_eq!(change(&item, "retention.keepDaily")["now"], 7, "[{name}]");
        ts.stop().await;
    }
}

/// Makes the database silently drop every new row of `table` whose
/// `column` is `value`, as if someone else had written first.
async fn drop_inserts(ts: &TestServer, table: &str, column: &str, value: &str) {
    match ts.state().db.dialect {
        Dialect::Sqlite => {
            sql(
                ts,
                format!(
                    "CREATE TRIGGER drop_insert BEFORE INSERT ON {table} \
                     WHEN NEW.{column} = '{value}' BEGIN SELECT RAISE(IGNORE); END"
                ),
            )
            .await
        }
        Dialect::Postgres => {
            sql(
                ts,
                format!(
                    "CREATE FUNCTION drop_insert() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN RETURN NULL; END $$; \
                     CREATE TRIGGER drop_insert BEFORE INSERT ON {table} FOR EACH ROW \
                     WHEN (NEW.{column} = '{value}') EXECUTE FUNCTION drop_insert()"
                ),
            )
            .await
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_records_each_policy() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.create_local_repository("main").await;
        let apply = async |documents: &[String], dry_run: bool| {
            let body = json!({
                "documents": [{ "source": "p.yaml", "yaml": documents.join("---\n") }],
                "prune": true,
                "dry_run": dry_run,
            });
            api.post("/api/v1/policies/apply", &body).await
        };
        let a = yaml("a", "  paths: [/etc]\n");
        let b = yaml("b", "  paths: [/etc]\n");
        let b2 = yaml("b", "  paths: [/etc, /srv]\n");
        let c = yaml("c", "  paths: [/etc]\n  retention: { keepLast: 3 }\n");
        ok(apply(&[b.clone(), c], false).await, 200).await;
        ok(apply(&[a.clone(), b2.clone()], false).await, 200).await;

        let whole = newest(&api, "policy.apply").await;
        assert_eq!(whole["count"], 3, "[{name}] {whole}");
        assert_eq!(whole["details"]["dry_run"], false, "[{name}]");
        let created = newest(&api, "policy.create").await;
        let updated = newest(&api, "policy.update").await;
        let deleted = newest(&api, "policy.delete").await;
        assert_eq!(created["object"]["name"], "a", "[{name}] {created}");
        assert_eq!(updated["object"]["name"], "b", "[{name}] {updated}");
        assert_eq!(change(&updated, "paths")["added"], json!(["/srv"]));
        assert_eq!(deleted["object"]["name"], "c", "[{name}] {deleted}");
        assert_eq!(change(&deleted, "retention.keepLast")["was"], 3);
        for item in [&created, &updated, &deleted] {
            assert_eq!(item["actor"], whole["actor"], "[{name}] {item}");
            assert_eq!(item["outcome"], "done", "[{name}] {item}");
        }

        // The log fails inside the transaction of the change.
        ts.refuse_audit_records("NEW.kind = 'outcome'", "P0001")
            .await;
        let response = apply(&[a.clone(), b.clone()], false).await;
        assert!(response.status().is_server_error(), "[{name}]");
        ts.accept_audit_records().await;
        let paths = ok(api.get("/api/v1/policies/b").await, 200).await;
        assert_eq!(paths["revision"], 2, "[{name}] {paths}");

        let updates = count_of(&api, "policy.update").await;
        ok(apply(&[a.clone(), b.clone()], true).await, 200).await;
        let dry = newest(&api, "policy.apply").await;
        assert_eq!(dry["details"]["dry_run"], true, "[{name}] {dry}");
        assert_eq!(dry["count"], Value::Null, "[{name}] {dry}");
        assert_eq!(count_of(&api, "policy.update").await, updates, "[{name}]");

        // The third write fails: nothing of the first two is told.
        let creates = count_of(&api, "policy.create").await;
        drop_inserts(&ts, "policies", "name", "z3").await;
        let more = ["z1", "z2", "z3"].map(|n| yaml(n, "  paths: [/etc]\n"));
        let response = apply(&[a, b2, more.join("---\n")], false).await;
        assert_eq!(response.status(), 409, "[{name}]");
        let failed = newest(&api, "policy.apply").await;
        assert_eq!(failed["outcome"], "failed", "[{name}] {failed}");
        assert_eq!(count_of(&api, "policy.create").await, creates, "[{name}]");
        ts.stop().await;
    }
}

/// Every leaf of `value` below `path` that no list names.
fn undecided(path: &str, value: &Value, out: &mut Vec<String>) {
    let mut lists = audit::POLICY.iter().chain(audit::POLICY_HIDDEN);
    if lists.any(|field| field.path == path) {
        return;
    }
    let Value::Object(fields) = value else {
        out.push(path.to_string());
        return;
    };
    for (key, value) in fields {
        let dot = if path.is_empty() { "" } else { "." };
        undecided(&format!("{path}{dot}{key}"), value, out);
    }
}

/// A new field of a policy does not compile here until it has a value, and then
/// fails until a list says whether the log may show it.
#[test]
fn every_policy_field_is_decided() {
    let guests = || ProxmoxGuests {
        vmids: vec![100],
        pool: Some("prod".into()),
        tags: vec!["web".into()],
        verify_every: Some(7),
    };
    let database = || DatabaseSource {
        databases: vec!["app".into()],
        exclude_databases: vec!["tmp".into()],
        non_transactional: Some(NonTransactional::Lock),
        mode: Some(PgMode::Physical),
    };
    let hook = || Hook {
        script: Some("a.sh".into()),
        command: Some("/bin/true".into()),
        args: vec!["-x".into()],
        timeout: Some("1m".into()),
    };
    let sources = [
        Source::Files(FilesSource {}),
        Source::ProxmoxVm(guests()),
        Source::ProxmoxCt(guests()),
        Source::Postgres(database()),
        Source::Mysql(database()),
    ];
    for source in sources {
        let spec = PolicySpec {
            repository: "main".into(),
            selector: Selector {
                match_labels: BTreeMap::from([("env".into(), "prod".into())]),
                hosts: Some(vec!["h1".into()]),
            },
            source: Some(source),
            paths: vec!["/etc".into()],
            exclude: vec!["*.log".into()],
            one_file_system: true,
            exclude_caches: true,
            hooks: Hooks {
                before: vec![hook()],
                after: vec![hook()],
            },
            schedule: Some(Schedule {
                cron: "0 1 * * *".into(),
                timezone: Some("UTC".into()),
                jitter: Some("1m".into()),
                catch_up_window: Some("1h".into()),
            }),
            retention: Some(Retention {
                keep_last: Some(1),
                keep_within: Some("1d".into()),
                keep_daily: Some(1),
                keep_weekly: Some(1),
                keep_monthly: Some(1),
                include_stdin: true,
            }),
            limits: Some(Limits {
                upload_rate: Some("1MiB".into()),
                nice: Some(1),
                ionice_class: Some(IoniceClass::BestEffort),
                ionice_level: Some(1),
                max_runtime: Some("1h".into()),
            }),
            alerts: Some(Alerts {
                max_age: Some("1d".into()),
            }),
        };
        let mut left = Vec::new();
        undecided("", &json!(spec), &mut left);
        assert_eq!(
            left,
            Vec::<String>::new(),
            "add them to POLICY or POLICY_HIDDEN"
        );
    }
    let lists = [
        audit::POLICY.len() + audit::POLICY_HIDDEN.len(),
        audit::GC_SETTINGS.len(),
        audit::CHECK_SETTINGS.len(),
        audit::CHANNEL.len() + 2,
        audit::REPOSITORY.len() + 4,
        audit::TOKEN.len() + 1,
    ];
    assert!(lists.iter().all(|len| *len <= MAX_CHANGES), "{lists:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_show_was_and_now() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        seed_host(&ts, &repo).await;
        let hidden = |field: &str| json!({ "field": field, "secret": true });

        // A policy whose hook changes only its argument.
        let hooked = |arg: &str| {
            let spec = format!(
                "  paths: [/etc]\n  hooks:\n    before:\n      - command: /bin/true\n        \
                 args: [{arg}]\n"
            );
            yaml("hooked", &spec)
        };
        let body = json!({ "yaml": hooked("first-password") });
        ok(api.post("/api/v1/policies", &body).await, 201).await;
        let body = json!({ "base_revision": 1, "yaml": hooked("second-password") });
        ok(api.put("/api/v1/policies/hooked", &body).await, 200).await;
        let item = newest(&api, "policy.update").await;
        assert_eq!(item["changes"], json!([hidden("hooks.before")]), "[{name}]");
        assert!(!item.to_string().contains("password"), "[{name}] {item}");

        let gc = json!({
            "enabled": false, "cron": "0 3 * * 0", "timezone": "UTC", "pause": "96h",
            "repack_below_pct": 60, "max_repack": "5GiB",
        });
        let path = format!("/api/v1/repositories/{repo}/gc/settings");
        ok(api.put(&path, &gc).await, 200).await;
        let item = newest(&api, "gc.change_settings").await;
        assert_eq!(change(&item, "pause")["now"], 96 * 3600, "[{name}] {item}");
        assert_eq!(change(&item, "repack_below_pct")["now"], 60, "[{name}]");

        let level = |cron: &str| json!({ "enabled": true, "cron": cron, "timezone": "UTC" });
        let checks = |cron: &str| {
            json!({
                "structure": level(cron),
                "packs": level("0 2 * * 0"),
                "restore": level("0 3 1 * *"),
            })
        };
        let path = format!("/api/v1/repositories/{repo}/checks/settings");
        ok(api.put(&path, &checks("0 1 * * *")).await, 200).await;
        ok(api.put(&path, &checks("0 4 * * *")).await, 200).await;
        let item = newest(&api, "check.change_settings").await;
        assert_eq!(
            item["changes"],
            json!([{ "field": "structure.cron", "was": "0 1 * * *", "now": "0 4 * * *" }]),
            "[{name}]"
        );

        let email = |name: &str, types: &[&str], to: &[&str], secret: &str| {
            json!({
                "type": "email", "name": name, "alert_types": types, "secret": secret,
                "settings": {
                    "smtp_host": "smtp.example", "port": 587, "security": "starttls",
                    "username": "robot", "from": "a@example.com", "recipients": to,
                },
            })
        };
        let body = email("mail", &["backup_failed"], &["b@example.com"], "one");
        let made = ok(api.post("/api/v1/notifications/channels", &body).await, 201).await;
        let path = format!(
            "/api/v1/notifications/channels/{}",
            made["id"].as_str().unwrap()
        );
        let body = email(
            "post",
            &["backup_failed", "agent_offline"],
            &["b@example.com", "c@example.com"],
            "two",
        );
        ok(api.put(&path, &body).await, 200).await;
        let item = newest(&api, "channel.update").await;
        assert_eq!(change(&item, "name")["now"], "post", "[{name}] {item}");
        assert_eq!(
            change(&item, "alert_types")["added"],
            json!(["agent_offline"])
        );
        assert_eq!(
            change(&item, "settings.to")["added"],
            json!(["c@example.com"])
        );
        assert_eq!(change(&item, "secret"), hidden("secret"), "[{name}]");
        let hook = |url: &str| {
            json!({
                "type": "webhook", "name": "hook", "secret": "bearer",
                "settings": { "url": url },
            })
        };
        let body = hook("https://hooks.example/first-token");
        let made = ok(api.post("/api/v1/notifications/channels", &body).await, 201).await;
        let path = format!(
            "/api/v1/notifications/channels/{}",
            made["id"].as_str().unwrap()
        );
        ok(
            api.put(&path, &hook("https://hooks.example/second-token"))
                .await,
            200,
        )
        .await;
        let item = newest(&api, "channel.update").await;
        assert_eq!(change(&item, "settings.url"), hidden("settings.url"));
        assert!(!item.to_string().contains("-token"), "[{name}] {item}");

        let body = json!({ "labels": [{ "key": "env", "value": "prod" }] });
        ok(api.put("/api/v1/hosts/web-01/labels", &body).await, 200).await;
        let item = newest(&api, "host.set_labels").await;
        assert_eq!(change(&item, "labels")["added"], json!(["env=prod"]));

        let body = json!({ "name": "ci", "scopes": ["snapshots:read"], "expires_in_days": 30 });
        ok(api.post("/api/v1/tokens", &body).await, 201).await;
        let item = newest(&api, "token.create").await;
        assert_eq!(change(&item, "scopes")["added"], json!(["snapshots:read"]));
        assert!(
            change(&item, "expires_at")["now"].is_i64(),
            "[{name}] {item}"
        );

        let snapshot = crate::guest_restore::files_snapshot(&ts, &repo).await;
        let body = json!({ "suspicious": true, "reason": "odd" });
        let path = format!("/api/v1/snapshots/{snapshot}/suspicious");
        ok(api.put(&path, &body).await, 200).await;
        let item = newest(&api, "snapshot.set_suspicious").await;
        assert_eq!(
            item["changes"],
            json!([{ "field": "suspicious", "was": false, "now": true }]),
            "[{name}]"
        );

        let body = json!({ "email": "ops@example.com" });
        ok(api.put("/api/v1/account", &body).await, 200).await;
        let item = newest(&api, "account.update").await;
        assert_eq!(item["changes"], json!([hidden("email")]), "[{name}]");
        assert!(!item.to_string().contains("ops@"), "[{name}] {item}");
        ts.stop().await;
    }
}

/// A repository made by the wizard, then given a new key for its hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repository_is_recorded_without_its_keys() {
    const BUCKET: &str = "audit";
    for backend in backends() {
        let name = backend.name();
        let minio = MinioServer::start().await;
        minio.create_bucket(BUCKET).await;
        let policy = lodestore_format::store::policy::agent_minio_policy_json(BUCKET, "");
        let first = minio.create_user_with_policy(BUCKET, &policy).await;
        let server = minio.root_credentials();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let plain = minio.endpoint();
        let key = |(id, secret): &(String, String)| json!({ "access_key_id": id, "secret_access_key": secret });
        let draft = json!({
            "name": "cloud",
            "location": { "backend": "s3", "options": {
                "bucket": BUCKET, "endpoint": plain, "path_style": "true",
            } },
            "server_credentials": key(&server),
            "agent_credentials": key(&first),
            "accept_weaker_guarantee": true,
        });
        let started = ok(api.post("/api/v1/repositories/wizard", &draft).await, 201).await;
        let recovery = started["recovery_key"].as_str().unwrap();
        let body = json!({
            "password": "a long enough password",
            "recovery_key_last_group": recovery.rsplit('-').next().unwrap(),
        });
        let path = format!(
            "/api/v1/repositories/wizard/{}/commit",
            started["wizard_id"].as_str().unwrap()
        );
        let made = ok(api.post(&path, &body).await, 201).await;
        let item = newest(&api, "repository.create").await;
        assert_eq!(item["object"]["name"], "cloud", "[{name}] {item}");
        assert_eq!(change(&item, "bucket")["now"], BUCKET, "[{name}]");
        assert_eq!(change(&item, "endpoint")["now"], plain, "[{name}] {item}");
        assert_eq!(change(&item, "agentCredentials")["secret"], true);
        for secret in [&server.1, &first.1, recovery] {
            assert!(!item.to_string().contains(secret), "[{name}] {item}");
        }

        let second = minio.create_user_with_policy(BUCKET, &policy).await;
        let path = format!(
            "/api/v1/repositories/{}/agent-key",
            made["id"].as_str().unwrap()
        );
        ok(api.put(&path, &key(&second)).await, 200).await;
        let item = newest(&api, "repository.replace_agent_key").await;
        assert_eq!(
            item["changes"],
            json!([{ "field": "agentCredentials", "secret": true }]),
            "[{name}]"
        );
        assert!(!item.to_string().contains(&second.1), "[{name}] {item}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_run_is_not_called_failed() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        seed_host(&ts, &repo).await;
        for policy in ["first", "second"] {
            let body = json!({ "yaml": yaml(policy, "  paths: [/etc]\n") });
            ok(api.post("/api/v1/policies", &body).await, 201).await;
        }
        // The job of the second policy is not queued.
        drop_inserts(&ts, "jobs", "policy_name", "second").await;
        let response = api.post("/api/v1/hosts/web-01/run", &json!({})).await;
        assert_eq!(response.status(), 409, "[{name}]");
        let item = newest(&api, "host.run").await;
        assert_eq!(item["outcome"], "unknown", "[{name}] {item}");
        assert_eq!(item["code"], "conflict", "[{name}] {item}");
        assert_eq!(
            item["details"]["policies"]["items"],
            json!(["first", "second"]),
            "[{name}] {item}"
        );

        // The host is revoked, and what is done after the commit fails.
        sql(&ts, "ALTER TABLE jobs RENAME TO jobs_away").await;
        let response = api.post("/api/v1/hosts/web-01/revoke", &json!({})).await;
        assert!(response.status().is_server_error(), "[{name}]");
        let item = newest(&api, "host.revoke").await;
        assert_eq!(item["outcome"], "unknown", "[{name}] {item}");
        assert_eq!(change(&item, "status")["now"], "revoked", "[{name}]");
        let status: String = sqlx::query_scalar("SELECT status FROM agents WHERE id = 'web-01'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(status, "revoked", "[{name}]");
        sql(&ts, "ALTER TABLE jobs_away RENAME TO jobs").await;
        ts.stop().await;
    }
}

/// A repository `main` with a snapshot of `count` files; its id and the paths of
/// the files as a request names them.
async fn tree_snapshot(ts: &TestServer, repo: &str, count: usize) -> (String, Vec<String>) {
    let store = LocalFsStore::new(ts.local_repo_root("main"));
    let opened = Repository::open(&store, b"test-password").await.unwrap();
    let keys = opened.read_keys().write_keys(opened.config_hash());
    let mut writer = Writer::new(&store, keys, opened.config()).await.unwrap();
    let data = tempfile::tempdir_in(ts.dir.path()).unwrap();
    let base = data.path().canonicalize().unwrap();
    let paths = (0..count).map(|i| {
        let path = base.join(format!("f{i:02}"));
        std::fs::write(&path, b"data").unwrap();
        BASE64URL_NOPAD.encode(path.to_str().unwrap().as_bytes())
    });
    let paths: Vec<String> = paths.collect();
    let outcome = writer
        .backup(&[base], BackupOptions::default(), &|_| {})
        .await
        .unwrap();
    let snapshot = hex32(&outcome.snapshot_id);
    ingest_snapshot(ts.state(), repo, &snapshot, None)
        .await
        .unwrap();
    (snapshot, paths)
}

async fn restore_jobs(ts: &TestServer) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE kind = 'restore'")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
}

/// Asks for a restore and returns what the log says of it, after checking what
/// every kind of restore says alike.
async fn restored(api: &Api, url: &str, body: &Value, target: &str) -> Value {
    let made = ok(api.post(url, body).await, 201).await;
    let item = newest(api, "restore.start").await;
    assert_eq!(item["outcome"], "running", "{item}");
    assert_eq!(
        item["follow"],
        json!({ "kind": "job", "id": made["job_id"] }),
        "{item}"
    );
    assert_eq!(item["object"]["kind"], "host", "{item}");
    let details = &item["details"];
    assert!(details["snapshot"].is_string(), "{item}");
    assert!(details["snapshot_at"].is_i64(), "{item}");
    assert_eq!(details["target_host_id"], target, "{item}");
    assert!(details["target_host"].is_string(), "{item}");
    assert_eq!(details["replace"], false, "{item}");
    item
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_kind_of_restore_is_described() {
    for backend in backends() {
        let name = backend.name();

        // Files.
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "web").await;
        set_capabilities(&ts, &host, r#"["restore_v1","restore_roots_v1"]"#).await;
        let (snapshot, paths) = tree_snapshot(&ts, &repo, 12).await;
        let files = |items: &[String]| {
            json!({
                "snapshot_id": snapshot, "items": items, "target_host_id": host.id,
                "destination": "/srv/restore", "in_place": false,
                "conflict": "skip_existing", "restore_owners": false, "accept_unverified": true,
            })
        };
        // The log fails in the transaction that queues the job.
        ts.refuse_audit_records("NEW.kind = 'outcome'", "P0001")
            .await;
        let response = api.post("/api/v1/restores", &files(&paths)).await;
        let (status, text) = (response.status(), response.text().await.unwrap());
        assert!(status.is_server_error(), "[{name}] {status} {text}");
        assert_eq!(restore_jobs(&ts).await, 0, "[{name}]");
        ts.accept_audit_records().await;

        let item = restored(&api, "/api/v1/restores", &files(&paths), &host.id).await;
        let details = &item["details"];
        assert_eq!(details["kind"], "files", "[{name}] {item}");
        assert_eq!(details["destination"], "/srv/restore", "[{name}]");
        assert_eq!(details["paths"]["total"], 12, "[{name}] {item}");
        assert_eq!(details["paths"]["items"].as_array().unwrap().len(), 10);
        let all = [BASE64URL_NOPAD.encode(b"/")];
        let item = restored(&api, "/api/v1/restores", &files(&all), &host.id).await;
        assert_eq!(item["details"]["paths"], "all", "[{name}] {item}");
        ts.stop().await;

        // A container and a virtual machine.
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "pve1").await;
        set_capabilities(
            &ts,
            &host,
            r#"["restore_v1","restore_roots_v1","guest_restore_ct_v1","guest_restore_vm_v1",
                "source:proxmox-ct","source:proxmox-vm"]"#,
        )
        .await;
        let ct = write_ct(&ts, &repo, &host, 200, CONFIG, None).await;
        let config = "boot: order=scsi0\nmemory: 2048\nname: web\n\
                      scsi0: local-lvm:vm-201-disk-0,size=10G\n";
        let vm = write_vm(&ts, &repo, &host, (201, config), &["scsi0"]).await;
        let mut facts = node_facts("c1", "pve1", Vec::new());
        facts.plugin_current = true;
        seed_facts(&ts, &host, facts, 0).await;
        let url = "/api/v1/restores/guest";
        let body = json!({
            "snapshot_id": ct, "target_host_id": host.id, "storage": "local-lvm", "vmid": 105,
        });
        let item = restored(&api, url, &body, &host.id).await;
        let details = &item["details"];
        assert_eq!(details["kind"], "ct", "[{name}] {item}");
        assert_eq!(details["node"], "pve1", "[{name}]");
        assert_eq!(details["vmid"], 105, "[{name}]");
        assert_eq!(details["storage"], "local-lvm", "[{name}]");
        assert_eq!(item["object"]["id"], host.id, "[{name}]");

        ok(
            api.get(&format!(
                "/api/v1/restore/snapshots/{vm}/vm-config?host_id={}",
                host.id
            ))
            .await,
            200,
        )
        .await;
        let item = newest(&api, "download.vm_config").await;
        assert_eq!(item["details"]["snapshot"], vm, "[{name}] {item}");
        assert_eq!(item["object"]["id"], host.id, "[{name}] {item}");

        let body = json!({ "snapshot_id": vm, "target_host_id": host.id, "vmid": 106 });
        let item = restored(&api, url, &body, &host.id).await;
        assert_eq!(item["details"]["kind"], "vm", "[{name}] {item}");
        assert_eq!(item["details"]["vmid"], 106, "[{name}]");
        ts.stop().await;

        // A database.
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        set_capabilities(
            &ts,
            &host,
            r#"["restore_v1","restore_roots_v1","db_restore_v1"]"#,
        )
        .await;
        let facts = db_jobs::facts(vec![db_jobs::postgres("7", 5432, &["app"])]);
        db_jobs::seed_facts(&ts, &host, &facts).await;
        let backup = db_jobs::pg_backup(7, 16384);
        let snapshot = db_snapshot(&ts, &repo, &host, ("postgres", backup)).await;
        let body = json!({
            "snapshot_id": snapshot, "target_host_id": host.id, "server_id": "7",
            "mode": "new", "name": "app_copy",
        });
        let item = restored(&api, "/api/v1/restores/database", &body, &host.id).await;
        let details = &item["details"];
        assert_eq!(details["kind"], "database", "[{name}] {item}");
        assert_eq!(details["engine"], "postgres", "[{name}] {item}");
        assert_eq!(details["database"], "app_copy", "[{name}]");
        assert_eq!(details["source_database"], "app", "[{name}]");
        ts.stop().await;

        // A cluster at a point in time.
        let mut pg = Pg::start(&backend).await;
        let api = pg.ts.api().await;
        let caps = r#"["restore_v1","restore_roots_v1","pg_pitr_v1"]"#;
        set_capabilities(&pg.ts, &pg.host, caps).await;
        let roots = json!({ "restore": { "pitr_roots": ["/var/lib/lodestore-pitr"] } });
        sql(
            &pg.ts,
            format!(
                "UPDATE agents SET facts_json = '{roots}' WHERE id = '{}'",
                pg.host.id
            ),
        )
        .await;
        cluster_base(&pg, 3, 1).await;
        pg.wal(1, &[3, 4, 5], &[(3 * SEG + 0x28, 3 * SEG + 0x228)])
            .await;
        let body = json!({
            "host_id": pg.host.id, "sysid": SYSID.to_string(), "target": { "kind": "latest" },
        });
        let item = restored(&api, "/api/v1/restores/postgres-pitr", &body, &pg.host.id).await;
        let details = &item["details"];
        assert_eq!(details["kind"], "pitr", "[{name}] {item}");
        assert_eq!(details["target_kind"], "latest", "[{name}] {item}");
        assert!(
            details["directory"]
                .as_str()
                .is_some_and(|d| d.starts_with("/var/lib/lodestore-pitr")),
            "[{name}] {item}"
        );
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_is_described() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let (snapshot, paths) = tree_snapshot(&ts, &repo, 2).await;
        let body = json!({ "snapshot_id": snapshot, "items": paths, "format": "zip" });
        let made = ok(api.post("/api/v1/downloads", &body).await, 201).await;
        assert_eq!(count_of(&api, "download.archive").await, 0, "[{name}]");
        let link = format!("/api/v1/downloads/{}/archive", made["id"].as_str().unwrap());
        let response = api.get(&link).await;
        assert_eq!(response.status(), 200, "[{name}]");
        response.bytes().await.unwrap();
        let item = newest(&api, "download.archive").await;
        assert_eq!(item["actor"]["name"], "admin", "[{name}] {item}");
        assert_eq!(
            item["follow"],
            json!({ "kind": "download", "id": made["id"] }),
            "[{name}] {item}"
        );
        let details = &item["details"];
        assert_eq!(details["snapshot"], snapshot, "[{name}] {item}");
        assert_eq!(details["format"], "zip", "[{name}] {item}");
        assert_eq!(details["paths"]["total"], 2, "[{name}] {item}");

        assert_eq!(api.get(&link).await.status(), 404, "[{name}]");
        let again = newest(&api, "download.archive").await;
        assert_ne!(again["seq"], item["seq"], "[{name}]");
        assert_eq!(again["outcome"], "failed", "[{name}] {again}");
        ts.stop().await;
    }
}

/// The prefix of every value the sweep sends.
const MARK: &str = "cnry-";

/// The markers a request may carry that the log shows, and why.
const SHOWN: &[(&str, &str)] = &[
    (
        "cnry-post-api-v1-auth-login-username",
        "who tried to sign in",
    ),
    ("cnry-user", "the name of an account"),
    (
        "cnry-post-api-v1-users-username",
        "the name of an account the sweep made",
    ),
    (
        "cnry-post-api-v1-notifications-channels-name",
        "the name of a channel the sweep made",
    ),
    (
        "cnry-post-api-v1-notifications-channels-settings-chat_id",
        "the chat a channel writes to",
    ),
    ("cnry-manager", "who applied the policies"),
    ("cnry-token", "the name of a token"),
    ("cnry-label", "host labels"),
    ("cnry-path", "what a policy backs up"),
    ("cnry-exclude", "what a policy leaves out"),
    ("cnry-destination", "where a restore writes"),
    ("cnry-channel", "the name of a channel"),
    (
        "cnry-smtp",
        "the mail server, its sender, user and recipient",
    ),
    ("cnry-repo", "the name and folder of a repository"),
    (
        "cnry-gap",
        "why an admin acknowledged a gap or left a repository out",
    ),
];

/// Actions with a request body that the sweep cannot make succeed, and why.
const NO_SUCCESS: &[(&str, &str)] = &[
    (
        "agent_update.start",
        "takes host ids and a flag, and needs a signed agent release",
    ),
    (
        "repository.replace_agent_options",
        "needs a storage emulator: agent_options_replacement_is_never_echoed",
    ),
    ("repository.replace_host_key", "needs an SFTP server"),
];

/// Every marker `text` carries.
fn markers(text: &str, into: &mut BTreeSet<String>) {
    for (start, _) in text.match_indices(MARK) {
        let end = text[start..]
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .map_or(text.len(), |length| start + length);
        into.insert(text[start..end].to_string());
    }
}

/// Values that fit `schema`, one for each variant it allows, every free string a
/// marker named after its field.
fn fitting(spec: &Value, schema: &Value, name: &str, depth: u8) -> Vec<Value> {
    if depth > 8 {
        return vec![Value::Null];
    }
    let of = |schema: &Value, name: &str| fitting(spec, schema, name, depth + 1);
    if let Some(reference) = schema["$ref"].as_str() {
        let target = reference.trim_start_matches('#');
        return of(spec.pointer(target).expect(reference), name);
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(variants) = schema[key].as_array() {
            let mut out = Vec::new();
            for variant in variants.iter().filter(|v| v["type"] != "null") {
                out.extend(of(variant, name));
            }
            return out;
        }
    }
    if let Some(parts) = schema["allOf"].as_array() {
        let mut merged = serde_json::Map::new();
        for part in parts {
            if let Some(Value::Object(fields)) = of(part, name).into_iter().next() {
                merged.extend(fields);
            }
        }
        return vec![Value::Object(merged)];
    }
    if let Some(values) = schema["enum"].as_array() {
        return vec![values[0].clone()];
    }
    let kind = match &schema["type"] {
        Value::Array(kinds) => kinds.iter().find(|k| *k != "null").cloned(),
        kind => Some(kind.clone()),
    };
    match kind.as_ref().and_then(Value::as_str) {
        Some("string") => vec![Value::from(format!("{MARK}{name}"))],
        Some("integer" | "number") => vec![Value::from(1)],
        Some("boolean") => vec![Value::from(true)],
        Some("array") => of(&schema["items"], name)
            .into_iter()
            .map(|item| json!([item]))
            .collect(),
        _ => {
            let mut base = serde_json::Map::new();
            let mut others = Vec::new();
            for (field, schema) in schema["properties"].as_object().into_iter().flatten() {
                let mut values = of(schema, &format!("{name}-{field}")).into_iter();
                if let Some(first) = values.next() {
                    base.insert(field.clone(), first);
                }
                others.extend(values.map(|value| (field.clone(), value)));
            }
            if schema["additionalProperties"].is_object() {
                for value in of(&schema["additionalProperties"], &format!("{name}-value")) {
                    base.insert(format!("{MARK}{name}-key"), value);
                }
            }
            let mut out = vec![Value::Object(base.clone())];
            for (field, value) in others {
                let mut body = base.clone();
                body.insert(field, value);
                out.push(Value::Object(body));
            }
            out
        }
    }
}

/// What the sweep sent and was told.
#[derive(Default)]
struct Sweep {
    sent: BTreeSet<String>,
    /// How many answers were 2xx, 4xx and 5xx.
    answers: [usize; 3],
}

impl Sweep {
    async fn call(
        &mut self,
        api: &Api,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        if let Some(body) = body {
            markers(&body.to_string(), &mut self.sent);
        }
        let response = api.request(method.clone(), path, body).await;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        match status / 100 {
            4 => self.answers[1] += 1,
            // Storage that is not there.
            5 => {
                assert_eq!(status, 502, "{method} {path} {body:?}: {text}");
                self.answers[2] += 1;
            }
            _ => self.answers[0] += 1,
        }
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// A request that has to succeed.
    async fn does(&mut self, api: &Api, method: Method, path: &str, body: Value) -> Value {
        let (status, got) = self.call(api, method.clone(), path, Some(&body)).await;
        assert!(status < 300, "{method} {path}: {status} {got}");
        got
    }
}

/// The secret of a link the server issued.
fn link_secret(link: &Value) -> String {
    let url = link["url"].as_str().expect("a link");
    url.split('#').nth(1).expect("a secret").to_string()
}

/// Every column of every record.
async fn whole_log(ts: &TestServer) -> String {
    let rows = sqlx::query("SELECT * FROM audit_events")
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
    let mut out = String::new();
    for row in &rows {
        for i in 0..row.len() {
            let value = row
                .try_get::<String, _>(i)
                .or_else(|_| row.try_get::<i64, _>(i).map(|n| n.to_string()))
                .unwrap_or_else(|e| panic!("{}: {e}", row.column(i).name()));
            out.push_str(&value);
            out.push('\n');
        }
    }
    out
}

/// Starts a repository in a folder of its own and returns its recovery key; the
/// folder keeps it for another server to connect.
async fn elsewhere(ts: &TestServer, dir: &Path, password: &str) -> String {
    let api = ts.api().await;
    let name = dir.file_name().unwrap().to_str().unwrap();
    let draft = json!({
        "name": name,
        "location": { "backend": "local", "options": { "path": dir.display().to_string() } },
        "accept_weaker_guarantee": true,
    });
    let started = ok(api.post("/api/v1/repositories/wizard", &draft).await, 201).await;
    let recovery = started["recovery_key"].as_str().unwrap().to_string();
    let body = json!({
        "password": password,
        "recovery_key_last_group": recovery.rsplit('-').next().unwrap(),
    });
    let path = format!(
        "/api/v1/repositories/wizard/{}/commit",
        started["wizard_id"].as_str().unwrap()
    );
    ok(api.post(&path, &body).await, 201).await;
    recovery
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_reaches_the_log() {
    const BUCKET: &str = "sweep";
    let logs = crate::common::capture_logs();
    let spec = serde_json::to_value(lodestore_server::api::openapi()).unwrap();
    for backend in backends() {
        let name = backend.name();
        let minio = MinioServer::start().await;
        minio.create_bucket(BUCKET).await;
        let policy = lodestore_format::store::policy::agent_minio_policy_json(BUCKET, "");
        let first = minio.create_user_with_policy(BUCKET, &policy).await;
        let second = minio.create_user_with_policy(BUCKET, &policy).await;
        let root = minio.root_credentials();

        // Repositories of another server, to connect.
        let other = TestServer::start(&backend).await;
        let folders = tempfile::tempdir().unwrap();
        let by_password = folders.path().join("cnry-repo-password");
        let by_key = folders.path().join("cnry-repo-key");
        elsewhere(&other, &by_password, "cnry-connect-password").await;
        let recovery = elsewhere(&other, &by_key, "cnry-unused-password").await;
        other.stop().await;

        let mut secrets = vec![
            ADMIN_PASSWORD.to_string(),
            root.1.clone(),
            first.0.clone(),
            first.1.clone(),
            second.0.clone(),
            second.1.clone(),
            recovery.clone(),
        ];
        let mut sweep = Sweep::default();

        logs.take();
        let ts = TestServer::start_with(&backend, |c| c.admin_password = None).await;
        let token = setup_token(setup_lines(&logs.take())[0]);
        let body = json!({ "token": token, "username": "admin", "password": ADMIN_PASSWORD });
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/setup", ts.rest_url()))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "[{name}] setup");
        secrets.push(token);
        let api = ts.api().await;
        secrets.push(api.csrf().to_string());
        secrets.push(api.cookie().split('=').nth(1).unwrap().to_string());

        // Every route that changes something, with a marker in every string.
        let leaving = ts.api().await;
        for (method, path) in operations() {
            if method == "GET" {
                continue;
            }
            let operation = &spec["paths"][&path][method.to_ascii_lowercase()];
            let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
            let route = format!("{method}{path}")
                .to_ascii_lowercase()
                .replace(|c: char| !c.is_ascii_alphanumeric(), "-");
            let bodies = match schema {
                Value::Null => vec![None],
                schema => fitting(&spec, schema, &route, 0)
                    .into_iter()
                    .map(Some)
                    .collect(),
            };
            let by = if path.ends_with("/logout") {
                &leaving
            } else {
                &api
            };
            for body in bodies {
                let method = Method::from_bytes(method.as_bytes()).unwrap();
                sweep
                    .call(by, method, &concrete(&path), body.as_ref())
                    .await;
            }
        }
        let swept: i64 = sqlx::query_scalar("SELECT MAX(seq) FROM audit_events")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();

        // Each action with a body, succeeding.
        let repo = ts.create_local_repository("main").await;
        sweep
            .does(
                &api,
                Method::POST,
                "/api/v1/auth/step-up",
                json!({ "password": ADMIN_PASSWORD }),
            )
            .await;
        sweep
            .does(
                &api,
                Method::PUT,
                "/api/v1/account",
                json!({ "email": "cnry-mail@example.com" }),
            )
            .await;

        let body = json!({ "username": "cnry-user", "role": "operator" });
        let made = sweep.does(&api, Method::POST, "/api/v1/users", body).await;
        let user = made["user"]["id"].as_str().expect("a user id").to_string();
        let link = link_secret(&made["link"]);
        let body = json!({ "token": link, "password": "cnry-first-password" });
        sweep
            .does(&api, Method::POST, "/api/v1/auth/link/accept", body)
            .await;
        secrets.push(link);
        let invited = Api::login(&ts.rest_url(), "cnry-user", "cnry-first-password").await;
        sweep
            .does(
                &invited,
                Method::POST,
                "/api/v1/account/password",
                json!({
                    "current_password": "cnry-first-password",
                    "new_password": "cnry-next-password",
                }),
            )
            .await;
        secrets.push(invited.csrf().to_string());
        secrets.push(invited.cookie().split('=').nth(1).unwrap().to_string());
        let path = format!("/api/v1/users/{user}/role");
        sweep
            .does(&api, Method::PUT, &path, json!({ "role": "viewer" }))
            .await;

        // The links the server issues later: a renewed invite and a reset.
        let body = json!({ "username": "cnry-user-two", "role": "viewer" });
        let other = sweep.does(&api, Method::POST, "/api/v1/users", body).await;
        secrets.push(link_secret(&other["link"]));
        for path in [
            format!(
                "/api/v1/users/{}/invite",
                other["user"]["id"].as_str().unwrap()
            ),
            format!("/api/v1/users/{user}/password-reset"),
        ] {
            let (status, got) = sweep.call(&api, Method::POST, &path, None).await;
            assert!(status < 300, "[{name}] {path}: {status} {got}");
            secrets.push(link_secret(&got));
        }

        let body = json!({
            "name": "cnry-token", "scopes": ["snapshots:read"], "expires_in_days": 30,
        });
        let made = sweep.does(&api, Method::POST, "/api/v1/tokens", body).await;
        secrets.push(made["token"].as_str().unwrap().to_string());
        let body = json!({
            "repository_id": repo,
            "labels": [{ "key": "cnry-label", "value": "cnry-label-value" }],
        });
        let made = sweep
            .does(&api, Method::POST, "/api/v1/join-tokens", body)
            .await;
        secrets.push(made["token"].as_str().unwrap().to_string());

        let host = enroll(&ts, &api, &repo, "web").await;
        set_capabilities(
            &ts,
            &host,
            r#"["restore_v1","restore_roots_v1","hooks_v1"]"#,
        )
        .await;
        let path = format!("/api/v1/hosts/{}/labels", host.id);
        let body = json!({ "labels": [{ "key": "cnry-label", "value": "cnry-label-host" }] });
        sweep.does(&api, Method::PUT, &path, body).await;

        let hooked = |argument: &str| {
            yaml(
                "swept",
                &format!(
                    "  selector:\n    hosts: [{}]\n  paths: [/cnry-path]\n  \
                     exclude: [cnry-exclude]\n  schedule:\n    cron: \"0 2 * * *\"\n  \
                     retention:\n    keepLast: 2\n  hooks:\n    before:\n      \
                     - command: /cnry-hook-command\n        args: [{argument}]\n    \
                     after:\n      - command: /cnry-hook-after\n",
                    host.id
                ),
            )
        };
        let body = json!({ "yaml": hooked("cnry-hook-argument") });
        sweep
            .does(&api, Method::POST, "/api/v1/policies", body)
            .await;
        let body = json!({ "base_revision": 1, "yaml": hooked("cnry-hook-changed") });
        sweep
            .does(&api, Method::PUT, "/api/v1/policies/swept", body)
            .await;
        let applied = hooked("cnry-hook-applied").replace("name: swept", "name: applied");
        let body = json!({
            "documents": [{ "source": "cnry-source.yaml", "yaml": applied }],
            "manager": "cnry-manager",
        });
        sweep
            .does(&api, Method::POST, "/api/v1/policies/apply", body)
            .await;
        let path = format!("/api/v1/hosts/{}/run", host.id);
        sweep
            .does(&api, Method::POST, &path, json!({ "policies": ["swept"] }))
            .await;
        let path = format!("/api/v1/hosts/{}/silence", host.id);
        sweep
            .does(&api, Method::PUT, &path, json!({ "duration": "hour" }))
            .await;
        sweep
            .does(
                &api,
                Method::PUT,
                "/api/v1/notifications/thresholds",
                json!({ "offline_after": "30m", "cert_days": 10 }),
            )
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receiver = format!("http://{}", listener.local_addr().unwrap());
        let answers = axum::Router::new().fallback(|| async { "ok" });
        tokio::spawn(async move { axum::serve(listener, answers).await });
        let channels = "/api/v1/notifications/channels";
        let slack = json!({
            "type": "slack", "name": "cnry-channel-slack",
            "secret": "https://hooks.slack.com/services/T0/B0/cnry-slack-url",
        });
        let email = json!({
            "type": "email", "name": "cnry-channel-mail", "secret": "cnry-mail-password",
            "settings": {
                "smtp_host": "cnry-smtp-host.example", "port": 587, "security": "starttls",
                "username": "cnry-smtp-user", "from": "cnry-smtp-from@example.com",
                "recipients": ["cnry-smtp-to@example.com"],
            },
        });
        let webhook = |secret: &str| {
            json!({
                "type": "webhook", "name": "cnry-channel-hook", "secret": secret,
                "settings": { "url": format!("{receiver}/cnry-webhook-path") },
            })
        };
        for body in [slack, email] {
            sweep.does(&api, Method::POST, channels, body).await;
        }
        let made = sweep
            .does(&api, Method::POST, channels, webhook("cnry-bearer"))
            .await;
        let path = format!("{channels}/{}", made["id"].as_str().unwrap());
        sweep
            .does(&api, Method::PUT, &path, webhook("cnry-bearer-next"))
            .await;
        let body = json!({ "channel": webhook("cnry-bearer-tested") });
        sweep
            .does(&api, Method::POST, &format!("{channels}/test"), body)
            .await;

        let connect = "/api/v1/repositories/connect";
        for (folder, password, key) in [
            (&by_password, Some("cnry-connect-password"), None),
            (&by_key, None, Some(recovery.as_str())),
        ] {
            let body = json!({
                "draft": {
                    "name": folder.file_name().unwrap().to_str().unwrap(),
                    "location": {
                        "backend": "local",
                        "options": { "path": folder.display().to_string() },
                    },
                    "accept_weaker_guarantee": true,
                },
                "password": password, "recovery_key": key,
            });
            sweep.does(&api, Method::POST, connect, body).await;
        }
        let key = |(id, secret): &(String, String)| json!({ "access_key_id": id, "secret_access_key": secret });
        let draft = json!({
            "name": "cnry-repo-cloud",
            "location": { "backend": "s3", "options": {
                "bucket": BUCKET, "endpoint": minio.endpoint(), "path_style": "true",
            } },
            "server_credentials": key(&root),
            "agent_credentials": key(&first),
            "accept_weaker_guarantee": true,
        });
        let started = sweep
            .does(&api, Method::POST, "/api/v1/repositories/wizard", draft)
            .await;
        let recovery = started["recovery_key"].as_str().unwrap().to_string();
        let body = json!({
            "password": "cnry-cloud-password",
            "recovery_key_last_group": recovery.rsplit('-').next().unwrap(),
        });
        secrets.push(recovery);
        let path = format!(
            "/api/v1/repositories/wizard/{}/commit",
            started["wizard_id"].as_str().unwrap()
        );
        let made = sweep.does(&api, Method::POST, &path, body).await;
        let cloud = format!("/api/v1/repositories/{}", made["id"].as_str().unwrap());
        sweep
            .does(
                &api,
                Method::PUT,
                &format!("{cloud}/agent-key"),
                key(&second),
            )
            .await;
        let response = api.get(&cloud).await;
        let level = ok(response, 200).await["guarantee_level"].clone();
        sweep
            .does(
                &api,
                Method::POST,
                &format!("{cloud}/guarantee/accept"),
                json!({ "expected_level": level }),
            )
            .await;

        let settings = format!("/api/v1/repositories/{repo}");
        sweep
            .does(
                &api,
                Method::PUT,
                &format!("{settings}/gc/settings"),
                json!({
                    "enabled": false, "cron": "0 3 * * 0", "timezone": "UTC", "pause": "96h",
                    "repack_below_pct": 60, "max_repack": "5GiB",
                }),
            )
            .await;
        let level = json!({ "enabled": true, "cron": "0 1 * * *", "timezone": "UTC" });
        sweep
            .does(
                &api,
                Method::PUT,
                &format!("{settings}/checks/settings"),
                json!({ "structure": level, "packs": level, "restore": level }),
            )
            .await;

        sweep
            .does(
                &api,
                Method::PUT,
                "/api/v1/audit/retention",
                json!({ "days": 400 }),
            )
            .await;

        let gone = write(&ts, event(now_ms(), "user.create")).await;
        write(&ts, event(now_ms(), "user.create")).await;
        sql(&ts, format!("DELETE FROM audit_events WHERE seq = {gone}")).await;
        integrity::check(ts.state(), now_ms()).await;
        let path = "/api/v1/audit/integrity";
        let shown = ok(api.get(path).await, 200).await;
        let problems: Vec<&Value> = shown["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| &p["id"])
            .collect();
        for (route, body) in [
            (
                "acknowledge",
                json!({ "problems": problems, "reason": "cnry-gap-lost" }),
            ),
            (
                "stores",
                json!({ "store": repo, "use": false, "reason": "cnry-gap-store" }),
            ),
        ] {
            sweep
                .does(&api, Method::POST, &format!("{path}/{route}"), body)
                .await;
        }

        let (snapshot, _) = tree_snapshot(&ts, &repo, 1).await;
        let body = json!({
            "snapshot_id": snapshot, "items": [BASE64URL_NOPAD.encode(b"/")],
            "target_host_id": host.id, "destination": "/srv/cnry-destination",
            "in_place": false, "conflict": "skip_existing", "restore_owners": false,
            "accept_unverified": true,
        });
        sweep
            .does(&api, Method::POST, "/api/v1/restores", body)
            .await;
        let path = format!("/api/v1/snapshots/{snapshot}/suspicious");
        sweep
            .does(
                &api,
                Method::PUT,
                &path,
                json!({ "suspicious": true, "reason": "cnry-reason" }),
            )
            .await;

        let succeeded: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT e.action FROM audit_events e \
             LEFT JOIN audit_events o ON o.seq = e.outcome_seq \
             WHERE (e.seq > $1 OR e.action = 'auth.setup') \
             AND (e.outcome IN ('done', 'running') OR o.outcome IN ('done', 'running'))",
        )
        .bind(swept)
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
        for (method, path, class) in audit::classes() {
            let (Class::Recorded { action, .. } | Class::ByHandler { action }) = class else {
                continue;
            };
            let operation = &spec["paths"][path][method.to_ascii_lowercase()];
            if operation["requestBody"].is_null() {
                continue;
            }
            assert!(
                succeeded.iter().any(|done| done == action)
                    || NO_SUCCESS.iter().any(|(excepted, _)| excepted == action),
                "[{name}] no successful case for {action}"
            );
        }

        let log = whole_log(&ts).await;
        let mut leaked = Vec::new();
        for marker in &sweep.sent {
            let shown = SHOWN.iter().any(|(prefix, _)| marker.starts_with(prefix));
            if !shown && log.contains(marker.as_str()) {
                leaked.push(marker.as_str());
            }
        }
        assert!(leaked.is_empty(), "[{name}] in the log: {leaked:?}");
        // The search would miss a leak if it could not find what is shown.
        assert!(log.contains("cnry-destination"), "[{name}]");
        // Secrets the server was given or issued, whole or by their start.
        for secret in &secrets {
            let start = secret.get(..12).unwrap_or(secret);
            assert!(!log.contains(start), "[{name}] {start}... is in the log");
        }
        let [done, refused, failed] = sweep.answers;
        println!(
            "[{name}] answers: {done} 2xx, {refused} 4xx, {failed} 502; {} markers",
            sweep.sent.len()
        );
        ts.stop().await;
    }
}
