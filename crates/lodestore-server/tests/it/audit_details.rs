//! What the audit log says about a change, and what it never says.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;

use lodestore_format::audit::MAX_CHANGES;
use lodestore_policy::source::{
    DatabaseSource, FilesSource, NonTransactional, PgMode, ProxmoxGuests, Source,
};
use lodestore_policy::{
    Alerts, Hook, Hooks, IoniceClass, Limits, PolicySpec, Retention, Schedule, Selector,
};
use lodestore_server::audit;
use lodestore_server::db::Dialect;
use lodestore_testkit::minio::MinioServer;
use serde_json::{Value, json};

use crate::common::{Api, TestServer, backends, seed_agent};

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
