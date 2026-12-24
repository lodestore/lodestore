use crate::common;
use crate::pg_window::{Pg, SYSID, T0, fact, record, start_in};

use std::time::Duration;

use common::fake_agent::{Fake, Host};
use common::{Api, TestServer, backends, bearer_client, wait_until};
use lodestore_agent::{EnrollArgs, NetOptions};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::{
    ConfigLine, Database, DatabaseKind, DatabaseServer, GuestKind, Heartbeat, PgArchiveFacts,
    ProxmoxFacts, ProxmoxGuest, ProxmoxStorage, SourceFacts,
};
use lodestore_server::alerts::inputs::refresh_windows;
use lodestore_server::db::now_ms;
use lodestore_server::sources::{self, Discovery};
use sqlx::{AnyPool, Row};

const UUID_A: &str = "11111111-1111-4111-8111-111111111111";
const UUID_B: &str = "22222222-2222-4222-8222-222222222222";

async fn enroll(ts: &TestServer, api: &Api, repo: &str, hostname: &str) -> Host {
    let token = api.join_token(repo, serde_json::json!([])).await;
    let paths = ts.agent_paths(hostname);
    let enrolled = lodestore_agent::enroll(EnrollArgs {
        token,
        paths: paths.clone(),
        hostname: Some(hostname.to_string()),
        net: NetOptions::default(),
    })
    .await
    .expect("enroll");
    Host {
        id: enrolled.agent_id,
        paths,
    }
}

pub(crate) fn guest(kind: GuestKind, vmid: u32, name: &str, uuid: &str) -> ProxmoxGuest {
    ProxmoxGuest {
        kind: kind as i32,
        vmid,
        name: name.to_string(),
        uuid: uuid.to_string(),
        ..Default::default()
    }
}

fn node(guests: Vec<ProxmoxGuest>) -> SourceFacts {
    SourceFacts {
        age_ms: 1000,
        proxmox: Some(ProxmoxFacts {
            cluster: "pve-prod".to_string(),
            node: "pve1".to_string(),
            guests,
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn report(host: &Host, ts: &TestServer, facts: Option<SourceFacts>) -> Fake {
    let agent = Fake::connect(ts, host, vec![]).await;
    agent
        .send(AgentBody::Heartbeat(Heartbeat {
            source_facts: facts,
            ..Default::default()
        }))
        .await;
    agent
}

async fn seen(pool: &AnyPool, host: &str) -> bool {
    sqlx::query("SELECT last_seen_at FROM agents WHERE id = $1")
        .bind(host)
        .fetch_one(pool)
        .await
        .unwrap()
        .try_get::<Option<i64>, _>(0)
        .unwrap()
        .is_some()
}

async fn detail_types(api: &Api, host: &str) -> Vec<String> {
    let body: serde_json::Value = api
        .get(&format!("/api/v1/hosts/{host}"))
        .await
        .json()
        .await
        .unwrap();
    body["source_types"]
        .as_array()
        .expect("source_types")
        .iter()
        .map(|t| t.as_str().unwrap().to_string())
        .collect()
}

async fn source_types(api: &Api, host: &str, want: &[&str]) -> Vec<String> {
    wait_until(Duration::from_secs(5), || async {
        detail_types(api, host).await == want
    })
    .await;
    detail_types(api, host).await
}

async fn collected_at(pool: &AnyPool, host: &str) -> Option<i64> {
    sqlx::query("SELECT sources_collected_at FROM agents WHERE id = $1")
        .bind(host)
        .fetch_one(pool)
        .await
        .unwrap()
        .try_get::<Option<i64>, _>(0)
        .unwrap()
}

async fn refs(pool: &AnyPool, host: &str) -> Vec<String> {
    sqlx::query("SELECT source_ref FROM discovered_sources WHERE host_id = $1 ORDER BY source_ref")
        .bind(host)
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String, _>(0).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_heartbeat_reaches_host_detail() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;

        let a = enroll(&ts, &api, &repo, "host-a").await;
        let _a = report(
            &a,
            &ts,
            Some(node(vec![
                guest(GuestKind::Vm, 101, "web-01", UUID_A),
                guest(GuestKind::Ct, 200, "dns", UUID_B),
            ])),
        )
        .await;
        assert_eq!(
            source_types(&api, &a.id, &["proxmox-vm", "proxmox-ct"]).await,
            ["proxmox-vm", "proxmox-ct"]
        );
        let collected = collected_at(pool, &a.id).await.unwrap();
        assert!(collected <= now_ms() - 1000, "{collected}");
        assert_eq!(
            refs(pool, &a.id).await,
            [
                format!("proxmox-ct/pve-prod/{UUID_B}"),
                format!("proxmox-vm/pve-prod/{UUID_A}"),
            ]
        );

        let b = enroll(&ts, &api, &repo, "host-b").await;
        let _b = report(&b, &ts, None).await;
        assert!(wait_until(Duration::from_secs(5), || seen(pool, &b.id)).await);
        assert!(source_types(&api, &b.id, &[]).await.is_empty());
        assert_eq!(collected_at(pool, &b.id).await, None);

        let c = enroll(&ts, &api, &repo, "host-c").await;
        let _c = report(&c, &ts, Some(SourceFacts::default())).await;
        assert!(
            wait_until(Duration::from_secs(5), || async {
                collected_at(pool, &c.id).await.is_some()
            })
            .await
        );
        assert!(source_types(&api, &c.id, &[]).await.is_empty());

        let d = enroll(&ts, &api, &repo, "host-d").await;
        let _d = report(
            &d,
            &ts,
            Some(node(vec![guest(GuestKind::Vm, 101, "web-01", UUID_A)])),
        )
        .await;
        assert_eq!(
            source_types(&api, &d.id, &["proxmox-vm"]).await,
            ["proxmox-vm"]
        );

        let e = enroll(&ts, &api, &repo, "host-e").await;
        let _e = report(&e, &ts, Some(node(vec![]))).await;
        assert!(
            wait_until(Duration::from_secs(5), || async {
                collected_at(pool, &e.id).await.is_some()
            })
            .await
        );
        assert!(source_types(&api, &e.id, &[]).await.is_empty());

        ts.stop().await;
    }
}

async fn stored_json(pool: &AnyPool, host: &str) -> Option<String> {
    sqlx::query("SELECT sources_json FROM agents WHERE id = $1")
        .bind(host)
        .fetch_one(pool)
        .await
        .unwrap()
        .try_get::<Option<String>, _>(0)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_rewrites_only_on_change() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        let host = enroll(&ts, &api, &repo, "host-a").await;
        let now = now_ms();
        let mut last: Option<Discovery> = None;

        let a = node(vec![guest(GuestKind::Vm, 101, "web-01", UUID_A)]);
        sources::record(ts.state(), &host.id, &a, &mut last, now)
            .await
            .unwrap();
        let first = stored_json(pool, &host.id).await.unwrap();
        assert_eq!(collected_at(pool, &host.id).await, Some(now - 1000));

        sources::record(ts.state(), &host.id, &a, &mut last, now + 5000)
            .await
            .unwrap();
        assert_eq!(stored_json(pool, &host.id).await.unwrap(), first);
        assert_eq!(collected_at(pool, &host.id).await, Some(now + 4000));

        let b = node(vec![guest(GuestKind::Vm, 102, "db-01", UUID_B)]);
        sources::record(ts.state(), &host.id, &b, &mut last, now + 6000)
            .await
            .unwrap();
        assert_eq!(
            refs(pool, &host.id).await,
            [format!("proxmox-vm/pve-prod/{UUID_B}")]
        );

        let postgres = SourceFacts {
            databases: vec![DatabaseServer {
                kind: DatabaseKind::Postgres as i32,
                port: 5432,
                server_id: "7".to_string(),
                databases: vec![
                    Database {
                        name: "app".to_string(),
                        oid: 16384,
                    },
                    Database {
                        name: "billing".to_string(),
                        oid: 16385,
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        sources::record(ts.state(), &host.id, &postgres, &mut last, now + 7000)
            .await
            .unwrap();
        let stored = sources::load(ts.state(), &host.id).await.unwrap().unwrap();
        assert_eq!(stored.discovery.types(), ["postgres"]);
        assert_eq!(
            refs(pool, &host.id).await,
            ["postgres/7/16384", "postgres/7/16385"]
        );

        let forged = node(vec![
            guest(GuestKind::Vm, 101, "a", UUID_A),
            guest(GuestKind::Vm, 102, "b", UUID_A),
        ]);
        sources::record(ts.state(), &host.id, &forged, &mut last, now + 8000)
            .await
            .unwrap();
        assert_eq!(refs(pool, &host.id).await.len(), 1);
        let stored = sources::load(ts.state(), &host.id).await.unwrap().unwrap();
        assert!(stored.discovery.truncated);

        ts.stop().await;
    }
}

fn yaml_policy(name: &str, host: &str, spec: &str) -> String {
    let version = if spec.contains("source:") {
        "v1alpha2"
    } else {
        "v1alpha1"
    };
    format!(
        "apiVersion: lodestore.io/{version}\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: main\n  selector:\n    hosts: [{host}]\n{spec}"
    )
}

pub(crate) async fn seed_policy(pool: &AnyPool, repo: &str, name: &str, host: &str, spec: &str) {
    let yaml = yaml_policy(name, host, spec);
    let policy = lodestore_policy::parse_yaml(&yaml).unwrap();
    sqlx::query(
        "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
         created_at, updated_at) VALUES ($1, $1, $2, $3, $4, 1, $5, $5)",
    )
    .bind(name)
    .bind(repo)
    .bind(&yaml)
    .bind(serde_json::to_string(&policy).unwrap())
    .bind(now_ms())
    .execute(pool)
    .await
    .unwrap();
}

async fn set_capabilities(pool: &AnyPool, host: &str, caps: &[&str]) {
    sqlx::query("UPDATE agents SET capabilities_json = $1 WHERE id = $2")
        .bind(serde_json::to_string(caps).unwrap())
        .bind(host)
        .execute(pool)
        .await
        .unwrap();
}

async fn sources_of(api: &Api, host: &str) -> serde_json::Value {
    let response = api.get(&format!("/api/v1/hosts/{host}/sources")).await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

fn protection(item: &serde_json::Value) -> (&str, Vec<&str>) {
    (
        item["protection"]["state"].as_str().unwrap(),
        item["protection"]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_lists_guests_with_protection() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        let host = enroll(&ts, &api, &repo, "pve1").await;

        let mut web = guest(GuestKind::Vm, 101, "web-01", UUID_A);
        web.pool = "prod".to_string();
        web.tags = vec!["web".to_string()];
        let facts = node(vec![
            guest(GuestKind::Ct, 200, "dns", UUID_B),
            guest(
                GuestKind::Vm,
                103,
                "db-01",
                "33333333-3333-4333-8333-333333333333",
            ),
            web,
        ]);
        let mut last = None;
        sources::record(ts.state(), &host.id, &facts, &mut last, now_ms())
            .await
            .unwrap();

        let body = sources_of(&api, &host.id).await;
        assert_eq!(
            body["scope"],
            serde_json::json!({ "kind": "cluster", "name": "pve-prod" })
        );
        assert_eq!(body["truncated"], false);
        assert!(body["collected_at"].is_i64());
        assert!(body["files"].is_null());
        let items = body["items"].as_array().unwrap();
        let labels: Vec<_> = items.iter().map(|i| i["label"].as_str().unwrap()).collect();
        assert_eq!(
            labels,
            ["VM 101 · web-01", "VM 103 · db-01", "CT 200 · dns"]
        );
        assert_eq!(items[0]["pool"], "prod");
        assert_eq!(items[0]["tags"], serde_json::json!(["web"]));
        assert_eq!(items[0]["vmid"], 101);
        assert_eq!(items[0]["source_type"], "proxmox-vm");
        for item in items {
            assert_eq!(protection(item), ("agent_too_old", vec![]));
            assert!(!item.to_string().contains("proxmox-vm/"));
            assert!(!item.to_string().contains(UUID_A));
        }

        set_capabilities(pool, &host.id, &["source:proxmox-vm", "source:proxmox-ct"]).await;
        seed_policy(
            pool,
            &repo,
            "vms",
            &host.id,
            "  source:\n    type: proxmox-vm\n    vmids: [101]\n",
        )
        .await;
        let body = sources_of(&api, &host.id).await;
        let items = body["items"].as_array().unwrap();
        assert_eq!(protection(&items[0]), ("protected", vec!["vms"]));
        assert_eq!(protection(&items[1]), ("unprotected", vec![]));
        assert_eq!(protection(&items[2]), ("unprotected", vec![]));

        seed_policy(pool, &repo, "etc", &host.id, "  paths: [/etc]\n").await;
        let body = sources_of(&api, &host.id).await;
        assert_eq!(body["files"]["policies"], serde_json::json!(["etc"]));
        assert_eq!(body["files"]["paths"], serde_json::json!(["/etc"]));
        assert!(body["files"]["last_snapshot_at"].is_null());

        ts.stop().await;
    }
}

fn postgres_server(port: u32, server_id: &str, names: &[(&str, u32)]) -> DatabaseServer {
    DatabaseServer {
        kind: DatabaseKind::Postgres as i32,
        port,
        version: "16.4".to_string(),
        server_id: server_id.to_string(),
        databases: names
            .iter()
            .map(|(name, oid)| Database {
                name: name.to_string(),
                oid: *oid,
            })
            .collect(),
        ..Default::default()
    }
}

async fn seed_snapshot(pool: &AnyPool, repo: &str, host: &str, source_ref: &str, received: i64) {
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, incomplete, errors_total, warnings_total, stats_json, discovered_at, \
         received_at, verified_at, source_ref) \
         VALUES ($1, $2, $3, 'inserted', $4, '[]', '[]', 0, 0, 0, '{}', $4, $4, $4, $5)",
    )
    .bind("a".repeat(64))
    .bind(repo)
    .bind(host)
    .bind(received)
    .bind(source_ref)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_names_physical_clusters() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        let host = enroll(&ts, &api, &repo, "db-04").await;

        let mysql = DatabaseServer {
            kind: DatabaseKind::Mysql as i32,
            port: 3306,
            version: "8.0.36".to_string(),
            server_id: "6c3b2f5e-1111-4222-8333-444455556666".to_string(),
            ..Default::default()
        };
        let unreachable = DatabaseServer {
            kind: DatabaseKind::Postgres as i32,
            port: 5433,
            version: "14.2".to_string(),
            unreachable: true,
            ..Default::default()
        };
        let facts = SourceFacts {
            databases: vec![
                postgres_server(5432, "7000000000000000001", &[("app", 16384)]),
                unreachable,
                mysql,
            ],
            ..Default::default()
        };
        sources::record(ts.state(), &host.id, &facts, &mut None, now_ms())
            .await
            .unwrap();
        set_capabilities(pool, &host.id, &["source:postgres", "source:mysql"]).await;

        seed_policy(
            pool,
            &repo,
            "pg-dump",
            &host.id,
            "  source:\n    type: postgres\n",
        )
        .await;
        let body = sources_of(&api, &host.id).await;
        let groups = body["groups"].as_array().unwrap();
        let ids: Vec<_> = groups.iter().map(|g| g["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["mysql:3306", "postgres:5432", "postgres:5433"]);
        assert_eq!(groups[1]["server_id"], "7000000000000000001");
        assert_eq!(groups[1]["physical_policies"], serde_json::json!([]));

        seed_policy(
            pool,
            &repo,
            "pg-physical",
            &host.id,
            "  source:\n    type: postgres\n    mode: physical\n",
        )
        .await;
        let body = sources_of(&api, &host.id).await;
        let groups = body["groups"].as_array().unwrap();
        assert_eq!(groups[1]["server_id"], "7000000000000000001");
        assert_eq!(
            groups[1]["physical_policies"],
            serde_json::json!(["pg-physical"])
        );
        assert!(groups[0]["server_id"].is_null());
        assert_eq!(groups[0]["physical_policies"], serde_json::json!([]));
        assert!(groups[2]["server_id"].is_null());

        ts.stop().await;
    }
}

const PHYSICAL: &str =
    "  source:\n    type: postgres\n    mode: physical\n  schedule:\n    cron: \"0 3 * * *\"\n";
const DUMP: &str = "  source:\n    type: postgres\n";

/// A host with the clusters `SYSID` on 5432 and `8` on 5433 and an agent that can run physical
/// backups.
async fn physical_host(pg: &Pg) {
    let id = SYSID.to_string();
    let facts = SourceFacts {
        databases: vec![
            postgres_server(5432, &id, &[("app", 16384)]),
            postgres_server(5433, "8", &[("other", 16385)]),
        ],
        ..Default::default()
    };
    sources::record(pg.ts.state(), &pg.host.id, &facts, &mut None, now_ms())
        .await
        .unwrap();
    set_capabilities(
        &pg.ts.state().db.pool,
        &pg.host.id,
        &["source:postgres", "pg_physical_v1"],
    )
    .await;
}

async fn policy(pg: &Pg, name: &str, spec: &str) {
    seed_policy(&pg.ts.state().db.pool, &pg.repo, name, &pg.host.id, spec).await;
}

async fn run(pg: &Pg, sql: &'static str) {
    sqlx::query(sql)
        .execute(&pg.ts.state().db.pool)
        .await
        .unwrap();
}

/// The items `app` and `other`, after an alert pass a minute later computed the windows.
async fn databases(pg: &Pg) -> [serde_json::Value; 2] {
    refresh_windows(pg.ts.state(), now_ms() + 60_000)
        .await
        .unwrap();
    let body = sources_of(&pg.ts.api().await, &pg.host.id).await;
    let items = body["items"].as_array().unwrap();
    ["app", "other"].map(|name| {
        items
            .iter()
            .find(|i| i["name"] == name)
            .unwrap_or_else(|| panic!("no {name} in {body}"))
            .clone()
    })
}

async fn assert_app(pg: &Pg, state: &str, policies: &[&str], case: &str) {
    let [app, _] = databases(pg).await;
    assert_eq!(protection(&app), (state, policies.to_vec()), "{case}");
}

async fn alert(pg: &Pg, id: &str, kind: &str, sysid: &str, state: &str) {
    sqlx::query(
        "INSERT INTO alerts (id, type, key, severity, state, host_id, title, detail, facts_json, \
         started_at, updated_at) VALUES ($1, $2, $3, 'warning', $4, $5, 't', 'd', '{}', 0, 0)",
    )
    .bind(id)
    .bind(kind)
    .bind(format!("{kind}:{}:{sysid}", pg.host.id))
    .bind(state)
    .bind(&pg.host.id)
    .execute(&pg.ts.state().db.pool)
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_protects_the_databases_of_a_working_physical_backup() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let name = backend.name();
        physical_host(&pg).await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;
        let (_, wal) = pg.restorable().await;
        sqlx::query("UPDATE snapshots SET received_at = $1 WHERE id = $2")
            .bind(T0 + 5000)
            .bind(&wal)
            .execute(&pg.ts.state().db.pool)
            .await
            .unwrap();

        let [app, other] = databases(&pg).await;
        assert_eq!(
            protection(&app),
            ("protected", vec!["pg-physical"]),
            "[{name}]"
        );
        assert_eq!(app["last_snapshot_at"], T0 + 5000, "[{name}] the WAL batch");
        assert_eq!(protection(&other), ("unprotected", vec![]), "[{name}]");
        assert!(other["last_snapshot_at"].is_null(), "[{name}]");

        type Change = fn(&mut PgArchiveFacts);
        let broken: [(&str, Change); 6] = [
            ("archive_mode off", |f| f.archive_mode_on = false),
            ("a foreign archive_command", |f| {
                f.archive_command_ours = false
            }),
            ("an archive_library", |f| f.archive_library_empty = false),
            ("a standby", |f| f.standby = true),
            ("unavailable", |f| f.unavailable_reason = "refused".into()),
            ("the server on another port", |f| f.port = 5999),
        ];
        for (case, change) in broken {
            let mut facts = fact(&SYSID.to_string());
            change(&mut facts);
            record(&pg, &[facts]).await;
            assert_app(&pg, "unprotected", &[], &format!("[{name}] {case}")).await;
        }
        record(&pg, &[]).await;
        assert_app(&pg, "unprotected", &[], &format!("[{name}] no facts")).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;
        assert_app(&pg, "protected", &["pg-physical"], name).await;

        for (age_s, state, policies) in [
            (9 * 60, "protected", &["pg-physical"][..]),
            (10 * 60 + 5, "unprotected", &[][..]),
        ] {
            sqlx::query("UPDATE pg_archive_status SET received_at = $1")
                .bind(now_ms() - age_s * 1000)
                .execute(&pg.ts.state().db.pool)
                .await
                .unwrap();
            assert_app(
                &pg,
                state,
                policies,
                &format!("[{name}] facts {age_s} s old"),
            )
            .await;
        }
        record(&pg, &[fact(&SYSID.to_string())]).await;
        run(&pg, "UPDATE pg_archive_status SET facts_json = 'not json'").await;
        assert_app(
            &pg,
            "unprotected",
            &[],
            &format!("[{name}] unreadable facts"),
        )
        .await;
        record(&pg, &[fact(&SYSID.to_string())]).await;

        run(&pg, "DELETE FROM policies").await;
        policy(
            &pg,
            "pg-manual",
            "  source:\n    type: postgres\n    mode: physical\n",
        )
        .await;
        assert_app(&pg, "unprotected", &[], &format!("[{name}] no schedule")).await;
        run(&pg, "DELETE FROM policies").await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        policy(&pg, "pg-second", PHYSICAL).await;
        assert_app(&pg, "unprotected", &[], &format!("[{name}] two policies")).await;
        run(&pg, "DELETE FROM policies WHERE name = 'pg-second'").await;

        let pool = &pg.ts.state().db.pool;
        set_capabilities(pool, &pg.host.id, &["source:postgres"]).await;
        assert_app(
            &pg,
            "unprotected",
            &[],
            &format!("[{name}] no pg_physical_v1"),
        )
        .await;
        set_capabilities(pool, &pg.host.id, &["pg_physical_v1"]).await;
        assert_app(
            &pg,
            "agent_too_old",
            &[],
            &format!("[{name}] no source:postgres"),
        )
        .await;
        set_capabilities(pool, &pg.host.id, &["source:postgres", "pg_physical_v1"]).await;

        let id = SYSID.to_string();
        for (n, kind) in ["wal_archive_failing", "wal_chain_gap"]
            .into_iter()
            .enumerate()
        {
            alert(&pg, &format!("resolved-{n}"), kind, &id, "resolved").await;
            alert(&pg, &format!("other-{n}"), kind, "8", "firing").await;
            assert_app(
                &pg,
                "protected",
                &["pg-physical"],
                &format!("[{name}] {kind} resolved or of another cluster"),
            )
            .await;
            alert(&pg, &format!("open-{n}"), kind, &id, "firing").await;
            assert_app(&pg, "unprotected", &[], &format!("[{name}] open {kind}")).await;
            run(&pg, "DELETE FROM alerts").await;
        }

        policy(&pg, "pg-dump", DUMP).await;
        let [app, other] = databases(&pg).await;
        let (state, mut policies) = protection(&app);
        policies.sort_unstable();
        assert_eq!(
            (state, policies),
            ("protected", vec!["pg-dump", "pg-physical"]),
            "[{name}]"
        );
        assert_eq!(
            protection(&other),
            ("protected", vec!["pg-dump"]),
            "[{name}]"
        );
        let mut off = fact(&SYSID.to_string());
        off.archive_mode_on = false;
        record(&pg, &[off]).await;
        assert_app(
            &pg,
            "protected",
            &["pg-dump"],
            &format!("[{name}] dump only"),
        )
        .await;
        let [app, _] = databases(&pg).await;
        assert_eq!(
            app["last_snapshot_at"], T0,
            "[{name}] the base, not the WAL"
        );

        pg.ts.stop().await;
    }
}

/// The two pages a client polls read the stored window and leave computing it to the alert pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_and_sources_compute_no_recovery_window() {
    for backend in backends() {
        let name = backend.name();
        // the background alert pass would compute the window between the requests
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let mut pg = Pg::on(ts).await;
        physical_host(&pg).await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;
        pg.restorable().await;
        let api = pg.ts.api().await;
        let host = pg.host.id.clone();
        let poll = async || {
            let mut state = String::new();
            for _ in 0..10 {
                assert_eq!(api.get("/api/v1/fleet").await.status(), 200, "[{name}]");
                let body = sources_of(&api, &host).await;
                let items = body["items"].as_array().unwrap();
                let app = items.iter().find(|i| i["name"] == "app").unwrap();
                state = protection(app).0.to_owned();
            }
            state
        };

        assert_eq!(poll().await, "unprotected", "[{name}] no stored window");
        let stored: i64 = sqlx::query("SELECT COUNT(*) AS n FROM pg_windows")
            .fetch_one(&pg.ts.state().db.pool)
            .await
            .unwrap()
            .try_get("n")
            .unwrap();
        assert_eq!(stored, 0, "[{name}] a request computed the window");

        refresh_windows(pg.ts.state(), now_ms()).await.unwrap();
        assert_eq!(poll().await, "protected", "[{name}]");
        let before = pg.computed().await;

        // WAL is lost: only a new computation of the window shows it.
        pg.wal(1, &[13, 14], &[]).await;
        assert_eq!(poll().await, "protected", "[{name}] the stored window");
        assert_eq!(
            pg.computed().await,
            before,
            "[{name}] a request computed the window"
        );

        refresh_windows(pg.ts.state(), now_ms() + 60_000)
            .await
            .unwrap();
        assert!(pg.computed().await.1 > before.1, "[{name}]");
        assert_eq!(poll().await, "unprotected", "[{name}] the new window");
        pg.ts.stop().await;
    }
}

/// A window that stayed behind its facts for an hour says nothing of what the cluster writes now;
/// one that is a little behind still does, or every new WAL batch would blink the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_distrusts_a_window_left_behind_its_facts() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let mut pg = Pg::on(ts).await;
        physical_host(&pg).await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;
        pg.restorable().await;
        refresh_windows(pg.ts.state(), now_ms()).await.unwrap();
        let api = pg.ts.api().await;
        let computed_minutes_ago = async |minutes: i64| {
            sqlx::query("UPDATE pg_windows SET computed_at = $1")
                .bind(now_ms() - minutes * 60_000)
                .execute(&pg.ts.state().db.pool)
                .await
                .unwrap();
            let body = sources_of(&api, &pg.host.id).await;
            let items = body["items"].as_array().unwrap();
            let app = items.iter().find(|i| i["name"] == "app").unwrap();
            protection(app).0.to_owned()
        };

        // the facts of an idle stream do not move, however old its window
        assert_eq!(computed_minutes_ago(120).await, "protected", "[{name}]");
        run(
            &pg,
            "UPDATE pg_streams SET facts_version = facts_version + 1",
        )
        .await;
        assert_eq!(computed_minutes_ago(59).await, "protected", "[{name}]");
        assert_eq!(computed_minutes_ago(61).await, "unprotected", "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_needs_a_restorable_base_of_a_physical_cluster() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let name = backend.name();
        physical_host(&pg).await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;

        pg.wal(1, &[3, 4], &[]).await;
        let [app, _] = databases(&pg).await;
        assert_eq!(
            protection(&app),
            ("unprotected", vec![]),
            "[{name}] no base"
        );
        assert!(app["last_snapshot_at"].is_null(), "[{name}] WAL alone");
        let dumped = T0 - 5000;
        seed_snapshot(
            &pg.ts.state().db.pool,
            &pg.repo,
            &pg.host.id,
            &format!("postgres/{SYSID}/16384"),
            dumped,
        )
        .await;
        let [app, _] = databases(&pg).await;
        assert_eq!(app["last_snapshot_at"], dumped, "[{name}] the dump");

        pg.base(20, 1, T0).await;
        let window = pg.window().await;
        assert_eq!(window["bases"][0]["state"], "waiting_wal", "[{name}]");
        let [app, _] = databases(&pg).await;
        assert_eq!(
            protection(&app),
            ("unprotected", vec![]),
            "[{name}] waiting"
        );
        assert_eq!(app["last_snapshot_at"], T0, "[{name}] the base");

        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_stays_protected_after_a_gap_a_newer_base_covers() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        physical_host(&pg).await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;
        pg.base(3, 1, T0).await;
        pg.wal(1, &[3, 4, 6, 7], &[(start_in(3), start_in(3) + 0x200)])
            .await;
        pg.base(8, 1, T0 + 1000).await;
        pg.wal(1, &[8, 9, 10], &[(start_in(8), start_in(8) + 0x200)])
            .await;

        let window = pg.window().await;
        assert!(!window["gaps"].as_array().unwrap().is_empty(), "{window}");
        assert_app(&pg, "protected", &["pg-physical"], backend.name()).await;

        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_needs_the_wal_after_the_newest_of_two_bases() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let name = backend.name();
        physical_host(&pg).await;
        policy(&pg, "pg-physical", PHYSICAL).await;
        record(&pg, &[fact(&SYSID.to_string())]).await;
        pg.base(3, 1, T0).await;
        pg.base(6, 1, T0 + 1000).await;
        pg.wal(
            1,
            &[3, 4, 5, 6, 7],
            &[
                (start_in(3), start_in(3) + 0x200),
                (start_in(6), start_in(6) + 0x200),
            ],
        )
        .await;
        assert_app(&pg, "protected", &["pg-physical"], name).await;

        pg.wal(1, &[10, 11], &[]).await;
        assert_app(&pg, "unprotected", &[], &format!("[{name}] WAL lost")).await;

        pg.wal(1, &[8, 9], &[]).await;
        assert_app(
            &pg,
            "protected",
            &["pg-physical"],
            &format!("[{name}] late WAL"),
        )
        .await;

        pg.ts.stop().await;
    }
}

/// Facts of an archive whose newest file is on timeline `tli`.
fn archiving_on(tli: u32) -> PgArchiveFacts {
    PgArchiveFacts {
        last_archived_wal: format!("{tli:08X}0000000000000014"),
        ..fact(&SYSID.to_string())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_needs_a_restorable_base_on_the_timeline_being_archived() {
    // Timeline 2 leaves timeline 1 in segment 7. `old` ends timeline 1, `new` is on timeline 2.
    for (case, old, new, ambiguous, state) in [
        (
            "only the old timeline restores",
            7,
            20..=21,
            false,
            "unprotected",
        ),
        (
            "a fork with a hole in the new one",
            9,
            20..=21,
            true,
            "unprotected",
        ),
        (
            "a fork whose new timeline restores",
            9,
            7..=12,
            true,
            "protected",
        ),
        ("a switch without a fork", 7, 7..=12, false, "protected"),
    ] {
        for backend in backends() {
            let mut pg = Pg::start(&backend).await;
            let case = format!("[{}] {case}", backend.name());
            physical_host(&pg).await;
            policy(&pg, "pg-physical", PHYSICAL).await;
            pg.base(3, 1, T0).await;
            pg.wal(
                1,
                &(3..=old).collect::<Vec<_>>(),
                &[(start_in(3), start_in(3) + 0x200)],
            )
            .await;
            pg.history(2, (1, start_in(7) + 0x100)).await;
            pg.wal(2, &new.clone().collect::<Vec<_>>(), &[]).await;
            let window = pg.window().await;
            assert_eq!(window["bases"][0]["state"], "restorable", "{case} {window}");
            assert_eq!(window["ambiguous_timeline"], ambiguous, "{case} {window}");

            record(&pg, &[archiving_on(2)]).await;
            let policies: &[&str] = if state == "protected" {
                &["pg-physical"]
            } else {
                &[]
            };
            assert_app(&pg, state, policies, &case).await;

            let mut unknown = archiving_on(2);
            unknown.last_archived_wal.clear();
            record(&pg, &[unknown]).await;
            assert_app(
                &pg,
                "unprotected",
                &[],
                &format!("{case}, nothing archived"),
            )
            .await;

            pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_groups_databases_and_clones() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        let db02 = enroll(&ts, &api, &repo, "db-02").await;
        let db03 = enroll(&ts, &api, &repo, "db-03").await;

        let unreachable = DatabaseServer {
            kind: DatabaseKind::Postgres as i32,
            port: 5433,
            version: "14.2".to_string(),
            unreachable: true,
            ..Default::default()
        };
        let facts = SourceFacts {
            databases: vec![
                unreachable,
                postgres_server(5432, "7", &[("billing", 16385), ("app", 16384)]),
            ],
            ..Default::default()
        };
        let clone = SourceFacts {
            databases: vec![postgres_server(5432, "7", &[("app", 16384)])],
            ..Default::default()
        };
        let mut last = None;
        sources::record(ts.state(), &db02.id, &facts, &mut last, now_ms())
            .await
            .unwrap();
        sources::record(ts.state(), &db03.id, &clone, &mut None, now_ms())
            .await
            .unwrap();
        set_capabilities(pool, &db02.id, &["source:postgres"]).await;
        seed_policy(
            pool,
            &repo,
            "pg",
            &db02.id,
            "  source:\n    type: postgres\n    databases: [app]\n",
        )
        .await;
        let received = now_ms() - 5000;
        seed_snapshot(pool, &repo, &db02.id, "postgres/7/16384", received).await;

        let body = sources_of(&api, &db02.id).await;
        assert!(body["scope"].is_null());
        let groups = body["groups"].as_array().unwrap();
        let ids: Vec<_> = groups.iter().map(|g| g["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["postgres:5432", "postgres:5433"]);
        assert_eq!(groups[0]["unreachable"], false);
        assert_eq!(groups[0]["version"], "16.4");
        assert_eq!(groups[0]["port"], 5432);
        assert_eq!(groups[0]["shared_with"], serde_json::json!(["db-03"]));
        assert_eq!(groups[1]["unreachable"], true);
        assert_eq!(groups[1]["shared_with"], serde_json::json!([]));

        let items = body["items"].as_array().unwrap();
        let names: Vec<_> = items.iter().map(|i| i["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["app", "billing"]);
        assert_eq!(items[0]["label"], "app · PostgreSQL 16");
        assert_eq!(items[0]["group_id"], "postgres:5432");
        assert_eq!(items[0]["oid"], 16384);
        assert_eq!(items[0]["source_type"], "postgres");
        assert_eq!(items[0]["shared_with"], serde_json::json!(["db-03"]));
        assert_eq!(items[1]["shared_with"], serde_json::json!([]));
        assert_eq!(items[0]["last_snapshot_at"], received);
        assert!(items[1]["last_snapshot_at"].is_null());
        assert_eq!(protection(&items[0]), ("protected", vec!["pg"]));
        assert_eq!(protection(&items[1]), ("unprotected", vec![]));
        assert!(!body.to_string().contains("postgres/7/"));

        sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
            .bind(&db03.id)
            .execute(pool)
            .await
            .unwrap();
        let body = sources_of(&api, &db02.id).await;
        assert_eq!(body["groups"][0]["shared_with"], serde_json::json!([]));
        assert_eq!(body["items"][0]["shared_with"], serde_json::json!([]));

        sqlx::query("UPDATE snapshots SET received_at = $1")
            .bind(now_ms() + 86_400_000)
            .execute(pool)
            .await
            .unwrap();
        let body = sources_of(&api, &db02.id).await;
        assert!(
            body["items"][0]["last_snapshot_at"].is_null(),
            "a snapshot stored in the future is not shown as the last one"
        );

        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_tab_requires_hosts_read() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "pve1").await;
        let facts = node(vec![guest(GuestKind::Vm, 101, "web-01", UUID_A)]);
        sources::record(ts.state(), &host.id, &facts, &mut None, now_ms())
            .await
            .unwrap();
        let base = ts.rest_url();
        let path = format!("{base}/api/v1/hosts/{}/sources", host.id);

        let anonymous = reqwest::Client::new().get(&path).send().await.unwrap();
        assert_eq!(anonymous.status(), 401);

        let without = bearer_client(&ts.issue_token(&["policies:read"]).await);
        assert_eq!(without.get(&path).send().await.unwrap().status(), 403);

        let reader = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        let allowed = reader.get(&path).send().await.unwrap();
        assert_eq!(allowed.status(), 200);
        let body: serde_json::Value = allowed.json().await.unwrap();
        assert_eq!(body["items"].as_array().unwrap().len(), 1);

        let unknown = reader
            .get(format!("{base}/api/v1/hosts/nope/sources"))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), 404);

        sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
            .bind(&host.id)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let revoked = reader.get(&path).send().await.unwrap();
        assert_eq!(revoked.status(), 200);
        let body: serde_json::Value = revoked.json().await.unwrap();
        assert_eq!(body["items"].as_array().unwrap().len(), 1);

        ts.stop().await;
    }
}

pub(crate) const OPTIONS: &str = "/api/v1/policies/source-options";

pub(crate) async fn options_of(
    api: &Api,
    hosts: &[&Host],
    source_type: &str,
) -> (u16, serde_json::Value) {
    let ids: Vec<_> = hosts.iter().map(|h| h.id.as_str()).collect();
    let response = api
        .post(
            OPTIONS,
            &serde_json::json!({
                "repository": "main",
                "selector": { "hosts": ids },
                "source_type": source_type,
            }),
        )
        .await;
    (response.status().as_u16(), response.json().await.unwrap())
}

fn vmids(body: &serde_json::Value) -> Vec<u64> {
    body["guests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["vmid"].as_u64().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_options_list_guests_pools_and_tags() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let one = enroll(&ts, &api, &repo, "pve-01").await;
        let two = enroll(&ts, &api, &repo, "pve-02").await;

        let mut web = guest(GuestKind::Vm, 101, "web-01", UUID_A);
        web.pool = "prod".to_string();
        web.tags = vec!["web".to_string()];
        let facts = node(vec![
            web,
            guest(
                GuestKind::Vm,
                103,
                "db-01",
                "33333333-3333-4333-8333-333333333333",
            ),
            guest(GuestKind::Ct, 200, "dns", UUID_B),
        ]);
        sources::record(ts.state(), &one.id, &facts, &mut None, now_ms())
            .await
            .unwrap();
        let mut copy = guest(GuestKind::Vm, 101, "web-01-copy", UUID_A);
        copy.pool = "dev".to_string();
        let mut db = guest(
            GuestKind::Vm,
            210,
            "db-02",
            "44444444-4444-4444-8444-444444444444",
        );
        db.pool = "prod".to_string();
        db.tags = vec!["db".to_string(), "web".to_string()];
        let facts = node(vec![copy, db]);
        sources::record(ts.state(), &two.id, &facts, &mut None, now_ms())
            .await
            .unwrap();

        let (status, body) = options_of(&api, &[&one, &two], "proxmox-vm").await;
        assert_eq!(status, 200, "[{}] {body}", backend.name());
        assert_eq!(vmids(&body), [101, 103, 210]);
        let first = &body["guests"][0];
        assert_eq!(first["name"], "web-01");
        assert_eq!(first["kind"], "vm");
        assert_eq!(first["hosts"], serde_json::json!(["pve-01", "pve-02"]));
        assert_eq!(
            body["pools"],
            serde_json::json!([{ "name": "prod", "count": 2 }])
        );
        assert_eq!(
            body["tags"],
            serde_json::json!([{ "name": "db", "count": 1 }, { "name": "web", "count": 2 }])
        );
        assert_eq!(body["databases"], serde_json::json!([]));
        assert!(!body.to_string().contains(UUID_A));

        let (_, body) = options_of(&api, &[&one, &two], "proxmox-ct").await;
        assert_eq!(vmids(&body), [200]);
        assert_eq!(body["guests"][0]["kind"], "ct");

        let (_, body) = options_of(&api, &[&two], "proxmox-vm").await;
        assert_eq!(body["guests"][0]["name"], "web-01-copy");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_options_list_databases_and_unreachable_hosts() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let db01 = enroll(&ts, &api, &repo, "db-01").await;
        let db02 = enroll(&ts, &api, &repo, "db-02").await;

        let facts = SourceFacts {
            truncated: true,
            databases: vec![postgres_server(
                5432,
                "7",
                &[("billing", 16385), ("app", 16384)],
            )],
            ..Default::default()
        };
        sources::record(ts.state(), &db01.id, &facts, &mut None, now_ms())
            .await
            .unwrap();
        let down = SourceFacts {
            databases: vec![DatabaseServer {
                kind: DatabaseKind::Postgres as i32,
                port: 5432,
                unreachable: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        sources::record(ts.state(), &db02.id, &down, &mut None, now_ms())
            .await
            .unwrap();

        let (status, body) = options_of(&api, &[&db01, &db02], "postgres").await;
        assert_eq!(status, 200, "[{}] {body}", backend.name());
        let names: Vec<_> = body["databases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["app", "billing"]);
        assert_eq!(body["databases"][0]["hosts"], serde_json::json!(["db-01"]));
        assert_eq!(body["databases"][0]["source_type"], "postgres");
        assert_eq!(
            body["truncated_hosts"],
            serde_json::json!([{ "hostname": "db-01", "count": 2 }])
        );
        assert_eq!(body["unreachable_hosts"], serde_json::json!(["db-02"]));
        assert_eq!(body["guests"], serde_json::json!([]));

        let (_, body) = options_of(&api, &[&db01, &db02], "mysql").await;
        assert_eq!(body["databases"], serde_json::json!([]));
        assert_eq!(body["unreachable_hosts"], serde_json::json!([]));
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_options_require_policies_read() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "pve-01").await;
        let url = format!("{}{OPTIONS}", ts.rest_url());
        let body = serde_json::json!({
            "repository": "main",
            "selector": { "hosts": [host.id] },
            "source_type": "proxmox-vm",
        });

        let anonymous = reqwest::Client::new()
            .post(&url)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(anonymous.status(), 401);

        let without = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        let got = without.post(&url).json(&body).send().await.unwrap();
        assert_eq!(got.status(), 403);

        let reader = bearer_client(&ts.issue_token(&["policies:read"]).await);
        let got = reader.post(&url).json(&body).send().await.unwrap();
        assert_eq!(got.status(), 200);

        let no_csrf = reqwest::Client::new()
            .post(&url)
            .header("cookie", api.cookie())
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403);

        let mut files = body.clone();
        files["source_type"] = "files".into();
        assert_eq!(api.post(OPTIONS, &files).await.status(), 422);
        let mut unknown = body.clone();
        unknown["repository"] = "nowhere".into();
        assert_eq!(api.post(OPTIONS, &unknown).await.status(), 422);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storages_are_clipped() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "host-a").await;
        let storage = |id: String, content: &[&str]| ProxmoxStorage {
            id,
            r#type: "dir".to_string(),
            content: content.iter().map(|c| c.to_string()).collect(),
            shared: false,
        };
        let mut list: Vec<ProxmoxStorage> = (0..100)
            .map(|i| storage(format!("s{i}"), &["rootdir"]))
            .collect();
        list.insert(0, storage("9bad".to_string(), &["rootdir"]));
        list.insert(
            1,
            storage(
                "wide".to_string(),
                &[
                    "images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import", "bogus",
                ],
            ),
        );
        let mut facts = node(Vec::new());
        facts.proxmox.as_mut().unwrap().storages = list;

        let mut last = None;
        sources::record(ts.state(), &host.id, &facts, &mut last, now_ms())
            .await
            .unwrap();
        let stored = sources::load(ts.state(), &host.id).await.unwrap().unwrap();
        let discovery = stored.discovery;
        assert!(discovery.truncated);
        let storages = &discovery.proxmox.unwrap().storages;
        assert_eq!(storages.len(), sources::MAX_STORAGES);
        assert_eq!(storages[0].id, "wide");
        assert_eq!(storages[0].content.len(), 7);
        assert!(storages.iter().all(|s| s.id != "9bad"));

        ts.stop().await;
    }
}

fn vm_line(key: &str, value: &str) -> ConfigLine {
    ConfigLine {
        key: key.to_string(),
        value: value.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_vm_guest_facts_are_stored() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        let host = enroll(&ts, &api, &repo, "host-a").await;
        let mut vm = guest(GuestKind::Vm, 105, "web-01", UUID_A);
        vm.has_snapshots = true;
        vm.volumes = vec![
            vm_line("scsi0", "local-lvm:vm-105-disk-0,size=8G"),
            vm_line("scsi1", "local-lvm:vm-105-disk-1,backup=0,size=1G"),
            vm_line("ide2", "none,media=cdrom"),
            vm_line("unused0", "local-lvm:vm-105-disk-2"),
        ];
        let mut last: Option<Discovery> = None;
        sources::record(ts.state(), &host.id, &node(vec![vm]), &mut last, now_ms())
            .await
            .unwrap();

        let kept: Discovery =
            serde_json::from_str(&stored_json(pool, &host.id).await.unwrap()).unwrap();
        let vm = &kept.proxmox.unwrap().guests[0];
        let keys: Vec<&str> = vm.volumes.iter().map(|v| v.key.as_str()).collect();
        assert_eq!(keys, ["scsi0", "scsi1", "ide2", "unused0"]);
        assert_eq!(
            vm.volumes[1].value,
            "local-lvm:vm-105-disk-1,backup=0,size=1G"
        );
        assert!(vm.has_snapshots && !vm.volumes_truncated);

        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_volume_keys_follow_the_guest_kind() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        let host = enroll(&ts, &api, &repo, "host-a").await;
        let lines = || {
            ["scsi0", "rootfs", "mp0", "unused1", "efidisk0", "scsi99"]
                .map(|key| vm_line(key, "l:vol"))
                .to_vec()
        };
        let mut vm = guest(GuestKind::Vm, 105, "web", UUID_A);
        vm.volumes = lines();
        let mut ct = guest(GuestKind::Ct, 200, "dns", UUID_B);
        ct.volumes = lines();
        let mut last: Option<Discovery> = None;
        sources::record(
            ts.state(),
            &host.id,
            &node(vec![vm, ct]),
            &mut last,
            now_ms(),
        )
        .await
        .unwrap();

        let kept: Discovery =
            serde_json::from_str(&stored_json(pool, &host.id).await.unwrap()).unwrap();
        let guests = kept.proxmox.unwrap().guests;
        let keys = |vmid| -> Vec<String> {
            let guest = guests.iter().find(|g| g.vmid == vmid).unwrap();
            assert!(guest.volumes_truncated);
            guest.volumes.iter().map(|v| v.key.clone()).collect()
        };
        assert_eq!(keys(105), ["scsi0", "unused1", "efidisk0"]);
        assert_eq!(keys(200), ["rootfs", "mp0", "unused1"]);

        ts.stop().await;
    }
}
