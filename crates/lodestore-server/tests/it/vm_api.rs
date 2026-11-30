use crate::common::{Api, backends, bearer_client};
use crate::guest_restore::{files_snapshot, node_facts, seed_facts};
use crate::sources::{guest, options_of, seed_policy};
use crate::vm_catalog::{chain, checked, unrecord, unreliable};
use crate::vm_parent_table::{CLUSTER, Env, POLICY, Snap, VM_A, VM_B};

use lodestore_format::vm::VerificationResult;
use lodestore_proto::agent::v1::GuestKind;
use lodestore_server::catalog::retention::forget_snapshot;
use lodestore_server::catalog::vm::ingest_vm_snapshot;
use serde_json::Value;

async fn get(api: &Api, path: &str) -> (u16, Value) {
    let response = api.get(path).await;
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn facts_path(snapshot: &str) -> String {
    format!("/api/v1/restore/snapshots/{snapshot}/vm")
}

fn disk<'a>(facts: &'a Value, name: &str) -> &'a Value {
    facts["disks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name)
        .unwrap_or_else(|| panic!("no disk {name} in {facts}"))
}

fn safe_ids(facts: &Value) -> Vec<&str> {
    facts["unreliable"]["safe"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_api_facts() {
    for backend in backends() {
        let name = backend.name();
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        let two = env.verified(&Snap::new(VM_B, 1)).await;

        let (status, base) = get(&env.api, &facts_path(&c.base.id)).await;
        assert_eq!(status, 200, "[{name}] {base}");
        assert_eq!(base["vmid"], 100);
        assert_eq!(base["name"], "web");
        assert_eq!(base["hostname"], "pve1");
        assert_eq!(base["mode"], "snapshot");
        assert_eq!(base["fs_freeze"], "frozen");
        assert_eq!(base["role"], "backup");
        assert_eq!(base["recorded"], true);
        assert!(base["verification"].is_null());
        assert!(base["unreliable"].is_null());
        let scsi0 = disk(&base, "scsi0");
        assert_eq!(scsi0["mode"], "full");
        assert_eq!(scsi0["full_reason"], "no_parent");
        assert_eq!(scsi0["storage"], "local-lvm");
        assert!(scsi0["parent_id"].is_null());
        assert_eq!(scsi0["unreliable"], false);
        assert_eq!(base["size_bytes"], scsi0["size_bytes"]);
        assert_eq!(base["read_bytes"], scsi0["bytes_read"]);
        assert!(!base.to_string().contains("boot: order"));

        let (_, second) = get(&env.api, &facts_path(&c.second.id)).await;
        let scsi0 = disk(&second, "scsi0");
        assert_eq!(scsi0["mode"], "incremental");
        assert!(scsi0["full_reason"].is_null());
        assert_eq!(scsi0["parent_id"], c.first.id);
        assert!(scsi0["parent_time"].is_i64());
        assert_eq!(scsi0["unreliable"], true);
        assert_eq!(second["unreliable"]["disk"], "scsi0");
        assert_eq!(second["unreliable"]["from_id"], c.base.id);
        assert_eq!(second["unreliable"]["marked"], 3);
        assert!(second["unreliable"]["found_at"].as_i64().unwrap() > 0);
        let mut want = [c.base.id.as_str(), c.control.id.as_str()];
        want.sort();
        let mut got = safe_ids(&second);
        got.sort();
        assert_eq!(got, want, "[{name}]");

        let (_, newest) = get(&env.api, &facts_path(&found.id)).await;
        let scsi0 = disk(&newest, "scsi0");
        assert_eq!(scsi0["parent_id"], c.second.id);
        assert_eq!(scsi0["verification"]["result"], "mismatch");
        assert_eq!(scsi0["verification"]["checked"], 1);
        assert_eq!(scsi0["verification"]["total"], 2);
        assert_eq!(scsi0["verification"]["against_id"], c.control.id);
        assert_eq!(newest["unreliable"]["marked"], 3);

        let (_, control) = get(&env.api, &facts_path(&c.control.id)).await;
        assert_eq!(control["role"], "verification");
        assert_eq!(control["verification"]["result"], "mismatch");
        assert_eq!(control["verification"]["checked"], 1);
        assert_eq!(control["verification"]["total"], 2);
        assert_eq!(control["verification"]["against_id"], found.id);
        assert_eq!(disk(&control, "scsi0")["full_reason"], "verification");
        assert!(control["unreliable"].is_null());

        let (_, other) = get(&env.api, &facts_path(&two.id)).await;
        assert_eq!(other["disks"].as_array().unwrap().len(), 2);
        assert!(disk(&other, "virtio0")["storage"].is_null());
        assert!(other["unreliable"].is_null());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_api_safe_forgotten_by_retention() {
    for backend in backends() {
        let name = backend.name();
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        let path = facts_path(&found.id);

        forget_snapshot(env.ts.state(), &env.repo, &c.control.id)
            .await
            .unwrap();
        let (status, facts) = get(&env.api, &path).await;
        assert_eq!(status, 200, "[{name}] {facts}");
        assert_eq!(safe_ids(&facts), [c.base.id.as_str()], "[{name}]");
        assert_eq!(facts["unreliable"]["from_id"], c.base.id);

        forget_snapshot(env.ts.state(), &env.repo, &c.base.id)
            .await
            .unwrap();
        let (status, facts) = get(&env.api, &path).await;
        assert_eq!(status, 200, "[{name}] {facts}");
        assert!(safe_ids(&facts).is_empty(), "[{name}] {facts}");
        assert!(facts["unreliable"]["from_id"].is_null());
        assert!(facts["unreliable"]["from_time"].is_null());
        assert_eq!(facts["unreliable"]["disk"], "scsi0");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_api_not_vm() {
    for backend in backends() {
        let name = backend.name();
        let env = Env::new(&backend).await;
        let vm = env.verified(&Snap::new(VM_A, 1)).await;
        let files = files_snapshot(&env.ts, &env.repo).await;

        let (status, body) = get(&env.api, &facts_path(&files)).await;
        assert_eq!(status, 422, "[{name}] {body}");
        assert_eq!(body["code"], "restore_snapshot_not_vm");
        let (status, _) = get(&env.api, &facts_path(&"0".repeat(64))).await;
        assert_eq!(status, 404, "[{name}]");
        let (status, _) = get(&env.api, &facts_path("not-an-id")).await;
        assert_eq!(status, 404, "[{name}]");

        let url = format!("{}{}", env.ts.rest_url(), facts_path(&vm.id));
        let reader = bearer_client(&env.ts.issue_token(&["snapshots:read"]).await);
        let other = bearer_client(&env.ts.issue_token(&["hosts:read"]).await);
        for (client, want) in [
            (&reader, 200),
            (&other, 403),
            (&reqwest::Client::new(), 401),
        ] {
            let status = client.get(&url).send().await.unwrap().status();
            assert_eq!(status, want, "[{name}]");
        }
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_api_snapshot_item_brief() {
    for backend in backends() {
        let name = backend.name();
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        let files = files_snapshot(&env.ts, &env.repo).await;

        let (status, page) = get(
            &env.api,
            &format!("/api/v1/hosts/{}/snapshots", env.host.id),
        )
        .await;
        assert_eq!(status, 200, "[{name}] {page}");
        let items = page["items"].as_array().unwrap();
        let item = |id: &str| items.iter().find(|i| i["id"] == id).unwrap();

        let base = item(&c.base.id);
        assert_eq!(base["vm"]["role"], "backup");
        assert_eq!(base["vm"]["all_incremental"], false);
        assert_eq!(base["vm"]["full_reason"], "no_parent");
        assert_eq!(base["unreliable"], false);

        let first = item(&c.first.id);
        assert_eq!(first["vm"]["all_incremental"], true);
        assert!(first["vm"]["full_reason"].is_null());
        assert!(first["vm"]["verification_result"].is_null());
        assert_eq!(first["unreliable"], true);

        assert_eq!(item(&found.id)["unreliable"], true);

        let control = item(&c.control.id);
        assert_eq!(control["vm"]["role"], "verification");
        assert_eq!(control["vm"]["verification_result"], "mismatch");
        assert_eq!(control["vm"]["checked"], 1);
        assert_eq!(control["vm"]["total"], 2);
        assert_eq!(control["vm"]["full_reason"], "verification");
        assert_eq!(control["unreliable"], false);
        assert_eq!(control["policy_name"], POLICY);

        if let Some(plain) = items.iter().find(|i| i["id"] == files) {
            assert!(plain["vm"].is_null());
            assert_eq!(plain["unreliable"], false);
        }
        env.ts.stop().await;
    }
}

fn policies_of(options: &Value, vmid: u64) -> Vec<&str> {
    options["guests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["vmid"] == vmid)
        .unwrap_or_else(|| panic!("no guest {vmid} in {options}"))["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_api_guest_option_policies() {
    for backend in backends() {
        let name = backend.name();
        let env = Env::new(&backend).await;
        let mut web = guest(GuestKind::Vm, 104, "web", UUID_104);
        web.tags = vec!["prod".to_string()];
        let mut db = guest(GuestKind::Vm, 105, "db", UUID_105);
        db.tags = vec!["prod".to_string()];
        let dns = guest(GuestKind::Ct, 200, "dns", UUID_200);
        seed_facts(
            &env.ts,
            &env.host,
            node_facts(CLUSTER, "pve1", vec![web, db, dns]),
            0,
        )
        .await;
        let host = env.host.id.as_str();
        let vms = "  source:\n    type: proxmox-vm\n";
        for (policy, on, spec) in [
            ("nightly", host, format!("{vms}    vmids: [104]\n")),
            ("tagged", host, format!("{vms}    tags: [prod]\n")),
            (
                "cts",
                host,
                "  source:\n    type: proxmox-ct\n    vmids: [104, 200]\n".to_string(),
            ),
            (
                "elsewhere",
                "other-host",
                format!("{vms}    vmids: [104, 105]\n"),
            ),
        ] {
            seed_policy(env.pool(), &env.repo, policy, on, &spec).await;
        }

        let (status, options) = options_of(&env.api, &[&env.host], "proxmox-vm").await;
        assert_eq!(status, 200, "[{name}] {options}");
        assert_eq!(
            policies_of(&options, 104),
            ["nightly", "tagged"],
            "[{name}]"
        );
        assert_eq!(policies_of(&options, 105), ["tagged"], "[{name}]");

        let (_, options) = options_of(&env.api, &[&env.host], "proxmox-ct").await;
        assert_eq!(policies_of(&options, 200), ["cts"], "[{name}]");
        env.ts.stop().await;
    }
}

const UUID_104: &str = "00000104-2222-4222-8222-222222222222";
const UUID_105: &str = "00000105-2222-4222-8222-222222222222";
const UUID_200: &str = "00000200-2222-4222-8222-222222222222";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_api_unrecorded_snapshot_in_mismatch_chain() {
    for backend in backends() {
        let name = backend.name();
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        unrecord(&env, &c.second.id).await;
        checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        assert!(
            unreliable(&env, &c.first.id).await,
            "[{name}] the walk goes past a snapshot without rows"
        );

        let list = format!("/api/v1/hosts/{}/snapshots", env.host.id);
        let (status, page) = get(&env.api, &list).await;
        assert_eq!(status, 200, "[{name}] {page}");
        let second = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == c.second.id)
            .unwrap();
        assert_eq!(second["unreliable"], true, "[{name}] {second}");

        let (status, facts) = get(&env.api, &facts_path(&c.second.id)).await;
        assert_eq!(status, 200, "[{name}] {facts}");
        assert_eq!(facts["recorded"], false);
        assert_eq!(facts["unreliable"]["disk"], "scsi0");
        assert_eq!(facts["unreliable"]["from_id"], c.base.id);
        assert_eq!(facts["unreliable"]["marked"], 3);

        ingest_vm_snapshot(env.ts.state(), &env.repo, &c.second.id, Some(&c.second.job))
            .await
            .unwrap();
        assert!(unreliable(&env, &c.second.id).await, "[{name}]");
        let (_, facts) = get(&env.api, &facts_path(&c.second.id)).await;
        assert_eq!(facts["recorded"], true);
        assert_eq!(disk(&facts, "scsi0")["unreliable"], true);
        assert_eq!(facts["unreliable"]["marked"], 3);
        env.ts.stop().await;
    }
}
