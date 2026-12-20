use crate::common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::{Backend, TestServer, backends};
use sha2::{Digest, Sha256};

fn agent_bytes() -> Vec<u8> {
    (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_served_with_server_url() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let response = reqwest::get(format!("{}/install.sh", ts.rest_url()))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["content-type"],
            "text/x-shellscript; charset=utf-8"
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = response.text().await.unwrap();
        assert!(body.contains(&format!("SERVER_URL='{}'", ts.config.public_url)));
        assert!(body.contains(&format!("VERSION='{}'", env!("CARGO_PKG_VERSION"))));
        let project_pub = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../lodestore-agent/keys/project.pub"
        ))
        .unwrap();
        let key = project_pub.lines().nth(1).unwrap();
        assert!(body.contains(&format!("PROJECT_KEY='{key}'")));
        assert!(!body.contains("@@"));

        let mut sh = Command::new("sh")
            .arg("-n")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        sh.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
        assert!(sh.wait().unwrap().success(), "sh -n rejected the script");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_prepares_hooks_and_socket() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "groupadd --system lodestore",
        "hooks.d",
        "RuntimeDirectory=lodestore",
        "RuntimeDirectoryMode=0755",
    ] {
        assert!(body.contains(needle), "install.sh lacks {needle}");
    }
    assert!(!body.contains("RestrictNamespaces"));

    let mut bash = Command::new("bash")
        .arg("-n")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    bash.stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(
        bash.wait().unwrap().success(),
        "bash -n rejected the script"
    );
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_trust_key_rejects_non_pub() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "--trust-key",
        "trusted-keys",
        "install -m 0644 -o root -g root",
        r#"rm -f "$UNIT" "$BIN" "$BIN.prev""#,
    ] {
        assert!(body.contains(needle), "install.sh lacks {needle}");
    }

    let own = ts.dir.path().join("own.key");
    std::fs::write(&own, "key").unwrap();
    let missing = ts.dir.path().join("missing.pub");
    for file in [own, missing] {
        let mut sh = Command::new("sh")
            .args(["-s", "--", "--trust-key"])
            .arg(&file)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        sh.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
        let out = sh.wait_with_output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("readable .pub file"), "{stderr}");
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_allow_in_place_restore() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "--allow-in-place-restore) allow_in_place=1",
        "allow_in_place: true",
        "chmod 0600 \"$AGENT_YAML.new\"",
        "chown root:root \"$AGENT_YAML.new\"",
        "add \\\"restore:\\\" with \\\"allow_in_place: true\\\" to it by hand",
    ] {
        assert!(body.contains(needle), "install.sh lacks {needle}");
    }
    assert!(body.matches("--allow-in-place-restore").count() >= 2);

    let mut sh = Command::new("sh")
        .args(["-s", "--", "--allow-in-place-restore", "--bogus"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sh.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    let out = sh.wait_with_output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown option --bogus"), "{stderr}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_refuses_plain_http_without_insecure() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("SERVER_URL='http://"));
    let mut sh = Command::new("sh")
        .args(["-s", "--", "--join", "token"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sh.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    let out = sh.wait_with_output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("plain HTTP") && stderr.contains("--insecure"),
        "{stderr}"
    );
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_agent_binary_and_checksum() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let bytes = agent_bytes();
        std::fs::create_dir_all(&ts.config.agent_dir).unwrap();
        std::fs::write(
            ts.config.agent_dir.join("lodestore-agent-linux-x86_64"),
            &bytes,
        )
        .unwrap();

        let url = format!("{}/install/agent/x86_64", ts.rest_url());
        let served = reqwest::get(&url).await.unwrap();
        assert_eq!(served.status(), 200);
        assert_eq!(
            served.headers()["content-length"],
            bytes.len().to_string().as_str()
        );
        assert_eq!(served.bytes().await.unwrap().as_ref(), bytes.as_slice());

        let sum = reqwest::get(format!("{url}.sha256")).await.unwrap();
        assert_eq!(sum.status(), 200);
        assert_eq!(
            sum.text().await.unwrap(),
            data_encoding::HEXLOWER.encode(&Sha256::digest(&bytes))
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_agent_signature_served() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    std::fs::create_dir_all(&ts.config.agent_dir).unwrap();
    std::fs::write(
        ts.config.agent_dir.join("lodestore-agent-linux-x86_64"),
        agent_bytes(),
    )
    .unwrap();
    let signature =
        "untrusted comment: sig\nRWQ=\ntrusted comment: lodestore-agent 0.2.0 x86_64\nAAAA\n";
    std::fs::write(
        ts.config
            .agent_dir
            .join("lodestore-agent-linux-x86_64.minisig"),
        signature,
    )
    .unwrap();
    let response = reqwest::get(format!("{}/install/agent/x86_64.minisig", ts.rest_url()))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert_eq!(response.text().await.unwrap(), signature);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_agent_signature_missing_404() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    std::fs::create_dir_all(&ts.config.agent_dir).unwrap();
    std::fs::write(
        ts.config.agent_dir.join("lodestore-agent-linux-x86_64"),
        agent_bytes(),
    )
    .unwrap();
    let response = reqwest::get(format!("{}/install/agent/x86_64.minisig", ts.rest_url()))
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    assert!(!response.text().await.unwrap().contains("use --from-github"));
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_missing_binary_404() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        for suffix in ["", ".sha256", ".minisig"] {
            let response = reqwest::get(format!("{}/install/agent/aarch64{suffix}", ts.rest_url()))
                .await
                .unwrap();
            assert_eq!(response.status(), 404);
            assert!(response.text().await.unwrap().contains("use --from-github"));
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_unknown_arch_404() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        for path in ["mips", "mips.sha256", "mips.minisig", "..%2Fetc"] {
            let response = reqwest::get(format!("{}/install/agent/{path}", ts.rest_url()))
                .await
                .unwrap();
            assert_eq!(response.status(), 404, "{path}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_clears_a_pending_update_before_replacing_the_binary() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "'lodestore-agent-update-*.timer' 'lodestore-agent-update-*.service'",
        r#"rm -f "$STATE_DIR/update/pending.json" "$STATE_DIR/update/pending.rollback" "$BIN.prev""#,
    ] {
        assert!(body.contains(needle), "install.sh lacks {needle}");
    }
    let clear = body
        .find("\n  clear_pending_update\n")
        .expect("clears the pending update");
    let replace = body.find(r#"mv "$BIN.new" "$BIN""#).expect("replaces");
    assert!(clear < replace, "cleared before the binary is replaced");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_force_keeps_previous_agent_id() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("--previous-agent-id"));
    let read = body.find("prev=$(agent_id)").expect("reads the agent id");
    let stash = body
        .find("\n    stash_identity\n")
        .expect("stashes the identity");
    assert!(
        read < stash,
        "the id is read before the identity is stashed"
    );
    ts.stop().await;
}

fn run_uninstall(
    body: &str,
    dir: &std::path::Path,
    force: bool,
    purge: bool,
    discard_wal: bool,
) -> std::process::Output {
    let functions = body
        .strip_suffix("main \"$@\"\n")
        .expect("the script ends with main");
    let script = format!(
        "{functions}\nsystemctl() {{ :; }}\nT=$1\nAGENT_YAML=$T/agent.yaml\nUNIT=$T/unit\nBIN=$T/bin\nCONF_DIR=$T/conf\nSTATE_DIR=$T/state\nforce=$2\npurge=$3\ndiscard_wal=$4\nuninstall\n"
    );
    let flag = |on: bool| if on { "1" } else { "0" };
    run_sh(
        &script,
        &[
            dir.to_str().unwrap(),
            flag(force),
            flag(purge),
            flag(discard_wal),
        ],
    )
}

fn run_sh(script: &str, args: &[&str]) -> std::process::Output {
    let mut sh = Command::new("sh")
        .arg("-s")
        .arg("--")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    sh.stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    sh.wait_with_output().unwrap()
}

async fn install_script_body() -> String {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let body = reqwest::get(format!("{}/install.sh", ts.rest_url()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    ts.stop().await;
    body
}

const CLUSTER: &str = "7212345678901234567";
const SEGMENT: &str = "000000010000000000000003";

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_uninstall_refuses_while_wal_is_archived() {
    let body = install_script_body().await;
    for needle in [
        "/var/lib/lodestore/wal-spool",
        "wal_pending",
        "--discard-wal",
    ] {
        assert!(body.contains(needle), "install.sh lacks {needle}");
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let spool = dir.join("spool");
    let cluster = spool.join(CLUSTER);
    std::fs::create_dir_all(spool.join(".tmp")).unwrap();
    std::fs::create_dir_all(cluster.join(".tmp")).unwrap();
    std::fs::create_dir_all(cluster.join("inflight")).unwrap();
    for name in ["cluster.json", "committed.idx", "conflicts.log"] {
        std::fs::write(cluster.join(name), b"{}").unwrap();
    }
    std::fs::write(cluster.join(".tmp").join(SEGMENT), b"partial").unwrap();
    std::fs::write(
        dir.join("agent.yaml"),
        format!(
            "restore:\n  spool_dir: /nowhere\nwal:\n  spool_max_bytes: 268435456\n  spool_dir: \"{}\"\n",
            spool.display()
        ),
    )
    .unwrap();
    let bin = dir.join("bin");

    std::fs::write(&bin, b"agent").unwrap();
    let out = run_uninstall(&body, dir, false, false, false);
    assert!(
        out.status.success(),
        "a spool with nothing left to send: {}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("archive_command"), "{}", stderr(&out));
    assert!(!bin.exists());

    let wal = cluster.join(SEGMENT);
    std::fs::write(&wal, b"wal").unwrap();
    std::fs::write(&bin, b"agent").unwrap();
    let out = run_uninstall(&body, dir, false, false, false);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("not in the repository")
            && err.contains("archive_command")
            && err.contains("--force"),
        "{err}"
    );
    assert!(bin.exists(), "nothing is removed on a refusal");

    let out = run_uninstall(&body, dir, true, false, false);
    assert!(out.status.success(), "--force removes: {}", stderr(&out));
    assert!(!bin.exists());
    assert!(wal.exists(), "--force keeps the spool");

    std::fs::remove_file(&wal).unwrap();
    std::fs::write(cluster.join("inflight").join("j1.json"), b"{}").unwrap();
    std::fs::write(&bin, b"agent").unwrap();
    let out = run_uninstall(&body, dir, false, false, false);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a batch in flight: {}",
        stderr(&out)
    );
    assert!(bin.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_uninstall_reads_the_spool_dir_strictly() {
    let body = install_script_body().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let spool = dir.join("spool");
    std::fs::create_dir_all(spool.join(CLUSTER)).unwrap();
    std::fs::write(spool.join(CLUSTER).join(SEGMENT), b"wal").unwrap();
    let empty = dir.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let (spool, empty) = (spool.display(), empty.display());
    let bin = dir.join("bin");

    for yaml in [
        format!("wal: {{spool_dir: {empty}}}\n"),
        format!("\"wal\":\n  spool_dir: {empty}\n"),
        format!("wal :\n  spool_dir: {empty}\n"),
        format!("wal:\n  spool_dir: {empty}\nwal:\n  spool_max_bytes: 268435456\n"),
        format!("wal:\n  spool_dir: {empty}\n  spool_dir: {empty}\n"),
        format!("wal:\n  spool_dir: \"{empty}/a b\"\n"),
        format!("wal:\n  spool_dir: \"{empty}'\n"),
        format!("wal:\n  \"spool_dir\": {empty}\n"),
        "wal:\n  spool_dir: relative\n".to_string(),
        "wal:\n  spool_dir:\n".to_string(),
    ] {
        std::fs::write(dir.join("agent.yaml"), &yaml).unwrap();
        std::fs::write(&bin, b"agent").unwrap();
        let out = run_uninstall(&body, dir, false, false, false);
        assert_eq!(out.status.code(), Some(1), "{yaml}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("cannot read wal.spool_dir"),
            "{yaml}: {}",
            stderr(&out)
        );
        assert!(bin.exists(), "{yaml}");
    }

    for yaml in [
        format!("wal:\n  spool_dir: \"{spool}\"  # note\n"),
        format!("wal:  # pitr\n  # spool_dir: {empty}\n  spool_dir: '{spool}'\n"),
        format!("restore:\n  spool_dir: {empty}\nwal:\n\n  spool_dir: {spool}\nother: 1\n"),
    ] {
        std::fs::write(dir.join("agent.yaml"), &yaml).unwrap();
        std::fs::write(&bin, b"agent").unwrap();
        let out = run_uninstall(&body, dir, false, false, false);
        assert_eq!(out.status.code(), Some(1), "{yaml}: {}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains(&format!("{spool} holds WAL")) && !err.contains("cannot read"),
            "{yaml}: {err}"
        );
    }

    for yaml in [
        format!("restore:\n  spool_dir: {spool}\nwal:\n  spool_dir: {empty}\n"),
        format!("restore:\n  spool_dir: {spool}\n"),
    ] {
        std::fs::write(dir.join("agent.yaml"), &yaml).unwrap();
        std::fs::write(&bin, b"agent").unwrap();
        let out = run_uninstall(&body, dir, false, false, false);
        assert!(out.status.success(), "{yaml}: {}", stderr(&out));
        assert!(!bin.exists(), "{yaml}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_script_purge_keeps_unsent_wal() {
    let body = install_script_body().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let (bin, conf, state) = (dir.join("bin"), dir.join("conf"), dir.join("state"));
    let fresh = || {
        std::fs::write(&bin, b"agent").unwrap();
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::create_dir_all(&state).unwrap();
    };

    fresh();
    let out = run_uninstall(&body, dir, false, false, false);
    assert!(
        out.status.success(),
        "no agent.yaml, no spool: {}",
        stderr(&out)
    );
    assert!(!bin.exists() && conf.exists() && state.exists());
    fresh();
    let out = run_uninstall(&body, dir, false, true, false);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!bin.exists() && !conf.exists() && !state.exists());

    let spool = dir.join("spool");
    let wal = spool.join(CLUSTER).join(SEGMENT);
    std::fs::create_dir_all(wal.parent().unwrap()).unwrap();
    std::fs::write(&wal, b"wal").unwrap();
    std::fs::write(
        dir.join("agent.yaml"),
        format!("wal:\n  spool_dir: {}\n", spool.display()),
    )
    .unwrap();
    for force in [false, true] {
        fresh();
        let out = run_uninstall(&body, dir, force, true, false);
        assert_eq!(
            out.status.code(),
            Some(1),
            "force={force}: {}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("--discard-wal"), "{}", stderr(&out));
        assert!(
            bin.exists() && conf.exists() && state.exists() && wal.exists(),
            "nothing is removed on a refusal, force={force}"
        );
    }

    let out = run_uninstall(&body, dir, true, true, true);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!bin.exists() && !conf.exists() && !state.exists());
    assert!(!wal.exists(), "--discard-wal deletes the unsent WAL");

    for args in [
        &["--discard-wal"][..],
        &["--uninstall", "--discard-wal"][..],
    ] {
        let out = run_sh(&body, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&out).contains("--uninstall --purge"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}
