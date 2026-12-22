#![cfg(target_os = "linux")]

use crate::common::{local_agent, short_socket_dir};

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use lodestore_agent::jobs::JobHub;
use lodestore_agent::pve::socket::{
    BackupEvent, BackupSession, MAX_PVE_LINE, MAX_PVE_SESSIONS, PveSessions, RestoreEvent, Token,
    VmDevice, VmRestoreEvent, VmRestoreSession, VmVolume,
};
use lodestore_agent::pve::{PROVIDER_PROTOCOL, TOKEN_ENV};
use lodestore_agent::socket::{self, MAX_HANDLERS};
use lodestore_format::image::MAX_IMAGE_SIZE;
use lodestore_format::vm_binding::VmBitmapMode;
use serde_json::{Value, json};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

const NO_TOKEN_TEXT: &str =
    "backups to this storage are started by Lodestore; start this backup from Lodestore";

fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn proxmox_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/proxmox")
}

struct Running {
    pve: Arc<PveSessions>,
    socket: PathBuf,
    shutdown: CancellationToken,
    tmp: tempfile::TempDir,
    _socket_dir: tempfile::TempDir,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_with(pve: PveSessions) -> Running {
    let tmp = tempfile::tempdir().unwrap();
    let agent = local_agent(tmp.path()).await;
    let hub = JobHub::open(&agent.paths, &agent.agent_id).unwrap();
    let socket_dir = short_socket_dir();
    let socket = socket_dir.path().join("a.sock");
    let shutdown = CancellationToken::new();
    let pve = Arc::new(pve);
    tokio::spawn(socket::serve_with(
        hub,
        Arc::clone(&pve),
        socket.clone(),
        shutdown.clone(),
    ));
    for _ in 0..200 {
        if let Ok(probe) = UnixStream::connect(&socket) {
            // The probe holds a handler slot until the server sees it close; tests that
            // fill every slot must not race it.
            drop(probe);
            tokio::time::sleep(Duration::from_millis(200)).await;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Running {
        pve,
        socket,
        shutdown,
        tmp,
        _socket_dir: socket_dir,
    }
}

async fn start() -> Running {
    start_with(PveSessions::new(own_uid())).await
}

struct Client {
    write: UnixStream,
    read: BufReader<UnixStream>,
}

impl Client {
    fn connect(path: &Path) -> Client {
        let stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        Client {
            read: BufReader::new(stream.try_clone().unwrap()),
            write: stream,
        }
    }

    fn send(&mut self, message: &Value) {
        let mut line = message.to_string();
        line.push('\n');
        self.write.write_all(line.as_bytes()).unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let _ = self.read.read_line(&mut line);
        if line.is_empty() {
            return Value::Null;
        }
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("not a reply: {line:?}"))
    }

    fn at_eof(&mut self) -> bool {
        let mut byte = [0u8; 1];
        matches!(self.read.read(&mut byte), Ok(0) | Err(_))
    }

    fn ask(&mut self, message: &Value) -> Value {
        self.send(message);
        self.recv()
    }
}

fn request(op: &str, token: &Token, rest: Value) -> Value {
    let mut message = json!({"v": PROVIDER_PROTOCOL, "op": op, "token": token.expose()});
    message
        .as_object_mut()
        .unwrap()
        .extend(rest.as_object().unwrap().clone());
    message
}

fn info(dir: &str) -> Value {
    json!({"directory": dir, "sources": ["./"], "backup-user-id": 100000})
}

fn scenario(run: &Running, dir: &Path, extra: Value) -> PathBuf {
    let mut scenario = json!({
        "dir": dir,
        "config": "arch: amd64\nhostname: ct200\n",
        "excludes": ["/tmp/?*"],
        "mode": "snapshot",
        "sources": ["./"],
        "guest_uid": "abc",
    });
    scenario
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let path = run.tmp.path().join("scenario.json");
    std::fs::write(&path, scenario.to_string()).unwrap();
    path
}

fn fake_vzdump(
    run: &Running,
    scenario: &Path,
    vmid: u32,
    token: Option<&Token>,
) -> tokio::process::Child {
    let proxmox = proxmox_dir();
    let mut command = Command::new("perl");
    command
        .arg("-T")
        .arg("-I")
        .arg(proxmox.join("t/stubs"))
        .arg("-I")
        .arg(&proxmox)
        .arg(proxmox.join("t/fake-vzdump.pl"))
        .args([
            &vmid.to_string(),
            "--storage",
            "lodestore",
            "--mode",
            "snapshot",
        ])
        .args(["--remove", "0", "--protected", "0"])
        .env_remove(TOKEN_ENV)
        .env("LODESTORE_AGENT_SOCKET", &run.socket)
        .env("LODESTORE_FAKE_VZDUMP", scenario)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(token) = token {
        command.env(TOKEN_ENV, token.expose());
    }
    command.spawn().expect("perl is needed for these tests")
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_backup_roundtrip() {
    let run = start().await;
    let dir = run.tmp.path().join("snap");
    let scenario = scenario(&run, &dir, json!({}));
    let (token, mut session) = run.pve.register_backup(200);
    let child = fake_vzdump(&run, &scenario, 200, Some(&token));
    let pid = child.id().unwrap();
    run.pve.set_spawned_pid(&token, pid);

    let consumer = async {
        let Some(BackupEvent::Open {
            info,
            peer_pid,
            reply,
        }) = session.events.recv().await
        else {
            panic!("the first event is not Open");
        };
        assert_eq!(info.directory, dir.to_str().unwrap());
        assert_eq!(info.sources, ["./"]);
        assert_eq!(info.backup_user_id, Some(100_000));
        assert_eq!(info.guest_uid.as_deref(), Some("abc"));
        assert_eq!(peer_pid, pid);
        reply.send(Ok(())).unwrap();

        let Some(BackupEvent::Data {
            config,
            excludes,
            reply,
        }) = session.events.recv().await
        else {
            panic!("the second event is not Data");
        };
        assert_eq!(config, b"arch: amd64\nhostname: ct200\n");
        assert_eq!(excludes, ["/tmp/?*"]);
        reply.send(Ok(())).unwrap();

        let Some(BackupEvent::Finish {
            success,
            error,
            reply,
        }) = session.events.recv().await
        else {
            panic!("the third event is not Finish");
        };
        assert!(success, "{error:?}");
        reply.send(Ok(1234)).unwrap();
    };
    let (_, output) = tokio::join!(consumer, child.wait_with_output());
    let output = output.unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("backup mode: snapshot"), "{stdout}");
    assert!(stdout.contains("archive-size: 1234"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_no_token_refused() {
    let run = start().await;
    let scenario = scenario(&run, &run.tmp.path().join("snap"), json!({}));
    let (_token, mut session) = run.pve.register_backup(200);
    let child = fake_vzdump(&run, &scenario, 200, None);
    let output = child.wait_with_output().await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains(NO_TOKEN_TEXT), "{stderr}");
    assert!(session.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_wrong_vmid() {
    let run = start().await;
    let scenario = scenario(&run, &run.tmp.path().join("snap"), json!({}));
    let (token, mut session) = run.pve.register_backup(200);
    let child = fake_vzdump(&run, &scenario, 201, Some(&token));
    let output = child.wait_with_output().await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("wrong_guest"), "{stderr}");
    assert!(session.events.try_recv().is_err());
    assert!(!stderr.contains(token.expose()));
}

fn job_check(token: &Token) -> Value {
    request("pve_job_check", token, json!({}))
}

fn code(reply: &Value) -> &str {
    reply["code"].as_str().unwrap_or_default()
}

fn open_message(token: &str, vmid: u32) -> Value {
    json!({"v": PROVIDER_PROTOCOL, "op": "pve_ct_open", "token": token, "vmid": vmid,
        "info": info("/mnt/vzsnap0")})
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_non_root_forbidden() {
    let run = start_with(PveSessions::new(own_uid().wrapping_add(1))).await;
    let (token, mut session) = run.pve.register_backup(200);
    for message in [job_check(&token), open_message(token.expose(), 200)] {
        let mut client = Client::connect(&run.socket);
        let reply = client.ask(&message);
        assert_eq!(code(&reply), "forbidden", "{reply}");
        assert!(client.at_eof());
    }
    assert!(session.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_bad_token() {
    let run = start().await;
    let (mine, mut session) = run.pve.register_backup(200);
    let (gone, dropped) = run.pve.register_backup(200);
    drop(dropped);
    let last = if mine.expose().ends_with('0') {
        '1'
    } else {
        '0'
    };
    let lookalike = format!("{}{last}", &mine.expose()[..63]);
    for token in [
        gone.expose().to_string(),
        mine.expose()[..63].to_string(),
        "z".repeat(64),
        lookalike,
    ] {
        let mut client = Client::connect(&run.socket);
        let reply = client.ask(&open_message(&token, 200));
        assert_eq!(code(&reply), "bad_token", "{reply}");
        assert!(client.at_eof());
    }
    assert!(session.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_wrong_process() {
    let run = start().await;
    let (token, _session) = run.pve.register_backup(200);
    let mut stranger = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    run.pve.set_spawned_pid(&token, stranger.id());
    let mut client = Client::connect(&run.socket);
    let reply = client.ask(&job_check(&token));
    assert_eq!(code(&reply), "wrong_process", "{reply}");
    assert!(client.at_eof());

    run.pve.set_spawned_pid(&token, std::process::id());
    let mut client = Client::connect(&run.socket);
    assert_eq!(client.ask(&job_check(&token))["ok"], true);
    stranger.kill().unwrap();
    stranger.wait().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_oversized_line() {
    let run = start().await;
    let (token, mut session) = run.pve.register_backup(200);
    let blob = vec![b'x'; MAX_PVE_LINE + 4096];

    let mut client = Client::connect(&run.socket);
    let _ = client.write.write_all(&blob);
    assert_eq!(code(&client.recv()), "bad_request");
    assert!(client.at_eof());

    let consumer = tokio::spawn(async move {
        let Some(BackupEvent::Open { reply, .. }) = session.events.recv().await else {
            panic!("no Open event");
        };
        reply.send(Ok(())).unwrap();
        let last = session.events.recv().await;
        assert!(matches!(last, Some(BackupEvent::Aborted)), "{last:?}");
    });
    let mut client = Client::connect(&run.socket);
    assert_eq!(client.ask(&open_message(token.expose(), 200))["ok"], true);
    let _ = client.write.write_all(&blob);
    assert_eq!(code(&client.recv()), "bad_request");
    assert!(client.at_eof());
    consumer.await.unwrap();

    let (other, _other_session) = run.pve.register_backup(201);
    let mut client = Client::connect(&run.socket);
    assert_eq!(client.ask(&job_check(&other))["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_idle_first_line() {
    let wait = Duration::from_millis(300);
    let run = start_with(PveSessions::new(own_uid()).with_first_line_timeout(wait)).await;
    let (token, _session) = run.pve.register_backup(200);
    let mut idle: Vec<Client> = (0..MAX_HANDLERS)
        .map(|_| Client::connect(&run.socket))
        .collect();
    let mut over = Client::connect(&run.socket);
    assert_eq!(code(&over.recv()), "busy");

    for client in &mut idle {
        assert_eq!(code(&client.recv()), "bad_request");
        assert!(client.at_eof());
    }

    let mut client = Client::connect(&run.socket);
    assert_eq!(client.ask(&job_check(&token))["ok"], true);
    let mut client = Client::connect(&run.socket);
    let reply = client.ask(&json!({"v": 1, "op": "backup_stdin", "name": "a/b"}));
    assert_eq!(reply["code"], "bad_request", "{reply}");
}

/// Connects `count` times as `nobody`. Only the calling thread changes its
/// uid: the raw syscall, unlike `setuid(3)`, does not reach the other threads.
fn connect_as_nobody(path: &Path, count: usize) -> Vec<Client> {
    let path = path.to_path_buf();
    std::thread::spawn(move || {
        let nobody: libc::uid_t = 65534;
        // SAFETY: a plain syscall on this thread's own credentials.
        let rc = unsafe { libc::syscall(libc::SYS_setresuid, nobody, nobody, nobody) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        (0..count).map(|_| Client::connect(&path)).collect()
    })
    .join()
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn pve_root_socket_idle_non_root_cannot_starve_root() {
    use std::os::unix::fs::PermissionsExt;
    let run = start_with(PveSessions::new(0)).await;
    for path in [run.socket.parent().unwrap(), &run.socket] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
    }
    let (token, _session) = run.pve.register_backup(200);
    run.pve.set_spawned_pid(&token, std::process::id());
    let _idle = connect_as_nobody(&run.socket, MAX_HANDLERS);
    let mut over = connect_as_nobody(&run.socket, 1);
    assert_eq!(code(&over[0].recv()), "busy");

    let mut client = Client::connect(&run.socket);
    assert_eq!(client.ask(&job_check(&token))["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_session_limit() {
    let run = start().await;
    let mut held = Vec::new();
    for vmid in 0..MAX_PVE_SESSIONS {
        let vmid = 100 + u32::try_from(vmid).unwrap();
        let (token, mut session) = run.pve.register_backup(vmid);
        let mut client = Client::connect(&run.socket);
        client.send(&open_message(token.expose(), vmid));
        let Some(BackupEvent::Open { reply, .. }) = session.events.recv().await else {
            panic!("no Open event");
        };
        reply.send(Ok(())).unwrap();
        assert_eq!(client.recv()["ok"], true);
        held.push((client, token, session));
    }

    let (token, _session) = run.pve.register_backup(300);
    let mut client = Client::connect(&run.socket);
    let reply = client.ask(&job_check(&token));
    assert_eq!(code(&reply), "busy", "{reply}");

    let mut stdin = Client::connect(&run.socket);
    let reply = stdin.ask(&json!({"v": 1, "op": "backup_stdin", "name": "a/b"}));
    assert_eq!(reply["code"], "bad_request", "{reply}");

    held.pop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut client = Client::connect(&run.socket);
    assert_eq!(client.ask(&job_check(&token))["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_protocol_mismatch() {
    let run = start().await;
    let (token, _session) = run.pve.register_backup(200);
    for version in [0, PROVIDER_PROTOCOL + 1] {
        let mut client = Client::connect(&run.socket);
        let reply =
            client.ask(&json!({"v": version, "op": "pve_job_check", "token": token.expose()}));
        assert_eq!(code(&reply), "protocol_mismatch", "{reply}");
        let message = reply["message"].as_str().unwrap();
        assert!(message.contains("lodestore-agent pve install"), "{reply}");
        assert!(client.at_eof());
    }
    let mut client = Client::connect(&run.socket);
    let reply = client.ask(&json!({"op": "pve_job_check", "token": token.expose()}));
    assert_eq!(code(&reply), "bad_request", "{reply}");

    let provider =
        std::fs::read_to_string(proxmox_dir().join("PVE/BackupProvider/Plugin/Lodestore.pm"))
            .unwrap();
    let declared = provider
        .lines()
        .find_map(|l| l.strip_prefix("use constant PROTOCOL => "))
        .and_then(|rest| rest.trim_end_matches(';').parse::<u32>().ok());
    assert_eq!(declared, Some(PROVIDER_PROTOCOL));
}

#[test]
fn pve_plugin_refuses_deletion() {
    let proxmox = proxmox_dir();
    let script = r#"
        use PVE::Storage::Custom::LodestorePlugin;
        my $p = 'PVE::Storage::Custom::LodestorePlugin';
        for my $m (qw(free_image prune_backups alloc_image volume_snapshot volume_resize)) {
            eval { $p->$m() };
            print "$m: $@";
        }
        print join(' ', map { $_ // 'undef' } $p->parse_volname('backup/ct/200/1732600000')), "\n";
        print join(' ', map { $_ // 'undef' } $p->parse_volname('backup/restore/' . ('ab' x 16))), "\n";
        for my $bad ('backup/../x', 'backup/ct/200/../1', 'backup/restore/xyz') {
            eval { $p->parse_volname($bad) };
            print "parse: $@";
        }
        print 'api: ', $p->api(), "\n";
        print 'path: ', ($p->path({}, 'backup/restore/' . ('ab' x 16)))[0], "\n";
    "#;
    let run = |apiver: &str| {
        let output = std::process::Command::new("perl")
            .arg("-I")
            .arg(proxmox.join("t/stubs"))
            .arg("-I")
            .arg(&proxmox)
            .arg("-e")
            .arg(script)
            .env("LODESTORE_FAKE_APIVER", apiver)
            .output()
            .expect("perl is needed for these tests");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let out = run("17");
    for name in ["free_image", "prune_backups"] {
        let line = out.lines().find(|l| l.starts_with(name)).unwrap();
        assert!(
            line.contains("deletion is managed by the Lodestore server"),
            "{line}"
        );
    }
    for name in ["alloc_image", "volume_snapshot", "volume_resize"] {
        let line = out.lines().find(|l| l.starts_with(name)).unwrap();
        assert!(
            line.contains("not supported by Lodestore storage"),
            "{line}"
        );
    }
    assert!(out.contains("\nbackup ct/200/1732600000 200\n"), "{out}");
    let restore = format!("\nbackup restore/{} undef\n", "ab".repeat(16));
    assert!(out.contains(&restore), "{out}");
    assert_eq!(out.matches("parse: unable to parse").count(), 3, "{out}");
    assert!(out.contains("api: 17"));
    let path = format!(
        "path: /var/lib/lodestore/pve-staging/lodestore-restore-{}/data\n",
        "ab".repeat(16)
    );
    assert!(out.contains(&path), "{out}");
    assert!(run("12").contains("api: 12"));
    assert!(run("18").contains("api: 17"));
}

#[test]
fn pve_plugin_finds_the_agent_socket_as_the_provider_does() {
    let proxmox = proxmox_dir();
    let dir = short_socket_dir();
    let live = dir.path().join("live.sock");
    let stale = dir.path().join("stale.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&live).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    let config = dir.path().join("agent.yaml");
    let script = r#"
        use PVE::Storage::Custom::LodestorePlugin;
        no warnings 'redefine';
        *PVE::BackupProvider::Plugin::Lodestore::agent_config = sub { $ENV{TEST_AGENT_CONFIG} };
        my $p = 'PVE::Storage::Custom::LodestorePlugin';
        my $active = ($p->status('lodestore', {}, {}))[3];
        my $ok = eval { $p->activate_storage('lodestore', {}, {}) } ? 'yes' : "no: $@";
        print "active=$active activate=$ok\n";
    "#;
    let run = |yaml: &str, env: Option<&Path>| {
        std::fs::write(&config, yaml).unwrap();
        let mut command = std::process::Command::new("perl");
        command
            .arg("-I")
            .arg(proxmox.join("t/stubs"))
            .arg("-I")
            .arg(&proxmox)
            .arg("-e")
            .arg(script)
            .env("TEST_AGENT_CONFIG", &config)
            .env_remove("LODESTORE_AGENT_SOCKET");
        if let Some(path) = env {
            command.env("LODESTORE_AGENT_SOCKET", path);
        }
        let output = command.output().expect("perl is needed for these tests");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let up = "active=1 activate=yes\n";
    let yaml = |path: &Path| format!("server: https://x\nsocket: {}\n", path.display());
    assert_eq!(run(&yaml(&live), None), up);
    assert_eq!(run(&format!("socket: '{}'\n", live.display()), None), up);
    assert_eq!(run("", Some(&live)), up);
    assert_eq!(run(&yaml(&stale), Some(&live)), up, "the environment wins");
    for (yaml_text, env) in [(yaml(&stale), None), (yaml(&live), Some(stale.as_path()))] {
        let out = run(&yaml_text, env);
        assert!(
            out.starts_with("active=0 activate=no: the Lodestore agent is not running"),
            "a stale socket file is no agent: {out}"
        );
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        run(&yaml(&live), None),
        up,
        "a caller outside the socket's group still sees a listening agent"
    );
}

const RESTORE_ID: &str = "0123456789abcdef0123456789abcdef";

struct PctRun {
    output: std::process::Output,
    out_config: PathBuf,
    out_argv: PathBuf,
    out_fw: PathBuf,
    copy_to: PathBuf,
}

async fn fake_pct(run: &Running, volid: &str, token: Option<&Token>) -> PctRun {
    let tmp = run.tmp.path();
    let paths = PctRun {
        output: std::process::Output {
            status: std::process::ExitStatus::default(),
            stdout: Vec::new(),
            stderr: Vec::new(),
        },
        out_config: tmp.join("out.conf"),
        out_argv: tmp.join("out.argv"),
        out_fw: tmp.join("out.fw"),
        copy_to: tmp.join("copy"),
    };
    std::fs::create_dir_all(&paths.copy_to).unwrap();
    let scenario = tmp.join("pct.json");
    std::fs::write(
        &scenario,
        json!({"out_config": paths.out_config, "out_argv": paths.out_argv,
            "out_fw": paths.out_fw, "copy_to": paths.copy_to})
        .to_string(),
    )
    .unwrap();
    let proxmox = proxmox_dir();
    let mut command = Command::new("perl");
    command
        .arg("-t")
        .arg("-I")
        .arg(proxmox.join("t/stubs"))
        .arg("-I")
        .arg(&proxmox)
        .arg(proxmox.join("t/fake-pct.pl"))
        .args(["restore", "105", volid, "--unique", "1", "--start", "0"])
        .env_remove(TOKEN_ENV)
        .env("LODESTORE_AGENT_SOCKET", &run.socket)
        .env("LODESTORE_FAKE_PCT", &scenario)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(token) = token {
        command.env(TOKEN_ENV, token.expose());
    }
    let child = command.spawn().expect("perl is needed for these tests");
    if let Some(token) = token {
        run.pve.set_spawned_pid(token, child.id().unwrap());
    }
    PctRun {
        output: child.wait_with_output().await.unwrap(),
        ..paths
    }
}

fn restore_staging(run: &Running) -> PathBuf {
    let dir = run.tmp.path().join("staging");
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    std::fs::write(dir.join("etc/hostname"), "ct105\n").unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_restore_config_stable() {
    let run = start().await;
    let staging = restore_staging(&run);
    let config = "arch: amd64\ndescription: caf\u{e9} \u{2603}\nhostname: ct105\n".as_bytes();
    let (token, mut session) =
        run.pve
            .register_restore(RESTORE_ID, config.to_vec(), staging.clone());
    let volid = format!("lodestore:backup/restore/{RESTORE_ID}");
    let pct = fake_pct(&run, &volid, Some(&token)).await;
    let stderr = String::from_utf8_lossy(&pct.output.stderr);
    assert!(pct.output.status.success(), "{stderr}");
    assert_eq!(std::fs::read(&pct.out_config).unwrap(), config);
    assert_eq!(
        std::fs::read_to_string(pct.copy_to.join("etc/hostname")).unwrap(),
        "ct105\n"
    );
    let argv: Vec<String> = serde_json::from_slice(&std::fs::read(&pct.out_argv).unwrap()).unwrap();
    assert_eq!(argv[..3], ["restore", "105", volid.as_str()]);
    assert_eq!(session.events.recv().await, Some(RestoreEvent::Opened));
    assert_eq!(session.events.recv().await, Some(RestoreEvent::Closed));
    assert!(!String::from_utf8_lossy(&pct.output.stdout).contains(token.expose()));
    assert!(!stderr.contains(token.expose()));
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_restore_unknown_id() {
    let run = start().await;
    let staging = restore_staging(&run);
    let (token, mut session) =
        run.pve
            .register_restore(RESTORE_ID, b"hostname: ct105\n".to_vec(), staging);
    let other = "f".repeat(32);
    let pct = fake_pct(
        &run,
        &format!("lodestore:backup/restore/{other}"),
        Some(&token),
    )
    .await;
    let stderr = String::from_utf8_lossy(&pct.output.stderr);
    assert!(!pct.output.status.success());
    assert!(stderr.contains("wrong_guest"), "{stderr}");
    assert!(!pct.out_config.exists());

    let (backup_token, _backup) = run.pve.register_backup(105);
    let volid = format!("lodestore:backup/restore/{RESTORE_ID}");
    let pct = fake_pct(&run, &volid, Some(&backup_token)).await;
    assert!(!pct.output.status.success());
    assert!(String::from_utf8_lossy(&pct.output.stderr).contains("wrong_guest"));

    let pct = fake_pct(&run, &volid, None).await;
    let stderr = String::from_utf8_lossy(&pct.output.stderr);
    assert!(!pct.output.status.success());
    assert!(stderr.contains("started by Lodestore"), "{stderr}");
    assert!(session.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_restore_no_firewall() {
    let run = start().await;
    let staging = restore_staging(&run);
    let (token, _session) =
        run.pve
            .register_restore(RESTORE_ID, b"hostname: ct105\n".to_vec(), staging);
    let mut client = Client::connect(&run.socket);
    let reply = client.ask(&request(
        "pve_restore_config",
        &token,
        json!({"restore_id": RESTORE_ID}),
    ));
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(reply.get("firewall").is_none(), "{reply}");

    let volid = format!("lodestore:backup/restore/{RESTORE_ID}");
    let pct = fake_pct(&run, &volid, Some(&token)).await;
    assert!(pct.output.status.success());
    assert!(pct.out_config.exists());
    assert!(!pct.out_fw.exists());
}

fn nbd_path(root: &Path, vmid: u32, pid: u32) -> String {
    format!(
        "{}/{vmid}.backup-access.{pid}//{vmid}-nbd.backup-access",
        root.display()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_backup() {
    let root = tempfile::tempdir().unwrap();
    let run = start_with(PveSessions::new(own_uid()).with_run_root(root.path())).await;
    let nbd = nbd_path(root.path(), 900, 1234);
    let scenario = scenario(
        &run,
        &run.tmp.path().join("snap"),
        json!({
            "config": "balloon: 0\nscsi0: local:900/vm-900-disk-0.raw,size=1G\n",
            "qemu": {
                "devices": {
                    "drive-scsi0": {"size": 1u64 << 30},
                    "drive-tpmstate0-backup": {"size": 4u64 << 20},
                },
                "volumes": {
                    "drive-scsi0": {"size": 1u64 << 30, "nbd-path": nbd},
                    "drive-tpmstate0-backup": {"size": 4u64 << 20, "nbd-path": nbd},
                },
                "firewall": "[OPTIONS]\nenable: 0\n",
                "log_lines": ["INFO: issuing guest-agent 'fs-freeze' command"],
            },
        }),
    );
    let (token, mut session) = run.pve.register_backup(900);
    let child = fake_vzdump(&run, &scenario, 900, Some(&token));
    let pid = child.id().unwrap();
    run.pve.set_spawned_pid(&token, pid);

    let consumer = async {
        let Some(BackupEvent::VmOpen {
            storeid,
            devices,
            peer_pid,
            reply,
        }) = session.events.recv().await
        else {
            panic!("the first event is not VmOpen");
        };
        assert_eq!(storeid, "lodestore");
        assert_eq!(peer_pid, pid);
        assert_eq!(
            devices,
            [
                VmDevice {
                    pve: "drive-scsi0".into(),
                    device: "scsi0".into(),
                    size: 1 << 30
                },
                VmDevice {
                    pve: "drive-tpmstate0-backup".into(),
                    device: "tpmstate0".into(),
                    size: 4 << 20
                },
            ]
        );
        reply
            .send(Ok([("scsi0".to_string(), "use".to_string())].into()))
            .unwrap();

        let Some(BackupEvent::VmData {
            config,
            firewall,
            volumes,
            reply,
        }) = session.events.recv().await
        else {
            panic!("the second event is not VmData");
        };
        assert_eq!(
            config,
            b"balloon: 0\nscsi0: local:900/vm-900-disk-0.raw,size=1G\n"
        );
        assert_eq!(firewall.as_deref(), Some(&b"[OPTIONS]\nenable: 0\n"[..]));
        let path = root
            .path()
            .join("900.backup-access.1234/900-nbd.backup-access");
        assert_eq!(
            volumes,
            [
                VmVolume {
                    pve: "drive-scsi0".into(),
                    device: "scsi0".into(),
                    size: 1 << 30,
                    bitmap_mode: VmBitmapMode::Reuse,
                    bitmap_name: Some("snapshot-access:lodestore".into()),
                    nbd_path: path.clone(),
                },
                VmVolume {
                    pve: "drive-tpmstate0-backup".into(),
                    device: "tpmstate0".into(),
                    size: 4 << 20,
                    bitmap_mode: VmBitmapMode::None,
                    bitmap_name: None,
                    nbd_path: path,
                },
            ]
        );
        reply.send(Ok(())).unwrap();

        let Some(BackupEvent::Finish {
            success,
            error,
            reply,
        }) = session.events.recv().await
        else {
            panic!("the third event is not Finish");
        };
        assert!(success, "{error:?}");
        reply.send(Ok(0)).unwrap();
    };
    let (_, output) = tokio::join!(consumer, child.wait_with_output());
    let output = output.unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("modes: drive-scsi0=use\n"), "{stdout}");
    assert!(stdout.contains("archive-size: 0"), "{stdout}");
}

const VM: u32 = 900;

struct VmRun {
    run: Running,
    root: tempfile::TempDir,
}

impl VmRun {
    async fn new() -> VmRun {
        let root = tempfile::tempdir().unwrap();
        let run = start_with(PveSessions::new(own_uid()).with_run_root(root.path())).await;
        VmRun { run, root }
    }

    fn volume(&self, mode: &str, name: Option<&str>) -> Value {
        json!({"size": 1u64 << 30, "bitmap_mode": mode, "bitmap_name": name,
            "nbd_path": nbd_path(self.root.path(), VM, 1234)})
    }

    fn data(&self, token: &Token, volumes: Value) -> Value {
        request(
            "pve_vm_data",
            token,
            json!({"config": "balloon: 0\n", "firewall": null, "volumes": volumes}),
        )
    }

    fn register(&self) -> (Token, BackupSession) {
        let (token, session) = self.run.pve.register_backup(VM);
        self.run.pve.set_spawned_pid(&token, std::process::id());
        (token, session)
    }

    async fn open(&self, storeid: &str, devices: Value) -> (Client, Token, BackupSession) {
        let (token, mut session) = self.register();
        let mut client = Client::connect(&self.run.socket);
        client.send(&vm_open(&token, VM, storeid, devices));
        let Some(BackupEvent::VmOpen { reply, .. }) = session.events.recv().await else {
            panic!("no VmOpen event");
        };
        reply.send(Ok(Default::default())).unwrap();
        assert_eq!(client.recv()["ok"], true);
        (client, token, session)
    }

    async fn refused_open(&self, message: impl FnOnce(&Token) -> Value, expected: &str) {
        let (token, mut session) = self.register();
        let mut client = Client::connect(&self.run.socket);
        let reply = client.ask(&message(&token));
        assert_eq!(code(&reply), expected, "{reply}");
        assert!(client.at_eof());
        assert!(session.events.try_recv().is_err());
    }

    async fn refused_data(&self, storeid: &str, devices: Value, volumes: Value, expected: &str) {
        let (mut client, token, mut session) = self.open(storeid, devices).await;
        let reply = client.ask(&self.data(&token, volumes.clone()));
        assert_eq!(code(&reply), expected, "{volumes}: {reply}");
        assert!(client.at_eof());
        assert_no_vm_event(&mut session);
    }
}

fn vm_open(token: &Token, vmid: u32, storeid: &str, devices: Value) -> Value {
    request(
        "pve_vm_open",
        token,
        json!({"vmid": vmid, "storeid": storeid, "devices": devices}),
    )
}

fn one_disk() -> Value {
    json!({"drive-scsi0": {"size": 1u64 << 30}})
}

fn assert_no_vm_event(session: &mut BackupSession) {
    while let Ok(event) = session.events.try_recv() {
        assert!(
            matches!(event, BackupEvent::Aborted),
            "the job saw {event:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_wrong_vmid() {
    let vm = VmRun::new().await;
    vm.refused_open(
        |t| vm_open(t, VM + 1, "lodestore", one_disk()),
        "wrong_guest",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_wrong_storage() {
    let vm = VmRun::new().await;
    for storeid in ["other", "", "Lodestore", "lodestore-verify2"] {
        vm.refused_open(|t| vm_open(t, VM, storeid, one_disk()), "wrong_storage")
            .await;
    }
    let (_client, _token, _session) = vm.open("lodestore-verify", one_disk()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_old_protocol() {
    let vm = VmRun::new().await;
    let (token, mut session) = vm.register();
    let messages = [
        vm_open(&token, VM, "lodestore", one_disk()),
        vm.data(&token, json!({})),
        request("pve_vm_finish", &token, json!({"success": true})),
    ];
    for mut message in messages {
        message["v"] = json!(1);
        let mut client = Client::connect(&vm.run.socket);
        let reply = client.ask(&message);
        assert_eq!(code(&reply), "protocol_mismatch", "{reply}");
        let text = reply["message"].as_str().unwrap();
        assert!(
            text.contains("run lodestore-agent pve install on this node"),
            "{reply}"
        );
        assert!(client.at_eof());
    }
    assert!(session.events.try_recv().is_err());
    let mut message = job_check(&token);
    message["v"] = json!(1);
    let mut client = Client::connect(&vm.run.socket);
    assert_eq!(client.ask(&message)["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_too_many_devices() {
    let vm = VmRun::new().await;
    let devices: serde_json::Map<String, Value> = (0..65)
        .map(|n| (format!("drive-scsi{n}"), json!({"size": 4096})))
        .collect();
    let devices = Value::Object(devices);
    vm.refused_open(|t| vm_open(t, VM, "lodestore", devices), "bad_volume")
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_bad_device() {
    let vm = VmRun::new().await;
    for name in [
        "scsi0",
        "drive-unused0",
        "drive-scsi31",
        "drive-scsi0/../x",
        "drive-tpmstate0",
        "drive-scsi00",
        "",
    ] {
        let devices = json!({name: {"size": 4096}});
        vm.refused_open(|t| vm_open(t, VM, "lodestore", devices), "bad_volume")
            .await;
    }
    for size in [json!(0), json!(MAX_IMAGE_SIZE + 1)] {
        let devices = json!({"drive-scsi0": {"size": size}});
        vm.refused_open(|t| vm_open(t, VM, "lodestore", devices), "bad_volume")
            .await;
    }
    let volumes = json!({"drive-scsi31": vm.volume("none", None)});
    vm.refused_data("lodestore", one_disk(), volumes, "bad_volume")
        .await;
    let (mut client, token, mut session) = vm
        .open(
            "lodestore",
            json!({"drive-scsi0": {"size": MAX_IMAGE_SIZE}}),
        )
        .await;
    client.send(&vm.data(&token, json!({"drive-scsi0": vm.volume("none", None)})));
    let Some(BackupEvent::VmData { reply, .. }) = session.events.recv().await else {
        panic!("no VmData event");
    };
    reply.send(Ok(())).unwrap();
    assert_eq!(client.recv()["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_bad_nbd_path() {
    let vm = VmRun::new().await;
    let root = vm.root.path().display().to_string();
    let bad = [
        "/tmp/900.backup-access.1/900-nbd.backup-access".to_string(),
        format!("{root}/900.backup-access.1/../900.backup-access.1/900-nbd.backup-access"),
        format!("{root}/900.backup-access.1/./900-nbd.backup-access"),
        format!("{root}/901.backup-access.1/901-nbd.backup-access"),
        format!("{root}/900.backup-access.1/901-nbd.backup-access"),
        format!("{root}/900.backup-access.1/900-nbd.other"),
        format!("{root}/900.backup-access.x/900-nbd.backup-access"),
        format!("{root}/900.backup-access./900-nbd.backup-access"),
        format!("{root}/900.backup-access.1/900-nbd.backup-access/more"),
        format!("{root}/900.backup-access.1"),
        format!("{root}/x/900.backup-access.1/900-nbd.backup-access"),
        format!("{root}/900.backup-access.1/900-nbd.backup-access\0"),
        "900.backup-access.1/900-nbd.backup-access".to_string(),
        String::new(),
    ];
    for path in &bad {
        let mut volume = vm.volume("none", None);
        volume["nbd_path"] = json!(path);
        let volumes = json!({"drive-scsi0": volume});
        vm.refused_data("lodestore", one_disk(), volumes, "bad_volume")
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_bad_bitmap() {
    let vm = VmRun::new().await;
    let name = Some("snapshot-access:lodestore");
    for (mode, name) in [
        ("bogus", None),
        ("", None),
        ("None", None),
        ("new", None),
        ("reuse", None),
        ("none", name),
        ("new", Some("")),
    ] {
        let volumes = json!({"drive-scsi0": vm.volume(mode, name)});
        vm.refused_data("lodestore", one_disk(), volumes, "bad_volume")
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_bitmap_name_other_target() {
    let vm = VmRun::new().await;
    for (storeid, name) in [
        ("lodestore", "snapshot-access:other"),
        ("lodestore", "snapshot-access:lodestore-verify"),
        ("lodestore", "g1"),
        ("lodestore-verify", "snapshot-access:lodestore"),
        ("lodestore-verify", "snapshot-access:lodestore-verify "),
    ] {
        let volumes = json!({"drive-scsi0": vm.volume("reuse", Some(name))});
        vm.refused_data(storeid, one_disk(), volumes, "bad_volume")
            .await;
    }
    let (mut client, token, mut session) = vm.open("lodestore-verify", one_disk()).await;
    let own = "snapshot-access:lodestore-verify";
    client.send(&vm.data(&token, json!({"drive-scsi0": vm.volume("new", Some(own))})));
    let Some(BackupEvent::VmData { volumes, reply, .. }) = session.events.recv().await else {
        panic!("no VmData event");
    };
    assert_eq!(volumes[0].bitmap_name.as_deref(), Some(own));
    reply.send(Ok(())).unwrap();
    assert_eq!(client.recv()["ok"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_order() {
    let vm = VmRun::new().await;
    let volumes = json!({"drive-scsi0": vm.volume("none", None)});

    let (token, _session) = vm.register();
    let mut client = Client::connect(&vm.run.socket);
    let reply = client.ask(&vm.data(&token, volumes.clone()));
    assert_eq!(code(&reply), "bad_request", "{reply}");
    assert!(reply["message"].as_str().unwrap().contains("pve_vm_open"));
    let mut client = Client::connect(&vm.run.socket);
    let reply = client.ask(&request("pve_vm_finish", &token, json!({"success": true})));
    assert_eq!(code(&reply), "bad_request", "{reply}");

    let (mut client, token, mut session) = vm.open("lodestore", one_disk()).await;
    client.send(&vm.data(&token, volumes.clone()));
    let Some(BackupEvent::VmData { reply, .. }) = session.events.recv().await else {
        panic!("no VmData event");
    };
    reply.send(Ok(())).unwrap();
    assert_eq!(client.recv()["ok"], true);
    let reply = client.ask(&vm.data(&token, volumes.clone()));
    assert_eq!(code(&reply), "bad_request", "{reply}");
    assert!(client.at_eof());

    let (mut client, token, _session) = vm.open("lodestore", one_disk()).await;
    let reply = client.ask(&vm_open(&token, VM, "lodestore", one_disk()));
    assert_eq!(code(&reply), "bad_request", "{reply}");

    for message in [
        |t: &Token| vm_open(t, VM, "lodestore", one_disk()),
        |t: &Token| request("pve_vm_finish", t, json!({"success": true})),
    ] {
        let (token, mut session) = vm.register();
        let mut client = Client::connect(&vm.run.socket);
        client.send(&open_message(token.expose(), VM));
        let Some(BackupEvent::Open { reply, .. }) = session.events.recv().await else {
            panic!("no Open event");
        };
        reply.send(Ok(())).unwrap();
        assert_eq!(client.recv()["ok"], true);
        let reply = client.ask(&message(&token));
        assert_eq!(code(&reply), "bad_request", "{reply}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_devices_changed() {
    let vm = VmRun::new().await;
    let none = |name: &str| (name.to_string(), vm.volume("none", None));
    let set = |names: &[&str]| Value::Object(names.iter().map(|n| none(n)).collect());
    let both = json!({"drive-scsi0": {"size": 4096}, "drive-virtio0": {"size": 4096}});
    for volumes in [
        set(&["drive-scsi0", "drive-ide0"]),
        set(&["drive-scsi0"]),
        set(&["drive-scsi0", "drive-virtio0", "drive-sata0"]),
        json!({}),
    ] {
        vm.refused_data("lodestore", both.clone(), volumes, "bad_volume")
            .await;
    }
}

const QM_CONFIG: &str = "#qmdump#map:scsi0:drive-scsi0:local-lvm:raw:\n\
    #qmdump#map:efidisk0:drive-efidisk0:local-lvm:raw:\nmemory: 512\nonboot: 1\n";

fn vm_disks() -> Vec<(String, u64)> {
    vec![
        ("drive-scsi0".to_string(), 1 << 20),
        ("drive-efidisk0".to_string(), 4 << 20),
    ]
}

fn register_vm(run: &Running) -> (Token, VmRestoreSession) {
    let (token, session) =
        run.pve
            .register_vm_restore(RESTORE_ID, QM_CONFIG.as_bytes().to_vec(), vm_disks());
    run.pve.set_spawned_pid(&token, std::process::id());
    (token, session)
}

fn vm_request(op: &str, token: &Token, device: Option<&str>) -> Value {
    let mut rest = json!({"restore_id": RESTORE_ID});
    if let Some(device) = device {
        rest["device"] = json!(device);
    }
    request(op, token, rest)
}

struct QmRun {
    child: tokio::process::Child,
    out_config: PathBuf,
    out_argv: PathBuf,
    out_calls: PathBuf,
    out_volumes: PathBuf,
}

fn spawn_qm(run: &Running, token: &Token, extra: Value) -> QmRun {
    let tmp = run.tmp.path();
    let out_config = tmp.join("qm.conf");
    let out_argv = tmp.join("qm.argv");
    let out_calls = tmp.join("qm.calls");
    let out_volumes = tmp.join("qm.volumes");
    let mut scenario = json!({"out_config": out_config, "out_argv": out_argv,
        "out_calls": out_calls, "out_volumes": out_volumes});
    scenario
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let file = tmp.join("qm.json");
    std::fs::write(&file, scenario.to_string()).unwrap();
    let proxmox = proxmox_dir();
    let volid = format!("lodestore:backup/restore/{RESTORE_ID}");
    let child = Command::new("perl")
        .arg("-t")
        .arg("-I")
        .arg(proxmox.join("t/stubs"))
        .arg("-I")
        .arg(&proxmox)
        .arg(proxmox.join("t/fake-qm.pl"))
        .args(["create", "112", "--archive", &volid, "--unique", "1"])
        .args(["--start", "0", "--onboot", "0"])
        .env("LODESTORE_AGENT_SOCKET", &run.socket)
        .env("LODESTORE_FAKE_QM", &file)
        .env(TOKEN_ENV, token.expose())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("perl is needed for these tests");
    run.pve.set_spawned_pid(token, child.id().unwrap());
    QmRun {
        child,
        out_config,
        out_argv,
        out_calls,
        out_volumes,
    }
}

/// Plays the job: answers every event until the restore is cleaned up, with
/// `path` for a volume, and returns what it saw.
async fn serve_job(
    session: &mut VmRestoreSession,
    path: impl Fn(&str) -> Result<PathBuf, (String, String)>,
) -> Vec<String> {
    let mut seen = Vec::new();
    while let Some(event) = session.events.recv().await {
        match event {
            VmRestoreEvent::VolumeInit { device, reply } => {
                reply.send(path(&device)).unwrap();
                seen.push(format!("init {device}"));
            }
            VmRestoreEvent::VolumeCleanup { device, reply } => {
                reply.send(()).unwrap();
                seen.push(format!("cleanup {device}"));
            }
            VmRestoreEvent::Cleanup { reply } => {
                reply.send(()).unwrap();
                seen.push("end".to_string());
                break;
            }
        }
    }
    seen
}

fn nbd_for(device: &str) -> Result<PathBuf, (String, String)> {
    Ok(PathBuf::from(match device {
        "drive-scsi0" => "/dev/nbd0",
        _ => "/dev/nbd1",
    }))
}

fn calls_of(path: &Path) -> Vec<String> {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_roundtrip() {
    let run = start().await;
    let (token, mut session) = register_vm(&run);
    let qm = spawn_qm(&run, &token, json!({}));
    let (seen, output) = tokio::join!(
        serve_job(&mut session, nbd_for),
        qm.child.wait_with_output()
    );
    let output = output.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        calls_of(&qm.out_calls),
        [
            "mechanism",
            "vm_init drive-efidisk0 drive-scsi0",
            "config",
            "config",
            "volume_init drive-scsi0",
            "volume_cleanup drive-scsi0",
            "volume_init drive-efidisk0",
            "volume_cleanup drive-efidisk0",
            "vm_cleanup",
        ]
    );
    assert_eq!(
        seen,
        [
            "init drive-scsi0",
            "cleanup drive-scsi0",
            "init drive-efidisk0",
            "cleanup drive-efidisk0",
            "end"
        ]
    );
    let volumes: Value = serde_json::from_slice(&std::fs::read(&qm.out_volumes).unwrap()).unwrap();
    assert_eq!(
        volumes,
        json!({"drive-scsi0": "/dev/nbd0", "drive-efidisk0": "/dev/nbd1"})
    );
    let config = std::fs::read_to_string(&qm.out_config).unwrap();
    assert_eq!(config, "memory: 512\nonboot: 0\n");
    let argv: Vec<String> = serde_json::from_slice(&std::fs::read(&qm.out_argv).unwrap()).unwrap();
    assert_eq!(argv[..2], ["create", "112"]);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(token.expose()));
    assert!(!stderr.contains(token.expose()));
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_protocol() {
    let run = start().await;
    let (token, mut session) = register_vm(&run);
    let (ct_token, _ct) = run.pve.register_restore(
        RESTORE_ID,
        b"hostname: ct105\n".to_vec(),
        run.tmp.path().into(),
    );
    run.pve.set_spawned_pid(&ct_token, std::process::id());
    for op in [
        "pve_restore_vm_init",
        "pve_restore_vm_volume_init",
        "pve_restore_vm_volume_cleanup",
        "pve_restore_vm_cleanup",
    ] {
        let mut message = vm_request(op, &token, Some("drive-scsi0"));
        message["v"] = json!(2);
        let mut client = Client::connect(&run.socket);
        let reply = client.ask(&message);
        assert_eq!(code(&reply), "protocol_mismatch", "{op}: {reply}");
        let text = reply["message"].as_str().unwrap();
        assert!(text.contains("lodestore-agent pve install"), "{reply}");
        assert!(client.at_eof());
    }
    assert!(session.events.try_recv().is_err());

    for (token, kind) in [(&token, "qemu"), (&ct_token, "lxc")] {
        for version in [1, 2, 3] {
            let mut message = vm_request("pve_restore_kind", token, None);
            message["v"] = json!(version);
            let reply = Client::connect(&run.socket).ask(&message);
            assert_eq!(reply["kind"], kind, "{reply}");
        }
    }
    let mut message = vm_request("pve_restore_config", &token, None);
    message["v"] = json!(2);
    let reply = Client::connect(&run.socket).ask(&message);
    assert_eq!(reply["config"], QM_CONFIG, "{reply}");

    let reply = Client::connect(&run.socket).ask(&vm_request("pve_restore_vm_init", &token, None));
    assert_eq!(
        reply["disks"],
        json!({"drive-scsi0": {"size": 1 << 20}, "drive-efidisk0": {"size": 4 << 20}})
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_busy() {
    let run = start().await;
    let (token, mut session) = register_vm(&run);
    let init = |device| vm_request("pve_restore_vm_volume_init", &token, Some(device));

    let mut first = Client::connect(&run.socket);
    first.send(&init("drive-scsi0"));
    let Some(VmRestoreEvent::VolumeInit { reply, .. }) = session.events.recv().await else {
        panic!("no VolumeInit event");
    };
    let busy = Client::connect(&run.socket).ask(&init("drive-efidisk0"));
    assert_eq!(code(&busy), "restore_volume_busy", "{busy}");
    reply.send(Ok(PathBuf::from("/dev/nbd0"))).unwrap();
    let opened = first.recv();
    assert_eq!(opened["path"], "/dev/nbd0", "{opened}");
    let busy = Client::connect(&run.socket).ask(&init("drive-efidisk0"));
    assert_eq!(code(&busy), "restore_volume_busy", "{busy}");
    assert!(session.events.try_recv().is_err());

    let mut closing = Client::connect(&run.socket);
    closing.send(&vm_request(
        "pve_restore_vm_volume_cleanup",
        &token,
        Some("drive-scsi0"),
    ));
    let Some(VmRestoreEvent::VolumeCleanup { device, reply }) = session.events.recv().await else {
        panic!("no VolumeCleanup event");
    };
    assert_eq!(device, "drive-scsi0");
    reply.send(()).unwrap();
    assert_eq!(closing.recv()["ok"], true);

    let mut second = Client::connect(&run.socket);
    second.send(&init("drive-efidisk0"));
    let Some(VmRestoreEvent::VolumeInit { reply, .. }) = session.events.recv().await else {
        panic!("no second VolumeInit event");
    };
    reply.send(Ok(PathBuf::from("/dev/nbd1"))).unwrap();
    assert_eq!(second.recv()["path"], "/dev/nbd1");
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_unknown_device() {
    let run = start().await;
    let (token, mut session) = register_vm(&run);
    for op in [
        "pve_restore_vm_volume_init",
        "pve_restore_vm_volume_cleanup",
    ] {
        for device in ["drive-scsi9", "scsi0", "", "drive-scsi0 "] {
            let reply = Client::connect(&run.socket).ask(&vm_request(op, &token, Some(device)));
            assert_eq!(code(&reply), "bad_request", "{op} {device:?}: {reply}");
        }
    }
    assert!(session.events.try_recv().is_err());

    let (ct_token, _ct) = run.pve.register_restore(
        RESTORE_ID,
        b"hostname: ct105\n".to_vec(),
        run.tmp.path().into(),
    );
    run.pve.set_spawned_pid(&ct_token, std::process::id());
    for op in [
        "pve_restore_vm_init",
        "pve_restore_vm_volume_init",
        "pve_restore_vm_volume_cleanup",
        "pve_restore_vm_cleanup",
    ] {
        let message = vm_request(op, &ct_token, Some("drive-scsi0"));
        let reply = Client::connect(&run.socket).ask(&message);
        assert_eq!(code(&reply), "wrong_guest", "{op}: {reply}");
    }
    for op in ["pve_restore_open", "pve_restore_close"] {
        let reply = Client::connect(&run.socket).ask(&vm_request(op, &token, None));
        assert_eq!(code(&reply), "wrong_guest", "{op}: {reply}");
    }
    let mut other = vm_request("pve_restore_vm_init", &token, None);
    other["restore_id"] = json!("f".repeat(32));
    let reply = Client::connect(&run.socket).ask(&other);
    assert_eq!(code(&reply), "wrong_guest", "{reply}");
    let (backup, _backup_session) = run.pve.register_backup(112);
    run.pve.set_spawned_pid(&backup, std::process::id());
    let message = vm_request("pve_restore_vm_init", &backup, None);
    let reply = Client::connect(&run.socket).ask(&message);
    assert_eq!(code(&reply), "wrong_guest", "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_bad_path() {
    let run = start().await;
    let (token, mut session) = register_vm(&run);
    for path in [
        "/dev/nbd",
        "/dev/nbd1234",
        "/dev/nbd0/../sda",
        "/dev/nbd0 ",
        "/dev/nbd-1",
        "dev/nbd0",
        "/dev/sda",
        "/etc/passwd",
    ] {
        let mut client = Client::connect(&run.socket);
        client.send(&vm_request(
            "pve_restore_vm_volume_init",
            &token,
            Some("drive-scsi0"),
        ));
        let Some(VmRestoreEvent::VolumeInit { reply, .. }) = session.events.recv().await else {
            panic!("no VolumeInit event");
        };
        reply.send(Ok(PathBuf::from(path))).unwrap();
        let answer = client.recv();
        assert_eq!(code(&answer), "refused", "{path}: {answer}");
        assert!(client.at_eof());
    }

    let qm = spawn_qm(&run, &token, json!({}));
    let (seen, output) = tokio::join!(
        serve_job(&mut session, |_| Ok(PathBuf::from("/dev/sda"))),
        qm.child.wait_with_output()
    );
    let output = output.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("unusable device"), "{stderr}");
    assert_eq!(seen, ["init drive-scsi0", "end"]);
    let calls = calls_of(&qm.out_calls);
    assert_eq!(
        calls.last().map(String::as_str),
        Some("vm_cleanup"),
        "{calls:?}"
    );
    assert!(
        !calls.iter().any(|c| c.starts_with("volume_cleanup")),
        "{calls:?}"
    );
    assert!(!qm.out_config.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_job_silent() {
    let wait = Duration::from_millis(300);
    let run = start_with(PveSessions::new(own_uid()).with_volume_wait(wait)).await;
    let (token, mut session) = register_vm(&run);
    let init = vm_request("pve_restore_vm_volume_init", &token, Some("drive-scsi0"));

    let mut client = Client::connect(&run.socket);
    client.send(&init);
    let Some(VmRestoreEvent::VolumeInit { reply: _silent, .. }) = session.events.recv().await
    else {
        panic!("no VolumeInit event");
    };
    let answer = client.recv();
    assert_eq!(code(&answer), "restore_volume_timeout", "{answer}");
    assert!(client.at_eof());

    let mut again = Client::connect(&run.socket);
    again.send(&init);
    let Some(VmRestoreEvent::VolumeInit { reply, .. }) = session.events.recv().await else {
        panic!("the volume stayed busy after the timeout");
    };
    reply.send(Ok(PathBuf::from("/dev/nbd0"))).unwrap();
    assert_eq!(again.recv()["path"], "/dev/nbd0");

    let mut gone = Client::connect(&run.socket);
    gone.send(&vm_request("pve_restore_vm_cleanup", &token, None));
    let Some(VmRestoreEvent::Cleanup { reply: _silent }) = session.events.recv().await else {
        panic!("no Cleanup event");
    };
    assert_eq!(code(&gone.recv()), "restore_volume_timeout");
}

#[tokio::test(flavor = "multi_thread")]
async fn pve_socket_vm_restore_fail_after_volume() {
    let run = start().await;
    let (token, mut session) = register_vm(&run);
    let qm = spawn_qm(&run, &token, json!({"fail_after_volume": "drive-scsi0"}));
    let (seen, output) = tokio::join!(
        serve_job(&mut session, nbd_for),
        qm.child.wait_with_output()
    );
    let output = output.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("the copy of drive-scsi0 failed"),
        "{stderr}"
    );
    assert_eq!(seen, ["init drive-scsi0", "cleanup drive-scsi0", "end"]);
    let calls = calls_of(&qm.out_calls);
    assert_eq!(
        calls[4..],
        [
            "volume_init drive-scsi0",
            "volume_cleanup drive-scsi0",
            "vm_cleanup"
        ]
    );
    assert!(!qm.out_config.exists());
}
