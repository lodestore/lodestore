use crate::common::fake_qmp::{FakeQmp, Hostile, MAIN_BITMAP};
use crate::common::short_socket_dir;

use std::path::Path;
use std::time::{Duration, Instant};

use lodestore_agent::pve::qmp::{ALLOWED, BitmapInfo, MARKER_GRANULARITY, Qmp, QmpError};
use lodestore_format::vm::{MARKER_PREFIX, PENDING_MARKER_PREFIX};
use serde_json::json;

const VM: u32 = 900;
const DEVICE: &str = "drive-scsi0";

fn consumer(tag: &str) -> String {
    format!("{MARKER_PREFIX}{tag}")
}

fn pending(tag: &str) -> String {
    format!("{PENDING_MARKER_PREFIX}{tag}")
}

async fn connect(root: &Path) -> Qmp {
    Qmp::connect(root, VM, Instant::now() + Duration::from_secs(5))
        .await
        .expect("connecting to the fake monitor")
}

async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the condition did not come true");
}

fn disk() -> (tempfile::TempDir, FakeQmp) {
    let dir = short_socket_dir();
    let fake = FakeQmp::start(dir.path(), VM);
    fake.add_disk("scsi0", true);
    (dir, fake)
}

#[tokio::test]
async fn pve_qmp_bitmap_state() {
    let (dir, fake) = disk();
    fake.add_bitmap("fmt-scsi0", &consumer("aa"), false, false);
    fake.add_bitmap("fmt-scsi0", &pending("bb"), false, false);
    fake.add_bitmap("fmt-scsi0", "other-tool", false, false);
    fake.add_disk("virtio0", false);
    fake.add_plain_node("drive-sata0", true);
    let mut qmp = connect(dir.path()).await;

    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert_eq!(state.node, "fmt-scsi0");
    assert_eq!(
        state.main,
        Some(BitmapInfo {
            recording: true,
            busy: false,
            unusable: false,
        })
    );
    assert_eq!(state.markers, [consumer("aa"), pending("bb")]);

    let state = qmp
        .bitmap_state("drive-virtio0", MAIN_BITMAP)
        .await
        .unwrap();
    assert_eq!(state.node, "fmt-virtio0");
    assert_eq!(state.main, None);
    assert!(state.markers.is_empty());

    let state = qmp.bitmap_state("drive-sata0", MAIN_BITMAP).await.unwrap();
    assert_eq!(state.node, "drive-sata0");
    assert!(state.main.is_some());

    let missing = qmp.bitmap_state("drive-scsi5", MAIN_BITMAP).await;
    assert!(matches!(missing, Err(QmpError::NoNode(_))), "{missing:?}");

    fake.add_bitmap("fmt-virtio0", MAIN_BITMAP, false, true);
    let state = qmp
        .bitmap_state("drive-virtio0", MAIN_BITMAP)
        .await
        .unwrap();
    assert_eq!(
        state.main,
        Some(BitmapInfo {
            recording: false,
            busy: true,
            unusable: false,
        })
    );

    for flag in ["inconsistent", "readonly"] {
        fake.remove_bitmap("fmt-virtio0", MAIN_BITMAP);
        fake.add_bitmap("fmt-virtio0", MAIN_BITMAP, true, false);
        fake.flag_bitmap("fmt-virtio0", MAIN_BITMAP, flag);
        let state = qmp
            .bitmap_state("drive-virtio0", MAIN_BITMAP)
            .await
            .unwrap();
        assert_eq!(
            state.main,
            Some(BitmapInfo {
                recording: true,
                busy: false,
                unusable: true,
            }),
            "{flag}"
        );
    }
}

#[tokio::test]
async fn pve_qmp_bitmap_state_under_filter() {
    let (dir, fake) = disk();
    fake.add_disk("virtio0", false);
    let mut qmp = connect(dir.path()).await;
    fake.setup_access();

    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert_eq!(state.node, "fmt-scsi0");
    assert!(state.main.is_some());

    let state = qmp
        .bitmap_state("drive-virtio0", MAIN_BITMAP)
        .await
        .unwrap();
    assert!(state.node.starts_with('#'), "{state:?}");
    assert_eq!(state.main, None);
}

#[tokio::test]
async fn pve_qmp_add_marker() {
    let (dir, fake) = disk();
    fake.add_disk("virtio0", false);
    let mut qmp = connect(dir.path()).await;

    qmp.add_marker("fmt-scsi0", MAIN_BITMAP, &consumer("aa"))
        .await
        .unwrap();
    let bitmaps = fake.bitmaps("fmt-scsi0");
    let marker = bitmaps.iter().find(|b| b.name == consumer("aa")).unwrap();
    assert!(!marker.recording);
    let added = fake
        .log()
        .into_iter()
        .find(|(name, _)| name == "block-dirty-bitmap-add")
        .unwrap();
    assert_eq!(
        added.1,
        json!({"node": "fmt-scsi0", "name": consumer("aa"), "granularity": MARKER_GRANULARITY,
            "persistent": false, "disabled": true})
    );

    let before = fake.commands().len();
    let long = format!("{MARKER_PREFIX}{}", "a".repeat(1100));
    for (node, main, marker) in [
        ("fmt-virtio0", MAIN_BITMAP, consumer("bb")),
        ("fmt-scsi0", "snapshot-access:other", consumer("bb")),
        ("#block101", MAIN_BITMAP, consumer("bb")),
        ("", MAIN_BITMAP, consumer("bb")),
        (
            "fmt-scsi0",
            MAIN_BITMAP,
            "snapshot-access:lodestore".to_string(),
        ),
        ("fmt-scsi0", MAIN_BITMAP, "backup-x".to_string()),
        ("fmt-scsi0", MAIN_BITMAP, long),
    ] {
        let result = qmp.add_marker(node, main, &marker).await;
        assert!(
            matches!(result, Err(QmpError::Refused(_) | QmpError::NoNode(_))),
            "{node} {main}: {result:?}"
        );
    }
    let sent: Vec<String> = fake.commands().split_off(before);
    assert!(
        !sent.iter().any(|c| c == "block-dirty-bitmap-add"),
        "{sent:?}"
    );
    assert_eq!(fake.bitmaps("fmt-scsi0").len(), 2);
}

#[tokio::test]
async fn pve_qmp_drop_markers() {
    let (dir, fake) = disk();
    for name in [
        consumer("aa"),
        consumer("bb"),
        pending("cc"),
        pending("dd"),
        "other-tool".to_string(),
    ] {
        fake.add_bitmap("fmt-scsi0", &name, false, false);
    }
    let mut qmp = connect(dir.path()).await;

    qmp.drop_markers("fmt-scsi0", &[&consumer("bb"), &pending("cc")])
        .await
        .unwrap();
    assert_eq!(
        fake.bitmap_names("fmt-scsi0"),
        [
            MAIN_BITMAP.to_string(),
            consumer("bb"),
            pending("cc"),
            "other-tool".to_string()
        ]
    );

    qmp.drop_markers("fmt-scsi0", &[]).await.unwrap();
    assert_eq!(
        fake.bitmap_names("fmt-scsi0"),
        [MAIN_BITMAP.to_string(), "other-tool".to_string()]
    );

    fake.add_bitmap("fmt-scsi0", &consumer("ee"), true, false);
    fake.add_bitmap("fmt-scsi0", &consumer("ff"), false, false);
    let result = qmp.drop_markers("fmt-scsi0", &[]).await;
    assert!(matches!(result, Err(QmpError::Refused(_))), "{result:?}");
    assert_eq!(fake.bitmap_names("fmt-scsi0").len(), 4);

    let result = qmp.drop_markers("#block101", &[]).await;
    assert!(matches!(result, Err(QmpError::Refused(_))), "{result:?}");
}

#[tokio::test]
async fn pve_qmp_marker_on_bitmap_node() {
    let (dir, fake) = disk();
    fake.cbw_on_setup();
    let mut qmp = connect(dir.path()).await;
    let before = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert_eq!(before.node, "fmt-scsi0");
    drop(qmp);

    until(|| {
        fake.node_under_throttle("scsi0")
            .is_some_and(|n| n.starts_with('#'))
    })
    .await;
    let filter = fake.node_under_throttle("scsi0").unwrap();

    let mut qmp = connect(dir.path()).await;
    qmp.add_marker(&before.node, MAIN_BITMAP, &consumer("xx"))
        .await
        .unwrap();
    qmp.add_marker(&before.node, MAIN_BITMAP, &pending("ff"))
        .await
        .unwrap();
    let result = qmp.add_marker(&filter, MAIN_BITMAP, &consumer("yy")).await;
    assert!(matches!(result, Err(QmpError::Refused(_))), "{result:?}");
    assert!(fake.bitmap_names(&filter).is_empty());
    let adds = fake
        .log()
        .into_iter()
        .filter(|(name, _)| name == "block-dirty-bitmap-add")
        .count();
    assert_eq!(adds, 2);

    fake.teardown_access();
    assert_eq!(fake.node_under_throttle("scsi0").unwrap(), "fmt-scsi0");
    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert_eq!(state.node, "fmt-scsi0");
    assert_eq!(state.markers, [consumer("xx"), pending("ff")]);

    qmp.drop_markers(&state.node, &[&consumer("xx")])
        .await
        .unwrap();
    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert_eq!(state.markers, [consumer("xx")]);
    assert!(state.main.is_some());
}

#[tokio::test]
async fn pve_qmp_marker_on_the_wrong_node_vanishes_at_teardown() {
    let (dir, fake) = disk();
    let mut qmp = connect(dir.path()).await;
    fake.setup_access();
    let filter = fake.node_under_throttle("scsi0").unwrap();
    fake.add_bitmap(&filter, &consumer("zz"), false, false);
    fake.teardown_access();
    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert!(state.markers.is_empty());
}

#[tokio::test]
async fn pve_qmp_only_allowed_commands() {
    let (dir, fake) = disk();
    fake.cbw_on_setup();
    let mut qmp = connect(dir.path()).await;
    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    qmp.add_marker(&state.node, MAIN_BITMAP, &consumer("aa"))
        .await
        .unwrap();
    qmp.add_marker(&state.node, MAIN_BITMAP, &pending("bb"))
        .await
        .unwrap();
    qmp.drop_markers(&state.node, &[&consumer("aa")])
        .await
        .unwrap();
    let _ = qmp
        .add_marker("#block101", MAIN_BITMAP, &consumer("cc"))
        .await;
    let _ = qmp
        .add_marker(&state.node, MAIN_BITMAP, "snapshot-access:lodestore")
        .await;
    let _ = qmp.drop_markers("", &[]).await;

    let commands = fake.commands();
    assert!(!commands.is_empty());
    for command in &commands {
        assert!(ALLOWED.contains(&command.as_str()), "{command}");
    }
    assert_eq!(commands[0], "qmp_capabilities");
}

#[tokio::test]
async fn pve_qmp_hostile_replies() {
    let (dir, fake) = disk();
    for (mode, kind) in [
        (Hostile::Huge, "too large"),
        (Hostile::ManyNodes, "invalid"),
        (Hostile::ManyBitmaps, "invalid"),
        (Hostile::LongName, "invalid"),
        (Hostile::NotJson, "invalid"),
        (Hostile::ErrorReply, "qemu"),
        (Hostile::Silent, "timeout"),
    ] {
        fake.set_hostile(Hostile::None);
        let mut qmp = connect(dir.path())
            .await
            .with_command_wait(Duration::from_millis(400));
        fake.set_hostile(mode);
        let result = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await;
        let got = match &result {
            Err(QmpError::TooLarge) => "too large",
            Err(QmpError::Invalid(_)) => "invalid",
            Err(QmpError::Qemu(_)) => "qemu",
            Err(QmpError::Timeout) => "timeout",
            other => panic!("{mode:?}: {other:?}"),
        };
        assert_eq!(got, kind, "{mode:?}");
        drop(qmp);
    }

    fake.set_hostile(Hostile::None);
    let mut qmp = connect(dir.path()).await;
    fake.set_hostile(Hostile::Events);
    let state = qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
    assert_eq!(state.node, "fmt-scsi0");
}

#[tokio::test]
async fn pve_qmp_busy_monitor() {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let (dir, _fake) = disk();
    let holder = tokio::net::UnixStream::connect(dir.path().join(format!("{VM}.qmp")))
        .await
        .unwrap();
    let mut holder = BufReader::new(holder);
    let mut greeting = String::new();
    holder.read_line(&mut greeting).await.unwrap();
    assert!(greeting.contains("QMP"), "{greeting}");

    let started = Instant::now();
    let result = Qmp::connect(dir.path(), VM, started + Duration::from_millis(500)).await;
    assert!(
        matches!(result, Err(QmpError::Timeout)),
        "{:?}",
        result.err()
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    drop(holder);
    let mut qmp = connect(dir.path()).await;
    qmp.bitmap_state(DEVICE, MAIN_BITMAP).await.unwrap();
}

#[tokio::test]
async fn pve_qmp_no_monitor() {
    let dir = short_socket_dir();
    let started = Instant::now();
    let result = Qmp::connect(dir.path(), VM, started + Duration::from_millis(300)).await;
    assert!(
        matches!(result, Err(QmpError::Connect(_))),
        "{:?}",
        result.err()
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}
