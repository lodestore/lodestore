use std::collections::BTreeSet;
use std::fs;
use std::io::Write;

use lodestore_format::ct::{self, CtMeta, CtMode, CtSnapshot};
use lodestore_format::guest_config::{
    DropReason, Dropped, FilterInput, FilterVmInput, Filtered, GuestIdentity, KEEP_KEYS, MountKind,
    NodeStorage, VmFiltered, VmRestoreDisk, VmStorage, Volume, classify_mountpoint, filter_ct,
    filter_vm, guest_identity, needs_identity_mismatch_flag, parse_property, same_guest,
};
use lodestore_format::image::ReadMode;
use lodestore_format::source::Meta;
use lodestore_format::vm::VmDiskInfo;
use lodestore_format::writer::{BackupOptions, CtBackup};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{FileFailurePersistence, TestRunner};

use crate::ct::{init_repo, key, open_dir, reader, writer};

fn filter(config: &str) -> Filtered {
    filter_ct(&FilterInput {
        config: config.as_bytes(),
        firewall: None,
        target: None,
        bridges: None,
    })
    .unwrap()
}

fn reasons<'a>(f: &'a Filtered, key: &str) -> Vec<(&'a str, DropReason)> {
    f.dropped
        .iter()
        .filter(|d| d.key == key)
        .map(|d| (d.value.as_str(), d.reason))
        .collect()
}

fn keys(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split_once(':').map_or(l, |(k, _)| k))
        .collect()
}

const PLANTED: &str = "\
# web server
arch: amd64
hostname: web
lxc.hook.pre-start: /var/lib/x.sh
mp0: /,mp=/host
hookscript: local:snippets/x.sh
dev0: /dev/sda
unprivileged: 0
features: nesting=1,keyctl=1,mount=nfs
args: -x
hostpci0: 01:00
usb0: host=1-1
env: A=1
rootfs: local-lvm:vm-200-disk-0,size=8G
meta: ctime=1,rtime=2,uid=abcdefghijklmnopqrst
onboot: 1

[snap1]
lxc.hook.mount: /x
hostname: other
";

#[tokio::test]
async fn guest_config_planted_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo_dir, root) = (tmp.path().join("repo"), tmp.path().join("ct"));
    fs::create_dir(&repo_dir).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/hostname"), b"web\n").unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let ct = CtBackup {
        key: key(),
        meta: CtMeta {
            mode: CtMode::Stop,
            unprivileged: false,
            idmap: None,
        },
        source_meta: Meta::from([("vmid".to_owned(), "200".to_owned())]),
        config: PLANTED.to_owned(),
        firewall: Some("[OPTIONS]\nenable: 1\n\n[RULES]\nIN ACCEPT\n".to_owned()),
        exclude: None,
    };
    let pending = w
        .backup_container(&open_dir(&root), ct, BackupOptions::default(), &|_| {})
        .await
        .unwrap();
    let id = pending.commit(&mut w).await.unwrap().snapshot_id;
    let snap = CtSnapshot::open(&mut reader(&store).await, &id)
        .await
        .unwrap();

    let f = filter_ct(&FilterInput {
        config: snap.config.as_bytes(),
        firewall: snap.firewall.as_deref().map(str::as_bytes),
        target: None,
        bridges: None,
    })
    .unwrap();
    assert_eq!(
        f.text,
        "# web server\narch: amd64\nhostname: web\nfeatures: nesting=1\n\
         rootfs: local-lvm:8,size=8G\nmeta: ctime=1,rtime=2,uid=abcdefghijklmnopqrst\n\
         unprivileged: 1\nonboot: 0\n"
    );
    for (key, value, reason) in [
        ("lxc.hook.pre-start", "/var/lib/x.sh", DropReason::Lxc),
        ("mp0", "/,mp=/host", DropReason::BindMount),
        ("hookscript", "local:snippets/x.sh", DropReason::Hookscript),
        ("dev0", "/dev/sda", DropReason::Device),
        ("unprivileged", "0", DropReason::Privileged),
        ("features", "keyctl=1,mount=nfs", DropReason::Features),
        ("args", "-x", DropReason::Args),
        ("hostpci0", "01:00", DropReason::Device),
        ("usb0", "host=1-1", DropReason::Device),
        ("env", "A=1", DropReason::Lxc),
        ("[snap1]", "3 lines", DropReason::Section),
        ("pct.fw", "4 lines", DropReason::Firewall),
    ] {
        assert_eq!(reasons(&f, key), [(value, reason)], "{key}");
    }
    assert_eq!(f.dropped.len(), 12, "{:?}", f.dropped);
    assert_eq!(
        f.volumes,
        [Volume {
            key: "rootfs".into(),
            mp: "/".into(),
            size_bytes: 8 << 30,
            storage: "local-lvm".into(),
        }]
    );
    assert_eq!(snap.config, PLANTED);
}

#[test]
fn guest_config_volume_key_anywhere() {
    let lines = [
        (
            "mp0: mp=/host,volume=/,size=1G",
            "mp0",
            DropReason::BindMount,
        ),
        (
            "mp1: volume=/dev/sda1,mp=/d,size=1G",
            "mp1",
            DropReason::Device,
        ),
        ("mp2: mp=/x, volume=/y,size=1G", "mp2", DropReason::Unknown),
        (
            "mp3: local:a,volume=local:b,mp=/z,size=1G",
            "mp3",
            DropReason::Unknown,
        ),
        (
            "mp4: mp=/a,mp=/b,local:x,size=1G",
            "mp4",
            DropReason::Unknown,
        ),
        ("mp5: foo,mp=/e,size=1G", "mp5", DropReason::Unknown),
        ("MP6: local:x,mp=/f,size=1G", "", DropReason::Unknown),
        ("mp7: mp=/g,size=1G,LOCAL:x", "mp7", DropReason::Unknown),
        (
            "mp8: local:x,mp=/a/../b,size=1G",
            "mp8",
            DropReason::Unknown,
        ),
        (
            "mp9: volume=0,/,mp=/h,size=1G",
            "mp9",
            DropReason::BindMount,
        ),
    ];
    for (line, key, reason) in lines {
        let f = filter(&format!("{line}\n"));
        assert_eq!(f.text, "unprivileged: 1\nonboot: 0\n", "{line}");
        assert_eq!(
            f.dropped,
            [Dropped {
                key: key.into(),
                value: line
                    .split_once(": ")
                    .filter(|_| !key.is_empty())
                    .map_or(line, |(_, v)| v)
                    .into(),
                reason,
            }],
            "{line}"
        );
        assert!(f.volumes.is_empty());
    }
}

#[test]
fn guest_config_keeps_volumes() {
    let f = filter(
        "rootfs: local-lvm:vm-200-disk-0,size=8G\n\
         mp0: mp=/data,backup=1,size=32G,volume=local-lvm:vm-200-disk-1\n\
         mp1: local:vm-200-disk-2,mp=/l,mountoptions=noatime;nosuid,ro=yes,size=1536M,idmap=u:0:0:1\n\
         mp2: local:x,mp=/s,size=1\n",
    );
    assert_eq!(
        f.text,
        "rootfs: local-lvm:8,size=8G\n\
         mp0: local-lvm:32,mp=/data,backup=1,size=32G\n\
         mp1: local:2,mp=/l,mountoptions=noatime;nosuid,ro=1,size=1536M\n\
         mp2: local:1,mp=/s,size=1\n\
         unprivileged: 1\nonboot: 0\n"
    );
    assert_eq!(
        f.dropped,
        [Dropped {
            key: "mp1".into(),
            value: "idmap=u:0:0:1".into(),
            reason: DropReason::Unknown,
        }]
    );
    let vol = |key: &str, mp: &str, size_bytes: u64, storage: &str| Volume {
        key: key.into(),
        mp: mp.into(),
        size_bytes,
        storage: storage.into(),
    };
    assert_eq!(
        f.volumes,
        [
            vol("rootfs", "/", 8 << 30, "local-lvm"),
            vol("mp0", "/data", 32 << 30, "local-lvm"),
            vol("mp1", "/l", 1536 << 20, "local"),
            vol("mp2", "/s", 1, "local"),
        ]
    );

    for line in [
        "rootfs: local-lvm:vm-200-disk-0",
        "rootfs: local-lvm:vm-200-disk-0,size=0",
        "mp1: local-lvm:x,mp=/big,size=65T",
        "mp1: local-lvm:x,size=1G",
        "mp1: local-lvm:x,mp=relative,size=1G",
    ] {
        let f = filter(&format!("{line}\n"));
        assert_eq!(f.text, "unprivileged: 1\nonboot: 0\n", "{line}");
        assert_eq!(f.dropped.len(), 1, "{line}");
        assert_eq!(f.dropped[0].reason, DropReason::Unknown, "{line}");
    }
    assert_eq!(
        keys(&filter("mp0: local:x,mp=/a,size=64T\n").text),
        ["mp0", "unprivileged", "onboot"]
    );
}

#[test]
fn guest_config_table() {
    use DropReason::*;
    let rows: &[(&str, Option<&str>, Option<DropReason>)] = &[
        ("arch: amd64", Some("arch: amd64"), None),
        ("ostype: debian", Some("ostype: debian"), None),
        ("cores: 2", Some("cores: 2"), None),
        ("cpulimit: 1.5", Some("cpulimit: 1.5"), None),
        ("cpuunits: 100", Some("cpuunits: 100"), None),
        ("memory: 512", Some("memory: 512"), None),
        ("swap: 512", Some("swap: 512"), None),
        ("hostname:web  ", Some("hostname: web"), None),
        ("description: a%20b", Some("description: a%20b"), None),
        ("# a comment", Some("# a comment"), None),
        (
            "searchdomain: example.org",
            Some("searchdomain: example.org"),
            None,
        ),
        ("nameserver: 1.1.1.1", Some("nameserver: 1.1.1.1"), None),
        ("timezone: host", Some("timezone: host"), None),
        ("tags: a;b", Some("tags: a;b"), None),
        ("console: 1", Some("console: 1"), None),
        ("tty: 2", Some("tty: 2"), None),
        ("cmode: shell", Some("cmode: shell"), None),
        ("startup: order=1,up=5", Some("startup: order=1,up=5"), None),
        ("protection: 1", Some("protection: 1"), None),
        ("debug: 1", Some("debug: 1"), None),
        (
            "entrypoint: /sbin/init",
            Some("entrypoint: /sbin/init"),
            None,
        ),
        ("meta: ctime=1, x", Some("meta: ctime=1, x"), None),
        (
            "rootfs: local:vm-1-disk-0,size=1G,acl=on",
            Some("rootfs: local:1,acl=1,size=1G"),
            None,
        ),
        (
            "mp0: local:x,mp=/a,size=1G,replicate=0,quota=1",
            Some("mp0: local:1,mp=/a,quota=1,replicate=0,size=1G"),
            None,
        ),
        ("mp0: /srv,mp=/a,size=1G", None, Some(BindMount)),
        ("mp0: /dev/sdb,mp=/a", None, Some(Device)),
        (
            "net0: name=eth0,bridge=vmbr0,type=veth",
            Some("net0: name=eth0,bridge=vmbr0,type=veth"),
            None,
        ),
        ("net0: name=eth0,type=macvlan", None, Some(Network)),
        ("net0: bridge=vmbr0", None, Some(Network)),
        ("features: nesting=yes", Some("features: nesting=1"), None),
        ("features: nesting=0", None, None),
        ("features: fuse=1", None, Some(Features)),
        ("features: force_rw_sys=1", None, Some(Features)),
        ("features: mknod=1", None, Some(Features)),
        ("features: oops", None, Some(Features)),
        ("unprivileged: 1", None, None),
        ("unprivileged: 0", None, Some(Privileged)),
        ("unprivileged: maybe", None, Some(Privileged)),
        ("onboot: 1", None, None),
        ("hookscript: local:snippets/a.sh", None, Some(Hookscript)),
        ("lxc.idmap: u 0 100000 65536", None, Some(Lxc)),
        ("lxc.apparmor.profile = unconfined", None, Some(Lxc)),
        ("lxc.environment.runtime: LD_PRELOAD=/x", None, Some(Lxc)),
        ("env: A=1", None, Some(Lxc)),
        ("dev0: /dev/kvm", None, Some(Device)),
        ("args: -x", None, Some(Args)),
        ("hostpci0: 01:00", None, Some(Device)),
        ("usb0: host=1-1", None, Some(Device)),
        ("lock: backup", None, None),
        ("template: 1", None, None),
        ("parent: snap", None, None),
        ("snaptime: 1", None, None),
        ("unused0: local:vm-1-disk-3", None, None),
        ("digest: abc", None, None),
        ("pending: x", None, None),
        ("frobnicate: 1", None, Some(Unknown)),
        ("mp256: local:x,mp=/a,size=1G", None, Some(Unknown)),
        ("mp01: local:x,mp=/a,size=1G", None, Some(Unknown)),
        ("net32: name=eth0", None, Some(Unknown)),
        ("Hostname: web", None, Some(Unknown)),
        ("hostname = web", None, Some(Unknown)),
        ("hostname:", None, Some(Unknown)),
        ("[snap]", None, Some(Section)),
    ];
    for (line, kept, reason) in rows {
        let f = filter(&format!("{line}\n"));
        let mut expected = kept.map(|k| format!("{k}\n")).unwrap_or_default();
        expected.push_str("unprivileged: 1\nonboot: 0\n");
        assert_eq!(f.text, expected, "{line}");
        let got: Vec<_> = f.dropped.iter().map(|d| d.reason).collect();
        assert_eq!(got, reason.iter().copied().collect::<Vec<_>>(), "{line}");
    }

    let f = filter_ct(&FilterInput {
        config: b"arch: amd64\nhostname: \xff\nhostname: web\n",
        firewall: None,
        target: None,
        bridges: None,
    })
    .unwrap();
    assert_eq!(
        f.text,
        "arch: amd64\nhostname: web\nunprivileged: 1\nonboot: 0\n"
    );
    assert_eq!(f.dropped.len(), 1);
    assert_eq!(f.dropped[0].reason, Unknown);

    let f = filter("hostname: a\nhostname: b\n");
    assert_eq!(f.text, "hostname: b\nunprivileged: 1\nonboot: 0\n");
    assert_eq!(reasons(&f, "hostname"), [("a", Unknown)]);

    let long = format!("args: {}", "é".repeat(300));
    let f = filter(&long);
    assert!(f.dropped[0].value.len() <= 256);
    assert!(f.dropped[0].value.chars().all(|c| c == 'é'));
    let big = vec![b'#'; ct::MAX_CT_CONFIG_BYTES + 1];
    let input = FilterInput {
        config: &big,
        firewall: None,
        target: None,
        bridges: None,
    };
    assert!(filter_ct(&input).is_err());
}

#[test]
fn guest_config_replace_macs() {
    let snapshot = "net0: name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:00:00:01,firewall=0\n\
                    net1: name=eth1,bridge=vmbr0,hwaddr=AA:BB:CC:00:00:02\n";
    let target = "net0: name=eth0,bridge=vmbr1,hwaddr=BC:24:11:00:00:99,firewall=1\n\
                  net2: name=eth2,hwaddr=BC:24:11:00:00:98\n";
    let f = filter_ct(&FilterInput {
        config: snapshot.as_bytes(),
        firewall: None,
        target: Some(target.as_bytes()),
        bridges: None,
    })
    .unwrap();
    assert_eq!(
        f.text,
        "net0: name=eth0,bridge=vmbr0,firewall=1,hwaddr=BC:24:11:00:00:99\n\
         net1: name=eth1,bridge=vmbr0\nunprivileged: 1\nonboot: 0\n"
    );
    assert!(f.dropped.is_empty(), "{:?}", f.dropped);

    let f = filter(snapshot);
    assert_eq!(
        f.text,
        "net0: name=eth0,bridge=vmbr0\nnet1: name=eth1,bridge=vmbr0\nunprivileged: 1\nonboot: 0\n"
    );
    assert!(f.dropped.is_empty(), "{:?}", f.dropped);
}

#[test]
fn guest_config_network() {
    let bridges = BTreeSet::from(["vmbr0".to_owned()]);
    let config = "net0: name=eth0,bridge=vmbr0,tag=40,firewall=1,link_down=1\n\
                  net1: name=eth1,bridge=vmbr9\n";
    let f = filter_ct(&FilterInput {
        config: config.as_bytes(),
        firewall: None,
        target: None,
        bridges: Some(&bridges),
    })
    .unwrap();
    assert_eq!(
        f.text,
        "net0: name=eth0,bridge=vmbr0,tag=40\nunprivileged: 1\nonboot: 0\n"
    );
    assert_eq!(
        f.network,
        [(
            "net0".to_owned(),
            "name=eth0,bridge=vmbr0,tag=40".to_owned()
        )]
    );
    assert_eq!(
        reasons(&f, "net0"),
        [
            ("link_down=1", DropReason::Network),
            (
                "firewall=1 (the firewall flag is not restored)",
                DropReason::Network
            ),
        ]
    );
    let net1 = reasons(&f, "net1");
    assert_eq!(net1.len(), 1);
    assert_eq!(net1[0].1, DropReason::Network);
    assert!(net1[0].0.contains("vmbr9"), "{}", net1[0].0);

    let f = filter(config);
    assert_eq!(f.network.len(), 2);
    assert!(f.text.contains("net1: name=eth1,bridge=vmbr9\n"));
}

#[test]
fn guest_config_network_value_with_space_is_dropped() {
    let f = filter("net0: name=eth1,gw6=fe80::1 ,tag=40\n");
    assert_eq!(
        f.text,
        "net0: name=eth1,tag=40\nunprivileged: 1\nonboot: 0\n"
    );
    assert_eq!(reasons(&f, "net0"), [("gw6=fe80::1 ", DropReason::Network)]);
    assert_eq!(filter(&f.text).text, f.text);
}

#[test]
fn guest_config_identity() {
    let uid = "abcdefghijklmnopqrst";
    assert_eq!(
        guest_identity(b"meta: creation-qemu=x,uid=abcdefghijklmnopqrst,rtime=5\n"),
        Some(GuestIdentity {
            uid: uid.to_owned(),
            rtime: Some(5),
        })
    );
    assert_eq!(
        guest_identity(b"meta: uid=aaaaaaaaaaaaaaaaaaaa\nmeta: uid=abcdefghijklmnopqrst\n")
            .unwrap()
            .uid,
        uid
    );
    assert_eq!(
        guest_identity(b"meta: uid=abcdefghijklmnopqrst\nmeta:  \n"),
        None
    );
    assert_eq!(
        guest_identity(b"meta: uid=abcdefghijklmnopqrst,uid=abcdefghijklmnopqrst\n"),
        None
    );
    assert_eq!(guest_identity(b"meta: uid=abcdefghijklmnopqrs1\n"), None);
    assert_eq!(guest_identity(b"meta: uid=ABCDEFGHIJKLMNOPQRST\n"), None);
    assert_eq!(
        guest_identity(b"arch: amd64\n[snap]\nmeta: uid=abcdefghijklmnopqrst\n"),
        None
    );
    assert_eq!(
        guest_identity(b"meta: uid=abcdefghijklmnopqrst,rtime=5,rtime=6\n"),
        Some(GuestIdentity {
            uid: uid.to_owned(),
            rtime: None,
        })
    );

    // The filter keeps the identity Proxmox VE reads from the snapshot.
    for config in [
        "meta: uid=aaaaaaaaaaaaaaaaaaaa\nmeta: uid=abcdefghijklmnopqrst\n",
        "meta: uid=abcdefghijklmnopqrst\nmeta:  \n",
        "meta:uid=abcdefghijklmnopqrst\nmeta:\n",
    ] {
        assert_eq!(
            guest_identity(filter(config).text.as_bytes()),
            guest_identity(config.as_bytes()),
            "{config}"
        );
    }

    let (a, b) = (Some("abcdefghijklmnopqrst"), Some("aaaaaaaaaaaaaaaaaaaa"));
    assert!(same_guest(a, a));
    assert!(!same_guest(a, b));
    assert!(!same_guest(None, None));
    assert!(!same_guest(a, None));
    assert!(!same_guest(None, a));
    assert!(needs_identity_mismatch_flag(a, b));
    assert!(!needs_identity_mismatch_flag(a, a));
    assert!(!needs_identity_mismatch_flag(a, None));
    assert!(!needs_identity_mismatch_flag(None, b));
    assert!(!needs_identity_mismatch_flag(None, None));
}

const VOLUME_PARTS: &[&str] = &[
    "local-lvm:vm-1-disk-0",
    "local:5",
    "volume=local:x",
    "volume=0",
    "/",
    "/srv/data",
    "/dev/sda",
    "volume=/",
    "volume=/dev/sdb1",
    "Volume=local:y",
    " volume=local:z",
    "volume =local:w",
    "foo",
    "LOCAL:x",
    "mp=/data",
    "mp=/a/../b",
    " mp=/x",
    "mp=relative",
    "size=1G",
    "size=1.5G",
    "size=65T",
    "size=8",
    "size=0",
    "backup=1",
    "ro=yes",
    "acl=maybe",
    "mountoptions=noatime;nosuid",
    "mountoptions=bind",
    "idmap=passthrough",
    "shared=1",
    "",
    " ",
    "=x",
    "k=",
];

const NET_PARTS: &[&str] = &[
    "name=eth0",
    "name=e th",
    "bridge=vmbr0",
    "bridge=vmbr9",
    "hwaddr=AA:BB:CC:00:00:01",
    "firewall=1",
    "firewall=off",
    "tag=40",
    "trunks=1;2",
    "link_down=1",
    "type=veth",
    "type=phys",
    "ip=dhcp",
    "eth0",
];

const LINES: &[&str] = &[
    "arch: amd64",
    "hostname: web",
    "hostname: db\r",
    "cores: 4",
    "# description",
    "description: text",
    "meta: ctime=1,rtime=2,uid=abcdefghijklmnopqrst",
    "meta: uid=aaaaaaaaaaaaaaaaaaaa",
    "meta:  ",
    "hookscript: local:snippets/x.sh",
    "lxc.hook.pre-start: /x",
    "lxc.mount.entry = /dev dev none bind",
    "lxc.idmap: u 0 0 65536",
    "env: LD_PRELOAD=/x",
    "dev0: /dev/sda",
    "args: -x",
    "hostpci0: 01:00",
    "usb0: host=1-1",
    "unprivileged: 0",
    "unprivileged: 1",
    "unprivileged: no",
    "onboot: 1",
    "features: nesting=1",
    "features: nesting=1,keyctl=1,mount=nfs",
    "features: fuse=1",
    "lock: backup",
    "unused0: local:vm-1-disk-9",
    "Hostname: x",
    "mp0 : local:x",
    "hostname:",
    "",
    "   ",
    "[snap]",
    "[pve:pending]",
];

fn mount_line() -> impl Strategy<Value = String> {
    (
        prop::sample::select(&["rootfs", "mp0", "mp1", "mp255", "MP2", " mp3", "mp01"][..]),
        prop::collection::vec((prop::sample::select(VOLUME_PARTS), any::<bool>()), 0..6),
    )
        .prop_map(|(key, parts)| {
            let value: Vec<String> = parts
                .into_iter()
                .map(|(p, space)| if space { format!(" {p}") } else { p.to_owned() })
                .collect();
            format!("{key}: {}", value.join(","))
        })
}

/// A volume, `mp` and `size` in any order, sometimes with a hostile part.
fn likely_mount_line() -> impl Strategy<Value = String> {
    (
        prop::sample::select(&["rootfs", "mp0", "mp1", "mp255"][..]),
        prop::sample::select(&["local-lvm:vm-1-disk-0", "volume=local:x", "local:5"][..]),
        prop::sample::select(&["size=1G", "size=1.5G", "size=8", "size=64T"][..]),
        prop::collection::vec(prop::sample::select(VOLUME_PARTS), 0..2),
    )
        .prop_flat_map(|(key, volume, size, extra)| {
            let mut parts = vec![volume, size];
            if key != "rootfs" {
                parts.push("mp=/data");
            }
            parts.extend(extra);
            (Just(key), Just(parts).prop_shuffle())
        })
        .prop_map(|(key, parts)| format!("{key}: {}", parts.join(",")))
}

fn net_line() -> impl Strategy<Value = String> {
    (
        prop::sample::select(&["net0", "net1", "net31", "net32"][..]),
        prop::collection::vec(prop::sample::select(NET_PARTS), 0..6),
        any::<bool>(),
    )
        .prop_map(|(key, mut parts, named)| {
            if named {
                parts.retain(|p| !p.starts_with("name="));
                parts.insert(0, "name=eth0");
            }
            format!("{key}: {}", parts.join(","))
        })
}

fn config() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        4 => prop::sample::select(LINES).prop_map(str::to_owned),
        3 => mount_line(),
        3 => likely_mount_line(),
        2 => net_line(),
        1 => "[a-z]{1,8}: [ -~]{0,40}",
        1 => "[ -~]{300,400}".prop_map(|s| format!("hostname: {s}")),
    ];
    prop::collection::vec(line, 0..24).prop_map(|lines| lines.join("\n"))
}

fn bridges() -> BTreeSet<String> {
    BTreeSet::from(["vmbr0".to_owned()])
}

fn filter_with_bridges(config: &str, bridges: &BTreeSet<String>) -> Filtered {
    filter_ct(&FilterInput {
        config: config.as_bytes(),
        firewall: None,
        target: None,
        bridges: Some(bridges),
    })
    .unwrap()
}

fn allowed(key: &str) -> bool {
    let indexed = |prefix: &str, max: u32| {
        key.strip_prefix(prefix)
            .and_then(|n| n.parse::<u32>().ok().filter(|i| i.to_string() == n))
            .is_some_and(|i| i < max)
    };
    KEEP_KEYS.contains(&key)
        || ["rootfs", "features", "unprivileged", "onboot"].contains(&key)
        || indexed("mp", 256)
        || indexed("net", 32)
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/proptest-regressions/guest_config.txt",
        ))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn guest_config_props(input in config(), with_bridges in any::<bool>()) {
        let set = bridges();
        let run = |text: &str| {
            if with_bridges { filter_with_bridges(text, &set) } else { filter(text) }
        };
        let out = run(&input);

        // (a) only allowed keys, every line a key or a comment
        for line in out.text.lines() {
            if line.starts_with('#') {
                continue;
            }
            let parsed = ct::config_lines(line).next();
            prop_assert!(parsed.is_some(), "{:?}", line);
            let (key, _) = parsed.unwrap();
            prop_assert!(allowed(key), "{} in {:?}", key, out.text);
        }
        // (b) deterministic
        prop_assert_eq!(&run(&input), &out);
        // (c) idempotent
        let again = run(&out.text);
        prop_assert_eq!(&again.text, &out.text);
        prop_assert!(again.dropped.is_empty(), "{:?}", again.dropped);
        // (d) the meta line and the identity stay
        let main = input.split('\n').take_while(|l| !l.starts_with('['));
        let last_meta = main.filter(|l| l.starts_with("meta:") && l.len() > 5).last();
        let kept: Vec<_> = out.text.split('\n').filter(|l| l.starts_with("meta:")).collect();
        match last_meta {
            Some(l) if ct::config_lines(l).next().is_some() => prop_assert_eq!(kept, [l]),
            _ => prop_assert!(kept.is_empty()),
        }
        prop_assert_eq!(guest_identity(out.text.as_bytes()), guest_identity(input.as_bytes()));
        // (e) unprivileged and onboot forced, once
        let count = |p: &str| out.text.lines().filter(|l| l.starts_with(p)).count();
        prop_assert_eq!(count("unprivileged"), 1);
        prop_assert_eq!(count("onboot"), 1);
        prop_assert_eq!(count("unprivileged: 1"), 1);
        prop_assert_eq!(count("onboot: 0"), 1);
        // (f) every mount point is an allocation on a storage
        let mut mounts = 0;
        for (key, value) in ct::config_lines(&out.text) {
            if key != "rootfs" && !key.starts_with("mp") {
                continue;
            }
            mounts += 1;
            let defaults = value.split(',').filter(|p| !p.contains('=')).count();
            prop_assert_eq!(defaults, 1, "{}", value);
            let props = parse_property(value, Some("volume"));
            prop_assert!(props.is_some(), "{}", value);
            let props = props.unwrap();
            let volume = &props["volume"];
            prop_assert_eq!(classify_mountpoint(volume), MountKind::Volume);
            let (storage, size) = volume.split_once(':').unwrap_or_default();
            prop_assert!(storage.starts_with(|c: char| c.is_ascii_lowercase()), "{}", volume);
            prop_assert!(
                storage.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')),
                "{}", volume
            );
            prop_assert!(!size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()), "{}", volume);
        }
        prop_assert_eq!(out.volumes.len(), mounts);
    }
}

/// Writes the corpus of the differential test against
/// `PVE::LXC::Config::parse_pct_config` on a nested Proxmox VE: one JSON
/// object per line, `{"input": "<pct.conf>", "output": "<filtered pct.conf>",
/// "bridges": ["vmbr0"]}`, the output filtered with those bridges. 512 cases
/// of the property generator (fixed seed), then the lines of
/// `guest_config_volume_key_anywhere`. Runs only with
/// `LODE_GUEST_CONFIG_CORPUS=<path>`.
#[test]
#[ignore]
fn guest_config_corpus_dump() {
    let Some(path) = std::env::var_os("LODE_GUEST_CONFIG_CORPUS") else {
        return;
    };
    let mut inputs: Vec<String> = Vec::new();
    let mut runner = TestRunner::deterministic();
    let strategy = config();
    for _ in 0..512 {
        inputs.push(strategy.new_tree(&mut runner).unwrap().current());
    }
    inputs.extend(
        [
            "mp0: mp=/host,volume=/,size=1G",
            "mp1: volume=/dev/sda1,mp=/d,size=1G",
            "mp2: mp=/x, volume=/y,size=1G",
            "mp3: local:a,volume=local:b,mp=/z,size=1G",
            "mp4: mp=/a,mp=/b,local:x,size=1G",
            "mp5: foo,mp=/e,size=1G",
            "MP6: local:x,mp=/f,size=1G",
            "mp7: mp=/g,size=1G,LOCAL:x",
            "mp8: local:x,mp=/a/../b,size=1G",
            "mp9: volume=0,/,mp=/h,size=1G",
        ]
        .map(|l| format!("{l}\n")),
    );
    let set = bridges();
    let mut file = std::io::BufWriter::new(fs::File::create(path).unwrap());
    for input in inputs {
        let output = filter_with_bridges(&input, &set).text;
        let line = serde_json::json!({"input": input, "output": output, "bridges": ["vmbr0"]});
        writeln!(file, "{line}").unwrap();
    }
    file.flush().unwrap();
}

const GIB: u64 = 1 << 30;

fn vdisk(name: &str, size: u64) -> VmDiskInfo {
    VmDiskInfo {
        name: name.to_owned(),
        size,
        read_mode: ReadMode::Full,
        full_reason: None,
        bytes_read: 0,
        bytes_new: 0,
        verification: None,
    }
}

fn node(id: &str, images: bool, iso: bool) -> NodeStorage<'_> {
    NodeStorage { id, images, iso }
}

/// One call of `filter_vm` with the VMID 112.
fn vm_run(
    config: &str,
    disks: &[VmDiskInfo],
    storage: VmStorage,
    storages: Option<&[NodeStorage]>,
    target: Option<&str>,
) -> VmFiltered {
    let set = bridges();
    filter_vm(&FilterVmInput {
        config: config.as_bytes(),
        firewall: None,
        disks,
        vmid: 112,
        target: target.map(str::as_bytes),
        bridges: Some(&set),
        storages,
        storage,
        mac_seed: [7; 32],
    })
    .unwrap()
}

fn vm_reasons(f: &VmFiltered, key: &str) -> Vec<DropReason> {
    f.dropped
        .iter()
        .filter(|d| d.key == key)
        .map(|d| d.reason)
        .collect()
}

fn vm_lines<'a>(f: &'a VmFiltered, prefix: &str) -> Vec<&'a str> {
    f.text.lines().filter(|l| l.starts_with(prefix)).collect()
}

const ORIGINAL: VmStorage = VmStorage::Original { fallback: None };

#[test]
fn vm_filter_one_disk_one_net() {
    let config = "\
boot: order=scsi0
cores: 2
memory: 2048
name: web
net0: virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1
onboot: 1
scsi0: local-lvm:vm-104-disk-0,iothread=1,size=32G
scsihw: virtio-scsi-single
smbios1: uuid=0a1b2c3d-0000-4000-8000-000000000001
args: -no-reboot
";
    let storages = [node("local-lvm", true, false)];
    let f = vm_run(
        config,
        &[vdisk("scsi0", 32 * GIB)],
        ORIGINAL,
        Some(&storages),
        None,
    );
    assert_eq!(
        f.text,
        "boot: order=scsi0\ncores: 2\nmemory: 2048\nname: web\n\
         net0: virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1\n\
         scsi0: local-lvm:lodestore-unmapped-0,iothread=1,size=32G\n\
         scsihw: virtio-scsi-single\nsmbios1: uuid=0a1b2c3d-0000-4000-8000-000000000001\n\
         onboot: 0\n#qmdump#map:scsi0:drive-scsi0:local-lvm:raw:\n"
    );
    assert_eq!(vm_reasons(&f, "args"), [DropReason::Args]);
    assert_eq!(f.dropped.len(), 1, "{:?}", f.dropped);
    assert_eq!(
        f.disks,
        [VmRestoreDisk {
            name: "scsi0".into(),
            device: "drive-scsi0".into(),
            size: 32 * GIB,
            storage: "local-lvm".into(),
            moved: false,
            format: "raw",
        }]
    );
    assert!(f.unplaced.is_empty());
    assert_eq!(f.new_mac_nets, ["net0"]);
    assert_eq!(
        f.network,
        [(
            "net0".to_owned(),
            "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1".to_owned()
        )]
    );
}

/// The nested lab: `parse_vm_config` of Proxmox VE warns and ignores a drive
/// line with a key its slot does not take, and a `name` that is not a DNS
/// name; the filter drops both.
#[test]
fn vm_filter_keys_by_slot_and_name() {
    let config = "\
efidisk0: local-lvm:vm-1-disk-0,efitype=4m,pre-enrolled-keys=0,ms-cert=2023k,cache=none,iothread=1,size=4M
tpmstate0: local-lvm:vm-1-disk-1,version=v2.0,ssd=1,bps_rd=100,efitype=4m,size=4M
scsi0: local-lvm:vm-1-disk-2,iothread=1,product=x,vendor=y,ssd=1,ro=1,queues=2,wwn=0x5000c50015ea71ac,bps_rd=100,efitype=4m,version=v2.0,bpsx=1
sata0: local-lvm:vm-1-disk-3,ssd=1,cache=none,iothread=1,product=x,mbps_rd_max=5
virtio0: local-lvm:vm-1-disk-4,iothread=1,ro=1,ssd=1,product=x,iops_wr_max_length=3
ide0: local-lvm:vm-1-disk-5,ssd=1,iothread=1,discard=on
name: Z3=i,ZZ&(O{&?K{Y<3
";
    let disks =
        ["efidisk0", "tpmstate0", "scsi0", "sata0", "virtio0", "ide0"].map(|d| vdisk(d, GIB));
    let f = vm_plain(config, &disks);
    for (slot, kept) in [
        (
            "efidisk0",
            "efitype=4m,ms-cert=2023k,pre-enrolled-keys=0,size=4M",
        ),
        ("tpmstate0", "size=4M,version=v2.0"),
        (
            "scsi0",
            "bps_rd=100,iothread=1,product=x,queues=2,ro=1,ssd=1,vendor=y,wwn=0x5000c50015ea71ac",
        ),
        ("sata0", "cache=none,mbps_rd_max=5,ssd=1"),
        ("virtio0", "iops_wr_max_length=3,iothread=1,ro=1"),
        ("ide0", "discard=on,ssd=1"),
    ] {
        let line = vm_lines(&f, &format!("{slot}: "));
        assert_eq!(line.len(), 1, "{slot}: {}", f.text);
        assert!(line[0].ends_with(&format!(",{kept}")), "{}", line[0]);
    }
    let dropped: Vec<_> = f
        .dropped
        .iter()
        .map(|d| (d.key.as_str(), d.value.as_str()))
        .collect();
    for (slot, sub) in [
        ("efidisk0", "cache=none"),
        ("efidisk0", "iothread=1"),
        ("tpmstate0", "ssd=1"),
        ("tpmstate0", "bps_rd=100"),
        ("tpmstate0", "efitype=4m"),
        ("scsi0", "efitype=4m"),
        ("scsi0", "version=v2.0"),
        ("scsi0", "bpsx=1"),
        ("sata0", "iothread=1"),
        ("sata0", "product=x"),
        ("virtio0", "ssd=1"),
        ("virtio0", "product=x"),
        ("ide0", "iothread=1"),
    ] {
        assert!(dropped.contains(&(slot, sub)), "{slot} {sub}: {dropped:?}");
    }
    assert_eq!(vm_reasons(&f, "name"), [DropReason::Unknown]);
    assert!(vm_lines(&f, "name:").is_empty());

    for good in ["web", "web-1.example.com", "a", "1"] {
        let f = vm_plain(&format!("name: {good}\n"), &[]);
        assert_eq!(f.text, format!("name: {good}\nonboot: 0\n"));
    }
    for bad in ["", "-web", "web-", "a..b", "a.", "web_1", "web 1", "wéb"] {
        let f = vm_plain(&format!("name: {bad}\n"), &[]);
        assert_eq!(f.text, "onboot: 0\n", "{bad:?}");
    }
}

/// The filter of a configuration without a node: no `storages`.
fn vm_plain(config: &str, disks: &[VmDiskInfo]) -> VmFiltered {
    vm_run(config, disks, ORIGINAL, None, None)
}

#[test]
fn vm_filter_drop_reasons() {
    let config = "\
cores: 2
args: -x
hookscript: local:snippets/h.pl
cicustom: user=local:snippets/u.yaml
hostpci0: 01:00.0
usb1: host=1-1
serial0: /dev/ttyS0
serial1: socket
parallel0: /dev/parport0
virtiofs0: share
ivshmem: size=1
audio0: device=ich9-intel-hda,driver=none
rng0: source=/dev/sda
tags: a;b
scsi4: /dev/sdc
scsi1: local:1/x.qcow2,backup=0
scsi5: local:1/x.qcow2
net1: virtio=BC:24:11:00:00:02,bridge=vmbr9
net2: virtio=01:00:5E:00:00:01,bridge=vmbr0
affinity: 0-3
arch: aarch64
hugepages: 1024
keephugepages: 1
startup: order=1,up=5
foo: bar
template: 1
#qmdump#map:scsi0:drive-scsi0:evil:raw:
[snap1]
cores: 1
[PENDING]
x: y
";
    let f = vm_plain(config, &[]);
    for (key, reason) in [
        ("args", DropReason::Args),
        ("hookscript", DropReason::Hookscript),
        ("cicustom", DropReason::Snippet),
        ("hostpci0", DropReason::Hostpci),
        ("usb1", DropReason::Usb),
        ("serial0", DropReason::Device),
        ("parallel0", DropReason::Device),
        ("virtiofs0", DropReason::Device),
        ("ivshmem", DropReason::Device),
        ("audio0", DropReason::Device),
        ("rng0", DropReason::Device),
        ("scsi4", DropReason::NotInSnapshot),
        ("scsi1", DropReason::NotInSnapshot),
        ("scsi5", DropReason::NotInSnapshot),
        ("net1", DropReason::Network),
        ("net2", DropReason::Network),
        ("affinity", DropReason::RootOnly),
        ("arch", DropReason::RootOnly),
        ("hugepages", DropReason::RootOnly),
        ("keephugepages", DropReason::RootOnly),
        ("startup", DropReason::RootOnly),
        ("tags", DropReason::RootOnly),
        ("foo", DropReason::Unknown),
        ("[snap1]", DropReason::Section),
    ] {
        assert_eq!(vm_reasons(&f, key), [reason], "{key}");
    }
    let hwrng = vm_plain("rng0: source=/dev/hwrng\n", &[]);
    assert_eq!(hwrng.text, "onboot: 0\n");
    assert_eq!(vm_reasons(&hwrng, "rng0"), [DropReason::RootOnly]);
    assert!(
        f.dropped
            .iter()
            .any(|d| d.value.starts_with("#qmdump#map:") && d.reason == DropReason::Unknown)
    );
    assert!(vm_reasons(&f, "template").is_empty());
    assert_eq!(f.text, "cores: 2\nserial1: socket\nonboot: 0\n");

    let ok = vm_plain("rng0: source=/dev/urandom,max_bytes=1024\n", &[]);
    assert_eq!(
        ok.text,
        "rng0: max_bytes=1024,source=/dev/urandom\nonboot: 0\n"
    );
    assert!(ok.dropped.is_empty());
}

#[test]
fn vm_filter_map_boundary() {
    let config = "\
scsi0: local-lvm:vm-104-disk-0,vendor=QEMU HARDDISK,serial=a b,iothread=1
scsi2: local-lvm:vm-104-disk-2,backup=0,size=8G
scsi3: /dev/sdb
";
    let disks = [
        vdisk("scsi0", GIB),
        vdisk("scsi2", 8 * GIB),
        vdisk("scsi3", GIB),
    ];
    let storages = [
        node("local-lvm", true, false),
        node("local-zfs", true, false),
    ];
    let f = vm_run(
        config,
        &disks,
        VmStorage::Original {
            fallback: Some("local-zfs"),
        },
        Some(&storages),
        None,
    );
    assert_eq!(
        f.text,
        "scsi0: local-lvm:lodestore-unmapped-0,iothread=1\n\
         scsi2: local-lvm:lodestore-unmapped-1,size=8G\n\
         scsi3: local-zfs:lodestore-unmapped-2\n\
         onboot: 0\n\
         #qmdump#map:scsi0:drive-scsi0:local-lvm:raw:\n\
         #qmdump#map:scsi2:drive-scsi2:local-lvm:raw:\n\
         #qmdump#map:scsi3:drive-scsi3:local-zfs:raw:\n"
    );
    assert_eq!(
        f.disks.iter().map(|d| d.moved).collect::<Vec<_>>(),
        [false, false, true]
    );
    assert!(!f.text.contains("/dev/sdb") && !f.text.contains("-disk-"));
    for line in f.text.lines().filter(|l| l.starts_with("scsi")) {
        let (_, value) = line.split_once(": ").unwrap();
        assert!(!value.chars().any(char::is_whitespace), "{line}");
    }

    let f = vm_run(config, &disks, ORIGINAL, Some(&storages), None);
    assert_eq!(f.unplaced, ["scsi3"]);
    assert!(vm_lines(&f, "scsi3").is_empty());
    assert!(!f.text.contains("scsi3"), "{}", f.text);
}

#[test]
fn vm_filter_cdrom() {
    let cd = |line: &str, storages: Option<&[NodeStorage]>| {
        vm_run(&format!("{line}\n"), &[], ORIGINAL, storages, None)
    };
    let with_iso = [node("local", true, true)];
    let without_iso = [node("local", true, false)];

    let f = cd("ide2: none,media=cdrom", None);
    assert_eq!(vm_lines(&f, "ide2"), ["ide2: none,media=cdrom"]);
    assert!(f.dropped.is_empty());

    let iso = "ide2: local:iso/debian.iso,media=cdrom";
    for storages in [None, Some(&with_iso[..])] {
        let f = cd(iso, storages);
        assert_eq!(vm_lines(&f, "ide2"), [iso]);
        assert!(f.dropped.is_empty());
    }
    let f = cd(iso, Some(&without_iso));
    assert_eq!(vm_lines(&f, "ide2"), ["ide2: none,media=cdrom"]);
    assert_eq!(vm_reasons(&f, "ide2"), [DropReason::IsoMissing]);

    for line in [
        "ide2: cdrom,media=cdrom",
        "ide2: /dev/sr0,media=cdrom",
        "ide2: local:iso/../x.iso,media=cdrom",
        "ide2: local:iso/a b.iso,media=cdrom",
        "ide2: local:iso/x;y.iso,media=cdrom",
        "ide2: local:iso/.iso,media=cdrom",
        "ide2: local-lvm:vm-200-disk-0,media=cdrom",
        "ide2: local:200/vm-200-disk-0.qcow2,media=cdrom",
        "ide2: local:iso/sub/x.iso,media=cdrom",
        "ide2: Bad;id:iso/x.iso,media=cdrom",
    ] {
        for storages in [None, Some(&with_iso[..])] {
            let f = cd(line, storages);
            assert_eq!(vm_lines(&f, "ide2"), ["ide2: none,media=cdrom"], "{line}");
            assert_eq!(vm_reasons(&f, "ide2"), [DropReason::Device], "{line}");
        }
    }
}

#[test]
fn vm_filter_cloudinit() {
    let config = "\
ide0: local-lvm:vm-104-cloudinit,media=cdrom
ciuser: admin
ipconfig0: ip=dhcp
sshkeys: ssh-rsa%20AAAA
cicustom: user=local:snippets/u.yaml
ide1: local-lvm:vm-105-cloudinit,media=cdrom
";
    let f = vm_plain(config, &[]);
    assert_eq!(
        f.text,
        "ide0: local-lvm:vm-112-cloudinit,media=cdrom\nciuser: admin\nipconfig0: ip=dhcp\n\
         sshkeys: ssh-rsa%20AAAA\nonboot: 0\n"
    );
    assert_eq!(
        f.cloudinit,
        Some((
            "ide0".to_owned(),
            "local-lvm:vm-112-cloudinit,media=cdrom".to_owned()
        ))
    );
    assert_eq!(vm_reasons(&f, "cicustom"), [DropReason::Snippet]);
    assert_eq!(vm_reasons(&f, "ide1"), [DropReason::Unknown]);
    assert!(f.disks.is_empty() && f.unplaced.is_empty());

    let f = vm_run(config, &[], VmStorage::All("ceph"), None, None);
    assert_eq!(
        vm_lines(&f, "ide0"),
        ["ide0: ceph:vm-112-cloudinit,media=cdrom"]
    );

    for slot in ["sata1", "scsi2"] {
        let f = vm_plain(
            &format!("{slot}: local-lvm:vm-104-cloudinit,media=cdrom\n"),
            &[],
        );
        assert_eq!(f.cloudinit.unwrap().0, slot);
    }
    let virtio = "virtio0: local-lvm:vm-104-cloudinit,media=cdrom\n";
    let f = vm_plain(virtio, &[]);
    assert_eq!(f.cloudinit, None);
    assert_eq!(f.text, "virtio0: none,media=cdrom\nonboot: 0\n");
    assert_eq!(vm_reasons(&f, "virtio0"), [DropReason::Device]);
}

#[test]
fn vm_filter_firewall_reported() {
    let set = bridges();
    let f = filter_vm(&FilterVmInput {
        config: b"cores: 2\n",
        firewall: Some(b"[OPTIONS]\nenable: 1\n\n[RULES]\nIN ACCEPT -p tcp\n"),
        disks: &[],
        vmid: 112,
        target: None,
        bridges: Some(&set),
        storages: None,
        storage: ORIGINAL,
        mac_seed: [7; 32],
    })
    .unwrap();
    assert_eq!(f.text, "cores: 2\nonboot: 0\n");
    assert_eq!(
        f.dropped,
        [Dropped {
            key: "qemu-server.fw".to_owned(),
            value: "4 lines".to_owned(),
            reason: DropReason::Firewall,
        }]
    );
}

#[test]
fn vm_filter_efi_tpm() {
    let config = "\
efidisk0: local-lvm:vm-104-disk-1,efitype=4m,pre-enrolled-keys=1,size=4M,ms-cert=2023
tpmstate0: local-lvm:vm-104-disk-2,size=4M,version=v2.0
scsi0: local:104/vm-104-disk-0.qcow2,size=1G
";
    let disks = [
        vdisk("efidisk0", 4 << 20),
        vdisk("tpmstate0", 4 << 20),
        vdisk("scsi0", GIB),
    ];
    let f = vm_plain(config, &disks);
    assert_eq!(
        f.text,
        "efidisk0: local-lvm:lodestore-unmapped-0,efitype=4m,ms-cert=2023,pre-enrolled-keys=1,size=4M\n\
         tpmstate0: local-lvm:lodestore-unmapped-1,size=4M,version=v2.0\n\
         scsi0: local:lodestore-unmapped-2.qcow2,size=1G\n\
         onboot: 0\n\
         #qmdump#map:efidisk0:drive-efidisk0:local-lvm:raw:\n\
         #qmdump#map:tpmstate0:drive-tpmstate0-backup:local-lvm:raw:\n\
         #qmdump#map:scsi0:drive-scsi0:local:qcow2:\n"
    );
    assert_eq!(f.disks[1].device, "drive-tpmstate0-backup");
    assert_eq!(f.disks[1].format, "raw");

    let qcow2 = vm_plain(
        "tpmstate0: local:104/vm-104-disk-2.qcow2,size=4M\n",
        &[vdisk("tpmstate0", 4 << 20)],
    );
    assert_eq!(qcow2.disks[0].format, "raw");
}

/// The MAC of `{key}: {model}=…` in the output, checked to be a locally
/// administered unicast address in upper case.
fn fresh_mac(f: &VmFiltered, key: &str, model: &str) -> String {
    let prefix = format!("{key}: {model}=");
    let line = f
        .text
        .lines()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no {key}: {}", f.text));
    let mac = &line[prefix.len()..prefix.len() + 17];
    let first = u8::from_str_radix(&mac[..2], 16).unwrap();
    assert_eq!(first & 0b11, 0b10, "{mac} is not local unicast");
    assert_eq!(mac, mac.to_ascii_uppercase());
    mac.to_owned()
}

#[test]
fn vm_filter_replace() {
    let target = "\
net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0
net1: e1000=01:00:5E:00:00:02,bridge=vmbr0
smbios1: uuid=0a1b2c3d-0000-4000-8000-0000000000aa
";
    let config = "\
net0: virtio=BC:24:11:00:00:01,bridge=vmbr0
net1: e1000=BC:24:11:00:00:02,bridge=vmbr0
smbios1: uuid=0a1b2c3d-0000-4000-8000-0000000000bb,manufacturer=QQ
";
    let f = vm_run(config, &[], ORIGINAL, None, Some(target));
    let net1 = fresh_mac(&f, "net1", "e1000");
    assert_eq!(
        f.text,
        format!(
            "net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0\nnet1: e1000={net1},bridge=vmbr0\n\
             smbios1: manufacturer=QQ,uuid=0a1b2c3d-0000-4000-8000-0000000000aa\nonboot: 0\n"
        )
    );
    assert_ne!(net1, "BC:24:11:00:00:02");
    assert_eq!(f.new_mac_nets, ["net1"]);

    // An interface the target lacks gets a new MAC, not that of the
    // snapshot: `--force` keeps what it is given, and the snapshot's could be
    // a second card on the node with that MAC, or one a hostile bucket chose.
    let snapshot = "net0: virtio=BC:24:11:00:00:01,bridge=vmbr0\nnet1: e1000=BC:24:11:00:00:02,bridge=vmbr0\n\
         net2: virtio=01:00:5E:00:00:01,bridge=vmbr0\nnet3: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0\n";
    let lacking = "net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0\n";
    let f = vm_run(snapshot, &[], ORIGINAL, None, Some(lacking));
    assert!(
        f.text
            .starts_with("net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0\n"),
        "{}",
        f.text
    );
    let made: Vec<String> = ["net1", "net2", "net3"]
        .iter()
        .map(|key| fresh_mac(&f, key, if *key == "net1" { "e1000" } else { "virtio" }))
        .collect();
    for (i, mac) in made.iter().enumerate() {
        assert!(!snapshot.contains(mac.as_str()), "{mac} is of the snapshot");
        assert!(!made[..i].contains(mac), "{mac} is given to two interfaces");
    }
    assert_eq!(f.new_mac_nets, ["net1", "net2", "net3"]);
    assert!(vm_reasons(&f, "net2").is_empty());
    let again = vm_run(snapshot, &[], ORIGINAL, None, Some(lacking));
    assert_eq!(again.text, f.text, "the filter is a function of its input");

    // A MAC of the target, in any case, is never made again.
    let taken = format!(
        "{lacking}net9: virtio={},bridge=vmbr0\n",
        made[0].to_ascii_lowercase()
    );
    let f = vm_run(snapshot, &[], ORIGINAL, None, Some(&taken));
    let net1 = fresh_mac(&f, "net1", "e1000");
    assert!(!net1.eq_ignore_ascii_case(&made[0]), "{net1}");

    let f = vm_run(
        "smbios1: uuid=0a1b2c3d-0000-4000-8000-0000000000bb\nnet0: virtio=BC:24:11:00:00:01\n",
        &[],
        ORIGINAL,
        None,
        Some("net0: virtio=AA:AA:AA:AA:AA:01\n"),
    );
    assert_eq!(f.text, "net0: virtio=AA:AA:AA:AA:AA:01\nonboot: 0\n");

    let f = vm_plain(config, &[]);
    assert!(f.text.contains("uuid=0a1b2c3d-0000-4000-8000-0000000000bb"));
    assert!(
        f.text
            .contains("net0: virtio=BC:24:11:00:00:01,bridge=vmbr0")
    );
    assert_eq!(f.new_mac_nets, ["net0", "net1"]);
}

#[test]
fn vm_filter_storage_choice() {
    let config = "\
scsi0: local-lvm:vm-1-disk-0,size=1G
scsi1: ceph-old:vm-1-disk-1,size=1G
efidisk0: local:1/vm-1-disk-2.raw,size=4M
ide0: ceph-old:vm-1-cloudinit,media=cdrom
";
    let disks = [
        vdisk("scsi0", GIB),
        vdisk("scsi1", GIB),
        vdisk("efidisk0", 4 << 20),
    ];
    let nodes = [
        node("local-lvm", true, false),
        node("local", false, true),
        node("local-zfs", true, false),
        node("ceph", true, false),
    ];
    let placed = |f: &VmFiltered| -> Vec<(String, String, bool)> {
        f.disks
            .iter()
            .map(|d| (d.name.clone(), d.storage.clone(), d.moved))
            .collect()
    };
    let row = |n: &str, s: &str, m: bool| (n.to_owned(), s.to_owned(), m);

    let f = vm_run(config, &disks, VmStorage::All("ceph"), Some(&nodes), None);
    assert_eq!(
        placed(&f),
        [
            row("scsi0", "ceph", false),
            row("scsi1", "ceph", false),
            row("efidisk0", "ceph", false)
        ]
    );
    assert_eq!(
        vm_lines(&f, "ide0"),
        ["ide0: ceph:vm-112-cloudinit,media=cdrom"]
    );
    assert!(f.unplaced.is_empty());

    let f = vm_run(
        config,
        &disks,
        VmStorage::Original {
            fallback: Some("local-zfs"),
        },
        Some(&nodes),
        None,
    );
    assert_eq!(
        placed(&f),
        [
            row("scsi0", "local-lvm", false),
            row("scsi1", "local-zfs", true),
            row("efidisk0", "local-zfs", true)
        ]
    );
    assert_eq!(
        vm_lines(&f, "ide0"),
        ["ide0: local-zfs:vm-112-cloudinit,media=cdrom"]
    );
    assert!(
        f.text
            .contains("#qmdump#map:scsi1:drive-scsi1:local-zfs:raw:")
    );
    assert!(f.unplaced.is_empty());

    for fallback in [None, Some("local")] {
        let f = vm_run(
            config,
            &disks,
            VmStorage::Original { fallback },
            Some(&nodes),
            None,
        );
        assert_eq!(f.unplaced, ["scsi1", "efidisk0", "ide0"], "{fallback:?}");
        assert_eq!(placed(&f), [row("scsi0", "local-lvm", false)]);
        assert!(f.cloudinit.is_none());
    }

    let f = vm_run(config, &disks, ORIGINAL, None, None);
    assert_eq!(
        placed(&f),
        [
            row("scsi0", "local-lvm", false),
            row("scsi1", "ceph-old", false),
            row("efidisk0", "local", false)
        ]
    );
    assert!(f.unplaced.is_empty());

    let bad = "scsi0: local-lvm:vm-1-disk-0\nscsi1: Bad;id:vm-1-disk-1\n";
    let two = [vdisk("scsi0", GIB), vdisk("scsi1", GIB)];
    let f = vm_run(bad, &two, ORIGINAL, None, None);
    assert_eq!(f.unplaced, ["scsi1"]);
    assert!(!f.text.contains("Bad;id"));
    let f = vm_run(
        bad,
        &two,
        VmStorage::Original {
            fallback: Some("x y"),
        },
        None,
        None,
    );
    assert_eq!(f.unplaced, ["scsi1"]);

    for choice in [
        VmStorage::All("a:b"),
        VmStorage::Original {
            fallback: Some("x y"),
        },
    ] {
        let all_bad = "scsi0: Bad;id:x\nscsi1: /dev/sdb\nide0: Bad;id:vm-1-cloudinit,media=cdrom\n";
        let f = vm_run(all_bad, &two, choice, None, None);
        assert_eq!(f.unplaced, ["scsi0", "scsi1", "ide0"]);
        for needle in ["a:b", "x y", "Bad;id", "#qmdump#map"] {
            assert!(!f.text.contains(needle), "{needle} in {}", f.text);
        }
    }
}

const VM_ATTACKS: &[&str] = &[
    "args: -no-reboot",
    "hookscript: local:snippets/x.pl",
    "cicustom: user=local:snippets/u.yaml",
    "hostpci0: 01:00.0",
    "usb0: host=1-1",
    "serial0: /dev/ttyS0",
    "serial1: socket",
    "parallel0: /dev/parport0",
    "virtiofs0: x",
    "ivshmem: size=1",
    "audio0: device=ich9-intel-hda",
    "rng0: source=/dev/sda",
    "rng0: source=/dev/urandom,max_bytes=1024",
    "scsi4: /dev/sdc",
    "scsi01: local-lvm:vm-1-disk-9",
    "ide2: cdrom,media=cdrom",
    "ide2: /dev/sr0,media=cdrom",
    "ide2: local:iso/a.iso,media=cdrom",
    "ide3: local-lvm:vm-9-disk-0,media=cdrom",
    "ide0: local-lvm:vm-1-cloudinit,media=cdrom",
    "ide1: ceph-old:vm-2-cloudinit,media=cdrom",
    "net0: virtio=BC:24:11:00:00:01,bridge=vmbr0",
    "net1: virtio=BC:24:11:00:00:02,bridge=vmbr9",
    "net2: model=e1000,macaddr=BC:24:11:00:00:03,bridge=vmbr0,tag=5,vendor=x",
    "net3: virtio=zz",
    "net4: virtio=BC:24:11:00:00:04,tag=1 2,bridge=vmbr0",
    "smbios1: uuid=0a1b2c3d-0000-4000-8000-000000000001,base64=1",
    "smbios1: uuid=zz,manufacturer=a",
    "cpu: host,flags=+aes,hv-vendor-id=x",
    "agent: 1,type=virtio",
    "startup: order=1,up=5",
    "vga: serial0",
    "vmgenid: 0a1b2c3d-0000-4000-8000-000000000001",
    "vmgenid: x",
    "template: 1",
    "onboot: 1",
    "unused0: local:1/vm-1-disk-3.raw",
    "name: web",
    "cores: 2",
    "memory: 2048",
    "meta: creation-qemu=9.0.2,ctime=1,uid=abcdefghijklmnopqrst",
    "# a note",
    "#qmdump#map:scsi0:drive-scsi0:evil:raw:",
    "[snap]",
    "[PENDING]",
    "tpmstate1: /dev/zero",
    "Bad: key",
    "",
    "lock: backup",
    "cipassword: x",
    "ipconfig0: ip=dhcp",
    "numa0: cpus=0-1,memory=1024",
];
const DISK_SLOTS: &[&str] = &[
    "scsi0",
    "scsi1",
    "scsi2",
    "virtio0",
    "sata0",
    "efidisk0",
    "tpmstate0",
];
const DISK_VOLUMES: &[&str] = &[
    "local-lvm:vm-1-disk-0",
    "/dev/sdb",
    "/etc/passwd",
    "other-st:vm-77-disk-0",
    "Bad;id:x",
    "local:1/vm-1-disk-0.qcow2",
    "ceph-old:vm-1-disk-3",
    "x",
    "local:",
];
const DISK_SUBKEYS: &[&str] = &[
    "backup=0",
    "import-from=/etc/shadow",
    "size=1G",
    "vendor=A B",
    "serial=a\tb",
    "iothread=1",
    "cache=none",
    "format=raw",
    "ssd=1",
    "bps_rd=100",
    "product=x",
    "efitype=4m",
];
const NODE_IDS: &[&str] = &[
    "local-lvm",
    "local",
    "local-zfs",
    "ceph",
    "ceph-old",
    "Bad;id",
    "x y",
    "a:b",
];
const TARGET_LINES: &[&str] = &[
    "net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0",
    "net1: e1000=AA:AA:AA:AA:AA:02",
    "net0: virtio=zz",
    "smbios1: uuid=0a1b2c3d-0000-4000-8000-0000000000aa",
    "smbios1: uuid=bad",
    "[snap]",
    "cores: 1",
];

#[derive(Debug, Clone)]
enum Choice {
    All(String),
    Original(Option<String>),
}

impl Choice {
    fn get(&self) -> VmStorage<'_> {
        match self {
            Choice::All(s) => VmStorage::All(s),
            Choice::Original(fallback) => VmStorage::Original {
                fallback: fallback.as_deref(),
            },
        }
    }
}

#[derive(Debug, Clone)]
struct VmCase {
    config: Vec<u8>,
    /// Slot and volume of the structured drive lines of `config`.
    drives: Vec<(String, String)>,
    disks: Vec<String>,
    nodes: Option<Vec<(String, bool, bool)>>,
    choice: Choice,
    target: Option<String>,
}

/// Hostile VM configurations: attack lines, drive lines on every kind of
/// volume, a random node and a random choice of storage.
fn vm_case() -> impl Strategy<Value = VmCase> {
    let drives = prop::collection::btree_map(
        prop::sample::select(DISK_SLOTS),
        (
            prop::sample::select(DISK_VOLUMES),
            prop::sample::subsequence(DISK_SUBKEYS, 0..4),
        ),
        0..7,
    );
    let attacks = prop::collection::vec(
        prop_oneof![
            6 => prop::sample::select(VM_ATTACKS).prop_map(str::to_owned),
            1 => "[a-z]{1,8}: [ -~]{0,40}",
            1 => "[ -~]{300,400}".prop_map(|s| format!("name: {s}")),
        ],
        0..24,
    );
    let nodes = prop::option::of(prop::collection::vec(
        (prop::sample::select(NODE_IDS), any::<bool>(), any::<bool>()),
        0..5,
    ));
    let choice = prop_oneof![
        prop::sample::select(&["local-lvm", "ceph", "a:b", "local", "Bad;id"][..])
            .prop_map(|s| Choice::All(s.to_owned())),
        prop::option::of(prop::sample::select(
            &["local-lvm", "local-zfs", "x y", "local", "ceph-old"][..]
        ))
        .prop_map(|f| Choice::Original(f.map(str::to_owned))),
    ];
    let target = prop::option::of(
        prop::collection::vec(prop::sample::select(TARGET_LINES), 0..5)
            .prop_map(|lines| lines.join("\n")),
    );
    (
        drives,
        attacks,
        prop::sample::subsequence(DISK_SLOTS, 0..8),
        nodes,
        choice,
        target,
        any::<bool>(),
    )
        .prop_map(|(drives, attacks, disks, nodes, choice, target, binary)| {
            let drives: Vec<(String, String)> = drives
                .into_iter()
                .map(|(slot, (volume, subkeys))| {
                    let subkeys: String = subkeys.iter().map(|k| format!(",{k}")).collect();
                    (slot.to_owned(), format!("{volume}{subkeys}"))
                })
                .collect();
            let mut config: Vec<u8> = drives
                .iter()
                .flat_map(|(slot, value)| format!("{slot}: {value}\n").into_bytes())
                .collect();
            if binary {
                config.extend_from_slice(b"\xff\xfe: x\n");
            }
            config.extend_from_slice(attacks.join("\n").as_bytes());
            VmCase {
                config,
                drives,
                disks: disks.into_iter().map(str::to_owned).collect(),
                nodes: nodes.map(|n| {
                    n.into_iter()
                        .map(|(id, images, iso)| (id.to_owned(), images, iso))
                        .collect()
                }),
                choice,
                target,
            }
        })
}

impl VmCase {
    fn run(&self, config: &[u8]) -> VmFiltered {
        let nodes: Option<Vec<NodeStorage>> = self.nodes.as_ref().map(|n| {
            n.iter()
                .map(|(id, images, iso)| node(id, *images, *iso))
                .collect()
        });
        let disks: Vec<VmDiskInfo> = self.disks.iter().map(|n| vdisk(n, GIB)).collect();
        let set = bridges();
        filter_vm(&FilterVmInput {
            config,
            firewall: None,
            disks: &disks,
            vmid: 112,
            target: self.target.as_deref().map(str::as_bytes),
            bridges: Some(&set),
            storages: nodes.as_deref(),
            storage: self.choice.get(),
            mac_seed: [7; 32],
        })
        .unwrap()
    }
}

/// `pve-storage-id`, written again from the schema of Proxmox VE.
fn pve_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
}

/// The keys of the main section a filtered VM may have, written out apart
/// from the filter, so a key added to it is caught here.
const VM_ALLOWED_KEYS: &[&str] = &[
    "acpi",
    "agent",
    "balloon",
    "bios",
    "boot",
    "bootdisk",
    "cipassword",
    "citype",
    "ciupgrade",
    "ciuser",
    "cores",
    "cpu",
    "cpulimit",
    "cpuunits",
    "description",
    "freeze",
    "hotplug",
    "kvm",
    "localtime",
    "machine",
    "memory",
    "meta",
    "name",
    "nameserver",
    "numa",
    "onboot",
    "ostype",
    "protection",
    "reboot",
    "rng0",
    "scsihw",
    "searchdomain",
    "shares",
    "smbios1",
    "sockets",
    "sshkeys",
    "tablet",
    "vcpus",
    "vga",
    "vmgenid",
    "watchdog",
];

fn vm_allowed(key: &str) -> bool {
    let indexed = |prefix: &str| {
        key.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    VM_ALLOWED_KEYS.contains(&key)
        || ["numa", "ipconfig", "net", "serial"]
            .iter()
            .any(|p| indexed(p))
        || ["scsi", "virtio", "sata", "ide", "efidisk", "tpmstate"]
            .iter()
            .any(|p| indexed(p))
}

/// What D-13 says, written again.
fn expected_place(
    choice: &Choice,
    original: Option<&str>,
    nodes: &Option<Vec<(String, bool, bool)>>,
) -> Option<(String, bool)> {
    let usable = |id: &str| {
        pve_id(id)
            && nodes
                .as_ref()
                .is_none_or(|n| n.iter().any(|(i, images, _)| i == id && *images))
    };
    match choice {
        Choice::All(s) => usable(s).then(|| (s.clone(), false)),
        Choice::Original(fallback) => match original.filter(|o| usable(o)) {
            Some(o) => Some((o.to_owned(), false)),
            None => fallback
                .as_deref()
                .filter(|f| usable(f))
                .map(|f| (f.to_owned(), true)),
        },
    }
}

fn check_vm_output(case: &VmCase, f: &VmFiltered) -> Result<(), TestCaseError> {
    let mut stubs = 0;
    let mut maps = Vec::new();
    let mut onboot = 0;
    for line in f.text.lines() {
        if line.starts_with("#qmdump#map:") {
            maps.push(line);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        prop_assert!(!line.starts_with('['), "{line}");
        let (key, value) = line.split_once(':').unwrap();
        let value = value.trim_start();
        prop_assert!(vm_allowed(key), "{key} in {}", f.text);
        prop_assert!(
            !line.contains("backup=") && !line.contains("import-from"),
            "{line}"
        );
        if key == "onboot" {
            onboot += 1;
            prop_assert_eq!(value, "0");
        }
        let drive = ["scsi", "virtio", "sata", "ide", "efidisk", "tpmstate"]
            .iter()
            .any(|p| key.starts_with(p));
        if key.starts_with("net") || drive {
            prop_assert!(!value.chars().any(char::is_whitespace), "{line}");
        }
        if !drive {
            continue;
        }
        let file = value.split(',').next().unwrap();
        if value.contains(",media=cdrom") {
            if let Some((storage, rest)) = file.split_once(':') {
                prop_assert!(pve_id(storage), "{line}");
                if rest == "vm-112-cloudinit" {
                    continue;
                }
                prop_assert!(
                    rest.starts_with("iso/") && !rest[4..].contains('/'),
                    "{line}"
                );
                let iso = case
                    .nodes
                    .as_ref()
                    .is_none_or(|n| n.iter().any(|(id, _, iso)| id == storage && *iso));
                prop_assert!(iso, "{line}");
            } else {
                prop_assert_eq!(file, "none");
            }
        } else {
            let (storage, rest) = file.split_once(':').unwrap();
            prop_assert!(pve_id(storage), "{line}");
            let n = rest.strip_prefix("lodestore-unmapped-").unwrap();
            prop_assert_eq!(n.trim_end_matches(".qcow2"), stubs.to_string());
            stubs += 1;
        }
    }
    prop_assert_eq!(onboot, 1);
    prop_assert_eq!(maps.len(), f.disks.len());
    prop_assert_eq!(stubs, f.disks.len());
    for (map, d) in maps.iter().zip(&f.disks) {
        prop_assert!(pve_id(&d.storage), "{map}");
        prop_assert_eq!(
            *map,
            format!(
                "#qmdump#map:{}:{}:{}:{}:",
                d.name, d.device, d.storage, d.format
            )
        );
        let prefix = format!("{}: ", d.name);
        prop_assert!(f.text.lines().any(|l| l.starts_with(&prefix)), "{prefix}");
    }
    for name in &f.unplaced {
        let prefix = format!("{name}: ");
        prop_assert!(!f.text.lines().any(|l| l.starts_with(&prefix)), "{prefix}");
    }
    prop_assert!(
        f.cloudinit
            .iter()
            .all(|(slot, _)| !f.unplaced.contains(slot))
    );

    for (slot, value) in &case.drives {
        let volume = value.split(',').next().unwrap();
        let placed = f.disks.iter().find(|d| &d.name == slot);
        let unplaced = f.unplaced.contains(slot);
        if !case.disks.contains(slot) {
            prop_assert!(placed.is_none() && !unplaced, "{slot}");
            continue;
        }
        let original = if volume.starts_with('/') {
            None
        } else {
            volume.split_once(':').map(|(s, _)| s)
        };
        match expected_place(&case.choice, original, &case.nodes) {
            Some((storage, moved)) => {
                prop_assert!(!unplaced, "{slot}");
                let d = placed.unwrap();
                prop_assert_eq!(&d.storage, &storage);
                prop_assert_eq!(d.moved, moved);
                let qcow2 = slot != "tpmstate0" && volume.ends_with(".qcow2");
                prop_assert_eq!(d.format, if qcow2 { "qcow2" } else { "raw" });
            }
            None => prop_assert!(placed.is_none() && unplaced, "{slot}"),
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/proptest-regressions/guest_config_vm.txt",
        ))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn vm_filter_props(case in vm_case()) {
        let out = case.run(&case.config);
        check_vm_output(&case, &out)?;
        prop_assert_eq!(&case.run(&case.config), &out);
        let again = case.run(out.text.as_bytes());
        prop_assert_eq!(&again.text, &out.text);
    }
}

/// Writes the corpus of the differential test against
/// `PVE::QemuServer::parse_vm_config` and `restore_update_config_line` on a
/// nested Proxmox VE (`deploy/proxmox/t/check-filtered-vm-config.pl`): one
/// JSON object per line with `input` (the configuration, lossy UTF-8),
/// `disks` (`name`, `size`), `vmid`, `target` (or null), `bridges`,
/// `storages` (`id`, `images`, `iso`; or null), `storage` (`{"all": id}` or
/// `{"original": {"fallback": id or null}}`) and `output` (the text of the
/// filter). 512 cases of the attack generator (fixed seed), then one case
/// per attack line and drive volume, and the replacements. Runs only with
/// `LODE_GUEST_CONFIG_VM_CORPUS=<path>`.
#[test]
#[ignore]
fn vm_guest_config_corpus_dump() {
    let Some(path) = std::env::var_os("LODE_GUEST_CONFIG_VM_CORPUS") else {
        return;
    };
    let mut cases: Vec<VmCase> = Vec::new();
    let mut runner = TestRunner::deterministic();
    let strategy = vm_case();
    for _ in 0..512 {
        cases.push(strategy.new_tree(&mut runner).unwrap().current());
    }
    let node = Some(vec![
        ("local-lvm".to_owned(), true, false),
        ("local".to_owned(), true, true),
    ]);
    let one = |config: String, target: Option<&str>| VmCase {
        config: config.into_bytes(),
        drives: Vec::new(),
        disks: vec!["scsi0".to_owned()],
        nodes: node.clone(),
        choice: Choice::Original(None),
        target: target.map(str::to_owned),
    };
    let base = "scsi0: local-lvm:vm-1-disk-0,size=1G\n";
    for line in VM_ATTACKS {
        cases.push(one(format!("{base}{line}\n"), None));
        cases.push(one(
            format!("{base}{line}\n"),
            Some("net0: virtio=AA:AA:AA:AA:AA:01,bridge=vmbr0\nsmbios1: uuid=0a1b2c3d-0000-4000-8000-0000000000aa\n"),
        ));
    }
    for volume in DISK_VOLUMES {
        for subkey in DISK_SUBKEYS {
            cases.push(one(format!("scsi0: {volume},{subkey}\n"), None));
        }
    }
    let mut file = std::io::BufWriter::new(fs::File::create(path).unwrap());
    for case in cases {
        let output = case.run(&case.config).text;
        let storage = match &case.choice {
            Choice::All(id) => serde_json::json!({"all": id}),
            Choice::Original(fallback) => serde_json::json!({"original": {"fallback": fallback}}),
        };
        let storages = case.nodes.as_ref().map(|n| {
            n.iter()
                .map(
                    |(id, images, iso)| serde_json::json!({"id": id, "images": images, "iso": iso}),
                )
                .collect::<Vec<_>>()
        });
        let disks: Vec<_> = case
            .disks
            .iter()
            .map(|name| serde_json::json!({"name": name, "size": GIB}))
            .collect();
        let line = serde_json::json!({
            "input": String::from_utf8_lossy(&case.config),
            "disks": disks,
            "vmid": 112,
            "target": case.target,
            "bridges": ["vmbr0"],
            "storages": storages,
            "storage": storage,
            "output": output,
        });
        writeln!(file, "{line}").unwrap();
    }
    file.flush().unwrap();
}
