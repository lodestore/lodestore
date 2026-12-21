//! The configuration of a Proxmox VE guest as `pct restore` gets it back
//! (ADR 0008). Restore runs as root@pam, and Proxmox VE then applies
//! `lxc.*`, bind and device mount points, `hookscript` and `features` from
//! the backup without any permission check. The snapshot was written by the
//! host, so this filter is the boundary: it keeps an allowlist of keys,
//! parses every property string the way `PVE::JSONSchema` does, prints what
//! it keeps anew, and reports everything it drops.
//!
//! The filter is a pure function of its input: Proxmox VE asks for the
//! configuration twice during one restore and refuses when the answers
//! differ.

use std::collections::{BTreeMap, BTreeSet};

use crate::ct::{self, MAX_CT_CONFIG_BYTES};
use crate::error::{Error, Result};
use crate::vm::{MAX_VM_CONFIG_BYTES, VmDiskInfo, pve_device, valid_disk_name};

/// Reported values are clipped to this many bytes.
pub const MAX_DROPPED_VALUE: usize = 256;
/// A `rootfs` or `mpN` larger than this is dropped.
pub const MAX_CT_VOLUME_BYTES: u64 = 64 << 40;

/// Keys of the main section that are kept as they are: they configure the
/// container from the inside and are not restricted to root@pam.
pub const KEEP_KEYS: &[&str] = &[
    "arch",
    "cmode",
    "console",
    "cores",
    "cpulimit",
    "cpuunits",
    "debug",
    "description",
    "entrypoint",
    "hostname",
    "memory",
    "meta",
    "nameserver",
    "ostype",
    "protection",
    "searchdomain",
    "startup",
    "swap",
    "tags",
    "timezone",
    "tty",
];

const MAX_MOUNT_POINTS: u32 = 256;
const MAX_NETWORKS: u32 = 32;
const GIB: u64 = 1 << 30;
const MOUNT_OPTIONS: &[&str] = &[
    "discard", "lazytime", "noatime", "nodev", "noexec", "nosuid",
];
const NET_KEEP: &[&str] = &[
    "bridge", "gw", "gw6", "ip", "ip6", "mtu", "name", "rate", "tag", "trunks", "type",
];

#[derive(Debug, Clone, Copy)]
pub struct FilterInput<'a> {
    /// `pct.conf` of the snapshot.
    pub config: &'a [u8],
    /// `pct.fw` of the snapshot, if it holds one.
    pub firewall: Option<&'a [u8]>,
    /// The configuration of the container a restore replaces.
    pub target: Option<&'a [u8]>,
    /// The bridges of the target node; `None` skips the check (a preview
    /// without a node).
    pub bridges: Option<&'a BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filtered {
    pub text: String,
    pub dropped: Vec<Dropped>,
    pub volumes: Vec<Volume>,
    /// Key and canonical value of every `netN` kept.
    pub network: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub key: String,
    pub value: String,
    pub reason: DropReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    Hookscript,
    Lxc,
    BindMount,
    Device,
    Privileged,
    Features,
    Args,
    Network,
    Firewall,
    Unknown,
    Section,
    Hostpci,
    Usb,
    Snippet,
    IsoMissing,
    NotInSnapshot,
    RootOnly,
}

impl DropReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DropReason::Hookscript => "hookscript",
            DropReason::Lxc => "lxc",
            DropReason::BindMount => "bind_mount",
            DropReason::Device => "device",
            DropReason::Privileged => "privileged",
            DropReason::Features => "features",
            DropReason::Args => "args",
            DropReason::Network => "network",
            DropReason::Firewall => "firewall",
            DropReason::Unknown => "unknown",
            DropReason::Section => "section",
            DropReason::Hostpci => "hostpci",
            DropReason::Usb => "usb",
            DropReason::Snippet => "snippet",
            DropReason::IsoMissing => "iso_missing",
            DropReason::NotInSnapshot => "not_in_snapshot",
            DropReason::RootOnly => "root_only",
        }
    }
}

/// A volume that `pct restore` allocates on `--storage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub key: String,
    pub mp: String,
    pub size_bytes: u64,
    pub storage: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountKind {
    Volume,
    Bind,
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mountpoint {
    pub kind: MountKind,
    pub volume: String,
    /// `/` for `rootfs`.
    pub mp: Option<String>,
    pub size_bytes: Option<u64>,
    pub backup: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestIdentity {
    pub uid: String,
    pub rtime: Option<u64>,
}

impl Dropped {
    fn new(key: &str, value: &str, reason: DropReason) -> Self {
        Dropped {
            key: clip(key),
            value: clip(value),
            reason,
        }
    }
}

fn clip(text: &str) -> String {
    text[..text.floor_char_boundary(MAX_DROPPED_VALUE)].to_owned()
}

/// Perl's `\s` on a byte string.
fn perl_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// Whether Proxmox VE reads `value` as true or false (`parse_boolean`).
pub fn parse_boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "on" | "yes" | "true" => Some(true),
        "0" | "off" | "no" | "false" => Some(false),
        _ => None,
    }
}

/// A property string split by the rules of
/// `PVE::JSONSchema::parse_property_string`, without a schema: parts are
/// split at `,`, blank parts skipped, `key=value` taken byte for byte (no
/// trim, no case folding), a part without `=` is the value of `default_key`.
/// `None` where Proxmox VE dies: a newline, a part with `=` and an empty
/// key or value, a repeated key, a second default part or a default part
/// without a default key.
pub fn parse_property(value: &str, default_key: Option<&str>) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut default_seen = false;
    for part in value.split(',') {
        if part.chars().all(perl_space) {
            continue;
        }
        if part.contains('\n') {
            return None;
        }
        if let Some((key, val)) = part.split_once('=') {
            if key.is_empty() || val.is_empty() || out.contains_key(key) {
                return None;
            }
            out.insert(key.to_owned(), val.to_owned());
        } else {
            let key = default_key?;
            if default_seen {
                return None;
            }
            default_seen = true;
            // Perl tests `!$res->{$default_key}`: an explicit "0" is false
            // and gets replaced.
            if out.get(key).is_some_and(|v| v != "0") {
                return None;
            }
            out.insert(key.to_owned(), part.to_owned());
        }
    }
    Some(out)
}

/// `print_property_string`: the default value first, then `required` in
/// that order, then the rest sorted.
fn print_property(
    default: Option<&str>,
    required: &[&str],
    props: &BTreeMap<String, String>,
) -> String {
    let mut parts: Vec<String> = default.map(str::to_owned).into_iter().collect();
    for key in required {
        if let Some(v) = props.get(*key) {
            parts.push(format!("{key}={v}"));
        }
    }
    for (k, v) in props {
        if !required.contains(&k.as_str()) {
            parts.push(format!("{k}={v}"));
        }
    }
    parts.join(",")
}

/// `PVE::LXC::Config::classify_mountpoint`.
pub fn classify_mountpoint(volume: &str) -> MountKind {
    if volume.starts_with("/dev/") {
        MountKind::Device
    } else if volume.starts_with('/') {
        MountKind::Bind
    } else {
        MountKind::Volume
    }
}

/// A `rootfs`, `mpN` or `unusedN` value as Proxmox VE reads it, without the
/// checks of the filter.
pub fn parse_mountpoint(key: &str, value: &str) -> Option<Mountpoint> {
    let mut props = parse_property(value, Some("volume"))?;
    let volume = props.remove("volume")?;
    let mp = if key == "rootfs" {
        Some("/".to_owned())
    } else {
        props.remove("mp")
    };
    Some(Mountpoint {
        kind: classify_mountpoint(&volume),
        volume,
        mp,
        size_bytes: props.get("size").and_then(|s| parse_size(s)),
        backup: props.get("backup").and_then(|b| parse_boolean(b)),
    })
}

/// The storage of a volume id, `^[a-z][a-z0-9._-]*:`.
fn storage_of(volume: &str) -> Option<&str> {
    let (storage, _) = volume.split_once(':')?;
    let mut bytes = storage.bytes();
    let first = bytes.next()?;
    (first.is_ascii_lowercase()
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')))
    .then_some(storage)
}

/// `PVE::JSONSchema::parse_size` in exact integer arithmetic.
fn parse_size(text: &str) -> Option<u64> {
    let (number, shift) = [
        ("KiB", 10),
        ("MiB", 20),
        ("GiB", 30),
        ("TiB", 40),
        ("K", 10),
        ("M", 20),
        ("G", 30),
        ("T", 40),
    ]
    .iter()
    .find_map(|(unit, shift)| text.strip_suffix(unit).map(|n| (n, *shift)))
    .unwrap_or((text, 0));
    let (int, frac) = match number.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (number, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(int) || frac.is_some_and(|f| !digits(f) || f.len() > 18) {
        return None;
    }
    let mut bytes = int.parse::<u128>().ok()?.checked_mul(1 << shift)?;
    if let Some(frac) = frac {
        let scale = 10u128.pow(u32::try_from(frac.len()).ok()?);
        bytes = bytes.checked_add((frac.parse::<u128>().ok()? << shift) / scale)?;
    }
    u64::try_from(bytes).ok()
}

/// `PVE::JSONSchema::format_size`: the largest unit that divides evenly.
fn format_size(bytes: u64) -> String {
    for (shift, unit) in [(40, "T"), (30, "G"), (20, "M"), (10, "K")] {
        if bytes.trailing_zeros() >= shift {
            return format!("{}{unit}", bytes >> shift);
        }
    }
    bytes.to_string()
}

/// `PVE::LXC::Config::verify_lxc_mp_string`, plus an absolute path.
fn valid_mp(mp: &str) -> bool {
    mp.starts_with('/')
        && !mp.contains("/./")
        && !mp.contains("/../")
        && !mp.ends_with("/.")
        && !mp.ends_with("/..")
}

/// `[-_.\w\d]+` on a byte string.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// `prefix` followed by a number below `max` written without leading zeros.
fn indexed(key: &str, prefix: &str, max: u32) -> bool {
    key.strip_prefix(prefix).is_some_and(|n| {
        (n == "0" || !n.starts_with('0'))
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
            && n.parse::<u32>().is_ok_and(|n| n < max)
    })
}

/// `prefix` followed by any digits.
fn numbered(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Keep,
    Meta,
    Description,
    Mountpoint,
    Net,
    Features,
    Unprivileged,
    Onboot,
    Silent,
    Drop(DropReason),
}

fn classify(key: &str) -> Class {
    match key {
        "meta" => Class::Meta,
        "description" => Class::Description,
        "rootfs" => Class::Mountpoint,
        "features" => Class::Features,
        "unprivileged" => Class::Unprivileged,
        "onboot" => Class::Onboot,
        "hookscript" => Class::Drop(DropReason::Hookscript),
        "args" => Class::Drop(DropReason::Args),
        "env" => Class::Drop(DropReason::Lxc),
        "lock" | "template" | "parent" | "snaptime" | "digest" | "pending" => Class::Silent,
        _ if key.starts_with("lxc.") => Class::Drop(DropReason::Lxc),
        _ if ["dev", "hostpci", "usb"].iter().any(|p| numbered(key, p)) => {
            Class::Drop(DropReason::Device)
        }
        _ if numbered(key, "unused") => Class::Silent,
        _ if indexed(key, "mp", MAX_MOUNT_POINTS) => Class::Mountpoint,
        _ if indexed(key, "net", MAX_NETWORKS) => Class::Net,
        _ if KEEP_KEYS.contains(&key) => Class::Keep,
        _ => Class::Drop(DropReason::Unknown),
    }
}

/// One line of the main section.
enum Line<'a> {
    Comment(&'a str),
    Pair {
        line: &'a str,
        key: &'a str,
        value: &'a str,
    },
}

/// The main section of a configuration: its lines, the index of the last
/// line of each repeated key, the header of the first section after it and
/// the number of non-empty lines behind that header.
struct Main<'a> {
    lines: Vec<Line<'a>>,
    last: BTreeMap<&'a str, usize>,
    section: Option<&'a [u8]>,
    rest: usize,
}

fn read_main<'a>(config: &'a [u8], dropped: &mut Vec<Dropped>) -> Main<'a> {
    let mut section = None;
    let mut lines = Vec::new();
    // Proxmox VE keeps the last of a repeated key.
    let mut last = BTreeMap::new();
    let mut raw = config.split(|b| *b == b'\n');
    for bytes in raw.by_ref() {
        if bytes.first() == Some(&b'[') {
            section = Some(bytes);
            break;
        }
        // The identity is the last `meta:` line, even one the filter cannot
        // keep (see `guest_identity`): then no `meta` line is kept.
        if bytes.starts_with(b"meta:") && bytes.len() > 5 {
            last.remove("meta");
        }
        let Ok(line) = std::str::from_utf8(bytes) else {
            dropped.push(Dropped::new(
                "",
                &String::from_utf8_lossy(bytes),
                DropReason::Unknown,
            ));
            continue;
        };
        if line.chars().all(perl_space) {
            continue;
        }
        if line.starts_with('#') {
            lines.push(Line::Comment(line));
        } else if let Some((key, value)) = ct::config_lines(line).next() {
            last.insert(key, lines.len());
            lines.push(Line::Pair { line, key, value });
        } else {
            dropped.push(Dropped::new("", line, DropReason::Unknown));
        }
    }
    let rest = raw.filter(|l| !l.is_empty()).count();
    Main {
        lines,
        last,
        section,
        rest,
    }
}

fn drop_section(section: Option<&[u8]>, rest: usize, dropped: &mut Vec<Dropped>) {
    if let Some(header) = section {
        dropped.push(Dropped::new(
            String::from_utf8_lossy(header).trim_matches(perl_space),
            &format!("{} lines", rest + 1),
            DropReason::Section,
        ));
    }
}

/// Filters the configuration of a container snapshot for `pct restore`.
/// `guest_identity` of the result is the identity Proxmox VE reads during
/// the restore.
pub fn filter_ct(input: &FilterInput) -> Result<Filtered> {
    for (name, bytes) in [
        ("pct.conf", Some(input.config)),
        ("pct.fw", input.firewall),
        ("the target configuration", input.target),
    ] {
        if bytes.is_some_and(|b| b.len() > MAX_CT_CONFIG_BYTES) {
            return Err(Error::InvalidInput(format!(
                "{name} is larger than {MAX_CT_CONFIG_BYTES} bytes"
            )));
        }
    }
    let target = input.target.map(target_networks).unwrap_or_default();
    let mut dropped = Vec::new();
    let Main {
        lines,
        last,
        section,
        rest,
    } = read_main(input.config, &mut dropped);

    let mut out = Vec::new();
    let mut volumes = Vec::new();
    let mut network = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let (line, key, value) = match line {
            Line::Comment(text) => {
                out.push((*text).to_owned());
                continue;
            }
            Line::Pair { line, key, value } => (*line, *key, *value),
        };
        let class = classify(key);
        let unique = matches!(
            class,
            Class::Keep | Class::Meta | Class::Mountpoint | Class::Net | Class::Features
        );
        if unique && last.get(key) != Some(&i) {
            dropped.push(Dropped::new(key, value, DropReason::Unknown));
            continue;
        }
        match class {
            Class::Keep | Class::Description => out.push(format!("{key}: {value}")),
            Class::Meta => out.push(line.to_owned()),
            Class::Mountpoint => {
                if let Some((text, volume)) = filter_mountpoint(key, value, &mut dropped) {
                    out.push(format!("{key}: {text}"));
                    volumes.push(volume);
                }
            }
            Class::Net => {
                if let Some(text) =
                    filter_net(key, value, target.get(key), input.bridges, &mut dropped)
                {
                    out.push(format!("{key}: {text}"));
                    network.push((key.to_owned(), text));
                }
            }
            Class::Features => {
                if let Some(text) = filter_features(value, &mut dropped) {
                    out.push(format!("{key}: {text}"));
                }
            }
            Class::Unprivileged => {
                if parse_boolean(value) != Some(true) {
                    dropped.push(Dropped::new(key, value, DropReason::Privileged));
                }
            }
            Class::Onboot | Class::Silent => {}
            Class::Drop(reason) => dropped.push(Dropped::new(key, value, reason)),
        }
    }
    out.push("unprivileged: 1".to_owned());
    out.push("onboot: 0".to_owned());

    drop_section(section, rest, &mut dropped);
    if let Some(fw) = input.firewall {
        dropped.push(Dropped::new(
            "pct.fw",
            &firewall_lines(fw),
            DropReason::Firewall,
        ));
    }

    let mut text = out.join("\n");
    text.push('\n');
    Ok(Filtered {
        text,
        dropped,
        volumes,
        network,
    })
}

/// What a dropped firewall file is reported as.
fn firewall_lines(fw: &[u8]) -> String {
    let n = fw.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count();
    format!("{n} lines")
}

/// `netN` of the target, parsed; the last of a repeated key wins.
fn target_networks(config: &[u8]) -> BTreeMap<String, BTreeMap<String, String>> {
    let text = String::from_utf8_lossy(config);
    ct::config_lines(&text)
        .filter(|(key, _)| indexed(key, "net", MAX_NETWORKS))
        .filter_map(|(key, value)| Some((key.to_owned(), parse_property(value, None)?)))
        .collect()
}

fn filter_mountpoint(
    key: &str,
    value: &str,
    dropped: &mut Vec<Dropped>,
) -> Option<(String, Volume)> {
    let whole = |dropped: &mut Vec<Dropped>, reason| {
        dropped.push(Dropped::new(key, value, reason));
        None
    };
    let Some(mut props) = parse_property(value, Some("volume")) else {
        return whole(dropped, DropReason::Unknown);
    };
    let Some(volume) = props.remove("volume") else {
        return whole(dropped, DropReason::Unknown);
    };
    match classify_mountpoint(&volume) {
        MountKind::Device => return whole(dropped, DropReason::Device),
        MountKind::Bind => return whole(dropped, DropReason::BindMount),
        MountKind::Volume => {}
    }
    let Some(storage) = storage_of(&volume) else {
        return whole(dropped, DropReason::Unknown);
    };
    let rootfs = key == "rootfs";
    let Some(size) = props
        .remove("size")
        .and_then(|s| parse_size(&s))
        .filter(|s| (1..=MAX_CT_VOLUME_BYTES).contains(s))
    else {
        return whole(dropped, DropReason::Unknown);
    };
    let mp = if rootfs {
        "/".to_owned()
    } else {
        match props.remove("mp").filter(|mp| valid_mp(mp)) {
            Some(mp) => mp,
            None => return whole(dropped, DropReason::Unknown),
        }
    };

    let mut keep = BTreeMap::new();
    let mut extra = Vec::new();
    for (k, v) in props {
        let kept = match k.as_str() {
            "acl" | "quota" | "ro" | "replicate" => {
                parse_boolean(&v).map(|b| u8::from(b).to_string())
            }
            "backup" if !rootfs => parse_boolean(&v).map(|b| u8::from(b).to_string()),
            "mountoptions" => v
                .split(';')
                .all(|o| MOUNT_OPTIONS.contains(&o))
                .then(|| v.clone()),
            _ => None,
        };
        match kept {
            Some(v) => {
                keep.insert(k, v);
            }
            None => extra.push(Dropped::new(key, &format!("{k}={v}"), DropReason::Unknown)),
        }
    }
    keep.insert("size".to_owned(), format_size(size));
    if !rootfs {
        keep.insert("mp".to_owned(), mp.clone());
    }
    dropped.extend(extra);
    // An allocation, never a reference to an existing volume.
    let alloc = format!("{storage}:{}", size.div_ceil(GIB).max(1));
    let text = print_property(Some(&alloc), &["mp"], &keep);
    let volume = Volume {
        key: key.to_owned(),
        mp,
        size_bytes: size,
        storage: storage.to_owned(),
    };
    Some((text, volume))
}

fn filter_net(
    key: &str,
    value: &str,
    target: Option<&BTreeMap<String, String>>,
    bridges: Option<&BTreeSet<String>>,
    dropped: &mut Vec<Dropped>,
) -> Option<String> {
    let whole = |dropped: &mut Vec<Dropped>, why: String| {
        dropped.push(Dropped::new(key, &why, DropReason::Network));
        None
    };
    let Some(props) = parse_property(value, None) else {
        return whole(dropped, value.to_owned());
    };
    if !props.get("name").is_some_and(|n| valid_name(n))
        || props.get("type").is_some_and(|t| t != "veth")
        || props.get("bridge").is_some_and(|b| !valid_name(b))
    {
        return whole(dropped, value.to_owned());
    }
    if let (Some(bridge), Some(set)) = (props.get("bridge"), bridges)
        && !set.contains(bridge)
    {
        return whole(
            dropped,
            format!("bridge {bridge} is not on the node: {value}"),
        );
    }
    let mut keep = BTreeMap::new();
    let mut extra = Vec::new();
    let mut firewall = false;
    for (k, v) in props {
        match k.as_str() {
            "hwaddr" => {}
            "firewall" => firewall = parse_boolean(&v) == Some(true),
            _ if NET_KEEP.contains(&k.as_str()) && !has_space(&v) => {
                keep.insert(k, v);
            }
            _ => extra.push(Dropped::new(key, &format!("{k}={v}"), DropReason::Network)),
        }
    }
    // The network identity of the replaced container stays; a new one gets
    // a MAC from Proxmox VE and no firewall.
    if let Some(target) = target {
        for k in ["hwaddr", "firewall"] {
            if let Some(v) = target.get(k) {
                keep.insert(k.to_owned(), v.clone());
            }
        }
    }
    if firewall && keep.get("firewall").and_then(|f| parse_boolean(f)) != Some(true) {
        extra.push(Dropped::new(
            key,
            "firewall=1 (the firewall flag is not restored)",
            DropReason::Network,
        ));
    }
    dropped.extend(extra);
    Some(print_property(None, &["name"], &keep))
}

fn filter_features(value: &str, dropped: &mut Vec<Dropped>) -> Option<String> {
    let Some(mut props) = parse_property(value, None) else {
        dropped.push(Dropped::new("features", value, DropReason::Features));
        return None;
    };
    let nesting = match props.remove("nesting") {
        Some(v) => match parse_boolean(&v) {
            Some(b) => b,
            None => {
                props.insert("nesting".to_owned(), v);
                false
            }
        },
        None => false,
    };
    if !props.is_empty() {
        let rest = print_property(None, &[], &props);
        dropped.push(Dropped::new("features", &rest, DropReason::Features));
    }
    nesting.then(|| "nesting=1".to_owned())
}

/// Keys of the main section of a VM that are printed as they are.
pub const VM_KEEP_KEYS: &[&str] = &[
    "acpi",
    "balloon",
    "bios",
    "boot",
    "bootdisk",
    "cipassword",
    "citype",
    "ciupgrade",
    "ciuser",
    "cores",
    "cpulimit",
    "cpuunits",
    "description",
    "freeze",
    "hotplug",
    "kvm",
    "localtime",
    "machine",
    "memory",
    "name",
    "nameserver",
    "numa",
    "ostype",
    "protection",
    "reboot",
    "scsihw",
    "searchdomain",
    "shares",
    "sockets",
    "sshkeys",
    "tablet",
    "vcpus",
    "watchdog",
];

const NET_MODELS: &[&str] = &[
    "e1000",
    "e1000-82540em",
    "e1000-82544gc",
    "e1000-82545em",
    "e1000e",
    "i82551",
    "i82557b",
    "i82559er",
    "ne2k_isa",
    "ne2k_pci",
    "pcnet",
    "rtl8139",
    "virtio",
    "vmxnet3",
];
const VM_NET_KEEP: &[&str] = &[
    "bridge",
    "firewall",
    "link_down",
    "mtu",
    "queues",
    "rate",
    "tag",
    "trunks",
];
/// The keys of `%drivedesc_base` in `PVE::QemuServer::Drive` that are kept,
/// for `ide`, `sata`, `scsi` and `virtio`.
const DISK_KEEP: &[&str] = &[
    "aio",
    "cache",
    "detect_zeroes",
    "discard",
    "replicate",
    "rerror",
    "serial",
    "shared",
    "size",
    "snapshot",
    "werror",
    "bps",
    "bps_rd",
    "bps_wr",
    "mbps",
    "mbps_rd",
    "mbps_wr",
    "iops",
    "iops_rd",
    "iops_wr",
    "mbps_max",
    "mbps_rd_max",
    "mbps_wr_max",
    "iops_max",
    "iops_rd_max",
    "iops_wr_max",
    "bps_max_length",
    "bps_rd_max_length",
    "bps_wr_max_length",
    "iops_max_length",
    "iops_rd_max_length",
    "iops_wr_max_length",
];
const RNG_SOURCES: &[&str] = &["/dev/urandom", "/dev/random"];
/// A hardware source of `rng0`, which only root may set in Proxmox VE.
const RNG_HARDWARE: &str = "/dev/hwrng";
/// The name of a volume that no storage plugin of Proxmox VE reads as an
/// image: no `vm-` or `base-` prefix, no `{vmid}/` directory.
const STUB: &str = "lodestore-unmapped-";

/// A storage of the target node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeStorage<'a> {
    pub id: &'a str,
    /// The storage holds disk images.
    pub images: bool,
    /// The storage holds ISO images.
    pub iso: bool,
}

/// Where the disks of a VM are restored (D-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmStorage<'a> {
    /// Each disk stays on its own storage when the node has it with
    /// `images`, else it goes to `fallback`.
    Original { fallback: Option<&'a str> },
    /// Every disk goes to this storage.
    All(&'a str),
}

#[derive(Debug, Clone, Copy)]
pub struct FilterVmInput<'a> {
    /// `qemu-server.conf` of the snapshot.
    pub config: &'a [u8],
    /// `qemu-server.fw` of the snapshot, if it holds one.
    pub firewall: Option<&'a [u8]>,
    /// The disks of the snapshot (`/config/disks`).
    pub disks: &'a [VmDiskInfo],
    /// The VMID the restore creates or replaces.
    pub vmid: u32,
    /// The configuration of the VM a restore replaces.
    pub target: Option<&'a [u8]>,
    /// The bridges of the target node; `None` skips the check.
    pub bridges: Option<&'a BTreeSet<String>>,
    /// The storages of the target node; `None` (a preview without a node)
    /// skips the checks of `images` and `iso`.
    pub storages: Option<&'a [NodeStorage<'a>]>,
    pub storage: VmStorage<'a>,
    /// Keys the MACs a replace makes for the `netN` the target lacks; random
    /// in the agent, so the filter stays a function of its input.
    pub mac_seed: [u8; 32],
}

/// A disk the filter keeps and prints with a `#qmdump#map` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmRestoreDisk {
    pub name: String,
    pub device: String,
    pub size: u64,
    pub storage: String,
    /// The own storage of the disk did not do and `fallback` is used.
    pub moved: bool,
    pub format: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmFiltered {
    pub text: String,
    pub dropped: Vec<Dropped>,
    pub disks: Vec<VmRestoreDisk>,
    /// Slot and value of the cloud-init disk kept.
    pub cloudinit: Option<(String, String)>,
    /// Key and printed value of every `netN` kept.
    pub network: Vec<(String, String)>,
    /// The `netN` whose MAC Proxmox VE generates.
    pub new_mac_nets: Vec<String>,
    /// Disks (cloud-init included) that no storage can take: not printed.
    pub unplaced: Vec<String>,
}

/// `pve-storage-id`: `^[a-z][a-z0-9_.-]*[a-z0-9]$`, case-insensitive.
fn valid_storage_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

/// `pve-mac-addr`: a unicast MAC, six hex pairs separated by `:`.
fn valid_mac(mac: &str) -> bool {
    let b = mac.as_bytes();
    b.len() == 17
        && b.chunks(3).all(|g| {
            g[..2].iter().all(u8::is_ascii_hexdigit) && g.get(2).is_none_or(|c| *c == b':')
        })
        && u8::from_str_radix(&mac[..2], 16).is_ok_and(|first| first & 1 == 0)
}

/// A uuid in the 8-4-4-4-12 hex form.
fn valid_uuid(uuid: &str) -> bool {
    let groups: Vec<&str> = uuid.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn has_space(value: &str) -> bool {
    value.chars().any(perl_space)
}

/// `dns-name` of `PVE::JSONSchema`: dot-separated labels of letters, digits
/// and `-`, a label neither starting nor ending with `-`.
fn dns_name(name: &str) -> bool {
    name.split('.').all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

/// The slot of a drive of a VM, canonical or not.
fn drive_like(key: &str) -> bool {
    ["scsi", "virtio", "sata", "ide", "efidisk", "tpmstate"]
        .iter()
        .any(|p| numbered(key, p))
}

/// The storage a volume id names; `None` for a path.
fn volume_storage(file: &str) -> Option<&str> {
    if file.starts_with('/') {
        return None;
    }
    file.split_once(':').map(|(storage, _)| storage)
}

/// The storage of `{storage}:[{vmid}/]vm-{n}-cloudinit[.qcow2|.raw]`.
fn cloudinit_storage(file: &str) -> Option<&str> {
    let (storage, rest) = file.split_once(':')?;
    let name = match rest.split_once('/') {
        Some((dir, name)) if !dir.is_empty() && dir.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return None,
        None => rest,
    };
    let name = name
        .strip_suffix(".qcow2")
        .or_else(|| name.strip_suffix(".raw"))
        .unwrap_or(name);
    let n = name.strip_prefix("vm-")?.strip_suffix("-cloudinit")?;
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(storage)
}

/// The storage of `{storage}:iso/{name}` with `name` matching
/// `^[A-Za-z0-9._+-]{1,255}\.iso$`.
fn iso_storage(file: &str) -> Option<&str> {
    let (storage, rest) = file.split_once(':')?;
    let stem = rest.strip_prefix("iso/")?.strip_suffix(".iso")?;
    (valid_storage_id(storage)
        && (1..=255).contains(&stem.len())
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')))
    .then_some(storage)
}

/// D-13: the storage a disk goes to and whether it was moved; `None` when
/// no storage can take it.
fn place(
    choice: &VmStorage,
    original: Option<&str>,
    nodes: Option<&[NodeStorage]>,
) -> Option<(String, bool)> {
    let usable = |id: &str| {
        valid_storage_id(id) && nodes.is_none_or(|n| n.iter().any(|s| s.id == id && s.images))
    };
    match choice {
        VmStorage::All(s) => usable(s).then(|| ((*s).to_owned(), false)),
        VmStorage::Original { fallback } => match original.filter(|o| usable(o)) {
            Some(o) => Some((o.to_owned(), false)),
            None => fallback.filter(|f| usable(f)).map(|f| (f.to_owned(), true)),
        },
    }
}

/// The keys of a drive that are kept, by the format of its slot in
/// `PVE::QemuServer::Drive`: Proxmox VE ignores a whole drive line with a key
/// its slot does not take.
fn disk_keep(slot: &str, key: &str) -> bool {
    let own: &[&str] = if numbered(slot, "efidisk") {
        return ["size", "efitype", "pre-enrolled-keys", "ms-cert"].contains(&key);
    } else if numbered(slot, "tpmstate") {
        return ["size", "version"].contains(&key);
    } else if numbered(slot, "scsi") {
        &[
            "iothread", "product", "queues", "ro", "ssd", "vendor", "wwn",
        ]
    } else if numbered(slot, "virtio") {
        &["iothread", "ro"]
    } else {
        &["ssd", "wwn"]
    };
    DISK_KEEP.contains(&key) || own.contains(&key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prop {
    Agent,
    Cpu,
    Vga,
    Smbios,
    Rng,
}

impl Prop {
    fn spec(self) -> (Option<&'static str>, &'static [&'static str]) {
        match self {
            Prop::Agent => (
                Some("enabled"),
                &[
                    "enabled",
                    "freeze-fs-on-backup",
                    "freeze-fs",
                    "fstrim_cloned_disks",
                    "type",
                ],
            ),
            Prop::Cpu => (
                Some("cputype"),
                &[
                    "cputype",
                    "flags",
                    "hidden",
                    "hv-vendor-id",
                    "phys-bits",
                    "reported-model",
                ],
            ),
            Prop::Vga => (Some("type"), &["type", "memory", "clipboard"]),
            Prop::Smbios => (
                None,
                &[
                    "uuid",
                    "base64",
                    "family",
                    "manufacturer",
                    "product",
                    "serial",
                    "sku",
                    "version",
                ],
            ),
            Prop::Rng => (None, &["source", "max_bytes", "period"]),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmClass {
    Keep,
    Meta,
    Prop(Prop),
    Vmgenid,
    Name,
    Net,
    Serial,
    Drive,
    Silent,
    Drop(DropReason),
}

fn classify_vm(key: &str) -> VmClass {
    match key {
        "meta" => VmClass::Meta,
        "agent" => VmClass::Prop(Prop::Agent),
        "cpu" => VmClass::Prop(Prop::Cpu),
        "vga" => VmClass::Prop(Prop::Vga),
        "smbios1" => VmClass::Prop(Prop::Smbios),
        "rng0" => VmClass::Prop(Prop::Rng),
        "vmgenid" => VmClass::Vmgenid,
        "onboot" | "lock" | "parent" | "snaptime" | "digest" | "pending" | "vmstate"
        | "vmstatestorage" | "runningmachine" | "runningcpu" | "template" => VmClass::Silent,
        "args" => VmClass::Drop(DropReason::Args),
        "hookscript" => VmClass::Drop(DropReason::Hookscript),
        "cicustom" => VmClass::Drop(DropReason::Snippet),
        "ivshmem" | "audio0" => VmClass::Drop(DropReason::Device),
        // `tags` may hold privileged tags (`datacenter.cfg`), which need
        // `Sys.Modify`; the filter cannot tell them apart, so none is kept.
        "affinity" | "arch" | "hugepages" | "keephugepages" | "startup" | "tags" => {
            VmClass::Drop(DropReason::RootOnly)
        }
        _ if numbered(key, "unused") => VmClass::Silent,
        _ if numbered(key, "hostpci") => VmClass::Drop(DropReason::Hostpci),
        _ if numbered(key, "usb") => VmClass::Drop(DropReason::Usb),
        _ if numbered(key, "parallel") || numbered(key, "virtiofs") => {
            VmClass::Drop(DropReason::Device)
        }
        _ if numbered(key, "serial") => VmClass::Serial,
        _ if drive_like(key) => VmClass::Drive,
        _ if indexed(key, "net", MAX_NETWORKS) => VmClass::Net,
        "name" => VmClass::Name,
        _ if numbered(key, "numa") || numbered(key, "ipconfig") => VmClass::Keep,
        _ if VM_KEEP_KEYS.contains(&key) => VmClass::Keep,
        _ => VmClass::Drop(DropReason::Unknown),
    }
}

/// What the filter takes from the VM a restore replaces.
#[derive(Default)]
struct VmTarget {
    /// The MAC of each `netN`, `None` when it has none.
    nets: BTreeMap<String, Option<String>>,
    uuid: Option<String>,
}

fn vm_target(config: &[u8]) -> VmTarget {
    let text = String::from_utf8_lossy(config);
    let mut target = VmTarget::default();
    for (key, value) in ct::config_lines(&text) {
        if indexed(key, "net", MAX_NETWORKS) {
            let mac = parse_net(value)
                .and_then(|n| n.mac)
                .filter(|m| valid_mac(m));
            target.nets.insert(key.to_owned(), mac);
        } else if key == "smbios1" {
            target.uuid = parse_property(value, None)
                .and_then(|mut p| p.remove("uuid"))
                .filter(|u| valid_uuid(u));
        }
    }
    target
}

struct VmNet {
    model: String,
    mac: Option<String>,
    props: BTreeMap<String, String>,
}

/// A `netN` of a VM: the model with its MAC (`virtio=AA:..`), or `model=`
/// and `macaddr=`.
fn parse_net(value: &str) -> Option<VmNet> {
    let mut props = parse_property(value, None)?;
    let explicit = props.remove("model");
    let mut keyed = NET_MODELS
        .iter()
        .filter_map(|m| props.remove(*m).map(|mac| ((*m).to_owned(), mac)));
    let (model, mut mac) = match (explicit, keyed.next(), keyed.next()) {
        (Some(model), None, None) => (model, None),
        (None, Some((model, mac)), None) => (model, Some(mac)),
        _ => return None,
    };
    drop(keyed);
    if let Some(addr) = props.remove("macaddr") {
        if mac.is_some() {
            return None;
        }
        mac = Some(addr);
    }
    NET_MODELS
        .contains(&model.as_str())
        .then_some(VmNet { model, mac, props })
}

struct VmState<'a, 'b> {
    input: &'b FilterVmInput<'a>,
    target: Option<VmTarget>,
    by_name: BTreeMap<&'b str, &'b VmDiskInfo>,
    out: Vec<String>,
    res: VmFiltered,
    cloudinit_seen: bool,
    /// The MACs `fresh_mac` made.
    fresh_macs: Vec<String>,
}

impl VmState<'_, '_> {
    fn drop(&mut self, key: &str, value: &str, reason: DropReason) {
        self.res.dropped.push(Dropped::new(key, value, reason));
    }

    fn net(&mut self, key: &str, value: &str) {
        let Some(net) = parse_net(value) else {
            return self.drop(key, value, DropReason::Network);
        };
        let bridge = net.props.get("bridge");
        if bridge.is_some_and(|b| !valid_name(b)) {
            return self.drop(key, value, DropReason::Network);
        }
        if let (Some(bridge), Some(set)) = (bridge, self.input.bridges)
            && !set.contains(bridge)
        {
            let why = format!("bridge {bridge} is not on the node: {value}");
            return self.drop(key, &why, DropReason::Network);
        }
        // A replaced VM keeps the MACs of its own interfaces and gets a new
        // one for an interface it lacks (`--force` keeps what it is given, so
        // the snapshot's would be a second card with that MAC); a new VM keeps
        // those of the snapshot and Proxmox VE makes them new (`--unique`).
        let own = self
            .target
            .as_ref()
            .map(|t| t.nets.get(key).cloned().flatten());
        let (mac, new) = match (own, net.mac) {
            (Some(Some(own)), _) => (Some(own), false),
            (Some(None), _) => (Some(self.fresh_mac(key)), true),
            (None, Some(m)) if valid_mac(&m) => (Some(m), true),
            (None, Some(_)) => return self.drop(key, value, DropReason::Network),
            (None, None) => (None, true),
        };
        let mut keep = BTreeMap::new();
        for (k, v) in net.props {
            if VM_NET_KEEP.contains(&k.as_str()) && !has_space(&v) {
                keep.insert(k, v);
            } else {
                self.drop(key, &format!("{k}={v}"), DropReason::Network);
            }
        }
        if new {
            self.res.new_mac_nets.push(key.to_owned());
        }
        let head = match &mac {
            Some(m) => format!("{}={m}", net.model),
            None => format!("model={}", net.model),
        };
        let text = print_property(Some(&head), &[], &keep);
        self.out.push(format!("{key}: {text}"));
        self.res.network.push((key.to_owned(), text));
    }

    /// A locally administered unicast MAC for `key`, keyed by `mac_seed`,
    /// that no interface of the target and no MAC made before has.
    fn fresh_mac(&mut self, key: &str) -> String {
        let mut attempt = 0u32;
        loop {
            let mut hasher = blake3::Hasher::new_keyed(&self.input.mac_seed);
            hasher.update(key.as_bytes());
            hasher.update(&attempt.to_le_bytes());
            let [a, b, c, d, e, f, ..] = *hasher.finalize().as_bytes();
            let mac = format!(
                "{:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}",
                (a & 0xfe) | 0x02
            );
            let taken = self
                .target
                .iter()
                .flat_map(|t| t.nets.values().flatten())
                .chain(&self.fresh_macs)
                .any(|m| m.eq_ignore_ascii_case(&mac));
            if !taken {
                self.fresh_macs.push(mac.clone());
                return mac;
            }
            attempt = attempt.wrapping_add(1);
        }
    }

    fn prop(&mut self, prop: Prop, key: &str, value: &str) {
        let (default, allow) = prop.spec();
        let Some(props) = parse_property(value, default) else {
            return self.drop(key, value, DropReason::Unknown);
        };
        let mut keep = BTreeMap::new();
        for (k, v) in props {
            if allow.contains(&k.as_str()) {
                keep.insert(k, v);
            } else {
                self.drop(key, &format!("{k}={v}"), DropReason::Unknown);
            }
        }
        match prop {
            Prop::Rng
                if keep
                    .get("source")
                    .is_some_and(|s| !RNG_SOURCES.contains(&s.as_str())) =>
            {
                let reason = if keep.get("source").is_some_and(|s| s == RNG_HARDWARE) {
                    DropReason::RootOnly
                } else {
                    DropReason::Device
                };
                return self.drop(key, value, reason);
            }
            Prop::Smbios => match &self.target {
                Some(t) => match &t.uuid {
                    Some(uuid) => {
                        keep.insert("uuid".to_owned(), uuid.clone());
                    }
                    None => {
                        keep.remove("uuid");
                    }
                },
                None => {
                    if keep.get("uuid").is_some_and(|u| !valid_uuid(u)) {
                        keep.remove("uuid");
                    }
                }
            },
            _ => {}
        }
        if !keep.is_empty() {
            self.out
                .push(format!("{key}: {}", print_property(None, &[], &keep)));
        }
    }

    fn drive(&mut self, key: &str, value: &str) {
        let Some(mut props) = parse_property(value, Some("file")).filter(|_| valid_disk_name(key))
        else {
            return self.drop(key, value, DropReason::Unknown);
        };
        let Some(file) = props.remove("file") else {
            return self.drop(key, value, DropReason::Unknown);
        };
        if props.get("media").is_some_and(|m| m == "cdrom") {
            if matches!(key, "efidisk0" | "tpmstate0") {
                return self.drop(key, value, DropReason::Unknown);
            }
            return self.cdrom(key, value, &file);
        }
        let Some(info) = self.by_name.get(key).copied() else {
            return self.drop(key, value, DropReason::NotInSnapshot);
        };
        let Some((storage, moved)) = place(
            &self.input.storage,
            volume_storage(&file),
            self.input.storages,
        ) else {
            self.res.unplaced.push(key.to_owned());
            return;
        };
        let Some(device) = pve_device(key) else {
            return;
        };
        let qcow2 = key != "tpmstate0" && file.ends_with(".qcow2");
        let mut keep = BTreeMap::new();
        for (k, v) in props {
            if disk_keep(key, &k) && !has_space(&v) {
                keep.insert(k, v);
            } else {
                self.drop(key, &format!("{k}={v}"), DropReason::Unknown);
            }
        }
        // The format rides in the name so that the filter reads its own
        // output the same way.
        let stub = format!(
            "{storage}:{STUB}{}{}",
            self.res.disks.len(),
            if qcow2 { ".qcow2" } else { "" }
        );
        self.out.push(format!(
            "{key}: {}",
            print_property(Some(&stub), &[], &keep)
        ));
        self.res.disks.push(VmRestoreDisk {
            name: key.to_owned(),
            device,
            size: info.size,
            storage,
            moved,
            format: if qcow2 { "qcow2" } else { "raw" },
        });
    }

    fn cdrom(&mut self, key: &str, value: &str, file: &str) {
        let none = format!("{key}: none,media=cdrom");
        if file == "none" {
            self.out.push(none);
        } else if let Some(original) = cloudinit_storage(file).filter(|_| !numbered(key, "virtio"))
        {
            if std::mem::replace(&mut self.cloudinit_seen, true) {
                return self.drop(key, value, DropReason::Unknown);
            }
            match place(&self.input.storage, Some(original), self.input.storages) {
                Some((storage, _)) => {
                    let text = format!("{storage}:vm-{}-cloudinit,media=cdrom", self.input.vmid);
                    self.out.push(format!("{key}: {text}"));
                    self.res.cloudinit = Some((key.to_owned(), text));
                }
                None => self.res.unplaced.push(key.to_owned()),
            }
        } else if let Some(storage) = iso_storage(file) {
            if self
                .input
                .storages
                .is_some_and(|n| !n.iter().any(|s| s.id == storage && s.iso))
            {
                self.drop(key, value, DropReason::IsoMissing);
                self.out.push(none);
            } else {
                self.out.push(format!("{key}: {file},media=cdrom"));
            }
        } else {
            self.drop(key, value, DropReason::Device);
            self.out.push(none);
        }
    }
}

/// Filters the configuration of a VM snapshot for `qm restore` through the
/// backup provider. Proxmox VE applies it as root@pam, so this is the
/// boundary: a disk is a name that no storage reads as a volume, plus a
/// `#qmdump#map` line that makes Proxmox VE allocate the volume itself.
pub fn filter_vm(input: &FilterVmInput) -> Result<VmFiltered> {
    for (name, bytes) in [
        ("qemu-server.conf", Some(input.config)),
        ("the target configuration", input.target),
    ] {
        if bytes.is_some_and(|b| b.len() > MAX_VM_CONFIG_BYTES) {
            return Err(Error::InvalidInput(format!(
                "{name} is larger than {MAX_VM_CONFIG_BYTES} bytes"
            )));
        }
    }
    let mut dropped = Vec::new();
    let Main {
        lines,
        last,
        section,
        rest,
    } = read_main(input.config, &mut dropped);
    let mut st = VmState {
        input,
        target: input.target.map(vm_target),
        by_name: input.disks.iter().map(|d| (d.name.as_str(), d)).collect(),
        out: Vec::new(),
        res: VmFiltered {
            text: String::new(),
            dropped,
            disks: Vec::new(),
            cloudinit: None,
            network: Vec::new(),
            new_mac_nets: Vec::new(),
            unplaced: Vec::new(),
        },
        cloudinit_seen: false,
        fresh_macs: Vec::new(),
    };
    for (i, line) in lines.iter().enumerate() {
        let (line, key, value) = match line {
            Line::Comment(text) => {
                if text.starts_with("#qmdump#") {
                    st.drop("", text, DropReason::Unknown);
                } else {
                    st.out.push((*text).to_owned());
                }
                continue;
            }
            Line::Pair { line, key, value } => (*line, *key, *value),
        };
        let class = classify_vm(key);
        if !matches!(class, VmClass::Silent | VmClass::Drop(_)) && last.get(key) != Some(&i) {
            st.drop(key, value, DropReason::Unknown);
            continue;
        }
        match class {
            VmClass::Keep => st.out.push(format!("{key}: {value}")),
            VmClass::Meta => st.out.push(line.to_owned()),
            VmClass::Prop(prop) => st.prop(prop, key, value),
            VmClass::Vmgenid => {
                if matches!(value, "0" | "1") || valid_uuid(value) {
                    st.out.push(format!("{key}: {value}"));
                } else {
                    st.drop(key, value, DropReason::Unknown);
                }
            }
            VmClass::Name => {
                if dns_name(value) {
                    st.out.push(format!("{key}: {value}"));
                } else {
                    st.drop(key, value, DropReason::Unknown);
                }
            }
            VmClass::Net => st.net(key, value),
            VmClass::Serial => {
                if value == "socket" {
                    st.out.push(format!("{key}: socket"));
                } else {
                    st.drop(key, value, DropReason::Device);
                }
            }
            VmClass::Drive => st.drive(key, value),
            VmClass::Silent => {}
            VmClass::Drop(reason) => st.drop(key, value, reason),
        }
    }
    st.out.push("onboot: 0".to_owned());
    for d in &st.res.disks {
        st.out.push(format!(
            "#qmdump#map:{}:{}:{}:{}:",
            d.name, d.device, d.storage, d.format
        ));
    }
    drop_section(section, rest, &mut st.res.dropped);
    if let Some(fw) = input.firewall {
        st.drop("qemu-server.fw", &firewall_lines(fw), DropReason::Firewall);
    }
    let mut res = st.res;
    res.text = st.out.join("\n");
    res.text.push('\n');
    Ok(res)
}

/// The identity of a guest, as `PVE::GuestIdentity::parse_identity_from_raw_config`
/// reads it: the last `meta:` line of the main section, its members `uid`
/// and `rtime`; a repeated member is invalid, and so is the identity without
/// a valid uid.
pub fn guest_identity(raw_config: &[u8]) -> Option<GuestIdentity> {
    let text = String::from_utf8_lossy(raw_config);
    let mut meta = None;
    for line in text.split('\n') {
        if line.starts_with('[') {
            break;
        }
        if let Some(rest) = line.strip_prefix("meta:")
            && !rest.is_empty()
        {
            meta = Some(rest.trim_matches(perl_space));
        }
    }
    let mut uid: Option<Option<&str>> = None;
    let mut rtime: Option<Option<&str>> = None;
    for part in meta?.split(',') {
        let Some((key, value)) = part.split_once('=').filter(|(k, _)| !k.is_empty()) else {
            continue;
        };
        let slot = match key {
            "uid" => &mut uid,
            "rtime" => &mut rtime,
            _ => continue,
        };
        *slot = Some(if slot.is_some() { None } else { Some(value) });
    }
    let uid = uid
        .flatten()
        .filter(|u| u.len() == 20 && u.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')))?;
    let rtime = rtime
        .flatten()
        .filter(|r| (1..=15).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|r| r.parse().ok());
    Some(GuestIdentity {
        uid: uid.to_owned(),
        rtime,
    })
}

/// Two guests are the same only when both have a uid and it is the same.
pub fn same_guest(a: Option<&str>, b: Option<&str>) -> bool {
    matches!((a, b), (Some(a), Some(b)) if a == b)
}

/// Whether `pct restore` needs `--allow-identity-mismatch`: both uids are
/// known and differ.
pub fn needs_identity_mismatch_flag(snapshot: Option<&str>, target: Option<&str>) -> bool {
    matches!((snapshot, target), (Some(s), Some(t)) if s != t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keys `check_vm_modify_config_perm` of `PVE::API2::Qemu` lets a
    /// user other than root@pam set, by group, written out by hand. `startup`
    /// is left out: it also needs `Sys.Modify` on `/`, because it changes the
    /// node.
    const PVE_USER_KEYS: &[&[&str]] = &[
        &[
            "cores", "cpu", "cpulimit", "cpuunits", "numa", "smp", "sockets", "vcpus",
        ],
        &["memory", "balloon", "shares", "allow-ksm"],
        &[
            "acpi", "hotplug", "kvm", "machine", "scsihw", "smbios1", "tablet", "vga", "watchdog",
            "audio0", "rng0",
        ],
        &[
            "agent",
            "autostart",
            "bios",
            "description",
            "keyboard",
            "localtime",
            "migrate_downtime",
            "migrate_speed",
            "name",
            "onboot",
            "ostype",
            "protection",
            "reboot",
            "startdate",
            "tdf",
            "template",
            "tags",
        ],
        &["freeze"],
        &["boot", "bootdisk", "vmstatestorage"],
        &[
            "cicustom",
            "cipassword",
            "citype",
            "ciuser",
            "ciupgrade",
            "sshkeys",
            "nameserver",
            "searchdomain",
        ],
    ];

    /// Kept though no option group of `PVE::API2::Qemu` has them, with why.
    const KEPT_OUTSIDE_GROUPS: &[(&str, &str)] = &[
        (
            "meta",
            "Proxmox VE writes it itself (creation time and version) and reads the identity from it",
        ),
        (
            "vmgenid",
            "Proxmox VE generates it; only 0, 1 or a uuid is kept, never a path or option",
        ),
    ];

    #[test]
    fn vm_keep_keys_are_not_root_only() {
        let user = |key: &str| PVE_USER_KEYS.iter().any(|group| group.contains(&key));
        let printed = ["agent", "cpu", "vga", "smbios1", "rng0", "name"];
        for key in VM_KEEP_KEYS.iter().chain(&printed) {
            assert!(user(key), "{key} is not a key a user may set");
            assert!(
                !matches!(classify_vm(key), VmClass::Drop(_)),
                "{key} is dropped"
            );
        }
        for (key, why) in KEPT_OUTSIDE_GROUPS {
            assert!(!why.is_empty() && !user(key), "{key} is in a group now");
            assert!(
                !matches!(classify_vm(key), VmClass::Drop(_) | VmClass::Keep),
                "{key} is dropped or printed as it is"
            );
        }
        for key in [
            "affinity",
            "arch",
            "hugepages",
            "keephugepages",
            "startup",
            "tags",
        ] {
            assert_eq!(
                classify_vm(key),
                VmClass::Drop(DropReason::RootOnly),
                "{key}"
            );
        }
    }

    #[test]
    fn mac_and_uuid_shapes() {
        assert!(valid_mac("BC:24:11:00:00:01"));
        assert!(valid_mac("02:00:00:00:00:01"));
        for bad in [
            "01:00:5E:00:00:01",
            "FF:FF:FF:FF:FF:FF",
            "BC:24:11:00:00",
            "BC-24-11-00-00-01",
        ] {
            assert!(!valid_mac(bad), "{bad}");
        }
        assert!(valid_uuid("0a1b2c3d-0000-4000-8000-000000000001"));
        for bad in [
            "0a1b2c3d00004000800000000000000001--",
            "------------------------------------",
            "0a1b2c3d-0000-4000-8000-00000000000-1",
            "0a1b2c3d-0000-4000-8000-00000000000g",
        ] {
            assert!(!valid_uuid(bad), "{bad}");
        }
    }

    #[test]
    fn sizes_parse_and_print_like_pve() {
        assert_eq!(parse_size("8G"), Some(8 << 30));
        assert_eq!(parse_size("8GiB"), Some(8 << 30));
        assert_eq!(parse_size("1.5K"), Some(1536));
        assert_eq!(parse_size("0.1K"), Some(102));
        assert_eq!(parse_size("1000"), Some(1000));
        for bad in [
            "",
            "G",
            "1.G",
            ".5G",
            "1g",
            "1 G",
            "-1",
            "1E",
            "99999999999999999999T",
        ] {
            assert_eq!(parse_size(bad), None, "{bad}");
        }
        assert_eq!(format_size(8 << 30), "8G");
        assert_eq!(format_size(1536), "1536");
        assert_eq!(format_size(3 << 10), "3K");
        assert_eq!(format_size(1 << 40), "1T");
        assert_eq!(format_size(0), "0T");
    }
}
