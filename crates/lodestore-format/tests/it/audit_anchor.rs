//! The anchor of the audit log: its frozen name, what a listing makes of the
//! names it finds, and that reading anchors never reads an object.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use bytes::Bytes;
use data_encoding::{BASE32HEX_NOPAD, HEXLOWER};
use lodestore_format::attest::read_attestations;
use lodestore_format::audit::anchor::{
    ANCHOR_V1, Anchor, AnchorSet, MAX_NAMES, Progress, Versions, put_anchor, read_anchors, stays,
};
use lodestore_format::audit::{record_hash, seal};
use lodestore_format::check::structure::check_structure;
use lodestore_format::crypto::{Entropy, attest_mac};
use lodestore_format::locks::{new_lock_id, publish_gc_manifest, read_gc_locks, read_writer_locks};
use lodestore_format::store::{
    BlobDelete, BlobStore, LocalFsStore, S3Store, StaticCredentials, Store,
};
use lodestore_testkit::fault_proxy::{FaultPlan, FaultProxy};
use lodestore_testkit::minio::MinioServer;
use opendal::{Operator, services};
use proptest::prelude::*;
use serde_json::{Value, json};

use crate::audit_verify::{digest_vectors, file_vector, gap_vectors};
use crate::gc_support::Fx;

pub(crate) const K_SRV: [u8; 32] = [7; 32];
pub(crate) const REPO_ID: [u8; 16] = [9; 16];
pub(crate) const LOG: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const AT: i64 = 1_700_000_000_000;
const DAY: i64 = 24 * 60 * 60 * 1000;
const MAC_DOMAIN: &str = "lodestore v1 audit anchor";
const POINT_CONTEXT: &str = "lodestore v1 audit point";

pub(crate) fn anchor(seq: i64, created: i64) -> Anchor {
    Anchor {
        log: LOG,
        seq,
        created,
        hash: record_hash(&seq.to_le_bytes()),
    }
}

fn frozen() -> [Anchor; 3] {
    [
        anchor(1, 0),
        anchor(18_204, AT),
        anchor(i64::MAX, (1 << 48) - 1),
    ]
}

/// Log, number, time and hash, put together by the table and not by the crate.
fn point(anchor: &Anchor) -> Vec<u8> {
    let mut out = anchor.log.to_vec();
    out.extend_from_slice(&anchor.seq.to_be_bytes());
    out.extend_from_slice(&anchor.created.to_be_bytes()[2..]);
    out.extend_from_slice(&anchor.hash);
    out
}

fn mac_input(anchor: &Anchor) -> Vec<u8> {
    [MAC_DOMAIN.as_bytes(), &REPO_ID, &point(anchor)].concat()
}

fn name(anchor: &Anchor) -> String {
    let base32 = |bytes: &[u8]| BASE32HEX_NOPAD.encode(bytes).to_ascii_lowercase();
    let mac = blake3::keyed_hash(&K_SRV, &mac_input(anchor));
    format!(
        "locks/audit-v1-{}-{}-{}-{}-{}",
        base32(&anchor.log),
        base32(&anchor.seq.to_be_bytes()),
        base32(&anchor.created.to_be_bytes()[2..]),
        base32(&anchor.hash),
        base32(&mac.as_bytes()[..16]),
    )
}

fn anchor_vectors() -> Value {
    frozen()
        .iter()
        .map(|a| {
            let mac = blake3::keyed_hash(&K_SRV, &mac_input(a));
            json!({
                "log": HEXLOWER.encode(&a.log),
                "seq": a.seq,
                "created": a.created,
                "hash": HEXLOWER.encode(&a.hash),
                "mac_input": HEXLOWER.encode(&mac_input(a)),
                "mac": HEXLOWER.encode(&mac.as_bytes()[..16]),
                "name": name(a),
                "point_input": HEXLOWER.encode(&point(a)),
                "point_id": HEXLOWER.encode(&blake3::derive_key(POINT_CONTEXT, &point(a))[..16]),
            })
        })
        .collect()
}

pub(crate) fn vector_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/audit-anchor-vectors.json")
}

pub(crate) fn committed() -> Value {
    serde_json::from_str(&fs::read_to_string(vector_path()).unwrap()).unwrap()
}

#[test]
fn anchor_vectors_match() {
    let committed = committed();
    assert_eq!(committed["k_srv"], HEXLOWER.encode(&K_SRV));
    assert_eq!(committed["repo_id"], HEXLOWER.encode(&REPO_ID));
    assert_eq!(committed["mac_domain"], MAC_DOMAIN);
    assert_eq!(committed["anchors"], anchor_vectors());
    for (a, vector) in frozen()
        .iter()
        .zip(committed["anchors"].as_array().unwrap())
    {
        let key = a.key(&K_SRV, &REPO_ID).unwrap();
        assert_eq!(vector["name"], key);
        assert_eq!(Anchor::open(&K_SRV, &REPO_ID, &key), Some(*a));
        assert_eq!(vector["point_id"], HEXLOWER.encode(&a.point_id()));
        let file = key.strip_prefix("locks/").unwrap();
        assert!(file.len() <= 143, "{} characters", file.len());
    }
}

/// The MAC of another domain under the same key does not name an anchor.
#[test]
fn a_mac_of_another_domain_does_not_open() {
    let a = anchor(5, AT);
    let key = a.key(&K_SRV, &REPO_ID).unwrap();
    let (name, _) = key.rsplit_once('-').unwrap();
    let base32 = |bytes: &[u8]| BASE32HEX_NOPAD.encode(bytes).to_ascii_lowercase();
    let hash = record_hash(&point(&a));
    let attest = attest_mac(&K_SRV, &REPO_ID, 1, &point(&a));
    let sealed = HEXLOWER
        .decode(seal(&K_SRV, &REPO_ID, &hash).mac.as_bytes())
        .unwrap();
    for mac in [&attest[..16], &sealed[..16]] {
        assert_eq!(
            Anchor::open(&K_SRV, &REPO_ID, &format!("{name}-{}", base32(mac))),
            None
        );
    }
}

#[test]
fn a_time_that_does_not_fit_is_refused() {
    for a in [
        anchor(1, -1),
        anchor(1, 1 << 48),
        anchor(1, i64::MAX),
        anchor(0, AT),
        anchor(-5, AT),
        anchor(i64::MIN, AT),
    ] {
        assert!(a.key(&K_SRV, &REPO_ID).is_err(), "{a:?}");
        let _ = a.point_id();
    }
    for created in [0, (1 << 48) - 1] {
        let a = anchor(1, created);
        let key = a.key(&K_SRV, &REPO_ID).unwrap();
        assert_eq!(Anchor::open(&K_SRV, &REPO_ID, &key), Some(a));
    }
}

proptest! {
    #[test]
    fn any_name_round_trips(
        log in any::<[u8; 16]>(),
        seq in 1..=i64::MAX,
        created in 0..(1i64 << 48),
        hash in any::<[u8; 32]>(),
        at in any::<prop::sample::Index>(),
        other in "[0-9a-zA-Z/.-]",
        junk in "\\PC{0,200}",
    ) {
        let a = Anchor { log, seq, created, hash };
        let key = a.key(&K_SRV, &REPO_ID).unwrap();
        prop_assert_eq!(Anchor::open(&K_SRV, &REPO_ID, &key), Some(a));
        prop_assert_eq!(Anchor::open(&K_SRV, &[1; 16], &key), None);
        prop_assert_eq!(Anchor::open(&[1; 32], &REPO_ID, &key), None);

        let at = at.index(key.len());
        let mut changed = key.clone();
        changed.replace_range(at..=at, &other);
        for bad in [
            format!("{key}{other}"),
            key[..at].to_owned(),
            key.to_ascii_uppercase(),
            format!("{ANCHOR_V1}{junk}"),
            junk,
        ] {
            prop_assert_eq!(Anchor::open(&K_SRV, &REPO_ID, &bad), None, "{}", bad);
        }
        if changed != key {
            prop_assert_eq!(Anchor::open(&K_SRV, &REPO_ID, &changed), None);
        }
    }
}

#[tokio::test]
async fn a_thinned_anchor_is_not_one_that_stays() {
    let now = 100 * DAY;
    let at = |day: i64, hour: i64| day * DAY + hour * (DAY / 24);
    let set = AnchorSet {
        live: vec![
            anchor(10, at(1, 1)),
            anchor(30, at(1, 9)),
            anchor(40, at(99, 1)),
        ],
        hidden: vec![anchor(20, at(1, 5)), anchor(35, at(2, 1))],
        ..AnchorSet::default()
    };
    let kept: Vec<i64> = set
        .live
        .iter()
        .chain(&set.hidden)
        .filter(|a| stays(a, &set, now))
        .map(|a| a.seq)
        .collect();
    assert_eq!(kept, [30, 40, 35]);
}

#[tokio::test]
async fn a_live_anchor_does_not_yield_to_a_hidden_one() {
    let [early, live, hidden] = [1, 2, 3].map(|n| anchor(n, DAY + n));
    let mut set = AnchorSet {
        live: vec![early, live],
        hidden: vec![hidden],
        ..AnchorSet::default()
    };
    let stay = |set: &AnchorSet| [early, live, hidden].map(|a| stays(&a, set, 100 * DAY));
    assert_eq!(stay(&set), [false, true, true]);
    // A hidden one yields to any.
    set.hidden.push(set.live.remove(1));
    assert_eq!(stay(&set), [true, false, true]);
}

async fn read(store: &Store) -> AnchorSet {
    read_anchors(store, &K_SRV, &REPO_ID, MAX_NAMES, &Progress::default())
        .await
        .unwrap()
}

fn folder(root: &Path) -> Store {
    Store::Local(LocalFsStore::new(root.to_path_buf()))
}

fn s3(endpoint: &str, bucket: &str, key: &str, secret: &str) -> Store {
    Store::S3(
        S3Store::open(
            &format!("s3:{endpoint}/{bucket}"),
            StaticCredentials {
                access_key_id: key.into(),
                secret_access_key: secret.into(),
            },
        )
        .unwrap(),
    )
}

fn root_s3(minio: &MinioServer, bucket: &str) -> Store {
    let (key, secret) = minio.root_credentials();
    s3(minio.endpoint(), bucket, &key, &secret)
}

/// Writes what no store of the crate would: over an object that is there.
fn operator(minio: &MinioServer, bucket: &str) -> Operator {
    let (key, secret) = minio.root_credentials();
    opendal::install_default();
    Operator::new(
        services::S3::default()
            .endpoint(minio.endpoint())
            .bucket(bucket)
            .root("/")
            .region("us-east-1")
            .access_key_id(&key)
            .secret_access_key(&secret)
            .disable_ec2_metadata(),
    )
    .unwrap()
}

async fn put(store: &Store, a: &Anchor) -> String {
    put_anchor(store, &K_SRV, &REPO_ID, a).await.unwrap()
}

async fn written_and_listed(store: &Store) {
    let a = anchor(3, AT);
    let key = put(store, &a).await;
    assert_eq!(put(store, &a).await, key, "a second write is a success");
    assert_eq!(store.get(&key).await.unwrap().len(), 0);
    let set = read(store).await;
    assert_eq!(set.live, [a]);
    assert_eq!((set.rejected, set.newer, set.truncated), (0, false, false));
    assert!(set.hidden.is_empty());
}

#[tokio::test]
async fn an_anchor_is_written_and_listed() {
    let dir = tempfile::tempdir().unwrap();
    let store = folder(dir.path());
    assert!(read(&store).await.live.is_empty(), "no locks directory yet");
    written_and_listed(&store).await;

    let minio = MinioServer::start().await;
    minio.create_bucket("anchors").await;
    written_and_listed(&root_s3(&minio, "anchors")).await;
}

#[tokio::test]
async fn hidden_anchors_are_seen() {
    let minio = MinioServer::start().await;
    minio.create_versioned_bucket("versioned").await;
    minio.create_bucket("plain").await;
    let store = root_s3(&minio, "versioned");
    let [deleted, overwritten, kept] = [anchor(1, AT), anchor(2, AT + 1), anchor(3, AT + 2)];
    let deleted_key = put(&store, &deleted).await;
    let overwritten_key = put(&store, &overwritten).await;
    put(&store, &kept).await;
    store.delete(&deleted_key).await.unwrap();
    operator(&minio, "versioned")
        .write(&overwritten_key, Bytes::from_static(b"garbage"))
        .await
        .unwrap();

    let set = read(&store).await;
    assert_eq!(set.versions, Versions::Read);
    assert_eq!(set.live, [overwritten, kept]);
    assert_eq!(set.hidden, [deleted]);

    let plain = root_s3(&minio, "plain");
    put(&plain, &kept).await;
    let set = read(&plain).await;
    assert_eq!(
        (set.versions, set.live),
        (Versions::Unsupported, vec![kept])
    );
    let dir = tempfile::tempdir().unwrap();
    let local = folder(dir.path());
    put(&local, &kept).await;
    assert_eq!(read(&local).await.versions, Versions::Unsupported);
}

#[tokio::test]
async fn a_store_without_version_listing_is_recognised() {
    let minio = MinioServer::start().await;
    minio.create_versioned_bucket("versioned").await;
    let a = anchor(1, AT);
    put(&root_s3(&minio, "versioned"), &a).await;
    let (key, secret) = minio.root_credentials();
    let through = async |status: u16, body: &'static str| {
        let proxy = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
        proxy.answer_query("GET", "versions", status, body);
        let store = s3(&proxy.endpoint(), "versioned", &key, &secret);
        read_anchors(&store, &K_SRV, &REPO_ID, MAX_NAMES, &Progress::default()).await
    };
    for (status, body, versions) in [
        (
            501,
            "<Error><Code>NotImplemented</Code></Error>",
            Versions::Unsupported,
        ),
        (
            405,
            "<Error><Code>MethodNotAllowed</Code></Error>",
            Versions::Unsupported,
        ),
        (
            403,
            "<Error><Code>AccessDenied</Code></Error>",
            Versions::Refused,
        ),
        // A listing that lacks even what is there.
        (
            200,
            "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>",
            Versions::Unsupported,
        ),
    ] {
        let set = through(status, body).await.unwrap();
        assert_eq!((set.versions, set.live), (versions, vec![a]), "{status}");
    }
    for (status, body) in [
        (503, "<Error><Code>SlowDown</Code></Error>"),
        // A reply that breaks off.
        (200, "<ListVersionsResult><Version><Key>locks/au"),
    ] {
        assert!(through(status, body).await.is_err(), "{status}");
    }
}

#[tokio::test]
async fn our_own_thinning_is_not_hidden() {
    let minio = MinioServer::start().await;
    minio.create_locked_bucket("locked").await;
    let store = root_s3(&minio, "locked");
    let now = 1000 * DAY;
    let anchors: Vec<Anchor> = (0..120)
        .map(|n| anchor(120 - n, now - n * DAY / 3))
        .collect();
    for a in &anchors {
        put(&store, a).await;
    }
    let all = read(&store).await;
    assert_eq!(all.live.len(), 120);
    let thinned: BTreeSet<Anchor> = all
        .live
        .iter()
        .filter(|a| !stays(a, &all, now))
        .copied()
        .collect();
    assert!((10..30).contains(&thinned.len()), "{}", thinned.len());
    for a in &thinned {
        store
            .delete(&a.key(&K_SRV, &REPO_ID).unwrap())
            .await
            .unwrap();
    }

    let set = read(&store).await;
    assert_eq!(set.hidden.iter().copied().collect::<BTreeSet<_>>(), thinned);
    assert_eq!(set.hidden.iter().filter(|a| stays(a, &set, now)).count(), 0);

    let gone = anchors[3];
    store
        .delete(&gone.key(&K_SRV, &REPO_ID).unwrap())
        .await
        .unwrap();
    let set = read(&store).await;
    let missed: Vec<&Anchor> = set.hidden.iter().filter(|a| stays(a, &set, now)).collect();
    assert_eq!(missed, [&gone]);
}

#[tokio::test]
async fn planted_names_cost_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = folder(dir.path());
    let a = anchor(1, AT);
    put(&store, &a).await;
    let locks = dir.path().join("locks");
    for n in 0..50_000 {
        fs::File::create(locks.join(format!("audit-v1-planted-{n}"))).unwrap();
    }
    for n in 0..5_000 {
        fs::File::create(locks.join(format!("audit-v2-later-{n}"))).unwrap();
        fs::File::create(locks.join(format!("clock-{n}"))).unwrap();
    }
    let progress = Progress::default();
    let set = read_anchors(&store, &K_SRV, &REPO_ID, 50_001, &progress)
        .await
        .unwrap();
    assert_eq!(set.live, [a]);
    assert_eq!((set.rejected, set.rejected_keys.len()), (50_000, 10_000));
    assert!(set.newer && !set.truncated);
    assert_eq!(progress.scanned.load(Ordering::Relaxed), 60_001);
    assert_eq!(progress.other.load(Ordering::Relaxed), 10_000);
    let set = read_anchors(&store, &K_SRV, &REPO_ID, 1_000, &Progress::default())
        .await
        .unwrap();
    assert!(set.truncated);
    assert!(set.rejected <= 1_000);

    // On a bucket: not one object is read, whatever is under its name.
    let minio = MinioServer::start().await;
    minio.create_bucket("planted").await;
    let op = operator(&minio, "planted");
    op.write(
        &a.key(&K_SRV, &REPO_ID).unwrap(),
        Bytes::from(vec![0u8; 10 << 20]),
    )
    .await
    .unwrap();
    for n in 0..20 {
        op.write(
            &format!("locks/audit-v1-planted-{n}"),
            Bytes::from_static(b"x"),
        )
        .await
        .unwrap();
    }
    let proxy = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
    let (key, secret) = minio.root_credentials();
    let through = s3(&proxy.endpoint(), "planted", &key, &secret);
    let set = read(&through).await;
    assert_eq!((set.live, set.rejected), (vec![a], 20));
    assert_eq!(proxy.counters().accepted("GET", "locks"), 0);
    assert_eq!(proxy.counters().accepted("HEAD", "locks"), 0);
    let set = read_anchors(&through, &K_SRV, &REPO_ID, 5, &Progress::default())
        .await
        .unwrap();
    assert!(set.truncated);
}

#[tokio::test]
async fn a_newer_version_is_named() {
    let minio = MinioServer::start().await;
    for (bucket, later) in [
        ("second", "locks/audit-v2-x"),
        ("ninth", "locks/audit-v9-x"),
    ] {
        minio.create_bucket(bucket).await;
        let dir = tempfile::tempdir().unwrap();
        for store in [folder(dir.path()), root_s3(&minio, bucket)] {
            assert!(!read(&store).await.newer);
            store.put_if_absent(later, Bytes::new()).await.unwrap();
            let set = read(&store).await;
            assert_eq!((set.newer, set.rejected, set.live.len()), (true, 0, 0));
        }
    }
}

#[tokio::test]
async fn readers_ignore_anchors() {
    let fx = Fx::new().await;
    fx.backup("a", &[("one", 1, 4096)]).await;
    let keys = fx.repo.read_keys();
    publish_gc_manifest(
        &fx.store,
        keys.k_idx(),
        keys.repo_id(),
        &new_lock_id(&mut Entropy::os()),
        &[[5; 32]],
        &mut Entropy::os(),
    )
    .await
    .unwrap();
    let answers = async || {
        let gc = read_gc_locks(&fx.store, keys.k_idx(), keys.repo_id())
            .await
            .unwrap();
        let writers = read_writer_locks(&fx.store, keys.k_idx(), keys.repo_id())
            .await
            .unwrap();
        let attested = read_attestations(&fx.store, keys).await.unwrap();
        let structure = check_structure(&fx.store, keys, fx.repo.config(), &|_, _, _| {})
            .await
            .unwrap();
        let rest = (
            format!("{gc:?}{writers:?}{attested:?}"),
            format!("{:?}{:?}", structure.findings, structure.notes),
            structure.listed_packs,
            structure.snapshots,
            structure.physical_bytes,
        );
        (rest, structure.objects)
    };
    let (before, objects) = answers().await;
    for seq in 1..4 {
        put_anchor(&fx.store, &K_SRV, &REPO_ID, &anchor(seq, AT))
            .await
            .unwrap();
    }
    // The structure check counts every object under `locks/`, and no more.
    assert_eq!(answers().await, (before, objects + 3));
}

#[test]
#[ignore = "generates frozen fixtures; run once via LODE_GENERATE_FIXTURES=1 cargo nextest run -p lodestore-format --run-ignored only audit_anchor::anchor_vectors_generate_v1"]
fn anchor_vectors_generate_v1() {
    if std::env::var_os("LODE_GENERATE_FIXTURES").is_none() {
        eprintln!("skipped: set LODE_GENERATE_FIXTURES=1 to generate fixtures");
        return;
    }
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(vector_path())
        .unwrap_or_else(|e| {
            panic!(
                "{}: {e}; the v1 vectors are frozen",
                vector_path().display()
            )
        });
    let text = serde_json::to_string_pretty(&vectors()).unwrap();
    std::io::Write::write_all(&mut out, format!("{text}\n").as_bytes()).unwrap();
}

fn vectors() -> Value {
    json!({
        "k_srv": HEXLOWER.encode(&K_SRV),
        "repo_id": HEXLOWER.encode(&REPO_ID),
        "mac_domain": MAC_DOMAIN,
        "point_context": POINT_CONTEXT,
        "anchors": anchor_vectors(),
        "digests": digest_vectors(),
        "gaps": gap_vectors(),
        "acknowledged_file": file_vector(),
    })
}
