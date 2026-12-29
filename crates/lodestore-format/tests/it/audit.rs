//! The audit record: its frozen bytes, hash and seal, the limits that keep any
//! entry inside one record, and what an older reader makes of a newer one.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use lodestore_format::Error;
use lodestore_format::audit::verify::Verifier;
use lodestore_format::audit::{
    Actor, ActorKind, Change, Detail, Envelope, ExportHeader, Follow, GENESIS, MAX_BODY,
    MAX_CHANGES, MAX_DETAILS, MAX_HEADER, Object, Outcome, Owner, Record, RecordKind, Scalar, Seal,
    Text, export_line, record_hash, seal, seal_is_valid,
};
use lodestore_format::crypto::attest_mac;
use proptest::prelude::*;
use serde_json::{Value, json};

const HASH_CONTEXT: &str = "lodestore v1 audit record";
const SEAL_DOMAIN: &str = "lodestore v1 audit seal";
const LOG: &str = "00112233445566778899aabbccddeeff";
const AT: i64 = 1_700_000_000_000;
const REPOSITORIES: [([u8; 16], [u8; 32]); 2] = [([1; 16], [3; 32]), ([2; 16], [4; 32])];
/// A quote, a line break, Cyrillic and U+0000.
const HOSTILE_NAME: &str = "a\"b\nжурнал\u{0}";

fn user() -> Actor {
    Actor {
        kind: ActorKind::User,
        id: Some("user-1".into()),
        name: Some(HOSTILE_NAME.into()),
        role: Some("admin".into()),
        owner: None,
    }
}

fn object(kind: &str, id: &str, name: impl Into<Text>) -> Object {
    Object {
        kind: kind.into(),
        id: Some(id.into()),
        name: Some(name.into()),
    }
}

fn event(action: &str) -> Record {
    Record {
        v: 1,
        log: LOG.into(),
        at: AT,
        action: action.into(),
        ..Record::default()
    }
}

fn details(entries: impl IntoIterator<Item = (&'static str, Detail)>) -> BTreeMap<String, Detail> {
    entries
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect()
}

fn texts(items: &[&str]) -> Vec<Text> {
    items.iter().map(|item| Text::from(*item)).collect()
}

/// The records of the vector, in the order of their chain. `prev` and `seq` are
/// filled in by `chain`.
fn records() -> Vec<Record> {
    let user_event = Record {
        actor: Some(user()),
        address: Some("192.0.2.7".into()),
        object: Some(object("user", "user-2", HOSTILE_NAME)),
        changes: vec![
            Change::Value {
                field: "role".into(),
                was: Some("operator".into()),
                now: Some("viewer".into()),
            },
            Change::Value {
                field: "retention.keepDaily".into(),
                was: Some(Scalar::Int(90)),
                now: Some(Scalar::Int(1)),
            },
            Change::list(
                "paths",
                texts(&["/etc", "/srv"]),
                texts(&["/srv", "/var/lib"]),
            ),
            Change::Secret {
                field: "password".into(),
                secret: true,
            },
        ],
        ..event("user.change_role")
    };
    let outcome = Record {
        kind: RecordKind::Outcome,
        of: Some(1),
        outcome: Outcome::Done,
        code: Some("warnings".into()),
        count: Some(3),
        first_at: Some(AT),
        follow: Some(Follow {
            kind: "job".into(),
            id: "job-1".into(),
        }),
        details: details([
            ("forced", Detail::Bool(true)),
            ("note", Detail::from("журнал")),
            ("removed", Detail::Int(3)),
        ]),
        ..event("user.change_role")
    };
    let token_event = Record {
        actor: Some(Actor {
            kind: ActorKind::Token,
            id: Some("token-1".into()),
            name: Some("ci".into()),
            role: Some("operator".into()),
            owner: Some(Owner {
                id: "user-2".into(),
                name: "bob".into(),
            }),
        }),
        object: Some(object("host", "host-1", "web-01")),
        outcome: Outcome::Refused,
        code: Some("forbidden".into()),
        needs: vec!["restore:host".into(), "restore:in-place".into()],
        changes: vec![Change::codes(
            "scopes",
            texts(&["hosts:read"]),
            texts(&["hosts:read", "jobs:run"]),
        )],
        details: details([(
            "paths",
            Detail::List {
                items: texts(&["/etc/passwd", "/root"]),
                total: 12,
                codes: false,
            },
        )]),
        ..event("restore.start")
    };
    let system_event = Record {
        actor: Some(Actor {
            kind: ActorKind::System,
            ..Actor::default()
        }),
        object: Some(object("repository", "repo-1", "offsite")),
        outcome: Outcome::Done,
        details: details([("snapshots", Detail::Int(17))]),
        ..event("retention.deleted")
    };
    let cut_event = Record {
        actor: Some(user()),
        object: Some(object("policy", "policy-1", "n".repeat(600))),
        changes: vec![Change::Value {
            field: "path".into(),
            was: Some(Scalar::Text(Text::from_bytes(b"/srv/\xff\xfe"))),
            now: Some(Scalar::Text("\u{1}".repeat(100).into())),
        }],
        ..event("policy.update")
    };
    let expired = Record {
        actor: Some(Actor {
            kind: ActorKind::System,
            ..Actor::default()
        }),
        outcome: Outcome::Done,
        details: details([("days", Detail::Int(365)), ("through", Detail::Int(40))]),
        ..event("audit.expired")
    };
    vec![
        user_event,
        outcome,
        token_event,
        system_event,
        cut_event,
        expired,
    ]
}

/// A record of a later server: a kind, an actor, an outcome, a field and a
/// detail this version does not know.
fn newer_body(seq: u64, prev: &str) -> String {
    format!(
        r#"{{"v":1,"log":"{LOG}","seq":{seq},"prev":"{prev}","at":{AT},"kind":"note","actor":{{"kind":"robot"}},"action":"x.y","outcome":"deferred","mood":"calm","details":{{"shape":{{"sides":[1,2]}}}}}}"#
    )
}

/// `(body, seals)` of each record, chained.
fn chain() -> Vec<(String, Vec<Seal>)> {
    let mut records = records();
    let expired = records.pop().expect("the sealed record");
    let mut chain: Vec<(String, Vec<Seal>)> = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut push = |body: String, sealed: bool, prev: &mut String| {
        let hash = record_hash(body.as_bytes());
        let seals = if sealed {
            REPOSITORIES
                .iter()
                .map(|(repo, k_srv)| seal(k_srv, repo, &hash))
                .collect()
        } else {
            Vec::new()
        };
        *prev = HEXLOWER.encode(&hash);
        chain.push((body, seals));
    };
    for (seq, mut record) in (1..).zip(records) {
        record.seq = seq;
        record.prev.clone_from(&prev);
        push(record.encode().unwrap().body, false, &mut prev);
    }
    let seq = 6;
    let body = newer_body(seq, &prev);
    push(body, false, &mut prev);
    let mut expired = expired;
    expired.seq = seq + 1;
    expired.prev.clone_from(&prev);
    push(expired.encode_whole().unwrap().body, true, &mut prev);
    chain
}

fn vectors() -> Value {
    let records: Vec<Value> = chain()
        .into_iter()
        .map(|(body, seals)| {
            json!({
                "hash": HEXLOWER.encode(&record_hash(body.as_bytes())),
                "seals": seals,
                "body": HEXLOWER.encode(body.as_bytes()),
            })
        })
        .collect();
    let repositories: Vec<Value> = REPOSITORIES
        .iter()
        .map(|(id, k_srv)| json!({ "id": HEXLOWER.encode(id), "k_srv": HEXLOWER.encode(k_srv) }))
        .collect();
    json!({
        "hash_context": HASH_CONTEXT,
        "seal_domain": SEAL_DOMAIN,
        "log": LOG,
        "repositories": repositories,
        "records": records,
    })
}

fn vector_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/audit-vectors.json")
}

#[test]
fn vectors_match() {
    let committed: Value =
        serde_json::from_str(&fs::read_to_string(vector_path()).unwrap()).unwrap();
    assert_eq!(vectors(), committed);

    // The committed bytes, read back the way a verifier reads them.
    let records = committed["records"].as_array().unwrap();
    assert_eq!(records.len(), 7);
    let mut prev = GENESIS.to_string();
    for (seq, record) in (1..).zip(records) {
        let body = HEXLOWER
            .decode(record["body"].as_str().unwrap().as_bytes())
            .unwrap();
        let hash = blake3::derive_key(HASH_CONTEXT, &body);
        assert_eq!(record["hash"], HEXLOWER.encode(&hash), "record {seq}");
        let body = std::str::from_utf8(&body).unwrap();
        let envelope = Envelope::parse(body).unwrap();
        assert_eq!((envelope.seq, &envelope.prev), (seq, &prev));
        Record::parse(body).unwrap();
        for (seal, (repo, k_srv)) in record["seals"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&REPOSITORIES)
        {
            let mut mac = blake3::Hasher::new_keyed(k_srv);
            mac.update(SEAL_DOMAIN.as_bytes());
            mac.update(repo);
            mac.update(&hash);
            assert_eq!(seal["mac"], HEXLOWER.encode(mac.finalize().as_bytes()));
        }
        prev = HEXLOWER.encode(&hash);
    }
    assert_eq!(records[6]["seals"].as_array().unwrap().len(), 2);
}

#[test]
#[ignore = "generates frozen fixtures; run once via LODE_GENERATE_FIXTURES=1 cargo nextest run -p lodestore-format --run-ignored only audit::vectors_generate_v1"]
fn vectors_generate_v1() {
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

/// Characters of every width, and those that take the most room in JSON.
fn character() -> impl Strategy<Value = char> {
    prop_oneof![
        any::<char>(),
        (0u8..32).prop_map(char::from),
        Just('"'),
        Just('\\'),
    ]
}

fn short_string() -> impl Strategy<Value = String> {
    prop::collection::vec(character(), 0..40).prop_map(|chars| chars.into_iter().collect())
}

/// Up to 1 MiB, now and then: a few characters repeated.
fn any_string() -> impl Strategy<Value = String> {
    let length = prop_oneof![
        30 => 0..40usize,
        8 => 40..3000usize,
        1 => 100_000..=1_048_576usize,
    ];
    (prop::collection::vec(character(), 1..6), length).prop_map(|(chars, length)| {
        let mut text = String::new();
        for c in chars.iter().cycle() {
            if text.len() + c.len_utf8() > length {
                break;
            }
            text.push(*c);
        }
        text
    })
}

fn text(string: impl Strategy<Value = String> + 'static) -> BoxedStrategy<Text> {
    let bytes = prop::collection::vec(any::<u8>(), 0..24);
    prop_oneof![
        5 => string.prop_map(Text::from),
        1 => bytes.prop_map(|bytes| Text::from_bytes(&bytes)),
    ]
    .boxed()
}

fn scalar(string: fn() -> BoxedStrategy<String>) -> impl Strategy<Value = Scalar> {
    prop_oneof![
        any::<bool>().prop_map(Scalar::Bool),
        any::<i64>().prop_map(Scalar::Int),
        text(string()).prop_map(Scalar::Text),
        // What a later version writes: quarters are exact in binary.
        any::<i32>().prop_map(|n| Scalar::Other(json!(f64::from(n) + 0.25))),
        any::<i64>().prop_map(|n| Scalar::Other(json!([n, { "x": n }]))),
    ]
}

fn short() -> BoxedStrategy<String> {
    short_string().boxed()
}

fn long() -> BoxedStrategy<String> {
    any_string().boxed()
}

fn change(string: fn() -> BoxedStrategy<String>, items: usize) -> impl Strategy<Value = Change> {
    let list = prop::collection::vec(text(string()), 0..=items);
    prop_oneof![
        "f[a-z]{0,20}".prop_map(|field| Change::Secret {
            field,
            secret: true
        }),
        (
            "f[a-z]{0,20}",
            proptest::option::of(scalar(string)),
            proptest::option::of(scalar(string))
        )
            .prop_map(|(field, was, now)| Change::Value { field, was, now }),
        (
            "f[a-z]{0,20}",
            list.clone(),
            list,
            any::<u64>(),
            any::<u64>()
        )
            .prop_map(|(field, added, removed, added_total, removed_total)| {
                Change::List {
                    field,
                    added,
                    removed,
                    added_total,
                    removed_total,
                    codes: false,
                }
            }),
        "f[a-z]{0,20}".prop_map(|field| Change::Other(json!({ "field": field, "mood": "calm" }))),
    ]
}

fn detail(string: fn() -> BoxedStrategy<String>, items: usize) -> impl Strategy<Value = Detail> {
    prop_oneof![
        any::<bool>().prop_map(Detail::Bool),
        any::<i64>().prop_map(Detail::Int),
        text(string()).prop_map(Detail::Text),
        (
            prop::collection::vec(text(string()), 0..=items),
            any::<u64>()
        )
            .prop_map(|(items, total)| Detail::List {
                items,
                total,
                codes: false
            }),
    ]
}

/// A record with its strings from `string`, lists of up to `items`, and up to
/// `changes` changes and `details` details.
fn record(
    string: fn() -> BoxedStrategy<String>,
    items: usize,
    changes: usize,
    details: usize,
) -> impl Strategy<Value = Record> {
    let actor = (
        prop_oneof![
            Just(ActorKind::User),
            Just(ActorKind::Token),
            Just(ActorKind::Host),
            Just(ActorKind::System),
            Just(ActorKind::Unknown),
            "x-[a-z]{1,8}".prop_map(ActorKind::Other),
        ],
        text(string()),
        text(string()),
    )
        .prop_map(|(kind, name, owner)| Actor {
            kind,
            id: Some("actor".into()),
            name: Some(name),
            role: Some("admin".into()),
            owner: Some(Owner {
                id: "owner".into(),
                name: owner,
            }),
        });
    let outcome = prop_oneof![
        Just(Outcome::Started),
        Just(Outcome::Done),
        Just(Outcome::Unknown),
        "x-[a-z]{1,8}".prop_map(Outcome::Other),
    ];
    (
        (any::<u64>(), any::<i64>(), proptest::option::of(actor)),
        (outcome, proptest::option::of(text(string()))),
        prop::collection::vec(change(string, items), 0..=changes),
        prop::collection::btree_map("d[a-z]{0,20}", detail(string, items), 0..=details),
    )
        .prop_map(
            |((seq, at, actor), (outcome, name), changes, details)| Record {
                seq,
                at,
                actor,
                outcome,
                object: name.map(|name| object("host", "host-1", name)),
                prev: GENESIS.into(),
                changes,
                details,
                ..event("policy.update")
            },
        )
}

/// What must survive the cuts: every number and flag, every total.
fn assert_kept(before: &Record, after: &Record) {
    assert_eq!(before.changes.len(), after.changes.len());
    for (before, after) in before.changes.iter().zip(&after.changes) {
        match (before, after) {
            (
                Change::Value { was, now, .. },
                Change::Value {
                    was: kept_was,
                    now: kept_now,
                    ..
                },
            ) => {
                for (value, kept) in [(was, kept_was), (now, kept_now)] {
                    if !matches!(value, Some(Scalar::Text(_))) {
                        assert_eq!(value, kept);
                    }
                }
                assert_eq!(was != now, kept_was != kept_now, "{was:?} {now:?}");
            }
            (
                Change::List {
                    added_total,
                    removed_total,
                    ..
                },
                Change::List {
                    added_total: kept_added,
                    removed_total: kept_removed,
                    ..
                },
            ) => assert_eq!((added_total, removed_total), (kept_added, kept_removed)),
            (before, after) => assert_eq!(before, after),
        }
    }
    assert_eq!(
        before.details.keys().collect::<Vec<_>>(),
        after.details.keys().collect::<Vec<_>>()
    );
    for (name, value) in &before.details {
        match (value, &after.details[name]) {
            (Detail::List { total, .. }, Detail::List { total: kept, .. }) => {
                assert_eq!(total, kept)
            }
            (Detail::Text(_), Detail::Text(_)) => {}
            (value, kept) => assert_eq!(value, kept),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn any_record_round_trips(record in record(short, 10, 4, 4), at in any::<prop::sample::Index>()) {
        let encoded = record.encode().unwrap();
        prop_assert_eq!(&Record::parse(&encoded.body).unwrap(), &record);
        prop_assert_eq!(encoded.hash, record_hash(encoded.body.as_bytes()));
        let mut changed = encoded.body.into_bytes();
        let at = at.index(changed.len());
        changed[at] ^= 1;
        prop_assert_ne!(encoded.hash, record_hash(&changed));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn any_entry_fits(record in record(long, 40, MAX_CHANGES, MAX_DETAILS)) {
        let encoded = record.encode().unwrap();
        prop_assert!(encoded.body.len() <= MAX_BODY, "{}", encoded.body.len());
        prop_assert_eq!(&record.encode().unwrap().body, &encoded.body);
        assert_kept(&record, &Record::parse(&encoded.body).unwrap());
    }
}

/// The most a record can be asked to hold: every change and detail there may
/// be, each with strings of 1 MiB of the characters JSON writes longest.
#[test]
fn the_largest_entry_fits() {
    let long = |n: usize| Text::from(format!("{n}{}", "\u{1}".repeat(1 << 20)));
    let mut record = Record {
        actor: Some(Actor {
            name: Some(long(0)),
            owner: Some(Owner {
                id: "owner".into(),
                name: long(1),
            }),
            ..user()
        }),
        object: Some(object("host", "host-1", long(2))),
        ..event("policy.update")
    };
    record.changes = (0..MAX_CHANGES)
        .map(|n| Change::Value {
            field: format!("retention.field{n:02}"),
            was: Some(Scalar::Text(long(3))),
            now: Some(Scalar::Text(long(4))),
        })
        .collect();
    record.details = (0..MAX_DETAILS)
        .map(|n| (format!("detail{n:02}"), Detail::Text(long(5))))
        .collect();
    let encoded = record.encode().unwrap();
    assert!(encoded.body.len() <= MAX_BODY, "{}", encoded.body.len());
    assert_kept(&record, &Record::parse(&encoded.body).unwrap());

    record.changes.push(Change::Secret {
        field: "one-too-many".into(),
        secret: true,
    });
    assert!(record.encode().is_err());
    assert!(record.encode_whole().is_err());
    record.changes.pop();
    record.details.insert("one-too-many".into(), Detail::Int(1));
    assert!(record.encode().is_err());
    assert!(record.encode_whole().is_err());
}

fn paths(prefix: &str, count: usize) -> Vec<Text> {
    (0..count)
        .map(|n| Text::from(format!("/{prefix}/{n:05}")))
        .collect()
}

fn list_of<'a>(record: &'a Record, name: &str) -> (&'a [Text], &'a [Text], u64, u64) {
    record
        .changes
        .iter()
        .find_map(|change| match change {
            Change::List {
                field,
                added,
                removed,
                added_total,
                removed_total,
                ..
            } if field == name => Some((&added[..], &removed[..], *added_total, *removed_total)),
            _ => None,
        })
        .expect("the list")
}

#[test]
fn a_hostile_policy_change_keeps_what_matters() {
    let keep = Change::Value {
        field: "retention.keepDaily".into(),
        was: Some(Scalar::Int(90)),
        now: Some(Scalar::Int(1)),
    };
    let mut record = event("policy.update");
    record.changes = vec![
        Change::list("paths", paths("old", 10_000), paths("new", 10_000)),
        Change::list("excludes", Vec::new(), paths("tmp", 10_000)),
        Change::list("labels", paths("label", 10_000), Vec::new()),
        keep.clone(),
    ];
    let encoded = record.encode().unwrap();
    assert!(encoded.body.len() <= MAX_BODY);
    let read = Record::parse(&encoded.body).unwrap();
    assert_eq!(read.changes[3], keep);
    let totals = |name| {
        let (_, _, added, removed) = list_of(&read, name);
        (added, removed)
    };
    assert_eq!(totals("paths"), (10_000, 10_000));
    assert_eq!(totals("excludes"), (10_000, 0));
    assert_eq!(totals("labels"), (0, 10_000));

    let old = paths("data", 1000);
    let mut new = old.clone();
    let gone = new.pop().unwrap();
    record.changes = vec![Change::list("paths", old.clone(), new)];
    let read = Record::parse(&record.encode().unwrap().body).unwrap();
    assert_eq!(list_of(&read, "paths"), (&[][..], &[gone][..], 0, 1));

    let reordered = old.iter().rev().cloned().collect();
    record.changes = vec![Change::list("paths", old, reordered)];
    let read = Record::parse(&record.encode().unwrap().body).unwrap();
    assert_eq!(list_of(&read, "paths"), (&[][..], &[][..], 0, 0));

    // A repeated item that is there once less was removed.
    record.changes = vec![Change::list(
        "paths",
        texts(&["/a", "/a"]),
        texts(&["/a", "/b"]),
    )];
    let read = Record::parse(&record.encode().unwrap().body).unwrap();
    assert_eq!(
        list_of(&read, "paths"),
        (&texts(&["/b"])[..], &texts(&["/a"])[..], 1, 1)
    );

    // Codes are few by construction and are never cut.
    let scopes: Vec<Text> = (0..30).map(|n| format!("scope:{n}").into()).collect();
    record.changes = vec![Change::codes("scopes", Vec::new(), scopes.clone())];
    let read = Record::parse(&record.encode().unwrap().body).unwrap();
    assert_eq!(list_of(&read, "scopes").0, scopes);
}

#[test]
fn unknown_values_do_not_break_the_chain() {
    let prev = "ab".repeat(32);
    let body = newer_body(9, &prev);
    let envelope = Envelope::parse(&body).unwrap();
    assert_eq!(
        (envelope.v, envelope.seq, envelope.prev, envelope.at),
        (1, 9, prev, AT)
    );
    assert_eq!(envelope.log, LOG);
    let record = Record::parse(&body).unwrap();
    assert_eq!(record.kind, RecordKind::Other("note".into()));
    assert_eq!(record.actor.unwrap().kind, ActorKind::Other("robot".into()));
    assert_eq!(record.outcome, Outcome::Other("deferred".into()));
    assert_eq!(
        record.details["shape"],
        Detail::Other(json!({ "sides": [1, 2] }))
    );

    let next = body.replacen(r#""v":1"#, r#""v":2"#, 1);
    for error in [
        Envelope::parse(&next).unwrap_err(),
        Record::parse(&next).unwrap_err(),
    ] {
        assert!(
            matches!(error, Error::UnsupportedVersion { required: 2, .. }),
            "{error}"
        );
    }
    for damaged in ["", "{}", "[1]", &body[..body.len() - 1]] {
        assert!(Envelope::parse(damaged).is_err(), "{damaged}");
        assert!(Record::parse(damaged).is_err(), "{damaged}");
    }
    let oversized = format!("{body}{}", " ".repeat(MAX_BODY));
    assert!(Envelope::parse(&oversized).is_err());
    assert!(Record::parse(&oversized).is_err());

    // A value or a form of change a later version writes is kept whole.
    let forms = [
        json!({ "field": "a", "was": 1.5, "now": null }),
        json!({ "field": "b", "was": [1], "now": { "x": 1 } }),
        json!({ "field": "c", "was": 1, "mood": "calm" }),
        json!({ "field": "d", "secret": true, "mood": "calm" }),
        json!({ "field": "e", "added": [], "removed": [] }),
        json!({ "field": "f" }),
        json!({ "field": "g", "secret": true }),
    ];
    let body = body.replacen(
        r#""mood":"calm""#,
        &format!(r#""changes":{}"#, json!(forms)),
        1,
    );
    let record = Record::parse(&body).unwrap();
    let value = |field: &str, was, now| Change::Value {
        field: field.into(),
        was,
        now,
    };
    assert_eq!(
        record.changes,
        [
            value("a", Some(Scalar::Other(json!(1.5))), None),
            value(
                "b",
                Some(Scalar::Other(json!([1]))),
                Some(Scalar::Other(json!({ "x": 1 }))),
            ),
            Change::Other(forms[2].clone()),
            Change::Other(forms[3].clone()),
            Change::Other(forms[4].clone()),
            value("f", None, None),
            Change::Secret {
                field: "g".into(),
                secret: true,
            },
        ]
    );
    let written = record.encode().unwrap().body;
    assert_eq!(Record::parse(&written).unwrap(), record);
    let mut verifier = Verifier::for_log([0; 16], Vec::new(), Vec::new(), Vec::new());
    let mut first = record.clone();
    (first.log, first.seq, first.prev) = ("0".repeat(32), 1, GENESIS.into());
    let encoded = first.encode().unwrap();
    let hash = HEXLOWER.encode(&encoded.hash);
    verifier.push(1, &hash, &encoded.body, &[]);
    assert_eq!(verifier.finish(Some((1, &hash))).problems, []);
}

#[test]
fn a_seal_binds_one_record() {
    let (repo, k_srv) = REPOSITORIES[0];
    let (other_repo, other_key) = REPOSITORIES[1];
    let hash = record_hash(b"one record");
    let stamp = seal(&k_srv, &repo, &hash);
    assert!(seal_is_valid(&k_srv, &repo, &hash, &stamp));
    assert!(!seal_is_valid(
        &k_srv,
        &repo,
        &record_hash(b"another"),
        &stamp
    ));
    assert!(!seal_is_valid(&k_srv, &other_repo, &hash, &stamp));
    assert!(!seal_is_valid(&other_key, &repo, &hash, &stamp));
    for mac in [
        HEXLOWER.encode(&attest_mac(&k_srv, &repo, 1, &hash)),
        stamp.mac[..62].to_string(),
        "not hex".into(),
    ] {
        let forged = Seal {
            mac,
            ..stamp.clone()
        };
        assert!(!seal_is_valid(&k_srv, &repo, &hash, &forged));
    }

    // A record that will be sealed is never cut.
    let mut record = event("audit.expired");
    record.details = details([("note", Detail::Text("x".repeat(MAX_BODY).into()))]);
    assert!(record.encode_whole().is_err());
    assert!(record.encode().is_ok());

    let items: Vec<Text> = (0..800).map(|n| format!("{n:032}").into()).collect();
    record.details = details([
        (
            "items",
            Detail::List {
                total: 800,
                items,
                codes: false,
            },
        ),
        ("note", Detail::Text("y".repeat(2000).into())),
    ]);
    let whole = record.encode_whole().unwrap();
    assert_eq!(Record::parse(&whole.body).unwrap(), record);
}

/// An export of a period from the start of the log, and one that continues
/// after record 3 of a log whose start was deleted.
fn headers() -> [ExportHeader; 2] {
    let chain = chain();
    let line = |index: usize| {
        let (body, seals) = &chain[index];
        export_line(&HEXLOWER.encode(&record_hash(body.as_bytes())), seals, body)
    };
    let by_period = ExportHeader {
        lodestore_audit: 1,
        log: LOG.into(),
        from: Some(AT),
        to: Some(AT + 86_400_000),
        first: Some(1),
        last: Some(6),
        through: 7,
        ..ExportHeader::default()
    };
    let by_number = ExportHeader {
        lodestore_audit: 1,
        log: LOG.into(),
        after: Some(3),
        first: Some(4),
        last: Some(6),
        through: 7,
        service: vec![line(6)],
        ..ExportHeader::default()
    };
    [by_period, by_number]
}

fn export_vectors() -> Value {
    let headers: Vec<Value> = headers()
        .iter()
        .map(|header| json!({ "header": HEXLOWER.encode(header.line().unwrap().as_bytes()) }))
        .collect();
    let lines: Vec<Value> = chain()
        .into_iter()
        .map(|(body, seals)| {
            let hash = HEXLOWER.encode(&record_hash(body.as_bytes()));
            let line = export_line(&hash, &seals, &body);
            json!({ "line": HEXLOWER.encode(line.as_bytes()) })
        })
        .collect();
    json!({ "lodestore_audit": 1, "headers": headers, "lines": lines })
}

fn export_vector_path() -> PathBuf {
    vector_path().with_file_name("audit-export-vectors.json")
}

#[test]
fn export_vectors_match() {
    let committed: Value =
        serde_json::from_str(&fs::read_to_string(export_vector_path()).unwrap()).unwrap();
    assert_eq!(export_vectors(), committed);

    let text = |value: &Value| {
        let bytes = HEXLOWER.decode(value.as_str().unwrap().as_bytes()).unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let [by_period, by_number] = headers();
    let first = text(&committed["headers"][0]["header"]);
    // The empty fields are written, so a reader sees what was not asked for.
    assert!(first.contains(r#""after":null"#), "{first}");
    assert!(first.ends_with(r#""through":7,"service":[]}"#), "{first}");
    assert_eq!(ExportHeader::parse(&first).unwrap(), by_period);
    let second = text(&committed["headers"][1]["header"]);
    assert_eq!(ExportHeader::parse(&second).unwrap(), by_number);

    // A sealed line and one without seals, spelled out.
    let chain = chain();
    let (body, _) = &chain[0];
    let hash = HEXLOWER.encode(&record_hash(body.as_bytes()));
    assert_eq!(
        text(&committed["lines"][0]["line"]),
        format!(r#"{{"hash":"{hash}","record":{body}}}"#)
    );
    let (body, seals) = &chain[6];
    let hash = HEXLOWER.encode(&record_hash(body.as_bytes()));
    let seals = serde_json::to_string(seals).unwrap();
    assert_eq!(
        text(&committed["lines"][6]["line"]),
        format!(r#"{{"hash":"{hash}","seals":{seals},"record":{body}}}"#)
    );

    // A field of a later version is skipped.
    let more = first.replacen('{', r#"{"anchor":{"seq":7},"#, 1);
    assert_eq!(ExportHeader::parse(&more).unwrap(), by_period);
    // A newer version is told apart from damage, whatever its fields became.
    let newer = r#"{"lodestore_audit":2,"log":7,"through":"end"}"#;
    assert!(matches!(
        ExportHeader::parse(newer),
        Err(Error::UnsupportedVersion {
            required: 2,
            supported: 1,
            ..
        })
    ));
    for damaged in [
        "",
        "{}",
        r#"{"lodestore_audit":0}"#,
        r#"{"lodestore_audit":1,"log":7}"#,
        &first[..first.len() - 1],
    ] {
        assert!(
            matches!(ExportHeader::parse(damaged), Err(Error::Corrupt { .. })),
            "{damaged}"
        );
    }
}

#[test]
#[ignore = "generates frozen fixtures; run once via LODE_GENERATE_FIXTURES=1 cargo nextest run -p lodestore-format --run-ignored only audit::export_vectors_generate_v1"]
fn export_vectors_generate_v1() {
    if std::env::var_os("LODE_GENERATE_FIXTURES").is_none() {
        eprintln!("skipped: set LODE_GENERATE_FIXTURES=1 to generate fixtures");
        return;
    }
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(export_vector_path())
        .unwrap_or_else(|e| {
            panic!(
                "{}: {e}; the v1 vectors are frozen",
                export_vector_path().display()
            )
        });
    let text = serde_json::to_string_pretty(&export_vectors()).unwrap();
    std::io::Write::write_all(&mut out, format!("{text}\n").as_bytes()).unwrap();
}

fn header() -> impl Strategy<Value = ExportHeader> {
    let number = proptest::option::of(any::<u64>());
    let time = proptest::option::of(any::<i64>());
    (
        short_string(),
        (time.clone(), time),
        (number.clone(), number.clone(), number),
        any::<u64>(),
        prop::collection::vec(short_string(), 0..3),
    )
        .prop_map(
            |(log, (from, to), (after, first, last), through, service)| ExportHeader {
                lodestore_audit: 1,
                log,
                from,
                to,
                after,
                first,
                last,
                through,
                service,
            },
        )
}

proptest! {
    // Each case writes a header longer than the limit, which takes a while.
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn any_header_round_trips(header in header(), over in 0..64usize) {
        let line = header.line().unwrap();
        prop_assert_eq!(&ExportHeader::parse(&line).unwrap(), &header);

        let long = ExportHeader {
            log: "a".repeat(MAX_HEADER + over),
            ..header
        };
        prop_assert!(long.line().is_err());
        let written = serde_json::to_string(&long).unwrap();
        prop_assert!(ExportHeader::parse(&written).is_err());
    }
}
