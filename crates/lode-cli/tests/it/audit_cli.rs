//! `lode audit verify` on exports made the way the server makes them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use data_encoding::HEXLOWER;
use lodestore_format::audit::anchor::{Anchor, put_anchor};
use lodestore_format::audit::verify::{Gap, Verifier};
use lodestore_format::audit::{
    ACKNOWLEDGE_GAP, Actor, ActorKind, ExportHeader, GENESIS, Outcome, Record, RecordKind, Seal,
    SealKey, export_line, seal,
};
use lodestore_format::crypto::Key32;
use lodestore_format::repo::Repository;
use lodestore_format::store::s3::StaticCredentials;
use lodestore_format::store::{RepoLocation, Store, open_url_ambient};
use lodestore_testkit::fault_proxy::{FaultPlan, FaultProxy};
use lodestore_testkit::minio::MinioServer;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::common::{self, PASSWORD, init_repo, lode};

const LOG: [u8; 16] = [7; 16];
const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_millis()).unwrap()
}

#[derive(Clone)]
struct Row {
    seq: i64,
    at: i64,
    hash: String,
    seals: Vec<Seal>,
    body: String,
}

impl Row {
    fn line(&self) -> String {
        export_line(&self.hash, &self.seals, &self.body)
    }

    fn digest(&self) -> [u8; 32] {
        HEXLOWER
            .decode(self.hash.as_bytes())
            .unwrap()
            .try_into()
            .unwrap()
    }
}

/// A repository and a log written as the server writes it.
struct World {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    store: Store,
    key: SealKey,
    rows: Vec<Row>,
}

async fn key_of(store: &Store) -> SealKey {
    let repository = Repository::open(store, PASSWORD.as_bytes()).await.unwrap();
    let keys = repository.read_keys();
    SealKey {
        repo_id: *keys.repo_id(),
        k_srv: Key32::from(Zeroizing::new(*keys.k_srv())),
        since: 0,
    }
}

impl World {
    /// A repository with no record and no anchor.
    async fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        init_repo(&repo);
        let store = open_url_ambient(repo.to_str().unwrap()).unwrap();
        let key = key_of(&store).await;
        World {
            _tmp: tmp,
            repo,
            store,
            key,
            rows: Vec::new(),
        }
    }

    /// `records` records a second apart, the last a minute ago.
    async fn with(records: i64) -> World {
        let mut world = World::new().await;
        world.append(records, now() - MINUTE - records * 1000);
        world
    }

    fn append(&mut self, records: i64, from: i64) {
        for n in 0..records {
            self.write(from + n * 1000, Record::default());
        }
    }

    /// Writes `record` at the head at time `at`.
    fn write(&mut self, at: i64, mut record: Record) {
        let head = self.rows.last();
        let seq = head.map_or(1, |row| row.seq + 1);
        record.v = 1;
        record.log = HEXLOWER.encode(&LOG);
        record.seq = u64::try_from(seq).unwrap();
        record.prev = head.map_or_else(|| GENESIS.into(), |row| row.hash.clone());
        record.at = at;
        if record.action.is_empty() {
            (record.kind, record.action) = (RecordKind::Event, "user.create".into());
            record.outcome = Outcome::Done;
        }
        let encoded = record.encode_whole().unwrap();
        let seals = match record.action.as_str() {
            ACKNOWLEDGE_GAP => vec![seal(&self.key.k_srv, &self.key.repo_id, &encoded.hash)],
            _ => Vec::new(),
        };
        self.rows.push(Row {
            seq,
            at,
            hash: HEXLOWER.encode(&encoded.hash),
            seals,
            body: encoded.body,
        });
    }

    fn row(&self, seq: i64) -> &Row {
        self.rows.iter().find(|row| row.seq == seq).unwrap()
    }

    /// An anchor of record `seq`, made a second after it.
    async fn anchor(&self, seq: i64) {
        let row = self.row(seq);
        self.put(LOG, seq, row.at + 1000, row.digest()).await;
    }

    async fn put(&self, log: [u8; 16], seq: i64, created: i64, hash: [u8; 32]) {
        let anchor = Anchor {
            log,
            seq,
            created,
            hash,
        };
        put_anchor(&self.store, &self.key.k_srv, &self.key.repo_id, &anchor)
            .await
            .unwrap();
    }

    /// Deletes the records `lost` and returns the acknowledgement of the gap,
    /// written by `name` for `reason`, without appending it.
    async fn lose(&mut self, lost: std::ops::RangeInclusive<i64>, name: &str, reason: &str) -> Row {
        // The last record stays anchored: its anchor shows the gap.
        let last = self.rows.last().unwrap().clone();
        self.anchor(last.seq).await;
        self.rows.retain(|row| !lost.contains(&row.seq));
        let anchor = Anchor {
            log: LOG,
            seq: last.seq,
            created: last.at + 1000,
            hash: last.digest(),
        };
        let mut verifier = Verifier::for_log(LOG, [anchor], vec![self.key.clone()], Vec::new());
        for row in &self.rows {
            verifier.push(row.seq, &row.hash, &row.body, &row.seals);
        }
        let report = verifier.finish(Some((last.seq, &last.hash)));
        let [problem] = report.problems.as_slice() else {
            panic!("{:?}", report.problems);
        };
        let [gap] = Gap::of(problem, reason).try_into().unwrap();
        let record = Record {
            kind: RecordKind::Event,
            action: ACKNOWLEDGE_GAP.into(),
            outcome: Outcome::Done,
            actor: Some(Actor {
                kind: ActorKind::User,
                id: None,
                name: Some(name.to_string().into()),
                role: None,
                owner: None,
            }),
            details: gap.details(),
            ..Record::default()
        };
        self.write(last.at + 2000, record);
        self.rows.pop().unwrap()
    }

    /// The header and the lines of an export of the period `[from, to)`, where
    /// `to` is the time of the record that ends the file.
    fn period(&self, from: Option<i64>, through: i64) -> (ExportHeader, Vec<String>) {
        let to = self.row(through).at;
        let inside: Vec<&Row> = self
            .rows
            .iter()
            .filter(|row| from.is_none_or(|from| row.at >= from) && row.at < to)
            .collect();
        let start = from
            .and_then(|from| self.rows.iter().rfind(|row| row.at < from))
            .map_or(1, |row| row.seq);
        let header = ExportHeader {
            lodestore_audit: 1,
            log: HEXLOWER.encode(&LOG),
            from,
            to: Some(to),
            first: inside.first().map(|row| u64::try_from(row.seq).unwrap()),
            last: inside.last().map(|row| u64::try_from(row.seq).unwrap()),
            through: u64::try_from(through).unwrap(),
            ..ExportHeader::default()
        };
        let lines = self
            .rows
            .iter()
            .filter(|row| (start..=through).contains(&row.seq))
            .map(Row::line)
            .collect();
        (header, lines)
    }

    /// The whole log, its last record the one that ends the file.
    fn whole(&self) -> (ExportHeader, Vec<String>) {
        self.period(None, self.rows.last().unwrap().seq)
    }

    fn file(&self, name: &str, header: &ExportHeader, lines: &[String]) -> PathBuf {
        let mut text = header.line().unwrap() + "\n";
        for line in lines {
            text += line;
            text.push('\n');
        }
        self.text(name, &text)
    }

    fn text(&self, name: &str, text: &str) -> PathBuf {
        let path = self.repo.with_file_name(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn verify(&self, file: &Path) -> Command {
        let mut cmd = lode(&self.repo);
        cmd.args(["audit", "verify"]).arg(file);
        cmd
    }
}

fn answered(mut cmd: Command, code: i32) -> String {
    let out = cmd.assert().code(code).get_output().stdout.clone();
    String::from_utf8(out).unwrap()
}

fn answered_json(mut cmd: Command, code: i32) -> Value {
    cmd.arg("--json");
    let line = answered(cmd, code);
    let value: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(
        (&value["v"], &value["type"]),
        (&json!(1), &json!("audit_verify"))
    );
    value
}

fn says(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "{part:?} is not in:\n{text}");
    }
}

/// 41 records, anchors at 20 and 35.
async fn anchored() -> World {
    let world = World::with(41).await;
    world.anchor(20).await;
    world.anchor(35).await;
    world
}

#[tokio::test]
async fn a_whole_export_is_confirmed() {
    let world = anchored().await;
    let (header, lines) = world.whole();
    let file = world.file("log.jsonl", &header, &lines);
    let text = answered(world.verify(&file), 0);
    says(
        &text,
        &[
            "Records 1 to 40, ",
            "Confirmed up to record 35 (anchor of ",
            &format!(" UTC in {}).", world.repo.display()),
            "Records 36 to 41 have no anchor yet.",
            "This storage can't list earlier versions",
        ],
    );
    assert_eq!(text.lines().last(), Some("Confirmed."), "{text}");

    let mut piped = world.verify(Path::new("-"));
    piped.write_stdin(std::fs::read(&file).unwrap());
    assert_eq!(answered(piped, 0), text);

    let got = answered_json(world.verify(&file), 0);
    assert_eq!(got["outcome"], "ok");
    assert_eq!(got["confirmed_to"], 35);
    assert_eq!((&got["first"], &got["last"]), (&json!(1), &json!(40)));
    assert_eq!(got["anchor_at"], world.row(35).at + 1000);
    assert_eq!(got["storage"], world.repo.display().to_string());

    // The record of the export ends the file and is none it was asked for.
    world.anchor(40).await;
    let text = answered(world.verify(&file), 0);
    says(
        &text,
        &["Records 1 to 40, ", "Record 41 has no anchor yet."],
    );
}

#[tokio::test]
async fn an_edited_export_is_refused() {
    let world = anchored().await;
    let (header, lines) = world.whole();
    let refused = |lines: &[String]| {
        let file = world.file("edited.jsonl", &header, lines);
        answered(world.verify(&file), 3)
    };

    let mut changed = lines.clone();
    changed[9] = changed[9].replace("user.create", "user.delete");
    says(
        &refused(&changed),
        &["Problem ", "records", "10", "does not match"],
    );

    let mut cut = lines.clone();
    cut.remove(9);
    says(&refused(&cut), &["1 record missing, records 10 to 10"]);

    says(
        &refused(&lines[..lines.len() - 1]),
        &["The file is incomplete, line 41"],
    );

    let mut longer = lines.clone();
    let mut extra = World::with(0).await;
    extra.rows = world.rows.clone();
    extra.append(1, now());
    longer.push(extra.rows.last().unwrap().line());
    says(&refused(&longer), &["The file is damaged, line 43"]);

    // A period without its first lines.
    let (header, lines) = world.period(Some(world.row(10).at), 41);
    let file = world.file("period.jsonl", &header, &lines);
    says(&answered(world.verify(&file), 0), &["Records 10 to 40, "]);
    let file = world.file("headless.jsonl", &header, &lines[3..]);
    answered(world.verify(&file), 3);
}

#[tokio::test]
async fn a_filtered_export_cannot_be_checked() {
    let world = anchored().await;
    let (_, lines) = world.whole();
    for (name, text) in [
        ("filtered.jsonl", lines[..3].join("\n") + "\n"),
        ("filtered.csv", "seq,at,actor,action\n1,2,3,4\n".to_string()),
        ("empty.jsonl", String::new()),
        ("other.json", "{\"a\":1}\n".to_string()),
    ] {
        let file = world.text(name, &text);
        let said = answered(world.verify(&file), 7);
        assert_eq!(
            said, "Only the export of every record can be checked.\n",
            "{name}"
        );
        let got = answered_json(world.verify(&file), 7);
        assert_eq!(got["outcome"], "not_checkable", "{name}");
    }
}

#[tokio::test]
async fn nothing_confirmed_is_not_success() {
    let unconfirmed = |world: &World, code: i32| {
        let (header, lines) = world.whole();
        let file = world.file("log.jsonl", &header, &lines);
        let got = answered_json(world.verify(&file), code);
        assert_eq!(got["outcome"], "unconfirmed", "{got}");
        (answered(world.verify(&file), code), got["reasons"].clone())
    };

    let world = World::with(10).await;
    let (text, reasons) = unconfirmed(&world, 5);
    says(
        &text,
        &[
            "No record is confirmed.",
            "Records 1 to 10 have no anchor yet.",
            "Not confirmed: this storage holds no anchor",
        ],
    );
    assert_eq!(reasons, json!(["no_anchors"]));

    // Anchors only of a format this `lode` does not read.
    std::fs::write(world.repo.join("locks/audit-v2-later"), b"").unwrap();
    let (text, reasons) = unconfirmed(&world, 8);
    says(
        &text,
        &[
            "No record is confirmed.",
            "Records 1 to 10 are not confirmed.",
            "made by a newer version",
        ],
    );
    assert_eq!(reasons, json!(["newer_version"]));

    // Beside anchors that confirm, they change nothing.
    world.anchor(9).await;
    let (header, lines) = world.whole();
    answered(world.verify(&world.file("log.jsonl", &header, &lines)), 0);

    // The only anchor is of a record after the file.
    let (header, lines) = world.period(None, 5);
    let file = world.file("early.jsonl", &header, &lines);
    let text = answered(world.verify(&file), 5);
    says(
        &text,
        &[
            "No record is confirmed.",
            "Records 1 to 5 are not confirmed.",
            "Export the log again up to a later record",
        ],
    );
    assert!(!text.contains("no anchor yet"), "{text}");
    assert_eq!(answered_json(world.verify(&file), 5)["confirmed_to"], 0);

    // The anchors stopped a day before the file ends.
    let mut world = World::new().await;
    world.append(5, now() - 2 * DAY);
    world.anchor(5).await;
    world.append(4, now() - DAY);
    world.append(1, now() - MINUTE);
    let (text, reasons) = unconfirmed(&world, 5);
    says(
        &text,
        &[
            "Records 6 to 10 have no anchor yet.",
            "Not confirmed: no anchor reaches the last records",
        ],
    );
    assert_eq!(reasons, json!(["behind"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_storage_that_hides_its_versions_confirms_nothing() {
    let minio = MinioServer::start().await;
    minio.create_bucket("audit").await;
    let proxy = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
    let (user, password) = minio.root_credentials();
    let tmp = tempfile::tempdir().unwrap();
    let url = format!("s3:{}/audit/repo", proxy.endpoint());
    let run = |args: &[&str]| {
        let mut cmd = lode(Path::new(&url));
        cmd.env("AWS_ACCESS_KEY_ID", &user)
            .env("AWS_SECRET_ACCESS_KEY", &password)
            .env("XDG_CACHE_HOME", tmp.path())
            .args(args);
        cmd
    };
    run(&[
        "repo",
        "init",
        "--accept-weaker-guarantee",
        "--recovery-key-file",
    ])
    .arg(tmp.path().join("key"))
    .assert()
    .success();
    let options = BTreeMap::from([
        ("bucket".to_string(), "audit".to_string()),
        ("prefix".to_string(), "repo".to_string()),
        ("endpoint".to_string(), minio.endpoint().to_string()),
        ("path_style".to_string(), "true".to_string()),
    ]);
    let store = RepoLocation {
        backend: "s3".into(),
        options,
    }
    .open(Some(StaticCredentials {
        access_key_id: user.clone(),
        secret_access_key: password.clone(),
    }))
    .unwrap();
    let mut world = World {
        key: key_of(&store).await,
        repo: tmp.path().join("files"),
        _tmp: tempfile::tempdir().unwrap(),
        store,
        rows: Vec::new(),
    };
    world.append(10, now() - MINUTE);
    world.anchor(9).await;
    let (header, lines) = world.whole();
    let file = world.file("log.jsonl", &header, &lines);
    let file = file.to_str().unwrap();
    answered(run(&["audit", "verify", file]), 0);

    let denied = "<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>";
    proxy.answer_query("GET", "versions", 403, denied);
    let text = answered(run(&["audit", "verify", file]), 5);
    says(
        &text,
        &[
            "The storage did not let lode list versions",
            "Not confirmed: the storage did not let every anchor be read.",
        ],
    );
}

#[tokio::test]
async fn earlier_and_later_anchors_are_named() {
    let world = anchored().await;
    let first = world.row(1).at;
    world.put([9; 16], 7, first - DAY, [1; 32]).await;
    let (header, lines) = world.period(Some(world.row(10).at), 30);
    let file = world.file("period.jsonl", &header, &lines);
    let named = [
        "Another log was in this storage before: its last anchor is record 7 of ",
        "The storage has anchors up to record 35 of ",
        "this log goes on after the file ends.",
    ];
    // The log went on and nothing confirms the end of the file.
    let text = answered(world.verify(&file), 5);
    says(&text, &named);
    says(
        &text,
        &[
            "Confirmed up to record 20 ",
            "Records 21 to 30 are not confirmed.",
            "Export the log again up to a later record",
            "Not confirmed: no anchor reaches the last records of the file.",
        ],
    );
    assert!(!text.contains("no anchor yet"), "{text}");
    // An anchor of its last record does.
    world.anchor(30).await;
    let text = answered(world.verify(&file), 0);
    says(&text, &named);
    says(&text, &["Confirmed."]);
    assert!(!text.contains("Export the log again"), "{text}");
}

#[tokio::test]
async fn a_forged_end_is_not_confirmed() {
    let world = anchored().await;
    let mut liar = World::new().await;
    liar.rows = world.rows[..24].to_vec();
    for seq in 25..=30 {
        let record = Record {
            kind: RecordKind::Event,
            action: "user.delete".into(),
            outcome: Outcome::Done,
            ..Record::default()
        };
        liar.write(world.row(seq).at, record);
    }
    let (header, lines) = liar.period(None, 30);
    let file = world.file("forged.jsonl", &header, &lines);
    let got = answered_json(world.verify(&file), 5);
    assert_eq!(got["outcome"], "unconfirmed");
    assert_eq!(got["reasons"], json!(["behind"]));
    assert_eq!(
        (&got["confirmed_to"], &got["later"]["seq"]),
        (&json!(20), &json!(35))
    );
}

#[tokio::test]
async fn an_acknowledgement_without_a_seal_is_named() {
    let mut world = World::with(40).await;
    let ack = world.lose(10..=12, "olena.k", "Restored.").await;
    let at = ack.at;
    world.rows.push(ack);
    world.append(2, at + 1000);
    let (header, lines) = world.period(Some(world.row(20).at), 43);
    let file = world.file("sealed.jsonl", &header, &lines);
    let got = answered_json(world.verify(&file), 6);
    assert_eq!(got["unsealed_acknowledgements"], json!([]));

    world.rows.iter_mut().for_each(|row| row.seals.clear());
    let (header, lines) = world.period(Some(world.row(20).at), 43);
    let file = world.file("bare.jsonl", &header, &lines);
    let got = answered_json(world.verify(&file), 6);
    assert_eq!(got["unsealed_acknowledgements"], json!([41]));
    says(
        &answered(world.verify(&file), 6),
        &[
            "Record 41 acknowledges a problem without a valid seal of this storage.",
            "Confirmed, except 1 acknowledgement without a valid seal.",
        ],
    );
}

#[tokio::test]
async fn an_acknowledged_other_log_counts_where_it_concerns_the_file() {
    let mut world = anchored().await;
    let gap = Gap {
        kind: "other_log".into(),
        problem: [5; 16],
        reason: "Moved.".into(),
        from: 1,
        to: 7,
        logs: vec![[9; 16]],
        ..Gap::default()
    };
    let record = Record {
        kind: RecordKind::Event,
        action: ACKNOWLEDGE_GAP.into(),
        outcome: Outcome::Done,
        details: gap.details(),
        ..Record::default()
    };
    world.write(now(), record);
    let ack = world.rows.pop().unwrap();
    let (mut header, lines) = world.period(Some(world.row(10).at), 35);
    header.service = vec![ack.line()];
    let file = world.file("period.jsonl", &header, &lines);

    world.put([9; 16], 6, world.row(1).at - DAY, [1; 32]).await;
    says(
        &answered(world.verify(&file), 0),
        &[
            "Another log was in this storage before: its last anchor is record 6 of ",
            "Earlier gap, before this file: another log in this storage",
        ],
    );
    world.put([9; 16], 7, world.row(12).at, [1; 32]).await;
    says(
        &answered(world.verify(&file), 6),
        &[
            "1 acknowledged gap: another log in this storage",
            "Confirmed, except 1 acknowledged gap.",
        ],
    );
}

#[tokio::test]
async fn an_acknowledged_gap_has_its_own_code() {
    let mut world = World::with(40).await;
    let ack = world
        .lose(10..=12, "olena.k", "Restored the database.")
        .await;
    let at = ack.at;
    // In the file.
    let mut whole = World::with(0).await;
    whole.rows = world.rows.clone();
    whole.rows.push(ack.clone());
    whole.append(2, at + 1000);
    let last = whole.rows.last().unwrap().seq;
    world.anchor(25).await;
    let (header, lines) = whole.period(None, last);
    let file = world.file("whole.jsonl", &header, &lines);
    let text = answered(world.verify(&file), 6);
    says(
        &text,
        &[
            "1 acknowledged gap: 3 records missing, acknowledged by olena.k on ",
            "Reason: Restored the database (problem ",
            "Whoever holds the storage password can record an acknowledgement.",
            "Confirmed, except 1 acknowledged gap.",
        ],
    );
    let got = answered_json(world.verify(&file), 6);
    assert_eq!(got["acknowledged"][0]["kind"], "missing");
    assert_eq!(got["acknowledged"][0]["count"], 3);
    assert_eq!(got["acknowledged"][0]["by"], "olena.k");

    // Written after the end of the file, and so only in its header.
    world.anchor(30).await;
    let (mut header, lines) = world.period(None, 30);
    let file = world.file("unforgiven.jsonl", &header, &lines);
    answered(world.verify(&file), 3);
    header.service = vec![ack.line()];
    let file = world.file("forgiven.jsonl", &header, &lines);
    let text = answered(world.verify(&file), 6);
    says(&text, &["3 records missing, acknowledged by olena.k"]);

    // A period that begins after the gap.
    let (mut header, lines) = world.period(Some(world.row(20).at), 40);
    header.service = vec![ack.line()];
    let file = world.file("after.jsonl", &header, &lines);
    let text = answered(world.verify(&file), 0);
    says(
        &text,
        &[
            "Earlier gap, before this file: 3 records missing, acknowledged by olena.k on ",
            "Reason: Restored the database.",
            "Confirmed.",
        ],
    );
}

#[tokio::test]
async fn text_from_the_file_cannot_drive_the_terminal() {
    let mut world = World::with(20).await;
    let ack = world
        .lose(5..=6, "eve\u{202e}\u{1b}[2J", "one\nConfirmed.\u{1b}[31m")
        .await;
    let (mut header, lines) = world.period(None, 20);
    header.service = vec![ack.line()];
    let file = world.file("log.jsonl", &header, &lines);
    let text = answered(world.verify(&file), 6);
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
    says(&text, &["Reason: one?Confirmed.?[31m"]);
}

#[tokio::test]
async fn a_newer_file_is_not_a_damaged_one() {
    let world = anchored().await;
    let (header, lines) = world.whole();
    let file = world.file("log.jsonl", &header, &lines);
    let text = std::fs::read_to_string(&file).unwrap();
    for (name, edited) in [
        (
            "header.jsonl",
            text.replacen("\"lodestore_audit\":1", "\"lodestore_audit\":2", 1),
        ),
        (
            "record.jsonl",
            text.replacen("\"record\":{\"v\":1", "\"record\":{\"v\":2", 1),
        ),
    ] {
        assert_ne!(edited, text, "{name}");
        let file = world.text(name, &edited);
        let said = answered(world.verify(&file), 8);
        says(&said, &["made by a newer version", "Update lode."]);
    }
}

#[tokio::test]
async fn writer_keys_cannot_check() {
    let world = anchored().await;
    let (header, lines) = world.whole();
    let file = world.file("log.jsonl", &header, &lines);
    let keys = world.repo.with_file_name("writer-keys");
    world
        .verify(&file)
        .arg("--writer-keys")
        .arg(&keys)
        .assert()
        .code(2);
    world
        .verify(&file)
        .env("LODE_PASSWORD", "wrong")
        .assert()
        .code(12);
    let absent = common::lode(&world.repo)
        .args(["audit", "verify", "/nonexistent"])
        .assert()
        .code(1);
    assert!(absent.get_output().stdout.is_empty());
}
