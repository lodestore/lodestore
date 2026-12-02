//! Database dump snapshots: the layout, the typed metadata, the two-step
//! write, and what happens to hostile bytes from a bucket.

use std::io::{Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use lodestore_format::Error;
use lodestore_format::config::{CHUNK_MAX_SIZE, CHUNK_MIN_SIZE};
use lodestore_format::db::{
    self, BinlogState, DbEngine, DbExtra, DbMeta, GlobalsMode, MAX_DB_SMALL_FILE, NonTx, NonTxMode,
};
use lodestore_format::pb;
use lodestore_format::source::{self, Meta, SourceKey};
use lodestore_format::store::{BlobStore, LocalFsStore};
use lodestore_format::writer::{BackupOptions, DbBackup, Deadline};
use proptest::prelude::*;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::ct::{init_repo, reader, writer};

const SERVER: &str = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";

fn random_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    ChaCha20Rng::from_seed([seed; 32]).fill_bytes(&mut out);
    out
}

struct FailingReader {
    data: Cursor<Vec<u8>>,
    fail_after: usize,
    read: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read >= self.fail_after {
            return Err(std::io::Error::other("pipe broke"));
        }
        let room = (self.fail_after - self.read).min(buf.len());
        let n = self.data.read(&mut buf[..room])?;
        self.read += n;
        Ok(n)
    }
}

fn pg_meta() -> DbMeta {
    DbMeta {
        engine: DbEngine::Postgres,
        database: "app".into(),
        server_version: "16.4".into(),
        port: 5432,
        client_tool: "pg_dump".into(),
        client_version: "16.4".into(),
        db_size: 123_456_789,
        create: [
            ("encoding".to_owned(), "UTF8".to_owned()),
            ("lc_collate".to_owned(), "en_US.UTF-8".to_owned()),
            ("locale_provider".to_owned(), "libc".to_owned()),
        ]
        .into(),
        globals: Some(GlobalsMode::NoPasswords),
        binlog: None,
        nontx: None,
        owner: Some("app_owner".into()),
        public_privs: Some("CT".into()),
        db_extra: vec![DbExtra::Acl, DbExtra::Comment],
    }
}

fn maria_meta() -> DbMeta {
    DbMeta {
        engine: DbEngine::Mariadb,
        database: "shop".into(),
        server_version: "11.4.2".into(),
        port: 3306,
        client_tool: "mariadb-dump".into(),
        client_version: "11.4.2".into(),
        db_size: 42,
        create: [
            ("charset".to_owned(), "utf8mb4".to_owned()),
            ("collation".to_owned(), "utf8mb4_general_ci".to_owned()),
        ]
        .into(),
        globals: None,
        binlog: Some(BinlogState::On {
            file: "mysql-bin.000012".into(),
            pos: 4711,
            gtid: Some("0-1-77".into()),
            gtid_in_dump: true,
        }),
        nontx: Some(NonTx {
            mode: NonTxMode::Warn,
            total: 3,
            tables: vec!["logs(MyISAM)".into(), "tmp(MEMORY)".into()],
        }),
        owner: None,
        public_privs: None,
        db_extra: Vec::new(),
    }
}

fn pg_backup(side: Vec<u8>) -> DbBackup {
    DbBackup {
        key: SourceKey::postgres(7_300_000_000_000_000_001, 16384).unwrap(),
        meta: pg_meta(),
        side,
    }
}

fn maria_backup(side: Vec<u8>) -> DbBackup {
    DbBackup {
        key: SourceKey::mysql(SERVER, "shop").unwrap(),
        meta: maria_meta(),
        side,
    }
}

async fn snapshots(store: &LocalFsStore) -> usize {
    store.list("snapshots/").await.unwrap().len()
}

async fn check_roundtrip(backup: DbBackup, dump: &[u8], dump_name: &[u8], side_name: &[u8]) {
    let tmp = tempfile::tempdir().unwrap();
    let store = init_repo(&tmp.path().join("repo")).await;
    let (key, meta, side) = (backup.key.clone(), backup.meta.clone(), backup.side.clone());
    let mut w = writer(&store).await;
    let pending = w
        .backup_db(
            backup,
            &mut Cursor::new(dump),
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    assert_eq!(
        snapshots(&store).await,
        0,
        "nothing is written before commit"
    );
    assert_eq!(pending.stats().files_new, 2);
    let outcome = pending.commit(&mut w).await.unwrap();
    assert!(!outcome.incomplete);
    assert_eq!(snapshots(&store).await, 1);

    let mut r = reader(&store).await;
    let manifest = r.snapshot(&outcome.snapshot_id).await.unwrap();
    assert!(manifest.tags.iter().all(|t| !t.starts_with("stdin=")));
    let (checked_key, checked_meta) = db::check_manifest(&manifest).unwrap();
    assert_eq!((checked_key, checked_meta), (key, meta));

    let top = r.list_dir(&outcome.snapshot_id, b"/").await.unwrap();
    let files = db::check_top(DbEngine::parse(manifest_engine(&manifest)).unwrap(), &top).unwrap();
    assert_eq!(files.dump.size, dump.len() as u64);
    assert_eq!(files.side.size, side.len() as u64);
    assert_eq!(files.dump.mode, 0o600);
    assert_eq!(files.side.mode, 0o600);
    for (name, want) in [(dump_name, dump), (side_name, side.as_slice())] {
        let mut got = Vec::new();
        let path = [b"/".as_slice(), name].concat();
        r.dump_file(&outcome.snapshot_id, &path, &mut got)
            .await
            .unwrap();
        assert_eq!(got, want, "{}", String::from_utf8_lossy(name));
    }
}

fn manifest_engine(manifest: &pb::Snapshot) -> &str {
    manifest
        .source
        .as_ref()
        .and_then(|s| s.meta.iter().find(|m| m.key == "engine"))
        .map_or("", |m| m.value.as_str())
}

#[tokio::test]
async fn db_backup_roundtrip() {
    let dump = random_bytes((3 << 20) + 17, 1);
    check_roundtrip(
        pg_backup(b"CREATE ROLE app_owner;\n".to_vec()),
        &dump,
        b"database.dump",
        b"globals.sql",
    )
    .await;
    check_roundtrip(
        maria_backup(b"CREATE USER 'a'@'%';\nGRANT ALL ON shop.* TO 'a'@'%';\n".to_vec()),
        &dump,
        b"database.sql",
        b"grants.sql",
    )
    .await;
}

#[tokio::test]
async fn db_backup_failed_stream_writes_no_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let store = init_repo(&tmp.path().join("repo")).await;
    let data = random_bytes(3 << 20, 2);
    let mut w = writer(&store).await;

    let mut broken = FailingReader {
        data: Cursor::new(data.clone()),
        fail_after: 1 << 20,
        read: 0,
    };
    let err = w
        .backup_db(
            pg_backup(Vec::new()),
            &mut broken,
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)), "{err:?}");
    assert_eq!(snapshots(&store).await, 0);

    let options = BackupOptions {
        cancel: Arc::new(AtomicBool::new(true)),
        ..Default::default()
    };
    let err = w
        .backup_db(
            pg_backup(Vec::new()),
            &mut Cursor::new(&data),
            options,
            &|_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Interrupted), "{err:?}");
    assert_eq!(snapshots(&store).await, 0);

    let options = BackupOptions {
        deadline: Some(Deadline::starting_now(Duration::ZERO)),
        ..Default::default()
    };
    let err = w
        .backup_db(
            pg_backup(Vec::new()),
            &mut Cursor::new(&data),
            options,
            &|_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::DeadlineExceeded { .. }), "{err:?}");
    assert_eq!(snapshots(&store).await, 0);

    let pending = w
        .backup_db(
            pg_backup(Vec::new()),
            &mut Cursor::new(&data),
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    drop(pending);
    assert_eq!(
        snapshots(&store).await,
        0,
        "a dropped PendingDb writes nothing"
    );

    let options = BackupOptions {
        deadline: Some(Deadline::starting_now(Duration::from_millis(1500))),
        ..Default::default()
    };
    let pending = w
        .backup_db(
            pg_backup(Vec::new()),
            &mut Cursor::new(b"tiny".to_vec()),
            options,
            &|_| {},
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1700)).await;
    let err = pending.commit(&mut w).await.unwrap_err();
    assert!(matches!(err, Error::DeadlineExceeded { .. }), "{err:?}");
    assert_eq!(snapshots(&store).await, 0);
}

#[tokio::test]
async fn db_backup_too_many_chunks() {
    let tmp = tempfile::tempdir().unwrap();
    let store = init_repo(&tmp.path().join("repo")).await;
    // More than two max-size chunks always needs a third; two min-size chunks never do.
    let data = random_bytes(2 * CHUNK_MAX_SIZE as usize + (1 << 20), 3);
    let mut w = writer(&store).await;
    let err = w
        .backup_db_with_limit(
            pg_backup(Vec::new()),
            &mut Cursor::new(&data),
            BackupOptions::default(),
            &|_| {},
            2,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains(db::DUMP_TOO_LARGE), "{err}");
    assert_eq!(snapshots(&store).await, 0);

    let pending = w
        .backup_db_with_limit(
            pg_backup(Vec::new()),
            &mut Cursor::new(&data[..2 * CHUNK_MIN_SIZE as usize]),
            BackupOptions::default(),
            &|_| {},
            2,
        )
        .await
        .unwrap();
    pending.commit(&mut w).await.unwrap();
}

#[tokio::test]
async fn db_backup_refuses_bad_input_before_reading() {
    let tmp = tempfile::tempdir().unwrap();
    let store = init_repo(&tmp.path().join("repo")).await;
    let mut w = writer(&store).await;
    let mut never = FailingReader {
        data: Cursor::new(Vec::new()),
        fail_after: 0,
        read: 0,
    };
    let big = pg_backup(vec![0; MAX_DB_SMALL_FILE + 1]);
    let err = w
        .backup_db(big, &mut never, BackupOptions::default(), &|_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");

    let mut mismatch = pg_backup(Vec::new());
    mismatch.key = SourceKey::mysql(SERVER, "shop").unwrap();
    let err = w
        .backup_db(mismatch, &mut never, BackupOptions::default(), &|_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");

    let mut other_schema = maria_backup(Vec::new());
    other_schema.key = SourceKey::mysql(SERVER, "blog").unwrap();
    let err = w
        .backup_db(other_schema, &mut never, BackupOptions::default(), &|_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
    assert_eq!(snapshots(&store).await, 0);
}

fn good_manifest(key: &SourceKey, meta: &DbMeta) -> pb::Snapshot {
    let (dump, side) = match meta.engine {
        DbEngine::Postgres => ("/database.dump", "/globals.sql"),
        _ => ("/database.sql", "/grants.sql"),
    };
    pb::Snapshot {
        paths: vec![dump.as_bytes().to_vec(), side.as_bytes().to_vec()],
        source: source::encode(key, &meta.to_meta().unwrap()).unwrap(),
        ..Default::default()
    }
}

#[test]
fn db_manifest_hostile() {
    let pg_key = SourceKey::postgres(7, 16384).unwrap();
    let my_key = SourceKey::mysql(SERVER, "shop").unwrap();
    assert!(db::check_manifest(&good_manifest(&pg_key, &pg_meta())).is_ok());
    assert!(db::check_manifest(&good_manifest(&my_key, &maria_meta())).is_ok());

    let err = |snapshot: pb::Snapshot| db::check_manifest(&snapshot).unwrap_err();
    err(good_manifest(&pg_key, &maria_meta()));
    err(good_manifest(&my_key, &pg_meta()));
    err(good_manifest(
        &SourceKey::mysql(SERVER, "a").unwrap(),
        &DbMeta {
            database: "b".into(),
            ..maria_meta()
        },
    ));
    err(pb::Snapshot {
        source: None,
        ..good_manifest(&pg_key, &pg_meta())
    });
    err(pb::Snapshot {
        source: source::encode(&SourceKey::proxmox_ct("c", SERVER).unwrap(), &Meta::new()).unwrap(),
        ..good_manifest(&pg_key, &pg_meta())
    });
    for paths in [
        vec![],
        vec![b"/database.dump".to_vec()],
        vec![b"/globals.sql".to_vec(), b"/database.dump".to_vec()],
        vec![b"/database.sql".to_vec(), b"/grants.sql".to_vec()],
    ] {
        err(pb::Snapshot {
            paths,
            ..good_manifest(&pg_key, &pg_meta())
        });
    }
    let tamper = |edit: &dyn Fn(&mut Meta)| {
        let mut meta = pg_meta().to_meta().unwrap();
        edit(&mut meta);
        pb::Snapshot {
            source: source::encode(&pg_key, &meta).unwrap(),
            ..good_manifest(&pg_key, &pg_meta())
        }
    };
    err(tamper(&|m| {
        m.remove("db_layout");
    }));
    err(tamper(&|m| {
        m.insert("db_layout".into(), "2".into());
    }));
    err(tamper(&|m| {
        m.insert("db_layout".into(), "01".into());
    }));
}

fn node(name: &[u8], ty: pb::NodeType, size: u64) -> pb::Node {
    pb::Node {
        name: name.to_vec(),
        r#type: ty as i32,
        size,
        mode: 0o600,
        ..Default::default()
    }
}

fn engine() -> impl Strategy<Value = DbEngine> {
    prop::sample::select(DbEngine::ALL.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn db_top_hostile(
        engine in engine(),
        case in 0usize..10,
        small in 0u64..=MAX_DB_SMALL_FILE as u64,
        over in 1u64..1 << 40,
        dump_size in any::<u64>(),
    ) {
        let (dump, side) = (engine.dump_file(), engine.side_file());
        let other = DbEngine::ALL.into_iter().find(|e| e.side_file() != side).unwrap();
        let file = pb::NodeType::File;
        let good = vec![node(dump, file, dump_size), node(side, file, small)];
        let checked = db::check_top(engine, &good).unwrap();
        prop_assert_eq!(checked.dump.size, dump_size);
        prop_assert_eq!(checked.side.size, small);

        let bad: Vec<pb::Node> = match case {
            0 => [good.clone(), vec![node(b"extra", file, 0)]].concat(),
            1 => vec![node(dump, pb::NodeType::Dir, 0), node(side, file, small)],
            2 => vec![node(dump, file, 1), node(side, pb::NodeType::Symlink, 0)],
            3 => vec![node(dump, file, 1), node(dump, file, 2)],
            4 => vec![node(other.dump_file(), file, 1), node(other.side_file(), file, 1)],
            5 => vec![node(dump, file, 1), node(side, file, MAX_DB_SMALL_FILE as u64 + over)],
            6 => vec![node(dump, file, 1)],
            7 => vec![node(b"a", file, 1), node(b"b", file, 1)],
            8 => Vec::new(),
            _ => vec![node(side, file, 1), node(side, file, 1)],
        };
        prop_assert!(db::check_top(engine, &bad).is_err(), "case {}", case);
    }
}

fn word() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_.@-]{1,64}"
}

fn pg_strategy() -> impl Strategy<Value = DbMeta> {
    let head = (
        "\\PC{1,30}",
        "\\PC{0,10}",
        any::<u16>(),
        any::<bool>(),
        "\\PC{0,10}",
        any::<u64>(),
    );
    let create = (
        prop::option::of(word()),
        prop::option::of(word()),
        prop::option::of(word()),
        prop::option::of(prop::sample::select(vec!["libc", "icu", "builtin"])),
        prop::option::of(word()),
    );
    let tail = (
        prop::option::of(prop_oneof![
            Just(GlobalsMode::Full),
            Just(GlobalsMode::NoPasswords)
        ]),
        prop::option::of("\\PC{1,15}"),
        prop::option::of(prop::sample::select(vec![
            "none", "C", "T", "c", "CT", "Cc", "Tc", "CTc",
        ])),
        prop::sample::subsequence(
            vec![
                DbExtra::Acl,
                DbExtra::Settings,
                DbExtra::Comment,
                DbExtra::Connlimit,
            ],
            0..=4,
        ),
    );
    (head, create, tail).prop_map(|(h, c, t)| {
        let keys = [
            "encoding",
            "lc_collate",
            "lc_ctype",
            "locale_provider",
            "locale",
        ];
        let values = [c.0, c.1, c.2, c.3.map(str::to_owned), c.4];
        DbMeta {
            engine: DbEngine::Postgres,
            database: h.0,
            server_version: h.1,
            port: h.2,
            client_tool: if h.3 { "pg_dump".into() } else { String::new() },
            client_version: h.4,
            db_size: h.5,
            create: keys
                .iter()
                .zip(values)
                .filter_map(|(k, v)| v.map(|v| ((*k).to_owned(), v)))
                .collect(),
            globals: t.0,
            binlog: None,
            nontx: None,
            owner: t.1,
            public_privs: t.2.map(str::to_owned),
            db_extra: t.3,
        }
    })
}

fn mysql_strategy() -> impl Strategy<Value = DbMeta> {
    let head = (
        "\\PC{1,30}",
        "\\PC{0,10}",
        any::<u16>(),
        0usize..3,
        "\\PC{0,10}",
        any::<u64>(),
        any::<bool>(),
    );
    let create = (prop::option::of(word()), prop::option::of(word()));
    let binlog = prop::option::of(prop_oneof![
        Just(BinlogState::Off),
        Just(BinlogState::Unavailable),
        (
            "\\PC{1,30}",
            any::<u64>(),
            prop::option::of("\\PC{1,30}"),
            any::<bool>()
        )
            .prop_map(|(file, pos, gtid, in_dump)| BinlogState::On {
                gtid_in_dump: in_dump && gtid.is_some(),
                file,
                pos,
                gtid,
            }),
    ]);
    let nontx = prop::option::of(
        (
            prop::sample::select(vec![NonTxMode::Warn, NonTxMode::Lock, NonTxMode::Fail]),
            any::<u32>(),
            prop::collection::vec("[A-Za-z0-9_ ()]{1,20}", 0..6),
        )
            .prop_map(|(mode, total, tables)| NonTx {
                mode,
                total: total.max(tables.len() as u32),
                tables,
            }),
    );
    (head, create, binlog, nontx).prop_map(|(h, c, binlog, nontx)| {
        let engine = if h.6 {
            DbEngine::Mariadb
        } else {
            DbEngine::Mysql
        };
        let tools = ["mysqldump", "mariadb-dump", ""];
        let tool = match (engine, h.3) {
            (DbEngine::Mysql, 0 | 1) => "mysqldump",
            (DbEngine::Mariadb, 0) => "mariadb-dump",
            (DbEngine::Mariadb, 1) => "mysqldump",
            _ => tools[2],
        };
        DbMeta {
            engine,
            database: h.0,
            server_version: h.1,
            port: h.2,
            client_tool: tool.to_owned(),
            client_version: h.4,
            db_size: h.5,
            create: [("charset", c.0), ("collation", c.1)]
                .into_iter()
                .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v)))
                .collect(),
            globals: None,
            binlog,
            nontx,
            owner: None,
            public_privs: None,
            db_extra: Vec::new(),
        }
    })
}

fn any_meta() -> impl Strategy<Value = DbMeta> {
    prop_oneof![pg_strategy(), mysql_strategy()]
}

const KEYS: [&str; 30] = [
    "binlog",
    "binlog_file",
    "binlog_gtid",
    "binlog_gtid_in_dump",
    "binlog_pos",
    "charset",
    "client_tool",
    "client_version",
    "collation",
    "database",
    "db_extra",
    "db_layout",
    "db_size",
    "encoding",
    "engine",
    "globals",
    "lc_collate",
    "lc_ctype",
    "locale",
    "locale_provider",
    "nontx",
    "nontx_tables",
    "nontx_total",
    "owner",
    "port",
    "public_privs",
    "server_version",
    "binlog_x",
    "nontx_x",
    "other",
];

const VALUES: [&str; 22] = [
    "",
    "1",
    "0",
    "01",
    "007",
    "+5",
    "on",
    "off",
    "unavailable",
    "warn",
    "lock",
    "fail",
    "full",
    "no_passwords",
    "pg_dump",
    "postgres",
    "mariadb",
    "mysql",
    "UTF8",
    "none",
    "CTc",
    "acl,acl",
];

fn junk_value() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(VALUES.to_vec()).prop_map(str::to_owned),
        Just("18446744073709551616".to_owned()),
        Just("4294967296".to_owned()),
        Just("65536".to_owned()),
        "\\PC{0,64}",
    ]
}

fn check_parsed(meta: &Meta) -> std::result::Result<(), TestCaseError> {
    if let Ok(parsed) = DbMeta::from_meta(meta) {
        prop_assert_eq!(&parsed.to_meta().unwrap(), meta);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn db_meta_roundtrip(meta in any_meta()) {
        let key = SourceKey::postgres(1, 1).unwrap();
        let encoded = meta.to_meta().unwrap();
        prop_assert!(source::encode(&key, &encoded).is_ok());
        prop_assert!(encoded.len() <= source::MAX_META_ENTRIES);
        prop_assert_eq!(DbMeta::from_meta(&encoded).unwrap(), meta.clone());
    }

    #[test]
    fn db_meta_any_meta(
        entries in prop::collection::btree_map(
            prop_oneof![
                prop::sample::select(KEYS.to_vec()).prop_map(str::to_owned),
                "[a-z0-9_]{1,64}",
            ],
            junk_value(),
            0..14,
        ),
        layout in any::<bool>(),
    ) {
        let mut meta: Meta = entries;
        if layout {
            meta.insert("db_layout".into(), "1".into());
        }
        check_parsed(&meta)?;
    }

    #[test]
    fn db_meta_mutated(
        base in any_meta(),
        key in prop::sample::select(KEYS.to_vec()),
        value in junk_value(),
        remove in any::<bool>(),
    ) {
        let mut meta = base.to_meta().unwrap();
        if remove {
            meta.remove(key);
        } else {
            meta.insert(key.to_owned(), value);
        }
        check_parsed(&meta)?;
    }
}

#[test]
fn db_meta_per_engine_rules() {
    let mut meta = pg_meta();
    meta.binlog = Some(BinlogState::Off);
    assert!(meta.to_meta().is_err());
    let mut meta = maria_meta();
    meta.owner = Some("x".into());
    assert!(meta.to_meta().is_err());
    let mut meta = maria_meta();
    meta.client_tool = "pg_dump".into();
    assert!(meta.to_meta().is_err());
    let mut meta = pg_meta();
    meta.public_privs = Some("TC".into());
    assert!(meta.to_meta().is_err());
    let mut meta = pg_meta();
    meta.db_extra = vec![DbExtra::Comment, DbExtra::Acl];
    assert!(meta.to_meta().is_err());
    let mut meta = pg_meta();
    meta.create.insert("charset".into(), "utf8".into());
    assert!(meta.to_meta().is_err());
    let mut meta = pg_meta();
    meta.create.insert("locale".into(), "a b".into());
    assert!(meta.to_meta().is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn db_backup_roundtrip_generated(
        dump_len in prop_oneof![
            Just(0usize),
            Just(1usize),
            1usize..200_000,
            (1usize << 20)..(3usize << 20),
        ],
        side_len in 0usize..64 << 10,
        seed in any::<u8>(),
        pg in any::<bool>(),
    ) {
        let dump = random_bytes(dump_len, seed);
        let side = random_bytes(side_len, seed.wrapping_add(1));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            if pg {
                check_roundtrip(pg_backup(side), &dump, b"database.dump", b"globals.sql").await;
            } else {
                check_roundtrip(maria_backup(side), &dump, b"database.sql", b"grants.sql").await;
            }
        });
    }
}
