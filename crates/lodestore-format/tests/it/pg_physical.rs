//! Physical PostgreSQL backups: strict names, headers and text files, and
//! what hostile bytes from a bucket do to them.

use lodestore_format::pb;
use lodestore_format::pg_physical::{
    BACKUP_LABEL, BaseTop, MAX_BATCH_BYTES, MAX_BATCH_FILES, PgdataEntry, check_base_top,
    check_tablespaces, check_wal_batch, check_wal_batch_root, find_backup_label, pgdata_entry,
    wal_content_digest,
};
use lodestore_format::pg_physical::{
    BackupFile, BackupLabel, HistoryEntry, MAX_HISTORY_ENTRIES, MAX_LABEL_SIZE, parse_backup_file,
    parse_backup_label, parse_history, parse_pg_time, parse_tablespace_map, render_tablespace_map,
};
use lodestore_format::pg_physical::{
    HeaderMismatch, LongPageHeader, Lsn, WalName, XLP_LONG_HEADER, backup_file_name,
    check_segment_header, end_segment, parse_long_page_header, parse_wal_name, seg_start, segno_of,
    valid_seg_size, walfile_name,
};
use proptest::prelude::*;

const MIB16: u64 = 16 << 20;
const SYSID: u64 = 7_720_423_136_024_961_062;

const SPIKE_HEADER: [u8; 40] = [
    0x13, 0xd1, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x26, 0xa0, 0x79, 0x0a, 0xf0, 0x73, 0x24, 0x6b,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x00,
];

fn seg_sizes() -> impl Strategy<Value = u64> {
    (20u32..=30).prop_map(|shift| 1u64 << shift)
}

fn render_header(h: &LongPageHeader) -> Vec<u8> {
    let mut out = vec![0x13, 0xd1];
    out.extend(h.info.to_le_bytes());
    out.extend(h.tli.to_le_bytes());
    out.extend(h.pageaddr.to_le_bytes());
    out.extend([0u8; 8]);
    out.extend(h.sysid.to_le_bytes());
    out.extend(h.seg_size.to_le_bytes());
    out.extend(h.xlog_blcksz.to_le_bytes());
    out
}

#[test]
fn segment_names_parse_and_render_back() {
    let name = parse_wal_name(b"00000001000000000000000D", MIB16);
    assert_eq!(name, Some(WalName::Segment { tli: 1, segno: 13 }));
    assert_eq!(
        name.map(|n| n.file_name(MIB16)).as_deref(),
        Some("00000001000000000000000D")
    );
    assert_eq!(
        parse_wal_name(b"00000001000000000000000D.partial", MIB16),
        Some(WalName::Partial { tli: 1, segno: 13 })
    );
    assert_eq!(
        parse_wal_name(b"00000001000000000000000D.00000028.backup", MIB16),
        Some(WalName::Backup {
            tli: 1,
            segno: 13,
            offset: 0x28
        })
    );
    assert_eq!(
        parse_wal_name(b"00000002.history", MIB16),
        Some(WalName::History { tli: 2 })
    );
}

#[test]
fn names_that_are_not_the_archive_spelling_are_refused() {
    for name in [
        &b"00000001000000000000000d"[..],
        b"0000000100000000000000D",
        b"00000001000000000000000D0",
        b"00000000000000000000000D",
        b"00000001000000000000000D.partial.partial",
        b"00000001000000000000000D.partial2",
        b"00000001000000000000000D.PARTIAL",
        b"00000000.history",
        b"0000002.history",
        b"00000002.History",
        b"00000001000000000000000D.0000028.backup",
        b"00000001000000000000000D.00000028.Backup",
        b"00000001000000000000000D.01000000.backup",
        b"00000001000000000000000D.+0000028.backup",
        b"+0000001000000000000000D",
        b"",
    ] {
        assert_eq!(
            parse_wal_name(name, MIB16),
            None,
            "{:?}",
            String::from_utf8_lossy(name)
        );
    }
    assert!(parse_wal_name(b"00000001000000000000000D", 3 << 20).is_none());
    assert!(parse_wal_name(b"00000001000000000000000D", 0).is_none());
}

#[test]
fn the_segment_part_stays_below_what_one_xlogid_holds() {
    assert!(parse_wal_name(b"0000000100000000000000FF", MIB16).is_some());
    assert!(parse_wal_name(b"000000010000000000000100", MIB16).is_none());
    assert!(parse_wal_name(b"000000010000000000000100", 1 << 20).is_some());
    assert!(parse_wal_name(b"000000010000000000001000", 1 << 20).is_none());
    assert!(parse_wal_name(b"000000010000000000000004", 1 << 30).is_none());
    assert!(parse_wal_name(b"0000000100000000FFFFFFFF", 1 << 20).is_none());
    assert_eq!(
        parse_wal_name(b"00000001FFFFFFFF00000FFF", 1 << 20),
        Some(WalName::Segment {
            tli: 1,
            segno: 0xFFFF_FFFF * 4096 + 0xFFF
        })
    );
}

#[test]
fn lsn_text_is_one_spelling() {
    assert_eq!(Lsn::parse("0/D012838"), Some(Lsn(0xD01_2838)));
    assert_eq!(Lsn(0xD01_2838).to_string(), "0/D012838");
    assert_eq!(Lsn::parse("1/0"), Some(Lsn(1 << 32)));
    assert_eq!(Lsn::parse("FFFFFFFF/FFFFFFFF"), Some(Lsn(u64::MAX)));
    for text in [
        "0/d012838",
        "0/D0128380F",
        "000000000/1",
        "",
        "/",
        "0/",
        "/0",
        "0",
        "0/00",
        "00/1",
        "0/1/2",
        "+1/1",
        "0x1/1",
        " 0/1",
        "0/1 ",
    ] {
        assert_eq!(Lsn::parse(text), None, "{text:?}");
    }
}

#[test]
fn the_end_segment_of_a_backup_is_the_one_before_the_stop_byte() {
    assert_eq!(end_segment(Lsn(0x0D01_2838), MIB16), Some(13));
    assert_eq!(end_segment(Lsn(0x0E00_0000), MIB16), Some(13));
    assert_eq!(end_segment(Lsn(0x0E00_0001), MIB16), Some(14));
    assert_eq!(end_segment(Lsn(0), MIB16), None);
    assert_eq!(end_segment(Lsn(1), MIB16), Some(0));
    assert_eq!(end_segment(Lsn(5), 3), None);
}

#[test]
fn segment_arithmetic_stays_inside_u64() {
    assert_eq!(segno_of(Lsn(0x0E00_0000), MIB16), 14);
    assert_eq!(seg_start(14, MIB16), Some(Lsn(0x0E00_0000)));
    assert_eq!(seg_start(u64::MAX, MIB16), None);
    assert_eq!(segno_of(Lsn(7), 0), 0);
    assert_eq!(walfile_name(1, 13, MIB16), "00000001000000000000000D");
    assert_eq!(
        backup_file_name(1, Lsn(0x0D00_0028), MIB16),
        "00000001000000000000000D.00000028.backup"
    );
}

#[test]
fn the_header_of_the_spike_segment_parses() {
    let h = parse_long_page_header(&SPIKE_HEADER).expect("40 bytes parse");
    assert_eq!(
        h,
        LongPageHeader {
            info: 2,
            tli: 1,
            pageaddr: 0x0100_0000,
            sysid: SYSID,
            seg_size: 0x0100_0000,
            xlog_blcksz: 0x2000,
        }
    );
    let name = WalName::Segment { tli: 1, segno: 1 };
    assert_eq!(check_segment_header(&h, &name, SYSID, MIB16), Ok(()));
    assert_eq!(parse_long_page_header(&SPIKE_HEADER[..39]), None);
    assert_eq!(parse_long_page_header(&[]), None);
}

#[test]
fn a_header_that_does_not_belong_to_its_name_is_named_by_what_differs() {
    let h = parse_long_page_header(&SPIKE_HEADER).expect("header");
    let seg1 = WalName::Segment { tli: 1, segno: 1 };
    assert_eq!(
        check_segment_header(&h, &seg1, SYSID ^ 1, MIB16),
        Err(HeaderMismatch::Sysid)
    );
    assert_eq!(
        check_segment_header(&h, &WalName::Segment { tli: 1, segno: 2 }, SYSID, MIB16),
        Err(HeaderMismatch::PageAddr)
    );
    assert_eq!(
        check_segment_header(&h, &seg1, SYSID, 32 << 20),
        Err(HeaderMismatch::PageAddr)
    );
    let mut other = h;
    other.seg_size = 32 << 20;
    assert_eq!(
        check_segment_header(&other, &seg1, SYSID, MIB16),
        Err(HeaderMismatch::SegSize)
    );
    other = LongPageHeader { tli: 2, ..h };
    assert_eq!(
        check_segment_header(&other, &seg1, SYSID, MIB16),
        Err(HeaderMismatch::Tli)
    );
    other = LongPageHeader { tli: 0, ..h };
    assert_eq!(
        check_segment_header(&other, &seg1, SYSID, MIB16),
        Err(HeaderMismatch::Tli)
    );
    other = LongPageHeader { info: 0, ..h };
    assert_eq!(
        check_segment_header(&other, &seg1, SYSID, MIB16),
        Err(HeaderMismatch::NotLong)
    );
    assert_eq!(
        check_segment_header(&h, &WalName::History { tli: 1 }, SYSID, MIB16),
        Err(HeaderMismatch::NotSegment)
    );
    assert_eq!(
        check_segment_header(&h, &WalName::Partial { tli: 1, segno: 1 }, SYSID, MIB16),
        Ok(())
    );
}

#[test]
fn the_first_segment_of_a_timeline_may_start_with_its_parents_page() {
    let h = parse_long_page_header(&SPIKE_HEADER).expect("header");
    let child = WalName::Segment { tli: 2, segno: 1 };
    assert_eq!(check_segment_header(&h, &child, SYSID, MIB16), Ok(()));
}

proptest! {
    #[test]
    fn a_name_renders_to_the_bytes_that_parse_back(
        tli in 1u32..=u32::MAX,
        seg_size in seg_sizes(),
        index in any::<u64>(),
        offset in any::<u32>(),
        kind in 0u8..4,
    ) {
        prop_assert!(valid_seg_size(seg_size));
        let segno = index % (0x1_0000_0000u64 / seg_size * 0x1_0000_0000);
        let offset = u32::try_from(u64::from(offset) % seg_size).expect("below 1 GiB");
        let name = match kind {
            0 => WalName::Segment { tli, segno },
            1 => WalName::Partial { tli, segno },
            2 => WalName::History { tli },
            _ => WalName::Backup { tli, segno, offset },
        };
        let text = name.file_name(seg_size);
        prop_assert_eq!(parse_wal_name(text.as_bytes(), seg_size), Some(name));
        prop_assert_eq!(name.tli(), tli);
    }

    #[test]
    fn any_bytes_parse_to_a_name_that_renders_back_or_to_nothing(
        bytes in proptest::collection::vec(any::<u8>(), 0..48),
        seg_size in seg_sizes(),
    ) {
        if let Some(name) = parse_wal_name(&bytes, seg_size) {
            let text = name.file_name(seg_size);
            prop_assert_eq!(text.as_bytes(), &bytes[..]);
        }
    }

    #[test]
    fn a_mutated_name_never_parses_to_the_same_name_unless_it_is_the_same_bytes(
        tli in 1u32..=u32::MAX,
        segno in 0u64..4096,
        at in 0usize..24,
        with in any::<u8>(),
    ) {
        let name = WalName::Segment { tli, segno };
        let mut bytes = name.file_name(MIB16).into_bytes();
        let before = bytes[at];
        bytes[at] = with;
        let parsed = parse_wal_name(&bytes, MIB16);
        if with == before {
            prop_assert_eq!(parsed, Some(name));
        } else {
            prop_assert_ne!(parsed, Some(name));
        }
    }

    #[test]
    fn the_end_segment_is_the_segment_of_the_last_byte(
        stop in 1u64..=u64::MAX,
        seg_size in seg_sizes(),
    ) {
        let end = end_segment(Lsn(stop), seg_size).expect("valid size, nonzero stop");
        let start = seg_start(end, seg_size).expect("fits").0;
        prop_assert!(start < stop);
        prop_assert!(stop - 1 - start < seg_size);
    }

    #[test]
    fn a_header_renders_to_the_bytes_that_parse_back(
        info in any::<u16>(),
        tli in any::<u32>(),
        pageaddr in any::<u64>(),
        sysid in any::<u64>(),
        seg_size in any::<u32>(),
        blcksz in any::<u32>(),
        tail in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let h = LongPageHeader { info, tli, pageaddr, sysid, seg_size, xlog_blcksz: blcksz };
        let mut bytes = render_header(&h);
        bytes.extend(tail);
        prop_assert_eq!(parse_long_page_header(&bytes), Some(h));
        prop_assert!(h.info & XLP_LONG_HEADER == info & XLP_LONG_HEADER);
    }

    #[test]
    fn a_header_check_accepts_only_what_agrees_with_the_name(
        tli in 1u32..1000,
        segno in 0u64..100_000,
        sysid in any::<u64>(),
        flip in 0u8..5,
    ) {
        let name = WalName::Segment { tli, segno };
        let addr = seg_start(segno, MIB16).expect("small").0;
        let mut h = LongPageHeader {
            info: XLP_LONG_HEADER,
            tli,
            pageaddr: addr,
            sysid,
            seg_size: u32::try_from(MIB16).expect("16 MiB"),
            xlog_blcksz: 8192,
        };
        prop_assert_eq!(check_segment_header(&h, &name, sysid, MIB16), Ok(()));
        let expect = match flip {
            0 => { h.info = 0; HeaderMismatch::NotLong }
            1 => { h.tli = tli + 1; HeaderMismatch::Tli }
            2 => { h.pageaddr = addr + MIB16; HeaderMismatch::PageAddr }
            3 => { h.seg_size <<= 1; HeaderMismatch::SegSize }
            _ => { h.sysid = sysid.wrapping_add(1); HeaderMismatch::Sysid }
        };
        prop_assert_eq!(check_segment_header(&h, &name, sysid, MIB16), Err(expect));
    }
}

const SPIKE_LABEL: &str = "START WAL LOCATION: 0/13000028 (file 000000010000000000000013)\n\
CHECKPOINT LOCATION: 0/13000080\n\
BACKUP METHOD: streamed\n\
BACKUP FROM: primary\n\
START TIME: 2026-12-17 23:40:05 UTC\n\
LABEL: lodestore-spike\n\
START TIMELINE: 1\n";

const SPIKE_BACKUP: &str = "START WAL LOCATION: 0/D000028 (file 00000001000000000000000D)\n\
STOP WAL LOCATION: 0/D012838 (file 00000001000000000000000D)\n\
CHECKPOINT LOCATION: 0/D000080\n\
BACKUP METHOD: streamed\n\
BACKUP FROM: primary\n\
START TIME: 2026-12-17 23:38:20 UTC\n\
LABEL: lodestore-spike\n\
START TIMELINE: 1\n\
STOP TIME: 2026-12-17 23:38:28 UTC\n\
STOP TIMELINE: 1\n";

fn label(text: &str) -> Result<BackupLabel, lodestore_format::Error> {
    parse_backup_label(text.as_bytes(), Some(MIB16))
}

#[test]
fn the_label_of_the_spike_parses() {
    let parsed = label(SPIKE_LABEL).expect("the spike label");
    assert_eq!(
        parsed,
        BackupLabel {
            start_lsn: Lsn(0x1300_0028),
            start_file: "000000010000000000000013".to_owned(),
            start_tli: 1,
            checkpoint_lsn: Lsn(0x1300_0080),
            method: "streamed".to_owned(),
            from_primary: true,
            start_time_ms: Some(1_797_550_805_000),
            label: "lodestore-spike".to_owned(),
        }
    );
    assert_eq!(
        parse_backup_label(SPIKE_LABEL.as_bytes(), None).ok(),
        Some(parsed)
    );
}

#[test]
fn the_backup_file_of_the_spike_parses() {
    let parsed = parse_backup_file(SPIKE_BACKUP.as_bytes(), Some(MIB16)).expect("the spike file");
    let BackupFile {
        label,
        stop_lsn,
        stop_file,
        stop_tli,
        stop_time_ms,
    } = parsed;
    assert_eq!(label.start_lsn, Lsn(0xD00_0028));
    assert_eq!(stop_lsn, Lsn(0xD01_2838));
    assert_eq!(stop_file, "00000001000000000000000D");
    assert_eq!(stop_tli, 1);
    assert_eq!(stop_time_ms, Some(1_797_550_708_000));
    assert!(parse_backup_file(SPIKE_BACKUP.as_bytes(), None).is_ok());
}

#[test]
fn a_label_that_is_not_a_plain_primary_label_is_refused() {
    let with = |from: &str, to: &str| SPIKE_LABEL.replace(from, to);
    let cases = [
        with("BACKUP FROM: primary", "BACKUP FROM: standby"),
        with("BACKUP METHOD: streamed", "BACKUP METHOD: pg_start_backup"),
        format!("{SPIKE_LABEL}INCREMENTAL FROM LSN: 0/1000000\nINCREMENTAL FROM TLI: 1\n"),
        format!("{SPIKE_LABEL}EXTRA: 1\n"),
        format!("{SPIKE_LABEL}LABEL: again\n"),
        format!("{SPIKE_LABEL}STOP TIMELINE: 1\n"),
        with("START TIMELINE: 1", "START TIMELINE: 0"),
        with("START TIMELINE: 1", "START TIMELINE: 01"),
        with(
            "(file 000000010000000000000013)",
            "(file 000000010000000000000014)",
        ),
        with(
            "(file 000000010000000000000013)",
            "(file 000000020000000000000013)",
        ),
        with(
            "(file 000000010000000000000013)",
            "(file 00000001000000000000001)",
        ),
        with("0/13000028", "0/13000028 "),
        with("CHECKPOINT LOCATION: 0/13000080\n", ""),
        with("LABEL: lodestore-spike\n", ""),
        SPIKE_LABEL.trim_end().to_owned(),
        SPIKE_LABEL.replace('\n', "\r\n"),
        String::new(),
        "\n".to_owned(),
    ];
    for text in cases {
        assert!(label(&text).is_err(), "{text:?}");
    }
    assert!(parse_backup_label(&[0xff, 0xfe], None).is_err());
    assert!(parse_backup_label(&vec![b'a'; MAX_LABEL_SIZE + 1], None).is_err());
    assert!(parse_backup_label(SPIKE_LABEL.as_bytes(), Some(3)).is_err());
}

#[test]
fn a_backup_file_that_ends_before_it_starts_or_misses_its_end_is_refused() {
    let with = |from: &str, to: &str| SPIKE_BACKUP.replace(from, to);
    let cases = [
        with(
            "STOP WAL LOCATION: 0/D012838",
            "STOP WAL LOCATION: 0/D000027",
        ),
        with("STOP TIMELINE: 1\n", ""),
        with("STOP TIME: 2026-12-17 23:38:28 UTC\n", ""),
        with(
            "STOP WAL LOCATION: 0/D012838 (file 00000001000000000000000D)\n",
            "",
        ),
        with(
            "(file 00000001000000000000000D)\nCHECK",
            "(file 00000001000000000000000E)\nCHECK",
        ),
        with("STOP TIMELINE: 1", "STOP TIMELINE: x"),
    ];
    for text in cases {
        assert!(
            parse_backup_file(text.as_bytes(), Some(MIB16)).is_err(),
            "{text:?}"
        );
    }
    assert!(parse_backup_file(SPIKE_LABEL.as_bytes(), Some(MIB16)).is_err());
    assert!(parse_backup_label(SPIKE_BACKUP.as_bytes(), Some(MIB16)).is_err());
}

#[test]
fn a_stop_exactly_on_a_segment_boundary_names_the_next_segment_in_the_file() {
    let text = SPIKE_BACKUP.replace(
        "STOP WAL LOCATION: 0/D012838 (file 00000001000000000000000D)",
        "STOP WAL LOCATION: 0/E000000 (file 00000001000000000000000E)",
    );
    let parsed = parse_backup_file(text.as_bytes(), Some(MIB16)).expect("PostgreSQL's own text");
    assert_eq!(parsed.stop_file, "00000001000000000000000E");
    assert_eq!(end_segment(parsed.stop_lsn, MIB16), Some(13));
}

#[test]
fn the_time_of_a_label_is_exact_for_utc_gmt_and_offsets_and_unknown_otherwise() {
    assert_eq!(parse_pg_time("1970-01-01 00:00:00 UTC"), Some(0));
    assert_eq!(
        parse_pg_time("2026-12-17 23:40:05 UTC"),
        Some(1_797_550_805_000)
    );
    assert_eq!(
        parse_pg_time("2026-12-17 23:40:05 GMT"),
        Some(1_797_550_805_000)
    );
    assert_eq!(
        parse_pg_time("2026-12-18 02:40:05 +03"),
        Some(1_797_550_805_000)
    );
    assert_eq!(
        parse_pg_time("2026-12-17 18:10:05 -0530"),
        Some(1_797_550_805_000)
    );
    assert_eq!(
        parse_pg_time("2026-12-17 23:40:05.123456 UTC"),
        Some(1_797_550_805_123)
    );
    assert_eq!(
        parse_pg_time("2026-12-17 23:40:05.5 UTC"),
        Some(1_797_550_805_500)
    );
    assert_eq!(
        parse_pg_time("2024-02-29 12:00:00 UTC"),
        Some(1_709_208_000_000)
    );
    for text in [
        "2026-12-17 23:40:05 CET",
        "2026-12-17 23:40:05",
        "2026-12-17 23:40:05 UTC ",
        "2026-02-29 12:00:00 UTC",
        "2026-13-01 12:00:00 UTC",
        "2026-12-17 24:00:00 UTC",
        "2026-12-17 23:40:05.1234567 UTC",
        "2026-12-17 23:40:05. UTC",
        "2026-12-17 23:40:05 +3",
        "2026-12-17 23:40:05 +24",
        "2026-12-17 23:40:05 +0560",
        "26-12-17 23:40:05 UTC",
        "0000-12-17 23:40:05 UTC",
        "",
    ] {
        assert_eq!(parse_pg_time(text), None, "{text:?}");
    }
    let named = SPIKE_LABEL.replace("23:40:05 UTC", "23:40:05 CET");
    assert_eq!(label(&named).expect("parses").start_time_ms, None);
}

#[test]
fn a_history_file_lists_the_parents_of_its_timeline() {
    let parsed = parse_history(b"1\t0/14005210\tbefore 2026-12-17 23:40:08.35983+00\n", 2)
        .expect("the spike history");
    assert_eq!(
        parsed,
        vec![HistoryEntry {
            parent_tli: 1,
            switch_lsn: Lsn(0x1400_5210),
            reason: "before 2026-12-17 23:40:08.35983+00".to_owned(),
        }]
    );
    let text = "# comment\n\n1\t0/1000000\tno recovery target specified\n  \n2\t0/2000000\t\n";
    let parsed = parse_history(text.as_bytes(), 3).expect("comments and blanks");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[1].reason, "");
}

#[test]
fn a_history_file_that_breaks_the_order_of_timelines_is_refused() {
    let cases: [(&str, u32); 12] = [
        ("2\t0/1000000\tx\n", 2),
        ("3\t0/1000000\tx\n", 2),
        ("2\t0/1000000\tx\n1\t0/2000000\tx\n", 3),
        ("1\t0/1000000\tx\n1\t0/2000000\tx\n", 3),
        ("1\t0/2000000\tx\n2\t0/1000000\tx\n", 3),
        ("0\t0/1000000\tx\n", 2),
        ("1\t0/1000000x\tx\n", 2),
        ("1 0/1000000 x\n", 2),
        ("1\n", 2),
        (" 1\t0/1000000\tx\n", 2),
        ("", 2),
        ("# nothing\n\n", 2),
    ];
    for (text, tli) in cases {
        assert!(parse_history(text.as_bytes(), tli).is_err(), "{text:?}");
    }
    assert!(parse_history(&[0xff], 2).is_err());
    assert!(parse_history(&vec![b'#'; (1 << 20) + 1], 2).is_err());
    assert!(parse_history(b"1\t0/1000000\tx\n", 0).is_err());
}

#[test]
fn a_history_file_has_at_most_1024_lines_of_data() {
    let lines = |n: u32| -> String { (1..=n).map(|i| format!("{i}\t0/{i:X}\tr\n")).collect() };
    let at_limit = lines(MAX_HISTORY_ENTRIES as u32);
    assert_eq!(
        parse_history(at_limit.as_bytes(), 5000)
            .map(|v| v.len())
            .ok(),
        Some(MAX_HISTORY_ENTRIES)
    );
    let over = lines(MAX_HISTORY_ENTRIES as u32 + 1);
    assert!(parse_history(over.as_bytes(), 5000).is_err());
    let padded = format!("{at_limit}{}", "# c\n".repeat(4000));
    assert!(parse_history(padded.as_bytes(), 5000).is_ok());
}

#[test]
fn a_tablespace_map_reads_like_postgresql_reads_it() {
    assert_eq!(
        parse_tablespace_map(b"16392 /tsdir/ts1\n").ok(),
        Some(vec![(16392, b"/tsdir/ts1".to_vec())])
    );
    assert_eq!(
        parse_tablespace_map(b"16392 /a b\\\nc\\\\d\n16393  /lead\n").ok(),
        Some(vec![
            (16392, b"/a b\nc\\d".to_vec()),
            (16393, b" /lead".to_vec()),
        ])
    );
    assert_eq!(parse_tablespace_map(b"").ok(), Some(Vec::new()));
    for text in [
        &b"16392 /x"[..],
        b"16392 /x\\",
        b"16392\n",
        b"16392 \n",
        b"0 /x\n",
        b"016392 /x\n",
        b"+1 /x\n",
        b"4294967296 /x\n",
        b"1 /x\n1 /y\n",
        b"\n1 /x\n",
        b"1 /x\r\n",
        b"1 /x\0\n",
        b"a /x\n",
        b" /x\n",
    ] {
        assert!(
            parse_tablespace_map(text).is_err(),
            "{:?}",
            String::from_utf8_lossy(text)
        );
    }
    let long = format!("1 /{}\n", "a".repeat(1100));
    assert!(parse_tablespace_map(long.as_bytes()).is_err());
    assert!(parse_tablespace_map(&vec![b'a'; (1 << 20) + 1]).is_err());
}

fn path_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop_oneof![Just(b'\n'), Just(b'\r'), Just(b'\\'), Just(b' '), 1u8..=255,],
        1..200,
    )
}

proptest! {
    #[test]
    fn a_tablespace_map_renders_to_what_parses_back(
        entries in proptest::collection::btree_map(1u32..=u32::MAX, path_bytes(), 0..8)
    ) {
        let entries: Vec<(u32, Vec<u8>)> = entries.into_iter().collect();
        let text = render_tablespace_map(&entries);
        prop_assert_eq!(parse_tablespace_map(&text).ok(), Some(entries));
    }

    #[test]
    fn any_bytes_are_a_tablespace_map_that_renders_back_or_nothing(
        bytes in proptest::collection::vec(prop_oneof![Just(b'\n'), Just(b'\\'), Just(b' '), Just(b'1'), any::<u8>()], 0..80)
    ) {
        if let Ok(entries) = parse_tablespace_map(&bytes) {
            let again = render_tablespace_map(&entries);
            prop_assert_eq!(parse_tablespace_map(&again).ok(), Some(entries));
        }
    }

    #[test]
    fn a_rendered_label_and_backup_file_parse_to_their_fields(
        tli in 1u32..1000,
        seg_shift in 20u32..=30,
        start_segno in 0u64..100_000,
        start_in in 0u64..(1 << 20),
        length in 0u64..(1 << 28),
        text in "[a-z0-9 :_-]{0,30}",
        hours in 0u32..24,
    ) {
        let seg_size = 1u64 << seg_shift;
        let start = Lsn(start_segno * seg_size + start_in);
        let stop = Lsn(start.0 + length);
        let checkpoint = Lsn(start.0.saturating_sub(7));
        let start_file = walfile_name(tli, segno_of(start, seg_size), seg_size);
        let stop_file = walfile_name(tli, segno_of(stop, seg_size), seg_size);
        let time = format!("2026-12-17 {hours:02}:40:05 UTC");
        let head = format!("START WAL LOCATION: {start} (file {start_file})\n");
        let tail = format!(
            "CHECKPOINT LOCATION: {checkpoint}\nBACKUP METHOD: streamed\nBACKUP FROM: primary\nSTART TIME: {time}\nLABEL: {text}\nSTART TIMELINE: {tli}\n"
        );
        let parsed = parse_backup_label(format!("{head}{tail}").as_bytes(), Some(seg_size))
            .expect("a rendered label");
        prop_assert_eq!(parsed.start_lsn, start);
        prop_assert_eq!(&parsed.start_file, &start_file);
        prop_assert_eq!(parsed.start_tli, tli);
        prop_assert_eq!(parsed.checkpoint_lsn, checkpoint);
        prop_assert_eq!(&parsed.label, &text);
        prop_assert_eq!(parsed.start_time_ms, parse_pg_time(&time));
        let file = format!(
            "{head}STOP WAL LOCATION: {stop} (file {stop_file})\n{tail}STOP TIME: {time}\nSTOP TIMELINE: {tli}\n"
        );
        let parsed = parse_backup_file(file.as_bytes(), Some(seg_size)).expect("a rendered file");
        prop_assert_eq!(parsed.stop_lsn, stop);
        prop_assert_eq!(&parsed.stop_file, &stop_file);
        prop_assert_eq!(parsed.stop_tli, tli);
        prop_assert_eq!(parsed.label.start_lsn, start);
        // One byte off in the position is a different file name or a refusal.
        let moved = file.replacen(&format!("{stop} (file"), &format!("{} (file", Lsn(stop.0 + seg_size)), 1);
        prop_assert!(parse_backup_file(moved.as_bytes(), Some(seg_size)).is_err());
    }

    #[test]
    fn a_rendered_history_parses_to_its_lines(
        tli in 2u32..2000,
        parents in proptest::collection::btree_set(1u32..1000, 1..20),
        gaps in proptest::collection::vec(0u64..1_000_000, 20),
        reason in "[ -~]{0,40}",
    ) {
        let parents: Vec<u32> = parents.into_iter().filter(|p| *p < tli).collect();
        prop_assume!(!parents.is_empty());
        let mut at = 0u64;
        let lines: Vec<(u32, Lsn)> = parents.iter().zip(&gaps).map(|(p, g)| { at += g; (*p, Lsn(at)) }).collect();
        let text: String = lines.iter().map(|(p, l)| format!("{p}\t{l}\t{reason}\n")).collect();
        let parsed = parse_history(text.as_bytes(), tli).expect("a rendered history");
        let got: Vec<(u32, Lsn)> = parsed.iter().map(|e| (e.parent_tli, e.switch_lsn)).collect();
        prop_assert_eq!(got, lines);
        prop_assert!(parsed.iter().all(|e| e.reason == reason));
    }

    #[test]
    fn any_text_is_a_label_or_a_refusal_and_never_a_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        size in prop_oneof![Just(None), Just(Some(MIB16))],
    ) {
        let _ = parse_backup_label(&bytes, size);
        let _ = parse_backup_file(&bytes, size);
        let _ = parse_history(&bytes, 7);
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let _ = parse_pg_time(text);
        }
    }
}

fn node(name: &[u8], kind: pb::NodeType, size: u64) -> pb::Node {
    pb::Node {
        name: name.to_vec(),
        r#type: kind as i32,
        mode: 0o600,
        size,
        content: vec![vec![7u8; 32]],
        ..Default::default()
    }
}

fn file(name: &[u8], size: u64) -> pb::Node {
    node(name, pb::NodeType::File, size)
}

fn dir(name: &[u8]) -> pb::Node {
    pb::Node {
        content: Vec::new(),
        ..node(name, pb::NodeType::Dir, 0)
    }
}

fn batch(segnos: &[u64]) -> Vec<pb::Node> {
    segnos
        .iter()
        .map(|segno| file(walfile_name(1, *segno, MIB16).as_bytes(), MIB16))
        .collect()
}

#[test]
fn the_pgdata_entries_a_base_backup_leaves_out() {
    use PgdataEntry::{EmptyDir, Keep, Skip};
    let cases: [(&[u8], bool, PgdataEntry); 40] = [
        (b"backup_label", false, Skip),
        (b"tablespace_map", false, Skip),
        (b"base/1/backup_label", false, Keep),
        (b"postmaster.pid", false, Skip),
        (b"postmaster.opts", false, Skip),
        (b"backup_label.old", false, Skip),
        (b"recovery.signal", false, Skip),
        (b"standby.signal", false, Skip),
        (b"postgresql.auto.conf.tmp", false, Skip),
        (b"postgresql.auto.conf", false, Keep),
        (b"postgresql.conf", false, Keep),
        (b"global/pg_control", false, Keep),
        (b"base/1/1259", false, Keep),
        (b"base/1/pg_internal.init", false, Skip),
        (b"global/pg_internal.init", false, Skip),
        (b"base/1/pg_internal.init.1234", false, Skip),
        (b"base/1/pgsql_tmp123.0", false, Skip),
        (b"base/pgsql_tmp", true, Skip),
        (b"pg_wal", true, EmptyDir),
        (b"pg_wal", false, EmptyDir),
        (b"pg_wal/000000010000000000000001", false, Skip),
        (b"pg_wal/archive_status", true, Skip),
        (b"pg_tblspc", true, EmptyDir),
        (b"pg_tblspc/16392", false, Skip),
        (b"pg_dynshmem", true, EmptyDir),
        (b"pg_notify", true, EmptyDir),
        (b"pg_replslot", true, EmptyDir),
        (b"pg_serial", true, EmptyDir),
        (b"pg_snapshots", true, EmptyDir),
        (b"pg_stat_tmp", true, EmptyDir),
        (b"pg_subtrans", true, EmptyDir),
        (b"pg_multixact", true, Keep),
        (b"base/1/t3_16384", false, Skip),
        (b"base/1/t3_16384_fsm", false, Skip),
        (b"base/1/t3_16384.1", false, Skip),
        (b"base/1/t3_16384_vm.1", false, Skip),
        (b"base/1/t3_", false, Keep),
        (b"base/1/t3_16384x", false, Keep),
        (b"conf.d/t3_16384", false, Keep),
        (b"PG_16_202307071/16385/t5_1", false, Skip),
    ];
    for (rel, is_dir, want) in cases {
        assert_eq!(
            pgdata_entry(rel, is_dir),
            want,
            "{}",
            String::from_utf8_lossy(rel)
        );
    }
    assert_eq!(pgdata_entry(b"", true), Keep);
}

#[test]
fn a_batch_of_two_segments_checks_out() {
    let nodes = batch(&[13, 14]);
    let files = check_wal_batch(&nodes, None).expect("a valid batch");
    assert_eq!(files.seg_size, Some(MIB16));
    assert_eq!(files.files.len(), 2);
    assert_eq!(files.files[0].0, WalName::Segment { tli: 1, segno: 13 });
    assert!(check_wal_batch(&nodes, Some(MIB16)).is_ok());
    assert!(check_wal_batch(&nodes, Some(32 << 20)).is_err());
}

#[test]
fn a_batch_may_carry_history_backup_and_partial_files() {
    let mut nodes = batch(&[13]);
    nodes.push(file(b"00000002.history", 80));
    nodes.push(file(b"00000001000000000000000D.00000028.backup", 300));
    nodes.push(file(b"00000002000000000000000E.partial", MIB16));
    let files = check_wal_batch(&nodes, None).expect("mixed batch");
    assert_eq!(files.files.len(), 4);
    let alone = vec![file(b"00000002.history", 80)];
    assert_eq!(
        check_wal_batch(&alone, None)
            .expect("history alone")
            .seg_size,
        None
    );
    let backup = vec![file(b"00000001000000000000000D.00000028.backup", 300)];
    assert!(check_wal_batch(&backup, None).is_err());
    assert_eq!(
        check_wal_batch(&backup, Some(MIB16))
            .expect("with the hint")
            .seg_size,
        Some(MIB16)
    );
}

#[test]
fn a_batch_that_is_not_flat_plain_files_of_one_size_is_refused() {
    let seg = |segno: u64| file(walfile_name(1, segno, MIB16).as_bytes(), MIB16);
    let mut cases: Vec<(&str, Vec<pb::Node>)> = vec![("empty", Vec::new())];
    cases.push(("duplicate", vec![seg(1), seg(1)]));
    cases.push(("directory", vec![seg(1), dir(b"sub")]));
    cases.push((
        "symlink",
        vec![node(b"00000001000000000000000D", pb::NodeType::Symlink, 0)],
    ));
    cases.push((
        "fifo",
        vec![node(b"00000001000000000000000D", pb::NodeType::Fifo, 0)],
    ));
    cases.push(("alien name", vec![seg(1), file(b"README", 10)]));
    cases.push(("lower case", vec![file(b"00000001000000000000000d", MIB16)]));
    cases.push((
        "sizes differ",
        vec![
            seg(1),
            file(walfile_name(1, 2, MIB16).as_bytes(), MIB16 / 2),
        ],
    ));
    cases.push((
        "size not a power of two",
        vec![file(b"000000010000000000000001", 3 << 20)],
    ));
    cases.push((
        "size too small",
        vec![file(b"000000010000000000000001", 1 << 19)],
    ));
    cases.push((
        "history too large",
        vec![seg(1), file(b"00000002.history", (1 << 20) + 1)],
    ));
    cases.push((
        "backup too large",
        vec![
            seg(1),
            file(b"00000001000000000000000D.00000028.backup", (64 << 10) + 1),
        ],
    ));
    let mut sparse = seg(1);
    sparse.sparse_extents = vec![pb::Extent {
        offset: 0,
        length: 4096,
    }];
    cases.push(("sparse extents", vec![sparse]));
    let mut link = seg(1);
    link.link_target = b"/etc/passwd".to_vec();
    cases.push(("link target", vec![link]));
    let mut sub = seg(1);
    sub.subtrees = vec![vec![1u8; 32]];
    cases.push(("subtrees", vec![sub]));
    let mut xattr = seg(1);
    xattr.xattrs = vec![pb::Xattr {
        name: b"user.x".to_vec(),
        value: b"1".to_vec(),
    }];
    cases.push(("xattrs", vec![xattr]));
    let mut linked = seg(1);
    linked.hardlink_group = 3;
    cases.push(("hardlink group", vec![linked]));
    cases.push((
        "too many files",
        batch(&(0..=MAX_BATCH_FILES as u64).collect::<Vec<_>>()),
    ));
    for (what, nodes) in cases {
        assert!(check_wal_batch(&nodes, None).is_err(), "{what}");
    }
}

#[test]
fn a_batch_has_at_most_256_files_and_4_gib() {
    let at_limit = batch(&(0..MAX_BATCH_FILES as u64).collect::<Vec<_>>());
    assert!(check_wal_batch(&at_limit, None).is_ok());
    let big = |segno: u64, size: u64| file(walfile_name(1, segno, 1 << 30).as_bytes(), size);
    let four = vec![
        big(1, 1 << 30),
        big(2, 1 << 30),
        big(3, 1 << 30),
        big(4, 1 << 30),
    ];
    assert_eq!(MAX_BATCH_BYTES, 4 << 30);
    assert!(check_wal_batch(&four, None).is_ok());
    let mut five = four;
    five.push(big(5, 1 << 30));
    assert!(check_wal_batch(&five, None).is_err());
    let overflow = vec![
        file(b"00000002.history", u64::MAX),
        file(b"00000003.history", 2),
    ];
    assert!(check_wal_batch(&overflow, None).is_err());
}

#[test]
fn the_root_of_a_batch_is_wal_alone() {
    let root = [dir(b"wal")];
    assert!(check_wal_batch_root(&root).is_ok());
    assert!(check_wal_batch_root(&[]).is_err());
    assert!(check_wal_batch_root(&[dir(b"wal"), dir(b"x")]).is_err());
    assert!(check_wal_batch_root(&[dir(b"other")]).is_err());
    assert!(check_wal_batch_root(&[file(b"wal", 1)]).is_err());
}

#[test]
fn the_digest_tells_content_size_and_holes_apart() {
    let a = file(b"a", 100);
    let mut renamed = a.clone();
    renamed.name = b"b".to_vec();
    renamed.mtime = Some(pb::Timestamp {
        seconds: 5,
        nanos: 0,
    });
    assert_eq!(wal_content_digest(&a), wal_content_digest(&renamed));
    let mut longer = a.clone();
    longer.size = 101;
    assert_ne!(wal_content_digest(&a), wal_content_digest(&longer));
    let mut holey = a.clone();
    holey.sparse_extents = vec![pb::Extent {
        offset: 0,
        length: 10,
    }];
    assert_ne!(wal_content_digest(&a), wal_content_digest(&holey));
    let mut other = a.clone();
    other.content = vec![vec![8u8; 32]];
    assert_ne!(wal_content_digest(&a), wal_content_digest(&other));
    let mut split = a.clone();
    split.content = vec![vec![7u8; 16], vec![7u8; 16]];
    assert_ne!(wal_content_digest(&a), wal_content_digest(&split));
}

#[test]
fn the_root_of_a_base_has_data_and_a_few_known_entries() {
    let root = [
        dir(b"data"),
        dir(b"tablespaces"),
        file(b"tablespace_map", 40),
        dir(b"config"),
    ];
    let BaseTop {
        data,
        tablespaces,
        tablespace_map,
        config,
    } = check_base_top(&root).expect("a base");
    assert_eq!(data.name, b"data");
    assert!(tablespaces.is_some() && tablespace_map.is_some() && config.is_some());
    assert!(check_base_top(&[dir(b"data")]).is_ok());
    for bad in [
        vec![],
        vec![dir(b"tablespaces")],
        vec![dir(b"data"), dir(b"data")],
        vec![dir(b"data"), dir(b"extra")],
        vec![file(b"data", 1)],
        vec![dir(b"data"), dir(b"tablespace_map")],
        vec![dir(b"data"), file(b"config", 1)],
        vec![dir(b"data"), file(b"tablespace_map", (1 << 20) + 1)],
        vec![
            dir(b"data"),
            node(b"tablespace_map", pb::NodeType::Symlink, 0),
        ],
    ] {
        assert!(check_base_top(&bad).is_err());
    }
}

#[test]
fn the_tablespaces_of_a_base_are_directories_named_by_their_oid() {
    let ok = [dir(b"16392"), dir(b"16393")];
    let found = check_tablespaces(&ok).expect("tablespaces");
    assert_eq!(
        found.iter().map(|(oid, _)| *oid).collect::<Vec<_>>(),
        [16392, 16393]
    );
    assert!(check_tablespaces(&[]).expect("none").is_empty());
    for bad in [
        vec![dir(b"0")],
        vec![dir(b"016392")],
        vec![dir(b"x")],
        vec![dir(b"-1")],
        vec![dir(b"4294967296")],
        vec![dir(b"1"), dir(b"1")],
        vec![file(b"1", 1)],
        vec![dir(b"")],
    ] {
        assert!(check_tablespaces(&bad).is_err());
    }
}

#[test]
fn the_backup_label_of_a_base_is_one_small_plain_file() {
    let data = [dir(b"base"), file(BACKUP_LABEL, 300)];
    assert!(find_backup_label(&data).is_ok());
    assert!(find_backup_label(&[dir(b"base")]).is_err());
    assert!(find_backup_label(&[file(BACKUP_LABEL, 1), file(BACKUP_LABEL, 1)]).is_err());
    assert!(find_backup_label(&[file(BACKUP_LABEL, (64 << 10) + 1)]).is_err());
    assert!(find_backup_label(&[dir(BACKUP_LABEL)]).is_err());
    let mut sparse = file(BACKUP_LABEL, 10);
    sparse.sparse_extents = vec![pb::Extent {
        offset: 0,
        length: 1,
    }];
    assert!(find_backup_label(&[sparse]).is_err());
}

#[derive(Debug, Clone, Copy)]
enum Mutation {
    Duplicate,
    Subdir,
    Symlink,
    Sparse,
    LinkTarget,
    Subtrees,
    Xattr,
    Hardlink,
    OtherSize,
    BadName,
    TooMany,
}

fn mutations() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        Just(Mutation::Duplicate),
        Just(Mutation::Subdir),
        Just(Mutation::Symlink),
        Just(Mutation::Sparse),
        Just(Mutation::LinkTarget),
        Just(Mutation::Subtrees),
        Just(Mutation::Xattr),
        Just(Mutation::Hardlink),
        Just(Mutation::OtherSize),
        Just(Mutation::BadName),
        Just(Mutation::TooMany),
    ]
}

proptest! {
    #[test]
    fn a_valid_batch_is_accepted_and_every_single_mutation_is_refused(
        start in 0u64..100_000,
        count in 1usize..20,
        with_history in any::<bool>(),
        mutation in mutations(),
        victim in any::<prop::sample::Index>(),
    ) {
        let segnos: Vec<u64> = (start..start + count as u64).collect();
        let mut nodes = batch(&segnos);
        if with_history {
            nodes.push(file(b"00000002.history", 90));
        }
        let ok = check_wal_batch(&nodes, None).expect("a valid batch");
        prop_assert_eq!(ok.files.len(), nodes.len());
        prop_assert_eq!(ok.seg_size, Some(MIB16));
        let at = victim.index(nodes.len());
        match mutation {
            Mutation::Duplicate => nodes.push(nodes[at].clone()),
            Mutation::Subdir => nodes.push(dir(b"sub")),
            Mutation::Symlink => nodes[at].r#type = pb::NodeType::Symlink as i32,
            Mutation::Sparse => nodes[at].sparse_extents = vec![pb::Extent { offset: 0, length: 1 }],
            Mutation::LinkTarget => nodes[at].link_target = b"x".to_vec(),
            Mutation::Subtrees => nodes[at].subtrees = vec![vec![0u8; 32]],
            Mutation::Xattr => nodes[at].xattrs = vec![pb::Xattr { name: b"a".to_vec(), value: Vec::new() }],
            Mutation::Hardlink => nodes[at].hardlink_group = 1,
            Mutation::OtherSize => {
                let seg = nodes.iter().position(|n| n.name.len() == 24).expect("a segment");
                nodes[seg].size += 1;
                if nodes.iter().filter(|n| n.name.len() == 24).count() < 2 {
                    nodes.push(file(walfile_name(1, start + 1000, MIB16).as_bytes(), MIB16));
                }
            }
            Mutation::BadName => nodes[at].name = b"junk".to_vec(),
            Mutation::TooMany => {
                for i in 0..=MAX_BATCH_FILES as u64 {
                    nodes.push(file(walfile_name(2, i, MIB16).as_bytes(), MIB16));
                }
            }
        }
        prop_assert!(check_wal_batch(&nodes, None).is_err());
    }

    #[test]
    fn the_digest_is_a_function_of_size_extents_and_chunks_only(
        size in any::<u64>(),
        extents in proptest::collection::vec((any::<u64>(), any::<u64>()), 0..4),
        ids in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 32), 0..5),
        name in proptest::collection::vec(any::<u8>(), 0..10),
        mode in any::<u32>(),
    ) {
        let make = |name: &[u8], mode: u32| pb::Node {
            name: name.to_vec(),
            r#type: pb::NodeType::File as i32,
            mode,
            size,
            content: ids.clone(),
            sparse_extents: extents.iter().map(|(offset, length)| pb::Extent { offset: *offset, length: *length }).collect(),
            ..Default::default()
        };
        let a = make(b"x", 0);
        prop_assert_eq!(wal_content_digest(&a), wal_content_digest(&make(&name, mode)));
        let mut bigger = a.clone();
        bigger.size = size.wrapping_add(1);
        prop_assert_ne!(wal_content_digest(&a), wal_content_digest(&bigger));
        let mut holed = a.clone();
        holed.sparse_extents.push(pb::Extent { offset: 1, length: 1 });
        prop_assert_ne!(wal_content_digest(&a), wal_content_digest(&holed));
    }

    #[test]
    fn a_pgdata_path_is_decided_without_panic_and_pg_wal_never_keeps_content(
        rel in proptest::collection::vec(prop_oneof![Just(b'/'), Just(b'.'), Just(b't'), Just(b'_'), any::<u8>()], 0..40),
        is_dir in any::<bool>(),
    ) {
        let decided = pgdata_entry(&rel, is_dir);
        if rel.starts_with(b"pg_wal/") && rel.get(7).is_some_and(|c| *c != b'/') {
            prop_assert_eq!(decided, PgdataEntry::Skip);
        }
    }
}

mod writer_and_checker {
    use std::fs::File;

    use lodestore_format::pg_physical::Lsn;
    use lodestore_format::source::{self, Meta, SourceKey};
    use lodestore_format::writer::{BackupOptions, PgWalBatch, WalBatchFile};

    use super::*;
    use crate::ct::{init_repo, reader, writer};

    const MIB: u64 = 1 << 20;
    const SYS: u64 = 7_720_423_136_024_961_062;

    struct Planned {
        name: String,
        bytes: Vec<u8>,
        mtime_ms: i64,
    }

    fn content(seed: u8, tag: usize, size: u64) -> Vec<u8> {
        let mut bytes = vec![seed.wrapping_add(tag as u8); usize::try_from(size).unwrap()];
        for (i, b) in bytes.iter_mut().enumerate().step_by(4093) {
            *b = (i % 251) as u8 ^ seed;
        }
        bytes
    }

    fn plan(segnos: &[u64], extras: (bool, bool, bool), seed: u8) -> Vec<Planned> {
        let mut names: Vec<(String, u64)> = segnos
            .iter()
            .map(|n| (walfile_name(1, *n, MIB), MIB))
            .collect();
        if extras.0 {
            names.push(("00000002.history".into(), 90));
        }
        if extras.1 {
            let start = seg_start(segnos[0], MIB).unwrap();
            names.push((backup_file_name(1, Lsn(start.0 + 0x28), MIB), 300));
        }
        if extras.2 {
            names.push((format!("{}.partial", walfile_name(2, 5, MIB)), MIB));
        }
        names
            .into_iter()
            .enumerate()
            .map(|(i, (name, size))| Planned {
                name,
                bytes: content(seed, i, size),
                mtime_ms: 1_700_000_000_000 + 1_234 * i as i64,
            })
            .collect()
    }

    fn files(dir: &std::path::Path, planned: &[Planned]) -> Vec<WalBatchFile> {
        planned
            .iter()
            .map(|p| {
                let path = dir.join(&p.name);
                std::fs::write(&path, &p.bytes).unwrap();
                WalBatchFile {
                    name: p.name.clone(),
                    file: File::open(&path).unwrap(),
                    size: p.bytes.len() as u64,
                    mtime_ms: p.mtime_ms,
                }
            })
            .collect()
    }

    async fn check(planned: Vec<Planned>) {
        let tmp = tempfile::tempdir().unwrap();
        let store = init_repo(&tmp.path().join("repo")).await;
        let mut w = writer(&store).await;
        let mut digests_of = Vec::new();
        let mut ids = Vec::new();
        for round in 0..2 {
            let dir = tempfile::tempdir().unwrap();
            let pending = w
                .backup_pg_wal_batch(
                    PgWalBatch {
                        key: SourceKey::postgres_wal(SYS).unwrap(),
                        meta: Meta::from([("server_version".to_string(), "16.4".to_string())]),
                        files: files(dir.path(), &planned),
                        seg_size: None,
                    },
                    BackupOptions::default(),
                    &|_| {},
                )
                .await
                .unwrap();
            digests_of.push(pending.digests());
            let outcome = pending.commit(&mut w).await.unwrap();
            assert!(!outcome.incomplete, "round {round}");
            ids.push(outcome.snapshot_id);
        }
        let mut sorted: Vec<&Planned> = planned.iter().collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let want_digests: Vec<(String, [u8; 32])> = sorted
            .iter()
            .map(|p| (p.name.clone(), *blake3::hash(&p.bytes).as_bytes()))
            .collect();
        assert_eq!(digests_of[0], want_digests);
        assert_eq!(digests_of[1], want_digests);

        let mut r = reader(&store).await;
        let mut seen_digests = Vec::new();
        for id in &ids {
            let manifest = r.snapshot(id).await.unwrap();
            assert!(manifest.tags.is_empty(), "{:?}", manifest.tags);
            let (key, meta) = source::decode(manifest.source.as_ref()).unwrap();
            assert_eq!(key, SourceKey::postgres_wal(SYS).unwrap());
            assert_eq!(meta.get("pg_layout").map(String::as_str), Some("1"));
            assert_eq!(meta.get("server_version").map(String::as_str), Some("16.4"));
            assert_eq!(
                meta.get("wal_files").map(String::as_str),
                Some(planned.len().to_string().as_str())
            );
            let top = r.list_dir(id, b"/").await.unwrap();
            let wal = check_wal_batch_root(&top).unwrap();
            assert_eq!(wal.name, b"wal");
            let nodes = r.list_dir(id, b"/wal").await.unwrap();
            let checked = check_wal_batch(&nodes, None).unwrap();
            assert_eq!(checked.files.len(), planned.len());
            let mut digests = Vec::new();
            for (node, want) in nodes.iter().zip(&sorted) {
                assert_eq!(node.name, want.name.as_bytes());
                assert_eq!(node.size, want.bytes.len() as u64);
                assert_eq!(node.mode, 0o600);
                let mtime = node.mtime.unwrap();
                assert_eq!(
                    mtime.seconds * 1000 + i64::from(mtime.nanos) / 1_000_000,
                    want.mtime_ms
                );
                assert!(node.sparse_extents.is_empty() && node.xattrs.is_empty());
                assert!(node.link_target.is_empty() && node.hardlink_group == 0);
                let mut got = Vec::new();
                let path = [b"/wal/".as_slice(), &node.name].concat();
                r.dump_file(id, &path, &mut got).await.unwrap();
                assert_eq!(got, want.bytes);
                digests.push(wal_content_digest(node));
            }
            seen_digests.push(digests);
        }
        assert_eq!(
            seen_digests[0], seen_digests[1],
            "the same file has the same content digest in two batches"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(6))]
        #[test]
        fn a_batch_the_writer_makes_is_one_the_checker_accepts(
            segnos in proptest::collection::btree_set(0u64..4000, 1..=40),
            extras in (any::<bool>(), any::<bool>(), any::<bool>()),
            seed in any::<u8>(),
        ) {
            let segnos: Vec<u64> = segnos.into_iter().collect();
            let planned = plan(&segnos, extras, seed);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(check(planned));
        }
    }

    #[tokio::test]
    async fn a_batch_the_server_would_refuse_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = init_repo(&tmp.path().join("repo")).await;
        let mut w = writer(&store).await;
        let dir = tempfile::tempdir().unwrap();
        let attempt = |planned: Vec<Planned>, seg_size| {
            let files = files(dir.path(), &planned);
            PgWalBatch {
                key: SourceKey::postgres_wal(SYS).unwrap(),
                meta: Meta::new(),
                files,
                seg_size,
            }
        };

        let backup_only = vec![Planned {
            name: backup_file_name(1, Lsn(0x28), MIB),
            bytes: vec![b'x'; 90],
            mtime_ms: 1,
        }];
        let err = w
            .backup_pg_wal_batch(
                attempt(backup_only, None),
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not a valid WAL batch"), "{err}");

        let junk = vec![Planned {
            name: "junk".into(),
            bytes: vec![0; 10],
            mtime_ms: 1,
        }];
        assert!(
            w.backup_pg_wal_batch(attempt(junk, Some(MIB)), BackupOptions::default(), &|_| {})
                .await
                .is_err()
        );

        let mut shifted = attempt(plan(&[1, 2], (false, false, false), 3), None);
        shifted.files[1].size += 1;
        let err = w
            .backup_pg_wal_batch(shifted, BackupOptions::default(), &|_| {})
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("changed while it was read"),
            "{err}"
        );

        let wrong_key = PgWalBatch {
            key: SourceKey::postgres_cluster(SYS).unwrap(),
            ..attempt(plan(&[1], (false, false, false), 3), None)
        };
        assert!(
            w.backup_pg_wal_batch(wrong_key, BackupOptions::default(), &|_| {})
                .await
                .is_err()
        );
        assert_eq!(
            lodestore_format::store::BlobStore::list(&store, "snapshots/")
                .await
                .unwrap()
                .len(),
            0
        );
    }
}

mod base_writer {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use lodestore_format::crypto::BlobId;
    use lodestore_format::reader::Reader;
    use lodestore_format::snapshot::ParentTree;
    use lodestore_format::source::{self, Meta, SourceKey};
    use lodestore_format::store::LocalFsStore;
    use lodestore_format::writer::{
        BackupOptions, BackupProgress, PgBaseBackup, PgBaseProblemKind,
    };

    use super::*;
    use crate::ct::{init_repo, reader, writer};

    const SPIKE_SYSID: u64 = 7_720_423_136_024_961_062;
    const TS_OID: u32 = 16392;

    struct Cluster {
        _tmp: tempfile::TempDir,
        pgdata: PathBuf,
        tablespace: PathBuf,
        config: PathBuf,
        repo: PathBuf,
    }

    fn put(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn cluster(waldir_link: bool) -> Cluster {
        let tmp = tempfile::tempdir().unwrap();
        let pgdata = tmp.path().join("pgdata");
        let tablespace = tmp.path().join("ts");
        let config = tmp.path().join("etc/postgresql.conf");
        put(&pgdata.join("base/1/1259"), b"relation 1259");
        put(&pgdata.join("base/1/5555"), b"AAAA");
        put(&pgdata.join("base/1/t3_55"), b"temporary relation");
        put(&pgdata.join("base/1/pg_internal.init"), b"cache");
        put(&pgdata.join("base/pgsql_tmp/pgsql_tmp9.0"), b"sort");
        put(&pgdata.join("global/pg_control"), b"control");
        put(&pgdata.join("PG_VERSION"), b"16\n");
        put(&pgdata.join("postmaster.pid"), b"1\n");
        put(&pgdata.join("recovery.signal"), b"");
        put(&pgdata.join("backup_label"), b"stale label");
        put(&pgdata.join("tablespace_map"), b"stale map");
        put(&pgdata.join("pg_stat_tmp/x"), b"stats");
        put(&pgdata.join("pg_tblspc/.keep"), b"");
        fs::remove_file(pgdata.join("pg_tblspc/.keep")).unwrap();
        put(
            &tablespace.join("PG_16_202307071/16384/1234"),
            b"tablespace relation",
        );
        put(&tablespace.join("PG_16_202307071/16384/t4_9"), b"temporary");
        symlink(
            &tablespace,
            pgdata.join("pg_tblspc").join(TS_OID.to_string()),
        )
        .unwrap();
        let wal = "pg_wal/000000010000000000000001";
        if waldir_link {
            let outside = tmp.path().join("waldir");
            put(&outside.join("000000010000000000000001"), b"wal bytes");
            symlink(&outside, pgdata.join("pg_wal")).unwrap();
        } else {
            put(&pgdata.join(wal), b"wal bytes");
        }
        put(&config, b"listen_addresses = '*'\n");
        fs::set_permissions(&pgdata, fs::Permissions::from_mode(0o700)).unwrap();
        if rustix::process::geteuid().is_root() {
            // The account of a cluster is never root.
            give_away(tmp.path(), ACCOUNT);
        }
        Cluster {
            repo: tmp.path().join("repo"),
            _tmp: tmp,
            pgdata,
            tablespace,
            config,
        }
    }

    const ACCOUNT: u32 = 65534;

    fn give_away(path: &Path, id: u32) {
        std::os::unix::fs::lchown(path, Some(id), Some(id)).unwrap();
        if fs::symlink_metadata(path).unwrap().is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                give_away(&entry.unwrap().path(), id);
            }
        }
    }

    fn base(c: &Cluster) -> PgBaseBackup {
        let owner = fs::metadata(&c.pgdata).unwrap();
        PgBaseBackup {
            key: SourceKey::postgres_cluster(SPIKE_SYSID).unwrap(),
            meta: Meta::from([("server_version".to_string(), "16.4".to_string())]),
            data_dir: c.pgdata.clone(),
            tablespaces: vec![(TS_OID, c.tablespace.clone())],
            config_files: vec![c.config.clone()],
            owner_uid: owner.uid(),
            owner_gid: owner.gid(),
        }
    }

    fn map() -> Vec<u8> {
        render_tablespace_map(&[(TS_OID, b"/somewhere/ts".to_vec())])
    }

    async fn paths(r: &mut Reader<&LocalFsStore>, id: &BlobId) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut stack = vec![String::new()];
        while let Some(dir) = stack.pop() {
            let at = format!("/{dir}").into_bytes();
            for node in r.list_dir(id, &at).await.unwrap() {
                let name = String::from_utf8(node.name.clone()).unwrap();
                let path = if dir.is_empty() {
                    name
                } else {
                    format!("{dir}/{name}")
                };
                if node.r#type == pb::NodeType::Dir as i32 {
                    out.insert(format!("{path}/"));
                    stack.push(path);
                } else {
                    out.insert(path);
                }
            }
        }
        out
    }

    async fn content(r: &mut Reader<&LocalFsStore>, id: &BlobId, path: &str) -> Vec<u8> {
        let mut got = Vec::new();
        r.dump_file(id, path.as_bytes(), &mut got).await.unwrap();
        got
    }

    async fn snapshots(store: &LocalFsStore) -> usize {
        lodestore_format::store::BlobStore::list(store, "snapshots/")
            .await
            .unwrap()
            .len()
    }

    fn stop_meta() -> Meta {
        Meta::from([("stop_lsn".to_string(), "0/13000138".to_string())])
    }

    #[tokio::test]
    async fn a_base_has_the_tree_of_pg_layout_1() {
        let c = cluster(false);
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let mut pending = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        assert!(pending.problems().is_empty(), "{:?}", pending.problems());
        assert_eq!(snapshots(&store).await, 0, "nothing before the commit");
        pending
            .add_label(SPIKE_LABEL.as_bytes(), &map(), stop_meta())
            .unwrap();
        let outcome = pending.commit(&mut w).await.unwrap();
        assert!(!outcome.incomplete);

        let mut r = reader(&store).await;
        let id = outcome.snapshot_id;
        let all = paths(&mut r, &id).await;
        let want: BTreeSet<String> = [
            "config/",
            "config/postgresql.conf",
            "data/",
            "data/PG_VERSION",
            "data/backup_label",
            "data/base/",
            "data/base/1/",
            "data/base/1/1259",
            "data/base/1/5555",
            "data/global/",
            "data/global/pg_control",
            "data/pg_stat_tmp/",
            "data/pg_tblspc/",
            "data/pg_wal/",
            "tablespace_map",
            "tablespaces/",
            "tablespaces/16392/",
            "tablespaces/16392/PG_16_202307071/",
            "tablespaces/16392/PG_16_202307071/16384/",
            "tablespaces/16392/PG_16_202307071/16384/1234",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(all, want);
        for left_out in [
            "data/base/pgsql_tmp/",
            "data/pg_wal/000000010000000000000001",
        ] {
            assert!(!all.contains(left_out), "{left_out}");
        }

        let top = r.list_dir(&id, b"/").await.unwrap();
        let checked = check_base_top(&top).unwrap();
        let data = r.list_dir(&id, b"/data").await.unwrap();
        find_backup_label(&data).unwrap();
        let spaces = r.list_dir(&id, b"/tablespaces").await.unwrap();
        let listed = check_tablespaces(&spaces).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, TS_OID);
        assert!(checked.config.is_some() && checked.tablespace_map.is_some());
        for empty in ["/data/pg_wal", "/data/pg_tblspc", "/data/pg_stat_tmp"] {
            assert!(
                r.list_dir(&id, empty.as_bytes()).await.unwrap().is_empty(),
                "{empty}"
            );
        }
        assert_eq!(
            content(&mut r, &id, "/data/backup_label").await,
            SPIKE_LABEL.as_bytes()
        );
        assert_eq!(content(&mut r, &id, "/tablespace_map").await, map());
        assert_eq!(
            content(&mut r, &id, "/data/base/1/1259").await,
            b"relation 1259"
        );

        let manifest = r.snapshot(&id).await.unwrap();
        let (key, meta) = source::decode(manifest.source.as_ref()).unwrap();
        assert_eq!(key, SourceKey::postgres_cluster(SPIKE_SYSID).unwrap());
        assert_eq!(meta.get("pg_layout").map(String::as_str), Some("1"));
        assert_eq!(meta.get("server_version").map(String::as_str), Some("16.4"));
        assert_eq!(meta.get("stop_lsn").map(String::as_str), Some("0/13000138"));
    }

    #[tokio::test]
    async fn a_waldir_link_is_stored_as_an_empty_directory() {
        let c = cluster(true);
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let mut pending = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        assert!(pending.problems().is_empty(), "{:?}", pending.problems());
        pending
            .add_label(SPIKE_LABEL.as_bytes(), &map(), stop_meta())
            .unwrap();
        let outcome = pending.commit(&mut w).await.unwrap();
        let mut r = reader(&store).await;
        let data = r.list_dir(&outcome.snapshot_id, b"/data").await.unwrap();
        let wal = data.iter().find(|n| n.name == b"pg_wal").unwrap();
        assert_eq!(wal.r#type, pb::NodeType::Dir as i32);
        assert!(wal.link_target.is_empty());
        assert!(
            r.list_dir(&outcome.snapshot_id, b"/data/pg_wal")
                .await
                .unwrap()
                .is_empty()
        );
    }

    fn fifo(path: &Path) {
        let made = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(made.success());
    }

    #[tokio::test]
    async fn a_link_or_a_special_file_makes_the_base_incomplete_with_its_path() {
        type Make = fn(&Path);
        let cases: [(&str, Make); 3] = [
            ("data/base/1/16384", |p| symlink("/elsewhere", p).unwrap()),
            ("data/base/1/16385", fifo),
            ("tablespaces/16392/PG_16_202307071/16384/link", |p| {
                symlink("/elsewhere", p).unwrap();
            }),
        ];
        for (shown, make) in cases {
            let c = cluster(false);
            let planted = if let Some(rest) = shown.strip_prefix("data/") {
                c.pgdata.join(rest)
            } else {
                c.tablespace
                    .join(shown.strip_prefix("tablespaces/16392/").unwrap())
            };
            make(&planted);
            let store = init_repo(&c.repo).await;
            let mut w = writer(&store).await;
            let pending = w
                .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
                .await
                .unwrap();
            let found = pending.problems().first().expect(shown);
            assert_eq!(found.path, format!("/{shown}").into_bytes(), "{shown}");
            assert_eq!(found.kind, PgBaseProblemKind::UnsupportedType);
            let refused = pending.commit(&mut w).await.unwrap_err();
            assert!(refused.to_string().contains("incomplete"), "{refused}");
            assert_eq!(snapshots(&store).await, 0, "{shown}");
        }
    }

    /// The problems of a base that is refused, and how much of it was read.
    async fn refused(base: PgBaseBackup) -> (Vec<(String, PgBaseProblemKind)>, u64) {
        let repo = tempfile::tempdir().unwrap();
        let store = init_repo(&repo.path().join("repo")).await;
        let mut w = writer(&store).await;
        let pending = w
            .backup_pg_base(base, BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        let problems = pending
            .problems()
            .iter()
            .map(|p| (String::from_utf8_lossy(&p.path).into_owned(), p.kind))
            .collect();
        let files = pending.stats().bytes_read + pending.stats().files_new;
        let refused = pending.commit(&mut w).await.unwrap_err();
        assert!(refused.to_string().contains("incomplete"), "{refused}");
        assert_eq!(snapshots(&store).await, 0);
        (problems, files)
    }

    #[tokio::test]
    async fn a_base_reads_nothing_of_a_data_directory_of_another_account() {
        let c = cluster(false);
        let mut b = base(&c);
        b.owner_uid += 1;
        let (problems, files) = refused(b).await;
        assert_eq!(
            problems,
            vec![
                ("/data".to_string(), PgBaseProblemKind::NotOwned),
                (
                    format!("/tablespaces/{TS_OID}"),
                    PgBaseProblemKind::NotOwned
                ),
            ]
        );
        assert_eq!(files, 0, "nothing was read");
    }

    #[tokio::test]
    async fn a_base_reads_nothing_of_a_tablespace_of_another_account() {
        let c = cluster(false);
        let mut b = base(&c);
        b.tablespaces = vec![(TS_OID, PathBuf::from("/"))];
        let (problems, files) = refused(b).await;
        assert_eq!(
            problems,
            vec![(
                format!("/tablespaces/{TS_OID}"),
                PgBaseProblemKind::NotOwned
            )]
        );
        assert_eq!(files, 0, "nothing was read");
    }

    #[tokio::test]
    async fn a_base_takes_only_the_config_files_the_account_can_read() {
        let hidden = ["/etc/shadow", "/etc/master.passwd", "/etc/sudoers"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| {
                fs::symlink_metadata(p)
                    .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o004 == 0)
            })
            .expect("a root file that not everyone can read");
        let c = cluster(false);
        let mut b = base(&c);
        b.config_files = vec![hidden.clone()];
        let (problems, _) = refused(b).await;
        // Only root opens the file at all; anyone else is refused by the open.
        let kind = if rustix::process::geteuid().is_root() {
            PgBaseProblemKind::NotOwned
        } else {
            PgBaseProblemKind::Unreadable
        };
        assert_eq!(problems, vec![(hidden.display().to_string(), kind)]);

        let c = cluster(false);
        let mut b = base(&c);
        b.config_files = vec![c.config.clone(), PathBuf::from("/etc/hosts")];
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let pending = w
            .backup_pg_base(b, BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        assert!(pending.problems().is_empty(), "{:?}", pending.problems());
    }

    #[tokio::test]
    async fn a_base_of_root_is_refused() {
        let c = cluster(false);
        let mut b = base(&c);
        b.owner_uid = 0;
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let refused = w
            .backup_pg_base(b, BackupOptions::default(), &|_| {})
            .await
            .unwrap_err();
        assert!(refused.to_string().contains("not root"), "{refused}");
    }

    #[tokio::test]
    async fn unreadable_file_refuses_base() {
        if rustix::process::geteuid().is_root() {
            println!("SKIP unreadable_file_refuses_base: running as root");
            return;
        }
        let c = cluster(false);
        let secret = c.pgdata.join("base/1/16400");
        put(&secret, b"hidden");
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let pending = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        let found = pending.problems().first().unwrap();
        assert_eq!(found.path, b"/data/base/1/16400");
        assert_eq!(found.kind, PgBaseProblemKind::Unreadable);
        assert!(pending.commit(&mut w).await.is_err());
        assert_eq!(snapshots(&store).await, 0);
    }

    #[tokio::test]
    async fn a_file_that_vanishes_during_the_walk_is_no_problem() {
        let c = cluster(false);
        put(&c.pgdata.join("base/1/9999"), b"dropped relation");
        let victim = c.pgdata.join("base/1/9999");
        let progress = move |p: &BackupProgress| {
            if p.starting && p.current.ends_with(b"base/1/1259") {
                let _ = fs::remove_file(&victim);
            }
        };
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let mut pending = w
            .backup_pg_base(base(&c), BackupOptions::default(), &progress)
            .await
            .unwrap();
        assert!(pending.problems().is_empty(), "{:?}", pending.problems());
        pending
            .add_label(SPIKE_LABEL.as_bytes(), &map(), stop_meta())
            .unwrap();
        let outcome = pending.commit(&mut w).await.unwrap();
        assert!(!outcome.incomplete);
        assert!(outcome.warnings_total >= 1, "{outcome:?}");
        let mut r = reader(&store).await;
        assert!(
            !paths(&mut r, &outcome.snapshot_id)
                .await
                .contains("data/base/1/9999")
        );
    }

    #[tokio::test]
    async fn a_new_base_reads_every_file_again_whatever_the_parent_says() {
        let c = cluster(false);
        let page = c.pgdata.join("base/1/5555");
        let long_ago = SystemTime::now() - Duration::from_secs(3600);
        let stamp = |path: &Path| {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        };
        for file in [
            "base/1/1259",
            "base/1/5555",
            "global/pg_control",
            "PG_VERSION",
        ] {
            stamp(&c.pgdata.join(file));
        }
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let mut first = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        first
            .add_label(SPIKE_LABEL.as_bytes(), &map(), stop_meta())
            .unwrap();
        let first = first.commit(&mut w).await.unwrap();

        fs::write(&page, b"BBBB").unwrap();
        stamp(&page);
        let parent = ParentTree::open(reader(&store).await, first.snapshot_id)
            .await
            .unwrap();
        let mut w = writer(&store).await;
        let mut second = w
            .backup_pg_base(
                base(&c),
                BackupOptions {
                    parent: Some(parent),
                    ..Default::default()
                },
                &|_| {},
            )
            .await
            .unwrap();
        assert_eq!(second.stats().files_unchanged, 0);
        second
            .add_label(SPIKE_LABEL.as_bytes(), &map(), stop_meta())
            .unwrap();
        let second = second.commit(&mut w).await.unwrap();
        let mut r = reader(&store).await;
        assert_eq!(
            content(&mut r, &second.snapshot_id, "/data/base/1/5555").await,
            b"BBBB"
        );
        assert_eq!(
            content(&mut r, &first.snapshot_id, "/data/base/1/5555").await,
            b"AAAA"
        );
    }

    #[tokio::test]
    async fn the_label_and_the_map_must_agree_with_the_walked_tablespaces() {
        let c = cluster(false);
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let mut pending = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        let other = render_tablespace_map(&[(77, b"/else".to_vec())]);
        let err = pending
            .add_label(SPIKE_LABEL.as_bytes(), &other, stop_meta())
            .unwrap_err();
        assert!(err.to_string().contains("77"), "{err}");
        assert!(pending.add_label(b"", b"", Meta::new()).is_err());
        assert!(pending.add_label(b"not a label", b"", Meta::new()).is_err());
        let clash = Meta::from([("server_version".to_string(), "17".to_string())]);
        assert!(
            pending
                .add_label(SPIKE_LABEL.as_bytes(), b"", clash)
                .is_err()
        );

        pending
            .add_label(SPIKE_LABEL.as_bytes(), b"", stop_meta())
            .unwrap();
        let outcome = pending.commit(&mut w).await.unwrap();
        let mut r = reader(&store).await;
        let all = paths(&mut r, &outcome.snapshot_id).await;
        assert!(
            !all.iter()
                .any(|p| p.starts_with("tablespaces") || p == "tablespace_map"),
            "a tablespace the map lacks is left out: {all:?}"
        );
    }

    #[tokio::test]
    async fn a_base_without_its_label_or_dropped_writes_nothing() {
        let c = cluster(false);
        let store = init_repo(&c.repo).await;
        let mut w = writer(&store).await;
        let pending = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        assert!(pending.commit(&mut w).await.is_err());
        let dropped = w
            .backup_pg_base(base(&c), BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        drop(dropped);
        assert_eq!(snapshots(&store).await, 0);

        let mut wrong = base(&c);
        wrong.key = SourceKey::postgres_wal(SPIKE_SYSID).unwrap();
        assert!(
            w.backup_pg_base(wrong, BackupOptions::default(), &|_| {})
                .await
                .is_err()
        );
        let mut reserved = base(&c);
        reserved.meta.insert("pg_layout".into(), "2".into());
        assert!(
            w.backup_pg_base(reserved, BackupOptions::default(), &|_| {})
                .await
                .is_err()
        );
    }
}
