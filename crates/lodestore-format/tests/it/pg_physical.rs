//! Physical PostgreSQL backups: strict names, headers and text files, and
//! what hostile bytes from a bucket do to them.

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
