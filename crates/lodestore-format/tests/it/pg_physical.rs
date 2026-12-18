//! Physical PostgreSQL backups: strict names, headers and text files, and
//! what hostile bytes from a bucket do to them.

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
