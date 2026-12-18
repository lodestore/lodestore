//! The parsers of a physical PostgreSQL backup, fed hostile bytes.

use lodestore_format::pb;
use lodestore_format::pg_physical::{
    self, Lsn, MAX_BATCH_BYTES, MAX_BATCH_FILES, MAX_HISTORY_ENTRIES, PgdataEntry, WalName,
};
use prost::Message;

const SEG_16_MIB: u64 = 16 << 20;

/// The first byte picks the segment size (a power of two from 256 KiB to
/// 8 GiB, so invalid sizes are tried too), the bytes up to the first NUL are a
/// file name, and what follows is the first page of a segment. A name that
/// parses renders back to the same bytes.
pub fn pg_names(data: &[u8]) {
    let Some((&size, rest)) = data.split_first() else {
        return;
    };
    let seg_size = 1u64 << (18 + u32::from(size) % 16);
    let (name, page) = rest.split_at(rest.iter().position(|&b| b == 0).unwrap_or(rest.len()));
    let page = page.get(1..).unwrap_or_default();
    let parsed = pg_physical::parse_wal_name(name, seg_size);
    if let Some(parsed) = parsed {
        assert!(pg_physical::valid_seg_size(seg_size) || matches!(parsed, WalName::History { .. }));
        assert_eq!(parsed.file_name(seg_size).as_bytes(), name);
        assert_ne!(parsed.tli(), 0);
    }
    if let Some(header) = pg_physical::parse_long_page_header(page)
        && let Some(name) = parsed
    {
        for sysid in [header.sysid, !header.sysid] {
            let checked = pg_physical::check_segment_header(&header, &name, sysid, seg_size);
            if checked.is_ok() {
                assert_eq!(sysid, header.sysid);
                assert!(header.info & pg_physical::XLP_LONG_HEADER != 0);
                assert!((1..=name.tli()).contains(&header.tli));
                assert_eq!(u64::from(header.seg_size), seg_size);
            }
        }
    }
    if let Ok(text) = std::str::from_utf8(rest)
        && let Some(lsn) = Lsn::parse(text)
    {
        assert_eq!(lsn.to_string(), text);
        let _ = pg_physical::end_segment(lsn, seg_size);
    }
}

/// A `backup_label` and a `.backup` file, with the segment size of 16 MiB
/// known (first bit set) or not. What parses is internally consistent.
pub fn pg_label(data: &[u8]) {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let seg_size = (flags & 1 == 1).then_some(SEG_16_MIB);
    if let Ok(label) = pg_physical::parse_backup_label(rest, seg_size) {
        assert!(label.from_primary);
        assert_eq!(label.start_file.len(), 24);
        assert_ne!(label.start_tli, 0);
        if let Some(size) = seg_size {
            assert_eq!(
                label.start_file,
                pg_physical::walfile_name(
                    label.start_tli,
                    pg_physical::segno_of(label.start_lsn, size),
                    size
                )
            );
        }
    }
    if let Ok(file) = pg_physical::parse_backup_file(rest, seg_size) {
        assert!(file.stop_lsn >= file.label.start_lsn);
        assert_ne!(file.stop_tli, 0);
        assert_eq!(file.stop_file.len(), 24);
    }
    if let Ok(text) = std::str::from_utf8(rest) {
        let _ = pg_physical::parse_pg_time(text);
    }
}

/// The first byte picks the timeline of a `.history` file; the rest is read as
/// a `.history` file and as a `tablespace_map`, which renders back to what it
/// parsed to.
pub fn pg_history(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let tli = if pick & 1 == 1 {
        5000
    } else {
        u32::from(pick >> 1) + 1
    };
    if let Ok(entries) = pg_physical::parse_history(rest, tli) {
        assert!((1..=MAX_HISTORY_ENTRIES).contains(&entries.len()));
        assert!(
            entries
                .iter()
                .all(|e| e.parent_tli != 0 && e.parent_tli < tli)
        );
        assert!(
            entries.windows(2).all(|w| {
                w[0].parent_tli < w[1].parent_tli && w[0].switch_lsn <= w[1].switch_lsn
            })
        );
    }
    if let Ok(entries) = pg_physical::parse_tablespace_map(rest) {
        assert!(
            entries
                .iter()
                .all(|(oid, path)| *oid != 0 && !path.is_empty())
        );
        let text = pg_physical::render_tablespace_map(&entries);
        assert_eq!(pg_physical::parse_tablespace_map(&text).ok(), Some(entries));
    }
    for is_dir in [false, true] {
        if pg_physical::pgdata_entry(rest, is_dir) == PgdataEntry::EmptyDir {
            assert!(!rest.contains(&b'\\'));
        }
    }
}

/// A tree as the root of a WAL batch, the files of `wal/` or the root of a
/// base: what checks out holds to the limits and the digest does not panic.
pub fn pg_layout(data: &[u8]) {
    let Ok(tree) = pb::Tree::decode(data) else {
        return;
    };
    let _ = pg_physical::check_wal_batch_root(&tree.nodes);
    for hint in [None, Some(SEG_16_MIB)] {
        if let Ok(batch) = pg_physical::check_wal_batch(&tree.nodes, hint) {
            assert!((1..=MAX_BATCH_FILES).contains(&batch.files.len()));
            assert!(batch.files.iter().map(|(_, n)| n.size).sum::<u64>() <= MAX_BATCH_BYTES);
            for (name, node) in &batch.files {
                let _ = pg_physical::wal_content_digest(node);
                if let Some(size) = batch.seg_size {
                    assert_eq!(name.file_name(size).as_bytes(), node.name.as_slice());
                }
            }
        }
    }
    if let Ok(top) = pg_physical::check_base_top(&tree.nodes) {
        assert_eq!(top.data.name, pg_physical::DATA_DIR);
    }
    if let Ok(found) = pg_physical::check_tablespaces(&tree.nodes) {
        assert!(found.iter().all(|(oid, _)| *oid != 0));
    }
    let _ = pg_physical::find_backup_label(&tree.nodes);
}
