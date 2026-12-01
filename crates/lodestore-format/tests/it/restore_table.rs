use lodestore_format::image::{ChunkRef, IMAGE_CHUNK_SIZE, parse_layout, segment_nodes};
use lodestore_format::pack::PACK_PREFIX_LEN;
use lodestore_format::restore_table::{
    ChunkEntry, RunCheck, chunk_count, chunk_len, decode_record, encode_record,
};

const C: u64 = IMAGE_CHUNK_SIZE;

fn entry_for(chunk: &ChunkRef, size: u64, index: u64) -> ChunkEntry {
    match chunk {
        ChunkRef::Zero => ChunkEntry::HOLE,
        ChunkRef::Data(id) => ChunkEntry {
            pack: u32::try_from(index).unwrap(),
            offset: u32::try_from(PACK_PREFIX_LEN).unwrap() + 7,
            enc_len: 1000 + u32::try_from(index).unwrap(),
            ulen: chunk_len(size, index).unwrap(),
            id: Some(*id),
        },
    }
}

#[test]
fn restore_table_layout_roundtrip() {
    let size = 6 * C + 12_345;
    let chunks: Vec<ChunkRef> = [Some(1u8), None, Some(3), Some(4), None, None, Some(7)]
        .into_iter()
        .map(|n| n.map_or(ChunkRef::Zero, |n| ChunkRef::Data([n; 32])))
        .collect();
    assert_eq!(chunk_count(size), chunks.len() as u64);

    let layout = parse_layout(&segment_nodes(size, &chunks, 3).unwrap()).unwrap();
    assert_eq!(layout.segments.len(), 3);

    let mut check = RunCheck::new(size, 0, u64::MAX);
    let mut table = Vec::new();
    let mut next = 0u64;
    for index in 0..layout.segments.len() {
        let segment = layout.segment_chunks(index).unwrap();
        let entries: Vec<ChunkEntry> = segment
            .iter()
            .enumerate()
            .map(|(k, c)| entry_for(c, size, next + k as u64))
            .collect();
        check.run(next, &entries).unwrap();
        next += entries.len() as u64;
        for (entry, chunk) in entries.iter().zip(&segment) {
            let record = encode_record(entry);
            let back = decode_record(&record).unwrap();
            assert_eq!(&back, entry);
            table.push((back, *chunk));
        }
    }
    assert!(check.finished());
    assert_eq!(check.next(), chunks.len() as u64);

    let ids: Vec<ChunkRef> = table
        .iter()
        .map(|(e, _)| e.id.map_or(ChunkRef::Zero, ChunkRef::Data))
        .collect();
    assert_eq!(ids, layout.chunk_table().unwrap());
    assert_eq!(ids, chunks);
}
