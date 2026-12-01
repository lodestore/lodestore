use lodestore_format::image::{
    ChunkRef, IMAGE_CHUNK_SIZE, MAX_IMAGE_SIZE, parse_layout, segment_nodes,
};
use lodestore_format::pack::{PACK_MAX_SIZE, PACK_PREFIX_LEN};
use lodestore_format::restore_table::{
    ChunkEntry, MAX_IMAGE_CHUNKS, MAX_IMAGE_RUN, PlanHead, PlanInvalid, RECORD_LEN, RunCheck,
    check_entry, check_head, chunk_count, chunk_len, decode_record, encode_record, table_bytes,
};
use proptest::prelude::*;

const C: u64 = IMAGE_CHUNK_SIZE;
const PREFIX: u32 = PACK_PREFIX_LEN as u32;
const PACK_MAX: u32 = PACK_MAX_SIZE as u32;

fn entry_for(chunk: &ChunkRef, size: u64, index: u64) -> ChunkEntry {
    match chunk {
        ChunkRef::Zero => ChunkEntry::HOLE,
        ChunkRef::Data(id) => ChunkEntry {
            pack: u32::try_from(index).unwrap(),
            offset: PREFIX + 7,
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
        for entry in &entries {
            let back = decode_record(&encode_record(entry)).unwrap();
            assert_eq!(&back, entry);
            table.push(back);
        }
    }
    assert!(check.finished());
    assert_eq!(check.next(), chunks.len() as u64);

    let ids: Vec<ChunkRef> = table
        .iter()
        .map(|e| e.id.map_or(ChunkRef::Zero, ChunkRef::Data))
        .collect();
    assert_eq!(ids, layout.chunk_table().unwrap());
    assert_eq!(ids, chunks);
}

type Runs = Vec<(u64, Vec<ChunkEntry>)>;

#[derive(Debug, Clone)]
struct Plan {
    size: u64,
    first: u64,
    max: u64,
    runs: Runs,
}

fn slot() -> impl Strategy<Value = Option<([u8; 32], u32, u32, u32)>> {
    prop::option::of((
        any::<[u8; 32]>(),
        any::<u32>(),
        PREFIX..=PACK_MAX - (1 << 22),
        1u32..=1 << 22,
    ))
}

fn plans() -> impl Strategy<Value = Plan> {
    (
        1u64..=20,
        1..=C,
        prop::collection::vec(slot(), 20),
        any::<u64>(),
        1u64..=24,
        prop::collection::vec(1usize..=6, 20),
    )
        .prop_map(|(n, last, slots, start, max, lens)| {
            let size = (n - 1) * C + last;
            let first = start % (n + 1);
            let end = n.min(first + max);
            let entries: Vec<ChunkEntry> = (first..end)
                .map(|i| match slots[usize::try_from(i).unwrap()] {
                    None => ChunkEntry::HOLE,
                    Some((id, pack, offset, enc_len)) => ChunkEntry {
                        pack,
                        offset,
                        enc_len,
                        ulen: chunk_len(size, i).unwrap(),
                        id: Some(id),
                    },
                })
                .collect();
            let mut runs = Vec::new();
            let (mut at, mut k) = (0usize, 0usize);
            while at < entries.len() {
                let len = lens[k % lens.len()].min(entries.len() - at);
                runs.push((first + at as u64, entries[at..at + len].to_vec()));
                at += len;
                k += 1;
            }
            Plan {
                size,
                first,
                max,
                runs,
            }
        })
}

fn drive(plan: &Plan, runs: &Runs) -> Result<bool, PlanInvalid> {
    let mut check = RunCheck::new(plan.size, plan.first, plan.max);
    for (first, entries) in runs {
        check.run(*first, entries)?;
    }
    Ok(check.finished())
}

fn covered(plan: &Plan, runs: &Runs) -> u64 {
    plan.first + runs.iter().map(|r| r.1.len() as u64).sum::<u64>()
}

fn pick_entry(runs: &mut Runs, pick: usize, data: bool) -> Option<&mut ChunkEntry> {
    let mut found: Vec<&mut ChunkEntry> = runs
        .iter_mut()
        .flat_map(|(_, e)| e.iter_mut())
        .filter(|e| e.id.is_some() == data)
        .collect();
    if found.is_empty() {
        return None;
    }
    let at = pick % found.len();
    Some(found.swap_remove(at))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn restore_table_hostile_runs(
        plan in plans(),
        mutation in 0u8..=10,
        pick in any::<usize>(),
    ) {
        prop_assert_eq!(drive(&plan, &plan.runs), Ok(true));

        let mut runs = plan.runs.clone();
        let expect_err = match mutation {
            0 => {
                prop_assume!(!runs.is_empty());
                let at = pick % runs.len();
                runs[at].0 += 1;
                true
            }
            1 => {
                prop_assume!(!runs.is_empty());
                let at = pick % runs.len();
                prop_assume!(runs[at].0 > 0);
                runs[at].0 -= 1;
                true
            }
            2 => {
                let at = pick % (runs.len() + 1);
                let first = runs.get(at).map_or(covered(&plan, &runs), |r| r.0);
                runs.insert(at, (first, Vec::new()));
                true
            }
            3 => {
                let Some(e) = pick_entry(&mut runs, pick, true) else {
                    return Ok(());
                };
                e.ulen = if pick % 2 == 0 { e.ulen.wrapping_add(1) } else { 0 };
                true
            }
            4 => {
                let Some(e) = pick_entry(&mut runs, pick, true) else {
                    return Ok(());
                };
                e.enc_len = 0;
                true
            }
            5 => {
                let Some(e) = pick_entry(&mut runs, pick, true) else {
                    return Ok(());
                };
                e.offset = u32::try_from(pick % PACK_PREFIX_LEN).unwrap();
                true
            }
            6 => {
                let Some(e) = pick_entry(&mut runs, pick, true) else {
                    return Ok(());
                };
                if pick % 2 == 0 {
                    e.offset = u32::MAX;
                    e.enc_len = u32::MAX;
                } else {
                    e.offset = PACK_MAX - e.enc_len + 1;
                }
                true
            }
            7 => {
                let Some(e) = pick_entry(&mut runs, pick, false) else {
                    return Ok(());
                };
                match pick % 4 {
                    0 => e.pack = 1,
                    1 => e.offset = 1,
                    2 => e.enc_len = 1,
                    _ => e.ulen = 1,
                }
                true
            }
            8 => {
                let next = covered(&plan, &runs);
                runs.push((next, vec![ChunkEntry::HOLE]));
                true
            }
            9 => {
                prop_assume!(!runs.is_empty());
                runs.pop();
                false
            }
            _ => {
                prop_assume!(!runs.is_empty());
                let at = pick % runs.len();
                runs[at].1 = vec![ChunkEntry::HOLE; MAX_IMAGE_RUN + 1];
                true
            }
        };
        let outcome = drive(&plan, &runs);
        if expect_err {
            prop_assert!(outcome.is_err(), "accepted: {outcome:?}");
        } else {
            prop_assert_eq!(outcome, Ok(false));
        }
    }

    #[test]
    fn restore_table_hostile_heads(
        disk in "[a-z]{1,3}",
        size in prop_oneof![
            Just(0u64),
            Just(MAX_IMAGE_SIZE),
            Just(MAX_IMAGE_SIZE + 1),
            0..64 * C,
            any::<u64>(),
        ],
        first_chunk in prop_oneof![0u64..30, any::<u64>()],
        wrong_disk in any::<bool>(),
        size_delta in prop_oneof![Just(0u64), Just(1), any::<u64>()],
        chunks_delta in prop_oneof![Just(0i8), Just(1), Just(-1), any::<i8>()],
        first_delta in prop_oneof![Just(0u64), Just(1), any::<u64>()],
    ) {
        let head_size = size.wrapping_add(size_delta);
        let head = PlanHead {
            disk: if wrong_disk { format!("{disk}x") } else { disk.clone() },
            size: head_size,
            chunks: chunk_count(head_size).wrapping_add_signed(i64::from(chunks_delta)),
            first_chunk: first_chunk.wrapping_add(first_delta),
        };
        let valid = !wrong_disk
            && size_delta == 0
            && size <= MAX_IMAGE_SIZE
            && chunks_delta == 0
            && first_delta == 0
            && first_chunk <= chunk_count(size);
        prop_assert_eq!(check_head(&head, &disk, size, first_chunk).is_ok(), valid);
    }

    #[test]
    fn restore_table_record_roundtrip(
        id in prop::option::of(any::<[u8; 32]>()),
        pack in any::<u32>(),
        offset in any::<u32>(),
        enc_len in any::<u32>(),
        ulen in any::<u32>(),
    ) {
        let entry = id.map_or(ChunkEntry::HOLE, |id| ChunkEntry {
            pack,
            offset,
            enc_len,
            ulen,
            id: Some(id),
        });
        prop_assert_eq!(decode_record(&encode_record(&entry)), Ok(entry));
    }

    #[test]
    fn restore_table_decode_any_bytes(
        tag in prop_oneof![Just(0u8), Just(1), Just(2), any::<u8>()],
        rest in prop::collection::vec(any::<u8>(), RECORD_LEN - 1),
        zero_rest in any::<bool>(),
    ) {
        let mut bytes = [0u8; RECORD_LEN];
        bytes[0] = tag;
        if !zero_rest {
            bytes[1..].copy_from_slice(&rest);
        }
        match decode_record(&bytes) {
            Ok(entry) => {
                prop_assert!(tag <= 1);
                prop_assert_eq!(entry.id.is_some(), tag == 1);
                prop_assert_eq!(encode_record(&entry), bytes);
            }
            Err(_) => {
                prop_assert!(tag > 1 || (tag == 0 && bytes[1..].iter().any(|&b| b != 0)));
            }
        }
    }
}

#[test]
fn restore_table_sizes() {
    assert_eq!(MAX_IMAGE_CHUNKS, 4_194_304);
    assert_eq!(table_bytes(MAX_IMAGE_SIZE), 205_520_896);
    assert_eq!(table_bytes(0), 0);
    assert_eq!(table_bytes(1), RECORD_LEN as u64);
    assert_eq!(chunk_len(C + 5, 0), Some(u32::try_from(C).unwrap()));
    assert_eq!(chunk_len(C + 5, 1), Some(5));
    assert_eq!(chunk_len(C + 5, 2), None);
    assert_eq!(chunk_len(0, 0), None);
    assert_eq!(chunk_len(C, u64::MAX), None);
}

#[test]
fn restore_table_entry_bounds() {
    let data = |offset: u32, enc_len: u32| ChunkEntry {
        pack: 0,
        offset,
        enc_len,
        ulen: u32::try_from(C).unwrap(),
        id: Some([9; 32]),
    };
    assert!(check_entry(C, 0, &data(PREFIX, 1)).is_ok());
    assert!(check_entry(C, 0, &data(PREFIX - 1, 1)).is_err());
    assert!(check_entry(C, 0, &data(PACK_MAX - 10, 10)).is_ok());
    assert!(check_entry(C, 0, &data(PACK_MAX - 10, 11)).is_err());
    assert!(check_entry(C, 0, &data(u32::MAX, u32::MAX)).is_err());
    assert!(
        check_entry(C, 1, &ChunkEntry::HOLE).is_err(),
        "past the end"
    );
}

#[test]
fn restore_table_run_limits() {
    let long = MAX_IMAGE_RUN as u64;
    let size = (long + 10) * C;
    let holes = |n: usize| vec![ChunkEntry::HOLE; n];

    let mut check = RunCheck::new(size, 0, u64::MAX);
    assert!(check.run(0, &holes(MAX_IMAGE_RUN)).is_ok());
    assert!(check.run(long, &holes(MAX_IMAGE_RUN + 1)).is_err());
    assert_eq!(check.next(), long, "a refused run moves nothing");
    assert!(check.run(long, &holes(10)).is_ok());
    assert!(check.finished());
    assert!(check.run(size / C, &holes(1)).is_err());

    let mut bounded = RunCheck::new(size, 5, 3);
    assert!(bounded.run(5, &holes(4)).is_err(), "past max_chunks");
    assert!(bounded.run(5, &holes(3)).is_ok());
    assert!(bounded.finished());

    assert!(RunCheck::new(size, size / C, 100).finished());
    assert!(!RunCheck::new(size, size / C + 1, 100).finished());
}
