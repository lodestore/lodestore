//! The plan of one disk image that a server streams to an agent for a restore
//! (ADR 0009), and the fixed-size record the agent keeps it in on disk.
//!
//! The server is not trusted with the agent's resources: a plan may be hostile
//! or damaged. These pure functions are the only thing that holds the memory
//! and reads of the agent to a bound that does not depend on the disk size:
//! the head is checked against the size the snapshot's config states, runs
//! must follow each other without a gap, no run is longer than
//! [`MAX_IMAGE_RUN`], and every entry is a hole or a location that fits in a
//! pack. Nothing here panics on any input.

use crate::crypto::BlobId;
use crate::image::{IMAGE_CHUNK_SIZE, MAX_IMAGE_SIZE};
use crate::pack::{PACK_MAX_SIZE, PACK_PREFIX_LEN};

/// One record of the table file: a tag, `pack`, `offset`, `enc_len` and `ulen`
/// as little-endian `u32`, and the 32 bytes of the chunk id.
pub const RECORD_LEN: usize = 49;

/// The most entries one run of a plan may carry.
pub const MAX_IMAGE_RUN: usize = 4096;

pub const MAX_IMAGE_CHUNKS: u64 = MAX_IMAGE_SIZE / IMAGE_CHUNK_SIZE;

const TAG_HOLE: u8 = 0;
const TAG_DATA: u8 = 1;

/// A plan the agent refuses; the text names the rule that failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PlanInvalid(pub String);

fn invalid<T>(reason: &str) -> Result<T, PlanInvalid> {
    Err(PlanInvalid(reason.to_owned()))
}

/// Where one chunk of a disk lives. `id` is `None` for a hole, which reads as
/// zeros and has every other field zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkEntry {
    pub pack: u32,
    pub offset: u32,
    pub enc_len: u32,
    pub ulen: u32,
    pub id: Option<BlobId>,
}

impl ChunkEntry {
    pub const HOLE: ChunkEntry = ChunkEntry {
        pack: 0,
        offset: 0,
        enc_len: 0,
        ulen: 0,
        id: None,
    };
}

pub fn chunk_count(size: u64) -> u64 {
    size.div_ceil(IMAGE_CHUNK_SIZE)
}

/// The length of chunk `index` of an image of `size` bytes; `None` past the end.
pub fn chunk_len(size: u64, index: u64) -> Option<u32> {
    if index >= chunk_count(size) {
        return None;
    }
    let before = index.checked_mul(IMAGE_CHUNK_SIZE)?;
    let left = size.checked_sub(before)?;
    u32::try_from(left.min(IMAGE_CHUNK_SIZE)).ok()
}

/// The bytes of the table file of a disk of `size` bytes, known before the plan streams.
pub fn table_bytes(size: u64) -> u64 {
    chunk_count(size).saturating_mul(RECORD_LEN as u64)
}

/// The first message of a plan stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanHead {
    pub disk: String,
    pub size: u64,
    pub chunks: u64,
    pub first_chunk: u64,
}

/// Checks a head against the disk, size and first chunk the agent asked for.
pub fn check_head(
    head: &PlanHead,
    disk: &str,
    size: u64,
    first_chunk: u64,
) -> Result<(), PlanInvalid> {
    if head.disk != disk {
        return invalid("the plan is for another disk");
    }
    if head.size != size {
        return invalid("the plan size differs from the size of the disk");
    }
    if head.size > MAX_IMAGE_SIZE {
        return invalid("the plan is larger than an image may be");
    }
    if head.chunks != chunk_count(head.size) {
        return invalid("the plan chunk count does not match its size");
    }
    if head.first_chunk != first_chunk {
        return invalid("the plan starts at a chunk other than the one asked for");
    }
    if head.first_chunk > head.chunks {
        return invalid("the plan starts past the end of the disk");
    }
    Ok(())
}

/// Checks one entry of chunk `index`: a hole, or a location whose length is the
/// chunk's own and which lies inside one pack.
pub fn check_entry(size: u64, index: u64, entry: &ChunkEntry) -> Result<(), PlanInvalid> {
    let Some(len) = chunk_len(size, index) else {
        return invalid("an entry lies past the end of the disk");
    };
    if entry.id.is_none() {
        let empty = entry.pack == 0 && entry.offset == 0 && entry.enc_len == 0 && entry.ulen == 0;
        return if empty {
            Ok(())
        } else {
            invalid("a hole has a location")
        };
    }
    if entry.ulen != len {
        return invalid("an entry length is not the length of its chunk");
    }
    if entry.enc_len == 0 {
        return invalid("an entry has no stored bytes");
    }
    if u64::from(entry.offset) < PACK_PREFIX_LEN as u64 {
        return invalid("an entry starts inside the pack prefix");
    }
    let end = u64::from(entry.offset) + u64::from(entry.enc_len);
    if end > PACK_MAX_SIZE as u64 {
        return invalid("an entry reaches past the largest pack");
    }
    Ok(())
}

/// Follows a plan stream run by run: runs must be consecutive, bounded and
/// stay inside the part of the disk that was asked for.
#[derive(Debug, Clone)]
pub struct RunCheck {
    size: u64,
    next: u64,
    end: u64,
}

impl RunCheck {
    pub fn new(size: u64, first_chunk: u64, max_chunks: u64) -> Self {
        RunCheck {
            size,
            next: first_chunk,
            end: chunk_count(size).min(first_chunk.saturating_add(max_chunks)),
        }
    }

    /// Checks one run and moves on only if all of it is good.
    pub fn run(&mut self, first: u64, entries: &[ChunkEntry]) -> Result<(), PlanInvalid> {
        if entries.is_empty() {
            return invalid("a run is empty");
        }
        if entries.len() > MAX_IMAGE_RUN {
            return invalid("a run is longer than a run may be");
        }
        if first != self.next {
            return invalid("a run does not follow the one before it");
        }
        let after = u64::try_from(entries.len())
            .ok()
            .and_then(|n| first.checked_add(n))
            .filter(|&after| after <= self.end);
        let Some(after) = after else {
            return invalid("a run goes past the end of the plan");
        };
        for (index, entry) in (first..after).zip(entries) {
            check_entry(self.size, index, entry)?;
        }
        self.next = after;
        Ok(())
    }

    /// The first chunk the next run must start at.
    pub fn next(&self) -> u64 {
        self.next
    }

    pub fn finished(&self) -> bool {
        self.next == self.end
    }
}

pub fn encode_record(entry: &ChunkEntry) -> [u8; RECORD_LEN] {
    let mut out = [0u8; RECORD_LEN];
    let Some(id) = entry.id else {
        return out;
    };
    let bytes = [TAG_DATA]
        .into_iter()
        .chain(entry.pack.to_le_bytes())
        .chain(entry.offset.to_le_bytes())
        .chain(entry.enc_len.to_le_bytes())
        .chain(entry.ulen.to_le_bytes())
        .chain(id);
    for (dst, src) in out.iter_mut().zip(bytes) {
        *dst = src;
    }
    out
}

/// Reads a record back; only what [`encode_record`] writes is accepted.
pub fn decode_record(bytes: &[u8; RECORD_LEN]) -> Result<ChunkEntry, PlanInvalid> {
    let short = || PlanInvalid("a table record is too short".to_owned());
    let (&tag, rest) = bytes.split_first().ok_or_else(short)?;
    match tag {
        TAG_HOLE if rest.iter().all(|&b| b == 0) => Ok(ChunkEntry::HOLE),
        TAG_HOLE => invalid("a table hole has bytes set"),
        TAG_DATA => {
            let (pack, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
            let (offset, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
            let (enc_len, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
            let (ulen, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
            let (id, _) = rest.split_first_chunk::<32>().ok_or_else(short)?;
            Ok(ChunkEntry {
                pack: u32::from_le_bytes(*pack),
                offset: u32::from_le_bytes(*offset),
                enc_len: u32::from_le_bytes(*enc_len),
                ulen: u32::from_le_bytes(*ulen),
                id: Some(*id),
            })
        }
        _ => invalid("a table record has an unknown tag"),
    }
}
