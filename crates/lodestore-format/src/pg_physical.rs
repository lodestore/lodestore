//! Physical PostgreSQL backups: the names of the files of a WAL archive, the
//! header of a WAL segment, the text files PostgreSQL writes around a base
//! backup, and the layouts of the base tree and of a WAL batch.
//!
//! ```text
//! base   /data/...            PGDATA, /data/backup_label from pg_backup_stop
//!        /tablespaces/<oid>/  the location of each tablespace
//!        /tablespace_map      spcmapfile as PostgreSQL returned it
//!        /config/...          configuration files kept outside PGDATA
//! batch  /wal/<file>          flat archive files: segments, .partial,
//!                             .history and .backup
//! ```
//!
//! The layout is a one-way decision (`pg_layout` = `1`). Everything here reads
//! what an agent wrote into a bucket, so every parser takes bytes, never
//! panics, and refuses what it does not know.

use std::collections::BTreeSet;
use std::fmt;

use crate::error::{Error, Result};

pub const META_PG_LAYOUT: &str = "pg_layout";
pub const PG_LAYOUT_VERSION: &str = "1";

pub const DATA_DIR: &[u8] = b"data";
pub const TABLESPACES_DIR: &[u8] = b"tablespaces";
pub const TABLESPACE_MAP: &[u8] = b"tablespace_map";
pub const CONFIG_DIR: &[u8] = b"config";
pub const WAL_DIR: &[u8] = b"wal";
pub const BACKUP_LABEL: &[u8] = b"backup_label";

pub const MIN_SEG_SIZE: u64 = 1 << 20;
pub const MAX_SEG_SIZE: u64 = 1 << 30;

pub const MAX_LABEL_SIZE: usize = 64 << 10;
pub const MAX_BACKUP_FILE_SIZE: usize = 64 << 10;
pub const MAX_HISTORY_SIZE: usize = 1 << 20;
/// The most data lines a `.history` file may hold.
pub const MAX_HISTORY_ENTRIES: usize = 1024;
/// The most timelines one stream may have; the server and the window model
/// share this limit with [`MAX_HISTORY_ENTRIES`].
pub const MAX_TIMELINES: usize = 1024;
pub const MAX_TABLESPACE_MAP_SIZE: usize = 1 << 20;
pub const MAX_BATCH_FILES: usize = 256;
pub const MAX_BATCH_BYTES: u64 = 4 << 30;

fn bad(object: &'static str, reason: impl Into<String>) -> Error {
    Error::corrupt(object, reason)
}

/// A power of two from 1 MiB to 1 GiB: the sizes `initdb --wal-segsize` takes.
pub fn valid_seg_size(size: u64) -> bool {
    size.is_power_of_two() && (MIN_SEG_SIZE..=MAX_SEG_SIZE).contains(&size)
}

/// How many segments one `xlogid` (the middle part of a file name) holds.
fn segs_per_xlogid(seg_size: u64) -> Option<u64> {
    valid_seg_size(seg_size).then(|| 0x1_0000_0000 / seg_size)
}

fn hex_digit(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'A'..=b'F' => Some(u32::from(c - b'A') + 10),
        _ => None,
    }
}

/// Upper-case hex of at most eight digits, without a sign or a prefix.
fn hex_u32(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.len() > 8 {
        return None;
    }
    digits
        .iter()
        .try_fold(0u32, |acc, &c| Some((acc << 4) | hex_digit(c)?))
}

/// A write-ahead log position, as `X/X` in PostgreSQL's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lsn(pub u64);

impl Lsn {
    /// `X/X` in upper-case hex, one to eight digits a half and no leading
    /// zeros: the one spelling PostgreSQL prints.
    pub fn parse(text: &str) -> Option<Lsn> {
        let (hi, lo) = text.split_once('/')?;
        let half = |s: &str| {
            let bytes = s.as_bytes();
            if bytes.len() > 1 && bytes.first() == Some(&b'0') {
                return None;
            }
            hex_u32(bytes)
        };
        Some(Lsn((u64::from(half(hi)?) << 32) | u64::from(half(lo)?)))
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}/{:X}", self.0 >> 32, self.0 & 0xFFFF_FFFF)
    }
}

/// The number of the segment that holds `lsn`. A size that is not
/// [`valid_seg_size`] gives 0.
pub fn segno_of(lsn: Lsn, seg_size: u64) -> u64 {
    lsn.0.checked_div(seg_size).unwrap_or(0)
}

/// The first position of segment `segno`.
pub fn seg_start(segno: u64, seg_size: u64) -> Option<Lsn> {
    segno.checked_mul(seg_size).map(Lsn)
}

/// The last segment a base backup needs. `stop` is where `pg_backup_stop`
/// ended the backup; the backup ends before that byte, so a stop exactly on a
/// segment boundary needs the segment before it. This is not what
/// `pg_walfile_name(stop)` says on PostgreSQL 17 and 18.
pub fn end_segment(stop: Lsn, seg_size: u64) -> Option<u64> {
    if !valid_seg_size(seg_size) {
        return None;
    }
    Some(segno_of(Lsn(stop.0.checked_sub(1)?), seg_size))
}

/// A file name of a WAL archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WalName {
    Segment { tli: u32, segno: u64 },
    Partial { tli: u32, segno: u64 },
    History { tli: u32 },
    Backup { tli: u32, segno: u64, offset: u32 },
}

fn segment_name(name: &[u8], seg_size: u64) -> Option<(u32, u64)> {
    let per = segs_per_xlogid(seg_size)?;
    if name.len() != 24 {
        return None;
    }
    let tli = hex_u32(name.get(..8)?)?;
    let log = hex_u32(name.get(8..16)?)?;
    let seg = hex_u32(name.get(16..)?)?;
    if tli == 0 || u64::from(seg) >= per {
        return None;
    }
    let segno = u64::from(log)
        .checked_mul(per)?
        .checked_add(u64::from(seg))?;
    Some((tli, segno))
}

/// Parses a name from the archive: `^[0-9A-F]{24}$`, that with `.partial`,
/// `^[0-9A-F]{8}\.history$` or `^[0-9A-F]{24}\.[0-9A-F]{8}\.backup$`. The
/// timeline is at least 1, and the segment and the offset lie inside what a
/// cluster of `seg_size` can name. Any other spelling gives `None`.
pub fn parse_wal_name(name: &[u8], seg_size: u64) -> Option<WalName> {
    match name.len() {
        16 => {
            let tli = hex_u32(name.strip_suffix(b".history")?)?;
            (tli != 0).then_some(WalName::History { tli })
        }
        24 => {
            let (tli, segno) = segment_name(name, seg_size)?;
            Some(WalName::Segment { tli, segno })
        }
        32 => {
            let (tli, segno) = segment_name(name.strip_suffix(b".partial")?, seg_size)?;
            Some(WalName::Partial { tli, segno })
        }
        40 => {
            let rest = name.strip_suffix(b".backup")?;
            let (tli, segno) = segment_name(rest.get(..24)?, seg_size)?;
            let tail = rest.get(24..)?.strip_prefix(b".")?;
            let offset = hex_u32(tail)?;
            if tail.len() != 8 || u64::from(offset) >= seg_size {
                return None;
            }
            Some(WalName::Backup { tli, segno, offset })
        }
        _ => None,
    }
}

/// The name of segment `segno` of timeline `tli`. `seg_size` has to be
/// [`valid_seg_size`]; the result for any other size is not a name.
pub fn walfile_name(tli: u32, segno: u64, seg_size: u64) -> String {
    let per = segs_per_xlogid(seg_size).unwrap_or(1);
    format!(
        "{tli:08X}{:08X}{:08X}",
        segno.checked_div(per).unwrap_or(0),
        segno.checked_rem(per).unwrap_or(0)
    )
}

/// The name of the `.backup` file of the backup that started at `start`.
pub fn backup_file_name(tli: u32, start: Lsn, seg_size: u64) -> String {
    let offset = start.0.checked_rem(seg_size).unwrap_or(0);
    WalName::Backup {
        tli,
        segno: segno_of(start, seg_size),
        offset: u32::try_from(offset).unwrap_or(0),
    }
    .file_name(seg_size)
}

impl WalName {
    /// The spelling [`parse_wal_name`] takes back.
    pub fn file_name(&self, seg_size: u64) -> String {
        match *self {
            WalName::Segment { tli, segno } => walfile_name(tli, segno, seg_size),
            WalName::Partial { tli, segno } => {
                format!("{}.partial", walfile_name(tli, segno, seg_size))
            }
            WalName::History { tli } => format!("{tli:08X}.history"),
            WalName::Backup { tli, segno, offset } => {
                format!("{}.{offset:08X}.backup", walfile_name(tli, segno, seg_size))
            }
        }
    }

    pub fn tli(&self) -> u32 {
        match *self {
            WalName::Segment { tli, .. }
            | WalName::Partial { tli, .. }
            | WalName::History { tli }
            | WalName::Backup { tli, .. } => tli,
        }
    }
}

pub const XLP_LONG_HEADER: u16 = 0x0002;
/// The bytes of the long page header that starts every segment.
pub const LONG_PAGE_HEADER_LEN: usize = 40;

/// The long page header of the first page of a segment. `xlp_magic` is not
/// kept: it differs between PostgreSQL versions and says nothing the other
/// fields do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongPageHeader {
    pub info: u16,
    pub tli: u32,
    pub pageaddr: u64,
    pub sysid: u64,
    pub seg_size: u32,
    pub xlog_blcksz: u32,
}

fn le<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// Reads the little-endian header at the start of `first_page`; `None` when
/// fewer than [`LONG_PAGE_HEADER_LEN`] bytes are there.
pub fn parse_long_page_header(first_page: &[u8]) -> Option<LongPageHeader> {
    Some(LongPageHeader {
        info: u16::from_le_bytes(le(first_page, 2)?),
        tli: u32::from_le_bytes(le(first_page, 4)?),
        pageaddr: u64::from_le_bytes(le(first_page, 8)?),
        sysid: u64::from_le_bytes(le(first_page, 24)?),
        seg_size: u32::from_le_bytes(le(first_page, 32)?),
        xlog_blcksz: u32::from_le_bytes(le(first_page, 36)?),
    })
}

/// What a segment's first page says that its name or its stream does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderMismatch {
    /// The name is not that of a segment: only segments have the header.
    NotSegment,
    NotLong,
    Tli,
    PageAddr,
    SegSize,
    Sysid,
}

/// Checks the first page of a segment (or `.partial`) against its name, the
/// segment size of the cluster and the system identifier of the stream.
///
/// The page's timeline may be lower than the name's: the first segment of a
/// timeline starts as a copy of the parent's last one, and PostgreSQL itself
/// only requires timelines not to go back from page to page.
pub fn check_segment_header(
    h: &LongPageHeader,
    name: &WalName,
    sysid: u64,
    seg_size: u64,
) -> std::result::Result<(), HeaderMismatch> {
    let (tli, segno) = match *name {
        WalName::Segment { tli, segno } | WalName::Partial { tli, segno } => (tli, segno),
        _ => return Err(HeaderMismatch::NotSegment),
    };
    if h.info & XLP_LONG_HEADER == 0 {
        return Err(HeaderMismatch::NotLong);
    }
    if h.tli == 0 || h.tli > tli {
        return Err(HeaderMismatch::Tli);
    }
    if seg_start(segno, seg_size).map(|l| l.0) != Some(h.pageaddr) {
        return Err(HeaderMismatch::PageAddr);
    }
    if !valid_seg_size(seg_size) || u64::from(h.seg_size) != seg_size {
        return Err(HeaderMismatch::SegSize);
    }
    if h.sysid != sysid {
        return Err(HeaderMismatch::Sysid);
    }
    Ok(())
}
