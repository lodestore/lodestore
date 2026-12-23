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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::pb;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
/// only requires timelines not to go back from page to page. Where a lower
/// page timeline is legitimate, the recovery window (`pg_chain`) decides with
/// the history at hand.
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

fn dec_u32(text: &str) -> Option<u32> {
    let canonical = !text.is_empty()
        && text.bytes().all(|c| c.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    if canonical { text.parse().ok() } else { None }
}

fn dec_digits(digits: &[u8]) -> Option<i64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.iter().try_fold(0i64, |acc, &c| {
        acc.checked_mul(10)?.checked_add(i64::from(c - b'0'))
    })
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `YYYY-MM-DD HH:MM:SS[.ffffff] ZONE` as PostgreSQL prints the times of a
/// backup, in milliseconds since the Unix epoch. The zone is `UTC`, `GMT` or
/// a numeric offset (`+03`, `-0530`); a zone by name (`CET`) cannot be told
/// from the text alone, and gives `None`.
pub fn parse_pg_time(text: &str) -> Option<i64> {
    let mut parts = text.split(' ');
    let (date, time, zone) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let date = date.as_bytes();
    if date.len() != 10 || date.get(4) != Some(&b'-') || date.get(7) != Some(&b'-') {
        return None;
    }
    let year = dec_digits(date.get(..4)?)?;
    let month = dec_digits(date.get(5..7)?)?;
    let day = dec_digits(date.get(8..)?)?;
    if year < 1 || !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    let time = time.as_bytes();
    if time.get(2) != Some(&b':') || time.get(5) != Some(&b':') {
        return None;
    }
    let hour = dec_digits(time.get(..2)?)?;
    let minute = dec_digits(time.get(3..5)?)?;
    let second = dec_digits(time.get(6..8)?)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let millis = match time.get(8..)? {
        [] => 0,
        [b'.', fraction @ ..] if (1..=6).contains(&fraction.len()) => {
            dec_digits(fraction)?;
            (0..3).try_fold(0i64, |acc, i| {
                let digit = fraction.get(i).map_or(Some(0), |c| dec_digits(&[*c]))?;
                Some(acc * 10 + digit)
            })?
        }
        _ => return None,
    };
    let offset = match zone.as_bytes() {
        b"UTC" | b"GMT" => 0,
        [sign @ (b'+' | b'-'), digits @ ..] => {
            let (hours, minutes) = match digits.len() {
                2 => (dec_digits(digits)?, 0),
                4 => (dec_digits(digits.get(..2)?)?, dec_digits(digits.get(2..)?)?),
                _ => return None,
            };
            if hours > 23 || minutes > 59 {
                return None;
            }
            let seconds = hours * 3600 + minutes * 60;
            if *sign == b'-' { -seconds } else { seconds }
        }
        _ => return None,
    };
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some((seconds - offset) * 1000 + millis)
}

const LABEL_KEYS: [&str; 12] = [
    "START WAL LOCATION",
    "STOP WAL LOCATION",
    "CHECKPOINT LOCATION",
    "BACKUP METHOD",
    "BACKUP FROM",
    "START TIME",
    "LABEL",
    "START TIMELINE",
    "STOP TIME",
    "STOP TIMELINE",
    "INCREMENTAL FROM LSN",
    "INCREMENTAL FROM TLI",
];
const STOP_KEYS: [&str; 3] = ["STOP WAL LOCATION", "STOP TIME", "STOP TIMELINE"];

/// The fields of a `backup_label`, as `pg_backup_stop` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupLabel {
    pub start_lsn: Lsn,
    pub start_file: String,
    pub start_tli: u32,
    pub checkpoint_lsn: Lsn,
    pub method: String,
    pub from_primary: bool,
    pub start_time_ms: Option<i64>,
    pub label: String,
}

/// A `.backup` file: the label of the backup and where it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFile {
    pub label: BackupLabel,
    pub stop_lsn: Lsn,
    pub stop_file: String,
    pub stop_tli: u32,
    pub stop_time_ms: Option<i64>,
}

type Fields<'a> = BTreeMap<&'a str, &'a str>;

fn key_values<'a>(object: &'static str, bytes: &'a [u8], max: usize) -> Result<Fields<'a>> {
    if bytes.len() > max {
        return Err(bad(object, format!("larger than {max} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad(object, "not UTF-8"))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| bad(object, "the last line is not terminated"))?;
    let mut fields = Fields::new();
    for line in body.split('\n') {
        let (key, value) = line
            .split_once(": ")
            .ok_or_else(|| bad(object, "a line is not `KEY: value`"))?;
        if !LABEL_KEYS.contains(&key) {
            return Err(bad(object, format!("unknown key `{key}`")));
        }
        if fields.insert(key, value).is_some() {
            return Err(bad(object, format!("`{key}` is given twice")));
        }
    }
    Ok(fields)
}

fn field<'a>(object: &'static str, fields: &Fields<'a>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .copied()
        .ok_or_else(|| bad(object, format!("`{key}` is missing")))
}

fn timeline(object: &'static str, text: &str) -> Result<u32> {
    dec_u32(text)
        .filter(|tli| *tli != 0)
        .ok_or_else(|| bad(object, "a timeline is not a number from 1"))
}

/// `X/X (file NAME)`; the file has to be the segment of the position on the
/// timeline, when the size of the segments is known.
fn location(
    object: &'static str,
    text: &str,
    tli: u32,
    seg_size: Option<u64>,
) -> Result<(Lsn, String)> {
    let (lsn, file) = text
        .split_once(' ')
        .and_then(|(lsn, rest)| Some((Lsn::parse(lsn)?, rest.strip_prefix("(file ")?)))
        .and_then(|(lsn, rest)| Some((lsn, rest.strip_suffix(')')?)))
        .ok_or_else(|| bad(object, "a location is not `X/X (file NAME)`"))?;
    let fits = match seg_size {
        Some(size) => valid_seg_size(size) && file == walfile_name(tli, segno_of(lsn, size), size),
        None => {
            file.len() == 24
                && file.bytes().all(|c| hex_digit(c).is_some())
                && hex_u32(file.as_bytes().get(..8).unwrap_or_default()) == Some(tli)
        }
    };
    if !fits {
        return Err(bad(object, "the file of a location is not its segment"));
    }
    Ok((lsn, file.to_owned()))
}

fn label_of(
    object: &'static str,
    fields: &Fields<'_>,
    seg_size: Option<u64>,
) -> Result<BackupLabel> {
    if fields.contains_key("INCREMENTAL FROM LSN") || fields.contains_key("INCREMENTAL FROM TLI") {
        return Err(bad(object, "an incremental backup is not supported"));
    }
    let from_primary = match field(object, fields, "BACKUP FROM")? {
        "primary" => true,
        "standby" => return Err(bad(object, "a backup from a standby is not supported")),
        _ => return Err(bad(object, "`BACKUP FROM` is not primary")),
    };
    let method = field(object, fields, "BACKUP METHOD")?;
    if method != "streamed" {
        return Err(bad(object, "`BACKUP METHOD` is not streamed"));
    }
    let start_tli = timeline(object, field(object, fields, "START TIMELINE")?)?;
    let (start_lsn, start_file) = location(
        object,
        field(object, fields, "START WAL LOCATION")?,
        start_tli,
        seg_size,
    )?;
    let checkpoint_lsn = Lsn::parse(field(object, fields, "CHECKPOINT LOCATION")?)
        .ok_or_else(|| bad(object, "`CHECKPOINT LOCATION` is not a position"))?;
    Ok(BackupLabel {
        start_lsn,
        start_file,
        start_tli,
        checkpoint_lsn,
        method: method.to_owned(),
        from_primary,
        start_time_ms: parse_pg_time(field(object, fields, "START TIME")?),
        label: field(object, fields, "LABEL")?.to_owned(),
    })
}

/// Reads a `backup_label` of PostgreSQL 15 to 18. With `seg_size` the file
/// named in `START WAL LOCATION` is checked against the position.
pub fn parse_backup_label(bytes: &[u8], seg_size: Option<u64>) -> Result<BackupLabel> {
    const OBJECT: &str = "backup_label";
    let fields = key_values(OBJECT, bytes, MAX_LABEL_SIZE)?;
    if STOP_KEYS.iter().any(|key| fields.contains_key(key)) {
        return Err(bad(
            OBJECT,
            "a backup_label does not say where the backup ended",
        ));
    }
    label_of(OBJECT, &fields, seg_size)
}

/// Reads the `.backup` file PostgreSQL archives when a backup ends.
pub fn parse_backup_file(bytes: &[u8], seg_size: Option<u64>) -> Result<BackupFile> {
    const OBJECT: &str = "backup history file";
    let fields = key_values(OBJECT, bytes, MAX_BACKUP_FILE_SIZE)?;
    let label = label_of(OBJECT, &fields, seg_size)?;
    let stop_tli = timeline(OBJECT, field(OBJECT, &fields, "STOP TIMELINE")?)?;
    let (stop_lsn, stop_file) = location(
        OBJECT,
        field(OBJECT, &fields, "STOP WAL LOCATION")?,
        stop_tli,
        seg_size,
    )?;
    if stop_lsn < label.start_lsn {
        return Err(bad(OBJECT, "the backup ends before it starts"));
    }
    Ok(BackupFile {
        stop_time_ms: parse_pg_time(field(OBJECT, &fields, "STOP TIME")?),
        label,
        stop_lsn,
        stop_file,
        stop_tli,
    })
}

/// One line of a `.history` file: the timeline `parent_tli` ended at
/// `switch_lsn`, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub parent_tli: u32,
    pub switch_lsn: Lsn,
    pub reason: String,
}

/// Reads the `.history` file of timeline `tli`: at least one and at most
/// [`MAX_HISTORY_ENTRIES`] lines `parent<TAB>position<TAB>reason`, parents
/// rising and below `tli`, switch points never going back. Blank lines and
/// `#` comments are skipped.
pub fn parse_history(bytes: &[u8], tli: u32) -> Result<Vec<HistoryEntry>> {
    const OBJECT: &str = "timeline history";
    if bytes.len() > MAX_HISTORY_SIZE {
        return Err(bad(OBJECT, format!("larger than {MAX_HISTORY_SIZE} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad(OBJECT, "not UTF-8"))?;
    let mut entries: Vec<HistoryEntry> = Vec::new();
    for line in text.split('\n') {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if entries.len() >= MAX_HISTORY_ENTRIES {
            return Err(bad(
                OBJECT,
                format!("more than {MAX_HISTORY_ENTRIES} lines"),
            ));
        }
        let mut fields = line.splitn(3, '\t');
        let parent_tli = fields.next().and_then(dec_u32).filter(|t| *t != 0);
        let switch_lsn = fields.next().and_then(Lsn::parse);
        let (Some(parent_tli), Some(switch_lsn)) = (parent_tli, switch_lsn) else {
            return Err(bad(
                OBJECT,
                "a line is not `timeline<TAB>position<TAB>reason`",
            ));
        };
        if parent_tli >= tli {
            return Err(bad(
                OBJECT,
                "a parent is not below the timeline of the file",
            ));
        }
        if let Some(last) = entries.last()
            && (parent_tli <= last.parent_tli || switch_lsn < last.switch_lsn)
        {
            return Err(bad(OBJECT, "parents do not rise or switch points go back"));
        }
        entries.push(HistoryEntry {
            parent_tli,
            switch_lsn,
            reason: fields.next().unwrap_or_default().to_owned(),
        });
    }
    if entries.is_empty() {
        return Err(bad(OBJECT, "the file names no parent"));
    }
    Ok(entries)
}

/// The longest line of a `tablespace_map` PostgreSQL reads whole.
const MAX_TABLESPACE_LINE: usize = 1023;

/// Reads a `tablespace_map` the way PostgreSQL does: lines `oid path`, a
/// backslash makes the next byte part of the path. Oids are canonical, above
/// zero and unique, paths not empty.
pub fn parse_tablespace_map(bytes: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    const OBJECT: &str = "tablespace_map";
    if bytes.len() > MAX_TABLESPACE_MAP_SIZE {
        return Err(bad(
            OBJECT,
            format!("larger than {MAX_TABLESPACE_MAP_SIZE} bytes"),
        ));
    }
    let mut out: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut line: Vec<u8> = Vec::new();
    let mut escaped = false;
    for &byte in bytes {
        if byte == 0 || (!escaped && byte == b'\r') {
            return Err(bad(OBJECT, "a NUL or an unescaped carriage return"));
        }
        if !escaped && byte == b'\n' {
            let (oid, path) =
                split_space(&line).ok_or_else(|| bad(OBJECT, "a line is not `oid path`"))?;
            let oid = std::str::from_utf8(oid)
                .ok()
                .and_then(dec_u32)
                .filter(|oid| *oid != 0 && seen.insert(*oid))
                .ok_or_else(|| bad(OBJECT, "an oid is not canonical, is zero or is repeated"))?;
            if path.is_empty() {
                return Err(bad(OBJECT, "a path is empty"));
            }
            out.push((oid, path.to_vec()));
            line.clear();
        } else if !escaped && byte == b'\\' {
            escaped = true;
        } else {
            if line.len() >= MAX_TABLESPACE_LINE {
                return Err(bad(OBJECT, "a line is too long"));
            }
            line.push(byte);
            escaped = false;
        }
    }
    if !line.is_empty() || escaped {
        return Err(bad(OBJECT, "the last line is not terminated"));
    }
    Ok(out)
}

fn split_space(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = line.iter().position(|&b| b == b' ')?;
    Some((line.get(..at)?, line.get(at.checked_add(1)?..)?))
}

/// The `tablespace_map` text for `entries`: what [`parse_tablespace_map`]
/// reads back.
pub fn render_tablespace_map(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (oid, path) in entries {
        out.extend(format!("{oid} ").bytes());
        for &byte in path {
            if matches!(byte, b'\n' | b'\r' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b'\n');
    }
    out
}

/// What a base backup does with one entry of PGDATA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgdataEntry {
    Keep,
    Skip,
    /// The directory is stored, empty: PostgreSQL needs it, and rebuilds or
    /// refills what is in it.
    EmptyDir,
}

/// Files of the PGDATA root that belong to a running server or to the backup
/// it was started from. The first two are the label and map of this backup,
/// which are stored as `/data/backup_label` and `/tablespace_map`.
const ROOT_SKIP: [&[u8]; 11] = [
    b"backup_label",
    b"tablespace_map",
    b"backup_label.old",
    b"backup_manifest",
    b"backup_manifest.tmp",
    b"postmaster.pid",
    b"postmaster.opts",
    b"recovery.signal",
    b"standby.signal",
    b"postgresql.auto.conf.tmp",
    b"current_logfiles.tmp",
];
const ROOT_EMPTY: [&[u8]; 9] = [
    b"pg_wal",
    b"pg_tblspc",
    b"pg_dynshmem",
    b"pg_notify",
    b"pg_replslot",
    b"pg_serial",
    b"pg_snapshots",
    b"pg_stat_tmp",
    b"pg_subtrans",
];

/// `t<backend>_<relation>[_fsm|_vm|_init][.<segment>]`: a temporary relation.
fn is_temp_relation(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b"t") else {
        return false;
    };
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    let backend = digits(rest);
    let Some(rest) = rest.get(backend..).and_then(|r| r.strip_prefix(b"_")) else {
        return false;
    };
    let relation = digits(rest);
    let Some(mut rest) = rest.get(relation..) else {
        return false;
    };
    for fork in [&b"_fsm"[..], b"_vm", b"_init"] {
        if let Some(after) = rest.strip_prefix(fork) {
            rest = after;
            break;
        }
    }
    if let Some(segment) = rest.strip_prefix(b".") {
        return backend > 0
            && relation > 0
            && !segment.is_empty()
            && segment.iter().all(u8::is_ascii_digit);
    }
    backend > 0 && relation > 0 && rest.is_empty()
}

/// Whether the walker of a base backup keeps the entry at `rel`, a path
/// below PGDATA (or below the location of a tablespace), without a leading
/// slash. The list is that of PostgreSQL's own `BASE_BACKUP`, and files of a
/// restore that must not come back (`recovery.signal`).
pub fn pgdata_entry(rel: &[u8], is_dir: bool) -> PgdataEntry {
    let parts: Vec<&[u8]> = rel
        .split(|&b| b == b'/')
        .filter(|p| !p.is_empty())
        .collect();
    let (Some(first), Some(last)) = (parts.first(), parts.last()) else {
        return PgdataEntry::Keep;
    };
    if parts.iter().any(|p| p.starts_with(b"pgsql_tmp")) {
        return PgdataEntry::Skip;
    }
    if parts.len() == 1 {
        if ROOT_SKIP.contains(first) {
            return PgdataEntry::Skip;
        }
        if ROOT_EMPTY.contains(first) {
            return PgdataEntry::EmptyDir;
        }
    } else if ROOT_EMPTY.contains(first) {
        return PgdataEntry::Skip;
    }
    if !is_dir && last.starts_with(b"pg_internal.init") {
        return PgdataEntry::Skip;
    }
    if !is_dir && is_temp_relation(last) && in_database_dir(&parts) {
        return PgdataEntry::Skip;
    }
    PgdataEntry::Keep
}

/// `base/<oid>/<file>` or `PG_<version>/<oid>/<file>`.
fn in_database_dir(parts: &[&[u8]]) -> bool {
    let [top, db, _] = parts else {
        return false;
    };
    (*top == b"base" || top.starts_with(b"PG_"))
        && !db.is_empty()
        && db.iter().all(u8::is_ascii_digit)
}

/// A plain file of a batch or of the base: no extents, links, subtrees,
/// attributes or hard-link group, which the digest and the restore of an
/// archive file do not account for.
fn check_plain_file(object: &'static str, node: &pb::Node) -> Result<()> {
    let plain = node.r#type == pb::NodeType::File as i32
        && node.sparse_extents.is_empty()
        && node.link_target.is_empty()
        && node.subtrees.is_empty()
        && node.xattrs.is_empty()
        && node.hardlink_group == 0;
    if plain {
        Ok(())
    } else {
        Err(bad(object, "an entry is not a plain regular file"))
    }
}

fn check_dir(object: &'static str, node: &pb::Node) -> Result<()> {
    let plain = node.r#type == pb::NodeType::Dir as i32
        && node.content.is_empty()
        && node.sparse_extents.is_empty()
        && node.link_target.is_empty();
    if plain {
        Ok(())
    } else {
        Err(bad(object, "an entry is not a directory"))
    }
}

/// The root of a WAL batch is `wal/`, a directory, and nothing else.
pub fn check_wal_batch_root(root: &[pb::Node]) -> Result<&pb::Node> {
    const OBJECT: &str = "WAL batch";
    let [wal] = root else {
        return Err(bad(OBJECT, "the root is not the directory `wal` alone"));
    };
    if wal.name != WAL_DIR {
        return Err(bad(OBJECT, "the root is not the directory `wal` alone"));
    }
    check_dir(OBJECT, wal)?;
    Ok(wal)
}

/// The files of a checked batch, in the order of the tree.
#[derive(Debug)]
pub struct WalBatchFiles<'a> {
    /// The size of the segments in the batch, or the hint when it has none.
    pub seg_size: Option<u64>,
    pub files: Vec<(WalName, &'a pb::Node)>,
}

fn segment_shaped(name: &[u8]) -> bool {
    let stem = name.strip_suffix(b".partial").unwrap_or(name);
    stem.len() == 24 && stem.iter().all(|&c| hex_digit(c).is_some())
}

/// Checks the children of `wal/`: one to [`MAX_BATCH_FILES`] flat plain
/// files with archive names, no name twice, segments and `.partial` files all
/// of one size (that of `seg_size_hint`, when it is given) from 1 MiB to
/// 1 GiB, `.history` up to [`MAX_HISTORY_SIZE`], `.backup` up to
/// [`MAX_BACKUP_FILE_SIZE`], [`MAX_BATCH_BYTES`] in all. A `.backup` name
/// cannot be told from an offset without a size, so a batch of `.backup` and
/// `.history` files alone needs the hint.
pub fn check_wal_batch<'a>(
    wal: &'a [pb::Node],
    seg_size_hint: Option<u64>,
) -> Result<WalBatchFiles<'a>> {
    const OBJECT: &str = "WAL batch";
    if wal.is_empty() || wal.len() > MAX_BATCH_FILES {
        return Err(bad(
            OBJECT,
            format!("not from 1 to {MAX_BATCH_FILES} files"),
        ));
    }
    if seg_size_hint.is_some_and(|size| !valid_seg_size(size)) {
        return Err(bad(OBJECT, "the segment size is not valid"));
    }
    let mut seg_size = seg_size_hint;
    let mut total = 0u64;
    for node in wal {
        check_plain_file(OBJECT, node)?;
        total = total
            .checked_add(node.size)
            .filter(|total| *total <= MAX_BATCH_BYTES)
            .ok_or_else(|| bad(OBJECT, format!("more than {MAX_BATCH_BYTES} bytes")))?;
        if segment_shaped(&node.name) && *seg_size.get_or_insert(node.size) != node.size {
            return Err(bad(OBJECT, "a segment is not of the size of the others"));
        }
    }
    if seg_size.is_some_and(|size| !valid_seg_size(size)) {
        return Err(bad(OBJECT, "the size of the segments is not valid"));
    }
    let mut seen = BTreeSet::new();
    let mut files = Vec::with_capacity(wal.len());
    for node in wal {
        let name = parse_wal_name(&node.name, seg_size.unwrap_or(0))
            .ok_or_else(|| bad(OBJECT, "a file name is not an archive name"))?;
        if !seen.insert(&node.name) {
            return Err(bad(OBJECT, "a name is in the batch twice"));
        }
        let limit = match name {
            WalName::History { .. } => MAX_HISTORY_SIZE as u64,
            WalName::Backup { .. } => MAX_BACKUP_FILE_SIZE as u64,
            WalName::Segment { .. } | WalName::Partial { .. } => u64::MAX,
        };
        if node.size > limit {
            return Err(bad(OBJECT, "a history or backup file is too large"));
        }
        files.push((name, node));
    }
    Ok(WalBatchFiles { seg_size, files })
}

/// Identifies what a file holds: BLAKE3 of the size, the sparse extents and
/// the chunk ids, each part with its count or length in front. Two files with
/// the same bytes have the same digest, and a different size or a hole with
/// the same chunks does not.
pub fn wal_content_digest(node: &pb::Node) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&node.size.to_le_bytes());
    hasher.update(&(node.sparse_extents.len() as u64).to_le_bytes());
    for extent in &node.sparse_extents {
        hasher.update(&extent.offset.to_le_bytes());
        hasher.update(&extent.length.to_le_bytes());
    }
    hasher.update(&(node.content.len() as u64).to_le_bytes());
    for id in &node.content {
        hasher.update(&(id.len() as u64).to_le_bytes());
        hasher.update(id);
    }
    hasher.finalize().into()
}

/// The root of a base backup, by its parts.
#[derive(Debug)]
pub struct BaseTop<'a> {
    pub data: &'a pb::Node,
    pub tablespaces: Option<&'a pb::Node>,
    pub tablespace_map: Option<&'a pb::Node>,
    pub config: Option<&'a pb::Node>,
}

/// Checks the root of a base backup: `data` (a directory, required),
/// `tablespaces`, `config` (directories), `tablespace_map` (a file up to
/// [`MAX_TABLESPACE_MAP_SIZE`]), each at most once, and nothing else.
pub fn check_base_top(root: &[pb::Node]) -> Result<BaseTop<'_>> {
    const OBJECT: &str = "base backup";
    let (mut data, mut tablespaces, mut tablespace_map, mut config) = (None, None, None, None);
    for node in root {
        let slot = match node.name.as_slice() {
            n if n == DATA_DIR => &mut data,
            n if n == TABLESPACES_DIR => &mut tablespaces,
            n if n == TABLESPACE_MAP => &mut tablespace_map,
            n if n == CONFIG_DIR => &mut config,
            _ => return Err(bad(OBJECT, "the root holds an entry that is not of a base")),
        };
        if slot.replace(node).is_some() {
            return Err(bad(OBJECT, "an entry of the root is there twice"));
        }
        if node.name == TABLESPACE_MAP {
            check_plain_file(OBJECT, node)?;
            if node.size > MAX_TABLESPACE_MAP_SIZE as u64 {
                return Err(bad(OBJECT, "the tablespace map is too large"));
            }
        } else {
            check_dir(OBJECT, node)?;
        }
    }
    let data = data.ok_or_else(|| bad(OBJECT, "the root has no `data`"))?;
    Ok(BaseTop {
        data,
        tablespaces,
        tablespace_map,
        config,
    })
}

/// The children of `tablespaces`: directories named by a canonical oid above
/// zero, each once.
pub fn check_tablespaces(nodes: &[pb::Node]) -> Result<Vec<(u32, &pb::Node)>> {
    const OBJECT: &str = "base backup";
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        let oid = std::str::from_utf8(&node.name)
            .ok()
            .and_then(dec_u32)
            .filter(|oid| *oid != 0 && seen.insert(*oid))
            .ok_or_else(|| bad(OBJECT, "a tablespace is not named by its oid, or twice"))?;
        check_dir(OBJECT, node)?;
        out.push((oid, node));
    }
    Ok(out)
}

/// The `backup_label` among the children of `data`: one plain file up to
/// [`MAX_LABEL_SIZE`].
pub fn find_backup_label(data: &[pb::Node]) -> Result<&pb::Node> {
    const OBJECT: &str = "base backup";
    let mut found = data.iter().filter(|node| node.name == BACKUP_LABEL);
    let node = found
        .next()
        .ok_or_else(|| bad(OBJECT, "`data` holds no backup_label"))?;
    if found.next().is_some() {
        return Err(bad(OBJECT, "`data` holds two backup_label"));
    }
    check_plain_file(OBJECT, node)?;
    if node.size > MAX_LABEL_SIZE as u64 {
        return Err(bad(OBJECT, "the backup_label is too large"));
    }
    Ok(node)
}
