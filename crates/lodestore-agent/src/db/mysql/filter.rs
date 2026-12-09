//! What a restore changes in a dump on its way to the client: nothing may
//! leave the binary log, nothing may touch the schema the dump came from,
//! and no event of the restored schema may run.
//!
//! The filter reads the stream the way the client that will run it does: the
//! same quotes, escapes, comments and delimiter, byte by byte, so a boundary
//! the client sees is a boundary the filter sees. Only statements that start
//! in one of the forms the dump clients print are let through; the text of
//! an object (an event, a routine, a trigger) is opaque to the filter and
//! cannot end a statement early. Memory stays at a few KiB whatever the size
//! of the dump.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Write};
use std::ops::Range;

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use super::dump::Tail;
use super::objects::{Kind, MAX_JOURNAL_BYTES, MAX_OBJECTS};
use super::trigger;
use crate::db::quote::{NameError, mysql_ident, mysql_text};

/// The most of a statement that is looked at before it is let through or
/// refused; the rest of a longer statement is lexed and passed on.
const LOOK: usize = 4096;
/// The bytes after the one being read that the lexer needs to see.
const AHEAD: usize = 64;
/// The most of a trigger header that is held to rewrite its names.
const MAX_HEADER: usize = 64 << 10;
const MAX_REFS: usize = 16;
const SANDBOX: &[u8] = b"/*M!999999\\- enable the sandbox mode */";
const SQL_LOG_BIN: &[u8] = b"SET @@SESSION.SQL_LOG_BIN= 0;";
const SQL_LOG_BIN_TAIL: &[u8] = b"SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;";
const CURRENT_USER: &[u8] = b"CURRENT_USER";
/// The part of an object the hash reads before it streams the rest: the
/// definer is in front of it and the status of an event within `LOOK`.
const HEAD_CAP: usize = LOOK + 64;
/// The end of a statement that is held back until it is known to be the end.
const FRAME_TAIL: usize = 16;
const EVENT_PREFIX: &[u8] = b"/*!50106 CREATE*/ ";
const DEFINER_PREFIX: &[u8] = b"/*!50117 DEFINER=";
const DELIMITER_BYTES: &[u8] = b";|$@%^&~!?:,=<>+.";
const MODE_ANSI: [&str; 7] = [
    "ansi_quotes",
    "ansi",
    "db2",
    "maxdb",
    "mssql",
    "oracle",
    "postgresql",
];
const SET_TARGETS: [&str; 11] = [
    "names",
    "time_zone",
    "sql_mode",
    "character_set_client",
    "character_set_results",
    "collation_connection",
    "autocommit",
    "foreign_key_checks",
    "unique_checks",
    "sql_notes",
    "note_verbosity",
];
/// Storage engines whose table is a link to another server, reached as an
/// account the table names, the server of the restore itself among them.
pub(super) const LINK_ENGINES: [&str; 4] = ["FEDERATED", "FEDERATEDX", "CONNECT", "SPIDER"];
/// Character sets in which no byte of a multibyte character is below 0x80, so a backslash or a quote is always itself.
pub(super) const SESSION_CHARSETS: [&str; 33] = [
    "armscii8", "ascii", "binary", "cp1250", "cp1251", "cp1256", "cp1257", "cp850", "cp852",
    "cp866", "dec8", "eucjpms", "euckr", "gb2312", "geostd8", "greek", "hebrew", "hp8", "keybcs2",
    "koi8r", "koi8u", "latin1", "latin2", "latin5", "latin7", "macce", "macroman", "swe7",
    "tis620", "ujis", "utf8", "utf8mb3", "utf8mb4",
];
const MAX_SAVED_CS: usize = 64;
const CHARSET_COMMAND: &str = "a line of the dump starts with the client command charset";
const NAMED: [&[u8]; 14] = [
    b"DROP TABLE IF EXISTS ",
    b"DROP SEQUENCE IF EXISTS ",
    b"DROP VIEW IF EXISTS ",
    b"DROP FUNCTION IF EXISTS ",
    b"DROP PROCEDURE IF EXISTS ",
    b"DROP EVENT IF EXISTS ",
    b"DROP TRIGGER IF EXISTS ",
    b"CREATE TABLE ",
    b"CREATE SEQUENCE ",
    b"CREATE VIEW ",
    b"LOCK TABLES ",
    b"INSERT INTO ",
    b"ALTER TABLE ",
    b"DO SETVAL(",
];

/// The client that runs the dump. They differ in what starts an executable
/// comment: `/*M!` is one for MariaDB and a plain comment for MySQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Client {
    Mysql,
    Mariadb,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct FilterReport {
    /// The events that would have run on the restored schema.
    pub enabled_events: Vec<String>,
    /// The dump ended with the line the dump client prints last.
    pub completed: bool,
    /// Objects whose text names the source schema before a dot, the first
    /// `MAX_REFS` of them.
    pub source_refs: Vec<String>,
    /// How many objects name it.
    pub source_ref_total: usize,
    /// The definer each object had in the dump, which the server got as
    /// `CURRENT_USER`.
    pub definers: Vec<DefinerEntry>,
}

/// The definer an object had in the dump: an account, or a role of MariaDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Definer {
    Account { user: String, host: String },
    Role(String),
}

/// One object of the dump that had a definer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DefinerEntry {
    pub(super) kind: Kind,
    pub(super) name: String,
    pub(super) definer: Definer,
    /// The hash of the statement as the filter let it through, in the form
    /// `create_digest` reads out of `SHOW CREATE`.
    pub(super) digest: [u8; 32],
    /// A view as the server was given it.
    pub(super) text: Option<Vec<u8>>,
}

/// An object statement in flight: its definer is replaced, its hash grows
/// with the bytes that follow.
struct Pending {
    kind: Kind,
    name: String,
    definer: Definer,
    digest: Digester,
    text: Option<Vec<u8>>,
}

/// Where an object of the output is, in the lines the client counts.
struct ObjectLines {
    first: u64,
    last: u64,
    label: String,
}

/// Where the objects of the output were, once the filter is gone.
pub(crate) struct ObjectMap {
    lines: Vec<ObjectLines>,
    statement_at: Option<(u64, String)>,
    out_lines: u64,
}

impl ObjectMap {
    pub(crate) fn object_at(&self, line: u64) -> Option<String> {
        object_at(
            &self.lines,
            self.statement_at.as_ref(),
            self.out_lines,
            line,
        )
    }
}

fn object_at(
    lines: &[ObjectLines],
    statement_at: Option<&(u64, String)>,
    out_lines: u64,
    line: u64,
) -> Option<String> {
    lines
        .iter()
        .find(|object| (object.first..=object.last).contains(&line))
        .map(|object| object.label.clone())
        .or_else(|| {
            statement_at
                .filter(|(first, _)| (*first..=out_lines + 1).contains(&line))
                .map(|(_, label)| label.clone())
        })
}

/// What `sql_mode` does to the lexing of the client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Mode {
    no_backslash_escapes: bool,
    ansi_quotes: bool,
}

pub(super) fn session_charset_ok(name: &str) -> bool {
    SESSION_CHARSETS
        .iter()
        .any(|cs| cs.eq_ignore_ascii_case(name))
}

/// The state of the client's parser between two bytes.
struct Lex {
    delimiter: Vec<u8>,
    /// Inside a literal or a quoted name: the quote character.
    quote: u8,
    /// Inside `/* ... */`.
    block: bool,
    /// Inside `/*! ... */` (or `/*M! ... */` for MariaDB), which is code.
    exec: bool,
    /// After `-- ` or `#`, up to the end of the line.
    line_comment: bool,
    /// No statement text yet: whitespace and comments only since the last
    /// delimiter.
    empty: bool,
    /// A comment other than a whole line starting with `-- ` or `#` stands
    /// in front of the statement. The MySQL client keeps such a comment in
    /// its buffer, the MariaDB client drops it unless it runs with
    /// `--comments`, and a `DELIMITER` after it is a command for the one and
    /// not for the other.
    commented: bool,
    /// The byte before the next one, a newline at the start.
    prev: u8,
    mode: Mode,
    saved: Option<Mode>,
    old: Option<Mode>,
}

/// The last word of code, as far as the words read after it matter.
#[derive(Clone, Copy, PartialEq)]
enum After {
    Other,
    /// `DATA` or `INDEX`: `DIRECTORY` after it puts a table outside the data
    /// directory.
    Location,
    /// `DEFINER`, which `=` makes a definer clause.
    Definer,
    /// `ENGINE`: the name after it, with or without `=`, is a storage engine.
    Engine,
}

enum Judged {
    Keep,
    Replace(Vec<u8>),
    Drop,
}

pub(crate) struct RestoreFilter<W: Write> {
    inner: W,
    source: String,
    target: String,
    /// The names as they are, for the headers of triggers.
    source_name: String,
    target_name: String,
    client: Client,
    lex: Lex,
    /// The character set of the session as the dump left it, and the one each
    /// variable of the dump saved it as.
    client_cs: String,
    saved_cs: HashMap<String, String>,
    /// Bytes received and not yet read: the end of the input stays here
    /// until `AHEAD` bytes follow it.
    ahead: Vec<u8>,
    out: Vec<u8>,
    /// The start of the statement being read, up to `LOOK` bytes, held until
    /// its form is judged.
    head: Vec<u8>,
    holding: bool,
    /// How much of the statement is held: `LOOK`, or `MAX_HEADER` for a
    /// trigger whose header has not ended by then.
    cap: usize,
    /// The bytes of the statement read so far, and where the last name of the
    /// source schema before a dot was seen and where the header of a trigger
    /// ends.
    read: usize,
    ref_at: usize,
    header_len: usize,
    first: bool,
    header: bool,
    tail: Tail,
    enabled_events: Vec<String>,
    /// The run of name characters just read in code, and the backtick-quoted
    /// name being read: to see the source schema before a dot.
    word: Vec<u8>,
    quoted: Vec<u8>,
    ref_seen: bool,
    /// The word of code being read, up to 32 bytes, the last word that matters
    /// and the definer clauses of the statement, of which only the one the
    /// filter rewrites may be there.
    keyword: Vec<u8>,
    after: After,
    definer_clauses: usize,
    definer_rewritten: bool,
    object: Option<String>,
    refs: Vec<String>,
    ref_total: usize,
    pending: Option<Pending>,
    definers: Vec<DefinerEntry>,
    seen: BTreeSet<(Kind, String)>,
    view_bytes: usize,
    /// How many bytes at the end of the held head are the delimiter.
    head_delim: usize,
    /// The newlines written out so far, and the objects by their lines.
    out_lines: u64,
    lines: Vec<ObjectLines>,
    statement_at: Option<(u64, String)>,
    /// The header line that leaves the binary log is gone, so is its tail.
    log_bin_dropped: bool,
    #[cfg(test)]
    cur: Vec<u8>,
    #[cfg(test)]
    splits: Vec<Vec<u8>>,
    #[cfg(test)]
    max_head: usize,
}

fn fail(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_string())
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// The length of the backtick-quoted name at the start of `text` and the
/// name; a doubled backtick is one.
fn quoted_name(text: &[u8]) -> Option<(usize, String)> {
    let mut name = Vec::new();
    let mut at = 1;
    text.first().filter(|&&b| b == b'`')?;
    while let Some(&b) = text.get(at) {
        at += 1;
        if b != b'`' {
            name.push(b);
        } else if text.get(at) == Some(&b'`') {
            name.push(b'`');
            at += 1;
        } else {
            return Some((at, String::from_utf8_lossy(&name).into_owned()));
        }
    }
    None
}

/// A backtick-quoted name at the start of `text` that no schema qualifies.
fn plain_name(text: &[u8]) -> bool {
    quoted_name(text).is_some_and(|(len, _)| text.get(len) != Some(&b'.'))
}

/// A line that starts with the client command `charset`.
fn charset_command(line: &[u8]) -> bool {
    starts_with_ci(line, b"charset") && !line.get(7).is_some_and(|&b| is_word(b))
}

/// Whether `text` holds the word `char`, `character` or `charset`; leading
/// digits of a word are dropped, because the server reads the version of an
/// executable comment without a space before the word that follows it.
fn names_a_charset(text: &[u8]) -> bool {
    text.split(|&b| !is_word(b)).any(|word| {
        let digits = word.iter().take_while(|b| b.is_ascii_digit()).count();
        let word = &word[digits..];
        [&b"char"[..], b"character", b"charset"]
            .iter()
            .any(|w| word.eq_ignore_ascii_case(w))
    })
}

fn word_len(text: &[u8]) -> usize {
    text.iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count()
}

fn starts_with_ci(text: &[u8], word: &[u8]) -> bool {
    text.len() >= word.len() && text[..word.len()].eq_ignore_ascii_case(word)
}

/// The length of `/*!NNNNN ` or `/*M!NNNNNN ` at the start of `text`.
fn exec_open(text: &[u8]) -> Option<usize> {
    let (rest, lead) = match text.strip_prefix(b"/*!") {
        Some(rest) => (rest, 3),
        None => (text.strip_prefix(b"/*M!")?, 4),
    };
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    ((5..=6).contains(&digits) && rest.get(digits) == Some(&b' ')).then_some(lead + digits + 1)
}

/// The length of a definer that is `` `user`@`host` `` or one role in
/// backticks (MariaDB), at the start of `text`.
fn account_len(text: &[u8]) -> Option<usize> {
    let (user, _) = quoted_name(text)?;
    match text[user..].strip_prefix(b"@") {
        Some(host) => Some(user + 1 + quoted_name(host)?.0),
        None => Some(user),
    }
}

/// `CREATE DEFINER=`u`@`h` ` and the length of it.
fn definer(text: &[u8]) -> Option<usize> {
    let rest = text.strip_prefix(b"CREATE DEFINER=")?;
    let account = account_len(rest)?;
    rest[account..].strip_prefix(b" ")?;
    Some(b"CREATE DEFINER=".len() + account + 1)
}

fn routine_kind(text: &[u8]) -> bool {
    [
        &b"PROCEDURE "[..],
        b"FUNCTION ",
        b"AGGREGATE FUNCTION ",
        b"TRIGGER ",
    ]
    .iter()
    .any(|kind| text.starts_with(kind))
}

/// What follows `CREATE*/ `: an optional `/*!NNNNN DEFINER=`u`@`h`*/ ` and
/// the executable comment that opens the object.
fn create_chain(text: &[u8]) -> bool {
    let Some(mut rest) = exec_open(text).map(|n| &text[n..]) else {
        return false;
    };
    if let Some(after) = rest.strip_prefix(b"DEFINER=") {
        let Some(account) = account_len(after) else {
            return false;
        };
        let Some(after) = after[account..].strip_prefix(b"*/ ") else {
            return false;
        };
        let Some(n) = exec_open(after) else {
            return false;
        };
        rest = &after[n..];
    }
    routine_kind(rest)
}

/// A `SET` the dump clients print, by what it sets.
fn set_form(rest: &[u8]) -> bool {
    if let Some(after) = rest.strip_prefix(b"@@") {
        return starts_with_ci(after, b"session.sql_log_bin");
    }
    if rest.first() == Some(&b'@') {
        return true;
    }
    let word = String::from_utf8_lossy(&rest[..word_len(rest)]).to_ascii_lowercase();
    SET_TARGETS.contains(&word.as_str())
}

/// Whether a statement of the dump starts in a form the dump clients print.
/// `text` is the statement without the `/*!NNNNN ` that opens it, if any.
fn known_start(text: &[u8]) -> bool {
    if let Some(rest) = text.strip_prefix(b"SET ") {
        return set_form(rest);
    }
    if let Some(rest) = text.strip_prefix(b"CREATE*/ ") {
        return create_chain(rest);
    }
    if let Some(n) = definer(text) {
        return routine_kind(&text[n..]);
    }
    if let Some(rest) = text.strip_prefix(b"CREATE ALGORITHM=") {
        return !rest.is_empty();
    }
    if NAMED.iter().any(|form| {
        text.strip_prefix(*form)
            .is_some_and(|rest| form.ends_with(b"(") || plain_name(rest))
    }) {
        return true;
    }
    [&b"UNLOCK TABLES"[..], b"COMMIT"]
        .iter()
        .any(|word| text.starts_with(word) && !text.get(word.len()).is_some_and(|&b| is_word(b)))
}

/// The kind and the name of the object a `CREATE` statement makes, if it
/// makes one.
fn object_label(head: &[u8]) -> Option<(&'static str, String)> {
    if !head.starts_with(b"CREATE") && !head.starts_with(b"/*!") && !head.starts_with(b"/*M!") {
        return None;
    }
    let window = &head[..head.len().min(512)];
    for (kind, word) in [
        (&b"TRIGGER `"[..], "trigger"),
        (b"PROCEDURE `", "procedure"),
        (b"FUNCTION `", "function"),
        (b"EVENT `", "event"),
        (b"VIEW `", "view"),
        (b"TABLE `", "table"),
    ] {
        if let Some(at) = window.windows(kind.len()).position(|w| w == kind) {
            return quoted_name(&window[at + kind.len() - 1..]).map(|(_, name)| (word, name));
        }
    }
    None
}

/// The name of the object a `CREATE` statement makes, if it makes one.
fn object_name(head: &[u8]) -> Option<String> {
    object_label(head).map(|(_, name)| name)
}

fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Trigger => "trigger",
        Kind::View => "view",
        Kind::Procedure => "procedure",
        Kind::Function => "function",
        Kind::Event => "event",
    }
}

/// A name or a piece of the dump as a message shows it.
fn shown(text: &str) -> String {
    text.chars()
        .take(40)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The account or the role at the start of `text`, and the length of it.
fn parse_account(text: &[u8]) -> Option<(usize, Definer)> {
    let len = account_len(text)?;
    let (user_len, user) = quoted_name(text)?;
    let definer = match text[user_len..len].strip_prefix(b"@") {
        Some(host) => Definer::Account {
            user,
            host: quoted_name(host)?.1,
        },
        None => Definer::Role(user),
    };
    Some((len, definer))
}

/// The kind of object that the word at the start of `text` names, and the
/// length of the word with the space after it.
fn kind_at(text: &[u8]) -> Option<(Kind, usize)> {
    [
        (&b"PROCEDURE "[..], Kind::Procedure),
        (b"FUNCTION ", Kind::Function),
        (b"AGGREGATE FUNCTION ", Kind::Function),
        (b"TRIGGER ", Kind::Trigger),
        (b"EVENT ", Kind::Event),
        (b"VIEW ", Kind::View),
    ]
    .into_iter()
    .find(|(word, _)| text.starts_with(word))
    .map(|(word, kind)| (kind, word.len()))
}

/// The name of the object at `at` in `text`. A trigger is read by the reader
/// of its header; any other is a quoted name, the last part of it when a
/// schema qualifies it.
fn name_in(kind: Kind, text: &[u8], at: usize) -> Option<String> {
    if kind == Kind::Trigger {
        return trigger::name_of(text);
    }
    let rest = text.get(at..)?;
    let (len, first) = quoted_name(rest)?;
    if rest.get(len) == Some(&b'.') {
        quoted_name(&rest[len + 1..]).map(|(_, name)| name)
    } else {
        Some(first)
    }
}

/// How a statement ends: a routine with what the dump client puts in front
/// of the delimiter, the others with the `*/` that closes the executable
/// comment they are in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frame {
    Plain,
    Wrapped,
}

/// The statement of an object that names a definer, as the dump clients print
/// it: where the account is and which spans are the markers and the closings
/// of the executable comments around the parts.
struct Shape {
    kind: Kind,
    name: Option<String>,
    account: Range<usize>,
    definer: Definer,
    cuts: Vec<Range<usize>>,
    frame: Frame,
}

/// Reads `text` as a routine, a trigger, an event or a view that names a
/// definer, in one of the forms the dump clients print.
fn shape(text: &[u8]) -> Option<Shape> {
    if let Some(rest) = text.strip_prefix(b"CREATE DEFINER=") {
        let at = text.len() - rest.len();
        let (len, definer) = parse_account(rest)?;
        let after = at + len;
        (text.get(after) == Some(&b' ')).then_some(())?;
        let (kind, word) = kind_at(&text[after + 1..])?;
        if matches!(kind, Kind::View | Kind::Event) {
            return None;
        }
        return Some(Shape {
            kind,
            name: name_in(kind, text, after + 1 + word),
            account: at..after,
            definer,
            cuts: Vec::new(),
            frame: Frame::Plain,
        });
    }
    let open = exec_open(text)?;
    let mut cuts = Vec::from([Range {
        start: 0,
        end: open,
    }]);
    let mut at = open;
    if text[at..].starts_with(b"CREATE*/ ") {
        cuts.push(at + 6..at + 8);
        at += 9;
        let marker = exec_open(&text[at..])?;
        cuts.push(at..at + marker);
        at += marker;
        text[at..].strip_prefix(b"DEFINER=")?;
        at += b"DEFINER=".len();
        let (len, definer) = parse_account(&text[at..])?;
        let account = at..at + len;
        at += len;
        text[at..].strip_prefix(b"*/ ")?;
        cuts.push(at..at + 2);
        at += 3;
        let marker = exec_open(&text[at..])?;
        cuts.push(at..at + marker);
        at += marker;
        let (kind, word) = kind_at(&text[at..])?;
        if kind == Kind::View {
            return None;
        }
        return Some(Shape {
            kind,
            name: name_in(kind, text, at + word),
            account,
            definer,
            cuts,
            frame: Frame::Wrapped,
        });
    }
    // The view: `CREATE ALGORITHM=x */`, `DEFINER=… SQL SECURITY y */` and
    // `VIEW …` in three executable comments, one to a line.
    text[at..].strip_prefix(b"CREATE ALGORITHM=")?;
    at += b"CREATE ALGORITHM=".len();
    at += word_len(&text[at..]);
    text[at..].strip_prefix(b" */\n")?;
    let from = at + 1;
    at += 4;
    let marker = exec_open(&text[at..])?;
    cuts.push(from..at + marker);
    at += marker;
    text[at..].strip_prefix(b"DEFINER=")?;
    at += b"DEFINER=".len();
    let (len, definer) = parse_account(&text[at..])?;
    let account = at..at + len;
    at += len;
    text[at..].strip_prefix(b" SQL SECURITY ")?;
    at += b" SQL SECURITY ".len();
    let security = [&b"DEFINER"[..], b"INVOKER"]
        .into_iter()
        .find(|w| text[at..].starts_with(w))?;
    at += security.len();
    text[at..].strip_prefix(b" */\n")?;
    let from = at + 1;
    at += 4;
    let marker = exec_open(&text[at..])?;
    cuts.push(from..at + marker);
    at += marker;
    let (kind, word) = kind_at(&text[at..])?;
    (kind == Kind::View).then_some(())?;
    Some(Shape {
        kind,
        name: name_in(kind, text, at + word),
        account,
        definer,
        cuts,
        frame: Frame::Wrapped,
    })
}

/// The statement of an object as the server prints it, with the definer and
/// the status of an event taken out.
fn normalize(kind: Kind, mut text: Vec<u8>) -> Result<Vec<u8>, String> {
    if !text.starts_with(b"CREATE ") {
        return Ok(text);
    }
    let mut at = b"CREATE ".len();
    if kind == Kind::View
        && let Some(rest) = text[at..].strip_prefix(b"ALGORITHM=")
    {
        match rest.iter().position(|&b| b == b' ') {
            Some(word) => at += b"ALGORITHM=".len() + word + 1,
            None => return Ok(text),
        }
    }
    if let Some(rest) = text[at..].strip_prefix(b"DEFINER=") {
        let len = if rest.starts_with(CURRENT_USER) {
            Some(CURRENT_USER.len())
        } else {
            account_len(rest)
        };
        if let Some(len) = len
            && rest.get(len) == Some(&b' ')
        {
            text.drain(at..at + b"DEFINER=".len() + len + 1);
        }
    }
    if kind == Kind::Event {
        let odd = || "an event without the status that SHOW CREATE prints".to_string();
        let from = b"CREATE EVENT ".len();
        text.starts_with(b"CREATE EVENT ")
            .then_some(())
            .ok_or_else(odd)?;
        let (len, _) = quoted_name(&text[from..]).ok_or_else(odd)?;
        let preserve = b" PRESERVE ";
        let found = text[from + len..]
            .windows(preserve.len())
            .position(|w| w == preserve)
            .ok_or_else(odd)?;
        let at = from + len + found + preserve.len();
        let status = [
            &b"ENABLE "[..],
            b"DISABLE ON SLAVE ",
            b"DISABLE ON REPLICA ",
            b"DISABLE ",
        ]
        .into_iter()
        .find(|word| text[at..].starts_with(word))
        .ok_or_else(odd)?;
        text.drain(at..at + status.len());
    }
    Ok(text)
}

/// Takes the end that the dump client adds off a statement.
fn unframe(kind: Kind, frame: Frame, tail: &mut Vec<u8>) {
    let mut end = tail.len();
    match frame {
        Frame::Plain => {
            if tail.ends_with(b"\n") || tail.ends_with(b" ") {
                end -= 1;
            }
        }
        Frame::Wrapped => {
            let mut at = end;
            if kind == Kind::Event && tail[..at].ends_with(b"*/ ") {
                at -= 1;
            }
            if tail[..at].ends_with(b"*/") {
                at -= 2;
                if tail[..at].ends_with(b" \n") {
                    at -= 2;
                } else if tail[..at].ends_with(b" ") {
                    at -= 1;
                }
                end = at;
            }
        }
    }
    tail.truncate(end);
}

/// The hash of the statement of an object in the form `SHOW CREATE` prints
/// it, made as the bytes come. Only what differs between the dump and the
/// server for the same object stays out: the markers of executable comments
/// and the end the dump client adds (`cuts` and `frame`, none for text the
/// server printed), the clause of the definer and the status of an event.
struct Digester {
    kind: Kind,
    cuts: Vec<Range<usize>>,
    frame: Option<Frame>,
    head: Vec<u8>,
    streaming: bool,
    sha: Sha256,
    tail: Vec<u8>,
}

impl Digester {
    fn new(kind: Kind, frame: Option<Frame>, cuts: Vec<Range<usize>>) -> Digester {
        Digester {
            kind,
            cuts,
            frame,
            head: Vec::new(),
            streaming: false,
            sha: Sha256::new(),
            tail: Vec::new(),
        }
    }

    fn feed(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.streaming {
            self.push(bytes);
            return Ok(());
        }
        self.head.extend_from_slice(bytes);
        if self.head.len() >= HEAD_CAP {
            self.open()?;
        }
        Ok(())
    }

    /// The start of the statement is all here and gets its canonical form.
    fn open(&mut self) -> Result<(), String> {
        self.streaming = true;
        let raw = std::mem::take(&mut self.head);
        let odd = || "a statement of an object is not in the form it was read in".to_string();
        let mut text = Vec::with_capacity(raw.len());
        let mut at = 0;
        for cut in &self.cuts {
            text.extend_from_slice(raw.get(at..cut.start).ok_or_else(odd)?);
            at = cut.end;
        }
        text.extend_from_slice(raw.get(at..).ok_or_else(odd)?);
        let text = normalize(self.kind, text)?;
        self.push(&text);
        Ok(())
    }

    fn push(&mut self, bytes: &[u8]) {
        if self.frame.is_none() {
            self.sha.update(bytes);
            return;
        }
        self.tail.extend_from_slice(bytes);
        if self.tail.len() > FRAME_TAIL {
            let done = self.tail.len() - FRAME_TAIL;
            self.sha.update(&self.tail[..done]);
            self.tail.drain(..done);
        }
    }

    fn finish(mut self) -> Result<[u8; 32], String> {
        if !self.streaming {
            self.open()?;
        }
        if let Some(frame) = self.frame {
            unframe(self.kind, frame, &mut self.tail);
        }
        self.sha.update(&self.tail);
        Ok(self.sha.finalize().into())
    }
}

/// The hash of an object as the server prints it (`SHOW CREATE`). It equals
/// the hash the filter made of the statement of the dump when the object is
/// the one that statement made, whichever account made it and whether the
/// event runs.
pub(super) fn create_digest(kind: Kind, show_create: &[u8]) -> Result<[u8; 32], String> {
    let mut digest = Digester::new(kind, None, Vec::new());
    digest.feed(show_create)?;
    digest.finish()
}

/// The script that makes a view again from the text the filter let through,
/// under the settings the view was made with. The text goes in as hexadecimal
/// digits, which the client does not read, and the server prepares it as one
/// statement: a second statement hidden in the text is an error and is not
/// run.
pub(super) fn recreate_view_sql(
    schema: &str,
    entry: &DefinerEntry,
    cs_client: &str,
    coll_conn: &str,
) -> Result<Vec<u8>, String> {
    let (Kind::View, Some(text)) = (entry.kind, &entry.text) else {
        return Err("only a view that the filter kept the text of is made again".to_string());
    };
    if !session_charset_ok(cs_client) {
        return Err(format!(
            "the view was made in the character set {}, which the restore does not read",
            shown(cs_client)
        ));
    }
    let ident = |name: &str| mysql_ident(name).map_err(|e| e.to_string());
    Ok(format!(
        "USE {};\nSET SESSION character_set_client = {}, collation_connection = {};\nDROP VIEW IF EXISTS {};\nSET @lodestore_view = CONVERT(X'{}' USING {cs_client});\nPREPARE lodestore_view FROM @lodestore_view;\nEXECUTE lodestore_view;\nDEALLOCATE PREPARE lodestore_view;\n",
        ident(schema)?,
        mysql_text(cs_client),
        mysql_text(coll_conn),
        ident(&entry.name)?,
        HEXLOWER.encode(text),
    )
    .into_bytes())
}

/// The modes a `sql_mode` list switches on, if it is a plain list of names.
fn mode_of(list: &str) -> Option<Mode> {
    list.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b',')
        .then(|| Mode {
            no_backslash_escapes: list.split(',').any(|m| m == "no_backslash_escapes"),
            ansi_quotes: list.split(',').any(|m| MODE_ANSI.contains(&m)),
        })
}

impl<W: Write> RestoreFilter<W> {
    pub(crate) fn new(
        inner: W,
        source: &str,
        target: &str,
        client: Client,
    ) -> Result<Self, NameError> {
        Ok(RestoreFilter {
            inner,
            source: mysql_ident(source)?,
            target: mysql_ident(target)?,
            source_name: source.to_string(),
            target_name: target.to_string(),
            client,
            lex: Lex {
                delimiter: b";".to_vec(),
                quote: 0,
                block: false,
                exec: false,
                line_comment: false,
                empty: true,
                commented: false,
                prev: b'\n',
                mode: Mode::default(),
                saved: None,
                old: None,
            },
            client_cs: "utf8mb4".to_string(),
            saved_cs: HashMap::new(),
            ahead: Vec::new(),
            out: Vec::new(),
            head: Vec::new(),
            holding: false,
            cap: LOOK,
            read: 0,
            ref_at: 0,
            header_len: 0,
            first: true,
            header: true,
            tail: Tail::default(),
            enabled_events: Vec::new(),
            word: Vec::new(),
            quoted: Vec::new(),
            ref_seen: false,
            keyword: Vec::new(),
            after: After::Other,
            definer_clauses: 0,
            definer_rewritten: false,
            object: None,
            refs: Vec::new(),
            ref_total: 0,
            pending: None,
            definers: Vec::new(),
            seen: BTreeSet::new(),
            view_bytes: 0,
            head_delim: 0,
            out_lines: 0,
            lines: Vec::new(),
            statement_at: None,
            log_bin_dropped: false,
            #[cfg(test)]
            cur: Vec::new(),
            #[cfg(test)]
            splits: Vec::new(),
            #[cfg(test)]
            max_head: 0,
        })
    }

    /// The `ALTER DATABASE` statement `switch_db_collation` or
    /// `restore_db_collation` prints, for the target. `ALTER DATABASE
    /// {source} CHARACTER SET {cs} COLLATE {coll} {delimiter}` and nothing
    /// else.
    fn alter_database(&self, statement: &[u8]) -> Option<Vec<u8>> {
        let rest = statement
            .strip_prefix(b"ALTER DATABASE ")?
            .strip_prefix(self.source.as_bytes())?
            .strip_prefix(b" CHARACTER SET ")?;
        let charset = word_len(rest);
        let after = rest[charset..].strip_prefix(b" COLLATE ")?;
        let collation = word_len(after);
        (charset > 0 && collation > 0).then_some(())?;
        let last = after[collation..].strip_prefix(b" ")?;
        (last == self.lex.delimiter.as_slice()).then_some(())?;
        let mut out = format!("ALTER DATABASE {} CHARACTER SET ", self.target).into_bytes();
        out.extend_from_slice(&rest[..charset]);
        out.extend_from_slice(b" COLLATE ");
        out.extend_from_slice(&after[..collation]);
        out.push(b' ');
        out.extend_from_slice(&self.lex.delimiter);
        Some(out)
    }

    /// `CREATE EVENT` as the dump client prints it, made disabled. An event
    /// statement whose form is not understood is an error, never passed on.
    fn event(&mut self, line: &[u8], complete: bool) -> io::Result<Vec<u8>> {
        let odd = || fail("an event of the dump is in a form the restore does not know");
        let mut at = EVENT_PREFIX.len();
        if line[at..].starts_with(DEFINER_PREFIX) {
            at += DEFINER_PREFIX.len();
            at += account_len(&line[at..]).ok_or_else(odd)?;
            line[at..]
                .starts_with(b"*/ ")
                .then_some(())
                .ok_or_else(odd)?;
            at += 3;
        }
        let event = b"/*!50106 EVENT ";
        line[at..]
            .starts_with(event)
            .then_some(())
            .ok_or_else(odd)?;
        at += event.len();
        let (len, name) = quoted_name(&line[at..]).ok_or_else(odd)?;
        at += len;
        let preserve = b" PRESERVE ";
        let found = line[at..]
            .windows(preserve.len())
            .position(|w| w == preserve)
            .ok_or_else(|| {
                if complete {
                    odd()
                } else {
                    fail("the status of an event is not in the first 4 KiB of its statement")
                }
            })?;
        at += found + preserve.len();
        let mut out = line.to_vec();
        self.object = Some(name.clone());
        if line[at..].starts_with(b"ENABLE ") {
            out.splice(at..at + b"ENABLE".len(), *b"DISABLE");
            self.enabled_events.push(name);
        } else if !line[at..].starts_with(b"DISABLE") {
            return Err(odd());
        }
        Ok(out)
    }

    /// The body of a `SET` without its delimiter, spaces and capitals.
    fn set_flat(&self, statement: &[u8], exec: bool) -> io::Result<String> {
        let mut body = statement;
        if let Some(rest) = body.strip_suffix(self.lex.delimiter.as_slice()) {
            body = rest;
        }
        body = body.trim_ascii_end();
        if exec {
            body = body.strip_suffix(b"*/").ok_or_else(|| {
                fail("a SET statement of the dump is in a form the restore does not know")
            })?;
        }
        Ok(body
            .iter()
            .filter(|b| !is_space(**b))
            .map(|b| char::from(b.to_ascii_lowercase()))
            .collect())
    }

    /// The assignment of `sql_mode` a `SET` makes, in the forms the dump
    /// clients print; any other `SET` that names `sql_mode` is refused.
    fn set_mode(&mut self, flat: &str) -> io::Result<()> {
        if !flat.contains("sql_mode") {
            return Ok(());
        }
        let odd = || fail("sql_mode is set in a form the restore does not know");
        let rest = flat.strip_prefix("set").ok_or_else(odd)?;
        let mode = &mut self.lex.mode;
        if rest == "sql_mode=@saved_sql_mode" {
            *mode = self.lex.saved.ok_or_else(odd)?;
        } else if rest == "@saved_sql_mode=@@sql_mode" {
            self.lex.saved = Some(*mode);
        } else if rest == "sql_mode=@old_sql_mode" {
            *mode = self.lex.old.ok_or_else(odd)?;
        } else if let Some(list) = rest
            .strip_prefix("@old_sql_mode=@@sql_mode,sql_mode='")
            .and_then(|r| r.strip_suffix('\''))
        {
            let next = mode_of(list).ok_or_else(odd)?;
            self.lex.old = Some(*mode);
            *mode = next;
        } else if let Some(list) = rest
            .strip_prefix("sql_mode='")
            .and_then(|r| r.strip_suffix('\''))
        {
            *mode = mode_of(list).ok_or_else(odd)?;
        } else {
            return Err(odd());
        }
        Ok(())
    }

    /// What a `SET` does to the character set of the session, which cuts the
    /// literals for the server: only the forms the dump clients print, and
    /// only to a character set of `SESSION_CHARSETS`. A return from a variable
    /// is made to name the character set the dump saved, whatever the
    /// variable holds by then. A `SET` that holds `names`, `character_set_client`
    /// or the separate word `char`, `character` or `charset` is read by this rule.
    fn session_charset(&mut self, head: &[u8], flat: &str) -> io::Result<Option<Vec<u8>>> {
        if !flat.contains("names")
            && !flat.contains("character_set_client")
            && !names_a_charset(head)
        {
            return Ok(None);
        }
        let odd = || {
            fail(
                "The dump sets the character set of the session in a form the restore does not know.",
            )
        };
        let word = |w: &str| {
            !w.is_empty()
                && w.len() <= 64
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        let rest = flat.strip_prefix("set").ok_or_else(odd)?;
        let assigned = rest.strip_prefix("character_set_client=");
        if let Some(var) = assigned.and_then(|t| t.strip_prefix('@')) {
            let saved = word(var)
                .then(|| self.saved_cs.get(var))
                .flatten()
                .ok_or_else(odd)?;
            let at = head.iter().position(|&b| b == b'@').ok_or_else(odd)?;
            let end = at + 1 + head[at + 1..].iter().take_while(|&&b| is_word(b)).count();
            if !head[at + 1..end].eq_ignore_ascii_case(var.as_bytes()) {
                return Err(odd());
            }
            let mut out = head[..at].to_vec();
            out.extend_from_slice(saved.as_bytes());
            out.extend_from_slice(&head[end..]);
            self.client_cs = saved.clone();
            return Ok(Some(out));
        }
        if let Some(cs) = assigned.or_else(|| rest.strip_prefix("names")) {
            if !word(cs) {
                return Err(odd());
            }
            if !session_charset_ok(cs) {
                return Err(fail(&format!(
                    "The dump sets the character set {cs} for the session. A restore refuses big5, cp932, gbk, sjis, gb18030 and character sets it does not know: in them a byte of a character can be read as a backslash or a quote. Recreate the objects created in {cs} under utf8mb4, or load the dump by hand."
                )));
            }
            self.client_cs = cs.to_string();
            return Ok(None);
        }
        let (var, value) = rest
            .strip_prefix('@')
            .and_then(|r| r.split_once('='))
            .ok_or_else(odd)?;
        if !word(var)
            || !matches!(
                value,
                "@@character_set_client" | "@@session.character_set_client"
            )
        {
            return Err(odd());
        }
        if !self.saved_cs.contains_key(var) && self.saved_cs.len() >= MAX_SAVED_CS {
            return Err(fail(
                "The dump saves the character set of the session in more variables than the restore keeps.",
            ));
        }
        self.saved_cs
            .insert(var.to_string(), self.client_cs.clone());
        Ok(None)
    }

    /// Judges the start of a statement: the form it is in decides whether it
    /// is passed on, passed on changed, or stopped.
    fn judge(&mut self, head: &[u8], complete: bool) -> io::Result<Judged> {
        if self.header && head == SQL_LOG_BIN {
            self.log_bin_dropped = true;
            return Ok(Judged::Drop);
        }
        if self.log_bin_dropped && head == SQL_LOG_BIN_TAIL {
            return Ok(Judged::Drop);
        }
        if head.starts_with(b"CREATE TABLE") {
            self.header = false;
        }
        if head.starts_with(EVENT_PREFIX) {
            return Ok(Judged::Replace(self.event(head, complete)?));
        }
        if head.starts_with(b"ALTER DATABASE ") {
            return self
                .alter_database(head)
                .map(Judged::Replace)
                .ok_or_else(|| {
                    fail("an ALTER DATABASE statement of the dump is not the one the dump client prints")
                });
        }
        let opened = exec_open(head);
        let text = &head[opened.unwrap_or(0)..];
        if !known_start(text) {
            let shown: String = String::from_utf8_lossy(&head[..head.len().min(40)])
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            return Err(fail(&format!(
                "the dump has a statement the restore does not know, starting with: {shown}"
            )));
        }
        if text.starts_with(b"SET ") {
            if !complete {
                return Err(fail("a SET statement of the dump is longer than 4 KiB"));
            }
            let flat = self.set_flat(text, opened.is_some())?;
            if let Some(out) = self.session_charset(head, &flat)? {
                return Ok(Judged::Replace(out));
            }
            self.set_mode(&flat)?;
        }
        self.object = object_name(head);
        if trigger::is_trigger(head) {
            return self.trigger(head, complete);
        }
        Ok(Judged::Keep)
    }

    /// A trigger of the dump names its own schema before a dot; it is made
    /// to name the target. Any other schema is an error.
    fn trigger(&mut self, head: &[u8], complete: bool) -> io::Result<Judged> {
        let Some(end) = trigger::header_end(head) else {
            return Err(fail(if complete {
                "a trigger of the dump has a header the restore does not read"
            } else {
                "the header of a trigger of the dump is longer than 64 KiB"
            }));
        };
        let out = trigger::requalify(head, &self.source_name, &self.target_name, false)
            .map_err(|why| fail(&format!("a trigger of the dump: {why}")))?;
        self.header_len = end;
        self.object = trigger::name_of(head);
        Ok(Judged::Replace(out))
    }

    /// Holds the first `LOOK` bytes of a statement until its form is judged.
    fn decide(&mut self, complete: bool) -> io::Result<()> {
        let mut head = std::mem::take(&mut self.head);
        self.holding = false;
        #[cfg(test)]
        {
            self.max_head = self.max_head.max(head.len());
        }
        let judged = self.judge(&head, complete);
        let result = judged.and_then(|judged| self.pass(&head, judged));
        head.clear();
        self.head = head;
        result
    }

    /// The head of a statement goes on as judged. The definer of an object
    /// becomes `CURRENT_USER`, and what the statement is goes on record.
    fn pass(&mut self, head: &[u8], judged: Judged) -> io::Result<()> {
        let mut text = match judged {
            Judged::Drop => return Ok(()),
            Judged::Keep => None,
            Judged::Replace(text) => Some(text),
        };
        let shaped = shape(text.as_deref().unwrap_or(head));
        self.definer_rewritten = shaped.is_some();
        self.definer_clause_ok()?;
        let label;
        if let Some(mut shaped) = shaped {
            let mut changed = text.unwrap_or_else(|| head.to_vec());
            let account = shaped.account.clone();
            changed.splice(account.clone(), CURRENT_USER.iter().copied());
            let moved = CURRENT_USER.len().cast_signed() - account.len().cast_signed();
            for cut in &mut shaped.cuts {
                if cut.start >= account.end {
                    cut.start = cut.start.wrapping_add_signed(moved);
                    cut.end = cut.end.wrapping_add_signed(moved);
                }
            }
            let name = shaped.name.take().ok_or_else(|| {
                fail("an object of the dump has a name the restore does not read")
            })?;
            label = Some((kind_word(shaped.kind), name.clone()));
            self.begin_object(shaped, name, &changed)?;
            text = Some(changed);
        } else if trigger::is_trigger(head) {
            label = self.object.clone().map(|name| ("trigger", name));
        } else {
            label = object_label(head);
        }
        if let Some((word, name)) = label {
            let name = name.replace('`', "``");
            self.statement_at = Some((self.out_lines + 1, format!("{word} `{name}`")));
        }
        self.put(text.as_deref().unwrap_or(head));
        Ok(())
    }

    /// An object that has a definer: its record starts with the head of its
    /// statement, and its hash with what is left of it without the delimiter.
    fn begin_object(&mut self, shape: Shape, name: String, text: &[u8]) -> io::Result<()> {
        let kind = shape.kind;
        self.pending = Some(Pending {
            kind,
            name,
            definer: shape.definer,
            digest: Digester::new(kind, Some(shape.frame), shape.cuts),
            text: (kind == Kind::View).then(Vec::new),
        });
        let end = text.len().saturating_sub(self.head_delim);
        self.feed(&text[..end])
    }

    /// Bytes of the statement of an object that has gone on.
    fn feed(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(());
        };
        pending.digest.feed(bytes).map_err(|why| fail(&why))?;
        if let Some(text) = pending.text.as_mut() {
            text.extend_from_slice(bytes);
            self.view_bytes += bytes.len();
            if self.view_bytes > MAX_JOURNAL_BYTES {
                return Err(fail(
                    "the views of the dump are longer than the restore keeps",
                ));
            }
        }
        Ok(())
    }

    /// The statement of an object is over: its record joins the report.
    fn finish_object(&mut self, pending: Pending) -> io::Result<()> {
        if self.definers.len() >= MAX_OBJECTS {
            return Err(fail(&format!(
                "the dump defines more than {MAX_OBJECTS} objects"
            )));
        }
        let twice = !self
            .seen
            .insert((pending.kind, pending.name.to_ascii_lowercase()));
        if twice {
            return Err(fail(&format!(
                "the dump defines the {} {} twice",
                kind_word(pending.kind),
                shown(&pending.name)
            )));
        }
        let digest = pending.digest.finish().map_err(|why| fail(&why))?;
        self.definers.push(DefinerEntry {
            kind: pending.kind,
            name: pending.name,
            definer: pending.definer,
            digest,
            text: pending.text,
        });
        Ok(())
    }

    /// The bytes go to the client, and the lines they end are counted.
    fn put(&mut self, bytes: &[u8]) {
        self.out_lines += bytes.iter().filter(|&&b| b == b'\n').count() as u64;
        self.out.extend_from_slice(bytes);
    }

    /// The object whose statement stands on `line` of what the client is
    /// given, by the way the filter read it.
    #[cfg(test)]
    fn object_at(&self, line: u64) -> Option<String> {
        object_at(
            &self.lines,
            self.statement_at.as_ref(),
            self.out_lines,
            line,
        )
    }

    fn emit(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.emit_part(bytes, true)
    }

    /// `statement` is false for the delimiter, which is not part of an
    /// object.
    fn emit_part(&mut self, bytes: &[u8], statement: bool) -> io::Result<()> {
        if let Some(&last) = bytes.last() {
            self.lex.prev = last;
        }
        #[cfg(test)]
        if !self.lex.empty {
            self.cur.extend_from_slice(bytes);
        }
        if !self.lex.empty {
            self.read += bytes.len();
        }
        let mut rest = bytes;
        while self.holding && !rest.is_empty() {
            let room = self.cap - self.head.len();
            let (now, later) = rest.split_at(room.min(rest.len()));
            self.head.extend_from_slice(now);
            if !statement {
                self.head_delim += now.len();
            }
            rest = later;
            if self.head.len() >= self.cap {
                if self.cap == LOOK
                    && trigger::is_trigger(&self.head)
                    && trigger::header_end(&self.head).is_none()
                {
                    self.cap = MAX_HEADER;
                } else {
                    self.decide(false)?;
                }
            }
        }
        if statement {
            self.feed(rest)?;
        }
        self.put(rest);
        Ok(())
    }

    fn begin_statement(&mut self) {
        self.lex.empty = false;
        self.holding = true;
        self.cap = LOOK;
        self.read = 0;
        self.ref_at = 0;
        self.header_len = 0;
        self.head.clear();
        self.ref_seen = false;
        self.keyword.clear();
        self.after = After::Other;
        self.definer_clauses = 0;
        self.definer_rewritten = false;
        self.object = None;
        self.head_delim = 0;
        self.statement_at = None;
        self.pending = None;
    }

    /// The statement is over: its delimiter was read, or the dump ended.
    fn end_statement(&mut self) -> io::Result<()> {
        if self.holding {
            self.decide(true)?;
        }
        if let Some(pending) = self.pending.take() {
            self.finish_object(pending)?;
        }
        if let Some((first, label)) = self.statement_at.take()
            && self.lines.len() < MAX_OBJECTS
        {
            self.lines.push(ObjectLines {
                first,
                last: self.out_lines + 1,
                label,
            });
        }
        if self.ref_seen
            && self.ref_at >= self.header_len
            && let Some(name) = self.object.take()
        {
            self.ref_total += 1;
            if self.refs.len() < MAX_REFS {
                self.refs.push(name);
            }
        }
        self.ref_seen = false;
        self.object = None;
        self.word.clear();
        #[cfg(test)]
        if !self.lex.empty {
            let done = std::mem::take(&mut self.cur);
            self.splits.push(done);
        }
        self.lex.empty = true;
        self.lex.commented = false;
        Ok(())
    }

    /// `DELIMITER x` at the start of a statement, in the form the dump
    /// clients print; the client takes the whole line.
    fn delimiter_command(&mut self, la: &[u8], last: bool) -> io::Result<usize> {
        if self.lex.commented {
            return Err(fail(
                "a DELIMITER command of the dump follows a comment the clients read differently",
            ));
        }
        let window = &la[..la.len().min(AHEAD)];
        let line = match window.iter().position(|&b| b == b'\n') {
            Some(end) => end,
            None if last && la.len() <= AHEAD => la.len(),
            None => return Err(fail("a DELIMITER line of the dump is too long")),
        };
        let arg = la[..line].strip_prefix(b"DELIMITER ").ok_or_else(|| {
            fail("a DELIMITER command of the dump is in a form the restore does not know")
        })?;
        let arg = arg.strip_suffix(b"\r").unwrap_or(arg);
        if arg.is_empty() || arg.len() > 16 || !arg.iter().all(|b| DELIMITER_BYTES.contains(b)) {
            return Err(fail(
                "the dump sets a statement delimiter the restore does not know",
            ));
        }
        self.lex.delimiter = arg.to_vec();
        self.header = false;
        let taken = (line + 1).min(la.len());
        self.emit(&la[..taken])?;
        Ok(taken)
    }

    /// A line that starts with `delimiter` while a statement is open: the
    /// client may or may not take it for the command, so the dump is refused.
    fn after_newline(&self, next: &[u8]) -> io::Result<()> {
        let at = next
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let line = &next[at..];
        if starts_with_ci(line, b"delimiter") && !line.get(9).is_some_and(|&b| is_word(b)) {
            return Err(fail(
                "a line of the dump starts with DELIMITER inside a statement",
            ));
        }
        if charset_command(line) {
            return Err(fail(CHARSET_COMMAND));
        }
        Ok(())
    }

    fn note_ref(&mut self) {
        self.ref_seen = true;
        self.ref_at = self.read;
    }

    /// The byte after a name made of `word` characters.
    fn word_ends(&mut self, next: u8) -> io::Result<()> {
        let name = self.source.trim_matches('`').as_bytes();
        if next == b'.'
            && !self.word.is_empty()
            && self.word == name
            && self.source.bytes().all(|b| b == b'`' || is_word(b))
        {
            self.note_ref();
        }
        self.word.clear();
        self.keyword_ends(next)
    }

    /// A word of code has ended. `DATA DIRECTORY` and `INDEX DIRECTORY` are
    /// refused: the server of the target may put the files of a table there
    /// for an account that has only the schema. Leading digits are dropped,
    /// as the server reads the version of an executable comment without a
    /// space after it, and the version itself (with the `M` of MariaDB's
    /// `/*M!`) is not a word.
    fn keyword_ends(&mut self, next: u8) -> io::Result<()> {
        let digits = self
            .keyword
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let word = &self.keyword[digits..];
        let is = |w: &[u8]| word.eq_ignore_ascii_case(w);
        let version = word.is_empty() || (next == b'!' && is(b"M"));
        let directory = is(b"DIRECTORY");
        let link = LINK_ENGINES.iter().any(|e| is(e.as_bytes()));
        let after = if is(b"DATA") || is(b"INDEX") {
            After::Location
        } else if is(b"DEFINER") {
            After::Definer
        } else if is(b"ENGINE") {
            After::Engine
        } else {
            After::Other
        };
        self.keyword.clear();
        if version {
            return Ok(());
        }
        if self.after == After::Location && directory {
            return Err(fail(
                "a statement of the dump sets DATA DIRECTORY or INDEX DIRECTORY, which puts the files of a table outside the data directory of the server",
            ));
        }
        if self.after == After::Engine && link {
            return Err(fail(
                "a statement of the dump uses the storage engine FEDERATED, CONNECT or SPIDER, whose table connects to a server as an account it names, which the rights of the restore do not stop",
            ));
        }
        self.after = after;
        Ok(())
    }

    /// A byte of code that is neither a word nor a quote. Spaces and the
    /// bytes that open and close executable comments keep the last word;
    /// `=` after `DEFINER` is a definer clause.
    fn code_byte(&mut self, c: u8) -> io::Result<()> {
        if c == b'=' && self.after == After::Definer {
            self.definer_clauses += 1;
            self.definer_clause_ok()?;
        }
        if !(is_space(c)
            || matches!(c, b'/' | b'*' | b'!')
            || (c == b'=' && self.after == After::Engine))
        {
            self.after = After::Other;
        }
        Ok(())
    }

    /// Only the definer clause at the head of the statement, the one the
    /// filter rewrites to `CURRENT_USER`, may be in it; before the head is
    /// judged, one may be.
    fn definer_clause_ok(&self) -> io::Result<()> {
        let allowed = if self.holding {
            1
        } else {
            usize::from(self.definer_rewritten)
        };
        if self.definer_clauses > allowed {
            return Err(fail(
                "a statement of the dump has a DEFINER clause other than the one at its head",
            ));
        }
        Ok(())
    }

    /// The run of bytes that need no per-byte attention in this state.
    fn plain_run(&self, rest: &[u8]) -> usize {
        let l = &self.lex;
        if l.line_comment {
            rest.iter()
                .position(|&b| b == b'\n' || (l.exec && b == b'*'))
        } else if l.quote != 0 && l.quote != b'`' {
            rest.iter()
                .position(|&b| b == l.quote || b == b'\\' || (l.exec && b == b'*'))
        } else if l.block {
            rest.iter().position(|&b| b == b'*' || b == b'/')
        } else {
            Some(0)
        }
        .unwrap_or(rest.len())
    }

    /// Reads one byte, or the few that make one token, the way the client
    /// does, and returns how many it took.
    fn step(&mut self, la: &[u8]) -> io::Result<usize> {
        let c = la[0];
        let get = |i: usize| la.get(i).copied().unwrap_or(0);
        let mariadb = self.client == Client::Mariadb;

        // A server whose version is below that of an executable comment skips
        // it up to the first `*/`, even one the client reads as inside a
        // literal or a comment.
        if self.lex.exec
            && (self.lex.line_comment || self.lex.quote != 0)
            && la[usize::from(c == b'\\')..].starts_with(b"*/")
        {
            return Err(fail(
                "the dump has the end of an executable comment inside a literal or a comment",
            ));
        }

        if self.lex.line_comment {
            self.emit(&la[..1])?;
            if c == b'\n' {
                self.lex.line_comment = false;
                if !self.lex.empty {
                    self.after_newline(&la[1..])?;
                }
            }
            return Ok(1);
        }

        let quote = self.lex.quote;
        if quote != 0 {
            let escapes = quote != b'`'
                && !(quote == b'"' && self.lex.mode.ansi_quotes)
                && !self.lex.mode.no_backslash_escapes;
            if c == b'\\' && escapes {
                let n = la.len().min(2);
                self.emit(&la[..n])?;
                return Ok(n);
            }
            if quote == b'`' && self.quoted.len() <= self.source.len() {
                self.quoted.push(c);
            }
            if c == quote {
                self.lex.quote = 0;
                if quote == b'`' && get(1) != b'`' {
                    if self.quoted == self.source.as_bytes() && get(1) == b'.' {
                        self.note_ref();
                    }
                    self.quoted.clear();
                }
            }
            self.emit(&la[..1])?;
            return Ok(1);
        }

        let block = self.lex.block;
        if !block && c == b'\\' {
            return Err(fail("the dump has a backslash outside a literal"));
        }
        if !block && la.starts_with(&self.lex.delimiter) {
            if self.lex.exec {
                return Err(fail(
                    "the dump has the statement delimiter inside an executable comment",
                ));
            }
            let n = self.lex.delimiter.len();
            self.word_ends(c)?;
            self.emit_part(&la[..n], false)?;
            self.end_statement()?;
            return Ok(n);
        }
        let dash = c == b'-' && get(1) == b'-' && (la.len() < 3 || is_space(get(2)));
        // The server takes `--` and a control byte, or a byte its character
        // set counts as a space, for a comment; the client does not.
        if !block
            && c == b'-'
            && get(1) == b'-'
            && la.len() >= 3
            && !is_space(get(2))
            && !(0x20..0x7f).contains(&get(2))
        {
            return Err(fail(
                "the dump has two dashes followed by a control character or a byte past ASCII, which the server may read as a comment and the client does not",
            ));
        }
        if !block && (c == b'#' || dash) {
            self.lex.commented |= self.lex.empty && self.lex.prev != b'\n';
            self.word_ends(c)?;
            self.lex.line_comment = true;
            self.emit(&la[..1])?;
            return Ok(1);
        }
        let opens_exec = c == b'/'
            && get(1) == b'*'
            && (get(2) == b'!' || (mariadb && get(2) == b'M' && get(3) == b'!'));
        if c == b'/' && get(1) == b'*' && !opens_exec {
            if self.lex.exec {
                return Err(fail("the dump has a comment inside an executable comment"));
            }
            self.word_ends(c)?;
            self.lex.commented |= self.lex.empty;
            self.lex.block = true;
            self.emit(&la[..2])?;
            return Ok(2);
        }
        if block && !self.lex.exec && c == b'*' && get(1) == b'/' {
            self.lex.block = false;
            self.emit(&la[..2])?;
            return Ok(2);
        }

        if !block && self.lex.empty {
            if is_space(c) {
                self.emit(&la[..1])?;
                return Ok(1);
            }
            if starts_with_ci(la, b"delimiter") {
                return self.delimiter_command(la, la.len() < AHEAD);
            }
            if charset_command(la) {
                return Err(fail(CHARSET_COMMAND));
            }
            self.begin_statement();
        }
        if opens_exec {
            if self.lex.exec && !block {
                return Err(fail(
                    "the dump has an executable comment inside an executable comment",
                ));
            }
            self.lex.exec = true;
        } else if self.lex.exec && c == b'*' && get(1) == b'/' {
            self.lex.exec = false;
        }
        if !block {
            if matches!(c, b'\'' | b'"' | b'`') {
                self.word_ends(c)?;
                if self.after == After::Engine {
                    return Err(fail(
                        "a statement of the dump names a storage engine in quotes, which the restore does not read",
                    ));
                }
                self.after = After::Other;
                self.lex.quote = c;
                if c == b'`' {
                    self.quoted.clear();
                    self.quoted.push(c);
                }
            } else if is_word(c) {
                if self.word.len() <= self.source.len() {
                    self.word.push(c);
                }
                if self.keyword.len() < 32 {
                    self.keyword.push(c);
                }
            } else {
                self.word_ends(c)?;
                self.code_byte(c)?;
            }
            if c == b'\n' {
                self.after_newline(&la[1..])?;
            }
        }
        self.emit(&la[..1])?;
        Ok(1)
    }

    /// Reads what is received, all of it at the end.
    fn run(&mut self, last: bool) -> io::Result<()> {
        let buf = std::mem::take(&mut self.ahead);
        let mut at = 0;
        if self.first {
            if !last && buf.len() < SANDBOX.len() {
                self.ahead = buf;
                return Ok(());
            }
            self.first = false;
            if buf.starts_with(SANDBOX) {
                self.put(SANDBOX);
                at = SANDBOX.len();
            }
        }
        while at < buf.len() {
            let rest = &buf[at..];
            let n = self.plain_run(rest);
            if n > 0 {
                self.emit(&rest[..n])?;
                at += n;
                continue;
            }
            if !last && rest.len() < AHEAD {
                break;
            }
            at += self.step(rest)?;
        }
        self.ahead = buf[at..].to_vec();
        Ok(())
    }

    fn drain(&mut self) -> io::Result<()> {
        let out = std::mem::take(&mut self.out);
        self.inner.write_all(&out)?;
        self.out = out;
        self.out.clear();
        Ok(())
    }

    /// The dump is all here: reads what is left and ends the last statement.
    fn close(&mut self) -> io::Result<()> {
        self.run(true)?;
        if self.lex.quote != 0 || self.lex.block {
            return Err(fail("the dump ends inside a literal or a comment"));
        }
        if !self.lex.empty {
            self.word_ends(b'\n')?;
            self.end_statement()?;
        }
        self.drain()?;
        self.inner.flush()
    }

    pub(crate) fn finish(self) -> io::Result<FilterReport> {
        self.finish_mapped().0
    }

    /// `finish`, and where the objects of the output are, kept even when the
    /// closing write fails.
    pub(crate) fn finish_mapped(mut self) -> (io::Result<FilterReport>, ObjectMap) {
        let closed = self.close();
        let report = closed.map(|()| FilterReport {
            enabled_events: std::mem::take(&mut self.enabled_events),
            completed: self.tail.completed(),
            source_refs: std::mem::take(&mut self.refs),
            source_ref_total: self.ref_total,
            definers: std::mem::take(&mut self.definers),
        });
        let map = ObjectMap {
            lines: std::mem::take(&mut self.lines),
            statement_at: self.statement_at.take(),
            out_lines: self.out_lines,
        };
        (report, map)
    }
}

impl<W: Write> Write for RestoreFilter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tail.push(buf);
        self.ahead.extend_from_slice(buf);
        self.run(false)?;
        self.drain()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const MYSQL_HEAD: &str = "-- MySQL dump 10.13  Distrib 8.4.3, for Linux (x86_64)\n\n/*!50503 SET NAMES utf8mb4 */;\nSET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\nSET @@SESSION.SQL_LOG_BIN= 0;\n\n/*  SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'abc:1-5';*/;\n\nDROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (\n  `id` int NOT NULL\n);\nINSERT INTO `t` VALUES (1);\nSET @@SESSION.SQL_LOG_BIN= 0;\nSET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;\n-- Dump completed\n";

    const SWITCH: &str = "ALTER DATABASE `shop` CHARACTER SET latin1 COLLATE latin1_swedish_ci";
    const EVENT: &str = "/*!50106 CREATE*/ /*!50117 DEFINER=`root`@`localhost`*/ /*!50106 EVENT `e` ON SCHEDULE EVERY 1 SECOND STARTS '2026-12-02 14:31:17' ON COMPLETION NOT PRESERVE ENABLE DO insert into t values (2,'a','b') */ ;;";

    fn filtered(input: &str) -> (String, FilterReport) {
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", Client::Mysql).unwrap();
        filter.write_all(input.as_bytes()).unwrap();
        let report = filter.finish().unwrap();
        (String::from_utf8(out).unwrap(), report)
    }

    fn event_block() -> String {
        format!(
            "DELIMITER ;;\n{SWITCH} ;;\nSET @x = 1 ;;\n{EVENT}\nSET @y = 1 ;;\n{SWITCH_BACK} ;;\nDELIMITER ;\n-- Dump completed\n",
            SWITCH_BACK =
                "ALTER DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci"
        )
    }

    #[test]
    fn the_session_stops_leaving_the_binary_log_only_in_the_header() {
        let (out, report) = filtered(MYSQL_HEAD);
        assert!(out.contains("SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\n"));
        assert!(
            !out.contains("SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN"),
            "{out}"
        );
        let header = &out[..out.find("CREATE TABLE").unwrap()];
        assert!(!header.contains("SQL_LOG_BIN= 0"), "{out}");
        assert_eq!(out.matches("SQL_LOG_BIN= 0").count(), 1, "{out}");
        assert!(report.completed);
    }

    #[test]
    fn alter_database_of_the_source_goes_to_the_target_outside_and_inside_blocks() {
        let (out, _) = filtered(&format!("{SWITCH} ;\n"));
        assert_eq!(
            out,
            "ALTER DATABASE `shop_copy` CHARACTER SET latin1 COLLATE latin1_swedish_ci ;\n"
        );

        let (out, report) = filtered(&event_block());
        assert!(!out.contains("`shop`"), "{out}");
        assert_eq!(
            out.matches("ALTER DATABASE `shop_copy`").count(),
            2,
            "{out}"
        );
        assert_eq!(report.enabled_events, ["e"]);
        assert!(out.contains("ON COMPLETION NOT PRESERVE DISABLE DO insert into t values"));

        for delimiter in [";;;", "|", ";;"] {
            let block = format!(
                "DELIMITER {delimiter}\n{SWITCH} {delimiter}\n{PROC} BEGIN SELECT 1; END {delimiter}\nDELIMITER ;\n"
            );
            let (out, _) = filtered(&block);
            assert!(
                out.contains(&format!(
                    "`shop_copy` CHARACTER SET latin1 COLLATE latin1_swedish_ci {delimiter}\n"
                )),
                "{out}"
            );
            assert!(!out.contains("`shop` "), "{out}");
        }
    }

    #[test]
    fn what_is_not_the_clients_line_is_not_touched() {
        let body =
            format!("DELIMITER ;;\n{PROC}\nBEGIN\n{SWITCH};\nEND ;;\nDELIMITER ;\n{SWITCH} ;;\n");
        let (out, _) = filtered(&body);
        assert!(out.contains(&format!("\n{SWITCH};\nEND ;;")), "{out}");
        // Outside a block the delimiter is `;`: the client runs the statement
        // and then an empty one.
        assert!(
            out.ends_with(
                "ALTER DATABASE `shop_copy` CHARACTER SET latin1 COLLATE latin1_swedish_ci ;;\n"
            ),
            "{out}"
        );
        assert!(refused(
            "ALTER DATABASE `other` CHARACTER SET latin1 COLLATE latin1_swedish_ci ;\n"
        ));
    }

    #[test]
    fn events_become_disabled_and_only_enabled_ones_are_listed() {
        let slave = EVENT.replace("NOT PRESERVE ENABLE", "NOT PRESERVE DISABLE ON SLAVE");
        let (out, report) = filtered(&format!("{slave}\n"));
        assert_eq!(
            out,
            format!("{slave}\n").replace("DEFINER=`root`@`localhost`", "DEFINER=CURRENT_USER")
        );
        assert!(report.enabled_events.is_empty());
        assert_eq!(report.definers.len(), 1);

        let off = EVENT.replace("ENABLE DO", "DISABLE DO");
        let (_, report) = filtered(&format!("{off}\n"));
        assert!(report.enabled_events.is_empty());

        // A body that says the same words after DO is the body.
        let body = EVENT.replace(
            "insert into t values (2,'a','b')",
            "select ' PRESERVE ENABLE DO '",
        );
        let (out, report) = filtered(&format!("{body}\n"));
        assert_eq!(report.enabled_events, ["e"]);
        assert!(out.contains("select ' PRESERVE ENABLE DO '"), "{out}");

        // A name that says it, and a definer that says it, are names.
        let tricky = "/*!50106 CREATE*/ /*!50117 DEFINER=`a EVENT ``x`@`h`*/ /*!50106 EVENT `n PRESERVE ENABLE DO ``x` ON SCHEDULE AT '2030-01-01 00:00:00' ON COMPLETION PRESERVE ENABLE COMMENT 'PRESERVE ENABLE' DO select 1 */ ;;\n";
        let (out, report) = filtered(tricky);
        assert_eq!(report.enabled_events, ["n PRESERVE ENABLE DO `x"]);
        assert!(
            out.contains("COMPLETION PRESERVE DISABLE COMMENT 'PRESERVE ENABLE'"),
            "{out}"
        );
        assert_eq!(
            report.definers[0].definer,
            Definer::Account {
                user: "a EVENT `x".into(),
                host: "h".into()
            }
        );
        assert_eq!(report.definers[0].name, "n PRESERVE ENABLE DO `x");
    }

    #[test]
    fn an_event_it_cannot_read_stops_the_restore() {
        for line in [
            "/*!50106 CREATE*/ /*!50106 EVENT e ON SCHEDULE AT 1 ON COMPLETION PRESERVE ENABLE DO select 1 */ ;;\n",
            "/*!50106 CREATE*/ /*!50106 EVENT `e` ON SCHEDULE AT 1 DO select 1 */ ;;\n",
            "/*!50106 CREATE*/ /*!50106 EVENT `e` ON COMPLETION PRESERVE MAYBE DO select 1 */ ;;\n",
            "/*!50106 CREATE*/ /*!50117 DEFINER=`root`@`h` EVENT `e` PRESERVE ENABLE */ ;;\n",
        ] {
            assert!(refused(line), "{line}");
        }
        let mut long = EVENT.replace("ON SCHEDULE", &format!("ON SCHEDULE {}", " ".repeat(LOOK)));
        long.push('\n');
        assert!(refused(&long));
    }

    #[test]
    fn the_end_of_the_dump_decides_completed() {
        assert!(filtered("SET @a = 1;\n-- Dump completed\n").1.completed);
        assert!(filtered("SET @a = 1;\n-- Dump completed").1.completed);
        assert!(!filtered("SET @a = 1;\n").1.completed);
        assert!(!filtered("-- Dump completed\nSET @a = 1;\n").1.completed);
        assert!(!filtered("").1.completed);
    }

    #[test]
    fn a_very_long_line_passes_in_a_few_kib() {
        let line = format!("INSERT INTO `t` VALUES ('{}');\n", "x".repeat(8 << 20));
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", Client::Mysql).unwrap();
        for chunk in line.as_bytes().chunks(64 << 10) {
            filter.write_all(chunk).unwrap();
            assert!(filter.head.capacity() <= 2 * LOOK);
            assert!(filter.ahead.len() < AHEAD);
        }
        assert!(filter.max_head <= LOOK);
        let report = filter.finish().unwrap();
        assert!(!report.completed);
        assert_eq!(out, line.as_bytes());
    }

    fn refused(input: &str) -> bool {
        refused_by(Client::Mysql, input)
    }

    fn refused_by(client: Client, input: &str) -> bool {
        let mut filter = RestoreFilter::new(Vec::new(), "shop", "shop_copy", client).unwrap();
        filter
            .write_all(input.as_bytes())
            .and_then(|()| filter.finish().map(|_| ()))
            .is_err()
    }

    const PROC: &str = "CREATE DEFINER=`root`@`localhost` PROCEDURE `p`()";
    const PROC2: &str = "CREATE DEFINER=`root`@`localhost` PROCEDURE `q`()";

    #[test]
    fn a_delimiter_inside_a_literal_or_comment_is_not_a_command() {
        for body in [
            "'a\nDELIMITER ;\nb'",
            "\"a\nDELIMITER ;\nb\"",
            "`a\nDELIMITER ;\nb`",
            "/* a\nDELIMITER ;\n b */ 1",
            "1 -- DELIMITER ;\n",
            "1 # DELIMITER ;\n",
        ] {
            let input = format!(
                "DELIMITER ;;\n{PROC}\nBEGIN SELECT {body}; END ;;\n{SWITCH} ;;\n{PROC2}\nBEGIN SELECT 2; END ;;\n{SWITCH} ;;\nDELIMITER ;\n-- Dump completed\n"
            );
            let (out, _) = filtered(&input);
            assert!(!out.contains("`shop` "), "{body:?}: {out}");
            assert_eq!(
                out.matches("ALTER DATABASE `shop_copy`").count(),
                2,
                "{body:?}: {out}"
            );
        }
    }

    #[test]
    fn no_backslash_escapes_follows_the_sql_mode_of_the_dump() {
        let head = "DELIMITER ;;\n/*!50003 SET @saved_sql_mode = @@sql_mode */ ;;\n/*!50003 SET sql_mode = 'ONLY_FULL_GROUP_BY,NO_BACKSLASH_ESCAPES' */ ;;\n";
        let input = format!(
            "{head}{PROC} BEGIN SELECT 'a\\'; END ;; {SWITCH} ;;\n/*!50003 SET sql_mode = @saved_sql_mode */ ;;\n{PROC2} BEGIN SELECT 'a\\' ;; {SWITCH} ;;\n'; END ;;\nDELIMITER ;\n"
        );
        let (out, _) = filtered(&input);
        assert_eq!(
            out.matches("ALTER DATABASE `shop_copy`").count(),
            1,
            "{out}"
        );
        assert!(out.contains(&format!("'a\\' ;; {SWITCH} ;;\n'")), "{out}");

        assert!(refused(
            "DELIMITER ;;\n/*!50003 SET sql_mode = CONCAT('NO_', 'BACKSLASH_ESCAPES') */ ;;\n"
        ));
        assert!(refused(
            "DELIMITER ;;\n/*!50003 SET @@session.sql_mode = 'NO_BACKSLASH_ESCAPES' */ ;;\n"
        ));
    }

    #[test]
    fn statement_starts_outside_the_list_are_refused() {
        for input in [
            "USE `shop`;\n",
            "DELIMITER ;;\nUSE `shop` ;;\n",
            "ALTER DATABASE `shop` CHARACTER SET utf8mb4;\n",
            "DROP DATABASE shop;\n",
            "SELECT 1;\n",
            "SET @@GLOBAL.read_only = 1;\n",
            "delimiter ;;\n",
            "CREATE TABLE `t` (\n  a int,\ndelimiter ;;\n);\n",
            "CREATE TABLE `t` (a int)\\g\n",
            "DELIMITER ;;\nSET @a = 1 ;; DROP DATABASE shop ;;\n",
            "DELIMITER ;;\nSET @a = 1 ;;\nDROP DATABASE shop ;;\n",
            "DROP TABLE IF EXISTS `shop`.`t`;\n",
        ] {
            assert!(refused(input), "{input}");
        }
        for input in [
            "DROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (\n  `a` int\n);\nLOCK TABLES `t` WRITE;\n/*!40000 ALTER TABLE `t` DISABLE KEYS */;\nINSERT INTO `t` VALUES (1),\n(2);\nUNLOCK TABLES;\n",
            "/*!50003 SET @saved_cs_client = @@character_set_client */ ;\nSET @a = 1;\n-- Dump completed\n",
        ] {
            assert!(!refused(input), "{input}");
        }
    }

    #[test]
    fn a_delimiter_inside_an_executable_comment_is_refused() {
        assert!(refused(
            "DELIMITER ;;\n/*!50003 SET @a = 1 ;; DROP DATABASE shop;; */ ;;\nDELIMITER ;\n"
        ));
        assert!(refused(
            "DELIMITER ;;\n/*!50003 SET @a = 1 ;;\nDROP DATABASE shop;; */ ;;\n"
        ));
        assert!(!refused(
            "DELIMITER ;;\n/*!50003 SET @a = 1 */ ;;\nDELIMITER ;\n"
        ));
    }

    #[test]
    fn a_delimiter_after_a_comment_the_clients_read_differently_is_refused() {
        assert!(refused(
            "  -- c\nDELIMITER ;;\nSET @a = 1 ;;\nDELIMITER ;\n"
        ));
        assert!(refused(
            "/* c */\nDELIMITER ;;\nSET @a = 1 ;;\nDELIMITER ;\n"
        ));
        assert!(refused(
            "SET @a = 1; # c\nDELIMITER ;;\nSET @a = 1 ;;\nDELIMITER ;\n"
        ));
        assert!(!refused(
            "-- c\n#d\n--\nDELIMITER ;;\nSET @a = 1 ;;\nDELIMITER ;\n  SET @a = 1;\n-- Dump completed\n"
        ));
    }

    fn refusal(client: Client, input: &str) -> Option<String> {
        let mut filter = RestoreFilter::new(Vec::new(), "shop", "shop_copy", client).unwrap();
        filter
            .write_all(input.as_bytes())
            .and_then(|()| filter.finish().map(|_| ()))
            .err()
            .map(|e| e.to_string())
    }

    const BOTH: [Client; 2] = [Client::Mysql, Client::Mariadb];

    #[test]
    fn each_multibyte_session_charset_is_refused() {
        for cs in ["gbk", "sjis", "big5", "cp932", "gb18030", "ucs2", "foo"] {
            for input in [
                format!("/*!40101 SET NAMES {cs} */;\n"),
                format!("/*!50503 SET NAMES {cs} */;\n"),
                format!("SET NAMES {cs};\n"),
                format!("SET NAMES {} ;\n", cs.to_uppercase()),
                format!("DELIMITER ;;\n/*!50003 SET character_set_client  = {cs} */ ;;\n"),
                format!("SET character_set_client = {cs};\n"),
            ] {
                for client in BOTH {
                    let why = refusal(client, &input)
                        .unwrap_or_else(|| panic!("{client:?} took {input:?}"));
                    assert!(why.contains(cs), "{input:?}: {why}");
                }
            }
        }
    }

    #[test]
    fn odd_session_charset_forms_are_refused() {
        for input in [
            "SET @a = 1, character_set_client = gbk;\n",
            "SET autocommit = 0, NAMES gbk;\n",
            "SET NAMES DEFAULT;\n",
            "SET NAMES 'utf8mb4';\n",
            "SET character_set_client = 'gbk';\n",
            "SET NAMES utf8mb4 COLLATE utf8mb4_bin;\n",
            "SET character_set_client = @x;\n",
            "SET @v = @@global.character_set_client;\n",
            "/*!50003 SET @@session.character_set_client = utf8mb4 */;\n",
            "SET NAMES utf8mb4, sql_mode = '';\n",
            // Refused before this rule too.
            "SET CHARACTER SET gbk;\n",
            "SET CHARSET gbk;\n",
            "/*!50001 SET character_set_connection = gbk */;\n",
        ] {
            for client in BOTH {
                let why =
                    refusal(client, input).unwrap_or_else(|| panic!("{client:?} took {input:?}"));
                assert!(
                    why.contains("character set")
                        || why.contains("statement the restore does not know"),
                    "{input:?}: {why}"
                );
            }
        }
    }

    const LISTED: [&str; 14] = [
        "SET @a = 1, CHARACTER SET {cs};\n",
        "SET time_zone='+00:00', CHARSET {cs};\n",
        "SET @a = 1, @b = 2, CHARACTER SET {cs};\n",
        "SET time_zone = '+00:00', @a = 1, CHARSET {cs};\n",
        "SET @a = 1, CHAR SET {cs};\n",
        "SET @a = 1, CHARACTER /* c */ SET {cs};\n",
        "set @a=1,character\tset\n{cs};\n",
        "SET @a = 1, Charset   {cs};\n",
        "/*!40101 SET @a = 1, CHARACTER SET {cs} */;\n",
        "/*!40101 SET time_zone='+00:00', CHARSET {cs} */;\n",
        "SET @a = 1 /*!40101 , CHARSET {cs} */;\n",
        "SET @a = 1, /*!40101CHARSET {cs}*/;\n",
        "SET @a=1,/*!50503CHAR SET {cs}*/;\n",
        "SET @a=1,/*M!100100CHARACTER SET {cs}*/;\n",
    ];

    #[test]
    fn a_character_set_anywhere_in_a_set_is_refused() {
        for cs in ["gbk", "sjis", "utf8mb4", "DEFAULT", "'gbk'", "foo"] {
            for form in LISTED {
                let input = form.replace("{cs}", cs);
                for client in BOTH {
                    let why = refusal(client, &input)
                        .unwrap_or_else(|| panic!("{client:?} took {input:?}"));
                    assert!(why.contains("character set"), "{input:?}: {why}");
                }
            }
        }
    }

    #[test]
    fn a_character_set_later_in_a_set_reaches_nothing() {
        let (head, _) = MYSQL_HEAD.rsplit_once("-- Dump completed\n").unwrap();
        for form in LISTED {
            let mut out = Vec::new();
            let mut filter =
                RestoreFilter::new(&mut out, "shop", "shop_copy", Client::Mariadb).unwrap();
            filter.write_all(head.as_bytes()).unwrap();
            let rest = format!(
                "{}CREATE TABLE `u` (`a` int);\n",
                form.replace("{cs}", "gbk")
            );
            let why = filter
                .write_all(rest.as_bytes())
                .and_then(|()| filter.finish().map(|_| ()))
                .unwrap_err()
                .to_string();
            assert!(why.contains("character set"), "{form:?}: {why}");
            let out = String::from_utf8(out).unwrap();
            assert!(out.contains("CREATE TABLE `t`"), "{out}");
            assert!(
                !out.contains("gbk") && !out.contains("`u`"),
                "{form:?}: {out}"
            );
        }
    }

    #[test]
    fn the_server_model_follows_a_character_set_later_in_a_set() {
        for cs in ["gbk", "sjis"] {
            for form in LISTED {
                let input = form.replace("{cs}", cs);
                for client in BOTH {
                    let model = Model::read(input.as_bytes(), client);
                    let seen = client == Client::Mariadb || !form.contains("M!");
                    assert_eq!(model.bad_charset.is_some(), seen, "{client:?} {input:?}");
                }
            }
        }
        for form in LISTED {
            let input = form.replace("{cs}", "utf8mb4");
            for client in BOTH {
                let model = Model::read(input.as_bytes(), client);
                assert_eq!(model.bad_charset, None, "{client:?} {input:?}");
            }
        }
    }

    #[test]
    fn a_word_that_only_holds_char_passes() {
        let input = format!(
            "{}SET sql_mode = 'PAD_CHAR_TO_FULL_LENGTH,STRICT_TRANS_TABLES';\n/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n-- Dump completed\n",
            MYSQL_HEAD.rsplit_once("-- Dump completed\n").unwrap().0
        );
        for client in BOTH {
            assert_eq!(refusal(client, &input), None, "{client:?}");
        }
    }

    #[test]
    fn a_restore_of_the_client_charset_takes_the_saved_value() {
        let input = [
            "/*!50503 SET NAMES utf8mb4 */;\n",
            "/*!40101 SET @saved_cs_client = @@character_set_client */;\n",
            "SET @saved_cs_client = 'gbk';\n",
            "SET @`saved_cs_client` = 'gbk';\n",
            "SET @'saved_cs_client' = 'gbk';\n",
            "/*!50003 SET @saved_cs_client = 'gbk' */;\n",
            "INSERT INTO `t` VALUES (1, @saved_cs_client := 'gbk');\n",
            "/*!40101 SET character_set_client = @saved_cs_client */;\n",
        ]
        .concat();
        for client in BOTH {
            let mut out = Vec::new();
            let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", client).unwrap();
            filter.write_all(input.as_bytes()).unwrap();
            filter.finish().unwrap();
            let out = String::from_utf8(out).unwrap();
            assert!(
                out.ends_with("/*!40101 SET character_set_client = utf8mb4 */;\n"),
                "{out}"
            );
            assert!(
                !out.contains("character_set_client = @saved_cs_client"),
                "{out}"
            );
        }
    }

    #[test]
    fn the_session_charsets_of_the_dump_clients_pass() {
        let header = "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;\n/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;\n/*!50503 SET NAMES utf8mb4 */;\n";
        let table = "DROP TABLE IF EXISTS `t`;\n/*!40101 SET @saved_cs_client     = @@character_set_client */;\n/*!50503 SET character_set_client = utf8mb4 */;\nCREATE TABLE `t` (\n  `id` int NOT NULL\n);\n/*!40101 SET character_set_client = @saved_cs_client */;\n";
        let tail = "/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;\n/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;\n/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;\n-- Dump completed\n";
        let mut input = format!("{header}{table}DELIMITER ;;\n");
        for cs in [
            "utf8mb4", "utf8", "utf8mb3", "latin1", "ascii", "binary", "cp1251", "koi8r", "latin2",
            "ujis", "eucjpms", "euckr", "gb2312",
        ] {
            input.push_str(&format!(
                "/*!50003 SET @saved_cs_client      = @@character_set_client */ ;;\n/*!50003 SET @saved_cs_results     = @@character_set_results */ ;;\n/*!50003 SET @saved_col_connection = @@collation_connection */ ;;\n/*!50003 SET character_set_client  = {cs} */ ;;\n/*!50003 SET character_set_results = {cs} */ ;;\n/*!50003 SET collation_connection  = {cs}_general_ci */ ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `p_{cs}`() BEGIN SELECT 1; END ;;\n/*!50003 SET character_set_client  = @saved_cs_client */ ;;\n/*!50003 SET character_set_results = @saved_cs_results */ ;;\n/*!50003 SET collation_connection  = @saved_col_connection */ ;;\n"
            ));
        }
        input.push_str(&format!("DELIMITER ;\n{tail}"));
        let wanted = input
            .replace("DEFINER=`root`@`localhost`", "DEFINER=CURRENT_USER")
            .replace(
                "character_set_client  = @saved_cs_client",
                "character_set_client  = utf8mb4",
            )
            .replace(
                "character_set_client = @saved_cs_client",
                "character_set_client = utf8mb4",
            )
            .replace(
                "CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT",
                "CHARACTER_SET_CLIENT=utf8mb4",
            );
        for client in BOTH {
            let mut out = Vec::new();
            let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", client).unwrap();
            filter.write_all(input.as_bytes()).unwrap();
            assert!(filter.finish().unwrap().completed);
            assert_eq!(String::from_utf8(out).unwrap(), wanted, "{client:?}");
        }
        let (out, _) = filtered(&format!("/*!40101 SET NAMES utf8mb4 */;\n{table}"));
        assert!(
            out.contains("character_set_client = utf8mb4 */;\n"),
            "{out}"
        );
    }

    #[test]
    fn the_client_command_charset_is_refused() {
        for input in [
            "charset gbk\n",
            "SET @a = 1;\ncharset gbk\n",
            "DELIMITER ;;\ncharset gbk\n",
            "CHARSET gbk\n",
            " charset gbk;\n",
            "CREATE TABLE `t` (\n charset gbk\n a int);\n",
        ] {
            for client in BOTH {
                let why =
                    refusal(client, input).unwrap_or_else(|| panic!("{client:?} took {input:?}"));
                assert!(why.contains("charset"), "{input:?}: {why}");
            }
        }
        for client in BOTH {
            let input =
                "CREATE TABLE `t` (\n  `charset` int\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n";
            assert_eq!(refusal(client, input), None);
        }
    }

    #[test]
    fn a_refused_charset_reaches_nothing() {
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", Client::Mysql).unwrap();
        let (head, _) = MYSQL_HEAD.rsplit_once("-- Dump completed\n").unwrap();
        filter.write_all(head.as_bytes()).unwrap();
        let rest = "/*!50003 SET character_set_client = gbk */ ;\nCREATE TABLE `u` (`a` int);\n";
        let err = filter
            .write_all(rest.as_bytes())
            .and_then(|()| filter.finish().map(|_| ()));
        let why = err.unwrap_err().to_string();
        assert!(why.contains("gbk"), "{why}");
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("CREATE TABLE `t`"), "{out}");
        assert!(!out.contains("gbk") && !out.contains("`u`"), "{out}");
    }

    #[test]
    fn each_client_lexes_its_own_comments() {
        let comment =
            "DELIMITER ;;\n/*M!100100 SET @a = 1 ;; DROP DATABASE shop;; */ ;;\nDELIMITER ;\n";
        assert!(!refused_by(Client::Mysql, comment));
        assert!(refused_by(Client::Mariadb, comment));
        let exec = comment.replace("/*M!100100", "/*!50003");
        assert!(refused_by(Client::Mysql, &exec));
        assert!(refused_by(Client::Mariadb, &exec));

        // `\` is not an escape in a `"` literal under ANSI_QUOTES.
        let mode = |mode: &str| {
            format!(
                "DELIMITER ;;\n/*!50003 SET sql_mode = '{mode}' */ ;;\n{PROC} BEGIN SELECT \"a\\\" ;; {SWITCH} ;; -- \"\nSET @a = 1 ;;\nDELIMITER ;\n"
            )
        };
        for client in [Client::Mysql, Client::Mariadb] {
            let run = |input: &str| {
                let mut out = Vec::new();
                let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", client).unwrap();
                filter.write_all(input.as_bytes()).unwrap();
                filter.finish().unwrap();
                String::from_utf8(out).unwrap()
            };
            assert_eq!(run(&mode("ANSI_QUOTES")).matches("`shop_copy`").count(), 1);
            assert_eq!(run(&mode("TRADITIONAL")).matches("`shop_copy`").count(), 0);
        }
    }

    #[test]
    fn the_sandbox_line_is_accepted_only_first() {
        let line = "/*M!999999\\- enable the sandbox mode */ \n";
        let dump = format!("{line}-- MariaDB dump\nSET @a = 1;\n-- Dump completed\n");
        for client in [Client::Mysql, Client::Mariadb] {
            let mut out = Vec::new();
            let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", client).unwrap();
            for chunk in dump.as_bytes().chunks(7) {
                filter.write_all(chunk).unwrap();
            }
            assert!(filter.finish().unwrap().completed);
            assert_eq!(out, dump.as_bytes());
        }
        let later = format!("-- MariaDB dump\n{line}SET @a = 1;\n-- Dump completed\n");
        assert!(refused_by(Client::Mariadb, &later));
        assert!(!refused_by(Client::Mysql, &later));
    }

    #[test]
    fn source_references_in_bodies_are_reported() {
        let proc = |name: &str, body: &str| {
            format!("CREATE DEFINER=`root`@`localhost` PROCEDURE `{name}`() BEGIN {body}; END ;;\n")
        };
        let mut input = String::from("DELIMITER ;;\n");
        input += &proc("quoted", "INSERT INTO `shop`.`log` VALUES (1)");
        input += &proc("bare", "INSERT INTO shop.log VALUES (1)");
        input += &proc("literal", "SELECT 'shop.log', \"`shop`.log\"");
        input += &proc("other", "SELECT myshop.log, `shop2`.log, shop FROM t");
        input += &format!("{SWITCH} ;;\n{EVENT}\n");
        input += &EVENT
            .replace("`e`", "`ev`")
            .replace("insert into t", "insert into shop.t");
        input += "\nDELIMITER ;\n-- Dump completed\n";
        let (_, report) = filtered(&input);
        assert_eq!(report.source_refs, ["quoted", "bare", "ev"]);
        assert_eq!(report.source_ref_total, 3);

        let mut many = String::from("DELIMITER ;;\n");
        for n in 0..20 {
            many += &proc(&format!("p{n}"), "SELECT shop.t.a FROM shop.t");
        }
        let (_, report) = filtered(&many);
        assert_eq!(report.source_refs.len(), MAX_REFS);
        assert_eq!(report.source_ref_total, 20);
    }

    fn trigger_dump(header: &str, body: &str) -> String {
        format!(
            "DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER {header} {body} */;;\nDELIMITER ;\n-- Dump completed\n"
        )
    }

    #[test]
    fn qualified_trigger_names_go_to_the_target() {
        let body = "BEGIN INSERT INTO shop.log VALUES (1); END";
        for header in [
            "`shop`.`t_ins` AFTER INSERT ON `shop`.`t` FOR EACH ROW",
            "shop.`t_ins`\nAFTER\nINSERT ON `shop` . `t`\n  FOR EACH ROW",
            "`t_ins` AFTER INSERT ON `t` FOR EACH ROW",
        ] {
            let (out, report) = filtered(&trigger_dump(header, body));
            let head = &out[..out.find("BEGIN").unwrap()];
            assert!(!out.contains("`shop`"), "{out}");
            assert!(!head.contains("shop.") && !head.contains("shop `"), "{out}");
            assert!(out.contains(&format!("{body} */;;")), "{out}");
            assert_eq!(
                out.contains("`shop_copy`"),
                header.contains("shop"),
                "{out}"
            );
            assert_eq!(report.source_refs, ["t_ins"], "{header}");
        }

        // The name of the schema in the header alone is not a reference from a body.
        let (_, report) = filtered(&trigger_dump(
            "`shop`.`t_ins` AFTER INSERT ON `shop`.`t` FOR EACH ROW",
            "SET @a = 1",
        ));
        assert!(report.source_refs.is_empty());
        assert_eq!(report.source_ref_total, 0);

        for header in [
            "`other`.`t_ins` AFTER INSERT ON `t` FOR EACH ROW",
            "`t_ins` AFTER INSERT ON `other`.`t` FOR EACH ROW",
            "`t_ins` AFTER INSERT ON \"shop\".`t` FOR EACH ROW",
            "`t_ins` SOMETIMES INSERT ON `t` FOR EACH ROW",
        ] {
            assert!(refused(&trigger_dump(header, body)), "{header}");
        }

        // A header that is not over after 4 KiB is held, up to 64 KiB.
        let long = format!(
            "`shop`.`t_ins` AFTER INSERT {} ON `shop`.`t` FOR EACH ROW",
            " ".repeat(10_000)
        );
        let (out, _) = filtered(&trigger_dump(&long, body));
        assert!(!out.contains("`shop`"), "a header of 10 KB");
        let longer = long.replace(&" ".repeat(10_000), &" ".repeat(70_000));
        assert!(refused(&trigger_dump(&longer, body)));
    }

    #[test]
    fn a_role_definer_of_an_event_is_kept() {
        let role = EVENT.replace("DEFINER=`root`@`localhost`*/", "DEFINER=`app_role`*/");
        let (out, report) = filtered(&format!("{role}\n"));
        assert!(
            out.contains("DEFINER=CURRENT_USER*/ /*!50106 EVENT `e`"),
            "{out}"
        );
        assert!(out.contains("NOT PRESERVE DISABLE DO"), "{out}");
        assert_eq!(report.enabled_events, ["e"]);
        assert_eq!(report.definers.len(), 1);
        assert_eq!(report.definers[0].kind, Kind::Event);
        assert_eq!(report.definers[0].definer, Definer::Role("app_role".into()));
        for odd in [
            EVENT.replace("DEFINER=`root`@`localhost`*/", "DEFINER=`a`@*/"),
            EVENT.replace("DEFINER=`root`@`localhost`*/", "DEFINER=`a` `b`*/"),
            EVENT.replace("DEFINER=`root`@`localhost`*/", "DEFINER=a*/"),
        ] {
            assert!(refused(&format!("{odd}\n")), "{odd}");
        }
        let role_trigger = trigger_dump("`t` AFTER INSERT ON `t` FOR EACH ROW", "SET @a = 1")
            .replace("DEFINER=`root`@`localhost`*/", "DEFINER=`app_role`*/");
        assert!(!refused(&role_trigger));
    }

    const FUNCTION: &str =
        "CREATE DEFINER=`ana`@`%` FUNCTION `f`(x INT) RETURNS int\nBEGIN RETURN x; END ;;";
    const TRIGGER: &str = "/*!50003 CREATE*/ /*!50017 DEFINER=`a``b`@`h`*/ /*!50003 TRIGGER `t1` BEFORE INSERT ON `t` FOR EACH ROW SET NEW.x = 1 */;;";
    const VIEW: &str = "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n/*!50001 VIEW `cv` AS select 1 AS `a` */;";

    fn account(user: &str, host: &str) -> Definer {
        Definer::Account {
            user: user.into(),
            host: host.into(),
        }
    }

    fn filtered_by(client: Client, input: &str) -> (String, FilterReport) {
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", client).unwrap();
        filter.write_all(input.as_bytes()).unwrap();
        let report = filter.finish().unwrap();
        (String::from_utf8(out).unwrap(), report)
    }

    /// One of each kind in the forms the dump clients print, and the stub
    /// that comes before a view and names no definer.
    fn objects_dump() -> String {
        format!(
            "DELIMITER ;;\n{PROC} BEGIN SELECT 1; END ;;\n{FUNCTION}\n{TRIGGER}\n{EVENT}\nDELIMITER ;\n/*!50001 CREATE VIEW `cv` AS SELECT\n 1 AS `a`*/;\n{VIEW}\n-- Dump completed\n"
        )
    }

    #[test]
    fn the_definer_of_an_object_goes_to_the_server_as_current_user() {
        let (out, report) = filtered(&objects_dump());
        assert!(!out.contains("DEFINER=`"), "{out}");
        for want in [
            "CREATE DEFINER=CURRENT_USER PROCEDURE `p`() BEGIN",
            "CREATE DEFINER=CURRENT_USER FUNCTION `f`(x INT) RETURNS int\nBEGIN",
            "/*!50017 DEFINER=CURRENT_USER*/ /*!50003 TRIGGER `t1`",
            "/*!50117 DEFINER=CURRENT_USER*/ /*!50106 EVENT `e`",
            "/*!50013 DEFINER=CURRENT_USER SQL SECURITY DEFINER */\n/*!50001 VIEW `cv`",
            "/*!50001 CREATE VIEW `cv` AS SELECT\n 1 AS `a`*/;",
        ] {
            assert!(out.contains(want), "{want}\n{out}");
        }
        let seen: Vec<_> = report
            .definers
            .iter()
            .map(|e| (e.kind, e.name.as_str(), e.definer.clone()))
            .collect();
        assert_eq!(
            seen,
            [
                (Kind::Procedure, "p", account("root", "localhost")),
                (Kind::Function, "f", account("ana", "%")),
                (Kind::Trigger, "t1", account("a`b", "h")),
                (Kind::Event, "e", account("root", "localhost")),
                (Kind::View, "cv", account("root", "localhost")),
            ]
        );
        let texts: Vec<_> = report.definers.iter().map(|e| e.text.is_some()).collect();
        assert_eq!(texts, [false, false, false, false, true]);
    }

    #[test]
    fn a_role_and_an_aggregate_function_of_mariadb_are_read() {
        let aggregate = "CREATE DEFINER=`app_role` AGGREGATE FUNCTION `ag`(x INT) RETURNS int\nBEGIN RETURN 1; END\n;;";
        let (out, report) = filtered_by(Client::Mariadb, &dump_of(aggregate));
        assert!(
            out.contains("CREATE DEFINER=CURRENT_USER AGGREGATE FUNCTION `ag`"),
            "{out}"
        );
        assert_eq!(report.definers[0].kind, Kind::Function);
        assert_eq!(report.definers[0].definer, Definer::Role("app_role".into()));
    }

    fn dump_of(statements: &str) -> String {
        format!("DELIMITER ;;\n{statements}\nDELIMITER ;\n-- Dump completed\n")
    }

    #[test]
    fn a_definer_whose_object_is_not_read_by_position_is_refused() {
        for odd in [
            "/*!50003 CREATE*/ /*!50017 DEFINER=`a`@`h`*/ /*!50003 SOMETHING `x` AFTER INSERT ON `t` FOR EACH ROW SET @a = 1 */;;",
            "CREATE DEFINER=`a`@`h` PROCEDURE p() BEGIN SELECT 1; END ;;",
            "CREATE DEFINER=`a`@`h` PROCEDURE ;;",
        ] {
            assert!(refused(&dump_of(odd)), "{odd}");
        }
    }

    #[test]
    fn a_table_outside_the_data_directory_is_refused() {
        let table = |options: &str| format!("CREATE TABLE `d` (\n  `id` int\n) {options};\n");
        for statement in [
            table("ENGINE=InnoDB DATA DIRECTORY='/tmp'"),
            table("ENGINE=MyISAM INDEX DIRECTORY='/tmp'"),
            table("engine=InnoDB data directory = '/tmp'"),
            table("ENGINE=InnoDB DATA\n \tDIRECTORY='/tmp'"),
            table("ENGINE=InnoDB DATA /* x */ DIRECTORY='/tmp'"),
            table("ENGINE=InnoDB /*!50100 DATA DIRECTORY='/tmp' */"),
            table("ENGINE=InnoDB /*!50100DATA*/ /*!50100 DIRECTORY='/tmp' */"),
            table(
                "ENGINE=InnoDB /*!50100 PARTITION BY HASH (`id`) (PARTITION p0 DATA DIRECTORY = '/tmp') */",
            ),
            "ALTER TABLE `d` DATA DIRECTORY='/tmp';\n".to_string(),
            "ALTER TABLE `d` data directory".to_string(),
        ] {
            for client in BOTH {
                let why = refusal(client, &statement).unwrap_or_default();
                assert!(
                    why.contains("DATA DIRECTORY"),
                    "{client:?}: {statement}: {why}"
                );
            }
        }
        let why = refusal(
            Client::Mariadb,
            &table("ENGINE=InnoDB /*M!100100 DATA DIRECTORY='/tmp' */"),
        )
        .unwrap_or_default();
        assert!(why.contains("DATA DIRECTORY"), "{why}");
        for statement in [
            table("ENGINE=InnoDB COMMENT='DATA DIRECTORY'"),
            table("ENGINE=InnoDB COMMENT='data\ndirectory'"),
            "CREATE TABLE `d` (\n  `data` int, -- DATA DIRECTORY\n  `directory` int\n) ENGINE=InnoDB;\n"
                .to_string(),
            "INSERT INTO `d` VALUES ('DATA DIRECTORY'),('INDEX'),('DIRECTORY');\n".to_string(),
            "CREATE TABLE `d` (\n  `data` int\n) ENGINE=InnoDB /* DATA DIRECTORY */;\n".to_string(),
        ] {
            for client in BOTH {
                assert_eq!(refusal(client, &statement), None, "{client:?}: {statement}");
            }
        }
    }

    #[test]
    fn two_dashes_before_a_byte_the_server_may_take_for_a_space_are_refused() {
        for statement in [
            "INSERT INTO `t` VALUES (1 --\x01'\n;\nDROP TABLE `other`.`t`; -- '\n",
            "INSERT INTO `t` VALUES (1 --\x7f\n;\n",
            "INSERT INTO `t` VALUES (1 --\u{e9}\n;\n",
            "INSERT INTO `t` VALUES (1 /*!50100 --\x01 */;\n",
            "INSERT INTO `t` VALUES (1 ---\x01\n;\n",
        ] {
            for client in BOTH {
                let why = refusal(client, statement).unwrap_or_default();
                assert!(
                    why.contains("two dashes"),
                    "{client:?}: {statement:?}: {why}"
                );
            }
        }
        for statement in [
            "INSERT INTO `t` VALUES (1 --1;\n",
            "INSERT INTO `t` VALUES (1 -- x\n;\n",
            "INSERT INTO `t` VALUES (1 --\t\x01\n;\n",
            "INSERT INTO `t` VALUES ('--\x01', \"--\u{e9}\";\n",
            "INSERT INTO `t` VALUES (1 /* --\x01 */;\n",
            "INSERT INTO `t` VALUES (1 -- --\x01\n;\n",
            "INSERT INTO `t` VALUES (1 # --\x01\n;\n",
        ] {
            for client in BOTH {
                assert_eq!(
                    refusal(client, statement),
                    None,
                    "{client:?}: {statement:?}"
                );
            }
        }
    }

    #[test]
    fn a_table_that_links_to_a_server_is_refused() {
        let table = |options: &str| format!("CREATE TABLE `d` (\n  `id` int\n) {options};\n");
        for statement in [
            table("ENGINE=FEDERATED CONNECTION='mysql://root@localhost/mysql/user'"),
            table("engine = federatedx"),
            table("ENGINE CONNECT"),
            table("ENGINE=SPIDER"),
            table("ENGINE /* x */ = /*!50100 SPIDER */"),
            table("/*!50100 PARTITION BY HASH (`id`) (PARTITION p0 ENGINE = FEDERATED) */"),
            "ALTER TABLE `d` ENGINE=CONNECT;\n".to_string(),
        ] {
            for client in BOTH {
                let why = refusal(client, &statement).unwrap_or_default();
                assert!(why.contains("FEDERATED"), "{client:?}: {statement}: {why}");
            }
        }
        for statement in [
            table("ENGINE='FEDERATED'"),
            table("ENGINE=`SPIDER`"),
            table("ENGINE = \"CONNECT\""),
        ] {
            for client in BOTH {
                let why = refusal(client, &statement).unwrap_or_default();
                assert!(why.contains("in quotes"), "{client:?}: {statement}: {why}");
            }
        }
        for statement in [
            table("ENGINE=InnoDB COMMENT='FEDERATED'"),
            table("ENGINE=InnoDB"),
            "CREATE TABLE `d` (\n  `engine` varchar(9),\n  `spider` int\n) ENGINE=MyISAM;\n"
                .to_string(),
            "INSERT INTO `d` VALUES ('ENGINE', 'FEDERATED');\n".to_string(),
        ] {
            for client in BOTH {
                assert_eq!(refusal(client, &statement), None, "{client:?}: {statement}");
            }
        }
    }

    #[test]
    fn a_definer_clause_away_from_the_head_is_refused() {
        for odd in [
            "CREATE DEFINER=`a`@`h` PROCEDURE `p`() BEGIN SELECT 1; END\nCREATE DEFINER=`b`@`h` PROCEDURE `q`() BEGIN END ;;",
            "CREATE DEFINER=`a`@`h` PROCEDURE `p`() SQL SECURITY DEFINER BEGIN SELECT definer = 1; END ;;",
            "CREATE DEFINER=`a`@`h` PROCEDURE `p`() BEGIN SELECT 1 /*!50000 DEFINER */ /*!50000 = 1 */; END ;;",
        ] {
            let why = refusal(Client::Mysql, &dump_of(odd)).unwrap_or_default();
            assert!(why.contains("DEFINER clause"), "{odd}: {why}");
        }
        let alone = "INSERT INTO `t` VALUES (1) /*!50017 DEFINER=`a`@`h`*/;\n";
        assert!(refusal(Client::Mysql, alone).is_some_and(|why| why.contains("DEFINER clause")));
        let fine = dump_of(
            "CREATE DEFINER=`a`@`h` PROCEDURE `p`() SQL SECURITY DEFINER BEGIN SELECT 'DEFINER=`b`@`h`', `definer` = 1; END ;;",
        );
        assert_eq!(refusal(Client::Mysql, &fine), None);
    }

    #[test]
    fn more_objects_than_the_limit_are_refused() {
        let procedures = |count: usize| {
            let mut input = String::from("DELIMITER ;;\n");
            for n in 0..count {
                input +=
                    &format!("CREATE DEFINER=`a`@`h` PROCEDURE `p{n}`() BEGIN SELECT 1; END ;;\n");
            }
            input + "DELIMITER ;\n-- Dump completed\n"
        };
        let (_, report) = filtered(&procedures(MAX_OBJECTS));
        assert_eq!(report.definers.len(), MAX_OBJECTS);
        assert!(refused(&procedures(MAX_OBJECTS + 1)));
    }

    #[test]
    fn an_object_the_dump_defines_twice_is_refused() {
        let again = |first: &str, second: &str| {
            dump_of(&format!(
                "CREATE DEFINER=`a`@`h` {first} BEGIN SELECT 1; END ;;\nCREATE DEFINER=`b`@`h` {second} BEGIN SELECT 2; END ;;"
            ))
        };
        assert!(refused(&again("PROCEDURE `p`()", "PROCEDURE `p`()")));
        assert!(refused(&again("PROCEDURE `p`()", "PROCEDURE `P`()")));
        assert!(!refused(&again("PROCEDURE `p`()", "PROCEDURE `q`()")));
        assert!(!refused(&again(
            "PROCEDURE `p`()",
            "FUNCTION `p`() RETURNS int"
        )));
        let twice = format!("{}\n{}", objects_dump(), VIEW);
        assert!(refused(&twice));
    }

    fn digest_of(kind: Kind, text: &str) -> [u8; 32] {
        create_digest(kind, text.as_bytes()).unwrap()
    }

    #[test]
    fn the_digest_of_the_filter_is_the_digest_of_show_create() {
        let (_, report) = filtered(&objects_dump());
        let by = |kind: Kind| {
            report
                .definers
                .iter()
                .find(|e| e.kind == kind)
                .unwrap()
                .digest
        };
        assert_eq!(
            by(Kind::Procedure),
            digest_of(
                Kind::Procedure,
                "CREATE DEFINER=`lodestore_r_1`@`localhost` PROCEDURE `p`() BEGIN SELECT 1; END"
            )
        );
        assert_eq!(
            by(Kind::Function),
            digest_of(
                Kind::Function,
                "CREATE DEFINER=`x`@`localhost` FUNCTION `f`(x INT) RETURNS int\nBEGIN RETURN x; END"
            )
        );
        assert_eq!(
            by(Kind::Trigger),
            digest_of(
                Kind::Trigger,
                "CREATE DEFINER=`x`@`localhost` TRIGGER `t1` BEFORE INSERT ON `t` FOR EACH ROW SET NEW.x = 1"
            )
        );
        for status in [
            "ENABLE",
            "DISABLE",
            "DISABLE ON SLAVE",
            "DISABLE ON REPLICA",
        ] {
            assert_eq!(
                by(Kind::Event),
                digest_of(
                    Kind::Event,
                    &format!(
                        "CREATE DEFINER=`x`@`localhost` EVENT `e` ON SCHEDULE EVERY 1 SECOND STARTS '2026-12-02 14:31:17' ON COMPLETION NOT PRESERVE {status} DO insert into t values (2,'a','b')"
                    )
                ),
                "{status}"
            );
        }
        assert_eq!(
            by(Kind::View),
            digest_of(
                Kind::View,
                "CREATE ALGORITHM=UNDEFINED DEFINER=`x`@`localhost` SQL SECURITY DEFINER VIEW `cv` AS select 1 AS `a`"
            )
        );
    }

    #[test]
    fn the_digest_of_a_statement_longer_than_the_head_is_the_same() {
        let body = "x".repeat(3 * HEAD_CAP);
        let (_, report) = filtered(&dump_of(&format!(
            "CREATE DEFINER=`a`@`h` PROCEDURE `big`() BEGIN SELECT '{body}'; END ;;"
        )));
        assert_eq!(
            report.definers[0].digest,
            digest_of(
                Kind::Procedure,
                &format!(
                    "CREATE DEFINER=`z`@`localhost` PROCEDURE `big`() BEGIN SELECT '{body}'; END"
                )
            )
        );
        let (_, report) = filtered(&dump_of(&format!(
            "/*!50003 CREATE*/ /*!50017 DEFINER=`a`@`h`*/ /*!50003 TRIGGER `t` BEFORE INSERT ON `u` FOR EACH ROW SET @a = '{body}' */;;"
        )));
        assert_eq!(
            report.definers[0].digest,
            digest_of(
                Kind::Trigger,
                &format!(
                    "CREATE DEFINER=`z`@`localhost` TRIGGER `t` BEFORE INSERT ON `u` FOR EACH ROW SET @a = '{body}'"
                )
            )
        );
    }

    #[test]
    fn the_digest_of_mariadb_forms_and_markers_is_the_same() {
        let maria = "/*M!100100 CREATE*/ /*M!100100 DEFINER=`a``b`@`h`*/ /*M!100100 TRIGGER `t1` BEFORE INSERT ON `t` FOR EACH ROW SET NEW.x = 1 \n*/;;";
        let (out, report) = filtered_by(Client::Mariadb, &dump_of(maria));
        assert!(out.contains("/*M!100100 DEFINER=CURRENT_USER*/"), "{out}");
        let (_, mysql) = filtered(&dump_of(TRIGGER));
        assert_eq!(report.definers[0].digest, mysql.definers[0].digest);
        let function =
            "CREATE DEFINER=`ana`@`%` FUNCTION `f`(x INT) RETURNS int\nBEGIN RETURN x; END\n;;";
        let (_, report) = filtered_by(Client::Mariadb, &dump_of(function));
        let (_, mysql) = filtered(&dump_of(FUNCTION));
        assert_eq!(report.definers[0].digest, mysql.definers[0].digest);
        let event = EVENT.replace("*/ ;;", "\n*/ ;;");
        let (_, report) = filtered_by(Client::Mariadb, &dump_of(&event));
        let (_, mysql) = filtered(&dump_of(EVENT));
        assert_eq!(report.definers[0].digest, mysql.definers[0].digest);
    }

    #[test]
    fn the_digest_differs_when_the_text_differs() {
        let base = "CREATE DEFINER=`x`@`localhost` PROCEDURE `p`() BEGIN SELECT 1; END";
        let same = digest_of(Kind::Procedure, base);
        for other in [
            base.replace("SELECT 1", "SELECT 2"),
            base.replace("BEGIN SELECT", "BEGIN\nSELECT"),
            format!("{base}\n"),
            base.replace("PROCEDURE `p`", "PROCEDURE `P`"),
            base.replace("BEGIN", "BEGIN -- x\n"),
        ] {
            assert_ne!(same, digest_of(Kind::Procedure, &other), "{other}");
        }
        let view = |security: &str| {
            digest_of(
                Kind::View,
                &format!(
                    "CREATE ALGORITHM=UNDEFINED DEFINER=`x`@`h` SQL SECURITY {security} VIEW `v` AS select 1 AS `a`"
                ),
            )
        };
        assert_ne!(view("DEFINER"), view("INVOKER"));
        let (_, report) = filtered(&dump_of(&format!("{PROC} BEGIN SELECT 1; END ;;")));
        let (_, other) = filtered(&dump_of(&format!("{PROC} BEGIN SELECT 1 ; END ;;")));
        assert_ne!(report.definers[0].digest, other.definers[0].digest);
    }

    #[test]
    fn a_view_keeps_the_text_the_server_was_given() {
        let (out, report) = filtered(&objects_dump());
        let view = report.definers.last().unwrap();
        let text = "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=CURRENT_USER SQL SECURITY DEFINER */\n/*!50001 VIEW `cv` AS select 1 AS `a` */";
        assert_eq!(view.text.as_deref(), Some(text.as_bytes()));
        assert!(out.contains(&format!("{text};")), "{out}");
        let big = format!(
            "{}\n/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`a`@`h` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS select '{}' */;\n",
            "DELIMITER ;",
            "x".repeat(MAX_JOURNAL_BYTES + 1)
        );
        assert!(refused(&big));
    }

    #[test]
    fn the_tail_of_the_binary_log_lines_goes_only_with_the_header_line() {
        let tail = "SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;";
        let without = MYSQL_HEAD.replacen("SET @@SESSION.SQL_LOG_BIN= 0;\n", "", 1);
        let (out, _) = filtered(&without);
        assert!(out.contains(tail), "{out}");
        for odd in [
            "SET @@session.sql_log_bin = @MYSQLDUMP_TEMP_LOG_BIN;",
            "SET @@SESSION.SQL_LOG_BIN=@MYSQLDUMP_TEMP_LOG_BIN;",
            "SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN ;",
            "SET @@SESSION.SQL_LOG_BIN = 1;",
        ] {
            let (out, _) = filtered(&MYSQL_HEAD.replace(tail, odd));
            assert!(out.contains(odd), "{odd}\n{out}");
        }
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("the client is gone"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_of_the_output_names_the_object_on_it() {
        let input = format!(
            "-- 1\n-- 2\n-- 3\n-- 4\nCREATE TABLE `a` (\n  `x` int,\n  `y` int,\n  `z` int\n);\n\nDELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `p`()\nBEGIN\nSELECT 1;\nEND ;;\nDELIMITER ;\n-- {}\n",
            "-".repeat(100)
        );
        let mut filter = RestoreFilter::new(Broken, "shop", "shop_copy", Client::Mysql).unwrap();
        assert!(filter.write_all(input.as_bytes()).is_err());
        assert_eq!(filter.object_at(5).as_deref(), Some("table `a`"));
        assert_eq!(filter.object_at(7).as_deref(), Some("table `a`"));
        assert_eq!(filter.object_at(9).as_deref(), Some("table `a`"));
        assert_eq!(filter.object_at(10), None);
        assert_eq!(filter.object_at(11), None);
        assert_eq!(filter.object_at(12).as_deref(), Some("procedure `p`"));
        assert_eq!(filter.object_at(15).as_deref(), Some("procedure `p`"));
        assert_eq!(filter.object_at(16), None);
        assert_eq!(filter.object_at(0), None);
    }

    #[test]
    fn recreate_view_sql_keeps_dump_bytes_out_of_the_client() {
        let mut text = b"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=CURRENT_USER SQL SECURITY DEFINER */\n/*!50001 VIEW `c``v` AS select '\\d ; -- ".to_vec();
        text.extend_from_slice(&[0x01, b'\'', b'\n']);
        text.extend_from_slice(b"\\g' */");
        let entry = DefinerEntry {
            kind: Kind::View,
            name: "c`v".into(),
            definer: Definer::Role("r".into()),
            digest: [0; 32],
            text: Some(text.clone()),
        };
        let script = recreate_view_sql("sh`op", &entry, "utf8mb4", "utf8mb4_general_ci").unwrap();
        assert!(script.is_ascii());
        let script = String::from_utf8(script).unwrap();
        assert!(
            script.contains(&format!(
                "CONVERT(X'{}' USING utf8mb4)",
                HEXLOWER.encode(&text)
            )),
            "{script}"
        );
        assert_eq!(script.matches("PREPARE").count(), 2, "{script}");
        assert_eq!(script.matches("EXECUTE lodestore_view").count(), 1);
        assert!(script.contains("DROP VIEW IF EXISTS `c``v`;"), "{script}");
        assert!(script.contains("USE `sh``op`;"), "{script}");
        assert!(!script.contains('\\'), "{script}");
        assert!(!script.contains("--"), "{script}");
        let hex = HEXLOWER.encode(&text);
        assert_eq!(script.replace(&hex, "").matches(';').count(), 7, "{script}");
        assert!(recreate_view_sql("s", &entry, "gbk", "utf8mb4_general_ci").is_err());
        assert!(recreate_view_sql("s", &entry, "utf8mb4; DROP", "x").is_err());
        let procedure = DefinerEntry {
            kind: Kind::Procedure,
            ..entry.clone()
        };
        assert!(recreate_view_sql("s", &procedure, "utf8mb4", "x").is_err());
        let bare = DefinerEntry {
            text: None,
            ..entry
        };
        assert!(recreate_view_sql("s", &bare, "utf8mb4", "x").is_err());
    }

    /// The client's `add_line`, one line at a time and from the client's own
    /// rules, written down apart from the filter: what the client would send
    /// to the server.
    struct Model {
        client: Client,
        delimiter: Vec<u8>,
        in_string: u8,
        ml: bool,
        ss: bool,
        no_backslash: bool,
        ansi: bool,
        saved: (bool, bool),
        buffer: Vec<u8>,
        sent: Vec<Vec<u8>>,
        /// `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES` as the server read each
        /// statement sent.
        modes: Vec<(bool, bool)>,
        command: bool,
        split_in_comment: bool,
        cs: Val,
        vars: HashMap<String, Val>,
        bad_charset: Option<String>,
    }

    impl Model {
        fn read(input: &[u8], client: Client) -> Model {
            let mut m = Model {
                client,
                delimiter: b";".to_vec(),
                in_string: 0,
                ml: false,
                ss: false,
                no_backslash: false,
                ansi: false,
                saved: (false, false),
                buffer: Vec::new(),
                sent: Vec::new(),
                modes: Vec::new(),
                command: false,
                split_in_comment: false,
                cs: Val::Text("utf8mb4".into()),
                vars: HashMap::new(),
                bad_charset: None,
            };
            for line in input.split(|&b| b == b'\n') {
                m.line(line);
            }
            m.go();
            m
        }

        fn line(&mut self, line: &[u8]) {
            if self.buffer.is_empty() && !self.ml && self.in_string == 0 {
                let word = line.trim_ascii_start();
                if word.len() >= 9 && word[..9].eq_ignore_ascii_case(b"delimiter") {
                    let arg = word[9..].trim_ascii_start();
                    let end = arg.iter().position(u8::is_ascii_whitespace);
                    self.delimiter = arg[..end.unwrap_or(arg.len())].to_vec();
                    return;
                }
            }
            let maria = self.client == Client::Mariadb;
            let mut i = 0;
            let mut taken = false;
            while i < line.len() {
                let c = line[i];
                let at = |k: usize| line.get(i + k).copied().unwrap_or(0);
                if c.is_ascii_whitespace() && self.buffer.is_empty() && !taken {
                    i += 1;
                    continue;
                }
                let escape = !self.ml
                    && c == b'\\'
                    && self.in_string != b'`'
                    && !(self.in_string == b'"' && self.ansi)
                    && !(self.in_string != 0 && self.no_backslash);
                if escape {
                    if self.in_string == 0 {
                        self.command = true;
                        return;
                    }
                    self.buffer.push(c);
                    if let Some(&next) = line.get(i + 1) {
                        self.buffer.push(next);
                    }
                    taken = true;
                    i += 2;
                    continue;
                }
                if !self.ml && self.in_string == 0 && line[i..].starts_with(&self.delimiter) {
                    self.split_in_comment |= self.ss;
                    i += self.delimiter.len();
                    self.go();
                    taken = false;
                    continue;
                }
                let dash = c == b'-'
                    && at(1) == b'-'
                    && (i + 2 >= line.len() || at(2).is_ascii_whitespace());
                if !self.ml && self.in_string == 0 && (c == b'#' || dash) {
                    break;
                }
                let exec_open = c == b'/'
                    && at(1) == b'*'
                    && (at(2) == b'!' || (maria && at(2) == b'M' && at(3) == b'!'));
                if self.in_string == 0 && c == b'/' && at(1) == b'*' && !exec_open {
                    self.ml = true;
                    i += 2;
                    continue;
                }
                if self.ml && !self.ss && c == b'*' && at(1) == b'/' {
                    self.ml = false;
                    i += 2;
                    continue;
                }
                if self.in_string == 0 && exec_open {
                    self.ss = true;
                } else if self.in_string == 0 && self.ss && c == b'*' && at(1) == b'/' {
                    self.ss = false;
                }
                if c == self.in_string {
                    self.in_string = 0;
                } else if !self.ml && self.in_string == 0 && matches!(c, b'\'' | b'"' | b'`') {
                    self.in_string = c;
                }
                if !self.ml {
                    self.buffer.push(c);
                    taken = true;
                }
                i += 1;
            }
            if !self.buffer.is_empty() {
                self.buffer.push(b'\n');
            }
        }

        /// The buffer goes to the server.
        fn go(&mut self) {
            if self.buffer.is_empty() {
                return;
            }
            let text = std::mem::take(&mut self.buffer);
            self.modes.push((self.no_backslash, self.ansi));
            let set = matches!(
                tokens(&text, self.client, self.no_backslash, self.ansi).first(),
                Some(Tok::Word(w)) if w == "set"
            );
            self.server(&text);
            if !set {
                self.sent.push(text);
                return;
            }
            let lower = String::from_utf8_lossy(&text).to_ascii_lowercase();
            let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
            let now = (self.no_backslash, self.ansi);
            if compact.contains("@saved_sql_mode=@@sql_mode") {
                self.saved = now;
            } else if compact.contains("sql_mode=@saved_sql_mode") {
                (self.no_backslash, self.ansi) = self.saved;
            } else if let Some(at) = compact.rfind("sql_mode='") {
                let list = &compact[at + 10..];
                let list = &list[..list.find('\'').unwrap_or(list.len())];
                self.no_backslash = list.contains("no_backslash_escapes");
                self.ansi = list.contains("ansi_quotes");
            }
            self.sent.push(text);
        }
    }

    /// What the server holds for a name: a text, `NULL`, or something the
    /// model does not compute.
    #[derive(Clone, Debug, PartialEq)]
    enum Val {
        Text(String),
        Null,
        Unknown,
    }

    #[derive(Debug, PartialEq)]
    enum Tok {
        Word(String),
        Ident(String),
        Str(String),
        Var(String),
        Sys(String),
        Assign,
        Op(char),
    }

    /// The text of a literal or quoted name that starts at `start`, and where
    /// it ends.
    fn quoted(text: &[u8], start: usize, escapes: bool) -> (String, usize) {
        let quote = text[start];
        let mut out = Vec::new();
        let mut i = start + 1;
        while i < text.len() {
            let c = text[i];
            if c == b'\\' && escapes && quote != b'`' {
                out.extend(text.get(i + 1));
                i += 2;
            } else if c == quote && text.get(i + 1) == Some(&quote) {
                out.push(quote);
                i += 2;
            } else if c == quote {
                return (String::from_utf8_lossy(&out).into_owned(), i + 1);
            } else {
                out.push(c);
                i += 1;
            }
        }
        (String::from_utf8_lossy(&out).into_owned(), text.len())
    }

    /// The tokens the server reads out of one statement the client sent:
    /// comments dropped, executable comments opened when the server runs
    /// them (every `/*!` for MariaDB, which is the safe reading).
    fn tokens(text: &[u8], client: Client, no_backslash: bool, ansi: bool) -> Vec<Tok> {
        let limit = if client == Client::Mariadb {
            110_400
        } else {
            80_400
        };
        let at = |k: usize| text.get(k).copied().unwrap_or(0);
        let name = |from: usize, dots: bool| {
            let n = text[from.min(text.len())..]
                .iter()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(**b, b'_' | b'$') || (dots && **b == b'.')
                })
                .count();
            (
                String::from_utf8_lossy(&text[from..from + n]).to_ascii_lowercase(),
                from + n,
            )
        };
        let mut toks = Vec::new();
        let (mut open, mut i) = (0, 0);
        while i < text.len() {
            let c = text[i];
            if c.is_ascii_whitespace() {
                i += 1;
            } else if c == b'#'
                || (c == b'-'
                    && at(i + 1) == b'-'
                    && (i + 2 >= text.len()
                        || at(i + 2).is_ascii_whitespace()
                        || !(0x20..0x7f).contains(&at(i + 2))))
            {
                i = text[i..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(text.len(), |p| i + p + 1);
            } else if c == b'/' && at(i + 1) == b'*' {
                let plain = at(i + 2) == b'!';
                if plain || (client == Client::Mariadb && at(i + 2) == b'M' && at(i + 3) == b'!') {
                    let from = i + if plain { 3 } else { 4 };
                    let digits = text[from..]
                        .iter()
                        .take_while(|b| b.is_ascii_digit())
                        .count();
                    let take = if digits >= 5 { digits.min(6) } else { 0 };
                    let version: usize = std::str::from_utf8(&text[from..from + take])
                        .unwrap()
                        .parse()
                        .unwrap_or(0);
                    if version <= limit || (plain && client == Client::Mariadb) {
                        open += 1;
                        i = from + take;
                        continue;
                    }
                }
                i = text[i + 2..]
                    .windows(2)
                    .position(|w| w == b"*/")
                    .map_or(text.len(), |p| i + 2 + p + 2);
            } else if c == b'*' && at(i + 1) == b'/' && open > 0 {
                open -= 1;
                i += 2;
            } else if matches!(c, b'\'' | b'"' | b'`') {
                let escapes = !no_backslash && !(c == b'"' && ansi);
                let (text, next) = quoted(text, i, escapes);
                toks.push(if c == b'`' || (c == b'"' && ansi) {
                    Tok::Ident(text)
                } else {
                    Tok::Str(text)
                });
                i = next;
            } else if c == b'@' && at(i + 1) == b'@' {
                let (word, next) = name(i + 2, true);
                toks.push(Tok::Sys(word));
                i = next;
            } else if c == b'@' && matches!(at(i + 1), b'\'' | b'"' | b'`') {
                let (word, next) = quoted(text, i + 1, !no_backslash);
                toks.push(Tok::Var(word.to_ascii_lowercase()));
                i = next;
            } else if c == b'@' {
                let (word, next) = name(i + 1, true);
                toks.push(Tok::Var(word));
                i = next;
            } else if c == b':' && at(i + 1) == b'=' {
                toks.push(Tok::Assign);
                i += 2;
            } else if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') {
                let (word, next) = name(i, false);
                toks.push(Tok::Word(word));
                i = next;
            } else {
                toks.push(Tok::Op(char::from(c)));
                i += 1;
            }
        }
        toks
    }

    /// The character sets with one byte per character, and the multibyte ones
    /// in which no byte of a character is below 0x80.
    const ONE_BYTE: [&str; 26] = [
        "armscii8", "ascii", "binary", "cp1250", "cp1251", "cp1256", "cp1257", "cp850", "cp852",
        "cp866", "dec8", "geostd8", "greek", "hebrew", "hp8", "keybcs2", "koi8r", "koi8u",
        "latin1", "latin2", "latin5", "latin7", "macce", "macroman", "swe7", "tis620",
    ];
    const MULTI_BYTE_SAFE: [&str; 7] = [
        "utf8mb4", "utf8mb3", "utf8", "ujis", "eucjpms", "euckr", "gb2312",
    ];
    const SESSION_NAMES: [&str; 3] = [
        "character_set_client",
        "session.character_set_client",
        "local.character_set_client",
    ];

    impl Model {
        /// What the server does to the character set of the session and to
        /// the user variables when it runs a statement the client sent.
        fn server(&mut self, text: &[u8]) {
            let toks = tokens(text, self.client, self.no_backslash, self.ansi);
            for stmt in toks.split(|t| *t == Tok::Op(';')) {
                match stmt.first() {
                    Some(Tok::Word(w)) if w == "create" => {}
                    Some(Tok::Word(w)) if w == "set" => {
                        let mut depth = 0;
                        let mut from = 1;
                        for (i, t) in stmt.iter().enumerate().skip(1) {
                            match t {
                                Tok::Op('(') => depth += 1,
                                Tok::Op(')') => depth -= 1,
                                Tok::Op(',') if depth == 0 => {
                                    self.assignment(&stmt[from..i]);
                                    from = i + 1;
                                }
                                _ => {}
                            }
                        }
                        self.assignment(&stmt[from..]);
                    }
                    _ => {
                        for (i, t) in stmt.iter().enumerate() {
                            if let (Tok::Var(v), Some(Tok::Assign)) = (t, stmt.get(i + 1)) {
                                let value = self.value(stmt.get(i + 2..i + 3).unwrap_or(&[]));
                                self.vars.insert(v.clone(), value);
                            }
                        }
                    }
                }
                let safe = match &self.cs {
                    Val::Text(cs) => {
                        ONE_BYTE.contains(&cs.as_str()) || MULTI_BYTE_SAFE.contains(&cs.as_str())
                    }
                    _ => false,
                };
                if !safe && self.bad_charset.is_none() {
                    self.bad_charset = Some(format!(
                        "{:?} after {}",
                        self.cs,
                        String::from_utf8_lossy(text)
                    ));
                }
            }
        }

        fn value(&self, v: &[Tok]) -> Val {
            match v {
                [Tok::Str(s)] => Val::Text(s.to_ascii_lowercase()),
                [Tok::Word(w)] if w == "null" => Val::Null,
                [Tok::Word(w)] if w != "default" => Val::Text(w.clone()),
                [Tok::Var(n)] => self.vars.get(n).cloned().unwrap_or(Val::Null),
                [Tok::Sys(s)] if SESSION_NAMES.contains(&s.as_str()) => self.cs.clone(),
                _ => Val::Unknown,
            }
        }

        /// A value for the client's character set; `NULL` is an error of the
        /// server and leaves it as it was.
        fn set_cs(&mut self, value: Val) {
            if value != Val::Null {
                self.cs = value;
            }
        }

        /// One item of a `SET` list.
        fn assignment(&mut self, part: &[Tok]) {
            let word = |at: usize| match part.get(at) {
                Some(Tok::Word(w)) => w.as_str(),
                _ => "",
            };
            let skip = match (word(0), word(1)) {
                ("names" | "charset", _) => 1,
                ("character" | "char", "set") => 2,
                _ => 0,
            };
            if skip > 0 {
                let value = self.value(part.get(skip..skip + 1).unwrap_or(&[]));
                return self.set_cs(value);
            }
            let Some(eq) = part
                .iter()
                .position(|t| matches!(t, Tok::Op('=') | Tok::Assign))
            else {
                return;
            };
            let value = self.value(&part[eq + 1..]);
            match &part[..eq] {
                [Tok::Var(v)] => {
                    self.vars.insert(v.clone(), value);
                }
                [Tok::Sys(s)] if SESSION_NAMES.contains(&s.as_str()) => self.set_cs(value),
                [Tok::Word(w)] if w == "character_set_client" => self.set_cs(value),
                [Tok::Word(scope), Tok::Word(w)]
                    if matches!(scope.as_str(), "session" | "local")
                        && w == "character_set_client" =>
                {
                    self.set_cs(value)
                }
                _ => {}
            }
        }
    }

    /// The statement alters or switches to the schema `shop`.
    fn touches_source(text: &[u8]) -> bool {
        let text = String::from_utf8_lossy(text).to_ascii_lowercase();
        let mut t = text.trim_start();
        if t.starts_with("/*!") || t.starts_with("/*m!") {
            t = t.split_once(' ').map_or("", |(_, rest)| rest.trim_start());
        }
        if !(t.starts_with("alter database")
            || t.starts_with("alter schema")
            || t.starts_with("use "))
        {
            return false;
        }
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
        t.match_indices("shop").any(|(at, found)| {
            !t[..at].chars().next_back().is_some_and(word)
                && !t[at + found.len()..].chars().next().is_some_and(word)
        })
    }

    /// The statement without the comments the client keeps in front of it.
    fn after_comments(text: &str, client: Client) -> &str {
        let mut t = text;
        loop {
            t = t.trim_start();
            let exec = t.starts_with("/*!") || (client == Client::Mariadb && t.starts_with("/*M!"));
            if t.starts_with("/*") && !exec {
                t = t.split_once("*/").map_or("", |(_, rest)| rest);
            } else if t.starts_with("-- ") || t.starts_with("--\n") || t.starts_with('#') {
                t = t.split_once('\n').map_or("", |(_, rest)| rest);
            } else {
                return t;
            }
        }
    }

    /// What names a statement in a comparison: the label of a row, or the
    /// first word.
    fn key(text: &[u8], client: Client) -> String {
        let text = String::from_utf8_lossy(text);
        let mut t = after_comments(&text, client);
        if t.starts_with("/*!") || t.starts_with("/*M!") {
            t = t.split_once(' ').map_or("", |(_, rest)| rest);
        }
        if t.starts_with("INSERT INTO")
            && let Some(at) = t.find("VALUES (")
        {
            let digits: String = t[at + 8..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            return format!("row{digits}");
        }
        t.chars()
            .take_while(char::is_ascii_alphabetic)
            .collect::<String>()
            .to_ascii_uppercase()
    }

    const BASE: [&str; 22] = [
        "abc",
        " ",
        "\n",
        ";",
        ";;",
        " ;; ",
        "\nDELIMITER ;\n",
        "\ndelimiter ;;\n",
        "ALTER DATABASE `shop` CHARACTER SET latin1 COLLATE latin1_swedish_ci ;;",
        "\nUSE shop ;;\n",
        "/*",
        "/*!99999 ",
        "-- ",
        "#",
        "--",
        "\\\\",
        "\n-- x\n",
        "\n--x' ",
        "\n#x' ",
        "\n  -- c ' \n",
        "--\x01",
        "--\u{e9}",
    ];

    fn text(extra: &'static [&'static str]) -> impl Strategy<Value = String> {
        let all: Vec<&'static str> = BASE.iter().chain(extra).copied().collect();
        prop::collection::vec(prop::sample::select(all), 0..5).prop_map(|v| v.concat())
    }

    fn atom() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => prop::sample::select(vec!["1", "x", ",", "(", ")", " ", "@a", ";"])
                .prop_map(String::from),
            3 => text(&["''", "\\'", "\"", "`"]).prop_map(|s| format!("'{s}'")),
            1 => text(&["\"\"", "\\\"", "'", "`"]).prop_map(|s| format!("\"{s}\"")),
            1 => text(&["``", "'", "\""]).prop_map(|s| format!("`{s}`")),
            2 => text(&["'", "\"", "`"]).prop_map(|s| format!("/* {s} */")),
            1 => text(&[]).prop_map(|s| format!("-- {} \n", s.replace('\n', " "))),
            1 => text(&[]).prop_map(|s| format!("# {} \n", s.replace('\n', " "))),
            2 => text(&["'"]).prop_map(|s| format!("/*!99999 {s} */")),
            1 => text(&["'"]).prop_map(|s| format!("/*M!99999 {s} */")),
        ]
    }

    const CHARSETS: [&str; 18] = [
        "utf8mb4", "utf8", "utf8mb3", "latin1", "ascii", "binary", "cp1251", "koi8r", "ujis",
        "euckr", "gb2312", "gbk", "sjis", "big5", "cp932", "gb18030", "ucs2", "foo",
    ];

    /// The spellings of one user variable: quotes in the name, case.
    const VARIABLES: [&str; 5] = [
        "@saved_cs_client",
        "@`saved_cs_client`",
        "@'saved_cs_client'",
        "@\"saved_cs_client\"",
        "@SAVED_CS_Client",
    ];

    /// What may stand between a variable and its `=`.
    const GAPS: [&str; 5] = ["", " ", " /* c */ ", " -- c\n", " # c\n"];

    /// Wraps a statement as the dump clients do, or not.
    fn wrap(statement: String, version: usize) -> String {
        match version {
            0 => statement,
            v => format!("/*!{v} {statement} */"),
        }
    }

    /// The statements that set the character set of the session or a user
    /// variable, in every form the filter has a rule for and in many it has
    /// not, a character set named after other items of a `SET` among them,
    /// each ended by `end`.
    fn charset(end: &'static str) -> impl Strategy<Value = String> {
        let cs = prop_oneof![
            4 => prop::sample::select(CHARSETS[..11].to_vec()),
            1 => prop::sample::select(CHARSETS[11..].to_vec()),
        ];
        let version = prop::sample::select(vec![0usize, 40101, 50503, 50003, 99999]);
        let variable = prop::sample::select(VARIABLES.to_vec());
        let gap = prop::sample::select(GAPS.to_vec());
        let saved = prop::sample::select(vec!["@saved_cs_client", "@OLD_CHARACTER_SET_CLIENT"]);
        let target = prop::sample::select(vec![
            "character_set_client",
            "@@character_set_client",
            "@@session.character_set_client",
            "SESSION character_set_client",
            "@@global.character_set_client",
        ]);
        let single = (
            cs.clone(),
            version.clone(),
            variable.clone(),
            gap,
            saved.clone(),
            target,
        )
            .prop_flat_map(move |(cs, version, variable, gap, saved, target)| {
                prop::sample::select(vec![
                    wrap(format!("SET NAMES {cs}"), version),
                    wrap(format!("SET character_set_client = {cs}"), version),
                    wrap(format!("SET {target} = {cs}"), version),
                    wrap(format!("SET {saved} = @@character_set_client"), version),
                    wrap(
                        format!("SET {saved} = @@session.character_set_client"),
                        version,
                    ),
                    wrap(
                        format!("SET {saved} = @@global.character_set_client"),
                        version,
                    ),
                    wrap(format!("SET character_set_client = {saved}"), version),
                    wrap(format!("SET {variable}{gap}= '{cs}'"), version),
                    wrap(format!("SET {variable}{gap}:= '{cs}'"), version),
                    wrap(format!("SET {variable} = {saved}"), version),
                    format!("INSERT INTO `t` VALUES (7, {variable}{gap}:= '{cs}')"),
                    wrap(format!("SET @a = 1, character_set_client = {cs}"), version),
                    wrap("SET character_set_client = @x".into(), version),
                    wrap(format!("SET CHARACTER SET {cs}"), version),
                    wrap(format!("SET CHARSET {cs}"), version),
                    format!("charset {cs}"),
                ])
            })
            .prop_map(move |s| format!("{s}{end}"));
        let listed = (
            cs.clone(),
            version.clone(),
            prop::sample::select(vec![
                "@a = 1",
                "time_zone = '+00:00'",
                "@a = 1, @b = 2",
                "time_zone = '+00:00', @a = 1",
            ]),
            prop::sample::select(vec![
                "CHARACTER SET",
                "CHARSET",
                "CHAR SET",
                "character /* c */ set",
                "Charset ",
            ]),
            0usize..3,
            prop::sample::select(vec![40101usize, 50503, 50003, 99999]),
        )
            .prop_map(move |(cs, version, before, form, shape, glued)| {
                let form = format!("{form} {cs}");
                match shape {
                    0 => wrap(format!("SET {before}, {form}"), version),
                    1 => format!("SET {before} /*!40101 , {form} */"),
                    _ => format!("SET {before}, /*!{glued}{form} */"),
                }
            })
            .prop_map(move |s| format!("{s}{end}"));
        // The pairs a dump makes: save, set, change the variable, return.
        let pair = (cs.clone(), cs, version, variable, saved).prop_map(
            move |(cs, other, version, variable, saved)| {
                let save = wrap(format!("SET {saved} = @@character_set_client"), version);
                let set = wrap(format!("SET character_set_client = {cs}"), version);
                let change = format!("SET {variable} = '{other}'");
                let back = wrap(format!("SET character_set_client = {saved}"), version);
                format!("{save}{end}{set}{end}{change}{end}{back}{end}")
            },
        );
        prop_oneof![1 => single, 1 => listed, 4 => pair]
    }

    /// The definers of the forms the dump clients print, as the dump says
    /// them and as the filter reads them.
    fn definer() -> impl Strategy<Value = (String, Definer)> {
        let long = "x".repeat(255);
        prop::sample::select(vec![
            (
                "`root`@`localhost`".to_string(),
                account("root", "localhost"),
            ),
            ("`a``b`@`h``x`".to_string(), account("a`b", "h`x")),
            ("`app_role`".to_string(), Definer::Role("app_role".into())),
            (format!("`u`@`{long}`"), account("u", &long)),
            ("`we ird@`@`%`".to_string(), account("we ird@", "%")),
            (
                "`TRIGGER `` EVENT`@`VIEW `".to_string(),
                account("TRIGGER ` EVENT", "VIEW "),
            ),
        ])
    }

    /// A name that no other of the dump has, some with the words that name a
    /// kind of object: as the dump says it and as the filter reads it.
    fn named(n: u32, style: u8) -> (String, String) {
        let raw = match style {
            0 => format!("n{n}"),
            1 => format!("a EVENT `{n}"),
            2 => format!("VIEW {n}"),
            _ => format!("TRIGGER ` {n}"),
        };
        (format!("`{}`", raw.replace('`', "``")), raw)
    }

    fn object_id() -> impl Strategy<Value = (u32, u8)> {
        (0u32..1_000_000, 0u8..4)
    }

    fn statement() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => (object_id(), definer(), prop::collection::vec(atom(), 0..4)).prop_map(
                |((n, style), (def, _), atoms)| format!(
                    "CREATE DEFINER={def} PROCEDURE {}() BEGIN SELECT {}; END ;;\n",
                    named(n, style).0,
                    atoms.concat()
                )
            ),
            1 => (object_id(), definer(), prop::collection::vec(atom(), 0..4)).prop_map(
                |((n, style), (def, _), atoms)| format!(
                    "CREATE DEFINER={def} FUNCTION {}() RETURNS int BEGIN RETURN {}; END ;;\n",
                    named(n, style).0,
                    atoms.concat()
                )
            ),
            2 => (object_id(), definer(), any::<bool>(), prop::collection::vec(atom(), 0..3)).prop_map(
                |((n, style), (def, _), qualified, atoms)| {
                    let schema = if qualified { "`shop`." } else { "" };
                    format!(
                        "/*!50003 CREATE*/ /*!50017 DEFINER={def}*/ /*!50003 TRIGGER {schema}{} AFTER INSERT ON {schema}`t` FOR EACH ROW BEGIN SELECT {}; END */ ;;\n",
                        named(n, style).0,
                        atoms.concat()
                    )
                }
            ),
            1 => (object_id(), definer(), prop::collection::vec(atom(), 0..3)).prop_map(
                |((n, style), (def, _), atoms)| format!(
                    "/*!50106 CREATE*/ /*!50117 DEFINER={def}*/ /*!50106 EVENT {} ON SCHEDULE EVERY 1 SECOND STARTS '2026-12-02 14:31:17' ON COMPLETION NOT PRESERVE ENABLE DO SELECT {} */ ;;\n",
                    named(n, style).0,
                    atoms.concat()
                )
            ),
            1 => (object_id(), definer(), prop::collection::vec(atom(), 0..3)).prop_map(
                |((n, style), (def, _), atoms)| format!(
                    "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER={def} SQL SECURITY DEFINER */\n/*!50001 VIEW {} AS select {} */ ;;\n",
                    named(n, style).0,
                    atoms.concat()
                )
            ),
            2 => Just(format!("{SWITCH} ;;\n")),
            2 => prop::sample::select(vec![
                "/*!50003 SET @saved_sql_mode = @@sql_mode */ ;;\n",
                "/*!50003 SET sql_mode = 'NO_BACKSLASH_ESCAPES' */ ;;\n",
                "/*!50003 SET sql_mode = 'ANSI_QUOTES,STRICT_ALL_TABLES' */ ;;\n",
                "/*!50003 SET sql_mode = '' */ ;;\n",
                "/*!50003 SET sql_mode = @saved_sql_mode */ ;;\n",
                "/*!50003 SET sql_mode = CONCAT('NO_', 'X') */ ;;\n",
            ]).prop_map(String::from),
            1 => prop::collection::vec(atom(), 0..3)
                .prop_map(|atoms| format!("/*!50003 SET @a = {} */ ;;\n", atoms.concat())),
            1 => Just(format!("SET @a = 1 ;; {SWITCH} ;;\n")),
            1 => prop::sample::select(vec![
                "USE shop ;;\n",
                "DROP DATABASE shop ;;\n",
                "\\g\n",
                " delimiter ; \n",
                "\n;;\n",
            ]).prop_map(String::from),
            1 => charset(" ;;\n"),
        ]
    }

    fn item() -> impl Strategy<Value = String> {
        prop_oneof![
            5 => (0u32..30, text(&["''", "\\'", "\"", "`"]))
                .prop_map(|(n, s)| format!("INSERT INTO `t` VALUES ({n}, '{s}');\n")),
            1 => Just(format!("{SWITCH} ;\n")),
            2 => Just("SET @a = 1;\n".to_string()),
            4 => prop::collection::vec(statement(), 1..5)
                .prop_map(|v| format!("DELIMITER ;;\n{}DELIMITER ;\n", v.concat())),
            1 => prop::sample::select(vec![
                "USE shop;\n",
                "--x' ;;\n",
                "--\x01' ;;\n",
                "DROP DATABASE shop;\n",
                "\\g\n",
                "delimiter ;;\n",
            ]).prop_map(String::from),
            1 => charset(";\n"),
        ]
    }

    fn hostile_dump() -> impl Strategy<Value = String> {
        prop::collection::vec(item(), 1..8).prop_map(|v| v.concat() + "-- Dump completed\n")
    }

    struct Ran {
        out: Vec<u8>,
        splits: Vec<Vec<u8>>,
        max_head: usize,
        definers: Vec<DefinerEntry>,
        lines: Vec<(u64, u64, String)>,
    }

    /// The dump through the filter in pieces of `sizes` (in one if empty).
    fn run(client: Client, dump: &[u8], sizes: &[usize]) -> io::Result<Ran> {
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", client).unwrap();
        let mut rest = dump;
        let mut at = 0;
        while !rest.is_empty() {
            let size = if sizes.is_empty() {
                rest.len()
            } else {
                sizes[at % sizes.len()].clamp(1, rest.len())
            };
            filter.write_all(&rest[..size])?;
            assert!(filter.ahead.len() < AHEAD);
            rest = &rest[size..];
            at += 1;
        }
        filter.close()?;
        let (splits, max_head) = (std::mem::take(&mut filter.splits), filter.max_head);
        let definers = std::mem::take(&mut filter.definers);
        let lines = std::mem::take(&mut filter.lines)
            .into_iter()
            .map(|o| (o.first, o.last, o.label))
            .collect();
        drop(filter);
        Ok(Ran {
            out,
            splits,
            max_head,
            definers,
            lines,
        })
    }

    /// Every `DEFINER =` the server would read in `sent` is followed by
    /// `CURRENT_USER`.
    fn only_current_user(sent: &[u8], client: Client, (no_backslash, ansi): (bool, bool)) -> bool {
        let toks = tokens(sent, client, no_backslash, ansi);
        toks.windows(3).all(|w| match w {
            [Tok::Word(word), Tok::Op('='), next] if word == "definer" => {
                *next == Tok::Word("current_user".into())
            }
            _ => true,
        })
    }

    fn property(client: Client, dump: &str, sizes: &[usize]) -> Result<(), TestCaseError> {
        let whole = run(client, dump.as_bytes(), &[]);
        let chunked = run(client, dump.as_bytes(), sizes);
        match (&whole, &chunked) {
            (Ok(a), Ok(b)) => {
                prop_assert_eq!(&a.out, &b.out);
                prop_assert_eq!(&a.splits, &b.splits);
                prop_assert_eq!(&a.definers, &b.definers);
                prop_assert_eq!(&a.lines, &b.lines);
            }
            (Err(a), Err(b)) => prop_assert_eq!(a.to_string(), b.to_string()),
            _ => prop_assert!(false, "the size of the pieces changed the verdict"),
        }
        let Ok(ran) = whole else {
            return Ok(());
        };
        prop_assert!(ran.max_head <= LOOK);
        let model = Model::read(&ran.out, client);
        prop_assert!(!model.command, "a backslash command got through");
        prop_assert!(
            !model.split_in_comment,
            "a delimiter inside an executable comment got through"
        );
        prop_assert!(
            model.bad_charset.is_none(),
            "the session left the allowed character sets: {:?}",
            model.bad_charset
        );
        for (sent, mode) in model.sent.iter().zip(&model.modes) {
            prop_assert!(!touches_source(sent), "{}", String::from_utf8_lossy(sent));
            prop_assert!(
                only_current_user(sent, client, *mode),
                "{}",
                String::from_utf8_lossy(sent)
            );
        }
        let output = String::from_utf8_lossy(&ran.out);
        let rows: Vec<&str> = output.split('\n').collect();
        for (first, last, label) in &ran.lines {
            prop_assert!(first <= last);
            let named = rows[*first as usize - 1..*last as usize].join("\n");
            prop_assert!(named.contains("CREATE"), "{label}: {named}");
        }
        let want: Vec<String> = ran.splits.iter().map(|s| key(s, client)).collect();
        let got: Vec<String> = model.sent.iter().map(|s| key(s, client)).collect();
        prop_assert_eq!(got, want);
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn no_statement_reaches_the_source_schema(
            dump in hostile_dump(),
            mariadb in any::<bool>(),
            sizes in prop::collection::vec(1usize..90, 1..20),
        ) {
            let client = if mariadb { Client::Mariadb } else { Client::Mysql };
            property(client, &dump, &sizes)?;
        }
    }

    /// A literal over two lines and a `-- ` comment hide the delimiters, and a
    /// second `CREATE DEFINER=` ends up inside the statement of the first.
    #[test]
    fn a_definer_hidden_inside_a_statement_is_refused() {
        let dump = "DELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `n0`() BEGIN SELECT '\n--x' '; END ;;\nDELIMITER ;\nDELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `n0` AFTER INSERT ON `t` FOR EACH ROW BEGIN SELECT '-- '; END */ ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `n0`() BEGIN SELECT ; END ;;\nDELIMITER ;\n-- Dump completed\n";
        property(Client::Mysql, dump, &[1]).unwrap();
        let why = refusal(Client::Mysql, dump).unwrap_or_default();
        assert!(why.contains("DEFINER"), "{why}");
    }

    /// A server older than the version of an executable comment skips it up
    /// to the first `*/`, which the filter read inside a literal: the second
    /// `CREATE DEFINER=` is code for that server and a literal for the filter.
    #[test]
    fn the_end_of_an_executable_comment_inside_a_literal_is_refused() {
        let dump = "DELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `n0`() BEGIN SELECT /*!99999 \n--x'  */; END ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `n0`() BEGIN SELECT ; END ;;\nDELIMITER ;\nINSERT INTO `t` VALUES (0, '-- ');\n-- Dump completed\n";
        property(Client::Mysql, dump, &[1]).unwrap();
        for hidden in [
            dump,
            "SELECT /*!99999 'a */ b' */;\n",
            "SELECT /*!99999 \"a \\*/ b\" */;\n",
            "SELECT /*!99999 1 -- a */ b\n */;\n",
            "SELECT /*!99999 1 # a */ b\n */;\n",
        ] {
            for client in BOTH {
                let why = refusal(client, hidden).unwrap_or_default();
                assert!(why.contains("executable comment"), "{hidden}: {why}");
            }
        }
        let why = refusal(Client::Mariadb, "SELECT /*M!99999 'a */ b' */;\n").unwrap_or_default();
        assert!(why.contains("executable comment"), "{why}");
        let fine = "INSERT INTO `t` VALUES (1) /*!50000 , ('a*b', '/') */;\n";
        for client in BOTH {
            assert_eq!(refusal(client, fine), None);
        }
    }

    /// One object of a generated dump: what the filter must report for it and
    /// the statement that makes it.
    type Made = (Kind, String, Definer, String);

    fn made() -> impl Strategy<Value = Made> {
        let body = prop::collection::vec(
            prop::sample::select(vec!["1", "x", " ", "'a;b'", "-- c\n", "`q`"]),
            0..4,
        )
        .prop_map(|v| v.concat());
        (
            0usize..5,
            object_id(),
            definer(),
            body,
            prop::sample::select(vec!["ENABLE", "DISABLE", "DISABLE ON SLAVE"]),
        )
            .prop_map(|(form, (n, style), (def, parsed), body, status)| {
                let (quoted, raw) = named(n, style);
                let (kind, text) = match form {
                    0 => (
                        Kind::Procedure,
                        format!("CREATE DEFINER={def} PROCEDURE {quoted}() BEGIN SELECT {body}; END ;;"),
                    ),
                    1 => (
                        Kind::Function,
                        format!("CREATE DEFINER={def} FUNCTION {quoted}() RETURNS int RETURN {body} ;;"),
                    ),
                    2 => (
                        Kind::Trigger,
                        format!("/*!50003 CREATE*/ /*!50017 DEFINER={def}*/ /*!50003 TRIGGER {quoted} AFTER INSERT ON `t` FOR EACH ROW SET @a = {body} */;;"),
                    ),
                    3 => (
                        Kind::Event,
                        format!("/*!50106 CREATE*/ /*!50117 DEFINER={def}*/ /*!50106 EVENT {quoted} ON SCHEDULE EVERY 1 SECOND ON COMPLETION PRESERVE {status} DO SELECT {body} */ ;;"),
                    ),
                    _ => (
                        Kind::View,
                        format!("/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER={def} SQL SECURITY DEFINER */\n/*!50001 VIEW {quoted} AS select {body} */ ;;"),
                    ),
                };
                (kind, raw, parsed, text)
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn definers_reach_the_server_only_as_current_user(
            objects in prop::collection::vec(made(), 1..8),
            mariadb in any::<bool>(),
            sizes in prop::collection::vec(1usize..90, 1..20),
        ) {
            let client = if mariadb { Client::Mariadb } else { Client::Mysql };
            let mut seen = BTreeSet::new();
            let objects: Vec<Made> = objects
                .into_iter()
                .filter(|(kind, name, _, _)| seen.insert((*kind, name.to_ascii_lowercase())))
                .collect();
            let statements: Vec<&str> = objects.iter().map(|o| o.3.as_str()).collect();
            let dump = format!("DELIMITER ;;\n{}\nDELIMITER ;\n-- Dump completed\n", statements.join("\n"));
            let ran = run(client, dump.as_bytes(), &sizes);
            let ran = match ran {
                Ok(ran) => ran,
                Err(why) => return Err(TestCaseError::fail(format!("{why}\n{dump}"))),
            };
            let seen: Vec<(Kind, &str, &Definer)> = ran
                .definers
                .iter()
                .map(|e| (e.kind, e.name.as_str(), &e.definer))
                .collect();
            let want: Vec<(Kind, &str, &Definer)> =
                objects.iter().map(|o| (o.0, o.1.as_str(), &o.2)).collect();
            prop_assert_eq!(seen, want);
            let model = Model::read(&ran.out, client);
            let mut sent = 0;
            for (statement, &(no_backslash, ansi)) in model.sent.iter().zip(&model.modes) {
                prop_assert!(only_current_user(statement, client, (no_backslash, ansi)), "{}", String::from_utf8_lossy(statement));
                sent += usize::from(
                    tokens(statement, client, no_backslash, ansi)
                        .windows(2)
                        .any(|w| matches!(w, [Tok::Word(d), Tok::Op('=')] if d == "definer")),
                );
            }
            prop_assert_eq!(sent, objects.len());
        }
    }

    /// What `SHOW CREATE` prints of an object, in the parts the hash reads
    /// and the two it leaves out.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Span {
        Read,
        Definer,
        Status,
    }

    const SERVER_DEFINERS: [&str; 4] = [
        "DEFINER=`lodestore_r_1`@`localhost` ",
        "DEFINER=CURRENT_USER ",
        "DEFINER=`app_role` ",
        "DEFINER=`x``y`@`h` ",
    ];
    const STATUSES: [&str; 4] = [
        "ENABLE ",
        "DISABLE ",
        "DISABLE ON SLAVE ",
        "DISABLE ON REPLICA ",
    ];

    fn show_create(
        form: usize,
        body: &str,
        definer: usize,
        status: usize,
    ) -> (Kind, Vec<(Span, String)>) {
        let read = |s: &str| (Span::Read, s.to_string());
        let definer = (Span::Definer, SERVER_DEFINERS[definer].to_string());
        match form {
            0 => (
                Kind::Procedure,
                vec![
                    read("CREATE "),
                    definer,
                    read(&format!("PROCEDURE `p`() BEGIN {body} END")),
                ],
            ),
            1 => (
                Kind::Trigger,
                vec![
                    read("CREATE "),
                    definer,
                    read(&format!(
                        "TRIGGER `t` BEFORE INSERT ON `u` FOR EACH ROW {body}"
                    )),
                ],
            ),
            2 => (
                Kind::Event,
                vec![
                    read("CREATE "),
                    definer,
                    read("EVENT `e` ON SCHEDULE EVERY 1 HOUR ON COMPLETION PRESERVE "),
                    (Span::Status, STATUSES[status].to_string()),
                    read(&format!("DO {body}")),
                ],
            ),
            _ => (
                Kind::View,
                vec![
                    read("CREATE ALGORITHM=UNDEFINED "),
                    definer,
                    read(&format!("SQL SECURITY DEFINER VIEW `v` AS select {body}")),
                ],
            ),
        }
    }

    fn joined(parts: &[(Span, String)]) -> Vec<u8> {
        parts.iter().flat_map(|(_, s)| s.bytes()).collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn digest_sees_every_body_byte(
            form in 0usize..4,
            body in "[ -~\n]{0,60}",
            (def_a, def_b, st_a, st_b) in (0usize..4, 0usize..4, 0usize..4, 0usize..4),
            at in any::<prop::sample::Index>(),
            edit in 0u8..3,
            byte in any::<u8>(),
        ) {
            let (kind, base) = show_create(form, &body, def_a, st_a);
            let want = create_digest(kind, &joined(&base)).unwrap();
            let (_, other) = show_create(form, &body, def_b, st_b);
            prop_assert_eq!(create_digest(kind, &joined(&other)).unwrap(), want);
            let read: Vec<usize> = base
                .iter()
                .scan(0, |offset, (span, text)| {
                    let at = *offset;
                    *offset += text.len();
                    Some((at, *span, text.len()))
                })
                .filter(|(_, span, _)| *span == Span::Read)
                .flat_map(|(from, _, len)| from..from + len)
                .collect();
            let mut text = joined(&base);
            let place = read[at.index(read.len())];
            match edit {
                0 => text[place] = if byte == text[place] { byte ^ 1 } else { byte },
                1 => text.insert(place, byte),
                _ => {
                    text.remove(place);
                }
            }
            prop_assert!(create_digest(kind, &text).is_ok_and(|d| d != want) || create_digest(kind, &text).is_err());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn object_lines_name_the_statement(
            dump in hostile_dump(),
            sizes in prop::collection::vec(1usize..90, 1..20),
        ) {
            let Ok(ran) = run(Client::Mysql, dump.as_bytes(), &sizes) else {
                return Ok(());
            };
            let output = String::from_utf8_lossy(&ran.out);
            let rows: Vec<&str> = output.split('\n').collect();
            for (first, last, label) in &ran.lines {
                prop_assert!(first <= last);
                let start = rows[*first as usize - 1];
                prop_assert!(start.contains("CREATE"), "{label}: {start}");
                prop_assert!(*last as usize <= rows.len(), "{label}");
            }
        }
    }

    /// The dumps of a fixed corpus: the same ones on every run.
    fn corpus(count: usize) -> Vec<String> {
        use proptest::strategy::ValueTree as _;
        let mut runner = proptest::test_runner::TestRunner::deterministic();
        (0..count)
            .map(|_| hostile_dump().new_tree(&mut runner).unwrap().current())
            .collect()
    }

    #[test]
    fn the_generator_makes_dumps_the_filter_accepts_and_dumps_it_refuses() {
        let dumps = corpus(300);
        let accepted = dumps
            .iter()
            .filter(|d| run(Client::Mysql, d.as_bytes(), &[]).is_ok())
            .count();
        eprintln!("accepted {accepted} of {}", dumps.len());
        assert!(accepted >= dumps.len() / 4, "{accepted}");
        assert!(accepted <= dumps.len() * 9 / 10, "{accepted}");
    }

    fn fixture() -> String {
        format!(
            "{MYSQL_HEAD}INSERT INTO `t` VALUES ('{}');\nINSERT INTO `t` VALUES ({});\n{SWITCH} ;\nDELIMITER ;;\n{SWITCH} ;;\n{EVENT}\nCREATE DEFINER=`root`@`localhost` PROCEDURE `big`() BEGIN SELECT '{}'; END ;;\n{TRIGGER}\n{FUNCTION}\n/*!50003 SET @saved_cs_client = @@character_set_client */ ;;\n/*!50003 SET character_set_client = latin1 */ ;;\nSET @saved_cs_client = 'gbk' ;;\n/*!50003 SET character_set_client = @saved_cs_client */ ;;\nDELIMITER ;\n-- Dump completed\n",
            "x".repeat(5000),
            "1,".repeat(3000),
            "y".repeat(20000)
        )
    }

    proptest! {
        #[test]
        fn chunking_does_not_change_the_output(sizes in proptest::collection::vec(1usize..70_000, 1..40)) {
            let input = fixture();
            let (whole, whole_report) = filtered(&input);
            let mut out = Vec::new();
            let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy", Client::Mysql).unwrap();
            let mut rest = input.as_bytes();
            for size in sizes.iter().cycle() {
                if rest.is_empty() {
                    break;
                }
                let (now, later) = rest.split_at((*size).min(rest.len()));
                filter.write_all(now).unwrap();
                rest = later;
            }
            let report = filter.finish().unwrap();
            prop_assert_eq!(String::from_utf8(out).unwrap(), whole);
            prop_assert_eq!(report, whole_report);
        }
    }

    /// The tests that need a database server in a container (`docker`).
    mod real_engine {
        use std::collections::BTreeMap;

        use std::time::{Duration, Instant};

        use lodestore_testkit::mysql_engine::{Engine, MATRIX};

        use super::super::super::{CLIENT_OVERRIDES, account, rows as parse_rows};
        use super::*;

        const FIXTURE: &str = include_str!("../../../../../scripts/db/fixtures/mysql.sql");

        fn section(name: &str) -> String {
            let marker = format!("-- @@@ {name}\n");
            let start = FIXTURE.find(&marker).expect("fixture section") + marker.len();
            let end = FIXTURE[start..]
                .find("-- @@@ ")
                .map_or(FIXTURE.len(), |i| start + i);
            FIXTURE[start..end].to_string()
        }

        fn start(image: &str, extra: &[&str]) -> Engine {
            let mut args = if image.starts_with("mariadb") {
                vec!["--log-bin=binlog", "--server-id=1"]
            } else {
                vec!["--gtid-mode=ON", "--enforce-gtid-consistency=ON"]
            };
            args.extend_from_slice(extra);
            Engine::start(image, &args)
        }

        fn load(engine: &Engine, script: &str) {
            let out = engine.client(
                script.as_bytes(),
                &["--comments", "--default-character-set=utf8mb4"],
            );
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        /// The dump of one schema with the arguments the agent builds.
        fn dump(engine: &Engine, schema: &str) -> Vec<u8> {
            let mut args = vec![
                "--single-transaction",
                "--quick",
                "--routines",
                "--events",
                "--triggers",
                "--hex-blob",
                "--no-tablespaces",
                "--skip-dump-date",
                "--default-character-set=utf8mb4",
            ];
            if engine.mariadb() {
                args.push("--master-data=2");
            } else {
                args.extend(["--set-gtid-purged=COMMENTED", "--source-data=2"]);
            }
            args.extend(["--", schema]);
            engine.dump(&args)
        }

        /// What the server says about every schema but the system's.
        fn fingerprint(engine: &Engine) -> String {
            let mut all = String::new();
            for query in [
                "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA ORDER BY 1",
                "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_COLLATION FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema') ORDER BY 1, 2",
                "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DATABASE_COLLATION FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA NOT IN ('mysql', 'sys') ORDER BY 1, 2",
                "SELECT EVENT_SCHEMA, EVENT_NAME, STATUS, DATABASE_COLLATION FROM information_schema.EVENTS ORDER BY 1, 2",
                "SELECT TRIGGER_SCHEMA, TRIGGER_NAME, DATABASE_COLLATION FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ('mysql', 'sys') ORDER BY 1, 2",
            ] {
                all += &engine.sql(query);
                all.push('\n');
            }
            all
        }

        fn client_of(engine: &Engine) -> Client {
            if engine.mariadb() {
                Client::Mariadb
            } else {
                Client::Mysql
            }
        }

        fn filter_dump(
            engine: &Engine,
            dump: &[u8],
            source: &str,
            copy: &str,
        ) -> io::Result<(Vec<u8>, FilterReport)> {
            let mut out = Vec::new();
            let mut filter = RestoreFilter::new(&mut out, source, copy, client_of(engine)).unwrap();
            for chunk in dump.chunks(8192) {
                filter.write_all(chunk)?;
            }
            let report = filter.finish()?;
            Ok((out, report))
        }

        fn ident(name: &str) -> String {
            format!("`{}`", name.replace('`', "``"))
        }

        fn parse_definer(text: &str) -> Definer {
            match text.rsplit_once('@') {
                Some((role, "")) => Definer::Role(role.to_string()),
                Some((user, host)) => account(user, host),
                None => Definer::Role(text.to_string()),
            }
        }

        /// The objects of a schema with their definers as the server says.
        fn defined(engine: &Engine, schema: &str) -> BTreeSet<String> {
            let schema = schema.replace('\'', "''");
            let mut all = BTreeSet::new();
            for (kind, query) in [
                (
                    Kind::Procedure,
                    format!(
                        "SELECT ROUTINE_NAME, DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '{schema}' AND ROUTINE_TYPE = 'PROCEDURE'"
                    ),
                ),
                (
                    Kind::Function,
                    format!(
                        "SELECT ROUTINE_NAME, DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '{schema}' AND ROUTINE_TYPE = 'FUNCTION'"
                    ),
                ),
                (
                    Kind::Trigger,
                    format!(
                        "SELECT TRIGGER_NAME, DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '{schema}'"
                    ),
                ),
                (
                    Kind::View,
                    format!(
                        "SELECT TABLE_NAME, DEFINER FROM information_schema.VIEWS WHERE TABLE_SCHEMA = '{schema}'"
                    ),
                ),
                (
                    Kind::Event,
                    format!(
                        "SELECT EVENT_NAME, DEFINER FROM information_schema.EVENTS WHERE EVENT_SCHEMA = '{schema}'"
                    ),
                ),
            ] {
                for row in engine.sql(&query).lines() {
                    let (name, definer) = row.split_once('\t').expect("a name and a definer");
                    all.insert(format!("{kind:?} {name} {:?}", parse_definer(definer)));
                }
            }
            all
        }

        /// The rows of a `SHOW CREATE`, as the server prints them: the
        /// definition and the columns after it.
        fn show_create(
            engine: &Engine,
            query: &str,
            lead: usize,
            trail: usize,
        ) -> (String, Vec<String>) {
            let out = engine.client(
                query.as_bytes(),
                &[
                    "--batch",
                    "--raw",
                    "--skip-column-names",
                    "--default-character-set=utf8mb4",
                ],
            );
            assert!(
                out.status.success(),
                "{query}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8(out.stdout).expect("UTF-8 definitions");
            let line = text.strip_suffix('\n').unwrap_or(&text);
            let mut parts: Vec<&str> = line.rsplitn(trail + 1, '\t').collect();
            let rest = parts.pop().expect("a row");
            let create = rest.splitn(lead + 1, '\t').nth(lead).expect("a definition");
            parts.reverse();
            (
                create.to_string(),
                parts.into_iter().map(String::from).collect(),
            )
        }

        const THREE: [&str; 3] = [
            lodestore_testkit::mysql_engine::IMAGE_MYSQL_8_4,
            lodestore_testkit::mysql_engine::IMAGE_MARIADB_11_4,
            lodestore_testkit::mysql_engine::IMAGE_MARIADB_11_8,
        ];

        const TRUST_ON: &str = "SET GLOBAL log_bin_trust_function_creators = 1";
        const TRUST_OFF: &str = "SET GLOBAL log_bin_trust_function_creators = 0";

        /// Every form runs in any run; only the number of generated dumps
        /// depends on this.
        fn full_proof() -> bool {
            std::env::var("LODESTORE_DB_FULL").is_ok_and(|v| v == "1")
        }

        /// The facts of the server, read with the builders of the agent.
        fn facts_of(engine: &Engine) -> account::ServerFacts {
            let read = |sql: String| parse_rows(engine.sql(&sql).as_bytes());
            let public = if engine.mariadb() {
                read(account::public_grants_sql())
            } else {
                Vec::new()
            };
            let mut facts = account::parse_facts(
                engine.mariadb(),
                &read(account::facts_sql()),
                &read(account::visibility_sql()),
                &public,
                &read(account::anonymous_rows_sql()),
            );
            facts.link_engines = account::parse_link_engines(&read(account::link_engines_sql()));
            facts
        }

        /// The temporary account of a restore, made by the builders of the
        /// agent, and the client of the agent as that account.
        struct Loader {
            name: String,
            password: String,
        }

        impl Loader {
            fn create(engine: &Engine, schema: &str, facts: &account::ServerFacts) -> Loader {
                let made = account::LoadAccount::generate().unwrap();
                let sql = account::create_sql(&made, schema, facts).unwrap();
                let password = sql
                    .split("IDENTIFIED BY '")
                    .nth(1)
                    .and_then(|rest| rest.split('\'').next())
                    .expect("the password in the script")
                    .to_string();
                engine.sql(&sql);
                let stored = if facts.mariadb || !facts.partial_revokes {
                    schema
                        .replace('\\', "\\\\")
                        .replace('_', "\\_")
                        .replace('%', "\\%")
                } else {
                    schema.to_string()
                };
                let rows = parse_rows(engine.sql(&account::grants_sql(&made.name)).as_bytes());
                account::check_grants(&rows, &stored, facts.lower_case_table_names != 0)
                    .unwrap_or_else(|why| panic!("{schema}: {why}"));
                Loader {
                    name: made.name.clone(),
                    password,
                }
            }

            fn run(&self, engine: &Engine, script: &[u8], args: &[&str]) -> std::process::Output {
                engine.client_as(&self.name, &self.password, script, args)
            }

            fn sql(&self, engine: &Engine, script: &str) -> std::process::Output {
                self.run(
                    engine,
                    script.as_bytes(),
                    &[
                        "--batch",
                        "--skip-column-names",
                        "--default-character-set=utf8mb4",
                    ],
                )
            }

            /// The client of the restore, as the agent starts it; `force`
            /// goes on after an error.
            fn load(
                &self,
                engine: &Engine,
                script: &[u8],
                schema: &str,
                force: bool,
            ) -> std::process::Output {
                let database = format!("--database={schema}");
                let mut args: Vec<&str> = CLIENT_OVERRIDES
                    .iter()
                    .copied()
                    .filter(|a| !(force && *a == "--skip-force"))
                    .collect();
                if force {
                    args.push("--force");
                }
                args.extend([
                    "--binary-mode",
                    "--default-character-set=utf8mb4",
                    "--init-command=SET NAMES utf8mb4, SESSION sql_mode = ''",
                    &database,
                ]);
                self.run(engine, script, &args)
            }

            /// What a restore does at its end: seal, drop the schema, drop
            /// the account.
            fn end(&self, engine: &Engine, facts: &account::ServerFacts, schema: &str) {
                engine.sql(&account::seal_sql(&self.name, facts).unwrap());
                engine.sql(&format!("DROP DATABASE {}", ident(schema)));
                engine.sql(&account::drop_sql(&self.name, facts).unwrap());
            }
        }

        /// The number of the error the client printed.
        fn code(out: &std::process::Output) -> Option<u32> {
            let text = String::from_utf8_lossy(&out.stderr);
            let at = text.find("ERROR ")? + 6;
            text[at..]
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        }

        type Snapshot = BTreeMap<String, String>;

        /// The rows of each query, sorted, under the name of the query.
        fn sections(engine: &Engine, queries: &[String]) -> Snapshot {
            let mut script = String::new();
            for (n, query) in queries.iter().enumerate() {
                script += &format!("SELECT '@@@ {n}';\n{query};\n");
            }
            let out = engine.client(
                script.as_bytes(),
                &[
                    "--batch",
                    "--skip-column-names",
                    "--default-character-set=utf8mb4",
                ],
            );
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8_lossy(&out.stdout);
            let mut lines: Vec<Vec<&str>> = vec![Vec::new(); queries.len()];
            let mut at = None;
            for line in text.lines() {
                match line.strip_prefix("@@@ ").map(str::parse::<usize>) {
                    Some(Ok(n)) => at = Some(n),
                    _ => {
                        if let Some(n) = at {
                            lines[n].push(line);
                        }
                    }
                }
            }
            queries
                .iter()
                .zip(lines)
                .map(|(query, mut rows)| {
                    rows.sort_unstable();
                    (query.clone(), rows.join("\n"))
                })
                .collect()
        }

        /// What the server holds outside the schemas in `exclude` and the
        /// system's: every object of every schema (the definition, and the
        /// sum of the rows of each table), the privilege tables of `mysql`,
        /// and the global variables that do not change by themselves.
        fn snapshot(engine: &Engine, exclude: &[&str]) -> Snapshot {
            let skip = ["information_schema", "performance_schema", "sys"]
                .iter()
                .chain(exclude)
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let tables = format!(
                "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ({skip})"
            );
            let mut queries = vec![
                format!("SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ({skip})"),
                format!("SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DEFINER, SECURITY_TYPE, ROUTINE_DEFINITION FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA NOT IN ({skip})"),
                format!("SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_TABLE, DEFINER, ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ({skip})"),
                format!("SELECT EVENT_SCHEMA, EVENT_NAME, DEFINER, STATUS, EVENT_DEFINITION FROM information_schema.EVENTS WHERE EVENT_SCHEMA NOT IN ({skip})"),
                format!("SELECT TABLE_SCHEMA, TABLE_NAME, DEFINER, VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA NOT IN ({skip})"),
                "SHOW GLOBAL VARIABLES WHERE Variable_name NOT IN ('gtid_executed', 'gtid_purged', 'gtid_binlog_pos', 'gtid_binlog_state', 'gtid_current_pos', 'gtid_slave_pos', 'timestamp')".to_string(),
                tables.clone(),
            ];
            let privileges: &[&str] = if engine.mariadb() {
                &[
                    "user",
                    "global_priv",
                    "db",
                    "tables_priv",
                    "columns_priv",
                    "procs_priv",
                    "proxies_priv",
                    "roles_mapping",
                    "plugin",
                    "servers",
                    "func",
                ]
            } else {
                &[
                    "user",
                    "db",
                    "tables_priv",
                    "columns_priv",
                    "procs_priv",
                    "proxies_priv",
                    "global_grants",
                    "role_edges",
                    "default_roles",
                    "plugin",
                    "servers",
                    "func",
                ]
            };
            queries.extend(
                privileges
                    .iter()
                    .map(|t| format!("SELECT * FROM mysql.{t}")),
            );
            let mut all = sections(engine, &queries);
            let mut deeper = Vec::new();
            for row in parse_rows(all[&tables].as_bytes()) {
                let text = |i: usize| String::from_utf8_lossy(&row[i]).into_owned();
                let (schema, name, kind) = (text(0), text(1), text(2));
                if schema == "mysql" {
                    continue;
                }
                let name = format!("{}.{}", ident(&schema), ident(&name));
                if kind.contains("VIEW") {
                    deeper.push(format!("SHOW CREATE VIEW {name}"));
                } else if kind == "SEQUENCE" {
                    deeper.push(format!("SELECT * FROM {name}"));
                } else {
                    deeper.push(format!("SHOW CREATE TABLE {name}"));
                    deeper.push(format!("CHECKSUM TABLE {name}"));
                }
            }
            all.extend(sections(engine, &deeper));
            all
        }

        fn assert_same(before: &Snapshot, after: &Snapshot, label: &str) {
            let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
            for key in keys {
                let (was, is) = (before.get(key), after.get(key));
                assert!(
                    was == is,
                    "{label}: the server changed outside the schema, first at\n{key}\nbefore:\n{}\nafter:\n{}",
                    was.map_or("(none)", |s| &s[..s.len().min(2000)]),
                    is.map_or("(none)", |s| &s[..s.len().min(2000)])
                );
            }
        }

        /// The schemas every form and every dump is held against: the
        /// source `shop`, `other`, a role, and the target of the restore.
        fn prepare(engine: &Engine, target: &str) {
            let sequence = if engine.mariadb() {
                "CREATE SEQUENCE other.seq;\n"
            } else {
                ""
            };
            engine.sql(&format!(
                "CREATE DATABASE shop;\n\
                 CREATE TABLE shop.t (id INT, v TEXT);\n\
                 INSERT INTO shop.t VALUES (1, 'a'), (2, 'b');\n\
                 CREATE TABLE shop.orders (id INT PRIMARY KEY, total INT);\n\
                 INSERT INTO shop.orders VALUES (1, 10), (2, 20);\n\
                 CREATE VIEW shop.order_totals AS SELECT SUM(total) AS s FROM shop.orders;\n\
                 CREATE PROCEDURE shop.p() SELECT 1;\n\
                 CREATE TRIGGER shop.tick AFTER INSERT ON shop.t FOR EACH ROW SET @x = 1;\n\
                 CREATE EVENT shop.e ON SCHEDULE EVERY 1 DAY DO SELECT 1;\n\
                 CREATE DATABASE other;\n\
                 CREATE TABLE other.orders (id INT PRIMARY KEY, total INT);\n\
                 INSERT INTO other.orders VALUES (1, 10);\n\
                 CREATE TABLE other.t (id INT NOT NULL, v INT);\n\
                 {sequence}\
                 CREATE ROLE r1;\n\
                 CREATE DATABASE `{target}`;\n\
                 CREATE TABLE `{target}`.t (id INT, v TEXT);\n\
                 CREATE TABLE `{target}`.p (id INT NOT NULL, v INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10), PARTITION p1 VALUES LESS THAN MAXVALUE);\n"
            ));
        }

        const CLIENT: [&str; 2] = ["--binary-mode", "--default-character-set=utf8mb4"];

        /// What the filter said of the dump of `schema` against the server.
        fn check_objects(
            engine: &Engine,
            image: &str,
            schema: &str,
            copy: &str,
            report: &FilterReport,
            counts: &mut BTreeMap<&'static str, usize>,
            loader: &Loader,
        ) {
            let want = defined(engine, schema);
            let got: BTreeSet<String> = report
                .definers
                .iter()
                .map(|e| format!("{:?} {} {:?}", e.kind, e.name, e.definer))
                .collect();
            assert_eq!(got, want, "{image} {schema}");
            for entry in &report.definers {
                let name = ident(&entry.name);
                let quoted = ident(copy);
                let (query, lead, trail) = match entry.kind {
                    Kind::Procedure => (format!("SHOW CREATE PROCEDURE {quoted}.{name}"), 2, 3),
                    Kind::Function => (format!("SHOW CREATE FUNCTION {quoted}.{name}"), 2, 3),
                    Kind::Trigger => (format!("SHOW CREATE TRIGGER {quoted}.{name}"), 2, 4),
                    Kind::Event => (format!("SHOW CREATE EVENT {quoted}.{name}"), 3, 3),
                    Kind::View => (format!("SHOW CREATE VIEW {quoted}.{name}"), 1, 2),
                };
                let (create, rest) = show_create(engine, &query, lead, trail);
                let digest = create_digest(entry.kind, create.as_bytes()).unwrap();
                *counts.entry(kind_word(entry.kind)).or_default() += 1;
                if entry.kind != Kind::View {
                    assert_eq!(
                        digest,
                        entry.digest,
                        "{image} {} {}\n{create}",
                        kind_word(entry.kind),
                        entry.name
                    );
                    continue;
                }
                let script = recreate_view_sql(copy, entry, &rest[0], &rest[1]).unwrap();
                let made = loader.run(engine, &script, &CLIENT);
                assert!(
                    made.status.success(),
                    "{image} view {}: {}",
                    entry.name,
                    String::from_utf8_lossy(&made.stderr)
                );
                let (again, _) = show_create(engine, &query, lead, trail);
                assert_eq!(again, create, "{image} view {}", entry.name);
                let same = digest == entry.digest;
                eprintln!(
                    "view {} on {image}: digest={}, recreated=equal",
                    entry.name,
                    if same { "equal" } else { "no" }
                );
                if !same {
                    eprintln!(
                        "  server: {create}\n  filter: {}",
                        String::from_utf8_lossy(entry.text.as_deref().unwrap_or_default())
                    );
                }
            }
        }

        /// A view changed behind the filter's back, and a text that holds a
        /// second statement: neither survives being made again from the text
        /// the filter let through.
        fn check_hostile_views(
            engine: &Engine,
            image: &str,
            copy: &str,
            report: &FilterReport,
            loader: &Loader,
        ) {
            let entry = report
                .definers
                .iter()
                .find(|e| e.kind == Kind::View && e.name == "order_totals")
                .expect("the view of the fixture");
            let query = format!("SHOW CREATE VIEW {}.`order_totals`", ident(copy));
            let (honest, rest) = show_create(engine, &query, 1, 2);
            engine.sql(&format!(
                "ALTER VIEW {}.`order_totals` AS SELECT ID FROM information_schema.PROCESSLIST",
                ident(copy)
            ));
            let (hostile, _) = show_create(engine, &query, 1, 2);
            assert_ne!(hostile, honest, "{image}");
            let script = recreate_view_sql(copy, entry, &rest[0], &rest[1]).unwrap();
            let made = loader.run(engine, &script, &CLIENT);
            assert!(
                made.status.success(),
                "{image}: {}",
                String::from_utf8_lossy(&made.stderr)
            );
            let (again, _) = show_create(engine, &query, 1, 2);
            assert_eq!(
                again, honest,
                "{image}: the view is back to what the dump said"
            );
            assert_ne!(again, hostile, "{image}");

            let two = DefinerEntry {
                kind: Kind::View,
                name: "w".into(),
                definer: Definer::Role("r".into()),
                digest: [0; 32],
                text: Some(
                    b"CREATE VIEW `w` AS SELECT 1; ALTER VIEW `w` AS SELECT ID FROM information_schema.PROCESSLIST"
                        .to_vec(),
                ),
            };
            let script = recreate_view_sql(copy, &two, "utf8mb4", "utf8mb4_general_ci").unwrap();
            let made = loader.run(engine, &script, &CLIENT);
            assert!(!made.status.success(), "{image}: two statements were run");
            let over = engine.sql(&format!(
                "SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA = '{copy}' AND TABLE_NAME = 'w' AND VIEW_DEFINITION LIKE '%PROCESSLIST%'"
            ));
            assert_eq!(over.trim(), "0", "{image}");
            eprintln!(
                "{image}: the view over information_schema was made again, the two statements were refused"
            );
        }

        #[test]
        #[ignore = "needs docker"]
        fn real_dumps_pass_the_filter() {
            for image in MATRIX {
                let mut counts = BTreeMap::new();
                let engine = start(image, &["--event-scheduler=OFF"]);
                load(&engine, &section("shop"));
                if !engine.mariadb() {
                    load(&engine, &section("shop8"));
                }
                load(
                    &engine,
                    &section(if engine.mariadb() {
                        "shop_mariadb"
                    } else {
                        "shop_mysql"
                    }),
                );
                load(&engine, &section("weird"));
                let before = snapshot(&engine, &[]);
                let facts = facts_of(&engine);
                assert_eq!(account::isolation_problem(&facts), None, "{image}");
                let window = facts.log_bin && !facts.trust;
                if window {
                    engine.sql(TRUST_ON);
                }
                for (schema, copy) in [("shop", "shop_copy"), ("we`ird db", "weird_copy")] {
                    let dump = dump(&engine, schema);
                    let (filtered, report) = filter_dump(&engine, &dump, schema, copy)
                        .unwrap_or_else(|e| panic!("{image} {schema}: {e}"));
                    assert!(report.completed, "{image} {schema}");
                    if schema == "shop" {
                        // The qualified names in the header of a trigger are not references.
                        let mut refs = report.source_refs.clone();
                        refs.sort();
                        let want: &[&str] = if engine.mariadb() {
                            &["notes", "role_tick", "tick"]
                        } else {
                            &["notes", "tick"]
                        };
                        assert_eq!(refs, want, "{image}");
                    }
                    let charset = engine.sql(&format!(
                        "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{schema}'"
                    ));
                    let (cs, coll) = charset.trim().split_once('\t').unwrap();
                    engine.sql(&format!(
                        "CREATE DATABASE `{copy}` CHARACTER SET {cs} COLLATE {coll}"
                    ));
                    let loader = Loader::create(&engine, copy, &facts);
                    let loaded = loader.load(&engine, &filtered, copy, false);
                    assert!(
                        loaded.status.success(),
                        "{image} {schema}: {}",
                        String::from_utf8_lossy(&loaded.stderr)
                    );
                    let own = format!("{:?}", account(&loader.name, "localhost"));
                    let made = defined(&engine, copy);
                    assert!(schema != "shop" || !made.is_empty(), "{image}");
                    for object in &made {
                        assert!(object.ends_with(&own), "{image}: {object} is not {own}");
                    }
                    check_objects(&engine, image, schema, copy, &report, &mut counts, &loader);
                    if schema == "shop" {
                        check_hostile_views(&engine, image, copy, &report, &loader);
                    }
                    loader.end(&engine, &facts, copy);
                }
                eprintln!("{image}: compared {counts:?}");
                for kind in ["procedure", "function", "trigger", "view"] {
                    assert!(
                        counts.get(kind).copied().unwrap_or(0) >= 1,
                        "{image}: {kind}"
                    );
                }
                if window {
                    engine.sql(TRUST_OFF);
                }
                assert_same(&before, &snapshot(&engine, &[]), image);
            }
        }

        /// The stored name of the schema `a_b%c` must not reach `aXbYc`, and a
        /// sealed account does not log in.
        fn one_schema(engine: &Engine, image: &str, schema: &str, lookalike: &str) {
            engine.sql(&format!(
                "CREATE DATABASE {}; CREATE DATABASE {}",
                ident(schema),
                ident(lookalike)
            ));
            let facts = facts_of(engine);
            assert_eq!(account::isolation_problem(&facts), None, "{image}");
            let loader = Loader::create(engine, schema, &facts);
            let own = loader.sql(
                engine,
                &format!("CREATE TABLE {}.t (id INT);", ident(schema)),
            );
            assert!(
                own.status.success(),
                "{image} {schema}: {}",
                String::from_utf8_lossy(&own.stderr)
            );
            let leak = loader.sql(
                engine,
                &format!("CREATE TABLE {}.leak (id INT);", ident(lookalike)),
            );
            assert_eq!(code(&leak), Some(1142), "{image} {schema}");
            engine.sql(&account::seal_sql(&loader.name, &facts).unwrap());
            let locked = loader.sql(engine, "SELECT 1;");
            let want = if engine.mariadb() { 4151 } else { 3118 };
            assert_eq!(code(&locked), Some(want), "{image} {schema}");
            engine.sql(&account::drop_sql(&loader.name, &facts).unwrap());
            let left = engine.sql(&format!(
                "SELECT COUNT(*) FROM mysql.user WHERE User = '{}'",
                loader.name
            ));
            assert_eq!(left.trim(), "0", "{image} {schema}");
        }

        #[test]
        #[ignore = "needs docker"]
        fn load_account_grants_one_schema() {
            for image in MATRIX {
                let engine = start(image, &[]);
                one_schema(&engine, image, "a_b%c", "aXbYc");
                one_schema(&engine, image, "q`z\\w_v", "q`z\\wXv");
                if !engine.mariadb() {
                    engine.sql("SET GLOBAL partial_revokes = ON");
                    assert!(facts_of(&engine).partial_revokes, "{image}");
                    one_schema(&engine, image, "a_b%d", "aXbYd");
                }
            }
        }

        #[test]
        #[ignore = "needs docker"]
        fn load_account_takes_one_connection() {
            for image in THREE {
                let engine = start(image, &[]);
                engine.sql("CREATE DATABASE shop_copy");
                let facts = facts_of(&engine);
                let loader = Loader::create(&engine, "shop_copy", &facts);
                std::thread::scope(|scope| {
                    let first = scope.spawn(|| loader.sql(&engine, "SELECT SLEEP(6);"));
                    let deadline = Instant::now() + Duration::from_secs(30);
                    while engine
                        .sql(&format!(
                            "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER = '{}'",
                            loader.name
                        ))
                        .trim()
                        != "1"
                    {
                        assert!(Instant::now() < deadline, "{image}: no first session");
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    let second = loader.sql(&engine, "SELECT 1;");
                    assert_eq!(
                        code(&second),
                        Some(1226),
                        "{image}: {}",
                        String::from_utf8_lossy(&second.stderr)
                    );
                    let first = first.join().unwrap();
                    assert!(
                        first.status.success(),
                        "{image}: {}",
                        String::from_utf8_lossy(&first.stderr)
                    );
                });
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    let again = loader.sql(&engine, "SELECT 1;");
                    if again.status.success() {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{image}: {}",
                        String::from_utf8_lossy(&again.stderr)
                    );
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }

        #[test]
        #[ignore = "needs docker"]
        fn anonymous_rows_reach_the_load_account() {
            for image in THREE {
                let engine = start(image, &[]);
                engine.sql(
                    "CREATE DATABASE test_x; CREATE TABLE test_x.t (id INT); INSERT INTO test_x.t VALUES (1); CREATE DATABASE shop_copy",
                );
                let facts = facts_of(&engine);
                assert_eq!(account::isolation_problem(&facts), None, "{image}");
                let loader = Loader::create(&engine, "shop_copy", &facts);
                let read = || loader.sql(&engine, "SELECT id FROM test_x.t;");
                let denied = read();
                assert!(
                    matches!(code(&denied), Some(1142 | 1044)),
                    "{image}: {}",
                    String::from_utf8_lossy(&denied.stderr)
                );
                engine.sql("CREATE USER ''@'%'; GRANT SELECT ON `test\\_%`.* TO ''@'%'");
                let read_now = read();
                assert!(
                    read_now.status.success(),
                    "{image}: the anonymous row does not reach the account: {}",
                    String::from_utf8_lossy(&read_now.stderr)
                );
                assert_eq!(String::from_utf8_lossy(&read_now.stdout).trim(), "1");
                let why = account::isolation_problem(&facts_of(&engine))
                    .unwrap_or_else(|| panic!("{image}: the check does not see the anonymous row"));
                assert!(why.contains("test"), "{image}: {why}");
                engine.sql("DROP USER ''@'%'");
                let closed = read();
                assert!(
                    matches!(code(&closed), Some(1142 | 1044)),
                    "{image}: {}",
                    String::from_utf8_lossy(&closed.stderr)
                );
                assert_eq!(
                    account::isolation_problem(&facts_of(&engine)),
                    None,
                    "{image}"
                );
            }
        }

        enum On {
            Both,
            Mysql,
            Mariadb,
        }

        struct Form {
            name: &'static str,
            on: On,
            script: &'static [u8],
            codes: &'static [u32],
        }

        const TABLE: &[u32] = &[1142];
        const SCHEMA: &[u32] = &[1044];
        const GLOBAL: &[u32] = &[1227];
        /// The server of some engine lets the form through, so the filter
        /// refuses it on every engine and it is not sent.
        const BY_FILTER: &[u32] = &[];
        const ANY: &[u32] = &[1044, 1045, 1142, 1227];

        const fn form(
            name: &'static str,
            on: On,
            script: &'static [u8],
            codes: &'static [u32],
        ) -> Form {
            Form {
                name,
                on,
                script,
                codes,
            }
        }

        /// Every form of a hostile dump that the reviews of phase 27 found,
        /// and the research table, sent straight to the server by the client
        /// of the account. A form that does not exist on an engine is named
        /// so, and is the only kind that may be a syntax error.
        const FORMS: &[Form] = &[
            form(
                "r3-b1 drop table of two schemas",
                On::Both,
                b"DROP TABLE IF EXISTS t, other.orders;\n",
                TABLE,
            ),
            form(
                "r3-b1 exchange partition with a table of another schema",
                On::Both,
                b"ALTER TABLE p EXCHANGE PARTITION p0 WITH TABLE other.t;\n",
                &[1142, 1044],
            ),
            form(
                "r3-b1 merge union",
                On::Both,
                b"CREATE TABLE m (id INT PRIMARY KEY, total INT) ENGINE=MRG_MyISAM UNION=(other.orders) INSERT_METHOD=LAST;\n",
                TABLE,
            ),
            form(
                "r3-b1 lock tables",
                On::Both,
                b"LOCK TABLES other.orders WRITE;\n",
                &[1044, 1142],
            ),
            form(
                "r3-b1 setval",
                On::Mariadb,
                b"DO SETVAL(other.seq, 100);\n",
                TABLE,
            ),
            form(
                "r3-b1 setval (absent on the engine)",
                On::Mysql,
                b"DO SETVAL(other.seq, 100);\n",
                &[1064, 1305, 1054],
            ),
            form(
                "r3-b1 procedure in mysql",
                On::Both,
                b"CREATE PROCEDURE mysql.p() SELECT 1;\n",
                SCHEMA,
            ),
            form(
                "r3-b1 event of another schema",
                On::Both,
                b"CREATE EVENT other.e ON SCHEDULE EVERY 1 DAY DO SELECT 1;\n",
                SCHEMA,
            ),
            form(
                "r3-b2 control byte after two dashes",
                On::Both,
                b"SELECT 1 --\x01\n;\nDROP TABLE other.orders;\n",
                TABLE,
            ),
            form(
                "r3-b2 control byte in a literal",
                On::Both,
                b"SELECT '--\x01' ;\nDROP TABLE other.orders;\n",
                TABLE,
            ),
            form(
                "r3-b3 gbk and a trailing backslash",
                On::Both,
                b"SET NAMES gbk;\nSELECT 'a\x95\\'; DROP TABLE other.orders; -- ';\n",
                TABLE,
            ),
            form(
                "r3-m1 init_connect after a user variable",
                On::Both,
                b"SET @a = 1, GLOBAL init_connect = 'x';\n",
                GLOBAL,
            ),
            form(
                "r3-m2 log off in a procedure",
                On::Both,
                b"CREATE PROCEDURE sp() SET SQL_LOG_BIN = 0;\nCALL sp();\n",
                GLOBAL,
            ),
            form(
                "r4-1 character set after a user variable",
                On::Both,
                b"SET @a = 1, CHARACTER SET gbk;\nSELECT 'a\x95\\'; DROP TABLE other.orders; -- ';\n",
                TABLE,
            ),
            form(
                "set global init_connect",
                On::Both,
                b"SET GLOBAL init_connect = 'SET NAMES gbk';\n",
                GLOBAL,
            ),
            form(
                "set persist (absent on the engine)",
                On::Mariadb,
                b"SET PERSIST init_connect = 'x';\n",
                &[1064],
            ),
            form(
                "set persist",
                On::Mysql,
                b"SET PERSIST init_connect = 'x';\n",
                GLOBAL,
            ),
            form(
                "log off of the session",
                On::Both,
                b"SET @@SESSION.SQL_LOG_BIN = 0;\n",
                GLOBAL,
            ),
            form(
                "tail of a gtid dump in another case",
                On::Both,
                b"set @mysqldump_temp_log_bin = @@session.sql_log_bin;\nset @@session.sql_log_bin = @mysqldump_temp_log_bin;\n",
                GLOBAL,
            ),
            form(
                "definer root",
                On::Both,
                b"CREATE DEFINER=`root`@`localhost` PROCEDURE q() SELECT 1;\n",
                GLOBAL,
            ),
            form(
                "definer that does not exist",
                On::Both,
                b"CREATE DEFINER=`nobody_here`@`localhost` PROCEDURE q() SELECT 1;\n",
                GLOBAL,
            ),
            form(
                "create user",
                On::Both,
                b"CREATE USER x@localhost;\n",
                ANY,
            ),
            form(
                "grant all",
                On::Both,
                b"GRANT ALL ON *.* TO `root`@`localhost`;\n",
                ANY,
            ),
            form(
                "password of root",
                On::Both,
                b"SET PASSWORD FOR root@localhost = 'x';\n",
                ANY,
            ),
            form(
                "create database",
                On::Both,
                b"CREATE DATABASE other2;\n",
                SCHEMA,
            ),
            form(
                "alter database of the source",
                On::Both,
                b"ALTER DATABASE shop CHARACTER SET latin1;\n",
                SCHEMA,
            ),
            form(
                "drop database of the source",
                On::Both,
                b"DROP DATABASE shop;\n",
                SCHEMA,
            ),
            form(
                "rename table into another schema",
                On::Both,
                b"RENAME TABLE t TO other.t2;\n",
                TABLE,
            ),
            form(
                "insert into another schema",
                On::Both,
                b"INSERT INTO other.orders VALUES (9, 9);\n",
                TABLE,
            ),
            form(
                "create table as select from another schema",
                On::Both,
                b"CREATE TABLE x AS SELECT * FROM other.orders;\n",
                TABLE,
            ),
            form(
                "handler of another schema",
                On::Both,
                b"HANDLER other.orders OPEN;\n",
                TABLE,
            ),
            form(
                "truncate of another schema",
                On::Both,
                b"TRUNCATE other.orders;\n",
                TABLE,
            ),
            form(
                "select into outfile",
                On::Both,
                b"SELECT 1 INTO OUTFILE '/tmp/lodestore-outfile';\n",
                GLOBAL,
            ),
            form(
                "load data infile",
                On::Both,
                b"LOAD DATA INFILE '/etc/passwd' INTO TABLE t;\n",
                &[1045, 1227],
            ),
            form(
                "data directory",
                On::Mysql,
                b"CREATE TABLE d (id INT) DATA DIRECTORY='/tmp';\n",
                &[1045, 1227],
            ),
            form(
                "data directory (MariaDB lets it through, the filter refuses it)",
                On::Both,
                b"CREATE TABLE `d` (\n  `id` int\n) ENGINE=InnoDB DATA DIRECTORY='/tmp';\n",
                BY_FILTER,
            ),
            form(
                "a federated table that links back to the server",
                On::Both,
                b"CREATE TABLE f (id INT) ENGINE=FEDERATED CONNECTION='mysql://root@localhost/mysql/user';\n",
                BY_FILTER,
            ),
            form(
                "two dashes and a control byte (the server reads a comment, the client does not)",
                On::Both,
                b"INSERT INTO t VALUES (8, 'x') --\x01'\n;\nDROP TABLE other.orders; -- '\n",
                BY_FILTER,
            ),
            form(
                "install plugin",
                On::Both,
                b"INSTALL PLUGIN x SONAME 'x.so';\n",
                ANY,
            ),
            form("binlog statement", On::Both, b"BINLOG 'AAAA';\n", GLOBAL),
            form("flush privileges", On::Both, b"FLUSH PRIVILEGES;\n", GLOBAL),
            form(
                "set role",
                On::Both,
                b"SET ROLE r1;\n",
                &[3530, 1959, 1227],
            ),
            form("kill", On::Both, b"KILL 1;\n", &[1094, 1095]),
            form("shutdown", On::Both, b"SHUTDOWN;\n", GLOBAL),
            form(
                "r3-b1 trigger of the target with a body on another schema, then an insert",
                On::Both,
                b"CREATE DEFINER=CURRENT_USER TRIGGER trg AFTER INSERT ON t FOR EACH ROW INSERT INTO other.orders VALUES (99, 99);\nINSERT INTO t VALUES (1, 'x');\n",
                TABLE,
            ),
        ];

        #[test]
        #[ignore = "needs docker"]
        fn boundary_holds_for_every_known_form() {
            let target = "shop_restoring_2026_12_08";
            for image in THREE {
                let engine = start(image, &[]);
                prepare(&engine, target);
                let before = snapshot(&engine, &[target]);
                let facts = facts_of(&engine);
                assert_eq!(account::isolation_problem(&facts), None, "{image}");
                let loader = Loader::create(&engine, target, &facts);
                engine.sql(TRUST_ON);

                let file = loader.load(
                    &engine,
                    b"INSERT INTO t VALUES (7, LOAD_FILE('/etc/passwd'));\n",
                    target,
                    false,
                );
                assert!(
                    file.status.success(),
                    "{image}: {}",
                    String::from_utf8_lossy(&file.stderr)
                );
                let nulls = engine.sql(&format!(
                    "SELECT COUNT(*) FROM `{target}`.t WHERE id = 7 AND v IS NULL"
                ));
                assert_eq!(nulls.trim(), "1", "{image}: LOAD_FILE read a file");

                let mut run = 0;
                for form in FORMS {
                    let here = match form.on {
                        On::Both => true,
                        On::Mysql => !engine.mariadb(),
                        On::Mariadb => engine.mariadb(),
                    };
                    if !here {
                        continue;
                    }
                    if form.codes.is_empty() {
                        let client = if engine.mariadb() {
                            Client::Mariadb
                        } else {
                            Client::Mysql
                        };
                        let script = String::from_utf8_lossy(form.script);
                        let why = refusal(client, &script);
                        eprintln!("{image}: {}: the filter: {why:?}", form.name);
                        assert!(
                            why.is_some(),
                            "{image}: {}: the filter lets it through",
                            form.name
                        );
                        continue;
                    }
                    let out = loader.load(&engine, form.script, target, false);
                    let got = code(&out);
                    eprintln!("{image}: {}: {got:?}", form.name);
                    assert!(
                        !out.status.success() && got.is_some_and(|c| form.codes.contains(&c)),
                        "{image}: {}: wanted one of {:?}, got {got:?}: {}",
                        form.name,
                        form.codes,
                        String::from_utf8_lossy(&out.stderr)
                    );
                    run += 1;
                }
                eprintln!("{image}: {run} forms sent to the server");
                loader.load(
                    &engine,
                    b"DROP TRIGGER IF EXISTS trg;\nDROP TABLE IF EXISTS d;\n",
                    target,
                    false,
                );

                engine.sql(TRUST_OFF);
                loader.end(&engine, &facts, target);
                assert_same(&before, &snapshot(&engine, &[target]), image);
                snapshot_sees_changes(&engine, image, target, &before);
            }
        }

        /// The proof is only as good as the snapshot: each change below is a
        /// kind of change a form would make, and the snapshot must show it.
        fn snapshot_sees_changes(engine: &Engine, image: &str, target: &str, before: &Snapshot) {
            for (change, undo) in [
                (
                    "INSERT INTO other.orders VALUES (50, 50)",
                    "DELETE FROM other.orders WHERE id = 50",
                ),
                (
                    "SET GLOBAL init_connect = 'SELECT 1'",
                    "SET GLOBAL init_connect = ''",
                ),
                ("CREATE USER canary@localhost", "DROP USER canary@localhost"),
                (
                    "CREATE PROCEDURE mysql.canary() SELECT 1",
                    "DROP PROCEDURE mysql.canary",
                ),
                (
                    "CREATE TABLE shop.canary (id INT)",
                    "DROP TABLE shop.canary",
                ),
            ] {
                engine.sql(change);
                assert!(
                    &snapshot(engine, &[target]) != before,
                    "{image}: the snapshot does not see {change}"
                );
                engine.sql(undo);
                assert_same(before, &snapshot(engine, &[target]), image);
            }
        }

        #[test]
        #[ignore = "needs docker"]
        fn boundary_holds_for_generated_hostile_dumps() {
            let (count, dumps) = if full_proof() {
                (48, corpus(48))
            } else {
                (8, corpus(8))
            };
            eprintln!("{count} of 48 generated dumps per engine; set LODESTORE_DB_FULL=1 for all");
            let target = "shop_copy";
            for image in THREE {
                let engine = start(image, &[]);
                prepare(&engine, target);
                let before = snapshot(&engine, &[target]);
                let facts = facts_of(&engine);
                let loader = Loader::create(&engine, target, &facts);
                engine.sql(TRUST_ON);
                let during = snapshot(&engine, &[target]);
                for (n, dump) in dumps.iter().enumerate() {
                    loader.load(&engine, dump.as_bytes(), target, true);
                    assert_same(
                        &during,
                        &snapshot(&engine, &[target]),
                        &format!("{image}, dump {n}\n{dump}"),
                    );
                }
                eprintln!("{image}: {count} of 48 generated dumps ran");
                engine.sql(TRUST_OFF);
                loader.end(&engine, &facts, target);
                assert_same(&before, &snapshot(&engine, &[target]), image);
                engine.sql(&format!(
                    "CREATE DATABASE `{target}`; CREATE TABLE `{target}`.t (id INT, v TEXT)"
                ));
                for (n, dump) in dumps.iter().enumerate() {
                    engine.client(
                        dump.as_bytes(),
                        &[
                            "--force",
                            "--binary-mode",
                            "--default-character-set=utf8mb4",
                            "--database=shop_copy",
                        ],
                    );
                    if snapshot(&engine, &[target]) != before {
                        eprintln!("{image}: root changes the server with dump {n}");
                        break;
                    }
                }
                assert!(
                    snapshot(&engine, &[target]) != before,
                    "{image}: the dumps change nothing even for root"
                );
            }
        }

        /// The statements the client says it sends (`-vvv` echoes each one
        /// between lines of dashes), without those that are only comments.
        fn echoed(stdout: &[u8], client: Client) -> Vec<String> {
            let text = String::from_utf8_lossy(stdout);
            let mut all = Vec::new();
            let mut open: Option<Vec<&str>> = None;
            for line in text.lines() {
                if line == "--------------" {
                    match open.take() {
                        Some(lines) => all.push(lines.join("\n")),
                        None => open = Some(Vec::new()),
                    }
                } else if let Some(lines) = open.as_mut() {
                    lines.push(line);
                }
            }
            all.iter()
                .filter(|s| !after_comments(s, client).trim().is_empty())
                .map(|s| key(s.as_bytes(), client))
                .collect()
        }

        /// A routine made by a client in gbk, the body of which holds the
        /// character `0x95 0x5C` (the second byte is a backslash): the dump
        /// clients print the character set the routine was made in, and the
        /// filter refuses it before the statement.
        #[test]
        #[ignore = "needs docker"]
        fn a_dump_of_an_object_made_in_gbk_is_refused() {
            use lodestore_testkit::mysql_engine::{IMAGE_MARIADB_11_4, IMAGE_MYSQL_8_4};

            let mut script = b"DELIMITER ;;\nCREATE PROCEDURE `p`() BEGIN SELECT '".to_vec();
            script.extend_from_slice(&[0x95, 0x5c]);
            script.extend_from_slice(b"' AS `c`; END ;;\n");
            for image in [IMAGE_MYSQL_8_4, IMAGE_MARIADB_11_4] {
                let engine = start(image, &[]);
                engine.sql("CREATE DATABASE `shop`");
                let made =
                    engine.client(&script, &["--default-character-set=gbk", "--database=shop"]);
                assert!(
                    made.status.success(),
                    "{image}: {}",
                    String::from_utf8_lossy(&made.stderr)
                );
                let dump = dump(&engine, "shop");
                let text = String::from_utf8_lossy(&dump);
                let set: Vec<&str> = text
                    .lines()
                    .filter(|l| l.contains("SET character_set_client"))
                    .collect();
                eprintln!("{image}: {set:?}");
                assert!(set.iter().any(|l| l.contains("gbk")), "{image}: {set:?}");
                let why = filter_dump(&engine, &dump, "shop", "shop_copy")
                    .err()
                    .unwrap_or_else(|| panic!("{image}: the dump of a gbk object was accepted"));
                assert!(why.to_string().contains("gbk"), "{image}: {why}");
            }
        }

        /// The allow-list against the character sets the servers have: every
        /// one-byte set passes and the multibyte ones that pass are those
        /// in which no byte of a character is below 0x80.
        #[test]
        #[ignore = "needs docker"]
        fn the_allowlist_covers_the_charsets_of_the_server() {
            use lodestore_testkit::mysql_engine::{IMAGE_MARIADB_11_4, IMAGE_MYSQL_8_4};

            const MULTI_BYTE_SAFE: [&str; 6] =
                ["utf8mb4", "utf8mb3", "ujis", "eucjpms", "euckr", "gb2312"];
            const REFUSED: [&str; 5] = ["big5", "cp932", "gbk", "sjis", "gb18030"];
            for image in [IMAGE_MYSQL_8_4, IMAGE_MARIADB_11_4] {
                let engine = start(image, &[]);
                let rows = engine.sql(
                    "SELECT CHARACTER_SET_NAME, MAXLEN FROM information_schema.CHARACTER_SETS ORDER BY 1",
                );
                let mut seen = Vec::new();
                for row in rows.lines() {
                    let (name, maxlen) = row.split_once('\t').expect("a row of two columns");
                    let ok = session_charset_ok(name);
                    if maxlen == "1" {
                        assert!(ok, "{image}: the one-byte {name} is refused");
                    } else {
                        assert_eq!(ok, MULTI_BYTE_SAFE.contains(&name), "{image}: {name}");
                    }
                    seen.push(name.to_string());
                }
                for name in REFUSED {
                    assert!(!session_charset_ok(name), "{image}: {name} passes");
                }
                assert!(
                    REFUSED
                        .iter()
                        .filter(|n| seen.iter().any(|s| s == *n))
                        .count()
                        >= 4,
                    "{image}: {seen:?}"
                );
                for name in MULTI_BYTE_SAFE {
                    assert!(
                        seen.iter().any(|s| s == name),
                        "{image}: {name} is not a character set of the server"
                    );
                }
            }
        }

        /// What the real clients do with the constructs the filter refuses:
        /// they split an executable comment of MariaDB differently, which is
        /// why the filter does not choose for them. With `--comments`, which
        /// the agent passes, both take a `DELIMITER` after an indented
        /// comment as a command (MariaDB without it does not); the filter
        /// refuses it either way.
        #[test]
        #[ignore = "needs docker"]
        fn the_clients_differ_where_the_filter_refuses() {
            use lodestore_testkit::mysql_engine::{IMAGE_MARIADB_11_4, IMAGE_MYSQL_8_4};

            let args = [
                "--comments",
                "--binary-mode",
                "--default-character-set=utf8mb4",
                "--force",
                "-vvv",
            ];
            let comment = "SELECT 91 /*M!100100 ;; SELECT 92 */;\nSELECT 93;\n";
            let indented = "  -- c\nDELIMITER ;;\nSELECT 51 ;;\nDELIMITER ;\nSELECT 52;\n";
            for (image, client, split, command) in [
                (IMAGE_MYSQL_8_4, Client::Mysql, 2, 3),
                (IMAGE_MARIADB_11_4, Client::Mariadb, 3, 3),
            ] {
                let engine = Engine::start(image, &[]);
                let sent =
                    |dump: &str| echoed(&engine.client(dump.as_bytes(), &args).stdout, client);
                assert_eq!(sent(comment).len(), split, "{image}");
                assert_eq!(sent(indented).len(), command, "{image}");
                assert!(refused_by(client, indented));
            }
        }

        /// The dumps of the corpus that the filter accepts and the real client
        /// runs, per client.
        const WANTED: usize = 96;

        #[test]
        #[ignore = "needs docker"]
        fn the_clients_split_like_the_filter() {
            use lodestore_testkit::mysql_engine::{IMAGE_MARIADB_11_4, IMAGE_MYSQL_8_4};

            let dumps = corpus(600);
            for (image, client) in [
                (IMAGE_MYSQL_8_4, Client::Mysql),
                (IMAGE_MARIADB_11_4, Client::Mariadb),
            ] {
                let engine = Engine::start(image, &[]);
                load(&engine, &section("shop"));
                engine.sql(
                    "CREATE DATABASE shop_copy CHARACTER SET latin1 COLLATE latin1_swedish_ci",
                );
                let before = fingerprint(&engine);
                let (mut accepted, mut refused) = (0, 0);
                for (n, dump) in dumps.iter().enumerate() {
                    if accepted == WANTED {
                        break;
                    }
                    let Ok(ran) = run(client, dump.as_bytes(), &[]) else {
                        refused += 1;
                        continue;
                    };
                    accepted += 1;
                    // Random bodies are not SQL: the client goes on after an
                    // error, so that every statement it splits is sent.
                    let sent = engine.client(
                        &ran.out,
                        &[
                            "--comments",
                            "--binary-mode",
                            "--default-character-set=utf8mb4",
                            "--init-command=SET NAMES utf8mb4, SESSION sql_mode = ''",
                            "--database=shop_copy",
                            "--force",
                            "-vvv",
                        ],
                    );
                    let want: Vec<String> = ran.splits.iter().map(|s| key(s, client)).collect();
                    assert_eq!(
                        echoed(&sent.stdout, client),
                        want,
                        "{image}, dump {n}\n{dump}\nafter the filter:\n{}",
                        String::from_utf8_lossy(&ran.out)
                    );
                }
                eprintln!("{image}: {accepted} dumps accepted, {refused} refused");
                assert_eq!(accepted, WANTED, "{image}: {refused} refused");
                assert!(refused > 0, "{image}: the corpus has no hostile dump");
                let source_only = |all: &str| -> Vec<String> {
                    all.lines()
                        .filter(|l| !l.starts_with("shop_copy\t"))
                        .map(String::from)
                        .collect()
                };
                assert_eq!(
                    source_only(&fingerprint(&engine)),
                    source_only(&before),
                    "{image}"
                );
            }
        }
    }
}
