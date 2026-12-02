//! What a restore changes in a dump on its way to the client: nothing may
//! leave the binary log, nothing may touch the schema the dump came from,
//! and no event of the restored schema may run. Line by line, so a dump of
//! any size passes with a few KiB in memory.

use std::io::{self, Write};

use super::dump::Tail;
use crate::db::quote::{NameError, mysql_ident};

/// The most of a line that is looked at; the rest of a longer line is
/// passed on as it is.
const LOOK: usize = 4096;
const SQL_LOG_BIN: &[u8] = b"SET @@SESSION.SQL_LOG_BIN= 0;";
const EVENT_PREFIX: &[u8] = b"/*!50106 CREATE*/ ";
const DEFINER_PREFIX: &[u8] = b"/*!50117 DEFINER=";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilterReport {
    /// The events that would have run on the restored schema.
    pub enabled_events: Vec<String>,
    /// The dump ended with the line the dump client prints last.
    pub completed: bool,
}

pub(crate) struct RestoreFilter<W: Write> {
    inner: W,
    source: String,
    target: String,
    delimiter: Vec<u8>,
    line: Vec<u8>,
    rest_of_long_line: bool,
    header: bool,
    tail: Tail,
    enabled_events: Vec<String>,
}

fn fail(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_string())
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

fn word_len(text: &[u8]) -> usize {
    text.iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count()
}

impl<W: Write> RestoreFilter<W> {
    pub(crate) fn new(inner: W, source: &str, target: &str) -> Result<Self, NameError> {
        Ok(RestoreFilter {
            inner,
            source: mysql_ident(source)?,
            target: mysql_ident(target)?,
            delimiter: b";".to_vec(),
            line: Vec::new(),
            rest_of_long_line: false,
            header: true,
            tail: Tail::default(),
            enabled_events: Vec::new(),
        })
    }

    /// The `ALTER DATABASE` line `switch_db_collation` or
    /// `restore_db_collation` prints, for the target. `ALTER DATABASE
    /// {source} CHARACTER SET {cs} COLLATE {coll} {delimiter}` and nothing
    /// else: the delimiter is not in the text of any object, so a line of
    /// this form ending with it is the client's, whatever block it is in.
    fn alter_database(&self, line: &[u8]) -> Option<Vec<u8>> {
        let rest = line
            .strip_prefix(b"ALTER DATABASE ")?
            .strip_prefix(self.source.as_bytes())?
            .strip_prefix(b" CHARACTER SET ")?;
        let charset = word_len(rest);
        let after = rest[charset..].strip_prefix(b" COLLATE ")?;
        let collation = word_len(after);
        (charset > 0 && collation > 0).then_some(())?;
        let last = after[collation..].strip_prefix(b" ")?;
        (last == self.delimiter.as_slice()).then_some(())?;
        let mut out = format!("ALTER DATABASE {} CHARACTER SET ", self.target).into_bytes();
        out.extend_from_slice(&rest[..charset]);
        out.extend_from_slice(b" COLLATE ");
        out.extend_from_slice(&after[..collation]);
        out.push(b' ');
        out.extend_from_slice(&self.delimiter);
        Some(out)
    }

    /// `CREATE EVENT` as the dump client prints it, made disabled. An event
    /// line whose form is not understood is an error, never passed on.
    fn event(&mut self, line: &[u8], complete: bool) -> io::Result<Vec<u8>> {
        let odd = || fail("an event of the dump is in a form the restore does not know");
        let mut at = EVENT_PREFIX.len();
        if line[at..].starts_with(DEFINER_PREFIX) {
            at += DEFINER_PREFIX.len();
            at += quoted_name(&line[at..]).ok_or_else(odd)?.0;
            line.get(at).filter(|&&b| b == b'@').ok_or_else(odd)?;
            at += 1;
            at += quoted_name(&line[at..]).ok_or_else(odd)?.0;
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
                    fail("the status of an event is not in the first 4 KiB of its line")
                }
            })?;
        at += found + preserve.len();
        let mut out = line.to_vec();
        if line[at..].starts_with(b"ENABLE ") {
            out.splice(at..at + b"ENABLE".len(), *b"DISABLE");
            self.enabled_events.push(name);
        } else if !line[at..].starts_with(b"DISABLE") {
            return Err(odd());
        }
        Ok(out)
    }

    /// One line, without its newline, to the client. `complete` is false for
    /// the start of a line that is longer than `LOOK`.
    fn decide(&mut self, complete: bool) -> io::Result<()> {
        let line = std::mem::take(&mut self.line);
        let mut out = None;
        if self.header && line == SQL_LOG_BIN {
            return Ok(());
        }
        if line.starts_with(b"CREATE TABLE") || line.starts_with(b"DELIMITER") {
            self.header = false;
        }
        if let Some(delimiter) = line.strip_prefix(b"DELIMITER ") {
            self.delimiter = delimiter.strip_suffix(b"\r").unwrap_or(delimiter).to_vec();
        } else if line.starts_with(EVENT_PREFIX) {
            out = Some(self.event(&line, complete)?);
        } else if complete {
            out = self.alter_database(&line);
        }
        self.inner.write_all(out.as_deref().unwrap_or(&line))?;
        if complete {
            self.inner.write_all(b"\n")?;
        }
        self.line = line;
        self.line.clear();
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<FilterReport> {
        if !self.line.is_empty() {
            self.decide(true)?;
        }
        self.inner.flush()?;
        Ok(FilterReport {
            enabled_events: std::mem::take(&mut self.enabled_events),
            completed: self.tail.completed(),
        })
    }
}

impl<W: Write> Write for RestoreFilter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tail.push(buf);
        let mut rest = buf;
        while !rest.is_empty() {
            if self.rest_of_long_line {
                let end = rest.iter().position(|&b| b == b'\n').map(|i| i + 1);
                let (now, later) = rest.split_at(end.unwrap_or(rest.len()));
                self.inner.write_all(now)?;
                self.rest_of_long_line = end.is_none();
                rest = later;
                continue;
            }
            let room = LOOK - self.line.len();
            let window = &rest[..room.min(rest.len())];
            match window.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    self.line.extend_from_slice(&window[..i]);
                    rest = &rest[i + 1..];
                    self.decide(true)?;
                }
                None => {
                    self.line.extend_from_slice(window);
                    rest = &rest[window.len()..];
                    if self.line.len() == LOOK {
                        self.decide(false)?;
                        self.rest_of_long_line = true;
                    }
                }
            }
        }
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

    const MYSQL_HEAD: &str = "-- MySQL dump 10.13  Distrib 8.4.3, for Linux (x86_64)\n\n/*!50503 SET NAMES utf8mb4 */;\nSET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\nSET @@SESSION.SQL_LOG_BIN= 0;\n\nSET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'abc:1-5';\n\nDROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (\n  `id` int NOT NULL\n);\nINSERT INTO `t` VALUES (1);\nSET @@SESSION.SQL_LOG_BIN= 0;\nSET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;\n-- Dump completed\n";

    const SWITCH: &str = "ALTER DATABASE `shop` CHARACTER SET latin1 COLLATE latin1_swedish_ci";
    const EVENT: &str = "/*!50106 CREATE*/ /*!50117 DEFINER=`root`@`localhost`*/ /*!50106 EVENT `e` ON SCHEDULE EVERY 1 SECOND STARTS '2026-12-02 14:31:17' ON COMPLETION NOT PRESERVE ENABLE DO insert into t values (2,'a','b') */ ;;";

    fn filtered(input: &str) -> (String, FilterReport) {
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy").unwrap();
        filter.write_all(input.as_bytes()).unwrap();
        let report = filter.finish().unwrap();
        (String::from_utf8(out).unwrap(), report)
    }

    fn event_block() -> String {
        format!(
            "DELIMITER ;;\n{SWITCH} ;;\nSET x ;;\n{EVENT}\nSET y ;;\n{SWITCH_BACK} ;;\nDELIMITER ;\n-- Dump completed\n",
            SWITCH_BACK =
                "ALTER DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_ai_ci"
        )
    }

    #[test]
    fn the_session_stops_leaving_the_binary_log_only_in_the_header() {
        let (out, report) = filtered(MYSQL_HEAD);
        assert!(out.contains("SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\n"));
        assert!(out.contains("SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;\n"));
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
                "DELIMITER {delimiter}\n{SWITCH} {delimiter}\nCREATE PROCEDURE p() BEGIN SELECT 1; END {delimiter}\nDELIMITER ;\n"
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
        let body = format!(
            "DELIMITER ;;\nCREATE PROCEDURE p() BEGIN\n{SWITCH};\nEND ;;\nDELIMITER ;\nALTER DATABASE `other` CHARACTER SET latin1 COLLATE latin1_swedish_ci ;\n{SWITCH} ;;\n"
        );
        let (out, _) = filtered(&body);
        assert!(out.contains(&format!("\n{SWITCH};\nEND ;;")), "{out}");
        assert!(out.contains("`other` CHARACTER SET"), "{out}");
        // Outside any block the delimiter is `;`, so a `;;` line is not the client's.
        assert!(out.ends_with(&format!("{SWITCH} ;;\n")), "{out}");
    }

    #[test]
    fn events_become_disabled_and_only_enabled_ones_are_listed() {
        let slave = EVENT.replace("NOT PRESERVE ENABLE", "NOT PRESERVE DISABLE ON SLAVE");
        let (out, report) = filtered(&format!("{slave}\n"));
        assert_eq!(out, format!("{slave}\n"));
        assert!(report.enabled_events.is_empty());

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
    }

    #[test]
    fn an_event_it_cannot_read_stops_the_restore() {
        for line in [
            "/*!50106 CREATE*/ /*!50106 EVENT e ON SCHEDULE AT 1 ON COMPLETION PRESERVE ENABLE DO select 1 */ ;;\n",
            "/*!50106 CREATE*/ /*!50106 EVENT `e` ON SCHEDULE AT 1 DO select 1 */ ;;\n",
            "/*!50106 CREATE*/ /*!50106 EVENT `e` ON COMPLETION PRESERVE MAYBE DO select 1 */ ;;\n",
            "/*!50106 CREATE*/ /*!50117 DEFINER=`root`@`h` EVENT `e` PRESERVE ENABLE */ ;;\n",
        ] {
            let mut filter = RestoreFilter::new(Vec::new(), "shop", "shop_copy").unwrap();
            assert!(filter.write_all(line.as_bytes()).is_err(), "{line}");
        }
        let mut long = EVENT.replace("ON SCHEDULE", &format!("ON SCHEDULE {}", " ".repeat(LOOK)));
        long.push('\n');
        let mut filter = RestoreFilter::new(Vec::new(), "shop", "shop_copy").unwrap();
        assert!(filter.write_all(long.as_bytes()).is_err());
    }

    #[test]
    fn the_end_of_the_dump_decides_completed() {
        assert!(filtered("INSERT 1;\n-- Dump completed\n").1.completed);
        assert!(filtered("INSERT 1;\n-- Dump completed").1.completed);
        assert!(!filtered("INSERT 1;\n").1.completed);
        assert!(!filtered("-- Dump completed\nINSERT 1;\n").1.completed);
        assert!(!filtered("").1.completed);
    }

    #[test]
    fn a_very_long_line_passes_in_a_few_kib() {
        let line = format!("INSERT INTO t VALUES ('{}');\n", "x".repeat(8 << 20));
        let mut out = Vec::new();
        let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy").unwrap();
        for chunk in line.as_bytes().chunks(64 << 10) {
            filter.write_all(chunk).unwrap();
            assert!(
                filter.line.capacity() <= 2 * LOOK,
                "{}",
                filter.line.capacity()
            );
        }
        let report = filter.finish().unwrap();
        assert!(!report.completed);
        assert_eq!(out, line.as_bytes());
    }

    fn refused(input: &str) -> bool {
        let mut filter = RestoreFilter::new(Vec::new(), "shop", "shop_copy").unwrap();
        filter
            .write_all(input.as_bytes())
            .and_then(|()| filter.finish().map(|_| ()))
            .is_err()
    }

    const PROC: &str = "CREATE DEFINER=`root`@`localhost` PROCEDURE `p`()";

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
                "DELIMITER ;;\n{PROC}\nBEGIN SELECT {body}; END ;;\n{SWITCH} ;;\n{PROC}\nBEGIN SELECT 2; END ;;\n{SWITCH} ;;\nDELIMITER ;\n-- Dump completed\n"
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
            "{head}{PROC} BEGIN SELECT 'a\\'; END ;; {SWITCH} ;;\n/*!50003 SET sql_mode = @saved_sql_mode */ ;;\n{PROC} BEGIN SELECT 'a\\' ;; {SWITCH} ;;\n'; END ;;\nDELIMITER ;\n"
        );
        let (out, _) = filtered(&input);
        assert_eq!(
            out.matches("ALTER DATABASE `shop_copy`").count(),
            1,
            "{out}"
        );
        assert!(out.contains(&format!("'a\\' ;; {SWITCH} ;;\n'")), "{out}");

        assert!(refused(&format!(
            "DELIMITER ;;\n/*!50003 SET sql_mode = CONCAT('NO_', 'BACKSLASH_ESCAPES') */ ;;\n"
        )));
        assert!(refused(&format!(
            "DELIMITER ;;\n/*!50003 SET @@session.sql_mode = 'NO_BACKSLASH_ESCAPES' */ ;;\n"
        )));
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

    fn fixture() -> String {
        format!(
            "{MYSQL_HEAD}{}\nINSERT INTO `t` VALUES ({});\n{SWITCH} ;\nDELIMITER ;;\n{SWITCH} ;;\n{EVENT}\nDELIMITER ;\n-- Dump completed\n",
            "x".repeat(5000),
            "1,".repeat(3000)
        )
    }

    proptest! {
        #[test]
        fn chunking_does_not_change_the_output(sizes in proptest::collection::vec(1usize..70_000, 1..40)) {
            let input = fixture();
            let (whole, whole_report) = filtered(&input);
            let mut out = Vec::new();
            let mut filter = RestoreFilter::new(&mut out, "shop", "shop_copy").unwrap();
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
}
