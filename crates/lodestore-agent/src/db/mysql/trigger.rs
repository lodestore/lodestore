//! The header of `CREATE TRIGGER`: the schema a trigger and its table are
//! named in, and the order clause. A trigger that names its schema keeps the
//! name in its definition, so a definition that moves to another schema has
//! to change the name or it lands on the table it was copied from.
//!
//! The header is read the way the server reads it: words and names with
//! whitespace, comments and quotes between them. The wrapper that the dump
//! clients print (`/*!50003 CREATE*/ /*!50017 DEFINER=...*/ /*!50003 TRIGGER`)
//! is skipped like a comment. Everything after the header is the body, which is
//! never read and never changed.

use std::ops::Range;

use crate::db::quote::mysql_ident;

/// Why a header could not be read.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// The text ends where more could still come.
    Short,
    Bad(&'static str),
}

type Res<T> = Result<T, Stop>;

/// Where a name is in the text and what it says.
type Name = (Range<usize>, Vec<u8>);

struct Parsed {
    /// The qualifiers of the name of the trigger and of its table, with what
    /// they say.
    qualifiers: Vec<Name>,
    /// From the end of `FOR EACH ROW` to the end of the name that
    /// `FOLLOWS`/`PRECEDES` gives.
    order: Option<Range<usize>>,
    /// The name of the trigger without its schema.
    name: Vec<u8>,
    end: usize,
}

struct Scanner<'a> {
    s: &'a [u8],
    at: usize,
    /// Inside the `/*!NNNNN` of the dump, which `*/` closes.
    exec: bool,
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

impl<'a> Scanner<'a> {
    fn new(s: &'a [u8]) -> Self {
        Scanner {
            s,
            at: 0,
            exec: false,
        }
    }

    fn rest(&self) -> &'a [u8] {
        &self.s[self.at..]
    }

    /// Whitespace, comments and the markers of the dump.
    fn skip(&mut self) -> Res<()> {
        loop {
            let rest = self.rest();
            let Some(&c) = rest.first() else {
                return Ok(());
            };
            if is_space(c) {
                self.at += 1;
            } else if self.exec && rest.starts_with(b"*/") {
                self.exec = false;
                self.at += 2;
            } else if rest.starts_with(b"/*") {
                self.block(rest)?;
            } else if c == b'#' || rest.starts_with(b"--") {
                if c == b'-' {
                    match rest.get(2) {
                        None => return Err(Stop::Short),
                        Some(&b) if !is_space(b) && b >= b' ' => break,
                        Some(_) => {}
                    }
                }
                let end = rest.iter().position(|&b| b == b'\n').ok_or(Stop::Short)?;
                self.at += end + 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// `/* ... */`, or the `/*!NNNNN` and `/*M!NNNNNN` that open code.
    fn block(&mut self, rest: &[u8]) -> Res<()> {
        let lead = if rest.starts_with(b"/*!") {
            3
        } else if rest.starts_with(b"/*M!") {
            4
        } else if (rest.len() < 3 && b"/*!".starts_with(rest))
            || (rest.len() < 4 && b"/*M!".starts_with(rest))
        {
            return Err(Stop::Short);
        } else {
            0
        };
        if lead == 0 {
            if self.exec {
                return Err(Stop::Bad("a comment inside an executable comment"));
            }
            let end = rest[2..]
                .windows(2)
                .position(|w| w == b"*/")
                .ok_or(Stop::Short)?;
            self.at += end + 4;
            return Ok(());
        }
        if self.exec {
            return Err(Stop::Bad("an executable comment inside one"));
        }
        let digits = rest[lead..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        match rest.get(lead + digits) {
            None => return Err(Stop::Short),
            Some(b' ') if (5..=6).contains(&digits) => {}
            Some(_) => return Err(Stop::Bad("an executable comment of a form not known")),
        }
        self.exec = true;
        self.at += lead + digits;
        Ok(())
    }

    /// The run of word characters at the next token, not consumed.
    fn peek_word(&mut self) -> Res<Range<usize>> {
        self.skip()?;
        let n = self.rest().iter().take_while(|&&b| is_word(b)).count();
        if self.at + n >= self.s.len() {
            return Err(Stop::Short);
        }
        Ok(self.at..self.at + n)
    }

    /// Consumes `keyword` if it is the next word.
    fn try_kw(&mut self, keyword: &str) -> Res<bool> {
        let (at, exec) = (self.at, self.exec);
        let word = self.peek_word()?;
        if self.s[word.clone()].eq_ignore_ascii_case(keyword.as_bytes()) {
            self.at = word.end;
            Ok(true)
        } else {
            (self.at, self.exec) = (at, exec);
            Ok(false)
        }
    }

    fn kw(&mut self, keyword: &'static str) -> Res<()> {
        if self.try_kw(keyword)? {
            Ok(())
        } else {
            Err(Stop::Bad(keyword))
        }
    }

    fn one_of(&mut self, keywords: &[&'static str]) -> Res<()> {
        for keyword in keywords {
            if self.try_kw(keyword)? {
                return Ok(());
            }
        }
        Err(Stop::Bad("the time or the event of a trigger"))
    }

    fn byte(&mut self, b: u8) -> Res<bool> {
        let (at, exec) = (self.at, self.exec);
        self.skip()?;
        match self.rest().first() {
            None => Err(Stop::Short),
            Some(&c) if c == b => {
                self.at += 1;
                Ok(true)
            }
            Some(_) => {
                (self.at, self.exec) = (at, exec);
                Ok(false)
            }
        }
    }

    /// A name in backticks or a bare one: where it is and what it says.
    fn ident(&mut self) -> Res<Name> {
        self.skip()?;
        let start = self.at;
        let rest = self.rest();
        match rest.first() {
            None => Err(Stop::Short),
            Some(b'`') => {
                let mut name = Vec::new();
                let mut i = 1;
                loop {
                    match rest.get(i) {
                        None => return Err(Stop::Short),
                        Some(b'`') if rest.get(i + 1) == Some(&b'`') => {
                            name.push(b'`');
                            i += 2;
                        }
                        Some(b'`') => break,
                        Some(&b) => {
                            name.push(b);
                            i += 1;
                        }
                    }
                }
                self.at += i + 1;
                Ok((start..self.at, name))
            }
            Some(&b) if is_word(b) => {
                let n = rest.iter().take_while(|&&b| is_word(b)).count();
                if n == rest.len() {
                    return Err(Stop::Short);
                }
                self.at += n;
                Ok((start..self.at, rest[..n].to_vec()))
            }
            Some(_) => Err(Stop::Bad("a name was expected")),
        }
    }

    /// `name` or `qualifier.name`: the qualifier and the name.
    fn name(&mut self) -> Res<(Option<Name>, Vec<u8>)> {
        let first = self.ident()?;
        if self.byte(b'.')? {
            let (_, name) = self.ident()?;
            Ok((Some(first), name))
        } else {
            Ok((None, first.1))
        }
    }

    /// `` `user`@`host` ``, a role, `CURRENT_USER`: with no space around `@`.
    fn account(&mut self) -> Res<()> {
        let part = |s: &mut Self, host: bool| -> Res<()> {
            s.skip()?;
            match s.rest().first() {
                None => Err(Stop::Short),
                Some(&q @ (b'\'' | b'"' | b'`')) => {
                    let mut i = 1;
                    loop {
                        match s.rest().get(i) {
                            None => return Err(Stop::Short),
                            Some(&b) if b == q && s.rest().get(i + 1) == Some(&q) => i += 2,
                            Some(&b) if b == q => break,
                            Some(b'\\') if q != b'`' => i += 2,
                            Some(_) => i += 1,
                        }
                    }
                    s.at += i + 1;
                    Ok(())
                }
                Some(_) => {
                    let n = s
                        .rest()
                        .iter()
                        .take_while(|&&b| is_word(b) || (host && matches!(b, b'.' | b'%' | b'-')))
                        .count();
                    if n == 0 {
                        return Err(Stop::Bad("a definer was expected"));
                    }
                    if n == s.rest().len() {
                        return Err(Stop::Short);
                    }
                    s.at += n;
                    Ok(())
                }
            }
        };
        self.skip()?;
        let from = self.at;
        part(self, false)?;
        match self.rest().first() {
            None => return Err(Stop::Short),
            Some(b'@') => {
                self.at += 1;
                return part(self, true);
            }
            Some(_) => {}
        }
        if self.s[from..self.at].eq_ignore_ascii_case(b"current_user")
            && self.byte(b'(')?
            && !self.byte(b')')?
        {
            return Err(Stop::Bad("a definer was expected"));
        }
        Ok(())
    }

    /// Up to and including the `TRIGGER` keyword.
    fn up_to_trigger(&mut self) -> Res<()> {
        self.kw("CREATE")?;
        if self.try_kw("OR")? {
            self.kw("REPLACE")?;
        }
        if self.try_kw("DEFINER")? {
            if !self.byte(b'=')? {
                return Err(Stop::Bad("DEFINER ="));
            }
            self.account()?;
        }
        self.kw("TRIGGER")
    }

    fn header(&mut self) -> Res<Parsed> {
        self.up_to_trigger()?;
        if self.try_kw("IF")? {
            self.kw("NOT")?;
            self.kw("EXISTS")?;
        }
        let (qualifier, name) = self.name()?;
        let mut qualifiers: Vec<_> = qualifier.into_iter().collect();
        self.one_of(&["BEFORE", "AFTER"])?;
        self.one_of(&["INSERT", "UPDATE", "DELETE"])?;
        self.kw("ON")?;
        qualifiers.extend(self.name()?.0);
        self.kw("FOR")?;
        self.kw("EACH")?;
        self.kw("ROW")?;
        let row_end = self.at;
        let mut order = None;
        if self.try_kw("FOLLOWS")? || self.try_kw("PRECEDES")? {
            self.ident()?;
            order = Some(row_end..self.at);
        }
        Ok(Parsed {
            qualifiers,
            order,
            name,
            end: self.at,
        })
    }
}

fn explain(stop: Stop) -> String {
    match stop {
        Stop::Short => "the header of a trigger ends where it cannot".to_string(),
        Stop::Bad(what) => {
            format!("the header of a trigger is in a form the agent does not read ({what})")
        }
    }
}

/// Whether `stmt` starts as `CREATE ... TRIGGER`, however far it is read.
pub(super) fn is_trigger(stmt: &[u8]) -> bool {
    Scanner::new(stmt).up_to_trigger().is_ok()
}

/// Where the header of the trigger in `stmt` ends: after `FOR EACH ROW` and
/// the order clause. `None` while the text is too short or when it is not a
/// header the agent reads.
pub(super) fn header_end(stmt: &[u8]) -> Option<usize> {
    Scanner::new(stmt).header().ok().map(|h| h.end)
}

/// The name of the trigger in `stmt`, without a schema.
pub(super) fn name_of(stmt: &[u8]) -> Option<String> {
    let header = Scanner::new(stmt).header().ok()?;
    Some(String::from_utf8_lossy(&header.name).into_owned())
}

/// `stmt` for the schema `to` when it was read in `from`: a qualifier that
/// says `from` says `to` after it, no qualifier stays none, any other
/// qualifier is an error. `drop_order` removes `FOLLOWS`/`PRECEDES` and the
/// name after it. The body is returned byte for byte.
pub(super) fn requalify(
    stmt: &[u8],
    from: &str,
    to: &str,
    drop_order: bool,
) -> Result<Vec<u8>, String> {
    let header = Scanner::new(stmt).header().map_err(explain)?;
    let target = mysql_ident(to).map_err(|e| e.to_string())?;
    let mut edits: Vec<(Range<usize>, &[u8])> = Vec::new();
    for (span, name) in &header.qualifiers {
        if name != from.as_bytes() {
            return Err(format!(
                "a trigger names the schema {} and not {}",
                String::from_utf8_lossy(name),
                from
            ));
        }
        if from != to {
            edits.push((span.clone(), target.as_bytes()));
        }
    }
    if let Some(order) = header.order.filter(|_| drop_order) {
        edits.push((order, b""));
    }
    edits.sort_by_key(|(range, _)| range.start);
    let mut out = Vec::with_capacity(stmt.len() + target.len());
    let mut at = 0;
    for (range, text) in edits {
        out.extend_from_slice(&stmt[at..range.start]);
        out.extend_from_slice(text);
        at = range.end;
    }
    out.extend_from_slice(&stmt[at..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn text(stmt: &[u8]) -> String {
        String::from_utf8(stmt.to_vec()).unwrap()
    }

    fn go(stmt: &str, drop: bool) -> Result<String, String> {
        requalify(stmt.as_bytes(), "shop", "shop_copy", drop).map(|o| text(&o))
    }

    #[test]
    fn requalify_changes_only_the_qualifiers() {
        let body = "BEGIN INSERT INTO shop.log VALUES (1); END";
        for (given, wanted) in [
            (
                "CREATE TRIGGER shop.t_ai AFTER INSERT ON shop.t FOR EACH ROW",
                "CREATE TRIGGER `shop_copy`.t_ai AFTER INSERT ON `shop_copy`.t FOR EACH ROW",
            ),
            (
                "CREATE DEFINER=`root`@`localhost` TRIGGER `shop`.`t_ai` AFTER INSERT ON `shop`.`t` FOR EACH ROW",
                "CREATE DEFINER=`root`@`localhost` TRIGGER `shop_copy`.`t_ai` AFTER INSERT ON `shop_copy`.`t` FOR EACH ROW",
            ),
            (
                "CREATE\nTRIGGER\n`shop` . /* x */ `t_ai`\n-- c\nBEFORE\tUPDATE ON\n# c\n`shop`/**/.`t` FOR\nEACH ROW",
                "CREATE\nTRIGGER\n`shop_copy` . /* x */ `t_ai`\n-- c\nBEFORE\tUPDATE ON\n# c\n`shop_copy`/**/.`t` FOR\nEACH ROW",
            ),
            (
                "/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `shop`.`t_ai` AFTER DELETE ON `shop`.`t` FOR EACH ROW",
                "/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `shop_copy`.`t_ai` AFTER DELETE ON `shop_copy`.`t` FOR EACH ROW",
            ),
            (
                "create trigger if not exists t_ai after insert on t for each row",
                "create trigger if not exists t_ai after insert on t for each row",
            ),
            (
                "CREATE TRIGGER t_ai AFTER INSERT ON shop.t FOR EACH ROW",
                "CREATE TRIGGER t_ai AFTER INSERT ON `shop_copy`.t FOR EACH ROW",
            ),
        ] {
            assert_eq!(
                go(&format!("{given} {body}"), false).as_deref(),
                Ok(format!("{wanted} {body}").as_str()),
                "{given}"
            );
        }
        assert!(
            go(
                "CREATE TRIGGER other.t_ai AFTER INSERT ON shop.t FOR EACH ROW SET @a = 1",
                false
            )
            .is_err()
        );
        assert!(
            go(
                "CREATE TRIGGER t_ai AFTER INSERT ON `Shop`.t FOR EACH ROW SET @a = 1",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn the_order_clause_goes_and_nothing_else() {
        for (given, dropped) in [
            (
                "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW FOLLOWS t1 SET @a = 1",
                "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW SET @a = 1",
            ),
            (
                "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW\n  PRECEDES `t 3`\nBEGIN SET @a = 1; END",
                "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW\nBEGIN SET @a = 1; END",
            ),
        ] {
            assert_eq!(go(given, false).as_deref(), Ok(given));
            assert_eq!(go(given, true).as_deref(), Ok(dropped));
        }
        let shown = "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW FOLLOWS t1 SET @a = 1";
        assert_eq!(
            header_end(shown.as_bytes()),
            Some(shown.find(" SET").unwrap())
        );
    }

    #[test]
    fn a_header_that_is_not_read_is_an_error() {
        for odd in [
            "CREATE TRIGGER",
            "CREATE TRIGGER t_ai AFTER INSERT ON t FOR EACH",
            "CREATE TRIGGER t_ai SOMETIMES INSERT ON t FOR EACH ROW SET @a = 1",
            "CREATE TRIGGER \"shop\".t AFTER INSERT ON t FOR EACH ROW SET @a = 1",
            "CREATE TRIGGER t AFTER INSERT ON t /* open FOR EACH ROW SET @a = 1",
            "CREATE VIEW v AS SELECT 1",
            "/*!50003 CREATE*/ /*!50003 /*!50003 TRIGGER t AFTER INSERT ON t FOR EACH ROW SET @a = 1",
        ] {
            assert!(go(odd, false).is_err(), "{odd}");
            assert_eq!(header_end(odd.as_bytes()), None, "{odd}");
        }
        assert!(is_trigger(b"CREATE DEFINER=`role` TRIGGER x"));
        assert!(is_trigger(b"CREATE DEFINER=CURRENT_USER() TRIGGER x"));
        assert!(!is_trigger(b"CREATE PROCEDURE p() SELECT 1"));
    }

    fn pad() -> impl Strategy<Value = &'static str> {
        prop_oneof![
            Just(" "),
            Just("\n"),
            Just("  /* c */ "),
            Just(" -- c\n"),
            Just("\t#x\n"),
            Just(" /* a */ /* b */ "),
        ]
    }

    fn word(w: &'static str) -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<bool>(), w.len()).prop_map(move |flips| {
            w.chars()
                .zip(flips)
                .map(|(c, up)| {
                    if up {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    }
                })
                .collect()
        })
    }

    /// A qualifier, or none: the schema of the source in a form, or another.
    fn qualifier() -> impl Strategy<Value = (Option<String>, bool)> {
        prop_oneof![
            Just((None, true)),
            Just((Some("shop".to_string()), true)),
            Just((Some("`shop`".to_string()), true)),
            Just((Some("other".to_string()), false)),
            Just((Some("`sh``op`".to_string()), false)),
        ]
    }

    fn name(base: &'static str, q: &(Option<String>, bool), dot: &'static str) -> String {
        match &q.0 {
            None => format!("`{base}`"),
            Some(schema) => format!("{schema}{dot}`{base}`"),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn requalified_headers_name_only_the_target(
            pads in proptest::collection::vec(pad(), 12),
            words in (word("create"), word("trigger"), word("before"), word("insert"), word("on")),
            tail in (word("for"), word("each"), word("row")),
            quals in (qualifier(), qualifier()),
            definer in any::<bool>(),
            wrapped in any::<bool>(),
            order in prop_oneof![Just(None), Just(Some("follows")), Just(Some("precedes"))],
            drop in any::<bool>(),
            body in "[A-Za-z0-9 .;`']{0,40}",
        ) {
            // Code in an executable comment has no comments of its own.
            let p = |i: usize| {
                if wrapped && pads[i].contains(['/', '-', '#']) {
                    " "
                } else {
                    pads[i]
                }
            };
            let definer_text = if definer { "DEFINER=`u`@`h` " } else { "" };
            let head = if wrapped {
                format!(
                    "/*!50003 {}*/ /*!50017 {definer_text}*/ /*!50003 {}",
                    words.0, words.1
                )
            } else {
                format!("{}{}{definer_text}{}", words.0, p(0), words.1)
            };
            let order_text = order
                .map(|o| format!("{}{o}{}other", p(9), p(10)))
                .unwrap_or_default();
            let header = [
                head,
                p(1).to_string(),
                name("t_ai", &quals.0, "."),
                p(2).to_string(),
                words.2.clone(),
                p(3).to_string(),
                words.3.clone(),
                p(4).to_string(),
                words.4.clone(),
                p(5).to_string(),
                name("t", &quals.1, " . "),
                p(6).to_string(),
                tail.0.clone(),
                p(7).to_string(),
                tail.1.clone(),
                p(8).to_string(),
                tail.2.clone(),
                order_text,
            ]
            .concat();
            let stmt = format!("{header} SET @a = {body}");
            match requalify(stmt.as_bytes(), "shop", "shop_copy", drop) {
                Ok(out) => {
                    prop_assert!(quals.0.1 && quals.1.1, "{stmt}");
                    let again = Scanner::new(&out).header().expect("the result is a header");
                    for (_, name) in &again.qualifiers {
                        prop_assert_eq!(name.as_slice(), b"shop_copy".as_slice(), "{}", stmt);
                    }
                    let end = Scanner::new(stmt.as_bytes()).header().unwrap().end;
                    prop_assert_eq!(&out[again.end..], &stmt.as_bytes()[end..]);
                    if drop {
                        prop_assert!(again.order.is_none());
                    }
                }
                Err(_) => prop_assert!(!(quals.0.1 && quals.1.1), "{stmt}"),
            }
        }
    }
}
