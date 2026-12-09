//! The only ways a name from a job or a catalog reaches SQL or libpq.

use std::ffi::OsString;
use std::path::Path;

use data_encoding::HEXLOWER;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct NameError(&'static str);

const PG_IDENT_MAX_BYTES: usize = 63;
const MYSQL_IDENT_MAX_CHARS: usize = 64;

fn plain(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError("the name is empty"));
    }
    if name.contains('\0') {
        return Err(NameError("the name holds a NUL byte"));
    }
    Ok(())
}

pub(crate) fn pg_ident(name: &str) -> Result<String, NameError> {
    plain(name)?;
    if name.len() > PG_IDENT_MAX_BYTES {
        return Err(NameError("the name is longer than 63 bytes"));
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

pub(crate) fn pg_text(text: &str) -> String {
    format!(
        "pg_catalog.convert_from(pg_catalog.decode('{}', 'hex'), 'UTF8')",
        HEXLOWER.encode(text.as_bytes())
    )
}

/// Only for scripts that start with `SET standard_conforming_strings = on;`:
/// then a backslash inside the literal is a backslash.
pub(crate) fn pg_literal(text: &str) -> Result<String, NameError> {
    if text.contains('\0') {
        return Err(NameError("the text holds a NUL byte"));
    }
    Ok(format!("'{}'", text.replace('\'', "''")))
}

fn conninfo_value(value: &str) -> Result<String, NameError> {
    plain(value)?;
    Ok(format!(
        "'{}'",
        value.replace('\\', "\\\\").replace('\'', "\\'")
    ))
}

pub(crate) fn pg_conninfo(
    dir: &Path,
    port: u16,
    user: &str,
    dbname: &str,
) -> Result<OsString, NameError> {
    let dir = dir
        .to_str()
        .ok_or(NameError("the socket directory is not UTF-8"))?;
    Ok(OsString::from(format!(
        "host={} port={port} user={} dbname={}",
        conninfo_value(dir)?,
        conninfo_value(user)?,
        conninfo_value(dbname)?
    )))
}

pub(crate) fn mysql_ident(name: &str) -> Result<String, NameError> {
    plain(name)?;
    if name.chars().count() > MYSQL_IDENT_MAX_CHARS {
        return Err(NameError("the name is longer than 64 characters"));
    }
    if name.ends_with(' ') {
        return Err(NameError("the name ends with a space"));
    }
    Ok(format!("`{}`", name.replace('`', "``")))
}

/// A schema name for the `ON` clause of a `GRANT`, where `_` and `%` are
/// patterns unless escaped; `wildcards` is false only where the server reads
/// the name literally (`partial_revokes=ON`).
pub(crate) fn mysql_grant_db(name: &str, wildcards: bool) -> Result<String, NameError> {
    let ident = mysql_ident(name)?;
    if !wildcards {
        return Ok(ident);
    }
    let inner = &ident[1..ident.len() - 1];
    let mut out = String::with_capacity(ident.len() + 4);
    out.push('`');
    for c in inner.chars() {
        if matches!(c, '\\' | '_' | '%') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('`');
    Ok(out)
}

pub(crate) fn mysql_text(text: &str) -> String {
    format!(
        "CONVERT(X'{}' USING utf8mb4)",
        HEXLOWER.encode(text.as_bytes())
    )
}

pub(crate) fn mysql_account(user: &str, host: &str) -> Result<String, NameError> {
    Ok(format!("{}@{}", mysql_ident(user)?, mysql_ident(host)?))
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt;

    use proptest::prelude::*;

    use super::*;

    /// The reference reader: remove the outer quotes, a doubled quote is one.
    fn unquote(text: &str, quote: char) -> Option<String> {
        let inner = text.strip_prefix(quote)?.strip_suffix(quote)?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == quote && chars.next() != Some(quote) {
                return None;
            }
            out.push(c);
        }
        Some(out)
    }

    /// The reference reader of a libpq connection string: `key=value` pairs,
    /// a value either bare or in single quotes where a backslash escapes.
    fn conninfo(text: &str) -> Option<Vec<(String, String)>> {
        let mut pairs = Vec::new();
        let mut chars = text.chars().peekable();
        loop {
            while chars.next_if(|c| c.is_whitespace()).is_some() {}
            chars.peek()?;
            let mut key = String::new();
            while let Some(c) = chars.next_if(|c| *c != '=' && !c.is_whitespace()) {
                key.push(c);
            }
            if chars.next()? != '=' {
                return None;
            }
            let mut value = String::new();
            if chars.next_if_eq(&'\'').is_some() {
                loop {
                    match chars.next()? {
                        '\\' => value.push(chars.next()?),
                        '\'' => break,
                        c => value.push(c),
                    }
                }
            } else {
                while let Some(c) = chars.next_if(|c| !c.is_whitespace()) {
                    value.push(c);
                }
            }
            pairs.push((key, value));
            if chars.peek().is_none() {
                return Some(pairs);
            }
        }
    }

    fn name() -> impl Strategy<Value = String> {
        prop_oneof!["[^\\x00]{1,12}", "['\\\\ =a\"`\u{e9}]{1,12}"]
    }

    #[test]
    fn identifier_limits() {
        assert!(pg_ident("").is_err());
        assert!(pg_ident("a\0b").is_err());
        assert!(pg_ident(&"a".repeat(63)).is_ok());
        assert!(pg_ident(&"a".repeat(64)).is_err());
        assert!(pg_ident(&"\u{e9}".repeat(32)).is_err());
        assert!(mysql_ident("").is_err());
        assert!(mysql_ident("a\0b").is_err());
        assert!(mysql_ident("a ").is_err());
        assert!(mysql_ident(&"a".repeat(64)).is_ok());
        assert!(mysql_ident(&"a".repeat(65)).is_err());
        assert!(mysql_ident(&"\u{e9}".repeat(64)).is_ok());
        assert!(pg_literal("a\0").is_err());
        assert_eq!(
            mysql_account("backup", "local`host").unwrap(),
            "`backup`@`local``host`"
        );
        assert!(pg_conninfo(Path::new("/s"), 5432, "u", "").is_err());
        assert!(pg_conninfo(Path::new("/s"), 5432, "u", "a\0").is_err());
        let not_utf8 = Path::new(std::ffi::OsStr::from_bytes(b"/s\xff"));
        assert!(pg_conninfo(not_utf8, 5432, "u", "d").is_err());
    }

    #[test]
    fn grant_db_escapes_wildcards() {
        assert_eq!(
            mysql_grant_db("a_b%c\\d`e", true).unwrap(),
            "`a\\_b\\%c\\\\d``e`"
        );
        assert_eq!(
            mysql_grant_db("a_b%c\\d`e", false).unwrap(),
            "`a_b%c\\d``e`"
        );
        assert!(mysql_grant_db("", true).is_err());
        assert!(mysql_grant_db(&"a".repeat(65), true).is_err());
        assert!(mysql_grant_db("a ", false).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn pg_ident_round_trips(text in name()) {
            let quoted = pg_ident(&text).unwrap();
            prop_assert_eq!(unquote(&quoted, '"'), Some(text));
        }

        #[test]
        fn mysql_ident_round_trips(text in name()) {
            match mysql_ident(&text) {
                Ok(quoted) => prop_assert_eq!(unquote(&quoted, '`'), Some(text)),
                Err(_) => prop_assert!(text.ends_with(' ')),
            }
        }

        #[test]
        fn hex_texts_decode_to_the_input(text in any::<String>()) {
            let pg = pg_text(&text);
            let hex = pg
                .strip_prefix("pg_catalog.convert_from(pg_catalog.decode('")
                .and_then(|r| r.strip_suffix("', 'hex'), 'UTF8')"))
                .unwrap();
            prop_assert_eq!(HEXLOWER.decode(hex.as_bytes()).unwrap(), text.as_bytes());
            let my = mysql_text(&text);
            let hex = my
                .strip_prefix("CONVERT(X'")
                .and_then(|r| r.strip_suffix("' USING utf8mb4)"))
                .unwrap();
            prop_assert_eq!(HEXLOWER.decode(hex.as_bytes()).unwrap(), text.as_bytes());
        }

        #[test]
        fn pg_literal_round_trips(text in "[^\\x00]{0,20}") {
            let quoted = pg_literal(&text).unwrap();
            prop_assert_eq!(unquote(&quoted, '\''), Some(text));
        }

        #[test]
        fn pg_conninfo_round_trips(dir in name(), port in 1u16.., user in name(), dbname in name()) {
            let text = pg_conninfo(Path::new(&format!("/{dir}")), port, &user, &dbname).unwrap();
            let text = text.into_string().unwrap();
            prop_assert_eq!(
                conninfo(&text),
                Some(vec![
                    ("host".to_string(), format!("/{dir}")),
                    ("port".to_string(), port.to_string()),
                    ("user".to_string(), user),
                    ("dbname".to_string(), dbname),
                ])
            );
        }
    }
}
