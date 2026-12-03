//! The roles a restored database needs: the ones `globals.sql` creates that
//! the target cluster lacks, as roles that cannot log in and have no
//! password, no attributes and no memberships. A role that exists is never
//! touched.

use std::collections::HashSet;

use super::{PgLogin, QueryError, query, text_of};
use crate::db::clients::PgClients;
use crate::db::quote::pg_ident;
use crate::db::{Refused, refuse};

pub(crate) const MAX_ROLES: usize = 10_000;
pub(crate) const REPORTED_ROLES: usize = 64;
const MAX_IDENT_BYTES: usize = 63;
const ROLES_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// The end of the line that starts at `from`, as the index of its `\n` (or
/// the end of the text).
fn line_end(b: &[u8], from: usize) -> usize {
    b[from..]
        .iter()
        .position(|&c| c == b'\n')
        .map_or(b.len(), |n| from + n)
}

/// Where the statement that starts at `from` ends: just after its `;` outside
/// quotes and comments, or at the end of the text.
fn statement_end(b: &[u8], from: usize) -> usize {
    let mut i = from;
    while i < b.len() {
        match b[i] {
            b';' => return i + 1,
            b'-' if b.get(i + 1) == Some(&b'-') => i = line_end(b, i),
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = b[i + 2..]
                    .windows(2)
                    .position(|w| w == b"*/")
                    .map_or(b.len(), |n| i + 2 + n + 2);
            }
            b'"' => i = quoted_end(b, i, b'"', false),
            b'\'' => {
                let escapes = i > 0
                    && matches!(b[i - 1], b'e' | b'E')
                    && (i < 2 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
                i = quoted_end(b, i, b'\'', escapes);
            }
            _ => i += 1,
        }
    }
    b.len()
}

/// The index after the quote that closes the one at `open`; a doubled quote
/// does not close, and in an `E'…'` string a backslash takes the next byte.
fn quoted_end(b: &[u8], open: usize, quote: u8, escapes: bool) -> usize {
    let mut i = open + 1;
    while i < b.len() {
        match b[i] {
            b'\\' if escapes => i += 2,
            c if c == quote && b.get(i + 1) == Some(&quote) => i += 2,
            c if c == quote => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

/// The name in `CREATE ROLE {name}`, if the statement is exactly that.
fn created_role(statement: &str) -> Option<String> {
    let rest = statement.strip_prefix("CREATE ROLE ")?.trim();
    let name = if let Some(inner) = rest.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        let mut name = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                (chars.next()? == '"').then_some(())?;
            }
            name.push(c);
        }
        name
    } else {
        let mut bytes = rest.bytes();
        let first = bytes.next()?;
        ((first.is_ascii_lowercase() || first == b'_')
            && bytes
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'$')))
        .then_some(())?;
        rest.to_string()
    };
    (!name.is_empty() && name.len() <= MAX_IDENT_BYTES && !name.contains('\0')).then_some(name)
}

/// The roles `CREATE ROLE` statements of a `pg_dumpall --globals-only` text
/// name, without the `pg_*` roles and without repeats. Anything else in the
/// text, a name inside a comment or a string included, is not a role.
pub(crate) fn parse_globals_roles(text: &str) -> Result<Vec<String>, Refused> {
    let b = text.as_bytes();
    let (mut roles, mut seen) = (Vec::new(), HashSet::new());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            c if c.is_ascii_whitespace() => i += 1,
            b'-' if b.get(i + 1) == Some(&b'-') => i = line_end(b, i),
            b'\\' => i = line_end(b, i),
            _ => {
                let end = statement_end(b, i);
                let statement = text[i..end].strip_suffix(';');
                i = end;
                let Some(name) = statement.and_then(created_role) else {
                    continue;
                };
                if name.starts_with("pg_") || !seen.insert(name.clone()) {
                    continue;
                }
                if roles.len() == MAX_ROLES {
                    return Err(refuse(
                        "restore_failed",
                        &format!("The globals of the snapshot create more than {MAX_ROLES} roles."),
                    ));
                }
                roles.push(name);
            }
        }
    }
    Ok(roles)
}

fn failed(e: QueryError, what: &str) -> Refused {
    match e {
        QueryError::Failed(why) => refuse("db_restore_failed", &format!("{what}: {why}")),
        other => other.refused(what),
    }
}

pub(crate) async fn role_exists(
    login: &PgLogin,
    clients: &PgClients,
    name: &str,
) -> Result<bool, Refused> {
    let sql = format!(
        "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {};\n",
        crate::db::quote::pg_text(name)
    );
    let found = query(login, clients, "postgres", &sql, super::QUERY_TIMEOUT)
        .await
        .map_err(|e| failed(e, "cannot look for the owner role"))?;
    Ok(!found.is_empty())
}

/// Creates the roles of `roles` the cluster does not have, as `NOLOGIN`, in
/// one transaction. Returns the first of them and how many.
pub(crate) async fn ensure_roles(
    login: &PgLogin,
    clients: &PgClients,
    roles: &[String],
) -> Result<(Vec<String>, u32), Refused> {
    if roles.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let present = query(
        login,
        clients,
        "postgres",
        "SELECT rolname FROM pg_catalog.pg_roles;\n",
        ROLES_TIMEOUT,
    )
    .await
    .map_err(|e| failed(e, "cannot list the roles of the server"))?;
    let present: HashSet<&str> = present.iter().filter_map(|f| text_of(f)).collect();
    let missing: Vec<&String> = roles
        .iter()
        .filter(|r| !present.contains(r.as_str()))
        .collect();
    if missing.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut script = String::from("BEGIN;\n");
    for role in &missing {
        let ident = pg_ident(role).map_err(|e| refuse("restore_failed", &e.to_string()))?;
        script.push_str(&format!("CREATE ROLE {ident} NOLOGIN;\n"));
    }
    script.push_str("COMMIT;\n");
    query(login, clients, "postgres", &script, ROLES_TIMEOUT)
        .await
        .map_err(|e| failed(e, "the roles of the snapshot could not be created"))?;
    let total = u32::try_from(missing.len()).unwrap_or(u32::MAX);
    let first = missing.into_iter().take(REPORTED_ROLES).cloned().collect();
    Ok((first, total))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    fn fmt_id(name: &str) -> String {
        let bare = name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
        if bare {
            name.to_string()
        } else {
            format!("\"{}\"", name.replace('"', "\"\""))
        }
    }

    fn globals(names: &[String], key: &str) -> String {
        let mut text = format!(
            "--\n-- PostgreSQL database cluster dump\n--\n\n\\restrict {key}\n\nSET default_transaction_read_only = off;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\n--\n-- Roles\n--\n\n"
        );
        for name in names {
            let id = fmt_id(name);
            text.push_str(&format!("CREATE ROLE {id};\n"));
            text.push_str(&format!(
                "ALTER ROLE {id} WITH NOSUPERUSER INHERIT NOCREATEROLE NOCREATEDB LOGIN NOREPLICATION NOBYPASSRLS PASSWORD 'SCRAM-SHA-256$4096:abc=$def=:ghi=';\n"
            ));
            text.push_str(&format!("COMMENT ON ROLE {id} IS 'CREATE ROLE evil;';\n"));
            text.push_str(&format!(
                "GRANT pg_read_all_data TO {id} GRANTED BY postgres;\n"
            ));
        }
        text.push_str(&format!(
            "\n\\unrestrict {key}\n\n-- PostgreSQL database cluster dump complete\n"
        ));
        text
    }

    fn name_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            prop_oneof![
                Just('a'),
                Just('_'),
                Just('Z'),
                Just('0'),
                Just(' '),
                Just('"'),
                Just('\''),
                Just(';'),
                Just('\n'),
                Just('\\'),
                Just('-'),
                Just('я'),
                Just('日'),
                Just('$'),
            ],
            1..12,
        )
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .prop_filter("not a pg_ role", |n| !n.starts_with("pg_"))
    }

    proptest! {
        #[test]
        fn the_parser_finds_exactly_the_created_roles(
            names in proptest::collection::vec(name_strategy(), 0..8),
            key in "[A-Za-z0-9]{8,32}",
        ) {
            let text = globals(&names, &key);
            let found: BTreeSet<String> = parse_globals_roles(&text).unwrap().into_iter().collect();
            let wanted: BTreeSet<String> = names.into_iter().collect();
            prop_assert_eq!(found, wanted);
        }

        #[test]
        fn any_text_parses_without_a_panic(text in "\\PC{0,400}") {
            let _ = parse_globals_roles(&text);
        }
    }

    #[test]
    fn a_name_that_holds_a_statement_is_one_role() {
        let name = "x\"; CREATE ROLE evil;\nCREATE ROLE \"worse".to_string();
        let text = globals(std::slice::from_ref(&name), "k");
        assert_eq!(parse_globals_roles(&text).unwrap(), vec![name]);
    }

    #[test]
    fn built_in_roles_and_repeats_are_left_out() {
        let text =
            "CREATE ROLE pg_monitor;\nCREATE ROLE a;\nCREATE ROLE a;\nCREATE ROLE \"pg_x\";\n";
        assert_eq!(parse_globals_roles(text).unwrap(), vec!["a".to_string()]);
    }

    #[test]
    fn other_statements_do_not_create_roles() {
        let text = "ALTER ROLE a WITH LOGIN;\nCREATE ROLE a LOGIN SUPERUSER;\nCREATE ROLE b WITH LOGIN;\n-- CREATE ROLE c;\n/* CREATE ROLE d; */\nCREATE DATABASE e;\nCOMMENT ON ROLE a IS E'it\\'s; CREATE ROLE f;';\n";
        assert!(parse_globals_roles(text).unwrap().is_empty());
    }

    #[test]
    fn too_many_roles_are_refused() {
        let names: Vec<String> = (0..=MAX_ROLES).map(|n| format!("r{n}")).collect();
        let text: String = names
            .iter()
            .map(|n| format!("CREATE ROLE {n};\n"))
            .collect();
        let refused = parse_globals_roles(&text).unwrap_err();
        assert_eq!(refused.error_code, "restore_failed");
        assert_eq!(
            parse_globals_roles(&text[..text.rfind("CREATE").unwrap()])
                .unwrap()
                .len(),
            MAX_ROLES
        );
    }
}
