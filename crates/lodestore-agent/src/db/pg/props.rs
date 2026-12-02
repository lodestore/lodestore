//! What a PostgreSQL database has apart from its contents: its owner, the
//! rights of PUBLIC and the properties a restore under another name cannot
//! carry over. A new database is created closed and opened only as far as
//! the source was.

use lodestore_format::db::{DbExtra, DbMeta};

use super::{PgLogin, QUERY_TIMEOUT, QueryError, query, text_of};
use crate::db::clients::PgClients;
use crate::db::quote::{NameError, pg_ident, pg_literal, pg_text};
use crate::db::{Refused, refuse};

pub(crate) struct SourceProps {
    pub owner: String,
    /// `none`, or a subset of `CTc` in that order.
    pub public_privs: String,
    pub db_extra: Vec<DbExtra>,
}

/// The privileges of PUBLIC as the layout writes them: `C` CREATE, `T`
/// TEMPORARY, `c` CONNECT.
fn public_privs(list: &str) -> String {
    let has = |name: &str| list.split(',').any(|p| p == name);
    let privs: String = [("CREATE", 'C'), ("TEMPORARY", 'T'), ("CONNECT", 'c')]
        .into_iter()
        .filter(|(name, _)| has(name))
        .map(|(_, letter)| letter)
        .collect();
    if privs.is_empty() {
        "none".to_string()
    } else {
        privs
    }
}

/// Owner, PUBLIC rights and the extras of one database, by one query. An ACL
/// entry for any role but the owner and PUBLIC, or an owner that has lost a
/// right, counts as `acl`.
pub(crate) async fn read_source_props(
    login: &PgLogin,
    clients: &PgClients,
    oid: u32,
) -> Result<Option<SourceProps>, QueryError> {
    let acl = "pg_catalog.aclexplode(coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba)))";
    let sql = format!(
        "SELECT pg_catalog.pg_get_userbyid(d.datdba), \
         coalesce((SELECT pg_catalog.string_agg(a.privilege_type, ',') FROM {acl} a WHERE a.grantee = 0), ''), \
         EXISTS (SELECT 1 FROM {acl} a WHERE a.grantee NOT IN (0, d.datdba)) \
           OR (SELECT pg_catalog.count(DISTINCT a.privilege_type) FROM {acl} a WHERE a.grantee = d.datdba) <> 3, \
         EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting s WHERE s.setdatabase = d.oid), \
         pg_catalog.shobj_description(d.oid, 'pg_database') IS NOT NULL, \
         d.datconnlimit <> -1 \
         FROM pg_catalog.pg_database d WHERE d.oid = {oid};\n"
    );
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT).await?;
    if fields.is_empty() {
        return Ok(None);
    }
    let unexpected = || QueryError::Failed("the server answered in an unexpected form".into());
    let [owner, privs, acl, settings, comment, connlimit] = fields.as_slice() else {
        return Err(unexpected());
    };
    let flag = |field: &[u8]| text_of(field) == Some("t");
    let db_extra = [
        (DbExtra::Acl, flag(acl)),
        (DbExtra::Settings, flag(settings)),
        (DbExtra::Comment, flag(comment)),
        (DbExtra::Connlimit, flag(connlimit)),
    ]
    .into_iter()
    .filter_map(|(extra, on)| on.then_some(extra))
    .collect();
    Ok(Some(SourceProps {
        owner: text_of(owner).ok_or_else(unexpected)?.to_string(),
        public_privs: public_privs(text_of(privs).ok_or_else(unexpected)?),
        db_extra,
    }))
}

/// Closes a database that was just created: PUBLIC loses what a new database
/// gives it, and anybody who got in before that is sent away. The right to
/// connect is checked only when a session starts, so a session that slipped
/// in during the moment before the `REVOKE` has to be ended.
pub(crate) fn close_new_database(name: &str) -> Result<String, NameError> {
    let ident = pg_ident(name)?;
    let name = pg_text(name);
    Ok(format!(
        "REVOKE ALL ON DATABASE {ident} FROM PUBLIC;\n\
         DO $lode$ BEGIN \
         PERFORM pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity \
         WHERE datname = {name} AND pid <> pg_catalog.pg_backend_pid(); \
         EXCEPTION WHEN insufficient_privilege THEN NULL; END $lode$;\n"
    ))
}

/// The owner and the rights of PUBLIC of the source, on the closed database.
/// A snapshot that does not say what PUBLIC had leaves PUBLIC without rights.
pub(crate) fn apply_new_props(
    name: &str,
    meta: &DbMeta,
    owner_exists: bool,
) -> Result<String, NameError> {
    let ident = pg_ident(name)?;
    let mut sql = String::new();
    if let (Some(owner), true) = (&meta.owner, owner_exists) {
        sql.push_str(&format!(
            "ALTER DATABASE {ident} OWNER TO {};\n",
            pg_ident(owner)?
        ));
    }
    let rights: Vec<&str> = meta
        .public_privs
        .as_deref()
        .unwrap_or("none")
        .chars()
        .filter_map(|c| match c {
            'C' => Some("CREATE"),
            'T' => Some("TEMPORARY"),
            'c' => Some("CONNECT"),
            _ => None,
        })
        .collect();
    if !rights.is_empty() {
        sql.push_str(&format!(
            "GRANT {} ON DATABASE {ident} TO PUBLIC;\n",
            rights.join(", ")
        ));
    }
    Ok(sql)
}

/// One entry of the access list of a database; `grantee` is `None` for PUBLIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AclEntry {
    pub grantee: Option<String>,
    pub privilege: String,
    pub grantable: bool,
}

/// The `ALTER [ROLE ... IN] DATABASE ... SET` settings of one role, or of
/// all roles when `role` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoleSetting {
    pub role: Option<String>,
    pub items: Vec<(String, String)>,
}

/// What a live database has at the moment it is replaced, apart from its
/// contents; the restored database gets all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveProps {
    pub owner: String,
    pub acl: Vec<AclEntry>,
    pub connlimit: i32,
    pub comment: Option<String>,
    pub settings: Vec<RoleSetting>,
    pub allow_conn: bool,
}

const MAX_PROP_ROWS: usize = 4096;

/// Owner, access list, connection limit, comment, settings and `datallowconn`
/// of the database with `oid`, by one query. A database without explicit
/// rights has the access list its owner and PUBLIC have by default, so the
/// list is never empty; `None` means no database has that oid.
pub(crate) async fn read_live_props(
    login: &PgLogin,
    clients: &PgClients,
    oid: u32,
) -> Result<Option<LiveProps>, QueryError> {
    let sql = format!(
        "SELECT k, c1, c2, c3, c4 FROM (\n\
         SELECT 'D'::text AS k, pg_catalog.pg_get_userbyid(d.datdba) AS c1, d.datconnlimit::text AS c2, \
           CASE WHEN d.datallowconn THEN 't' ELSE 'f' END AS c3, \
           coalesce('S' || pg_catalog.shobj_description(d.oid, 'pg_database'), 'N') AS c4 \
           FROM pg_catalog.pg_database d WHERE d.oid = {oid}\n\
         UNION ALL\n\
         SELECT 'A', CASE WHEN a.grantee = 0 THEN '' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, \
           a.privilege_type, CASE WHEN a.is_grantable THEN 't' ELSE 'f' END, '' \
           FROM pg_catalog.pg_database d, \
           pg_catalog.aclexplode(coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba))) a WHERE d.oid = {oid}\n\
         UNION ALL\n\
         SELECT 'S', CASE WHEN s.setrole = 0 THEN '' ELSE pg_catalog.pg_get_userbyid(s.setrole) END, \
           pg_catalog.split_part(c, '=', 1), pg_catalog.substr(c, pg_catalog.strpos(c, '=') + 1), '' \
           FROM pg_catalog.pg_db_role_setting s, pg_catalog.unnest(s.setconfig) c WHERE s.setdatabase = {oid}\n\
         ) t ORDER BY k, c1, c2, c3 LIMIT {};\n",
        MAX_PROP_ROWS + 1
    );
    let fields = query(login, clients, "postgres", &sql, QUERY_TIMEOUT).await?;
    let unexpected = || QueryError::Failed("the server answered in an unexpected form".into());
    if fields.len() % 5 != 0 || fields.len() / 5 > MAX_PROP_ROWS {
        return Err(QueryError::Failed(
            "the database has more access rights or settings than the agent copies".into(),
        ));
    }
    let mut base: Option<(String, i32, bool, Option<String>)> = None;
    let mut acl = Vec::new();
    let mut settings: Vec<RoleSetting> = Vec::new();
    for row in fields.chunks(5) {
        let [kind, c1, c2, c3, c4] = row else {
            return Err(unexpected());
        };
        let text = |f: &[u8]| text_of(f).map(str::to_string).ok_or_else(unexpected);
        match text_of(kind) {
            Some("D") => {
                let comment = text(c4)?;
                base = Some((
                    text(c1)?,
                    text(c2)?.parse().map_err(|_| unexpected())?,
                    text_of(c3) == Some("t"),
                    comment.strip_prefix('S').map(str::to_string),
                ));
            }
            Some("A") => {
                let grantee = text(c1)?;
                acl.push(AclEntry {
                    grantee: (!grantee.is_empty()).then_some(grantee),
                    privilege: text(c2)?,
                    grantable: text_of(c3) == Some("t"),
                });
            }
            Some("S") => {
                let role = text(c1)?;
                let role = (!role.is_empty()).then_some(role);
                let item = (text(c2)?, text(c3)?);
                match settings.last_mut() {
                    Some(last) if last.role == role => last.items.push(item),
                    _ => settings.push(RoleSetting {
                        role,
                        items: vec![item],
                    }),
                }
            }
            _ => return Err(unexpected()),
        }
    }
    Ok(
        base.map(|(owner, connlimit, allow_conn, comment)| LiveProps {
            owner,
            acl,
            connlimit,
            comment,
            settings,
            allow_conn,
        }),
    )
}

/// Settings whose value is a list that `SET` takes element by element, as in
/// `pg_dump`.
const LIST_GUCS: [&str; 6] = [
    "local_preload_libraries",
    "search_path",
    "session_preload_libraries",
    "shared_preload_libraries",
    "temp_tablespaces",
    "unix_socket_directories",
];

/// The elements of a list setting, by the rules of the server's own
/// `SplitGUCList`: separated by commas, an element bare or in double quotes
/// where a doubled quote is one. `None` if the text is not such a list.
fn split_guc_list(value: &str) -> Option<Vec<String>> {
    let mut chars = value.chars().peekable();
    let skip = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
    };
    skip(&mut chars);
    let mut items = Vec::new();
    if chars.peek().is_none() {
        return Some(items);
    }
    loop {
        skip(&mut chars);
        let mut item = String::new();
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next()? {
                    '"' if chars.next_if_eq(&'"').is_some() => item.push('"'),
                    '"' => break,
                    c => item.push(c),
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',' && !c.is_whitespace()) {
                item.push(c);
            }
            if item.is_empty() {
                return None;
            }
        }
        items.push(item);
        skip(&mut chars);
        match chars.next() {
            Some(',') => {}
            None => return Some(items),
            Some(_) => return None,
        }
    }
}

fn set_value(name: &str, value: &str) -> Result<String, Refused> {
    let bad = |e: NameError| refuse("restore_failed", &e.to_string());
    if LIST_GUCS.contains(&name.to_ascii_lowercase().as_str())
        && let Some(items) = split_guc_list(value)
    {
        if items.is_empty() {
            return pg_literal("").map_err(bad);
        }
        let quoted: Result<Vec<String>, NameError> =
            items.iter().map(|item| pg_literal(item)).collect();
        return Ok(quoted.map_err(bad)?.join(", "));
    }
    pg_literal(value).map_err(bad)
}

/// The statements that give `target`, a database just restored under a
/// temporary name, the database-level properties `props` of the live one:
/// owner, access list, connection limit, comment, settings and whether it
/// accepts connections. They run in the transaction of the swap.
pub(crate) fn copy_sql(props: &LiveProps, target: &str) -> Result<String, Refused> {
    let bad = |e: NameError| refuse("restore_failed", &e.to_string());
    if props.acl.is_empty() {
        return Err(refuse(
            "restore_failed",
            "The access list of the database could not be read, so the agent would not know what to give the new one.",
        ));
    }
    let t = pg_ident(target).map_err(bad)?;
    let owner = pg_ident(&props.owner).map_err(bad)?;
    let mut sql = String::from("SET standard_conforming_strings = on;\n");
    sql.push_str(&format!("ALTER DATABASE {t} OWNER TO {owner};\n"));
    sql.push_str(&format!(
        "REVOKE ALL ON DATABASE {t} FROM PUBLIC, {owner};\n"
    ));
    for entry in &props.acl {
        if !matches!(entry.privilege.as_str(), "CREATE" | "TEMPORARY" | "CONNECT") {
            return Err(refuse(
                "restore_failed",
                "The database has a right the agent does not know.",
            ));
        }
        let grantee = match &entry.grantee {
            Some(role) => pg_ident(role).map_err(bad)?,
            None => "PUBLIC".to_string(),
        };
        let option = if entry.grantable {
            " WITH GRANT OPTION"
        } else {
            ""
        };
        sql.push_str(&format!(
            "GRANT {} ON DATABASE {t} TO {grantee}{option};\n",
            entry.privilege
        ));
    }
    sql.push_str(&format!(
        "ALTER DATABASE {t} CONNECTION LIMIT {};\n",
        props.connlimit
    ));
    let comment = match &props.comment {
        Some(text) => pg_literal(text).map_err(bad)?,
        None => "NULL".to_string(),
    };
    sql.push_str(&format!("COMMENT ON DATABASE {t} IS {comment};\n"));
    for setting in &props.settings {
        let scope = match &setting.role {
            Some(role) => format!(
                "ALTER ROLE {} IN DATABASE {t}",
                pg_ident(role).map_err(bad)?
            ),
            None => format!("ALTER DATABASE {t}"),
        };
        for (name, value) in &setting.items {
            sql.push_str(&format!(
                "{scope} SET {} TO {};\n",
                pg_ident(name).map_err(bad)?,
                set_value(name, value)?
            ));
        }
    }
    sql.push_str(&format!(
        "ALTER DATABASE {t} WITH ALLOW_CONNECTIONS {};\n",
        props.allow_conn
    ));
    Ok(sql)
}

/// The names the result and the event give to what was not carried over.
pub(crate) fn extra_name(extra: DbExtra) -> &'static str {
    match extra {
        DbExtra::Acl => "acl",
        DbExtra::Settings => "settings",
        DbExtra::Comment => "comment",
        DbExtra::Connlimit => "connlimit",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use lodestore_format::db::DbEngine;

    use super::*;

    fn meta(owner: Option<&str>, privs: Option<&str>) -> DbMeta {
        DbMeta {
            engine: DbEngine::Postgres,
            database: "shop".into(),
            server_version: String::new(),
            port: 0,
            client_tool: String::new(),
            client_version: String::new(),
            db_size: 0,
            create: BTreeMap::new(),
            globals: None,
            binlog: None,
            nontx: None,
            owner: owner.map(str::to_string),
            public_privs: privs.map(str::to_string),
            db_extra: Vec::new(),
        }
    }

    #[test]
    fn public_privs_are_written_in_layout_order() {
        assert_eq!(public_privs(""), "none");
        assert_eq!(public_privs("CONNECT"), "c");
        assert_eq!(public_privs("TEMPORARY,CONNECT"), "Tc");
        assert_eq!(public_privs("CONNECT,CREATE,TEMPORARY"), "CTc");
    }

    #[test]
    fn a_new_database_is_closed_before_anything_else() {
        let sql = close_new_database("we\"ird").unwrap();
        assert!(sql.starts_with("REVOKE ALL ON DATABASE \"we\"\"ird\" FROM PUBLIC;"));
        assert!(sql.contains("pg_terminate_backend"));
    }

    fn live() -> LiveProps {
        LiveProps {
            owner: "app_owner".into(),
            acl: vec![
                AclEntry {
                    grantee: Some("app_owner".into()),
                    privilege: "CONNECT".into(),
                    grantable: false,
                },
                AclEntry {
                    grantee: Some("app user".into()),
                    privilege: "CONNECT".into(),
                    grantable: true,
                },
                AclEntry {
                    grantee: None,
                    privilege: "TEMPORARY".into(),
                    grantable: false,
                },
            ],
            connlimit: 7,
            comment: Some("it's a \\ comment\nwith a line".into()),
            settings: vec![
                RoleSetting {
                    role: None,
                    items: vec![
                        ("search_path".into(), "\"$user\", public, \"a,b\"".into()),
                        ("work_mem".into(), "64MB".into()),
                    ],
                },
                RoleSetting {
                    role: Some("we\"ird".into()),
                    items: vec![("my.setting".into(), "it's".into())],
                },
            ],
            allow_conn: true,
        }
    }

    #[test]
    fn list_settings_split_as_the_server_splits_them() {
        let split = |v: &str| split_guc_list(v);
        assert_eq!(split(""), Some(vec![]));
        assert_eq!(split("app"), Some(vec!["app".into()]));
        assert_eq!(
            split("\"$user\", public, \"a,b\""),
            Some(vec!["$user".into(), "public".into(), "a,b".into()])
        );
        assert_eq!(split("\"a\"\"b\""), Some(vec!["a\"b".into()]));
        assert_eq!(split("\"\""), Some(vec![String::new()]));
        assert_eq!(split("a,,b"), None);
        assert_eq!(split("a,"), None);
        assert_eq!(split("\"open"), None);
        assert_eq!(split("a b"), None);
    }

    #[test]
    fn the_live_properties_reach_the_new_database_in_order() {
        let sql = copy_sql(&live(), "shop_restoring").unwrap();
        let lines: Vec<&str> = sql.lines().collect();
        assert_eq!(lines[0], "SET standard_conforming_strings = on;");
        let at = |needle: &str| {
            lines
                .iter()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("{needle} missing in {sql}"))
        };
        assert!(at("OWNER TO \"app_owner\"") < at("REVOKE ALL"));
        assert!(
            at("REVOKE ALL ON DATABASE \"shop_restoring\" FROM PUBLIC, \"app_owner\"")
                < at("GRANT")
        );
        assert!(sql.contains("GRANT CONNECT ON DATABASE \"shop_restoring\" TO \"app_owner\";"));
        assert!(sql.contains(
            "GRANT CONNECT ON DATABASE \"shop_restoring\" TO \"app user\" WITH GRANT OPTION;"
        ));
        assert!(sql.contains("GRANT TEMPORARY ON DATABASE \"shop_restoring\" TO PUBLIC;"));
        assert!(sql.contains("CONNECTION LIMIT 7;"));
        assert!(sql.contains("IS 'it''s a \\ comment\nwith a line';"));
        assert!(sql.contains("SET \"search_path\" TO '$user', 'public', 'a,b';"));
        assert!(sql.contains("SET \"work_mem\" TO '64MB';"));
        assert!(sql.contains(
            "ALTER ROLE \"we\"\"ird\" IN DATABASE \"shop_restoring\" SET \"my.setting\" TO 'it''s';"
        ));
        assert!(sql.ends_with("WITH ALLOW_CONNECTIONS true;\n"));
        let mut none = live();
        none.comment = None;
        assert!(copy_sql(&none, "x").unwrap().contains("IS NULL;"));
    }

    #[test]
    fn a_copy_is_never_built_from_an_empty_access_list_or_an_unknown_right() {
        let mut props = live();
        props.acl.clear();
        assert!(copy_sql(&props, "x").is_err());
        let mut props = live();
        props.acl[0].privilege = "CONNECT; DROP DATABASE x".into();
        assert!(copy_sql(&props, "x").is_err());
        assert!(copy_sql(&live(), &"x".repeat(64)).is_err());
    }

    #[test]
    fn new_props_never_grant_more_than_the_source_had() {
        let sql = apply_new_props("copy", &meta(Some("app"), Some("Tc")), true).unwrap();
        assert!(sql.contains("OWNER TO \"app\""));
        assert!(sql.contains("GRANT TEMPORARY, CONNECT ON DATABASE \"copy\" TO PUBLIC;"));
        assert!(!sql.contains("CREATE"));
        for unknown in [Some("none"), None] {
            let sql = apply_new_props("copy", &meta(None, unknown), true).unwrap();
            assert!(!sql.contains("GRANT"), "{sql}");
            assert!(!sql.contains("OWNER"), "{sql}");
        }
        let sql = apply_new_props("copy", &meta(Some("gone"), Some("none")), false).unwrap();
        assert!(sql.is_empty(), "{sql}");
    }
}
