//! What a PostgreSQL database has apart from its contents: its owner, the
//! rights of PUBLIC and the properties a restore under another name cannot
//! carry over. A new database is created closed and opened only as far as
//! the source was.

use lodestore_format::db::{DbExtra, DbMeta};

use super::{PgLogin, QUERY_TIMEOUT, QueryError, query, text_of};
use crate::db::clients::PgClients;
use crate::db::quote::{NameError, pg_ident, pg_text};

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
