//! Which discovered instances a policy's `spec.source` selects.
//!
//! The form hints, the job gate and the dead-man check all ask here, so they
//! cannot disagree.

use lodestore_format::source::SourceKey;
use lodestore_policy::source::Source;

use super::{Db, DbServer, DbType, Discovery, Guest, GuestType, Stored, is_fresh};

/// A guest is selected when any of vmids, pool or tags matches it; tags match
/// when the guest has any of them. The kind of the source must match too.
pub fn selects_guest(source: &Source, guest: &Guest) -> bool {
    let (kind, wanted) = match source {
        Source::ProxmoxVm(g) => (GuestType::Vm, g),
        Source::ProxmoxCt(g) => (GuestType::Ct, g),
        _ => return false,
    };
    guest.kind == kind
        && (wanted.vmids.contains(&guest.vmid)
            || wanted
                .pool
                .as_ref()
                .is_some_and(|pool| guest.pool.as_ref() == Some(pool))
            || wanted.tags.iter().any(|tag| guest.tags.contains(tag)))
}

/// An empty `databases` selects every database of the server; `excludeDatabases` is subtracted.
pub fn selects_db(source: &Source, kind: DbType, db: &Db) -> bool {
    let wanted = match (source, kind) {
        (Source::Postgres(d), DbType::Postgres) | (Source::Mysql(d), DbType::Mysql) => d,
        _ => return false,
    };
    !wanted.is_physical()
        && (wanted.databases.is_empty() || wanted.databases.contains(&db.name))
        && !wanted.exclude_databases.contains(&db.name)
}

/// The key of a PostgreSQL cluster, from the system identifier the server was discovered with.
pub fn cluster_key(server: &DbServer) -> Option<String> {
    let key = SourceKey::postgres_cluster(server.server_id.parse().ok()?).ok()?;
    Some(key.as_str().to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// No fresh data, or the list is incomplete and nothing was selected.
    Unknown,
    /// A fresh, complete list has no instance of the type.
    NoSource,
    /// A fresh, complete list has the type but the selector picks nothing.
    Nothing,
    /// `complete` is false when the list may hold more matching instances.
    Some { keys: Vec<String>, complete: bool },
}

/// `source` is never `files`; callers check `source::normalized` first.
pub fn select(source: &Source, stored: Option<&Stored>, now_ms: i64) -> Selection {
    let Some(stored) = stored.filter(|s| is_fresh(s.collected_at, now_ms)) else {
        return Selection::Unknown;
    };
    let found: &Discovery = &stored.discovery;
    let mut keys = Vec::new();
    let mut complete = match source {
        Source::Postgres(d) if d.is_physical() => true,
        Source::Postgres(_) | Source::Mysql(_) => !found.databases_truncated,
        _ => !found.truncated,
    };
    match source {
        Source::Files(_) => return Selection::Unknown,
        Source::ProxmoxVm(_) | Source::ProxmoxCt(_) => {
            let guests = found.proxmox.iter().flat_map(|p| &p.guests);
            keys.extend(
                guests
                    .filter(|g| selects_guest(source, g))
                    .map(|g| g.key.clone()),
            );
        }
        Source::Postgres(d) if d.is_physical() => {
            for server in found.servers.iter().filter(|s| s.kind == DbType::Postgres) {
                match cluster_key(server).filter(|_| !server.unreachable) {
                    Some(key) => keys.push(key),
                    None => complete = false,
                }
            }
        }
        Source::Postgres(_) | Source::Mysql(_) => {
            let kind = if matches!(source, Source::Postgres(_)) {
                DbType::Postgres
            } else {
                DbType::Mysql
            };
            for server in found.servers.iter().filter(|s| s.kind == kind) {
                match &server.databases {
                    Some(databases) => keys.extend(
                        databases
                            .iter()
                            .filter(|d| selects_db(source, kind, d))
                            .map(|d| d.key.clone()),
                    ),
                    None => complete = false,
                }
            }
        }
    }
    if !keys.is_empty() {
        Selection::Some { keys, complete }
    } else if !complete {
        Selection::Unknown
    } else if !found.has(source.type_name()) {
        Selection::NoSource
    } else {
        Selection::Nothing
    }
}

const GAP_NAMES_BYTES: usize = 512;
const GAP_EXIT: &str =
    "Give the agent a credentials file for it in agent.yaml, or name the databases in the policy.";

/// The names that fit in the message of a failed run, cut with an ellipsis.
fn name_list(names: &[&String]) -> String {
    let mut text = String::new();
    for name in names {
        if text.len() + name.len() > GAP_NAMES_BYTES {
            text.push('…');
            break;
        }
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(name);
    }
    text
}

/// What a database selection could not see, as the code and text of the failed run: `source_unknown`
/// when the list of the host is incomplete, `source_not_found` when a complete list lacks a named
/// database. With named databases a server without a list is no gap as long as every name was found
/// on another server; there is no cluster selector in the policy to say which server a name is for.
pub fn db_gap(
    source: &Source,
    found: &Discovery,
    complete: bool,
) -> Option<(&'static str, String)> {
    let (kind, wanted) = match source {
        Source::Postgres(d) => (DbType::Postgres, d),
        Source::Mysql(d) => (DbType::Mysql, d),
        _ => return None,
    };
    if wanted.is_physical() {
        return (!complete).then(|| {
            (
                "source_unknown",
                "Some PostgreSQL clusters may be missing from this run: the agent could not read the system identifier of a server on this host."
                    .to_owned(),
            )
        });
    }
    let servers = || found.servers.iter().filter(|s| s.kind == kind);
    let ports: Vec<String> = servers()
        .filter(|s| s.databases.is_none())
        .map(|s| s.port.to_string())
        .collect();
    let mut why = Vec::new();
    if !ports.is_empty() {
        why.push(format!(
            "The agent could not list the databases of the server on port {}. {GAP_EXIT}",
            ports.join(", ")
        ));
    }
    if found.databases_truncated {
        why.push("The list of databases of this host was cut short.".to_owned());
    }
    if wanted.databases.is_empty() {
        let text = format!(
            "Some databases may be missing from this run. {}",
            why.join(" ")
        );
        return (!complete).then_some(("source_unknown", text));
    }
    let listed = |name: &String| {
        servers()
            .filter_map(|s| s.databases.as_ref())
            .flatten()
            .any(|d| &d.name == name)
    };
    let missing: Vec<&String> = wanted
        .databases
        .iter()
        .filter(|n| !wanted.exclude_databases.contains(n) && !listed(n))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let names = name_list(&missing);
    Some(if complete {
        (
            "source_not_found",
            format!("The policy names databases that no server on this host has: {names}."),
        )
    } else {
        (
            "source_unknown",
            format!(
                "Not found among the databases the agent listed: {names}. {}",
                why.join(" ")
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use lodestore_policy::source::{DatabaseSource, ProxmoxGuests};

    use super::*;
    use crate::sources::{DbEngine, DbServer, ProxmoxNode, ScopeKind};

    const NOW: i64 = 10_000_000;

    fn guest(kind: GuestType, vmid: u32, pool: Option<&str>, tags: &[&str]) -> Guest {
        Guest {
            kind,
            vmid,
            name: None,
            pool: pool.map(str::to_string),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            key: format!("key-{vmid}"),
            ..Default::default()
        }
    }

    fn vm(vmid: u32, pool: Option<&str>, tags: &[&str]) -> Guest {
        guest(GuestType::Vm, vmid, pool, tags)
    }

    fn vms(vmids: &[u32], pool: Option<&str>, tags: &[&str]) -> Source {
        Source::ProxmoxVm(ProxmoxGuests {
            vmids: vmids.to_vec(),
            pool: pool.map(str::to_string),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        })
    }

    fn cts(vmids: &[u32], pool: Option<&str>) -> Source {
        Source::ProxmoxCt(ProxmoxGuests {
            vmids: vmids.to_vec(),
            pool: pool.map(str::to_string),
            tags: Vec::new(),
            ..Default::default()
        })
    }

    fn db(name: &str) -> Db {
        Db {
            name: name.to_string(),
            oid: None,
            key: format!("db-{name}"),
        }
    }

    fn server(kind: DbType, names: &[&str]) -> DbServer {
        DbServer {
            kind,
            engine: match kind {
                DbType::Postgres => DbEngine::Postgres,
                DbType::Mysql => DbEngine::Mysql,
            },
            server_id: String::new(),
            port: 5432,
            version: None,
            unreachable: false,
            databases: Some(names.iter().map(|n| db(n)).collect()),
        }
    }

    fn stored(discovery: Discovery, age_ms: i64) -> Stored {
        Stored {
            discovery,
            collected_at: Some(NOW - age_ms),
        }
    }

    fn node(guests: Vec<Guest>, truncated: bool) -> Discovery {
        Discovery {
            truncated,
            proxmox: Some(ProxmoxNode {
                scope: ScopeKind::Cluster,
                name: "pve".into(),
                guests,
                ..Default::default()
            }),
            servers: Vec::new(),
            ..Default::default()
        }
    }

    fn databases(source: &Source, kind: DbType) -> Vec<String> {
        ["app", "billing", "scratch"]
            .into_iter()
            .filter(|n| selects_db(source, kind, &db(n)))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn guests_match_any_criterion_and_any_tag() {
        let web = vm(101, Some("prod"), &["web"]);
        let other = vm(102, Some("dev"), &["db"]);
        assert!(selects_guest(&vms(&[101], None, &[]), &web));
        assert!(!selects_guest(&vms(&[101], None, &[]), &other));
        assert!(!selects_guest(
            &vms(&[101], None, &[]),
            &guest(GuestType::Ct, 101, None, &[])
        ));
        assert!(selects_guest(&vms(&[], Some("prod"), &[]), &web));
        assert!(!selects_guest(&vms(&[], Some("prod"), &[]), &other));
        assert!(selects_guest(&vms(&[], None, &["db", "web"]), &web));
        assert!(selects_guest(&vms(&[], None, &["db", "web"]), &other));
        assert!(!selects_guest(&vms(&[], None, &["mail"]), &web));
        let mixed = vms(&[101], Some("dev"), &[]);
        assert!(selects_guest(&mixed, &web));
        assert!(selects_guest(&mixed, &other));
        assert!(!selects_guest(&mixed, &vm(103, Some("qa"), &[])));
    }

    #[test]
    fn kind_must_match() {
        let ct = guest(GuestType::Ct, 200, Some("prod"), &[]);
        assert!(!selects_guest(&vms(&[200], Some("prod"), &[]), &ct));
        assert!(selects_guest(&cts(&[200], None), &ct));
        let pg = Source::Postgres(DatabaseSource::default());
        assert!(!selects_db(&pg, DbType::Mysql, &db("app")));
        assert!(!selects_db(
            &Source::Mysql(Default::default()),
            DbType::Postgres,
            &db("app")
        ));
        assert!(!selects_guest(&pg, &ct));
    }

    #[test]
    fn databases_all_pick_except() {
        let all = Source::Postgres(DatabaseSource::default());
        assert_eq!(
            databases(&all, DbType::Postgres),
            ["app", "billing", "scratch"]
        );
        assert!(databases(&all, DbType::Mysql).is_empty());
        let named = Source::Postgres(DatabaseSource {
            databases: vec!["app".into()],
            exclude_databases: Vec::new(),
            non_transactional: None,
            mode: None,
        });
        assert_eq!(databases(&named, DbType::Postgres), ["app"]);
        let except = Source::Postgres(DatabaseSource {
            databases: Vec::new(),
            exclude_databases: vec!["scratch".into()],
            non_transactional: None,
            mode: None,
        });
        assert_eq!(databases(&except, DbType::Postgres), ["app", "billing"]);
    }

    #[test]
    fn database_completeness_ignores_guest_truncation() {
        let pg = Source::Postgres(DatabaseSource::default());
        let found = |truncated, databases_truncated, servers| {
            stored(
                Discovery {
                    truncated,
                    databases_truncated,
                    servers,
                    ..Default::default()
                },
                0,
            )
        };
        let listed = || vec![server(DbType::Postgres, &["app"])];
        let complete = |found: &Stored, source: &Source| match select(source, Some(found), NOW) {
            Selection::Some { complete, .. } => complete,
            other => panic!("{other:?}"),
        };
        assert!(complete(&found(true, false, listed()), &pg));
        assert!(!complete(&found(true, true, listed()), &pg));
        let mut unlisted = server(DbType::Postgres, &[]);
        unlisted.databases = None;
        let both = vec![server(DbType::Postgres, &["app"]), unlisted];
        assert!(!complete(&found(false, false, both), &pg));

        let guests = found_guests(true);
        assert!(!complete(&guests, &vms(&[101], None, &[])));
    }

    fn found_guests(truncated: bool) -> Stored {
        stored(node(vec![vm(101, None, &[])], truncated), 0)
    }

    #[test]
    fn stale_or_missing_is_unknown() {
        let source = vms(&[101], None, &[]);
        assert_eq!(select(&source, None, NOW), Selection::Unknown);
        let discovery = node(vec![vm(101, None, &[])], false);
        let old = stored(discovery.clone(), 16 * 60_000);
        assert_eq!(select(&source, Some(&old), NOW), Selection::Unknown);
        let fresh = stored(discovery, 60_000);
        assert!(matches!(
            select(&source, Some(&fresh), NOW),
            Selection::Some { complete: true, .. }
        ));
        let never = Stored {
            discovery: Discovery::default(),
            collected_at: None,
        };
        assert_eq!(select(&source, Some(&never), NOW), Selection::Unknown);
    }

    #[test]
    fn incomplete_nothing_is_unknown() {
        let only_vms = vec![vm(101, None, &[])];
        let truncated = stored(node(only_vms.clone(), true), 0);
        assert_eq!(
            select(&vms(&[999], None, &[]), Some(&truncated), NOW),
            Selection::Unknown
        );
        assert_eq!(
            select(&cts(&[200], None), Some(&truncated), NOW),
            Selection::Unknown
        );
        let complete = stored(node(only_vms, false), 0);
        assert_eq!(
            select(&vms(&[999], None, &[]), Some(&complete), NOW),
            Selection::Nothing
        );
        let mut unreachable = server(DbType::Postgres, &[]);
        unreachable.unreachable = true;
        unreachable.databases = None;
        let down = stored(
            Discovery {
                servers: vec![unreachable],
                ..Default::default()
            },
            0,
        );
        assert_eq!(
            select(&Source::Postgres(Default::default()), Some(&down), NOW),
            Selection::Unknown
        );
        let truncated_hit = stored(node(vec![vm(101, None, &[])], true), 0);
        assert_eq!(
            select(&vms(&[101], None, &[]), Some(&truncated_hit), NOW),
            Selection::Some {
                keys: vec!["key-101".into()],
                complete: false
            }
        );
    }

    #[test]
    fn physical_selects_a_key_per_cluster() {
        let physical = Source::Postgres(DatabaseSource {
            mode: Some(lodestore_policy::source::PgMode::Physical),
            ..Default::default()
        });
        let dump = Source::Postgres(DatabaseSource::default());
        let cluster = |id: &str| DbServer {
            server_id: id.into(),
            ..server(DbType::Postgres, &["app"])
        };
        let found = |servers| {
            stored(
                Discovery {
                    servers,
                    ..Default::default()
                },
                0,
            )
        };
        assert_eq!(
            select(
                &physical,
                Some(&found(vec![cluster("7"), cluster("8")])),
                NOW
            ),
            Selection::Some {
                keys: vec!["postgres-cluster/7".into(), "postgres-cluster/8".into()],
                complete: true
            }
        );
        assert_eq!(
            select(&dump, Some(&found(vec![cluster("7")])), NOW),
            Selection::Some {
                keys: vec!["db-app".into()],
                complete: true
            }
        );
        let mut down = cluster("");
        down.unreachable = true;
        down.databases = None;
        assert_eq!(
            select(&physical, Some(&found(vec![cluster("7"), down])), NOW),
            Selection::Some {
                keys: vec!["postgres-cluster/7".into()],
                complete: false
            }
        );
        assert_eq!(
            select(&physical, Some(&found(Vec::new())), NOW),
            Selection::NoSource
        );
        let mut only_down = cluster("");
        only_down.unreachable = true;
        assert_eq!(
            select(&physical, Some(&found(vec![only_down])), NOW),
            Selection::Unknown
        );
        assert!(!selects_db(&physical, DbType::Postgres, &db("app")));
    }

    #[test]
    fn no_source_and_nothing() {
        let none = stored(Discovery::default(), 0);
        assert_eq!(
            select(&cts(&[1], None), Some(&none), NOW),
            Selection::NoSource
        );
        let vm_only = stored(node(vec![vm(101, Some("prod"), &[])], false), 0);
        assert_eq!(
            select(&cts(&[1], None), Some(&vm_only), NOW),
            Selection::NoSource
        );
        assert_eq!(
            select(&cts(&[], Some("prod")), Some(&vm_only), NOW),
            Selection::NoSource
        );
        let with_ct = stored(
            node(
                vec![vm(101, None, &[]), guest(GuestType::Ct, 200, None, &[])],
                false,
            ),
            0,
        );
        assert_eq!(
            select(&cts(&[1], None), Some(&with_ct), NOW),
            Selection::Nothing
        );
        let two = stored(node(vec![vm(101, None, &[]), vm(102, None, &[])], false), 0);
        assert_eq!(
            select(&vms(&[101, 102], None, &[]), Some(&two), NOW),
            Selection::Some {
                keys: vec!["key-101".into(), "key-102".into()],
                complete: true
            }
        );
        let pg = stored(
            Discovery {
                servers: vec![server(DbType::Postgres, &["app"])],
                ..Default::default()
            },
            0,
        );
        assert_eq!(
            select(&Source::Mysql(Default::default()), Some(&pg), NOW),
            Selection::NoSource
        );
        assert_eq!(
            select(
                &Source::Postgres(DatabaseSource {
                    databases: vec!["x".into()],
                    exclude_databases: Vec::new(),
                    non_transactional: None,
                    mode: None,
                }),
                Some(&pg),
                NOW
            ),
            Selection::Nothing
        );
    }
}
