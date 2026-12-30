//! What the log does with each route of the access table: a test holds the two
//! lists equal, so a new route cannot go unrecorded by silence.

use std::sync::LazyLock;

use axum::http::Method;

/// The thing a route acts on: its kind and the path parameter that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectRef {
    pub kind: &'static str,
    pub param: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// An intent before the handler and an outcome after it.
    Recorded {
        action: &'static str,
        object: Option<ObjectRef>,
    },
    /// The handler writes the record itself.
    ByHandler {
        action: &'static str,
    },
    NotRecorded {
        why: &'static str,
    },
}

/// Every action code there is, with the group the log is filtered by.
pub const ACTIONS: &[(&str, &str)] = &[
    ("account.change_password", "users"),
    ("account.update", "users"),
    ("agent_update.cancel", "hosts"),
    ("agent_update.dismiss", "hosts"),
    ("agent_update.pause", "hosts"),
    ("agent_update.resume", "hosts"),
    ("agent_update.start", "hosts"),
    ("alert.change_thresholds", "settings"),
    ("alert.resume", "settings"),
    ("alert.silence", "settings"),
    ("audit.acknowledge_gap", "settings"),
    ("audit.change_retention", "settings"),
    ("audit.change_store", "settings"),
    ("audit.check", "settings"),
    ("audit.expired", "deletions"),
    ("audit.export", "downloads"),
    ("auth.accept_link", "sign_ins"),
    ("auth.setup", "sign_ins"),
    ("auth.sign_in", "sign_ins"),
    ("auth.sign_out", "sign_ins"),
    ("auth.step_up", "sign_ins"),
    ("catalog.rebuild", "repositories"),
    ("catalog.sync", "repositories"),
    ("channel.create", "settings"),
    ("channel.delete", "settings"),
    ("channel.test", "settings"),
    ("channel.update", "settings"),
    ("check.cancel", "jobs"),
    ("check.change_settings", "settings"),
    ("check.start", "jobs"),
    ("download.archive", "downloads"),
    ("download.vm_config", "downloads"),
    ("gc.abort", "jobs"),
    ("gc.change_settings", "settings"),
    ("gc.deleted", "deletions"),
    ("gc.dry_run", "jobs"),
    ("gc.exclude_snapshot", "repositories"),
    ("gc.start", "jobs"),
    ("gc.unlock", "repositories"),
    ("host.enroll", "hosts"),
    ("host.revoke", "hosts"),
    ("host.run", "jobs"),
    ("host.set_labels", "hosts"),
    ("job.cancel", "jobs"),
    ("job.rerun", "jobs"),
    ("join_token.create", "hosts"),
    ("policy.apply", "policies"),
    ("policy.create", "policies"),
    ("policy.delete", "policies"),
    ("policy.run", "jobs"),
    ("policy.update", "policies"),
    ("repository.accept_guarantee", "repositories"),
    ("repository.connect", "repositories"),
    ("repository.create", "repositories"),
    ("repository.recheck", "repositories"),
    ("repository.replace_agent_key", "repositories"),
    ("repository.replace_agent_options", "repositories"),
    ("repository.replace_host_key", "repositories"),
    ("repository.start_wizard", "repositories"),
    ("request.read", "sign_ins"),
    ("request.unknown", "sign_ins"),
    ("restore.start", "restores"),
    ("retention.deleted", "deletions"),
    ("snapshot.delete", "deletions"),
    ("snapshot.set_suspicious", "repositories"),
    ("token.create", "users"),
    ("token.revoke", "users"),
    ("user.change_role", "users"),
    ("user.create", "users"),
    ("user.delete", "users"),
    ("user.disable", "users"),
    ("user.enable", "users"),
    ("user.renew_invite", "users"),
    ("user.reset_password", "users"),
];

const fn does(
    method: &'static str,
    path: &'static str,
    action: &'static str,
) -> (&'static str, &'static str, Class) {
    let object = None;
    (method, path, Class::Recorded { action, object })
}

/// `does`, to the thing of `kind` that the path parameter `param` names.
const fn on(
    method: &'static str,
    path: &'static str,
    action: &'static str,
    kind: &'static str,
    param: &'static str,
) -> (&'static str, &'static str, Class) {
    let object = Some(ObjectRef { kind, param });
    (method, path, Class::Recorded { action, object })
}

const fn handled(path: &'static str, action: &'static str) -> (&'static str, &'static str, Class) {
    ("POST", path, Class::ByHandler { action })
}

const fn skips(
    method: &'static str,
    path: &'static str,
    why: &'static str,
) -> (&'static str, &'static str, Class) {
    (method, path, Class::NotRecorded { why })
}

const CHECKS: &str = "checks a request and changes nothing";
const SEARCH: &str = "searches and counts, and changes nothing";
const READS: &str = "reads only";

#[rustfmt::skip]
const CHANGES: &[(&str, &str, Class)] = &[
    does("PUT", "/api/v1/account", "account.update"),
    does("GET", "/api/v1/audit/export", "audit.export"),
    handled("/api/v1/audit/integrity/acknowledge", "audit.acknowledge_gap"),
    does("POST", "/api/v1/audit/integrity/check", "audit.check"),
    handled("/api/v1/audit/integrity/stores", "audit.change_store"),
    ("PUT", "/api/v1/audit/retention", Class::ByHandler { action: "audit.change_retention" }),
    handled("/api/v1/account/password", "account.change_password"),
    does("POST", "/api/v1/agent-updates", "agent_update.start"),
    on("POST", "/api/v1/agent-updates/{id}/cancel", "agent_update.cancel", "rollout", "id"),
    on("POST", "/api/v1/agent-updates/{id}/dismiss", "agent_update.dismiss", "rollout", "id"),
    on("POST", "/api/v1/agent-updates/{id}/pause", "agent_update.pause", "rollout", "id"),
    on("POST", "/api/v1/agent-updates/{id}/resume", "agent_update.resume", "rollout", "id"),
    handled("/api/v1/auth/demo", "auth.sign_in"),
    handled("/api/v1/auth/link/accept", "auth.accept_link"),
    skips("POST", "/api/v1/auth/link/verify", READS),
    handled("/api/v1/auth/login", "auth.sign_in"),
    does("POST", "/api/v1/auth/logout", "auth.sign_out"),
    does("POST", "/api/v1/auth/step-up", "auth.step_up"),
    skips("POST", "/api/v1/downloads", "the archive request records it"),
    on("GET", "/api/v1/downloads/{id}/archive", "download.archive", "download", "id"),
    skips("POST", "/api/v1/find", SEARCH),
    skips("DELETE", "/api/v1/find/{id}", SEARCH),
    on("PUT", "/api/v1/hosts/{id}/labels", "host.set_labels", "host", "id"),
    on("POST", "/api/v1/hosts/{id}/revoke", "host.revoke", "host", "id"),
    on("POST", "/api/v1/hosts/{id}/run", "host.run", "host", "id"),
    on("PUT", "/api/v1/hosts/{id}/silence", "alert.silence", "host", "id"),
    on("DELETE", "/api/v1/hosts/{id}/silence", "alert.resume", "host", "id"),
    on("POST", "/api/v1/jobs/{id}/cancel", "job.cancel", "job", "id"),
    on("POST", "/api/v1/jobs/{id}/rerun", "job.rerun", "job", "id"),
    does("POST", "/api/v1/join-tokens", "join_token.create"),
    does("POST", "/api/v1/notifications/channels", "channel.create"),
    does("POST", "/api/v1/notifications/channels/test", "channel.test"),
    on("PUT", "/api/v1/notifications/channels/{id}", "channel.update", "channel", "id"),
    on("DELETE", "/api/v1/notifications/channels/{id}", "channel.delete", "channel", "id"),
    does("PUT", "/api/v1/notifications/thresholds", "alert.change_thresholds"),
    does("POST", "/api/v1/policies", "policy.create"),
    does("POST", "/api/v1/policies/apply", "policy.apply"),
    skips("POST", "/api/v1/policies/source-options", CHECKS),
    skips("POST", "/api/v1/policies/validate", CHECKS),
    on("PUT", "/api/v1/policies/{name}", "policy.update", "policy", "name"),
    on("DELETE", "/api/v1/policies/{name}", "policy.delete", "policy", "name"),
    skips("POST", "/api/v1/policies/{name}/retention-preview", CHECKS),
    on("POST", "/api/v1/policies/{name}/run", "policy.run", "policy", "name"),
    skips("POST", "/api/v1/repositories/check", CHECKS),
    does("POST", "/api/v1/repositories/connect", "repository.connect"),
    does("POST", "/api/v1/repositories/wizard", "repository.start_wizard"),
    // The id is the wizard's, so no repository is found for it yet.
    on("POST", "/api/v1/repositories/wizard/{id}/commit", "repository.create", "repository", "id"),
    on("PUT", "/api/v1/repositories/{id}/agent-key", "repository.replace_agent_key", "repository", "id"),
    skips("POST", "/api/v1/repositories/{id}/agent-key/verify", CHECKS),
    on("PUT", "/api/v1/repositories/{id}/agent-options", "repository.replace_agent_options", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/catalog/rebuild", "catalog.rebuild", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/catalog/sync", "catalog.sync", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/check", "repository.recheck", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/checks/runs/{run_id}/cancel", "check.cancel", "repository", "id"),
    on("PUT", "/api/v1/repositories/{id}/checks/settings", "check.change_settings", "repository", "id"),
    skips("POST", "/api/v1/repositories/{id}/checks/settings/validate", CHECKS),
    on("POST", "/api/v1/repositories/{id}/checks/{level}/run", "check.start", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/gc/abort", "gc.abort", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/gc/dry-run", "gc.dry_run", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/gc/quarantine/{snapshot_id}/exclude", "gc.exclude_snapshot", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/gc/run", "gc.start", "repository", "id"),
    on("PUT", "/api/v1/repositories/{id}/gc/settings", "gc.change_settings", "repository", "id"),
    skips("POST", "/api/v1/repositories/{id}/gc/settings/validate", CHECKS),
    on("POST", "/api/v1/repositories/{id}/gc/unlock", "gc.unlock", "repository", "id"),
    on("POST", "/api/v1/repositories/{id}/guarantee/accept", "repository.accept_guarantee", "repository", "id"),
    on("PUT", "/api/v1/repositories/{id}/host-key", "repository.replace_host_key", "repository", "id"),
    skips("POST", "/api/v1/repositories/{id}/host-key/check", CHECKS),
    on("GET", "/api/v1/restore/snapshots/{id}/vm-config", "download.vm_config", "snapshot", "id"),
    does("POST", "/api/v1/restores", "restore.start"),
    does("POST", "/api/v1/restores/database", "restore.start"),
    does("POST", "/api/v1/restores/guest", "restore.start"),
    does("POST", "/api/v1/restores/postgres-pitr", "restore.start"),
    handled("/api/v1/setup", "auth.setup"),
    skips("POST", "/api/v1/setup/verify", READS),
    on("DELETE", "/api/v1/snapshots/{id}", "snapshot.delete", "snapshot", "id"),
    skips("POST", "/api/v1/snapshots/{id}/summary", SEARCH),
    on("PUT", "/api/v1/snapshots/{id}/suspicious", "snapshot.set_suspicious", "snapshot", "id"),
    does("POST", "/api/v1/tokens", "token.create"),
    on("POST", "/api/v1/tokens/{id}/revoke", "token.revoke", "token", "id"),
    does("POST", "/api/v1/users", "user.create"),
    on("DELETE", "/api/v1/users/{id}", "user.delete", "user", "id"),
    on("POST", "/api/v1/users/{id}/disable", "user.disable", "user", "id"),
    on("POST", "/api/v1/users/{id}/enable", "user.enable", "user", "id"),
    on("POST", "/api/v1/users/{id}/invite", "user.renew_invite", "user", "id"),
    on("POST", "/api/v1/users/{id}/password-reset", "user.reset_password", "user", "id"),
    on("PUT", "/api/v1/users/{id}/role", "user.change_role", "user", "id"),
];

/// The GET routes that are not recorded.
const READ_ONLY: &[&str] = &[
    "/api/docs",
    "/api/docs/init.js",
    "/api/docs/scalar-1.74.0.js",
    "/api/v1/account",
    "/api/v1/agent-policy",
    "/api/v1/agent-updates",
    "/api/v1/alerts",
    "/api/v1/alerts/count",
    "/api/v1/audit/actors",
    "/api/v1/audit/integrity",
    "/api/v1/audit/records",
    "/api/v1/audit/retention",
    "/api/v1/audit/retention/preview",
    "/api/v1/auth/session",
    "/api/v1/catalog",
    "/api/v1/find/{id}",
    "/api/v1/find/{id}/groups/{index}",
    "/api/v1/fleet",
    "/api/v1/fleet/hosts/{id}",
    "/api/v1/hosts",
    "/api/v1/hosts/{id}",
    "/api/v1/hosts/{id}/policies",
    "/api/v1/hosts/{id}/postgres/{sysid}/recovery-window",
    "/api/v1/hosts/{id}/snapshots",
    "/api/v1/hosts/{id}/sources",
    "/api/v1/jobs",
    "/api/v1/jobs/{id}",
    "/api/v1/jobs/{id}/events",
    "/api/v1/join-tokens/{id}",
    "/api/v1/notifications/channels",
    "/api/v1/notifications/channels/{id}",
    "/api/v1/notifications/thresholds",
    "/api/v1/openapi.json",
    "/api/v1/policies",
    "/api/v1/policies/{name}",
    "/api/v1/repositories",
    "/api/v1/repositories/{id}",
    "/api/v1/repositories/{id}/checks",
    "/api/v1/repositories/{id}/checks/runs/{run_id}",
    "/api/v1/repositories/{id}/checks/runs/{run_id}/report",
    "/api/v1/repositories/{id}/gc",
    "/api/v1/repositories/{id}/gc/cycles/{cycle_id}/report",
    "/api/v1/repositories/{id}/storage-access",
    "/api/v1/restore/guest-targets",
    "/api/v1/restore/hosts",
    "/api/v1/restore/snapshots",
    "/api/v1/restore/snapshots/{id}/container",
    "/api/v1/restore/snapshots/{id}/database",
    "/api/v1/restore/snapshots/{id}/database/targets",
    "/api/v1/restore/snapshots/{id}/vm",
    "/api/v1/server/info",
    "/api/v1/server/status",
    "/api/v1/snapshots/{id}",
    "/api/v1/snapshots/{id}/entries",
    "/api/v1/snapshots/{id}/search",
    "/api/v1/storage-presets",
    "/api/v1/tokens",
    "/api/v1/users",
    "/healthz",
    "/install.sh",
    "/install/agent/{name}",
    "/metrics",
];

static CLASSES: LazyLock<Vec<(&str, &str, Class)>> = LazyLock::new(|| {
    let reads = READ_ONLY.iter().map(|path| skips("GET", path, READS));
    CHANGES.iter().copied().chain(reads).collect()
});

/// Every route with its class: method, route template, class.
pub fn classes() -> &'static [(&'static str, &'static str, Class)] {
    &CLASSES
}

/// The class listed for the route; `None` for one that is not listed.
pub(crate) fn listed(method: &Method, template: &str) -> Option<Class> {
    // axum answers HEAD with the GET handler.
    let method = if method == Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    classes()
        .iter()
        .find(|(m, path, _)| *m == method && *path == template)
        .map(|(_, _, class)| *class)
}

/// The class of a route. One that is not listed is recorded if it may change
/// something, so a build that misses one still loses nothing.
pub fn classify(method: &Method, template: &str) -> Class {
    listed(method, template).unwrap_or({
        if method == Method::GET || method == Method::HEAD {
            Class::NotRecorded { why: READS }
        } else {
            Class::Recorded {
                action: UNCLASSIFIED,
                object: None,
            }
        }
    })
}

pub(crate) const UNCLASSIFIED: &str = "unclassified";
