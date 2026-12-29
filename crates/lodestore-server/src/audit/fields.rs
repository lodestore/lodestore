//! What changed between two versions of a thing, field by field, out of a list
//! of the fields that may be written down.

use lodestore_format::audit::{Change, Detail, Scalar, Text};
use serde_json::Value;

use super::request::push;

const fn shown(path: &'static str) -> Field {
    Field {
        path,
        secret: false,
    }
}

const fn hidden(path: &'static str) -> Field {
    Field { path, secret: true }
}

/// The fields of a policy's spec that are written as they are.
pub const POLICY: &[Field] = &[
    shown("repository"),
    shown("selector.matchLabels"),
    shown("selector.hosts"),
    shown("source.type"),
    shown("source.vmids"),
    shown("source.pool"),
    shown("source.tags"),
    shown("source.verify_every"),
    shown("source.databases"),
    shown("source.excludeDatabases"),
    shown("source.nonTransactional"),
    shown("source.mode"),
    shown("paths"),
    shown("exclude"),
    shown("oneFileSystem"),
    shown("excludeCaches"),
    shown("schedule.cron"),
    shown("schedule.timezone"),
    shown("schedule.jitter"),
    shown("schedule.catchUpWindow"),
    shown("retention.keepLast"),
    shown("retention.keepWithin"),
    shown("retention.keepDaily"),
    shown("retention.keepWeekly"),
    shown("retention.keepMonthly"),
    shown("retention.includeStdin"),
    shown("limits.uploadRate"),
    shown("limits.nice"),
    shown("limits.ioniceClass"),
    shown("limits.ioniceLevel"),
    shown("limits.maxRuntime"),
    shown("alerts.maxAge"),
];

/// The fields of a policy's spec of which only the change is written: a hook's
/// command and arguments may hold passwords.
pub const POLICY_HIDDEN: &[Field] = &[hidden("hooks.before"), hidden("hooks.after")];

pub const GC_SETTINGS: &[Field] = &[
    shown("enabled"),
    shown("cron"),
    shown("timezone"),
    shown("pause"),
    shown("repack_below_pct"),
    shown("max_repack_bytes"),
];

pub const CHECK_SETTINGS: &[Field] = &[
    shown("structure.enabled"),
    shown("structure.cron"),
    shown("structure.timezone"),
    shown("packs.enabled"),
    shown("packs.cron"),
    shown("packs.timezone"),
    shown("packs.read_per_run"),
    shown("restore.enabled"),
    shown("restore.cron"),
    shown("restore.timezone"),
    shown("restore.files_per_run"),
    shown("restore.max_data_per_run"),
];

/// A notification channel. The address of a Slack or webhook channel carries
/// its secret.
pub const CHANNEL: &[Field] = &[
    shown("name"),
    shown("type"),
    shown("enabled"),
    hidden("settings.url"),
    shown("settings.chat_id"),
    shown("settings.smtp_host"),
    shown("settings.port"),
    shown("settings.security"),
    shown("settings.username"),
    shown("settings.from"),
    shown("settings.to"),
];

/// Where a repository is. `endpoint` must have passed `public_endpoint`.
pub const REPOSITORY: &[Field] = &[
    shown("name"),
    shown("backend"),
    shown("bucket"),
    shown("container"),
    shown("prefix"),
    shown("root"),
    shown("path"),
    shown("region"),
    shown("account_name"),
    shown("endpoint"),
];

/// An API token; its scopes are written with `codes`.
pub const TOKEN: &[Field] = &[shown("expires_at")];

/// The scheme, host and port of an endpoint, without what may carry a
/// credential; `None` if they cannot be told apart from the rest.
pub fn public_endpoint(url: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str()?;
    // An `@` further on means a credential with a `/`, `?` or `#` in it, and
    // that what was read as the host may be a part of it.
    let rest = [Some(url.path()), url.query(), url.fragment()];
    if rest.iter().flatten().any(|part| part.contains('@')) {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    })
}

/// Notes how a list of codes, such as scopes, changed; codes are never cut.
pub fn codes<T: serde::Serialize>(field: &str, was: &[T], now: &[T]) {
    let names = |codes: &[T]| {
        let names = codes
            .iter()
            .filter_map(|code| serde_json::to_value(code).ok());
        names
            .map(|value| Text::from(plain(&value)))
            .collect::<Vec<_>>()
    };
    let (was, now) = (names(was), names(now));
    if was != now {
        push(Change::codes(field, was, now));
    }
}

/// Notes what a list of names gained and lost; their order says nothing.
pub fn names(field: &str, mut was: Vec<String>, mut now: Vec<String>) {
    was.sort();
    now.sort();
    if was != now {
        let texts = |names: Vec<String>| names.into_iter().map(Text::from).collect();
        push(Change::list(field, texts(was), texts(now)));
    }
}

/// A list of names or ids as a fact.
pub fn list(items: impl IntoIterator<Item = String>) -> Detail {
    let items: Vec<Text> = items.into_iter().map(Text::from).collect();
    Detail::List {
        total: items.len() as u64,
        items,
        codes: false,
    }
}

/// How many paths a record names; it holds how many there were.
const PATHS_KEPT: usize = 10;

#[derive(Debug, Clone, Copy)]
pub struct Field {
    /// Keys from the top, joined by dots, such as `retention.keepDaily`.
    pub path: &'static str,
    /// Neither value is written, only that it changed.
    pub secret: bool,
}

/// Notes each field of `allowed` that differs between `old` and `new`. A field
/// that is not listed is never written.
pub fn diff(old: &Value, new: &Value, allowed: &[Field]) {
    changes(old, new, allowed).into_iter().for_each(push);
}

/// What `diff` notes, for a record other than the request's own.
pub(crate) fn changes(old: &Value, new: &Value, allowed: &[Field]) -> Vec<Change> {
    let changed = allowed.iter().filter_map(|field| {
        let at = |value| {
            field
                .path
                .split('.')
                .try_fold(value, |value: &Value, key| value.get(key))
                // An empty list or map is one that is left out.
                .filter(|value| match value {
                    Value::Null => false,
                    Value::Array(items) => !items.is_empty(),
                    Value::Object(fields) => !fields.is_empty(),
                    _ => true,
                })
        };
        let (was, now) = (at(old), at(new));
        (was != now).then(|| change(field, was, now))
    });
    changed.collect()
}

fn change(field: &Field, was: Option<&Value>, now: Option<&Value>) -> Change {
    let field_name = field.path.to_string();
    if field.secret {
        return Change::Secret {
            field: field_name,
            secret: true,
        };
    }
    let many = |value: Option<&Value>| matches!(value, Some(Value::Array(_) | Value::Object(_)));
    if many(was) || many(now) {
        return Change::list(field.path, items(was), items(now));
    }
    Change::Value {
        field: field_name,
        was: was.map(scalar),
        now: now.map(scalar),
    }
}

/// The items of an array, or the `key=value` lines of a map.
fn items(value: Option<&Value>) -> Vec<Text> {
    match value {
        None => Vec::new(),
        Some(Value::Array(items)) => items.iter().map(|item| Text::from(plain(item))).collect(),
        Some(Value::Object(fields)) => fields
            .iter()
            .map(|(key, value)| Text::from(format!("{key}={}", plain(value))))
            .collect(),
        Some(value) => vec![Text::from(plain(value))],
    }
}

fn plain(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn scalar(value: &Value) -> Scalar {
    match value {
        Value::Bool(flag) => Scalar::Bool(*flag),
        Value::Number(number) => number
            .as_i64()
            .map_or_else(|| number.to_string().into(), Scalar::Int),
        other => plain(other).into(),
    }
}

/// Paths as a record holds them: the first few and how many there were, or
/// `all` when nothing but `/` was selected.
pub fn paths<T: AsRef<[u8]>>(items: &[T]) -> Detail {
    if items.iter().all(|path| path.as_ref() == b"/") {
        return "all".into();
    }
    Detail::List {
        items: items
            .iter()
            .take(PATHS_KEPT)
            .map(|path| Text::from_bytes(path.as_ref()))
            .collect(),
        total: items.len() as u64,
        codes: false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_listed_fields_that_differ_are_written() {
        let old = json!({
            "a": { "n": 1 }, "same": "x", "list": ["p", "q"], "labels": { "env": "prod" },
            "key": "old-secret", "hidden": "one", "flag": true,
        });
        let new = json!({
            "a": { "n": 2 }, "same": "x", "list": ["q", "r"], "labels": { "env": "dev" },
            "key": "new-secret", "hidden": "two", "added": "yes",
        });
        let allowed = [
            shown("a.n"),
            shown("same"),
            shown("list"),
            shown("labels"),
            Field {
                path: "key",
                secret: true,
            },
            shown("flag"),
            shown("added"),
            shown("missing"),
        ];
        let written = serde_json::to_string(&changes(&old, &new, &allowed)).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&written).unwrap(),
            json!([
                { "field": "a.n", "was": 1, "now": 2 },
                { "field": "list", "added": ["r"], "removed": ["p"],
                  "added_total": 1, "removed_total": 1 },
                { "field": "labels", "added": ["env=dev"], "removed": ["env=prod"],
                  "added_total": 1, "removed_total": 1 },
                { "field": "key", "secret": true },
                { "field": "flag", "was": true },
                { "field": "added", "now": "yes" },
            ])
        );
        assert!(!written.contains("secret\":\""), "{written}");
        assert!(!written.contains("hidden"), "{written}");
    }

    #[test]
    fn an_endpoint_loses_its_credentials() {
        for (given, kept) in [
            (
                "https://user:secret@s3.example:9000/bucket?x=1",
                Some("https://s3.example:9000"),
            ),
            ("https://s3.example:443", Some("https://s3.example")),
            (
                "sftp://user:secret@nas.example:2222",
                Some("sftp://nas.example:2222"),
            ),
            ("http://[::1]:9000", Some("http://[::1]:9000")),
            // Not a URL: what it means cannot be told.
            ("s3.example:9000", None),
            ("user:secret@s3.example", None),
            ("https://key:se/cret@s3.example", None),
            ("https://key:12/34@s3.example", None),
            ("https://ke/y:secret@s3.example", None),
        ] {
            assert_eq!(public_endpoint(given).as_deref(), kept, "{given}");
        }
    }

    #[test]
    fn paths_keep_the_first_ten_and_the_count() {
        let many: Vec<String> = (0..12).map(|n| format!("/etc/{n}")).collect();
        let Detail::List { items, total, .. } = paths(&many) else {
            panic!("not a list");
        };
        assert_eq!((items.len(), total), (10, 12));
        assert_eq!(paths::<&str>(&[]), Detail::from("all"));
        assert_eq!(paths(&["/"]), Detail::from("all"));
        // Two names that are lossy the same way still differ.
        let lossy = paths(&[b"/\xff".as_slice(), b"/\xfe".as_slice()]);
        let Detail::List { items, .. } = lossy else {
            panic!("not a list");
        };
        assert_eq!(items[0].as_str(), items[1].as_str());
        assert_ne!(items[0], items[1]);
    }
}
