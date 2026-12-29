//! What changed between two versions of a thing, field by field, out of a list
//! of the fields that may be written down.

use lodestore_format::audit::{Change, Detail, Scalar, Text};
use serde_json::Value;

use super::request::push;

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

fn changes(old: &Value, new: &Value, allowed: &[Field]) -> Vec<Change> {
    let changed = allowed.iter().filter_map(|field| {
        let at = |value| {
            field
                .path
                .split('.')
                .try_fold(value, |value: &Value, key| value.get(key))
                .filter(|value| !value.is_null())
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
/// `all` when nothing was selected.
pub fn paths<T: AsRef<[u8]>>(items: &[T]) -> Detail {
    if items.is_empty() {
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

    const fn shown(path: &'static str) -> Field {
        Field {
            path,
            secret: false,
        }
    }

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
    fn paths_keep_the_first_ten_and_the_count() {
        let many: Vec<String> = (0..12).map(|n| format!("/etc/{n}")).collect();
        let Detail::List { items, total, .. } = paths(&many) else {
            panic!("not a list");
        };
        assert_eq!((items.len(), total), (10, 12));
        assert_eq!(paths::<&str>(&[]), Detail::from("all"));
        // Two names that are lossy the same way still differ.
        let lossy = paths(&[b"/\xff".as_slice(), b"/\xfe".as_slice()]);
        let Detail::List { items, .. } = lossy else {
            panic!("not a list");
        };
        assert_eq!(items[0].as_str(), items[1].as_str());
        assert_ne!(items[0], items[1]);
    }
}
