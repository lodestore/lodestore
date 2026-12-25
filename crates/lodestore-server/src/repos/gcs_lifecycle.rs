use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use lodestore_format::store::RepoLocation;
use reqsign_core::{Context, HttpSend, Signer};
use reqsign_file_read_tokio::TokioFileRead;
use reqsign_google::{FileCredentialProvider, RequestSigner, StaticCredentialProvider};
use serde_json::Value;

use crate::repos::object_lock::{
    LifecycleVerdict, MAX_BODY, REQUEST_TIMEOUT, opt, prefixes_overlap,
};

const SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";
const DEFAULT_ENDPOINT: &str = "https://storage.googleapis.com";

/// [`HttpSend`] over reqwest. A body is read only up to [`MAX_BODY`]; errors
/// carry no request or response text, since both can hold credentials.
#[derive(Debug, Clone)]
pub(crate) struct ReqwestSend(reqwest::Client);

impl ReqwestSend {
    pub(crate) fn new() -> Self {
        Self(
            reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("the HTTP client builds"),
        )
    }
}

impl HttpSend for ReqwestSend {
    async fn http_send(
        &self,
        req: http::Request<Bytes>,
    ) -> reqsign_core::Result<http::Response<Bytes>> {
        let failed = |what| reqsign_core::Error::unexpected(what);
        let (parts, body) = req.into_parts();
        let mut response = self
            .0
            .request(parts.method, parts.uri.to_string())
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|_| failed("the request did not complete"))?;
        let status = response.status();
        let mut body = Vec::new();
        while body.len() < MAX_BODY {
            match response
                .chunk()
                .await
                .map_err(|_| failed("the response was cut off"))?
            {
                Some(chunk) => body.extend_from_slice(&chunk),
                None => break,
            }
        }
        body.truncate(MAX_BODY);
        http::Response::builder()
            .status(status)
            .body(Bytes::from(body))
            .map_err(|_| failed("the response could not be built"))
    }
}

/// Remembers whether the transport itself failed, so that a refused token
/// (permanent) can be told from an unreachable endpoint (temporary).
#[derive(Debug)]
struct Tracked<H> {
    inner: H,
    failed: AtomicBool,
}

impl<H: HttpSend> HttpSend for Tracked<H> {
    async fn http_send(
        &self,
        req: http::Request<Bytes>,
    ) -> reqsign_core::Result<http::Response<Bytes>> {
        let result = self.inner.http_send(req).await;
        if result.is_err() {
            self.failed.store(true, Ordering::Relaxed);
        }
        result
    }
}

/// `None` for a bucket name GCS would not accept, so that a `/`, `?` or `#`
/// cannot turn the request into one for another resource.
fn bucket_url(location: &RepoLocation) -> Option<String> {
    let endpoint = opt(location, "endpoint").unwrap_or(DEFAULT_ENDPOINT);
    let bucket = opt(location, "bucket").unwrap_or_default();
    let valid = !bucket.is_empty()
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    valid.then(|| {
        format!(
            "{}/storage/v1/b/{bucket}?fields=lifecycle",
            endpoint.trim_end_matches('/')
        )
    })
}

fn repo_prefix(location: &RepoLocation) -> &str {
    opt(location, "root").unwrap_or_default().trim_matches('/')
}

enum Auth {
    Bearer(String),
    Signer(Signer<reqsign_google::Credential>),
    Anonymous,
}

fn auth(location: &RepoLocation, ctx: &Context) -> Option<Auth> {
    if let Some(token) = opt(location, "token") {
        return Some(Auth::Bearer(token.to_string()));
    }
    let signer = RequestSigner::new("storage").with_scope(SCOPE);
    if let Some(credential) = opt(location, "credential") {
        let provider = StaticCredentialProvider::from_base64(credential)
            .ok()?
            .with_scope(SCOPE);
        return Some(Auth::Signer(Signer::new(ctx.clone(), provider, signer)));
    }
    if let Some(path) = opt(location, "credential_path") {
        let provider = FileCredentialProvider::new(path).with_scope(SCOPE);
        return Some(Auth::Signer(Signer::new(ctx.clone(), provider, signer)));
    }
    let on = |name| opt(location, name) == Some("true");
    (on("skip_signature") || on("allow_anonymous")).then_some(Auth::Anonymous)
}

/// Reads the bucket's lifecycle rules with the server's own credentials.
pub(crate) async fn check(location: &RepoLocation) -> LifecycleVerdict {
    check_with(location, ReqwestSend::new()).await
}

pub(crate) async fn check_with(location: &RepoLocation, http: impl HttpSend) -> LifecycleVerdict {
    let http = Arc::new(Tracked {
        inner: http,
        failed: AtomicBool::new(false),
    });
    let ctx = Context::new()
        .with_file_read(TokioFileRead)
        .with_http_send(http.clone());
    let Some(auth) = auth(location, &ctx) else {
        return LifecycleVerdict::Unverified;
    };
    let Some(url) = bucket_url(location) else {
        return LifecycleVerdict::Unverified;
    };
    let Ok((mut parts, ())) = http::Request::get(url)
        .body(())
        .map(http::Request::into_parts)
    else {
        return LifecycleVerdict::Unverified;
    };
    match auth {
        Auth::Anonymous => {}
        Auth::Bearer(token) => match http::HeaderValue::try_from(format!("Bearer {token}")) {
            Ok(mut value) => {
                value.set_sensitive(true);
                parts.headers.insert(http::header::AUTHORIZATION, value);
            }
            Err(_) => return LifecycleVerdict::Unverified,
        },
        Auth::Signer(signer) => {
            if signer.sign(&mut parts, None).await.is_err() {
                return if http.failed.load(Ordering::Relaxed) {
                    LifecycleVerdict::Inconclusive
                } else {
                    LifecycleVerdict::Unverified
                };
            }
        }
    }
    let prefix = repo_prefix(location);
    match http
        .http_send(http::Request::from_parts(parts, Bytes::new()))
        .await
    {
        Ok(response) => gcs_lifecycle_verdict(
            Some((
                response.status().as_u16(),
                &String::from_utf8_lossy(response.body()),
            )),
            prefix,
        ),
        Err(_) => {
            tracing::warn!("could not read the lifecycle rules of the bucket");
            gcs_lifecycle_verdict(None, prefix)
        }
    }
}

/// Maps one read of the bucket resource to a verdict. `None` is a failed
/// transfer. A body at [`MAX_BODY`] was cut and may hide rules, so it deletes.
pub(crate) fn gcs_lifecycle_verdict(
    outcome: Option<(u16, &str)>,
    repo_prefix: &str,
) -> LifecycleVerdict {
    let Some((status, body)) = outcome else {
        return LifecycleVerdict::Inconclusive;
    };
    match status {
        200 if body.len() >= MAX_BODY => LifecycleVerdict::Deletes,
        200 => match serde_json::from_str::<Value>(body) {
            Ok(resource @ Value::Object(_)) => {
                if gcs_rules_delete(&resource, repo_prefix) {
                    LifecycleVerdict::Deletes
                } else {
                    LifecycleVerdict::NoRules
                }
            }
            _ => LifecycleVerdict::Unverified,
        },
        408 | 429 | 500..=599 => LifecycleVerdict::Inconclusive,
        _ => LifecycleVerdict::Unverified,
    }
}

const CONDITION_KEYS: [&str; 13] = [
    "age",
    "createdBefore",
    "customTimeBefore",
    "daysSinceCustomTime",
    "daysSinceNoncurrentTime",
    "isLive",
    "matchesStorageClass",
    "matchesPrefix",
    "matchesSuffix",
    "noncurrentTimeBefore",
    "numNewerVersions",
    "sizeAboveBytes",
    "sizeBelowBytes",
];

fn only_keys(object: &serde_json::Map<String, Value>, allowed: &[&str]) -> bool {
    object.keys().all(|k| allowed.contains(&k.as_str()))
}

/// Whether the bucket resource holds a lifecycle rule that may remove objects
/// under `repo_prefix`. A rule counts as harmless only when every element of
/// it is understood: whatever is not, deletes.
pub(crate) fn gcs_rules_delete(resource: &Value, repo_prefix: &str) -> bool {
    let Some(resource) = resource.as_object() else {
        return true;
    };
    let Some(lifecycle) = resource.get("lifecycle") else {
        return false;
    };
    let Some(lifecycle) = lifecycle.as_object().filter(|l| only_keys(l, &["rule"])) else {
        return true;
    };
    match lifecycle.get("rule") {
        None => false,
        Some(Value::Array(rules)) => rules.iter().any(|r| rule_deletes(r, repo_prefix)),
        Some(_) => true,
    }
}

fn rule_deletes(rule: &Value, repo_prefix: &str) -> bool {
    let Some(rule) = rule
        .as_object()
        .filter(|r| only_keys(r, &["action", "condition"]))
    else {
        return true;
    };
    let Some(action) = rule
        .get("action")
        .and_then(Value::as_object)
        .filter(|a| only_keys(a, &["type", "storageClass"]))
    else {
        return true;
    };
    let condition = match rule.get("condition") {
        None => None,
        Some(Value::Object(c)) if only_keys(c, &CONDITION_KEYS) => Some(c),
        Some(_) => return true,
    };
    match action.get("type").and_then(Value::as_str) {
        Some("SetStorageClass" | "AbortIncompleteMultipartUpload") => false,
        Some("Delete") => match condition
            .and_then(|c| c.get("matchesPrefix"))
            .and_then(Value::as_array)
        {
            Some(prefixes) if !prefixes.is_empty() => prefixes
                .iter()
                .any(|p| p.as_str().is_none_or(|p| prefixes_overlap(p, repo_prefix))),
            _ => true,
        },
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use lodestore_format::store::probe::{GuaranteeLevel, Weakness};

    use super::*;
    use crate::repos::checks::{apply_lifecycle, timed_out_report};

    #[derive(Debug, Default)]
    pub(super) struct Fake {
        pub(super) requests: Mutex<Vec<http::Request<Bytes>>>,
        pub(super) answers: Mutex<VecDeque<Option<(u16, String)>>>,
    }

    impl Fake {
        pub(super) fn answering(
            answers: impl IntoIterator<Item = Option<(u16, &'static str)>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                requests: Mutex::default(),
                answers: Mutex::new(
                    answers
                        .into_iter()
                        .map(|a| a.map(|(s, b)| (s, b.to_string())))
                        .collect(),
                ),
            })
        }
    }

    impl HttpSend for Fake {
        async fn http_send(
            &self,
            req: http::Request<Bytes>,
        ) -> reqsign_core::Result<http::Response<Bytes>> {
            self.requests.lock().unwrap().push(req);
            match self.answers.lock().unwrap().pop_front().flatten() {
                Some((status, body)) => Ok(http::Response::builder()
                    .status(status)
                    .body(Bytes::from(body))
                    .unwrap()),
                None => Err(reqsign_core::Error::unexpected("no answer")),
            }
        }
    }

    fn location(extra: &[(&str, &str)]) -> RepoLocation {
        let mut options = vec![("bucket", "b"), ("root", "/repo")];
        options.extend_from_slice(extra);
        RepoLocation::new("gcs", options)
    }

    #[tokio::test]
    async fn gcs_lifecycle_reads_a_deleting_rule_end_to_end() {
        let fake = Fake::answering([Some((
            200,
            r#"{"lifecycle":{"rule":[{"action":{"type":"Delete"},"condition":{"age":30,"matchesPrefix":["repo/"]}}]}}"#,
        ))]);
        let verdict = check_with(&location(&[("token", "ya29.test")]), fake.clone()).await;
        assert_eq!(verdict, LifecycleVerdict::Deletes);

        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let uri = requests[0].uri();
        assert_eq!(uri.path(), "/storage/v1/b/b");
        assert_eq!(uri.query(), Some("fields=lifecycle"));
        assert_eq!(requests[0].headers()["authorization"], "Bearer ya29.test");

        let mut report = timed_out_report();
        report.guarantee = GuaranteeLevel::CreateOnlyEnforced;
        apply_lifecycle(&mut report, verdict);
        assert_eq!(report.weaknesses, vec![Weakness::LifecycleDeletes]);
    }

    use LifecycleVerdict::{Deletes, Inconclusive, NoRules, Unverified};
    use serde_json::json;

    fn verdict(status: u16, body: &str) -> LifecycleVerdict {
        gcs_lifecycle_verdict(Some((status, body)), "repo")
    }

    fn lifecycle_with(rule: Value) -> String {
        json!({ "lifecycle": { "rule": [rule] } }).to_string()
    }

    #[test]
    fn gcs_lifecycle_verdict_follows_the_status_table() {
        let huge = format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_BODY));
        for (body, expected) in [
            ("{}", NoRules),
            (r#"{"name":"b","location":"EU"}"#, NoRules),
            (r#"{"lifecycle":{}}"#, NoRules),
            (r#"{"lifecycle":{"rule":[]}}"#, NoRules),
            (r#"{"lifecycle":null}"#, Deletes),
            (r#"{"lifecycle":[]}"#, Deletes),
            (r#"{"lifecycle":"x"}"#, Deletes),
            (r#"{"lifecycle":7}"#, Deletes),
            ("not json", Unverified),
            ("[]", Unverified),
            ("null", Unverified),
            ("", Unverified),
            (huge.as_str(), Deletes),
        ] {
            assert_eq!(verdict(200, body), expected, "{body:.60}");
        }
        for status in [201, 204, 301, 400, 401, 403, 404, 405, 409, 412] {
            assert_eq!(verdict(status, "{}"), Unverified, "{status}");
        }
        for status in [408, 429, 500, 501, 502, 503, 504, 599] {
            assert_eq!(verdict(status, "{}"), Inconclusive, "{status}");
        }
        assert_eq!(gcs_lifecycle_verdict(None, "repo"), Inconclusive);
    }

    #[test]
    fn gcs_lifecycle_rules_that_cannot_delete_are_cleared() {
        for rule in [
            json!({"action":{"type":"SetStorageClass","storageClass":"COLDLINE"},"condition":{"age":30}}),
            json!({"action":{"type":"SetStorageClass","storageClass":"ARCHIVE"}}),
            json!({"action":{"type":"AbortIncompleteMultipartUpload"},"condition":{"age":7,"matchesPrefix":["repo/"],"isLive":true}}),
            json!({"action":{"type":"Delete"},"condition":{"age":1,"matchesPrefix":["other/"]}}),
            json!({"action":{"type":"Delete"},"condition":{"matchesPrefix":["a/","b/"],"matchesSuffix":[".tmp"]}}),
        ] {
            assert_eq!(
                verdict(200, &lifecycle_with(rule.clone())),
                NoRules,
                "{rule}"
            );
        }
    }

    #[test]
    fn gcs_lifecycle_rules_not_fully_understood_count_as_deleting() {
        let delete = json!({"type":"Delete"});
        for rule in [
            json!({"action":{"type":"Rename"},"condition":{"age":1}}),
            json!({"action":{"type":"SetStorageClass"},"condition":{"mystery":1}}),
            json!({"action":delete,"condition":{"matchesPrefix":["other/"],"mystery":1}}),
            json!({"action":{"type":"SetStorageClass"},"mystery":1}),
            json!({"action":{"type":"SetStorageClass","mystery":1}}),
            json!({"action":delete}),
            json!({"action":delete,"condition":{"age":1}}),
            json!({"action":delete,"condition":{"matchesPrefix":[]}}),
            json!({"action":delete,"condition":{"matchesPrefix":"other/"}}),
            json!({"action":delete,"condition":{"matchesPrefix":["other/",7]}}),
            json!({"action":delete,"condition":{"matchesPrefix":["re"]}}),
            json!({"action":delete,"condition":{"matchesPrefix":["repo/x"]}}),
            json!({"action":delete,"condition":{"matchesPrefix":[""]}}),
            json!({"action":delete,"condition":[]}),
            json!({"action":"Delete"}),
            json!({"action":[]}),
            json!({"condition":{"age":1}}),
            json!("Delete"),
            json!(null),
        ] {
            assert_eq!(
                verdict(200, &lifecycle_with(rule.clone())),
                Deletes,
                "{rule}"
            );
        }
        for body in [
            r#"{"lifecycle":{"rule":{}}}"#,
            r#"{"lifecycle":{"rule":null}}"#,
            r#"{"lifecycle":{"rule":[],"mystery":1}}"#,
            r#"{"lifecycle":{"mystery":[]}}"#,
        ] {
            assert_eq!(verdict(200, body), Deletes, "{body}");
        }
        let other = lifecycle_with(
            json!({"action":{"type":"Delete"},"condition":{"matchesPrefix":["other/"]}}),
        );
        assert_eq!(
            gcs_lifecycle_verdict(Some((200, &other)), ""),
            Deletes,
            "an empty repository prefix overlaps every rule prefix"
        );
    }

    mod generated {
        use proptest::prelude::*;

        use super::*;

        fn known_conditions() -> impl Strategy<Value = Value> {
            let keys: Vec<&str> = CONDITION_KEYS
                .iter()
                .copied()
                .filter(|k| *k != "matchesPrefix")
                .collect();
            prop::collection::btree_map(prop::sample::select(keys), 0u32..100, 0..4)
                .prop_map(|m| json!(m))
        }

        fn harmless_rule() -> impl Strategy<Value = Value> {
            prop_oneof![
                (
                    prop_oneof![
                        Just("SetStorageClass"),
                        Just("AbortIncompleteMultipartUpload")
                    ],
                    known_conditions()
                )
                    .prop_map(
                        |(kind, condition)| json!({"action":{"type":kind},"condition":condition})
                    ),
                (known_conditions(), "other/[a-z]{0,5}").prop_map(|(mut condition, prefix)| {
                    condition["matchesPrefix"] = json!([prefix]);
                    json!({"action":{"type":"Delete"},"condition":condition})
                }),
            ]
        }

        fn deleting_rule() -> impl Strategy<Value = Value> {
            prop_oneof![
                known_conditions().prop_map(|c| json!({"action":{"type":"Delete"},"condition":c})),
                "repo/[a-z]{0,5}".prop_map(
                    |p| json!({"action":{"type":"Delete"},"condition":{"matchesPrefix":[p]}})
                ),
                "[a-z]{1,6}_x".prop_map(|k| json!({"action":{"type":"SetStorageClass"},k:1})),
                "[a-z]{1,6}_x".prop_map(|k| json!({"action":{"type":"SetStorageClass",k:1}})),
                "[a-z]{1,6}_x"
                    .prop_map(|k| json!({"action":{"type":"SetStorageClass"},"condition":{k:1}})),
                "[A-Za-z]{1,6}_x".prop_map(|t| json!({"action":{"type":t}})),
            ]
        }

        fn deleting_lifecycle() -> impl Strategy<Value = Value> {
            let harmless = || prop::collection::vec(harmless_rule(), 0..4);
            prop_oneof![
                (harmless(), deleting_rule(), harmless()).prop_map(|(before, deleting, after)| {
                    let rules: Vec<Value> =
                        before.into_iter().chain([deleting]).chain(after).collect();
                    json!({"rule": rules})
                }),
                (harmless(), "[a-z]{1,6}_x")
                    .prop_map(|(rules, key)| json!({"rule": rules, key: 1})),
                Just(Value::Null),
                Just(json!([])),
                Just(json!("rule")),
                Just(json!(0)),
            ]
        }

        fn json_tree() -> impl Strategy<Value = Value> {
            let leaf = prop_oneof![
                Just(Value::Null),
                any::<bool>().prop_map(Value::from),
                any::<i64>().prop_map(Value::from),
                "[a-zA-Z/]{0,6}".prop_map(Value::from),
            ];
            leaf.prop_recursive(4, 64, 6, |inner| {
                prop_oneof![
                    prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                    prop::collection::btree_map("[a-zA-Z]{0,8}", inner, 0..4)
                        .prop_map(|m| Value::Object(m.into_iter().collect())),
                ]
            })
        }

        proptest! {
            #[test]
            fn gcs_lifecycle_closed_on_refusal(lifecycle in deleting_lifecycle(), first in any::<bool>()) {
                let resource = if first {
                    json!({"lifecycle": lifecycle, "name": "b"})
                } else {
                    json!({"name": "b", "lifecycle": lifecycle})
                };
                prop_assert_eq!(verdict(200, &resource.to_string()), Deletes);
            }

            #[test]
            fn gcs_lifecycle_unknown_shapes_never_clear(
                rules in prop::collection::vec(harmless_rule(), 1..4),
                at in any::<prop::sample::Index>(),
                level in 0usize..3,
                key in "[a-z]{1,8}_x",
            ) {
                let mut lifecycle = json!({"rule": rules});
                let i = at.index(lifecycle["rule"].as_array().unwrap().len());
                let target = match level {
                    0 => &mut lifecycle,
                    1 => &mut lifecycle["rule"][i],
                    _ => &mut lifecycle["rule"][i]["action"],
                };
                target[key] = json!(1);
                let body = json!({"lifecycle": lifecycle}).to_string();
                prop_assert_ne!(verdict(200, &body), NoRules);
            }

            #[test]
            fn gcs_lifecycle_never_panics(text in ".{0,200}", tree in json_tree(), status in 0u16..600) {
                let _ = verdict(200, &text);
                let _ = verdict(status, &tree.to_string());
                let _ = verdict(200, &json!({"lifecycle": tree}).to_string());
                let _ = gcs_rules_delete(&tree, "repo");
            }
        }
    }

    mod credential {
        use std::sync::{Arc, Mutex};

        use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL};
        use proptest::prelude::*;
        use reqsign_core::{FileRead, ProvideCredential, SigningCredential};

        use super::*;

        /// Keeps every path and address the library asks for and answers none.
        #[derive(Debug, Clone, Default)]
        struct Recorder(Arc<Mutex<Vec<String>>>);

        impl Recorder {
            fn refuse<T>(&self, asked: String) -> reqsign_core::Result<T> {
                self.0.lock().unwrap().push(asked);
                Err(reqsign_core::Error::unexpected("recorded"))
            }
        }

        impl FileRead for Recorder {
            async fn file_read(&self, path: &str) -> reqsign_core::Result<Vec<u8>> {
                self.refuse(path.to_string())
            }
        }

        impl HttpSend for Recorder {
            async fn http_send(
                &self,
                req: http::Request<Bytes>,
            ) -> reqsign_core::Result<http::Response<Bytes>> {
                self.refuse(req.uri().to_string())
            }
        }

        /// Whether the library takes `credential` as a usable service account
        /// key, and what it asked for on the way.
        fn library_reads(credential: &str) -> (bool, Vec<String>) {
            let recorder = Recorder::default();
            let ctx = Context::new()
                .with_file_read(recorder.clone())
                .with_http_send(recorder.clone());
            let usable = StaticCredentialProvider::from_base64(credential).is_ok_and(|provider| {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(provider.with_scope(SCOPE).provide_credential(&ctx))
                    .is_ok_and(|c| c.is_some_and(|c| c.has_service_account() && c.is_valid()))
            });
            let asked = recorder.0.lock().unwrap().clone();
            (usable, asked)
        }

        fn accepted(credential: &str) -> bool {
            location(&[("credential", credential)]).validate().is_ok()
        }

        const EXTERNAL: &str = r#""audience":"a","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"http://127.0.0.1:1/token","credential_source":{"file":"/run/token","format":{"type":"text"}}"#;
        const USER: &str = r#""client_id":"i","client_secret":"s","refresh_token":"r""#;
        const IMPERSONATED: &str = r#""service_account_impersonation_url":"http://127.0.0.1:1/v1/projects/-/serviceAccounts/e:generateAccessToken","source_credentials":{"client_id":"i","client_secret":"s","refresh_token":"r"}"#;
        const KEY: &str = r#"{"type":"service_account","private_key":"k","client_email":"e"}"#;

        #[test]
        fn gcs_credential_check_refuses_what_the_library_would_follow() {
            assert!(accepted(&BASE64.encode(KEY.as_bytes())));
            assert_eq!(
                library_reads(&BASE64.encode(KEY.as_bytes())),
                (true, vec![])
            );
            for (document, asked) in [
                (
                    format!(r#"{{"type":"external_account",{EXTERNAL}}}"#),
                    "/run/token",
                ),
                (
                    format!(r#"{{"type":"authorized_user",{USER}}}"#),
                    "https://oauth2.googleapis.com/token",
                ),
                (
                    format!(r#"{{"type":"impersonated_service_account",{IMPERSONATED}}}"#),
                    "https://oauth2.googleapis.com/token",
                ),
            ] {
                let credential = BASE64.encode(document.as_bytes());
                assert_eq!(
                    library_reads(&credential),
                    (false, vec![asked.to_string()]),
                    "{document}"
                );
                assert!(!accepted(&credential), "{document}");
            }
        }

        #[test]
        fn gcs_credential_in_two_base64_pieces_is_refused_by_both() {
            let (head, tail) = KEY.as_bytes().split_at(4);
            let glued = BASE64.encode(head) + &BASE64.encode(tail);
            assert_eq!(library_reads(&glued), (false, vec![]));
            assert!(!accepted(&glued));
        }

        fn fields() -> impl Strategy<Value = Vec<String>> {
            let kind = (
                prop_oneof![3 => Just("type"), 1 => Just(r"\u0074ype")],
                prop_oneof![
                    20 => Just(r#""service_account""#),
                    1 => Just(r#""external_account""#),
                    1 => Just(r#""impersonated_service_account""#),
                    1 => Just(r#""authorized_user""#),
                    1 => Just(r#""Service_Account""#),
                    1 => Just(r#""gdch_service_account""#),
                    1 => Just("7"),
                    1 => Just("null"),
                ],
            )
                .prop_map(|(name, value)| format!(r#""{name}":{value}"#));
            let text = |name: &'static str| {
                prop_oneof![
                    24 => "[a-z]{1,4}".prop_map(|v| format!(r#""{v}""#)),
                    1 => Just(r#""""#.to_string()),
                    1 => Just("7".to_string()),
                    1 => Just("null".to_string()),
                ]
                .prop_map(move |value| format!(r#""{name}":{value}"#))
            };
            let mostly_one = || prop_oneof![1 => Just(0usize), 20 => Just(1), 1 => Just(2)];
            let several = |field: BoxedStrategy<String>| {
                mostly_one().prop_flat_map(move |n| prop::collection::vec(field.clone(), n))
            };
            let extra = prop::sample::subsequence(
                vec![
                    EXTERNAL,
                    USER,
                    IMPERSONATED,
                    r#""nested":{"type":"external_account"}"#,
                    r#""project_id":"p""#,
                ],
                0..=2,
            );
            (
                several(kind.boxed()),
                several(text("private_key").boxed()),
                several(text("client_email").boxed()),
                extra,
            )
                .prop_map(|(kinds, keys, emails, extra)| {
                    let extra = extra.into_iter().map(str::to_string);
                    kinds
                        .into_iter()
                        .chain(keys)
                        .chain(emails)
                        .chain(extra)
                        .collect::<Vec<_>>()
                })
                .prop_shuffle()
        }

        fn document() -> impl Strategy<Value = String> {
            let around =
                |odd: &'static str| prop_oneof![16 => Just(""), 1 => Just(" \n"), 1 => Just(odd)];
            let body = prop_oneof![
                12 => fields().prop_map(|fields| format!("{{{}}}", fields.join(","))),
                1 => Just(r#"["service_account","k","e"]"#.to_string()),
                1 => Just(r#"["external_account","k","e"]"#.to_string()),
            ];
            (around("\u{feff}"), body, around("{}"))
                .prop_map(|(before, body, after)| format!("{before}{body}{after}"))
        }

        fn credential() -> impl Strategy<Value = String> {
            (document(), 0usize..12, any::<prop::sample::Index>()).prop_map(
                |(document, encoding, at)| {
                    let bytes = document.as_bytes();
                    let plain = BASE64.encode(bytes);
                    match encoding {
                        0 => BASE64_NOPAD.encode(bytes),
                        1 => BASE64URL.encode(bytes),
                        2 => {
                            let (head, tail) = plain.split_at(at.index(plain.len()));
                            format!("{head}\n{tail}")
                        }
                        3 | 4 => {
                            let (head, tail) = bytes.split_at(at.index(bytes.len()));
                            BASE64.encode(head) + &BASE64.encode(tail)
                        }
                        5 => document,
                        _ => plain,
                    }
                },
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2048))]

            #[test]
            fn gcs_credential_check_agrees_with_the_library(credential in credential()) {
                let (usable, asked) = library_reads(&credential);
                prop_assert_eq!(accepted(&credential), usable);
                if usable {
                    prop_assert_eq!(asked, Vec::<String>::new());
                }
            }
        }
    }

    fn service_account_json() -> String {
        static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let key = KEY.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("sa");
            let status = std::process::Command::new("ssh-keygen")
                .args([
                    "-q", "-t", "rsa", "-b", "2048", "-m", "PKCS8", "-N", "", "-f",
                ])
                .arg(&path)
                .status()
                .expect("ssh-keygen must be installed to run the GCS lifecycle tests");
            assert!(status.success(), "ssh-keygen failed");
            std::fs::read_to_string(&path).unwrap()
        });
        json!({
            "type": "service_account",
            "private_key": key,
            "client_email": "backup@project.iam.gserviceaccount.com",
        })
        .to_string()
    }

    const MINTED: &str = r#"{"access_token":"ya29.minted","expires_in":3600}"#;

    fn assert_minted_token_reads_the_bucket(fake: &Fake) {
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method(), http::Method::POST);
        assert_eq!(requests[0].uri(), "https://oauth2.googleapis.com/token");
        assert_eq!(requests[1].uri().path(), "/storage/v1/b/b");
        assert_eq!(requests[1].headers()["authorization"], "Bearer ya29.minted");
    }

    #[tokio::test]
    async fn gcs_lifecycle_service_account_key_exchanges_a_token() {
        let credential = data_encoding::BASE64.encode(service_account_json().as_bytes());
        let fake = Fake::answering([Some((200, MINTED)), Some((200, "{}"))]);
        let verdict = check_with(&location(&[("credential", &credential)]), fake.clone()).await;
        assert_eq!(verdict, NoRules);
        assert_minted_token_reads_the_bucket(&fake);
    }

    #[tokio::test]
    async fn gcs_lifecycle_key_file_exchanges_a_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sa.json");
        std::fs::write(&path, service_account_json()).unwrap();
        let fake = Fake::answering([Some((200, MINTED)), Some((200, "{}"))]);
        let at = path.to_str().unwrap();
        let verdict = check_with(&location(&[("credential_path", at)]), fake.clone()).await;
        assert_eq!(verdict, NoRules);
        assert_minted_token_reads_the_bucket(&fake);
        let missing = dir.path().join("none.json");
        let verdict = check_with(
            &location(&[("credential_path", missing.to_str().unwrap())]),
            Fake::answering([]),
        )
        .await;
        assert_eq!(verdict, Unverified);
    }

    #[tokio::test]
    async fn gcs_lifecycle_token_refusal_is_unverified() {
        let credential = data_encoding::BASE64.encode(service_account_json().as_bytes());
        let at = location(&[("credential", &credential)]);
        for status in [400, 401, 403] {
            let fake = Fake::answering([Some((status, r#"{"error":"invalid_grant"}"#))]);
            assert_eq!(check_with(&at, fake.clone()).await, Unverified, "{status}");
            assert_eq!(fake.requests.lock().unwrap().len(), 1, "{status}");
        }
        assert_eq!(check_with(&at, Fake::answering([None])).await, Inconclusive);
        let broken = location(&[("credential", "!!not base64!!")]);
        assert_eq!(check_with(&broken, Fake::answering([])).await, Unverified);
    }

    #[tokio::test]
    async fn gcs_lifecycle_odd_bucket_name_is_unverified() {
        for bucket in ["real/o", "b?x", "b#x", "B", ""] {
            let at = RepoLocation::new(
                "gcs",
                vec![
                    ("bucket", bucket),
                    ("root", "/repo"),
                    ("token", "ya29.test"),
                ],
            );
            let fake = Fake::answering([Some((200, "{}"))]);
            assert_eq!(check_with(&at, fake.clone()).await, Unverified, "{bucket}");
            assert!(fake.requests.lock().unwrap().is_empty(), "{bucket}");
        }
    }

    #[tokio::test]
    async fn gcs_lifecycle_without_credentials_is_unverified() {
        let fake = Fake::answering([Some((200, "{}"))]);
        assert_eq!(check_with(&location(&[]), fake.clone()).await, Unverified);
        assert!(fake.requests.lock().unwrap().is_empty());
        let fake = Fake::answering([Some((200, "{}"))]);
        let off = location(&[("skip_signature", "false")]);
        assert_eq!(check_with(&off, fake.clone()).await, Unverified);
        assert!(fake.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn gcs_lifecycle_anonymous_sends_no_authorization() {
        for flag in ["skip_signature", "allow_anonymous"] {
            let fake = Fake::answering([Some((200, "{}"))]);
            let verdict = check_with(&location(&[(flag, "true")]), fake.clone()).await;
            assert_eq!(verdict, NoRules, "{flag}");
            let requests = fake.requests.lock().unwrap();
            assert!(
                !requests[0].headers().contains_key("authorization"),
                "{flag}"
            );
        }
    }

    #[tokio::test]
    async fn gcs_lifecycle_does_not_follow_redirects() {
        for status in [302, 307] {
            let storage = lodestore_testkit::misdirect::Misdirect::start(status).await;
            let at = location(&[("skip_signature", "true"), ("endpoint", storage.endpoint())]);
            let verdict = check(&at).await;
            assert!(!matches!(verdict, NoRules), "{status}: {verdict:?}");
            assert_eq!((storage.asked(), storage.reached()), (1, 0), "{status}");
        }
    }
}
