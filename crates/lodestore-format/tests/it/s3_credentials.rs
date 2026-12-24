use std::time::Duration;

use lodestore_format::store::{BlobStore, RepoLocation, StaticCredentials};
use lodestore_testkit::fault_proxy::{FaultAction, FaultPlan, FaultProxy, FaultRule};

fn key(id: &str, secret: &str) -> Option<StaticCredentials> {
    Some(StaticCredentials {
        access_key_id: id.into(),
        secret_access_key: secret.into(),
    })
}

#[tokio::test]
async fn s3_location_never_signs_with_the_credentials_of_the_host() {
    // SAFETY: nextest runs each test in its own process and nothing reads the environment yet.
    unsafe {
        std::env::set_var("AWS_ACCESS_KEY_ID", "HOSTKEYID");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "host-secret");
        std::env::set_var("AWS_SESSION_TOKEN", "HOSTSESSIONTOKEN");
    }
    let refuse = FaultRule {
        method: "GET",
        key_prefix: String::new(),
        action: FaultAction::Respond {
            status: 403,
            body: "",
        },
        times: u32::MAX,
    };
    let storage = FaultProxy::start("http://127.0.0.1:1", FaultPlan::none().with(refuse)).await;
    let endpoint = storage.endpoint();
    let location = RepoLocation::new("s3", [("bucket", "b"), ("endpoint", endpoint.as_str())]);
    for (case, creds) in [
        ("no key", None),
        ("empty key", key("", "")),
        ("empty id", key("", "secret")),
        ("empty secret", key("AGENTKEYID", "")),
        ("blank id", key(" ", "secret")),
        ("blank secret", key("AGENTKEYID", "\t\n")),
    ] {
        let opened = location.open(creds);
        if let Ok(store) = &opened {
            let _ = store.get("config").await;
        }
        assert_eq!(storage.requests(), [], "{case}: a request was sent");
        let error = opened.err().expect(case).to_string();
        assert!(error.contains("access key ID"), "{case}: {error}");
    }

    let store = location.open(key("AGENTKEYID", "agent-secret")).unwrap();
    store.get("config").await.unwrap_err();
    let url = store
        .presign_read("config", Duration::from_secs(60))
        .await
        .unwrap()
        .unwrap()
        .url;
    assert!(url.contains("X-Amz-Credential=AGENTKEYID"), "{url}");
    let requests = storage.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(!format!("{requests:?}").contains("HOSTSESSIONTOKEN"));
}
