use bytes::Bytes;
use lodestore_format::store::{BlobDelete, BlobError, BlobStore, RepoLocation, StaticCredentials};
use lodestore_testkit::misdirect::Misdirect;

const KEY: &str = "packs/00/k";

fn locations(endpoint: &str) -> [(RepoLocation, Option<StaticCredentials>); 3] {
    let key = StaticCredentials {
        access_key_id: "id".into(),
        secret_access_key: "secret".into(),
    };
    [
        (
            RepoLocation::new("s3", [("bucket", "b"), ("endpoint", endpoint)]),
            Some(key),
        ),
        (
            RepoLocation::new(
                "azblob",
                [
                    ("container", "c"),
                    ("account_name", "a"),
                    ("sas_token", "sv=1&sig=x"),
                    ("endpoint", endpoint),
                ],
            ),
            None,
        ),
        (
            RepoLocation::new(
                "gcs",
                [
                    ("bucket", "b"),
                    ("skip_signature", "true"),
                    ("endpoint", endpoint),
                ],
            ),
            None,
        ),
    ]
}

fn refused<T: std::fmt::Debug>(case: &str, result: Result<T, BlobError>) {
    assert!(
        matches!(
            result,
            Err(BlobError::Backend {
                temporary: false,
                ..
            })
        ),
        "{case}: {result:?}"
    );
}

/// A PUT is replayed as a GET after 303 only: the HTTP client cannot send its body twice.
#[tokio::test]
async fn cloud_stores_do_not_follow_redirects() {
    for status in [301, 302, 303, 307, 308] {
        let storage = Misdirect::start(status).await;
        for (location, creds) in locations(storage.endpoint()) {
            let store = location.open(creds).unwrap();
            let before = storage.asked();
            let case = |op: &str| format!("{} {op} {status}", location.backend);
            let data = Bytes::from_static(b"data");
            refused(&case("put"), store.put_if_absent(KEY, data).await);
            refused(&case("get"), store.get(KEY).await);
            refused(&case("range"), store.get_range(KEY, 0..2).await);
            refused(&case("list"), store.list("packs/").await);
            refused(&case("stat"), store.stat(KEY).await);
            refused(&case("delete"), store.delete(KEY).await);
            assert!(storage.asked() >= before + 6, "{}", case("requests"));
            assert_eq!(storage.reached(), 0, "{}", case("followed"));
        }
    }
}

#[tokio::test]
async fn a_gcs_upload_does_not_move_to_another_server() {
    let storage = Misdirect::start(200).await;
    let [_, _, (gcs, _)] = locations(storage.endpoint());
    let store = gcs.open(None).unwrap();
    let error = store
        .put_if_absent(KEY, Bytes::from_static(b"data"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("another server"), "{error}");
    assert_eq!(storage.asked(), 1);
    assert_eq!(storage.reached(), 0);
}

/// Only a successful answer opens a session, so an error keeps its meaning.
#[tokio::test]
async fn a_location_on_a_gcs_error_does_not_hide_the_error() {
    let storage = Misdirect::start(412).await;
    let [_, _, (gcs, _)] = locations(storage.endpoint());
    let store = gcs.open(None).unwrap();
    let result = store.put_if_absent(KEY, Bytes::from_static(b"data")).await;
    assert!(
        matches!(result, Err(BlobError::AlreadyExists)),
        "{result:?}"
    );
    assert_eq!(storage.reached(), 0);
}
