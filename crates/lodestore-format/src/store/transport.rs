//! The HTTP transport of every cloud store. The server a request goes to never
//! picks the next address: redirects are not followed, and an upload session
//! that lives on another server is refused.

use std::sync::LazyLock;

use http::header::LOCATION;
use http::{Method, Request, Response};
use opendal::{
    Buffer, Error, ErrorKind, HttpBody, HttpTransport, HttpTransporter, Operator, Result,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use reqwest::Url;
use reqwest::redirect::Policy;

static TRANSPORT: LazyLock<HttpTransporter> = LazyLock::new(|| {
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("the HTTP client builds");
    HttpTransporter::new(StayingTransport(ReqwestTransport::new(client)))
});

pub(super) fn stay_on_endpoint(op: Operator) -> Operator {
    let ctx = op
        .base_context()
        .with_http_transport(HttpTransporter::clone(&TRANSPORT));
    op.with_context(ctx)
}

struct StayingTransport(ReqwestTransport);

impl HttpTransport for StayingTransport {
    async fn fetch(&self, request: Request<Buffer>) -> Result<Response<HttpBody>> {
        let asked = opens_upload_session(&request).then(|| request.uri().to_string());
        let response = self.0.fetch(request).await?;
        if let Some(asked) = asked
            && response.status().is_success()
            && let Some(session) = response.headers().get(LOCATION)
            && !session.to_str().is_ok_and(|s| may_continue_at(&asked, s))
        {
            return Err(Error::new(
                ErrorKind::Unexpected,
                "the storage moved the upload to another server",
            ));
        }
        Ok(response)
    }
}

/// OpenDAL sends the data to the `Location` a GCS upload session answers with.
fn opens_upload_session(request: &Request<Buffer>) -> bool {
    request.method() == Method::POST
        && request
            .uri()
            .query()
            .is_some_and(|q| q.split('&').any(|p| p == "uploadType=resumable"))
}

/// Google may name another of its own hosts than a private endpoint was asked by.
fn may_continue_at(asked: &str, session: &str) -> bool {
    let (Ok(asked), Ok(session)) = (Url::parse(asked), Url::parse(session)) else {
        return false;
    };
    let google = session.scheme() == "https"
        && session.port().is_none()
        && session
            .host_str()
            .is_some_and(|h| h.ends_with(".googleapis.com"));
    google || asked.origin() == session.origin()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_upload_session_stays_on_its_server() {
        let local = "http://127.0.0.1:4443/upload/storage/v1/b/b/o?uploadType=resumable";
        for (asked, session, allowed) in [
            (local, "http://127.0.0.1:4443/upload?id=1", true),
            (local, "http://127.0.0.1:4444/upload?id=1", false),
            (local, "https://127.0.0.1:4443/upload?id=1", false),
            (local, "http://10.0.0.5/upload", false),
            (local, "http://127.0.0.1:4443@10.0.0.5/upload", false),
            (local, "/upload?id=1", false),
            (local, "", false),
            (local, "https://storage.googleapis.com/upload?id=1", true),
            (local, "http://storage.googleapis.com/upload?id=1", false),
            (local, "https://storage.googleapis.com:8443/upload", false),
            (local, "https://storage.googleapis.com.evil.test/u", false),
            (local, "https://evilgoogleapis.com/upload", false),
            (
                "https://gcs.test/upload",
                "https://gcs.test:443/upload?id=1",
                true,
            ),
        ] {
            assert_eq!(may_continue_at(asked, session), allowed, "{session}");
        }
    }
}
