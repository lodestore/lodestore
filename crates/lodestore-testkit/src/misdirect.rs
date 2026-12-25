//! A storage endpoint that answers every request by naming another server in
//! `Location`, and that other server, which counts who came.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::http::{StatusCode, header::LOCATION};

pub struct Misdirect {
    endpoint: String,
    asked: Arc<AtomicUsize>,
    reached: Arc<AtomicUsize>,
}

async fn serve(status: StatusCode, location: Option<String>) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binding the endpoint");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let app = Router::new().fallback(move |_: Bytes| {
        count.fetch_add(1, Ordering::SeqCst);
        let location = location.clone().map(|l| [(LOCATION, l)]);
        async move { (status, location, "{}") }
    });
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, requests)
}

impl Misdirect {
    pub async fn start(status: u16) -> Misdirect {
        let (target, reached) = serve(StatusCode::OK, None).await;
        let status = StatusCode::from_u16(status).expect("a status");
        let (endpoint, asked) = serve(status, Some(format!("{target}/elsewhere"))).await;
        Misdirect {
            endpoint,
            asked,
            reached,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Requests the endpoint itself answered.
    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Requests that went on to the other server.
    pub fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }
}
