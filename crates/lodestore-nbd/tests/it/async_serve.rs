use std::time::Duration;

use lodestore_nbd::wire::{
    CMD_DISC, CMD_FLUSH, CMD_READ, CMD_TRIM, CMD_WRITE, CMD_WRITE_ZEROES, CONTEXT_ALLOCATION,
    EINVAL, EIO, EOVERFLOW, EPERM, OPT_GO, OPT_SET_META_CONTEXT, OPT_STRUCTURED_REPLY,
    option_request, request,
};
use lodestore_nbd::{AsyncExport, Client, Descriptor, Error, Limits, serve_async};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

const M: u64 = 1 << 20;
const OPT_REPLY_MAGIC: u64 = 0x0003_e889_0455_65a9;
const GREETING: usize = 18;
const ERROR_CHUNK: usize = 26;

fn pattern(len: u64) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + (i >> 12)) % 251 + 1) as u8)
        .collect()
}

struct Slow {
    data: Vec<u8>,
    delay: Duration,
    fail_at: Option<u64>,
    reads: u32,
}

impl Slow {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            delay: Duration::ZERO,
            fail_at: None,
            reads: 0,
        }
    }
}

impl AsyncExport for Slow {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn name(&self) -> &str {
        ""
    }

    async fn read(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, u32> {
        self.reads += 1;
        tokio::task::yield_now().await;
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail_at == Some(offset) {
            return Err(EIO);
        }
        let start = offset as usize;
        Ok(self.data[start..start + len as usize].to_vec())
    }
}

async fn with_client<T>(
    export: &mut Slow,
    server_limits: Limits,
    f: impl AsyncFnOnce(&mut Client<DuplexStream>) -> T,
) -> T {
    let (c, s) = duplex(64 << 10);
    let server = serve_async(s, export, &server_limits);
    let client = async {
        let limits = Limits {
            op_timeout: Duration::from_secs(10),
            ..Limits::default()
        };
        let mut client = Client::handshake(c, "", &[], limits).await.unwrap();
        let out = f(&mut client).await;
        client.disconnect().await.unwrap();
        out
    };
    let (served, out) = tokio::join!(server, client);
    served.unwrap();
    out
}

fn raw_prefix() -> Vec<u8> {
    let mut queries = 0u32.to_be_bytes().to_vec();
    queries.extend_from_slice(&1u32.to_be_bytes());
    queries.extend_from_slice(&(CONTEXT_ALLOCATION.len() as u32).to_be_bytes());
    queries.extend_from_slice(CONTEXT_ALLOCATION.as_bytes());
    let mut go = 0u32.to_be_bytes().to_vec();
    go.extend_from_slice(&0u16.to_be_bytes());
    [
        3u32.to_be_bytes().to_vec(),
        option_request(OPT_STRUCTURED_REPLY, &[]),
        option_request(OPT_SET_META_CONTEXT, &queries),
        option_request(OPT_GO, &go),
    ]
    .concat()
}

/// Walks the greeting and the option replies; what follows is the replies to the requests.
fn handshake_len(out: &[u8]) -> usize {
    let mut pos = GREETING;
    while out.len() >= pos + 20
        && u64::from_be_bytes(out[pos..pos + 8].try_into().unwrap()) == OPT_REPLY_MAGIC
    {
        let len = u32::from_be_bytes(out[pos + 16..pos + 20].try_into().unwrap()) as usize;
        pos += 20 + len;
    }
    pos
}

/// Sends raw requests, each answered by a structured error chunk, and returns the errnos.
async fn error_replies(export: &mut Slow, requests: Vec<u8>) -> Vec<u32> {
    let script = [raw_prefix(), requests, request(CMD_DISC, 99, 0, 0)].concat();
    let (client, server) = duplex(64 << 10);
    let (mut read, mut write) = tokio::io::split(client);
    let limits = Limits::default();
    let writer = async move {
        let _ = write.write_all(&script).await;
        let _ = write.shutdown().await;
    };
    let reader = async move {
        let mut out = Vec::new();
        let _ = read.read_to_end(&mut out).await;
        out
    };
    let (served, out, ()) = tokio::join!(serve_async(server, export, &limits), reader, writer);
    served.unwrap();
    out[handshake_len(&out)..]
        .chunks(ERROR_CHUNK)
        .map(|c| {
            assert_eq!(c.len(), ERROR_CHUNK, "every reply is an error chunk");
            u32::from_be_bytes(c[20..24].try_into().unwrap())
        })
        .collect()
}

#[tokio::test]
async fn async_serve_reads_back() {
    let data = pattern(10 * M);
    let mut export = Slow::new(data.clone());
    with_client(&mut export, Limits::default(), async |c| {
        assert_eq!(c.size(), 10 * M);
        assert!(c.read_only());
        let mut pos = 0u64;
        while pos < 10 * M {
            let got = c.read(pos, M as u32).await.unwrap();
            assert_eq!(got, data[pos as usize..(pos + M) as usize]);
            pos += M;
        }
        for (offset, len) in [(12_345u64, 100_000u32), (3 * M + 7, 1), (10 * M - 513, 513)] {
            let got = c.read(offset, len).await.unwrap();
            assert_eq!(got, data[offset as usize..offset as usize + len as usize]);
        }
    })
    .await;
}

#[tokio::test]
async fn async_serve_slow_read_outlives_op_timeout() {
    let data = pattern(M);
    let mut export = Slow::new(data.clone());
    export.delay = Duration::from_millis(300);
    let limits = Limits {
        op_timeout: Duration::from_millis(100),
        ..Limits::default()
    };
    with_client(&mut export, limits, async |c| {
        assert_eq!(c.read(0, 4096).await.unwrap(), data[..4096]);
        assert_eq!(c.read(4096, 4096).await.unwrap(), data[4096..8192]);
    })
    .await;
}

#[tokio::test]
async fn async_serve_read_error_is_reported() {
    let data = pattern(M);
    let mut export = Slow::new(data.clone());
    export.fail_at = Some(4096);
    with_client(&mut export, Limits::default(), async |c| {
        match c.read(4096, 4096).await {
            Err(Error::Remote { errno, .. }) => assert_eq!(errno, EIO),
            other => panic!("expected a remote EIO, got {other:?}"),
        }
        assert_eq!(c.read(8192, 4096).await.unwrap(), data[8192..12288]);
    })
    .await;
}

#[tokio::test]
async fn async_serve_out_of_range() {
    let mut export = Slow::new(pattern(M));
    let max = Limits::default().max_read;
    let requests = [
        request(CMD_READ, 1, M, 4096),
        request(CMD_READ, 2, M - 100, 4096),
        request(CMD_READ, 3, u64::MAX - 10, 4096),
        request(CMD_READ, 4, 0, 0),
        request(CMD_READ, 5, 0, max + 1),
    ]
    .concat();
    let errnos = error_replies(&mut export, requests).await;
    assert_eq!(errnos, [EINVAL, EINVAL, EINVAL, EINVAL, EOVERFLOW]);
    assert_eq!(export.reads, 0, "a refused request never reaches read");
}

#[tokio::test]
async fn async_serve_write_refused() {
    let data = pattern(M);
    let mut export = Slow::new(data.clone());
    let requests = [
        request(CMD_WRITE, 1, 0, 4096),
        vec![0xee; 4096],
        request(CMD_TRIM, 2, 0, 4096),
        request(CMD_WRITE_ZEROES, 3, 0, 4096),
        request(CMD_FLUSH, 4, 0, 0),
    ]
    .concat();
    let errnos = error_replies(&mut export, requests).await;
    assert_eq!(errnos, [EPERM; 4]);
    assert_eq!(export.data, data);
    assert_eq!(export.reads, 0);
}

#[tokio::test]
async fn async_serve_block_status_all_data() {
    let mut export = Slow::new(pattern(M));
    with_client(&mut export, Limits::default(), async |c| {
        let status = c.block_status(4096, 256 * 1024).await.unwrap();
        assert_eq!(
            status.allocation,
            vec![Descriptor {
                len: 256 * 1024,
                flags: 0
            }]
        );
        assert!(status.dirty.is_none());
    })
    .await;
}
