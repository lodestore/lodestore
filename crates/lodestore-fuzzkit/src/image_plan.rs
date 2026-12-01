//! The agent's intake of the plan of a VM disk, fed a stream from the fuzzer.
//! The size of the disk is the one the head names (a flag bit makes it differ
//! by one, another changes the disk name), as the snapshot's own config would
//! state it. A plan that is accepted must give a table of exactly the size the
//! disk needs, every record of it readable; one that is refused leaves no file.

use std::fs;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;

use lodestore_agent::jobs::image_plan::{ImagePlanSource, fetch_table_with};
use lodestore_agent::jobs::restore::PlanError;
use lodestore_format::restore_table::table_bytes;
use lodestore_proto::agent::v1::RestoreImagePlanBatch;
use lodestore_proto::agent::v1::restore_image_plan_batch::Body;
use prost::Message;
use tokio::runtime::{Builder, Runtime};

const MAX_BATCHES: usize = 64;
const MAX_CHECKED: u64 = 4096;

struct Mem {
    batches: Vec<RestoreImagePlanBatch>,
    pos: usize,
}

impl ImagePlanSource for Mem {
    async fn open(&mut self, _: &str, _: u64) -> Result<(), PlanError> {
        self.pos = 0;
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<RestoreImagePlanBatch>, PlanError> {
        let batch = self.batches.get(self.pos).cloned();
        self.pos += 1;
        Ok(batch)
    }
}

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime")
    })
}

fn batches(mut rest: &[u8]) -> Vec<RestoreImagePlanBatch> {
    let mut out = Vec::new();
    while out.len() < MAX_BATCHES
        && let Some((len, tail)) = rest.split_first_chunk::<2>()
    {
        let (body, tail) = tail.split_at(usize::from(u16::from_le_bytes(*len)).min(tail.len()));
        rest = tail;
        if let Ok(batch) = RestoreImagePlanBatch::decode(body) {
            out.push(batch);
        }
    }
    out
}

pub fn image_plan(data: &[u8]) {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let batches = batches(rest);
    let (mut disk, mut size) = batches
        .iter()
        .find_map(|b| match &b.body {
            Some(Body::Head(h)) => Some((h.disk.clone(), h.size)),
            _ => None,
        })
        .unwrap_or_else(|| ("scsi0".to_owned(), 0));
    if flags & 1 != 0 {
        size = size.wrapping_add(1);
    }
    if flags & 2 != 0 {
        disk.push('x');
    }
    let dir = tempfile::tempdir().expect("a temporary folder");
    let path = dir.path().join("table");
    let mut plan = Mem { batches, pos: 0 };
    let cancel = AtomicBool::new(false);
    let outcome = runtime().block_on(fetch_table_with(
        &mut plan,
        &disk,
        size,
        &path,
        &cancel,
        &[],
    ));
    match outcome {
        Ok(table) => {
            assert_eq!(
                fs::metadata(&path).expect("the table file").len(),
                table_bytes(size),
                "an accepted plan fills the table exactly"
            );
            for index in (0..table.chunks().min(MAX_CHECKED)).chain(table.chunks().checked_sub(1)) {
                table
                    .entry(index)
                    .expect("every record of an accepted plan reads back");
            }
        }
        Err(_) => assert!(!path.exists(), "a refused plan leaves no file"),
    }
}
