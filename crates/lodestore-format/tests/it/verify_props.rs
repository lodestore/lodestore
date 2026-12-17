//! The bounded verification with its caches against the frozen one, on
//! hostile repositories: the same class of verdict and the same shards
//! verified and distrusted, reads that stay inside the budget, and no empty
//! run. The subject is `verify_pass` itself, over `Metered` and `MemoryMemo`.

use crate::gc_support::Fx;

use std::collections::{BTreeSet, HashSet};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lodestore_format::attest::read_attestations;
use lodestore_format::check::is_data_error;
use lodestore_format::crypto::BlobId;
use lodestore_format::error::Error;
use lodestore_format::keys::{ReadKeys, WriteKeys};
use lodestore_format::pack::PACK_MAX_SIZE;
use lodestore_format::store::{BlobStore, LocalFsStore, Metered, ReadBudget};
use lodestore_format::verify_diff::{
    Case, Class, Counting, Fixture, Outcome, Reads, Tally, apply_step, assert_agrees, budget_bytes,
    case_from_seed, classify, drive_reference, fixed_cases,
};
use lodestore_format::verify_snapshot::{
    MAX_LIES_PER_PASS, MemoryMemo, VerifyPass, check_snapshot_resolves, snapshot_index_refs,
    verify_pass, verify_shard,
};
use proptest::prelude::*;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};
use tokio::sync::Semaphore;

struct Env {
    fx: Fx,
    write: WriteKeys,
    root: PathBuf,
    made: u8,
}

impl Fixture for Env {
    fn store(&self) -> &LocalFsStore {
        &self.fx.store
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn read_keys(&self) -> &ReadKeys {
        self.fx.repo.read_keys()
    }

    fn write_keys(&self) -> &WriteKeys {
        &self.write
    }

    async fn honest_backup(&mut self, label: &str) -> BlobId {
        self.made = self.made.wrapping_add(1);
        let n = self.made;
        let files = [
            ("a", n % 4 + 1, 6000 + 1500 * usize::from(n % 3)),
            ("b", n.wrapping_mul(7).wrapping_add(50), 2500),
        ];
        self.fx.backup(label, &files).await.snapshot_id
    }
}

fn outcome_of(
    result: Result<VerifyPass, Error>,
    exceeded: bool,
    newly_verified: BTreeSet<BlobId>,
) -> Outcome {
    let (class, lies, lying) = match &result {
        Ok(pass) => {
            let lies: BTreeSet<_> = pass.lies.iter().map(|(id, _)| *id).collect();
            let lying = pass
                .check
                .iter()
                .flat_map(|c| c.lying.iter().copied())
                .collect();
            let class = if !lies.is_empty() {
                Class::Failed
            } else if exceeded {
                Class::Limit
            } else {
                Class::Verified
            };
            (class, lies, lying)
        }
        Err(_) if exceeded => (Class::Limit, BTreeSet::new(), BTreeSet::new()),
        Err(error) => (classify(error), BTreeSet::new(), BTreeSet::new()),
    };
    Outcome {
        class,
        newly_verified,
        lying,
        lies,
    }
}

/// The server's pass over a snapshot: attestations, the shards it names, then
/// `verify_pass`. A budget that ran out with no liar found is a `Limit`.
async fn drive_bounded<S: BlobStore>(
    store: &Metered<S>,
    keys: &ReadKeys,
    snapshot: &BlobId,
    memo: &MemoryMemo,
    budget: &ReadBudget,
    before: &HashSet<BlobId>,
) -> Outcome {
    let result = async {
        let attested = read_attestations(store, keys).await?;
        if attested.incomplete {
            return Err(Error::InvalidInput("attestations changed".into()));
        }
        let refs = snapshot_index_refs(store, keys, snapshot).await?;
        verify_pass(store, keys, snapshot, &refs, memo, &attested.shards).await
    }
    .await;
    let newly = memo.verified().difference(before).copied().collect();
    outcome_of(result, budget.exceeded(), newly)
}

/// `(outcome, what the store was asked, whether the budget ran out)`.
async fn bounded(
    env: &Env,
    snapshot: &BlobId,
    memo: &MemoryMemo,
    before: &HashSet<BlobId>,
    limit: u64,
) -> (Outcome, Reads, bool) {
    let counting = Counting::new(env.store());
    let budget = Arc::new(ReadBudget::new(limit));
    let metered = Metered::new(
        &counting,
        budget.clone(),
        Arc::new(Semaphore::new(1 << 30)),
        1 << 30,
    );
    let outcome = drive_bounded(&metered, env.read_keys(), snapshot, memo, &budget, before).await;
    (outcome, counting.take(), budget.exceeded())
}

fn assert_same_sets(oracle: &Outcome, subject: &Outcome, context: &str) {
    assert_eq!(oracle.lies, subject.lies, "{context}: liars differ");
    assert_eq!(
        oracle.lying, subject.lying,
        "{context}: attested liars differ"
    );
}

/// One snapshot through the frozen path and the bounded one.
async fn verify_one(
    env: &Env,
    snapshot: &BlobId,
    budget: Option<u64>,
    oracle_verified: &mut HashSet<BlobId>,
    memo: &MemoryMemo,
    tally: &Tally,
    context: &str,
) {
    let keys = env.read_keys();
    let before = oracle_verified.clone();
    let counting = Counting::new(env.store());
    let oracle = drive_reference(&counting, keys, snapshot, oracle_verified).await;
    let reference = counting.take();
    assert_ne!(oracle.class, Class::Retry, "{context}: {oracle:?}");
    if !oracle.distrusted().is_empty() {
        Tally::bump(&tally.liars);
    }

    if let Some(thousandths) = budget {
        let limit = budget_bytes(thousandths, reference.bytes());
        let (subject, reads, exhausted) =
            bounded(env, snapshot, &memo.clone(), &before, limit).await;
        let context = format!("{context}, budget {limit} of {}", reference.bytes());
        assert_agrees(&oracle, &subject, exhausted, &context);
        if exhausted {
            Tally::bump(&tally.exhausted);
            if !subject.lies.is_empty() {
                Tally::bump(&tally.exhausted_after_liar);
            }
        } else {
            assert_same_sets(&oracle, &subject, &context);
        }
        assert!(
            reads.bytes() <= limit + PACK_MAX_SIZE as u64 + 1,
            "{context}: read {} bytes",
            reads.bytes()
        );
    }

    let (subject, reads, exhausted) = bounded(env, snapshot, memo, &before, u64::MAX).await;
    assert!(!exhausted, "{context}");
    assert_agrees(&oracle, &subject, false, context);
    assert_same_sets(&oracle, &subject, context);
    assert_eq!(&memo.verified(), &*oracle_verified, "{context}");
    let (old_packs, new_packs) = (reference.bytes_under("packs/"), reads.bytes_under("packs/"));
    assert!(
        new_packs <= old_packs,
        "{context}: {new_packs} bytes of packs, the frozen path read {old_packs}"
    );
    if new_packs < old_packs {
        Tally::bump(&tally.hits);
    }

    wrappers_agree(env, snapshot, &before, &oracle, context).await;
}

/// The loop of the old server over the wrappers `verify_shard` and
/// `check_snapshot_resolves`, which keep their verdicts over `KnownShards`.
async fn wrappers_outcome(
    env: &Env,
    snapshot: &BlobId,
    before: &HashSet<BlobId>,
) -> Result<Outcome, Error> {
    let (store, keys) = (env.store(), env.read_keys());
    let attested = read_attestations(store, keys).await?;
    let refs = snapshot_index_refs(store, keys, snapshot).await?;
    let mut verified = before.clone();
    let (mut lies, mut seen) = (BTreeSet::new(), HashSet::new());
    let mut stopped = None;
    for shard in &refs {
        if verified.contains(shard) || !seen.insert(*shard) {
            continue;
        }
        if lies.len() >= MAX_LIES_PER_PASS {
            break;
        }
        match verify_shard(store, keys, shard).await {
            Ok(Some(_)) => {
                verified.insert(*shard);
            }
            Ok(None) => {}
            Err(error) if is_data_error(&error) => {
                lies.insert(*shard);
            }
            Err(error) if lies.is_empty() => stopped = Some(error),
            Err(_) => break,
        }
        if stopped.is_some() {
            break;
        }
    }
    let mut lying = BTreeSet::new();
    let class = match stopped {
        Some(error) => classify(&error),
        None if !lies.is_empty() => Class::Failed,
        None => {
            match check_snapshot_resolves(store, keys, snapshot, &verified, &attested.shards).await
            {
                Ok(check) => {
                    verified.extend(check.newly_verified.iter().copied());
                    lying = check.lying.into_iter().collect();
                    Class::Verified
                }
                Err(error) => classify(&error),
            }
        }
    };
    Ok(Outcome {
        class,
        newly_verified: verified.difference(before).copied().collect(),
        lying,
        lies,
    })
}

async fn wrappers_agree(
    env: &Env,
    snapshot: &BlobId,
    before: &HashSet<BlobId>,
    oracle: &Outcome,
    context: &str,
) {
    let subject = wrappers_outcome(env, snapshot, before).await.unwrap();
    assert_agrees(oracle, &subject, false, context);
    assert_same_sets(oracle, &subject, context);
}

async fn run_case(case: &Case, tally: &Tally) {
    let fx = Fx::seeded(case.seed).await;
    let write = fx.repo.read_keys().write_keys(fx.repo.config_hash());
    let root = fx.tmp.path().join("repo");
    let mut env = Env {
        fx,
        write,
        root,
        made: 0,
    };
    let memo = MemoryMemo::new(HashSet::new());
    let mut verified = HashSet::new();
    for i in 0..case.honest {
        let snapshot = env.honest_backup(&format!("h{i}")).await;
        let context = format!("seed {} honest {i}", case.seed);
        verify_one(&env, &snapshot, None, &mut verified, &memo, tally, &context).await;
    }
    for (i, step) in case.steps.iter().enumerate() {
        let snapshot = apply_step(&mut env, step).await.unwrap();
        if !step.between.is_empty() {
            Tally::bump(&tally.pack_changes);
        }
        let context = format!("seed {} step {i}: {step:?}", case.seed);
        verify_one(
            &env,
            &snapshot,
            step.budget,
            &mut verified,
            &memo,
            tally,
            &context,
        )
        .await;
    }
}

fn run_blocking(case: &Case, tally: &Tally) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run_case(case, tally));
}

#[test]
fn verify_bounded_agrees_on_fixed_cases() {
    let tally = Tally::default();
    for case in fixed_cases() {
        run_blocking(&case, &tally);
    }
    println!("{}", tally.line());
    tally.assert_floor();
}

#[test]
/// The differential check that the cached, bounded verification says what the
/// frozen one says, reads inside its budget, and is not run on empty cases.
fn verify_bounded_agrees_with_reference_on_hostile_repositories() {
    let tally = Tally::default();
    for case in fixed_cases() {
        run_blocking(&case, &tally);
    }
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
                "tests/proptest-regressions/verify_props.txt",
            ))),
            ..Config::with_cases(24)
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    runner
        .run(&any::<u64>(), |seed| {
            let case = case_from_seed(seed);
            std::panic::catch_unwind(AssertUnwindSafe(|| run_blocking(&case, &tally))).map_err(
                |panic| {
                    let text = panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
                        .unwrap_or_default();
                    TestCaseError::fail(text)
                },
            )
        })
        .unwrap_or_else(|e| panic!("{e}"));
    println!("{}", tally.line());
    tally.assert_floor();
}
