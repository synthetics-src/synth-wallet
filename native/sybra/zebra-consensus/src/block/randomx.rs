//! Bounded, ancestry-aware RandomX verification for untrusted commit requests.

use std::{sync::Arc, time::Duration};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower::{Service, ServiceExt};
use zebra_chain::{block, parameters::Network, work::randomx};
use zebra_state as zs;

use super::{BlockError, VerifyBlockError};
use crate::BoxError;

/// Bounds retained request bodies independently of the inbound downloader limit.
const BODY_BUDGET_BYTES: u64 = 96_000_000;
// Charge the largest legal serialized block up front, before any state or transaction work.
const MAX_REQUESTS: usize = (BODY_BUDGET_BYTES / block::MAX_BLOCK_BYTES) as usize;
const _: () = assert!(MAX_REQUESTS > RANDOMX_MAX_WAITING_FOR_PARENT);
/// Missing parents never consume the slots used by ready-to-verify parents.
pub const RANDOMX_MAX_WAITING_FOR_PARENT: usize = 32;
/// The primitive owns bounded cache workers. Only this many verifier calls may
/// enter its blocking API at once; mining has its own independent work budget.
const MAX_HASH_CALLS: usize = 2;
/// Bound both ancestry retries and time spent waiting to enter the hashing pool.
const CONTEXT_TIMEOUT: Duration = Duration::from_secs(90);
const HASH_QUEUE_TIMEOUT: Duration = Duration::from_secs(30);
const CONTEXT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Shared admission state across all clones of the semantic verifier.
#[derive(Clone, Debug)]
pub(super) struct Admission {
    requests: Arc<Semaphore>,
    proposals: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
    hashing: Arc<Semaphore>,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
            proposals: Arc::new(Semaphore::new(4)),
            waiting: Arc::new(Semaphore::new(RANDOMX_MAX_WAITING_FOR_PARENT)),
            hashing: Arc::new(Semaphore::new(MAX_HASH_CALLS)),
        }
    }
}

impl Admission {
    /// Reserve a maximum-sized body for the entire request, including a proposal.
    /// Different bodies can share a header. Their authentication remains independent.
    pub(super) fn admit(
        &self,
        proposal: bool,
    ) -> Result<(OwnedSemaphorePermit, Option<OwnedSemaphorePermit>), VerifyBlockError> {
        let proposal_permit = if proposal {
            Some(
                self.proposals
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| VerifyBlockError::RandomXBusy)?,
            )
        } else {
            None
        };
        let body = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| VerifyBlockError::RandomXBusy)?;
        Ok((body, proposal_permit))
    }

    /// Obtain ancestry before acquiring a hash slot. Missing-parent waiters are
    /// bounded separately so child blocks cannot prevent their parents making
    /// progress. No failure here implies peer misbehaviour.
    async fn context<S>(
        &self,
        state: S,
        header: &block::Header,
        hash: block::Hash,
    ) -> Result<zs::RandomXPowContext, VerifyBlockError>
    where
        S: Service<zs::Request, Response = zs::Response, Error = BoxError> + Send + Clone + 'static,
        S::Future: Send + 'static,
    {
        let resolve = async move {
            let mut waiting = None;
            loop {
                let result = state
                    .clone()
                    .oneshot(zs::Request::RandomXPowContext {
                        parent_hash: header.previous_block_hash,
                        candidate_time: header.time,
                    })
                    .await
                    .map_err(|source| {
                        if source.downcast_ref::<zs::RandomXReadBusy>().is_some() {
                            VerifyBlockError::RandomXBusy
                        } else {
                            VerifyBlockError::StateService { source, hash }
                        }
                    })?;
                match result {
                    zs::Response::RandomXPowContext(Some(context)) => return Ok(context),
                    zs::Response::RandomXPowContext(None) => {}
                    _ => unreachable!("RandomXPowContext request has its corresponding response"),
                }
                if waiting.is_none() {
                    waiting = Some(
                        self.waiting
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| VerifyBlockError::RandomXBusy)?,
                    );
                }
                tokio::time::sleep(CONTEXT_POLL_INTERVAL).await;
            }
        };
        tokio::time::timeout(CONTEXT_TIMEOUT, resolve)
            .await
            .map_err(|_| VerifyBlockError::RandomXContextUnavailable(hash))?
    }

    pub(super) async fn verify<S>(
        &self,
        state: S,
        block: Arc<block::Block>,
        height: block::Height,
        hash: block::Hash,
        network: &Network,
        proposal: bool,
    ) -> Result<(), VerifyBlockError>
    where
        S: Service<zs::Request, Response = zs::Response, Error = BoxError> + Send + Clone + 'static,
        S::Future: Send + 'static,
    {
        let header = block.header.clone();
        let context = self.context(state, &header, hash).await?;
        check_context(&context, &header, height, hash)?;
        if let Some(schedule) = network.producer_schedule() {
            let root = context
                .parent_history_root
                .ok_or(VerifyBlockError::RandomXContextUnavailable(hash))?;
            block
                .check_auth_commitment(root)
                .map_err(BlockError::ProducerAuthCommitment)?;
            block::producer::verify_for(&block, height, schedule)
                .map_err(BlockError::ProducerAuthorization)?;
        }
        if proposal {
            return Ok(());
        }
        let key = network
            .randomx_rules()
            .expect("the semantic verifier calls this method only for active RandomX")
            .key(context.seed_hash);
        let permit = tokio::time::timeout(HASH_QUEUE_TIMEOUT, self.hashing.clone().acquire_owned())
            .await
            .map_err(|_| VerifyBlockError::RandomXBusy)?
            .map_err(|_| VerifyBlockError::RandomXBusy)?;
        run_native(permit, HASH_QUEUE_TIMEOUT, move || {
            randomx::verify(&header, &key)
        })
        .await
    }
}

async fn run_native(
    permit: OwnedSemaphorePermit,
    timeout: Duration,
    verify: impl FnOnce() -> Result<(), randomx::Error> + Send + 'static,
) -> Result<(), VerifyBlockError> {
    let work = tokio::task::spawn_blocking(move || {
        // A detached caller cannot release this permit until the native job actually ends.
        let _permit = permit;
        verify()
    });
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| VerifyBlockError::RandomXBusy)?
        .map_err(VerifyBlockError::RandomXWorker)??;
    Ok(())
}

fn check_context(
    context: &zs::RandomXPowContext,
    header: &block::Header,
    height: block::Height,
    hash: block::Hash,
) -> Result<(), VerifyBlockError> {
    if context.parent_hash != header.previous_block_hash || context.height != height {
        return Err(VerifyBlockError::RandomXContextHeight {
            hash,
            claimed: height,
            expected: context.height,
        });
    }
    if context.expected_difficulty != header.difficulty_threshold {
        return Err(VerifyBlockError::RandomXContextTarget(hash));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zebra_chain::{block::Block, serialization::ZcashDeserializeInto};

    use super::*;

    fn header() -> block::Header {
        let block: Block = zebra_test::vectors::BLOCK_MAINNET_GENESIS_BYTES
            .zcash_deserialize_into()
            .expect("genesis fixture parses");
        (*block.header).clone()
    }

    #[test]
    fn randomx_admission_caps_bodies_and_releases_on_drop() {
        let admission = Admission::default();
        let guards: Vec<_> = (0..MAX_REQUESTS)
            .map(|_| {
                admission
                    .admit(false)
                    .expect("room for a maximum-sized body")
            })
            .collect();
        assert!(matches!(
            admission.admit(false),
            Err(VerifyBlockError::RandomXBusy)
        ));
        drop(guards);
        assert!(admission.admit(false).is_ok());
    }

    #[test]
    fn randomx_proposals_leave_capacity_for_commits() {
        let admission = Admission::default();
        let _proposals: Vec<_> = (0..4)
            .map(|_| admission.admit(true).expect("proposal slot"))
            .collect();
        assert!(matches!(
            admission.admit(true),
            Err(VerifyBlockError::RandomXBusy)
        ));
        assert!(admission.admit(false).is_ok());
    }

    #[tokio::test]
    async fn randomx_native_permit_survives_timeout() {
        let pool = Arc::new(Semaphore::new(1));
        let permit = pool.clone().try_acquire_owned().expect("one native slot");
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let result = run_native(permit, Duration::from_millis(20), move || {
            let _ = wait.recv();
            Ok(())
        })
        .await;
        assert!(matches!(result, Err(VerifyBlockError::RandomXBusy)));
        let occupied = pool.available_permits() == 0;
        let _ = finish.send(());
        assert!(
            occupied,
            "timed-out caller released a native job's live slot"
        );
        tokio::time::timeout(Duration::from_secs(5), pool.acquire())
            .await
            .expect("native job completed")
            .expect("pool is open")
            .forget();
    }

    #[test]
    fn randomx_parent_height_and_expected_target_are_checked() {
        let mut header = header();
        let hash = header.hash();
        let context = zs::RandomXPowContext {
            parent_hash: header.previous_block_hash,
            parent_height: block::Height(1),
            height: block::Height(2),
            seed_height: block::Height(0),
            seed_hash: block::Hash([3; 32]),
            parent_history_root: None,
            expected_difficulty: header.difficulty_threshold,
        };
        assert!(check_context(&context, &header, block::Height(2), hash).is_ok());
        assert!(matches!(
            check_context(&context, &header, block::Height(3), hash),
            Err(VerifyBlockError::RandomXContextHeight { .. })
        ));
        header.previous_block_hash = block::Hash([9; 32]);
        assert!(matches!(
            check_context(&context, &header, block::Height(2), hash),
            Err(VerifyBlockError::RandomXContextHeight { .. })
        ));
        header.previous_block_hash = context.parent_hash;
        header.difficulty_threshold =
            zebra_chain::work::difficulty::CompactDifficulty::from_bytes_in_display_order(&[
                0x20, 0x7f, 0xff, 0xff,
            ])
            .expect("valid easy target");
        assert!(matches!(
            check_context(&context, &header, block::Height(2), hash),
            Err(VerifyBlockError::RandomXContextTarget(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn randomx_missing_parent_times_out_without_peer_penalty() {
        let state = tower::service_fn(|_: zs::Request| async {
            Ok::<_, BoxError>(zs::Response::RandomXPowContext(None))
        });
        let header = header();
        let error = Admission::default()
            .context(state, &header, header.hash())
            .await
            .expect_err("missing context must time out");
        assert!(matches!(
            error,
            VerifyBlockError::RandomXContextUnavailable(_)
        ));
        assert_eq!(error.misbehavior_score(), 0);
    }

    #[tokio::test]
    async fn randomx_waiting_children_do_not_block_known_parents() {
        let admission = Admission::default();
        let _waiting = admission
            .waiting
            .clone()
            .acquire_many_owned(
                u32::try_from(RANDOMX_MAX_WAITING_FOR_PARENT).expect("small fixed limit"),
            )
            .await
            .expect("all missing-parent slots available");
        let header = header();
        let context = zs::RandomXPowContext {
            parent_hash: header.previous_block_hash,
            parent_height: block::Height(0),
            height: block::Height(1),
            seed_height: block::Height(0),
            seed_hash: block::Hash([3; 32]),
            parent_history_root: None,
            expected_difficulty: header.difficulty_threshold,
        };
        let state = tower::service_fn(move |_: zs::Request| {
            let context = context.clone();
            async move { Ok::<_, BoxError>(zs::Response::RandomXPowContext(Some(context))) }
        });
        assert!(admission
            .context(state, &header, header.hash())
            .await
            .is_ok());
    }
}
