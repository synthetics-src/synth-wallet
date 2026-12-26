//! Parent-anchored RandomX context without best-chain or height-only fallbacks.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use zebra_chain::{block, history_tree::HistoryTree, parameters::Network, work::randomx};

use crate::{
    service::{
        check::{difficulty::pow_adjustment_block_span, AdjustedDifficulty},
        finalized_state::ZebraDb,
        non_finalized_state::NonFinalizedState,
    },
    RandomXPowContext,
};

/// Maximum ancestry distance allowed by the fixed 2048-block epoch and 64-block lag.
/// The extra item includes the seed header itself.
const MAX_SEED_ANCESTORS: usize = 2048 + 64;

fn context_floor(
    parent_height: block::Height,
    seed_height: block::Height,
    daa_span: usize,
) -> Option<block::Height> {
    let daa_floor = parent_height
        .0
        .saturating_sub(u32::try_from(daa_span.saturating_sub(1)).ok()?);
    Some(block::Height(seed_height.0.min(daa_floor)))
}

/// Read a bounded, hash-linked ancestry. Each lookup uses the exact preceding hash,
/// including when crossing from the immutable non-finalized snapshot into the
/// append-only finalized database. A pruned competing branch cannot be silently
/// stitched onto a different finalized block at the same height.
fn linked_ancestors(
    parent_hash: block::Hash,
    parent_height: block::Height,
    seed_height: block::Height,
    mut lookup: impl FnMut(block::Hash) -> Option<Arc<block::Header>>,
) -> Option<Vec<Arc<block::Header>>> {
    let distance = parent_height.0.checked_sub(seed_height.0)?;
    let count = usize::try_from(distance).ok()?.checked_add(1)?;
    if count > MAX_SEED_ANCESTORS {
        return None;
    }

    let mut headers = Vec::with_capacity(count);
    let mut expected = parent_hash;
    for _ in 0..count {
        let header = lookup(expected)?;
        if header.hash() != expected {
            return None;
        }
        expected = header.previous_block_hash;
        headers.push(header);
    }
    Some(headers)
}

/// Select the stored history for the exact candidate parent. The append-only finalized
/// store retains only its tip tree. Its own height detects a tip advance between reads.
fn parent_history_root(
    parent: (block::Height, block::Hash),
    genesis: block::Hash,
    non_finalized: impl FnOnce(block::Hash) -> Option<Arc<HistoryTree>>,
    finalized_tip: impl FnOnce() -> Option<(block::Height, block::Hash)>,
    finalized_tree: impl FnOnce() -> Arc<HistoryTree>,
) -> Option<block::ChainHistoryMmrRootHash> {
    if parent == (block::Height(0), genesis) {
        // Kallima activates Heartwood and NU5 at H1.
        return Some(block::CHAIN_HISTORY_ACTIVATION_RESERVED.into());
    }
    let tree = non_finalized(parent.1)
        .or_else(|| (finalized_tip() == Some(parent)).then(finalized_tree))?;
    let tree = tree.as_ref().as_ref()?;
    (tree.current_height() == parent.0).then(|| tree.hash())
}

/// Resolve an immutable PoW context for a candidate extending `parent_hash`.
///
/// This runs on the read state's blocking pool. It never hashes RandomX, holds no
/// state writer lock, and uses one cloned non-finalized snapshot. Missing ancestry
/// is a retryable absence; it is never replaced with a global best-chain seed.
pub(crate) fn pow_context(
    snapshot: &NonFinalizedState,
    db: &ZebraDb,
    network: &Network,
    parent_hash: block::Hash,
    candidate_time: DateTime<Utc>,
) -> Option<RandomXPowContext> {
    let rules = network.randomx_rules()?;
    let chain = snapshot.find_chain(|chain| chain.contains_block_hash(parent_hash));
    let parent_height = chain
        .as_ref()
        .and_then(|chain| chain.height_by_hash(parent_hash))
        .or_else(|| db.height(parent_hash))?;
    let height = parent_height.next().ok()?;
    if !rules.is_active(height) {
        return None;
    }
    let seed_height = randomx::seed_height(height);
    // Later upgrades can require more DAA ancestors than the 64-block seed lag.
    // Keep that complete context even at the first block of a new seed epoch.
    let span = pow_adjustment_block_span(network, height);
    let floor = context_floor(parent_height, seed_height, span)?;
    let headers = linked_ancestors(parent_hash, parent_height, floor, |hash| {
        chain
            .as_ref()
            .and_then(|chain| chain.block(hash.into()))
            .map(|block| block.block.header.clone())
            .or_else(|| db.block_header(hash.into()))
    })?;
    let seed_index = usize::try_from(parent_height.0.checked_sub(seed_height.0)?).ok()?;
    let seed_hash = headers.get(seed_index)?.hash();
    let expected_difficulty = AdjustedDifficulty::new_from_header_time(
        candidate_time,
        parent_height,
        network,
        headers
            .iter()
            .map(|header| (header.difficulty_threshold, header.time)),
    )
    .expected_difficulty_threshold();

    let parent_history_root = if network.producer_schedule().is_some() {
        Some(parent_history_root(
            (parent_height, parent_hash),
            network.genesis_hash(),
            |hash| chain.as_ref()?.history_tree(hash.into()),
            || db.tip(),
            || db.history_tree(),
        )?)
    } else {
        None
    };

    Some(RandomXPowContext {
        parent_history_root,
        parent_hash,
        parent_height,
        height,
        seed_height,
        seed_hash,
        expected_difficulty,
    })
}

