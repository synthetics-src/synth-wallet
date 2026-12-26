//! Reading address balances.
//!
//! In the functions in this module:
//!
//! The block write task commits blocks to the finalized state before updating
//! `chain` with a cached copy of the best non-finalized chain from
//! `NonFinalizedState.chain_set`. Then the block commit task can commit additional blocks to
//! the finalized state after we've cloned the `chain`.
//!
//! This means that some blocks can be in both:
//! - the cached [`Chain`], and
//! - the shared finalized [`ZebraDb`] reference.

use std::{collections::HashSet, sync::Arc};

use zebra_chain::{
    amount,
    block::{self, Height},
    parameters::Network,
    transparent,
};

use crate::{
    service::{
        finalized_state::ZebraDb, non_finalized_state::Chain, read::FINALIZED_STATE_QUERY_RETRIES,
    },
    BoxError,
};


/// Returns the total transparent balance and received balance for the supplied [`transparent::Address`]es.
///
/// If the addresses do not exist in the non-finalized `chain` or finalized `db`, returns zero.
pub fn transparent_balance(
    latest_chain: impl Fn() -> Option<Arc<Chain>>,
    db: &ZebraDb,
    addresses: HashSet<transparent::Address>,
) -> Result<(u64, u64), BoxError> {
    // Each retry needs a fresh pending branch as well as a stable finalized snapshot.
    for _ in 0..=FINALIZED_STATE_QUERY_RETRIES {
        let chain = latest_chain();
        let tip = db.tip();
        let balances = db.partial_finalized_transparent_balance(&addresses);
        if db.tip() != tip {
            continue;
        }

        if let Some(total) =
            join_balance(&db.network(), balances?, tip, chain.as_deref(), &addresses)?
        {
            return Ok(total);
        }
    }

    Err("unable to get address balance from matching finalized and pending chain views".into())
}

/// Apply only the pending blocks after the exact finalized tip. A transient gap or branch
/// mismatch returns None so the caller can reacquire both snapshots.
fn join_balance(
    network: &Network,
    balances: (u64, u64),
    tip: Option<(Height, block::Hash)>,
    chain: Option<&Chain>,
    addresses: &HashSet<transparent::Address>,
) -> amount::Result<Option<(u64, u64)>> {
    let Some(chain) = chain else {
        return Ok(Some(balances));
    };
    let min_height = match tip {
        Some((height, _)) if chain.non_finalized_tip_height() <= height => {
            return Ok(Some(balances))
        }
        Some((height, hash)) => {
            let next = (height + 1).expect("below the pending tip");
            if !chain
                .block(next.into())
                .is_some_and(|b| b.block.header.previous_block_hash == hash)
            {
                return Ok(None);
            }
            next
        }
        None if chain.non_finalized_root_height() == Height(0) => Height(0),
        None => return Ok(None),
    };
    let delta = chain.partial_transparent_balance_change_from(addresses, min_height)?;
    let balance =
        crate::address_amount::balance(network, i128::from(balances.0) + i128::from(delta.0))?;
    // Addresses could receive more than the max money supply by sending to themselves,
    // use u64::MAX if the addition overflows.
    let received = balances.1.saturating_add(delta.1);
    Ok(Some((balance, received)))
}
