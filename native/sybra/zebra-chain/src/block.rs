//! Blocks and block-related structures (heights, headers, etc.)

use std::{collections::HashMap, fmt, sync::Arc};

use halo2::pasta::{group::ff::PrimeField, pallas};

use crate::{
    amount::{Amount, DeferredPoolBalanceChange, NegativeAllowed, NonNegative},
    block::merkle::AuthDataRoot,
    fmt::DisplayToDebug,
    ironwood, orchard,
    parameters::{subsidy, Network, NetworkUpgrade},
    sapling,
    serialization::TrustedPreallocate,
    sprout,
    transaction::Transaction,
    transparent,
    value_balance::{BlockLedgerChanges, LedgerDelta, ValueBalance, ValueBalanceError},
};

mod commitment;
mod error;
mod hash;
mod header;
mod height;
mod serialize;

pub mod genesis;
pub mod merkle;
pub mod producer;

#[cfg(any(test, feature = "proptest-impl"))]
pub mod arbitrary;
#[cfg(any(test, feature = "bench", feature = "proptest-impl"))]
pub mod tests;

pub use commitment::{
    ChainHistoryBlockTxAuthCommitmentHash, ChainHistoryMmrRootHash, Commitment, CommitmentError,
    CHAIN_HISTORY_ACTIVATION_RESERVED,
};
pub use hash::Hash;
pub use header::{BlockTimeError, CountedHeader, Header, ZCASH_BLOCK_VERSION};
pub use height::{Height, HeightDiff, TryIntoHeight};
pub use serialize::{SerializedBlock, MAX_BLOCK_BYTES};

#[cfg(any(test, feature = "proptest-impl"))]
pub use arbitrary::LedgerState;

/// A Zcash block, containing a header and a list of transactions.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(Serialize))]
pub struct Block {
    /// The block header, containing block metadata.
    pub header: Arc<Header>,
    /// The block transactions.
    pub transactions: Vec<Arc<Transaction>>,
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut fmter = f.debug_struct("Block");

        if let Some(height) = self.coinbase_height() {
            fmter.field("height", &height);
        }
        fmter.field("transactions", &self.transactions.len());
        fmter.field("hash", &DisplayToDebug(self.hash()));

        fmter.finish()
    }
}

impl Block {
    /// Return the block height reported in the coinbase transaction, if any.
    ///
    /// Note
    ///
    /// Verified blocks have a valid height.
    pub fn coinbase_height(&self) -> Option<Height> {
        self.transactions
            .first()
            .and_then(|tx| {
                let inputs = tx.inputs();
                inputs.into_iter().next()
            })
            .and_then(|input| match input {
                transparent::Input::Coinbase { height, .. } => Some(height),
                _ => None,
            })
    }

    /// Compute the hash of this block.
    pub fn hash(&self) -> Hash {
        Hash::from(self)
    }

    /// Get the parsed block [`Commitment`] for this block.
    ///
    /// The interpretation of the commitment depends on the
    /// configured `network`, and this block's height.
    ///
    /// Returns an error if this block does not have a block height,
    /// or if the commitment value is structurally invalid.
    pub fn commitment(&self, network: &Network) -> Result<Commitment, CommitmentError> {
        match self.coinbase_height() {
            None => Err(CommitmentError::MissingBlockHeight {
                block_hash: self.hash(),
            }),
            Some(height) => Commitment::from_bytes(*self.header.commitment_bytes, network, height),
        }
    }

    /// Check if the `network_upgrade` fields from each transaction in the block matches
    /// the network upgrade calculated from the `network` and block height.
    ///
    /// # Consensus
    ///
    /// > [NU5 onward] The nConsensusBranchId field MUST match the consensus branch ID used
    /// > for SIGHASH transaction hashes, as specified in [ZIP-244].
    ///
    /// <https://zips.z.cash/protocol/protocol.pdf#txnconsensus>
    ///
    /// [ZIP-244]: https://zips.z.cash/zip-0244
    #[allow(clippy::unwrap_in_result)]
    pub fn check_transaction_network_upgrade_consistency(
        &self,
        network: &Network,
    ) -> Result<(), error::BlockError> {
        let block_nu =
            NetworkUpgrade::current(network, self.coinbase_height().expect("a valid height"));

        if self
            .transactions
            .iter()
            .filter_map(|trans| trans.as_ref().network_upgrade())
            .any(|trans_nu| trans_nu != block_nu)
        {
            return Err(error::BlockError::WrongTransactionConsensusBranchId);
        }

        Ok(())
    }

    /// Access the sprout nullifiers from all transactions in this block.
    pub fn sprout_nullifiers(&self) -> impl Iterator<Item = sprout::Nullifier> + '_ {
        self.transactions
            .iter()
            .flat_map(|transaction| transaction.sprout_nullifiers().collect::<Vec<_>>())
    }

    /// Access the sapling nullifiers from all transactions in this block.
    pub fn sapling_nullifiers(&self) -> impl Iterator<Item = sapling::Nullifier> + '_ {
        self.transactions
            .iter()
            .flat_map(|transaction| transaction.sapling_nullifiers().collect::<Vec<_>>())
    }

    /// Access the orchard nullifiers from all transactions in this block.
    pub fn orchard_nullifiers(&self) -> impl Iterator<Item = orchard::Nullifier> + '_ {
        self.transactions
            .iter()
            .flat_map(|transaction| transaction.orchard_nullifiers().collect::<Vec<_>>())
    }

    /// Access the ironwood nullifiers from all transactions in this block.
    pub fn ironwood_nullifiers(&self) -> impl Iterator<Item = ironwood::Nullifier> + '_ {
        self.transactions
            .iter()
            .flat_map(|transaction| transaction.ironwood_nullifiers().collect::<Vec<_>>())
    }

    /// Access the sprout note commitments from all transactions in this block.
    pub fn sprout_note_commitments(
        &self,
    ) -> impl Iterator<Item = sprout::commitment::NoteCommitment> + '_ {
        self.transactions
            .iter()
            .flat_map(|transaction| transaction.sprout_note_commitments().collect::<Vec<_>>())
    }

    /// Access the sapling note commitments from all transactions in this block.
    pub fn sapling_note_commitments(
        &self,
    ) -> impl Iterator<Item = sapling_crypto::note::ExtractedNoteCommitment> + '_ {
        self.transactions
            .iter()
            .flat_map(|transaction| transaction.sapling_note_commitments().collect::<Vec<_>>())
    }

    /// Access the orchard note commitments from all transactions in this block,
    /// as `pallas::Base` values for the note commitment tree.
    pub fn orchard_note_commitments(&self) -> impl Iterator<Item = pallas::Base> + '_ {
        self.transactions.iter().flat_map(|transaction| {
            transaction
                .orchard_note_commitments()
                .map(|cmx| {
                    let bytes = cmx.to_bytes();
                    pallas::Base::from_repr(bytes)
                        .expect("orchard note commitment is a valid pallas::Base")
                })
                .collect::<Vec<_>>()
        })
    }

    /// Access the ironwood note commitments from all transactions in this block,
    /// as `pallas::Base` values for the note commitment tree.
    pub fn ironwood_note_commitments(&self) -> impl Iterator<Item = pallas::Base> + '_ {
        self.transactions.iter().flat_map(|transaction| {
            transaction
                .ironwood_note_commitments()
                .map(|cmx| {
                    let bytes = cmx.to_bytes();
                    pallas::Base::from_repr(bytes)
                        .expect("ironwood note commitment is a valid pallas::Base")
                })
                .collect::<Vec<_>>()
        })
    }

    /// Count how many Sapling transactions exist in a block,
    /// i.e. transactions "where either of vSpendsSapling or vOutputsSapling is non-empty"
    /// <https://zips.z.cash/zip-0221#tree-node-specification>.
    pub fn sapling_transactions_count(&self) -> u64 {
        self.transactions
            .iter()
            .filter(|tx| tx.has_sapling_shielded_data())
            .count()
            .try_into()
            .expect("number of transactions must fit u64")
    }

    /// Count how many Orchard transactions exist in a block,
    /// i.e. transactions "where vActionsOrchard is non-empty."
    /// <https://zips.z.cash/zip-0221#tree-node-specification>.
    pub fn orchard_transactions_count(&self) -> u64 {
        self.transactions
            .iter()
            .filter(|tx| tx.has_orchard_shielded_data())
            .count()
            .try_into()
            .expect("number of transactions must fit u64")
    }

    /// Count how many Ironwood transactions exist in a block,
    /// i.e. transactions where the Ironwood bundle is non-empty (NU6.3 onward).
    pub fn ironwood_transactions_count(&self) -> u64 {
        self.transactions
            .iter()
            .filter(|tx| tx.has_ironwood_shielded_data())
            .count()
            .try_into()
            .expect("number of transactions must fit u64")
    }

    /// Returns the overall chain value pool change in this block---the negative sum of the
    /// transaction value balances in this block.
    ///
    /// These are the changes in the transparent, Sprout, Sapling, Orchard, Ironwood and
    /// Deferred chain value pools, and in the NSM reserve, as a result of this block.
    ///
    /// Positive values are added to the corresponding chain value pool and negative values are
    /// removed from the corresponding pool.
    ///
    /// <https://zebra.zfnd.org/dev/rfcs/0012-value-pools.html#definitions>
    ///
    /// The given `utxos` must contain the [`transparent::Utxo`]s of every input in this block,
    /// including UTXOs created by earlier transactions in this block. It can also contain unrelated
    /// UTXOs, which are ignored.
    ///
    /// `previous_value_pools` must be the exact parent's balances.
    /// Genesis transparent outputs are permanently unspendable, so they do not enter the pool.
    /// Custom networks with nonzero genesis outputs must rebuild state created before this rule;
    /// public-network genesis outputs are zero, so their historical balances are unchanged.
    ///
    /// This calculation does not validate coinbase payouts or funding outputs. Callers must
    /// validate them separately with [`subsidy::subsidy_is_valid`] and
    /// [`subsidy::miner_fees_are_valid`], using the exact parent's reserve-funded subsidy.
    /// `deferred_pool_balance_change` must also be calculated from that same parent.
    ///
    /// Note that the chain value pool has the opposite sign to the transaction value pool.
    pub fn chain_value_pool_change<U: AsRef<transparent::Utxo>>(
        &self,
        utxos: &HashMap<transparent::OutPoint, U>,
        deferred_pool_balance_change: DeferredPoolBalanceChange,
        network: &Network,
        previous_value_pools: ValueBalance<NonNegative>,
    ) -> Result<ValueBalance<NegativeAllowed>, ValueBalanceError> {
        self.chain_value_pool_change_and_fees(
            utxos,
            deferred_pool_balance_change,
            network,
            previous_value_pools,
        )
        .map(|(change, _)| change)
    }

    /// Returns the pool change and gross non-coinbase fees in a single transaction traversal.
    ///
    /// The arguments have the same requirements as [`Self::chain_value_pool_change`].
    /// Fees are present for NU7 or registered fund distribution, including zero.
    /// On the distribution profile the checked fees also validate the coinbase.
    pub fn chain_value_pool_change_and_fees<U: AsRef<transparent::Utxo>>(
        &self,
        utxos: &HashMap<transparent::OutPoint, U>,
        deferred_pool_balance_change: DeferredPoolBalanceChange,
        network: &Network,
        previous_value_pools: ValueBalance<NonNegative>,
    ) -> Result<(ValueBalance<NegativeAllowed>, Option<Amount<NonNegative>>), ValueBalanceError>
    {
        let (change, fees) = self.ledger_change_and_fees(
            utxos,
            deferred_pool_balance_change,
            network,
            previous_value_pools.nsm_amount(),
        )?;
        Ok((change.try_into()?, fees))
    }

    /// Accumulate already-checked transaction deltas for the exact parent and ledger profile.
    pub fn ledger_change_and_fees<U: AsRef<transparent::Utxo>>(
        &self,
        utxos: &HashMap<transparent::OutPoint, U>,
        deferred_pool_balance_change: DeferredPoolBalanceChange,
        network: &Network,
        parent_nsm: Amount<NonNegative>,
    ) -> Result<(LedgerDelta, Option<Amount<NonNegative>>), ValueBalanceError> {
        let height = self.coinbase_height();
        let distribution_height =
            height.filter(|h| *h != Height::MIN && network.uses_kallima_distribution());
        let needs_fees = distribution_height.is_some()
            || height.is_some_and(|h| subsidy::nsm_value_balance_is_tracked(h, network));
        let mut sum = BlockLedgerChanges::new(network);
        let mut fees = Amount::<NonNegative>::zero();
        let two_pools = network.is_kallima_official();
        for tx in &self.transactions {
            if two_pools && tx.has_retired_kallima_bundle() {
                return Err(ValueBalanceError::RetiredKallimaPool);
            }
            let value = tx.value_balance(utxos)?;
            if needs_fees && !tx.is_coinbase() {
                let fee = value
                    .remaining_transaction_value()
                    .map_err(ValueBalanceError::Total)?;
                fees = (fees + fee).map_err(ValueBalanceError::Total)?;
            }
            sum.add_transaction(value)?;
        }
        if let Some(h) = distribution_height {
            // Finalized and nonfinalized transitions use the same spent outputs as the ledger.
            let scheduled = subsidy::block_subsidy(h, network)
                .map_err(|err| ValueBalanceError::Distribution(err.into()))?;
            let deferred = subsidy::subsidy_is_valid(self, network, scheduled)
                .map_err(ValueBalanceError::Distribution)?;
            subsidy::miner_fees_are_valid(
                &self.transactions[0],
                h,
                fees,
                scheduled,
                deferred,
                network,
            )
            .map_err(ValueBalanceError::Distribution)?;
        }
        let nsm = if let Some(h) = height {
            // Only NSM is an input to this existing subsidy calculation.
            let mut reserve = ValueBalance::zero();
            reserve.set_nsm_amount(parent_nsm);
            subsidy::nsm_value_balance_change(h, network, reserve, fees)
                .map_err(ValueBalanceError::Nsm)?
        } else {
            Amount::zero()
        };
        let delta = sum.finish(
            network,
            height == Some(Height::MIN),
            deferred_pool_balance_change.value(),
            nsm,
        )?;
        Ok((delta, needs_fees.then_some(fees)))
    }

    /// Returns the total transaction fees paid by the non-coinbase transactions in this block,
    /// `TransactionFees(height)` in the [NU7 deployment ZIP][nu7].
    ///
    /// From NU7 activation the miner only receives part of them, see
    /// [`nsm_fee_contribution`](crate::parameters::subsidy::nsm_fee_contribution).
    ///
    /// [nu7]: https://github.com/zcash/zips/pull/1363
    ///
    /// `utxos` has the same requirements as in [`Block::chain_value_pool_change`].
    pub fn transaction_fees<U: AsRef<transparent::Utxo>>(
        &self,
        utxos: &HashMap<transparent::OutPoint, U>,
    ) -> Result<Amount<NonNegative>, ValueBalanceError> {
        self.transactions
            .iter()
            .filter(|tx| !tx.is_coinbase())
            .try_fold(Amount::zero(), |fees, tx| {
                let fee = tx
                    .value_balance(utxos)?
                    .remaining_transaction_value()
                    .map_err(ValueBalanceError::Total)?;

                (fees + fee).map_err(ValueBalanceError::Total)
            })
    }

    /// Compute the root of the authorizing data Merkle tree,
    /// as defined in [ZIP-244].
    ///
    /// [ZIP-244]: https://zips.z.cash/zip-0244
    pub fn auth_data_root(&self) -> AuthDataRoot {
        self.transactions.iter().collect::<AuthDataRoot>()
    }

    /// Check the NU5-onward header commitment against this body and the history
    /// root of its validated parent. The caller selects the applicable commitment era.
    pub fn check_auth_commitment(
        &self,
        parent_history_root: ChainHistoryMmrRootHash,
    ) -> Result<(), CommitmentError> {
        let expected = ChainHistoryBlockTxAuthCommitmentHash::from_commitments(
            &parent_history_root,
            &self.auth_data_root(),
        );
        let actual = self.header.commitment_bytes.0;
        if <[u8; 32]>::from(expected) != actual {
            return Err(CommitmentError::InvalidChainHistoryBlockTxAuthCommitment {
                expected: expected.into(),
                actual,
            });
        }
        Ok(())
    }
}

impl<'a> From<&'a Block> for Hash {
    fn from(block: &'a Block) -> Hash {
        block.header.as_ref().into()
    }
}

/// The maximum number of `block::Hash` entries Zebra will preallocate for in
/// a single peer-deserialized vector.
///
/// In the P2P protocol, `Vec<block::Hash>` appears as the `known_blocks` block
/// locator in `getblocks` and `getheaders` messages. The Bitcoin/Zcash
/// convention encodes locators with exponentially-spaced heights (1, 2, 3, …,
/// 10, 20, 40, …, genesis), giving `~log2(N) + 10` entries for chain length N.
/// For current Zcash chain heights (~3M blocks) a legitimate locator has ~32
/// entries.
///
/// We cap at 101 to match Bitcoin Core's `MAX_LOCATOR_SZ` constant
/// (`net_processing.cpp`), which zcashd inherits. This avoids any risk of
/// rejecting legitimate locators sent by compatible nodes that follow the
/// existing Bitcoin/Zcash protocol convention.
///
/// Without this cap, `Hash::max_allocation` was previously derived from
/// `MAX_PROTOCOL_MESSAGE_LEN / 32 = 65,535`, which allowed a remote peer to
/// force ~2 MiB heap preallocation per crafted `getblocks`/`getheaders` message
/// before any payload was read. This is the same class as
/// GHSA-xr93-pcq3-pxf8 (`addr_limit`), fixed for AddrV1/V2 in PR #10494.
pub const MAX_BLOCK_LOCATOR_LENGTH: u64 = 101;

impl TrustedPreallocate for Hash {
    fn max_allocation() -> u64 {
        MAX_BLOCK_LOCATOR_LENGTH
    }
}
