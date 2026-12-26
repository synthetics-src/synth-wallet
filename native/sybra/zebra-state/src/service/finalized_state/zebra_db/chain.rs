//! Provides high-level access to database whole-chain:
//! - history trees
//! - chain value pools
//!
//! This module makes sure that:
//! - all disk writes happen inside a RocksDB transaction, and
//! - format-specific invariants are maintained.
//!
//! # Correctness
//!
//! [`crate::constants::state_database_format_version_in_code()`] must be incremented
//! each time the database format (column, serialization, etc) changes.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use crate::IntoDisk as _;
use zebra_chain::{
    block::Height,
    block_info::BlockInfo,
    history_tree::HistoryTree,
    serialization::ZcashSerialize as _,
    transparent,
    value_balance::{LedgerBalance, LedgerDelta, ValueBalanceError},
};

use crate::{
    request::FinalizedBlock,
    service::finalized_state::{
        disk_db::DiskWriteBatch,
        disk_format::{chain::HistoryTreeParts, RawBytes},
        zebra_db::{metrics::value_pool_metrics, ZebraDb},
        TypedColumnFamily,
    },
    HashOrHeight, ValidateContextError,
};

/// The name of the History Tree column family.
///
/// This constant should be used so the compiler can detect typos.
pub const HISTORY_TREE: &str = "history_tree";

/// The type for reading history trees from the database.
///
/// This constant should be used so the compiler can detect incorrectly typed accesses to the
/// column family.
pub type HistoryTreePartsCf<'cf> = TypedColumnFamily<'cf, (), HistoryTreeParts>;

/// The legacy (1.3.0 and earlier) type for reading history trees from the database.
/// This type should not be used in new code.
pub type LegacyHistoryTreePartsCf<'cf> = TypedColumnFamily<'cf, Height, HistoryTreeParts>;

/// A generic raw key type for reading history trees from the database, regardless of the database version.
/// This type should not be used in new code.
pub type RawHistoryTreePartsCf<'cf> = TypedColumnFamily<'cf, RawBytes, HistoryTreeParts>;

/// The name of the tip-only chain value pools column family.
///
/// This constant should be used so the compiler can detect typos.
pub const CHAIN_VALUE_POOLS: &str = "tip_chain_value_pool";

/// The type for reading value pools from the database.
///
/// This constant should be used so the compiler can detect incorrectly typed accesses to the
/// column family.
pub type ChainValuePoolsCf<'cf> = TypedColumnFamily<'cf, (), RawBytes>;

/// The name of the block info column family.
///
/// This constant should be used so the compiler can detect typos.
pub const BLOCK_INFO: &str = "block_info";

/// The type for reading value pools from the database.
///
/// This constant should be used so the compiler can detect incorrectly typed accesses to the
/// column family.
pub type BlockInfoCf<'cf> = TypedColumnFamily<'cf, Height, RawBytes>;

impl ZebraDb {
    // Column family convenience methods

    /// Returns a typed handle to the `history_tree` column family.
    pub(crate) fn history_tree_cf(&self) -> HistoryTreePartsCf<'_> {
        HistoryTreePartsCf::new(&self.db, HISTORY_TREE)
            .expect("column family was created when database was created")
    }

    /// Returns a legacy typed handle to the `history_tree` column family.
    /// This should not be used in new code.
    pub(crate) fn legacy_history_tree_cf(&self) -> LegacyHistoryTreePartsCf<'_> {
        LegacyHistoryTreePartsCf::new(&self.db, HISTORY_TREE)
            .expect("column family was created when database was created")
    }

    /// Returns a generic raw key typed handle to the `history_tree` column family.
    /// This should not be used in new code.
    pub(crate) fn raw_history_tree_cf(&self) -> RawHistoryTreePartsCf<'_> {
        RawHistoryTreePartsCf::new(&self.db, HISTORY_TREE)
            .expect("column family was created when database was created")
    }

    /// Returns a typed handle to the chain value pools column family.
    pub(crate) fn chain_value_pools_cf(&self) -> ChainValuePoolsCf<'_> {
        ChainValuePoolsCf::new(&self.db, CHAIN_VALUE_POOLS)
            .expect("column family was created when database was created")
    }

    /// Returns a typed handle to the block data column family.
    pub(crate) fn block_info_cf(&self) -> BlockInfoCf<'_> {
        BlockInfoCf::new(&self.db, BLOCK_INFO)
            .expect("column family was created when database was created")
    }

    // History tree methods

    /// Returns the ZIP-221 history tree of the finalized tip.
    ///
    /// If history trees have not been activated yet (pre-Heartwood), or the state is empty,
    /// returns an empty history tree.
    pub fn history_tree(&self) -> Arc<HistoryTree> {
        let history_tree_cf = self.history_tree_cf();

        // # Backwards Compatibility
        //
        // This code can read the column family format in 1.2.0 and earlier (tip height key),
        // and after PR #7392 is merged (empty key). The height-based code can be removed when
        // versions 1.2.0 and earlier are no longer supported.
        //
        // # Concurrency
        //
        // There is only one entry in this column family, which is atomically updated by a block
        // write batch (database transaction). If we used a height as the key in this column family,
        // any updates between reading the tip height and reading the tree could cause panics.
        //
        // So we use the empty key `()`. Since the key has a constant value, we will always read
        // the latest tree.
        let mut history_tree_parts = history_tree_cf.zs_get(&());

        if history_tree_parts.is_none() {
            let legacy_history_tree_cf = self.legacy_history_tree_cf();

            // In Zebra 1.4.0 and later, we only update the history tip tree when it has changed (for every block after heartwood).
            // But we write with a `()` key, not a height key.
            // So we need to look for the most recent update height if the `()` key has never been written.
            history_tree_parts = legacy_history_tree_cf
                .zs_last_key_value()
                .map(|(_height_key, tree_value)| tree_value);
        }

        let history_tree = history_tree_parts.map(|parts| {
            parts.with_network(&self.db.network()).expect(
                "deserialization format should match the serialization format used by IntoDisk",
            )
        });
        Arc::new(HistoryTree::from(history_tree))
    }

    /// Returns all the history tip trees.
    /// We only store the history tree for the tip, so this method is only used in tests and
    /// upgrades.
    pub(crate) fn history_trees_full_tip(&self) -> BTreeMap<RawBytes, Arc<HistoryTree>> {
        let raw_history_tree_cf = self.raw_history_tree_cf();

        raw_history_tree_cf
            .zs_forward_range_iter(..)
            .map(|(raw_key, history_tree_parts)| {
                let history_tree = history_tree_parts.with_network(&self.db.network()).expect(
                    "deserialization format should match the serialization format used by IntoDisk",
                );
                (raw_key, Arc::new(HistoryTree::from(history_tree)))
            })
            .collect()
    }

    // Value pool methods

    /// Returns the stored `ValueBalance` for the best chain at the finalized tip height.
    pub fn finalized_value_pool(&self) -> Result<LedgerBalance, ValidateContextError> {
        let tip = self.tip();
        match self.chain_value_pools_cf().zs_get(&()) {
            Some(raw) => LedgerBalance::from_bytes(&self.network(), raw.raw_bytes())
                .map_err(ValidateContextError::InvalidStoredLedger),
            None if tip.is_none() => Ok(LedgerBalance::zero()),
            None if tip == Some((Height::MIN, self.network().genesis_hash())) => self
                .legacy_genesis_info()?
                .map(|info| *info.value_pools())
                .ok_or(ValidateContextError::InvalidStoredLedger(
                    ValueBalanceError::Unparsable,
                )),
            None => Err(ValidateContextError::InvalidStoredLedger(
                ValueBalanceError::Unparsable,
            )),
        }
    }

    /// Check the stored tip immediately after validating its database profile marker.
    pub(crate) fn check_ledger_tip_on_open(&self) -> Result<(), crate::StateInitError> {
        let error = |e: ValidateContextError| crate::StateInitError::InvalidLedger {
            path: self.path().to_owned(),
            reason: e.to_string(),
        };
        for _ in 0..=crate::service::read::FINALIZED_STATE_QUERY_RETRIES {
            let tip = self.tip();
            let pools = self.finalized_value_pool().map_err(error)?;
            let info = match tip {
                Some((height, _)) => self.block_info(height.into()).map_err(error)?,
                None => None,
            };
            if self.tip() != tip {
                continue;
            }
            if (tip.is_none() && pools != LedgerBalance::zero())
                || (tip.is_some() && info.is_none() && self.network().uses_kallima_ledger())
                || info.is_some_and(|i| *i.value_pools() != pools)
            {
                return Err(crate::StateInitError::InvalidLedger {
                    path: self.path().to_owned(),
                    reason: "tip value pools disagree with stored block info".into(),
                });
            }
            return Ok(());
        }
        Err(crate::StateInitError::InvalidLedger {
            path: self.path().to_owned(),
            reason: "chain tip changed repeatedly while checking stored balances".into(),
        })
    }

    /// Read a historical snapshot using the database's verified network.
    pub fn block_info(
        &self,
        hash_or_height: HashOrHeight,
    ) -> Result<Option<BlockInfo>, ValidateContextError> {
        let Some(height) = hash_or_height.height_or_else(|hash| self.height(hash)) else {
            return Ok(None);
        };
        let stored = self.stored_block_info(height)?;
        if stored.is_none() && height == Height::MIN {
            return self.legacy_genesis_info();
        }
        Ok(stored)
    }

    pub(crate) fn stored_block_info(
        &self,
        height: Height,
    ) -> Result<Option<BlockInfo>, ValidateContextError> {
        self.block_info_cf()
            .zs_get(&height)
            .map(|raw| {
                super::super::disk_format::chain::decode_block_info(
                    &self.network(),
                    raw.raw_bytes(),
                )
            })
            .transpose()
            .map_err(ValidateContextError::InvalidStoredLedger)
    }

    /// Pre-v29 fresh databases skipped genesis value-pool and BlockInfo records.
    /// Reconstruct only a genuine stored genesis with the same empty ledger as the old writer.
    fn legacy_genesis_info(&self) -> Result<Option<BlockInfo>, ValidateContextError> {
        let network = self.network();
        if network.uses_kallima_ledger() {
            return Ok(None);
        }
        let invalid = || ValidateContextError::InvalidStoredLedger(ValueBalanceError::Unparsable);
        let Some((block, size)) = self
            .block_and_size(Height::MIN.into())
            .map_err(|_| invalid())?
        else {
            return Ok(None);
        };
        if block.hash() != network.genesis_hash() {
            return Err(invalid());
        }
        let empty = LedgerBalance::zero();
        let deferred =
            super::super::calculate_deferred_pool_balance_change(Height::MIN, &network, empty)
                .map_err(|_| invalid())?;
        let utxos = HashMap::<transparent::OutPoint, transparent::Utxo>::new();
        let (change, _) = block
            .ledger_change_and_fees(&utxos, deferred, &network, empty.nsm_amount())
            .map_err(ValidateContextError::InvalidStoredLedger)?;
        if change != LedgerDelta::default() {
            return Err(invalid());
        }
        Ok(Some(BlockInfo::new(
            empty,
            u32::try_from(size).map_err(|_| invalid())?,
        )))
    }
}

impl DiskWriteBatch {
    // History tree methods

    /// Updates the history tree for the tip, if it is not empty.
    ///
    /// The batch must be written to the database by the caller.
    pub fn update_history_tree(&mut self, db: &ZebraDb, tree: &HistoryTree) {
        let history_tree_cf = db.history_tree_cf().with_batch_for_writing(self);

        if let Some(tree) = tree.as_ref() {
            // The batch is modified by this method and written by the caller.
            let _ = history_tree_cf.zs_insert(&(), &HistoryTreeParts::from(tree));
        }
    }

    /// Legacy method: Deletes the range of history trees at the given [`Height`]s.
    /// Doesn't delete the upper bound.
    ///
    /// From state format 25.3.0 onwards, the history trees are indexed by an empty key,
    /// so this method does nothing.
    ///
    /// The batch must be written to the database by the caller.
    pub fn delete_range_history_tree(
        &mut self,
        db: &ZebraDb,
        from: &Height,
        until_strictly_before: &Height,
    ) {
        let history_tree_cf = db.legacy_history_tree_cf().with_batch_for_writing(self);

        // The batch is modified by this method and written by the caller.
        //
        // TODO: convert zs_delete_range() to take std::ops::RangeBounds
        let _ = history_tree_cf.zs_delete_range(from, until_strictly_before);
    }

    // Value pool methods

    /// Prepares a database batch containing the chain value pool update from `finalized.block`, and
    /// returns it without actually writing anything.
    ///
    /// The batch is modified by this method and written by the caller. The caller should not write
    /// the batch if this method returns an error.
    ///
    /// The parameter `utxos_spent_by_block` must contain the [`transparent::Utxo`]s of every input
    /// in this block, including UTXOs created by earlier transactions in this block.
    ///
    /// Note that the chain value pool has the opposite sign to the transaction value pool. See the
    /// [`chain_value_pool_change`] and [`add_chain_value_pool_change`] methods for more details.
    ///
    /// # Errors
    ///
    /// - Propagates any errors from updating value pools
    ///
    /// [`chain_value_pool_change`]: zebra_chain::block::Block::chain_value_pool_change
    /// [`add_chain_value_pool_change`]: LedgerBalance::apply
    pub fn prepare_chain_value_pools_batch(
        &mut self,
        db: &ZebraDb,
        finalized: &FinalizedBlock,
        utxos_spent_by_block: HashMap<transparent::OutPoint, transparent::Utxo>,
        value_pool: LedgerBalance,
    ) -> Result<(), ValidateContextError> {
        let calculate_value_change_error =
            |value_balance_error| ValidateContextError::CalculateBlockChainValueChange {
                value_balance_error,
                height: finalized.height,
                block_hash: finalized.hash,
                transaction_count: finalized.transaction_hashes.len(),
                spent_utxo_count: utxos_spent_by_block.len(),
            };

        let (block_value_pool_change, _) = finalized
            .block
            .ledger_change_and_fees(
                &utxos_spent_by_block,
                finalized.deferred_pool_balance_change,
                &db.network(),
                value_pool.nsm_amount(),
            )
            .map_err(calculate_value_change_error)?;

        let size = finalized.block.zcash_serialized_size() as u32;
        self.prepare_ledger_change(
            db,
            finalized.height,
            size,
            value_pool,
            block_value_pool_change,
        )
    }

    /// Check the whole transition before staging either of its two records.
    pub(crate) fn prepare_ledger_change(
        &mut self,
        db: &ZebraDb,
        height: Height,
        size: u32,
        parent: LedgerBalance,
        change: LedgerDelta,
    ) -> Result<(), ValidateContextError> {
        let new_value_pool =
            parent
                .apply(&db.network(), change)
                .map_err(|value_balance_error| ValidateContextError::AddValuePool {
                    value_balance_error,
                    chain_value_pools: Box::new(parent),
                    block_value_pool_change: Box::new(change),
                    height: Some(height),
                })?;
        value_pool_metrics(&new_value_pool);
        let _ = db
            .chain_value_pools_cf()
            .with_batch_for_writing(self)
            .zs_insert(
                &(),
                &RawBytes::new_raw_bytes(new_value_pool.to_bytes().to_vec()),
            );
        let _ = db.block_info_cf().with_batch_for_writing(self).zs_insert(
            &height,
            &RawBytes::new_raw_bytes(BlockInfo::new(new_value_pool, size).as_bytes().to_vec()),
        );

        Ok(())
    }
}
