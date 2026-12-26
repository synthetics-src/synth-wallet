//! Provides high-level access to database:
//! - unspent [`transparent::Output`]s (UTXOs),
//! - spent [`transparent::Output`]s, and
//! - transparent address indexes.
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
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::RangeInclusive,
    sync::Arc,
};

use rocksdb::ColumnFamily;
use zebra_chain::{
    amount,
    block::Height,
    parameters::Network,
    transaction::{self, Transaction},
    transparent::{self, Input},
};

use crate::{
    service::finalized_state::{
        disk_db::{DiskDb, DiskWriteBatch, ReadDisk, WriteDisk},
        disk_format::{
            transparent::{
                AddressBalanceLocation, AddressBalanceLocationChange, AddressBalanceLocationInner,
                AddressBalanceLocationUpdates, AddressLocation, AddressTransaction,
                AddressUnspentOutput, OutputLocation,
            },
            TransactionLocation,
        },
        zebra_db::ZebraDb,
    },
    IntoDisk,
};

use super::super::TypedColumnFamily;

/// The name of the transaction hash by spent outpoints column family.
pub const TX_LOC_BY_SPENT_OUT_LOC: &str = "tx_loc_by_spent_out_loc";

/// The name of the [balance](AddressBalanceLocation) by transparent address column family.
pub const BALANCE_BY_TRANSPARENT_ADDR: &str = "balance_by_transparent_addr";

/// The name of the [`BALANCE_BY_TRANSPARENT_ADDR`] column family's merge operator
pub const BALANCE_BY_TRANSPARENT_ADDR_MERGE_OP: &str = "fetch_add_balance_and_received";

/// A RocksDB merge operator for the [`BALANCE_BY_TRANSPARENT_ADDR`] column family.
pub fn fetch_add_balance_and_received(
    network: &Network,
    existing: Option<&[u8]>,
    operands: &rocksdb::MergeOperands,
    full: bool,
) -> Option<Vec<u8>> {
    merge_address_rows(network, existing, operands, full)
}

fn merge_address_rows<'a>(
    network: &Network,
    existing: Option<&[u8]>,
    operands: impl IntoIterator<Item = &'a [u8]>,
    full: bool,
) -> Option<Vec<u8>> {
    // A partial merge summarizes a contiguous run of signed operands without a base.
    // Only a full merge produces an absolute, nonnegative holding.
    let base = existing
        .map(|bytes| AddressBalanceLocation::decode(network, bytes))
        .transpose()
        .ok()?;
    let mut net = base.map_or(0i128, |r| i128::from(r.balance()));
    let mut received = base.map_or(0, |r| r.received());
    let mut location = base.map(|r| r.address_location());
    for bytes in operands {
        let change = AddressBalanceLocationInner::decode(bytes).ok()?;
        let signed =
            crate::address_amount::delta(network, i128::from(change.signed_balance())).ok()?;
        net += i128::from(signed);
        received = received.saturating_add(change.received());
        location = Some(location.map_or(change.address_location(), |loc| {
            loc.min(change.address_location())
        }));
    }
    if full {
        Some(
            AddressBalanceLocation::checked(network, net, received, location?)
                .ok()?
                .as_bytes()
                .to_vec(),
        )
    } else {
        Some(
            AddressBalanceLocationChange::checked(network, net, received, location?)
                .ok()?
                .as_bytes()
                .to_vec(),
        )
    }
}

/// The type for reading value pools from the database.
///
/// This constant should be used so the compiler can detect incorrectly typed accesses to the
/// column family.
pub type TransactionLocationBySpentOutputLocationCf<'cf> =
    TypedColumnFamily<'cf, OutputLocation, TransactionLocation>;

impl ZebraDb {
    // Column family convenience methods

    /// Returns a typed handle to the transaction location by spent output location column family.
    pub(crate) fn tx_loc_by_spent_output_loc_cf(
        &self,
    ) -> TransactionLocationBySpentOutputLocationCf<'_> {
        TransactionLocationBySpentOutputLocationCf::new(&self.db, TX_LOC_BY_SPENT_OUT_LOC)
            .expect("column family was created when database was created")
    }

    // Read transparent methods

    /// Returns the [`TransactionLocation`] for a transaction that spent the output
    /// at the provided [`OutputLocation`], if it is in the finalized state.
    pub fn tx_location_by_spent_output_location(
        &self,
        output_location: &OutputLocation,
    ) -> Option<TransactionLocation> {
        self.tx_loc_by_spent_output_loc_cf().zs_get(output_location)
    }

    /// Returns a handle to the `balance_by_transparent_addr` RocksDB column family.
    pub fn address_balance_cf(&self) -> &ColumnFamily {
        self.db.cf_handle(BALANCE_BY_TRANSPARENT_ADDR).unwrap()
    }

    /// Returns the [`AddressBalanceLocation`] for a [`transparent::Address`],
    /// if it is in the finalized state.
    pub fn address_balance_location(
        &self,
        address: &transparent::Address,
    ) -> Result<Option<AddressBalanceLocation>, crate::BoxError> {
        self.db
            .address_row_bytes(address)?
            .map(|bytes| AddressBalanceLocation::decode(&self.network(), &bytes))
            .transpose()
    }

    /// Returns current holdings and lifetime received on the network this database was opened for.
    pub fn address_balance(
        &self,
        address: &transparent::Address,
    ) -> Result<Option<(u64, u64)>, crate::BoxError> {
        Ok(self
            .address_balance_location(address)?
            .map(|r| (r.balance(), r.received())))
    }

    /// The canonical first-output key used by the transaction and UTXO indexes.
    pub fn address_location(
        &self,
        address: &transparent::Address,
    ) -> Result<Option<AddressLocation>, crate::BoxError> {
        Ok(self
            .address_balance_location(address)?
            .map(|r| r.address_location()))
    }

    /// Returns the [`OutputLocation`] for a [`transparent::OutPoint`].
    ///
    /// This method returns the locations of spent and unspent outpoints.
    /// Returns `None` if the output was never in the finalized state.
    pub fn output_location(&self, outpoint: &transparent::OutPoint) -> Option<OutputLocation> {
        self.transaction_location(outpoint.hash)
            .map(|transaction_location| {
                OutputLocation::from_outpoint(transaction_location, outpoint)
            })
    }

    /// Returns the transparent output for a [`transparent::OutPoint`],
    /// if it is unspent in the finalized state.
    pub fn utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        let output_location = self.output_location(outpoint)?;

        self.utxo_by_location(output_location)
    }

    /// Returns the [`TransactionLocation`] of the transaction that spent the given
    /// [`transparent::OutPoint`], if it is unspent in the finalized state and its
    /// spending transaction hash has been indexed.
    pub fn spending_tx_loc(&self, outpoint: &transparent::OutPoint) -> Option<TransactionLocation> {
        let output_location = self.output_location(outpoint)?;
        self.tx_location_by_spent_output_location(&output_location)
    }

    /// Returns the transparent output for an [`OutputLocation`],
    /// if it is unspent in the finalized state.
    #[allow(clippy::unwrap_in_result)]
    pub fn utxo_by_location(
        &self,
        output_location: OutputLocation,
    ) -> Option<transparent::OrderedUtxo> {
        let utxo_by_out_loc = self.db.cf_handle("utxo_by_out_loc").unwrap();

        let output = self.db.zs_get(&utxo_by_out_loc, &output_location)?;

        let utxo = transparent::OrderedUtxo::new(
            output,
            output_location.height(),
            output_location.transaction_index().as_usize(),
        );

        Some(utxo)
    }

    /// Returns the unspent transparent outputs for a [`transparent::Address`] in the finalized
    /// chain `query_height_range`, at most `limit` of them.
    ///
    /// If the address has no finalized UTXOs, or the `query_height_range` is totally outside
    /// the finalized block range, returns an empty list.
    pub fn address_utxos(
        &self,
        address: &transparent::Address,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> Result<BTreeMap<OutputLocation, transparent::Output>, crate::BoxError> {
        let output_locations =
            self.address_unspent_output_locations(address, query_height_range, limit)?;

        Ok(self.utxos_by_locations(output_locations))
    }

    /// Returns the unspent output locations for a [`transparent::Address`] in the finalized
    /// chain `query_height_range`, at most `limit` of them.
    fn address_unspent_output_locations(
        &self,
        address: &transparent::Address,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> Result<BTreeSet<OutputLocation>, crate::BoxError> {
        let address_location = match self.address_location(address)? {
            Some(address_location) => address_location,
            None => return Ok(BTreeSet::new()),
        };

        // Skip this address if its first UTXO is after the end height.
        if address_location.height() > *query_height_range.end() {
            return Ok(BTreeSet::new());
        }

        Ok(self
            .address_utxo_locations(address_location, query_height_range, limit)
            .iter()
            .map(|addr_out_loc| addr_out_loc.unspent_output_location())
            .collect())
    }

    /// Returns the outputs at `output_locations`.
    fn utxos_by_locations(
        &self,
        output_locations: BTreeSet<OutputLocation>,
    ) -> BTreeMap<OutputLocation, transparent::Output> {
        // Ignore any outputs spent by blocks committed during this query
        output_locations
            .into_iter()
            .filter_map(|output_location| {
                Some((
                    output_location,
                    self.utxo_by_location(output_location)?.utxo.output,
                ))
            })
            .collect()
    }

    /// Returns the unspent transparent output locations for a [`transparent::Address`] in the
    /// finalized chain `query_height_range`, at most `limit` of them.
    pub fn address_utxo_locations(
        &self,
        address_location: AddressLocation,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> BTreeSet<AddressUnspentOutput> {
        let utxo_loc_by_transparent_addr_loc = self
            .db
            .cf_handle("utxo_loc_by_transparent_addr_loc")
            .unwrap();

        // A potentially invalid key representing the first UTXO sent to the address,
        // or the query start height.
        let unspent_output_range =
            AddressUnspentOutput::address_iterator_range(address_location, query_height_range);

        self.db
            .zs_forward_range_iter(&utxo_loc_by_transparent_addr_loc, unspent_output_range)
            .map(|(unspent_output, ())| unspent_output)
            .take(limit.unwrap_or(usize::MAX))
            .collect()
    }

    /// Returns the transaction hash for an [`TransactionLocation`].
    #[allow(clippy::unwrap_in_result)]
    pub fn tx_id_by_location(&self, tx_location: TransactionLocation) -> Option<transaction::Hash> {
        let hash_by_tx_loc = self.db.cf_handle("hash_by_tx_loc").unwrap();

        self.db.zs_get(&hash_by_tx_loc, &tx_location)
    }

    /// Returns the transaction IDs that sent or received funds to `address`,
    /// in the finalized chain `query_height_range`, at most `limit` of them.
    ///
    /// If address has no finalized sends or receives,
    /// or the `query_height_range` is totally outside the finalized block range,
    /// returns an empty list.
    pub fn address_tx_ids(
        &self,
        address: &transparent::Address,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> Result<BTreeMap<TransactionLocation, transaction::Hash>, crate::BoxError> {
        let transaction_locations =
            self.address_tx_locations(address, query_height_range, limit)?;

        Ok(self.tx_ids_by_locations(transaction_locations))
    }

    /// Returns the locations of transactions that sent or received funds to `address`,
    /// in the finalized chain `query_height_range`, at most `limit` of them.
    fn address_tx_locations(
        &self,
        address: &transparent::Address,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> Result<BTreeSet<TransactionLocation>, crate::BoxError> {
        let address_location = match self.address_location(address)? {
            Some(address_location) => address_location,
            None => return Ok(BTreeSet::new()),
        };

        // Skip this address if it was first used after the end height.
        //
        // The address location is the output location of the first UTXO sent to the address,
        // and addresses can not spend funds until they receive their first UTXO.
        if address_location.height() > *query_height_range.end() {
            return Ok(BTreeSet::new());
        }

        Ok(self
            .address_transaction_locations(address_location, query_height_range, limit)
            .iter()
            .map(|tx_loc| tx_loc.transaction_location())
            .collect())
    }

    /// Returns the transaction IDs at `transaction_locations`.
    fn tx_ids_by_locations(
        &self,
        transaction_locations: BTreeSet<TransactionLocation>,
    ) -> BTreeMap<TransactionLocation, transaction::Hash> {
        transaction_locations
            .into_iter()
            .map(|tx_loc| {
                (
                    tx_loc,
                    self.tx_id_by_location(tx_loc)
                        .expect("transactions whose locations are stored must exist"),
                )
            })
            .collect()
    }

    /// Returns the locations of any transactions that sent or received from a [`transparent::Address`],
    /// in the finalized chain `query_height_range`, at most `limit` of them.
    pub fn address_transaction_locations(
        &self,
        address_location: AddressLocation,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> BTreeSet<AddressTransaction> {
        let tx_loc_by_transparent_addr_loc =
            self.db.cf_handle("tx_loc_by_transparent_addr_loc").unwrap();

        // A potentially invalid key representing the first UTXO send to the address,
        // or the query start height.
        let transaction_location_range =
            AddressTransaction::address_iterator_range(address_location, query_height_range);

        self.db
            .zs_forward_range_iter(&tx_loc_by_transparent_addr_loc, transaction_location_range)
            .map(|(tx_loc, ())| tx_loc)
            .take(limit.unwrap_or(usize::MAX))
            .collect()
    }

    // Address index queries

    /// Returns the total transparent balance and received balance for `addresses` in the finalized chain.
    ///
    /// If none of the addresses have a balance, returns zeroes.
    ///
    /// # Correctness
    ///
    /// Callers should apply the non-finalized balance change for `addresses` to the returned balances.
    ///
    /// The total balances will only be correct if the non-finalized chain matches the finalized state.
    /// Specifically, the root of the partial non-finalized chain must be a child block of the finalized tip.
    pub fn partial_finalized_transparent_balance(
        &self,
        addresses: &HashSet<transparent::Address>,
    ) -> Result<(u64, u64), crate::BoxError> {
        let mut balance = 0i128;
        let mut received = 0u64;
        for address in addresses {
            if let Some((holding, turnover)) = self.address_balance(address)? {
                balance += i128::from(holding);
                received = received.saturating_add(turnover);
            }
        }
        Ok((
            crate::address_amount::balance(&self.network(), balance)?,
            received,
        ))
    }

    /// Returns the UTXOs for `addresses` in the finalized chain `query_height_range`,
    /// at most `limit` of them in total, the first in chain order.
    ///
    /// If none of the addresses has finalized UTXOs, returns an empty list.
    ///
    /// Scanning each address up to `limit` is enough: the first `limit` UTXOs across all
    /// addresses can only contain UTXOs that are among the first `limit` for their own address.
    ///
    /// # Correctness
    ///
    /// Callers should apply the non-finalized UTXO changes for `addresses` to the returned UTXOs.
    ///
    /// The UTXOs will only be correct if the non-finalized chain matches or overlaps with
    /// the finalized state.
    ///
    /// Specifically, a block in the partial chain must be a child block of the finalized tip.
    /// (But the child block does not have to be the partial chain root.)
    pub fn partial_finalized_address_utxos(
        &self,
        addresses: &HashSet<transparent::Address>,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> Result<BTreeMap<OutputLocation, transparent::Output>, crate::BoxError> {
        // Truncate the locations before looking up outputs, so the lookups are bounded by
        // `limit` across all addresses.
        let mut output_locations = BTreeSet::new();
        for address in addresses {
            output_locations.extend(self.address_unspent_output_locations(
                address,
                query_height_range.clone(),
                limit,
            )?);
            truncate_to_limit(&mut output_locations, limit);
        }

        Ok(self.utxos_by_locations(output_locations))
    }

    /// Returns the transaction IDs that sent or received funds to `addresses`,
    /// in the finalized chain `query_height_range`, at most `limit` of them in total,
    /// the first in chain order.
    ///
    /// If none of the addresses has finalized sends or receives,
    /// or the `query_height_range` is totally outside the finalized block range,
    /// returns an empty list.
    ///
    /// # Correctness
    ///
    /// Callers should combine the non-finalized transactions for `addresses`
    /// with the returned transactions.
    ///
    /// The transaction IDs will only be correct if the non-finalized chain matches or overlaps with
    /// the finalized state.
    ///
    /// Specifically, a block in the partial chain must be a child block of the finalized tip.
    /// (But the child block does not have to be the partial chain root.)
    ///
    /// This condition does not apply if there is only one address.
    /// Since address transactions are only appended by blocks, and this query reads them in order,
    /// it is impossible to get inconsistent transactions for a single address.
    pub fn partial_finalized_transparent_tx_ids(
        &self,
        addresses: &HashSet<transparent::Address>,
        query_height_range: RangeInclusive<Height>,
        limit: Option<usize>,
    ) -> Result<BTreeMap<TransactionLocation, transaction::Hash>, crate::BoxError> {
        // Truncate the locations before looking up hashes, so the lookups are bounded by
        // `limit` across all addresses.
        let mut transaction_locations = BTreeSet::new();
        for address in addresses {
            transaction_locations.extend(self.address_tx_locations(
                address,
                query_height_range.clone(),
                limit,
            )?);
            truncate_to_limit(&mut transaction_locations, limit);
        }

        Ok(self.tx_ids_by_locations(transaction_locations))
    }
}

/// Drops the last entries of `set` until it has at most `limit`, so memory and lookups stay
/// bounded by the limit across all addresses, not just per address.
fn truncate_to_limit<T: Ord>(set: &mut BTreeSet<T>, limit: Option<usize>) {
    if let Some(limit) = limit {
        while set.len() > limit {
            set.pop_last();
        }
    }
}

/// Private scratch for one changed address in a single finalized block.
struct AddressUpdate {
    parent: AddressBalanceLocation,
    current: i128,
    received: u64,
}

/// A stable choice of write strategy and the rows read under that strategy.
struct AddressUpdates<'a> {
    db: &'a ZebraDb,
    network: Network,
    insert: bool,
    changes: HashMap<transparent::Address, AddressUpdate>,
}

impl<'a> AddressUpdates<'a> {
    fn new(db: &'a ZebraDb) -> Self {
        // A backfill can finish after we read a row. A put based on that previous row
        // would erase its newly counted receipts. Choose once, before the first read.
        Self {
            db,
            network: db.network(),
            insert: db.finished_format_upgrades(),
            changes: HashMap::new(),
        }
    }

    fn entry(
        &mut self,
        address: transparent::Address,
        first: Option<AddressLocation>,
    ) -> Result<&mut AddressUpdate, crate::BoxError> {
        use std::collections::hash_map::Entry;
        Ok(match self.changes.entry(address) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let parent = match self.db.address_balance_location(e.key())? {
                    Some(row) => row,
                    None => AddressBalanceLocation::checked(
                        &self.network,
                        0,
                        0,
                        first.ok_or("spent output has no finalized address index row")?,
                    )?,
                };
                e.insert(AddressUpdate {
                    current: i128::from(parent.balance()),
                    parent,
                    received: 0,
                })
            }
        })
    }

    fn add_transaction(
        &mut self,
        height: Height,
        tx_index: usize,
        tx: &Transaction,
        spent: &HashMap<transparent::OutPoint, transparent::Utxo>,
    ) -> Result<(), crate::BoxError> {
        let network = self.network.clone();
        for outpoint in tx.inputs().iter().filter_map(Input::outpoint) {
            let prev = spent
                .get(&outpoint)
                .ok_or("spent transparent output is unresolved")?;
            if let Some(address) = prev.output.address(&network) {
                let row = self.entry(address, None)?;
                row.current -= i128::from(prev.output.value().zatoshis());
                if row.current < 0 {
                    crate::address_amount::balance(&network, row.current)?;
                }
            }
        }
        for (index, out) in tx.outputs().iter().enumerate() {
            if let Some(address) = out.address(&network) {
                let row = self.entry(
                    address,
                    Some(OutputLocation::from_usize(height, tx_index, index)),
                )?;
                row.current += i128::from(out.value().zatoshis());
                row.received = row.received.saturating_add(u64::from(out.value()));
                if !network.uses_kallima_ledger() {
                    crate::address_amount::balance(&network, row.current)?;
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<AddressBalanceLocationUpdates, amount::Error> {
        if self.insert {
            let rows = self
                .changes
                .into_iter()
                .map(|(address, u)| {
                    let row = AddressBalanceLocation::checked(
                        &self.network,
                        u.current,
                        u.parent.received().saturating_add(u.received),
                        u.parent.address_location(),
                    )?;
                    Ok::<_, amount::Error>((address, row))
                })
                .collect::<Result<_, _>>()?;
            Ok(AddressBalanceLocationUpdates::Insert(rows))
        } else {
            let changes = self
                .changes
                .into_iter()
                .map(|(address, u)| {
                    crate::address_amount::balance(&self.network, u.current)?;
                    let change = AddressBalanceLocationChange::checked(
                        &self.network,
                        u.current - i128::from(u.parent.balance()),
                        u.received,
                        u.parent.address_location(),
                    )?;
                    Ok::<_, amount::Error>((address, change))
                })
                .collect::<Result<_, _>>()?;
            Ok(AddressBalanceLocationUpdates::Merge(changes))
        }
    }
}

impl ZebraDb {
    /// Resolve each parent once and check all holdings before staging any address or UTXO writes.
    pub(crate) fn address_updates_for_block(
        &self,
        height: Height,
        transactions: &[Arc<Transaction>],
        spent: &HashMap<transparent::OutPoint, transparent::Utxo>,
    ) -> Result<AddressBalanceLocationUpdates, crate::BoxError> {
        let mut batch = AddressUpdates::new(self);
        for (index, tx) in transactions.iter().enumerate() {
            batch.add_transaction(height, index, tx, spent)?;
        }
        Ok(batch.finish()?)
    }
}

impl DiskWriteBatch {
    /// Prepare a database batch containing `finalized.block`'s transparent transaction indexes,
    /// and return it (without actually writing anything).
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_transparent_transaction_batch(
        &mut self,
        zebra_db: &ZebraDb,
        height: Height,
        transactions: &[Arc<Transaction>],
        new_outputs_by_out_loc: &BTreeMap<OutputLocation, transparent::Utxo>,
        spent_utxos_by_outpoint: &HashMap<transparent::OutPoint, transparent::Utxo>,
        spent_utxos_by_out_loc: &BTreeMap<OutputLocation, transparent::Utxo>,
        #[cfg(feature = "indexer")] out_loc_by_outpoint: &HashMap<
            transparent::OutPoint,
            OutputLocation,
        >,
    ) -> Result<(), crate::error::CommitCheckpointVerifiedError> {
        let db = &zebra_db.db;
        let network = &zebra_db.network();
        let address_balances = zebra_db
            .address_updates_for_block(height, transactions, spent_utxos_by_outpoint)
            .map_err(|e| crate::error::CommitBlockError::InvalidAddressIndex(e.to_string()))?;

        // Write the new and spent transparent output index entries. These passes no longer
        // touch `address_balances`; they only read each entry's `address_location()`.
        self.prepare_new_transparent_outputs_batch(
            db,
            network,
            new_outputs_by_out_loc,
            &address_balances,
        );
        self.prepare_spent_transparent_outputs_batch(
            db,
            network,
            spent_utxos_by_out_loc,
            &address_balances,
        );

        // Index the transparent addresses that spent in each transaction
        for (tx_index, transaction) in transactions.iter().enumerate() {
            let spending_tx_location = TransactionLocation::from_usize(height, tx_index);

            self.prepare_spending_transparent_tx_ids_batch(
                zebra_db,
                network,
                spending_tx_location,
                transaction,
                spent_utxos_by_outpoint,
                #[cfg(feature = "indexer")]
                out_loc_by_outpoint,
                &address_balances,
            );
        }

        self.prepare_transparent_balances_batch(db, address_balances);
        Ok(())
    }

    /// Prepare a database batch for the new UTXOs in `new_outputs_by_out_loc`.
    ///
    /// Adds the following changes to this batch:
    /// - insert created UTXOs,
    /// - insert transparent address UTXO index entries, and
    /// - insert transparent address transaction entries,
    ///
    /// without actually writing anything.
    ///
    /// `address_balances` must already be populated for every transparent address that
    /// receives one of these outputs (see
    /// [`ZebraDb::address_updates_for_block`]); this function only reads
    /// `address_location()` from it.
    ///
    /// # Errors
    ///
    /// - This method doesn't currently return any errors, but it might in future
    #[allow(clippy::unwrap_in_result)]
    pub fn prepare_new_transparent_outputs_batch(
        &mut self,
        db: &DiskDb,
        network: &Network,
        new_outputs_by_out_loc: &BTreeMap<OutputLocation, transparent::Utxo>,
        address_balances: &AddressBalanceLocationUpdates,
    ) {
        let utxo_by_out_loc = db.cf_handle("utxo_by_out_loc").unwrap();
        let utxo_loc_by_transparent_addr_loc =
            db.cf_handle("utxo_loc_by_transparent_addr_loc").unwrap();
        let tx_loc_by_transparent_addr_loc =
            db.cf_handle("tx_loc_by_transparent_addr_loc").unwrap();

        // Index all new transparent outputs
        for (new_output_location, utxo) in new_outputs_by_out_loc {
            let unspent_output = &utxo.output;
            let receiving_address = unspent_output.address(network);

            if let Some(receiving_address) = receiving_address {
                let receiving_address_location = address_balances.location(&receiving_address);

                // Create a link from the AddressLocation to the new OutputLocation in the database.
                let address_unspent_output =
                    AddressUnspentOutput::new(receiving_address_location, *new_output_location);
                self.zs_insert(
                    &utxo_loc_by_transparent_addr_loc,
                    address_unspent_output,
                    (),
                );

                // Create a link from the AddressLocation to the new TransactionLocation in the database.
                // Unlike the OutputLocation link, this will never be deleted.
                let address_transaction = AddressTransaction::new(
                    receiving_address_location,
                    new_output_location.transaction_location(),
                );
                self.zs_insert(&tx_loc_by_transparent_addr_loc, address_transaction, ());
            }

            // Use the OutputLocation to store a copy of the new Output in the database.
            // (For performance reasons, we don't want to deserialize the whole transaction
            // to get an output.)
            self.zs_insert(&utxo_by_out_loc, new_output_location, unspent_output);
        }
    }

    /// Prepare a database batch for the spent outputs in `spent_utxos_by_out_loc`.
    ///
    /// Adds the following changes to this batch:
    /// - delete spent UTXOs, and
    /// - delete transparent address UTXO index entries,
    ///
    /// without actually writing anything.
    ///
    /// `address_balances` must already be populated for every transparent address that
    /// spends one of these outputs (see
    /// [`ZebraDb::address_updates_for_block`]); this function only reads
    /// `address_location()` from it.
    ///
    /// # Errors
    ///
    /// - This method doesn't currently return any errors, but it might in future
    #[allow(clippy::unwrap_in_result)]
    pub fn prepare_spent_transparent_outputs_batch(
        &mut self,
        db: &DiskDb,
        network: &Network,
        spent_utxos_by_out_loc: &BTreeMap<OutputLocation, transparent::Utxo>,
        address_balances: &AddressBalanceLocationUpdates,
    ) {
        let utxo_by_out_loc = db.cf_handle("utxo_by_out_loc").unwrap();
        let utxo_loc_by_transparent_addr_loc =
            db.cf_handle("utxo_loc_by_transparent_addr_loc").unwrap();

        // Mark all transparent inputs as spent.
        //
        // Coinbase inputs represent new coins, so there are no UTXOs to mark as spent.
        for (spent_output_location, utxo) in spent_utxos_by_out_loc {
            let spent_output = &utxo.output;
            let sending_address = spent_output.address(network);

            // Fetch the link from the address to the AddressLocation, from memory.
            if let Some(sending_address) = sending_address {
                let address_location = address_balances.location(&sending_address);

                // Delete the link from the AddressLocation to the spent OutputLocation in the database.
                let address_spent_output =
                    AddressUnspentOutput::new(address_location, *spent_output_location);

                self.zs_delete(&utxo_loc_by_transparent_addr_loc, address_spent_output);
            }

            // Delete the OutputLocation, and the copy of the spent Output in the database.
            self.zs_delete(&utxo_by_out_loc, spent_output_location);
        }
    }

    /// Prepare a database batch indexing the transparent addresses that spent in this transaction.
    ///
    /// Adds the following changes to this batch:
    /// - index spending transactions for each spent transparent output
    ///   (this is different from the transaction that created the output),
    ///
    /// without actually writing anything.
    ///
    /// # Errors
    ///
    /// - This method doesn't currently return any errors, but it might in future
    #[allow(clippy::unwrap_in_result, clippy::too_many_arguments)]
    pub fn prepare_spending_transparent_tx_ids_batch(
        &mut self,
        zebra_db: &ZebraDb,
        network: &Network,
        spending_tx_location: TransactionLocation,
        transaction: &Transaction,
        spent_utxos_by_outpoint: &HashMap<transparent::OutPoint, transparent::Utxo>,
        #[cfg(feature = "indexer")] out_loc_by_outpoint: &HashMap<
            transparent::OutPoint,
            OutputLocation,
        >,
        address_balances: &AddressBalanceLocationUpdates,
    ) {
        let db = &zebra_db.db;
        let tx_loc_by_transparent_addr_loc =
            db.cf_handle("tx_loc_by_transparent_addr_loc").unwrap();

        // Index the transparent addresses that spent in this transaction.
        //
        // Coinbase inputs represent new coins, so there are no UTXOs to mark as spent.
        for spent_outpoint in transaction.inputs().iter().filter_map(Input::outpoint) {
            let spent_utxo = spent_utxos_by_outpoint
                .get(&spent_outpoint)
                .expect("unexpected missing spent output");
            let sending_address = spent_utxo.output.address(network);

            // Fetch the balance, and the link from the address to the AddressLocation, from memory.
            if let Some(sending_address) = sending_address {
                let sending_address_location = address_balances.location(&sending_address);

                // Create a link from the AddressLocation to the spent TransactionLocation in the database.
                // Unlike the OutputLocation link, this will never be deleted.
                //
                // The value is the location of this transaction,
                // not the transaction the spent output is from.
                let address_transaction =
                    AddressTransaction::new(sending_address_location, spending_tx_location);
                self.zs_insert(&tx_loc_by_transparent_addr_loc, address_transaction, ());
            }

            #[cfg(feature = "indexer")]
            {
                let spent_output_location = out_loc_by_outpoint
                    .get(&spent_outpoint)
                    .expect("spent outpoints must already have output locations");

                let _ = zebra_db
                    .tx_loc_by_spent_output_loc_cf()
                    .with_batch_for_writing(self)
                    .zs_insert(spent_output_location, &spending_tx_location);
            }
        }
    }

    /// Prepare a database batch containing `finalized.block`'s:
    /// - transparent address balance changes,
    ///
    /// and return it (without actually writing anything).
    ///
    /// # Errors
    ///
    /// - This method doesn't currently return any errors, but it might in future
    #[allow(clippy::unwrap_in_result)]
    pub fn prepare_transparent_balances_batch(
        &mut self,
        db: &DiskDb,
        address_balances: AddressBalanceLocationUpdates,
    ) {
        let balance_by_transparent_addr = db.cf_handle(BALANCE_BY_TRANSPARENT_ADDR).unwrap();

        // Update all the changed address balances in the database.
        // Some of these balances are new, and some are updates
        match address_balances {
            AddressBalanceLocationUpdates::Merge(balance_changes) => {
                for (address, address_balance_location_change) in balance_changes.into_iter() {
                    self.zs_merge(
                        &balance_by_transparent_addr,
                        address,
                        address_balance_location_change,
                    );
                }
            }

            AddressBalanceLocationUpdates::Insert(balances) => {
                for (address, address_balance_location_change) in balances.into_iter() {
                    self.zs_insert(
                        &balance_by_transparent_addr,
                        address,
                        address_balance_location_change,
                    );
                }
            }
        };
    }
}

