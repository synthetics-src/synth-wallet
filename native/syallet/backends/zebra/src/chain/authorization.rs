//! Verify the exact extracted transaction with the node's script interpreter.
use std::sync::Arc;

use transparent::bundle::TxOut;
use zallet_core::components::chain::ChainError;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;
use zebra_chain::{serialization::ZcashDeserialize, transparent::Output};
use zebra_script::CachedFfiTransaction;

pub(super) fn verify(tx: &Transaction, spent: &[TxOut], branch: BranchId) -> Result<(), ChainError> {
    let invalid = || ChainError::invalid_data("transparent authorization could not be verified");
    let mut bytes = Vec::new();
    tx.write(&mut bytes).map_err(|_| invalid())?;
    let native = zebra_chain::transaction::Transaction::zcash_deserialize(bytes.as_slice())
        .map_err(|_| invalid())?;
    let upgrade = native.network_upgrade().ok_or_else(invalid)?;
    if upgrade.branch_id().map(u32::from) != Some(u32::from(branch)) {
        return Err(invalid());
    }
    let outputs = spent.iter().map(|out| {
        let amount = out.value().into_u64().try_into().map_err(|_| invalid())?;
        Ok(Output::new(amount, out.script_pubkey().clone().into()))
    }).collect::<Result<Vec<_>, ChainError>>()?;
    let verifier = CachedFfiTransaction::new(Arc::new(native), Arc::new(outputs), upgrade)
        .map_err(|_| invalid())?;
    for index in 0..spent.len() {
        verifier.is_valid(index).map_err(|_| invalid())?;
    }
    Ok(())
}
