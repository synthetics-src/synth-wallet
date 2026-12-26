//! PCZT extract method — extract the final transaction from a completed PCZT.
//!
//! Extraction finalizes the transparent spends and then verifies the shielded
//! proofs and signatures before producing the transaction bytes. A PCZT that is
//! missing proofs (see [`super::pczt_prove`]) or shielded signatures (see
//! [`super::pczt_sign`]) will be rejected. In the registered wallet profiles,
//! recording also requires the final transparent scripts to pass the node verifier
//! with independently obtained previous outputs. Raw extraction remains available
//! to external participants without creating a wallet reservation.
//!
//! For a PCZT this wallet created, the extracted transaction is also recorded
//! in the wallet, so its spent notes are tracked as pending before the
//! transaction is ever broadcast. A PCZT created elsewhere cannot be recorded
//! (the wallet has no proposal metadata for it); the wallet learns of it only
//! when it appears on chain.

use documented::Documented;
use jsonrpsee::core::RpcResult;
use jsonrpsee::types::ErrorObjectOwned;
use pczt::roles::spend_finalizer::SpendFinalizer;
use pczt::roles::tx_extractor::TransactionExtractor;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use schemars::JsonSchema;
use serde::Serialize;
use zcash_client_backend::data_api::WalletRead;
#[cfg(not(feature = "checked-pczt-storage"))]
use zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt;
#[cfg(feature = "checked-pczt-storage")]
use zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt_checked;
use crate::components::chain::Chain;
use zcash_client_sqlite::{ReceivedNoteId, util::SystemClock};
use zcash_primitives::transaction::Transaction;

use super::pczt_common::{
    PROP_BACKEND_PROPOSAL_INFO, PROVING_SLOTS, circuit_version_for_branch, decode_pczt_base64,
    orchard_verifying_key, sapling_verifying_keys,
};
use super::pczt_error::PcztError;
use crate::{
    components::{database::DbHandle, json_rpc::server::LegacyCode},
    fl,
};

pub(crate) type Response = RpcResult<ResultType>;

/// Result containing the extracted transaction.
#[derive(Clone, Debug, Serialize, Documented, JsonSchema)]
pub(crate) struct ExtractResult {
    /// The hex-encoded raw transaction.
    pub hex: String,
    /// The transaction ID.
    pub txid: String,
    /// Whether the wallet recorded the transaction before returning it.
    ///
    /// `true` for a PCZT this wallet created: the spent notes are tracked as
    /// pending from this point. `false` for a PCZT created elsewhere, which the
    /// wallet will only learn about when it appears on chain.
    pub stored: bool,
}

pub(crate) type ResultType = ExtractResult;

pub(super) const PARAM_PCZT_DESC: &str =
    "The base64-encoded PCZT to extract a final transaction from.";

/// Serializes an extracted transaction for the response.
///
/// A failure here is an internal inconsistency rather than bad input — the
/// transaction has already been built and verified — so the cause is carried in
/// the message.
fn serialize_transaction(tx: &Transaction) -> Result<Vec<u8>, ErrorObjectOwned> {
    let mut bytes = Vec::new();
    tx.write(&mut bytes).map_err(|e| {
        LegacyCode::Deserialization
            .with_message(fl!("err-pczt-serialize-transaction", error = e.to_string()))
    })?;
    Ok(bytes)
}

/// Extract a completed PCZT. Registered wallet profiles verify transparent inputs
/// against trusted previous outputs before recording a wallet transaction.
pub(crate) async fn call<C: Chain>(mut wallet: DbHandle, chain: C, pczt_base64: &str) -> Response {
    let pczt = decode_pczt_base64(pczt_base64)?;
    super::pczt_common::check_pczt_pools(wallet.params(), &pczt)?;
    super::pczt_common::check_pczt_public_amounts(&pczt)?;

    // A PCZT created by this wallet carries the backend's proposal metadata,
    // which is what allows the extracted transaction to be recorded in the
    // wallet's database (marking its inputs as pending-spent). Without it, only
    // raw extraction is possible.
    let wallet_created = pczt
        .global()
        .proprietary()
        .contains_key(PROP_BACKEND_PROPOSAL_INFO);

    // Spend finalization and proof verification are CPU-bound (and generating
    // the Orchard verifying key on first use is expensive), so run them off the
    // async runtime, at bounded concurrency.
    let permit = PROVING_SLOTS
        .acquire()
        .await
        .expect("the proving semaphore is never closed");

    #[cfg(feature = "checked-pczt-storage")]
    let previous = if wallet_created && !pczt.transparent().inputs().is_empty() {
        Some(authenticated_outputs(&wallet, &chain, &pczt).await?)
    } else {
        None
    };
    #[cfg(not(feature = "checked-pczt-storage"))]
    let _ = chain;

    let (tx_bytes, txid, stored): (Vec<u8>, String, bool) =
        crate::spawn_blocking!("pczt_extract", move || -> Result<_, ErrorObjectOwned> {
            let _permit = permit;
            // One verifying key serves both the Orchard and Ironwood bundles: the
            // circuit version is a function of the PCZT's consensus branch. An unknown
            // branch gets no key, and the extractor rejects the PCZT itself.
            let orchard_vk =
                circuit_version_for_branch(*pczt.global().consensus_branch_id()).map(orchard_verifying_key);
            let (spend_vk, output_vk) = sapling_verifying_keys();
            if wallet_created {
                // Finalizes spends, verifies, stores the transaction in the
                // wallet database, and returns its ID.
                #[cfg(feature = "checked-pczt-storage")]
                let result = extract_and_store_transaction_from_pczt_checked::<_, ReceivedNoteId>(
                    wallet.as_mut(), &SystemClock, &mut UnwrapErr(SysRng), pczt,
                    Some((spend_vk, output_vk)), orchard_vk,
                    |_, tx, claimed| {
                        use zcash_client_backend::data_api::error::PcztError as StoreError;
                        let invalid = || StoreError::Invalid("unable to authorize transparent inputs".into());
                        let Some(bundle) = tx.transparent_bundle() else {
                            return if previous.is_none() && claimed.is_empty() { Ok(()) } else { Err(invalid()) };
                        };
                        if bundle.vin.is_empty() && previous.is_none() && claimed.is_empty() { return Ok(()); }
                        let (branch, inputs) = previous.as_ref().ok_or_else(invalid)?;
                        if inputs.len() != bundle.vin.len() || claimed.len() != inputs.len() { return Err(invalid()); }
                        let outputs = bundle.vin.iter().map(|input| {
                            let out = inputs.get(input.prevout()).ok_or_else(invalid)?;
                            if claimed.get(input.prevout()) != Some(&out.value()) { return Err(invalid()); }
                            Ok(out.clone())
                        }).collect::<Result<Vec<_>, StoreError>>()?;
                        chain.verify_transparent_authorizations(tx, &outputs, *branch).map_err(|_| invalid())
                    },
                );
                #[cfg(not(feature = "checked-pczt-storage"))]
                let result = extract_and_store_transaction_from_pczt::<_, ReceivedNoteId>(
                    wallet.as_mut(),
                    &SystemClock,
                    &mut UnwrapErr(SysRng),
                    pczt,
                    Some((spend_vk, output_vk)),
                    orchard_vk,
                );
                let txid = result.map_err(|e| {
                    LegacyCode::Verify
                        .with_message(fl!("err-pczt-extract-store", error = e.to_string()))
                })?;

                let tx = wallet
                    .get_transaction(txid)
                    .map_err(|e| LegacyCode::Database.with_message(e.to_string()))?
                    .ok_or_else(|| {
                        LegacyCode::Database
                            .with_message(fl!("err-pczt-stored-transaction-missing"))
                    })?;

                Ok((serialize_transaction(&tx)?, txid.to_string(), true))
            } else {
                // Fold partial transparent signatures into their `script_sig`s.
                // This is a no-op when there are no transparent inputs.
                let pczt = SpendFinalizer::new(pczt)
                    .finalize_spends()
                    .map_err(PcztError::FinalizeSpends)?;

                let mut extractor = TransactionExtractor::new(pczt);
                extractor = extractor.with_sapling(spend_vk, output_vk);
                if let Some(vk) = orchard_vk {
                    extractor = extractor.with_orchard(vk);
                }
                let tx = extractor
                    .extract(UnwrapErr(SysRng))
                    .map_err(PcztError::Extract)?;

                Ok((serialize_transaction(&tx)?, tx.txid().to_string(), false))
            }
        })
        .await
        .map_err(|source| PcztError::TaskFailed {
            task: "pczt_extract",
            source,
        })??;

    Ok(ExtractResult {
        hex: hex::encode(tx_bytes),
        txid,
        stored,
    })
}

/// Look up prior outputs without taking any script or amount on trust from the PCZT.
#[cfg(feature = "checked-pczt-storage")]
async fn authenticated_outputs<C: Chain>(
    wallet: &DbHandle,
    chain: &C,
    pczt: &pczt::Pczt,
) -> RpcResult<(zcash_protocol::consensus::BranchId, std::collections::BTreeMap<transparent::bundle::OutPoint, transparent::bundle::TxOut>)> {
    use std::collections::BTreeMap;
    use transparent::bundle::OutPoint;
    use zcash_client_backend::data_api::ll::LowLevelWalletRead;
    use zcash_protocol::consensus::BranchId;
    use crate::components::chain::ChainView;

    let unavailable = || LegacyCode::Verify.with_static("A trusted previous output or chain height is unavailable.");
    let height = wallet.chain_height().map_err(|_| unavailable())?.ok_or_else(unavailable)?;
    let branch = BranchId::for_height(wallet.params(), height + 1);
    let mut trusted = BTreeMap::new();
    let mut view = None;
    let points: Vec<_> = pczt.transparent().inputs().iter()
        .map(|input| OutPoint::new(*input.prevout_txid(), *input.prevout_index())).collect();
    let local = wallet.with_mut(|mut db| db.transactionally(|snapshot| {
        points.iter().map(|point| snapshot.get_wallet_transparent_output(point, None))
            .collect::<Result<Vec<_>, _>>()
    })).map_err(|_| unavailable())?;
    for ((input, point), local_output) in pczt.transparent().inputs().iter().zip(points).zip(local) {
        let output = if let Some(utxo) = local_output {
            utxo.txout().clone()
        } else {
            if view.is_none() { view = Some(chain.snapshot().await.map_err(|_| unavailable())?); }
            let tx = view.as_ref().ok_or_else(unavailable)?.get_transaction(*point.txid()).await
                .map_err(|_| unavailable())?.ok_or_else(unavailable)?;
            if tx.block_hash().is_none() || tx.inner().txid() != *point.txid() { return Err(unavailable()); }
            tx.inner().transparent_bundle().and_then(|b| b.vout.get(point.n() as usize))
                .ok_or_else(unavailable)?.clone()
        };
        if output.value().into_u64() != *input.value() || &output.script_pubkey().0.0 != input.script_pubkey()
            || trusted.insert(point, output).is_some() {
            return Err(LegacyCode::Verify.with_static("Previous output does not match the wallet transaction."));
        }
    }
    Ok((branch, trusted))
}
