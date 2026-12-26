use documented::Documented;
use jsonrpsee::core::RpcResult;
use schemars::JsonSchema;
use serde::Serialize;
use transparent::address::TransparentAddress;
use zcash_keys::address::UnifiedAddress;

use crate::components::{
    database::DbConnection,
    json_rpc::{server::LegacyCode, unified_encoding::encode_unified_address},
};

/// Response to a `z_listunifiedreceivers` RPC request.
pub(crate) type Response = RpcResult<ResultType>;
pub(crate) type ResultType = ListUnifiedReceivers;

/// The receivers within a unified address.
#[derive(Clone, Debug, Serialize, Documented, JsonSchema)]
pub(crate) struct ListUnifiedReceivers {
    /// The legacy P2PKH transparent address.
    ///
    /// Omitted if `p2sh` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    p2pkh: Option<String>,

    /// The legacy P2SH transparent address.
    ///
    /// Omitted if `p2pkh` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    p2sh: Option<String>,

    /// The legacy Sapling address.
    #[serde(skip_serializing_if = "Option::is_none")]
    sapling: Option<String>,

    /// A single-receiver Unified Address containing the Orchard receiver.
    #[serde(skip_serializing_if = "Option::is_none")]
    orchard: Option<String>,

    /// The Ironwood-compatible receiver on a two-pool Kallima network.
    #[serde(skip_serializing_if = "Option::is_none")]
    ironwood: Option<String>,
}

pub(super) const PARAM_UNIFIED_ADDRESS_DESC: &str = "The unified address to inspect.";

pub(crate) fn call(wallet: &DbConnection, unified_address: &str) -> Response {
    let decoded = wallet
        .params()
        .parse_payment(unified_address)
        .map_err(|_| LegacyCode::InvalidAddressOrKey.with_static("Invalid address"))?;
    let address =
        match zcash_keys::address::Address::try_from_zcash_address(wallet.params(), decoded) {
            Ok(zcash_keys::address::Address::Unified(addr)) => addr,
            _ => {
                return Err(
                    LegacyCode::InvalidParameter.with_static("Address is not a unified address")
                );
            }
        };

    let transparent = address.transparent().map(|taddr| match taddr {
        TransparentAddress::PublicKeyHash(_) => {
            (Some(wallet.params().display_transparent(taddr)), None)
        }
        TransparentAddress::ScriptHash(_) => {
            (None, Some(wallet.params().display_transparent(taddr)))
        }
    });

    let (p2pkh, p2sh) = transparent.unwrap_or((None, None));

    let two_pools = wallet.params().has_two_value_pools();
    let sapling = address
        .sapling()
        .filter(|_| !two_pools)
        .map(|s| {
            super::super::unified_encoding::display_address(
                wallet.params(),
                &zcash_keys::address::Address::Sapling(Box::new(*s))
                    .to_zcash_address(wallet.params()),
            )
        })
        .transpose()?;

    let orchard = address
        .orchard()
        .and_then(|orch| {
            UnifiedAddress::from_receivers(Some(*orch), None, None, None, None)
                .map(|ua| encode_unified_address(&ua, wallet.params()))
        })
        .transpose()?;

    let (orchard, ironwood) = if two_pools {
        (None, orchard)
    } else {
        (orchard, None)
    };
    Ok(ListUnifiedReceivers {
        p2pkh,
        p2sh,
        sapling,
        orchard,
        ironwood,
    })
}
