//! The JSON response to `getaddressbalance`.

use derive_getters::Getters;
use serde::{Deserialize, Deserializer, Serialize};
use zebra_chain::{
    parameters::{kallima_registration::LEDGER_MAX_MONEY, Network},
    value_balance::issued_supply_limit,
};

/// Current and lifetime transparent address totals in base units.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize, Getters)]
#[serde(into = "WireBalance", try_from = "WireBalance")]
pub struct GetAddressBalanceResponse {
    /// The total value of currently unspent transparent outputs.
    balance: u64,
    /// All receipts, including change, saturated at `u64::MAX`.
    pub received: u64,
    /// Whether this response carries the registered Kallima ledger's exact string mirrors.
    has_syn_fields: bool,
}

impl GetAddressBalanceResponse {
    /// Construct the original two-integer address response.
    pub const fn new(balance: u64, received: u64) -> Self {
        Self {
            balance,
            received,
            has_syn_fields: false,
        }
    }

    /// Construct the server response under the checked state query's network.
    pub(crate) fn from_state(
        network: &Network,
        balance: u64,
        received: u64,
    ) -> Result<Self, &'static str> {
        if balance > issued_supply_limit(network) as u64 {
            return Err("current transparent balance exceeds the network monetary range");
        }
        Ok(Self {
            balance,
            received,
            has_syn_fields: network.uses_kallima_ledger(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireBalance {
    balance: u64,
    received: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    balance_syn: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    received_syn: Option<String>,
}

// A present mirror must be a string; explicit null must not silently select legacy mode.
fn present_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl From<GetAddressBalanceResponse> for WireBalance {
    fn from(row: GetAddressBalanceResponse) -> Self {
        Self {
            balance: row.balance,
            received: row.received,
            balance_syn: row.has_syn_fields.then(|| row.balance.to_string()),
            received_syn: row.has_syn_fields.then(|| row.received.to_string()),
        }
    }
}

impl TryFrom<WireBalance> for GetAddressBalanceResponse {
    type Error = &'static str;

    fn try_from(row: WireBalance) -> Result<Self, Self::Error> {
        match (row.balance_syn, row.received_syn) {
            // The original public DTO accepts any pair of u64 tokens. The node applies
            // the network bound on its state response, not on historical DTO construction.
            (None, None) => Ok(Self::new(row.balance, row.received)),
            (Some(balance), Some(received))
                if row.balance <= LEDGER_MAX_MONEY as u64
                    && balance == row.balance.to_string()
                    && received == row.received.to_string() =>
            {
                Ok(Self {
                    balance: row.balance,
                    received: row.received,
                    has_syn_fields: true,
                })
            }
            _ => Err("invalid Kallima address balance or inconsistent base-unit mirrors"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_balance_rpc_typed_wire_compatibility() {
        let legacy = GetAddressBalanceResponse::new(u64::MAX, u64::MAX);
        let original = serde_json::to_string(&legacy).unwrap();
        assert_eq!(
            original,
            r#"{"balance":18446744073709551615,"received":18446744073709551615}"#
        );
        assert_eq!(
            serde_json::from_str::<GetAddressBalanceResponse>(&original).unwrap(),
            legacy
        );
        let tagged = r#"{"balance":9007199254740993,"received":18446744073709551615,"balanceSyn":"9007199254740993","receivedSyn":"18446744073709551615"}"#;
        let mut row: GetAddressBalanceResponse = serde_json::from_str(tagged).unwrap();
        assert_eq!(row.balance(), 9_007_199_254_740_993);
        assert_eq!(row.received(), u64::MAX);
        assert!(row.has_syn_fields());
        assert_eq!(serde_json::to_string(&row).unwrap(), tagged);
        row.received -= 1;
        assert_eq!(
            serde_json::to_value(row).unwrap()["receivedSyn"],
            (u64::MAX - 1).to_string()
        );
        for bad in [
            tagged.replace(r#""9007199254740993""#, r#""9007199254740992""#),
            tagged.replace(r#""9007199254740993""#, r#""09007199254740993""#),
            tagged.replace(r#""18446744073709551615""#, r#""18446744073709551614""#),
            tagged.replace(r#","receivedSyn":"18446744073709551615""#, ""),
            tagged.replace("9007199254740993", "43200000000000001"),
            tagged.replace(r#""18446744073709551615""#, "null"),
            r#"{"balance":0,"received":0,"balanceSyn":null,"receivedSyn":null}"#.into(),
        ] {
            assert!(
                serde_json::from_str::<GetAddressBalanceResponse>(&bad).is_err(),
                "{bad}"
            );
        }
    }
}
