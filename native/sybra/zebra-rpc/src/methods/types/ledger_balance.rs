//! Monetary RPC rows for the registered Kallima ledger and for historical profiles.

use serde::{
    de::Error as _, ser::SerializeStruct, Deserialize, Deserializer, Serialize, Serializer,
};
use serde_json::value::RawValue;
use zebra_chain::{
    amount::{Amount, COIN},
    parameters::{kallima_registration::LEDGER_MAX_MONEY, Network},
    value_balance::{LedgerBalance, LedgerDelta, ValueBalanceError},
};

use super::get_blockchain_info::GetBlockchainInfoBalance;

/// A chain supply or pool row. Historical networks keep their original monetary codec.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum LedgerRpcBalance {
    /// The original, transaction-sized Zcash-compatible response.
    Legacy(GetBlockchainInfoBalance),
    /// Exact units within the registered ledger's monetary range.
    Kallima(KallimaRpcBalance),
}

/// A Kallima pool balance and its optional change, both in integer SYNs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KallimaRpcBalance {
    /// Pool identifier, or an empty string for the total issued supply.
    id: String,
    /// Total units held.
    value: i64,
    /// Signed change for this block when known.
    delta: Option<i64>,
}

impl KallimaRpcBalance {
    /// Returns the existing pool ID, or the empty string for chain supply.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Total pool or chain balance in SYNs.
    pub fn value_syn(&self) -> i64 {
        self.value
    }

    /// Signed per-block change in SYNs, when present.
    pub fn delta_syn(&self) -> Option<i64> {
        self.delta
    }
}

const IDS: [&str; 6] = [
    "transparent",
    "sprout",
    "sapling",
    "orchard",
    "lockbox",
    "ironwood",
];

impl LedgerRpcBalance {
    fn row(
        network: &Network,
        id: &str,
        value: i64,
        delta: Option<i64>,
    ) -> Result<Self, zebra_chain::amount::Error> {
        if network.uses_kallima_ledger() {
            Ok(Self::Kallima(KallimaRpcBalance {
                id: id.to_owned(),
                value,
                delta,
            }))
        } else {
            Ok(Self::Legacy(GetBlockchainInfoBalance::new_internal(
                id,
                value.try_into()?,
                delta.map(Amount::try_from).transpose()?,
            )))
        }
    }

    /// Render the circulating supply, excluding the separate NSM reserve.
    pub fn supply(
        network: &Network,
        balance: LedgerBalance,
    ) -> Result<Self, ValueBalanceError> {
        if network.is_kallima_official() {
            LedgerBalance::from_components(network, balance.components())?;
        }
        Self::row(network, "", balance.total(), None).map_err(ValueBalanceError::Total)
    }

    /// Render the active circulating pools in their registered order.
    pub fn pools(
        network: &Network,
        balance: LedgerBalance,
        delta: Option<LedgerDelta>,
    ) -> Result<Vec<Self>, ValueBalanceError> {
        let amounts = balance.components();
        let deltas = delta.map(LedgerDelta::components);
        let positions: &[usize] = if network.is_kallima_official() {
            LedgerBalance::from_components(network, amounts)?;
            if let Some(values) = deltas {
                LedgerDelta::from_components(network, values)?;
            }
            &[0, 5]
        } else {
            &[0, 1, 2, 3, 4, 5]
        };
        positions.iter().map(|&i| {
            Self::row(network, IDS[i], amounts[i], deltas.map(|values| values[i])).map_err(ValueBalanceError::Total)
        }).collect()
    }
}

/// A JSON number rendered from integer quotient and remainder, without a binary float.
fn coin_token(units: i64) -> Box<RawValue> {
    let sign = if units < 0 { "-" } else { "" };
    let magnitude = units.unsigned_abs();
    let coin = COIN as u64;
    RawValue::from_string(format!(
        "{sign}{}.{:08}",
        magnitude / coin,
        magnitude % coin
    ))
    .expect("fixed-point integer formatting always produces a JSON number")
}

impl Serialize for KallimaRpcBalance {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = 4 + usize::from(!self.id.is_empty()) + 3 * usize::from(self.delta.is_some());
        let mut row = serializer.serialize_struct("KallimaRpcBalance", fields)?;
        if !self.id.is_empty() {
            row.serialize_field("id", &self.id)?;
        }
        row.serialize_field("chainValue", &coin_token(self.value))?;
        row.serialize_field("chainValueZat", &self.value)?;
        row.serialize_field("chainValueSyn", &self.value.to_string())?;
        row.serialize_field("monitored", &(self.value != 0))?;
        if let Some(delta) = self.delta {
            row.serialize_field("valueDelta", &coin_token(delta))?;
            row.serialize_field("valueDeltaZat", &delta)?;
            row.serialize_field("valueDeltaSyn", &delta.to_string())?;
        }
        row.end()
    }
}

// Route a raw row before decoding its numbers: untagged trial deserialization can
// buffer a coin token through f64 and can accept a malformed new row as a legacy row.
impl<'de> Deserialize<'de> for LedgerRpcBalance {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Tags {
            #[serde(default, deserialize_with = "present")]
            chain_value_syn: Option<serde::de::IgnoredAny>,
            #[serde(default, deserialize_with = "present")]
            value_delta_syn: Option<serde::de::IgnoredAny>,
        }

        let raw = Box::<RawValue>::deserialize(deserializer)?;
        let tags: Tags = serde_json::from_str(raw.get()).map_err(D::Error::custom)?;
        if tags.chain_value_syn.is_none() && tags.value_delta_syn.is_none() {
            serde_json::from_str(raw.get())
                .map(Self::Legacy)
                .map_err(D::Error::custom)
        } else {
            decode_kallima(raw.get())
                .map(Self::Kallima)
                .map_err(D::Error::custom)
        }
    }
}

// A present field must decode as its actual type. In particular, explicit null
// is different from an omitted delta, and a null marker cannot opt into legacy decoding.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn decode_kallima(raw: &str) -> Result<KallimaRpcBalance, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Wire<'a> {
        #[serde(default)]
        id: String,
        #[serde(borrow)]
        chain_value: &'a RawValue,
        chain_value_zat: i64,
        chain_value_syn: String,
        monitored: bool,
        #[serde(default, borrow, deserialize_with = "present")]
        value_delta: Option<&'a RawValue>,
        #[serde(default, deserialize_with = "present")]
        value_delta_zat: Option<i64>,
        #[serde(default, deserialize_with = "present")]
        value_delta_syn: Option<String>,
    }
    fn matches(units: i64, string: &str, coin: &RawValue) -> bool {
        string == units.to_string() && coin_matches(units, coin.get())
    }
    let wire: Wire = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if !(0..=LEDGER_MAX_MONEY).contains(&wire.chain_value_zat)
        || wire.monitored != (wire.chain_value_zat != 0)
        || !matches(
            wire.chain_value_zat,
            &wire.chain_value_syn,
            wire.chain_value,
        )
    {
        return Err("invalid Kallima chain balance".into());
    }
    let delta = match (wire.value_delta_zat, wire.value_delta_syn, wire.value_delta) {
        (None, None, None) => None,
        (Some(v), Some(text), Some(coin))
            if (-LEDGER_MAX_MONEY..=LEDGER_MAX_MONEY).contains(&v) && matches(v, &text, coin) =>
        {
            Some(v)
        }
        _ => return Err("invalid Kallima value delta".into()),
    };
    Ok(KallimaRpcBalance {
        id: wire.id,
        value: wire.chain_value_zat,
        delta,
    })
}

/// Compare the exact decimal numeric token with the integer mirror. Accept equivalent
/// JSON spellings (including scientific notation) without rounding a fractional SYN.
fn coin_matches(units: i64, token: &str) -> bool {
    let (mantissa, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let magnitude = digits.strip_prefix('-').unwrap_or(&digits);
    if magnitude.is_empty() || !magnitude.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let significant = magnitude.trim_start_matches('0').trim_end_matches('0');
    if significant.is_empty() {
        return units == 0;
    }
    let Some(exponent) = exponent.parse::<i64>().ok() else {
        return false;
    };
    let implied_zeroes = i128::from(exponent) + 8 - fraction.len() as i128
        + (magnitude.len() - magnitude.trim_end_matches('0').len()) as i128;
    (units < 0) == digits.starts_with('-')
        && units
            .unsigned_abs()
            .to_string()
            .strip_prefix(significant)
            .is_some_and(|rest| {
                rest.len() as i128 == implied_zeroes && rest.bytes().all(|b| b == b'0')
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_rpc_reads_empty_trees_and_omitted_optional_fields() {
        use crate::client::{GetBlockResponse, GetLedgerBlockResponse};
        let expected = GetBlockResponse::default();
        let raw = serde_json::to_string(&expected).unwrap();
        let legacy: GetBlockResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(legacy, expected);
        let exact: GetLedgerBlockResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(serde_json::to_string(&exact).unwrap(), raw);
        let value = serde_json::to_value(&expected).unwrap();
        let restored: GetBlockResponse = serde_json::from_value(value).unwrap();
        assert_eq!(restored, expected);
    }

    #[test]
    fn ledger_rpc_exact_mirrors_and_legacy_decoder() {
        for n in [
            0,
            1,
            2_100_000_000_000_000,
            (1 << 53) + 1,
            LEDGER_MAX_MONEY - 1,
            LEDGER_MAX_MONEY,
        ] {
            let entry = LedgerRpcBalance::Kallima(KallimaRpcBalance {
                id: "orchard".into(),
                value: n,
                delta: Some(-n),
            });
            let encoded = serde_json::to_string(&entry).unwrap();
            assert_eq!(
                serde_json::from_str::<LedgerRpcBalance>(&encoded).unwrap(),
                entry
            );
        }

        let canonical = r#"{"chainValue":90071992.54740993,"chainValueZat":9007199254740993,"chainValueSyn":"9007199254740993","monitored":true}"#;
        let entry = serde_json::from_str::<LedgerRpcBalance>(canonical).unwrap();
        assert_eq!(serde_json::to_string(&entry).unwrap(), canonical);
        assert!(serde_json::from_str::<GetBlockchainInfoBalance>(canonical).is_err());
        for bad in [
            canonical.replace("90071992.54740993", "90071992.54740992"),
            canonical.replace("90071992.54740993", "90071992.547409931"),
            canonical.replace("Zat\":9007199254740993", "Zat\":9007199254740992"),
            canonical.replace("\"9007199254740993\"", "\"09007199254740993\""),
            canonical.replace("\"9007199254740993\"", "null"),
            canonical.replace("true}", "true,\"valueDeltaZat\":null}"),
            canonical.replace("true}", "true,\"valueDeltaSyn\":\"0\"}"),
            r#"{"chainValue":0,"chainValueZat":0,"monitored":false,"chainValueSyn":null}"#.into(),
        ] {
            assert!(
                serde_json::from_str::<LedgerRpcBalance>(&bad).is_err(),
                "{bad}"
            );
        }
        for token in [
            "90071992.5474099300",
            "9007199254740993e-8",
            "0.9007199254740993e8",
        ] {
            assert!(coin_matches((1 << 53) + 1, token));
        }
        for (n, token) in [(0, "0"), (150_000_000, "1.5"), (-1, "-1e-8")] {
            assert!(coin_matches(n, token));
        }
        // Round-tripping through a generic Value can lose a SYN in the numeric coin
        // field even though the authoritative string and integer field survive.
        let buffered: serde_json::Value = serde_json::from_str(canonical).unwrap();
        if buffered["chainValue"].to_string() != "90071992.54740993" {
            assert!(serde_json::from_value::<LedgerRpcBalance>(buffered).is_err());
        }
        let small = LedgerRpcBalance::Kallima(KallimaRpcBalance {
            id: String::new(),
            value: 150_000_000,
            delta: Some(0),
        });
        let value = serde_json::to_value(&small).unwrap();
        assert_eq!(
            serde_json::from_value::<LedgerRpcBalance>(value).unwrap(),
            small
        );
        let legacy = GetBlockchainInfoBalance::chain_supply(Default::default());
        let text = serde_json::to_string(&legacy).unwrap();
        assert_eq!(
            serde_json::from_str::<LedgerRpcBalance>(&text).unwrap(),
            LedgerRpcBalance::Legacy(legacy)
        );
    }
}
