//! Network-scoped bounds for current transparent holdings and signed index changes.
//! Lifetime received is a separate, saturating u64 turnover counter.

pub(crate) use zebra_chain::value_balance::issued_supply_limit as limit;
use zebra_chain::{amount, parameters::Network};

fn checked(value: i128, min: i64, max: i64) -> amount::Result<i64> {
    let value = i64::try_from(value).map_err(|source| amount::Error::Convert { value, source })?;
    let range = min..=max;
    if range.contains(&value) {
        Ok(value)
    } else {
        Err(amount::Error::Constraint { value, range })
    }
}

pub(crate) fn balance(network: &Network, value: i128) -> amount::Result<u64> {
    checked(value, 0, limit(network)).map(|units| units as u64)
}

pub(crate) fn delta(network: &Network, value: i128) -> amount::Result<i64> {
    let max = limit(network);
    checked(value, -max, max)
}
