//! Checked chain-wide balances. Transaction amounts and their wire readers have separate bounds.
use super::{ValueBalance, ValueBalanceError, SERIALIZED_SIZE};
use crate::{
    amount::{self, Amount, NegativeAllowed, NonNegative},
    parameters::{kallima_registration::LEDGER_MAX_MONEY, Network},
};

/// Nonnegative balances of the six issued pools followed by the separate NSM reserve.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LedgerBalance([i64; 7]);

/// Signed per-block change in the same pool order as [`LedgerBalance`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LedgerDelta([i64; 7]);

/// The maximum issued SYNs admitted by the registered ledger and its balance indexes.
pub fn issued_supply_limit(network: &Network) -> i64 {
    if network.uses_kallima_ledger() {
        LEDGER_MAX_MONEY
    } else {
        amount::LEGACY_MAX_MONEY
    }
}

fn checked(value: i128, min: i64, max: i64) -> Result<i64, amount::Error> {
    let value = i64::try_from(value).map_err(|source| amount::Error::Convert { value, source })?;
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(amount::Error::Constraint {
            value,
            range: min..=max,
        })
    }
}

fn components_in_range(
    values: [i128; 7],
    network: &Network,
    signed: bool,
) -> Result<[i64; 7], ValueBalanceError> {
    use ValueBalanceError::*;
    let errors: [fn(amount::Error) -> ValueBalanceError; 7] = [
        Transparent,
        Sprout,
        Sapling,
        Orchard,
        Deferred,
        Ironwood,
        Nsm,
    ];
    let maximum = issued_supply_limit(network);
    let reserve_limit = network.public_amount_limit();
    let two_pools = network.is_kallima_official();
    let mut components = [0; 7];
    for (i, (value, error)) in values.into_iter().zip(errors).enumerate() {
        // NSM retains its own existing subsidy rules and never contributes to issued supply.
        let max = match i {
            1..=4 | 6 if two_pools => 0,
            6 => reserve_limit,
            _ => maximum,
        };
        components[i] = checked(value, if signed { -max } else { 0 }, max).map_err(error)?;
    }
    Ok(components)
}

/// Collect signed transaction pool changes without narrowing a Kallima block to a single
/// transaction. Legacy blocks enforce the old per-prefix checks in their original order.
pub(crate) enum BlockLedgerChanges {
    Legacy(ValueBalance<NegativeAllowed>),
    Kallima([i128; 7]),
}

impl BlockLedgerChanges {
    pub(crate) fn new(network: &Network) -> Self {
        if network.uses_kallima_ledger() {
            Self::Kallima([0; 7])
        } else {
            Self::Legacy(ValueBalance::zero())
        }
    }

    pub(crate) fn add_transaction(
        &mut self,
        change: ValueBalance<NegativeAllowed>,
    ) -> Result<(), ValueBalanceError> {
        match self {
            Self::Legacy(legacy) => *legacy = (*legacy + change)?,
            Self::Kallima(sum) => {
                // Each input is a checked transaction amount and consensus bounds the block size.
                for (total, amount) in sum.iter_mut().zip(change.components()) {
                    *total += i128::from(amount);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        network: &Network,
        genesis: bool,
        deferred: Amount<NegativeAllowed>,
        nsm: Amount<NegativeAllowed>,
    ) -> Result<LedgerDelta, ValueBalanceError> {
        let mut sum = match self {
            Self::Legacy(legacy) => legacy.components().map(i128::from),
            Self::Kallima(sum) => sum,
        }
        .map(|value| -value);
        if genesis {
            sum[0] = 0;
        }
        sum[4] = i128::from(deferred.zatoshis());
        sum[6] = i128::from(nsm.zatoshis());
        LedgerDelta::from_wide(network, sum)
    }
}

impl LedgerBalance {
    /// An empty ledger, valid on every network.
    pub const fn zero() -> Self {
        Self([0; 7])
    }

    /// Validate transparent, Sprout, Sapling, Orchard, deferred, Ironwood and NSM balances.
    pub fn from_components(
        network: &Network,
        components: [i64; 7],
    ) -> Result<Self, ValueBalanceError> {
        Self::from_wide(network, components.map(i128::from))
    }

    fn from_wide(network: &Network, values: [i128; 7]) -> Result<Self, ValueBalanceError> {
        let maximum = issued_supply_limit(network);
        let c = components_in_range(values, network, false)?;
        checked(values[..6].iter().sum(), 0, maximum).map_err(ValueBalanceError::Total)?;
        Ok(Self(c))
    }

    /// Balances in their stable disk order; the last slot is outside issued supply.
    pub const fn components(self) -> [i64; 7] {
        self.0
    }

    /// Total issued supply. Construction proved this sum fits the selected monetary range.
    pub fn total(self) -> i64 {
        self.0[..6].iter().sum()
    }

    /// NSM is a separate, transaction-sized reserve for the existing subsidy rules.
    pub fn nsm_amount(self) -> Amount<NonNegative> {
        Amount::new(self.0[6])
    }

    /// The signed change between two already-checked snapshots.
    pub fn difference(self, previous: Self) -> LedgerDelta {
        LedgerDelta(std::array::from_fn(|i| self.0[i] - previous.0[i]))
    }

    /// Apply a complete block atomically, validating both snapshots under this network.
    pub fn apply(self, network: &Network, change: LedgerDelta) -> Result<Self, ValueBalanceError> {
        Self::from_components(network, self.0)?;
        LedgerDelta::from_components(network, change.0)?;
        Self::from_wide(
            network,
            std::array::from_fn(|i| i128::from(self.0[i]) + i128::from(change.0[i])),
        )
    }

    /// Encode the unchanged sequence of seven little-endian slots.
    pub fn to_bytes(self) -> [u8; SERIALIZED_SIZE] {
        let mut bytes = [0; SERIALIZED_SIZE];
        for (dst, value) in bytes.chunks_exact_mut(8).zip(self.0) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Decode all supported record lengths; missing trailing components are zero.
    pub fn from_bytes(network: &Network, bytes: &[u8]) -> Result<Self, ValueBalanceError> {
        if (network.is_kallima_official() && bytes.len() != SERIALIZED_SIZE)
            || !matches!(bytes.len(), 32 | 40 | 48 | 56)
        {
            return Err(ValueBalanceError::Unparsable);
        }
        let mut components = [0; 7];
        for (dst, chunk) in components.iter_mut().zip(bytes.chunks_exact(8)) {
            *dst = i64::from_le_bytes(chunk.try_into().expect("eight-byte chunk"));
        }
        Self::from_components(network, components)
    }
}

/// Conversion of a legacy snapshot preserves the legacy issued cap.
impl TryFrom<ValueBalance<NonNegative>> for LedgerBalance {
    type Error = ValueBalanceError;
    fn try_from(value: ValueBalance<NonNegative>) -> Result<Self, Self::Error> {
        Self::from_components(&Network::Mainnet, value.components())
    }
}

impl LedgerDelta {
    /// Check a signed per-pool delta. A holding is further checked when applying the delta.
    pub fn from_components(
        network: &Network,
        components: [i64; 7],
    ) -> Result<Self, ValueBalanceError> {
        Self::from_wide(network, components.map(i128::from))
    }

    pub(crate) fn from_wide(
        network: &Network,
        components: [i128; 7],
    ) -> Result<Self, ValueBalanceError> {
        Ok(Self(components_in_range(components, network, true)?))
    }

    /// Changes in the same order as the ledger.
    pub const fn components(self) -> [i64; 7] {
        self.0
    }

    /// The inverse change of a previously validated block.
    pub fn inverse(self) -> Self {
        Self(self.0.map(|v| -v))
    }

    /// Deferred changes in a validated block originate in its native subsidy calculation.
    pub fn deferred_subsidy_change(self) -> Result<Amount<NegativeAllowed>, amount::Error> {
        Amount::try_from(self.0[4])
    }
}

impl TryFrom<LedgerDelta> for ValueBalance<NegativeAllowed> {
    type Error = ValueBalanceError;

    fn try_from(delta: LedgerDelta) -> Result<Self, Self::Error> {
        let [transparent, sprout, sapling, orchard, deferred, ironwood, nsm] = delta.0;
        Ok(Self {
            transparent: transparent
                .try_into()
                .map_err(ValueBalanceError::Transparent)?,
            sprout: sprout.try_into().map_err(ValueBalanceError::Sprout)?,
            sapling: sapling.try_into().map_err(ValueBalanceError::Sapling)?,
            orchard: orchard.try_into().map_err(ValueBalanceError::Orchard)?,
            deferred: deferred.try_into().map_err(ValueBalanceError::Deferred)?,
            ironwood: ironwood.try_into().map_err(ValueBalanceError::Ironwood)?,
            nsm: nsm.try_into().map_err(ValueBalanceError::Nsm)?,
        })
    }
}


