//! The registered Kallima V2 fund destinations and integer subsidy split.
use crate::{
    amount::{self, Amount, NonNegative},
    parameters::Network,
    transparent::{Address, Output, Script},
};

use super::SubsidyError;

/// The enrolled Kallima V2 policy assigns one tenth of the subsidy to each fund.
pub const DIVISOR: u64 = 10;

/// Divisor committed by the enrolled network.
pub fn divisor(_network: &Network) -> u64 { DIVISOR }

/// Enrolled P2SH destinations in the canonical output order.
pub fn funds(network: &Network) -> [(&'static str, Address); 2] {
    let launch = crate::parameters::kallima_official::LAUNCH.as_ref()
        .expect("the Kallima V2 build includes its registration");
    let [growth, reserve] = launch.fund_hashes;
    [
        ("Development, Security and Growth Fund", Address::from_script_hash(network.t_addr_kind(), growth)),
        ("Synthetics Collective Reserve", Address::from_script_hash(network.t_addr_kind(), reserve)),
    ]
}

/// Per-fund subsidy and the producer entitlement including fees.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Split {
    /// Exact amount for each of the two fund scripts.
    pub each_fund: Amount<NonNegative>,
    /// Subsidy remainder and every collected transaction fee.
    pub producer: Amount<NonNegative>,
}

impl Split {
    /// Divide only subsidy; rounding remainder and fees go to the producer.
    pub fn new(
        subsidy: Amount<NonNegative>,
        fees: Amount<NonNegative>,
    ) -> Result<Self, amount::Error> {
        Self::from_divisor(subsidy, fees, DIVISOR)
    }

    /// Apply the payout policy committed by this network.
    pub fn for_network(network: &Network, subsidy: Amount<NonNegative>, fees: Amount<NonNegative>) -> Result<Self, amount::Error> {
        Self::from_divisor(subsidy, fees, divisor(network))
    }

    fn from_divisor(subsidy: Amount<NonNegative>, fees: Amount<NonNegative>, divisor: u64) -> Result<Self, amount::Error> {
        let each_fund = (subsidy / divisor)?;
        let producer = (subsidy + fees - each_fund - each_fund)?;
        Ok(Self {
            each_fund,
            producer,
        })
    }

    /// Require one exact payment to each positive fund, and no outputs to a zero-share fund.
    /// Consensus identifies the protected scripts independently of their output positions.
    pub fn check_funds(self, network: &Network, outputs: &[Output]) -> Result<(), SubsidyError> {
        for (_, address) in funds(network) {
            let script = address.script();
            let mut payments = outputs.iter().filter(|out| out.lock_script == script);
            let required = (!self.each_fund.is_zero()).then_some(self.each_fund);
            if payments.next().map(|out| out.value()) != required || payments.next().is_some() {
                return Err(SubsidyError::InvalidFundPayment);
            }
        }
        Ok(())
    }

    /// The local signer requires a unique output paying its configured producer script.
    pub fn check_producer(
        self,
        network: &Network,
        outputs: &[Output],
        payout: &Script,
    ) -> Result<(), SubsidyError> {
        self.check_funds(network, outputs)?;
        if funds(network)
            .iter()
            .any(|(_, address)| address.script() == *payout)
        {
            return Err(SubsidyError::InvalidProducerPayment);
        }
        let expected_count = if self.each_fund.is_zero() { 1 } else { 3 };
        if outputs.len() != expected_count
            || !outputs
                .iter()
                .any(|out| out.lock_script == *payout && out.value() == self.producer)
        {
            return Err(SubsidyError::InvalidProducerPayment);
        }
        Ok(())
    }
}
