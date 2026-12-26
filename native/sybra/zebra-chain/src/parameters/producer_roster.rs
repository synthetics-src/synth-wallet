//! Producer admission for Kallima V2.
use super::Network;
use crate::block::{Hash, Height};

/// Producer signatures begin at the first post-genesis height.
pub const ACTIVATION_HEIGHT: u32 = 1;
/// Versioned domain for authenticated producer messages.
pub const RULE: &str = "SYNTH/producer-admission/v1";

/// Producer keys and the commitment signed at one height.
pub struct Roster {
    /// Ordered producer IDs and BIP340 public keys.
    pub producers: &'static [(u32, [u8; 32])],
    /// Digest included in each producer's signed message.
    pub digest: &'static [u8; 32],
}

/// Admission schedule selected by the active network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Schedule {
    /// Kallima V2.
    KallimaTestnet,
}
impl Schedule {
    /// Ordered enrolled roster at the candidate height.
    pub fn roster(self, _height: Height) -> Roster {
        Roster { producers: &super::kallima_official::PRODUCERS, digest: &super::kallima_official::ROSTER_DIGEST }
    }
    /// Admission domain.
    pub fn chain_id(self) -> &'static [u8;32] { &super::kallima_official::ADMISSION_CHAIN_ID }
    /// This fixed roster has no height-dependent transitions.
    pub fn allows_parent(self, _height: Height, _parent: Hash) -> bool { true }
    /// Check enrollment for a proposed credential.
    pub fn contains_credential(self, entry: &(u32,[u8;32])) -> bool {
        super::kallima_official::PRODUCERS.contains(entry)
    }
}
impl Network {
    /// Select the registered producer schedule.
    pub fn producer_schedule(&self) -> Option<Schedule> {
        self.is_kallima_official().then_some(Schedule::KallimaTestnet)
    }
    /// Resolved Kallima Testnet commitments, present only for the admitted official profile.
    pub fn kallima_launch_parameters(
        &self,
    ) -> Option<&'static super::kallima_official::LaunchParameters> {
        super::kallima_official::LAUNCH
            .as_ref()
            .filter(|_| self.matches_kallima_registration(&super::kallima_official::REGISTRATION))
    }

    /// Whether the network is the independently registered Kallima Testnet.
    pub fn is_kallima_official(&self) -> bool {
        self.kallima_launch_parameters().is_some()
    }

    /// Select the registered distribution rule.
    pub fn uses_kallima_distribution(&self) -> bool { self.is_kallima_official() }
    /// Select the registered issuance rule.
    pub fn uses_kallima_issuance_schedule(&self) -> bool { self.is_kallima_official() }
    /// Select the registered amount rule.
    pub fn uses_kallima_public_amounts(&self) -> bool { self.is_kallima_official() }
    /// Select the registered ledger rule.
    pub fn uses_kallima_ledger(&self) -> bool { self.is_kallima_official() }
    /// Select the registered difficulty rule.
    pub fn uses_kallima_difficulty(&self) -> bool { self.is_kallima_official() }
    /// Monetary bound for public values in this network's consensus rules.
    pub fn public_amount_limit(&self) -> i64 {
        if self.uses_kallima_public_amounts() {
            super::kallima_registration::LEDGER_MAX_MONEY
        } else {
            crate::amount::LEGACY_MAX_MONEY
        }
    }

    /// Check the transaction amount domain before using this network.
    pub fn check_public_amount_domain(&self) -> Result<(), &'static str> {
        if cfg!(feature = "kallima-public-amounts") != self.is_kallima_official() {
            return Err("the transaction amount domain differs from the registered network");
        }
        Ok(())
    }
    fn matches_kallima_registration(&self, r: &super::kallima_registration::Registration) -> bool {
        matches!(self, Self::Testnet(params)
            if params.network_name() == r.name
                && params.network_magic() == r.magic
                && params.randomx_rules().is_some_and(|rules| rules.profile_id() == r.work_profile))
    }

}
