//! Active Kallima network registration.
use super::Magic;

/// Maximum issued SYNs under the private Kallima ledger profile.
pub const LEDGER_MAX_MONEY: i64 = 432_000_000 * crate::amount::COIN;

/// Fixed selectors and domain commitments for one registered Kallima profile.
pub struct Registration {
    /// Private machine name.
    pub name: &'static str,
    /// P2P message discriminator.
    pub magic: Magic,
    /// Compiled RandomX profile label.
    pub work_profile: &'static str,
    /// Chain-specific input to RandomX key derivation.
    pub work_chain_id: [u8; 32],
}

impl Registration {
    /// Genesis hash required by this registration, in display order.
    pub fn genesis_hash(&self) -> &'static str {
        super::kallima_official::GENESIS_HASH
    }

    pub(crate) fn target_limit(&self) -> Option<crate::work::difficulty::U256> {
        use crate::work::difficulty::U256;
        super::kallima_official::LAUNCH.as_ref()
            .filter(|p| p.fund_hashes[0] != p.fund_hashes[1])
            .map(|p| U256::from_big_endian(&p.target_limit))
    }

    pub(crate) fn pre_blossom_halving_interval(&self) -> crate::block::HeightDiff {
        421_875
    }

    fn selects(
        &self,
        name: Option<&str>,
        magic: Option<Magic>,
        profile: Option<&str>,
        chain_id: Option<&str>,
    ) -> bool {
        name.is_some_and(|n| n.eq_ignore_ascii_case(self.name))
            || magic == Some(self.magic)
            || profile.is_some_and(|p| p.eq_ignore_ascii_case(self.work_profile))
            || chain_id.is_some_and(|id| id.eq_ignore_ascii_case(&hex::encode(self.work_chain_id)))
    }
}

/// Initial subsidy expressed in the smallest denomination.
pub const ISSUANCE_INITIAL_SUBSIDY: u64 = 25_600_000_000;

/// Match any reserved selector so partial or conflicting configurations can be rejected.
pub fn registration_for_identity(
    name: Option<&str>, magic: Option<Magic>, profile: Option<&str>,
    chain_id: Option<&str>, genesis: Option<&str>,
) -> Option<&'static Registration> {
    let active = &super::kallima_official::REGISTRATION;
    (active.selects(name, magic, profile, chain_id)
        || genesis.is_some_and(|h| h.eq_ignore_ascii_case(active.genesis_hash()))).then_some(active)
}
