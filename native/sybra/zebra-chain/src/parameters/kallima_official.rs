//! Fixed public enrollment selected for this build.
use super::{kallima_registration::Registration, Magic};
/// Parameters committed together at the official public handoff.
pub struct LaunchParameters {
    /// Use the Mainnet founder allocation and fund names for this registration.
    pub mainnet_fund_policy: bool,
    /// Canonical expanded limit for post-genesis RandomX work, in big-endian order.
    pub target_limit: [u8; 32],
    /// HASH160 of the treasury and society fund redeem scripts, in coinbase order.
    pub fund_hashes: [[u8; 20]; 2],
    /// SHA-256 of the complete resolved consensus profile.
    pub profile_digest: [u8; 32],
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../network-settings/", env!("SYNTH_BUILD_PROFILE"), "/registration.rs"));
