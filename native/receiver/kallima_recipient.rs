//! Strict enrollment and payout decoding from the same public payment spelling.
use anyhow::{Context, Result, bail, ensure};
use orchard::Address;
use zcash_address::synth::PaymentNetwork;
use zcash_keys::address::Address as WalletAddress;
use zcash_protocol::consensus::TEST_NETWORK;

pub(crate) const NETWORK: PaymentNetwork = PaymentNetwork::KallimaV2;

pub(crate) fn recipient(text: &str) -> Result<Address> {
    let network = NETWORK;
    let typed = network
        .decode(text)
        .context("invalid Kallima payment address")?;
    ensure!(
        network
            .encode(&typed)
            .context("cannot re-encode recipient")?
            == text,
        "noncanonical Kallima recipient"
    );
    // The published wallet graph also reads the historical ZIP 316 representation. This
    // internal interchange preserves every item even when the two crate builds differ.
    match WalletAddress::decode(&TEST_NETWORK, &typed.to_string()) {
        Some(WalletAddress::Unified(ua)) => ua
            .orchard()
            .copied()
            .context("missing Ironwood-capable receiver"),
        _ => bail!("a shielded worker payout requires a Kallima R0 Unified Address"),
    }
}
