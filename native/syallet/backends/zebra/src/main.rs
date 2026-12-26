//! Main entry point for Zallet, using the `zebra-state` chain backend.
//!
//! This binary reads finalized chain state directly from a co-located zebrad's
//! state database and follows the non-finalized tip over zebrad's gRPC indexer
//! interface. It requires a zebrad built with the (non-default) `indexer`
//! feature.

#![deny(warnings, missing_docs, trivial_casts, unused_qualifications)]
#![forbid(unsafe_code)]

use i18n_embed::DesktopLanguageRequester;

mod chain;
mod development;
mod read_state;

// Each release package pairs one backend name with its own monetary rules.
const KALLIMA_LEDGER_WALLET: bool = matches!(env!("CARGO_PKG_NAME").as_bytes(), b"zallet-kallima");
const MAINNET_CUSTODY: bool = matches!(env!("CARGO_PKG_NAME").as_bytes(), b"zallet-synth-mainnet");
const KALLIMA_PUBLIC_WALLET: bool = MAINNET_CUSTODY ||
    matches!(env!("CARGO_PKG_NAME").as_bytes(), b"zallet-kallima-public");
const KALLIMA_WALLET: bool = KALLIMA_LEDGER_WALLET || KALLIMA_PUBLIC_WALLET;
const HISTORICAL_MAX: i64 = 21_000_000 * zcash_protocol::value::COIN as i64;
const KALLIMA_MAX: i64 = zebra_chain::parameters::kallima_registration::LEDGER_MAX_MONEY;
const PUBLIC_MAX: i64 = if KALLIMA_PUBLIC_WALLET {
    KALLIMA_MAX
} else {
    HISTORICAL_MAX
};

// Bind both sides to the executable name, even if Cargo unifies an unintended
// feature. The ledger wallet has wide storage with historical public fields.
const _: () = {
    assert!(zebra_chain::amount::MAX_MONEY == PUBLIC_MAX);
    assert!(
        zcash_protocol::value::MAX_BALANCE
            == if KALLIMA_WALLET {
                KALLIMA_MAX
            } else {
                HISTORICAL_MAX
            }
    );
    #[cfg(zallet_kallima_sdk)]
    assert!(zcash_protocol::value::MAX_PUBLIC_MONEY as i64 == PUBLIC_MAX);
};

/// Boot Zallet with the zebra-state backend.
fn main() {
    zallet_core::application::boot(
        &chain::ZebraBackend,
        DesktopLanguageRequester::requested_languages(),
    );
}
