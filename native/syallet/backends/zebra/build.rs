fn main() {
    println!("cargo:rustc-check-cfg=cfg(zallet_kallima_public)");
    if matches!(std::env::var("CARGO_PKG_NAME").as_deref(), Ok("zallet-kallima-public" | "zallet-synth-mainnet")) {
        println!("cargo:rustc-cfg=zallet_kallima_public");
    }
    // The registry SDK used by the stock wallet predates MAX_PUBLIC_MONEY.
    // Both isolated Synth SDK graphs export it for the compile-time check.
    println!("cargo:rustc-check-cfg=cfg(zallet_kallima_sdk)");
    if matches!(
        std::env::var("CARGO_PKG_NAME").as_deref(),
        Ok("zallet-kallima" | "zallet-kallima-public" | "zallet-synth-mainnet")
    ) {
        println!("cargo:rustc-cfg=zallet_kallima_sdk");
    }

    // If `zallet_build` is not set to a known value, use the default "wallet" build.
    // (Keep in sync with zallet-core's build script; the cfg gates wallet-only
    // functionality in this package's sources and tests.)
    #[cfg(not(any(zallet_build = "merchant_terminal", zallet_build = "wallet")))]
    println!("cargo:rustc-cfg=zallet_build=\"wallet\"");
}
