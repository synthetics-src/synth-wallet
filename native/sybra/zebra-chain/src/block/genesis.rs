//! Built-in genesis blocks for isolated networks.

use std::sync::Arc;

use hex::FromHex;

use crate::{block::Block, serialization::ZcashDeserializeInto};

/// Genesis block for Regtest, copied from zcashd via `getblock 0 0` RPC method
pub fn regtest_genesis_block() -> Arc<Block> {
    let regtest_genesis_block_bytes =
        <Vec<u8>>::from_hex(include_str!("genesis/block-regtest-0-000-000.txt").trim())
            .expect("Block bytes are in valid hex representation");

    regtest_genesis_block_bytes
        .zcash_deserialize_into()
        .map(Arc::new)
        .expect("hard-coded Regtest genesis block data must deserialize successfully")
}

/// Exact proof-bearing genesis for Kallima Testnet.
pub fn kallima_testnet_genesis_block() -> Arc<Block> {
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../network-settings/", env!("SYNTH_BUILD_PROFILE"), "/genesis.bin"))
        .as_slice()
        .zcash_deserialize_into()
        .map(Arc::new)
        .expect("the compiled Kallima Testnet genesis block must deserialize")
}
