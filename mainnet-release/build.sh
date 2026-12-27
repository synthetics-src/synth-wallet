#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
output=${1:?Provide a new output directory}
mkdir "$output"
output=$(cd "$output" && pwd)
export SYNTH_BUILD_PROFILE=mainnet-r2
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$output/target"
export LC_ALL=C TZ=UTC
export SOURCE_DATE_EPOCH=1796342400
cargo build --locked --offline --release --manifest-path "$root/native/sybra/synth-mainnet-node/Cargo.toml" --bin zebrad-synth-mainnet
cargo build --locked --offline --release --manifest-path "$root/native/syallet/backends/synth-mainnet/Cargo.toml" --features rpc-cli --bin zallet-synth-mainnet
cargo build --locked --offline --release --manifest-path "$root/mainnet-release/receiver/Cargo.toml" --bin receiver-input
cargo build --locked --offline --release --manifest-path "$root/launcher/Cargo.toml" --bin zallet
mkdir "$output/bin"
strip --strip-all --remove-section=.note.gnu.build-id -o "$output/bin/zebrad-synth-mainnet" "$CARGO_TARGET_DIR/release/zebrad-synth-mainnet"
strip --strip-all --remove-section=.note.gnu.build-id -o "$output/bin/zallet-synth-mainnet" "$CARGO_TARGET_DIR/release/zallet-synth-mainnet"
for name in zallet receiver-input; do
  strip --strip-all --remove-section=.note.gnu.build-id -o "$output/bin/$name" "$CARGO_TARGET_DIR/release/$name"
done
python3 -IB "$root/mainnet-release/package.py" "$output/bin" "$output/mainnet-wallet-linux-x86_64.tar"
