# Kallima participant wallet

For Mainnet mining, follow the [Mainnet quickstart](https://synthetics.money/docs/mining/mainnet) and use the Mainnet wallet release tagged `mainnet-v1.0.0`. The bundled node validates Mainnet blocks. To build these Linux tools from source, run `./mainnet-release/build.sh /absolute/path/to/new-output`.

This Linux x86-64 distribution includes the Kallima V2 wallet, a validating reader node, a local receiver checker and the participant commands. Use a computer you control or an isolated virtual machine on a trusted host. The private invitation supplies the permitted peer address.

Use the wallet walkthrough in [participant/WALKTHROUGH.md](participant/WALKTHROUGH.md). Keep your receiving address, balance, invitation and backup commitment on your own device.

## Build

Build on Linux x86-64 with the Rust toolchain specified in the native workspace, a C/C++ compiler, CMake, protoc, Clang/libclang, GNU binutils and Python 3.11 or later. Populate Cargo's registry and Git dependency caches for the four locked manifests before an offline build.

Run `./build.sh /absolute/path/to/new-output`. The output contains the Linux x86-64 tar and the four stripped executables. The packager records the receiver checker digest in the participant client and writes a complete file index. The node and wallet both compile the Kallima V2 network constants from `native/network-settings/kallima-v2`. Their Cargo package names are internal build identifiers. The distribution selects the enrolled `zallet-kallima-v2` backend.

The participant commands and the native service entry points keep startup diagnostics local and quiet. Use `participant status` for scan progress and `participant diagnostics` for a readiness check. Backup and restore instructions are in [participant/BACKUP-RESTORE.md](participant/BACKUP-RESTORE.md).

## Attribution

The wallet derives from Zallet, the node from Zebra and the protocol libraries from librustzcash. The original licenses accompany the component sources. The packaged third-party notices are in [participant/licenses](participant/licenses).
