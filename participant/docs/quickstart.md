# Join with the participant tools

Use an ordinary account on Ubuntu 24.04 x86-64 with Python 3.11 or later, OpenSSH client, OpenSSL and age. Obtain the installer digest, manifest digest, exact wallet and miner checkout commits and tagged archive digests from the project's independently authenticated release page. A tag name alone cannot identify the contents. Compare the installer bytes with the independently retained digest before running any downloaded Python. The Kallima v1.1.1 checkout used v1.0.0 native assets. Select the whole successor set listed on the release page for your network.

For a source checkout, take the two tag names and the full expected commits from the independently authenticated release selection. On a fresh Ubuntu computer use the official repositories:

```sh
git clone --branch "$WALLET_TAG" https://github.com/synthetics-src/synth-wallet.git wallet-source
git clone --branch "$MINER_TAG" https://github.com/synthetics-src/synth-miner.git miner-source
test "$(git -C wallet-source rev-parse HEAD)" = "$WALLET_COMMIT" || exit 1
test "$(git -C miner-source rev-parse HEAD)" = "$MINER_COMMIT" || exit 1
```

On resume use the existing checkouts and repeat the two commit comparisons. Obtain the wallet, miner and join archives for that same selection. Verify the installer before running it with `printf '%s  %s\n' "$INSTALLER_SHA256" install.py | sha256sum -c -`. Keep the installer, manifest and independently saved digests together.

Set NETWORK to the selected network, DIGEST to the independently retained manifest digest and ASSETS to the folder containing wallet.tar, miner.tar and join.tar. Run from the directory containing the verified installer and manifest.

```sh
python3 -IB install.py --network "$NETWORK" --manifest manifest.json --sha256 "$DIGEST" --assets "$ASSETS" install
# Mainnet and successor signed bootstraps: obtain this detached descriptor
# from the authorized release channel. Kallima's retained legacy setup can omit it.
run_synth() { python3 -IB install.py --network "$NETWORK" --manifest manifest.json --sha256 "$DIGEST" --bootstrap-descriptor "$BOOTSTRAP_DESCRIPTOR" "$@"; }
# For the retained Kallima legacy setup, omit --bootstrap-descriptor and its value.
run_synth join join
```

Enter the invitation only at the hidden prompt. Keep your original home and session after interruption. Repeating install checks every member. Repeating join reconciles your existing wallet and registration. When prompted, open separate terminals and use the same verified launcher to run `wallet --home "$WALLET_HOME" start-node` and `wallet --home "$WALLET_HOME" start-wallet`. The default wallet home is `$HOME/kallima-wallet` or `$HOME/mainnet-wallet`. Keep both processes running. Confirm the original recovery words privately. After the approved peer has been configured, restart the node once. Resume join in the original terminal.

Run `run_synth wallet --home "$WALLET_HOME" address` and `run_synth miner destination` in a private terminal and compare the complete receiver strings yourself. Keep the miner stopped on a mismatch. Once they match, run `run_synth miner start`; use `run_synth miner status` in a second terminal. A proof receipt acknowledges a proof. A winning block, a confirmed payment and a wallet observation are later, separate results. Wallet status reports local scan agreement, approved peer presence and the age of the local tip; it cannot attest a separate validator by itself. Balance includes confirmed unspent wallet notes, including unrelated deposits or change.

Run `run_synth miner receipts` in a private terminal to select a durable proof ID. `run_synth join proof-status --proof-id ID` asks about that original proof. An award reference appears only when the pool can independently link it to that member's on-chain award. `run_synth join history` shows the payment stages recorded for your enrollment. `--details` displays earning and inclusion heights, fees and net amounts privately. A payment awaiting a local inclusion check requires a running, synced node. Do not send private histories or IDs to support.
