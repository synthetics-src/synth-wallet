# Kallima participant wallet backup and restore

Use an absolute path to your private participant directory. Run these commands under the same ordinary Linux account that runs the wallet. Keep the disconnected backup and your identity material private.

1. Run `python3 participant.py --home HOME backup --archive NEW_DIRECTORY`. Save the returned `archive_sha256` separately in a trusted password manager or an independent private record. It identifies the database, original encryption identity and recipient enrollment.
2. On the destination, configure a fresh participant home with the correct invitation. Run `python3 participant.py --home NEW_HOME restore --archive DIRECTORY --archive-sha256 DIGEST`. The destination keeps its own node and wallet configuration. A stopped wallet is installed in one filesystem operation. If the process was interrupted, inspect the destination first. An original config-only directory is ready for restore. A complete restored directory can be checked with the wallet.
3. For an older backup without a separately saved digest, use `--trusted-identity /absolute/path/to/independent/identity` in place of `--archive-sha256`. Take that identity from a previously trusted, separate copy. With additional offline recipients, also pass `--additional-recipients /absolute/path/to/verified/public-list`. Recover the list from your independent records. The wallet derives and compares the set before completing restore.
4. Start the node and wallet and use `status` and `address` to check your restored account. Keep the original backup through this check.

Existing installations should stop the daemon, retain the original backup and run `zallet -d=DATA init-wallet-encryption` once before normal use. Supply the independent public list when the wallet used additional recipients. A passphrase-protected identity prompts locally. Retain its original passphrase. Explicit future rotation uses `--rotate-recipients` after verifying historical decryption. Keep earlier backups and recovery identities.

This Kallima participant kit uses the `zallet` launcher and its adjacent `zallet-kallima-v2` backend. Keep the existing top-level `backend = "kallima-v2"` selection and its registered network. After restoring an existing account, compare the full displayed receiver with your original receiver before using the wallet.
