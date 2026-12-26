use abscissa_core::Runnable;
use transparent::keys::IncomingViewingKey;
use zcash_client_backend::data_api::{AccountBirthday, WalletRead, WalletWrite, chain::ChainState};
use zcash_keys::encoding::AddressCodec;
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::BlockHeight;

use crate::{
    cli::GenerateAccountAndMinerAddressCmd,
    commands::AsyncRunnable,
    components::{database::Database, keystore::KeyStore},
    error::{Error, ErrorKind},
    fl,
    network::Network,
    prelude::*,
};

impl AsyncRunnable for GenerateAccountAndMinerAddressCmd {
    async fn run(&self) -> Result<(), Error> {
        let config = APP.config();
        let _lock = config.lock_datadir()?;

        let params = config.consensus.network();
        if !matches!(
            params,
            Network::RegTest(_) | Network::DevelopmentTest(_)
        ) {
            return Err(ErrorKind::Init
                .context(
                    "Command only works on a regtest or explicitly configured development wallet",
                )
                .into());
        }

        let db = Database::open(&config).await?;
        let keystore = KeyStore::new(&config, db.clone())?;
        let mut wallet = db.handle().await?;

        match wallet.chain_height() {
            Ok(None) => Ok(()),
            Ok(Some(_)) | Err(_) => {
                Err(ErrorKind::Init.context("Command only works on a fresh wallet"))
            }
        }?;

        let seed_fps = keystore.list_seed_fingerprints().await?;
        let mut seed_fps = seed_fps.into_iter();
        match (seed_fps.next(), seed_fps.next()) {
            (None, _) => Err(ErrorKind::Init
                .context("Need to call generate-mnemonic or import-mnemonic first")
                .into()),
            (_, Some(_)) => Err(ErrorKind::Init
                .context("This regtest API is not supported with multiple seeds")
                .into()),
            (Some(seed_fp), None) => {
                // `keystore.require_backup` defaults to `false` on regtest, so this
                // normally passes. It is still checked, so that an operator who turns the
                // requirement on explicitly gets it applied here too rather than finding
                // that this command quietly ignores a policy the RPC methods enforce.
                // Development Testnet retains the default backup requirement; a
                // disposable devnet must explicitly opt out or confirm its seed backup.
                if keystore.backup_required(&seed_fp).await? {
                    return Err(ErrorKind::Generic
                        .context(fl!("err-backup-not-confirmed"))
                        .into());
                }

                keystore.unlock_on_terminal().await?;

                let seed = keystore.decrypt_seed(&seed_fp).await?;

                // This offline command starts a fresh account at H1. Kallima
                // uses the exact H0 already admitted by the backend. Older networks
                // keep the historical starting checkpoint for this command.
                let genesis = params.admitted_genesis().unwrap_or(BlockHash([0; 32]));
                let birthday = AccountBirthday::from_parts(
                    ChainState::empty(BlockHeight::from_u32(0), genesis),
                    None,
                );

                let (_, usk) = wallet
                    .create_account("Default account", &seed, &birthday, None)
                    .map_err(|e| {
                        ErrorKind::Generic.context(format!("Failed to generate miner address: {e}"))
                    })?;

                let (addr, _) = usk
                    .transparent()
                    .to_account_pubkey()
                    .derive_internal_ivk()
                    .map_err(|e| {
                        ErrorKind::Generic.context(format!("Failed to generate miner address: {e}"))
                    })?
                    .default_address();

                print!("{}", addr.encode(&params));

                Ok(())
            }
        }
    }
}

impl Runnable for GenerateAccountAndMinerAddressCmd {
    fn run(&self) {
        self.run_on_runtime();
    }
}
