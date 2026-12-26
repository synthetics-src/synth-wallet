//! Bind the participant wallet to the same resolved consensus rules as its node.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use zallet_core::{
    config::ZalletConfig,
    error::{Error, ErrorKind},
    network::Network,
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{NetworkType};
use zebra_chain::{
    parameters::{Network as ZebraNetwork, kallima_official},
};

#[derive(Deserialize)]
struct NodeConfig {
    network: zebra_network::Config,
    state: State,
    rpc: Rpc,
}

#[derive(Deserialize)]
struct State {
    cache_dir: PathBuf,
}

#[derive(Deserialize)]
struct Rpc {
    listen_addr: SocketAddr,
    indexer_listen_addr: SocketAddr,
}

fn private_digest(network: &ZebraNetwork) -> Result<[u8;32], Error> {
    let launch = network.kallima_launch_parameters()
        .ok_or_else(|| ErrorKind::Init.context("unregistered Kallima network"))?;
    zebra_state::validate_randomx_profile(network).map_err(|err| ErrorKind::Init.context(err))?;
    let fingerprint = zebra_state::consensus_profile_digest(network);
    if fingerprint != launch.profile_digest {
        return Err(ErrorKind::Init.context("Kallima consensus profile mismatch").into());
    }
    Ok(fingerprint)
}

impl NodeConfig {
    fn verify_wallet_endpoints(
        &self,
        state: &Path,
        rpc: Option<&str>,
        grpc: &str,
    ) -> Result<(), Error> {
        if !self.state.cache_dir.is_absolute()
            || state != self.state.cache_dir
            || rpc.and_then(|a| a.parse::<SocketAddr>().ok()) != Some(self.rpc.listen_addr)
            || grpc.parse().ok() != Some(self.rpc.indexer_listen_addr)
        {
            return Err(ErrorKind::Init.context("wallet state directory, RPC or indexer address differs from the paired node configuration").into());
        }
        Ok(())
    }
}

pub(crate) fn configure(config: &mut ZalletConfig) -> Result<(), Error> {
    if crate::MAINNET_CUSTODY {
        if config.backend.as_ref().map(|name| name.as_str()) != Some(zcash_address::synth::WALLET_BACKEND)
            || config.consensus.network != zcash_address::synth::WALLET_NETWORK
            || !config.consensus.regtest_nuparams.is_empty()
        {
            return Err(ErrorKind::Init.context("Offline custody requires the enrolled backend and network without development overrides").into());
        }
        if config.consensus.development_network.is_none() { return Ok(()); }
    }
    let Some(path) = &config.consensus.development_network else {
        if crate::KALLIMA_WALLET {
            return Err(ErrorKind::Init
                .context("the Kallima wallet requires a paired ledger node")
                .into());
        }
        return Ok(());
    };
    let expected_type = if crate::MAINNET_CUSTODY { zcash_address::synth::WALLET_NETWORK } else { NetworkType::Test };
    if config.consensus.network != expected_type
        || !config.consensus.regtest_nuparams.is_empty()
    {
        return Err(ErrorKind::Init
            .context("development_network requires network = 'test' and no regtest_nuparams")
            .into());
    }
    let text = zallet_core::config::read_trusted_config(&config.resolve_datadir_path(path))
        .map_err(|e| ErrorKind::Init.context(e))?;
    // Parse using the node's network deserializer, then enforce its freeze guard.
    let node: NodeConfig = toml::from_str(&text).map_err(|e: toml::de::Error| {
        ErrorKind::Init.context(format!(
            "invalid paired Zebra configuration at byte {:?}",
            e.span().map(|s| s.start)
        ))
    })?;
    if crate::MAINNET_CUSTODY && !node.network.network.is_kallima_official() {
        return Err(ErrorKind::Init.context("The wallet requires the enrolled and frozen native profile").into());
    }
    let fingerprint = private_digest(&node.network.network)?;
    let rss = config
        .indexer
        .read_state_service
        .as_ref()
        .ok_or_else(|| ErrorKind::Init.context("missing private read_state_service"))?;
    node.verify_wallet_endpoints(
        &config.resolve_datadir_path(&rss.zebra_state_path),
        config.indexer.validator_address.as_deref(),
        &rss.grpc_address,
    )?;
    let network = &node.network.network;
    let ZebraNetwork::Testnet(testnet) = network else {
        return Err(ErrorKind::Init.context("expected the registered Kallima testnet").into());
    };
    use zallet_core::payment_address::PaymentAddressCodec;
    static CODEC: PaymentAddressCodec = PaymentAddressCodec::new(
        |address| zcash_address::synth::ENROLLED.encode(address),
        |text| zcash_address::synth::ENROLLED.decode(text),
    );
    let params = Network::registered_kallima_payment_network(
        network, BlockHash(testnet.genesis_hash().0), kallima_official::REGISTRATION.work_profile, &CODEC
    ).with_two_value_pools();
    // Keep the resolved network in memory. Listener addresses and filesystem
    // paths do not enter the database identity or travel with backups.
    let snapshot = toml::to_string(&node.network).map_err(|e| ErrorKind::Init.context(e))?;
    config
        .consensus
        .resolve_development_network(params, snapshot, fingerprint)
}

pub(crate) fn network(config: &ZalletConfig) -> Result<Option<ZebraNetwork>, Error> {
    let Some(snapshot) = config.consensus.development_profile() else {
        return if !crate::KALLIMA_WALLET && config.consensus.development_network.is_none() {
            Ok(None)
        } else {
            Err(ErrorKind::Init
                .context("unresolved private node profile")
                .into())
        };
    };
    let node: zebra_network::Config =
        toml::from_str(snapshot).map_err(|e| ErrorKind::Init.context(e))?;
    if config.consensus.development_fingerprint() != Some(private_digest(&node.network)?) {
        return Err(ErrorKind::Init
            .context("the stored private node snapshot changed consensus identity")
            .into());
    }
    Ok(Some(node.network))
}

