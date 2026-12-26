//! Bind experimental PoW state and trusted backups to their complete network rules.

use std::{fs, path::Path};

use sha2::{Digest, Sha256};
use zebra_chain::parameters::{kallima_registration, producer_roster, testnet, Network};

use crate::{constants::STATE_DATABASE_KIND, Config, StateInitError};

fn failure(path: &Path, reason: impl ToString) -> StateInitError {
    StateInitError::ConsensusProfile {
        path: path.to_owned(),
        reason: reason.to_string(),
    }
}

fn nonempty(path: &Path) -> Result<bool, StateInitError> {
    match fs::read_dir(path) {
        Ok(mut entries) => match entries.next() {
            Some(Ok(_)) => Ok(true),
            Some(Err(error)) => Err(failure(path, error)),
            None => Ok(false),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(failure(path, error)),
    }
}

/// `Network` itself serializes only its kind ("Testnet"), so explicitly record
/// the resolved consensus parameters instead of relying on that lossy encoding.
fn identity(network: &Network) -> serde_json::Value {
    let Network::Testnet(params) = network else {
        return serde_json::json!({"schema": 1, "kind": "Mainnet"});
    };
    let streams: Vec<testnet::ConfiguredFundingStreams> =
        params.funding_streams().iter().map(Into::into).collect();
    let disbursements: Vec<testnet::ConfiguredLockboxDisbursement> = params
        .lockbox_disbursements()
        .into_iter()
        .map(Into::into)
        .collect();
    let checkpoints: Vec<_> = params
        .checkpoints()
        .iter()
        .map(|(height, hash)| (height.0, hash.to_string()))
        .collect();
    let mut profile = serde_json::json!({
        "schema": 1,
        "kind": if network.is_kallima_official() && zebra_chain::parameters::kallima_official::KIND == zebra_chain::parameters::NetworkKind::Mainnet { "Mainnet" } else { "Testnet" },
        "name": params.network_name(),
        "magic": params.network_magic().0,
        "genesis": params.genesis_hash().to_string(),
        "activation_heights": testnet::ConfiguredActivationHeights::from(params.activation_heights()),
        "slow_start_interval": params.slow_start_interval().0,
        "slow_start_shift": params.slow_start_shift().0,
        "funding_streams": streams,
        "target_difficulty_limit": params.target_difficulty_limit().to_string(),
        "disable_pow": params.disable_pow(),
        "randomx": params.randomx_rules(),
        "allow_unshielded_coinbase_spends": params.should_allow_unshielded_coinbase_spends(),
        "initial_nsm_value_balance": params.initial_nsm_value_balance(),
        "configured_initial_nsm_value_balance": params.configured_initial_nsm_value_balance(),
        "nsm_reissuance_height": params.nsm_reissuance_height(),
        "configured_nsm_reissuance_height": params.configured_nsm_reissuance_height(),
        "pre_blossom_halving_interval": params.pre_blossom_halving_interval(),
        "post_blossom_halving_interval": params.post_blossom_halving_interval(),
        "lockbox_disbursements": disbursements,
        "checkpoints": checkpoints,
        "temporary_orchard_disabling_soft_fork_height": params.temporary_orchard_disabling_soft_fork_height(),
    });
    let entries = |producers: &[(u32, [u8; 32])]| {
        producers
            .iter()
            .map(|(id, key)| serde_json::json!({"id": id, "xonly_key": hex::encode(key)}))
            .collect::<Vec<_>>()
    };
    if let Some(schedule) = network.producer_schedule() {
        let roster = schedule.roster(zebra_chain::block::Height(1));
        profile["producer_admission"] = serde_json::json!({
            "rule": producer_roster::RULE,
            "activation_height": producer_roster::ACTIVATION_HEIGHT,
            "admission_chain_id": hex::encode(schedule.chain_id()),
            "roster_digest": hex::encode(roster.digest),
            "producers": entries(roster.producers),
        });
        profile["difficulty_rules"] = serde_json::json!({
            "retarget": "normal",
            "allow_delayed_minimum": false,
            "median_time_limit_from_height": 1,
            "max_seconds_after_median": crate::service::check::difficulty::BLOCK_MAX_TIME_SINCE_MEDIAN,
        });
    }
    if network.is_kallima_official() {
        profile["value_pools"] = serde_json::json!({
            "version": 1,
            "enabled": ["transparent", "ironwood"],
        });
    }
    if network.uses_kallima_ledger() {
        profile["ledger"] = serde_json::json!({
            "version": 1,
            "max_issued_syn": kallima_registration::LEDGER_MAX_MONEY.to_string(),
        });
    }
    if network.uses_kallima_public_amounts() {
        profile["public_amounts"] = serde_json::json!({
            "version": 1,
            "max_money_syn": kallima_registration::LEDGER_MAX_MONEY.to_string(),
        });
    }
    if network.uses_kallima_issuance_schedule() {
        profile["issuance"] = serde_json::json!({
            "version": 1,
            "genesis_subsidy_syn": "0",
            "initial_subsidy_syn": kallima_registration::ISSUANCE_INITIAL_SUBSIDY.to_string(),
        });
    }
    if network.uses_kallima_distribution() {
        use zebra_chain::parameters::subsidy::distribution;
        profile["distribution"] = serde_json::json!({
            "version": 1,
            "funds": distribution::funds(network).map(|(name, address)| serde_json::json!({
                "name": name,
                "script_pubkey": hex::encode(address.script().as_raw_bytes()),
            })),
            "subsidy_divisor": distribution::divisor(network),
            "fees": "producer",
            "omit_zero_fund_outputs": true,
        });
    }
    profile
}

/// Hash the complete resolved network identity for node-to-wallet pairing.
/// Object keys are recursively sorted; array order and all scalar fields are preserved.
pub fn consensus_profile_digest(network: &Network) -> [u8; 32] {
    let mut value = identity(network);
    value.sort_all_objects();
    let bytes = serde_json::to_vec(&value).expect("a JSON value serializes to bytes");
    Sha256::digest(bytes).into()
}

/// Approve only the compiled, complete private profile, including its calibrated target.
/// Wallet operations use the same pure gate even when there is no running node.
pub fn validate_randomx_profile(network: &Network) -> Result<(), &'static str> {
    network.check_public_amount_domain()?;
    if network.is_kallima_official() {
        let Network::Testnet(params) = network else { unreachable!() };
        if params.funding_streams().iter().any(|stream| {
            stream.recipients().keys().any(|receiver| receiver.is_deferred())
        }) || !params.lockbox_disbursements().is_empty()
            || !params.initial_nsm_value_balance().is_zero()
            || params.nsm_reissuance_height().is_some()
        {
            return Err("Kallima two-pool profiles forbid deferred funding, lockbox disbursements and NSM");
        }
    }
    if network.randomx_rules().is_none() {
        return Ok(());
    }
    let expected = network.kallima_launch_parameters()
        .ok_or("unregistered work profile")?.profile_digest;
    if expected != consensus_profile_digest(network) {
        return Err("configured SYNTH consensus profile differs from the compiled profile");
    }
    Ok(())
}

/// Examine existing finalized stores without creating column families or starting format work.
/// RocksDB diagnostics go to a temporary directory, leaving a refused source untouched.
fn verify_existing_artifact(
    path: &Path,
    network: &Network,
    read_only: bool,
) -> Result<(), StateInitError> {
    use super::disk_db::DB;
    use crate::IntoDisk;
    use rocksdb::{IteratorMode, Options};
    if !path
        .join("CURRENT")
        .try_exists()
        .map_err(|e| failure(path, e))?
    {
        return Ok(());
    }
    let logs = tempfile::tempdir().map_err(|e| failure(path, e))?;
    let mut opts = Options::default();
    opts.set_db_log_dir(logs.path());
    let families = DB::list_cf(&opts, path).map_err(|e| failure(path, e))?;
    let has_private = families.iter().any(|name| name == "synth_profile");
    if has_private != network.randomx_rules().is_some() {
        return Err(failure(
            path,
            "finalized store belongs to a different type of network",
        ));
    }
    if !has_private {
        return Ok(());
    }
    let read = DB::open_cf_for_read_only(&opts, path, ["synth_profile", "hash_by_height"], false)
        .map_err(|e| failure(path, e))?;
    let meta = read
        .cf_handle("synth_profile")
        .ok_or_else(|| failure(path, "private metadata unavailable"))?;
    let stored = read
        .get_cf(meta, zebra_chain::block::Height(0).as_bytes())
        .map_err(|e| failure(path, e))?;
    match stored {
        Some(bytes) if bytes.as_slice() == consensus_profile_digest(network) => Ok(()),
        Some(_) => Err(failure(path, "wrong finalized consensus profile")),
        None if !read_only => {
            let heights = read
                .cf_handle("hash_by_height")
                .ok_or_else(|| failure(path, "height index unavailable"))?;
            if read
                .iterator_cf(heights, IteratorMode::Start)
                .next()
                .is_none()
            {
                Ok(())
            } else {
                Err(failure(path, "refusing an unmarked populated database"))
            }
        }
        None => Err(failure(path, "missing finalized consensus profile")),
    }
}

/// Check before opening or upgrading RocksDB and before restoring trusted backups.
/// Read-only secondaries never create markers. Existing ordinary Zcash databases
/// remain usable without markers, but an experimental database cannot silently
/// become ordinary Equihash by deleting the RandomX option from its configuration.
pub(super) fn check(
    config: &Config,
    network: &Network,
    read_only: bool,
) -> Result<(), StateInitError> {
    if network.producer_schedule().is_some() && config.should_backup_non_finalized_state {
        return Err(failure(
            &config.cache_dir,
            "checkpoint 2 requires should_backup_non_finalized_state = false",
        ));
    }
    validate_randomx_profile(network).map_err(|reason| failure(&config.cache_dir, reason))?;
    if !config.ephemeral {
        if network.randomx_rules().is_some() {
            let versions = config.cache_dir.join(STATE_DATABASE_KIND);
            match fs::read_dir(&versions) {
                Ok(entries) => {
                    for entry in entries {
                        let path = entry
                            .map_err(|err| failure(&versions, err))?
                            .path()
                            .join(network.directory_name());
                        verify_existing_artifact(&path, network, read_only)?;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(failure(&versions, error)),
            }
        } else {
            let version = crate::constants::state_database_format_version_in_code();
            verify_existing_artifact(
                &config.db_path(STATE_DATABASE_KIND, version.major, network),
                network,
                read_only,
            )?;
        }
    }
    check_marker(config, network, read_only)
}

fn check_marker(config: &Config, network: &Network, read_only: bool) -> Result<(), StateInitError> {
    if config.ephemeral {
        return Ok(());
    }
    let marker = config
        .cache_dir
        .join("consensus-profiles")
        .join(format!("{}.json", network.directory_name()));
    let expected = identity(network);
    match fs::read(&marker) {
        Ok(bytes) => {
            let stored: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|error| failure(&marker, error))?;
            if stored != expected {
                return Err(failure(
                    &marker,
                    "network consensus rules differ from stored state; use a fresh data directory",
                ));
            }
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(failure(&marker, error)),
    }
    if network.randomx_rules().is_none() {
        return Ok(());
    }
    if read_only {
        return Err(failure(
            &marker,
            "RandomX state requires its existing consensus profile marker",
        ));
    }

    // Refuse adopting any current or older-format state without a marker.
    let database_root = config.cache_dir.join(STATE_DATABASE_KIND);
    match fs::read_dir(&database_root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|error| failure(&database_root, error))?;
                if !entry
                    .file_type()
                    .map_err(|error| failure(&entry.path(), error))?
                    .is_dir()
                {
                    continue;
                }
                if nonempty(&entry.path().join(network.directory_name()))? {
                    return Err(failure(
                        &marker,
                        "refusing unmarked existing database for RandomX",
                    ));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(failure(&database_root, error)),
    }
    let backup = config
        .cache_dir
        .join("non_finalized_state")
        .join(network.directory_name());
    if nonempty(&backup)? {
        return Err(failure(
            &marker,
            "refusing unmarked existing non-finalized backup for RandomX",
        ));
    }

    let directory = marker.parent().expect("marker has its profile directory");
    fs::create_dir_all(directory).map_err(|error| failure(directory, error))?;
    let mut pending =
        tempfile::NamedTempFile::new_in(directory).map_err(|error| failure(directory, error))?;
    serde_json::to_writer_pretty(&mut pending, &expected)
        .map_err(|error| failure(&marker, error))?;
    pending
        .as_file()
        .sync_all()
        .map_err(|error| failure(&marker, error))?;
    match pending.persist_noclobber(&marker) {
        Ok(_) => fs::File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|error| failure(directory, error)),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let stored: serde_json::Value =
                serde_json::from_slice(&fs::read(&marker).map_err(|err| failure(&marker, err))?)
                    .map_err(|err| failure(&marker, err))?;
            if stored != expected {
                return Err(failure(
                    &marker,
                    "concurrent writer selected a different consensus profile",
                ));
            }
            Ok(())
        }
        Err(error) => Err(failure(&marker, error)),
    }
}

