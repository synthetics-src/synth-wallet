use std::borrow::Cow;

use documented::Documented;
use jsonrpsee::core::RpcResult;
use schemars::JsonSchema;
use serde::Serialize;
use zcash_protocol::consensus::{Network as UpstreamNetwork, NetworkType, Parameters};

use crate::network::Network;

use super::{REGTEST_ONLY_METHODS, openrpc::METHODS};

/// Response to a `help` RPC request.
pub(crate) type Response = RpcResult<ResultType>;

/// The help response.
#[derive(Clone, Debug, Serialize, Documented, JsonSchema)]
#[serde(transparent)]
pub(crate) struct ResultType(String);

pub(super) const PARAM_COMMAND_DESC: &str = "The command to get help on.";

pub(super) fn unit_legend(network: &Network) -> &'static str {
    match network {
        Network::DevelopmentTest(_) => {
            "Synth private testnet (valueless). 1 SYNTH = 100,000,000 SYNs."
        }
        Network::RegisteredKallima { work_profile, .. } if network.has_two_value_pools() => {
            if work_profile.starts_with("synth-rx-v1/KallimaTestnet:4b4c5431:") {
                "Kallima Testnet. Active pools: transparent and ironwood. 1 SYNTH = 100,000,000 SYNs."
            } else {
                "Kallima private testnet (valueless). Active pools: transparent and ironwood. 1 SYNTH = 100,000,000 SYNs."
            }
        }
        Network::RegisteredKallima { work_profile, .. }
            if work_profile.starts_with("synth-rx-v1/KallimaTestnet:4b4c5431:") =>
        {
            "Kallima Testnet. 1 SYNTH = 100,000,000 SYNs."
        }
        Network::RegisteredKallima { .. } => {
            "Kallima private testnet (valueless). 1 SYNTH = 100,000,000 SYNs."
        }
        Network::Consensus(UpstreamNetwork::MainNetwork) => {
            "Zcash mainnet. 1 ZEC = 100,000,000 zatoshis."
        }
        Network::Consensus(UpstreamNetwork::TestNetwork) => {
            "Zcash testnet. One whole test coin equals 100,000,000 zatoshis."
        }
        Network::RegTest(_) => "Zcash regtest. One whole test coin equals 100,000,000 zatoshis.",
    }
}

// Only human-authored method prose passes through this function. Schema names,
// address strings, monetary values and error messages never do.
pub(super) fn denominated(prose: &'static str, network: &Network) -> Cow<'static, str> {
    if prose.contains("whole coins") || prose.contains("base units") {
        let (coin, unit) = match network {
            Network::DevelopmentTest(_)

            | Network::RegisteredKallima { .. } => ("SYNTH", "SYNs"),
            Network::Consensus(UpstreamNetwork::MainNetwork) => ("ZEC", "zatoshis"),
            Network::Consensus(UpstreamNetwork::TestNetwork) | Network::RegTest(_) => {
                ("whole coins", "zatoshis")
            }
        };
        Cow::Owned(
            prose
                .replace("whole coins", coin)
                .replace("base units", unit),
        )
    } else {
        Cow::Borrowed(prose)
    }
}

pub(super) fn method_description(
    network: &Network,
    method: &str,
    previous: &'static str,
) -> Cow<'static, str> {
    if network.has_two_value_pools() {
        match method {
            "z_getaddressforaccount" => {
                return Cow::Borrowed(
                    "Generate a Kallima unified payment address. Supported receiver types are ironwood and p2pkh. The default includes both.",
                );
            }
            "z_listunifiedreceivers" => {
                return Cow::Borrowed(
                    "List the usable transparent and Ironwood receivers in a Kallima unified payment address.",
                );
            }
            "z_sendfromaccount" => {
                return Cow::Borrowed(
                    "Send from a Kallima account using ironwood, any_transparent, or specific transparent addresses as the fund source.",
                );
            }
            "z_importkey" | "z_importviewingkey" | "z_exportkey" => {
                return Cow::Borrowed(
                    "This legacy Sapling key method is unavailable on a two-pool Kallima wallet.",
                );
            }
            "z_getnotescount" => {
                return Cow::Borrowed("Return the number of Ironwood notes held by the wallet.");
            }
            _ => {}
        }
    }
    denominated(previous, network)
}

pub(crate) fn call(network: &Network, command: Option<&str>) -> Response {
    Ok(ResultType(render(
        network.network_type(),
        command,
        Some(network),
    )))
}

#[cfg(any(test, feature = "rpc-cli"))]
pub(crate) fn text(network: NetworkType, command: Option<&str>) -> String {
    render(network, command, None)
}

fn render(network: NetworkType, command: Option<&str>, bound: Option<&Network>) -> String {
    // Regtest-only commands return a "method not found" error on other networks, so
    // hide them from help there as well.
    let available =
        |command: &str| network == NetworkType::Regtest || !REGTEST_ONLY_METHODS.contains(&command);

    if let Some(command) = command {
        match METHODS.get(command).filter(|_| available(command)) {
            None => format!("help: unknown command: {command}\n"),
            Some(method) => match bound {
                Some(network) => format!(
                    "{command}\n\n{}\n\n{}",
                    unit_legend(network),
                    method_description(network, command, method.description)
                ),
                None => format!("{command}\n\n{}", method.description),
            },
        }
    } else {
        let mut commands = METHODS
            .entries()
            .filter(|(command, _)| available(command))
            .collect::<Vec<_>>();
        commands.sort_by_cached_key(|(command, _)| command.to_string());

        let mut ret = String::new();
        for (command, _) in commands {
            ret.push_str(command);
            ret.push('\n');
        }
        ret
    }
}

#[cfg(test)]
mod tests {
    use zcash_protocol::consensus::NetworkType;

    use super::{REGTEST_ONLY_METHODS, call, text};
    use crate::network::Network;
    use zcash_protocol::consensus::Network as Upstream;


    #[test]
    fn method_help_distinguishes_synth_from_upstream_and_unbound_help() {
        let synth = Network::development_testnet(&Upstream::TestNetwork);
        let public = Network::Consensus(Upstream::TestNetwork);
        let command = Some("z_listunspent");
        let private_help = call(&synth, command).unwrap().0;
        let public_help = call(&public, command).unwrap().0;
        let unbound = text(NetworkType::Test, command);
        assert!(private_help.contains("Synth private testnet (valueless)"));
        assert!(private_help.contains("in SYNTH"));
        assert!(private_help.contains("in SYNs"));
        assert!(public_help.contains("Zcash testnet"));
        assert!(public_help.contains("in whole coins"));
        assert!(!public_help.contains("ZEC"));
        let regtest = Network::from_type(NetworkType::Regtest, &[]);
        let regtest_help = call(&regtest, command).unwrap().0;
        assert!(regtest_help.contains("Zcash regtest"));
        assert!(regtest_help.contains("in whole coins"));
        assert!(regtest_help.contains("in zatoshis"));
        assert!(!regtest_help.contains("ZEC"));
        let main_help = call(&Network::Consensus(Upstream::MainNetwork), command)
            .unwrap()
            .0;
        assert!(main_help.contains("Zcash mainnet"));
        assert!(main_help.contains("in ZEC"));
        assert!(public_help.contains("in zatoshis"));
        assert!(unbound.contains("in whole coins"));
        assert!(unbound.contains("in base units"));
        assert!(!unbound.contains("SYNTH"));
        assert_eq!(call(&synth, None).unwrap().0, text(NetworkType::Test, None));
        assert_eq!(
            call(&synth, Some("missing")).unwrap().0,
            text(NetworkType::Test, Some("missing"))
        );
    }

    #[test]
    fn regtest_only_methods_are_hidden_on_other_networks() {
        for method in REGTEST_ONLY_METHODS {
            for network in [NetworkType::Main, NetworkType::Test] {
                assert!(!text(network, None).lines().any(|line| line == *method));
                assert_eq!(
                    text(network, Some(method)),
                    format!("help: unknown command: {method}\n"),
                );
            }

            assert!(
                text(NetworkType::Regtest, None)
                    .lines()
                    .any(|line| line == *method)
            );
            assert!(!text(NetworkType::Regtest, Some(method)).starts_with("help:"));
        }
    }
}
