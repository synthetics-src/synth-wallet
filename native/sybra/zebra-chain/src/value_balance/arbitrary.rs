use crate::{amount::*, value_balance::*};
use proptest::prelude::*;

impl Arbitrary for ValueBalance<NegativeAllowed> {
    type Parameters = ();

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        (
            any::<Amount<NegativeAllowed>>(),
            any::<Amount<NegativeAllowed>>(),
            any::<Amount<NegativeAllowed>>(),
            any::<Amount<NegativeAllowed>>(),
            any::<Amount<NegativeAllowed>>(),
            any::<Amount<NegativeAllowed>>(),
            any::<Amount<NegativeAllowed>>(),
        )
            .prop_map(
                |(transparent, sprout, sapling, orchard, deferred, ironwood, nsm)| Self {
                    transparent,
                    sprout,
                    sapling,
                    orchard,
                    deferred,
                    ironwood,
                    nsm,
                },
            )
            .boxed()
    }

    type Strategy = BoxedStrategy<Self>;
}

impl Arbitrary for ValueBalance<NonNegative> {
    type Parameters = ();

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        (
            any::<Amount<NonNegative>>(),
            any::<Amount<NonNegative>>(),
            any::<Amount<NonNegative>>(),
            any::<Amount<NonNegative>>(),
            any::<Amount<NonNegative>>(),
            any::<Amount<NonNegative>>(),
            any::<Amount<NonNegative>>(),
        )
            .prop_map(
                |(transparent, sprout, sapling, orchard, deferred, ironwood, nsm)| Self {
                    transparent,
                    sprout,
                    sapling,
                    orchard,
                    deferred,
                    ironwood,
                    nsm,
                },
            )
            .boxed()
    }

    type Strategy = BoxedStrategy<Self>;
}

/// Fully resolved disposable Kallima configuration for ledger tests.
pub fn kallima_ledger_test_network(
    r: &crate::parameters::kallima_registration::Registration,
) -> crate::parameters::Network {
    use crate::{block::Height, parameters::testnet, work::randomx::Rules};
    testnet::Parameters::build()
        .with_network_name(r.name)
        .unwrap()
        .with_network_magic(r.magic)
        .unwrap()
        .with_genesis_hash(r.genesis_hash())
        .unwrap()
        .with_activation_heights(testnet::ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            nu5: Some(1),
            nu6: Some(1),
            nu6_1: Some(1),
            nu6_2: Some(1),
            nu6_3: Some(1),
            ..Default::default()
        })
        .unwrap()
        .with_slow_start_interval(Height(0))
        .with_halving_interval(r.pre_blossom_halving_interval())
        .unwrap()
        .clear_funding_streams()
        .with_lockbox_disbursements(Vec::new())
        .clear_checkpoints()
        .unwrap()
        .with_target_difficulty_limit(r.target_limit().expect("test network has a bound target"))
        .unwrap()
        .with_temporary_orchard_disabling_soft_fork_height(Height::MAX)
        .with_randomx_rules(Rules::for_kallima(r))
        .unwrap()
        .to_network()
        .unwrap()
}
