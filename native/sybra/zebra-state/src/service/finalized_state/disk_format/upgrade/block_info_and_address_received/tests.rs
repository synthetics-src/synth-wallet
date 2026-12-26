use super::*;
use crate::{
    constants::{state_database_format_version_in_code, STATE_DATABASE_KIND},
    service::finalized_state::{FinalizedState, RawBytes, ZebraDb, STATE_COLUMN_FAMILIES_IN_CODE},
    CheckpointVerifiedBlock, Config, IntoDisk,
};
use zebra_chain::{parameters::Network, serialization::ZcashDeserializeInto};

#[test]
fn address_index_v27_backfill_restores_old_prefixes_once() {
    let _guard = zebra_test::init();
    let cache = tempfile::tempdir().unwrap();
    let network = Network::Mainnet;
    let config = Config {
        cache_dir: cache.path().to_owned(),
        ..Default::default()
    };
    let open = || {
        ZebraDb::new(
            &config,
            STATE_DATABASE_KIND,
            &state_database_format_version_in_code(),
            &network,
            true,
            STATE_COLUMN_FAMILIES_IN_CODE
                .iter()
                .map(ToString::to_string),
            false,
        )
        .unwrap()
    };
    let mut state = FinalizedState {
        db: open(),
        debug_stop_at_height: None,
    };
    state.db.mark_finished_format_upgrades();
    let mut recipients = HashSet::new();
    for wire in [
        zebra_test::vectors::BLOCK_MAINNET_GENESIS_BYTES.as_slice(),
        zebra_test::vectors::BLOCK_MAINNET_1_BYTES.as_slice(),
        zebra_test::vectors::BLOCK_MAINNET_2_BYTES.as_slice(),
    ] {
        let block = wire.zcash_deserialize_into::<Arc<Block>>().unwrap();
        if block.coinbase_height().unwrap() != Height::MIN {
            recipients.extend(
                block
                    .transactions
                    .iter()
                    .flat_map(|tx| tx.outputs())
                    .filter_map(|output| output.address(&network)),
            );
        }
        state
            .commit_finalized_direct(
                CheckpointVerifiedBlock::from(block).into(),
                None,
                "historical address upgrade fixture",
            )
            .unwrap();
    }
    assert!(!recipients.is_empty());
    let db = &state.db;
    let rows: Vec<_> = recipients
        .into_iter()
        .map(|addr| (addr, db.address_balance_location(&addr).unwrap().unwrap()))
        .collect();
    let mut legacy = DiskWriteBatch::new();
    for (address, row) in &rows {
        legacy.zs_insert(
            db.address_balance_cf(),
            *address,
            RawBytes::new_raw_bytes(row.as_bytes()[..16].to_vec()),
        );
    }
    for height in 0..=2 {
        let _ = db
            .block_info_cf()
            .with_batch_for_writing(&mut legacy)
            .zs_delete(&Height(height));
    }
    db.write_batch(legacy).unwrap();
    for (address, row) in &rows {
        let old = db.address_balance_location(address).unwrap().unwrap();
        assert_eq!(
            (old.balance(), old.address_location(), old.received()),
            (row.balance(), row.address_location(), 0)
        );
    }
    let (_sender, cancel) = crossbeam_channel::bounded(1);
    for _ in 0..2 {
        Upgrade.run(Height(2), db, &cancel).unwrap();
        Upgrade.validate(db, &cancel).unwrap().unwrap();
        for (address, row) in &rows {
            assert_eq!(
                db.address_balance_location(address)
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                row.as_bytes()
            );
        }
    }
    drop(state);
    let reopened = open();
    for (address, row) in &rows {
        assert_eq!(
            reopened
                .address_balance_location(address)
                .unwrap()
                .unwrap()
                .as_bytes(),
            row.as_bytes()
        );
    }
}
