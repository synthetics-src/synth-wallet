use schemerz_rusqlite::RusqliteMigration;

use zcash_client_sqlite::wallet::init::WalletMigrationError;

mod initial_setup;

pub(in crate::components) fn all(
    network_label: String,
) -> impl Iterator<Item = Box<dyn RusqliteMigration<Error = WalletMigrationError>>> {
    [
        // initial_setup
        Box::new(initial_setup::Migration { network_label }) as _,
    ]
    .into_iter()
}
