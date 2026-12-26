use std::fmt;
use std::path::Path;

use abscissa_core::tracing::info;
use rusqlite::{OptionalExtension, named_params};
use schemerz_rusqlite::RusqliteMigration;
use semver::Version;
use tokio::fs;

use zcash_client_sqlite::wallet::init::{WalletMigrationError, WalletMigrator};

use crate::{
    config::ZalletConfig,
    error::{Error, ErrorKind},
    fl,
};

#[cfg(zallet_build = "wallet")]
use super::keystore;

mod connection;
pub(crate) use connection::{DbConnection, WalletRng};

mod ext;

#[cfg(test)]
mod tests;

pub(crate) type DbHandle = deadpool::managed::Object<connection::WalletManager>;

// Old databases are accepted only if the last recorded Zallet version is at
// least the oldest release whose wallet database this binary accepts.
//
// Bumped to 0.1.0-alpha.4 because the Zaino chain indexer then embedded in Zallet
// made a backwards-incompatible change to its database format
// (zingolabs/zaino#914), pulled in by that release. Wallet databases last
// touched by 0.1.0-alpha.3 or earlier must be recreated from scratch. See
// zcash/zallet#394.
const MIN_COMPATIBLE_ZALLET_VERSION: &str = "0.1.0-alpha.4";

/// Returns the full list of migrations defined in Zallet, to be applied alongside the
/// migrations internal to `zcash_client_sqlite`.
fn all_external_migrations(
    network_label: String,
) -> Vec<Box<dyn RusqliteMigration<Error = WalletMigrationError>>> {
    let migrations = ext::migrations::all(network_label);

    #[cfg(zallet_build = "wallet")]
    let migrations = migrations.chain(keystore::db::migrations::all());

    migrations.collect()
}

#[derive(Clone)]
pub(crate) struct Database {
    pools: connection::WalletPools,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Database").finish_non_exhaustive()
    }
}

/// Validate the selected SQLite path and every standard recovery sidecar before SQLite
/// touches them. The private parent is the lifetime boundary against other local users.
#[cfg(unix)]
fn private_sqlite_file(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    // A separate open/close of a live SQLite file can release SQLite's POSIX locks.
    // Inspect the directory entry under the verified private parent, without opening it.
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file()
        || meta.uid() != zallet_paths::owner_uid()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
    {
        return Err(std::io::Error::other(
            "Wallet SQLite file requires private ownership",
        ));
    }
    Ok(Some((meta.dev(), meta.ino())))
}

#[cfg(unix)]
pub(crate) fn check_storage(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    zallet_paths::check_parent(path, true, false)?;
    let main = private_sqlite_file(path)?;
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        if private_sqlite_file(Path::new(&name))?.is_some() && main.is_none() {
            return Err(std::io::Error::other("Orphaned wallet SQLite sidecar"));
        }
    }
    Ok(main)
}

#[cfg(not(unix))]
pub(crate) fn check_storage(_path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Native private wallet storage requires verified filesystem ownership",
    ))
}

impl Database {
    pub(crate) async fn check_existing(config: &ZalletConfig) -> Result<bool, Error> {
        let path = config.wallet_db_path();
        check_storage(&path).map_err(|e| ErrorKind::Init.context(e))?;
        reject_legacy_profile_marker(&path)?;
        // A zero-length file is not yet a SQLite database (SQLite initializes it
        // on first write), so treat it like a missing one.
        let db_exists = match fs::metadata(&path).await {
            Ok(meta) => meta.len() > 0,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(ErrorKind::Init.context(e).into()),
        };

        // Reject a mismatched database before a writable connection or migrations.
        if db_exists {
            let reader = rusqlite::Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|error| ErrorKind::Init.context(error))?;
            verify_existing_database(&reader, config, &path)?;
        }

        Ok(db_exists)
    }

    pub(crate) async fn open(config: &ZalletConfig) -> Result<Self, Error> {
        let path = config.wallet_db_path();
        let db_exists = Self::check_existing(config).await?;
        let network_label = config.consensus.wallet_network_label()?;

        if !db_exists {
            match crate::fs::create_private_file(&path) {
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(ErrorKind::Init.context(e).into()),
            }
        }
        check_storage(&path).map_err(|e| ErrorKind::Init.context(e))?;
        let pools = connection::pools(&path, config.consensus.network())?;
        let database = Self { pools };

        let handle = database.handle().await?;

        if db_exists {
            // Verify that the database matches the configured network type and was
            // last opened by a compatible alpha before we make any changes (including
            // migrations, some of which make use of the network params), to avoid
            // leaving the database in an inconsistent state. We can assume the network
            // metadata table is present, as it's added by the initial migrations.
            handle.with_raw(|conn, _| verify_existing_database(conn, config, &path))?;

            info!("Applying latest database migrations");
        } else {
            info!("Creating empty database");
        }

        // Initialize the database before we go any further.
        handle.with_mut(|mut db_data| {
            match WalletMigrator::new()
                .with_external_migrations(all_external_migrations(network_label.clone()))
                .init_or_migrate(&mut db_data)
            {
                Ok(()) => Ok(()),
                // TODO: KeyStore depends on Database, but we haven't finished
                // initializing both yet. We might need to write logic to either
                // defer initialization until later, or expose enough of the
                // keystore read logic to let us parse the keystore database here
                // before the KeyStore component is initialized.
                //       https://github.com/zcash/zallet/issues/18
                // TODO: Support multi-seed or seed-absent migrations.
                //       https://github.com/zcash/librustzcash/issues/1284
                Err(schemerz::MigratorError::Migration {
                    error: WalletMigrationError::SeedRequired,
                    ..
                }) => Err(ErrorKind::Init.context("TODO: Support seed-required migrations")),
                Err(e) => Err(ErrorKind::Init.context(e)),
            }?;

            Ok::<(), Error>(())
        })?;

        if !db_exists {
            // The creating migration records this value in its own transaction.
            // Check the actual database, including if another initializer won.
            handle.with_raw(|conn, _| verify_network_label(conn, &network_label, &path))?;
        }

        let now = ::time::OffsetDateTime::now_utc();

        // Record that we migrated the database using this Zallet version. We don't have
        // an easy way to detect whether any migrations actually ran, so we check whether
        // the most recent entry matches the current version tuple, and only record an
        // entry if it doesn't.
        handle.with_raw_mut(|conn, _| {
            #[allow(clippy::const_is_empty)]
            let (git_revision, clean) = (!crate::build::COMMIT_HASH.is_empty())
                .then_some((crate::build::COMMIT_HASH, crate::build::GIT_CLEAN))
                .unzip();

            match conn
                .query_row(
                    "SELECT version, git_revision, clean
                    FROM ext_zallet_db_version_metadata
                    ORDER BY rowid DESC
                    LIMIT 1",
                    [],
                    |row| {
                        Ok(
                            row.get::<_, String>("version")? == crate::build::PKG_VERSION
                                && row.get::<_, Option<String>>("git_revision")?.as_deref()
                                    == git_revision
                                && row.get::<_, Option<bool>>("clean")? == clean,
                        )
                    },
                )
                .optional()
                .map_err(|e| ErrorKind::Init.context(e))?
            {
                Some(true) => (),
                None | Some(false) => {
                    conn.execute(
                        "INSERT INTO ext_zallet_db_version_metadata
                        VALUES (:version, :git_revision, :clean, :migrated)",
                        named_params! {
                            ":version": crate::build::PKG_VERSION,
                            ":git_revision": git_revision,
                            ":clean": clean,
                            ":migrated": now,
                        },
                    )
                    .map_err(|e| ErrorKind::Init.context(e))?;
                }
            }

            Ok::<(), Error>(())
        })?;

        Ok(database)
    }

    pub(crate) async fn handle(&self) -> Result<DbHandle, Error> {
        self.pools.data
            .get()
            .await
            .map_err(|e| ErrorKind::Generic.context(e).into())
    }

    #[cfg(zallet_build = "wallet")]
    pub(crate) async fn keystore_handle(&self) -> Result<DbHandle, Error> {
        self.pools.keystore
            .get()
            .await
            .map_err(|e| ErrorKind::Generic.context(e).into())
    }
}

fn verify_existing_database(
    conn: &rusqlite::Connection,
    config: &ZalletConfig,
    db_path: &Path,
) -> Result<(), Error> {
    verify_alpha_db_compatibility(conn)?;
    verify_network_label(conn, &config.consensus.wallet_network_label()?, db_path)?;
    if config.consensus.network().has_two_value_pools() {
        // Old schema versions may lack receipt tables. Refuse nonempty retired
        // histories before a writable open or migration, including spent notes.
        for table in ["sapling_received_notes", "orchard_received_notes"] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name=?1 COLLATE NOCASE)",
                    [table],
                    |row| row.get(0),
                )
                .map_err(|error| ErrorKind::Init.context(error))?;
            if exists
                && conn
                    .query_row(
                        &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                        [],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(|error| ErrorKind::Init.context(error))?
            {
                return Err(ErrorKind::Init
                    .context("Kallima wallet backup contains receipts from an inactive value pool")
                    .into());
            }
        }
    }
    #[cfg(all(zallet_build = "wallet", feature = "native-age-recipients"))]
    keystore::check_stored_recipients(conn)?;
    Ok(())
}

/// An earlier experimental wallet used an external identity. Interpreting its
/// testnet-encoded database without that historical software loses its binding.
pub(crate) fn reject_legacy_profile_marker(database: &Path) -> Result<(), Error> {
    let mut marker = database.as_os_str().to_os_string();
    marker.push(".development-network");
    match std::fs::symlink_metadata(marker) {
        Ok(_) => Err(ErrorKind::Init.context("this wallet has a legacy development-network marker; use its original profile and binary").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ErrorKind::Init.context(e).into()),
    }
}

pub(crate) fn verify_network_label(
    conn: &rusqlite::Connection,
    expected: &str,
    db_path: &Path,
) -> Result<(), Error> {
    let wallet_network_type = conn
        .query_row(
            "SELECT CASE WHEN count(*) = 1 THEN min(network_type) END FROM ext_zallet_db_wallet_metadata",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|e| ErrorKind::Init.context(e))?;

    if wallet_network_type == expected {
        Ok(())
    } else {
        Err(ErrorKind::Init
            .context(fl!(
                "err-init-config-db-mismatch",
                db_path = db_path.display().to_string(),
                db_network_type = wallet_network_type,
                config_network_type = expected.to_owned(),
            ))
            .into())
    }
}

fn verify_alpha_db_compatibility(conn: &rusqlite::Connection) -> Result<(), Error> {
    let latest_version = latest_recorded_zallet_version(conn)?;
    let latest_version = Version::parse(&latest_version)
        .map_err(|e| invalid_zallet_version_error(&latest_version, e))?;
    let minimum_version = Version::parse(MIN_COMPATIBLE_ZALLET_VERSION)
        .expect("minimum compatible Zallet version is valid SemVer");

    if latest_version >= minimum_version {
        Ok(())
    } else {
        Err(incompatible_alpha_database_error())
    }
}

fn latest_recorded_zallet_version(conn: &rusqlite::Connection) -> Result<String, Error> {
    conn.query_row(
        "SELECT version
         FROM ext_zallet_db_version_metadata
         ORDER BY rowid DESC
         LIMIT 1",
        [],
        |row| row.get("version"),
    )
    .optional()
    .map_err(|_| incompatible_alpha_database_error())?
    .ok_or_else(incompatible_alpha_database_error)
}

fn incompatible_alpha_database_error() -> Error {
    ErrorKind::Init
        .context(fl!("err-init-db-incompatible-alpha"))
        .into()
}

fn invalid_zallet_version_error(version: &str, err: semver::Error) -> Error {
    ErrorKind::Init
        .context(fl!(
            "err-init-db-invalid-zallet-version",
            version = version,
            err = err.to_string(),
        ))
        .into()
}
