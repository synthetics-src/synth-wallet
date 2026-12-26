//! Independent public-recipient enrollment. Only the enrollment command changes this record.
use std::{
    io::{self, Read},
    path::Path,
};

use super::{Encryptor, KeyStore, KeystoreError, canonicalize_recipients_file};
use crate::{
    error::{Error, ErrorKind},
    fs::{Publish, write_private_file},
};

#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RecipientEnrollment {
    version: u8,
    identity_sha256: String,
    recipients: Vec<String>,
}

pub(super) fn read_record(path: &Path) -> Result<Option<RecipientEnrollment>, Error> {
    let file = match zallet_paths::private_file(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(ErrorKind::Init
                .context("Wallet enrollment is inaccessible")
                .into());
        }
    };
    let record: RecipientEnrollment = serde_json::from_reader(file)
        .map_err(|_| ErrorKind::Init.context("Invalid wallet enrollment"))?;
    if record.version != 1
        || record.recipients.is_empty()
        || !record.recipients.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(ErrorKind::Init.context("Invalid wallet enrollment").into());
    }
    Ok(Some(record))
}

impl KeyStore {
    pub(super) fn derived_recipients(
        file: &age::IdentityFile<age::NoCallbacks>,
    ) -> Result<Vec<String>, Error> {
        let mut public = Vec::new();
        file.write_recipients_file(&mut public)
            .map_err(|_| ErrorKind::Init.context("Cannot derive public wallet recipients"))?;
        Self::parse_public(&public)
    }

    fn parse_public(bytes: &[u8]) -> Result<Vec<String>, Error> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ErrorKind::Init.context("Invalid public wallet recipients"))?;
        canonicalize_recipients_file(text).map_err(|_| {
            ErrorKind::Init
                .context("Invalid public wallet recipients")
                .into()
        })
    }

    pub(super) fn trusted_recipients(&self) -> Result<Vec<String>, Error> {
        let lock = self
            .enrollment
            .read()
            .map_err(|_| ErrorKind::Init.context("Enrollment unavailable"))?;
        let record = lock.as_ref().ok_or_else(|| ErrorKind::Init.context(
            "Run init-wallet-encryption with the original identity and any trusted additional recipients"))?;
        if record.identity_sha256 != self.identity_digest {
            return Err(ErrorKind::Init
                .context("Wallet identity changed. Explicit enrollment is required")
                .into());
        }
        Ok(record.recipients.clone())
    }

    pub(super) fn db_recipients(conn: &rusqlite::Connection) -> Result<Vec<String>, Error> {
        let mut stmt = conn.prepare("SELECT recipient FROM ext_zallet_keystore_age_recipients ORDER BY recipient COLLATE BINARY")
            .map_err(|e| ErrorKind::Generic.context(e))?;
        stmt.query_map([], |r| r.get(0))
            .and_then(|rows| rows.collect())
            .map_err(|e| ErrorKind::Generic.context(e).into())
    }

    // The command owns the datadir lock throughout selection and both durable writes.
    pub(crate) async fn enroll(
        &self,
        additional: Option<&Path>,
        rotate: bool,
    ) -> Result<(), Error> {
        let unlocked = self.decrypt_identity_file(age::cli_common::UiCallbacks)?;
        let mut selected = match &unlocked {
            Some(file) => Self::derived_recipients(file)?,
            None => self.local_recipients.clone().ok_or_else(|| {
                ErrorKind::Init.context("Cannot derive public recipients from the wallet identity")
            })?,
        };
        if let Some(path) = additional {
            let mut public = Vec::new();
            zallet_paths::private_file(path)
                .and_then(|mut f| f.read_to_end(&mut public))
                .map_err(|_| {
                    ErrorKind::Init.context("Cannot read trusted additional recipients")
                })?;
            selected.extend(Self::parse_public(&public)?);
        }
        selected.sort();
        selected.dedup();
        if selected.is_empty() {
            return Err(ErrorKind::Init
                .context(KeystoreError::EmptyRecipients)
                .into());
        }
        Encryptor::parse_recipient_strings(selected.clone())?;
        let record = RecipientEnrollment {
            version: 1,
            identity_sha256: self.identity_digest.clone(),
            recipients: selected,
        };
        let prior = read_record(&self.enrollment_path)?;
        if !rotate && prior.as_ref().is_some_and(|old| *old != record) {
            return Err(ErrorKind::Init
                .context("Changing the enrollment requires explicit rotation")
                .into());
        }
        let unlocked = unlocked
            .map(|file| {
                file.with_callbacks(age::cli_common::UiCallbacks)
                    .into_identities()
            })
            .transpose()
            .map_err(|_| ErrorKind::Init.context("Cannot use wallet identities"))?;
        let local = self.identities.read().await;
        let keys = unlocked.as_deref().unwrap_or(&local);
        self.with_db_mut(|conn, _| {
            let tx = conn
                .transaction()
                .map_err(|e| ErrorKind::Generic.context(e))?;
            let existing = Self::db_recipients(&tx)?;
            if existing != record.recipients && !existing.is_empty() && !rotate {
                return Err(ErrorKind::Init
                    .context("Database recipients differ from the independent selection")
                    .into());
            }
            if rotate {
                verify_history(&tx, keys)?;
            }
            if existing != record.recipients {
                tx.execute("DELETE FROM ext_zallet_keystore_age_recipients", [])
                    .map_err(|e| ErrorKind::Generic.context(e))?;
                let now = ::time::OffsetDateTime::now_utc();
                for recipient in &record.recipients {
                    tx.execute(
                        "INSERT INTO ext_zallet_keystore_age_recipients VALUES (?1, ?2)",
                        rusqlite::params![recipient, now],
                    )
                    .map_err(|e| ErrorKind::Generic.context(e))?;
                }
            }
            tx.commit().map_err(|e| ErrorKind::Generic.context(e))?;
            Ok(())
        })
        .await?;
        if prior.as_ref() != Some(&record) {
            let mode = if prior.is_some() {
                Publish::Replacing {
                    temp_suffix: ".enrolling",
                }
            } else {
                Publish::NoClobberStrict
            };
            let bytes = serde_json::to_vec(&record).map_err(|e| ErrorKind::Generic.context(e))?;
            write_private_file(&self.enrollment_path, mode, &bytes).map_err(|_| {
                ErrorKind::Init.context("Could not publish enrollment. Repeat trusted enrollment.")
            })?;
        }
        zallet_paths::private_file(&self.enrollment_path)
            .and_then(|f| f.sync_all())
            .and_then(|()| std::fs::File::open(self.enrollment_path.parent().expect("datadir")))
            .and_then(|d| d.sync_all())
            .map_err(|e| ErrorKind::Init.context(e))?;
        *self
            .enrollment
            .write()
            .map_err(|_| ErrorKind::Init.context("Enrollment unavailable"))? = Some(record);
        Ok(())
    }
}

fn verify_history(
    conn: &rusqlite::Connection,
    keys: &[Box<dyn age::Identity + Send + Sync>],
) -> Result<(), Error> {
    let sql = "SELECT encrypted_mnemonic FROM ext_zallet_keystore_mnemonics
        UNION ALL SELECT encrypted_legacy_seed FROM ext_zallet_keystore_legacy_seeds
        UNION ALL SELECT encrypted_sapling_extsk FROM ext_zallet_keystore_standalone_sapling_keys
        UNION ALL SELECT encrypted_transparent_privkey FROM ext_zallet_keystore_standalone_transparent_keys";
    let mut query = conn
        .prepare(sql)
        .map_err(|e| ErrorKind::Generic.context(e))?;
    let mut rows = query.query([]).map_err(|e| ErrorKind::Generic.context(e))?;
    while let Some(row) = rows.next().map_err(|e| ErrorKind::Generic.context(e))? {
        let bytes: Vec<u8> = row.get(0).map_err(|e| ErrorKind::Generic.context(e))?;
        let mut reader = age::Decryptor::new(bytes.as_slice())
            .and_then(|d| d.decrypt(keys.iter().map(|key| key.as_ref() as _)))
            .map_err(|_| {
                ErrorKind::Init.context("An existing secret needs a retained wallet identity")
            })?;
        io::copy(&mut reader, &mut io::sink()).map_err(|_| {
            ErrorKind::Init.context("Cannot verify existing encrypted key material")
        })?;
    }
    Ok(())
}
