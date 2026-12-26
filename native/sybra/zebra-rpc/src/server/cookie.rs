//! Cookie-based authentication for the RPC server.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use color_eyre::Result;
use rand::Rng;
use subtle::ConstantTimeEq;

use std::{fs::File, io::Write, path::Path};


/// The name of the cookie file on the disk
const FILE: &str = ".cookie";

/// If the RPC authentication is enabled, all requests must contain this cookie.
#[derive(Clone, Debug)]
pub struct Cookie(String);

impl Cookie {
    /// Constant-time comparison to prevent timing side-channels.
    pub fn authenticate(&self, passwd: String) -> bool {
        if passwd.len() != self.0.len() {
            return false;
        }
        passwd.as_bytes().ct_eq(self.0.as_bytes()).into()
    }
}

impl Default for Cookie {
    fn default() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);

        Self(STANDARD.encode(bytes))
    }
}

/// Publish a complete fresh credential before allowing the RPC server to start.
#[cfg(unix)]
pub fn write_to_disk(cookie: &Cookie, dir: &Path) -> Result<()> {
    use nix::{
        errno::Errno,
        fcntl::{openat, renameat, AtFlags, OFlag},
        sys::stat::{fstatat, Mode, SFlag},
        unistd::{unlinkat, UnlinkatFlags},
    };
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let directory = open_cookie_dir(dir)?;
    match fstatat(&directory, FILE, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) if SFlag::from_bits_truncate(st.st_mode) == SFlag::S_IFREG => {}
        Err(Errno::ENOENT) => {}
        Ok(_) => color_eyre::eyre::bail!("RPC cookie must be a regular file"),
        Err(err) => return Err(err.into()),
    }

    // Use one verified directory descriptor throughout. Never reopen the previous
    // cookie for writing, even if the previous installation left it broadly readable.
    let pending = format!(".cookie-{:032x}", rand::random::<u128>());
    let fd = openat(
        &directory,
        pending.as_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )?;
    let mut file = File::from(fd);
    let result = (|| -> Result<()> {
        write!(file, "__cookie__:{}", cookie.0)?;
        file.sync_all()?;
        renameat(&directory, pending.as_str(), &directory, FILE)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(&directory, pending.as_str(), UnlinkatFlags::NoRemoveDir);
    }
    result?;
    directory.sync_all()?;
    tracing::info!("RPC auth cookie written to disk");
    Ok(())
}

#[cfg(unix)]
fn open_cookie_dir(dir: &Path) -> Result<File> {
    use nix::{fcntl::OFlag, unistd::Uid};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let directory = File::options()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY).bits())
        .open(dir)?;
    let meta = directory.metadata()?;
    if meta.uid() != Uid::effective().as_raw() || meta.mode() & 0o022 != 0 {
        color_eyre::eyre::bail!("RPC cookie directory must be owned by the service user and protected against writes by other users");
    }
    Ok(directory)
}

/// Write using the platform's inherited file ACL.
#[cfg(not(unix))]
pub fn write_to_disk(cookie: &Cookie, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(FILE);
    if path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        color_eyre::eyre::bail!("RPC cookie path must not be a symlink");
    }
    let pending = dir.join(format!(".cookie-{:032x}", rand::random::<u128>()));
    let mut file = File::create_new(&pending)?;
    let result = (|| -> Result<()> {
        write!(file, "__cookie__:{}", cookie.0)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&pending, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&pending);
    }
    result?;
    tracing::info!("RPC auth cookie written to disk");
    Ok(())
}

/// Removes the cookie from the given directory.
pub fn remove_from_disk(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    nix::unistd::unlinkat(open_cookie_dir(dir)?, FILE, nix::unistd::UnlinkatFlags::NoRemoveDir)?;
    #[cfg(not(unix))]
    std::fs::remove_file(dir.join(FILE))?;
    tracing::info!("RPC auth cookie removed from disk");
    Ok(())
}
