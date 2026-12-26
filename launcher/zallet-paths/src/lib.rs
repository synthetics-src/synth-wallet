//! File and directory checks shared by the wallet binaries.
use std::fs::{self, File};
use std::io;
use std::path::Path;

fn unsafe_path() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "unsafe wallet filesystem path")
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 { return true; }
    }
    meta.file_type().is_symlink()
}

/// Validate each ancestor before visiting a child. In a root-owned sticky
/// temporary directory, another user cannot replace our already-owned child.
pub fn check_directory(path: &Path, private: bool, allow_missing: bool) -> io::Result<()> {
    let full = std::path::absolute(path)?;
    if full.components().any(|part| part == std::path::Component::ParentDir) {
        return Err(unsafe_path());
    }
    let components: Vec<_> = full.ancestors().collect();
    for dir in components.into_iter().rev() {
        let meta = match fs::symlink_metadata(dir) {
            Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        if is_link(&meta) || !meta.is_dir() { return Err(unsafe_path()); }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = rustix::process::geteuid().as_raw();
            let leaf = dir == full;
            let mode = meta.mode();
            let sticky = !leaf && meta.uid() == 0 && mode & 0o1000 != 0;
            if (meta.uid() != uid && meta.uid() != 0)
                || (mode & 0o022 != 0 && !sticky)
                || (leaf && private && (meta.uid() != uid || mode & 0o077 != 0))
            {
                return Err(unsafe_path());
            }
        }
    }
    Ok(())
}

/// Apply the directory policy to a file's parent.
pub fn check_parent(path: &Path, private: bool, allow_missing: bool) -> io::Result<()> {
    let full = std::path::absolute(path)?;
    check_directory(full.parent().ok_or_else(unsafe_path)?, private, allow_missing)
}

/// Open an existing regular file, checking its directory and its handle before use.
pub fn checked_file(path: &Path, write: bool) -> io::Result<File> {
    check_parent(path, false, false)?;
    // Check before opening special files,
    // then verify the opened descriptor before reading or modifying contents.
    let prior = fs::symlink_metadata(path)?;
    if is_link(&prior) || !prior.is_file() { return Err(unsafe_path()); }
    let mut options = fs::OpenOptions::new();
    options.read(!write).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() { return Err(unsafe_path()); }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = rustix::process::geteuid().as_raw();
        if prior.dev() != meta.dev() || prior.ino() != meta.ino()
            || meta.nlink() != 1 || meta.mode() & 0o022 != 0
            || (meta.uid() != owner && (write || meta.uid() != 0))
        {
            return Err(unsafe_path());
        }
    }
    Ok(file)
}

/// Read a configuration file only after validating the parent and the opened file.
pub fn read_config(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let mut result = String::new();
    checked_file(path, false)?.read_to_string(&mut result)?;
    Ok(result)
}

/// Effective operating-system user expected on a local wallet socket.
#[cfg(unix)]
pub fn owner_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Open a single-link private wallet file without following links. Only the owner
/// of the enclosing private directory can change its entries.
pub fn private_file(path: &Path) -> io::Result<File> {
    check_parent(path, true, false)?;
    let file = checked_file(path, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if meta.uid() != owner_uid() || meta.mode() & 0o077 != 0 {
            return Err(unsafe_path());
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        drop(file);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private wallet file ownership cannot be verified on this platform",
        ))
    }
}
