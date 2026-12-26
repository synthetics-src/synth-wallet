//! Tests for cookie file creation security.

use std::fs;

use super::super::cookie;
use crate::server::cookie::Cookie;

#[test]
fn cookie_file_has_restrictive_permissions() {
    let _init_guard = zebra_test::init();

    let dir = tempfile::tempdir().unwrap();
    let cookie = Cookie::default();

    cookie::write_to_disk(&cookie, dir.path()).unwrap();

    let cookie_path = dir.path().join(".cookie");
    let metadata = fs::metadata(&cookie_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "cookie file should have mode 0600, got {mode:o}"
        );
    }

    assert!(metadata.len() > 0, "cookie file should not be empty");
}

#[cfg(unix)]
#[test]
fn cookie_write_rejects_symlink() {
    let _init_guard = zebra_test::init();

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("decoy");
    fs::write(&target, b"").unwrap();

    std::os::unix::fs::symlink(&target, dir.path().join(".cookie")).unwrap();

    let cookie = Cookie::default();
    let result = cookie::write_to_disk(&cookie, dir.path());
    assert!(result.is_err(), "should reject symlink at cookie path");
}


#[cfg(unix)]
#[test]
fn restart_replaces_an_existing_cookie_without_writing_its_old_inode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".cookie");
    fs::write(&path, b"old fixture credential").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let previous = dir.path().join("previous");
    fs::hard_link(&path, &previous).unwrap();

    let first = Cookie::default();
    cookie::write_to_disk(&first, dir.path()).unwrap();
    let value = fs::read_to_string(&path).unwrap();
    assert!(first.authenticate(value.strip_prefix("__cookie__:").unwrap().to_owned()));
    assert_ne!(fs::metadata(&path).unwrap().ino(), fs::metadata(&previous).unwrap().ino());
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::read(&previous).unwrap(), b"old fixture credential");

    let next = Cookie::default();
    cookie::write_to_disk(&next, dir.path()).unwrap();
    assert!(!next.authenticate(value.strip_prefix("__cookie__:").unwrap().to_owned()));
    cookie::remove_from_disk(dir.path()).unwrap();
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn refuses_a_shared_writable_or_linked_cookie_directory() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("rpc");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(cookie::write_to_disk(&Cookie::default(), &dir).is_err());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let link = parent.path().join("link");
    symlink(&dir, &link).unwrap();
    assert!(cookie::write_to_disk(&Cookie::default(), &link).is_err());
    assert!(!dir.join(".cookie").exists());
}
