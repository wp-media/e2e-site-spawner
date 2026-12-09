//! Atomic filesystem moves shared by the SSL and site-config code.
//!
//! [`crate::utils::fs_atomic::rename_noreplace`] never overwrites its target,
//! so a concurrent creation of the target cannot be clobbered between a
//! check and the rename.

use std::fs;
use std::io;
use std::path::Path;

/// Renames `from` to `to`, failing (with nothing changed) if `to` exists.
///
/// Uses `renameat2(RENAME_NOREPLACE)`, which is atomic. Where the filesystem
/// or kernel does not support it (`EINVAL`/`ENOSYS`), and on targets without
/// `renameat2`, it falls back to [`link_then_unlink`].
///
/// # Arguments
///
/// * `from` - Existing path
/// * `to` - New path, which must not exist
///
/// # Returns
///
/// * `Ok(())` - Only `to` exists now
/// * `Err(io::Error)` - The rename failed; `from` is untouched and `to` is
///   whatever it was before
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use nix::errno::Errno;
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};

    match renameat2(AT_FDCWD, from, AT_FDCWD, to, RenameFlags::RENAME_NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::EINVAL | Errno::ENOSYS) => link_then_unlink(from, to),
        Err(errno) => Err(io::Error::from(errno)),
    }
}

/// [`rename_noreplace`] for targets without `renameat2`.
///
/// # Arguments
///
/// * `from` - Existing path
/// * `to` - New path, which must not exist
///
/// # Returns
///
/// See [`link_then_unlink`].
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    link_then_unlink(from, to)
}

/// Non-atomic no-overwrite rename: hard-links `to` (fails if it exists), then
/// unlinks `from`. If the unlink fails, the new link is removed again, so the
/// two names are never left pointing to one inode.
///
/// # Arguments
///
/// * `from` - Existing path
/// * `to` - New path, which must not exist
///
/// # Returns
///
/// * `Ok(())` - Only `to` exists now
/// * `Err(io::Error)` - The link or unlink failed (the latter after undoing
///   the link, best effort)
fn link_then_unlink(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)?;
    if let Err(e) = fs::remove_file(from) {
        // Best effort: the unlink error is the one worth reporting.
        let _ = fs::remove_file(to);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_rename_noreplace_moves_file() {
        let temp_dir = TempDir::new().unwrap();
        let (from, to) = (temp_dir.path().join("a"), temp_dir.path().join("b"));
        fs::write(&from, "data").unwrap();

        rename_noreplace(&from, &to).unwrap();
        assert!(!from.exists());
        assert_eq!(fs::read_to_string(&to).unwrap(), "data");
    }

    #[test]
    fn test_rename_noreplace_refuses_existing_target() {
        let temp_dir = TempDir::new().unwrap();
        let (from, to) = (temp_dir.path().join("a"), temp_dir.path().join("b"));
        fs::write(&from, "new").unwrap();
        fs::write(&to, "old").unwrap();

        let err = rename_noreplace(&from, &to).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&from).unwrap(), "new");
        assert_eq!(fs::read_to_string(&to).unwrap(), "old");
    }

    #[test]
    fn test_link_then_unlink_moves_and_refuses_existing_target() {
        let temp_dir = TempDir::new().unwrap();
        let (from, to) = (temp_dir.path().join("a"), temp_dir.path().join("b"));
        fs::write(&from, "data").unwrap();

        link_then_unlink(&from, &to).unwrap();
        assert!(!from.exists());
        assert_eq!(fs::read_to_string(&to).unwrap(), "data");

        fs::write(&from, "new").unwrap();
        assert!(link_then_unlink(&from, &to).is_err());
        assert_eq!(fs::read_to_string(&from).unwrap(), "new");
        assert_eq!(fs::read_to_string(&to).unwrap(), "data");
    }

    #[test]
    fn test_link_then_unlink_undoes_link_when_unlink_fails() {
        use std::os::unix::fs::PermissionsExt;
        // A read-only source dir makes the unlink fail; the link target lives
        // in another (writable) dir. Root ignores permissions: skip there.
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let temp_dir = TempDir::new().unwrap();
        let src_dir = temp_dir.path().join("src");
        fs::create_dir(&src_dir).unwrap();
        let from = src_dir.join("a");
        let to = temp_dir.path().join("b");
        fs::write(&from, "data").unwrap();
        fs::set_permissions(&src_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let result = link_then_unlink(&from, &to);
        fs::set_permissions(&src_dir, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(from.exists());
        assert!(!to.exists(), "the new link must be undone");
    }
}
