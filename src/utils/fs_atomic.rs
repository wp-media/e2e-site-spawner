//! Atomic filesystem changes shared by the SSL and site-config code.
//!
//! [`crate::utils::fs_atomic::rename_noreplace`] never overwrites its target,
//! so a concurrent creation of the target cannot be clobbered between a
//! check and the rename. [`crate::utils::fs_atomic::replace_contents`] gives a
//! file new contents, of which readers see all or nothing.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::Path;

/// Gives `target` the contents `content` through the new file `temp`, which gets
/// the mode and owner in `like`, is flushed, then renamed over `target`.
///
/// # Arguments
///
/// * `target` - The file to replace. A symlink would be replaced by a file: the
///   caller must refuse it.
/// * `temp` - Path in the same directory, which must not exist.
/// * `content` - The new contents.
/// * `like` - Metadata of `target`.
///
/// # Errors
///
/// The first step that failed; `target` is unchanged and `temp` is gone again.
pub fn replace_contents(
    target: &Path,
    temp: &Path,
    content: &[u8],
    like: &fs::Metadata,
) -> io::Result<()> {
    let file = create_closed(temp)?;
    let replaced = fill(&file, content, like).and_then(|()| fs::rename(temp, target));
    if replaced.is_err() {
        // Best effort: the first error is the one worth reporting.
        let _ = fs::remove_file(temp);
    }
    replaced
}

/// Creates the file `path`, which must not exist, closed to others: it may get
/// secrets before it has the owner and mode of the file it replaces.
fn create_closed(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Writes `content` to the new `file`, copies owner and mode of `like`, flushes.
fn fill(mut file: &fs::File, content: &[u8], like: &fs::Metadata) -> io::Result<()> {
    file.write_all(content)?;
    // chown first: it may clear setuid/setgid bits, which the mode then restores.
    fchown(file, Some(like.uid()), Some(like.gid()))?;
    file.set_permissions(fs::Permissions::from_mode(like.mode() & 0o7777))?;
    // Without it, a power failure after the rename could leave an empty file. No
    // test can tell: until then readers see the new contents either way.
    file.sync_all()
}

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
    use crate::test_support::root_test_lock;
    use std::os::unix::fs::chown;
    use tempfile::TempDir;

    /// Contents, owner and mode; no temporary file stays.
    #[test]
    fn test_replace_contents_keeps_owner_and_mode() {
        let temp_dir = TempDir::new().unwrap();
        let (target, temp) = (temp_dir.path().join("a"), temp_dir.path().join("t"));
        for mode in [0o600, 0o644, 0o4711] {
            fs::write(&target, "old and longer").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
            let before = fs::metadata(&target).unwrap();

            replace_contents(&target, &temp, b"\xffnew", &before).unwrap();

            let after = fs::metadata(&target).unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"\xffnew");
            assert_eq!(after.mode() & 0o7777, mode);
            assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
            assert_ne!(after.ino(), before.ino(), "changed in place");
            assert!(!temp.exists());
        }
    }

    /// The file of another user stays theirs. Root only: nobody else may give a
    /// file away.
    #[test]
    #[ignore]
    fn test_replace_contents_keeps_a_foreign_owner_as_root() {
        let _root = root_test_lock();
        let temp_dir = TempDir::new().unwrap();
        let (target, temp) = (temp_dir.path().join("a"), temp_dir.path().join("t"));
        // Setuid and setgid bits as well, which a chown after the chmod would clear.
        for mode in [0o600, 0o6755] {
            fs::write(&target, "old").unwrap();
            chown(&target, Some(4321), Some(1234)).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
            let before = fs::metadata(&target).unwrap();

            replace_contents(&target, &temp, b"new", &before).unwrap();

            let after = fs::metadata(&target).unwrap();
            assert_eq!((after.uid(), after.gid()), (4321, 1234));
            assert_eq!(after.mode() & 0o7777, mode);
        }
    }

    /// The same without root: who cannot keep the owner must not replace the file.
    #[test]
    fn test_replace_contents_fails_if_the_owner_cannot_be_kept() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let temp_dir = TempDir::new().unwrap();
        let (target, temp) = (temp_dir.path().join("a"), temp_dir.path().join("t"));
        fs::write(&target, "old").unwrap();
        let of_root = fs::metadata("/").unwrap();
        let error = replace_contents(&target, &temp, b"new", &of_root).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        assert!(!temp.exists());
    }

    /// Needs a umask that is not stricter, as everywhere.
    #[test]
    fn test_create_closed_makes_a_private_new_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("t");
        let mode = create_closed(&path).unwrap().metadata().unwrap().mode();
        assert_eq!(mode & 0o7777, 0o600);
        let error = create_closed(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn test_replace_contents_failure_changes_nothing() {
        let temp_dir = TempDir::new().unwrap();
        let (target, temp) = (temp_dir.path().join("a"), temp_dir.path().join("t"));
        fs::write(&target, "old").unwrap();
        let like = fs::metadata(&target).unwrap();

        // The rename fails: a file cannot replace a directory.
        let directory = temp_dir.path().join("d");
        fs::create_dir(&directory).unwrap();
        replace_contents(&directory, &temp, b"new", &like).unwrap_err();
        assert!(directory.is_dir() && !temp.exists());

        // Somebody else's file at the temporary path is not touched.
        fs::write(&temp, "other").unwrap();
        let error = replace_contents(&target, &temp, b"new", &like).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&temp).unwrap(), "other");
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
    }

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
