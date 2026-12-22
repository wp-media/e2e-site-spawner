//! Creating files and directories without leaving a half-made one behind.
//!
//! Every helper removes what it just created when a later step (write,
//! `chmod`) fails. If that removal fails too, the error is
//! [`crate::utils::sites::FileCreationError::Leftover`], naming the path and
//! the reason. The filesystem calls that may fail are closures, so tests can make each one
//! fail, also as root.

use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::utils::safe_dir::open_dir_nofollow;
use crate::utils::sites::FileCreationError;

/// Fills a file this process just created, removing it again on failure.
///
/// Works on the open handle, so a path swapped in between is never written to
/// or `chmod`ed, nor removed (see [`remove_own_file`]).
///
/// # Arguments
///
/// * `file` - Handle from a `create_new` open; never pass a file that existed
///   before.
/// * `path` - Its path, for the removal and the error messages.
/// * `content` - Full content.
/// * `mode` - Unix mode to set; `None` keeps the umask default.
///
/// # Errors
///
/// See [`finish_new_file`].
pub(crate) fn fill_new_file(
    file: &File,
    path: &str,
    content: &str,
    mode: Option<u32>,
) -> Result<(), FileCreationError> {
    let mut writer = file;
    finish_new_file(
        path,
        || writer.write_all(content.as_bytes()),
        || match mode {
            Some(mode) => file.set_permissions(Permissions::from_mode(mode)),
            None => Ok(()),
        },
        || remove_own_file(file, path),
    )
}

/// Removes `path` only if it is still the file behind `file` (same device and
/// inode), without following symlinks.
///
/// Anything else at `path` was put there by someone else (a site root is
/// writable by every local user) and is left alone. The check and the removal
/// are two calls, so this narrows that race but cannot close it.
///
/// # Arguments
///
/// * `file` - Handle of the file this process created.
/// * `path` - Where it was created.
///
/// # Errors
///
/// The `stat` or unlink error (`NotFound` if the path is gone).
fn remove_own_file(file: &File, path: &str) -> io::Result<()> {
    let own = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if (own.dev(), own.ino()) != (current.dev(), current.ino()) {
        return Ok(());
    }
    fs::remove_file(path)
}

/// Runs the steps of [`fill_new_file`]: `write`, then `set_mode`; `remove` if
/// one of them fails.
///
/// # Arguments
///
/// * `path` - The new file, for the error messages.
/// * `write` - Writes the content.
/// * `set_mode` - Sets the mode; not called if `write` failed.
/// * `remove` - Deletes the file; called only after a failure.
///
/// # Errors
///
/// [`FileCreationError::FileWriteFailed`] or
/// [`FileCreationError::PermissionSetFailed`], wrapped in
/// [`FileCreationError::Leftover`] if `remove` failed too.
fn finish_new_file(
    path: &str,
    write: impl FnOnce() -> io::Result<()>,
    set_mode: impl FnOnce() -> io::Result<()>,
    remove: impl FnOnce() -> io::Result<()>,
) -> Result<(), FileCreationError> {
    write()
        .map_err(|e| FileCreationError::FileWriteFailed(format!("Cannot write to '{path}': {e}")))
        .and_then(|()| set_mode().map_err(|e| mode_error(path, &e)))
        .map_err(|cause| undo_creation(cause, path, remove))
}

/// Creates the directory `path`, which must not exist, and its missing
/// parents.
///
/// `mkdir` on the last component both checks and creates it, so `Ok` means
/// this call created it: a caller may delete it later. Parents are shared
/// (e.g. `/etc/nginx/ssl`) and stay, even on failure.
///
/// # Arguments
///
/// * `path` - Directory to create.
/// * `mode` - Unix mode to set; `None` keeps the umask default.
///
/// # Errors
///
/// * [`FileCreationError::DirectoryCreationFailed`] - `path` exists (anything,
///   dangling symlinks included; it is left untouched) or cannot be created;
/// * [`FileCreationError::PermissionSetFailed`] - the mode could not be set;
///   the directory was removed again;
/// * [`FileCreationError::Leftover`] - and it could not be removed.
pub(crate) fn create_new_dir(path: &str, mode: Option<u32>) -> Result<(), FileCreationError> {
    create_new_dir_with(path, || match mode {
        Some(mode) => set_new_dir_mode(path, mode),
        None => Ok(()),
    })
}

/// Sets the mode of the directory just created at `path`, through a handle:
/// in a world-writable parent the path may be a planted symlink by now.
///
/// # Arguments
///
/// * `path` - The new directory.
/// * `mode` - Unix mode.
///
/// # Errors
///
/// The open (a symlink is refused) or `fchmod` error.
fn set_new_dir_mode(path: &str, mode: u32) -> io::Result<()> {
    open_dir_nofollow(Path::new(path))?.set_permissions(Permissions::from_mode(mode))
}

/// [`create_new_dir`] with an injectable `set_mode`.
///
/// # Arguments
///
/// * `path` - Directory to create.
/// * `set_mode` - Sets its mode; called only once this call created it.
///
/// # Errors
///
/// See [`create_new_dir`].
fn create_new_dir_with(
    path: &str,
    set_mode: impl FnOnce() -> io::Result<()>,
) -> Result<(), FileCreationError> {
    let cannot_create = |e: io::Error| {
        FileCreationError::DirectoryCreationFailed(format!("Cannot create directory '{path}': {e}"))
    };
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent).map_err(cannot_create)?;
    }
    fs::create_dir(path).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => {
            FileCreationError::DirectoryCreationFailed(format!("Directory already exists: {path}"))
        }
        _ => cannot_create(e),
    })?;
    // `remove_dir`, not `remove_dir_all`: whatever appeared inside is not ours.
    set_mode().map_err(|e| undo_creation(mode_error(path, &e), path, || fs::remove_dir(path)))
}

/// The error for a mode that could not be set on `path`.
///
/// # Arguments
///
/// * `path` - The new file or directory.
/// * `error` - The OS error.
fn mode_error(path: &str, error: &io::Error) -> FileCreationError {
    FileCreationError::PermissionSetFailed(format!("Cannot set permissions on '{path}': {error}"))
}

/// Removes a path this process just created and returns the error to report.
///
/// # Arguments
///
/// * `cause` - Why the creation failed.
/// * `path` - The path to remove.
/// * `remove` - Removes it.
///
/// # Returns
///
/// `cause` if nothing is left (also when `path` was already gone), else
/// [`FileCreationError::Leftover`] around it.
fn undo_creation(
    cause: FileCreationError,
    path: &str,
    remove: impl FnOnce() -> io::Result<()>,
) -> FileCreationError {
    match remove() {
        Ok(()) => cause,
        Err(e) if e.kind() == io::ErrorKind::NotFound => cause,
        Err(e) => FileCreationError::Leftover {
            cause: Box::new(cause),
            path: path.to_string(),
            reason: e.to_string(),
        },
    }
}

/// Runs `write` on a file opened for appending; if it fails, cuts the file
/// back to its original length (which needs no disk space), so no partial
/// block stays in it. A file someone else shortened meanwhile is not touched.
///
/// # Arguments
///
/// * `file` - Existing file, opened in append mode.
/// * `path` - Its path, for the error messages.
/// * `write` - Appends the content.
///
/// # Errors
///
/// [`FileCreationError::FileWriteFailed`]: the length could not be read
/// (nothing written) or `write` failed; the message says so if the original
/// content could not be restored either.
pub(crate) fn append_or_restore(
    file: &File,
    path: &str,
    write: impl FnOnce(&File) -> io::Result<()>,
) -> Result<(), FileCreationError> {
    let failed = |why: String| {
        FileCreationError::FileWriteFailed(format!("Cannot write to '{path}': {why}"))
    };
    let original_len = file.metadata().map_err(|e| failed(e.to_string()))?.len();
    let Err(cause) = write(file) else {
        return Ok(());
    };
    Err(match truncate_to(file, original_len) {
        Ok(()) => failed(cause.to_string()),
        Err(e) => failed(format!(
            "{cause}. The file may now end in an incomplete block: cutting it back failed: {e}"
        )),
    })
}

/// Shortens `file` to `len`; never extends it (`set_len` would pad a shorter
/// file with NUL bytes).
///
/// # Arguments
///
/// * `file` - Writable file.
/// * `len` - Longest length to keep.
///
/// # Errors
///
/// The `stat` or `ftruncate` error.
fn truncate_to(file: &File, len: u64) -> io::Result<()> {
    if file.metadata()?.len() <= len {
        return Ok(());
    }
    file.set_len(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// An injected OS error ("No space left on device").
    fn disk_full() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOSPC)
    }

    /// `name` inside `tmp`, as the `&str` paths the helpers take.
    fn path_in(tmp: &TempDir, name: &str) -> String {
        tmp.path().join(name).to_string_lossy().into_owned()
    }

    /// Permission bits of `path`.
    fn mode_of(path: &str) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// Asserts `error` is a [`FileCreationError::Leftover`] for `path` with a
    /// reason and returns its cause.
    fn leftover_cause(error: FileCreationError, expected_path: &str) -> FileCreationError {
        match error {
            FileCreationError::Leftover {
                cause,
                path,
                reason,
            } => {
                assert_eq!(path, expected_path);
                assert!(reason.contains("os error"), "{reason}");
                *cause
            }
            other => panic!("expected Leftover, got {other:?}"),
        }
    }

    #[test]
    fn fill_new_file_writes_content_and_exact_mode() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        let file = File::create_new(&path).unwrap();
        fill_new_file(&file, &path, "server {}", Some(0o604)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "server {}");
        assert_eq!(mode_of(&path), 0o604);
    }

    #[test]
    fn fill_new_file_without_mode_keeps_the_created_one() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a");
        let file = File::create_new(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        fill_new_file(&file, &path, "x", None).unwrap();
        assert_eq!(mode_of(&path), 0o640);
    }

    /// A read-only handle makes the kernel refuse the write (`EBADF`), for
    /// root too.
    #[test]
    fn fill_new_file_removes_the_file_when_the_write_really_fails() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        fs::write(&path, "").unwrap();
        let read_only = File::open(&path).unwrap();
        let error = fill_new_file(&read_only, &path, "server {}", Some(0o644)).unwrap_err();
        assert!(
            matches!(&error, FileCreationError::FileWriteFailed(m) if m.starts_with(&format!("Cannot write to '{path}': "))),
            "{error:?}"
        );
        assert!(!Path::new(&path).exists());
    }

    #[test]
    fn remove_own_file_removes_it() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a");
        let file = File::create_new(&path).unwrap();
        remove_own_file(&file, &path).unwrap();
        assert!(!Path::new(&path).exists());
        let gone = remove_own_file(&file, &path).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);
    }

    /// The path was swapped while our file was open: the foreign file stays,
    /// and the error does not claim it is ours to remove.
    #[test]
    fn fill_new_file_never_removes_a_file_put_in_its_place() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "wp-config.php");
        fs::write(&path, "").unwrap();
        let read_only = File::open(&path).unwrap();
        fs::rename(&path, path_in(&tmp, "moved")).unwrap();
        fs::write(&path, "foreign").unwrap();
        let error = fill_new_file(&read_only, &path, "x", None).unwrap_err();
        assert!(matches!(error, FileCreationError::FileWriteFailed(_)));
        assert_eq!(fs::read_to_string(&path).unwrap(), "foreign");
    }

    /// A symlink to our own moved file is not our file either.
    #[test]
    fn remove_own_file_does_not_follow_a_symlink() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a");
        let moved = path_in(&tmp, "moved");
        let file = File::create_new(&path).unwrap();
        fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        remove_own_file(&file, &path).unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        assert!(Path::new(&moved).exists());
    }

    #[test]
    fn finish_new_file_removes_a_partially_written_file() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        let error = finish_new_file(
            &path,
            || fs::write(&path, "server {").and(Err(disk_full())),
            || panic!("the mode must not be set after a failed write"),
            || fs::remove_file(&path),
        )
        .unwrap_err();
        assert!(matches!(error, FileCreationError::FileWriteFailed(_)));
        assert!(!Path::new(&path).exists());
    }

    #[test]
    fn finish_new_file_removes_the_file_when_chmod_fails() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        let error = finish_new_file(
            &path,
            || fs::write(&path, "server {}"),
            || Err(disk_full()),
            || fs::remove_file(&path),
        )
        .unwrap_err();
        assert!(matches!(error, FileCreationError::PermissionSetFailed(_)));
        assert!(!Path::new(&path).exists());
    }

    #[test]
    fn finish_new_file_never_removes_a_finished_file() {
        finish_new_file("/x", || Ok(()), || Ok(()), || panic!("must not remove")).unwrap();
    }

    #[test]
    fn finish_new_file_reports_a_file_it_cannot_remove() {
        let error =
            finish_new_file("/x", || Err(disk_full()), || Ok(()), || Err(disk_full())).unwrap_err();
        let cause = leftover_cause(error, "/x");
        assert!(matches!(cause, FileCreationError::FileWriteFailed(_)));
    }

    #[test]
    fn undo_creation_treats_an_already_missing_path_as_removed() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "gone");
        let cause = FileCreationError::FileWriteFailed("why".to_string());
        let error = undo_creation(cause, &path, || fs::remove_file(&path));
        assert!(matches!(error, FileCreationError::FileWriteFailed(m) if m == "why"));
    }

    #[test]
    fn create_new_dir_creates_parents_and_sets_the_leaf_mode_only() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a/b/leaf");
        create_new_dir(&path, Some(0o701)).unwrap();
        assert_eq!(mode_of(&path), 0o701);
        assert_ne!(mode_of(&path_in(&tmp, "a/b")), 0o701);
    }

    /// The new directory is swapped for a symlink before its mode is set: the
    /// target keeps its mode, and the undo (`rmdir`) leaves the link alone.
    #[test]
    fn create_new_dir_never_sets_the_mode_through_a_swapped_in_symlink() {
        let tmp = TempDir::new().unwrap();
        let (path, target) = (path_in(&tmp, "leaf"), path_in(&tmp, "target"));
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o755)).unwrap();
        let error = create_new_dir_with(&path, || {
            fs::remove_dir(&path)?;
            std::os::unix::fs::symlink(&target, &path)?;
            set_new_dir_mode(&path, 0o777)
        })
        .unwrap_err();
        let cause = leftover_cause(error, &path);
        assert!(matches!(cause, FileCreationError::PermissionSetFailed(_)));
        assert_eq!(mode_of(&target), 0o755);
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    /// Asserts [`create_new_dir`] refuses `path` with today's message.
    fn assert_already_exists(path: &str) {
        let error = create_new_dir(path, Some(0o777)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("Failed to create directory: Directory already exists: {path}")
        );
    }

    #[test]
    fn create_new_dir_refuses_and_keeps_an_existing_directory() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "leaf");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        fs::write(format!("{path}/keep"), "data").unwrap();
        assert_already_exists(&path);
        assert_already_exists(&format!("{path}/"));
        assert_eq!(mode_of(&path), 0o700);
        assert_eq!(fs::read_to_string(format!("{path}/keep")).unwrap(), "data");
    }

    #[test]
    fn create_new_dir_refuses_files_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let file = path_in(&tmp, "file");
        fs::write(&file, "data").unwrap();
        assert_already_exists(&file);
        let dangling = path_in(&tmp, "dangling");
        std::os::unix::fs::symlink(tmp.path().join("target"), &dangling).unwrap();
        assert_already_exists(&dangling);
        assert!(!tmp.path().join("target").exists());
    }

    #[test]
    fn create_new_dir_reports_an_unusable_parent() {
        let tmp = TempDir::new().unwrap();
        let file = path_in(&tmp, "file");
        fs::write(&file, "data").unwrap();
        let path = format!("{file}/leaf");
        let error = create_new_dir(&path, None).unwrap_err().to_string();
        assert!(
            error.contains(&format!("Cannot create directory '{path}': ")),
            "{error}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "data");
    }

    #[test]
    fn create_new_dir_removes_only_the_leaf_when_chmod_fails() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "parent/leaf");
        let error = create_new_dir_with(&path, || Err(disk_full())).unwrap_err();
        assert!(matches!(error, FileCreationError::PermissionSetFailed(_)));
        assert!(!Path::new(&path).exists());
        assert!(tmp.path().join("parent").is_dir());
    }

    /// Something else's file in the new directory makes the real `rmdir` fail.
    #[test]
    fn create_new_dir_keeps_foreign_content_and_reports_the_leftover() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "leaf");
        let foreign = format!("{path}/foreign");
        let error =
            create_new_dir_with(&path, || fs::write(&foreign, "data").and(Err(disk_full())))
                .unwrap_err();
        let cause = leftover_cause(error, &path);
        assert!(matches!(cause, FileCreationError::PermissionSetFailed(_)));
        assert_eq!(fs::read_to_string(&foreign).unwrap(), "data");
    }

    /// `path` opened for appending.
    fn open_append(path: &str) -> File {
        File::options().append(true).open(path).unwrap()
    }

    #[test]
    fn append_or_restore_keeps_a_complete_append() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        fs::write(&path, "http").unwrap();
        append_or_restore(&open_append(&path), &path, |mut f| f.write_all(b"+https")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "http+https");
    }

    #[test]
    fn append_or_restore_cuts_off_a_partial_append() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        fs::write(&path, "http").unwrap();
        let error = append_or_restore(&open_append(&path), &path, |mut f| {
            f.write_all(b"+ht").and(Err(disk_full()))
        })
        .unwrap_err()
        .to_string();
        assert_eq!(fs::read_to_string(&path).unwrap(), "http");
        assert_eq!(
            error,
            format!(
                "Failed to write file: Cannot write to '{path}': {}",
                disk_full()
            )
        );
    }

    #[test]
    fn append_or_restore_never_extends_a_file_shortened_meanwhile() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        fs::write(&path, "original").unwrap();
        append_or_restore(&open_append(&path), &path, |_| {
            fs::write(&path, "new").and(Err(disk_full()))
        })
        .unwrap_err();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
    }

    /// A read-only handle refuses the truncation; the partial block comes from
    /// a second handle.
    #[test]
    fn append_or_restore_says_when_the_file_may_be_incomplete() {
        let tmp = TempDir::new().unwrap();
        let path = path_in(&tmp, "a.conf");
        fs::write(&path, "http").unwrap();
        let read_only = File::open(&path).unwrap();
        let error = append_or_restore(&read_only, &path, |_| {
            open_append(&path).write_all(b"+ht").and(Err(disk_full()))
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("may now end in an incomplete block"),
            "{error}"
        );
    }
}
