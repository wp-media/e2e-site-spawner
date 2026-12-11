//! Ownership/permission rules for files root trusts (pure, over
//! [`FileFacts`](crate::utils::trust::FileFacts)).
//!
//! Shared by the setup config loader ([`crate::utils::setup_config`], D12),
//! the acme.sh fallback ([`crate::utils::acme_bin`]) and the WP-CLI phar
//! ([`crate::utils::wp_cli::check_phar`]): root must never read
//! or run something another user can rewrite, directly or by replacing an
//! entry in a writable parent directory.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Owner every trusted path must have (root).
pub const ROOT_UID: u32 = 0;

/// Group- and world-write permission bits.
const GROUP_WORLD_WRITE: u32 = 0o022;

/// File type as seen by `fstat`/`lstat` (symlinks are never followed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A regular file.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// Anything else (FIFO, socket, device).
    Other,
}

/// The metadata the trust rules look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    /// File type.
    pub kind: FileKind,
    /// Owner uid.
    pub uid: u32,
    /// Permission bits (`st_mode & 0o7777`).
    pub mode: u32,
}

impl FileFacts {
    /// Extracts the facts from `meta` (from `fstat` or `symlink_metadata`).
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        let file_type = meta.file_type();
        let kind = if file_type.is_symlink() {
            FileKind::Symlink
        } else if file_type.is_file() {
            FileKind::Regular
        } else if file_type.is_dir() {
            FileKind::Directory
        } else {
            FileKind::Other
        };
        Self {
            kind,
            uid: meta.uid(),
            mode: meta.mode() & 0o7777,
        }
    }
}

/// Rule for a trusted file (pure): a regular file owned by `owner_uid`, not
/// group/world-writable.
///
/// # Errors
/// The first broken rule, as a reason without the path.
pub fn check_regular_file(facts: &FileFacts, owner_uid: u32) -> Result<(), String> {
    if facts.kind != FileKind::Regular {
        return Err("is not a regular file".to_string());
    }
    check_owner_and_write(facts, owner_uid)
}

/// Rule for a trusted parent directory (pure). `facts` must come from
/// `symlink_metadata`, so a symlinked directory is refused.
///
/// # Errors
/// The first broken rule, as a reason without the path.
pub fn check_dir_trust(facts: &FileFacts, owner_uid: u32) -> Result<(), String> {
    if facts.kind != FileKind::Directory {
        return Err("is not a directory (symlinks are refused)".to_string());
    }
    check_owner_and_write(facts, owner_uid)
}

/// Shared rule: owned by `owner_uid`, not group/world-writable.
fn check_owner_and_write(facts: &FileFacts, owner_uid: u32) -> Result<(), String> {
    if facts.uid != owner_uid {
        return Err(format!(
            "must be owned by uid {owner_uid}, not uid {}",
            facts.uid
        ));
    }
    if facts.mode & GROUP_WORLD_WRITE != 0 {
        return Err(format!(
            "must not be group/world-writable (mode {:04o})",
            facts.mode
        ));
    }
    Ok(())
}

/// The parent directories checked for a trusted file: its directory and that
/// directory's parent (`/etc/e2sp`, `/etc` for
/// [`crate::constants::E2SP_CONFIG_PATH`]).
pub fn trusted_parents(path: &Path) -> Vec<PathBuf> {
    path.ancestors()
        .skip(1)
        .take(2)
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .collect()
}

/// A parent directory that fails [`check_dir_trust`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedDir {
    /// The directory.
    pub dir: PathBuf,
    /// Its `lstat` facts; `None` when it could not be inspected.
    pub facts: Option<FileFacts>,
    /// The broken rule (or the inspection error), without the path.
    pub reason: String,
}

/// First directory in `parents` that fails [`check_dir_trust`] (inspected
/// with `symlink_metadata`, so a symlinked directory fails).
///
/// # Arguments
///
/// * `parents` - Directories to check, in order (see [`trusted_parents`]).
/// * `owner_uid` - Required owner (root).
///
/// # Returns
///
/// The first failing directory, or `None` when all pass.
pub fn first_untrusted_parent(parents: &[PathBuf], owner_uid: u32) -> Option<UntrustedDir> {
    parents.iter().find_map(|dir| {
        let untrusted = |facts, reason| UntrustedDir {
            dir: dir.clone(),
            facts,
            reason,
        };
        match fs::symlink_metadata(dir) {
            Err(e) => Some(untrusted(None, format!("cannot be inspected ({e})"))),
            Ok(meta) => {
                let facts = FileFacts::from_metadata(&meta);
                check_dir_trust(&facts, owner_uid)
                    .err()
                    .map(|reason| untrusted(Some(facts), reason))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Facts for a `kind` owned by `uid` with `mode`.
    fn facts(kind: FileKind, uid: u32, mode: u32) -> FileFacts {
        FileFacts { kind, uid, mode }
    }

    #[test]
    fn regular_file_matrix() {
        use FileKind::*;
        let cases = [
            (facts(Regular, 0, 0o755), Ok(())),
            (facts(Regular, 0, 0o600), Ok(())),
            (
                facts(Regular, 0, 0o775),
                Err("must not be group/world-writable (mode 0775)"),
            ),
            (
                facts(Regular, 0, 0o757),
                Err("must not be group/world-writable (mode 0757)"),
            ),
            (
                facts(Regular, 7, 0o755),
                Err("must be owned by uid 0, not uid 7"),
            ),
            (facts(Directory, 0, 0o755), Err("is not a regular file")),
            (facts(Symlink, 0, 0o777), Err("is not a regular file")),
            (facts(Other, 0, 0o600), Err("is not a regular file")),
        ];
        for (f, expected) in cases {
            assert_eq!(
                check_regular_file(&f, 0),
                expected.map_err(str::to_string),
                "{f:?}"
            );
        }
    }

    #[test]
    fn dir_trust_matrix() {
        use FileKind::*;
        let cases = [
            (facts(Directory, 0, 0o755), true),
            (facts(Directory, 0, 0o700), true),
            (facts(Directory, 0, 0o775), false),
            (facts(Directory, 0, 0o757), false),
            (facts(Directory, 0, 0o1777), false),
            (facts(Directory, 1000, 0o755), false),
            (facts(Symlink, 0, 0o777), false),
            (facts(Regular, 0, 0o755), false),
        ];
        for (f, ok) in cases {
            assert_eq!(check_dir_trust(&f, 0).is_ok(), ok, "{f:?}");
        }
    }

    #[test]
    fn trusted_parents_are_the_two_enclosing_dirs() {
        assert_eq!(
            trusted_parents(Path::new(crate::constants::E2SP_CONFIG_PATH)),
            vec![PathBuf::from("/etc/e2sp"), PathBuf::from("/etc")]
        );
        assert_eq!(
            trusted_parents(Path::new("/c.toml")),
            vec![PathBuf::from("/")]
        );
        assert!(trusted_parents(Path::new("c.toml")).is_empty());
    }
}
