//! Whether a path needs a given directory, however symlinks lead to it. Reads
//! the disk, never opens or changes anything.
//!
//! Not `realpath` of both: the question is what breaks when one name in a
//! directory is removed. That name may itself be a symlink (e2sp removes only the
//! link then), so whoever uses its target directly loses nothing, and whoever
//! comes through it does, though both have the same real path.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Symlinks followed for one path; Linux gives up after as many (`ELOOP`).
const MAX_LINKS: usize = 40;

/// `dir` with the symlinks above it resolved, but not `dir` itself: the place
/// where its name is. As written if that cannot be resolved.
///
/// # Arguments
///
/// * `dir` - An absolute path.
pub fn entry_of(dir: &Path) -> PathBuf {
    let place = dir
        .parent()
        .and_then(|parent| fs::canonicalize(parent).ok());
    match (place, dir.file_name()) {
        (Some(place), Some(name)) => place.join(name),
        _ => dir.to_path_buf(),
    }
}

/// Whether the system passes `entry` when it looks up `path`: `path` is `entry`
/// or something in it, directly or through symlinks. Names that do not exist
/// (yet), or cannot be read, are taken as they are written.
///
/// # Arguments
///
/// * `path` - An absolute path, `..` allowed.
/// * `entry` - From [`entry_of`].
pub fn passes(path: &Path, entry: &Path) -> bool {
    let mut at = PathBuf::from("/");
    let mut links = 0;
    // The names still to look up, the next one last.
    let mut rest = names_reversed(path);
    while let Some(name) = rest.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        at.push(&name);
        if at == entry {
            return true;
        }
        if links < MAX_LINKS
            && let Ok(target) = fs::read_link(&at)
        {
            links += 1;
            at.pop();
            if target.is_absolute() {
                at = PathBuf::from("/");
            }
            rest.extend(names_reversed(&target));
        }
    }
    false
}

/// The names in `path`, last first; `..` counts as one, `/` and `.` do not.
fn names_reversed(path: &Path) -> Vec<OsString> {
    let name = |component| match component {
        Component::Normal(name) => Some(name.to_os_string()),
        Component::ParentDir => Some(OsStr::new("..").to_os_string()),
        Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
    };
    let mut names: Vec<OsString> = path.components().filter_map(name).collect();
    names.reverse();
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    /// `<tmp>/ssl/a` with a certificate, without symlinks above it.
    fn tree() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(root.join("ssl/a")).unwrap();
        fs::write(root.join("ssl/a/cert"), "").unwrap();
        (tmp, root)
    }

    #[test]
    fn a_path_without_symlinks_passes_what_it_names() {
        let (_tmp, root) = tree();
        let entry = entry_of(&root.join("ssl/a"));
        assert_eq!(entry, root.join("ssl/a"));
        for used in [
            "ssl/a",
            "ssl/a/",
            "ssl/./a//cert",
            "ssl/a/new/file",
            "none/../ssl/a/cert",
            // The system looks `a` up here as well.
            "ssl/a/../b",
        ] {
            assert!(passes(&root.join(used), &entry), "{used}");
        }
        for other in ["ssl", "ssl/b/cert", "ssl/ab", "ssl/a.old/cert", "a/cert"] {
            assert!(!passes(&root.join(other), &entry), "{other}");
        }
        assert!(!passes(Path::new("/"), &entry));
    }

    #[test]
    fn symlinks_are_followed_wherever_they_are() {
        let (_tmp, root) = tree();
        symlink(root.join("ssl"), root.join("certs")).unwrap();
        symlink("ssl/../certs", root.join("chain")).unwrap();
        symlink("a", root.join("ssl/b")).unwrap();
        fs::create_dir(root.join("live")).unwrap();
        symlink("../ssl/a/cert", root.join("live/cert")).unwrap();
        let entry = root.join("ssl/a");
        for used in [
            "certs/a/cert",
            "certs/a/not-yet",
            "chain/a/cert",
            "ssl/b/cert",
            "ssl/b",
            "live/cert",
            // `..` after a symlink goes up from its target.
            "ssl/b/../a/cert",
        ] {
            assert!(passes(&root.join(used), &entry), "{used}");
        }
        for other in ["certs/c/cert", "chain", "live/none", "certs"] {
            assert!(!passes(&root.join(other), &entry), "{other}");
        }
    }

    /// The directory is named through a symlink, its user is not.
    #[test]
    fn symlinks_above_the_directory_are_resolved() {
        let (_tmp, root) = tree();
        symlink(root.join("ssl"), root.join("certs")).unwrap();
        let entry = entry_of(&root.join("certs/a"));
        assert_eq!(entry, root.join("ssl/a"));
        assert!(passes(&root.join("ssl/a/cert"), &entry));
        // Also one that does not exist, but not without its parent.
        assert_eq!(entry_of(&root.join("certs/x")), root.join("ssl/x"));
        let lost = root.join("none/x");
        assert_eq!(entry_of(&lost), lost);
        assert_eq!(entry_of(Path::new("/")), Path::new("/"));
    }

    /// Only the link would be removed: its target is nobody's loss.
    #[test]
    fn a_directory_that_is_a_symlink_is_used_only_through_it() {
        let (_tmp, root) = tree();
        symlink("a", root.join("ssl/link")).unwrap();
        symlink("ssl", root.join("certs")).unwrap();
        let entry = entry_of(&root.join("ssl/link"));
        assert_eq!(entry, root.join("ssl/link"));
        assert!(passes(&root.join("certs/link/cert"), &entry));
        assert!(!passes(&root.join("ssl/a/cert"), &entry));
    }

    #[test]
    fn a_loop_of_symlinks_ends() {
        let (_tmp, root) = tree();
        symlink("y", root.join("x")).unwrap();
        symlink("x", root.join("y")).unwrap();
        assert!(!passes(&root.join("x/cert"), &root.join("ssl/a")));
        assert!(passes(&root.join("x/cert"), &root.join("y")));
    }

    /// As many as Linux follows.
    #[test]
    fn a_long_chain_of_symlinks_is_followed() {
        let (_tmp, root) = tree();
        symlink("ssl", root.join("1")).unwrap();
        for n in 2..=MAX_LINKS {
            symlink((n - 1).to_string(), root.join(n.to_string())).unwrap();
        }
        let path = root.join(format!("{MAX_LINKS}/a/cert"));
        assert!(path.exists(), "Linux follows it");
        assert!(passes(&path, &root.join("ssl/a")));
    }
}
