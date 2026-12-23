//! The directory for ACME HTTP-01 tokens outside the sites
//! ([`crate::constants::ACME_CHALLENGE_ROOT`]).
//!
//! acme.sh writes there as root and by path, so nobody else may be able to
//! replace anything on the way: every level from `/` on must be a real
//! directory of root's that only root can write to. What is not is refused,
//! never repaired: somebody may have put things there meanwhile. nginx reads
//! the tokens, so every level must also let its workers pass.
//!
//! All sites share the directory; it is never removed. e2sp creates the levels
//! below the webroot too, as acme.sh would do it with cron's umask, and would
//! remove them with every token in them.

use std::io;
use std::path::Path;

use crate::utils::safe_dir::SafeDir;
use crate::utils::trust::ROOT_UID;

/// Levels that the system has.
const SYSTEM_LEVELS: [&str; 2] = ["var", "lib"];

/// Levels that e2sp creates below them. Together they are the challenge
/// directory of [`crate::constants::ACME_CHALLENGE_ROOT`] (tested).
const OWN_LEVELS: [&str; 4] = ["e2sp", "acme", ".well-known", "acme-challenge"];

/// Opens the directory for the tokens, creating what is missing of it (`0755`).
/// Changes nothing that exists.
///
/// # Returns
///
/// `<ACME_CHALLENGE_ROOT>/.well-known/acme-challenge`, e.g. for
/// [`crate::utils::challenge_probe::check_challenge_served`].
///
/// # Errors
///
/// A level is a symlink or no directory, belongs to somebody else, is writable
/// for others or closed to nginx, or cannot be opened or created. The error
/// names it. Nothing is created below a refused level.
pub fn ensure_challenge_dir() -> io::Result<SafeDir> {
    ensure_below(Path::new("/"), ROOT_UID)
}

/// [`ensure_challenge_dir`] with an injectable start and owner.
///
/// # Arguments
///
/// * `base` - The directory that takes the place of `/`.
/// * `trusted_uid` - Who must own every level, `base` included.
fn ensure_below(base: &Path, trusted_uid: u32) -> io::Result<SafeDir> {
    let mut dir = usable(SafeDir::start(base, trusted_uid)?)?;
    for name in SYSTEM_LEVELS {
        dir = usable(dir.subdir(name)?)?;
    }
    for name in OWN_LEVELS {
        dir = usable(dir.subdir_or_create(name)?)?;
    }
    Ok(dir)
}

/// `dir`, if only root can change it and nginx can pass it.
///
/// # Errors
///
/// See [`SafeDir::require_trusted`] and [`SafeDir::require_passable`].
fn usable(dir: SafeDir) -> io::Result<SafeDir> {
    dir.require_trusted()?;
    dir.require_passable()?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::ACME_CHALLENGE_ROOT;
    use crate::test_support::{WithoutChallengeDir, e2e_image_or_skip, root_test_lock};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::process::Command;
    use tempfile::TempDir;

    /// The uid running the tests.
    fn own_uid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    /// Sets the mode of `path`.
    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    /// Every level below `base`, the outermost first.
    fn levels(base: &Path) -> Vec<PathBuf> {
        let names = SYSTEM_LEVELS.iter().chain(&OWN_LEVELS);
        names
            .scan(base.to_path_buf(), |path, name| {
                path.push(name);
                Some(path.clone())
            })
            .collect()
    }

    /// A directory in the place of `/`, with the system's levels.
    fn system() -> TempDir {
        let base = TempDir::new().unwrap();
        set_mode(base.path(), 0o755);
        for level in &levels(base.path())[..SYSTEM_LEVELS.len()] {
            fs::create_dir(level).unwrap();
            set_mode(level, 0o755);
        }
        base
    }

    /// [`system`] with everything that e2sp adds.
    fn complete() -> TempDir {
        let base = system();
        ensure_below(base.path(), own_uid()).unwrap();
        base
    }

    /// The refusal of what is below `base`.
    fn refusal(base: &Path, trusted_uid: u32) -> String {
        let error = ensure_below(base, trusted_uid).unwrap_err();
        error.to_string()
    }

    /// Everything about `path` that a change would show, the time of the last
    /// change of its metadata (`ctime`) included.
    fn state(path: &Path) -> (u64, u32, u32, u32, [i64; 4]) {
        let meta = fs::symlink_metadata(path).unwrap();
        let times = [
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ];
        (meta.ino(), meta.mode(), meta.uid(), meta.gid(), times)
    }

    #[test]
    fn the_levels_are_the_challenge_directory_of_the_webroot() {
        let last = levels(Path::new("/")).pop().unwrap();
        let expected = Path::new(ACME_CHALLENGE_ROOT).join(".well-known/acme-challenge");
        assert_eq!(last, expected);
    }

    #[test]
    fn missing_levels_are_created_and_a_second_run_changes_nothing() {
        let base = complete();
        let levels = levels(base.path());
        for level in &levels {
            assert_eq!(state(level).1 & 0o7777, 0o755, "{level:?}");
        }
        fs::write(levels.last().unwrap().join("token"), "of a running acme.sh").unwrap();
        let states = || levels.iter().map(|l| state(l)).collect::<Vec<_>>();
        let before = states();
        ensure_below(base.path(), own_uid()).unwrap();
        assert_eq!(states(), before);
    }

    #[test]
    fn a_missing_system_directory_is_an_error_and_not_created() {
        let base = system();
        let lib = base.path().join("var/lib");
        fs::remove_dir(&lib).unwrap();
        let error = ensure_below(base.path(), own_uid()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("/var/lib'"), "{error}");
        assert!(!lib.exists());
    }

    /// Also a link of root's own to a perfect directory.
    #[test]
    fn a_symlink_is_refused_at_every_level() {
        for index in 0..levels(Path::new("/")).len() {
            let base = complete();
            let level = &levels(base.path())[index];
            let moved = base.path().join("moved");
            fs::rename(level, &moved).unwrap();
            symlink(&moved, level).unwrap();
            let expected = format!(
                "'{}' is a symbolic link; refusing to follow it",
                level.display()
            );
            assert_eq!(refusal(base.path(), own_uid()), expected);

            // A dangling one is not taken for a missing level either.
            fs::remove_dir_all(&moved).unwrap();
            assert_eq!(refusal(base.path(), own_uid()), expected);
            assert!(!moved.exists());
        }
    }

    #[test]
    fn something_else_than_a_directory_is_refused_at_every_level() {
        for index in 0..levels(Path::new("/")).len() {
            let base = complete();
            let level = &levels(base.path())[index];
            fs::remove_dir_all(level).unwrap();
            fs::write(level, "file").unwrap();
            let error = refusal(base.path(), own_uid());
            assert!(error.starts_with(&format!("'{}': ", level.display())));
            assert_eq!(fs::read_to_string(level).unwrap(), "file");
        }
    }

    /// The start is checked first, so no level below it is looked at or created.
    /// Another owner of a single level needs root: see the root test.
    #[test]
    fn a_foreign_owner_is_refused_and_nothing_created() {
        let base = system();
        let error = refusal(base.path(), own_uid() + 1);
        let rule = format!("must be owned by uid {}", own_uid() + 1);
        let expected = format!("'{}' {rule}, not uid {}", base.path().display(), own_uid());
        assert_eq!(error, expected);
        assert!(!base.path().join("var/lib/e2sp").exists());
    }

    /// What e2sp would have to create below it is not created.
    #[test]
    fn a_writable_level_is_refused_not_repaired_at_every_level() {
        for index in 0..=levels(Path::new("/")).len() {
            for mode in [0o775, 0o757, 0o1777] {
                let base = complete();
                let mut all = levels(base.path());
                all.insert(0, base.path().to_path_buf());
                if let Some(below) = all.get(index + 1) {
                    fs::remove_dir_all(below).unwrap();
                }
                set_mode(&all[index], mode);
                let error = refusal(base.path(), own_uid());
                let level = all[index].display();
                let expected =
                    format!("'{level}' must not be group/world-writable (mode {mode:04o})");
                assert_eq!(error, expected);
                assert_eq!(state(&all[index]).1 & 0o7777, mode);
                assert_eq!(fs::read_dir(&all[index]).unwrap().count(), 0);
            }
        }
    }

    /// A member of the group is not helped by the bit for others, so both count.
    #[test]
    fn a_level_closed_to_nginx_is_refused_with_the_command_that_opens_it() {
        for index in 0..=levels(Path::new("/")).len() {
            for mode in [0o700, 0o744, 0o750, 0o705] {
                let base = complete();
                let mut all = levels(base.path());
                all.insert(0, base.path().to_path_buf());
                set_mode(&all[index], mode);
                let error = refusal(base.path(), own_uid());
                let (named, command) = error.split_once("; to open it, run: ").unwrap();
                let level = all[index].display();
                let expected = format!("'{level}' is closed to the web server (mode {mode:04o})");
                assert_eq!(named, expected);

                let status = Command::new("sh").args(["-c", command]).status().unwrap();
                assert!(status.success(), "{command}");
                ensure_below(base.path(), own_uid()).unwrap();
            }
        }
        // Listing is not needed.
        let base = complete();
        set_mode(levels(base.path()).last().unwrap(), 0o711);
        ensure_below(base.path(), own_uid()).unwrap();
    }

    /// Base directory for [`umask_helper`].
    const BASE_ENV: &str = "E2SP_TEST_CHALLENGE_BASE";

    /// Not a test by itself: the process that the next test starts.
    #[test]
    fn umask_helper() {
        if let Some(base) = std::env::var_os(BASE_ENV) {
            ensure_below(Path::new(&base), own_uid()).unwrap();
        }
    }

    /// A lax umask must not make e2sp refuse what it has just created.
    #[test]
    fn the_umask_does_not_matter() {
        for umask in ["000", "002", "077"] {
            let base = system();
            let helper = "utils::challenge_dir::tests::umask_helper";
            let status = Command::new("sh")
                .args(["-c", r#"umask "$1"; exec "$2" --exact "$3""#, "sh", umask])
                .arg(std::env::current_exe().unwrap())
                .arg(helper)
                .env(BASE_ENV, base.path())
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "umask {umask}");
            for level in levels(base.path()) {
                assert_eq!(state(&level).1 & 0o7777, 0o755, "umask {umask}: {level:?}");
            }
        }
    }

    /// The real place: created for root, idempotent, and every level of e2sp's is
    /// refused if somebody else owns it, although root could go on.
    #[test]
    #[ignore] // Requires root; replaces /var/lib/e2sp
    fn test_challenge_dir_is_created_once_and_foreign_levels_are_refused_as_root() {
        let _root = root_test_lock();
        let name = "test_challenge_dir_is_created_once_and_foreign_levels_are_refused_as_root";
        if !e2e_image_or_skip(name, "replaces /var/lib/e2sp") {
            return;
        }
        let _dir = WithoutChallengeDir::new();
        ensure_challenge_dir().unwrap();
        let levels = levels(Path::new("/"));
        let own = &levels[SYSTEM_LEVELS.len()..];
        let states = || own.iter().map(|l| state(l)).collect::<Vec<_>>();
        let before = states();
        for (_, mode, uid, gid, _) in &before {
            assert_eq!((mode & 0o7777, *uid, *gid), (0o755, 0, 0));
        }
        ensure_challenge_dir().unwrap();
        assert_eq!(states(), before);

        for level in own {
            std::os::unix::fs::chown(level, Some(33), None).unwrap();
            let error = ensure_challenge_dir().unwrap_err().to_string();
            let expected = format!("'{}' must be owned by uid 0, not uid 33", level.display());
            assert_eq!(error, expected);
            std::os::unix::fs::chown(level, Some(0), None).unwrap();
        }
        ensure_challenge_dir().unwrap();
    }
}
