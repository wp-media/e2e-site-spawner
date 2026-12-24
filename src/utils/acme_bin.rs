//! Locates the `acme.sh` executable e2sp runs (as root).
//!
//! acme.sh's official installer copies the script to `$LE_WORKING_DIR/acme.sh`
//! (default `~/.acme.sh/acme.sh`, directory mode 0700) and only adds a shell
//! *alias* to the user's rc file, so after a plain root install `sudo` cannot
//! find `acme.sh` on `PATH`. Resolution therefore is:
//!
//! 1. the first executable `acme.sh` in an absolute `PATH` directory (as
//!    before: the admin-controlled `sudo` `secure_path`, symlinks allowed);
//! 2. else [`crate::constants::ACME_SH_FALLBACK_PATH`], but only if it is a
//!    regular root-owned file in root-owned directories, none of them
//!    group/world-writable: root must never execute a script someone else
//!    can rewrite.
//!
//! The result is resolved once per process and every acme.sh invocation uses
//! its absolute path. The fallback is checked with `lstat` and later executed
//! by path, so the file could in principle be swapped in between; that is
//! sound because only root can do it: the checked directories are root-owned
//! and not group/world-writable, so no other user can replace or rename
//! anything on that path, and root needs no race to run code as root.

use crate::constants::ACME_SH_FALLBACK_PATH;
use crate::utils::trust::{
    FileFacts, FileKind, ROOT_UID, UntrustedDir, check_regular_file, first_untrusted_parent,
    trusted_parents,
};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Program name looked up on `PATH`.
const ACME_SH_NAME: &str = "acme.sh";

/// Any execute permission bit (user, group, other).
const ANY_EXECUTE: u32 = 0o111;

/// Owner execute permission bit.
const OWNER_EXECUTE: u32 = 0o100;

/// Outcome of locating acme.sh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeBinary {
    /// Run acme.sh from this absolute path.
    Found(PathBuf),
    /// Neither on `PATH` nor at the fallback path: acme.sh is not installed.
    Missing,
    /// Not on `PATH`; the fallback exists but must not be run as root.
    Untrusted {
        /// The fallback script that was refused.
        fallback: PathBuf,
        /// What breaks a rule: the script or its first failing parent dir.
        path: PathBuf,
        /// Which trust rule it breaks.
        reason: String,
    },
}

impl AcmeBinary {
    /// Builds a [`Command`] for this acme.sh. It starts in `/`: acme.sh looks at
    /// its working directory, and that of e2sp may be inside a site.
    ///
    /// # Errors
    ///
    /// * [`io::ErrorKind::NotFound`] for [`AcmeBinary::Missing`], exactly like
    ///   spawning a missing program, so callers that tolerate a host without
    ///   acme.sh keep working.
    /// * [`io::ErrorKind::PermissionDenied`] for [`AcmeBinary::Untrusted`],
    ///   naming the path and the broken rule (callers fail closed).
    pub fn command(&self) -> io::Result<Command> {
        match self {
            Self::Found(path) => {
                let mut acme = Command::new(path);
                acme.current_dir("/");
                Ok(acme)
            }
            Self::Missing => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{ACME_SH_NAME} is neither on PATH nor at {ACME_SH_FALLBACK_PATH}"),
            )),
            Self::Untrusted { .. } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                self.untrusted_message().unwrap_or_default(),
            )),
        }
    }

    /// Why an [`AcmeBinary::Untrusted`] fallback is refused (pure):
    /// `refusing to run acme.sh at <fallback>: <path> <reason>`.
    ///
    /// # Returns
    ///
    /// `None` for the other variants.
    pub fn untrusted_message(&self) -> Option<String> {
        let Self::Untrusted {
            fallback,
            path,
            reason,
        } = self
        else {
            return None;
        };
        Some(format!(
            "refusing to run {ACME_SH_NAME} at {}: {} {reason}",
            fallback.display(),
            path.display()
        ))
    }
}

/// acme.sh as resolved for this process (resolved on first use, from the
/// process `PATH` and [`ACME_SH_FALLBACK_PATH`] owned by root).
pub fn acme_binary() -> &'static AcmeBinary {
    static RESOLVED: OnceLock<AcmeBinary> = OnceLock::new();
    RESOLVED.get_or_init(|| {
        let fallback = Path::new(ACME_SH_FALLBACK_PATH);
        resolve_with(
            env::var_os("PATH").as_deref(),
            fallback,
            &trusted_parents(fallback),
            ROOT_UID,
        )
    })
}

/// Shorthand for `acme_binary().command()` (see [`AcmeBinary::command`]).
///
/// # Errors
///
/// See [`AcmeBinary::command`].
pub fn acme_command() -> io::Result<Command> {
    acme_binary().command()
}

/// Resolves acme.sh: `PATH` first, then the trusted fallback.
///
/// # Arguments
///
/// * `path_var` - Value of `PATH` (`None` when unset).
/// * `fallback` - Fallback script path.
/// * `parents` - Directories that must pass [`crate::utils::trust::check_dir_trust`] for the
///   fallback to be used (its directory and that directory's parent).
/// * `owner_uid` - Required owner of the fallback and `parents` (root).
fn resolve_with(
    path_var: Option<&OsStr>,
    fallback: &Path,
    parents: &[PathBuf],
    owner_uid: u32,
) -> AcmeBinary {
    find_on_path(path_var)
        .map(AcmeBinary::Found)
        .unwrap_or_else(|| probe_fallback(fallback, parents, owner_uid))
}

/// First `acme.sh` that is an executable file (symlinks followed) in an
/// absolute `PATH` directory. Relative and empty entries (which `execvp`
/// would resolve against the working directory) are skipped.
///
/// # Arguments
///
/// * `path_var` - Value of `PATH` (`None` when unset: nothing is found,
///   unlike `execvp`'s built-in default; `sudo` and cron always set it).
fn find_on_path(path_var: Option<&OsStr>) -> Option<PathBuf> {
    env::split_paths(path_var?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(ACME_SH_NAME))
        .find(|candidate| is_executable_file(candidate))
}

/// Whether `path` (symlinks followed) is a regular file with an execute bit,
/// i.e. what `execvp` accepts for root.
///
/// # Arguments
///
/// * `path` - Candidate program path.
fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & ANY_EXECUTE != 0)
}

/// Classifies the fallback script (never follows a symlink).
///
/// # Arguments
///
/// * `fallback` - Fallback script path.
/// * `parents` - Directories that must be trusted too.
/// * `owner_uid` - Required owner.
///
/// # Returns
///
/// [`AcmeBinary::Missing`] when it does not exist, [`AcmeBinary::Found`]
/// when it and every parent pass, otherwise [`AcmeBinary::Untrusted`]
/// (including when it cannot be inspected: fail closed).
fn probe_fallback(fallback: &Path, parents: &[PathBuf], owner_uid: u32) -> AcmeBinary {
    let meta = match fs::symlink_metadata(fallback) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return AcmeBinary::Missing,
        Err(e) => return untrusted(fallback, fallback, format!("cannot be inspected ({e})")),
    };
    if let Err(reason) = check_fallback_facts(&FileFacts::from_metadata(&meta), owner_uid) {
        return untrusted(fallback, fallback, reason);
    }
    match first_untrusted_parent(parents, owner_uid) {
        Some(UntrustedDir { dir, reason, .. }) => untrusted(fallback, &dir, reason),
        None => AcmeBinary::Found(fallback.to_path_buf()),
    }
}

/// Trust rule for the fallback script itself (pure): a regular file (not a
/// symlink), owned by `owner_uid`, not group/world-writable, executable by
/// its owner.
///
/// # Errors
///
/// The first broken rule, as a reason without the path.
fn check_fallback_facts(facts: &FileFacts, owner_uid: u32) -> Result<(), String> {
    if facts.kind == FileKind::Symlink {
        return Err("is a symbolic link".to_string());
    }
    check_regular_file(facts, owner_uid)?;
    if facts.mode & OWNER_EXECUTE == 0 {
        return Err(format!(
            "is not executable by its owner (mode {:04o})",
            facts.mode
        ));
    }
    Ok(())
}

/// Builds [`AcmeBinary::Untrusted`].
///
/// # Arguments
///
/// * `fallback` - The refused fallback script.
/// * `path` - The file or directory breaking the rule.
/// * `reason` - The broken rule.
fn untrusted(fallback: &Path, path: &Path, reason: String) -> AcmeBinary {
    AcmeBinary::Untrusted {
        fallback: fallback.to_path_buf(),
        path: path.to_path_buf(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    /// Uid owning the files the tests create.
    fn my_uid() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    /// Creates `dir/name` with `mode` and returns its path.
    fn make_file(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\n").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    /// Creates directory `dir/name` with `mode` and returns its path.
    fn make_dir(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        fs::create_dir(&path).expect("mkdir");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    /// A fallback layout: `<tmp>/home` (0700) / `.acme.sh` (0700) / `acme.sh`.
    struct Layout {
        _tmp: TempDir,
        fallback: PathBuf,
        parents: Vec<PathBuf>,
    }

    /// Builds a [`Layout`] whose fallback script has `mode` (`None`: absent).
    fn layout(mode: Option<u32>) -> Layout {
        let tmp = TempDir::new().expect("tempdir");
        let home = make_dir(tmp.path(), "home", 0o700);
        let acme_home = make_dir(&home, ".acme.sh", 0o700);
        let fallback = acme_home.join(ACME_SH_NAME);
        if let Some(mode) = mode {
            make_file(&acme_home, ACME_SH_NAME, mode);
        }
        Layout {
            _tmp: tmp,
            fallback,
            parents: vec![acme_home, home],
        }
    }

    /// Resolves with `layout`'s fallback, owner = the test user.
    fn resolve(path_var: Option<&OsStr>, l: &Layout) -> AcmeBinary {
        resolve_with(path_var, &l.fallback, &l.parents, my_uid())
    }

    /// Expected [`AcmeBinary::Untrusted`] for `fallback`, blaming `path`,
    /// whose reason contains `needle`.
    fn assert_untrusted(got: &AcmeBinary, fallback: &Path, path: &Path, needle: &str) {
        match got {
            AcmeBinary::Untrusted {
                fallback: f,
                path: p,
                reason,
            } => {
                assert_eq!(f, fallback);
                assert_eq!(p, path);
                assert!(reason.contains(needle), "{reason}");
            }
            other => panic!("expected Untrusted, got {other:?}"),
        }
    }

    #[test]
    fn missing_everywhere_is_missing() {
        let l = layout(None);
        assert_eq!(resolve(None, &l), AcmeBinary::Missing);
        let empty = TempDir::new().expect("tempdir");
        assert_eq!(
            resolve(Some(empty.path().as_os_str()), &l),
            AcmeBinary::Missing
        );
    }

    #[test]
    fn path_hit_wins_even_over_an_insecure_fallback() {
        let l = layout(Some(0o777));
        let bin = TempDir::new().expect("tempdir");
        let hit = make_file(bin.path(), ACME_SH_NAME, 0o755);
        assert_eq!(
            resolve(Some(bin.path().as_os_str()), &l),
            AcmeBinary::Found(hit)
        );
    }

    #[test]
    fn path_lookup_takes_the_first_executable_file_in_order() {
        let tmp = TempDir::new().expect("tempdir");
        let not_exec = make_dir(tmp.path(), "a", 0o755);
        make_file(&not_exec, ACME_SH_NAME, 0o644);
        let is_dir = make_dir(tmp.path(), "b", 0o755);
        make_dir(&is_dir, ACME_SH_NAME, 0o755);
        let first = make_dir(tmp.path(), "c", 0o755);
        let hit = make_file(&first, ACME_SH_NAME, 0o700);
        let second = make_dir(tmp.path(), "d", 0o755);
        make_file(&second, ACME_SH_NAME, 0o755);
        let path_var = env::join_paths([&not_exec, &is_dir, &first, &second]).expect("join");
        assert_eq!(find_on_path(Some(&path_var)), Some(hit));
    }

    #[test]
    fn path_lookup_skips_relative_and_empty_entries() {
        // A real executable acme.sh reachable through a relative entry (from
        // the test's cwd, which is never changed: tests run in parallel).
        let cwd = env::current_dir().expect("cwd");
        let dir = tempfile::Builder::new()
            .prefix("acme-bin-relative-path-test-")
            .tempdir_in(&cwd)
            .expect("tempdir in cwd");
        make_file(dir.path(), ACME_SH_NAME, 0o755);
        let relative = dir.path().strip_prefix(&cwd).expect("under cwd");
        assert!(relative.is_relative());
        assert!(is_executable_file(&relative.join(ACME_SH_NAME)));
        let mut entries = vec![relative.to_path_buf(), PathBuf::from(".")];
        assert_eq!(
            find_on_path(Some(&env::join_paths(&entries).expect("join"))),
            None
        );
        // `.`/empty entries would resolve against the working directory too.
        entries.push(PathBuf::new());
        assert_eq!(
            find_on_path(Some(&env::join_paths(&entries).expect("join"))),
            None
        );
        // The same dir, given absolutely, is found.
        assert_eq!(
            find_on_path(Some(dir.path().as_os_str())),
            Some(dir.path().join(ACME_SH_NAME))
        );
    }

    #[test]
    fn path_lookup_follows_symlinks_but_not_dangling_ones() {
        let tmp = TempDir::new().expect("tempdir");
        let real = make_file(tmp.path(), "real-acme", 0o755);
        let dangling = make_dir(tmp.path(), "dangling", 0o755);
        symlink(tmp.path().join("nope"), dangling.join(ACME_SH_NAME)).expect("symlink");
        let linked = make_dir(tmp.path(), "linked", 0o755);
        let link = linked.join(ACME_SH_NAME);
        symlink(&real, &link).expect("symlink");
        let path_var = env::join_paths([&dangling, &linked]).expect("join");
        // The link itself is returned: acme.sh resolves its home through it.
        assert_eq!(find_on_path(Some(&path_var)), Some(link));
    }

    #[test]
    fn trusted_fallback_is_found() {
        let l = layout(Some(0o755));
        assert_eq!(resolve(None, &l), AcmeBinary::Found(l.fallback.clone()));
        let l = layout(Some(0o700));
        assert_eq!(resolve(None, &l), AcmeBinary::Found(l.fallback.clone()));
    }

    #[test]
    fn writable_fallback_is_refused() {
        for mode in [0o775, 0o757, 0o777] {
            let l = layout(Some(mode));
            assert_untrusted(
                &resolve(None, &l),
                &l.fallback,
                &l.fallback,
                "group/world-writable",
            );
        }
    }

    #[test]
    fn non_executable_fallback_is_refused() {
        let l = layout(Some(0o644));
        assert_untrusted(
            &resolve(None, &l),
            &l.fallback,
            &l.fallback,
            "not executable",
        );
    }

    #[test]
    fn foreign_owned_fallback_is_refused() {
        let l = layout(Some(0o755));
        let got = resolve_with(None, &l.fallback, &l.parents, my_uid() + 1);
        assert_untrusted(&got, &l.fallback, &l.fallback, "must be owned by uid");
    }

    #[test]
    fn symlinked_fallback_is_refused_even_to_a_trusted_file() {
        let l = layout(None);
        let real = make_file(&l.parents[1], "real-acme", 0o755);
        symlink(&real, &l.fallback).expect("symlink");
        assert_untrusted(
            &resolve(None, &l),
            &l.fallback,
            &l.fallback,
            "symbolic link",
        );
    }

    #[test]
    fn non_regular_fallback_is_refused() {
        let l = layout(None);
        fs::create_dir(&l.fallback).expect("mkdir");
        assert_untrusted(
            &resolve(None, &l),
            &l.fallback,
            &l.fallback,
            "not a regular file",
        );
    }

    #[test]
    fn writable_parent_directory_is_refused() {
        let l = layout(Some(0o755));
        fs::set_permissions(&l.parents[1], fs::Permissions::from_mode(0o777)).expect("chmod");
        assert_untrusted(
            &resolve(None, &l),
            &l.fallback,
            &l.parents[1],
            "group/world-writable",
        );
    }

    #[test]
    fn symlinked_parent_directory_is_refused() {
        let l = layout(Some(0o755));
        let real_dir = l.parents[0].clone();
        let link_dir = l.parents[1].join("linked-home");
        symlink(&real_dir, &link_dir).expect("symlink");
        let got = resolve_with(
            None,
            &link_dir.join(ACME_SH_NAME),
            std::slice::from_ref(&link_dir),
            my_uid(),
        );
        assert_untrusted(
            &got,
            &link_dir.join(ACME_SH_NAME),
            &link_dir,
            "symlinks are refused",
        );
    }

    #[test]
    fn missing_parent_directory_is_refused() {
        let l = layout(Some(0o755));
        let gone = l.parents[1].join("gone");
        let got = resolve_with(None, &l.fallback, std::slice::from_ref(&gone), my_uid());
        assert_untrusted(&got, &l.fallback, &gone, "cannot be inspected");
    }

    #[test]
    fn production_fallback_parents_are_the_acme_home_and_root_home() {
        assert_eq!(
            trusted_parents(Path::new(ACME_SH_FALLBACK_PATH)),
            [PathBuf::from("/root/.acme.sh"), PathBuf::from("/root")]
        );
    }

    #[test]
    fn command_runs_the_resolved_absolute_path() {
        let path = PathBuf::from("/opt/acme/acme.sh");
        let cmd = AcmeBinary::Found(path.clone()).command().expect("command");
        assert_eq!(cmd.get_program(), path.as_os_str());
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }

    #[test]
    fn command_maps_missing_to_not_found() {
        let err = AcmeBinary::Missing.command().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains(ACME_SH_FALLBACK_PATH), "{err}");
    }

    #[test]
    fn command_maps_untrusted_to_permission_denied_with_reason() {
        let got = AcmeBinary::Untrusted {
            fallback: PathBuf::from("/root/.acme.sh/acme.sh"),
            path: PathBuf::from("/root/.acme.sh"),
            reason: "must not be group/world-writable (mode 0777)".to_string(),
        };
        let expected = "refusing to run acme.sh at /root/.acme.sh/acme.sh: \
            /root/.acme.sh must not be group/world-writable (mode 0777)";
        assert_eq!(got.untrusted_message().as_deref(), Some(expected));
        let err = got.command().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), expected);
    }

    #[test]
    fn untrusted_message_is_none_for_usable_or_missing() {
        assert_eq!(AcmeBinary::Missing.untrusted_message(), None);
        let found = AcmeBinary::Found(PathBuf::from("/usr/bin/acme.sh"));
        assert_eq!(found.untrusted_message(), None);
    }
}
