//! From a path to an open directory, without trusting anybody's symlinks.
//!
//! The path is walked from `/`, one name at a time, each opened relative to the
//! handle before it. So a name swapped meanwhile can lead the walk to another
//! real directory, but never through a link nobody checked. `..` goes back to
//! the handle the walk came from.
//!
//! A symlink is followed, by the same rules, only as long as every directory
//! passed so far, the one holding the link included, belongs to root and is
//! not group/world-writable. Looking at the holder alone would not do: in a
//! directory open to others, a root-owned directory can be renamed to the
//! name e2sp asks for, and the links in it were made for something else.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};

use nix::fcntl::readlinkat;
use walkdir::cursor::Dir;

use super::{SafeDir, name_path};
use crate::utils::trust::ROOT_UID;

/// Symlinks followed for one path; Linux gives up after as many (`ELOOP`).
pub(crate) const MAX_LINKS: usize = 40;

/// What to do about a directory that does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Missing {
    /// Report it.
    Fail,
    /// Create it (umask default mode).
    Create,
}

/// Where a walk is.
pub(super) struct Walk {
    /// The directories above [`Self::at`], the outermost first.
    pub(super) above: Vec<SafeDir>,
    /// The directory it has reached.
    pub(super) at: SafeDir,
}

impl Walk {
    /// Walks `path` from `/`.
    ///
    /// # Arguments
    ///
    /// * `path` - An absolute path of a directory.
    /// * `missing` - What to do about a missing directory.
    ///
    /// # Errors
    ///
    /// See [`Self::from`].
    pub(super) fn to(path: &Path, missing: Missing) -> io::Result<Self> {
        if !path.is_absolute() {
            let error = io::Error::from(io::ErrorKind::InvalidInput);
            return Err(name_path(path, error));
        }
        Self::from(Path::new("/"), ROOT_UID, path, missing)
    }

    /// [`Self::to`] with an injectable start and trusted owner.
    ///
    /// # Arguments
    ///
    /// * `base` - The directory that takes the place of `/`, also for absolute
    ///   links.
    /// * `trusted_uid` - Who must own the directories whose links are followed.
    /// * `path`, `missing` - See [`Self::to`].
    ///
    /// # Errors
    ///
    /// A component is missing or no directory, a symlink that others may have
    /// made, or there are too many links.
    pub(super) fn from(
        base: &Path,
        trusted_uid: u32,
        path: &Path,
        missing: Missing,
    ) -> io::Result<Self> {
        let start = || {
            let dir = Dir::open(base).map_err(|e| name_path(base, e))?;
            SafeDir::new(dir, base.to_path_buf(), None, trusted_uid)
        };
        let mut walk = Self {
            above: Vec::new(),
            at: start()?,
        };
        // The names still to look up, the next one last.
        let mut rest = names_reversed(path);
        let mut links = 0;
        while let Some(name) = rest.pop() {
            if name == ".." {
                walk.go_back();
                continue;
            }
            let Some(target) = walk.enter(&name, missing)? else {
                continue;
            };
            links += 1;
            if links > MAX_LINKS {
                let error = io::Error::from_raw_os_error(libc::ELOOP);
                return Err(name_path(&walk.at.path.join(&name), error));
            }
            if target.is_absolute() {
                walk = Self {
                    above: Vec::new(),
                    at: start()?,
                };
            }
            rest.extend(names_reversed(&target));
        }
        Ok(walk)
    }

    /// Goes back to the directory above; stays at the start, like `/..`.
    fn go_back(&mut self) {
        if let Some(above) = self.above.pop() {
            self.at = above;
        }
    }

    /// Goes into the directory `name`.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    /// * `missing` - What to do if it does not exist.
    ///
    /// # Returns
    ///
    /// `None` if that worked; the target if `name` is a symlink to follow.
    ///
    /// # Errors
    ///
    /// The `openat(2)` or `mkdirat(2)` error, or the refusal of a symlink.
    fn enter(&mut self, name: &OsStr, missing: Missing) -> io::Result<Option<PathBuf>> {
        let mut opened = self.at.open_real_dir(name);
        let is_missing = matches!(&opened, Err(e) if e.kind() == io::ErrorKind::NotFound);
        if is_missing && missing == Missing::Create {
            self.at.create_dir_if_missing(name)?;
            opened = self.at.open_real_dir(name);
        }
        match opened {
            Ok(dir) => {
                let entered = self.at.child(dir, name)?;
                self.above.push(std::mem::replace(&mut self.at, entered));
                Ok(None)
            }
            Err(e) => self.link_to_follow(name, e).map(Some),
        }
    }

    /// The target of the symlink `name`.
    ///
    /// # Arguments
    ///
    /// * `name` - An entry that did not open as a directory.
    /// * `error` - Why.
    ///
    /// # Errors
    ///
    /// `error` if it is no symlink; its refusal if others may have made it.
    fn link_to_follow(&self, name: &OsStr, error: io::Error) -> io::Result<PathBuf> {
        let path = self.at.path.join(name);
        let Ok(target) = readlinkat(&self.at.dir, name) else {
            return Err(name_path(&path, error));
        };
        match &self.at.exposed {
            None => Ok(target.into()),
            Some(why) => Err(io::Error::other(format!(
                "'{}' is a symbolic link; refusing to follow it, because others could have \
                 made it. Put a real directory in its place (a bind mount works too). For a link \
                 to be followed, {why}",
                path.display()
            ))),
        }
    }
}

/// The names in `path`, last first; `..` counts as one, `/` and `.` do not.
pub(crate) fn names_reversed(path: &Path) -> Vec<OsString> {
    let name = |component| match component {
        Component::Normal(name) => Some(name.to_os_string()),
        Component::ParentDir => Some(OsStr::new("..").to_os_string()),
        Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
    };
    let mut names: Vec<OsString> = path.components().filter_map(name).collect();
    names.reverse();
    names
}
