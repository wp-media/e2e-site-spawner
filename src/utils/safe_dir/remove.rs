//! Removing a tree through directory handles.
//!
//! `std::fs::remove_dir_all` is safe *below* its argument, but looks up the
//! argument itself by path, through any symlink on the way.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

use nix::unistd::Uid;
use walkdir::cursor::{Dir, ReadDirBuffer};

use super::{SafeDir, check_not_moved, is_private, name_path, open_real_dir};
use crate::utils::trust::FileFacts;

/// Removes whatever is at `path`: a directory with everything in it, or the
/// file or symlink itself. No symlink is followed but those above `path` that
/// only root can have made.
///
/// # Arguments
///
/// * `path` - An absolute path.
///
/// # Returns
///
/// `false` if nothing was there.
///
/// # Errors
///
/// `path` cannot be reached (see [`SafeDir::open`]), or something cannot be
/// removed; the rest of the tree is still there then.
pub(crate) fn remove_tree(path: &Path) -> io::Result<bool> {
    remove_unless(path, |_| false)
}

/// [`remove_tree`] for a site root: where others can move directories to `path`,
/// somebody's private directory ([`is_private`]) is refused. It is no site, and
/// they could not remove it themselves.
///
/// # Arguments
///
/// * `path` - See [`remove_tree`].
/// * `web_user` - See [`is_private`].
///
/// # Errors
///
/// As [`remove_tree`], or the refusal.
pub(crate) fn remove_site(path: &Path, web_user: Option<Uid>) -> io::Result<bool> {
    remove_unless(path, |facts| is_private(facts, web_user))
}

/// Removes everything in the site root `path` but its entry `keep`; then
/// [`remove_site`] removes the rest. Nothing to do if `path` is no directory.
///
/// # Arguments
///
/// * `path`, `web_user` - See [`remove_site`].
/// * `keep` - A single file name.
///
/// # Errors
///
/// See [`remove_site`].
pub(crate) fn empty_site(path: &Path, web_user: Option<Uid>, keep: &str) -> io::Result<()> {
    let emptied = SafeDir::holder_of(path).and_then(|(holder, name)| {
        if !holder.dir.symlink_metadata(&name)?.is_dir() {
            return Ok(());
        }
        let root = open_dir(&holder, &name, |facts| is_private(facts, web_user))?;
        empty(root.dir, &root.path, Some(OsStr::new(keep)))
    });
    match emptied {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        emptied => emptied,
    }
}

/// See [`remove_tree`] and [`remove_site`].
///
/// # Arguments
///
/// * `path` - See [`remove_tree`].
/// * `private` - See [`check_not_moved`].
fn remove_unless(path: &Path, private: impl Fn(&FileFacts) -> bool) -> io::Result<bool> {
    let removed =
        SafeDir::holder_of(path).and_then(|(holder, name)| remove_from(&holder, &name, private));
    match removed {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        removed => removed.map(|()| true),
    }
}

/// Whether nobody but root can change what `path` leads to: only then may a person
/// be given a command that root runs on it, as commands go by path.
///
/// # Arguments
///
/// * `path` - An absolute path.
pub(crate) fn is_out_of_reach(path: &Path) -> bool {
    SafeDir::holder_of(path).is_ok_and(|(holder, _)| holder.exposed.is_none())
}

/// Whether [`remove_site`] would not refuse `path`. Also `true` if nothing is there.
///
/// # Arguments
///
/// * `path`, `web_user` - See [`remove_site`].
pub(crate) fn may_remove_site(path: &Path, web_user: Option<Uid>) -> bool {
    let checked = SafeDir::holder_of(path).and_then(|(holder, name)| {
        if holder.dir.symlink_metadata(&name)?.is_dir() {
            open_dir(&holder, &name, |facts| is_private(facts, web_user))?;
        }
        Ok(())
    });
    checked.map_or_else(|e| e.kind() == io::ErrorKind::NotFound, |()| true)
}

/// Opens the directory `name` of `holder`, which is about to be removed.
///
/// # Errors
///
/// It cannot be opened, or see [`check_not_moved`].
fn open_dir(
    holder: &SafeDir,
    name: &OsStr,
    private: impl Fn(&FileFacts) -> bool,
) -> io::Result<SafeDir> {
    let dir = holder.subdir(name)?;
    check_not_moved(holder, &dir, private)?;
    Ok(dir)
}

/// Removes the entry `name` of `holder` for [`remove_unless`].
///
/// # Errors
///
/// See [`remove_site`]; `NotFound` if there is no such entry.
fn remove_from(
    holder: &SafeDir,
    name: &OsStr,
    private: impl Fn(&FileFacts) -> bool,
) -> io::Result<()> {
    if !holder.dir.symlink_metadata(name)?.is_dir() {
        return holder.dir.remove_file(name);
    }
    let root = open_dir(holder, name, private)?;
    empty(root.dir, &root.path, None)?;
    holder.dir.remove_dir(name)
}

/// Removes everything in `dir`; what vanishes meanwhile is fine.
///
/// Keeps one descriptor open per level, as `remove_dir_all` does.
///
/// # Arguments
///
/// * `dir` - The directory.
/// * `path` - Its path, for messages.
/// * `keep` - An entry of `dir` that stays.
///
/// # Errors
///
/// The first entry that cannot be removed, named.
fn empty(dir: Dir, path: &Path, keep: Option<&OsStr>) -> io::Result<()> {
    let named = |e| name_path(path, e);
    let mut entries = dir.read_dir(ReadDirBuffer::new()).map_err(named)?;
    while let Some(entry) = entries.next() {
        let entry = entry.map_err(named)?;
        let (parent, name) = (entry.parent(), entry.file_name());
        if keep == Some(name) {
            continue;
        }
        let path = path.join(name);
        let removed = if entry.file_type().is_dir() {
            open_real_dir(parent, name)
                .map_err(|e| name_path(&path, e))
                .and_then(|child| empty(child, &path, None))
                .and_then(|()| parent.remove_dir(name).map_err(|e| name_path(&path, e)))
        } else {
            parent.remove_file(name).map_err(|e| name_path(&path, e))
        };
        match removed {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}
