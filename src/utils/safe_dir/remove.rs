//! Removing a tree through directory handles.
//!
//! `std::fs::remove_dir_all` is safe *below* its argument, but looks up the
//! argument itself by path, through any symlink on the way.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

use walkdir::cursor::{Dir, ReadDirBuffer};

use super::{SafeDir, is_private, name_path, open_real_dir};

/// Removes whatever is at `path`: a directory with everything in it, or the
/// file or symlink itself. No symlink is followed but those above `path` that
/// only root can have made.
///
/// Where others can move directories to `path`, a private directory of root
/// ([`is_private`]) is refused: it is no site, and only root could remove it.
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
    match SafeDir::holder_of(path).and_then(|(holder, name)| remove_from(&holder, &name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        removed => removed.map(|()| true),
    }
}

/// Whether [`remove_tree`] would not refuse `path`, so that a person may be told
/// to remove it. Also `true` if nothing is there.
///
/// # Arguments
///
/// * `path` - An absolute path.
pub(crate) fn may_remove(path: &Path) -> bool {
    let checked = SafeDir::holder_of(path).and_then(|(holder, name)| {
        if holder.dir.symlink_metadata(&name)?.is_dir() {
            open_own_dir(&holder, &name)?;
        }
        Ok(())
    });
    checked.map_or_else(|e| e.kind() == io::ErrorKind::NotFound, |()| true)
}

/// Opens the directory `name` of `holder`, which is about to be removed.
///
/// # Errors
///
/// It cannot be opened, or is private to root where others can move
/// directories (see [`remove_tree`]).
fn open_own_dir(holder: &SafeDir, name: &OsStr) -> io::Result<SafeDir> {
    let dir = holder.subdir(name)?;
    if holder.exposed.is_some() && is_private(&dir.facts()?) {
        return Err(io::Error::other(
            "it belongs to root and is closed to others, so it may have been moved here. \
             Remove it yourself if nobody needs it",
        ));
    }
    Ok(dir)
}

/// Removes the entry `name` of `holder` for [`remove_tree`].
///
/// # Errors
///
/// See [`remove_tree`]; `NotFound` if there is no such entry.
fn remove_from(holder: &SafeDir, name: &OsStr) -> io::Result<()> {
    if !holder.dir.symlink_metadata(name)?.is_dir() {
        return holder.dir.remove_file(name);
    }
    let root = open_own_dir(holder, name)?;
    empty(root.dir, &root.path)?;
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
///
/// # Errors
///
/// The first entry that cannot be removed, named.
fn empty(dir: Dir, path: &Path) -> io::Result<()> {
    let named = |e| name_path(path, e);
    let mut entries = dir.read_dir(ReadDirBuffer::new()).map_err(named)?;
    while let Some(entry) = entries.next() {
        let entry = entry.map_err(named)?;
        let (parent, name) = (entry.parent(), entry.file_name());
        let path = path.join(name);
        let removed = if entry.file_type().is_dir() {
            open_real_dir(parent, name)
                .map_err(|e| name_path(&path, e))
                .and_then(|child| empty(child, &path))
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
