//! Root's file operations below `/var/www`, through directory handles.
//!
//! A site root is `0777` and its PHP runs as `www-data`, so any local user
//! can replace any entry in it at any moment. On a QA host `/var/www` and
//! `/var/www/html` are open to all as well, on purpose, so the same goes for the
//! directories above the site. A path-based call (`chmod`, `chown`, `open`)
//! would follow a planted symlink, and checking first does not help: the entry
//! can be swapped in between. Here every component from `/` on is opened with
//! `O_NOFOLLOW`, relative to its parent's handle, and changed through the handle.
//!
//! **Symlinks** above a site and at the site root are followed only where nobody
//! but root can have made them or moved them there (see `lookup`); real
//! directories are fine whoever can write to them. Inside a site none is followed.
//!
//! **Moved files.** Whoever can write to a directory can also rename what root or
//! another user keeps in it: a dump into a site, or a directory to the name of a
//! site (only within the same directory: moving it elsewhere needs write access to
//! it). So what is closed to others and not the web server user's (`is_private`)
//! is neither handed over by `hand_over_tree`, nor read as a site's file, nor, where
//! others could have moved it there, used or removed as a site root. A directory
//! that others may read is not told apart from a site: `remove_site` then removes
//! everything in it, private files too.
//!
//! **Hard links** cannot be told apart from the original by opening them, so
//! files with more than one link are neither read nor handed over. A user who
//! drops the extra link between the open and the check defeats that. With
//! `fs.protected_hardlinks=1` (systemd's default) this gains nothing: users can
//! then only link files they own or may already read and write. With `0` they
//! can link any file on the same filesystem.
//!
//! **Known limit:** walking a tree keeps one descriptor open per directory level
//! (its safety depends on that), so a tree nested deeper than the open-file limit
//! (usually 1024) fails with "Too many open files".

mod lookup;
mod remove;

pub(crate) use lookup::{MAX_LINKS, names_reversed};
pub(crate) use remove::{empty_site, is_out_of_reach, may_remove_site, remove_site, remove_tree};

use lookup::{Missing, Walk};

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::{AtFlags, renameat};
use nix::sys::stat::{Mode, fchmod, mkdirat};
use nix::unistd::{Gid, Uid, User, fchown, fchownat};
use walkdir::OpenOptions;
use walkdir::cursor::{Cursor, Dir, ReadDirBuffer};
use walkdir::os::unix::{MetadataExt as _, OpenOptionsExt as _};

use crate::constants::WEB_SERVER_USER;
use crate::utils::trust::{FileFacts, FileKind, check_dir_trust};
use crate::utils::untrusted::inline;

/// Mode of the directories created inside a site, whatever root's umask is: the
/// hand-over would leave out what is closed to others.
const NEW_DIR_MODE: u32 = 0o755;

/// What lets everybody but the owner pass a directory. Both bits: a user in its
/// group is judged by the group's alone.
const PASS_FOR_ALL: u32 = 0o011;

/// An open directory and the path it was opened by (for messages only).
///
/// Every error names the path it is about.
#[derive(Debug)]
pub struct SafeDir {
    /// The handle all operations go through.
    dir: Dir,
    /// Where it was found, links resolved.
    path: PathBuf,
    /// Why others than root may have made or moved what is in here: the first
    /// directory on the way that breaks the trust rule, and how. `None`: nobody.
    exposed: Option<String>,
    /// Who must own a directory for that (root, except in tests).
    trusted_uid: u32,
}

impl SafeDir {
    /// Opens the directory `path`, e.g. a site root (see the module docs).
    ///
    /// # Arguments
    ///
    /// * `path` - An absolute path other than `/`.
    ///
    /// # Errors
    ///
    /// It is missing, not a directory, or there is a symlink on the way that
    /// others may have made.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        file_name(path)?;
        Ok(Walk::to(path, Missing::Fail)?.at)
    }

    /// [`Self::open`], creating `path` first if it is missing (its parent
    /// must exist).
    ///
    /// # Arguments
    ///
    /// * `path` - An absolute path other than `/`.
    ///
    /// # Errors
    ///
    /// As [`Self::open`], or it cannot be created.
    pub(crate) fn open_or_create(path: &Path) -> io::Result<Self> {
        let (holder, name) = Self::holder_of(path)?;
        holder.create_dir_if_missing(&name)?;
        Self::open(path)
    }

    /// Opens `path` itself, by path, as the start of a walk: only for a directory
    /// that nobody can replace, i.e. `/` (in tests: what takes its place).
    ///
    /// # Arguments
    ///
    /// * `path` - The directory.
    /// * `trusted_uid` - See the field.
    ///
    /// # Errors
    ///
    /// It cannot be opened.
    pub(crate) fn start(path: &Path, trusted_uid: u32) -> io::Result<Self> {
        let dir = Dir::open(path).map_err(|e| name_path(path, e))?;
        Self::new(dir, path.to_path_buf(), None, trusted_uid)
    }

    /// Where the directory was found, for messages only.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Checks that only root can have made or moved what is in here, on every
    /// level from `/` on.
    ///
    /// # Errors
    ///
    /// The first directory on the way that breaks the rule, and how.
    pub(crate) fn require_trusted(&self) -> io::Result<()> {
        match &self.exposed {
            None => Ok(()),
            Some(why) => Err(io::Error::other(why.clone())),
        }
    }

    /// Checks that every user can pass through this directory, e.g. nginx's
    /// workers to a file in it.
    ///
    /// # Errors
    ///
    /// The group or others cannot (`x` is missing), with the command that changes
    /// it; or the `fstat(2)` error.
    pub(crate) fn require_passable(&self) -> io::Result<()> {
        let mode = self.facts()?.mode;
        if mode & PASS_FOR_ALL == PASS_FOR_ALL {
            return Ok(());
        }
        let path = self.path.display();
        Err(io::Error::other(format!(
            "'{path}' is closed to the web server (mode {mode:04o}); to open it, run: chmod go+x \
             '{path}'"
        )))
    }

    /// Opens the directory that holds `path`, which itself is not looked at.
    ///
    /// # Arguments
    ///
    /// * `path` - An absolute path other than `/`.
    ///
    /// # Returns
    ///
    /// The directory and the name of `path` in it.
    ///
    /// # Errors
    ///
    /// See [`Self::open`].
    pub(crate) fn holder_of(path: &Path) -> io::Result<(Self, OsString)> {
        Self::holder(path, Missing::Fail)
    }

    /// [`Self::holder_of`], creating the directory and those above it if they
    /// are missing.
    ///
    /// # Errors
    ///
    /// As [`Self::holder_of`], or one cannot be created.
    pub(crate) fn holder_or_create(path: &Path) -> io::Result<(Self, OsString)> {
        Self::holder(path, Missing::Create)
    }

    /// See [`Self::holder_of`] and [`Self::holder_or_create`].
    fn holder(path: &Path, missing: Missing) -> io::Result<(Self, OsString)> {
        let name = file_name(path)?;
        let parent = path.parent().unwrap_or(Path::new("/"));
        Ok((Walk::to(parent, missing)?.at, name.to_os_string()))
    }

    /// Wraps the open directory `dir`.
    ///
    /// # Arguments
    ///
    /// * `dir`, `path`, `trusted_uid` - See the fields.
    /// * `exposed` - That of the directory it was opened from.
    ///
    /// # Errors
    ///
    /// The `fstat(2)` error.
    fn new(dir: Dir, path: PathBuf, exposed: Option<String>, trusted_uid: u32) -> io::Result<Self> {
        let mut new = Self {
            dir,
            path,
            exposed,
            trusted_uid,
        };
        if new.exposed.is_none() {
            let broken_rule = check_dir_trust(&new.facts()?, trusted_uid).err();
            new.exposed = broken_rule.map(|rule| format!("'{}' {rule}", new.path.display()));
        }
        Ok(new)
    }

    /// [`Self::new`] for `dir`, just opened as the entry `name` of this one.
    fn child(&self, dir: Dir, name: &OsStr) -> io::Result<Self> {
        let path = self.path.join(name);
        Self::new(dir, path, self.exposed.clone(), self.trusted_uid)
    }

    /// Kind, owner and mode of the open directory.
    ///
    /// # Errors
    ///
    /// The `fstat(2)` error, named.
    fn facts(&self) -> io::Result<FileFacts> {
        let meta = self.metadata()?;
        Ok(FileFacts {
            kind: FileKind::Directory,
            uid: meta.uid(),
            mode: meta.mode() & 0o7777,
        })
    }

    /// Metadata of the open directory.
    ///
    /// # Errors
    ///
    /// The `fstat(2)` error, named.
    fn metadata(&self) -> io::Result<walkdir::Metadata> {
        self.dir
            .self_metadata()
            .map_err(|e| name_path(&self.path, e))
    }

    /// The names of everything in the directory, unsorted.
    ///
    /// # Errors
    ///
    /// It cannot be read.
    pub(crate) fn names(&self) -> io::Result<Vec<OsString>> {
        let named = |e| name_path(&self.path, e);
        let dir = self.dir.open_dir(".").map_err(named)?;
        let mut entries = dir.read_dir(ReadDirBuffer::new()).map_err(named)?;
        let mut names = Vec::new();
        while let Some(entry) = entries.next() {
            names.push(entry.map_err(named)?.file_name().to_os_string());
        }
        Ok(names)
    }

    /// Whether it is certain that nothing has the name `name`, not even a
    /// dangling symlink.
    pub(crate) fn lacks(&self, name: &str) -> bool {
        self.dir
            .symlink_metadata(name)
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    /// Opens the subdirectory `name`, never through a symlink.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    ///
    /// # Errors
    ///
    /// It is missing (`NotFound`), a symlink, or not a directory.
    pub(crate) fn subdir(&self, name: impl AsRef<OsStr>) -> io::Result<Self> {
        let name = name.as_ref();
        match self.open_real_dir(name) {
            Ok(dir) => self.child(dir, name),
            Err(e) => Err(self.explain_refusal(name, e)),
        }
    }

    /// [`Self::subdir`], creating it first (mode [`NEW_DIR_MODE`], at no moment
    /// writable for others) if missing.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    ///
    /// # Errors
    ///
    /// As [`Self::subdir`], or it cannot be created.
    pub(crate) fn subdir_or_create(&self, name: &str) -> io::Result<Self> {
        let made = mkdirat(&self.dir, name, Mode::from_bits_truncate(NEW_DIR_MODE));
        let created = self.unless_exists(OsStr::new(name), made.map_err(io::Error::from))?;
        let dir = self.subdir(name)?;
        // The umask may have taken bits away.
        if created {
            dir.set_new_mode(NEW_DIR_MODE)?;
        }
        Ok(dir)
    }

    /// Creates the file `name`, which must not exist, and opens it for writing.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` if anything has that name (a dangling symlink too), or
    /// the `open(2)` error.
    pub(crate) fn create_file(&self, name: &OsStr) -> io::Result<File> {
        self.dir
            .open_file_with(name, OpenOptions::new().write(true).create_new(true))
            .map_err(|e| name_path(&self.path.join(name), e))
    }

    /// Reads the text file `name`. Never blocks on a FIFO, never follows a
    /// symlink and never returns a hard-linked file's content.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    /// * `max_bytes` - Largest accepted size.
    ///
    /// # Errors
    ///
    /// It cannot be opened or read, is not a regular file with a single link,
    /// is larger than `max_bytes`, or is not UTF-8.
    pub(crate) fn read_text_file(&self, name: &str, max_bytes: u64) -> io::Result<String> {
        self.read_text(name, max_bytes, |_| false)
    }

    /// [`Self::read_text_file`] for a content that the web server user will get
    /// to read: refuses somebody else's private file ([`is_private`]).
    ///
    /// # Arguments
    ///
    /// * `name`, `max_bytes` - See [`Self::read_text_file`].
    /// * `web_user` - See [`is_private`].
    ///
    /// # Errors
    ///
    /// As [`Self::read_text_file`], or the file is private.
    pub(crate) fn read_shared_text_file(
        &self,
        name: &str,
        max_bytes: u64,
        web_user: Option<Uid>,
    ) -> io::Result<String> {
        self.read_text(name, max_bytes, |facts| is_private(facts, web_user))
    }

    /// [`Self::read_text_file`], unless `refused` is true for the file.
    fn read_text(
        &self,
        name: &str,
        max_bytes: u64,
        refused: impl FnOnce(&FileFacts) -> bool,
    ) -> io::Result<String> {
        let (_, bytes) = self.open_and_read(name, max_bytes, refused)?;
        String::from_utf8(bytes).map_err(|_| {
            let error = io::Error::new(
                io::ErrorKind::InvalidData,
                "stream did not contain valid UTF-8",
            );
            name_path(&self.path.join(name), error)
        })
    }

    /// [`Self::read_text_file`] for a file of any encoding.
    ///
    /// # Arguments
    ///
    /// * `name`, `max_bytes` - See [`Self::read_text_file`].
    ///
    /// # Errors
    ///
    /// As [`Self::read_text_file`], but it need not be UTF-8.
    pub(crate) fn read_file(&self, name: &str, max_bytes: u64) -> io::Result<Vec<u8>> {
        self.open_and_read(name, max_bytes, |_| false)
            .map(|(_, content)| content)
    }

    /// [`Self::read_file`], unless `refused` is true for the file. Also returns the
    /// open file.
    fn open_and_read(
        &self,
        name: &str,
        max_bytes: u64,
        refused: impl FnOnce(&FileFacts) -> bool,
    ) -> io::Result<(File, Vec<u8>)> {
        let path = self.path.join(name);
        let file = self.open_nofollow(OsStr::new(name), libc::O_NONBLOCK)?;
        let meta = file.metadata().map_err(|e| name_path(&path, e))?;
        let refuse = |why: &str| Err(io::Error::other(format!("'{}' {why}", path.display())));
        if !meta.is_file() {
            return refuse("is not a regular file");
        }
        if meta.nlink() != 1 {
            return refuse("has more than one hard link");
        }
        if refused(&FileFacts::from_metadata(&meta)) {
            return refuse(&not_the_sites());
        }
        let mut content = Vec::new();
        // One byte more than allowed tells "too large" from "exactly at the limit".
        (&file)
            .take(max_bytes + 1)
            .read_to_end(&mut content)
            .map_err(|e| name_path(&path, e))?;
        if content.len() as u64 > max_bytes {
            return refuse(&format!("is larger than {max_bytes} bytes"));
        }
        Ok((file, content))
    }

    /// Changes the file `name`: readers see the old content or the new one,
    /// never a part. It keeps its owner and mode.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    /// * `temp` - Name of the file through which it is replaced; must not exist. Only
    ///   a run that is killed leaves it.
    /// * `max_bytes` - See [`Self::read_file`].
    /// * `edit` - Gets the content, returns the new one; `None` changes nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::read_file`]; that of `edit`; the new file cannot be written; or
    /// somebody has replaced `name` meanwhile. The file is unchanged then.
    pub(crate) fn edit_file(
        &self,
        name: &str,
        temp: &str,
        max_bytes: u64,
        edit: impl FnOnce(&[u8]) -> io::Result<Option<Vec<u8>>>,
    ) -> io::Result<()> {
        let (old, content) = self.open_and_read(name, max_bytes, |_| false)?;
        let Some(new_content) = edit(&content)? else {
            return Ok(());
        };
        let new = self.create_closed_file(temp)?;
        let replaced = fill_like(&new, &new_content, &old)
            .and_then(|()| self.require_same(name, &old))
            .and_then(|()| Ok(renameat(&self.dir, temp, &self.dir, name)?));
        if replaced.is_err() {
            // Best effort: the first error is the one worth reporting.
            let _ = self.remove_own_file(OsStr::new(temp), &new);
        }
        replaced.map_err(|e| name_path(&self.path.join(name), e))
    }

    /// Creates the file `name`, which must not exist, closed to everybody but root: it
    /// may get secrets before it has the owner and mode of the file it replaces.
    ///
    /// # Errors
    ///
    /// See [`Self::create_file`].
    fn create_closed_file(&self, name: &str) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        self.dir
            .open_file_with(name, &options)
            .map_err(|e| name_path(&self.path.join(name), e))
    }

    /// Checks that the entry `name` is still the file behind `file` (same device and
    /// inode). As in [`Self::remove_own_file`], this only narrows the race.
    ///
    /// # Errors
    ///
    /// It is not, or the `stat` error.
    fn require_same(&self, name: &str, file: &File) -> io::Result<()> {
        let (own, current) = (file.metadata()?, self.dir.symlink_metadata(name)?);
        if (own.dev(), own.ino()) == (current.dev(), current.ino()) {
            return Ok(());
        }
        Err(io::Error::other("somebody has just replaced it"))
    }

    /// Removes the entry `name` if it is still the file behind `file` (same
    /// device and inode). Anything else there was put there by someone else and
    /// is left alone. The check and the removal are two calls, so this narrows
    /// that race but cannot close it.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    /// * `file` - Handle of the file this process created.
    ///
    /// # Errors
    ///
    /// The `stat` or unlink error (`NotFound` if the name is gone).
    pub(crate) fn remove_own_file(&self, name: &OsStr, file: &File) -> io::Result<()> {
        let own = file.metadata()?;
        let current = self.dir.symlink_metadata(name)?;
        if (own.dev(), own.ino()) != (current.dev(), current.ino()) {
            return Ok(());
        }
        self.dir.remove_file(name)
    }

    /// Removes the empty directory `name`; never what somebody put into it.
    ///
    /// # Errors
    ///
    /// The `unlinkat(2)` error.
    pub(crate) fn remove_empty_dir(&self, name: &OsStr) -> io::Result<()> {
        self.dir.remove_dir(name)
    }

    /// Sets this directory's own mode.
    ///
    /// # Arguments
    ///
    /// * `mode` - Permission bits, e.g. `0o777`.
    ///
    /// # Errors
    ///
    /// The `fchmod(2)` error.
    pub(crate) fn set_mode(&self, mode: u32) -> io::Result<()> {
        fchmod(&self.dir, Mode::from_bits_truncate(mode)).map_err(|e| name_path(&self.path, e))
    }

    /// [`Self::set_mode`] for a directory this process has just created and
    /// opened by its name. If it is not empty, somebody has put another one in
    /// its place, which keeps its mode.
    ///
    /// # Errors
    ///
    /// It is not empty, or cannot be read or changed.
    pub(crate) fn set_new_mode(&self, mode: u32) -> io::Result<()> {
        self.require_new()?;
        self.set_mode(mode)
    }

    /// Makes the user `owner` the owner of a directory that this process has just
    /// created, as [`Self::set_new_mode`]: whoever owns it can remove what is in it.
    ///
    /// # Errors
    ///
    /// There is no such user, the directory is not empty, or its owner cannot be
    /// changed.
    pub(crate) fn give_new_to(&self, owner: &str) -> io::Result<()> {
        let user = User::from_name(owner)?.ok_or(io::ErrorKind::NotFound)?;
        self.require_new()?;
        fchown(&self.dir, Some(user.uid), None).map_err(|e| name_path(&self.path, e))
    }

    /// Checks that a directory this process has just created is empty: else somebody
    /// has put another one in its place.
    ///
    /// # Errors
    ///
    /// It is not, or cannot be read.
    fn require_new(&self) -> io::Result<()> {
        if self.names()?.is_empty() {
            return Ok(());
        }
        let path = self.path.display();
        let error = format!("'{path}' was replaced while it was being created");
        Err(io::Error::other(error))
    }

    /// Creates the subdirectory `name`, which must not exist.
    ///
    /// # Errors
    ///
    /// The `mkdirat(2)` error: `AlreadyExists` if anything has that name.
    pub(crate) fn create_dir(&self, name: &OsStr) -> io::Result<()> {
        self.dir.create_dir(name)
    }

    /// Creates the subdirectory `name` unless something already has that name.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    ///
    /// # Returns
    ///
    /// Whether it was created.
    ///
    /// # Errors
    ///
    /// The `mkdirat(2)` error, except `AlreadyExists`.
    fn create_dir_if_missing(&self, name: &OsStr) -> io::Result<bool> {
        self.unless_exists(name, self.create_dir(name))
    }

    /// What `made`, the attempt to create the directory `name`, says about it.
    ///
    /// # Returns
    ///
    /// Whether it was created; `false` if something already has that name.
    ///
    /// # Errors
    ///
    /// Any other error of `made`, named.
    fn unless_exists(&self, name: &OsStr, made: io::Result<()>) -> io::Result<bool> {
        match made {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(name_path(&self.path.join(name), e)),
        }
    }

    /// [`open_real_dir`] in this directory.
    fn open_real_dir(&self, name: &OsStr) -> io::Result<Dir> {
        open_real_dir(&self.dir, name)
    }

    /// Opens the entry `name` without following it if it is a symlink.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    /// * `flags` - More `open(2)` flags.
    ///
    /// # Errors
    ///
    /// The `openat(2)` error; a refused symlink is named as such.
    fn open_nofollow(&self, name: &OsStr, flags: i32) -> io::Result<File> {
        open_entry(&self.dir, name, flags).map_err(|e| self.explain_refusal(name, e))
    }

    /// Names the path in an `O_NOFOLLOW` open error and says so if a symlink
    /// caused it (the kernel only reports `ELOOP` or `ENOTDIR`).
    ///
    /// # Arguments
    ///
    /// * `name` - The entry that could not be opened.
    /// * `error` - Why.
    fn explain_refusal(&self, name: &OsStr, error: io::Error) -> io::Error {
        let path = self.path.join(name);
        let is_link = self
            .dir
            .symlink_metadata(name)
            .is_ok_and(|meta| meta.file_type().is_symlink());
        if !is_link {
            return name_path(&path, error);
        }
        io::Error::other(format!(
            "'{}' is a symbolic link; refusing to follow it",
            path.display()
        ))
    }
}

/// Writes `content` to the new file `new`, gives it owner and permissions of `old`, and
/// flushes it: after a power failure the name must not lead to an empty file.
///
/// # Errors
///
/// The first step that failed.
fn fill_like(mut new: &File, content: &[u8], old: &File) -> io::Result<()> {
    let like = old.metadata()?;
    new.write_all(content)?;
    let owner = (Uid::from_raw(like.uid()), Gid::from_raw(like.gid()));
    fchown(new, Some(owner.0), Some(owner.1))?;
    // Never a setuid bit that somebody may have put on the old file.
    fchmod(new, Mode::from_bits_truncate(like.mode() & 0o777))?;
    new.sync_all()
}

/// The last name of `path`.
///
/// # Errors
///
/// `InvalidInput` for `/` and a path that is empty or ends in `..`.
fn file_name(path: &Path) -> io::Result<&OsStr> {
    path.file_name()
        .ok_or_else(|| name_path(path, io::Error::from(io::ErrorKind::InvalidInput)))
}

/// Whether others may not read something (a directory: or not enter it) and it is
/// not the web server user's, so that giving it away would tell a secret (pure).
///
/// # Arguments
///
/// * `facts` - From its own handle.
/// * `web_user` - The web server user, who gets the sites. `None` if there is no
///   such user: then everything is somebody else's.
fn is_private(facts: &FileFacts, web_user: Option<Uid>) -> bool {
    let needed = match facts.kind {
        FileKind::Directory => 0o005,
        _ => 0o004,
    };
    web_user.map(Uid::as_raw) != Some(facts.uid) && facts.mode & needed != needed
}

/// Why something private ([`is_private`]) is refused, to follow its path (pure).
fn not_the_sites() -> String {
    format!("is closed to others and does not belong to {WEB_SERVER_USER}")
}

/// Refuses the directory `dir` as a site root if it is private and others than
/// root could have moved it there.
///
/// # Arguments
///
/// * `holder` - The directory it is in.
/// * `dir` - The directory.
/// * `private` - Whether it is private, by its facts.
///
/// # Errors
///
/// The refusal, or the `fstat(2)` error.
fn check_not_moved(
    holder: &SafeDir,
    dir: &SafeDir,
    private: impl Fn(&FileFacts) -> bool,
) -> io::Result<()> {
    if holder.exposed.is_none() || !private(&dir.facts()?) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "'{}' {}, so somebody may have moved it there. Look at what it is: if it is not the \
         site's, move it away; if it is, make it readable for others",
        dir.path.display(),
        not_the_sites()
    )))
}

/// Opens the directory `name` in `dir`, never a symlink to one.
///
/// # Errors
///
/// The `openat(2)` error (`ELOOP` or `ENOTDIR` for a symlink).
fn open_real_dir(dir: &Dir, name: &OsStr) -> io::Result<Dir> {
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    dir.open_dir_with(name, &options)
}

/// Opens the entry `name` of `dir` read-only, never following a symlink.
///
/// # Arguments
///
/// * `dir` - The directory holding it.
/// * `name` - A single file name.
/// * `flags` - More `open(2)` flags.
///
/// # Errors
///
/// The `openat(2)` error (`ELOOP` for a symlink, unless `O_PATH` is given).
fn open_entry(dir: &Dir, name: &OsStr, flags: i32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW | flags);
    dir.open_file_with(name, &options)
}

/// Prefixes `error` with the path it is about, keeping its kind. Names inside
/// a site are untrusted, so the path is shown cleaned and cut if very long.
///
/// # Arguments
///
/// * `path` - The file or directory.
/// * `error` - What went wrong with it.
fn name_path(path: &Path, error: impl Into<io::Error>) -> io::Error {
    let error = error.into();
    io::Error::new(
        error.kind(),
        format!("'{}': {error}", inline(&path.to_string_lossy())),
    )
}

/// Changes the owner of the directory `path` and of everything below it.
///
/// Skipped: symlinks (their targets keep their owner), hard-linked files (see
/// the module docs) and entries that vanish meanwhile. A directory swapped for
/// a symlink during the walk is an error, never followed.
///
/// # Arguments
///
/// * `path` - The directory (see [`SafeDir::open`]).
/// * `uid`, `gid` - New owner and group; `None` leaves it unchanged.
///
/// # Errors
///
/// The first directory that cannot be opened or entry that cannot be changed.
pub(crate) fn chown_tree(path: &Path, uid: Option<Uid>, gid: Option<Gid>) -> io::Result<()> {
    change_owner(path, uid, gid, |_| false).map(|_| ())
}

/// [`chown_tree`] for a site, where others can put things: leaves out what is
/// private ([`is_private`]), a directory with everything in it.
///
/// # Arguments
///
/// * `path`, `gid` - See [`chown_tree`].
/// * `uid` - The web server user, the new owner.
///
/// # Returns
///
/// The paths left out.
///
/// # Errors
///
/// As [`chown_tree`], or see [`check_hand_over`].
pub(crate) fn hand_over_tree(
    path: &Path,
    uid: Option<Uid>,
    gid: Option<Gid>,
) -> io::Result<Vec<PathBuf>> {
    change_owner(path, uid, gid, |facts| is_private(facts, uid))
}

/// Checks that [`hand_over_tree`] would not refuse the site root `path`. It checks
/// again itself: the directory can be replaced in between.
///
/// # Arguments
///
/// * `path`, `uid` - See [`hand_over_tree`].
///
/// # Errors
///
/// It cannot be opened (see [`SafeDir::open`]), or is private and may have been
/// moved there ([`check_not_moved`]).
pub(crate) fn check_hand_over(path: &Path, uid: Option<Uid>) -> io::Result<()> {
    let walk = Walk::to(path, Missing::Fail)?;
    match walk.above.last() {
        Some(holder) => check_not_moved(holder, &walk.at, |facts| is_private(facts, uid)),
        None => Ok(()),
    }
}

/// See [`chown_tree`] and [`hand_over_tree`].
///
/// # Arguments
///
/// * `path`, `uid`, `gid` - See [`chown_tree`].
/// * `keep` - Whether something keeps its owner.
///
/// # Returns
///
/// What `keep` was true for.
fn change_owner(
    path: &Path,
    uid: Option<Uid>,
    gid: Option<Gid>,
    keep: impl Fn(&FileFacts) -> bool,
) -> io::Result<Vec<PathBuf>> {
    file_name(path)?;
    let Walk {
        mut above,
        at: root,
    } = Walk::to(path, Missing::Fail)?;
    // `path` may have led to another name through links, or to `/`.
    let (Some(parent), Some(name)) = (above.pop(), root.path.file_name()) else {
        return Err(name_path(
            path,
            io::Error::from(io::ErrorKind::InvalidInput),
        ));
    };
    check_not_moved(&parent, &root, &keep)?;
    fchown(&root.dir, uid, gid).map_err(|e| name_path(&root.path, e))?;

    let base = parent.path;
    // `max_open` must stay unlimited (the default): with a limit the walk
    // reopens directories by path, which follows planted links.
    let mut entries = Cursor::builder()
        .min_depth(1)
        .follow_root_links(false)
        .build_at(parent.dir, name);
    let mut kept = Vec::new();
    while let Some(entry) = entries.next() {
        let entry = match entry {
            Err(e) if vanished(&e) => continue,
            Err(e) => return Err(walk_error(&base, e)),
            Ok(entry) => entry,
        };
        let name = entry.dir_entry().file_name();
        let path = base.join(entry.dir_entry().path());
        let parent = entry
            .parent()
            .ok_or_else(|| io::Error::other("directory walk lost its parent handle"))?;
        // The walk opened the root once more, by its name.
        if entry.dir_entry().depth() == 1 && !is_same_dir(parent, &root)? {
            let error = format!("'{}' was replaced meanwhile", root.path.display());
            return Err(io::Error::other(error));
        }
        if chown_entry(parent, name, uid, gid, &keep).map_err(|e| name_path(&path, e))? {
            continue;
        }
        let is_dir = entry.dir_entry().file_type().is_dir();
        kept.push(path);
        if is_dir {
            entries.skip_current_dir();
        }
    }
    Ok(kept)
}

/// Whether the open directories `dir` and `other` are the same one.
///
/// # Errors
///
/// The `fstat(2)` error.
fn is_same_dir(dir: &Dir, other: &SafeDir) -> io::Result<bool> {
    let (one, two) = (dir.self_metadata()?, other.metadata()?);
    Ok((one.dev(), one.ino()) == (two.dev(), two.ino()))
}

/// The error for a failed walk step: its path and the OS error, which
/// walkdir's own message leaves out.
///
/// # Arguments
///
/// * `base` - The directory the walk's paths are relative to.
/// * `error` - From the walk.
fn walk_error(base: &Path, error: walkdir::Error) -> io::Error {
    let path = error
        .path()
        .map_or_else(|| base.to_path_buf(), |path| base.join(path));
    // Without an OS error it is a symlink loop; only followed links make one.
    let cause = error
        .into_io_error()
        .unwrap_or_else(|| io::Error::other("symbolic link loop"));
    name_path(&path, cause)
}

/// Whether a walk error only says that an entry below the root is gone.
///
/// # Arguments
///
/// * `error` - From the walk.
fn vanished(error: &walkdir::Error) -> bool {
    error.depth() > 0
        && error
            .io_error()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Changes the owner of one entry for [`chown_tree`], or skips it.
///
/// Checks and changes the same open handle. `O_PATH` neither blocks on a FIFO
/// nor needs read permission.
///
/// # Arguments
///
/// * `parent` - The directory holding it.
/// * `name` - Its name.
/// * `uid`, `gid`, `keep` - See [`change_owner`].
///
/// # Returns
///
/// `false` if `keep` is true for it.
///
/// # Errors
///
/// The `openat(2)`, `fstat(2)` or `fchownat(2)` error, except `NotFound` on open.
fn chown_entry(
    parent: &Dir,
    name: &OsStr,
    uid: Option<Uid>,
    gid: Option<Gid>,
    keep: impl Fn(&FileFacts) -> bool,
) -> io::Result<bool> {
    let entry = match open_entry(parent, name, libc::O_PATH) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        entry => entry?,
    };
    let meta = entry.metadata()?;
    if !may_change_owner(&meta) {
        return Ok(true);
    }
    if keep(&FileFacts::from_metadata(&meta)) {
        return Ok(false);
    }
    fchownat(&entry, "", uid, gid, AtFlags::AT_EMPTY_PATH)?;
    Ok(true)
}

/// Whether an entry is wholly inside the tree: a directory, or a non-symlink
/// with exactly one link.
///
/// # Arguments
///
/// * `meta` - From the entry's own handle.
fn may_change_owner(meta: &Metadata) -> bool {
    meta.is_dir() || (!meta.is_symlink() && meta.nlink() == 1)
}

/// Opens the directory `path` without following a symlink at its last
/// component (also with a trailing slash, which would defeat `O_NOFOLLOW`).
///
/// # Arguments
///
/// * `path` - Directory whose parents are trusted.
///
/// # Errors
///
/// The `open(2)` error (`ELOOP` or `ENOTDIR` for a symlink or non-directory).
pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path.components().as_path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::trust::ROOT_UID;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    /// A site (`site/`) next to a directory it must never reach (`outside/`,
    /// mode 0755, holding `private`).
    struct Fixture {
        /// Holds both; not writable by others.
        tmp: TempDir,
    }

    impl Fixture {
        /// Creates both directories.
        fn new() -> Self {
            let fixture = Self {
                tmp: TempDir::new().unwrap(),
            };
            fs::create_dir(fixture.site()).unwrap();
            fs::create_dir(fixture.outside()).unwrap();
            fs::write(fixture.outside().join("private"), "private").unwrap();
            set_mode(&fixture.outside(), 0o755);
            // As e2sp makes it; also keeps it untrusted when root runs the tests.
            set_mode(&fixture.site(), 0o777);
            fixture
        }

        /// The site root.
        fn site(&self) -> PathBuf {
            self.tmp.path().join("site")
        }

        /// The directory outside the site.
        fn outside(&self) -> PathBuf {
            self.tmp.path().join("outside")
        }

        /// The site root, opened.
        fn open_site(&self) -> SafeDir {
            SafeDir::open(&self.site()).unwrap()
        }

        /// Walks `path`, relative to the fixture, which stands for `/`.
        fn walk(&self, path: &str, trusted_uid: u32) -> io::Result<SafeDir> {
            let path = Path::new(path);
            Walk::from(self.tmp.path(), trusted_uid, path, Missing::Fail).map(|walk| walk.at)
        }

        /// Moves `from` away and puts a link to [`Self::outside`] in its
        /// place, as an attacker would between two of e2sp's steps. Returns
        /// where the original is now.
        fn swap_for_link(&self, from: &Path) -> PathBuf {
            let moved = self.tmp.path().join("moved");
            fs::rename(from, &moved).unwrap();
            symlink(self.outside(), from).unwrap();
            moved
        }

        /// Asserts nothing changed in [`Self::outside`].
        fn assert_outside_untouched(&self) {
            assert_eq!(mode_of(&self.outside()), 0o755);
            assert_eq!(fs::read_dir(self.outside()).unwrap().count(), 1);
        }
    }

    /// Sets the mode of `path`.
    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    /// Permission bits of `path`.
    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// The uid running the tests.
    fn own_uid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    /// Asserts `result` refused `link` as a symlink, naming it, and returns
    /// the rest of the message.
    fn assert_link_refused<T: std::fmt::Debug>(result: io::Result<T>, link: &Path) -> String {
        let error = result.unwrap_err().to_string();
        let refusal = format!(
            "'{}' is a symbolic link; refusing to follow it",
            link.display()
        );
        match error.strip_prefix(&refusal) {
            Some(rest) => rest.to_string(),
            None => panic!("not refused as a link: {error}"),
        }
    }

    #[test]
    fn root_link_is_followed_only_where_nobody_else_can_make_one() {
        let fixture = Fixture::new();
        let link = fixture.tmp.path().join("link");
        symlink("site", &link).unwrap();
        set_mode(fixture.tmp.path(), 0o755);
        fixture.walk("link", own_uid()).unwrap();
        // Same parent, but owned by someone else than the trusted user.
        let why = assert_link_refused(fixture.walk("link", own_uid() + 1), &link);
        let parent = fixture.tmp.path().display();
        let rule = format!("'{parent}' must be owned by uid {}", own_uid() + 1);
        assert!(why.contains(&rule), "{why}");
        // The directory may be open on purpose: no advice to close it.
        assert!(
            why.contains("a real directory") && !why.contains("chmod"),
            "{why}"
        );
        for writable in [0o775, 0o757, 0o1777] {
            set_mode(fixture.tmp.path(), writable);
            let why = assert_link_refused(fixture.walk("link", own_uid()), &link);
            assert!(why.contains("must not be group/world-writable"), "{why}");
        }
    }

    /// `www` and `www/html` stand for the directories of those names in `/var`.
    fn sites_in(fixture: &Fixture, www_mode: u32) -> PathBuf {
        let www = fixture.tmp.path().join("www");
        fs::create_dir_all(www.join("html/a.test")).unwrap();
        set_mode(&www, www_mode);
        set_mode(fixture.tmp.path(), 0o755);
        www
    }

    /// Finding A: `html` replaced by a link, in a directory open to all.
    #[test]
    fn a_planted_link_above_the_site_is_refused() {
        let fixture = Fixture::new();
        let html = sites_in(&fixture, 0o777).join("html");
        fixture.walk("www/html/a.test", own_uid()).unwrap();
        fixture.swap_for_link(&html);
        fs::create_dir(fixture.outside().join("a.test")).unwrap();
        let why = assert_link_refused(fixture.walk("www/html/a.test", own_uid()), &html);
        assert!(
            why.contains("/www' must not be group/world-writable"),
            "{why}"
        );
    }

    /// Links that root made in directories of its own lead on, whatever the
    /// target looks like: relative, absolute, with `..`, through more links.
    #[test]
    fn links_of_root_above_the_site_are_followed() {
        for target in [
            "../data",
            "/data",
            "/data/../data/.",
            "/again",
            "../../data",
        ] {
            let fixture = Fixture::new();
            let www = sites_in(&fixture, 0o755);
            let data = fixture.tmp.path().join("data");
            fs::rename(www.join("html"), &data).unwrap();
            symlink("data", fixture.tmp.path().join("again")).unwrap();
            symlink(target, www.join("html")).unwrap();
            let found = fixture.walk("www/html/a.test", own_uid()).unwrap();
            assert_eq!(found.path, data.join("a.test"), "{target}");
        }
    }

    /// The directory holding the link is root's alone, but the one above it is
    /// open: others may have renamed it to the name that was asked for.
    #[test]
    fn links_behind_an_open_directory_are_refused_also_in_a_closed_one() {
        let fixture = Fixture::new();
        let link = sites_in(&fixture, 0o777).join("html/link");
        symlink("/outside", &link).unwrap();
        let why = assert_link_refused(fixture.walk("www/html/link", own_uid()), &link);
        assert!(why.contains("/www' must not"), "{why}");
        // Also if a link goes back out of it.
        symlink("www/html/../../outside", fixture.tmp.path().join("in")).unwrap();
        fixture.walk("in", own_uid()).unwrap();
    }

    #[test]
    fn a_loop_of_links_ends() {
        let fixture = Fixture::new();
        set_mode(fixture.tmp.path(), 0o755);
        symlink("two", fixture.tmp.path().join("one")).unwrap();
        symlink("one", fixture.tmp.path().join("two")).unwrap();
        let error = fixture.walk("one", own_uid()).unwrap_err().to_string();
        let reason = io::Error::from_raw_os_error(libc::ELOOP).to_string();
        assert!(error.ends_with(&reason), "{error}");
    }

    #[test]
    fn missing_directories_are_created_only_when_asked() {
        let fixture = Fixture::new();
        let path = fixture.tmp.path().join("a/b/leaf");
        let error = SafeDir::holder_of(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let (holder, name) = SafeDir::holder_or_create(&path).unwrap();
        assert_eq!(
            (holder.path.as_path(), name.to_str()),
            (path.parent().unwrap(), Some("leaf"))
        );
        assert!(holder.lacks("leaf") && holder.names().unwrap().is_empty());
    }

    /// What was swapped in for a directory just created keeps its mode.
    #[test]
    fn a_new_mode_is_set_only_on_an_empty_directory() {
        let fixture = Fixture::new();
        let set = |path: &Path| SafeDir::open(path).unwrap().set_new_mode(0o777);
        let error = set(&fixture.outside()).unwrap_err().to_string();
        assert!(error.contains("was replaced"), "{error}");
        fixture.assert_outside_untouched();
        let new = fixture.site().join("new");
        fs::create_dir(&new).unwrap();
        set(&new).unwrap();
        assert_eq!(mode_of(&new), 0o777);
    }

    /// Root's and any other user's, but not the web server user's.
    #[test]
    fn private_is_what_somebody_else_closed_to_others() {
        const WEB: u32 = 33;
        let is_private_to =
            |web_user, kind, uid, mode| is_private(&FileFacts { kind, uid, mode }, web_user);
        let private = |kind, uid, mode| is_private_to(Some(Uid::from_raw(WEB)), kind, uid, mode);
        use FileKind::{Directory, Regular};
        for (kind, mode, expected) in [
            (Regular, 0o600, true),
            (Regular, 0o640, true),
            (Regular, 0o711, true),
            (Regular, 0o644, false),
            (Regular, 0o604, false),
            (Directory, 0o700, true),
            (Directory, 0o750, true),
            (Directory, 0o751, true),
            (Directory, 0o754, true),
            (Directory, 0o755, false),
            (Directory, 0o777, false),
        ] {
            for owner in [ROOT_UID, 1000] {
                assert_eq!(private(kind, owner, mode), expected, "{kind:?} {mode:o}");
            }
            assert!(!private(kind, WEB, mode), "{kind:?} {mode:o}");
            // Without a web server user nothing is its own.
            assert_eq!(is_private_to(None, kind, WEB, mode), expected);
        }
    }

    /// The fixture stands for `/var/www/html`: a private site root is refused only
    /// where others than its owner can write to that.
    #[test]
    fn a_private_site_root_is_refused_only_where_others_could_have_moved_it() {
        let fixture = Fixture::new();
        set_mode(&fixture.site(), 0o2770);
        for (mode, refused) in [(0o755, false), (0o777, true)] {
            set_mode(fixture.tmp.path(), mode);
            let holder = fixture.walk(".", own_uid()).unwrap();
            let site = holder.subdir("site").unwrap();
            let check = |web_user| check_not_moved(&holder, &site, |f| is_private(f, web_user));
            assert_eq!(check(None).is_err(), refused, "{mode:o}");
            check(Some(Uid::from_raw(own_uid()))).unwrap();
        }
    }

    /// `/tmp` is open to all, so what is in it can have been moved there.
    #[test]
    fn a_private_directory_is_neither_handed_over_nor_removed() {
        let fixture = Fixture::new();
        let site = fixture.site();
        set_mode(&site, 0o700);
        let refusals = [
            check_hand_over(&site, None).unwrap_err(),
            hand_over_tree(&site, None, None).unwrap_err(),
            remove_site(&site, None).unwrap_err(),
        ];
        for error in refusals {
            let error = error.to_string();
            assert!(error.contains("/site' is closed to others"), "{error}");
        }
        assert!(!may_remove_site(&site, None) && site.is_dir());
        let owner = Some(Uid::from_raw(own_uid()));
        check_hand_over(&site, owner).unwrap();
        assert!(may_remove_site(&site, owner) && remove_site(&site, owner).unwrap());
    }

    /// Commands run by path are for places that only root can change.
    #[test]
    fn only_what_root_alone_can_replace_is_out_of_reach() {
        assert!(is_out_of_reach(Path::new("/etc")));
        assert!(!is_out_of_reach(Path::new("/nonexistent-e2sp/a.test")));
        let fixture = Fixture::new();
        assert!(!is_out_of_reach(&fixture.site()));
    }

    /// A file that would become readable in `wp-config.php`.
    #[test]
    fn a_shared_text_file_must_not_be_private() {
        let fixture = Fixture::new();
        fs::write(fixture.site().join("sample"), "text").unwrap();
        set_mode(&fixture.site().join("sample"), 0o600);
        let site = fixture.open_site();
        let error = site.read_shared_text_file("sample", 9, None).unwrap_err();
        assert!(error.to_string().contains("closed to others"), "{error}");
        let owner = Some(Uid::from_raw(own_uid()));
        assert_eq!(
            site.read_shared_text_file("sample", 9, owner).unwrap(),
            "text"
        );
    }

    /// What is kept is named; a kept directory is not entered.
    #[test]
    fn change_owner_leaves_out_what_it_keeps() {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.site().join("closed/inner")).unwrap();
        for name in ["closed/inner/file", "secret", "plain"] {
            fs::write(fixture.site().join(name), "").unwrap();
        }
        set_mode(&fixture.site().join("closed"), 0o700);
        set_mode(&fixture.site().join("secret"), 0o600);
        let closed = |facts: &FileFacts| facts.mode & 0o004 == 0;
        let mut kept = change_owner(&fixture.site(), None, None, closed).unwrap();
        kept.sort();
        let expected = ["closed", "secret"].map(|name| fixture.site().join(name));
        assert_eq!(kept, expected);
        set_mode(&fixture.site(), 0o700);
        let error = change_owner(&fixture.site(), None, None, closed).unwrap_err();
        assert!(error.to_string().contains("closed to others"), "{error}");
    }

    #[test]
    fn remove_tree_removes_everything_but_what_links_lead_to() {
        let fixture = Fixture::new();
        let site = fixture.site();
        fs::create_dir_all(site.join("d/".repeat(40))).unwrap();
        fs::write(site.join("d/file"), "").unwrap();
        nix::unistd::mkfifo(&site.join("fifo"), Mode::S_IRWXU).unwrap();
        symlink(fixture.outside(), site.join("d/link")).unwrap();
        symlink("/nonexistent", site.join("dangling")).unwrap();
        assert!(may_remove_site(&site, None) && remove_tree(&site).unwrap());
        assert!(fs::symlink_metadata(&site).is_err());
        assert!(may_remove_site(&site, None) && !remove_tree(&site).unwrap());
        assert!(!remove_tree(&site.join("below")).unwrap());

        symlink(fixture.outside(), &site).unwrap();
        let behind = site.join("private");
        assert_link_refused(remove_tree(&behind), &site);
        assert!(!may_remove_site(&behind, None));
        assert!(may_remove_site(&site, None) && remove_tree(&site).unwrap());
        assert!(fs::symlink_metadata(&site).is_err());
        fixture.assert_outside_untouched();
    }

    /// The error of an entry deep in the tree names it.
    /// Only the entry of the site root stays, not one of that name further down.
    #[test]
    fn empty_site_keeps_one_entry_and_follows_nothing() {
        let fixture = Fixture::new();
        let site = fixture.site();
        fs::create_dir_all(site.join("a/b")).unwrap();
        for file in ["keep.php", "other.php", "a/keep.php", "a/b/x"] {
            fs::write(site.join(file), "").unwrap();
        }
        symlink(fixture.outside(), site.join("link")).unwrap();
        let owner = Some(Uid::from_raw(own_uid()));
        for _ in 0..2 {
            empty_site(&site, owner, "keep.php").unwrap();
            assert_eq!(fixture.open_site().names().unwrap(), ["keep.php"]);
        }
        // Nothing to do there; a link is not followed, and stays.
        empty_site(&site.join("missing"), owner, "keep.php").unwrap();
        let link = fixture.swap_for_link(&site);
        empty_site(&site, owner, "keep.php").unwrap();
        assert!(link.join("keep.php").exists());
        fixture.assert_outside_untouched();
    }

    #[test]
    fn remove_tree_names_what_it_cannot_remove() {
        if own_uid() == ROOT_UID {
            return; // Modes do not stop root.
        }
        let fixture = Fixture::new();
        let closed = fixture.site().join("closed");
        fs::create_dir_all(closed.join("inner")).unwrap();
        set_mode(&closed, 0o555);
        let error = remove_tree(&fixture.site()).unwrap_err().to_string();
        assert!(error.contains("/site/closed/inner'"), "{error}");
        set_mode(&closed, 0o755);
    }

    #[test]
    fn remove_own_file_leaves_another_file_alone() {
        let fixture = Fixture::new();
        let site = fixture.open_site();
        let name = OsStr::new("new");
        let file = site.create_file(name).unwrap();
        fs::write(fixture.site().join("other"), "").unwrap();
        site.remove_own_file(OsStr::new("other"), &file).unwrap();
        assert!(!site.lacks("other"));
        site.remove_own_file(name, &file).unwrap();
        assert!(site.lacks("new"));
    }

    #[test]
    fn open_accepts_a_trailing_slash_and_names_what_is_wrong() {
        let fixture = Fixture::new();
        let site = fixture.site();
        SafeDir::open(Path::new(&format!("{}/", site.display()))).unwrap();
        for bad in ["/", "name", "a/.."] {
            let error = SafeDir::open(Path::new(bad)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
        for missing in [site.join("missing"), site.join("missing/child")] {
            let error = SafeDir::open(&missing).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert!(error.to_string().contains("/site/missing'"), "{error}");
        }
    }

    #[test]
    fn open_or_create_creates_only_a_missing_directory() {
        let fixture = Fixture::new();
        let new = fixture.tmp.path().join("new");
        for _ in 0..2 {
            SafeDir::open_or_create(&new).unwrap();
            assert!(new.is_dir());
        }
        let dangling = fixture.site().join("dangling");
        symlink(fixture.tmp.path().join("target"), &dangling).unwrap();
        assert_link_refused(SafeDir::open_or_create(&dangling), &dangling);
        assert!(!fixture.tmp.path().join("target").exists());
    }

    #[test]
    fn subdir_refuses_links_files_and_missing_entries() {
        let fixture = Fixture::new();
        let site = fixture.open_site();
        let link = fixture.site().join("link");
        symlink(fixture.outside(), &link).unwrap();
        // Inside a site nobody's ownership is to blame: only the link is named.
        assert_eq!(assert_link_refused(site.subdir("link"), &link), "");
        assert_link_refused(site.subdir_or_create("link"), &link);

        fs::write(fixture.site().join("file"), "").unwrap();
        for result in [site.subdir("file"), site.subdir_or_create("file")] {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
            assert!(error.to_string().contains("/site/file'"), "{error}");
        }
        let missing = site.subdir("missing").unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(!fixture.site().join("missing").exists());
        site.subdir_or_create("missing").unwrap();
        assert!(fixture.site().join("missing").is_dir());
        fixture.assert_outside_untouched();
    }

    /// The race itself: the directory is swapped for a link after it was
    /// opened. Every operation still lands in the original.
    #[test]
    fn operations_stay_in_the_opened_directory_after_a_swap() {
        let fixture = Fixture::new();
        let dir = fixture.open_site().subdir_or_create("content").unwrap();
        let moved = fixture.swap_for_link(&fixture.site().join("content"));

        dir.set_mode(0o700).unwrap();
        dir.subdir_or_create("sub").unwrap();
        dir.create_file(OsStr::new("new")).unwrap();
        fs::write(moved.join("text"), "original").unwrap();
        assert_eq!(dir.read_text_file("text", 100).unwrap(), "original");

        assert_eq!(mode_of(&moved), 0o700);
        assert!(moved.join("sub").is_dir() && moved.join("new").is_file());
        fixture.assert_outside_untouched();
    }

    #[test]
    fn create_file_never_replaces_or_follows() {
        let fixture = Fixture::new();
        let site = fixture.open_site();
        let target = fixture.outside().join("target");
        symlink(&target, fixture.site().join("dangling")).unwrap();
        fs::write(fixture.site().join("file"), "kept").unwrap();
        for name in ["dangling", "file"] {
            let error = site.create_file(OsStr::new(name)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{name}");
        }
        assert_eq!(
            fs::read_to_string(fixture.site().join("file")).unwrap(),
            "kept"
        );
        fixture.assert_outside_untouched();
    }

    #[test]
    fn edit_file_replaces_the_file_and_keeps_its_mode() {
        let fixture = Fixture::new();
        let (site, path) = (fixture.open_site(), fixture.site().join("text"));
        fs::write(&path, "old").unwrap();
        // Never the setuid bit.
        set_mode(&path, 0o4640);
        let reader = File::open(&path).unwrap();
        let edit = |text: &[u8]| Ok(Some([text, b" and new"].concat()));
        site.edit_file("text", ".temp", 100, edit).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "old and new");
        assert_eq!(mode_of(&path), 0o640);
        assert!(!fixture.site().join(".temp").exists());
        // Whoever has it open reads the old one to the end.
        assert_eq!(io::read_to_string(reader).unwrap(), "old");

        let inode = fs::metadata(&path).unwrap().ino();
        let nothing = |_: &[u8]| Ok(None);
        site.edit_file("text", ".temp", 100, nothing).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    }

    /// After each failure the file is what it was, and no temporary one is left.
    #[test]
    fn edit_file_changes_nothing_if_it_fails() {
        let fixture = Fixture::new();
        let (site, path) = (fixture.open_site(), fixture.site().join("text"));
        fs::write(&path, "old").unwrap();
        let edited = |_: &[u8]| Ok(Some(b"new".to_vec()));

        let refused = |_: &[u8]| Err(io::Error::other("refused"));
        let error = site.edit_file("text", ".temp", 100, refused);
        assert_eq!(error.unwrap_err().to_string(), "refused");
        let error = site.edit_file("text", ".temp", 2, edited).unwrap_err();
        assert!(error.to_string().contains("larger than 2"), "{error}");
        // Somebody puts his own file there while it is being edited.
        let swapped = |_: &[u8]| {
            fs::remove_file(&path)?;
            fs::write(&path, "his")?;
            Ok(Some(b"new".to_vec()))
        };
        let error = site.edit_file("text", ".temp", 100, swapped);
        let error = error.unwrap_err().to_string();
        assert!(error.contains("just replaced it"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "his");
        assert!(!fixture.site().join(".temp").exists());

        // Neither the file nor the temporary one may be a link.
        let private = fixture.outside().join("private");
        symlink(&private, fixture.site().join(".temp")).unwrap();
        let error = site.edit_file("text", ".temp", 100, edited);
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        let error = site.edit_file(".temp", ".other", 100, edited);
        assert_link_refused(error, &fixture.site().join(".temp"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "his");
        fixture.assert_outside_untouched();
    }

    /// A FIFO without a writer would block a plain open forever.
    #[test]
    fn read_text_file_refuses_everything_but_a_plain_file() {
        let fixture = Fixture::new();
        let site = fixture.open_site();
        let private = fixture.outside().join("private");
        let at = |name: &str| fixture.site().join(name);
        symlink(&private, at("link")).unwrap();
        assert_link_refused(site.read_text_file("link", 100), &at("link"));

        fs::hard_link(&private, at("hard")).unwrap();
        nix::unistd::mkfifo(&at("fifo"), Mode::S_IRWXU).unwrap();
        fs::create_dir(at("dir")).unwrap();
        for (name, why) in [
            ("hard", "has more than one hard link"),
            ("fifo", "is not a regular file"),
            ("dir", "is not a regular file"),
        ] {
            let error = site.read_text_file(name, 100).unwrap_err().to_string();
            assert_eq!(error, format!("'{}' {why}", at(name).display()));
        }
        let missing = site.read_text_file("missing", 100).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn read_text_file_limits_size_and_needs_utf8() {
        let fixture = Fixture::new();
        let site = fixture.open_site();
        fs::write(fixture.site().join("text"), "12345").unwrap();
        assert_eq!(site.read_text_file("text", 5).unwrap(), "12345");
        let error = site.read_text_file("text", 4).unwrap_err().to_string();
        assert!(error.ends_with("is larger than 4 bytes"), "{error}");
        fs::write(fixture.site().join("binary"), [0xff, 0xfe]).unwrap();
        let error = site.read_text_file("binary", 5).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    /// The link to its own parent is a loop, and thus an error, only for a walk
    /// that follows links. The two deep branches need more open directories
    /// than any `max_open` limit below their depth allows: the second one
    /// would then have lost its parent handle, which is an error too.
    #[test]
    fn chown_tree_never_follows_links_nor_closes_parents() {
        let fixture = Fixture::new();
        let site = fixture.site();
        symlink(".", site.join("loop")).unwrap();
        for branch in ["one", "two"] {
            fs::create_dir_all(site.join(branch).join("d/".repeat(40))).unwrap();
        }
        chown_tree(&site, None, None).unwrap();
    }

    /// The OS error and a readable path, whatever was planted in the tree.
    #[test]
    fn walk_errors_name_the_cause_and_a_short_clean_path() {
        let fixture = Fixture::new();
        let deep = "d/".repeat(500);
        let dir = fixture.site().join("a\nb");
        fs::create_dir(&dir).unwrap();
        let mut entries = Cursor::builder().min_depth(1).build(fixture.site());
        assert!(entries.next().unwrap().is_ok());
        fs::remove_dir(&dir).unwrap();
        let error = walk_error(Path::new("/base"), entries.next().unwrap().unwrap_err());
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let error = error.to_string();
        assert!(
            error.contains("/site/a b': ") && error.contains("os error 2"),
            "{error}"
        );

        let denied = io::Error::from_raw_os_error(libc::EMFILE);
        let error = name_path(Path::new(&deep), denied).to_string();
        assert!(
            error.len() < 500 && error.contains("Too many open files"),
            "{error}"
        );
    }

    #[test]
    fn chown_tree_passes_links_and_special_files() {
        let fixture = Fixture::new();
        let nested = fixture.site().join("a/b");
        fs::create_dir_all(&nested).unwrap();
        symlink("/nonexistent", nested.join("dangling")).unwrap();
        symlink(fixture.outside(), nested.join("link")).unwrap();
        nix::unistd::mkfifo(&nested.join("fifo"), Mode::S_IRWXU).unwrap();
        chown_tree(&fixture.site(), None, None).unwrap();
    }

    #[test]
    fn chown_tree_refuses_a_planted_root_link_and_a_missing_root() {
        let fixture = Fixture::new();
        let link = fixture.site().join("link");
        symlink(fixture.outside(), &link).unwrap();
        assert_link_refused(chown_tree(&link, None, None), &link);
        let missing = chown_tree(&fixture.site().join("missing"), None, None).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    /// Only root may give a file away, so for anyone else "skipped" (`Ok`)
    /// and "changed" (`EPERM`) are told apart without privileges.
    #[test]
    fn chown_entry_skips_links_and_vanished_entries() {
        let fixture = Fixture::new();
        // Not the hard-linked file: its link count alone would protect it.
        let private = fixture.outside().join("private");
        symlink(&private, fixture.site().join("link")).unwrap();
        symlink(fixture.outside(), fixture.site().join("dir-link")).unwrap();
        let linked = fixture.tmp.path().join("linked");
        fs::write(&linked, "").unwrap();
        fs::hard_link(&linked, fixture.site().join("hard")).unwrap();
        fs::write(fixture.site().join("plain"), "").unwrap();
        let site = fixture.open_site();
        let other = Some(Uid::from_raw(own_uid() + 1));
        let chown = |name: &str| chown_entry(&site.dir, OsStr::new(name), other, None, |_| false);
        for skipped in ["link", "dir-link", "hard", "missing"] {
            chown(skipped).unwrap();
        }
        for kept in [&private, &fixture.outside(), &linked] {
            assert_eq!(fs::metadata(kept).unwrap().uid(), own_uid());
        }
        assert_eq!(chown("plain").is_ok(), own_uid() == ROOT_UID);
    }

    #[test]
    fn may_change_owner_needs_a_single_link_except_for_directories() {
        let fixture = Fixture::new();
        let at = |name: &str| fixture.site().join(name);
        let allowed = |name: &str| may_change_owner(&fs::symlink_metadata(at(name)).unwrap());
        fs::create_dir_all(at("dir/sub")).unwrap();
        fs::write(at("plain"), "").unwrap();
        fs::write(at("one"), "").unwrap();
        fs::hard_link(at("one"), at("two")).unwrap();
        symlink(at("plain"), at("link")).unwrap();
        assert!(allowed("dir") && allowed("plain"));
        assert!(!allowed("one") && !allowed("two") && !allowed("link"));
    }

    /// A directory removed right after the walk listed it is skipped; one
    /// swapped for a link stops the walk instead of leading it outside.
    #[test]
    fn walk_skips_a_vanished_directory_but_not_a_swapped_one() {
        for swapped in [false, true] {
            let fixture = Fixture::new();
            let dir = fixture.site().join("dir");
            fs::create_dir(&dir).unwrap();
            let mut entries = Cursor::builder().min_depth(1).build(fixture.site());
            assert!(entries.next().unwrap().is_ok());
            if swapped {
                fixture.swap_for_link(&dir);
            } else {
                fs::remove_dir(&dir).unwrap();
            }
            let error = entries.next().unwrap().unwrap_err();
            assert_eq!(vanished(&error), !swapped, "{error}");
        }
        let mut missing_root = Cursor::new("/nonexistent-e2sp");
        assert!(!vanished(&missing_root.next().unwrap().unwrap_err()));
    }

    #[test]
    fn open_dir_nofollow_refuses_links_also_with_a_trailing_slash() {
        let fixture = Fixture::new();
        let link = fixture.site().join("link");
        symlink(fixture.outside(), &link).unwrap();
        open_dir_nofollow(&fixture.outside()).unwrap();
        open_dir_nofollow(&link).unwrap_err();
        open_dir_nofollow(Path::new(&format!("{}/", link.display()))).unwrap_err();
    }
}
