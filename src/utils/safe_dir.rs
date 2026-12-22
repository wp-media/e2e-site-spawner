//! Root's file operations inside a site directory, through directory handles.
//!
//! A site root is `0777` and its PHP runs as `www-data`, so any local user
//! can replace any entry in it at any moment. A path-based call (`chmod`,
//! `chown`, `open`) would then follow a planted symlink out of the site, and
//! checking first does not help: the entry can be swapped in between. Here
//! every component below the site root is opened with `O_NOFOLLOW`, relative
//! to its parent's handle, and changed through the handle.
//!
//! **Trust boundary:** everything above the site root (`/var/www/html`). The
//! site root itself may be a symlink only if its parent directory is
//! root-owned and not group/world-writable, i.e. only root can have put it
//! there. The directories behind such a link are the admin's responsibility.
//!
//! **Hard links** cannot be told apart from the original by opening them, so
//! files with more than one link are neither read nor handed over. A user who
//! can drop the extra link between the open and the check defeats that; it
//! takes `fs.protected_hardlinks=0` (systemd sets `1`) to link a file they do
//! not own in the first place.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::AtFlags;
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{Gid, Uid, fchown, fchownat};
use walkdir::OpenOptions;
use walkdir::cursor::{Cursor, Dir};
use walkdir::os::unix::{MetadataExt as _, OpenOptionsExt as _};

use crate::utils::trust::{FileFacts, FileKind, ROOT_UID, check_dir_trust};

/// An open directory and the path it was opened by (for messages only).
///
/// Every error names the path it is about.
#[derive(Debug)]
pub(crate) struct SafeDir {
    /// The handle all operations go through.
    dir: Dir,
    /// Where it was found.
    path: PathBuf,
}

/// A directory entry about to be opened, from [`locate`].
struct Location {
    /// The directory holding it.
    parent: SafeDir,
    /// Its name.
    name: OsString,
    /// Whether it may be a symlink (see the module's trust boundary).
    follow: bool,
}

impl SafeDir {
    /// Opens the site root `path` (see the module's trust boundary).
    ///
    /// # Arguments
    ///
    /// * `path` - A directory other than `/`.
    ///
    /// # Errors
    ///
    /// It is missing, not a directory, or a symlink that others may have made.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Self::open_trusting(path, ROOT_UID)
    }

    /// [`Self::open`], creating `path` first if it is missing (its parent
    /// must exist).
    ///
    /// # Arguments
    ///
    /// * `path` - A directory other than `/`.
    ///
    /// # Errors
    ///
    /// As [`Self::open`], or it cannot be created.
    pub(crate) fn open_or_create(path: &Path) -> io::Result<Self> {
        let at = locate(path, ROOT_UID)?;
        at.parent.create_dir_if_missing(&at.name)?;
        at.parent.open_child(&at.name, at.follow)
    }

    /// [`Self::open`] with an injectable trusted owner.
    ///
    /// # Arguments
    ///
    /// * `path` - A directory other than `/`.
    /// * `trusted_uid` - Who may own a parent directory whose links are followed.
    ///
    /// # Errors
    ///
    /// See [`Self::open`].
    fn open_trusting(path: &Path, trusted_uid: u32) -> io::Result<Self> {
        let at = locate(path, trusted_uid)?;
        at.parent.open_child(&at.name, at.follow)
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
    pub(crate) fn subdir(&self, name: &str) -> io::Result<Self> {
        self.open_child(OsStr::new(name), false)
    }

    /// [`Self::subdir`], creating it first (umask default mode) if missing.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    ///
    /// # Errors
    ///
    /// As [`Self::subdir`], or it cannot be created.
    pub(crate) fn subdir_or_create(&self, name: &str) -> io::Result<Self> {
        self.create_dir_if_missing(OsStr::new(name))?;
        self.subdir(name)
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
        let mut text = String::new();
        // One byte more than allowed tells "too large" from "exactly at the limit".
        file.take(max_bytes + 1)
            .read_to_string(&mut text)
            .map_err(|e| name_path(&path, e))?;
        if text.len() as u64 > max_bytes {
            return refuse(&format!("is larger than {max_bytes} bytes"));
        }
        Ok(text)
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

    /// Creates the subdirectory `name` unless something already has that name.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    ///
    /// # Errors
    ///
    /// The `mkdirat(2)` error, except `AlreadyExists`.
    fn create_dir_if_missing(&self, name: &OsStr) -> io::Result<()> {
        match self.dir.create_dir(name) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                Err(name_path(&self.path.join(name), e))
            }
            _ => Ok(()),
        }
    }

    /// Opens the subdirectory `name`.
    ///
    /// # Arguments
    ///
    /// * `name` - A single file name.
    /// * `follow` - Whether it may be a symlink.
    ///
    /// # Errors
    ///
    /// The `openat(2)` error; a refused symlink is named as such.
    fn open_child(&self, name: &OsStr, follow: bool) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        if !follow {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        match self.dir.open_dir_with(name, &options) {
            Ok(dir) => Ok(Self {
                dir,
                path: self.path.join(name),
            }),
            Err(e) if follow => Err(name_path(&self.path.join(name), e)),
            Err(e) => Err(self.explain_refusal(name, e)),
        }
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
        if is_link {
            return io::Error::other(format!(
                "'{}' is a symbolic link; refusing to follow it",
                path.display()
            ));
        }
        name_path(&path, error)
    }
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

/// Prefixes `error` with the path it is about, keeping its kind.
///
/// # Arguments
///
/// * `path` - The file or directory.
/// * `error` - What went wrong with it.
fn name_path(path: &Path, error: impl Into<io::Error>) -> io::Error {
    let error = error.into();
    io::Error::new(error.kind(), format!("'{}': {error}", path.display()))
}

/// Opens the parent of `path` and decides whether `path` may be a symlink.
///
/// Decided on the parent's handle, which the caller then opens `path`
/// through, so the answer cannot go stale.
///
/// # Arguments
///
/// * `path` - A path with a parent and a final name.
/// * `trusted_uid` - Who must own the parent for links in it to be followed.
///
/// # Errors
///
/// `InvalidInput` for `/`, a bare name or a path ending in `..`, or the
/// parent cannot be opened.
fn locate(path: &Path, trusted_uid: u32) -> io::Result<Location> {
    let parent_path = path.parent().filter(|p| !p.as_os_str().is_empty());
    let (Some(parent_path), Some(name)) = (parent_path, path.file_name()) else {
        let error = io::Error::from(io::ErrorKind::InvalidInput);
        return Err(name_path(path, error));
    };
    let dir = Dir::open(parent_path).map_err(|e| name_path(parent_path, e))?;
    let meta = dir.self_metadata().map_err(|e| name_path(parent_path, e))?;
    let facts = FileFacts {
        kind: FileKind::Directory,
        uid: meta.uid(),
        mode: meta.mode() & 0o7777,
    };
    Ok(Location {
        parent: SafeDir {
            dir,
            path: parent_path.to_path_buf(),
        },
        name: name.to_os_string(),
        follow: check_dir_trust(&facts, trusted_uid).is_ok(),
    })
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
    let at = locate(path, ROOT_UID)?;
    let root = at.parent.open_child(&at.name, at.follow)?;
    fchown(&root.dir, uid, gid).map_err(|e| name_path(path, e))?;

    // `max_open` must stay unlimited (the default): with a limit the walk
    // reopens directories by path, which follows planted links.
    let mut entries = Cursor::builder()
        .min_depth(1)
        .follow_root_links(at.follow)
        .build_at(at.parent.dir, at.name);
    while let Some(entry) = entries.next() {
        let entry = match entry {
            Err(e) if vanished(&e) => continue,
            entry => entry?,
        };
        let name = entry.dir_entry().file_name();
        let parent = entry
            .parent()
            .ok_or_else(|| io::Error::other("directory walk lost its parent handle"))?;
        chown_entry(parent, name, uid, gid).map_err(|e| name_path(entry.dir_entry().path(), e))?;
    }
    Ok(())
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
/// * `uid`, `gid` - See [`chown_tree`].
///
/// # Errors
///
/// The `openat(2)`, `fstat(2)` or `fchownat(2)` error, except `NotFound` on open.
fn chown_entry(parent: &Dir, name: &OsStr, uid: Option<Uid>, gid: Option<Gid>) -> io::Result<()> {
    let entry = match open_entry(parent, name, libc::O_PATH) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        entry => entry?,
    };
    if !may_change_owner(&entry.metadata()?) {
        return Ok(());
    }
    fchownat(&entry, "", uid, gid, AtFlags::AT_EMPTY_PATH)?;
    Ok(())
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

    /// Asserts `result` refused `link` as a symlink, naming it.
    fn assert_link_refused<T: std::fmt::Debug>(result: io::Result<T>, link: &Path) {
        assert_eq!(
            result.unwrap_err().to_string(),
            format!(
                "'{}' is a symbolic link; refusing to follow it",
                link.display()
            )
        );
    }

    #[test]
    fn root_link_is_followed_only_where_nobody_else_can_make_one() {
        let fixture = Fixture::new();
        let link = fixture.tmp.path().join("link");
        symlink(fixture.site(), &link).unwrap();
        set_mode(fixture.tmp.path(), 0o755);
        SafeDir::open_trusting(&link, own_uid()).unwrap();
        // Same parent, but owned by someone else than the trusted user.
        assert_link_refused(SafeDir::open_trusting(&link, own_uid() + 1), &link);
        for writable in [0o775, 0o757, 0o1777] {
            set_mode(fixture.tmp.path(), writable);
            assert_link_refused(SafeDir::open_trusting(&link, own_uid()), &link);
        }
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
        assert_link_refused(site.subdir("link"), &link);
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
        // World-writable, so not trusted whoever runs the tests.
        set_mode(&fixture.site(), 0o777);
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
        let private = fixture.outside().join("private");
        symlink(&private, fixture.site().join("link")).unwrap();
        fs::hard_link(&private, fixture.site().join("hard")).unwrap();
        fs::write(fixture.site().join("plain"), "").unwrap();
        let site = fixture.open_site();
        let other = Some(Uid::from_raw(own_uid() + 1));
        let chown = |name: &str| chown_entry(&site.dir, OsStr::new(name), other, None);
        for skipped in ["link", "hard", "missing"] {
            chown(skipped).unwrap();
        }
        assert_eq!(fs::metadata(&private).unwrap().uid(), own_uid());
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
