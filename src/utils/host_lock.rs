//! One lock per host: e2sp runs that change something take turns
//! ([`crate::utils::host_lock::with_lock`]).
//!
//! The lock is `flock` on an open file, never the file itself or its content:
//! the kernel frees it when the owner ends, however that happens (return,
//! panic, `process::exit`, signal, `kill -9`). std opens files close-on-exec,
//! so no child process holds on to it either.
//!
//! The file is never deleted: a run that waits on a deleted one and a run that
//! creates the next would both go on. Its content only tells people who is
//! active. Nothing is decided from it, and it counts as untrusted text.

use std::fs::{File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::utils::term::err;
use crate::utils::untrusted::clean_line;

/// Pause between two attempts to get the lock.
const POLL: Duration = Duration::from_millis(500);

/// Most bytes read of the active run's [`Entry`].
const ENTRY_LIMIT: u64 = 1024;

/// The lock, held until this is dropped or the process ends. Private: outside
/// this module only [`with_lock`] takes it, so nobody can drop it too early.
#[derive(Debug)]
#[must_use = "dropping it frees the lock"]
struct HostLock {
    /// The locked file. Closing it frees the lock.
    _file: File,
}

/// Why there is no lock.
#[derive(Debug)]
pub enum LockError {
    /// Another run had it all the time.
    Busy {
        /// That run, from [`active_run`].
        active: String,
        /// How long this run waited.
        waited: Duration,
    },
    /// The lock file cannot be used.
    Unusable {
        /// The lock file.
        path: PathBuf,
        /// Why not.
        cause: io::Error,
    },
}

impl std::fmt::Display for LockError {
    /// One line without a final period.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy { active, waited } if waited.is_zero() => {
                write!(f, "Another e2sp run is active{active}")
            }
            Self::Busy { active, waited } => write!(
                f,
                "Another e2sp run is still active after {} s of waiting{active}",
                waited.as_secs()
            ),
            Self::Unusable { path, cause } => {
                write!(f, "Cannot use the lock file {}: {cause}", path.display())
            }
        }
    }
}

impl std::error::Error for LockError {}

/// Runs `work` while this process has the lock, whatever `work` does; also a
/// panic in it frees the lock.
///
/// # Arguments
///
/// * `path`, `task`, `wait` - See [`acquire`].
/// * `work` - Everything that needs the lock.
///
/// # Errors
///
/// See [`acquire`]; `work` was not called then.
pub fn with_lock<T>(
    path: &Path,
    task: &str,
    wait: Duration,
    work: impl FnOnce() -> T,
) -> Result<T, LockError> {
    let lock = acquire(path, task, wait)?;
    let result = work();
    drop(lock); // Said explicitly, so that `lock` must live until here.
    Ok(result)
}

/// Takes the lock, waiting for its turn if another run has it. A run that waits
/// says so once on stderr. Runs that wait are not served in order.
///
/// # Arguments
///
/// * `path` - The lock file; created if missing.
/// * `task` - What this run does, for the runs that wait for it.
/// * `wait` - Longest wait; zero tries once.
///
/// # Errors
///
/// [`LockError::Busy`] after `wait`, [`LockError::Unusable`] at once.
fn acquire(path: &Path, task: &str, wait: Duration) -> Result<HostLock, LockError> {
    let since = Instant::now();
    if let Some(lock) = try_acquire(path, task)? {
        return Ok(lock);
    }
    if !wait.is_zero() {
        err!("Waiting for another e2sp run{}...", active_run(path));
    }
    loop {
        let left = wait.saturating_sub(since.elapsed());
        if left.is_zero() {
            let active = active_run(path);
            return Err(LockError::Busy {
                active,
                waited: wait,
            });
        }
        thread::sleep(left.min(POLL));
        if let Some(lock) = try_acquire(path, task)? {
            return Ok(lock);
        }
    }
}

/// One attempt to take the lock; on success the file tells who has it. Opens
/// the file each time: a waiting run then follows if somebody replaced it.
///
/// # Arguments
///
/// See [`acquire`].
///
/// # Returns
///
/// `None` if another run has the lock.
///
/// # Errors
///
/// [`LockError::Unusable`].
fn try_acquire(path: &Path, task: &str) -> Result<Option<HostLock>, LockError> {
    let unusable = |cause| LockError::Unusable {
        path: path.to_path_buf(),
        cause,
    };
    let file = open(path).map_err(unusable)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(e)) => return Err(unusable(e)),
    }
    // Information only: without it, runs that wait cannot name this one.
    let _ = Entry::of_this_run(task).write(&file);
    Ok(Some(HostLock { _file: file }))
}

/// Opens the lock file, or creates it, for root only ([`keep_private`]). Never
/// follows a symlink, never blocks, and leaves the content alone: it may be
/// another run's.
///
/// # Errors
///
/// The open error, or why the file cannot be trusted.
fn open(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            // Its own text speaks of "too many levels".
            Some(libc::ELOOP) => io::Error::other("it is a symbolic link"),
            _ => e,
        })?;
    keep_private(&file)?;
    Ok(file)
}

/// Makes sure that from now on nobody else can open the lock file: whoever can,
/// even only to read, can lock it and block every run. Somebody who opened it
/// before still can.
///
/// # Arguments
///
/// * `file` - The opened file. A wider mode is tightened to 0600, through the
///   descriptor, so nothing else can be hit.
///
/// # Errors
///
/// It is not a regular file, belongs to another user ([`check_owner`]), or its
/// mode cannot be changed.
fn keep_private(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    check_owner(metadata.uid(), nix::unistd::geteuid().as_raw())?;
    if metadata.mode() & 0o077 != 0 {
        file.set_permissions(Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Refuses a file whose owner could open it, or widen its mode, at any time
/// (pure).
///
/// # Arguments
///
/// * `owner` - Uid of the file.
/// * `this_run` - Effective uid of this process, i.e. root.
///
/// # Errors
///
/// They differ.
fn check_owner(owner: u32, this_run: u32) -> io::Result<()> {
    if owner == this_run {
        return Ok(());
    }
    let text = format!("it belongs to uid {owner}, not to uid {this_run}");
    Err(io::Error::other(text))
}

/// The run that has the lock, for messages: ` (pid …, …, running for … s)`, or
/// nothing if the file does not tell.
///
/// # Arguments
///
/// * `path` - The lock file.
fn active_run(path: &Path) -> String {
    let entry = open(path).ok().and_then(Entry::read);
    entry.map_or_else(String::new, |entry| {
        format!(" ({})", entry.describe(unix_now()))
    })
}

/// Seconds since 1970 by the wall clock, the only one two processes share.
fn unix_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}

/// Content of the lock file: `<pid> <start, Unix seconds> <task>` and a line
/// feed.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    /// Process id of the run.
    pid: u32,
    /// When it got the lock.
    started: u64,
    /// Command and site name.
    task: String,
}

impl Entry {
    /// The entry of this process, which starts now.
    fn of_this_run(task: &str) -> Self {
        Self {
            pid: std::process::id(),
            started: unix_now(),
            task: task.to_string(),
        }
    }

    /// Replaces the content of `file`, just opened.
    ///
    /// # Errors
    ///
    /// The I/O error; the file is empty or incomplete then.
    fn write(&self, mut file: &File) -> io::Result<()> {
        // First: the end of a longer old entry must not stay.
        file.set_len(0)?;
        let line = format!("{} {} {}\n", self.pid, self.started, self.task);
        file.write_all(line.as_bytes())
    }

    /// The entry in `source`; `None` if there is none or it is damaged.
    fn read(source: impl Read) -> Option<Self> {
        let mut bytes = Vec::new();
        source.take(ENTRY_LIMIT).read_to_end(&mut bytes).ok()?;
        Self::parse(&String::from_utf8_lossy(&bytes))
    }

    /// Parses `content` (pure). Its task comes back safe to print.
    fn parse(content: &str) -> Option<Self> {
        let mut fields = content.lines().next()?.splitn(3, ' ');
        Some(Self {
            pid: fields.next()?.parse().ok()?,
            started: fields.next()?.parse().ok()?,
            task: clean_line(fields.next()?),
        })
    }

    /// The entry for people (pure).
    ///
    /// # Arguments
    ///
    /// * `now` - Unix seconds. A clock that was set back gives 0 s.
    fn describe(&self, now: u64) -> String {
        let seconds = now.saturating_sub(self.started);
        format!("pid {}, {}, running for {seconds} s", self.pid, self.task)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};

    /// Long enough for a lock that is free or about to be. Not zero after a
    /// release: a child that another test forks meanwhile holds a copy of the
    /// descriptor until its `exec`.
    const SOON: Duration = Duration::from_secs(20);

    /// A directory and the path of a lock file in it, which does not exist.
    fn lock_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("e2sp.lock");
        (dir, path)
    }

    /// The text of the error `acquire` gives for `path`.
    fn unusable(path: &Path) -> String {
        let error = acquire(path, "x", SOON).unwrap_err();
        assert!(matches!(error, LockError::Unusable { .. }), "{error}");
        let text = error.to_string();
        let prefix = format!("Cannot use the lock file {}: ", path.display());
        text.strip_prefix(&prefix).unwrap().to_string()
    }

    #[test]
    fn a_free_lock_is_taken_at_once_and_names_its_owner() {
        let (_dir, path) = lock_path();
        let _lock = acquire(&path, "spawn a.test", Duration::ZERO).unwrap();
        let entry = Entry::read(File::open(&path).unwrap()).unwrap();
        assert_eq!(entry.pid, std::process::id());
        assert_eq!(entry.task, "spawn a.test");
        assert!(unix_now().abs_diff(entry.started) < 60);
        let mode = path.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_held_lock_is_busy_and_keeps_its_entry() {
        let (_dir, path) = lock_path();
        let _lock = acquire(&path, "spawn a.test", Duration::ZERO).unwrap();
        let before = std::fs::read(&path).unwrap();
        let error = acquire(&path, "delete b.test", Duration::ZERO).unwrap_err();
        let expected = format!(
            "Another e2sp run is active (pid {}, spawn a.test, running for ",
            std::process::id()
        );
        assert!(error.to_string().starts_with(&expected), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_wait_ends_at_its_limit() {
        let (_dir, path) = lock_path();
        let _lock = acquire(&path, "x", Duration::ZERO).unwrap();
        // Not a multiple of the pause: the last one is shorter.
        let wait = POLL + POLL / 2;
        let since = Instant::now();
        let error = acquire(&path, "y", wait).unwrap_err();
        assert!(since.elapsed() >= wait);
        assert!(matches!(error, LockError::Busy { waited, .. } if waited == wait));
    }

    #[test]
    fn a_waiting_run_goes_on_after_the_release() {
        let (_dir, path) = lock_path();
        let lock = acquire(&path, "x", Duration::ZERO).unwrap();
        thread::scope(|scope| {
            let waiting = scope.spawn(|| acquire(&path, "y", SOON));
            thread::sleep(POLL / 2);
            assert!(!waiting.is_finished());
            drop(lock);
            let _lock = waiting.join().unwrap().unwrap();
        });
    }

    /// `work` runs with the lock, and only with it.
    #[test]
    fn work_has_the_lock_until_it_returns() {
        let (_dir, path) = lock_path();
        let try_it = || acquire(&path, "y", Duration::ZERO);
        let during = with_lock(&path, "x", Duration::ZERO, try_it).unwrap();
        assert!(matches!(during, Err(LockError::Busy { .. })), "{during:?}");
        let _lock = acquire(&path, "y", SOON).unwrap();
        let refused = with_lock(&path, "z", Duration::ZERO, || unreachable!("no lock"));
        assert!(matches!(refused, Err(LockError::Busy { .. })));
    }

    #[test]
    fn a_file_open_to_others_is_tightened() {
        let (_dir, path) = lock_path();
        for mode in [0o644, 0o666, 0o604, 0o620] {
            std::fs::write(&path, "").unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            let _lock = acquire(&path, "x", SOON).unwrap();
            assert_eq!(path.metadata().unwrap().mode() & 0o7777, 0o600, "{mode:o}");
        }
    }

    #[test]
    fn a_file_of_another_user_is_refused() {
        check_owner(0, 0).unwrap();
        let error = check_owner(65534, 0).unwrap_err();
        assert_eq!(error.to_string(), "it belongs to uid 65534, not to uid 0");
    }

    #[test]
    fn a_panic_frees_the_lock() {
        let (_dir, path) = lock_path();
        let owner = path.clone();
        let panicked = std::panic::catch_unwind(move || {
            let _lock = acquire(&owner, "x", Duration::ZERO).unwrap();
            panic!("test");
        });
        assert!(panicked.is_err());
        let _lock = acquire(&path, "y", SOON).unwrap();
    }

    /// Path of the lock file for [`owner_helper`].
    const OWNER_ENV: &str = "E2SP_TEST_LOCK_OWNER";

    /// Not a test by itself: the process that the next test kills. Takes the
    /// lock, starts a child and prints the child's pid.
    #[test]
    fn owner_helper() {
        let Some(path) = std::env::var_os(OWNER_ENV) else {
            return;
        };
        let _lock = acquire(Path::new(&path), "x", Duration::ZERO).unwrap();
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        err!("child {}", child.id());
        child.wait().unwrap();
    }

    /// `kill -9` of the owner frees the lock although its child lives on.
    #[test]
    fn a_killed_owner_frees_the_lock_while_its_child_lives() {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;
        use std::io::{BufRead, BufReader};
        let (_dir, path) = lock_path();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .args(["utils::host_lock::tests::owner_helper", "--exact"])
            .arg("--nocapture")
            .env(OWNER_ENV, &path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(owner.stderr.take().unwrap());
        let child = stderr
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.strip_prefix("child ")?.parse().ok());
        let busy = acquire(&path, "y", Duration::ZERO);
        owner.kill().unwrap();
        owner.wait().unwrap();
        let child = Pid::from_raw(child.expect("the helper started its child"));
        let freed = acquire(&path, "y", SOON);
        let child_lived = kill(child, None).is_ok();
        let _ = kill(child, Signal::SIGKILL);
        assert!(matches!(busy, Err(LockError::Busy { .. })), "{busy:?}");
        assert!(child_lived);
        let _lock = freed.unwrap();
    }

    #[test]
    fn a_short_entry_replaces_a_long_one() {
        let (_dir, path) = lock_path();
        std::fs::write(&path, "old ".repeat(500)).unwrap();
        let _lock = acquire(&path, "x", Duration::ZERO).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.ends_with(" x\n") && content.len() < 40, "{content}");
    }

    #[test]
    fn an_odd_file_is_refused_and_left_alone() {
        let (dir, path) = lock_path();
        let target = dir.path().join("target");
        std::fs::write(&target, "precious").unwrap();
        symlink(&target, &path).unwrap();
        assert_eq!(unusable(&path), "it is a symbolic link");
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");

        std::fs::remove_file(&path).unwrap();
        symlink(dir.path().join("missing"), &path).unwrap();
        assert_eq!(unusable(&path), "it is a symbolic link");
        assert!(!dir.path().join("missing").exists());

        std::fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert_eq!(unusable(&path), "it is not a regular file");

        assert!(unusable(dir.path()).starts_with("Is a directory"));
        let missing = dir.path().join("no-run/e2sp.lock");
        assert!(unusable(&missing).starts_with("No such file or directory"));
    }

    #[test]
    fn a_damaged_entry_is_no_entry() {
        for content in [
            "",
            "\n",
            "12",
            "12 5",
            "x 5 spawn a",
            "12 -5 spawn a",
            "12  spawn",
        ] {
            assert_eq!(Entry::parse(content), None, "{content:?}");
        }
        let (_dir, path) = lock_path();
        std::fs::write(&path, b"\xff\0").unwrap();
        assert_eq!(active_run(&path), "");
        assert_eq!(active_run(Path::new("/missing/e2sp.lock")), "");
    }

    #[test]
    fn an_entry_is_safe_to_print_and_cut() {
        let entry = Entry::parse("7 5 spawn \u{1b}[31ma\u{202e}\u{7}\nsecond line").unwrap();
        assert_eq!(entry.task, "spawn a\\u{202e}");
        let long = format!("7 5 {}", "x".repeat(5000));
        let task = Entry::read(long.as_bytes()).unwrap().task;
        assert_eq!(task.len(), 1024 - "7 5 ".len());
    }

    #[test]
    fn an_entry_is_described_with_its_age() {
        let entry = Entry::parse("1234 1000 spawn shop.example.com\n").unwrap();
        assert_eq!(
            entry.describe(1095),
            "pid 1234, spawn shop.example.com, running for 95 s"
        );
        assert!(entry.describe(10).ends_with("running for 0 s"));
    }

    #[test]
    fn busy_says_how_long_it_waited() {
        let busy = |seconds| LockError::Busy {
            active: " (pid 1)".into(),
            waited: Duration::from_secs(seconds),
        };
        assert_eq!(busy(0).to_string(), "Another e2sp run is active (pid 1)");
        assert_eq!(
            busy(5).to_string(),
            "Another e2sp run is still active after 5 s of waiting (pid 1)"
        );
    }
}
