//! Sandboxed WP-CLI runner: executes `wp` (and PHP preflight checks) as the
//! web server user for one site.
//!
//! Every command is launched as
//!
//! ```text
//! /usr/sbin/runuser -u www-data -- /usr/bin/env -i PATH=… HOME=<state>/home
//!   WP_CLI_CACHE_DIR=<state>/cache WP_CLI_CONFIG_PATH=/dev/null
//!   WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1 WP_CLI_FORCE_USER_LOGIN=1
//!   WP_CLI_PACKAGES_DIR=/dev/null/packages
//!   <php_bin> /usr/local/bin/wp --path=<site_root> --skip-packages <args…>   (cwd = /)
//! ```
//!
//! so WordPress/plugin PHP never runs as root, the root environment is not
//! inherited, and no `wp-cli.yml` is picked up from the (world-writable) site
//! root. WP-CLI packages are never loaded: `HOME` is shared and writable by
//! `www-data`, so any site's PHP could plant a package there that would run
//! during `core install` and read the admin password from stdin. Secrets and option values travel on stdin, never in argv, and stdin
//! content never appears in any error, `Display` or `Debug` output.
//!
//! Every step has a wall-clock limit
//! ([`crate::utils::wp_cli::WpCliStep::timeout`]). The child leads its own
//! process group, so on expiry the whole group (`runuser`, PHP and anything
//! PHP started) is killed with `SIGKILL` and reaped; if e2sp itself dies,
//! `runuser` gets `SIGTERM` (parent-death signal) and stops PHP.
//!
//! Known limits: a process that leaves the group (`setsid`, `setpgid`) is
//! not killed; if it keeps the output pipes open, the step still times out
//! and the pipe threads are detached after a short grace. If e2sp dies in
//! the few milliseconds before `runuser` has set up its signal handling,
//! only `runuser` dies and PHP keeps running.
//! A detached stdin writer keeps its copy of the step's stdin (possibly a
//! secret such as the admin password; not zeroized, like the rest of the
//! codebase) in memory until e2sp exits. A step that exits 0 but leaves a
//! process holding the pipes until the deadline is reported as
//! [`crate::utils::wp_cli::WpCliError::TimedOut`], so `spawn` rolls back
//! (fails closed on purpose).
//!
//! Pure parts (argv building, PHP CLI selection, phar and state-dir decisions,
//! output interpretation) are separated from I/O so they are unit-testable
//! without root.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::Read;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::prctl::set_pdeathsig;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::{Group, Pid, User, getpid, getppid};

use crate::constants::{
    ENV_BIN, PHP_CLI_DIR, RUNUSER_BIN, WEB_SERVER_GROUP, WEB_SERVER_USER, WP_CLI_LOCAL_TIMEOUT,
    WP_CLI_PATH, WP_CLI_STATE_DIR,
};
use crate::utils::php::PhpVersion;
use crate::utils::trust::{
    FileFacts, FileKind, ROOT_UID, UntrustedDir, check_dir_trust, check_regular_file,
    first_untrusted_parent, trusted_parents,
};

/// `PATH` given to the sandboxed process (no root-specific entries).
const SANDBOX_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Working directory of every child, so no `wp-cli.yml` is read from cwd (D14).
const SANDBOX_CWD: &str = "/";

/// `WP_CLI_PACKAGES_DIR` value that can never exist (`/dev/null` is not a
/// directory); backs up `--skip-packages` so no package autoloader is read.
const NO_PACKAGES_DIR: &str = "/dev/null/packages";

/// WP-CLI global flag that skips loading installed packages.
const SKIP_PACKAGES_FLAG: &str = "--skip-packages";

/// Subdirectory of the state dir used as `HOME`.
const HOME_SUBDIR: &str = "home";

/// Subdirectory of the state dir used as `WP_CLI_CACHE_DIR`.
const CACHE_SUBDIR: &str = "cache";

/// PHP binary used when no version-matched CLI exists (resolved via [`SANDBOX_PATH`]).
const PHP_FALLBACK_BIN: &str = "php";

/// Mode of root-owned state-dir ancestors (traversable by `www-data`).
const ROOT_DIR_MODE: u32 = 0o755;

/// Mode of the `www-data`-owned `home/` and `cache/` leaves.
const LEAF_DIR_MODE: u32 = 0o700;

/// World-read permission bit (`www-data` reads the root-owned phar through it).
const WORLD_READ: u32 = 0o004;

/// Label of the PHP `mysqli` preflight.
const PHP_CHECK_LABEL: &str = "PHP mysqli check";

/// Label of the timezone validity check.
const TIMEZONE_CHECK_LABEL: &str = "timezone check";

/// Label of the WP-CLI availability check.
const CLI_VERSION_LABEL: &str = "WP-CLI version check";

/// PHP code asserting the `mysqli` extension is loaded; explains on stderr otherwise.
const PHP_MYSQLI_CODE: &str = "if (!extension_loaded('mysqli')) { fwrite(STDERR, \
     'PHP extension mysqli is not loaded for the PHP CLI (install php' . PHP_MAJOR_VERSION . \
     '.' . PHP_MINOR_VERSION . '-mysql)' . PHP_EOL); exit(1); }";

/// PHP code printing `valid`/`invalid` for the timezone read from stdin.
///
/// The timezone is read from stdin (never interpolated into code) and compared
/// exactly, with the same list WordPress' `sanitize_option` uses.
const PHP_TIMEZONE_CODE: &str = "$tz = stream_get_contents(STDIN); \
     echo in_array($tz, timezone_identifiers_list(DateTimeZone::ALL_WITH_BC), true) \
     ? 'valid' : 'invalid';";

/// One WP-CLI invocation.
///
/// `Debug` is implemented by hand so `stdin` (passwords, option values) is
/// never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct WpCliStep {
    /// Human-readable name shown in progress and error messages.
    pub label: String,
    /// Arguments after `--path=<site_root>`, e.g. `["option", "update", "blogname"]`.
    pub args: Vec<String>,
    /// Data written to the child's stdin; `None` gives it `/dev/null`.
    pub stdin: Option<String>,
    /// Wall-clock limit: [`WP_CLI_LOCAL_TIMEOUT`] for local work,
    /// [`crate::constants::WP_CLI_NETWORK_TIMEOUT`] for downloads. On expiry
    /// the step is killed ([`WpCliError::TimedOut`]).
    pub timeout: Duration,
}

impl fmt::Debug for WpCliStep {
    /// Prints label, args and timeout; `stdin` is shown only as
    /// `Some("***")`/`None`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WpCliStep")
            .field("label", &self.label)
            .field("args", &self.args)
            .field("stdin", &self.stdin.as_ref().map(|_| "***"))
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Errors of the WP-CLI runner. None of them ever contains step stdin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WpCliError {
    /// A required program or file does not exist (message names it).
    NotFound(String),
    /// A file or directory fails a safety check (symlink, owner, mode, type).
    Insecure(String),
    /// A parent directory of the WP-CLI phar fails the trust rule
    /// ([`check_phar`]); its fix differs from reinstalling the phar.
    InsecureParent {
        /// The failing directory.
        dir: PathBuf,
        /// Which kind of rule it breaks (selects the fix).
        fault: ParentFault,
        /// What is wrong, naming the phar, the directory and the rule.
        message: String,
    },
    /// A filesystem inspection or change failed.
    Io(String),
    /// The process could not be started, fed or waited for.
    Spawn(String),
    /// The command exited non-zero.
    ///
    /// The direct child is `runuser`, which reports a signal-killed command
    /// as exit `128 + N` (e.g. `137` + "Killed" on stderr for SIGKILL);
    /// `status` is `-1` only when the direct child itself dies by a signal.
    Failed {
        /// Label of the failed step.
        label: String,
        /// Exit code of the direct child (`128 + N` for a signal relayed by
        /// `runuser`), or `-1` if the direct child was killed by a signal.
        status: i32,
        /// Captured stderr (lossy UTF-8), the real cause.
        stderr: String,
    },
    /// The command outlived its [`WpCliStep::timeout`] (or kept its output
    /// pipes open that long) and its process group was killed.
    TimedOut {
        /// Label of the step.
        label: String,
        /// The limit that expired.
        after: Duration,
        /// stderr captured before the kill (lossy UTF-8; empty if the pipe
        /// could not be drained).
        stderr: String,
    },
    /// The command exited 0 but its output was not what the check expects.
    Unexpected {
        /// Label of the step.
        label: String,
        /// Trimmed stdout that could not be interpreted.
        output: String,
    },
}

impl fmt::Display for WpCliError {
    /// One-line, user-facing description (stderr is included verbatim, trimmed).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Insecure(msg) | Self::InsecureParent { message: msg, .. } => {
                write!(f, "refusing unsafe path: {msg}")
            }
            Self::Io(msg) => write!(f, "filesystem error: {msg}"),
            Self::Spawn(msg) => write!(f, "could not run command: {msg}"),
            Self::Failed {
                label,
                status: -1,
                stderr,
            } => write!(f, "{label} was killed by a signal: {}", stderr.trim()),
            Self::Failed {
                label,
                status,
                stderr,
            } => write!(f, "{label} failed (exit {status}): {}", stderr.trim()),
            Self::TimedOut {
                label,
                after,
                stderr,
            } => {
                write!(
                    f,
                    "{label} timed out after {} and was killed",
                    fmt_limit(*after)
                )?;
                match stderr.trim() {
                    "" => Ok(()),
                    tail => write!(f, ": {tail}"),
                }
            }
            Self::Unexpected { label, output } => {
                write!(f, "{label} returned unexpected output: {output}")
            }
        }
    }
}

impl std::error::Error for WpCliError {}

/// Formats a step limit for messages (pure): whole seconds as `N s`, else
/// milliseconds as `N ms` (only tests use sub-second limits).
fn fmt_limit(limit: Duration) -> String {
    if limit.subsec_nanos() == 0 {
        format!("{} s", limit.as_secs())
    } else {
        format!("{} ms", limit.as_millis())
    }
}

/// Which PHP CLI binary runs WP-CLI (D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhpCliChoice {
    /// `php<X.Y>` matching the site's PHP-FPM version exists at this path.
    Matching(PathBuf),
    /// No matching binary: use `php` from `PATH` (caller should warn).
    Fallback,
}

impl PhpCliChoice {
    /// Program name/path to put in argv.
    ///
    /// # Returns
    ///
    /// The matching path, or `"php"` for [`PhpCliChoice::Fallback`].
    fn program(&self) -> String {
        match self {
            Self::Matching(path) => path.to_string_lossy().into_owned(),
            Self::Fallback => PHP_FALLBACK_BIN.to_string(),
        }
    }
}

/// Picks the PHP CLI for `version` inside `dir` (pure apart from a `stat`).
///
/// # Arguments
///
/// * `version` - The site's PHP-FPM version.
/// * `dir` - Directory holding `php<X.Y>` binaries, normally [`PHP_CLI_DIR`].
///
/// # Returns
///
/// [`PhpCliChoice::Matching`] if `dir/php<X.Y>` resolves (symlinks followed,
/// as with Debian alternatives) to an executable regular file, else
/// [`PhpCliChoice::Fallback`].
pub fn select_php_cli(version: PhpVersion, dir: &Path) -> PhpCliChoice {
    let candidate = dir.join(format!("php{version}"));
    match fs::metadata(&candidate) {
        Ok(meta) if meta.is_file() && meta.mode() & 0o111 != 0 => PhpCliChoice::Matching(candidate),
        _ => PhpCliChoice::Fallback,
    }
}

/// `lstat`s `path`.
///
/// # Returns
///
/// `Ok(None)` if it does not exist, `Ok(Some(facts))` otherwise.
///
/// # Errors
///
/// [`WpCliError::Io`] for any error other than "not found".
fn inspect(path: &Path) -> Result<Option<FileFacts>, WpCliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(FileFacts::from_metadata(&meta))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(WpCliError::Io(format!(
            "cannot inspect {}: {e}",
            path.display()
        ))),
    }
}

/// Decides whether the phar described by `facts` is safe to run (pure): the
/// shared trust rule ([`check_regular_file`]) plus world-readable, since
/// `www-data`'s PHP reads it.
///
/// # Arguments
///
/// * `path` - Shown in messages.
/// * `facts` - `lstat` facts, or `None` if the file is missing.
/// * `owner_uid` - Required owner (root).
///
/// # Errors
///
/// * [`WpCliError::NotFound`] if missing.
/// * [`WpCliError::Insecure`] if a symlink, not a regular file, not owned
///   by `owner_uid`, group/world-writable, or not world-readable.
fn evaluate_phar(path: &Path, facts: Option<FileFacts>, owner_uid: u32) -> Result<(), WpCliError> {
    let shown = path.display();
    let Some(facts) = facts else {
        return Err(WpCliError::NotFound(format!("WP-CLI phar {shown}")));
    };
    let insecure = |why: &str| WpCliError::Insecure(format!("WP-CLI phar {shown} {why}"));
    if facts.kind == FileKind::Symlink {
        return Err(insecure("is a symlink"));
    }
    check_regular_file(&facts, owner_uid).map_err(|why| insecure(&why))?;
    if facts.mode & WORLD_READ == 0 {
        return Err(insecure(&format!(
            "is not world-readable (mode {:04o}; www-data cannot read it)",
            facts.mode
        )));
    }
    Ok(())
}

/// Checks the WP-CLI phar at `path` (symlinks refused, never followed) and
/// its two parent directories ([`trusted_parents`]: `/usr/local/bin`,
/// `/usr/local`), which must be root-owned and not group/world-writable, so
/// no other user can replace it.
///
/// # Arguments
///
/// * `path` - Normally [`WP_CLI_PATH`].
///
/// # Errors
///
/// See [`check_phar_with`].
pub fn check_phar(path: &Path) -> Result<(), WpCliError> {
    check_phar_with(path, &trusted_parents(path), ROOT_UID)
}

/// [`check_phar`] with explicit parent directories and owner (testable
/// without root).
///
/// # Arguments
///
/// * `path` - The phar.
/// * `parents` - Directories that must pass
///   [`crate::utils::trust::check_dir_trust`].
/// * `owner_uid` - Required owner of the phar and `parents`.
///
/// # Errors
///
/// See [`evaluate_phar`]; [`WpCliError::InsecureParent`] for the first
/// failing parent; [`WpCliError::Io`] if the phar cannot be inspected.
fn check_phar_with(path: &Path, parents: &[PathBuf], owner_uid: u32) -> Result<(), WpCliError> {
    evaluate_phar(path, inspect(path)?, owner_uid)?;
    match first_untrusted_parent(parents, owner_uid) {
        Some(UntrustedDir { dir, facts, reason }) => Err(WpCliError::InsecureParent {
            message: format!(
                "WP-CLI phar {}: directory {} {reason}",
                path.display(),
                dir.display()
            ),
            fault: ParentFault::of(facts.as_ref()),
            dir,
        }),
        None => Ok(()),
    }
}

/// Why a parent directory of the phar is untrusted, as far as the fix goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentFault {
    /// A real directory with the wrong owner or group/world-write bits:
    /// `chown`/`chmod` fixes it.
    OwnerOrMode,
    /// Not a real directory (a symlink or another file type): `chown` and
    /// `chmod` would follow a symlink and fix nothing.
    NotADirectory,
    /// It could not be inspected (e.g. permission denied, missing).
    Uninspectable,
}

impl ParentFault {
    /// Classifies a failing directory from its `lstat` facts (pure).
    ///
    /// # Arguments
    ///
    /// * `facts` - The facts, or `None` when it could not be inspected.
    pub fn of(facts: Option<&FileFacts>) -> Self {
        match facts {
            None => Self::Uninspectable,
            Some(f) if f.kind == FileKind::Directory => Self::OwnerOrMode,
            Some(_) => Self::NotADirectory,
        }
    }
}

/// Runs WP-CLI for one site as the web server user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpCli {
    /// PHP CLI used to run the phar.
    php: PhpCliChoice,
    /// WP-CLI phar path.
    wp_path: PathBuf,
    /// WordPress root (`--path`).
    site_root: PathBuf,
}

/// Something that can run a [`WpCliStep`]; lets callers swap in a mock.
pub trait RunStep {
    /// Runs `step`.
    ///
    /// # Returns
    ///
    /// The step's stdout on success.
    ///
    /// # Errors
    ///
    /// Any [`WpCliError`].
    fn run(&self, step: &WpCliStep) -> Result<String, WpCliError>;
}

impl WpCli {
    /// Builds a runner with an explicit PHP choice and [`WP_CLI_PATH`].
    ///
    /// # Arguments
    ///
    /// * `site_root` - WordPress root passed as `--path`.
    /// * `php` - PHP CLI to use.
    pub fn new(site_root: &Path, php: PhpCliChoice) -> Self {
        Self {
            php,
            wp_path: PathBuf::from(WP_CLI_PATH),
            site_root: site_root.to_path_buf(),
        }
    }

    /// Builds a runner for `site_root` using the PHP CLI matching `php`
    /// in [`PHP_CLI_DIR`]. Does not check the phar (see [`check_phar`]).
    ///
    /// # Arguments
    ///
    /// * `site_root` - WordPress root passed as `--path`.
    /// * `php` - The site's PHP-FPM version.
    pub fn for_site(site_root: &Path, php: PhpVersion) -> Self {
        Self::new(site_root, select_php_cli(php, Path::new(PHP_CLI_DIR)))
    }

    /// The PHP CLI choice, so the CLI layer can warn on
    /// [`PhpCliChoice::Fallback`].
    pub fn php_choice(&self) -> &PhpCliChoice {
        &self.php
    }

    /// Full argv for `step` (pure).
    ///
    /// # Arguments
    ///
    /// * `step` - The WP-CLI step; its `stdin` is not part of argv.
    ///
    /// # Returns
    ///
    /// `runuser … env -i … <php> <phar> --path=<site_root> --skip-packages <step.args…>`.
    /// Paths are converted lossily; site roots are validated ASCII names.
    pub fn command_argv(&self, step: &WpCliStep) -> Vec<String> {
        let mut argv = sandbox_prefix(Path::new(WP_CLI_STATE_DIR));
        argv.push(self.php.program());
        argv.push(self.wp_path.to_string_lossy().into_owned());
        argv.push(format!("--path={}", self.site_root.to_string_lossy()));
        argv.push(SKIP_PACKAGES_FLAG.to_string());
        argv.extend(step.args.iter().cloned());
        argv
    }

    /// Argv that runs inline PHP `code` with the chosen PHP CLI (pure).
    ///
    /// # Arguments
    ///
    /// * `code` - Constant PHP code for `-r`; never contains user data.
    fn php_argv(&self, code: &str) -> Vec<String> {
        let mut argv = sandbox_prefix(Path::new(WP_CLI_STATE_DIR));
        argv.extend([self.php.program(), "-r".to_string(), code.to_string()]);
        argv
    }

    /// Runs `step` as `www-data` within [`WpCliStep::timeout`].
    ///
    /// # Returns
    ///
    /// stdout (lossy UTF-8) on exit 0.
    ///
    /// # Errors
    ///
    /// See [`execute_within`].
    pub fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
        execute_within(
            &step.label,
            &self.command_argv(step),
            step.stdin.as_deref(),
            step.timeout,
        )
    }

    /// Checks WP-CLI starts for this site's PHP (`wp cli version`).
    ///
    /// # Returns
    ///
    /// The trimmed version line, e.g. `WP-CLI 2.12.0`.
    ///
    /// # Errors
    ///
    /// See [`execute_within`].
    pub fn check(&self) -> Result<String, WpCliError> {
        let step = WpCliStep {
            label: CLI_VERSION_LABEL.to_string(),
            args: vec!["cli".to_string(), "version".to_string()],
            stdin: None,
            timeout: WP_CLI_LOCAL_TIMEOUT,
        };
        self.run(&step).map(|out| out.trim().to_string())
    }

    /// Checks the PHP CLI (as `www-data`) has the `mysqli` extension.
    ///
    /// # Errors
    ///
    /// [`WpCliError::Failed`] (stderr names the package to install) or any
    /// [`execute`] error.
    pub fn php_check(&self) -> Result<(), WpCliError> {
        execute(PHP_CHECK_LABEL, &self.php_argv(PHP_MYSQLI_CODE), None).map(|_| ())
    }

    /// Whether PHP (and therefore WordPress) accepts `tz` as a timezone.
    ///
    /// `tz` goes on stdin, never into the `-r` code.
    ///
    /// # Arguments
    ///
    /// * `tz` - Timezone identifier, e.g. `Europe/Paris`.
    ///
    /// # Returns
    ///
    /// `true` if listed by `timezone_identifiers_list(DateTimeZone::ALL_WITH_BC)`.
    ///
    /// # Errors
    ///
    /// [`execute`] errors, or [`WpCliError::Unexpected`] for other output.
    pub fn timezone_is_valid(&self, tz: &str) -> Result<bool, WpCliError> {
        let out = execute(
            TIMEZONE_CHECK_LABEL,
            &self.php_argv(PHP_TIMEZONE_CODE),
            Some(tz),
        )?;
        parse_validity(TIMEZONE_CHECK_LABEL, &out)
    }
}

impl RunStep for WpCli {
    /// Delegates to [`WpCli::run`].
    fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
        WpCli::run(self, step)
    }
}

/// Interprets the timezone check's stdout (pure).
///
/// # Returns
///
/// `true` for `valid`, `false` for `invalid` (surrounding whitespace ignored).
///
/// # Errors
///
/// [`WpCliError::Unexpected`] for anything else (e.g. PHP warnings on stdout).
fn parse_validity(label: &str, stdout: &str) -> Result<bool, WpCliError> {
    match stdout.trim() {
        "valid" => Ok(true),
        "invalid" => Ok(false),
        other => Err(WpCliError::Unexpected {
            label: label.to_string(),
            output: other.to_string(),
        }),
    }
}

/// The `runuser … env -i <vars>` prefix shared by every command (pure).
///
/// # Arguments
///
/// * `state_dir` - WP-CLI state dir holding `home/` and `cache/`.
fn sandbox_prefix(state_dir: &Path) -> Vec<String> {
    let sub = |name: &str| state_dir.join(name).to_string_lossy().into_owned();
    vec![
        RUNUSER_BIN.to_string(),
        "-u".to_string(),
        WEB_SERVER_USER.to_string(),
        "--".to_string(),
        ENV_BIN.to_string(),
        "-i".to_string(),
        format!("PATH={SANDBOX_PATH}"),
        format!("HOME={}", sub(HOME_SUBDIR)),
        format!("WP_CLI_CACHE_DIR={}", sub(CACHE_SUBDIR)),
        "WP_CLI_CONFIG_PATH=/dev/null".to_string(),
        "WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1".to_string(),
        "WP_CLI_FORCE_USER_LOGIN=1".to_string(),
        format!("WP_CLI_PACKAGES_DIR={NO_PACKAGES_DIR}"),
    ]
}

/// How often a running step is checked for completion or expiry.
const WAIT_POLL: Duration = Duration::from_millis(10);

/// How long the pipe threads may take to drain after the step's process
/// group was killed; past it they are detached instead of joined, so a pipe
/// held open by a process outside the group cannot hang e2sp.
const KILL_GRACE: Duration = Duration::from_secs(2);

/// Builds the `Command` for `argv`: cwd `/`, stdout/stderr piped, stdin piped
/// when there is data and `/dev/null` otherwise (never an inherited TTY).
///
/// The child leads a new process group (so a timeout can kill everything it
/// started, see [`kill_group`]) and gets `SIGTERM` if e2sp dies first (see
/// [`die_with_parent`]): outside the terminal's foreground group, Ctrl-C
/// reaches only e2sp, and `runuser` forwards that `SIGTERM` to PHP.
///
/// # Errors
///
/// [`WpCliError::Spawn`] if `argv` is empty.
fn build_command(argv: &[String], with_stdin: bool) -> Result<Command, WpCliError> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| WpCliError::Spawn("empty command line".to_string()))?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(SANDBOX_CWD)
        .stdin(if with_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let parent = getpid();
    // SAFETY: the closure runs between fork and exec and only makes the
    // async-signal-safe `prctl` and `getppid` syscalls; it allocates nothing.
    unsafe {
        cmd.pre_exec(move || die_with_parent(parent));
    }
    Ok(cmd)
}

/// In the forked child, before exec: asks for `SIGTERM` when the spawning
/// thread exits, and fails the spawn if `parent` is already gone (it died
/// before the request took effect, so the signal would never come).
///
/// The signal follows the thread that spawned the child: e2sp runs steps on
/// its main thread, whose exit is the process's.
/// `runuser` forwards it to its command once its handler is set up; a death
/// of e2sp in the few milliseconds before that kills only `runuser`.
///
/// Runs after `fork`, so it must not allocate: errors are raw OS errors.
///
/// # Errors
///
/// The `prctl` errno, or `ESRCH` if the parent is gone.
fn die_with_parent(parent: Pid) -> io::Result<()> {
    set_pdeathsig(Signal::SIGTERM)?;
    if getppid() != parent {
        return Err(Errno::ESRCH.into());
    }
    Ok(())
}

/// Runs `argv` with the local limit ([`WP_CLI_LOCAL_TIMEOUT`]); see
/// [`execute_within`].
///
/// # Errors
///
/// See [`execute_within`].
fn execute(label: &str, argv: &[String], stdin: Option<&str>) -> Result<String, WpCliError> {
    execute_within(label, argv, stdin, WP_CLI_LOCAL_TIMEOUT)
}

/// Runs `argv`, feeding `stdin`, within `limit`, and interprets the result.
///
/// Stdin is written and stdout/stderr are read by helper threads, so large
/// input or output cannot deadlock on full pipes, while this thread watches
/// the clock. The step is complete when the child has exited **and** its
/// pipes are closed (a leftover process holding them keeps it running).
///
/// # Arguments
///
/// * `label` - Step label for errors.
/// * `argv` - Program and arguments.
/// * `stdin` - Data for the child; `None` gives it `/dev/null`.
/// * `limit` - Wall-clock limit from spawn to completion.
///
/// # Returns
///
/// stdout (lossy UTF-8) on exit 0.
///
/// # Errors
///
/// * [`WpCliError::NotFound`] / [`WpCliError::Spawn`] if it cannot start.
/// * [`WpCliError::TimedOut`] if not complete within `limit` (the process
///   group is killed and reaped first).
/// * [`WpCliError::Failed`] on non-zero exit, or `status` `-1` if the direct
///   child is killed by a signal (`runuser` relays a killed command as `128 + N`).
/// * [`WpCliError::Spawn`] if stdin could not be fully written for a reason
///   other than the child closing it (`BrokenPipe` is ignored), or output
///   could not be read.
fn execute_within(
    label: &str,
    argv: &[String],
    stdin: Option<&str>,
    limit: Duration,
) -> Result<String, WpCliError> {
    let deadline = Instant::now()
        .checked_add(limit)
        .ok_or_else(|| WpCliError::Spawn(format!("time limit of {label} out of range")))?;
    let mut child = spawn(argv, stdin.is_some())?;
    let writer = start_stdin_writer(&mut child, label, stdin)?;
    let pipes = start_output_readers(&mut child, label, writer)?;
    match wait_until(deadline, || step_complete(&child, &pipes)) {
        Ok(true) => finish(&mut child, pipes, label),
        Ok(false) => Err(stop_timed_out(&mut child, pipes, label, limit)),
        Err(e) => {
            // Already reaped: skip the kill and leave the pipe threads
            // detached (they end with the pipes).
            if may_kill_group(&e) {
                stop_group(&mut child, pipes);
            }
            Err(WpCliError::Spawn(format!("waiting for {label}: {e}")))
        }
    }
}

/// Starts the child for `argv`.
///
/// # Errors
///
/// [`WpCliError::NotFound`] if the program does not exist, else
/// [`WpCliError::Spawn`].
fn spawn(argv: &[String], with_stdin: bool) -> Result<Child, WpCliError> {
    let program = argv.first().map(String::as_str).unwrap_or_default();
    build_command(argv, with_stdin)?
        .spawn()
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => WpCliError::NotFound(program.to_string()),
            _ => WpCliError::Spawn(format!("cannot start {program}: {e}")),
        })
}

/// Starts the stdin writer for `child` when there is data.
///
/// A duplicate of the pipe's write end is held until the thread runs, so if
/// it cannot start the child is killed **before** it could see an early EOF
/// and act on empty input (e.g. an empty password).
///
/// # Returns
///
/// `None` when there is no data, else the writer's handle.
///
/// # Errors
///
/// [`WpCliError::Spawn`] if the fd cannot be duplicated or the thread cannot
/// start (the child is killed and reaped first).
fn start_stdin_writer(
    child: &mut Child,
    label: &str,
    data: Option<&str>,
) -> Result<Option<StdinWriter>, WpCliError> {
    let (Some(data), Some(pipe)) = (data, child.stdin.take()) else {
        return Ok(None);
    };
    let _guard = match pipe.as_fd().try_clone_to_owned() {
        Ok(guard) => guard,
        Err(e) => return Err(abort_child(child, label, &e)),
    };
    match spawn_stdin_writer(pipe, data.to_string()) {
        Ok(handle) => Ok(Some(handle)),
        Err(e) => Err(abort_child(child, label, &e)),
    }
}

/// Kills and reaps `child` after stdin could not be fed.
///
/// # Returns
///
/// The [`WpCliError::Spawn`] to report (kill/wait errors are irrelevant: the
/// child may already have exited).
fn abort_child(child: &mut Child, label: &str, cause: &io::Error) -> WpCliError {
    kill_group(child);
    let _ = child.wait();
    WpCliError::Spawn(format!("cannot feed stdin of {label}: {cause}"))
}

/// Sends `SIGKILL` to the process group `child` leads (see [`build_command`]):
/// `runuser`, PHP and anything they started, unless it left the group.
///
/// Callers kill before reaping `child`: an exited but unreaped child is a
/// zombie that keeps its pid, and so the group id, reserved, so the signal
/// can never reach a group that reused the id. Errors are ignored: the group
/// may hold only the zombie.
fn kill_group(child: &mut Child) {
    match child_pid(child) {
        Ok(pid) => {
            let _ = killpg(pid, Signal::SIGKILL);
        }
        // Unreachable on Linux (pids fit in i32); at least kill the child.
        Err(_) => {
            let _ = child.kill();
        }
    }
}

/// The pid of `child` as a [`Pid`].
///
/// # Errors
///
/// [`io::ErrorKind::Other`] if it does not fit (never on Linux).
fn child_pid(child: &Child) -> io::Result<Pid> {
    i32::try_from(child.id())
        .map(Pid::from_raw)
        .map_err(|_| io::Error::other("child pid out of range"))
}

/// Whether `child` has exited, **without reaping it** (`waitid` with
/// `WNOWAIT`), so its pid stays reserved for [`kill_group`] until
/// [`finish`] or [`stop_group`] reaps it.
///
/// Only `si_pid` is read, never the status: nix's `waitid` rejects exits by
/// signals it does not know (e.g. realtime signals) with `EINVAL`. The
/// status is decoded later by `Child::wait`.
///
/// # Errors
///
/// The `waitid` error; `ECHILD` means the child was already reaped (see
/// [`may_kill_group`]).
fn has_exited(child: &Child) -> io::Result<bool> {
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: `siginfo_t` is plain data for which all-zero bytes are valid;
    // `waitid` only writes into the exclusive reference for this call.
    // `si_pid` reads the field the kernel sets for an exited child and that
    // stays 0 (from the zeroing) when `WNOHANG` finds none, as POSIX
    // requires callers to check.
    let exited_pid = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        if libc::waitid(libc::P_PID, child.id(), &mut info, flags) != 0 {
            return Err(io::Error::last_os_error());
        }
        info.si_pid()
    };
    Ok(exited_pid != 0)
}

/// Whether the group may still be killed after waiting failed with `err`
/// (pure).
///
/// `ECHILD` means the child is already reaped (e.g. e2sp inherited `SIGCHLD`
/// ignored, so the kernel reaps automatically): its pid, and so the group
/// id, may already be reused, so it must not be signalled.
fn may_kill_group(err: &io::Error) -> bool {
    err.raw_os_error() != Some(libc::ECHILD)
}

/// Handle of the stdin writer thread.
type StdinWriter = JoinHandle<io::Result<()>>;

/// Writes `data` to `pipe` on a new thread, then closes the pipe.
///
/// # Returns
///
/// The thread handle; its result is `Ok` also when the child closed stdin
/// early (`BrokenPipe`).
///
/// # Errors
///
/// The OS error if the thread cannot be created.
fn spawn_stdin_writer(mut pipe: ChildStdin, data: String) -> io::Result<StdinWriter> {
    thread::Builder::new()
        .name("wp-cli-stdin".to_string())
        .spawn(move || match pipe.write_all(data.as_bytes()) {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
            _ => Ok(()),
        })
}

/// Waits for the stdin writer (if any).
///
/// # Errors
///
/// [`WpCliError::Spawn`] if writing failed (not `BrokenPipe`) or the thread
/// panicked. The message never includes the data.
fn join_stdin_writer(label: &str, writer: Option<StdinWriter>) -> Result<(), WpCliError> {
    let Some(handle) = writer else {
        return Ok(());
    };
    match handle.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(WpCliError::Spawn(format!("writing stdin of {label}: {e}"))),
        Err(_) => Err(WpCliError::Spawn(format!(
            "stdin writer of {label} panicked"
        ))),
    }
}

/// Handle of a thread draining one output pipe.
type OutputReader = JoinHandle<io::Result<Vec<u8>>>;

/// The threads moving data through a running child's pipes.
struct PipeThreads {
    /// Writes step stdin (if any).
    stdin: Option<StdinWriter>,
    /// Collects stdout.
    stdout: OutputReader,
    /// Collects stderr.
    stderr: OutputReader,
}

impl PipeThreads {
    /// Whether every thread is done (all pipes closed or drained).
    fn finished(&self) -> bool {
        self.stdout.is_finished()
            && self.stderr.is_finished()
            && self.stdin.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

/// Starts one thread per output pipe of `child`.
///
/// # Errors
///
/// [`WpCliError::Spawn`] if a pipe is missing or a thread cannot start (the
/// child's group is killed and reaped first).
fn start_output_readers(
    child: &mut Child,
    label: &str,
    stdin: Option<StdinWriter>,
) -> Result<PipeThreads, WpCliError> {
    let started = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => spawn_reader(out, "wp-cli-stdout")
            .and_then(|stdout| Ok((stdout, spawn_reader(err, "wp-cli-stderr")?))),
        _ => Err(io::Error::other("output pipes missing")),
    };
    match started {
        Ok((stdout, stderr)) => Ok(PipeThreads {
            stdin,
            stdout,
            stderr,
        }),
        Err(e) => {
            kill_group(child);
            let _ = child.wait();
            Err(WpCliError::Spawn(format!(
                "cannot read output of {label}: {e}"
            )))
        }
    }
}

/// Reads `pipe` to EOF on a new thread named `name`.
///
/// # Errors
///
/// The OS error if the thread cannot be created.
fn spawn_reader(mut pipe: impl Read + Send + 'static, name: &str) -> io::Result<OutputReader> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let mut buf = Vec::new();
            pipe.read_to_end(&mut buf).map(|_| buf)
        })
}

/// Calls `done` until it returns `true` or `deadline` passes, sleeping
/// [`WAIT_POLL`] (at most until `deadline`) in between. `done` is always
/// called at least once, also after the deadline.
///
/// # Returns
///
/// `true` if `done` returned `true`, `false` on expiry.
///
/// # Errors
///
/// The first error of `done`.
fn wait_until(deadline: Instant, mut done: impl FnMut() -> io::Result<bool>) -> io::Result<bool> {
    loop {
        if done()? {
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        thread::sleep(WAIT_POLL.min(deadline - now));
    }
}

/// Whether the step is complete: `child` exited (left unreaped, see
/// [`has_exited`]) and every pipe thread finished.
///
/// # Errors
///
/// The `waitid` error.
fn step_complete(child: &Child, pipes: &PipeThreads) -> io::Result<bool> {
    Ok(has_exited(child)? && pipes.finished())
}

/// Kills the step's process group, reaps the child and drains the pipe
/// threads for up to [`KILL_GRACE`] (detaching them if still blocked).
///
/// # Returns
///
/// The captured stderr when the threads finished, else `None`.
fn stop_group(child: &mut Child, pipes: PipeThreads) -> Option<Vec<u8>> {
    kill_group(child);
    let _ = child.wait();
    let grace = Instant::now() + KILL_GRACE;
    let drained = wait_until(grace, || Ok(pipes.finished())).unwrap_or(false);
    drained.then(|| join_reader(pipes.stderr).unwrap_or_default())
}

/// Stops a step that outlived `limit` (see [`stop_group`]).
///
/// # Returns
///
/// The [`WpCliError::TimedOut`] to report, with whatever stderr was captured.
fn stop_timed_out(
    child: &mut Child,
    pipes: PipeThreads,
    label: &str,
    limit: Duration,
) -> WpCliError {
    let stderr = stop_group(child, pipes).unwrap_or_default();
    WpCliError::TimedOut {
        label: label.to_string(),
        after: limit,
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

/// Collects the result of a complete step.
///
/// # Errors
///
/// [`WpCliError::Spawn`] if output could not be read or stdin written, else
/// see [`interpret_output`].
fn finish(child: &mut Child, pipes: PipeThreads, label: &str) -> Result<String, WpCliError> {
    let status = child
        .wait()
        .map_err(|e| WpCliError::Spawn(format!("waiting for {label}: {e}")))?;
    let read = |reader| {
        join_reader(reader)
            .map_err(|e| WpCliError::Spawn(format!("reading output of {label}: {e}")))
    };
    let output = Output {
        status,
        stdout: read(pipes.stdout)?,
        stderr: read(pipes.stderr)?,
    };
    let result = interpret_output(label, &output);
    let written = join_stdin_writer(label, pipes.stdin);
    result.and_then(|stdout| written.map(|()| stdout))
}

/// Joins an output reader.
///
/// # Errors
///
/// The read error, or [`io::ErrorKind::Other`] if the thread panicked.
fn join_reader(reader: OutputReader) -> io::Result<Vec<u8>> {
    reader
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("reader thread panicked")))
}

/// Maps a finished process to the runner result (pure).
///
/// # Returns
///
/// stdout (lossy UTF-8) on exit 0.
///
/// # Errors
///
/// [`WpCliError::Failed`] with the exit code (or `-1` for a signal) and
/// lossy stderr.
fn interpret_output(label: &str, output: &Output) -> Result<String, WpCliError> {
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Err(WpCliError::Failed {
        label: label.to_string(),
        status: exit_code(output.status),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Exit code of `status`, or `-1` when the direct child was killed by a signal.
fn exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

// ----------------------------------------------------------------------------
// State directory
// ----------------------------------------------------------------------------

/// Role of one directory in the state-dir chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirRole {
    /// Must already exist, be owned by `root_uid`, not group/world-writable;
    /// never created or changed (e.g. `/var/cache`).
    Anchor,
    /// Created if missing; owned by `root_uid`, mode [`ROOT_DIR_MODE`].
    RootOwned,
    /// Created if missing; owned by the web user, mode [`LEAF_DIR_MODE`].
    WebOwned,
}

/// What to do with one directory of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirAction {
    /// Nothing (anchors).
    Keep,
    /// Create it, then apply owner + mode.
    Create,
    /// Exists and is trusted: re-apply owner + mode.
    Reapply,
}

/// UIDs/GIDs used for the state dir (parameterised so tests run unprivileged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StateOwners {
    /// Owner of anchors and root-owned dirs (`0` in production).
    root_uid: u32,
    /// Owner of the leaves (`www-data`).
    web_uid: u32,
    /// Group of the leaves (`www-data`).
    web_gid: u32,
}

/// Decides what to do with one chain entry (pure).
///
/// A [`DirRole::WebOwned`] leaf owned by `root_uid` is accepted and fixed:
/// its parent is root-owned and not writable by others, so only root could
/// have made it (e.g. an earlier run interrupted before `chown`).
///
/// # Errors
///
/// [`WpCliError::Insecure`] for symlinks, non-directories, unexpected owners,
/// or group/world-writable root-owned dirs; [`WpCliError::NotFound`] for a
/// missing anchor.
fn decide_dir(
    path: &Path,
    role: DirRole,
    facts: Option<FileFacts>,
    owners: StateOwners,
) -> Result<DirAction, WpCliError> {
    let shown = path.display();
    let insecure = |why: &str| Err(WpCliError::Insecure(format!("{shown} {why}")));
    let Some(facts) = facts else {
        return match role {
            DirRole::Anchor => Err(WpCliError::NotFound(format!("directory {shown}"))),
            DirRole::RootOwned | DirRole::WebOwned => Ok(DirAction::Create),
        };
    };
    match facts.kind {
        FileKind::Symlink => return insecure("is a symlink"),
        FileKind::Regular | FileKind::Other => return insecure("is not a directory"),
        FileKind::Directory => {}
    }
    match role {
        DirRole::WebOwned if facts.uid == owners.web_uid || facts.uid == owners.root_uid => {
            Ok(DirAction::Reapply)
        }
        DirRole::WebOwned => insecure("has an unexpected owner"),
        _ if let Err(why) = check_dir_trust(&facts, owners.root_uid) => insecure(&why),
        DirRole::Anchor => Ok(DirAction::Keep),
        DirRole::RootOwned => Ok(DirAction::Reapply),
    }
}

/// The ordered directory chain for `state_dir` (pure): its grandparent
/// (anchor), parent and itself (root-owned), then `home/` and `cache/`.
///
/// # Errors
///
/// [`WpCliError::Io`] if `state_dir` has fewer than two ancestors.
fn state_dir_chain(state_dir: &Path) -> Result<Vec<(PathBuf, DirRole)>, WpCliError> {
    let parent = state_dir.parent().filter(|p| !p.as_os_str().is_empty());
    let anchor = parent
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty());
    let (Some(parent), Some(anchor)) = (parent, anchor) else {
        return Err(WpCliError::Io(format!(
            "state dir {} needs two parent directories",
            state_dir.display()
        )));
    };
    Ok(vec![
        (anchor.to_path_buf(), DirRole::Anchor),
        (parent.to_path_buf(), DirRole::RootOwned),
        (state_dir.to_path_buf(), DirRole::RootOwned),
        (state_dir.join(HOME_SUBDIR), DirRole::WebOwned),
        (state_dir.join(CACHE_SUBDIR), DirRole::WebOwned),
    ])
}

/// Creates/fixes the WP-CLI state dir ([`WP_CLI_STATE_DIR`]); idempotent.
///
/// Intentionally outside spawn rollback: it is shared by all sites and harmless.
///
/// # Errors
///
/// [`WpCliError::NotFound`] if the `www-data` user/group is missing; otherwise
/// see [`ensure_state_dir_in`].
pub fn ensure_wp_cli_state_dir() -> Result<(), WpCliError> {
    let owners = StateOwners {
        root_uid: 0,
        web_uid: lookup_web_uid()?,
        web_gid: lookup_web_gid()?,
    };
    ensure_state_dir_in(Path::new(WP_CLI_STATE_DIR), owners)
}

/// UID of [`WEB_SERVER_USER`].
///
/// # Errors
///
/// See [`account_lookup`].
fn lookup_web_uid() -> Result<u32, WpCliError> {
    let what = format!("user {WEB_SERVER_USER}");
    account_lookup(&what, User::from_name(WEB_SERVER_USER)).map(|u| u.uid.as_raw())
}

/// GID of [`WEB_SERVER_GROUP`].
///
/// # Errors
///
/// See [`account_lookup`].
fn lookup_web_gid() -> Result<u32, WpCliError> {
    let what = format!("group {WEB_SERVER_GROUP}");
    account_lookup(&what, Group::from_name(WEB_SERVER_GROUP)).map(|g| g.gid.as_raw())
}

/// Maps a passwd/group lookup result (pure).
///
/// # Arguments
///
/// * `what` - e.g. `user www-data`, for messages.
/// * `result` - Output of `User::from_name` / `Group::from_name`.
///
/// # Errors
///
/// [`WpCliError::NotFound`] if the entry does not exist, [`WpCliError::Io`]
/// if the database could not be read.
fn account_lookup<T>(what: &str, result: nix::Result<Option<T>>) -> Result<T, WpCliError> {
    match result {
        Ok(Some(entry)) => Ok(entry),
        Ok(None) => Err(WpCliError::NotFound(what.to_string())),
        Err(e) => Err(WpCliError::Io(format!("cannot look up {what}: {e}"))),
    }
}

/// Walks [`state_dir_chain`] top-down, checking each entry with `lstat`
/// before creating or fixing it, so a symlink is never followed.
///
/// # Errors
///
/// [`decide_dir`] errors, or [`WpCliError::Io`] if a create/chown/chmod fails.
fn ensure_state_dir_in(state_dir: &Path, owners: StateOwners) -> Result<(), WpCliError> {
    for (path, role) in state_dir_chain(state_dir)? {
        let action = decide_dir(&path, role, inspect(&path)?, owners)?;
        apply_dir_action(&path, role, action, owners)?;
    }
    Ok(())
}

/// Carries out `action` for `path`.
///
/// Owner and mode are applied through an `O_NOFOLLOW | O_DIRECTORY` fd
/// (`fchown`/`fchmod`): equivalent to `lchown`, but also covers the mode,
/// which has no no-follow variant on Linux.
///
/// # Errors
///
/// [`WpCliError::Io`] on any failure (including a race that replaced the entry).
fn apply_dir_action(
    path: &Path,
    role: DirRole,
    action: DirAction,
    owners: StateOwners,
) -> Result<(), WpCliError> {
    let (uid, gid, mode) = match role {
        DirRole::Anchor => return Ok(()),
        DirRole::RootOwned => (owners.root_uid, owners.root_gid(), ROOT_DIR_MODE),
        DirRole::WebOwned => (owners.web_uid, owners.web_gid, LEAF_DIR_MODE),
    };
    let io_err =
        |what: &str, e: io::Error| WpCliError::Io(format!("cannot {what} {}: {e}", path.display()));
    match action {
        DirAction::Keep => return Ok(()),
        DirAction::Create => DirBuilder::new()
            .mode(mode)
            .create(path)
            .map_err(|e| io_err("create", e))?,
        DirAction::Reapply => {}
    }
    let dir = open_dir_nofollow(path).map_err(|e| io_err("open", e))?;
    fchown(&dir, Some(uid), Some(gid)).map_err(|e| io_err("chown", e))?;
    dir.set_permissions(Permissions::from_mode(mode))
        .map_err(|e| io_err("chmod", e))
}

impl StateOwners {
    /// Group for root-owned dirs: GID `0` in production; in tests (non-zero
    /// `root_uid`) the web GID, which the unprivileged owner can set.
    fn root_gid(&self) -> u32 {
        if self.root_uid == 0 { 0 } else { self.web_gid }
    }
}

/// Opens `path` as a directory without following a final symlink.
///
/// # Errors
///
/// The `open(2)` error (`ELOOP` for a symlink, `ENOTDIR` for a non-directory).
fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::process::ExitStatusExt;
    use tempfile::TempDir;

    /// Secret used to prove stdin never leaks.
    const SECRET: &str = "s3cr3t-P@ss";

    /// A step with the given args/stdin.
    fn step(args: &[&str], stdin: Option<&str>) -> WpCliStep {
        WpCliStep {
            label: "test step".to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            stdin: stdin.map(str::to_string),
            timeout: WP_CLI_LOCAL_TIMEOUT,
        }
    }

    /// Expected sandbox prefix with the production state dir.
    fn expected_prefix() -> Vec<String> {
        [
            "/usr/sbin/runuser",
            "-u",
            "www-data",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "HOME=/var/cache/e2sp/wp-cli/home",
            "WP_CLI_CACHE_DIR=/var/cache/e2sp/wp-cli/cache",
            "WP_CLI_CONFIG_PATH=/dev/null",
            "WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1",
            "WP_CLI_FORCE_USER_LOGIN=1",
            "WP_CLI_PACKAGES_DIR=/dev/null/packages",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    /// Runner for `/var/www/html/x.com` with PHP 8.3 at `/usr/bin/php8.3`.
    fn runner() -> WpCli {
        WpCli::new(
            Path::new("/var/www/html/x.com"),
            PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.3")),
        )
    }

    /// Shorthand for `lstat` facts.
    fn facts(kind: FileKind, uid: u32, mode: u32) -> Option<FileFacts> {
        Some(FileFacts { kind, uid, mode })
    }

    /// Owners where "root" is uid 0 and www-data is 33.
    const OWNERS: StateOwners = StateOwners {
        root_uid: 0,
        web_uid: 33,
        web_gid: 33,
    };

    /// Owners mapping both roles to the current (unprivileged) user.
    fn self_owners() -> StateOwners {
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        StateOwners {
            root_uid: uid,
            web_uid: uid,
            web_gid: gid,
        }
    }

    /// `/bin/sh -c <script>` argv for executor tests.
    fn sh(script: &str) -> Vec<String> {
        vec!["/bin/sh".into(), "-c".into(), script.into()]
    }

    // --- argv -------------------------------------------------------------

    #[test]
    fn argv_without_stdin_has_exact_shape() {
        let mut expected = expected_prefix();
        expected.extend(
            [
                "/usr/bin/php8.3",
                "/usr/local/bin/wp",
                "--path=/var/www/html/x.com",
                "--skip-packages",
                "core",
                "is-installed",
            ]
            .map(String::from),
        );
        assert_eq!(
            runner().command_argv(&step(&["core", "is-installed"], None)),
            expected
        );
    }

    #[test]
    fn argv_never_contains_stdin() {
        let argv = runner().command_argv(&step(&["option", "update", "x"], Some(SECRET)));
        assert!(argv.iter().all(|a| !a.contains(SECRET)), "{argv:?}");
        assert_eq!(argv.last().map(String::as_str), Some("x"));
        assert_eq!(
            argv,
            runner().command_argv(&step(&["option", "update", "x"], None))
        );
    }

    #[test]
    fn argv_uses_php_from_path_on_fallback() {
        let cli = WpCli::new(Path::new("/s"), PhpCliChoice::Fallback);
        let argv = cli.command_argv(&step(&["cli", "version"], None));
        let n = expected_prefix().len();
        assert_eq!(argv[..n], expected_prefix()[..]);
        assert_eq!(
            argv[n..],
            [
                "php",
                "/usr/local/bin/wp",
                "--path=/s",
                "--skip-packages",
                "cli",
                "version"
            ]
        );
    }

    #[test]
    fn argv_never_requests_allow_root() {
        let argv = runner().command_argv(&step(&["plugin", "list"], None));
        assert!(!argv.iter().any(|a| a == "--allow-root"));
    }

    #[test]
    fn php_argv_runs_inline_code_in_sandbox() {
        let argv = runner().php_argv("echo 1;");
        let n = expected_prefix().len();
        assert_eq!(argv[..n], expected_prefix()[..]);
        assert_eq!(argv[n..], ["/usr/bin/php8.3", "-r", "echo 1;"]);
    }

    #[test]
    fn php_check_code_never_embeds_user_data() {
        // The timezone is read from STDIN, never interpolated.
        assert!(PHP_TIMEZONE_CODE.contains("stream_get_contents(STDIN)"));
        assert!(PHP_TIMEZONE_CODE.contains("ALL_WITH_BC"));
        assert!(PHP_MYSQLI_CODE.contains("extension_loaded('mysqli')"));
    }

    #[test]
    fn for_site_targets_wp_cli_path_and_root() {
        let cli = WpCli::for_site(Path::new("/r"), PhpVersion::default_version());
        assert_eq!(cli.wp_path, PathBuf::from(WP_CLI_PATH));
        assert_eq!(cli.site_root, PathBuf::from("/r"));
        // The host decides which branch applies; either way the choice must
        // be derived from PHP_CLI_DIR and the requested version.
        let expected = Path::new("/usr/bin").join(format!("php{}", PhpVersion::default_version()));
        match cli.php_choice() {
            PhpCliChoice::Matching(path) => assert_eq!(*path, expected),
            PhpCliChoice::Fallback => assert!(!expected.is_file(), "{}", expected.display()),
        }
    }

    #[test]
    fn account_lookup_maps_each_outcome() {
        assert_eq!(account_lookup("user u", Ok(Some(7))), Ok(7));
        assert_eq!(
            account_lookup::<u32>("user u", Ok(None)),
            Err(WpCliError::NotFound("user u".into()))
        );
        assert_eq!(
            account_lookup::<u32>("user u", Err(nix::errno::Errno::EIO)),
            Err(WpCliError::Io(format!(
                "cannot look up user u: {}",
                nix::errno::Errno::EIO
            )))
        );
    }

    #[test]
    fn web_lookups_agree_with_host_database() {
        // Host-independent: www-data either exists (uid/gid resolve) or is
        // reported as NotFound, never as an I/O error.
        for r in [lookup_web_uid(), lookup_web_gid()] {
            assert!(!matches!(r, Err(WpCliError::Io(_))), "{r:?}");
        }
    }

    // --- command -----------------------------------------------------------

    #[test]
    fn command_sets_cwd_root_and_no_extra_env() {
        let argv = runner().command_argv(&step(&["cli", "version"], None));
        let cmd = build_command(&argv, false).expect("command");
        assert_eq!(cmd.get_program(), "/usr/sbin/runuser");
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
        assert_eq!(cmd.get_args().count(), argv.len() - 1);
        // The environment is set via `env -i` in argv, not on the Command.
        assert_eq!(cmd.get_envs().count(), 0);
    }

    #[test]
    fn command_rejects_empty_argv() {
        assert!(matches!(
            build_command(&[], false),
            Err(WpCliError::Spawn(_))
        ));
    }

    // --- executor ------------------------------------------------------------

    #[test]
    fn execute_feeds_stdin_and_returns_stdout() {
        assert_eq!(
            execute("l", &sh("cat"), Some("hello\n")),
            Ok("hello\n".into())
        );
    }

    #[test]
    fn execute_without_stdin_gives_dev_null() {
        // `cat` would block on an inherited TTY; with /dev/null it ends at once.
        assert_eq!(
            execute("l", &sh("cat; echo done"), None),
            Ok("done\n".into())
        );
    }

    #[test]
    fn execute_runs_in_root_dir() {
        assert_eq!(execute("l", &sh("pwd"), None), Ok("/\n".into()));
    }

    #[test]
    fn execute_reports_status_and_stderr() {
        let err = execute("my step", &sh("echo boom >&2; exit 3"), Some(SECRET)).unwrap_err();
        assert_eq!(
            err,
            WpCliError::Failed {
                label: "my step".into(),
                status: 3,
                stderr: "boom\n".into()
            }
        );
        assert!(!err.to_string().contains(SECRET));
    }

    #[test]
    fn execute_ignores_broken_pipe_when_child_skips_stdin() {
        // 4 MiB exceeds any pipe buffer, so the writer must hit EPIPE.
        let big = "x".repeat(4 << 20);
        assert_eq!(execute("l", &sh("exit 0"), Some(&big)), Ok(String::new()));
        let err = execute("l", &sh("echo e >&2; exit 2"), Some(&big)).unwrap_err();
        assert!(
            matches!(err, WpCliError::Failed { status: 2, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn execute_handles_large_output_with_large_input() {
        let big = "y".repeat(1 << 20);
        let out = execute("l", &sh("cat"), Some(&big)).expect("ok");
        assert_eq!(out.len(), big.len());
    }

    /// Direct child killed by a signal → `-1`. (In production the direct
    /// child is `runuser`, which relays a killed command as `128 + N`.)
    #[test]
    fn execute_maps_signal_to_minus_one() {
        let err = execute("sig", &sh("kill -9 $$"), None).unwrap_err();
        assert!(
            matches!(err, WpCliError::Failed { status: -1, .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("killed by a signal"));
    }

    #[test]
    fn execute_decodes_invalid_utf8_lossily() {
        let out = execute("l", &sh("printf 'a\\377b'"), None).expect("ok");
        assert_eq!(out, "a\u{FFFD}b");
    }

    #[test]
    fn execute_missing_program_is_not_found() {
        let argv = vec!["/nonexistent/e2sp-test-bin".to_string()];
        assert_eq!(
            execute("l", &argv, None),
            Err(WpCliError::NotFound("/nonexistent/e2sp-test-bin".into()))
        );
    }

    #[test]
    fn abort_child_kills_and_reaps() {
        let mut child = spawn(&sh("sleep 30"), true).expect("spawn");
        let started = std::time::Instant::now();
        let err = abort_child(&mut child, "l", &io::Error::other("boom"));
        assert_eq!(
            err,
            WpCliError::Spawn("cannot feed stdin of l: boom".into())
        );
        assert!(started.elapsed().as_secs() < 10);
        // Already reaped: the status is cached and reports the kill signal.
        let status = child.try_wait().expect("try_wait").expect("exited");
        assert_eq!(exit_code(status), -1);
    }

    #[test]
    fn start_stdin_writer_without_data_is_none() {
        let mut child = spawn(&sh("exit 0"), false).expect("spawn");
        assert!(matches!(
            start_stdin_writer(&mut child, "l", None),
            Ok(None)
        ));
        child.wait().expect("wait");
    }

    #[test]
    fn interpret_output_matrix() {
        let out = |raw: i32, stdout: &[u8], stderr: &[u8]| Output {
            status: ExitStatus::from_raw(raw),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        };
        assert_eq!(
            interpret_output("l", &out(0, b"ok", b"warn")),
            Ok("ok".into())
        );
        let failed = |status: i32, stderr: &str| WpCliError::Failed {
            label: "l".into(),
            status,
            stderr: stderr.into(),
        };
        assert_eq!(
            interpret_output("l", &out(1 << 8, b"", b"Error: x")),
            Err(failed(1, "Error: x"))
        );
        // Raw wait status 9 = killed by SIGKILL.
        assert_eq!(
            interpret_output("l", &out(9, b"", b"")),
            Err(failed(-1, ""))
        );
        assert_eq!(
            interpret_output("l", &out(2 << 8, b"", b"\xff")),
            Err(failed(2, "\u{FFFD}"))
        );
    }

    #[test]
    fn parse_validity_cases() {
        assert_eq!(parse_validity("tz", "valid"), Ok(true));
        assert_eq!(parse_validity("tz", " invalid\n"), Ok(false));
        assert_eq!(
            parse_validity("tz", "Warning: x\nvalid"),
            Err(WpCliError::Unexpected {
                label: "tz".into(),
                output: "Warning: x\nvalid".into()
            })
        );
        assert!(parse_validity("tz", "").is_err());
    }

    // --- secrecy -------------------------------------------------------------

    #[test]
    fn step_debug_hides_stdin() {
        let s = format!("{:?}", step(&["core", "install"], Some(SECRET)));
        assert!(!s.contains(SECRET), "{s}");
        assert!(s.contains("***") && s.contains("install"), "{s}");
        assert!(format!("{:?}", step(&[], None)).contains("stdin: None"));
    }

    #[test]
    fn error_display_formats() {
        let failed = WpCliError::Failed {
            label: "core install".into(),
            status: 1,
            stderr: "Error: db\n".into(),
        };
        assert_eq!(
            failed.to_string(),
            "core install failed (exit 1): Error: db"
        );
        assert_eq!(WpCliError::NotFound("x".into()).to_string(), "not found: x");
        assert!(
            WpCliError::Insecure("p".into())
                .to_string()
                .contains("unsafe")
        );
        assert!(WpCliError::Io("p".into()).to_string().contains("p"));
        assert!(WpCliError::Spawn("p".into()).to_string().contains("p"));
        let unexpected = WpCliError::Unexpected {
            label: "tz".into(),
            output: "o".into(),
        };
        assert_eq!(unexpected.to_string(), "tz returned unexpected output: o");
    }

    // --- time limits ---------------------------------------------------------

    /// Limit used where a test expects expiry: long enough for `sh` to start
    /// its background job and write the pid file (also on a loaded host),
    /// short enough to be fast.
    const TINY: Duration = Duration::from_secs(1);

    /// Limit used where a test expects completion.
    const AMPLE: Duration = Duration::from_secs(10);

    /// Whether `pid` is gone or a zombie (killed; its new parent reaps it).
    fn process_dead(pid: i32) -> bool {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            // Field 3 (state) follows the `(comm)` field.
            Ok(stat) => stat
                .rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('Z')),
        }
    }

    /// Waits up to 5 s for `pid` to die (see [`process_dead`]).
    fn dies_soon(pid: i32) -> bool {
        wait_until(Instant::now() + Duration::from_secs(5), || {
            Ok(process_dead(pid))
        })
        .expect("never errors")
    }

    /// Pid written by a test script to `file`.
    fn read_pid(file: &Path) -> i32 {
        fs::read_to_string(file)
            .expect("pid file")
            .trim()
            .parse()
            .expect("pid")
    }

    /// Script that starts a 30 s `sleep` in the background (same process
    /// group), records its pid in `file` (atomically: a complete file or
    /// none), then runs `tail`.
    fn background_sleep(file: &Path, tail: &str) -> Vec<String> {
        let f = file.display();
        sh(&format!(
            "sleep 30 & echo $! > '{f}.tmp'; mv '{f}.tmp' '{f}'; {tail}"
        ))
    }

    #[test]
    fn fmt_limit_whole_seconds_or_millis() {
        assert_eq!(fmt_limit(Duration::from_secs(900)), "900 s");
        assert_eq!(fmt_limit(Duration::ZERO), "0 s");
        assert_eq!(fmt_limit(Duration::from_millis(300)), "300 ms");
        assert_eq!(fmt_limit(Duration::from_millis(1500)), "1500 ms");
    }

    #[test]
    fn timed_out_display_with_and_without_stderr() {
        let err = |stderr: &str| WpCliError::TimedOut {
            label: "install language de_DE".into(),
            after: Duration::from_secs(900),
            stderr: stderr.into(),
        };
        assert_eq!(
            err("").to_string(),
            "install language de_DE timed out after 900 s and was killed"
        );
        assert_eq!(
            err(" \n").to_string(),
            "install language de_DE timed out after 900 s and was killed"
        );
        assert_eq!(
            err("Downloading translation…\n").to_string(),
            "install language de_DE timed out after 900 s and was killed: Downloading translation…"
        );
    }

    #[test]
    fn wait_until_done_at_once_does_not_sleep() {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(60);
        assert!(wait_until(deadline, || Ok(true)).expect("ok"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn wait_until_expired_deadline_checks_once() {
        let mut calls = 0;
        let expired = wait_until(Instant::now(), || {
            calls += 1;
            Ok(false)
        });
        assert!(!expired.expect("ok"));
        assert_eq!(calls, 1);
    }

    #[test]
    fn wait_until_polls_until_true_or_deadline() {
        let mut calls = 0;
        let deadline = Instant::now() + Duration::from_secs(60);
        let done = wait_until(deadline, || {
            calls += 1;
            Ok(calls == 3)
        });
        assert!(done.expect("ok"));
        assert_eq!(calls, 3);

        let started = Instant::now();
        let never = wait_until(started + Duration::from_millis(50), || Ok(false));
        assert!(!never.expect("ok"));
        assert!(started.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn wait_until_propagates_errors() {
        let deadline = Instant::now() + Duration::from_secs(60);
        let err = wait_until(deadline, || Err(io::Error::other("boom"))).unwrap_err();
        assert_eq!(err.to_string(), "boom");
    }

    #[test]
    fn child_leads_its_own_process_group() {
        // `$$` is the shell's pid; field 5 of /proc/<pid>/stat is its pgid.
        let out = execute("l", &sh("echo $$ $(cut -d' ' -f5 /proc/$$/stat)"), None).expect("ok");
        let ids: Vec<&str> = out.split_whitespace().collect();
        assert_eq!(ids.len(), 2, "{out}");
        assert_eq!(ids[0], ids[1], "pid and pgid differ: {out}");
    }

    #[test]
    fn execute_within_completes_under_limit() {
        let started = Instant::now();
        assert_eq!(
            execute_within("l", &sh("sleep 0.2; echo hi"), Some("x"), AMPLE),
            Ok("hi\n".into())
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn execute_within_times_out_and_kills_the_group() {
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let script = background_sleep(&pid_file, "echo started >&2; wait");
        let started = Instant::now();
        let err = execute_within("slow step", &script, None, TINY).unwrap_err();
        // The killed group closed the pipes: no wait for the kill grace.
        assert!(
            started.elapsed() < TINY + KILL_GRACE,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            err,
            WpCliError::TimedOut {
                label: "slow step".into(),
                after: TINY,
                stderr: "started\n".into(),
            }
        );
        assert!(dies_soon(read_pid(&pid_file)), "background sleep survived");
    }

    #[test]
    fn execute_within_times_out_when_a_leftover_holds_the_pipes() {
        // The shell exits at once; its background job keeps stdout open.
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let script = background_sleep(&pid_file, "exit 0");
        let err = execute_within("l", &script, None, TINY).unwrap_err();
        assert!(matches!(err, WpCliError::TimedOut { .. }), "{err:?}");
        assert!(dies_soon(read_pid(&pid_file)), "leftover survived");
    }

    #[test]
    fn execute_within_times_out_with_unread_stdin() {
        // 4 MiB fills the pipe: the writer blocks until the kill (EPIPE).
        let big = "x".repeat(4 << 20);
        let started = Instant::now();
        let err = execute_within("l", &sh("sleep 30"), Some(&big), TINY).unwrap_err();
        assert!(matches!(err, WpCliError::TimedOut { .. }), "{err:?}");
        assert!(
            started.elapsed() < TINY + KILL_GRACE,
            "{:?}",
            started.elapsed()
        );
        assert!(!err.to_string().contains("xxxx"));
    }

    #[test]
    fn execute_within_rejects_out_of_range_limit() {
        let dir = TempDir::new().expect("tempdir");
        let marker = dir.path().join("ran");
        let script = sh(&format!("touch '{}'", marker.display()));
        let err = execute_within("l", &script, None, Duration::MAX).unwrap_err();
        assert_eq!(
            err,
            WpCliError::Spawn("time limit of l out of range".into())
        );
        assert!(!marker.exists(), "nothing may run");
    }

    #[test]
    fn abort_child_kills_the_whole_group() {
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let mut child = spawn(&background_sleep(&pid_file, "wait"), true).expect("spawn");
        assert!(wait_until(Instant::now() + AMPLE, || Ok(pid_file.exists())).expect("ok"));
        abort_child(&mut child, "l", &io::Error::other("boom"));
        assert!(dies_soon(read_pid(&pid_file)), "background sleep survived");
    }

    #[test]
    fn realtime_signal_exit_maps_like_any_signal() {
        // Signal 40 (SIGRTMIN+6 on glibc) is unknown to nix's `Signal`.
        let rt = execute("rt", &sh("kill -s 40 $$; sleep 1"), None).unwrap_err();
        let term = execute("rt", &sh("kill -s TERM $$; sleep 1"), None).unwrap_err();
        assert_eq!(rt, term);
        assert!(
            matches!(rt, WpCliError::Failed { status: -1, .. }),
            "{rt:?}"
        );
    }

    #[test]
    fn group_kill_skipped_only_when_child_is_already_reaped() {
        assert!(!may_kill_group(&io::Error::from_raw_os_error(libc::ECHILD)));
        assert!(may_kill_group(&io::Error::from_raw_os_error(libc::EINTR)));
        assert!(may_kill_group(&io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(may_kill_group(&io::Error::other("x")));
    }

    #[test]
    fn has_exited_reports_running_then_exited_without_reaping() {
        let mut child = spawn(&sh("sleep 0.3"), false).expect("spawn");
        assert!(!has_exited(&child).expect("running"));
        let deadline = Instant::now() + AMPLE;
        assert!(wait_until(deadline, || has_exited(&child)).expect("ok"));
        // Not reaped: asking again still works and the status is intact.
        assert!(has_exited(&child).expect("still a zombie"));
        assert!(child.wait().expect("reap").success());
        let gone = has_exited(&child).unwrap_err();
        assert!(!may_kill_group(&gone), "{gone:?}");
    }

    #[test]
    fn exited_leader_stays_unreaped_until_the_group_is_killed() {
        // The shell exits at once, but a holder that left the group
        // (`setsid`) keeps the pipes open, so the step never completes.
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let f = pid_file.display();
        let script = sh(&format!(
            "setsid sleep 30 & echo $! > '{f}.tmp'; mv '{f}.tmp' '{f}'; exit 0"
        ));
        let mut child = spawn(&script, false).expect("spawn");
        let leader = child_pid(&child).expect("pid").as_raw();
        let pipes = start_output_readers(&mut child, "l", None).expect("readers");
        let done = wait_until(Instant::now() + TINY, || step_complete(&child, &pipes));
        assert!(!done.expect("ok"), "pipes are still held");
        // Exited but not reaped: a zombie keeps the pid and group id reserved.
        assert!(has_exited(&child).expect("waitid"));
        let stat = fs::read_to_string(format!("/proc/{leader}/stat")).expect("still listed");
        assert!(
            stat.rsplit_once(") ")
                .is_some_and(|(_, r)| r.starts_with('Z')),
            "{stat}"
        );
        let holder = read_pid(&pid_file);
        assert!(!process_dead(holder));
        // Release the pipes first (the holder is outside the group), then stop.
        let _ = nix::sys::signal::kill(Pid::from_raw(holder), Signal::SIGKILL);
        assert!(stop_group(&mut child, pipes).is_some(), "pipes drained");
        assert!(
            !Path::new(&format!("/proc/{leader}")).exists(),
            "leader reaped"
        );
    }

    #[test]
    fn child_gets_sigterm_when_its_spawning_thread_exits() {
        // The parent-death signal follows the spawning thread (in e2sp the
        // main thread, i.e. the process).
        let mut child = thread::spawn(|| spawn(&sh("sleep 30"), false).expect("spawn"))
            .join()
            .expect("thread");
        let started = Instant::now();
        let status = child.wait().expect("wait");
        assert_eq!(status.signal(), Some(Signal::SIGTERM as i32));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// Root-only: `runuser` drops to `www-data` and stays in e2sp's new
    /// process group, so a timeout kills the sandboxed command's children.
    #[test]
    #[ignore = "needs root, runuser and the www-data user"]
    fn root_timeout_kills_the_sandboxed_group() {
        let _root = crate::test_support::root_test_lock();
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o777)).expect("chmod");
        let pid_file = dir.path().join("pid");
        let mut argv = sandbox_prefix(Path::new(WP_CLI_STATE_DIR));
        argv.extend(background_sleep(&pid_file, "wait"));
        let err = execute_within("sandboxed", &argv, None, Duration::from_secs(2)).unwrap_err();
        assert!(matches!(err, WpCliError::TimedOut { .. }), "{err:?}");
        let pid = read_pid(&pid_file);
        let owner = fs::metadata(&pid_file).expect("pid file").uid();
        assert_eq!(
            Some(owner),
            User::from_name(WEB_SERVER_USER)
                .ok()
                .flatten()
                .map(|u| u.uid.as_raw())
        );
        assert!(dies_soon(pid), "www-data sleep {pid} survived");
    }

    /// Root-only: if e2sp dies, `runuser` gets `SIGTERM` (parent-death
    /// signal) and stops the sandboxed command instead of leaving it running.
    /// The spawning thread exits only once the command runs: a `SIGTERM`
    /// before `runuser` sets up its handler just kills `runuser` itself.
    #[test]
    #[ignore = "needs root, runuser and the www-data user"]
    fn root_parent_death_stops_the_sandboxed_command() {
        let _root = crate::test_support::root_test_lock();
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o777)).expect("chmod");
        let pid_file = dir.path().join("pid");
        let f = pid_file.display().to_string();
        let mut argv = sandbox_prefix(Path::new(WP_CLI_STATE_DIR));
        argv.extend(sh(&format!(
            "echo $$ > '{f}.tmp'; mv '{f}.tmp' '{f}'; exec sleep 30"
        )));
        let ready = pid_file.clone();
        let mut child = thread::spawn(move || {
            let child = spawn(&argv, false).expect("spawn");
            let deadline = Instant::now() + AMPLE;
            assert!(wait_until(deadline, || Ok(ready.exists())).expect("ok"));
            child
        })
        .join()
        .expect("thread");
        let started = Instant::now();
        let status = child.wait().expect("wait");
        // runuser kills its child, then re-raises SIGTERM on itself.
        assert_eq!(status.signal(), Some(Signal::SIGTERM as i32), "{status:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(dies_soon(read_pid(&pid_file)), "sandboxed sleep survived");
    }

    // --- select_php_cli ----------------------------------------------------

    /// Creates `dir/name` as a file with `mode`.
    fn make_file(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\n").expect("write");
        fs::set_permissions(&path, Permissions::from_mode(mode)).expect("chmod");
        path
    }

    #[test]
    fn select_php_cli_matching_binary() {
        let dir = TempDir::new().expect("tempdir");
        let path = make_file(dir.path(), "php8.3", 0o755);
        let v: PhpVersion = "8.3".parse().expect("version");
        assert_eq!(select_php_cli(v, dir.path()), PhpCliChoice::Matching(path));
    }

    #[test]
    fn select_php_cli_absent_or_other_version_falls_back() {
        let dir = TempDir::new().expect("tempdir");
        make_file(dir.path(), "php8.1", 0o755);
        let v: PhpVersion = "8.3".parse().expect("version");
        assert_eq!(select_php_cli(v, dir.path()), PhpCliChoice::Fallback);
    }

    #[test]
    fn select_php_cli_rejects_dir_and_non_executable() {
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir(dir.path().join("php8.3")).expect("mkdir");
        make_file(dir.path(), "php8.4", 0o644);
        for v in ["8.3", "8.4"] {
            let v: PhpVersion = v.parse().expect("version");
            assert_eq!(select_php_cli(v, dir.path()), PhpCliChoice::Fallback, "{v}");
        }
    }

    #[test]
    fn select_php_cli_follows_symlink_to_binary() {
        let dir = TempDir::new().expect("tempdir");
        let real = make_file(dir.path(), "real-php", 0o755);
        symlink(&real, dir.path().join("php8.3")).expect("symlink");
        symlink(dir.path().join("gone"), dir.path().join("php8.4")).expect("symlink");
        let v = |s: &str| s.parse::<PhpVersion>().expect("version");
        assert!(matches!(
            select_php_cli(v("8.3"), dir.path()),
            PhpCliChoice::Matching(_)
        ));
        assert_eq!(select_php_cli(v("8.4"), dir.path()), PhpCliChoice::Fallback);
    }

    #[test]
    fn php_choice_program() {
        assert_eq!(PhpCliChoice::Fallback.program(), "php");
        assert_eq!(
            PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.5")).program(),
            "/usr/bin/php8.5"
        );
    }

    // --- check_phar ----------------------------------------------------------

    #[test]
    fn phar_decision_matrix() {
        let p = Path::new("/usr/local/bin/wp");
        let insecure = |r: Result<(), WpCliError>| matches!(r, Err(WpCliError::Insecure(_)));
        assert!(matches!(
            evaluate_phar(p, None, 0),
            Err(WpCliError::NotFound(_))
        ));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Symlink, 0, 0o777),
            0
        )));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Directory, 0, 0o755),
            0
        )));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Other, 0, 0o755),
            0
        )));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Regular, 1000, 0o755),
            0
        )));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Regular, 0, 0o775),
            0
        )));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Regular, 0, 0o757),
            0
        )));
        assert!(insecure(evaluate_phar(
            p,
            facts(FileKind::Regular, 0, 0o750),
            0
        )));
        assert_eq!(
            evaluate_phar(p, facts(FileKind::Regular, 0, 0o755), 0),
            Ok(())
        );
        assert_eq!(
            evaluate_phar(p, facts(FileKind::Regular, 0, 0o644), 0),
            Ok(())
        );
    }

    #[test]
    fn phar_errors_name_path_and_rule() {
        let p = Path::new("/x/wp");
        let message = |facts| evaluate_phar(p, facts, 0).unwrap_err().to_string();
        assert_eq!(
            message(facts(FileKind::Regular, 5, 0o755)),
            "refusing unsafe path: WP-CLI phar /x/wp must be owned by uid 0, not uid 5"
        );
        assert_eq!(
            message(facts(FileKind::Regular, 0, 0o775)),
            "refusing unsafe path: WP-CLI phar /x/wp must not be group/world-writable (mode 0775)"
        );
        assert_eq!(
            message(facts(FileKind::Regular, 0, 0o750)),
            "refusing unsafe path: WP-CLI phar /x/wp is not world-readable (mode 0750; www-data cannot read it)"
        );
        assert_eq!(
            message(facts(FileKind::Symlink, 0, 0o777)),
            "refusing unsafe path: WP-CLI phar /x/wp is a symlink"
        );
        assert_eq!(
            message(facts(FileKind::Directory, 0, 0o755)),
            "refusing unsafe path: WP-CLI phar /x/wp is not a regular file"
        );
    }

    #[test]
    fn check_phar_does_not_follow_symlinks() {
        let dir = TempDir::new().expect("tempdir");
        let real = make_file(dir.path(), "wp-real", 0o755);
        let link = dir.path().join("wp");
        symlink(&real, &link).expect("symlink");
        let err = check_phar(&link).unwrap_err();
        assert!(err.to_string().contains("is a symlink"), "{err}");
    }

    /// A phar in `<tmp>/local/bin` (both dirs 0755) for [`check_phar_with`],
    /// owned by the current user.
    fn phar_tree() -> (TempDir, PathBuf, Vec<PathBuf>) {
        let tmp = TempDir::new().expect("tempdir");
        let bin = tmp.path().join("local").join("bin");
        fs::create_dir_all(&bin).expect("mkdir");
        let parents = vec![bin.clone(), tmp.path().join("local")];
        for dir in &parents {
            fs::set_permissions(dir, Permissions::from_mode(0o755)).expect("chmod");
        }
        let phar = make_file(&bin, "wp", 0o755);
        (tmp, phar, parents)
    }

    #[test]
    fn check_phar_with_accepts_trusted_phar_and_parents() {
        let (_tmp, phar, parents) = phar_tree();
        assert_eq!(check_phar_with(&phar, &parents, me()), Ok(()));
        let missing = parents[0].join("none");
        assert!(matches!(
            check_phar_with(&missing, &parents, me()),
            Err(WpCliError::NotFound(_))
        ));
    }

    #[test]
    fn check_phar_with_refuses_a_writable_parent() {
        let (_tmp, phar, parents) = phar_tree();
        // Legacy Debian `/usr/local` layout (root:staff 2775).
        fs::set_permissions(&parents[1], Permissions::from_mode(0o2775)).expect("chmod");
        let err = check_phar_with(&phar, &parents, me()).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "refusing unsafe path: WP-CLI phar {}: directory {} must not be group/world-writable (mode 2775)",
                phar.display(),
                parents[1].display()
            )
        );
        assert!(
            matches!(
                &err,
                WpCliError::InsecureParent { dir, fault: ParentFault::OwnerOrMode, .. }
                    if *dir == parents[1]
            ),
            "{err:?}"
        );
        // The phar's own directory is checked first.
        fs::set_permissions(&parents[0], Permissions::from_mode(0o757)).expect("chmod");
        let err = check_phar_with(&phar, &parents, me()).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("directory {} must not", parents[0].display())),
            "{err}"
        );
    }

    #[test]
    fn check_phar_with_refuses_a_symlinked_parent() {
        let (tmp, phar, parents) = phar_tree();
        let link = tmp.path().join("bin-link");
        symlink(&parents[0], &link).expect("symlink");
        let err = check_phar_with(&phar, std::slice::from_ref(&link), me()).unwrap_err();
        assert!(
            err.to_string()
                .contains("is not a directory (symlinks are refused)"),
            "{err}"
        );
        assert!(
            matches!(
                &err,
                WpCliError::InsecureParent { dir, fault: ParentFault::NotADirectory, .. }
                    if *dir == link
            ),
            "{err:?}"
        );
    }

    #[test]
    fn check_phar_with_reports_an_uninspectable_parent() {
        let (tmp, phar, _parents) = phar_tree();
        let missing = tmp.path().join("missing");
        let err = check_phar_with(&phar, std::slice::from_ref(&missing), me()).unwrap_err();
        assert!(err.to_string().contains("cannot be inspected"), "{err}");
        assert!(
            matches!(
                &err,
                WpCliError::InsecureParent { dir, fault: ParentFault::Uninspectable, .. }
                    if *dir == missing
            ),
            "{err:?}"
        );
    }

    #[test]
    fn parent_fault_of_each_kind() {
        let f = |kind| FileFacts {
            kind,
            uid: 0,
            mode: 0o777,
        };
        assert_eq!(ParentFault::of(None), ParentFault::Uninspectable);
        assert_eq!(
            ParentFault::of(Some(&f(FileKind::Directory))),
            ParentFault::OwnerOrMode
        );
        for kind in [FileKind::Symlink, FileKind::Regular, FileKind::Other] {
            assert_eq!(
                ParentFault::of(Some(&f(kind))),
                ParentFault::NotADirectory,
                "{kind:?}"
            );
        }
    }

    /// Current uid.
    fn me() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    // --- state dir -------------------------------------------------------------

    #[test]
    fn state_dir_chain_for_production_path() {
        let chain = state_dir_chain(Path::new(WP_CLI_STATE_DIR)).expect("chain");
        let expected = [
            ("/var/cache", DirRole::Anchor),
            ("/var/cache/e2sp", DirRole::RootOwned),
            ("/var/cache/e2sp/wp-cli", DirRole::RootOwned),
            ("/var/cache/e2sp/wp-cli/home", DirRole::WebOwned),
            ("/var/cache/e2sp/wp-cli/cache", DirRole::WebOwned),
        ]
        .map(|(p, r)| (PathBuf::from(p), r));
        assert_eq!(chain, expected);
    }

    #[test]
    fn state_dir_chain_needs_two_ancestors() {
        for p in ["/", "/a", "a", "a/b"] {
            assert!(state_dir_chain(Path::new(p)).is_err(), "{p}");
        }
        assert!(state_dir_chain(Path::new("/a/b")).is_ok());
    }

    #[test]
    fn decide_absent_entries() {
        let p = Path::new("/d");
        assert_eq!(
            decide_dir(p, DirRole::WebOwned, None, OWNERS),
            Ok(DirAction::Create)
        );
        assert_eq!(
            decide_dir(p, DirRole::RootOwned, None, OWNERS),
            Ok(DirAction::Create)
        );
        assert!(matches!(
            decide_dir(p, DirRole::Anchor, None, OWNERS),
            Err(WpCliError::NotFound(_))
        ));
    }

    #[test]
    fn decide_refuses_symlinks_and_non_dirs_for_every_role() {
        let p = Path::new("/d");
        for role in [DirRole::Anchor, DirRole::RootOwned, DirRole::WebOwned] {
            for kind in [FileKind::Symlink, FileKind::Regular, FileKind::Other] {
                let r = decide_dir(p, role, facts(kind, 0, 0o755), OWNERS);
                assert!(
                    matches!(r, Err(WpCliError::Insecure(_))),
                    "{role:?} {kind:?}"
                );
            }
        }
    }

    #[test]
    fn decide_web_owned_leaf() {
        let p = Path::new("/d");
        let d = |uid, mode| {
            decide_dir(
                p,
                DirRole::WebOwned,
                facts(FileKind::Directory, uid, mode),
                OWNERS,
            )
        };
        assert_eq!(d(33, 0o700), Ok(DirAction::Reapply));
        assert_eq!(d(33, 0o777), Ok(DirAction::Reapply));
        assert_eq!(d(0, 0o700), Ok(DirAction::Reapply));
        assert!(matches!(d(1000, 0o700), Err(WpCliError::Insecure(_))));
    }

    #[test]
    fn decide_root_owned_and_anchor() {
        let p = Path::new("/d");
        let d =
            |role, uid, mode| decide_dir(p, role, facts(FileKind::Directory, uid, mode), OWNERS);
        assert_eq!(d(DirRole::RootOwned, 0, 0o755), Ok(DirAction::Reapply));
        assert_eq!(d(DirRole::RootOwned, 0, 0o700), Ok(DirAction::Reapply));
        assert_eq!(d(DirRole::Anchor, 0, 0o755), Ok(DirAction::Keep));
        for role in [DirRole::Anchor, DirRole::RootOwned] {
            assert!(d(role, 33, 0o755).is_err(), "{role:?} owner");
            assert!(d(role, 0, 0o775).is_err(), "{role:?} group-writable");
            assert!(d(role, 0, 0o757).is_err(), "{role:?} world-writable");
        }
    }

    /// Permission bits of `path`.
    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).expect("lstat").mode() & 0o7777
    }

    #[test]
    fn ensure_state_dir_creates_chain_and_is_idempotent() {
        let tmp = TempDir::new().expect("tempdir");
        let state = tmp.path().join("e2sp").join("wp-cli");
        for _ in 0..2 {
            ensure_state_dir_in(&state, self_owners()).expect("ensure");
            assert_eq!(mode_of(&tmp.path().join("e2sp")), ROOT_DIR_MODE);
            assert_eq!(mode_of(&state), ROOT_DIR_MODE);
            assert_eq!(mode_of(&state.join("home")), LEAF_DIR_MODE);
            assert_eq!(mode_of(&state.join("cache")), LEAF_DIR_MODE);
        }
    }

    #[test]
    fn ensure_state_dir_reapplies_leaf_mode() {
        let tmp = TempDir::new().expect("tempdir");
        let state = tmp.path().join("e2sp").join("wp-cli");
        ensure_state_dir_in(&state, self_owners()).expect("ensure");
        fs::set_permissions(state.join("home"), Permissions::from_mode(0o777)).expect("chmod");
        ensure_state_dir_in(&state, self_owners()).expect("ensure");
        assert_eq!(mode_of(&state.join("home")), LEAF_DIR_MODE);
    }

    #[test]
    fn ensure_state_dir_refuses_symlinked_leaf_without_touching_target() {
        let tmp = TempDir::new().expect("tempdir");
        let state = tmp.path().join("e2sp").join("wp-cli");
        ensure_state_dir_in(&state, self_owners()).expect("ensure");
        let target = tmp.path().join("victim");
        fs::create_dir(&target).expect("mkdir");
        fs::set_permissions(&target, Permissions::from_mode(0o751)).expect("chmod");
        fs::remove_dir(state.join("cache")).expect("rmdir");
        symlink(&target, state.join("cache")).expect("symlink");
        let err = ensure_state_dir_in(&state, self_owners()).unwrap_err();
        assert!(matches!(err, WpCliError::Insecure(_)), "{err:?}");
        assert_eq!(mode_of(&target), 0o751);
    }

    #[test]
    fn ensure_state_dir_refuses_file_and_symlinked_parent() {
        let tmp = TempDir::new().expect("tempdir");
        fs::write(tmp.path().join("e2sp"), "").expect("write");
        let state = tmp.path().join("e2sp").join("wp-cli");
        assert!(matches!(
            ensure_state_dir_in(&state, self_owners()),
            Err(WpCliError::Insecure(_))
        ));
        let tmp2 = TempDir::new().expect("tempdir");
        fs::create_dir(tmp2.path().join("real")).expect("mkdir");
        symlink(tmp2.path().join("real"), tmp2.path().join("e2sp")).expect("symlink");
        let state2 = tmp2.path().join("e2sp").join("wp-cli");
        assert!(matches!(
            ensure_state_dir_in(&state2, self_owners()),
            Err(WpCliError::Insecure(_))
        ));
        assert!(!tmp2.path().join("real").join("wp-cli").exists());
    }

    #[test]
    fn ensure_state_dir_requires_anchor() {
        let tmp = TempDir::new().expect("tempdir");
        let state = tmp.path().join("missing").join("e2sp").join("wp-cli");
        assert!(matches!(
            ensure_state_dir_in(&state, self_owners()),
            Err(WpCliError::NotFound(_))
        ));
        assert!(!tmp.path().join("missing").exists());
    }

    #[test]
    fn ensure_state_dir_refuses_writable_root_owned_parent() {
        let tmp = TempDir::new().expect("tempdir");
        let parent = tmp.path().join("e2sp");
        fs::create_dir(&parent).expect("mkdir");
        fs::set_permissions(&parent, Permissions::from_mode(0o777)).expect("chmod");
        let err = ensure_state_dir_in(&parent.join("wp-cli"), self_owners()).unwrap_err();
        assert!(err.to_string().contains("group/world-writable"), "{err}");
    }

    #[test]
    fn root_gid_is_zero_only_for_real_root() {
        assert_eq!(OWNERS.root_gid(), 0);
        let o = StateOwners {
            root_uid: 1000,
            web_uid: 1000,
            web_gid: 7,
        };
        assert_eq!(o.root_gid(), 7);
    }

    // --- QA VM only ------------------------------------------------------------

    /// Runner for the fixture site's root (`E2SP_TEST_SITE_ROOT`), or `None`
    /// after a visible skip when the fixture env is missing (see
    /// `test_support::fixture_or_skip`; fails instead inside the e2e image).
    fn qa_runner(test: &str) -> Option<WpCli> {
        let fixture = crate::test_support::fixture_or_skip(test)?;
        Some(WpCli::for_site(
            Path::new(&fixture.root),
            PhpVersion::default_version(),
        ))
    }

    #[test]
    #[ignore = "QA VM: needs root, www-data, PHP CLI and the WP-CLI phar"]
    fn qa_cli_version() {
        let _root = crate::test_support::root_test_lock();
        let Some(cli) = qa_runner("qa_cli_version") else {
            return;
        };
        check_phar(Path::new(WP_CLI_PATH)).expect("phar");
        ensure_wp_cli_state_dir().expect("state dir");
        let version = cli.check().expect("wp cli version");
        assert!(version.starts_with("WP-CLI "), "{version}");
    }

    #[test]
    #[ignore = "QA VM: needs root, www-data and php<X.Y>-cli + php<X.Y>-mysql"]
    fn qa_php_check() {
        let _root = crate::test_support::root_test_lock();
        let Some(cli) = qa_runner("qa_php_check") else {
            return;
        };
        ensure_wp_cli_state_dir().expect("state dir");
        cli.php_check().expect("mysqli loaded");
    }

    #[test]
    #[ignore = "QA VM: needs root, www-data and the PHP CLI"]
    fn qa_timezone_is_valid() {
        let _root = crate::test_support::root_test_lock();
        let Some(cli) = qa_runner("qa_timezone_is_valid") else {
            return;
        };
        ensure_wp_cli_state_dir().expect("state dir");
        assert_eq!(cli.timezone_is_valid("Europe/Paris"), Ok(true));
        assert_eq!(cli.timezone_is_valid("UTC"), Ok(true));
        assert_eq!(cli.timezone_is_valid("Mars/Olympus"), Ok(false));
        assert_eq!(cli.timezone_is_valid("UTC\n"), Ok(false));
    }
}
