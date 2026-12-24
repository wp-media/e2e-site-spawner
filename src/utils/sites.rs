//! Site management utilities for file system operations.
//!
//! This module provides functions for managing site directories, files, and WordPress installations.
//! It includes comprehensive error handling, atomic file operations, and rollback capabilities
//! for failed site creation attempts.
//!
//! # Security Features
//!
//! - Atomic file creation to prevent race conditions
//! - Permission management for Unix systems
//! - Path validation to prevent traversal attacks
//! - Ownership management for web server compatibility
//!
//! # Core Functionality
//!
//! - Site directory creation and removal
//! - WordPress installation and configuration
//! - Rollback mechanism for failed operations
//! - File and directory permission management

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process;
use std::{fs, io};

use crate::cli::commands::SpawnSteps;
use crate::cli::commands::{REMOVE_NGINX_CONFIG, REMOVE_SITE_DIRECTORY, REMOVE_SSL_DIRECTORY};
use crate::cli::outcome::{StepCode, WarningCode};
use crate::cli::recovery::{Left, Rollback};
use crate::constants::{
    ENV_BIN, RUNUSER_BIN, WEB_SERVER_GROUP, WEB_SERVER_USER, WORDPRESS_EXTRACT_TIMEOUT,
    WP_CONFIG_E2SP_MARKER, WP_UPLOADS_PERMISSIONS, WP_UPLOADS_RELATIVE_PATH,
};
use crate::nginx;
use crate::nginx::ReloadError;
use crate::nginx::config::ConfigCheckError;
use crate::utils::acme_conf::SavedWebroot;
use crate::utils::acme_dir::EarlierRegistrations;
use crate::utils::bounded_process::{self, Input, ProcError, timed_out_message};
use crate::utils::db::{self, DropOutcome};
use crate::utils::diag;
use crate::utils::download_url::DownloadUrl;
use crate::utils::fs_new;
use crate::utils::guard_probe::wait_until_closed;
use crate::utils::safe_dir::{self, SafeDir, chown_tree, hand_over_tree, remove_site, remove_tree};
use crate::utils::ssl;
use crate::utils::term::{err, out};
use crate::utils::untrusted::{inline, quoted};
use crate::utils::wp_guard::{self, Access, WP_CONFIG_FILE};
use nix::unistd::{Gid, Group, Uid, fchown};
use rand::Rng;
use std::env;
use std::ffi::OsString;

/// Error type for file creation operations.
///
/// Provides specific error variants for different failure scenarios
/// in file and directory operations, enabling precise error handling
/// and meaningful error messages to users.
#[derive(Debug)]
pub enum FileCreationError {
    /// Path validation failed (empty, invalid characters, etc.)
    InvalidPath(String),
    /// Operation failed due to insufficient permissions
    InsufficientPermissions(String),
    /// Directory creation operation failed
    DirectoryCreationFailed(String),
    /// File write operation failed
    FileWriteFailed(String),
    /// The WordPress archive could not be downloaded, or is not proven intact
    DownloadFailed(String),
    /// Failed to set file or directory permissions
    PermissionSetFailed(String),
    /// PHP does not run what keeps a new WordPress closed: nothing of it was unpacked
    NotClosed(String),
    /// Detected attempt at path traversal attack
    PathTraversal(String),
    /// Creating something failed halfway and removing it again failed too
    Leftover {
        /// Why the creation failed
        cause: Box<FileCreationError>,
        /// The file or directory that is still there
        path: String,
        /// Why it could not be removed
        reason: String,
    },
    /// The private download directory could not be removed
    DownloadLeft {
        /// The error to report: why the installation failed, or if it worked,
        /// why the directory could not be removed
        cause: Box<FileCreationError>,
        /// The directory
        path: String,
    },
}

impl std::fmt::Display for FileCreationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileCreationError::InvalidPath(msg) => write!(f, "Invalid path: {}", msg),
            FileCreationError::InsufficientPermissions(msg) => {
                write!(f, "Insufficient permissions: {}", msg)
            }
            FileCreationError::DirectoryCreationFailed(msg) => {
                write!(f, "Failed to create directory: {}", msg)
            }
            FileCreationError::FileWriteFailed(msg) | FileCreationError::DownloadFailed(msg) => {
                write!(f, "Failed to write file: {}", msg)
            }
            FileCreationError::PermissionSetFailed(msg) => {
                write!(f, "Failed to set permissions: {}", msg)
            }
            FileCreationError::NotClosed(msg) => f.write_str(msg),
            FileCreationError::PathTraversal(msg) => write!(f, "Path traversal detected: {}", msg),
            // No advice here: a rollback may still remove it, only the caller knows.
            FileCreationError::Leftover {
                cause,
                path,
                reason,
            } => write!(f, "{cause}. '{path}' could not be removed again: {reason}"),
            FileCreationError::DownloadLeft { cause, .. } => write!(f, "{cause}"),
        }
    }
}

impl std::error::Error for FileCreationError {}

impl FileCreationError {
    /// The error that stopped the creation, whatever was left.
    fn cause(&self) -> &Self {
        match self {
            Self::Leftover { cause, .. } | Self::DownloadLeft { cause, .. } => cause.cause(),
            _ => self,
        }
    }

    /// Whether the cause is [`Self::DownloadFailed`].
    pub fn is_download_failure(&self) -> bool {
        matches!(self.cause(), Self::DownloadFailed(_))
    }

    /// Whether the cause is [`Self::NotClosed`].
    pub fn is_not_closed(&self) -> bool {
        matches!(self.cause(), Self::NotClosed(_))
    }
}

/// Groups of related steps for coordinated rollback.
///
/// These groups ensure that related operations (like all nginx configs
/// or all SSL files) are treated as a unit during rollback, preventing
/// redundant or conflicting cleanup operations.
const STEP_GROUPS: &[&[SpawnSteps]] = &[
    &REMOVE_NGINX_CONFIG,
    &REMOVE_SITE_DIRECTORY,
    &REMOVE_SSL_DIRECTORY,
];

/// Checks if a step from the same group has already been reverted.
///
/// This helper function prevents duplicate rollback operations by checking
/// if any step from the same logical group has already been processed.
/// Uses `std::mem::discriminant` to compare enum variants regardless of
/// their associated data.
///
/// # Arguments
///
/// * `step` - The step to check
/// * `reverted_steps` - List of steps that have already been reverted
///
/// # Returns
///
/// * `true` if a step from the same group has been reverted
/// * `false` if this is the first step from its group to be reverted
///
/// # Implementation Details
///
/// Uses discriminant comparison to handle enum variants with data,
/// allowing `CreateDatabase("db1")` and `CreateDatabase("db2")` to be
/// recognized as the same step type.
fn is_step_group_reverted(step: &SpawnSteps, reverted_steps: &[SpawnSteps]) -> bool {
    // Find which group this step belongs to
    for group in STEP_GROUPS {
        if group
            .iter()
            .any(|group_step| std::mem::discriminant(step) == std::mem::discriminant(group_step))
        {
            // Check if any step from this group has been reverted
            return reverted_steps.iter().any(|reverted| {
                group.iter().any(|group_step| {
                    std::mem::discriminant(reverted) == std::mem::discriminant(group_step)
                })
            });
        }
    }

    // Handle steps not in any group (like CreateDatabase)
    matches!(step, SpawnSteps::CreateDatabase(_))
        && reverted_steps
            .iter()
            .any(|s| matches!(s, SpawnSteps::CreateDatabase(_)))
}

/// Reverts all completed steps when site creation fails.
///
/// This function performs a coordinated rollback of all operations that were
/// successfully completed before a failure occurred. It processes steps in
/// reverse order to ensure proper cleanup and uses step groups to prevent
/// redundant operations.
///
/// # Arguments
///
/// * `site_name` - Name of the site being reverted
/// * `steps` - Vector of steps that were completed before failure
/// * `nginx_config` - Nginx configuration containing paths to clean up
///
/// # Behavior
///
/// 1. Processes steps in reverse order (LIFO), except that an earlier acme.sh
///    registration gets its webroot back first (`rollback_order`)
/// 2. Skips steps if another step from the same group was already reverted
/// 3. Continues reverting even if individual rollback operations fail
/// 4. Once everything is removed, makes Nginx stop serving the site if it
///    may have loaded it ([`SpawnSteps::NginxReloaded`])
/// 5. Logs all operations and errors
///
/// # Returns
///
/// What each step did, in the order they ran, and what is left.
///
/// # Error Handling
///
/// Individual rollback failures are logged but don't stop the overall
/// rollback process, ensuring maximum cleanup even in error conditions.
pub fn revert_site_spawn(
    site_name: &str,
    steps: &[SpawnSteps],
    nginx_config: &nginx::config::NginxConfig,
) -> Rollback {
    err!("✗ Site creation failed, reverting changes...");
    let mut rollback = Rollback::default();
    let mut reverted_steps_completed: Vec<SpawnSteps> = Vec::new();
    for step in rollback_order(steps) {
        // Skip if a step from the same group has already been reverted
        if is_step_group_reverted(step, &reverted_steps_completed) {
            continue;
        }

        match step {
            SpawnSteps::CreateNginxConfig | SpawnSteps::CreateNginxConfigWithSSL => {
                out!("Reverting: Deleting Nginx config for site: {}", site_name);
                match remove_file(&nginx_config.nginx_config_file_path) {
                    Ok(()) => rollback.done(StepCode::NginxConfig),
                    Err(e) => {
                        err!("✗ Failed to delete Nginx config for site: {site_name}: {e}");
                        rollback.failed(StepCode::NginxConfig, Left::NginxConfig, &e.to_string());
                    }
                }
            }
            SpawnSteps::CreateSiteDirectory | SpawnSteps::CreateWPConfigFile => {
                let remove = remove_new_site_directory;
                match revert_directory(site_name, "site", Some(&nginx_config.root), remove) {
                    Ok(()) => rollback.done(StepCode::SiteDirectory),
                    Err(e) => rollback.failed(StepCode::SiteDirectory, Left::SiteDirectory, &e),
                }
            }
            SpawnSteps::CreateSSLDirectory | SpawnSteps::CreateSSL => {
                let ssl_root = nginx_config.ssl_root.as_deref();
                match revert_directory(site_name, "SSL", ssl_root, remove_directory) {
                    Ok(()) => rollback.done(StepCode::SslDirectory),
                    Err(e) => rollback.failed(StepCode::SslDirectory, Left::SslDirectory, &e),
                }
            }
            SpawnSteps::AcmeRegistration { before } => {
                match revert_acme_registration(site_name, before) {
                    Ok(()) => rollback.done(StepCode::AcmeRegistration),
                    Err((left, e)) => {
                        rollback.failed_leaving(StepCode::AcmeRegistration, left, &e);
                    }
                }
            }
            SpawnSteps::CreateDatabase(db_name) => {
                out!("Reverting: Dropping database: {}", db_name);
                record_drop(db_name, db::drop_database(db_name), &mut rollback);
            }
            // Only useful once the config file is gone: done after the loop.
            SpawnSteps::NginxReloaded => {}
        }
        reverted_steps_completed.push(step.clone());
    }
    // Last, so a slow or interrupted nginx cannot keep anything from being
    // removed. Until then Nginx only answers for a site without files, and
    // needs no certificate file: it reads those when it loads a config.
    if nginx_loaded_site(steps) {
        let unloaded = unload_site(
            &nginx_config.nginx_config_file_path,
            || {
                // Said first: a hanging nginx is silent for up to two minutes.
                out!("Reverting: Reloading Nginx");
                nginx::config::validate_nginx_configuration()
            },
            nginx::reload_nginx_quietly,
        );
        match unloaded {
            Ok(()) => rollback.done(StepCode::NginxReload),
            Err(why) => {
                err!("{}", still_served_message(site_name, &why.advice));
                let message = format!("Nginx may still serve the site: {}", why.cause);
                rollback.failed(StepCode::NginxReload, Left::NginxReload, &message);
            }
        }
    }
    out!("Site creation process reverted for site: {}", site_name);
    rollback
}

/// The order in which a spawn's steps are reverted (pure): the last one first.
/// Only an acme.sh registration from before the spawn comes before all others:
/// acme.sh may have given it the directory outside the sites, which needs the
/// config that this spawn wrote. So the registration must have its own webroot
/// again when that config goes.
///
/// # Arguments
///
/// * `steps` - The spawn's completed steps.
fn rollback_order(steps: &[SpawnSteps]) -> Vec<&SpawnSteps> {
    let mut order: Vec<&SpawnSteps> = steps.iter().rev().collect();
    // Stable, and `false` sorts first.
    order.sort_by_key(
        |step| !matches!(step, SpawnSteps::AcmeRegistration { before } if before.any()),
    );
    order
}

/// Why the rollback step of a database failed although the database is gone.
pub const GRANT_LEFT: &str = "the database was dropped, but its grant could not be revoked";

/// Records how dropping the spawn's database went, and prints a failure.
///
/// # Arguments
///
/// * `db_name` - The database.
/// * `dropped` - From [`db::drop_database`].
/// * `rollback` - Receives the step.
fn record_drop(db_name: &str, dropped: Result<DropOutcome, db::DbError>, rollback: &mut Rollback) {
    match dropped {
        Ok(DropOutcome::Clean) => rollback.done(StepCode::Database),
        // Already printed, with the cause.
        Ok(DropOutcome::GrantLeft) => rollback.failed(
            StepCode::Database,
            Left::Grant(db_name.to_string()),
            GRANT_LEFT,
        ),
        Err(e) => {
            err!("✗ Failed to drop database: {}: {}", db_name, e);
            let left = Left::Database(db_name.to_string());
            rollback.failed(StepCode::Database, left, &e.to_string());
        }
    }
}

/// Whether the spawn itself made Nginx load the site, or may have (pure). If
/// not, the rollback runs no nginx command.
///
/// Not covered: someone else's reload (e.g. acme.sh's cron) in the short time
/// between creating the config and the spawn's own first reload. If the spawn
/// then fails, Nginx keeps the site until its next reload.
///
/// # Arguments
///
/// * `steps` - The spawn's completed steps
fn nginx_loaded_site(steps: &[SpawnSteps]) -> bool {
    steps
        .iter()
        .any(|step| matches!(step, SpawnSteps::NginxReloaded))
}

/// Why [`unload_site`] did not make Nginx drop the site.
#[derive(Debug, PartialEq, Eq)]
struct StillLoaded {
    /// The complete cause, with nginx's output: for the document.
    cause: String,
    /// The cause in short and what to do about it, on one line without a full
    /// stop: for [`still_served_message`].
    advice: String,
}

/// Makes Nginx drop a site whose config file was removed: checks the
/// remaining configuration, then reloads.
///
/// Nothing runs while the config file is still there (or cannot be looked
/// up): a reload would only load the site again.
///
/// # Arguments
///
/// * `config_path` - The site's removed config file
/// * `check` - Checks the configuration (`nginx -t`)
/// * `reload` - Reloads Nginx
///
/// # Errors
///
/// Why Nginx was not reloaded.
fn unload_site(
    config_path: &str,
    check: impl FnOnce() -> Result<(), ConfigCheckError>,
    reload: impl FnOnce() -> Result<(), ReloadError>,
) -> Result<(), StillLoaded> {
    let gone =
        fs::symlink_metadata(config_path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    if !gone {
        let cause = format!("'{config_path}' could not be removed");
        let advice = format!("{cause}. Remove it");
        return Err(StillLoaded { cause, advice });
    }
    check().map_err(|e| StillLoaded {
        cause: e.to_string(),
        advice: match e {
            // nginx's own output is left out: the printed command shows it again.
            ConfigCheckError::Invalid(_) => {
                "the remaining Nginx configuration is invalid. Fix it".to_string()
            }
            ConfigCheckError::NotChecked(e) => fix_cause_first(&e),
        },
    })?;
    reload().map_err(|e| StillLoaded {
        cause: e.with_output(),
        advice: fix_cause_first(&e.to_string()),
    })
}

/// The first line of an nginx command's `error` and the advice to fix it
/// (pure). The lines after it quote nginx's output.
///
/// # Arguments
///
/// * `error` - The command's error message
fn fix_cause_first(error: &str) -> String {
    let head = error.lines().next().unwrap_or_default();
    format!("{}. Fix the cause", head.trim_end_matches(':'))
}

/// The line for a rollback that could not make Nginx drop the site (pure).
/// It never says the site is gone.
///
/// # Arguments
///
/// * `site_name` - Name of the site being reverted
/// * `cause` - [`StillLoaded::advice`]
fn still_served_message(site_name: &str, cause: &str) -> String {
    format!(
        "✗ Nginx may still serve site '{site_name}': {cause}, then run: sudo nginx -t && sudo systemctl reload nginx"
    )
}

/// Removes one of a spawn's directories during [`revert_site_spawn`], best
/// effort (a failure is reported and the rollback goes on).
///
/// # Arguments
///
/// * `site_name` - Name of the site being reverted
/// * `kind` - `site` or `SSL`, for the messages
/// * `dir` - The directory; `None` (an SSL step without an SSL directory, a
///   programming error) is reported instead of panicking
/// * `remove` - Removes it
///
/// # Errors
///
/// Why the directory stays, already printed.
fn revert_directory(
    site_name: &str,
    kind: &str,
    dir: Option<&str>,
    remove: impl Fn(&str) -> Result<(), FileCreationError>,
) -> Result<(), String> {
    out!("Reverting: Deleting {kind} directory for site: {site_name}");
    dir.ok_or_else(|| format!("no {kind} directory is configured"))
        .and_then(|dir| remove(dir).map_err(|e| e.to_string()))
        .inspect_err(|e| err!("✗ Failed to delete {kind} directory for site: {site_name}: {e}"))
}

/// Reverts [`SpawnSteps::AcmeRegistration`]: unregisters the domain from
/// acme.sh if this spawn registered it, and gives each earlier registration its
/// webroot back. Best effort (a failure is reported and the rollback goes on).
///
/// # Arguments
///
/// * `site_name` - Name of the site being reverted
/// * `before` - The registrations from before the spawn
///
/// # Errors
///
/// What stays and why, already printed.
fn revert_acme_registration(
    site_name: &str,
    before: &EarlierRegistrations,
) -> Result<(), (Vec<Left>, String)> {
    out!("Reverting: acme.sh registration for site: {}", site_name);
    let (mut left, mut errors) = (Vec::new(), Vec::new());
    if let Err(e) = ssl::rollback_acme_registration(site_name, before) {
        let stay = before.made_since().into_iter();
        left.extend(stay.map(|dir| Left::AcmeRegistration(dir.key_type)));
        errors.push(e);
    }
    for webroot in before.webroots() {
        if let Err(e) = put_webroot_back(site_name, webroot) {
            left.push(Left::ChangedAcmeWebroot);
            errors.push(e);
        }
    }
    if !errors.is_empty() {
        return Err((left, errors.join("\n")));
    }
    if before.any() {
        ssl::print_acme_tracking_note(site_name, before, "spawn");
    }
    Ok(())
}

/// Gives an earlier acme.sh registration its webroot back.
///
/// # Errors
///
/// Why it still has that of the spawn, already printed.
fn put_webroot_back(site_name: &str, webroot: &SavedWebroot) -> Result<(), String> {
    match webroot.put_back() {
        Ok(true) => {
            out!("✓ The earlier acme.sh registration of '{site_name}' has its webroot back")
        }
        Ok(false) => {}
        Err(e) => {
            let text = format!(
                "The acme.sh registration of '{site_name}' is older than this spawn, but its webroot could not be put back: {e}"
            );
            err!("✗ {text}");
            return Err(text);
        }
    }
    Ok(())
}

/// `curl` transfer limits and protocol policy for a download (see
/// [`WORDPRESS_DOWNLOAD_LIMITS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DownloadLimits {
    /// `--connect-timeout`: seconds allowed to establish the connection.
    pub(crate) connect_timeout_secs: u32,
    /// `--speed-limit`: an attempt slower than this (bytes/s) for
    /// [`Self::stall_secs`] counts as stalled and is aborted (curl exit 28).
    pub(crate) stall_bytes_per_sec: u32,
    /// `--speed-time`: seconds below [`Self::stall_bytes_per_sec`] before aborting.
    pub(crate) stall_secs: u32,
    /// `--max-time`: hard cap per attempt, in seconds (curl applies it to each retry).
    pub(crate) max_time_secs: u32,
    /// `--retry`: extra attempts after the first one fails.
    pub(crate) retries: u32,
    /// `--retry-delay`: seconds to wait between attempts.
    pub(crate) retry_delay_secs: u32,
    /// `--retry-max-time`: no retry starts after this many seconds, so the
    /// whole download ends within about this plus [`Self::max_time_secs`].
    pub(crate) retry_window_secs: u32,
    /// `--max-redirs`: redirects followed (`--location`) before giving up.
    pub(crate) max_redirects: u32,
    /// `--proto` and `--proto-redir`: the only protocols curl may use, for
    /// the URL and for every redirect target (curl syntax, e.g. `=https`).
    pub(crate) protocols: &'static str,
}

impl DownloadLimits {
    /// Wall-clock backstop for the whole curl run (pure).
    ///
    /// curl (`tool_operate.c`, checked on master and 8.18) decides on a
    /// retry only while less than `retry_window_secs` have passed since the
    /// first attempt, then sleeps `retry_delay_secs` (a `Retry-After` that
    /// would end past the window cancels the retry), and an attempt lasts at
    /// most `max_time_secs`. So the last attempt starts before window +
    /// delay and ends before window + delay + max time; plus
    /// [`CURL_BACKSTOP_MARGIN_SECS`]. curl's own limits always fire first;
    /// this only ends a curl that ignores them (it is killed, see
    /// [`crate::utils::bounded_process::run`]).
    fn backstop(&self) -> std::time::Duration {
        // Saturating: never overflows, whatever the limits.
        let secs = u64::from(self.retry_window_secs)
            .saturating_add(u64::from(self.retry_delay_secs))
            .saturating_add(u64::from(self.max_time_secs))
            .saturating_add(CURL_BACKSTOP_MARGIN_SECS);
        std::time::Duration::from_secs(secs)
    }
}

/// Slack added to [`DownloadLimits::backstop`] for process start-up and
/// curl's own timer granularity.
const CURL_BACKSTOP_MARGIN_SECS: u64 = 60;

/// Limits for `latest.tar.gz` (~40 MB). A stall is cut after 60 s under
/// 1 KiB/s instead of hanging forever; 300 s per attempt still allows a slow
/// (~140 KB/s) link. Up to 3 retries 5 s apart, none started after 300 s,
/// ride out short wordpress.org or network blips and bound one download to
/// ~10 min: under the CI e2e step timeout (30 min, `.github/workflows/e2e.yml`),
/// so curl's own error, and the CI retry, fire first.
///
/// Redirects are followed (a mirror or CDN may redirect; wordpress.org does
/// not), at most 5, and only to `https`: a configured mirror can never send
/// root's curl to `http`, `file` or another protocol.
pub(crate) const WORDPRESS_DOWNLOAD_LIMITS: DownloadLimits = DownloadLimits {
    connect_timeout_secs: 30,
    stall_bytes_per_sec: 1024,
    stall_secs: 60,
    max_time_secs: 300,
    retries: 3,
    retry_delay_secs: 5,
    retry_window_secs: 300,
    max_redirects: 5,
    protocols: "=https",
};

/// Largest `wp-config-sample.php` read into memory (WordPress ships about
/// 3 KiB); the site root is world-writable, so its size is not trusted.
pub(crate) const MAX_WP_CONFIG_SAMPLE_BYTES: u64 = 1024 * 1024;

/// File name of the archive inside the private download directory.
const WORDPRESS_ARCHIVE_NAME: &str = "wordpress.tar.gz";

/// Prefix of the private download directory's name (see [`download_dir_name`]).
const DOWNLOAD_DIR_PREFIX: &str = "e2sp-wp-download-";

/// Parent of the private download directory. Fixed rather than `TMPDIR`, and
/// still checked by [`check_temp_parent`] before use.
const DOWNLOAD_PARENT: &str = "/tmp";

/// Owner [`check_temp_parent`] requires of [`DOWNLOAD_PARENT`] (root).
const DOWNLOAD_PARENT_OWNER: u32 = 0;

/// The external programs a download runs (overridable in tests).
#[derive(Debug, Clone, Copy)]
struct DownloadTools {
    /// Downloader, called with [`curl_download_args`].
    curl: &'static str,
    /// Runs the extractor unprivileged; empty in tests (which are not root).
    tar_prefix: &'static [&'static str],
    /// Extractor, called through [`tar_extract_argv`].
    tar: &'static str,
    /// Name of files that are not extracted, wherever they are in the archive.
    leave_out: Option<&'static str>,
    /// Wall-clock limit of the extraction (prefix included).
    extract_timeout: std::time::Duration,
}

/// The real tools. `tar` runs as the web server user with a clean
/// environment (as `utils::wp_cli` does): the site root is `0777`, so a local
/// user can swap a directory for a symlink mid-extraction; as `www-data`, tar
/// can then only write where `www-data` already could, never as root.
const SYSTEM_TOOLS: DownloadTools = DownloadTools {
    curl: "curl",
    tar_prefix: &[
        RUNUSER_BIN,
        "-u",
        WEB_SERVER_USER,
        "--",
        ENV_BIN,
        "-i",
        "PATH=/usr/bin:/bin",
    ],
    tar: "tar",
    leave_out: None,
    extract_timeout: WORDPRESS_EXTRACT_TIMEOUT,
};

/// Whether a directory owned by `owner` with `mode` is a safe parent for the
/// private download directory: owned by `required_owner`, and either not
/// writable by others or sticky (others cannot rename or delete our entry).
fn temp_parent_is_safe(owner: u32, mode: u32, required_owner: u32) -> bool {
    let others_write = mode & 0o002 != 0;
    let sticky = mode & 0o1000 != 0;
    owner == required_owner && (!others_write || sticky)
}

/// Refuses `parent` unless it is a real directory (not a symlink) passing
/// [`temp_parent_is_safe`].
///
/// # Errors
///
/// [`FileCreationError::InsufficientPermissions`] naming the reason.
fn check_temp_parent(parent: &Path, required_owner: u32) -> Result<(), FileCreationError> {
    use std::os::unix::fs::MetadataExt;
    let refuse = |why: String| {
        FileCreationError::InsufficientPermissions(format!(
            "unsafe download directory parent {}: {why}",
            parent.display()
        ))
    };
    let meta = fs::symlink_metadata(parent).map_err(|e| refuse(e.to_string()))?;
    if !meta.is_dir() {
        return Err(refuse("not a directory".to_string()));
    }
    if !temp_parent_is_safe(meta.uid(), meta.mode(), required_owner) {
        return Err(refuse(format!(
            "owner uid {} / mode {:o}; need uid {required_owner}, and sticky or not world-writable",
            meta.uid(),
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

/// A root-only (`0700`) directory created fresh for one download and removed
/// when dropped (best effort) or explicitly through [`PrivateDir::remove`].
///
/// Why: the archive must never sit in the site root, which may be writable
/// by `www-data` and is served over HTTP. A planted symlink there would make
/// root's curl overwrite any file, and the archive would be downloadable.
///
/// A process killed by a signal (e.g. Ctrl-C) skips `Drop` and leaves a
/// root-only `/tmp/e2sp-wp-download-*` behind: harmless, delete it by hand.
#[derive(Debug)]
struct PrivateDir {
    /// The directory; `None` once removed.
    path: Option<std::path::PathBuf>,
}

impl PrivateDir {
    /// Creates `parent/name` with mode `0700`. Fails (`AlreadyExists`) if
    /// anything, including a symlink, already has that name, so the directory
    /// cannot be pre-planted. The mode is re-applied to ignore the umask.
    ///
    /// # Errors
    ///
    /// Any `mkdir`/`chmod` error.
    fn create(parent: &Path, name: &str) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path = parent.join(name);
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = Self { path: Some(path) };
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    /// The directory's path (empty after [`Self::remove`]).
    fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new(""))
    }

    /// Removes the directory and its contents, reporting any failure.
    ///
    /// # Errors
    ///
    /// The `remove_dir_all` error.
    fn remove(mut self) -> io::Result<()> {
        match self.path.take() {
            Some(path) => fs::remove_dir_all(path),
            None => Ok(()),
        }
    }
}

impl Drop for PrivateDir {
    /// Best-effort removal on early return (errors are reported only by
    /// [`PrivateDir::remove`]).
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// Unique name for a private download directory: prefix, process id and a
/// random 64-bit token (a collision just fails [`PrivateDir::create`]).
fn download_dir_name(pid: u32, token: u64) -> String {
    format!("{DOWNLOAD_DIR_PREFIX}{pid}-{token:016x}")
}

/// Why running an external tool failed.
#[derive(Debug)]
enum ToolError {
    /// The program could not be started, fed or read (e.g. not installed).
    Spawn(String),
    /// The program ran and exited unsuccessfully; `stderr` is its trimmed stderr.
    Exit {
        /// Exit status (`exit status: N` or a signal).
        status: process::ExitStatus,
        /// The program's stderr, trailing whitespace trimmed.
        stderr: String,
    },
    /// The program outlived its limit; its process group was killed.
    TimedOut {
        /// The limit that expired.
        after: std::time::Duration,
        /// stderr captured before the kill (lossy UTF-8).
        stderr: String,
    },
}

impl From<ProcError> for ToolError {
    /// Maps a bounded-run error; a timeout keeps only stderr (curl and tar
    /// report problems there; curl's stdout is empty with `--output`).
    fn from(err: ProcError) -> Self {
        match err {
            ProcError::TimedOut { after, stderr, .. } => Self::TimedOut { after, stderr },
            other => Self::Spawn(other.to_string()),
        }
    }
}

/// Builds the `curl` argv that downloads `url` to `dest`.
///
/// `--fail` turns an HTTP error into curl exit 22 instead of saving an error
/// page for `tar` to choke on; `-sS` drops the progress meter but keeps the
/// `curl: (N) …` error line. `--retry-all-errors` is needed because plain
/// `--retry` only retries timeouts and HTTP 408/429/5xx, not the receive /
/// partial-transfer / HTTP/2 stream errors (curl 56/18/92) actually seen from
/// wordpress.org. It is safe here: a GET is idempotent and curl truncates the
/// `--output` file before each retry. A 4xx is thus retried too, costing at
/// most `retries × retry_delay_secs`.
///
/// `--location` follows redirects, bounded by `--max-redirs`; `--proto` and
/// `--proto-redir` restrict the URL and every redirect to
/// `limits.protocols` (a refused one fails with curl exit 1, never retried
/// by CI). `--globoff` keeps `{}`/`[]` in a mirror's path literal instead of
/// curl's URL globbing (several downloads). All flags exist since curl 7.71
/// (checked on 7.81, 8.5, 8.14 and 8.18).
fn curl_download_args(url: &str, dest: &Path, limits: &DownloadLimits) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "--fail",
        "--silent",
        "--show-error",
        "--retry-all-errors",
        "--globoff",
        "--location",
        "--proto",
        limits.protocols,
        "--proto-redir",
        limits.protocols,
    ]
    .iter()
    .map(OsString::from)
    .collect();
    for (flag, value) in [
        ("--connect-timeout", limits.connect_timeout_secs),
        ("--speed-limit", limits.stall_bytes_per_sec),
        ("--speed-time", limits.stall_secs),
        ("--max-time", limits.max_time_secs),
        ("--retry", limits.retries),
        ("--retry-delay", limits.retry_delay_secs),
        ("--retry-max-time", limits.retry_window_secs),
        ("--max-redirs", limits.max_redirects),
    ] {
        args.push(flag.into());
        args.push(value.to_string().into());
    }
    args.push("--output".into());
    args.push(dest.into());
    args.push(url.into());
    args
}

/// `tar` with what runs it unprivileged (`tools.tar_prefix`), without arguments.
fn tar_argv(tools: DownloadTools) -> Vec<OsString> {
    let mut argv: Vec<OsString> = tools.tar_prefix.iter().map(OsString::from).collect();
    argv.push(tools.tar.into());
    argv
}

/// Whether `archive` is proven intact: the same tar reads all of it, without
/// writing anything. Needed only after a failed extraction, to tell a damaged
/// archive from a site directory (or disk) that cannot be written: tar's exit
/// code is the same for both. Seconds, at most `tools.extract_timeout`.
///
/// # Returns
///
/// `false` also if tar cannot be run.
fn archive_is_intact(archive: &Path, tools: DownloadTools) -> bool {
    let mut argv = tar_argv(tools);
    argv.extend(["-tzf", "-"].map(OsString::from));
    fs::File::open(archive)
        .is_ok_and(|file| run_tool(&argv, Some(file), tools.extract_timeout).is_ok())
}

/// Builds the full argv (`tools.tar_prefix`, then `tar`) that extracts the
/// gzip archive read from stdin into `dest`, dropping the archive's top-level
/// `wordpress/` directory. Stdin, because the unprivileged tar cannot read
/// the root-only download directory; `--no-same-owner` so files belong to
/// the extracting user, never to uids from the archive; `--same-permissions`
/// so the archive's modes (0644/0755) apply whatever umask root runs with
/// (an unprivileged tar would otherwise mask them, e.g. 0600/0700 under 077).
/// `--exclude` comes first, as it only applies to what follows; without options about
/// patterns, a name matches at any depth.
fn tar_extract_argv(tools: DownloadTools, dest: &Path) -> Vec<OsString> {
    let mut argv = tar_argv(tools);
    let leave_out = tools.leave_out.map(|name| format!("--exclude={name}"));
    argv.extend(leave_out.map(OsString::from));
    argv.extend(["-xzf", "-", "-C"].map(OsString::from));
    argv.push(dest.into());
    argv.extend(
        [
            "--strip-components=1",
            "--no-same-owner",
            "--same-permissions",
        ]
        .map(OsString::from),
    );
    argv
}

/// Runs `argv` directly (no shell, so paths are never interpreted) from `/`,
/// with `stdin` (or `/dev/null`), within `limit` (see
/// [`crate::utils::bounded_process::run`]), capturing stderr for the error.
///
/// # Errors
///
/// [`ToolError::Spawn`] if `argv` is empty or cannot start,
/// [`ToolError::TimedOut`] if it outlives `limit` (its process group is
/// killed), [`ToolError::Exit`] on a non-zero exit.
fn run_tool(
    argv: &[OsString],
    stdin: Option<fs::File>,
    limit: std::time::Duration,
) -> Result<(), ToolError> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| ToolError::Spawn("empty command line".to_string()))?;
    let mut cmd = process::Command::new(program);
    cmd.args(args).current_dir("/");
    let input = stdin.map_or(Input::Null, Input::File);
    let output = bounded_process::run(&program.to_string_lossy(), cmd, input, limit)?;
    if output.status.success() {
        return Ok(());
    }
    Err(ToolError::Exit {
        status: output.status,
        stderr: String::from_utf8_lossy(&output.stderr)
            .trim_end()
            .to_string(),
    })
}

/// curl's exit code "could not write data to a local file system or similar": the
/// only one of a download that says so (26 and 37 are about reading, 27 is about
/// memory).
const CURL_WRITE_ERROR: i32 = 23;

/// Maps a failed `curl` run to the user-facing error, whose text is the same
/// whether the download failed or the archive could not be written
/// ([`CURL_WRITE_ERROR`], e.g. a full `/tmp`).
///
/// The `Command failed with status exit status: N:` text is matched by the CI
/// e2e retry (`.github/workflows/e2e.yml`, `WP_DOWNLOAD_NET_ERROR`): keep both
/// in sync, and keep the text unique to the download. A backstop timeout
/// ([`DownloadLimits::backstop`]) deliberately does not match it: curl
/// ignoring its own limits is no network blip.
fn download_error(error: ToolError) -> FileCreationError {
    let failure = match &error {
        ToolError::Exit { status, .. } if status.code() == Some(CURL_WRITE_ERROR) => {
            FileCreationError::FileWriteFailed
        }
        _ => FileCreationError::DownloadFailed,
    };
    failure(match error {
        ToolError::Spawn(e) => format!("Failed to execute curl: {e}"),
        ToolError::Exit { status, stderr } => {
            format!("Command failed with status {status}:{}", quoted(&stderr))
        }
        ToolError::TimedOut { after, stderr } => {
            timed_out_message("Downloading WordPress (curl)", after, &stderr)
        }
    })
}

/// Maps a failed `tar` run to the user-facing error, whose text is the same
/// for both causes.
///
/// # Arguments
///
/// * `error` - How tar failed.
/// * `intact` - From [`archive_is_intact`]: then the archive is not the cause.
fn extract_error(error: ToolError, intact: bool) -> FileCreationError {
    let failure = if intact {
        FileCreationError::FileWriteFailed
    } else {
        FileCreationError::DownloadFailed
    };
    failure(match error {
        ToolError::Spawn(e) => format!("Failed to execute tar: {e}"),
        ToolError::Exit { status, stderr } => {
            format!(
                "Extracting the WordPress archive failed with status {status}:{}",
                quoted(&stderr)
            )
        }
        ToolError::TimedOut { after, stderr } => {
            timed_out_message("Extracting the WordPress archive", after, &stderr)
        }
    })
}

/// Downloads `url` to `archive` and extracts it into `site_root` with
/// `tools`; root opens the archive and hands it to tar on stdin. `before_unpack`
/// runs once the archive is there, before the site gets its first file.
///
/// # Errors
///
/// [`download_error`] / [`extract_error`] of the failing step, or that of
/// `before_unpack`.
fn fetch_and_unpack(
    archive: &Path,
    site_root: &Path,
    url: &str,
    limits: &DownloadLimits,
    tools: DownloadTools,
    before_unpack: impl FnOnce() -> Result<(), FileCreationError>,
) -> Result<(), FileCreationError> {
    let mut curl = vec![OsString::from(tools.curl)];
    curl.extend(curl_download_args(url, archive, limits));
    run_tool(&curl, None, limits.backstop()).map_err(download_error)?;
    let file = fs::File::open(archive).map_err(|e| {
        FileCreationError::FileWriteFailed(format!(
            "Cannot open downloaded archive {}: {e}",
            archive.display()
        ))
    })?;
    before_unpack()?;
    run_tool(
        &tar_extract_argv(tools, site_root),
        Some(file),
        tools.extract_timeout,
    )
    .map_err(|e| extract_error(e, archive_is_intact(archive, tools)))
}

/// Combines the install result with the download directory's removal: the
/// install error wins; otherwise a failed removal is reported (a root-owned
/// leftover in the temp dir should not go unnoticed). Either way the error
/// names a directory that is still there ([`FileCreationError::DownloadLeft`]).
fn with_cleanup(
    installed: Result<(), FileCreationError>,
    cleanup: io::Result<()>,
    dir: &Path,
) -> Result<(), FileCreationError> {
    let Err(e) = cleanup else {
        return installed;
    };
    let not_removed = format!("Failed to remove {}: {e}", dir.display());
    let cause = installed
        .err()
        .unwrap_or(FileCreationError::FileWriteFailed(not_removed));
    Err(FileCreationError::DownloadLeft {
        cause: Box::new(cause),
        path: dir.display().to_string(),
    })
}

/// Downloads the archive at `url` into a fresh private directory under
/// `temp_parent` and extracts it into `site_root`; the directory is always
/// removed. For `before_unpack` see [`fetch_and_unpack`].
///
/// # Errors
///
/// That of `before_unpack`;
/// [`FileCreationError::InvalidPath`] if `site_root` is relative (the tools
/// run from `/`); [`FileCreationError::DownloadFailed`] if curl cannot run or
/// fails, or the archive cannot be extracted and is not proven intact;
/// [`FileCreationError::FileWriteFailed`] if curl cannot write the archive, an
/// intact one cannot be extracted,
/// or the private directory cannot be created or, after a successful install,
/// removed. The last two in [`FileCreationError::DownloadLeft`] if the directory
/// stays.
fn download_and_extract(
    site_root: &Path,
    url: &str,
    limits: &DownloadLimits,
    temp_parent: &Path,
    tools: DownloadTools,
    before_unpack: impl FnOnce() -> Result<(), FileCreationError>,
) -> Result<(), FileCreationError> {
    if !site_root.is_absolute() {
        return Err(FileCreationError::InvalidPath(format!(
            "site root must be absolute: {}",
            site_root.display()
        )));
    }
    let name = download_dir_name(process::id(), rand::rng().random());
    let dir = PrivateDir::create(temp_parent, &name).map_err(|e| {
        FileCreationError::FileWriteFailed(format!(
            "Failed to create a private download directory in {}: {e}",
            temp_parent.display()
        ))
    })?;
    let dir_path = dir.path().to_path_buf();
    let installed = fetch_and_unpack(
        &dir_path.join(WORDPRESS_ARCHIVE_NAME),
        site_root,
        url,
        limits,
        tools,
        before_unpack,
    );
    with_cleanup(installed, dir.remove(), &dir_path)
}

/// Downloads and extracts WordPress into the specified site directory.
///
/// Downloads `url` (wordpress.org's latest or the configured mirror, see
/// [`crate::utils::setup_config::LoadedConfig::download_url`]) with `curl` (bounded
/// timeouts and retries, see [`WORDPRESS_DOWNLOAD_LIMITS`]) into a fresh
/// `0700` directory under `/tmp` (never the site root, see `PrivateDir`;
/// `/tmp` must pass `check_temp_parent`), extracts it as the web server user
/// (`SYSTEM_TOOLS`) and removes that directory. No shell is involved.
///
/// # Arguments
///
/// * `site_path` - The directory path where WordPress should be installed
/// * `url` - The validated archive URL
/// * `access` - [`Access::Closed`] closes the site before its first file is there
///   ([`wp_guard::close_new_site`]); it then stays closed, also after a failure. A
///   `wp-config.php` in the archive is left out then: it would open the site
///
/// # Examples
///
/// ```ignore
/// match put_wordpress_in_site_directory("/var/www/mysite", &DownloadUrl::default(), Access::Open) {
///     Ok(()) => println!("WordPress installed successfully"),
///     Err(e) => eprintln!("Installation failed: {}", e),
/// }
/// ```
///
/// # Errors
///
/// [`FileCreationError::DownloadFailed`] if the download fails after all
/// retries (network, HTTP error, timeout), the archive is damaged, or
/// `curl`/`tar`/`runuser` are missing; [`FileCreationError::FileWriteFailed`] if
/// the archive cannot be written to `/tmp` (e.g. it is full), or an intact one
/// cannot be extracted (including where the web server user cannot write) or that outlives [`WORDPRESS_EXTRACT_TIMEOUT`] (killed);
/// [`FileCreationError::InsufficientPermissions`] if `/tmp` is not a
/// root-owned, sticky (or not world-writable) directory; the site cannot be closed;
/// [`FileCreationError::NotClosed`] if PHP does not go along
/// ([`wait_until_closed`]).
pub fn put_wordpress_in_site_directory(
    site_path: &str,
    url: &DownloadUrl,
    access: Access,
) -> Result<(), FileCreationError> {
    let parent = Path::new(DOWNLOAD_PARENT);
    check_temp_parent(parent, DOWNLOAD_PARENT_OWNER)?;
    download_and_extract(
        Path::new(site_path),
        url.as_str(),
        &WORDPRESS_DOWNLOAD_LIMITS,
        parent,
        DownloadTools {
            leave_out: (access == Access::Closed).then_some(WP_CONFIG_FILE),
            ..SYSTEM_TOOLS
        },
        || match access {
            Access::Open => Ok(()),
            Access::Closed => close_before_unpacking(Path::new(site_path)),
        },
    )
}

/// Closes a site on the disk, and makes sure that PHP sees it.
///
/// # Arguments
///
/// * `site_root` - Root directory of the site.
///
/// # Errors
///
/// See [`wp_guard::close_new_site`] and [`wait_until_closed`]. The file stays also
/// after the second one, for PHP to find it.
fn close_before_unpacking(site_root: &Path) -> Result<(), FileCreationError> {
    wp_guard::close_new_site(site_root)?;
    wait_until_closed(site_root).map_err(|e| FileCreationError::NotClosed(e.to_string()))
}

/// Creates a WordPress configuration file with database credentials.
///
/// Generates a wp-config.php file by reading the wp-config-sample.php template
/// and replacing placeholders with actual database credentials and security keys.
///
/// # Arguments
///
/// * `site_path` - Directory containing the WordPress installation
/// * `db_name` - Name of the MySQL database
/// * `db_user` - Database username
/// * `db_password` - Database password
/// * `db_host` - Database host (typically "localhost")
/// * `db_charset` - Database character set (typically "utf8mb4")
/// * `access` - Who may reach the new WordPress ([`wp_guard`])
///
/// # Returns
///
/// * `Ok(())` if wp-config.php was created successfully
/// * `Err(FileCreationError)` if template reading or file creation failed
///
/// # Security
///
/// - Generates unique 64-character salt keys for each WordPress security constant
/// - Uses atomic file creation to prevent race conditions
/// - Sets appropriate file permissions for web server access
///
/// # Examples
///
/// ```ignore
/// create_wp_config_file(
///     "/var/www/mysite",
///     "wp_mysite",
///     "wordpress",
///     "secretpass",
///     "localhost",
///     "utf8mb4",
///     Access::Open
/// )?;
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - wp-config-sample.php doesn't exist, isn't readable, or was replaced by
///   something root must not read (see [`crate::utils::safe_dir`])
/// - wp-config.php already exists, unless it is only the placeholder of
///   [`wp_guard::close_new_site`]
/// - File write operations fail
pub fn create_wp_config_file(
    site_path: &str,
    db_name: &str,
    db_user: &str,
    db_password: &str,
    db_host: &str,
    db_charset: &str,
    access: Access,
) -> Result<(), FileCreationError> {
    let wp_config_sample_content = SafeDir::open(Path::new(site_path))
        .and_then(|site| {
            let (name, max) = ("wp-config-sample.php", MAX_WP_CONFIG_SAMPLE_BYTES);
            site.read_shared_text_file(name, max, web_server_uid())
        })
        .map_err(|e| {
            FileCreationError::FileWriteFailed(format!("Cannot read wp-config-sample.php: {}", e))
        })?;
    let wp_config_content = generate_wp_config_content_from_sample(
        db_name,
        db_user,
        db_password,
        db_host,
        db_charset,
        wp_config_sample_content,
    )?;
    wp_guard::write_config(Path::new(site_path), &wp_config_content, access)
}

/// Generates WordPress configuration content from the sample template.
///
/// Replaces all placeholder values in wp-config-sample.php with actual
/// configuration values and generates unique security salt keys.
///
/// # Arguments
///
/// * `db_name` - Database name to replace "database_name_here"
/// * `db_user` - Username to replace "username_here"
/// * `db_password` - Password to replace "password_here"
/// * `db_host` - Host to replace "localhost"
/// * `_db_charset` - Reserved for a future custom charset; currently unused.
///   WordPress >= 6.9 defaults to utf8mb4, so the sample's charset is left as-is.
/// * `wp_config_sample` - The template content from wp-config-sample.php
///
/// # Returns
///
/// * `Ok(String)` containing the complete wp-config.php content
/// * `Err(FileCreationError)` if generation fails
///
/// # Security Keys
///
/// Replaces all instances of "put your unique phrase here" with
/// cryptographically secure 64-character random strings using
/// alphanumeric characters.
///
/// # Template Replacements
///
/// - `database_name_here` → actual database name
/// - `username_here` → database username
/// - `password_here` → database password
/// - `localhost` → database host
/// - `put your unique phrase here` → unique 64-char salt keys
///
/// The sample's `DB_CHARSET` is intentionally left untouched (WordPress >= 6.9
/// defaults to utf8mb4).
///
/// # QA Defaults
///
/// The generated file also carries the e2sp-managed block described in
/// [`insert_e2sp_wp_config_block`], which turns debug logging on and forces
/// direct filesystem writes.
///
/// # Examples
///
/// ```ignore
/// let sample = fs::read_to_string("wp-config-sample.php")?;
/// let config = generate_wp_config_content_from_sample(
///     "wp_blog",
///     "wpuser",
///     "pass123",
///     "localhost",
///     "utf8mb4",
///     sample
/// )?;
/// ```
pub fn generate_wp_config_content_from_sample(
    db_name: &str,
    db_user: &str,
    db_password: &str,
    db_host: &str,
    _db_charset: &str,
    wp_config_sample: String,
) -> Result<String, FileCreationError> {
    let mut wp_config_content = wp_config_sample;
    wp_config_content = wp_config_content
        .replace("database_name_here", db_name)
        .replace("username_here", db_user)
        .replace("password_here", db_password)
        .replace("localhost", db_host);
    // Removing charset replacement since WordPress 6.9 defaults to utf8mb4
    // TODO: Refactor to allow custom charset if needed in future or simply remove parameter from this function
    // .replace("utf8", db_charset);
    // Add security keys
    loop {
        let placeholder = "put your unique phrase here";
        if let Some(pos) = wp_config_content.find(placeholder) {
            let salt_key = create_salt_key();
            wp_config_content.replace_range(pos..pos + placeholder.len(), &salt_key);
        } else {
            break;
        }
    }

    Ok(insert_e2sp_wp_config_block(&wp_config_content))
}

/// Anchor marking the end of the user-editable area of `wp-config-sample.php`.
///
/// WordPress ships the line `/* That's all, stop editing! Happy publishing. */`;
/// only the stable part of that sentence is matched so wording changes in future
/// releases do not break the lookup.
const WP_CONFIG_STOP_EDITING_ANCHOR: &str = "That's all, stop editing!";

/// PHP opening tag, used as the fallback insertion anchor.
const PHP_OPEN_TAG: &str = "<?php";

/// WordPress constants owned by the e2sp block.
///
/// Any definition of these found in `wp-config-sample.php` is dropped before the
/// block is inserted: PHP emits a warning (and keeps the first value) when a
/// constant is defined twice, so the sample's `WP_DEBUG` must go.
const E2SP_MANAGED_WP_CONSTANTS: [&str; 4] =
    ["WP_DEBUG", "WP_DEBUG_LOG", "WP_DEBUG_DISPLAY", "FS_METHOD"];

/// Builds the e2sp-managed block of `wp-config.php` constants.
///
/// # Returns
///
/// A PHP snippet, delimited by [`crate::constants::WP_CONFIG_E2SP_MARKER`],
/// defining the QA defaults every spawned site gets.
///
/// # Constants
///
/// - `WP_DEBUG` / `WP_DEBUG_LOG` - record notices and errors in
///   `wp-content/debug.log`, which is what QA needs when reproducing bugs.
/// - `WP_DEBUG_DISPLAY` - keeps those errors out of the rendered page so they
///   cannot break the markup under test. WordPress core sets
///   `display_errors = 0` itself when this is `false`.
/// - `FS_METHOD` - `direct` makes WordPress write with the PHP process' own
///   credentials instead of prompting for FTP access on plugin, theme, and core
///   installs.
fn build_e2sp_wp_config_block() -> String {
    format!(
        "/* {marker} */\n\
         /* Log notices and errors to wp-content/debug.log, but never render them. */\n\
         define( 'WP_DEBUG', true );\n\
         define( 'WP_DEBUG_LOG', true );\n\
         define( 'WP_DEBUG_DISPLAY', false );\n\
         \n\
         /* Write files directly instead of asking for FTP credentials. */\n\
         define( 'FS_METHOD', 'direct' );\n\
         /* {marker} */\n",
        marker = WP_CONFIG_E2SP_MARKER
    )
}

/// Reports whether a line defines the given PHP constant.
///
/// # Arguments
///
/// * `line` - A single line of PHP source
/// * `constant` - Name of the constant to look for, without quotes
///
/// # Returns
///
/// * `true` if the line is a `define()` call for exactly that constant
/// * `false` otherwise
///
/// # Matching Rules
///
/// The line must *start* with `define` (after leading whitespace), so
/// commented-out samples such as `// define( 'WP_DEBUG', true );` are left
/// alone — they are inert PHP. The constant name is matched together with its
/// surrounding quotes, which keeps `WP_DEBUG` from matching `WP_DEBUG_LOG`.
/// Both quote styles are accepted.
fn is_definition_of(line: &str, constant: &str) -> bool {
    let trimmed = line.trim_start();
    if !trimmed.starts_with("define") {
        return false;
    }

    trimmed.contains(&format!("'{}'", constant)) || trimmed.contains(&format!("\"{}\"", constant))
}

/// Finds the line index at which the e2sp block should be inserted.
///
/// # Arguments
///
/// * `lines` - The `wp-config.php` content, split into lines
///
/// # Returns
///
/// The index the block must be inserted *before*.
///
/// # Resolution Order
///
/// 1. The `stop editing` anchor — WordPress' documented place for custom
///    constants, and where a human would expect to find them.
/// 2. Straight after the `<?php` tag, if the anchor is missing.
/// 3. The top of the file, as a last resort.
///
/// Anything but the first case means the sample was not the stock WordPress
/// one; the constants still land before `wp-settings.php` is required, which is
/// the only hard requirement for them to take effect.
fn e2sp_block_insertion_index(lines: &[&str]) -> usize {
    if let Some(index) = lines
        .iter()
        .position(|line| line.contains(WP_CONFIG_STOP_EDITING_ANCHOR))
    {
        return index;
    }

    if let Some(index) = lines
        .iter()
        .position(|line| line.trim_start().starts_with(PHP_OPEN_TAG))
    {
        return index + 1;
    }

    0
}

/// Inserts the e2sp-managed constants into `wp-config.php` content.
///
/// Existing definitions of the managed constants are removed first so PHP never
/// sees a duplicate `define()`, then the block from
/// [`build_e2sp_wp_config_block`] is inserted at the position chosen by
/// [`e2sp_block_insertion_index`].
///
/// # Arguments
///
/// * `content` - The `wp-config.php` content generated so far
///
/// # Returns
///
/// The content with the managed block in place.
///
/// # Note
///
/// Line endings are normalised to `\n` and a trailing newline is guaranteed,
/// which matches the file WordPress itself ships.
fn insert_e2sp_wp_config_block(content: &str) -> String {
    let lines: Vec<&str> = content
        .lines()
        .filter(|line| {
            !E2SP_MANAGED_WP_CONSTANTS
                .iter()
                .any(|constant| is_definition_of(line, constant))
        })
        .collect();

    let insertion_index = e2sp_block_insertion_index(&lines);
    let mut wp_config_content = String::with_capacity(content.len() + 512);

    for line in &lines[..insertion_index] {
        wp_config_content.push_str(line);
        wp_config_content.push('\n');
    }
    wp_config_content.push_str(&build_e2sp_wp_config_block());
    wp_config_content.push('\n');
    for line in &lines[insertion_index..] {
        wp_config_content.push_str(line);
        wp_config_content.push('\n');
    }

    wp_config_content
}

/// Generates a cryptographically secure salt key for WordPress.
///
/// Creates a 64-character random string using alphanumeric characters
/// suitable for WordPress security keys and salts.
///
/// # Returns
///
/// A 64-character string containing random alphanumeric characters.
///
/// # Security
///
/// Uses the cryptographically secure random number generator from
/// the `rand` crate to ensure unpredictability.
///
/// # WordPress Constants
///
/// Used for generating values for:
/// - AUTH_KEY
/// - SECURE_AUTH_KEY
/// - LOGGED_IN_KEY
/// - NONCE_KEY
/// - AUTH_SALT
/// - SECURE_AUTH_SALT
/// - LOGGED_IN_SALT
/// - NONCE_SALT
fn create_salt_key() -> String {
    rand::rng()
        .sample_iter(&rand::distr::Alphanumeric)
        .take(64)
        .map(char::from)
        .collect()
}

/// Creates a directory with specified permissions if it doesn't exist.
///
/// This function creates a directory (including parent directories) and
/// optionally sets Unix permissions. It fails if the path already exists, even
/// if another process created it a moment before: `Ok` means this call created
/// it, so a rollback may delete it (see [`crate::utils::fs_new`]).
///
/// # Arguments
///
/// * `dir_path` - Path to the directory to create
/// * `permissions` - Optional Unix permission mode (e.g., 0o755)
///
/// # Returns
///
/// * `Ok(())` if the directory was created successfully
/// * `Err(FileCreationError)` if creation failed or directory exists
///
/// # Permissions
///
/// Common permission values:
/// - `0o755` - rwxr-xr-x (owner full, others read/execute)
/// - `0o750` - rwxr-x--- (owner full, group read/execute, others none)
/// - `0o777` - rwxrwxrwx (full permissions for all)
/// - `0o700` - rwx------ (owner only)
///
/// # Examples
///
/// ```ignore
/// // Create directory with standard web permissions
/// create_directory_if_not_exists("/var/www/mysite", Some(0o755))?;
///
/// // Create directory with default permissions
/// create_directory_if_not_exists("/tmp/test", None)?;
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - The path already exists (it is left untouched)
/// - Parent directory doesn't exist and can't be created
/// - Insufficient permissions to create directory
/// - Permission setting fails; the directory is removed again
///   ([`FileCreationError::Leftover`] if that fails too)
pub fn create_directory_if_not_exists(
    dir_path: &str,
    permissions: Option<u32>,
) -> Result<(), FileCreationError> {
    fs_new::create_new_dir(dir_path, permissions)
}

/// Sets Unix permissions on an existing file or directory (test fixtures only:
/// it follows symlinks).
///
/// # Arguments
///
/// * `path` - Path to the file or directory to modify
/// * `mode` - Unix permission mode (e.g., `0o755`)
///
/// # Returns
///
/// * `Ok(())` if the mode was applied
/// * `Err(FileCreationError::PermissionSetFailed)` if the path is missing or
///   the current user may not change its mode
#[cfg(test)]
fn set_path_permissions(path: &Path, mode: u32) -> Result<(), FileCreationError> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| {
        FileCreationError::PermissionSetFailed(format!(
            "Cannot set permissions on '{}': {}",
            path.display(),
            e
        ))
    })
}

/// Creates a file with content if it doesn't exist.
///
/// Atomically creates a new file with the specified content and optional
/// Unix permissions. Fails if the file already exists to prevent
/// accidental overwrites.
///
/// # Arguments
///
/// * `path` - Path to the file to create
/// * `content` - Content to write to the file
/// * `permissions` - Optional Unix permission mode
///
/// # Returns
///
/// * `Ok(())` if the file was created successfully
/// * `Err(FileCreationError)` if creation failed or file exists
///
/// # Atomic Creation
///
/// Uses `create_new` relative to the directory's handle, so the check and the
/// creation are one step and no planted symlink is followed (see
/// [`crate::utils::safe_dir`]).
///
/// # Examples
///
/// ```ignore
/// // Create configuration file with restricted permissions
/// create_file_with_content_if_not_exists(
///     "/etc/myapp/config.conf",
///     "key=value\n",
///     Some(0o600)  // rw-------
/// )?;
///
/// // Create public HTML file
/// create_file_with_content_if_not_exists(
///     "/var/www/index.html",
///     "<h1>Welcome</h1>",
///     Some(0o644)  // rw-r--r--
/// )?;
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - File already exists
/// - Parent directory doesn't exist
/// - Insufficient permissions to create file
/// - The write or `chmod` fails; the new file is removed again
///   ([`FileCreationError::Leftover`] if that fails too)
pub fn create_file_with_content_if_not_exists(
    path: &str,
    content: &str,
    permissions: Option<u32>,
) -> Result<(), FileCreationError> {
    create_file(path, content, permissions).map(|_| ())
}

/// Creates a file of a site and gives it to the web server at once.
///
/// [`set_web_server_ownership`] leaves out what is closed to others and not the web
/// server's, which this file is too if root's umask is e.g. `077`. A failure is ignored
/// here: the hand-over tries again, and reports it.
///
/// # Arguments
///
/// * `path` - The file, which must not exist
/// * `content` - Its content
///
/// # Errors
///
/// See [`create_file_with_content_if_not_exists`].
pub fn create_site_file(path: &str, content: &str) -> Result<(), FileCreationError> {
    let file = create_file(path, content, None)?;
    if let (Ok(uid), Ok(gid)) = (
        resolve_uid(Some(WEB_SERVER_USER)),
        resolve_gid(Some(WEB_SERVER_GROUP)),
    ) {
        let _ = fchown(&file, uid, gid);
    }
    Ok(())
}

/// See [`create_file_with_content_if_not_exists`].
///
/// # Returns
///
/// The new file, open.
fn create_file(
    path: &str,
    content: &str,
    permissions: Option<u32>,
) -> Result<fs::File, FileCreationError> {
    let file = open_new_file(Path::new(path)).map_err(|e| {
        FileCreationError::FileWriteFailed(match e.kind() {
            io::ErrorKind::AlreadyExists => format!("File already exists: {}.", path),
            _ => format!("Cannot create file '{}': {}", path, e),
        })
    })?;

    fs_new::fill_new_file(&file, path, content, permissions)?;
    Ok(file)
}

/// Creates `path`, which must not exist, inside its directory's handle (see
/// [`crate::utils::safe_dir`]).
///
/// # Arguments
///
/// * `path` - The file
///
/// # Errors
///
/// `AlreadyExists` if anything is at `path`, `InvalidInput` without a
/// directory or name, or the error of opening either.
fn open_new_file(path: &Path) -> io::Result<fs::File> {
    let (dir, name) = SafeDir::holder_of(path)?;
    dir.create_file(&name)
}

/// Creates the WordPress media uploads directory.
///
/// WordPress does not ship `wp-content/uploads`; it creates the directory the
/// first time a file is uploaded. Because the extracted WordPress tree belongs
/// to `root` at that point, that creation fails and WordPress falls back to
/// asking for FTP credentials — which is why the directory is created here
/// instead, before the site is handed over.
///
/// The operation is idempotent: an existing directory only has its mode
/// re-applied. A symlink at `wp-content` or `uploads` is refused, never followed
/// (see [`crate::utils::safe_dir`]). Ownership is *not* set here; the caller
/// applies it to the whole tree with [`set_web_server_ownership`] once every
/// file is in place.
///
/// # Arguments
///
/// * `site_path` - Root directory of the WordPress installation
///
/// # Returns
///
/// * `Ok(())` if the uploads directory exists with the expected permissions
/// * `Err(FileCreationError)` if it could not be created or its mode could not
///   be set
///
/// # Examples
///
/// ```ignore
/// create_wp_uploads_directory("/var/www/html/example.com")?;
/// // → /var/www/html/example.com/wp-content/uploads (0777)
/// ```
pub fn create_wp_uploads_directory(site_path: &str) -> Result<(), FileCreationError> {
    let not_created = |e: io::Error| FileCreationError::DirectoryCreationFailed(e.to_string());
    let site = SafeDir::open_or_create(Path::new(site_path)).map_err(not_created)?;
    WP_UPLOADS_RELATIVE_PATH
        .split('/')
        .try_fold(site, |dir, name| dir.subdir_or_create(name))
        .map_err(not_created)?
        .set_mode(WP_UPLOADS_PERMISSIONS)
        .map_err(|e| FileCreationError::PermissionSetFailed(e.to_string()))
}

/// Checks, before anything is installed, that [`create_wp_uploads_directory`]
/// would not meet a symlink or a non-directory. It checks again itself: the
/// tree can change in between.
///
/// # Arguments
///
/// * `site_path` - Root directory of the site
///
/// # Errors
///
/// [`FileCreationError::DirectoryCreationFailed`] naming the first component
/// of `wp-content/uploads` that exists but cannot be used.
pub fn check_wp_uploads_path(site_path: &str) -> Result<(), FileCreationError> {
    let opened = SafeDir::open(Path::new(site_path)).and_then(|site| {
        WP_UPLOADS_RELATIVE_PATH
            .split('/')
            .try_fold(site, |dir, name| dir.subdir(name))
    });
    match opened {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(FileCreationError::DirectoryCreationFailed(e.to_string()))
        }
        _ => Ok(()),
    }
}

/// Changes the ownership of a file or directory at the given path.
///
/// Uses the POSIX `chown` system call to change user and/or group ownership.
/// Either user or group can be changed independently, or both simultaneously.
///
/// # Arguments
///
/// * `user_name` - Optional username to set as owner. If `None`, owner unchanged.
/// * `group_name` - Optional group name to set. If `None`, group unchanged.
/// * `path` - Path to the file or directory to modify
///
/// # Returns
///
/// * `Ok(())` if ownership change was successful
/// * `Err(FileCreationError)` if user/group doesn't exist or operation failed
///
/// # Behavior
///
/// - `Some(user)` + `None` → Changes only the user (owner)
/// - `None` + `Some(group)` → Changes only the group
/// - `Some(user)` + `Some(group)` → Changes both user and group
/// - `None` + `None` → No-op (no changes made)
///
/// # Examples
///
/// ```ignore
/// // Change only the owner to www-data
/// set_path_owner(Some("www-data"), None, "/var/www/html")?;
///
/// // Change only the group to developers
/// set_path_owner(None, Some("developers"), "/home/project")?;
///
/// // Change both owner and group
/// set_path_owner(Some("nginx"), Some("www-data"), "/etc/nginx/sites")?;
///
/// // No operation (but still validates the path exists)
/// set_path_owner(None, None, "/tmp/test")?;
/// ```
///
/// # System Requirements
///
/// - Unix/Linux system (uses POSIX chown)
/// - Sufficient privileges (typically requires root for changing to different user)
/// - Target user and group must exist in system
///
/// # Errors
///
/// Returns `FileCreationError::PermissionSetFailed` if:
/// - Specified user doesn't exist in system
/// - Specified group doesn't exist in system
/// - Insufficient privileges to change ownership
/// - Path doesn't exist
/// - Operation fails for any system reason
///
/// # Security Notes
///
/// Changing file ownership can affect access control. Ensure:
/// - Web files are owned by appropriate web server user
/// - Sensitive files have restricted ownership
/// - Group ownership aligns with collaboration needs
pub fn set_path_owner(
    user_name: Option<&str>,
    group_name: Option<&str>,
    path: &str,
) -> Result<(), FileCreationError> {
    let uid = resolve_uid(user_name)?;
    let gid = resolve_gid(group_name)?;

    chown_path(Path::new(path), uid, gid)
}

/// Resolves a user name to its UID.
///
/// # Arguments
///
/// * `user_name` - Name to look up, or `None` to leave the owner unchanged
///
/// # Returns
///
/// * `Ok(Some(uid))` for a known user
/// * `Ok(None)` if `user_name` is `None`
/// * `Err(FileCreationError::PermissionSetFailed)` if the user does not exist
///   or the passwd database cannot be read
fn resolve_uid(user_name: Option<&str>) -> Result<Option<Uid>, FileCreationError> {
    let Some(name) = user_name else {
        return Ok(None);
    };

    match nix::unistd::User::from_name(name) {
        Ok(Some(user)) => Ok(Some(user.uid)),
        _ => Err(FileCreationError::PermissionSetFailed(format!(
            "User '{}' not found",
            name
        ))),
    }
}

/// The web server user; `None` if there is no such user.
fn web_server_uid() -> Option<Uid> {
    resolve_uid(Some(WEB_SERVER_USER)).ok().flatten()
}

/// Resolves a group name to its GID.
///
/// # Arguments
///
/// * `group_name` - Name to look up, or `None` to leave the group unchanged
///
/// # Returns
///
/// * `Ok(Some(gid))` for a known group
/// * `Ok(None)` if `group_name` is `None`
/// * `Err(FileCreationError::PermissionSetFailed)` if the group does not exist
///   or the group database cannot be read
fn resolve_gid(group_name: Option<&str>) -> Result<Option<Gid>, FileCreationError> {
    let Some(name) = group_name else {
        return Ok(None);
    };

    match Group::from_name(name) {
        Ok(Some(group)) => Ok(Some(group.gid)),
        _ => Err(FileCreationError::PermissionSetFailed(format!(
            "Group '{}' not found",
            name
        ))),
    }
}

/// Applies an already-resolved owner and group to a single path.
///
/// # Arguments
///
/// * `path` - Path to the file or directory to modify
/// * `uid` - Owner to set, or `None` to leave it unchanged
/// * `gid` - Group to set, or `None` to leave it unchanged
///
/// # Returns
///
/// * `Ok(())` if the ownership change succeeded
/// * `Err(FileCreationError::PermissionSetFailed)` if `chown` failed
fn chown_path(path: &Path, uid: Option<Uid>, gid: Option<Gid>) -> Result<(), FileCreationError> {
    nix::unistd::chown(path, uid, gid).map_err(|e| {
        FileCreationError::PermissionSetFailed(format!(
            "Cannot set ownership on '{}': {}",
            path.display(),
            e
        ))
    })
}
/// Recursively changes ownership of all files and directories under a root path.
///
/// This function sets the user and/or group ownership for the specified root path
/// and all its contents recursively. It leverages the `walkdir` crate to traverse
/// the directory tree.
/// # Arguments
/// * `user` - Optional username to set as owner. If `None`, owner unchanged.
/// * `group` - Optional group name to set. If `None`, group unchanged.
/// * `root` - The root directory path to start the ownership change.
/// # Returns
/// * `Ok(())` if ownership change was successful for all items
/// * `Err(FileCreationError)` if any operation failed
/// # Examples
/// ```ignore
/// // Change ownership of /var/www/mysite and all its contents to www-data:www-data
/// set_path_owner_recursive(Some("www-data"), Some("www-data"), "/var/www/mysite")?;
/// ```
/// # Errors
/// Returns `FileCreationError::PermissionSetFailed` if:
/// - Specified user or group doesn't exist
/// - Insufficient privileges to change ownership
/// - Any file or directory operation fails during traversal
/// # System Requirements
/// - Unix/Linux system (uses POSIX chown)
/// - Sufficient privileges (typically requires root for changing to different user)
/// - Target user and group must exist in system
/// # Security Notes
/// Changing file ownership can affect access control. Ensure:
/// - Web files are owned by appropriate web server user
/// - Sensitive files have restricted ownership
/// - Group ownership aligns with collaboration needs
/// # Symlinks
/// `path` may lead through symlinks only where nobody but root can create one (see
/// [`crate::utils::safe_dir`]). Entries *below* `root` that reach outside the
/// tree, i.e. symlinks and hard-linked files, are skipped, so their target
/// keeps its owner; swapping one in during the walk does not change that.
///
/// # Implementation Details
/// Walks and changes owners through directory handles
/// (`safe_dir::chown_tree`), never by path.
/// The user and group are looked up once up front rather than per entry — a
/// WordPress tree holds thousands of files, and each lookup queries the system
/// user database.
pub fn set_path_owner_recursive(
    user_name: Option<&str>,
    group_name: Option<&str>,
    path: &str,
) -> Result<(), FileCreationError> {
    let uid = resolve_uid(user_name)?;
    let gid = resolve_gid(group_name)?;

    chown_tree(Path::new(path), uid, gid).map_err(|e| ownership_error(path, &e))
}

/// The error for a tree below `path` whose owner could not be changed.
fn ownership_error(path: &str, error: &io::Error) -> FileCreationError {
    FileCreationError::PermissionSetFailed(format!("Cannot set ownership below {path}: {error}"))
}

/// Hands a path and everything below it to the web server user and group.
///
/// Every file the spawner writes — the extracted WordPress tree, `wp-config.php`,
/// the uploads directory, the static `index.html` — is created by `root`, since
/// the tool runs under sudo. PHP-FPM runs as
/// [`crate::constants::WEB_SERVER_USER`], so it cannot write into a `root`-owned
/// tree: media uploads, plugin installs, and `wp-content/debug.log` all fail and
/// WordPress falls back to asking for FTP credentials. Calling this once, after
/// the last file is written, is what makes those work.
///
/// # Arguments
///
/// * `path` - Root of the tree to hand over, typically the site directory
///
/// # Returns
///
/// * `Ok(())` if the whole tree now belongs to the web server user and group
/// * `Err(FileCreationError::PermissionSetFailed)` if the account is missing,
///   the process is not root, or the tree could not be traversed
///
/// # Symlinks
///
/// Symlinked and hard-linked entries inside the tree are left untouched — see
/// [`set_path_owner_recursive`]. A plugin symlinked into `wp-content/plugins`
/// from a developer checkout therefore keeps its original ownership instead of
/// having the checkout handed to the web server.
///
/// # Files closed to others
///
/// What is closed to others and belongs to root or another user (e.g. a dump with
/// mode `0600`) stays as it is, with a warning: in a directory open to all, somebody
/// may have moved it into the site to get at it. A site root like that is refused
/// ([`check_site_root`]).
///
/// # Examples
///
/// ```ignore
/// // Runs last, so nothing written afterwards is left owned by root.
/// set_web_server_ownership("/var/www/html/example.com")?;
/// ```
pub fn set_web_server_ownership(path: &str) -> Result<(), FileCreationError> {
    let uid = resolve_uid(Some(WEB_SERVER_USER))?;
    let gid = resolve_gid(Some(WEB_SERVER_GROUP))?;
    let kept = hand_over_tree(Path::new(path), uid, gid).map_err(|e| ownership_error(path, &e))?;
    if !kept.is_empty() {
        let text = not_handed_over_message(&kept);
        diag::warn(
            WarningCode::FilesNotHandedOver,
            Some(Path::new(path)),
            &text,
        );
    }
    Ok(())
}

/// Checks, before anything is installed, that [`set_web_server_ownership`] would
/// not refuse the site root: somebody's private directory that others may have
/// moved there.
///
/// # Arguments
///
/// * `site_path` - Root directory of the site; if it is missing, that is no error
///
/// # Errors
///
/// [`FileCreationError::InvalidPath`], or [`FileCreationError::PermissionSetFailed`]
/// if there is no web server user.
pub fn check_site_root(site_path: &str) -> Result<(), FileCreationError> {
    let uid = resolve_uid(Some(WEB_SERVER_USER))?;
    match safe_dir::check_hand_over(Path::new(site_path), uid) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(FileCreationError::InvalidPath(e.to_string()))
        }
        _ => Ok(()),
    }
}

/// Most paths [`not_handed_over_message`] names.
const MAX_KEPT_SHOWN: usize = 5;

/// The warning for files that keep their owner (pure).
///
/// It gives no command for root: whoever can write to the site can put another
/// file at that path before somebody runs it. The `chmod` is for the owner, who
/// can only open what is theirs.
///
/// # Arguments
///
/// * `kept` - What [`hand_over_tree`] left out, not empty
fn not_handed_over_message(kept: &[PathBuf]) -> String {
    let shown = kept
        .iter()
        .take(MAX_KEPT_SHOWN)
        .map(|path| format!("\n    {}", inline(&path.to_string_lossy())));
    let more = kept.len().saturating_sub(MAX_KEPT_SHOWN);
    let more = (more > 0).then(|| format!("\n    and {more} more"));
    format!(
        "⚠️  Warning: these are closed to others and belong to root or another user, so they were not given to {WEB_SERVER_USER}:{}\n  \
         If the site needs one, look at what it is, then let its owner open it without sudo (`chmod o+r`, a directory `o+rx`), or put a copy that belongs to {WEB_SERVER_USER} in its place.\n  \
         If it is not the site's, somebody may have moved it there: move it back.",
        shown.chain(more).collect::<String>()
    )
}

/// Retrieves the effective sudo user or falls back to the current user.
///
/// This function checks the `SUDO_USER` environment variable to determine
/// the original user who invoked sudo. If `SUDO_USER` is not set, it
/// falls back to the `USER` environment variable. If neither is set,
/// it defaults to "root".
///# Returns
/// * A `String` representing the effective user name.
/// # Examples
/// ```ignore
/// let user = get_sudo_user();
/// println!("Effective user: {}", user);
/// ```
/// # Notes
/// - Useful for scripts that need to know the original user context
///   when run with elevated privileges.
/// - Ensures a sensible default ("root") if no user information is available.
///
/// # Security Considerations
/// - Be cautious when using this value for permission-sensitive operations.
/// - Always validate user context in security-critical applications.
pub fn get_sudo_user() -> String {
    let mut user = env::var("SUDO_USER")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "root".to_string());
    if user.is_empty() {
        user = "root".to_string();
    }
    user
}

/// Removes a directory and all its contents recursively.
///
/// Removes a directory tree like `rm -rf`; succeeds when nothing is there.
///
/// See [`remove_directory_if_present`] (symlinks are removed, never followed).
///
/// # Arguments
///
/// * `dir_path` - Path to the directory to remove
///
/// # Errors
///
/// [`FileCreationError::DirectoryCreationFailed`] when the path cannot be
/// inspected or removed (permissions, I/O).
pub fn remove_directory(dir_path: &str) -> Result<(), FileCreationError> {
    remove_directory_if_present(dir_path).map(|_| ())
}

/// Removes whatever is at `dir_path`, without following a symlink there.
///
/// A symlink (dangling or not) is removed as a link and its target is never
/// touched; a directory is removed recursively without following links in it;
/// any other file is removed (see [`crate::utils::safe_dir`], also for what is
/// refused). **Destructive and non-recoverable.**
///
/// # Arguments
///
/// * `dir_path` - Path to remove
///
/// # Returns
///
/// `Ok(true)` when something was removed, `Ok(false)` when nothing was there.
///
/// # Errors
///
/// [`FileCreationError::DirectoryCreationFailed`] when the path cannot be
/// inspected or removed.
pub fn remove_directory_if_present(dir_path: &str) -> Result<bool, FileCreationError> {
    remove_tree(Path::new(dir_path)).map_err(|e| not_removed(dir_path, &e))
}

/// The error for the directory `dir_path` that could not be removed.
fn not_removed(dir_path: &str, error: &io::Error) -> FileCreationError {
    FileCreationError::DirectoryCreationFailed(format!(
        "Cannot remove directory '{dir_path}': {error}"
    ))
}

/// [`remove_directory_if_present`] for a site root: refuses somebody's private
/// directory that others may have moved there (see [`crate::utils::safe_dir`]).
///
/// # Arguments
///
/// * `site_path` - Root directory of the site
///
/// # Errors
///
/// As [`remove_directory_if_present`], or the refusal.
pub fn remove_site_directory(site_path: &str) -> Result<bool, FileCreationError> {
    remove_site(Path::new(site_path), web_server_uid()).map_err(|e| not_removed(site_path, &e))
}

/// [`remove_site_directory`] for a site that Nginx still serves: its `wp-config.php`
/// goes last. While other files of WordPress are there without it, or if the removal
/// stops halfway, any visitor could make his own through `setup-config.php`.
///
/// # Arguments
///
/// * `site_path` - Root directory of the site
///
/// # Errors
///
/// As [`remove_site_directory`].
fn remove_new_site_directory(site_path: &str) -> Result<(), FileCreationError> {
    safe_dir::empty_site(Path::new(site_path), web_server_uid(), WP_CONFIG_FILE)
        .map_err(|e| not_removed(site_path, &e))?;
    remove_site_directory(site_path).map(|_| ())
}

/// Whether [`remove_site_directory`] would not refuse the site root. Also `true` if
/// nothing is there.
///
/// # Arguments
///
/// * `site_path` - Root directory of the site
pub fn may_remove_site(site_path: &str) -> bool {
    safe_dir::may_remove_site(Path::new(site_path), web_server_uid())
}

/// Checks, before a command changes anything, that the directory holding the
/// site roots can be reached without a symlink that others may have made.
///
/// The operations refuse such a link themselves; asked first, it stops the run
/// before it is half done. The mere "is it there?" checks of a site go by path
/// and rely on this one: a link planted later gains nothing from them, since
/// whoever plants it can create and remove those files anyway.
///
/// # Arguments
///
/// * `site_path` - Root directory of the site, which need not exist
///
/// # Errors
///
/// Names the link or what is missing.
pub fn check_way_to_site(site_path: &str) -> io::Result<()> {
    SafeDir::holder_of(Path::new(site_path)).map(|_| ())
}

/// Checks if a site already exists on the filesystem.
///
/// This function determines whether a site has already been created by checking
/// for the existence of either the site's root directory or its Nginx configuration
/// file. It uses an OR logic to detect partial installations or remnants from
/// previous setup attempts.
///
/// # Arguments
///
/// * `nginx_config` - The Nginx configuration object containing the site's root
///   directory path and configuration file path.
///
/// # Returns
///
/// * `true` - If either the site directory OR Nginx config file exists
/// * `false` - If neither the directory nor config file exists
///
/// # Detection Logic
///
/// The function returns `true` if **either** of these exists:
/// - Site root directory (e.g., `/var/www/html/example.com/`)
/// - Nginx configuration file (e.g., `/etc/nginx/sites-available/example.com.conf`)
///
/// Using OR logic is intentional because:
/// - Partial installations should be detected
/// - Either component existing indicates a site was attempted
/// - Prevents accidental overwrites or duplicate installations
/// - Allows detection of incomplete setups that need cleanup
///
/// # Use Cases
///
/// This function is typically used to:
/// - Prevent duplicate site creation attempts
/// - Check if a site can be safely spawned
/// - Detect partial installations from failed attempts
/// - Validate cleanup operations were successful
/// - Determine if update operations are applicable
///
/// # Examples
///
/// ```ignore
/// use nginx::config::NginxConfig;
/// use utils::sites::check_if_site_exists;
///
/// let nginx_config = NginxConfig::new(
///     "example.com".to_string(),
///     "/var/www/html/example.com".to_string(),
///     "/etc/nginx/sites-available".to_string(),
///     false,
/// );
///
/// if check_if_site_exists(&nginx_config) {
///     println!("Site already exists, cannot create");
///     return Err("Site exists");
/// } else {
///     println!("Site does not exist, safe to create");
///     // Proceed with site creation
/// }
/// ```
///
/// # Common Scenarios
///
/// 1. **Fresh Installation**: Neither exists → returns `false`
/// 2. **Complete Site**: Both exist → returns `true`
/// 3. **Partial Setup**: Only directory exists → returns `true`
/// 4. **Config Only**: Only nginx config exists → returns `true`
/// 5. **After Deletion**: Neither exists → returns `false`
///
/// # File System Paths Checked
///
/// ```text
/// Site Root:    /var/www/html/{site_name}/
///               └── (any content indicates existence)
///
/// Nginx Config: /etc/nginx/sites-available/{site_name}.conf
///               └── (file presence indicates existence)
/// ```
///
/// # Performance Note
///
/// This function only checks for path existence using filesystem metadata,
/// not contents. This is efficient but doesn't validate:
/// - Whether the site is functional
/// - If WordPress is installed in the directory
/// - If the Nginx config is valid
/// - Whether SSL is configured
///
/// # Edge Cases
///
/// The function handles these scenarios:
/// - Symbolic links (not followed; a dangling one counts as existing, since
///   nothing can be created at its path)
/// - Empty directories (still returns true)
/// - Permission denied (returns false, treats as non-existent)
///
/// # Related Functions
///
/// Works in conjunction with:
/// - [`crate::cli::spawn::spawn_site`] - Uses this to prevent duplicate sites
/// - [`crate::cli::delete::delete_site`] - Should make this return false after cleanup
/// - [`crate::cli::update::update_site`] - Requires this to return true for updates
/// - [`revert_site_spawn`] - Cleans up paths this function checks
///
/// # Security Considerations
///
/// - Read-only operation, doesn't modify filesystem
/// - No sensitive information exposed
/// - Safe to call without elevated privileges
/// - Path traversal not a concern (uses pre-validated paths)
///
/// # Implementation Note
///
/// Uses `symlink_metadata` (`lstat(2)`), so the entry itself counts, whatever
/// it points to.
///
/// # Why Check Both Paths?
///
/// Checking both paths with OR logic ensures detection of:
/// - Failed installations (directory created but nginx config failed)
/// - Manual partial setups (user created directory but no config)
/// - Incomplete deletions (config removed but directory remains)
/// - Config-only setups (reverse proxy without local files)
///
/// # Typical Workflow
///
/// ```text
/// 1. check_if_site_exists() → false (nothing exists)
/// 2. spawn_site() creates directory and config
/// 3. check_if_site_exists() → true (both exist)
/// 4. delete_site() removes both
/// 5. check_if_site_exists() → false (cleaned up)
/// ```
pub fn check_if_site_exists(nginx_config: &nginx::config::NginxConfig) -> bool {
    [&nginx_config.root, &nginx_config.nginx_config_file_path]
        .into_iter()
        .any(|path| fs::symlink_metadata(path).is_ok())
}

/// Removes a single file.
///
/// Safely removes a file from the filesystem. If the file doesn't exist,
/// the operation succeeds silently (idempotent behavior).
///
/// # Arguments
///
/// * `file_path` - Path to the file to remove
///
/// # Returns
///
/// * `Ok(())` if file was removed or didn't exist
/// * `Err(FileCreationError)` if removal failed
///
/// # Examples
///
/// ```ignore
/// // Remove a configuration file
/// remove_file("/etc/nginx/sites-enabled/old-site.conf")?;
///
/// // Safe to call even if file doesn't exist
/// remove_file("/tmp/may-not-exist.txt")?;  // Returns Ok(())
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - Insufficient permissions to remove file
/// - File is locked by another process
/// - Path points to a directory (use `remove_directory` instead)
/// - I/O error occurs during removal
///
/// # Note
///
/// This function only removes files, not directories. Use
/// `remove_directory` for removing directories.
pub fn remove_file(file_path: &str) -> Result<(), FileCreationError> {
    let path = Path::new(&file_path);
    if path.exists() {
        fs::remove_file(path).map_err(|e| {
            FileCreationError::FileWriteFailed(format!("Cannot remove file '{}': {}", file_path, e))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::RollbackStep;
    use crate::utils::acme_dir::AcmeDir;
    use std::fs;
    #[allow(unused_imports)]
    use std::io::Write;
    use tempfile::TempDir;

    // ===== Directory Management Tests =====

    #[test]
    fn test_create_directory_if_not_exists() {
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("new_dir");

        // Create directory
        let result = create_directory_if_not_exists(dir_path.to_str().unwrap(), Some(0o755));
        assert!(result.is_ok());
        assert!(dir_path.exists());
        assert!(dir_path.is_dir());
    }

    #[test]
    fn test_create_directory_already_exists() {
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("existing_dir");

        // Create directory first time
        fs::create_dir(&dir_path).unwrap();

        // Try to create again
        let result = create_directory_if_not_exists(dir_path.to_str().unwrap(), None);
        assert!(result.is_err());
        assert!(matches!(
            result,
            Err(FileCreationError::DirectoryCreationFailed(_))
        ));
    }

    #[test]
    fn test_create_nested_directories() {
        let temp_dir = TempDir::new().unwrap();
        let nested_path = temp_dir.path().join("level1/level2/level3");

        // Create nested directories
        let result = create_directory_if_not_exists(nested_path.to_str().unwrap(), Some(0o777));
        assert!(result.is_ok());
        assert!(nested_path.exists());
        assert!(nested_path.is_dir());
    }

    #[test]
    #[cfg(unix)]
    fn test_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("perm_test");

        // Create directory with specific permissions
        create_directory_if_not_exists(dir_path.to_str().unwrap(), Some(0o700)).unwrap();

        // Check permissions
        let metadata = fs::metadata(&dir_path).unwrap();
        let permissions = metadata.permissions();
        // Mask with 0o777 to get only the permission bits we care about
        assert_eq!(permissions.mode() & 0o777, 0o700);
    }

    #[test]
    fn test_create_directory_without_permissions() {
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("default_perms");

        // Create without specifying permissions
        let result = create_directory_if_not_exists(dir_path.to_str().unwrap(), None);
        assert!(result.is_ok());
        assert!(dir_path.exists());
    }

    // ===== File Creation Tests =====

    #[test]
    fn test_leftover_error_names_cause_path_and_reason() {
        let error = FileCreationError::Leftover {
            cause: Box::new(FileCreationError::FileWriteFailed("disk full".to_string())),
            path: "/etc/nginx/conf.d/x.com.conf".to_string(),
            reason: "I/O error".to_string(),
        };
        assert_eq!(
            error.to_string(),
            "Failed to write file: disk full. '/etc/nginx/conf.d/x.com.conf' could not be \
             removed again: I/O error"
        );
    }

    #[test]
    fn test_create_file_with_content_if_not_exists() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        let content = "Hello, World!";

        let result = create_file_with_content_if_not_exists(
            file_path.to_str().unwrap(),
            content,
            Some(0o644),
        );
        assert!(result.is_ok());
        assert!(file_path.exists());

        // Verify content
        let written_content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(written_content, content);
    }

    #[test]
    fn test_create_file_already_exists() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("existing.txt");

        // Create file first
        fs::write(&file_path, "original").unwrap();

        // Try to create again
        let result = create_file_with_content_if_not_exists(
            file_path.to_str().unwrap(),
            "new content",
            None,
        );
        assert!(result.is_err());
        assert!(matches!(result, Err(FileCreationError::FileWriteFailed(_))));

        // Verify original content unchanged
        let content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(content, "original");
    }

    #[test]
    #[cfg(unix)]
    fn test_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("perm_file.txt");

        create_file_with_content_if_not_exists(file_path.to_str().unwrap(), "test", Some(0o600))
            .unwrap();

        let metadata = fs::metadata(&file_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn test_create_file_with_empty_content() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("empty.txt");

        let result = create_file_with_content_if_not_exists(file_path.to_str().unwrap(), "", None);
        assert!(result.is_ok());
        assert!(file_path.exists());

        let content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(content, "");
    }

    // ===== File/Directory Removal Tests =====

    #[test]
    fn test_remove_directory() {
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("to_remove");

        // Create directory with files
        fs::create_dir(&dir_path).unwrap();
        fs::write(dir_path.join("file1.txt"), "content1").unwrap();
        fs::write(dir_path.join("file2.txt"), "content2").unwrap();

        // Remove directory
        let result = remove_directory(dir_path.to_str().unwrap());
        assert!(result.is_ok());
        assert!(!dir_path.exists());
    }

    #[test]
    fn test_remove_directory_nonexistent() {
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("nonexistent");

        // Should succeed even if directory doesn't exist
        let result = remove_directory(dir_path.to_str().unwrap());
        assert!(result.is_ok());
    }

    #[test]
    fn test_remove_directory_if_present_reports_what_it_did() {
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("tree");
        fs::create_dir_all(dir_path.join("sub")).unwrap();
        fs::write(dir_path.join("sub/f"), "x").unwrap();
        let dir = dir_path.to_str().unwrap();
        assert!(remove_directory_if_present(dir).unwrap());
        assert!(fs::symlink_metadata(&dir_path).is_err());
        assert!(!remove_directory_if_present(dir).unwrap());
    }

    #[test]
    fn test_remove_directory_removes_dangling_symlink() {
        let temp_dir = TempDir::new().unwrap();
        let link = temp_dir.path().join("dangling");
        std::os::unix::fs::symlink(temp_dir.path().join("missing"), &link).unwrap();
        assert!(remove_directory_if_present(link.to_str().unwrap()).unwrap());
        assert!(fs::symlink_metadata(&link).is_err());
    }

    #[test]
    fn test_remove_directory_removes_link_never_its_target() {
        let temp_dir = TempDir::new().unwrap();
        let target = temp_dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), "x").unwrap();
        let link = temp_dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        remove_directory(link.to_str().unwrap()).unwrap();
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(target.join("keep").exists());
    }

    #[test]
    fn test_remove_directory_removes_a_plain_file() {
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("file");
        fs::write(&file, "x").unwrap();
        assert!(remove_directory_if_present(file.to_str().unwrap()).unwrap());
        assert!(!file.exists());
    }

    #[test]
    fn test_remove_directory_reports_uninspectable_path() {
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("file");
        fs::write(&file, "x").unwrap();
        // A path "below" a regular file fails with ENOTDIR, not NotFound.
        let below = file.join("child");
        assert!(matches!(
            remove_directory_if_present(below.to_str().unwrap()),
            Err(FileCreationError::DirectoryCreationFailed(_))
        ));
    }

    #[test]
    fn test_remove_file() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("to_remove.txt");

        // Create file
        fs::write(&file_path, "content").unwrap();
        assert!(file_path.exists());

        // Remove file
        let result = remove_file(file_path.to_str().unwrap());
        assert!(result.is_ok());
        assert!(!file_path.exists());
    }

    #[test]
    fn test_remove_file_nonexistent() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("nonexistent.txt");

        // Should succeed even if file doesn't exist
        let result = remove_file(file_path.to_str().unwrap());
        assert!(result.is_ok());
    }

    // ===== WordPress Configuration Tests =====

    #[test]
    fn test_generate_wp_config_content_from_sample() {
        let sample = r#"
define('DB_NAME', 'database_name_here');
define('DB_USER', 'username_here');
define('DB_PASSWORD', 'password_here');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8');
define('AUTH_KEY', 'put your unique phrase here');
define('SECURE_AUTH_KEY', 'put your unique phrase here');
"#;

        let result = generate_wp_config_content_from_sample(
            "wp_testsite",
            "wpuser",
            "secret123",
            "127.0.0.1",
            "utf8mb4",
            sample.to_string(),
        )
        .unwrap();

        // Check replacements
        assert!(result.contains("'wp_testsite'"));
        assert!(result.contains("'wpuser'"));
        assert!(result.contains("'secret123'"));
        assert!(result.contains("'127.0.0.1'"));
        // DB_CHARSET is intentionally NOT substituted (WordPress >= 6.9 defaults
        // to utf8mb4), so the sample's charset value is left untouched.
        assert!(result.contains("'utf8'"));
        assert!(!result.contains("'utf8mb4'"));

        // Check salt keys are replaced
        assert!(!result.contains("put your unique phrase here"));

        // Check that AUTH_KEY and SECURE_AUTH_KEY have different values
        let auth_key_pos = result.find("AUTH_KEY").unwrap();
        let secure_auth_key_pos = result.find("SECURE_AUTH_KEY").unwrap();
        let auth_key_line = result[auth_key_pos..].lines().next().unwrap();
        let secure_auth_key_line = result[secure_auth_key_pos..].lines().next().unwrap();
        assert_ne!(auth_key_line, secure_auth_key_line);
    }

    #[test]
    fn test_generate_wp_config_all_salt_keys_replaced() {
        let sample = r#"
define('AUTH_KEY',         'put your unique phrase here');
define('SECURE_AUTH_KEY',  'put your unique phrase here');
define('LOGGED_IN_KEY',    'put your unique phrase here');
define('NONCE_KEY',        'put your unique phrase here');
define('AUTH_SALT',        'put your unique phrase here');
define('SECURE_AUTH_SALT', 'put your unique phrase here');
define('LOGGED_IN_SALT',   'put your unique phrase here');
define('NONCE_SALT',       'put your unique phrase here');
"#;

        let result = generate_wp_config_content_from_sample(
            "testdb",
            "user",
            "pass",
            "localhost",
            "utf8mb4",
            sample.to_string(),
        )
        .unwrap();

        // Ensure no placeholder remains
        assert!(!result.contains("put your unique phrase here"));

        // Count that we have 8 different 64-char keys
        let lines: Vec<&str> = result.lines().collect();
        let mut keys = Vec::new();
        for line in lines {
            if line.contains("define(") && line.contains("_KEY") || line.contains("_SALT") {
                // Extract the key value between quotes
                if let Some(start) = line.rfind('\'')
                    && let Some(end) = line[..start].rfind('\'')
                {
                    let key = &line[end + 1..start];
                    assert_eq!(key.len(), 64, "Salt key should be 64 characters");
                    keys.push(key);
                }
            }
        }

        // Verify all keys are unique
        assert_eq!(keys.len(), 8);
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(keys[i], keys[j], "All salt keys should be unique");
            }
        }
    }

    #[test]
    fn test_create_salt_key() {
        let key1 = create_salt_key();
        let key2 = create_salt_key();

        // Check length
        assert_eq!(key1.len(), 64);
        assert_eq!(key2.len(), 64);

        // Check uniqueness
        assert_ne!(key1, key2);

        // Check alphanumeric
        assert!(key1.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(key2.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    // ===== Ownership Tests (Unix only) =====

    #[test]
    #[cfg(unix)]
    #[ignore] // Requires specific users/groups to exist
    fn test_set_path_owner_user_only() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("owner_test.txt");
        fs::write(&file_path, "test").unwrap();

        // This test requires the current user to have permission to change ownership
        // Usually only works as root, so we test with current user
        let current_user = std::env::var("USER").unwrap_or_else(|_| "root".to_string());

        let result = set_path_owner(Some(&current_user), None, file_path.to_str().unwrap());
        // May fail in restricted environments
        if result.is_ok() {
            println!("Ownership change successful");
        } else {
            println!("Expected failure in restricted environment");
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_invalid_user() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("invalid_user.txt");
        fs::write(&file_path, "test").unwrap();

        let result = set_path_owner(
            Some("nonexistent_user_12345"),
            None,
            file_path.to_str().unwrap(),
        );

        assert!(result.is_err());
        assert!(matches!(
            result,
            Err(FileCreationError::PermissionSetFailed(_))
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_invalid_group() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("invalid_group.txt");
        fs::write(&file_path, "test").unwrap();

        let result = set_path_owner(
            None,
            Some("nonexistent_group_12345"),
            file_path.to_str().unwrap(),
        );

        assert!(result.is_err());
        assert!(matches!(
            result,
            Err(FileCreationError::PermissionSetFailed(_))
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_none_both() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("none_both.txt");
        fs::write(&file_path, "test").unwrap();

        // Should succeed but do nothing
        let result = set_path_owner(None, None, file_path.to_str().unwrap());
        assert!(result.is_ok());
    }

    // ===== Step Reversion Tests =====

    #[test]
    fn test_is_step_group_reverted() {
        let mut reverted = vec![];

        // Test nginx config group
        assert!(!is_step_group_reverted(
            &SpawnSteps::CreateNginxConfig,
            &reverted
        ));

        reverted.push(SpawnSteps::CreateNginxConfig);
        assert!(is_step_group_reverted(
            &SpawnSteps::CreateNginxConfig,
            &reverted
        ));
        assert!(is_step_group_reverted(
            &SpawnSteps::CreateNginxConfigWithSSL,
            &reverted
        ));

        // Test site directory group
        reverted.clear();
        assert!(!is_step_group_reverted(
            &SpawnSteps::CreateSiteDirectory,
            &reverted
        ));

        reverted.push(SpawnSteps::CreateWPConfigFile);
        assert!(is_step_group_reverted(
            &SpawnSteps::CreateSiteDirectory,
            &reverted
        ));
        assert!(is_step_group_reverted(
            &SpawnSteps::CreateWPConfigFile,
            &reverted
        ));

        // Test SSL directory group
        reverted.clear();
        reverted.push(SpawnSteps::CreateSSL);
        assert!(is_step_group_reverted(
            &SpawnSteps::CreateSSLDirectory,
            &reverted
        ));
        assert!(is_step_group_reverted(&SpawnSteps::CreateSSL, &reverted));

        // Test database (not in a group)
        reverted.clear();
        let db1 = SpawnSteps::CreateDatabase("db1".to_string());
        let db2 = SpawnSteps::CreateDatabase("db2".to_string());

        assert!(!is_step_group_reverted(&db1, &reverted));
        reverted.push(db1.clone());
        assert!(is_step_group_reverted(&db2, &reverted));
    }

    #[test]
    fn test_acme_registration_step_is_never_skipped_as_grouped() {
        // Its own rollback (acme.sh --remove) is not covered by removing the
        // SSL directory, so reverting SSL steps must not skip it.
        let before = EarlierRegistrations::read([]).unwrap();
        let step = SpawnSteps::AcmeRegistration { before };
        let reverted = vec![
            SpawnSteps::CreateSSL,
            SpawnSteps::CreateSSLDirectory,
            SpawnSteps::CreateNginxConfigWithSSL,
        ];
        assert!(!is_step_group_reverted(&step, &reverted));
    }

    /// Else a renewal in between would look for its token where nobody serves it.
    #[test]
    fn test_earlier_registration_is_reverted_before_the_config() {
        let dir = TempDir::new().unwrap();
        let dirs = AcmeDir::both(dir.path(), "a.test");
        let none = EarlierRegistrations::read(dirs.clone()).unwrap();
        fs::create_dir(&dirs[1].path).unwrap();
        fs::write(dirs[1].conf(), "Le_Webroot='/srv/x'\n").unwrap();
        let earlier = EarlierRegistrations::read(dirs).unwrap();
        let steps = |before| {
            [
                SpawnSteps::CreateNginxConfig,
                SpawnSteps::CreateSSLDirectory,
                SpawnSteps::AcmeRegistration { before },
                SpawnSteps::CreateSSL,
                SpawnSteps::CreateNginxConfigWithSSL,
            ]
        };
        let new = steps(none);
        let reversed: Vec<&SpawnSteps> = new.iter().rev().collect();
        assert_eq!(rollback_order(&new), reversed);
        let kept = steps(earlier);
        let [config, directory, acme, ssl, https] = &kept;
        assert_eq!(rollback_order(&kept), [acme, https, ssl, directory, config]);
    }

    /// Each earlier registration is put back, whatever becomes of the other; and
    /// what stays is named.
    #[test]
    fn test_revert_acme_registration_puts_every_webroot_back() {
        for broken in [None, Some(0), Some(1)] {
            let home = TempDir::new().unwrap();
            let dirs = AcmeDir::both(home.path(), "a.test");
            for (i, dir) in dirs.iter().enumerate() {
                fs::create_dir(&dir.path).unwrap();
                fs::write(dir.conf(), format!("Le_Webroot='/{i}'\n")).unwrap();
            }
            let before = EarlierRegistrations::read(dirs.clone()).unwrap();
            for (i, dir) in dirs.iter().enumerate() {
                let line = if broken == Some(i) {
                    ""
                } else {
                    "Le_Webroot='/new'\n"
                };
                fs::write(dir.conf(), line).unwrap();
            }
            let reverted = revert_acme_registration("a.test", &before);
            for (i, dir) in dirs.iter().enumerate().filter(|(i, _)| broken != Some(*i)) {
                let conf = fs::read_to_string(dir.conf()).unwrap();
                assert_eq!(conf, format!("Le_Webroot='/{i}'\n"), "{broken:?}");
            }
            let Some(broken) = broken else {
                assert_eq!(reverted, Ok(()));
                continue;
            };
            let (left, error) = reverted.unwrap_err();
            assert_eq!(left, [Left::ChangedAcmeWebroot]);
            assert!(
                error.contains(&format!("Le_Webroot='/{broken}'")),
                "{error}"
            );
        }
    }

    #[test]
    fn test_put_webroot_back_names_what_stays() {
        let dir = TempDir::new().unwrap();
        let conf = dir.path().join("a.conf");
        fs::write(&conf, "Le_Webroot='/srv/x'\n").unwrap();
        let webroot = SavedWebroot::read(conf.clone()).unwrap();
        assert_eq!(put_webroot_back("a.test", &webroot), Ok(()));
        fs::write(&conf, "Le_Webroot='/new'\n").unwrap();
        assert_eq!(put_webroot_back("a.test", &webroot), Ok(()));
        assert_eq!(fs::read(&conf).unwrap(), b"Le_Webroot='/srv/x'\n");
        fs::remove_file(&conf).unwrap();
        let error = put_webroot_back("a.test", &webroot).unwrap_err();
        assert!(
            error.contains("'a.test' is older than this spawn"),
            "{error}"
        );
        assert!(error.contains("Le_Webroot='/srv/x'"), "{error}");
    }

    #[test]
    fn test_nginx_loaded_site_only_after_a_reload() {
        assert!(!nginx_loaded_site(&[]));
        let mut steps = vec![
            SpawnSteps::CreateNginxConfig,
            SpawnSteps::CreateSiteDirectory,
        ];
        assert!(!nginx_loaded_site(&steps));
        steps.extend([SpawnSteps::NginxReloaded, SpawnSteps::CreateSSLDirectory]);
        assert!(nginx_loaded_site(&steps));
    }

    #[test]
    fn test_nginx_reloaded_step_hides_no_other_step() {
        let reverted = [SpawnSteps::NginxReloaded];
        for step in [
            SpawnSteps::CreateNginxConfig,
            SpawnSteps::CreateSiteDirectory,
            SpawnSteps::CreateDatabase("db".to_string()),
        ] {
            assert!(!is_step_group_reverted(&step, &reverted));
        }
    }

    /// The database step tells a leftover grant from a leftover database.
    #[test]
    fn test_record_drop_names_what_is_left() {
        let grant = "the database was dropped, but its grant could not be revoked";
        let down = db::DbError::ConnectionError("down".into());
        let cause = down.to_string();
        for (dropped, step, left) in [
            (
                Ok(DropOutcome::Clean),
                RollbackStep::done(StepCode::Database),
                vec![],
            ),
            (
                Ok(DropOutcome::GrantLeft),
                RollbackStep::failed(StepCode::Database, grant),
                vec![Left::Grant("wp_a".into())],
            ),
            (
                Err(down),
                RollbackStep::failed(StepCode::Database, &cause),
                vec![Left::Database("wp_a".into())],
            ),
        ] {
            let mut rollback = Rollback::default();
            record_drop("wp_a", dropped, &mut rollback);
            let expected = Rollback {
                steps: vec![step],
                left,
            };
            assert_eq!(rollback, expected);
        }
    }

    /// Paths below a regular file cannot be looked up, so nothing proves that
    /// they are gone.
    #[test]
    fn test_revert_reports_each_directory_that_stays() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "").unwrap();
        let below = file.join("x").to_str().unwrap().to_string();
        let mut config =
            nginx::config::NginxConfig::new("a.test".into(), below.clone(), below.clone(), true);
        config.ssl_root = Some(below);
        for (step, code, left) in [
            (
                SpawnSteps::CreateSiteDirectory,
                StepCode::SiteDirectory,
                Left::SiteDirectory,
            ),
            (
                SpawnSteps::CreateSSLDirectory,
                StepCode::SslDirectory,
                Left::SslDirectory,
            ),
        ] {
            let rollback = revert_site_spawn("a.test", &[step], &config);
            let steps: Vec<_> = rollback
                .steps
                .iter()
                .map(|s| (s.step(), s.is_ok()))
                .collect();
            assert_eq!(steps, [(code, false)]);
            assert_eq!(rollback.left, [left]);
        }
    }

    /// [`unload_fully`] with the advice of an error only.
    fn unload_with(
        config_path: &Path,
        check: Result<(), ConfigCheckError>,
        reload: Result<(), String>,
    ) -> (Result<(), String>, Vec<&'static str>) {
        let (result, ran) = unload_fully(config_path, check, reload.map_err(ReloadError::Failed));
        (result.map_err(|why| why.advice), ran)
    }

    /// Runs [`unload_site`] with canned nginx results; also returns which
    /// commands ran, in order.
    fn unload_fully(
        config_path: &Path,
        check: Result<(), ConfigCheckError>,
        reload: Result<(), ReloadError>,
    ) -> (Result<(), StillLoaded>, Vec<&'static str>) {
        let ran = std::cell::RefCell::new(Vec::new());
        let result = unload_site(
            config_path.to_str().unwrap(),
            || {
                ran.borrow_mut().push("check");
                check
            },
            || {
                ran.borrow_mut().push("reload");
                reload
            },
        );
        (result, ran.into_inner())
    }

    #[test]
    fn test_unload_site_checks_then_reloads() {
        let dir = TempDir::new().unwrap();
        let gone = dir.path().join("a.test.conf");
        let (result, ran) = unload_with(&gone, Ok(()), Ok(()));
        assert_eq!(result, Ok(()));
        assert_eq!(ran, ["check", "reload"]);
    }

    #[test]
    fn test_unload_site_runs_nothing_while_the_config_is_there() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("file.conf");
        fs::write(&file, "server {}").unwrap();
        // nginx opens `conf.d/*.conf` through links: a dangling one counts too.
        let link = dir.path().join("link.conf");
        std::os::unix::fs::symlink("/nonexistent/e2sp", &link).unwrap();
        // Lookup fails with ENOTDIR: not proven gone.
        let unknown = file.join("x.conf");
        for path in [file, link, unknown] {
            let (result, ran) = unload_with(&path, Ok(()), Ok(()));
            assert_eq!(
                result,
                Err(format!(
                    "'{}' could not be removed. Remove it",
                    path.display()
                ))
            );
            assert!(ran.is_empty(), "{ran:?}");
        }
    }

    #[test]
    fn test_unload_site_never_reloads_an_unproven_config() {
        let dir = TempDir::new().unwrap();
        let gone = dir.path().join("a.test.conf");
        let invalid = ConfigCheckError::Invalid("failed:\n  | [emerg] x".into());
        let hung =
            ConfigCheckError::NotChecked("nginx -t timed out after 60 s and was killed".into());
        for (error, expected) in [
            (
                invalid,
                "the remaining Nginx configuration is invalid. Fix it",
            ),
            (
                hung,
                "nginx -t timed out after 60 s and was killed. Fix the cause",
            ),
        ] {
            let (result, ran) = unload_with(&gone, Err(error), Ok(()));
            assert_eq!(result, Err(expected.to_string()));
            assert_eq!(ran, ["check"]);
        }
    }

    #[test]
    fn test_unload_site_reports_a_failed_reload() {
        let dir = TempDir::new().unwrap();
        let gone = dir.path().join("a.test.conf");
        let error = "Nginx reload failed with status: exit status: 1";
        let (result, ran) = unload_with(&gone, Ok(()), Err(error.into()));
        assert_eq!(result, Err(format!("{error}. Fix the cause")));
        assert_eq!(ran, ["check", "reload"]);
    }

    /// The document gets nginx's output, the terminal a line without it.
    #[test]
    fn test_unload_site_keeps_the_whole_cause_for_the_document() {
        let dir = TempDir::new().unwrap();
        let gone = dir.path().join("a.test.conf");
        let there = dir.path().to_path_buf();
        let invalid = || Err(ConfigCheckError::Invalid("failed:\n    | [emerg] x".into()));
        let refused = || {
            Err(ReloadError::Refused {
                message: "status 1".into(),
                output: "\n    | [emerg] y".into(),
            })
        };
        let not_removed = format!("'{}' could not be removed", there.display());
        for (path, check, reload, cause, advice) in [
            (
                &there,
                Ok(()),
                Ok(()),
                not_removed.as_str(),
                format!("{not_removed}. Remove it"),
            ),
            (
                &gone,
                invalid(),
                Ok(()),
                "failed:\n    | [emerg] x",
                "the remaining Nginx configuration is invalid. Fix it".into(),
            ),
            (
                &gone,
                Ok(()),
                refused(),
                "status 1\n    | [emerg] y",
                "status 1. Fix the cause".into(),
            ),
        ] {
            let why = unload_fully(path, check, reload).0.unwrap_err();
            assert_eq!((why.cause.as_str(), why.advice), (cause, advice));
        }
    }

    #[test]
    fn test_fix_cause_first_keeps_one_line() {
        let error = "nginx -t timed out after 60 s and was killed:\n  | host lookup";
        assert_eq!(
            fix_cause_first(error),
            "nginx -t timed out after 60 s and was killed. Fix the cause"
        );
    }

    #[test]
    fn test_still_served_message() {
        assert_eq!(
            still_served_message("a.test", "'/c' could not be removed. Remove it"),
            "✗ Nginx may still serve site 'a.test': '/c' could not be removed. Remove it, then run: sudo nginx -t && sudo systemctl reload nginx"
        );
    }

    // ===== Error Display Tests =====

    #[test]
    fn test_file_creation_error_display() {
        let err = FileCreationError::InvalidPath("test path".to_string());
        assert_eq!(err.to_string(), "Invalid path: test path");

        let err = FileCreationError::InsufficientPermissions("denied".to_string());
        assert_eq!(err.to_string(), "Insufficient permissions: denied");

        let err = FileCreationError::DirectoryCreationFailed("mkdir failed".to_string());
        assert_eq!(err.to_string(), "Failed to create directory: mkdir failed");

        let err = FileCreationError::FileWriteFailed("write error".to_string());
        assert_eq!(err.to_string(), "Failed to write file: write error");

        let err = FileCreationError::PermissionSetFailed("chmod failed".to_string());
        assert_eq!(err.to_string(), "Failed to set permissions: chmod failed");

        let err = FileCreationError::PathTraversal("../etc/passwd".to_string());
        assert_eq!(err.to_string(), "Path traversal detected: ../etc/passwd");
    }

    #[test]
    fn test_error_trait_implementation() {
        let err = FileCreationError::InvalidPath("test".to_string());
        let _: &dyn std::error::Error = &err;
    }

    // ===== Integration Tests =====

    #[test]
    fn test_create_wp_config_file_integration() {
        let temp_dir = TempDir::new().unwrap();
        let site_path = temp_dir.path();

        // Create a mock wp-config-sample.php
        let sample_content = r#"<?php
define('DB_NAME', 'database_name_here');
define('DB_USER', 'username_here');
define('DB_PASSWORD', 'password_here');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8');
define('AUTH_KEY', 'put your unique phrase here');
"#;

        let sample_path = site_path.join("wp-config-sample.php");
        fs::write(&sample_path, sample_content).unwrap();

        // Create wp-config.php
        let result = create_wp_config_file(
            site_path.to_str().unwrap(),
            "wp_test",
            "testuser",
            "testpass",
            "localhost",
            "utf8mb4",
            Access::Open,
        );

        assert!(result.is_ok());

        // Verify wp-config.php exists and has correct content
        let config_path = site_path.join("wp-config.php");
        assert!(config_path.exists());

        let config_content = fs::read_to_string(&config_path).unwrap();
        assert!(config_content.contains("'wp_test'"));
        assert!(config_content.contains("'testuser'"));
        assert!(config_content.contains("'testpass'"));
        assert!(!config_content.contains("put your unique phrase here"));
    }

    #[test]
    fn test_create_wp_config_file_missing_sample() {
        let temp_dir = TempDir::new().unwrap();
        let site_path = temp_dir.path();

        // Try to create wp-config.php without sample
        let result = create_wp_config_file(
            site_path.to_str().unwrap(),
            "wp_test",
            "user",
            "pass",
            "localhost",
            "utf8mb4",
            Access::Open,
        );

        assert!(result.is_err());
        assert!(matches!(result, Err(FileCreationError::FileWriteFailed(_))));
    }

    /// Either path counts, as a file, directory or dangling symlink.
    #[test]
    fn test_check_if_site_exists_counts_every_kind_of_entry() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_str().unwrap();
        let config = nginx::config::NginxConfig::new(
            "x.test".to_string(),
            format!("{dir}/sites"),
            format!("{dir}/conf.d"),
            false,
        );
        fs::create_dir(format!("{dir}/sites")).unwrap();
        fs::create_dir(format!("{dir}/conf.d")).unwrap();
        assert!(!check_if_site_exists(&config));
        for path in [&config.root, &config.nginx_config_file_path] {
            fs::write(path, "").unwrap();
            assert!(check_if_site_exists(&config), "file {path}");
            fs::remove_file(path).unwrap();
            fs::create_dir(path).unwrap();
            assert!(check_if_site_exists(&config), "directory {path}");
            fs::remove_dir(path).unwrap();
            std::os::unix::fs::symlink("/nonexistent/e2sp", path).unwrap();
            assert!(check_if_site_exists(&config), "dangling symlink {path}");
            fs::remove_file(path).unwrap();
        }
    }

    // ===== e2sp-managed wp-config Block Tests =====

    /// Fixture mirroring the parts of `wp-config-sample.php` this module keys
    /// off, copied from the WordPress 7.0.2 archive: the `WP_DEBUG` definition
    /// and the `stop editing` anchor.
    ///
    /// Being a copy, it cannot detect a future WordPress release changing that
    /// layout — the fallbacks in [`e2sp_block_insertion_index`] exist for
    /// exactly that reason, and the real archive is checked by hand when the
    /// generator changes.
    const STOCK_SAMPLE: &str = r#"<?php
define( 'DB_NAME', 'database_name_here' );
define( 'DB_USER', 'username_here' );
define( 'DB_PASSWORD', 'password_here' );
define( 'DB_HOST', 'localhost' );
define( 'AUTH_KEY',         'put your unique phrase here' );

$table_prefix = 'wp_';

/**
 * For developers: WordPress debugging mode.
 */
define( 'WP_DEBUG', false );

/* Add any custom values between this line and the "stop editing" line. */



/* That's all, stop editing! Happy publishing. */

/** Absolute path to the WordPress directory. */
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

/** Sets up WordPress vars and included files. */
require_once ABSPATH . 'wp-settings.php';
"#;

    fn generated_stock_config() -> String {
        generate_wp_config_content_from_sample(
            "wp_site",
            "wordpress",
            "pleaseadvise",
            "localhost",
            "utf8mb4",
            STOCK_SAMPLE.to_string(),
        )
        .unwrap()
    }

    #[test]
    fn test_generated_config_enables_debug_logging() {
        let config = generated_stock_config();

        assert!(config.contains("define( 'WP_DEBUG', true );"));
        assert!(config.contains("define( 'WP_DEBUG_LOG', true );"));
        assert!(config.contains("define( 'WP_DEBUG_DISPLAY', false );"));
        // The sample's `false` must be gone, not merely overridden.
        assert!(!config.contains("define( 'WP_DEBUG', false );"));
    }

    #[test]
    fn test_generated_config_sets_fs_method_direct() {
        assert!(
            generated_stock_config().contains("define( 'FS_METHOD', 'direct' );"),
            "FS_METHOD must be direct so WordPress never asks for FTP credentials"
        );
    }

    #[test]
    fn test_generated_config_defines_each_managed_constant_once() {
        let config = generated_stock_config();

        // PHP warns and keeps the first value when a constant is defined twice.
        for constant in E2SP_MANAGED_WP_CONSTANTS {
            let definitions = config
                .lines()
                .filter(|line| is_definition_of(line, constant))
                .count();
            assert_eq!(
                definitions, 1,
                "'{}' must be defined exactly once",
                constant
            );
        }
    }

    #[test]
    fn test_generated_config_places_block_before_wp_settings() {
        let config = generated_stock_config();

        let block = config.find(WP_CONFIG_E2SP_MARKER).unwrap();
        let anchor = config.find(WP_CONFIG_STOP_EDITING_ANCHOR).unwrap();
        let wp_settings = config.find("require_once ABSPATH").unwrap();

        // Constants are only honoured if they are defined before wp-settings.php.
        assert!(block < anchor);
        assert!(anchor < wp_settings);
    }

    #[test]
    fn test_generated_config_keeps_database_credentials() {
        let config = generated_stock_config();

        assert!(config.contains("'wp_site'"));
        assert!(config.contains("'wordpress'"));
        assert!(config.contains("'pleaseadvise'"));
        assert!(!config.contains("put your unique phrase here"));
    }

    #[test]
    fn test_insert_block_replaces_conflicting_defines() {
        let sample = "<?php\n\
                      define( 'WP_DEBUG_LOG', false );\n\
                      define( \"FS_METHOD\", \"ftpext\" );\n\
                      /* That's all, stop editing! */\n";

        let result = insert_e2sp_wp_config_block(sample);

        assert!(!result.contains("ftpext"));
        assert!(!result.contains("define( 'WP_DEBUG_LOG', false );"));
        assert!(result.contains("define( 'FS_METHOD', 'direct' );"));
    }

    #[test]
    fn test_insert_block_falls_back_to_php_tag() {
        let sample = "<?php\ndefine( 'DB_NAME', 'db' );\n";

        let result = insert_e2sp_wp_config_block(sample);
        let lines: Vec<&str> = result.lines().collect();

        // No anchor, so the block goes straight after the opening tag - still
        // ahead of everything that could require wp-settings.php.
        assert_eq!(lines[0], "<?php");
        assert!(lines[1].contains(WP_CONFIG_E2SP_MARKER));
        assert!(result.contains("define( 'DB_NAME', 'db' );"));
    }

    #[test]
    fn test_insert_block_preserves_unrelated_content() {
        let sample = "<?php\n$table_prefix = 'wp_';\n/* That's all, stop editing! */\n";

        let result = insert_e2sp_wp_config_block(sample);

        assert!(result.contains("$table_prefix = 'wp_';"));
        assert!(result.contains("/* That's all, stop editing! */"));
        assert!(result.ends_with('\n'));
    }

    #[test]
    fn test_e2sp_block_insertion_index() {
        // Anchor wins over the PHP tag.
        assert_eq!(
            e2sp_block_insertion_index(&["<?php", "code", "/* That's all, stop editing! */"]),
            2
        );
        // Without an anchor, insert right after the opening tag.
        assert_eq!(e2sp_block_insertion_index(&["<?php", "code"]), 1);
        // Without either, fall back to the top of the file.
        assert_eq!(e2sp_block_insertion_index(&["code"]), 0);
    }

    #[test]
    fn test_is_definition_of() {
        assert!(is_definition_of("define( 'WP_DEBUG', false );", "WP_DEBUG"));
        assert!(is_definition_of(
            "  define(\"WP_DEBUG\", false);",
            "WP_DEBUG"
        ));

        // A longer constant must not be mistaken for a shorter one.
        assert!(!is_definition_of(
            "define( 'WP_DEBUG_LOG', false );",
            "WP_DEBUG"
        ));
        // Commented-out definitions are inert and must be left in place.
        assert!(!is_definition_of(
            "// define( 'WP_DEBUG', true );",
            "WP_DEBUG"
        ));
        assert!(!is_definition_of("$wp_debug = 'WP_DEBUG';", "WP_DEBUG"));
    }

    // ===== WordPress Uploads Directory Tests =====

    #[test]
    #[cfg(unix)]
    fn test_create_wp_uploads_directory() {
        let temp_dir = TempDir::new().unwrap();
        let site_path = temp_dir.path().to_str().unwrap();

        create_wp_uploads_directory(site_path).unwrap();

        let uploads = temp_dir.path().join(WP_UPLOADS_RELATIVE_PATH);
        assert!(uploads.is_dir(), "uploads directory must be created");
        assert_eq!(
            fs::metadata(&uploads).unwrap().permissions().mode() & 0o777,
            WP_UPLOADS_PERMISSIONS
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_create_wp_uploads_directory_is_idempotent() {
        let temp_dir = TempDir::new().unwrap();
        let site_path = temp_dir.path().to_str().unwrap();
        let uploads = temp_dir.path().join(WP_UPLOADS_RELATIVE_PATH);

        // A pre-existing directory with the wrong mode must be corrected, not
        // treated as a failure - `update --wp` can meet leftovers.
        fs::create_dir_all(&uploads).unwrap();
        set_path_permissions(&uploads, 0o700).unwrap();

        assert!(create_wp_uploads_directory(site_path).is_ok());
        assert_eq!(
            fs::metadata(&uploads).unwrap().permissions().mode() & 0o777,
            WP_UPLOADS_PERMISSIONS
        );
    }

    #[test]
    fn test_create_wp_uploads_directory_trailing_slash() {
        let temp_dir = TempDir::new().unwrap();
        let site_path = format!("{}/", temp_dir.path().to_str().unwrap());

        create_wp_uploads_directory(&site_path).unwrap();

        assert!(temp_dir.path().join(WP_UPLOADS_RELATIVE_PATH).is_dir());
    }

    #[test]
    fn test_create_wp_uploads_directory_on_missing_site() {
        let temp_dir = TempDir::new().unwrap();
        let missing = temp_dir.path().join("no-such-site");
        // Nested creation succeeds; the guard against spawning into a missing
        // site lives in the command layer, so this only documents the behaviour.
        assert!(create_wp_uploads_directory(missing.to_str().unwrap()).is_ok());
        assert!(missing.join(WP_UPLOADS_RELATIVE_PATH).is_dir());
    }

    /// `wp-content` or `uploads` planted as a link: refused by the preflight
    /// and by the creation, and the directory behind it keeps its mode.
    #[test]
    fn test_wp_uploads_directory_never_follows_a_symlink() {
        for relative in ["wp-content", WP_UPLOADS_RELATIVE_PATH] {
            let temp_dir = TempDir::new().unwrap();
            let site = temp_dir.path().join("site");
            let outside = temp_dir.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            set_path_permissions(&outside, 0o755).unwrap();
            let link = site.join(relative);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&outside, &link).unwrap();

            let site = site.to_str().unwrap();
            for result in [
                check_wp_uploads_path(site),
                create_wp_uploads_directory(site),
            ] {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    format!(
                        "Failed to create directory: '{}' is a symbolic link; refusing to follow it",
                        link.display()
                    )
                );
            }
            let mode = fs::metadata(&outside).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
            assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        }
    }

    #[test]
    fn test_check_wp_uploads_path_accepts_missing_and_real_directories() {
        let temp_dir = TempDir::new().unwrap();
        let site = temp_dir.path().to_str().unwrap();
        check_wp_uploads_path(site).unwrap();
        assert!(!temp_dir.path().join("wp-content").exists());
        fs::create_dir(temp_dir.path().join("wp-content")).unwrap();
        check_wp_uploads_path(site).unwrap();
        create_wp_uploads_directory(site).unwrap();
        check_wp_uploads_path(site).unwrap();
        fs::remove_dir(temp_dir.path().join(WP_UPLOADS_RELATIVE_PATH)).unwrap();
        fs::write(temp_dir.path().join(WP_UPLOADS_RELATIVE_PATH), "").unwrap();
        check_wp_uploads_path(site).unwrap_err();
    }

    /// A planted `wp-config-sample.php` must not get a root-only file copied
    /// into the world-readable `wp-config.php`, nor block e2sp on a FIFO.
    #[test]
    fn test_create_wp_config_file_refuses_a_planted_sample() {
        let temp_dir = TempDir::new().unwrap();
        let private = temp_dir.path().join("private");
        fs::write(&private, "private").unwrap();
        for (kind, why) in [
            ("symlink", "is a symbolic link"),
            ("hard link", "has more than one hard link"),
            ("fifo", "is not a regular file"),
        ] {
            let site = temp_dir.path().join(kind);
            fs::create_dir(&site).unwrap();
            let sample = site.join("wp-config-sample.php");
            match kind {
                "symlink" => std::os::unix::fs::symlink(&private, &sample).unwrap(),
                "hard link" => fs::hard_link(&private, &sample).unwrap(),
                _ => nix::unistd::mkfifo(&sample, nix::sys::stat::Mode::S_IRWXU).unwrap(),
            }
            let site_path = site.to_str().unwrap();
            let error = create_wp_config_file(
                site_path,
                "db",
                "user",
                "pw",
                "localhost",
                "utf8",
                Access::Open,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("Cannot read wp-config-sample.php") && error.contains(why),
                "{kind}: {error}"
            );
            assert!(!site.join("wp-config.php").exists(), "{kind}");
        }
    }

    #[test]
    fn test_open_new_file_needs_a_directory_and_a_name() {
        for path in ["/", ""] {
            let error = open_new_file(Path::new(path)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path:?}");
        }
    }

    #[test]
    fn test_create_site_file_never_replaces_a_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("index.html");
        let path = path.to_str().unwrap();
        create_site_file(path, "page").unwrap();
        create_site_file(path, "other").unwrap_err();
        assert_eq!(fs::read_to_string(path).unwrap(), "page");
    }

    #[test]
    fn test_check_way_to_site_needs_only_the_directory_above() {
        let temp_dir = TempDir::new().unwrap();
        let site = temp_dir.path().join("a.test");
        check_way_to_site(site.to_str().unwrap()).unwrap();
        // The temp directory is below `/tmp`, where others can make links.
        let link = temp_dir.path().join("link");
        std::os::unix::fs::symlink(temp_dir.path(), &link).unwrap();
        let behind = link.join("a.test");
        let error = check_way_to_site(behind.to_str().unwrap()).unwrap_err();
        assert!(error.to_string().contains("is a symbolic link"), "{error}");
    }

    #[test]
    fn test_not_handed_over_message_names_a_few_paths_cleaned() {
        let kept: Vec<PathBuf> = (1..=7).map(|n| format!("/s/{n}\nx").into()).collect();
        let text = not_handed_over_message(&kept[..1]);
        assert!(text.contains("\n    /s/1 x\n  If the site"), "{text}");
        let text = not_handed_over_message(&kept);
        assert!(text.contains("/s/5 x\n    and 2 more\n"), "{text}");
        assert!(!text.contains("/s/6") && !text.contains("chown"), "{text}");
    }

    // ===== Web Server Ownership Tests =====

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_recursive_visits_whole_tree() {
        let temp_dir = TempDir::new().unwrap();
        let nested = temp_dir.path().join("wp-content/plugins");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("plugin.php"), "<?php").unwrap();
        fs::write(temp_dir.path().join("index.php"), "<?php").unwrap();

        // `None`/`None` chowns nothing, so this needs no privileges, but every
        // entry is still visited: an unreadable or missing one would error out.
        // This is what guarantees an extracted WordPress tree is fully covered.
        assert!(
            set_path_owner_recursive(None, None, temp_dir.path().to_str().unwrap()).is_ok(),
            "traversal must reach every entry under the site root"
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_recursive_missing_root() {
        let temp_dir = TempDir::new().unwrap();
        let missing = temp_dir.path().join("no-such-site");

        // The root itself is part of the traversal, so a missing one is an error
        // rather than a silent success over zero entries.
        let result = set_path_owner_recursive(None, None, missing.to_str().unwrap());

        assert!(matches!(
            result,
            Err(FileCreationError::PermissionSetFailed(_))
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_recursive_unknown_user() {
        let temp_dir = TempDir::new().unwrap();
        fs::write(temp_dir.path().join("file.txt"), "test").unwrap();

        // The account is resolved once, before anything is touched, so an
        // unknown name fails without leaving the tree half-chowned.
        let result = set_path_owner_recursive(
            Some("nonexistent_user_12345"),
            Some("nonexistent_group_12345"),
            temp_dir.path().to_str().unwrap(),
        );

        assert!(matches!(
            result,
            Err(FileCreationError::PermissionSetFailed(_))
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_set_path_owner_recursive_skips_symlinks() {
        use std::os::unix::fs::symlink;

        let temp_dir = TempDir::new().unwrap();
        let outside = temp_dir.path().join("developer-checkout");
        let site = temp_dir.path().join("site");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("plugin.php"), "<?php").unwrap();
        fs::create_dir_all(site.join("wp-content/plugins")).unwrap();
        symlink(&outside, site.join("wp-content/plugins/my-plugin")).unwrap();

        // A dangling link is the cheap proof that entries are not dereferenced:
        // `chown` resolves the path, so following this one would fail with
        // ENOENT. Skipping it succeeds - and by the same token a live link, like
        // the plugin above, no longer hands a developer's checkout to the web
        // server. (Asserting on the resulting uid would require root.)
        symlink(
            temp_dir.path().join("gone"),
            site.join("wp-content/plugins/dangling"),
        )
        .unwrap();

        assert!(
            set_path_owner(
                None,
                None,
                site.join("wp-content/plugins/dangling").to_str().unwrap()
            )
            .is_err(),
            "chown must resolve symlinks - otherwise this test proves nothing"
        );
        assert!(
            set_path_owner_recursive(None, None, site.to_str().unwrap()).is_ok(),
            "symlinked entries must be skipped, not dereferenced"
        );
    }

    // ===== WordPress download (no network: file:// URLs, local curl/tar) =====

    /// Fast limits so failing test downloads never wait on retries.
    const TEST_LIMITS: DownloadLimits = DownloadLimits {
        connect_timeout_secs: 5,
        stall_bytes_per_sec: 1,
        stall_secs: 5,
        max_time_secs: 10,
        retries: 0,
        retry_delay_secs: 0,
        retry_window_secs: 0,
        max_redirects: 0,
        protocols: "=file",
    };

    /// Mirrors the CI retry pattern `WP_DOWNLOAD_NET_ERROR` in
    /// `.github/workflows/e2e.yml` (no regex crate): would CI retry `msg`?
    fn ci_would_retry(msg: &str) -> bool {
        const PREFIX: &str = "Command failed with status exit status: ";
        const CODES: [&str; 9] = ["6", "7", "18", "22", "28", "35", "52", "56", "92"];
        msg.match_indices(PREFIX).any(|(i, _)| {
            let rest = &msg[i + PREFIX.len()..];
            rest.split_once(':')
                .is_some_and(|(code, _)| CODES.contains(&code))
        })
    }

    /// A temp parent plus a site root, for one download test.
    struct DownloadFixture {
        /// Holds the source tarball (and anything else a test needs).
        src: TempDir,
        /// Stands in for the system temp dir (parent of the private dir).
        tmp: TempDir,
        /// The site root to extract into.
        site: TempDir,
    }

    impl DownloadFixture {
        /// Empty source, temp parent and site root.
        fn new() -> Self {
            Self {
                src: TempDir::new().unwrap(),
                tmp: TempDir::new().unwrap(),
                site: TempDir::new().unwrap(),
            }
        }

        /// Runs [`download_and_extract`] into `site_root` with [`TEST_TOOLS`].
        fn run(&self, site_root: &Path, url: &str) -> Result<(), FileCreationError> {
            self.run_with(site_root, url, TEST_TOOLS)
        }

        /// Runs [`download_and_extract`] into `site_root` with `tools`.
        fn run_with(
            &self,
            site_root: &Path,
            url: &str,
            tools: DownloadTools,
        ) -> Result<(), FileCreationError> {
            download_and_extract(site_root, url, &TEST_LIMITS, self.tmp.path(), tools, || {
                Ok(())
            })
        }

        /// Asserts the private download directory is gone.
        fn assert_temp_clean(&self) {
            assert!(
                fs::read_dir(self.tmp.path()).unwrap().next().is_none(),
                "private download dir left behind"
            );
        }
    }

    /// The real curl and tar, without the `runuser` prefix (tests are not root).
    const TEST_TOOLS: DownloadTools = DownloadTools {
        curl: "curl",
        tar_prefix: &[],
        tar: "tar",
        leave_out: None,
        extract_timeout: WORDPRESS_EXTRACT_TIMEOUT,
    };

    /// Limit for direct [`run_tool`] calls that must complete.
    const TOOL_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Returns a `file://` URL for `path`.
    fn file_url(path: &Path) -> String {
        format!("file://{}", path.display())
    }

    /// Builds `<dir>/src.tar.gz` holding `wordpress/index.php`, like wordpress.org's.
    fn fake_wordpress_tarball(dir: &Path) -> std::path::PathBuf {
        fs::create_dir_all(dir.join("wordpress/wp-admin")).unwrap();
        fs::write(dir.join("wordpress/index.php"), "<?php\n").unwrap();
        // wordpress.org's modes, independent of the test runner's umask.
        set_path_permissions(&dir.join("wordpress/index.php"), 0o644).unwrap();
        set_path_permissions(&dir.join("wordpress/wp-admin"), 0o755).unwrap();
        let tarball = dir.join("src.tar.gz");
        let status = process::Command::new("tar")
            .arg("-czf")
            .arg(&tarball)
            .arg("-C")
            .arg(dir)
            .arg("wordpress")
            .status()
            .unwrap();
        assert!(status.success());
        tarball
    }

    #[test]
    fn curl_download_args_bound_time_and_retries() {
        let args = curl_download_args(
            "https://example.org/a.tar.gz",
            Path::new("/tmp/d/wordpress.tar.gz"),
            &WORDPRESS_DOWNLOAD_LIMITS,
        );
        let expected: Vec<OsString> = [
            "--fail",
            "--silent",
            "--show-error",
            "--retry-all-errors",
            "--globoff",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "30",
            "--speed-limit",
            "1024",
            "--speed-time",
            "60",
            "--max-time",
            "300",
            "--retry",
            "3",
            "--retry-delay",
            "5",
            "--retry-max-time",
            "300",
            "--max-redirs",
            "5",
            "--output",
            "/tmp/d/wordpress.tar.gz",
            "https://example.org/a.tar.gz",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(args, expected);
    }

    #[test]
    fn wordpress_download_ends_before_the_ci_step_timeout() {
        let l = WORDPRESS_DOWNLOAD_LIMITS;
        // Last retry starts within the window and runs at most max_time.
        let worst = l.retry_window_secs + l.retry_delay_secs + l.max_time_secs;
        assert!(worst < 15 * 60, "worst case {worst} s >= e2e step timeout");
    }

    #[test]
    fn curl_download_args_keep_a_hostile_path_as_one_argument() {
        let dest = Path::new("/srv/a b;rm -rf x/wordpress.tar.gz");
        let args = curl_download_args("u", dest, &TEST_LIMITS);
        assert!(args.contains(&OsString::from(dest)));
    }

    #[test]
    fn tar_extract_argv_runs_tar_as_the_web_user_from_stdin() {
        let argv = tar_extract_argv(SYSTEM_TOOLS, Path::new("/var/www/html/a b"));
        let expected: Vec<OsString> = [
            "/usr/sbin/runuser",
            "-u",
            "www-data",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "tar",
            "-xzf",
            "-",
            "-C",
            "/var/www/html/a b",
            "--strip-components=1",
            "--no-same-owner",
            "--same-permissions",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(argv, expected);
    }

    #[test]
    fn tar_extract_argv_without_prefix_starts_with_tar() {
        let argv = tar_extract_argv(TEST_TOOLS, Path::new("/s"));
        assert_eq!(argv[0], OsString::from("tar"));
        assert_eq!(argv.len(), 8);
    }

    #[test]
    fn temp_parent_is_safe_truth_table() {
        assert!(temp_parent_is_safe(0, 0o41777, 0), "sticky /tmp");
        assert!(temp_parent_is_safe(0, 0o40755, 0), "not world-writable");
        assert!(temp_parent_is_safe(0, 0o40700, 0));
        assert!(
            !temp_parent_is_safe(0, 0o40777, 0),
            "world-writable, no sticky"
        );
        assert!(!temp_parent_is_safe(0, 0o40757, 0));
        assert!(!temp_parent_is_safe(1000, 0o41777, 0), "not root-owned");
    }

    #[test]
    fn check_temp_parent_accepts_own_private_and_sticky_dirs() {
        let me = nix::unistd::geteuid().as_raw();
        let dir = TempDir::new().unwrap();
        assert!(check_temp_parent(dir.path(), me).is_ok());
        set_path_permissions(dir.path(), 0o1777).unwrap();
        assert!(check_temp_parent(dir.path(), me).is_ok());
    }

    #[test]
    fn check_temp_parent_refuses_unsafe_parents() {
        let me = nix::unistd::geteuid().as_raw();
        let dir = TempDir::new().unwrap();
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        set_path_permissions(&open, 0o777).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "").unwrap();

        for (path, owner) in [
            (open.as_path(), me),
            (link.as_path(), me),
            (file.as_path(), me),
            (dir.path().join("absent").as_path(), me),
            (dir.path(), me.wrapping_add(1)),
        ] {
            let err = check_temp_parent(path, owner);
            assert!(
                matches!(err, Err(FileCreationError::InsufficientPermissions(_))),
                "{} must be refused",
                path.display()
            );
        }
    }

    #[test]
    fn https_only_policy_refuses_other_protocols_before_any_file_is_written() {
        // The production protocol policy, on a local file:// source that the
        // test limits would accept: curl must refuse it (exit 1), so a
        // mirror can never make root's curl read a file or use plain http.
        let f = DownloadFixture::new();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));
        let limits = DownloadLimits {
            protocols: WORDPRESS_DOWNLOAD_LIMITS.protocols,
            ..TEST_LIMITS
        };
        let err = download_and_extract(
            f.site.path(),
            &url,
            &limits,
            f.tmp.path(),
            TEST_TOOLS,
            || Ok(()),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("Command failed with status exit status: 1: curl: (1)"),
            "{err}"
        );
        assert!(!ci_would_retry(&err), "{err}");
        assert!(fs::read_dir(f.site.path()).unwrap().next().is_none());
        f.assert_temp_clean();
        assert_eq!(WORDPRESS_DOWNLOAD_LIMITS.protocols, "=https");
    }

    #[test]
    fn curl_download_args_keep_the_url_last_and_literal() {
        let url = DownloadUrl::parse("https://m.example/wp-{a,b}[1-2].tar.gz").unwrap();
        let args = curl_download_args(url.as_str(), Path::new("/d/w.tar.gz"), &TEST_LIMITS);
        assert_eq!(args.last(), Some(&OsString::from(url.as_str())));
        assert!(args.contains(&OsString::from("--globoff")));
        let proto = args.iter().position(|a| a == "--proto").unwrap();
        let redir = args.iter().position(|a| a == "--proto-redir").unwrap();
        assert_eq!(args[proto + 1], "=file");
        assert_eq!(args[redir + 1], "=file");
    }

    #[test]
    fn relative_site_root_is_refused_before_downloading() {
        let f = DownloadFixture::new();
        let err = f.run(Path::new("relative/root"), "file:///x");
        assert!(matches!(err, Err(FileCreationError::InvalidPath(_))));
        f.assert_temp_clean();
    }

    #[test]
    fn download_dir_name_is_prefixed_and_fixed_width() {
        assert_eq!(
            download_dir_name(42, 0xab),
            "e2sp-wp-download-42-00000000000000ab"
        );
        assert_ne!(download_dir_name(1, 1), download_dir_name(1, 2));
    }

    #[test]
    fn private_dir_is_0700_and_removed_on_drop() {
        let parent = TempDir::new().unwrap();
        let dir = PrivateDir::create(parent.path(), "d").unwrap();
        let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn private_dir_refuses_an_existing_name_or_planted_symlink() {
        let parent = TempDir::new().unwrap();
        let target = parent.path().join("target");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, parent.path().join("link")).unwrap();

        for name in ["target", "link"] {
            let err = PrivateDir::create(parent.path(), name).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{name}");
        }
        // Refusing must not touch what was there.
        assert!(target.is_dir());
        assert!(parent.path().join("link").is_symlink());
    }

    #[test]
    fn private_dir_remove_reports_and_consumes() {
        let parent = TempDir::new().unwrap();
        let dir = PrivateDir::create(parent.path(), "d").unwrap();
        fs::write(dir.path().join("f"), "x").unwrap();
        let path = dir.path().to_path_buf();
        dir.remove().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn run_tool_reports_spawn_failure() {
        let err = run_tool(&["e2sp-no-such-program-xyz".into()], None, TOOL_LIMIT).unwrap_err();
        assert!(matches!(err, ToolError::Spawn(_)), "{err:?}");
        let err = run_tool(&[], None, TOOL_LIMIT).unwrap_err();
        assert!(matches!(err, ToolError::Spawn(_)), "{err:?}");
    }

    #[test]
    fn run_tool_feeds_stdin_and_runs_from_root() {
        let dir = TempDir::new().unwrap();
        let input = dir.path().join("in");
        fs::write(&input, "hello").unwrap();
        let argv: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            r#"[ "$(cat)" = hello ] && [ "$(pwd)" = / ]"#.into(),
        ];
        assert!(run_tool(&argv, Some(fs::File::open(&input).unwrap()), TOOL_LIMIT).is_ok());
        // Without stdin it reads /dev/null (empty), never a TTY.
        let argv: Vec<OsString> = vec!["sh".into(), "-c".into(), r#"[ -z "$(cat)" ]"#.into()];
        assert!(run_tool(&argv, None, TOOL_LIMIT).is_ok());
    }

    #[test]
    fn run_tool_reports_exit_status_and_trimmed_stderr() {
        let args: Vec<OsString> = vec!["sh".into(), "-c".into(), "echo boom >&2; exit 3".into()];
        match run_tool(&args, None, TOOL_LIMIT).unwrap_err() {
            ToolError::Exit { status, stderr } => {
                assert_eq!(status.code(), Some(3));
                assert_eq!(stderr, "boom");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn run_tool_succeeds_on_zero_exit() {
        assert!(run_tool(&["true".into()], None, TOOL_LIMIT).is_ok());
    }

    #[test]
    fn run_tool_times_out_and_keeps_stderr() {
        let limit = std::time::Duration::from_secs(1);
        let args: Vec<OsString> = vec!["sh".into(), "-c".into(), "echo slow >&2; sleep 30".into()];
        let started = std::time::Instant::now();
        match run_tool(&args, None, limit).unwrap_err() {
            ToolError::TimedOut { after, stderr } => {
                assert_eq!(after, limit);
                assert_eq!(stderr, "slow\n");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn tool_error_from_proc_error() {
        let after = std::time::Duration::from_secs(2);
        let timed_out = ProcError::TimedOut {
            label: "tar".into(),
            after,
            stdout: "ignored".into(),
            stderr: "e".into(),
        };
        assert!(matches!(
            ToolError::from(timed_out),
            ToolError::TimedOut { after: a, stderr } if a == after && stderr == "e"
        ));
        assert!(matches!(
            ToolError::from(ProcError::NotFound("tar".into())),
            ToolError::Spawn(m) if m == "cannot start tar: not found"
        ));
        assert!(matches!(
            ToolError::from(ProcError::Spawn("boom".into())),
            ToolError::Spawn(m) if m == "boom"
        ));
    }

    #[test]
    fn timed_out_tools_are_reported_and_never_retried_by_ci() {
        let timed_out = || ToolError::TimedOut {
            after: std::time::Duration::from_secs(665),
            stderr: "curl: (28) x\n".into(),
        };
        let download = download_error(timed_out()).to_string();
        assert!(
            download.contains(
                "Downloading WordPress (curl) timed out after 665 s and was killed: curl: (28) x"
            ),
            "{download}"
        );
        assert!(!ci_would_retry(&download), "{download}");
        let extract = extract_error(timed_out(), true).to_string();
        assert!(
            extract
                .contains("Extracting the WordPress archive timed out after 665 s and was killed"),
            "{extract}"
        );
        assert!(!ci_would_retry(&extract), "{extract}");
    }

    #[test]
    fn download_backstop_outlasts_every_curl_limit() {
        // Production: 300 s window + 5 s delay + 300 s attempt + 60 s.
        assert_eq!(
            WORDPRESS_DOWNLOAD_LIMITS.backstop(),
            std::time::Duration::from_secs(665)
        );
        assert_eq!(TEST_LIMITS.backstop(), std::time::Duration::from_secs(70));
        let max = DownloadLimits {
            max_time_secs: u32::MAX,
            retries: u32::MAX,
            retry_delay_secs: u32::MAX,
            retry_window_secs: u32::MAX,
            ..TEST_LIMITS
        };
        // Saturates instead of overflowing with every limit at u32::MAX.
        assert!(max.backstop() > std::time::Duration::from_secs(u64::from(u32::MAX)));
    }

    #[test]
    fn hung_extraction_is_killed_and_cleaned_up() {
        let f = DownloadFixture::new();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));
        let tools = DownloadTools {
            // A "tar" that never finishes.
            tar_prefix: &["sh", "-c", "sleep 30"],
            extract_timeout: std::time::Duration::from_secs(1),
            ..TEST_TOOLS
        };
        let started = std::time::Instant::now();
        let msg = f
            .run_with(f.site.path(), &url, tools)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("Extracting the WordPress archive timed out after 1 s and was killed"),
            "{msg}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        f.assert_temp_clean();
    }

    #[test]
    fn with_cleanup_prefers_the_install_error_then_reports_cleanup() {
        let dir = Path::new("/tmp/e2sp-wp-download-x");
        let install_err = || Err(FileCreationError::FileWriteFailed("install".into()));
        let cleanup_err = || Err(io::Error::other("busy"));

        let msg = with_cleanup(install_err(), cleanup_err(), dir)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("install"), "{msg}");

        // (a) successful extraction but the archive's directory cannot be removed.
        let msg = with_cleanup(Ok(()), cleanup_err(), dir)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("Failed to remove /tmp/e2sp-wp-download-x: busy"),
            "{msg}"
        );

        assert!(with_cleanup(Ok(()), Ok(()), dir).is_ok());
    }

    #[test]
    fn with_cleanup_names_a_directory_that_stays() {
        let dir = Path::new("/tmp/e2sp-wp-download-x");
        let failed = || Err(FileCreationError::FileWriteFailed("install".into()));
        for installed in [Ok(()), failed()] {
            let left = with_cleanup(installed, Err(io::Error::other("busy")), dir);
            assert!(
                matches!(&left, Err(FileCreationError::DownloadLeft { path, .. })
                    if path == "/tmp/e2sp-wp-download-x"),
                "{left:?}"
            );
        }
        let removed = with_cleanup(failed(), Ok(()), dir);
        assert!(matches!(
            removed,
            Err(FileCreationError::FileWriteFailed(_))
        ));
    }

    #[test]
    fn download_and_extract_installs_and_leaves_nothing_behind() {
        let f = DownloadFixture::new();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));

        f.run(f.site.path(), &url).unwrap();

        assert_eq!(
            fs::read_to_string(f.site.path().join("index.php")).unwrap(),
            "<?php\n"
        );
        assert!(
            !f.site.path().join("wordpress").exists(),
            "top dir stripped"
        );
        assert!(!f.site.path().join(WORDPRESS_ARCHIVE_NAME).exists());
        f.assert_temp_clean();
    }

    #[test]
    fn download_never_writes_through_a_symlink_planted_in_the_site_root() {
        let f = DownloadFixture::new();
        let victim = f.src.path().join("victim");
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, f.site.path().join(WORDPRESS_ARCHIVE_NAME)).unwrap();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));

        f.run(f.site.path(), &url).unwrap();

        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert!(f.site.path().join(WORDPRESS_ARCHIVE_NAME).is_symlink());
        f.assert_temp_clean();
    }

    #[test]
    fn download_failure_keeps_the_ci_retry_text_and_cleans_up() {
        let f = DownloadFixture::new();
        let url = file_url(&f.src.path().join("missing.tar.gz"));

        let msg = f.run(f.site.path(), &url).unwrap_err().to_string();

        // curl 37 = FILE_COULDNT_READ_FILE; the prefix is what CI's retry matches.
        assert!(
            msg.starts_with(
                "Failed to write file: Command failed with status exit status: 37: curl: (37)"
            ),
            "{msg}"
        );
        assert!(!ci_would_retry(&msg), "37 is not a network error");
        assert!(fs::read_dir(f.site.path()).unwrap().next().is_none());
        f.assert_temp_clean();
    }

    #[test]
    fn ci_would_retry_matches_only_listed_curl_codes() {
        assert!(ci_would_retry(
            "x Command failed with status exit status: 56: curl: (56)"
        ));
        assert!(ci_would_retry(
            "Command failed with status exit status: 22: curl: (22)"
        ));
        assert!(!ci_would_retry(
            "Command failed with status exit status: 23: curl: (23)"
        ));
        assert!(!ci_would_retry(
            "Command failed with status exit status: 560:"
        ));
        assert!(!ci_would_retry(
            "Extracting the WordPress archive failed with status exit status: 2:"
        ));
    }

    #[test]
    fn extract_failure_is_reported_distinctly_and_cleans_up() {
        let f = DownloadFixture::new();
        let bogus = f.src.path().join("bogus.tar.gz");
        fs::write(&bogus, "<html>not an archive</html>").unwrap();

        let msg = f
            .run(f.site.path(), &file_url(&bogus))
            .unwrap_err()
            .to_string();

        assert!(
            msg.contains("Extracting the WordPress archive failed with status"),
            "{msg}"
        );
        assert!(!ci_would_retry(&msg), "{msg}");
        f.assert_temp_clean();
    }

    /// Only another download helps against a damaged archive, and only then the
    /// failure counts as one of the download.
    #[test]
    fn a_damaged_archive_is_a_failed_download_but_an_unusable_site_directory_is_not() {
        let f = DownloadFixture::new();
        let tarball = fake_wordpress_tarball(f.src.path());
        let url = file_url(&tarball);
        let is_download_failure = |site: &Path| {
            let error = f.run(site, &url).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Extracting the WordPress archive failed")
            );
            f.assert_temp_clean();
            error.is_download_failure()
        };
        let absent = f.site.path().join("absent");
        assert!(!is_download_failure(&absent), "intact");
        // A file of the archive cannot be written: a directory has its name.
        let taken = f.site.path().join("index.php/x");
        fs::create_dir_all(taken).unwrap();
        assert!(!is_download_failure(f.site.path()), "intact");

        let whole = fs::read(&tarball).unwrap();
        let cut = &whole[..whole.len() - 9];
        for damaged in [cut, b"<html>not an archive</html>", b""] {
            fs::write(&tarball, damaged).unwrap();
            assert!(is_download_failure(&absent), "{} bytes", damaged.len());
        }
    }

    /// A full `/tmp` is not worth a retry, whatever else curl reports may be.
    #[test]
    fn only_curls_write_error_is_no_failed_download() {
        use std::os::unix::process::ExitStatusExt;
        let error = |raw| {
            download_error(ToolError::Exit {
                status: process::ExitStatus::from_raw(raw),
                stderr: "curl: x".into(),
            })
        };
        assert!(!error(23 << 8).is_download_failure());
        assert!(error(23 << 8).to_string().contains("exit status: 23:"));
        // The last one is a signal with that number.
        for raw in [6 << 8, 18 << 8, 22 << 8, 26 << 8, 27 << 8, 28 << 8, 23] {
            assert!(error(raw).is_download_failure(), "{raw}");
        }
        assert!(download_error(ToolError::Spawn("none".into())).is_download_failure());
    }

    #[test]
    fn an_intact_archive_that_hangs_is_no_failed_download() {
        let f = DownloadFixture::new();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));
        let tools = |script| DownloadTools {
            tar_prefix: script,
            extract_timeout: std::time::Duration::from_secs(1),
            ..TEST_TOOLS
        };
        // `$1` is the first option of tar: this one hangs only while it writes.
        let writes = tools(&["sh", "-c", "[ $1 = -tzf ] || sleep 30; exec \"$0\" \"$@\""]);
        let error = f.run_with(f.site.path(), &url, writes).unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
        assert!(!error.is_download_failure());
        // Nobody can tell what is wrong.
        let always = tools(&["sh", "-c", "sleep 30"]);
        let error = f.run_with(f.site.path(), &url, always).unwrap_err();
        assert!(error.is_download_failure());
    }

    #[test]
    fn only_the_download_itself_counts_as_one_whatever_was_left() {
        let download = || FileCreationError::DownloadFailed("x".into());
        let write = || FileCreationError::FileWriteFailed("x".into());
        assert_eq!(download().to_string(), write().to_string());
        for (cause, expected) in [(download as fn() -> _, true), (write, false)] {
            assert_eq!(cause().is_download_failure(), expected);
            let left = FileCreationError::DownloadLeft {
                cause: Box::new(cause()),
                path: "/tmp/x".into(),
            };
            assert_eq!(left.is_download_failure(), expected);
            let leftover = FileCreationError::Leftover {
                cause: Box::new(cause()),
                path: "/tmp/x".into(),
                reason: "busy".into(),
            };
            assert_eq!(leftover.is_download_failure(), expected);
        }
        let f = DownloadFixture::new();
        let error = f.run(f.site.path(), "file:///nonexistent").unwrap_err();
        assert!(error.is_download_failure(), "{error}");
        let nowhere = f.tmp.path().join("absent");
        let url = "file:///nonexistent";
        let error = download_and_extract(
            f.site.path(),
            url,
            &TEST_LIMITS,
            &nowhere,
            TEST_TOOLS,
            || Ok(()),
        );
        assert!(!error.unwrap_err().is_download_failure());
    }

    #[test]
    fn unopenable_archive_is_reported_as_such_and_cleans_up() {
        // curl replaced by `true`: "succeeds" without writing the archive.
        let f = DownloadFixture::new();
        let tools = DownloadTools {
            curl: "true",
            ..TEST_TOOLS
        };

        let msg = f
            .run_with(f.site.path(), "file:///unused", tools)
            .unwrap_err()
            .to_string();

        assert!(msg.contains("Cannot open downloaded archive"), "{msg}");
        assert!(
            !msg.contains("Failed to execute tar") && !msg.contains("Extracting the WordPress"),
            "not a tar failure: {msg}"
        );
        f.assert_temp_clean();
    }

    #[test]
    fn extraction_keeps_archive_modes_under_any_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = DownloadFixture::new();
        let tarball = fake_wordpress_tarball(f.src.path());
        let url = file_url(&tarball);
        let tools = DownloadTools {
            // Simulates root's restrictive umask for the extracting tar.
            tar_prefix: &["sh", "-c", "umask 077 && exec \"$0\" \"$@\""],
            ..TEST_TOOLS
        };

        f.run_with(f.site.path(), &url, tools).unwrap();

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&f.site.path().join("index.php")), 0o644);
        assert_eq!(mode(&f.site.path().join("wp-admin")), 0o755);
    }

    #[test]
    fn tar_that_cannot_start_still_cleans_up() {
        // (b) tar missing: ToolError::Spawn, reported, private dir removed.
        let f = DownloadFixture::new();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));
        let tools = DownloadTools {
            tar: "e2sp-no-such-tar-xyz",
            ..TEST_TOOLS
        };

        let msg = f
            .run_with(f.site.path(), &url, tools)
            .unwrap_err()
            .to_string();

        assert!(msg.contains("Failed to execute tar"), "{msg}");
        f.assert_temp_clean();
    }

    #[test]
    fn missing_site_root_fails_in_tar_and_is_not_retried_by_ci() {
        // (c) The archive no longer lives in the site root, so curl succeeds
        // and tar reports the missing `-C` directory; CI must not retry it.
        let f = DownloadFixture::new();
        let url = file_url(&fake_wordpress_tarball(f.src.path()));

        let msg = f
            .run(&f.site.path().join("absent"), &url)
            .unwrap_err()
            .to_string();

        assert!(
            msg.contains("Extracting the WordPress archive failed with status"),
            "{msg}"
        );
        assert!(!ci_would_retry(&msg), "{msg}");
        f.assert_temp_clean();
    }

    #[test]
    fn unusable_temp_parent_fails_before_downloading() {
        let f = DownloadFixture::new();
        let missing_parent = f.tmp.path().join("absent");

        let err = download_and_extract(
            f.site.path(),
            "file:///nonexistent",
            &TEST_LIMITS,
            &missing_parent,
            TEST_TOOLS,
            || Ok(()),
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("Failed to create a private download directory"),
            "{err}"
        );
    }

    #[test]
    #[ignore] // Requires root, runuser, the www-data user and network (wordpress.org)
    fn test_put_wordpress_in_site_directory() {
        let _root = crate::test_support::root_test_lock();
        use std::os::unix::fs::MetadataExt;
        let temp_dir = TempDir::new().unwrap();
        // www-data must reach and write the site root, as with a real 0777 root.
        set_path_permissions(temp_dir.path(), 0o755).unwrap();
        let site_path = temp_dir.path().join("wordpress_test");
        fs::create_dir(&site_path).unwrap();
        set_path_permissions(&site_path, 0o777).unwrap();

        put_wordpress_in_site_directory(
            site_path.to_str().unwrap(),
            &DownloadUrl::default(),
            Access::Open,
        )
        .unwrap();

        assert!(site_path.join("wp-config-sample.php").exists());
        assert!(site_path.join("wp-admin").is_dir());
        // Extracted by the web server user, not root.
        let web_uid = nix::unistd::User::from_name(WEB_SERVER_USER)
            .unwrap()
            .unwrap()
            .uid
            .as_raw();
        let index = fs::metadata(site_path.join("index.php")).unwrap();
        assert_eq!(index.uid(), web_uid);
        assert!(!site_path.join(WORDPRESS_ARCHIVE_NAME).exists());
    }

    /// The archive of a mirror may have a `wp-config.php`, even as a link: with
    /// `--setup` it must not replace the one that keeps the site closed.
    #[test]
    fn an_archive_cannot_bring_its_own_config() {
        let f = DownloadFixture::new();
        fake_wordpress_tarball(f.src.path());
        let packed = f.src.path().join("wordpress").join(WP_CONFIG_FILE);
        let config = f.site.path().join(WP_CONFIG_FILE);
        let closed = DownloadTools {
            leave_out: Some(WP_CONFIG_FILE),
            ..TEST_TOOLS
        };
        for as_link in [false, true] {
            if as_link {
                fs::remove_file(&packed).unwrap();
                std::os::unix::fs::symlink("/elsewhere", &packed).unwrap();
            } else {
                fs::write(&packed, "theirs").unwrap();
            }
            let archive = file_url(&fake_wordpress_tarball(f.src.path()));
            fs::write(&config, "ours").unwrap();
            f.run_with(f.site.path(), &archive, closed).unwrap();
            assert_eq!(fs::read_to_string(&config).unwrap(), "ours");
            assert!(f.site.path().join("index.php").exists());
            fs::remove_file(&config).unwrap();
            f.run_with(f.site.path(), &archive, closed).unwrap();
            assert!(fs::symlink_metadata(&config).is_err());
            // Without `--setup` it is unpacked, as ever.
            f.run(f.site.path(), &archive).unwrap();
            assert!(fs::symlink_metadata(&config).is_ok());
        }
    }

    /// The whole rollback, not only [`remove_new_site_directory`], keeps the config if
    /// it stops halfway. Which entry a directory lists first depends on the file system,
    /// so there are many names, made before the config and after it.
    #[test]
    fn a_rollback_that_stops_halfway_leaves_the_config() {
        if Uid::effective().is_root() {
            // Modes do not stop root.
            return;
        }
        for (number, config_first) in (0..32).map(|number| (number, number % 2 == 0)) {
            let tmp = TempDir::new().unwrap();
            let site = tmp.path().join("site");
            let (stuck, config) = (
                site.join(format!("stuck{number}")),
                site.join(WP_CONFIG_FILE),
            );
            fs::create_dir(&site).unwrap();
            if config_first {
                fs::write(&config, "").unwrap();
            }
            fs::create_dir_all(stuck.join("inner")).unwrap();
            fs::write(&config, "").unwrap();
            set_path_permissions(&stuck, 0o555).unwrap();

            let sites = tmp.path().to_str().unwrap().to_string();
            let nginx = nginx::config::NginxConfig::new("site".into(), sites.clone(), sites, false);
            let steps = [
                SpawnSteps::CreateSiteDirectory,
                SpawnSteps::CreateWPConfigFile,
            ];
            let rollback = revert_site_spawn("a.test", &steps, &nginx);
            assert_eq!(rollback.left, [Left::SiteDirectory]);
            assert!(config.exists(), "{number}");
            set_path_permissions(&stuck, 0o755).unwrap();
        }
    }

    /// A rollback that stops halfway leaves `wp-config.php`, so nobody can make his own.
    #[test]
    fn a_new_site_loses_its_config_last() {
        let tmp = TempDir::new().unwrap();
        let site = tmp.path().join("site");
        let stuck = site.join("stuck");
        fs::create_dir_all(stuck.join("inner")).unwrap();
        fs::write(site.join(WP_CONFIG_FILE), "").unwrap();
        let path = site.to_str().unwrap();
        if !Uid::effective().is_root() {
            // Modes do not stop root.
            set_path_permissions(&stuck, 0o555).unwrap();
            let error = remove_new_site_directory(path).unwrap_err().to_string();
            assert!(error.contains("/stuck/inner'"), "{error}");
            assert!(site.join(WP_CONFIG_FILE).exists());
            set_path_permissions(&stuck, 0o755).unwrap();
        }
        remove_new_site_directory(path).unwrap();
        assert!(!site.exists());
        // Nothing to do is no error, as before.
        remove_new_site_directory(path).unwrap();
    }
}
