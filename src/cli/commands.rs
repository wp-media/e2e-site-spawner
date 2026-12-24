//! Command module for the e2e-site-spawner CLI tool.
//!
//! This module contains the implementation of various commands
//! for managing sites on an Nginx server. Each command function
//! provides complete site lifecycle management, from creation to deletion.
//!
//! # Command Overview
//!
//! - **spawn**: Creates new sites with optional WordPress and SSL
//!   ([`crate::cli::spawn`]; its steps and shared checks are here)
//! - **delete**: Completely removes sites and all resources
//!   ([`crate::cli::delete`])
//! - **deactivate**, **activate**: Take a site offline and back
//!   ([`crate::cli::toggle`])
//! - **update**: Switches the PHP-FPM version, adds WordPress and/or SSL
//!   ([`crate::cli::update`])
//! - **list**: Lists every configured site and its features
//!
//! # Transaction Safety
//!
//! All site creation operations are tracked and can be fully rolled back
//! if any step fails, ensuring the system remains in a consistent state.
//!
//! # Error Handling
//!
//! Commands validate Nginx configuration before and after operations.
//! Errors are printed where they occur and returned; only `main` ends the
//! process.

use crate::cli::outcome::{
    CommandError, CommandOutput, DatabaseReport, ErrorCode, Outcome, Report, SiteReport, SiteState,
    Warning, WarningCode,
};
use crate::cli::spawn_checks::check_spawn_obstacles;
use crate::constants::{DB_HOST, DB_USER, NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::conf_scan::{NameConflict, case_variants, config_site_names, name_conflict};
use crate::nginx::config::validate_nginx_configuration;
use crate::nginx::dir_use::all_dir_users;
use crate::nginx::https_block::has_server_block;
use crate::nginx::managed::{ConfigFileState, ConfigRole, SiteConfigs, content_state};
use crate::nginx::{
    self, SiteConfigEntry, SiteConfigEntryKind, list_site_config_entries,
    read_regular_file_no_follow,
};
use crate::utils::acme_dir::EarlierRegistrations;
use crate::utils::db;
use crate::utils::php::{self, PhpVersion};
use crate::utils::sites::{self, FileCreationError};
use crate::utils::term::out;
use crate::utils::validators::validate_site_name;
use crate::utils::wp_config_scan::wp_configs_naming_db;
use crate::utils::wp_guard::has_wp_config;
use crate::utils::wp_setup::config_has_https;
use colored::*;
use std::fs;
use std::path::{Path, PathBuf};

/// Represents the various steps involved in spawning a new site.
///
/// Each variant corresponds to a specific action that can be taken
/// during site creation. These steps are tracked to enable proper
/// rollback in case of failure.
///
/// # Purpose
///
/// This enum serves as a transaction log for site creation operations,
/// allowing the system to:
/// - Track which operations have been completed
/// - Identify what needs to be rolled back on failure
/// - Group related operations for efficient cleanup
///
/// # Rollback Strategy
///
/// Steps are reverted in reverse order of completion, and grouped
/// operations (defined by constants like [`REMOVE_NGINX_CONFIG`])
/// are treated as atomic units during rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnSteps {
    /// When Nginx configuration file for HTTP was created.
    ///
    /// Tracks the creation of the initial HTTP configuration file
    /// at `/etc/nginx/conf.d/{site_name}.conf`
    CreateNginxConfig,

    /// When the site's root directory was created.
    ///
    /// Tracks the creation of the document root directory
    /// at `/var/www/html/{site_name}/`
    CreateSiteDirectory,

    /// When this spawn first made Nginx load the site, or may have.
    ///
    /// Recorded after the first reload, if it succeeded or was killed at its
    /// time limit ([`crate::nginx::ReloadError::TimedOut`]): from then on,
    /// removing the config file is not enough, the rollback must reload Nginx
    /// again.
    NginxReloaded,

    /// When the directory to store SSL certificates was created.
    ///
    /// Tracks the creation of the SSL certificate directory
    /// at `/etc/nginx/ssl/{site_name}/`
    CreateSSLDirectory,

    /// When acme.sh was about to be run for the site (recorded before
    /// `--issue`/`--install-cert`, which register the domain for renewal even
    /// when they fail).
    ///
    /// Only a registration this spawn created is removed on rollback (see
    /// [`crate::utils::ssl::rollback_acme_registration`]); one from before gets
    /// its webroot back.
    AcmeRegistration {
        /// The registrations from before this spawn, if any, with their webroots.
        before: EarlierRegistrations,
    },

    /// When SSL certificates were generated and installed.
    ///
    /// Tracks successful SSL certificate generation via acme.sh
    /// and installation to the SSL directory
    CreateSSL,

    /// When Nginx configuration was updated to include HTTPS settings.
    ///
    /// Tracks the addition of HTTPS server block to the existing
    /// Nginx configuration file
    CreateNginxConfigWithSSL,

    /// When the database for the site was created (stores database name).
    ///
    /// Tracks MySQL database creation. The String parameter holds
    /// the actual database name used (which may include a numeric
    /// suffix if the original name was taken)
    CreateDatabase(String),

    /// When the WordPress configuration file (wp-config.php) was created.
    ///
    /// Tracks the creation of wp-config.php with database credentials
    /// and security salts
    CreateWPConfigFile,
}

/// Group of steps related to Nginx configuration removal.
///
/// This constant defines which spawn steps should be considered
/// as a group when reverting Nginx configuration changes.
///
/// # Grouping Logic
///
/// Both HTTP and HTTPS configurations affect the same file, so they're
/// grouped together to prevent redundant file removal attempts during
/// rollback operations.
pub const REMOVE_NGINX_CONFIG: [SpawnSteps; 2] = [
    SpawnSteps::CreateNginxConfig,
    SpawnSteps::CreateNginxConfigWithSSL,
];

/// Group of steps related to site directory removal.
///
/// This constant defines which spawn steps should be considered
/// as a group when reverting site directory changes.
///
/// # Grouping Logic
///
/// The site directory contains all WordPress files including wp-config.php,
/// so removing the directory also removes the configuration file. These
/// are grouped to prevent attempting to remove already-deleted files.
pub const REMOVE_SITE_DIRECTORY: [SpawnSteps; 2] = [
    SpawnSteps::CreateSiteDirectory,
    SpawnSteps::CreateWPConfigFile,
];

/// Group of steps related to SSL directory removal.
///
/// This constant defines which spawn steps should be considered
/// as a group when reverting SSL-related changes.
///
/// # Grouping Logic
///
/// The SSL directory contains all certificates, so removing the directory
/// also removes the certificates. These are grouped to ensure complete
/// SSL cleanup with a single operation.
pub const REMOVE_SSL_DIRECTORY: [SpawnSteps; 2] =
    [SpawnSteps::CreateSSLDirectory, SpawnSteps::CreateSSL];

/// The line telling the user to remove what a failed creation left behind.
///
/// Only for paths no rollback removes afterwards: files inside the site
/// directory of a failed `spawn` go away with that directory.
///
/// # Arguments
///
/// * `error` - The creation error.
///
/// # Returns
///
/// `None` unless `error` is a [`FileCreationError::Leftover`].
pub(super) fn leftover_hint(error: &FileCreationError) -> Option<String> {
    match error {
        FileCreationError::Leftover { path, .. } => {
            Some(format!("  Remove '{path}' by hand before retrying."))
        }
        _ => None,
    }
}

/// The stable code for WordPress files that were not installed (pure):
/// `wordpress_download_failed` if the download failed (also without `curl`) or no
/// intact archive is proven (also without `tar`), `php_unavailable` if PHP does not run
/// what keeps the site closed, else `filesystem_failed`, e.g. for a full disk.
///
/// # Arguments
///
/// * `error` - From [`crate::utils::sites::put_wordpress_in_site_directory`].
pub(super) fn install_failure_code(error: &FileCreationError) -> ErrorCode {
    if error.is_download_failure() {
        ErrorCode::WordpressDownloadFailed
    } else if error.is_not_closed() {
        ErrorCode::PhpUnavailable
    } else {
        ErrorCode::FilesystemFailed
    }
}

/// Message for `spawn` refusing a name whose `<site>.conf.deactivated`
/// exists (pure): a new `<site>.conf` would leave two configs, so the site
/// could never be activated again (`activate` refuses to overwrite).
///
/// # Arguments
///
/// * `site_name` - The site to create.
/// * `configs` - Its inspected configs.
///
/// # Returns
///
/// `None` when no deactivated config exists.
pub(super) fn deactivated_spawn_refusal(
    site_name: &str,
    configs: &SiteConfigs,
) -> Option<Vec<String>> {
    let path = configs.path(ConfigRole::Deactivated);
    let hint = match configs.deactivated {
        ConfigFileState::Absent => return None,
        ConfigFileState::Managed => format!(
            "  Run `e2sp activate {site_name}` to serve it again, or `e2sp delete {site_name}` to remove it first. Nothing was changed."
        ),
        ConfigFileState::Unmanaged => {
            "  It is not managed by e2sp: rename or remove it by hand first. Nothing was changed."
                .to_string()
        }
    };
    Some(vec![
        format!(
            "✗ Site '{site_name}' already exists as a deactivated site ('{path}'). Cannot create site."
        ),
        hint,
    ])
}

/// What a name-conflict preflight protects ([`check_name_conflict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NewSiteAction {
    /// `spawn`; `wp` = it creates a database.
    Spawn {
        /// WordPress (and so a database) is installed.
        wp: bool,
    },
    /// `update --wp` (creates the database of an existing site).
    AddWordPress,
}

impl NewSiteAction {
    /// The action, as used in messages.
    fn label(self) -> &'static str {
        match self {
            Self::Spawn { .. } => "create site",
            Self::AddWordPress => "add WordPress to site",
        }
    }
}

/// Refuses, before any change, a `site_name` that clashes with another
/// configured site ([`name_conflict`]), or `conf.d` cannot be read to check:
/// `spawn` refuses a legacy config differing only in letter case (nginx
/// would ignore the new site as a conflicting server name), and both
/// `spawn` with WordPress and `update --wp` refuse a database name another
/// site maps to (`.` and `-` both become `_`).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `action` - What is about to happen.
///
/// # Errors
///
/// `name_conflict`, or `filesystem_failed` if `conf.d` cannot be read; printed.
pub(super) fn check_name_conflict(
    site_name: &str,
    action: NewSiteAction,
) -> Result<(), CommandError> {
    let (check_case, needs_db) = match action {
        NewSiteAction::Spawn { wp } => (true, wp),
        NewSiteAction::AddWordPress => (false, true),
    };
    let configured = config_site_names(NGINX_CONF_D_PATH).map_err(|e| {
        let line = format!(
            "✗ Cannot {} '{site_name}': cannot check other sites' configs: {e}",
            action.label()
        );
        CommandError::refusal(ErrorCode::FilesystemFailed, &[line])
    })?;
    match name_conflict(site_name, &configured, check_case, needs_db) {
        None => Ok(()),
        Some(conflict) => Err(CommandError::refusal(
            ErrorCode::NameConflict,
            &name_conflict_refusal(site_name, action, &conflict),
        )),
    }
}

/// Refuses, before any change, when the SSL directory or database this spawn
/// would create already exists, or that cannot be checked
/// ([`check_spawn_obstacles`]).
///
/// Runs after [`check_name_conflict`], which names the other site if the
/// database belongs to one.
///
/// # Arguments
///
/// * `nginx_config` - The spawn's config (`ssl_root` is set only with `--ssl`).
/// * `wordpress` - WordPress is installed, so a database is created.
///
/// # Errors
///
/// The obstacle with its code, printed.
pub(super) fn check_spawn_obstacle(
    nginx_config: &nginx::config::NginxConfig,
    wordpress: bool,
) -> Result<(), CommandError> {
    let site_name = &nginx_config.site_name;
    let ssl_root = nginx_config.ssl_root.as_deref();
    check_spawn_obstacles(
        site_name,
        ssl_root,
        wordpress,
        |name| db::database_exists(name, None),
        |name| wp_configs_naming_db(SITES_PATH, name),
    )
    .map_err(|obstacle| {
        let obstacle = obstacle.with_ssl_users(all_dir_users);
        CommandError::refusal(obstacle.code(), &obstacle.refusal(site_name))
    })
}

/// What to say about an SSL directory that is in the way, unless it is certain
/// that no Nginx config uses it (pure): it must not be removed then.
///
/// # Arguments
///
/// * `users` - From [`all_dir_users`].
///
/// # Returns
///
/// `None` if nothing uses it: only then may its removal be advised.
pub(super) fn ssl_dir_in_use_lines(users: &Result<Vec<String>, String>) -> Option<Vec<String>> {
    match users {
        Ok(configs) if configs.is_empty() => None,
        Ok(configs) => {
            let mut lines = vec!["  Another Nginx config uses it:".to_string()];
            lines.extend(configs.iter().map(|path| format!("  - {path}")));
            lines.push(
                "  Do not remove it: Nginx would reject its whole configuration. Point that config elsewhere (or remove it) first, then retry."
                    .to_string(),
            );
            Some(lines)
        }
        Err(e) => Some(vec![
            format!("  It cannot be checked whether another Nginx config uses it: {e}"),
            "  Do not remove it before that is known: fix the cause, then retry.".to_string(),
        ]),
    }
}

/// Message for [`check_name_conflict`].
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `action` - What was refused.
/// * `conflict` - The clash found.
fn name_conflict_refusal(
    site_name: &str,
    action: NewSiteAction,
    conflict: &NameConflict,
) -> Vec<String> {
    let label = action.label();
    match conflict {
        NameConflict::CaseVariant(variants) => vec![
            format!(
                "✗ Cannot {label} '{site_name}': site '{}' in {NGINX_CONF_D_PATH} differs only in letter case (nginx would ignore the new site as a conflicting server name).",
                variants.join("', '")
            ),
            "  It was created before site names were lowercased; rename or remove it by hand first. Nothing was changed.".to_string(),
        ],
        NameConflict::SharedDb(sharers) => vec![
            format!(
                "✗ Cannot {label} '{site_name}': its database name '{}' belongs to site '{}' ('.' and '-' both map to '_').",
                db::create_db_name(site_name),
                sharers.join("', '")
            ),
            "  Nothing was changed; a site whose database name is free is needed.".to_string(),
        ],
    }
}

/// Refuses with [`case_variant_refusal`] when a config in `conf.d` differs
/// from `site_name` only in letter case (a legacy mixed-case site). Used where
/// a command found no config of its own (`deactivate`, `activate`, `update`),
/// so it names the site the operator most likely meant instead of reporting
/// "nothing to do" or "does not exist". An unreadable `conf.d` adds no hint
/// (the command changes nothing either way).
///
/// # Arguments
///
/// * `site_name` - The (lowercase) site.
/// * `configured` - Site names of every config in `conf.d`.
///
/// # Errors
///
/// `name_conflict`, printed.
pub(super) fn check_case_variant(
    site_name: &str,
    configured: &Result<Vec<String>, String>,
) -> Result<(), CommandError> {
    match case_variant_lines(site_name, configured) {
        None => Ok(()),
        Some(lines) => Err(CommandError::refusal(ErrorCode::NameConflict, &lines)),
    }
}

/// [`case_variant_refusal`] when `configured` holds a letter-case variant of
/// `site_name` (pure).
///
/// # Arguments
///
/// * `site_name` - The (lowercase) site.
/// * `configured` - Site names of every config in `conf.d` (an `Err` yields
///   `None`).
fn case_variant_lines(
    site_name: &str,
    configured: &Result<Vec<String>, String>,
) -> Option<Vec<String>> {
    let variants = case_variants(site_name, configured.as_ref().ok()?);
    (!variants.is_empty()).then(|| case_variant_refusal(site_name, &variants))
}

/// Message for a command refusing a name whose only config differs in
/// letter case (a legacy mixed-case site).
///
/// # Arguments
///
/// * `site_name` - The (lowercase) site.
/// * `variants` - The configured names differing only in case.
fn case_variant_refusal(site_name: &str, variants: &[String]) -> Vec<String> {
    vec![
        format!(
            "✗ Site '{site_name}' has no e2sp config, but site '{}' in {NGINX_CONF_D_PATH} differs only in letter case.",
            variants.join("', '")
        ),
        "  It was created before site names were lowercased; e2sp never acts on it, nothing was changed.".to_string(),
        "  Rename or remove its config, site and SSL directories and database by hand.".to_string(),
    ]
}

/// Message for a command refusing a config without e2sp's marker.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `verb` - The refused command (`delete`, `activate`, `deactivate`).
/// * `path` - The unmanaged config file.
pub(super) fn unmanaged_refusal(site_name: &str, verb: &str, path: &str) -> Vec<String> {
    vec![
        format!("✗ Site '{site_name}' is not managed by e2sp. Cannot {verb}."),
        format!(
            "  '{path}' has no e2sp marker (or is not a readable regular file); nothing was changed."
        ),
    ]
}

/// Refuses an invalid site name.
///
/// # Arguments
///
/// * `site_name` - The site.
///
/// # Errors
///
/// `invalid_site_name`, printed.
pub(super) fn check_site_name(site_name: &str) -> Result<(), CommandError> {
    if validate_site_name(site_name) {
        return Ok(());
    }
    let line = format!("✗ Invalid site name: {site_name}");
    Err(CommandError::refusal(ErrorCode::InvalidSiteName, &[line]))
}

/// Refuses unless `nginx -t` passes before a command changes anything.
///
/// # Arguments
///
/// * `action` - What is about to happen, e.g. `updating`.
///
/// # Errors
///
/// `nginx_invalid`, printed.
pub(super) fn check_nginx_configuration(action: &str) -> Result<(), CommandError> {
    validate_nginx_configuration().map_err(|e| {
        let lines = [
            format!("✗ Nginx configuration validation failed before {action}."),
            "Make sure Nginx configuration is okay, since nginx reloads is required.".to_string(),
            format!("Nginx error: \n{e}"),
        ];
        CommandError::refusal(ErrorCode::NginxInvalid, &lines)
    })
}

/// Refuses unless the site name is valid and the directories e2sp writes to
/// exist ([`nginx::config::NginxConfig::validate`]).
///
/// # Arguments
///
/// * `nginx_config` - The site.
///
/// # Errors
///
/// `invalid_site_name` or `filesystem_failed`, printed.
pub(super) fn check_name_and_paths(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), CommandError> {
    nginx_config.validate().map_err(|e| {
        let code = if validate_site_name(&nginx_config.site_name) {
            ErrorCode::FilesystemFailed
        } else {
            ErrorCode::InvalidSiteName
        };
        CommandError::refusal(code, &[format!("✗ Validation failed: {e}")])
    })
}

/// Refuses if a symlink that others may have made leads to the site directory
/// ([`sites::check_way_to_site`]). Not for commands that leave the files alone: a
/// site can always be deactivated.
///
/// # Arguments
///
/// * `nginx_config` - The site.
///
/// # Errors
///
/// `filesystem_failed`, printed.
pub(super) fn check_way_to_site(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), CommandError> {
    sites::check_way_to_site(&nginx_config.root).map_err(|e| {
        let lines = [
            format!("✗ Cannot use the site directory: {e}"),
            "  Nothing was changed.".to_string(),
        ];
        CommandError::refusal(ErrorCode::FilesystemFailed, &lines)
    })
}

/// Builds the [`nginx::config::NginxConfig`] for a site from `spawn`/`update` args.
///
/// Pure (no I/O), so the `--php` wiring is unit-testable: the returned config
/// is both what [`crate::cli::spawn::spawn_site`] / [`crate::cli::update::update_site`]
/// preflight and what they render.
///
/// # Arguments
///
/// * `site_name` - Domain of the site.
/// * `ssl` - Whether the config gets an SSL root.
/// * `php` - PHP-FPM version written into every `fastcgi_pass`.
///
/// # Returns
///
/// A config under [`SITES_PATH`] / [`NGINX_CONF_D_PATH`] targeting `php`.
pub(super) fn build_spawn_config(
    site_name: &str,
    ssl: bool,
    php: PhpVersion,
) -> nginx::config::NginxConfig {
    nginx::config::NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        ssl,
    )
    .with_php_version(php)
}

/// Refuses unless `version`'s PHP-FPM socket is live.
///
/// Preflight for `spawn` and `update --php` / `--ssl`, called before any
/// mutation so a config is never written for a missing socket (`nginx -t`
/// passes, but PHP returns 502). The message logic lives in
/// [`crate::utils::php::ensure_fpm_available`].
///
/// # Arguments
///
/// * `version` - Version whose socket path will be written.
///
/// # Errors
///
/// `php_unavailable`, printed.
pub(super) fn check_fpm_available(version: PhpVersion) -> Result<(), CommandError> {
    php::ensure_fpm_available(version)
        .map_err(|e| CommandError::refusal(ErrorCode::PhpUnavailable, &[format!("✗ {e}")]))
}

/// Labels shown for a site feature in `list` output.
///
/// Kept separate from colouring so the formatting is unit-testable.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SiteFeature {
    /// HTTPS is configured.
    Ssl,
    /// WordPress is installed (`wp-config.php` exists).
    WordPress,
    /// The PHP-FPM version the config passes to, or `None` when it could not
    /// be detected (no, unrecognized or inconsistent `fastcgi_pass` lines).
    Php(Option<PhpVersion>),
}

impl SiteFeature {
    /// Returns the plain-text label, e.g. `ssl`, `wp`, `php 8.5` or `php ?`.
    fn label(&self) -> String {
        match self {
            SiteFeature::Ssl => "ssl".to_string(),
            SiteFeature::WordPress => "wp".to_string(),
            SiteFeature::Php(Some(v)) => format!("php {}", v),
            SiteFeature::Php(None) => "php ?".to_string(),
        }
    }
}

/// Builds the ordered feature list of a managed site: `ssl`, `wp`, then PHP.
///
/// PHP is always included because every managed config has `fastcgi_pass`;
/// a failed detection is shown as `php ?` rather than hidden.
///
/// # Arguments
///
/// * `has_ssl` - Whether HTTPS is configured.
/// * `has_wordpress` - Whether WordPress is installed.
/// * `php_version` - Detected PHP-FPM version, `None` if detection failed.
///
/// # Returns
///
/// The features in display order.
fn format_site_features(
    has_ssl: bool,
    has_wordpress: bool,
    php_version: Option<PhpVersion>,
) -> Vec<SiteFeature> {
    let mut features = Vec::with_capacity(3);
    if has_ssl {
        features.push(SiteFeature::Ssl);
    }
    if has_wordpress {
        features.push(SiteFeature::WordPress);
    }
    features.push(SiteFeature::Php(php_version));
    features
}

/// Maps a feature to its terminal colour, kept pure so it is unit-testable
/// without touching `colored`'s global override.
///
/// # Arguments
///
/// * `feature` - The feature to colour.
///
/// # Returns
///
/// Green for ssl, blue for wp, magenta for a detected PHP version and yellow
/// for an undetected one (`php ?`).
fn feature_color(feature: &SiteFeature) -> Color {
    match feature {
        SiteFeature::Ssl => Color::Green,
        SiteFeature::WordPress => Color::Blue,
        SiteFeature::Php(Some(_)) => Color::Magenta,
        SiteFeature::Php(None) => Color::Yellow,
    }
}

/// Colours a feature label for terminal output using [`feature_color`].
///
/// # Arguments
///
/// * `feature` - The feature to render.
///
/// # Returns
///
/// The coloured label.
fn colorize_feature(feature: &SiteFeature) -> String {
    feature.label().color(feature_color(feature)).to_string()
}

/// Detects the PHP-FPM version of a managed site's nginx config for `list`.
///
/// Any detection failure (no, foreign, malformed or disagreeing sockets) is
/// folded into `None`, which `list` renders as `php ?`.
///
/// # Arguments
///
/// * `content` - Full nginx config file content (HTTP and optional HTTPS block).
///
/// # Returns
///
/// The single version every block agrees on, or `None`.
pub(super) fn detect_site_php_version(content: &str) -> Option<PhpVersion> {
    nginx::php_fpm::detect_php_version(content).ok()
}

/// One row of `list`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SiteInfo {
    /// Site name (config file name without its extension).
    name: String,
    /// The config carries e2sp's marker (see [`content_state`]).
    is_managed: bool,
    /// The config is a symlink (always unmanaged, never followed).
    is_symlink: bool,
    /// The config has an HTTPS block (managed sites only).
    has_ssl: bool,
    /// `<site root>/wp-config.php` exists (managed sites only); `None` if that
    /// cannot be determined.
    has_wordpress: Option<bool>,
    /// Detected PHP-FPM version (managed sites only).
    php_version: Option<PhpVersion>,
    /// `.conf` (`true`) or `.conf.deactivated` (`false`).
    is_active: bool,
}

impl SiteInfo {
    /// An unmanaged row: no features are shown for configs e2sp did not write.
    ///
    /// # Arguments
    ///
    /// * `name` - Site name.
    /// * `is_active` - Whether the config ends in `.conf`.
    /// * `is_symlink` - Whether the config is a symlink.
    fn unmanaged(name: &str, is_active: bool, is_symlink: bool) -> Self {
        Self {
            name: name.to_string(),
            is_managed: false,
            is_symlink,
            has_ssl: false,
            has_wordpress: None,
            php_version: None,
            is_active,
        }
    }
}

/// Splits a config file name into its site name and active state.
///
/// # Arguments
///
/// * `file_name` - Bare file name, e.g. `example.com.conf.deactivated`.
///
/// # Returns
///
/// `(name, is_active)`, or `None` without a `.conf` / `.conf.deactivated` suffix.
fn split_site_config_name(file_name: &str) -> Option<(&str, bool)> {
    if let Some(name) = file_name.strip_suffix(".conf.deactivated") {
        return Some((name, false));
    }
    file_name.strip_suffix(".conf").map(|name| (name, true))
}

/// Why a config entry of `conf.d` is not a row of `list`.
#[derive(Debug)]
enum SkipReason {
    /// Reading failed: permissions, not UTF-8, no longer a regular file, ….
    Unreadable(std::io::Error),
    /// No `server` block, e.g. a snippet with global settings.
    NoServerBlock,
    /// The file name without its extension is not a valid site name. The
    /// content is that of a site, or a symlink's and so unknown.
    InvalidName,
}

impl SkipReason {
    /// The code of the `--json` warning.
    fn code(&self) -> WarningCode {
        match self {
            Self::Unreadable(_) => WarningCode::ConfigUnreadable,
            Self::NoServerBlock => WarningCode::ConfigNotASite,
            Self::InvalidName => WarningCode::ConfigNameInvalid,
        }
    }
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(e) => write!(f, "it cannot be read: {e}"),
            Self::NoServerBlock => write!(f, "it has no `server` block"),
            Self::InvalidName => write!(f, "its name is not a valid site name"),
        }
    }
}

/// The site name and active state a config path stands for.
///
/// # Returns
///
/// `None` if the name is not UTF-8 or not a valid site name.
fn site_of_config_path(path: &Path) -> Option<(&str, bool)> {
    split_site_config_name(path.file_name()?.to_str()?).filter(|(name, _)| validate_site_name(name))
}

/// Builds the `list` row for a config entry of `conf.d`.
///
/// A symlink becomes an unmanaged row without being read or followed (so a
/// dangling one cannot fail the listing). A regular entry is read once via
/// [`crate::nginx::read_regular_file_no_follow`] (a FIFO or symlink swapped in
/// since the scan is never followed and never blocks), then classified with
/// [`content_state`] and, if managed, its features are detected.
///
/// # Arguments
///
/// * `entry` - From [`crate::nginx::list_site_config_entries`].
/// * `sites_root` - Directory holding the site roots (`SITES_PATH`).
///
/// # Errors
///
/// Why the entry is skipped. The name is judged last: a file without a
/// `server` block is no site whatever its name.
fn inspect_config(entry: &SiteConfigEntry, sites_root: &Path) -> Result<SiteInfo, SkipReason> {
    let site = site_of_config_path(&entry.path).ok_or(SkipReason::InvalidName);
    if entry.kind == SiteConfigEntryKind::Symlink {
        return site.map(|(name, is_active)| SiteInfo::unmanaged(name, is_active, true));
    }
    let content = read_regular_file_no_follow(&entry.path).map_err(SkipReason::Unreadable)?;
    if !has_server_block(&content) {
        return Err(SkipReason::NoServerBlock);
    }
    let (name, is_active) = site?;
    if content_state(&content) != ConfigFileState::Managed {
        return Ok(SiteInfo::unmanaged(name, is_active, false));
    }
    Ok(managed_site_info(name, is_active, &content, sites_root))
}

/// Whether `file` exists, following symlinks.
///
/// # Returns
///
/// `None` if that cannot be determined, e.g. without access to its directory.
fn file_exists(file: &Path) -> Option<bool> {
    match fs::metadata(file) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// Builds the `list` row of a managed config from its content.
///
/// # Arguments
///
/// * `name` - Site name.
/// * `is_active` - Whether the config ends in `.conf`.
/// * `content` - The config's content.
/// * `sites_root` - Directory holding the site roots; WordPress is detected
///   by `<sites_root>/<name>/wp-config.php` (see [`has_wp_config`]).
fn managed_site_info(name: &str, is_active: bool, content: &str, sites_root: &Path) -> SiteInfo {
    let root = sites_root.join(name);
    SiteInfo {
        name: name.to_string(),
        is_managed: true,
        is_symlink: false,
        has_ssl: config_has_https(content),
        has_wordpress: file_exists(&root.join("wp-config.php"))
            .map(|exists| exists && has_wp_config(&root)),
        php_version: detect_site_php_version(content),
        is_active,
    }
}

/// The database e2sp gives the site `site_name`, for the document.
pub(super) fn database_report(site_name: &str) -> DatabaseReport {
    DatabaseReport {
        name: db::create_db_name(site_name),
        user: DB_USER,
        host: DB_HOST,
    }
}

/// Label `list` prints for an unmanaged site.
///
/// # Arguments
///
/// * `is_symlink` - Whether the config is a symlink.
fn unmanaged_label(is_symlink: bool) -> &'static str {
    if is_symlink {
        "not managed by e2sp (symlink)"
    } else {
        "not managed by e2sp"
    }
}

/// Prints one `list` row (format documented in README `list`).
///
/// # Arguments
///
/// * `site` - The row.
fn print_site_line(site: &SiteInfo) {
    let status = if site.is_active {
        "(active)".green()
    } else {
        "(deactivated)".yellow()
    };
    if !site.is_managed {
        out!(
            "  {} - {} - {}",
            site.name.bright_white(),
            status,
            unmanaged_label(site.is_symlink).dimmed()
        );
        return;
    }
    let has_wordpress = site.has_wordpress == Some(true);
    let features_str = format_site_features(site.has_ssl, has_wordpress, site.php_version)
        .iter()
        .map(colorize_feature)
        .collect::<Vec<_>>()
        .join(", ");
    out!(
        "  {} - {} - {}",
        site.name.bright_white(),
        features_str,
        status
    );
}

/// Counts `list` rows for the summary.
///
/// # Arguments
///
/// * `sites` - Every listed row.
///
/// # Returns
///
/// `(total, active, managed)`; deactivated and unmanaged are the differences.
fn list_counts(sites: &[SiteInfo]) -> (usize, usize, usize) {
    let active = sites.iter().filter(|s| s.is_active).count();
    let managed = sites.iter().filter(|s| s.is_managed).count();
    (sites.len(), active, managed)
}

/// Prints the `list` summary (totals, managed and unmanaged counts).
///
/// # Arguments
///
/// * `sites` - Every listed row.
fn print_list_summary(sites: &[SiteInfo]) {
    let (total, active, managed) = list_counts(sites);
    let unmanaged = total - managed;
    out!("{}", "Summary:".bold());
    out!(
        "  Total sites: {} ({} active, {} deactivated)",
        total.to_string().bright_white(),
        active.to_string().green(),
        (total - active).to_string().yellow()
    );
    if managed > 0 {
        out!("  Managed by e2sp: {}", managed.to_string().cyan());
    }
    if unmanaged > 0 {
        out!("  Not managed by e2sp: {}", unmanaged.to_string().dimmed());
    }
}

/// The site configs of `conf.d`.
#[derive(Debug, Default)]
struct SiteListing {
    /// Rows of `list`: by name, an active config before a deactivated one.
    sites: Vec<SiteInfo>,
    /// Path and reason of every other `*.conf` / `*.conf.deactivated` file, by
    /// path.
    skipped: Vec<(PathBuf, SkipReason)>,
}

/// Reads the configs in `conf_dir` (see [`inspect_config`]).
///
/// # Arguments
///
/// * `conf_dir` - Nginx's `conf.d`.
/// * `sites_root` - Directory holding the site roots.
///
/// # Returns
///
/// The listing, or `None` if `conf_dir` does not exist.
///
/// # Errors
///
/// A message if `conf_dir` is not a directory or cannot be checked or read:
/// that must not look like a host without sites.
fn collect_sites(conf_dir: &str, sites_root: &Path) -> Result<Option<SiteListing>, String> {
    match fs::metadata(conf_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(_) => {}
    }
    let mut entries = list_site_config_entries(conf_dir)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut listing = SiteListing::default();
    for entry in entries {
        match inspect_config(&entry, sites_root) {
            Ok(site) => listing.sites.push(site),
            Err(reason) => listing.skipped.push((entry.path, reason)),
        }
    }
    listing
        .sites
        .sort_by(|a, b| (&a.name, !a.is_active).cmp(&(&b.name, !b.is_active)));
    Ok(Some(listing))
}

/// What `list` prints for people when there is no site to show.
///
/// # Arguments
///
/// * `listing` - From [`collect_sites`].
///
/// # Returns
///
/// `None` if there are sites.
fn no_sites_text(listing: Option<&SiteListing>) -> Option<String> {
    let Some(SiteListing { sites, skipped }) = listing else {
        return Some(format!(
            "No Nginx configuration directory found at '{NGINX_CONF_D_PATH}'."
        ));
    };
    match (sites.is_empty(), skipped.is_empty()) {
        (false, _) => None,
        (true, true) => Some(format!(
            "No sites found in Nginx configuration directory '{NGINX_CONF_D_PATH}'."
        )),
        (true, false) => Some("No valid sites found.".to_string()),
    }
}

/// Prints `list` for people. Skipped files are not mentioned.
///
/// # Arguments
///
/// * `listing` - From [`collect_sites`].
fn print_listing(listing: Option<&SiteListing>) {
    if let Some(text) = no_sites_text(listing) {
        out!("{text}");
        return;
    }
    let sites = listing.map_or(&[][..], |listing| &listing.sites);
    out!("\n{}", "Site list:".bold().underline());
    out!();
    sites.iter().for_each(print_site_line);
    out!();
    print_list_summary(sites);
}

/// The `--json` row of `site`: what was not inspected becomes `null`.
fn site_report(site: SiteInfo) -> SiteReport {
    SiteReport {
        ssl: site.is_managed.then_some(site.has_ssl),
        has_wordpress: site.has_wordpress,
        php_version: site.php_version.map(|php| php.to_string()),
        name: site.name,
        active: site.is_active,
        managed: site.is_managed,
        symlink: site.is_symlink,
    }
}

/// The `--json` result of `list`, with a warning per skipped file, or one that
/// there is no config directory.
///
/// # Arguments
///
/// * `listing` - From [`collect_sites`].
fn list_output(listing: Option<SiteListing>) -> CommandOutput {
    let missing = listing.is_none().then(|| {
        let message = format!("No Nginx configuration directory found at '{NGINX_CONF_D_PATH}'");
        let conf_dir = Path::new(NGINX_CONF_D_PATH);
        Warning::about(conf_dir, WarningCode::ConfDirMissing, &message)
    });
    let SiteListing { sites, skipped } = listing.unwrap_or_default();
    let skipped = skipped.iter().map(|(path, reason)| {
        let message = format!("'{}' is not listed: {reason}", path.display());
        Warning::about(path, reason.code(), &message)
    });
    CommandOutput {
        warnings: missing.into_iter().chain(skipped).collect(),
        result: Some(Report::List {
            sites: sites.into_iter().map(site_report).collect(),
        }),
        if_lost: Vec::new(),
    }
}

/// Lists all configured sites with their status and features.
///
/// Scans `conf.d` for `*.conf` / `*.conf.deactivated` regular files and
/// symlinks (see [`inspect_config`]) and prints, sorted by name:
/// - whether the site is managed by e2sp (symlinks never are; they are
///   marked `(symlink)`),
/// - for managed sites: SSL (HTTPS block), WordPress (`wp-config.php`) and
///   PHP-FPM version (`php X.Y`, or `php ?` if undetectable),
/// - active/deactivated, from the file extension,
///
/// followed by a summary.
///
/// # Returns
///
/// The same for `--json`, which also names the files that were skipped.
///
/// # Errors
///
/// `filesystem_failed` (printed) if the directory exists but cannot be read, or
/// that cannot be determined.
pub fn list_sites() -> Outcome {
    let listing = collect_sites(NGINX_CONF_D_PATH, Path::new(SITES_PATH)).map_err(|e| {
        CommandError::report(
            ErrorCode::FilesystemFailed,
            SiteState::Unchanged,
            &format!("✗ Failed to read Nginx configuration directory: {e}"),
        )
    })?;
    print_listing(listing.as_ref());
    Ok(list_output(listing))
}

#[cfg(test)]
mod tests {
    use super::*;

    use tempfile::TempDir;

    /// Renders features as plain labels for assertions.
    fn labels(features: &[SiteFeature]) -> Vec<String> {
        features.iter().map(SiteFeature::label).collect()
    }

    /// Parses a known-good version for tests.
    fn v(s: &str) -> Option<PhpVersion> {
        PhpVersion::parse(s).ok()
    }

    // ===== Codes of the checks before the first change =====

    #[test]
    fn check_site_name_refuses_only_invalid_names() {
        assert_eq!(check_site_name("a.example.com"), Ok(()));
        let refused = check_site_name("a_b.example.com").unwrap_err();
        assert_eq!(refused.code(), ErrorCode::InvalidSiteName);
    }

    #[test]
    fn check_name_and_paths_tells_the_name_from_the_host() {
        let code = |name: &str, sites: &str| {
            let config =
                nginx::config::NginxConfig::new(name.into(), sites.into(), "/tmp".into(), false);
            check_name_and_paths(&config).map_err(|e| e.code())
        };
        assert_eq!(code("a.example.com", "/tmp"), Ok(()));
        assert_eq!(
            code("a_b.example.com", "/tmp"),
            Err(ErrorCode::InvalidSiteName)
        );
        assert_eq!(
            code("a.example.com", "/nonexistent"),
            Err(ErrorCode::FilesystemFailed)
        );
    }

    #[test]
    fn check_case_variant_ignores_an_unreadable_directory() {
        let check = |configured| check_case_variant("a.test", &configured).map_err(|e| e.code());
        assert_eq!(
            check(Ok(vec!["A.test".into()])),
            Err(ErrorCode::NameConflict)
        );
        assert_eq!(check(Ok(vec!["a.test".into(), "b.test".into()])), Ok(()));
        assert_eq!(check(Err("denied".into())), Ok(()));
    }

    #[test]
    fn check_fpm_available_names_a_missing_version() {
        let missing = check_fpm_available(PhpVersion::parse("1.0").unwrap()).unwrap_err();
        assert_eq!(missing.code(), ErrorCode::PhpUnavailable);
    }

    #[test]
    fn features_php_only() {
        assert_eq!(
            labels(&format_site_features(false, false, v("8.5"))),
            ["php 8.5"]
        );
    }

    #[test]
    fn features_ssl_and_php() {
        assert_eq!(
            labels(&format_site_features(true, false, v("8.1"))),
            ["ssl", "php 8.1"]
        );
    }

    #[test]
    fn features_wp_and_php() {
        assert_eq!(
            labels(&format_site_features(false, true, v("7.4"))),
            ["wp", "php 7.4"]
        );
    }

    #[test]
    fn features_all_in_order() {
        assert_eq!(
            labels(&format_site_features(true, true, v("10.0"))),
            ["ssl", "wp", "php 10.0"]
        );
    }

    #[test]
    fn features_undetected_php_shows_question_mark() {
        assert_eq!(labels(&format_site_features(false, false, None)), ["php ?"]);
        assert_eq!(
            labels(&format_site_features(true, true, None)),
            ["ssl", "wp", "php ?"]
        );
    }

    #[test]
    fn colorized_feature_keeps_label_text() {
        for f in format_site_features(true, true, v("8.3"))
            .iter()
            .chain(format_site_features(false, false, None).iter())
        {
            assert!(colorize_feature(f).contains(&f.label()));
        }
    }

    #[test]
    fn feature_colors_per_variant() {
        assert_eq!(feature_color(&SiteFeature::Ssl), Color::Green);
        assert_eq!(feature_color(&SiteFeature::WordPress), Color::Blue);
        assert_eq!(feature_color(&SiteFeature::Php(v("8.5"))), Color::Magenta);
        assert_eq!(feature_color(&SiteFeature::Php(None)), Color::Yellow);
    }

    #[test]
    fn real_config_with_mixed_php_blocks_shows_unknown_php() {
        // Same shape `update --ssl` produces: HTTP block followed by an HTTPS block
        let http = build_spawn_config("qa9.example.com", false, PhpVersion::default_version())
            .generate_config(nginx::config::NginxProtocol::Http);
        let https = build_spawn_config("qa9.example.com", true, PhpVersion::default_version())
            .generate_config(nginx::config::NginxProtocol::Https);
        let https =
            nginx::php_fpm::set_php_version(&https, PhpVersion::parse("8.1").expect("valid"))
                .expect("template has a socket");
        let content = format!("{http}\n{https}");
        assert!(content.contains("php8.5-fpm.sock") && content.contains("php8.1-fpm.sock"));
        assert_eq!(detect_site_php_version(&content), None);
        assert_eq!(
            labels(&format_site_features(
                true,
                false,
                detect_site_php_version(&content)
            )),
            ["ssl", "php ?"]
        );
        // Sanity: the unmixed real config is detected through the same path
        assert_eq!(detect_site_php_version(&http), v("8.5"));
    }

    #[test]
    fn detection_failures_map_to_unknown_php() {
        // Mirrors list_sites: every detection error must become `php ?`, never a panic
        let cases = [
            "server {}\n",
            "fastcgi_pass 127.0.0.1:9000;\n",
            "fastcgi_pass unix:/var/run/php/php8.1-fpm.sock;\nfastcgi_pass unix:/var/run/php/php8.5-fpm.sock;\n",
            "fastcgi_pass unix:/var/run/php/php8.x-fpm.sock;\n",
        ];
        for c in cases {
            let php = nginx::php_fpm::detect_php_version(c).ok();
            assert_eq!(labels(&format_site_features(false, false, php)), ["php ?"]);
        }
        let ok = nginx::php_fpm::detect_php_version(
            "  fastcgi_pass unix:/var/run/php/php8.4-fpm.sock;\n",
        )
        .ok();
        assert_eq!(labels(&format_site_features(false, false, ok)), ["php 8.4"]);
    }

    #[test]
    fn test_build_spawn_config_carries_chosen_php_version() {
        let php = PhpVersion::parse("8.3").expect("valid version");
        let config = build_spawn_config("qa9.example.com", true, php);
        assert_eq!(config.php_version, php);
        assert_eq!(
            config.php_version.fpm_socket_path(),
            "/var/run/php/php8.3-fpm.sock"
        );
        for protocol in [
            nginx::config::NginxProtocol::Http,
            nginx::config::NginxProtocol::Https,
        ] {
            let rendered = config.generate_config(protocol);
            assert!(rendered.contains("fastcgi_pass unix:/var/run/php/php8.3-fpm.sock;"));
            assert!(!rendered.contains("php8.5-fpm.sock"));
        }
    }

    #[test]
    fn test_build_spawn_config_default_version_and_paths() {
        let config = build_spawn_config("qa9.example.com", false, PhpVersion::default_version());
        assert_eq!(config.php_version, PhpVersion::default_version());
        assert_eq!(config.root, format!("{SITES_PATH}/qa9.example.com"));
        assert_eq!(
            config.nginx_config_file_path,
            format!("{NGINX_CONF_D_PATH}/qa9.example.com.conf")
        );
        assert!(config.ssl_root.is_none());
    }

    /// A [`FileCreationError::Leftover`] for `path`.
    fn leftover_error(path: &str) -> FileCreationError {
        FileCreationError::Leftover {
            cause: Box::new(FileCreationError::FileWriteFailed("disk full".into())),
            path: path.into(),
            reason: "I/O error".into(),
        }
    }

    #[test]
    fn test_leftover_hint_only_for_leftovers() {
        assert_eq!(
            leftover_hint(&leftover_error("/x/a.conf")).as_deref(),
            Some("  Remove '/x/a.conf' by hand before retrying.")
        );
        let clean = FileCreationError::FileWriteFailed("disk full".into());
        assert_eq!(leftover_hint(&clean), None);
    }

    /// Writes a managed (HTTP-marker) config at `path`.
    fn write_managed(path: &std::path::Path) {
        fs::write(
            path,
            format!("# {}\n", crate::constants::NGINX_HTTP_CONFIG_MARKER),
        )
        .unwrap();
    }

    #[test]
    fn test_unmanaged_refusal_names_site_verb_and_file() {
        let lines = unmanaged_refusal("x.com", "delete", "/c/x.com.conf");
        assert_eq!(
            lines[0],
            "✗ Site 'x.com' is not managed by e2sp. Cannot delete."
        );
        assert!(lines[1].contains("'/c/x.com.conf'"), "{lines:?}");
        assert!(lines[1].contains("nothing was changed"), "{lines:?}");
    }

    #[test]
    fn test_case_variant_refusal_names_the_variant_and_promises_no_change() {
        let lines = case_variant_refusal("leg.x", &["Leg.x".to_string()]);
        assert_eq!(
            lines[0],
            format!(
                "✗ Site 'leg.x' has no e2sp config, but site 'Leg.x' in {NGINX_CONF_D_PATH} differs only in letter case."
            )
        );
        assert!(lines[1].contains("nothing was changed"), "{lines:?}");
    }

    #[test]
    fn test_name_conflict_refusal_per_action_and_conflict() {
        let spawn = NewSiteAction::Spawn { wp: true };
        let shared = NameConflict::SharedDb(vec!["col-a.x".into()]);
        assert_eq!(
            name_conflict_refusal("col.a.x", spawn, &shared)[0],
            "✗ Cannot create site 'col.a.x': its database name 'wp_col_a_x' belongs to site 'col-a.x' ('.' and '-' both map to '_')."
        );
        let lines = name_conflict_refusal("col.a.x", NewSiteAction::AddWordPress, &shared);
        assert!(
            lines[0].starts_with("✗ Cannot add WordPress to site 'col.a.x': its database name"),
            "{lines:?}"
        );
        assert!(lines[1].contains("Nothing was changed"), "{lines:?}");
        let case = NameConflict::CaseVariant(vec!["Leg.x".into()]);
        let lines = name_conflict_refusal("leg.x", spawn, &case);
        assert_eq!(
            lines[0],
            format!(
                "✗ Cannot create site 'leg.x': site 'Leg.x' in {NGINX_CONF_D_PATH} differs only in letter case (nginx would ignore the new site as a conflicting server name)."
            )
        );
        assert!(lines[1].contains("Nothing was changed"), "{lines:?}");
    }

    #[test]
    fn test_case_variant_lines_only_for_a_variant() {
        let configured = Ok(vec!["Leg.x".to_string(), "other.x".to_string()]);
        assert_eq!(
            case_variant_lines("leg.x", &configured),
            Some(case_variant_refusal("leg.x", &["Leg.x".to_string()]))
        );
        assert_eq!(case_variant_lines("other.x", &configured), None);
        assert_eq!(case_variant_lines("new.x", &configured), None);
        assert_eq!(case_variant_lines("leg.x", &Err("denied".into())), None);
    }

    #[test]
    fn test_deactivated_spawn_refusal_per_state() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        let deactivated = tmp.path().join("x.com.conf.deactivated");
        let active_str = active.to_str().unwrap();
        assert_eq!(
            deactivated_spawn_refusal("x.com", &SiteConfigs::inspect(active_str)),
            None
        );
        write_managed(&deactivated);
        let lines = deactivated_spawn_refusal("x.com", &SiteConfigs::inspect(active_str)).unwrap();
        assert_eq!(
            lines[0],
            format!(
                "✗ Site 'x.com' already exists as a deactivated site ('{}'). Cannot create site.",
                deactivated.display()
            )
        );
        assert!(lines[1].contains("e2sp activate x.com"), "{lines:?}");
        assert!(lines[1].contains("Nothing was changed"), "{lines:?}");
        fs::write(&deactivated, "server {}").unwrap();
        let lines = deactivated_spawn_refusal("x.com", &SiteConfigs::inspect(active_str)).unwrap();
        assert!(lines[1].contains("not managed by e2sp"), "{lines:?}");
    }

    /// Suffixes map to the active state; anything else is not a site config.
    #[test]
    fn split_site_config_name_cases() {
        assert_eq!(split_site_config_name("a.com.conf"), Some(("a.com", true)));
        assert_eq!(
            split_site_config_name("a.com.conf.deactivated"),
            Some(("a.com", false))
        );
        assert_eq!(split_site_config_name("a.com.conf.bak"), None);
        assert_eq!(split_site_config_name("a.com"), None);
    }

    /// Symlinked configs are flagged as such; regular unmanaged ones keep the old label.
    #[test]
    fn unmanaged_label_marks_symlinks() {
        assert_eq!(unmanaged_label(false), "not managed by e2sp");
        assert_eq!(unmanaged_label(true), "not managed by e2sp (symlink)");
    }

    /// A config carrying e2sp's marker, a server block and a PHP 8.3 socket.
    fn managed_config() -> String {
        format!(
            "{}\nserver {{\n    fastcgi_pass unix:/var/run/php/php8.3-fpm.sock;\n}}\n",
            crate::constants::NGINX_HTTP_CONFIG_MARKER
        )
    }

    /// The `list` row of `entry`, `None` if it is skipped.
    fn site_info(entry: &SiteConfigEntry, sites_root: &Path) -> Option<SiteInfo> {
        inspect_config(entry, sites_root).ok()
    }

    /// The `list` row of `dir/name`, classified as `list` would.
    fn row(dir: &Path, name: &str) -> Option<SiteInfo> {
        let entries = list_site_config_entries(dir.to_str().unwrap()).unwrap();
        let path = dir.join(name);
        let entry = entries.iter().find(|e| e.path == path)?;
        site_info(entry, Path::new("/nonexistent-e2sp-sites-root"))
    }

    /// Every symlink is an unmanaged `(symlink)` row, never followed: one to a
    /// managed config, a dangling one, one to a directory and a deactivated one.
    #[test]
    fn site_info_lists_symlinks_as_unmanaged() {
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new().unwrap();
        let d = tmp.path();
        fs::write(d.join("real.e2sp.test.conf"), managed_config()).unwrap();
        fs::create_dir(d.join("target-dir")).unwrap();
        let links = [
            ("link.e2sp.test.conf", "real.e2sp.test.conf", true),
            ("dangling.e2sp.test.conf", "missing", true),
            ("todir.e2sp.test.conf", "target-dir", true),
            (
                "off.e2sp.test.conf.deactivated",
                "real.e2sp.test.conf",
                false,
            ),
        ];
        for (link, target, active) in links {
            symlink(d.join(target), d.join(link)).unwrap();
            let name = split_site_config_name(link).unwrap().0;
            assert_eq!(
                row(d, link),
                Some(SiteInfo::unmanaged(name, active, true)),
                "{link}"
            );
        }
    }

    /// A regular managed config gets its features; the symlink-free fields stay false.
    #[test]
    fn site_info_managed_regular_config() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("m.e2sp.test.conf"), managed_config()).unwrap();
        let info = row(tmp.path(), "m.e2sp.test.conf").unwrap();
        assert!(info.is_managed && !info.is_symlink && info.is_active && !info.has_ssl);
        assert_eq!(info.php_version, v("8.3"));
        assert_eq!(info.name, "m.e2sp.test");
    }

    /// A regular hand-written site config is an unmanaged, non-symlink row.
    #[test]
    fn site_info_unmanaged_regular_config() {
        let tmp = TempDir::new().unwrap();
        let name = "h.e2sp.test.conf.deactivated";
        fs::write(tmp.path().join(name), "server {\n}\n").unwrap();
        assert_eq!(
            row(tmp.path(), name),
            Some(SiteInfo::unmanaged("h.e2sp.test", false, false))
        );
    }

    /// Regular files without a server block, and entries whose name is not a
    /// valid site name (symlinks included), are not listed.
    #[test]
    fn site_info_skips_non_sites() {
        let tmp = TempDir::new().unwrap();
        let d = tmp.path();
        fs::write(d.join("gzip.conf"), "gzip on;\n").unwrap();
        fs::write(d.join("bad_name.conf"), managed_config()).unwrap();
        std::os::unix::fs::symlink(d.join("missing"), d.join("bad_link.conf")).unwrap();
        for name in ["gzip.conf", "bad_name.conf", "bad_link.conf"] {
            assert_eq!(row(d, name), None, "{name}");
        }
    }

    /// `has_wordpress` follows `<sites_root>/<name>/wp-config.php` only.
    #[test]
    fn managed_site_info_detects_wordpress_under_sites_root() {
        let tmp = TempDir::new().unwrap();
        let content = managed_config();
        let info = |name| managed_site_info(name, true, &content, tmp.path());
        fs::create_dir(tmp.path().join("wp.e2sp.test")).unwrap();
        fs::write(tmp.path().join("wp.e2sp.test/wp-config.php"), "<?php\n").unwrap();
        fs::create_dir(tmp.path().join("static.e2sp.test")).unwrap();
        fs::write(tmp.path().join("static.e2sp.test/index.html"), "x").unwrap();
        assert_eq!(info("wp.e2sp.test").has_wordpress, Some(true));
        assert_eq!(info("static.e2sp.test").has_wordpress, Some(false));
        assert_eq!(info("missing.e2sp.test").has_wordpress, Some(false));
        // A loop: no answer, whoever asks.
        let site_dir = tmp.path().join("loop.e2sp.test");
        std::os::unix::fs::symlink(&site_dir, &site_dir).unwrap();
        assert_eq!(info("loop.e2sp.test").has_wordpress, None);
    }

    /// The row or the warning code of a regular file `name` with `content`.
    fn inspected(name: &std::ffi::OsStr, content: &[u8]) -> Result<SiteInfo, WarningCode> {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(name);
        fs::write(&path, content).unwrap();
        let kind = SiteConfigEntryKind::Regular;
        inspect_config(&SiteConfigEntry { path, kind }, tmp.path()).map_err(|e| e.code())
    }

    /// A file with a `server` block is never "not a site", whatever its name
    /// and however the block is written.
    #[test]
    fn inspect_config_tells_sites_snippets_and_unreadable_files_apart() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let site = OsStr::new("a.e2sp.test.conf");
        for content in ["server{ }", "server\n{\n}\n", "server # x\n{ }"] {
            let row = SiteInfo::unmanaged("a.e2sp.test", true, false);
            assert_eq!(inspected(site, content.as_bytes()), Ok(row), "{content}");
        }
        assert_eq!(
            inspected(site, b"server { # \xff\n}"),
            Err(WarningCode::ConfigUnreadable)
        );
        let bad_names = [
            &b"default.conf"[..],
            b"my_site.test.conf",
            b"\xff.test.conf",
        ];
        for name in bad_names.map(OsStr::from_bytes) {
            assert_eq!(
                inspected(name, b"server{ }"),
                Err(WarningCode::ConfigNameInvalid)
            );
            assert_eq!(
                inspected(name, b"gzip on;"),
                Err(WarningCode::ConfigNotASite)
            );
        }
    }

    /// The listing of `dir`, which must be readable and exist.
    fn collected(dir: &Path) -> SiteListing {
        let listing = collect_sites(dir.to_str().unwrap(), dir).unwrap();
        listing.unwrap()
    }

    #[test]
    fn collect_sites_sorts_rows_and_skipped_files() {
        let tmp = TempDir::new().unwrap();
        for name in [
            "b.test.conf.deactivated",
            "b.test.conf",
            "a.test.conf",
            "default.conf",
        ] {
            fs::write(tmp.path().join(name), "server {}").unwrap();
        }
        fs::write(tmp.path().join("c.test.conf"), "gzip on;").unwrap();
        fs::write(tmp.path().join("d.test.txt"), "server {}").unwrap();
        let listing = collected(tmp.path());
        let rows: Vec<_> = listing
            .sites
            .iter()
            .map(|s| (&*s.name, s.is_active))
            .collect();
        assert_eq!(
            rows,
            [("a.test", true), ("b.test", true), ("b.test", false)]
        );
        let skipped: Vec<_> = listing
            .skipped
            .iter()
            .map(|(path, _)| path.clone())
            .collect();
        assert_eq!(
            skipped,
            ["c.test.conf", "default.conf"].map(|name| tmp.path().join(name))
        );
    }

    /// Only a directory that does not exist is "missing"; everything else
    /// could hide sites.
    #[test]
    fn collect_sites_tells_missing_from_unreadable() {
        let tmp = TempDir::new().unwrap();
        let path = |name| tmp.path().join(name).to_str().unwrap().to_string();
        assert!(
            collect_sites(&path("missing"), tmp.path())
                .unwrap()
                .is_none()
        );
        fs::write(path("file"), "").unwrap();
        std::os::unix::fs::symlink(path("loop"), path("loop")).unwrap();
        for name in ["file", "file/conf.d", "loop"] {
            assert!(collect_sites(&path(name), tmp.path()).is_err(), "{name}");
        }
    }

    #[test]
    fn no_sites_text_names_the_reason() {
        let text = |listing: Option<&SiteListing>| no_sites_text(listing).unwrap_or_default();
        let mut listing = SiteListing::default();
        assert!(text(None).starts_with("No Nginx configuration directory found at '"));
        assert!(text(Some(&listing)).starts_with("No sites found in Nginx configuration"));
        let snippet = ("/x.conf".into(), SkipReason::NoServerBlock);
        listing.skipped.push(snippet);
        assert_eq!(text(Some(&listing)), "No valid sites found.");
        listing
            .sites
            .push(SiteInfo::unmanaged("a.test", true, false));
        assert_eq!(no_sites_text(Some(&listing)), None);
    }

    #[test]
    fn site_report_has_null_for_what_is_not_known() {
        let report = site_report(SiteInfo::unmanaged("a.test", false, true));
        assert!(!report.active && !report.managed && report.symlink);
        assert_eq!(
            (report.ssl, report.has_wordpress, report.php_version),
            (None, None, None)
        );
        let managed =
            managed_site_info("a.test", true, &managed_config(), Path::new("/nonexistent"));
        let report = site_report(managed);
        assert!(report.active && report.managed && !report.symlink);
        assert_eq!(
            (report.ssl, report.has_wordpress),
            (Some(false), Some(false))
        );
        assert_eq!(report.php_version.as_deref(), Some("8.3"));
    }

    #[test]
    fn list_output_warns_about_what_is_not_listed() {
        let warning =
            |path: &str, code, message: &str| Warning::about(Path::new(path), code, message);
        let missing = list_output(None);
        assert_eq!(missing.result, Some(Report::List { sites: vec![] }));
        let message = format!("No Nginx configuration directory found at '{NGINX_CONF_D_PATH}'");
        assert_eq!(
            missing.warnings,
            [warning(
                NGINX_CONF_D_PATH,
                WarningCode::ConfDirMissing,
                &message
            )]
        );

        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let output = list_output(Some(SiteListing {
            sites: vec![SiteInfo::unmanaged("a.test", true, false)],
            skipped: vec![
                ("/b".into(), SkipReason::Unreadable(denied)),
                ("/c".into(), SkipReason::NoServerBlock),
                ("/d".into(), SkipReason::InvalidName),
            ],
        }));
        let Some(Report::List { sites }) = output.result else {
            panic!("no result");
        };
        assert_eq!(sites.len(), 1);
        assert_eq!(
            output.warnings,
            [
                warning(
                    "/b",
                    WarningCode::ConfigUnreadable,
                    "'/b' is not listed: it cannot be read: permission denied"
                ),
                warning(
                    "/c",
                    WarningCode::ConfigNotASite,
                    "'/c' is not listed: it has no `server` block"
                ),
                warning(
                    "/d",
                    WarningCode::ConfigNameInvalid,
                    "'/d' is not listed: its name is not a valid site name"
                ),
            ]
        );
    }

    /// Summary counts: total, active and managed rows (empty list included).
    #[test]
    fn list_counts_totals() {
        assert_eq!(list_counts(&[]), (0, 0, 0));
        let managed = |active| SiteInfo {
            is_managed: true,
            ..SiteInfo::unmanaged("m", active, false)
        };
        let sites = [
            managed(true),
            managed(false),
            SiteInfo::unmanaged("u", true, false),
            SiteInfo::unmanaged("s", false, true),
            SiteInfo::unmanaged("t", true, true),
        ];
        assert_eq!(list_counts(&sites), (5, 3, 2));
    }

    /// A FIFO or symlink swapped in at a path the scan saw as a regular
    /// file is skipped (no row), promptly: the FIFO has no writer, so a
    /// blocking open would hang this test.
    #[test]
    fn site_info_skips_regular_entry_swapped_for_fifo_or_symlink() {
        let tmp = TempDir::new().unwrap();
        let d = tmp.path();
        fs::write(d.join("real.e2sp.test.conf"), managed_config()).unwrap();
        let fifo = d.join("fifo.e2sp.test.conf");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let link = d.join("link.e2sp.test.conf");
        std::os::unix::fs::symlink(d.join("real.e2sp.test.conf"), &link).unwrap();
        for path in [fifo, link] {
            let entry = SiteConfigEntry {
                path: path.clone(),
                kind: SiteConfigEntryKind::Regular,
            };
            assert_eq!(site_info(&entry, d), None, "{path:?}");
        }
    }
}
