//! Command module for the e2e-site-spawner CLI tool.
//!
//! This module contains the implementation of various commands
//! for managing sites on an Nginx server. Each command function
//! provides complete site lifecycle management, from creation to deletion.
//!
//! # Command Overview
//!
//! - **spawn**: Creates new sites with optional WordPress and SSL
//! - **delete**: Completely removes sites and all resources
//! - **deactivate**: Temporarily disables site access
//! - **activate**: Re-enables deactivated sites
//! - **update**: Switches the PHP-FPM version, adds WordPress and/or SSL
//! - **list**: Lists every configured site and its features
//!
//! # Transaction Safety
//!
//! All site creation operations are tracked and can be fully rolled back
//! if any step fails, ensuring the system remains in a consistent state.
//!
//! # Error Handling
//!
//! Commands validate Nginx configuration before and after operations,
//! and will exit the process if critical errors occur to prevent
//! system instability.

use crate::cli::setup::update::{
    UpdateSetupContext, prepare_update_setup, run_update_setup, setup_allowed,
};
use crate::cli::setup::{
    PreparedSetup, SetupCommand, prepare_setup, print_setup_failure, print_setup_summary,
    run_spawn_setup, spawn_setup_url, update_setup_command,
};
use crate::constants::{DB_CHARSET, DB_PASSWORD, DB_USER};
use crate::constants::{
    DB_HOST, HTML_DEFAULT_INDEX_FILE, NGINX_CONF_D_PATH, NGINX_CONF_PREFIX,
    NGINX_HTTPS_CONFIG_MARKER, SITES_PATH, SITES_SSL_PATH, WEB_SERVER_GROUP, WEB_SERVER_USER,
};
use crate::nginx::conf_scan::{
    DbDrop, NameConflict, case_variants, config_references_path, config_site_names,
    configs_referencing, db_drop_decision, dump_files_referencing, name_conflict, site_may_use_db,
};
use crate::nginx::config::{dump_nginx_configuration, validate_nginx_configuration};
use crate::nginx::managed::{
    ConfigFileState, ConfigRole, DeleteDecision, RenameDecision, SiteConfigs, UpdateRefusal,
    content_state, delete_decision, rename_decision, update_refusal,
};
use crate::nginx::php_fpm::{PhpFpmConfigError, detect_php_version, set_php_version};
use crate::nginx::{
    self, SiteConfigEntry, SiteConfigEntryKind, check_if_https_in_nginx_config_file,
    list_site_config_entries, read_regular_file_no_follow, reload_nginx,
};
use crate::nginx::{
    append_to_nginx_file, create_nginx_file, ensure_regular_nginx_file, overwrite_nginx_file,
};
use crate::utils::db;
use crate::utils::download_url::DownloadUrl;
use crate::utils::fs_atomic::rename_noreplace;
use crate::utils::leftovers::{
    Leftover, NoConfigDelete, find_leftovers, no_config_delete_decision,
};
use crate::utils::php::{self, PhpVersion};
use crate::utils::setup_profile::NamedProfile;
use crate::utils::sites::{
    self, check_if_site_exists, create_file_with_content_if_not_exists, get_sudo_user,
    put_wordpress_in_site_directory, revert_site_spawn,
};
use crate::utils::ssl::{self, remove_site_from_acme};
use crate::utils::validators::validate_site_name;
use crate::utils::wp_setup::{SslOutcome, config_has_https, setup_scheme};
use colored::*;
use std::path::Path;
use std::{fs, process};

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
#[derive(Clone)]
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

    /// When the directory to store SSL certificates was created.
    ///
    /// Tracks the creation of the SSL certificate directory
    /// at `/etc/nginx/ssl/{site_name}/`
    CreateSSLDirectory,

    /// When acme.sh was about to be run for the site (recorded before
    /// `--issue`/`--install-cert`, which register the domain for renewal even
    /// when they fail).
    ///
    /// `registered_before` is whether acme.sh already tracked the domain: only
    /// a registration this spawn created is removed on rollback (see
    /// [`crate::utils::ssl::rollback_acme_registration`]).
    AcmeRegistration {
        /// The domain was registered with acme.sh before this spawn.
        registered_before: bool,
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

/// Spawns a new site with the given configuration.
///
/// This function orchestrates the entire process of creating a new site,
/// including:
/// - Creating Nginx configuration files
/// - Setting up site directories with proper permissions
/// - Generating SSL certificates (if requested)
/// - Installing WordPress (unless disabled)
/// - Creating a MySQL database
/// - Configuring WordPress with database credentials
///
/// The function tracks each completed step and automatically reverts
/// all changes if any step fails, ensuring the system remains in a
/// clean state.
///
/// # Arguments
///
/// * `site_name` - The name of the site to create. Must be a valid domain name.
/// * `ssl` - If `true`, generates SSL certificates and configures HTTPS.
/// * `wordpress` - `Some(url)` installs WordPress downloaded from `url`
///   (wordpress.org or the configured mirror, validated by `main` before
///   anything is created); `None` (`--no-wp`) creates a static site.
/// * `php` - PHP-FPM version written into `fastcgi_pass`; its socket must exist.
/// * `setup` - `Some(profile)` (`--setup`, loaded by `main` from the config
///   file or the built-ins) also installs and configures WordPress through
///   WP-CLI; `None` leaves the install wizard to the user.
///   Never `Some` together with a `None` `wordpress` (clap enforces it).
///
/// # Process Flow
///
/// 1. **Validation Phase**
///    - Validates Nginx configuration health
///    - Validates site name format
///    - Refuses a name whose site directory, `.conf` or `.conf.deactivated`
///      already exists, or that clashes with another configured site
///      (letter case, shared database name)
///    - Preflights the chosen PHP-FPM socket (`php`); if it is missing,
///      exits 1 listing the installed versions, before anything is written
///    - With `setup`: resolves the profile and runs the WP-CLI preflight
///      (`wp cli version`, PHP `mysqli`, timezone) as `www-data`; before
///      anything is created, exits 1 listing every profile error or the
///      first failed check (only the shared WP-CLI state dir may be created)
///    - Displays SSL warnings if applicable
///
/// 2. **Nginx Setup**
///    - Creates HTTP configuration
///    - Validates configuration syntax
///
/// 3. **Directory Creation**
///    - Creates site root directory
///    - Sets ownership to www-data:www-data
///    - Creates SSL directory if needed
///
/// 4. **SSL Configuration** (if enabled)
///    - Generates Let's Encrypt certificates
///    - Updates Nginx config with HTTPS
///
/// 5. **WordPress Installation** (unless disabled)
///    - Downloads and extracts WordPress
///    - Creates MySQL database
///    - Generates wp-config.php (debug logging on, `FS_METHOD` direct)
///    - Creates the `wp-content/uploads` directory WordPress does not ship
///
/// 6. **Finalization**
///    - Re-applies web server ownership to every file just written
///    - With `setup`: runs `wp core install` and the profile's options as
///      `www-data` (URL `https://` iff `ssl`); a failure reverts the spawn
///    - Reloads Nginx service
///    - With `setup`: prints the login URL, user and (if generated) password
///
/// # Rollback Behavior
///
/// If any step fails, the function:
/// 1. Stops execution immediately
/// 2. Reverts all completed steps in reverse order
/// 3. Exits the process with status code 1
///
/// # Directory Structure Created
///
/// ```text
/// /var/www/html/{site_name}/        # Site root
/// ├── (WordPress files)              # If WordPress enabled
/// │   └── wp-content/uploads/        # Created here, not shipped by WordPress
/// └── index.html                     # If static site
///
/// /etc/nginx/conf.d/{site_name}.conf # Nginx config
///
/// /etc/nginx/ssl/{site_name}/        # If SSL enabled
/// ├── privkey.pem                    # Private key
/// └── fullchain.pem                  # Certificate chain
/// ```
///
/// # Permissions
///
/// - Site directory: 777 (www-data:www-data ownership, applied recursively to
///   every file once the last one is written)
/// - `wp-content/uploads`: 777 (www-data:www-data ownership)
/// - SSL directory: 750 (current_user:root ownership)
/// - Configuration files: Created with default umask
///
/// # Panics
///
/// This function will exit the process with status code 1 if:
/// - Nginx configuration validation fails
/// - Site name validation fails
/// - Any critical step in the site creation process fails
///
/// # Example
///
/// ```no_run
/// // Create a WordPress site with SSL
/// spawn_site("example.local", true, Some(DownloadUrl::default()), PhpVersion::default_version(), None);
///
/// // Create a static site without SSL or WordPress, served by PHP-FPM 8.3
/// // (static sites still need a live PHP-FPM socket)
/// let php = PhpVersion::parse("8.3").expect("8.3 is a valid PHP version");
/// spawn_site("static.local", false, None, php, None);
///
/// // Create a fully installed WordPress site (no wizard)
/// let setup = NamedProfile { name: "default".into(), profile: SetupProfile::default() };
/// spawn_site("wp.local", false, Some(DownloadUrl::default()), php, Some(setup));
/// ```
///
/// # See Also
///
/// * [`delete_site`] - To remove a created site
/// * [`deactivate_site`] - To temporarily disable a site
pub fn spawn_site(
    site_name: &str,
    ssl: bool,
    wordpress: Option<DownloadUrl>,
    php: PhpVersion,
    setup: Option<NamedProfile>,
) {
    println!("Preparing to create site: {}", site_name);
    println!();
    // Phase 1: Pre-validation
    validate_nginx_configuration().unwrap_or_else(|e| {
        eprintln!("✗ Nginx configuration validation failed before spawning a new site.");
        eprintln!("Make sure Nginx configuration is okay, since nginx reloads is required.");
        eprintln!("Nginx error: \n{}", e);
        process::exit(1);
    });

    if !validate_site_name(site_name) {
        eprintln!("✗ Invalid site name: {}", site_name);
        process::exit(1);
    }

    // Initialize tracking for rollback
    let mut steps_completed: Vec<SpawnSteps> = Vec::new();

    // Create Nginx configuration object
    let nginx_config = build_spawn_config(site_name, ssl, php);
    if check_if_site_exists(&nginx_config) {
        eprintln!(
            "✗ Site '{}' seems to already exist. Cannot continue.",
            site_name
        );
        process::exit(1);
    }
    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    if let Some(lines) = deactivated_spawn_refusal(site_name, &configs) {
        refuse(&lines);
    }
    nginx_config.validate().unwrap_or_else(|e| {
        eprintln!("✗ Validation failed: {}", e);
        process::exit(1);
    });
    exit_on_name_conflict(
        site_name,
        NewSiteAction::Spawn {
            wp: wordpress.is_some(),
        },
    );
    exit_unless_fpm_available(nginx_config.php_version);
    let setup = setup.map(|profile| prepare_spawn_setup(&profile, site_name, &nginx_config));

    if ssl {
        ssl::print_ssl_warning(site_name);
    }

    match &wordpress {
        Some(url) => println!(
            "WordPress will be installed on this site (downloaded from {}).",
            url.host()
        ),
        None => println!("WordPress will not be installed on this site."),
    }

    // Phase 2: Create HTTP configuration
    match create_nginx_file(
        nginx_config.nginx_config_file_path.as_str(),
        &nginx_config.generate_config(nginx::config::NginxProtocol::Http),
    ) {
        Ok(()) => {
            println!("✓ Nginx configuration file for HTTP created successfully");
            steps_completed.push(SpawnSteps::CreateNginxConfig);
        }
        Err(e) => {
            eprintln!(
                "✗ Failed to create Nginx configuration file for HTTP: {}",
                e
            );
            process::exit(1);
        }
    }

    // Phase 3: Create site directory
    match sites::create_directory_if_not_exists(nginx_config.root.as_str(), Some(0o777)) {
        Ok(()) => {
            // Hand the directory to the web server up front so a static site is
            // already writable; the tree is re-owned after every file is written.
            if let Err(e) = sites::set_web_server_ownership(nginx_config.root.as_str()) {
                eprintln!("✗ Failed to set Sites directory ownership: {}", e);
                sites::remove_directory(nginx_config.root.as_str()).unwrap_or(());
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
            println!("✓ Site directory created successfully");
            steps_completed.push(SpawnSteps::CreateSiteDirectory);
        }
        Err(e) => {
            eprintln!("✗ Failed to create site directory: {}", e);
            revert_site_spawn(site_name, &steps_completed, &nginx_config);
        }
    }

    // Validate Nginx config after HTTP setup
    validate_nginx_configuration().unwrap_or_else(|e| {
        eprintln!(
            "✗ Nginx configuration validation failed after creating HTTP config. \n{}",
            e
        );
        revert_site_spawn(site_name, &steps_completed, &nginx_config);
    });

    // Nginx reload is needed for the site to be accessible at least by HTTP (Required for SSL generation)
    reload_nginx().unwrap_or_else(|e| {
        eprintln!("✗ Failed to reload Nginx: {}", e);
        revert_site_spawn(site_name, &steps_completed, &nginx_config);
    });
    // Phase 4: SSL setup (if enabled)
    if let Some(ssl_root) = &nginx_config.ssl_root {
        println!("SSL will be enabled for this site.");

        // Create SSL directory
        match sites::create_directory_if_not_exists(ssl_root, Some(0o750)) {
            Ok(()) => {
                println!("✓ SSL directory created successfully");
                steps_completed.push(SpawnSteps::CreateSSLDirectory);
            }
            Err(e) => {
                eprintln!("✗ Failed to create SSL directory: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }
        match ssl::is_registered_with_acme(site_name) {
            Ok(registered_before) => {
                steps_completed.push(SpawnSteps::AcmeRegistration { registered_before })
            }
            Err(e) => {
                eprintln!("✗ SSL generation failed: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }
        match ssl::generate_ssl(&nginx_config) {
            Ok(()) => {
                println!("✓ SSL certificates generated and installed successfully");
                steps_completed.push(SpawnSteps::CreateSSL);
                let https_config =
                    nginx_config.generate_config(nginx::config::NginxProtocol::Https);
                match append_to_nginx_file(&nginx_config.nginx_config_file_path, &https_config) {
                    Ok(()) => {
                        println!("✓ Nginx configuration file updated for HTTPS successfully");
                        steps_completed.push(SpawnSteps::CreateNginxConfigWithSSL);
                    }
                    Err(e) => {
                        eprintln!(
                            "✗ Failed to update Nginx configuration file for HTTPS: {}",
                            e
                        );
                        revert_site_spawn(site_name, &steps_completed, &nginx_config);
                    }
                }
            }
            Err(e) => {
                eprintln!("✗ SSL generation failed: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }
        validate_nginx_configuration().unwrap_or_else(|e| {
            eprintln!(
                "✗ Nginx configuration validation failed after creating HTTPS config. \n{}",
                e
            );
            revert_site_spawn(site_name, &steps_completed, &nginx_config);
        });
        // Change ownership of SSL directory to current user:root
        let current_user = get_sudo_user();
        sites::set_path_owner_recursive(Some(&current_user), Some("root"), ssl_root).unwrap_or(());
    }
    if let Some(url) = &wordpress {
        println!("Installing WordPress on the site.");

        // Download and extract WordPress
        match sites::put_wordpress_in_site_directory(nginx_config.root.as_str(), url) {
            Ok(()) => {
                println!("✓ WordPress installed successfully in site directory");
            }
            Err(e) => {
                eprintln!("✗ Failed to install WordPress: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }

        // Create database for WordPress site
        let db_name = db::create_db_name(site_name);
        println!("Creating database '{}'...", db_name);
        match db::create_wordpress_database(&db_name, false) {
            Ok(db_name) => {
                println!("✓ Database created successfully: {}", db_name);
                steps_completed.push(SpawnSteps::CreateDatabase(db_name.clone()));
            }
            Err(e) => {
                eprintln!("✗ Failed to create database: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }

        // Create WordPress configuration file
        match sites::create_wp_config_file(
            &nginx_config.root,
            &db_name,
            DB_USER,
            DB_PASSWORD,
            DB_HOST,
            DB_CHARSET,
        ) {
            Ok(()) => {
                println!("✓ WordPress configuration file created successfully");
                steps_completed.push(SpawnSteps::CreateWPConfigFile);
            }
            Err(e) => {
                eprintln!("✗ Failed to create wp-config.php file: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }

        // WordPress ships no uploads directory and cannot create one itself while
        // the tree still belongs to root, so create it before handing the site over.
        match sites::create_wp_uploads_directory(&nginx_config.root) {
            Ok(()) => {
                println!("✓ WordPress uploads directory created successfully");
            }
            Err(e) => {
                eprintln!("✗ Failed to create WordPress uploads directory: {}", e);
                revert_site_spawn(site_name, &steps_completed, &nginx_config);
            }
        }
    } else {
        // Create default index.html for static site
        let path = format!("{}/index.html", nginx_config.root);
        create_file_with_content_if_not_exists(&path, HTML_DEFAULT_INDEX_FILE, None).unwrap_or(());
    }

    // Hand the finished tree to the web server. Everything above was written by
    // root, and PHP-FPM must own it to write uploads, plugins, themes, and
    // debug.log.
    if let Err(e) = sites::set_web_server_ownership(&nginx_config.root) {
        eprintln!("✗ Failed to set site directory ownership: {}", e);
        revert_site_spawn(site_name, &steps_completed, &nginx_config);
    }
    println!("✓ Site files ownership set to {}", WEB_SERVER_USER);

    // Setup needs the DB, wp-config.php and www-data ownership, all done above.
    let setup_url = setup
        .as_ref()
        .map(|prepared| run_spawn_setup_or_revert(prepared, ssl, &steps_completed, &nginx_config));

    // Phase 6: Reload Nginx to apply changes
    reload_nginx().unwrap_or_else(|e| {
        eprintln!("✗ Failed to reload Nginx: {}", e);
        revert_site_spawn(site_name, &steps_completed, &nginx_config);
    });
    if let (Some(prepared), Some(url)) = (&setup, &setup_url) {
        print_setup_summary(prepared, url);
    }
}

/// `spawn --setup` preflight, before any mutation: resolves `profile` for
/// the site and checks WP-CLI with
/// the site's PHP version. Exits 1 on failure (see
/// [`crate::cli::setup::prepare_setup`]).
///
/// # Arguments
///
/// * `profile` - Raw setup profile and its name.
/// * `site_name` - Validated site name.
/// * `nginx_config` - The spawn's config (site root and PHP version).
fn prepare_spawn_setup(
    profile: &NamedProfile,
    site_name: &str,
    nginx_config: &nginx::config::NginxConfig,
) -> PreparedSetup {
    prepare_setup(
        &profile.profile,
        &profile.name,
        site_name,
        Path::new(&nginx_config.root),
        nginx_config.php_version,
        SetupCommand::Spawn,
    )
}

/// Runs the WordPress setup of a spawn; on failure prints the failed step
/// and its cause, then reverts the whole spawn (which exits 1).
///
/// # Arguments
///
/// * `prepared` - From [`prepare_spawn_setup`].
/// * `ssl` - Whether `--ssl` was used (it succeeded if we got here).
/// * `steps` - Spawn steps completed so far, for the rollback.
/// * `nginx_config` - The spawn's config, for the rollback.
///
/// # Returns
///
/// The URL WordPress was installed with.
fn run_spawn_setup_or_revert(
    prepared: &PreparedSetup,
    ssl: bool,
    steps: &[SpawnSteps],
    nginx_config: &nginx::config::NginxConfig,
) -> crate::utils::wp_setup::SiteUrl {
    let url = spawn_setup_url(&nginx_config.site_name, ssl);
    if let Err(e) = run_spawn_setup(prepared, &url) {
        print_setup_failure(prepared, &e);
        revert_site_spawn(&nginx_config.site_name, steps, nginx_config);
    }
    url
}

/// Stops acme.sh renewals for a site being deleted.
///
/// Asks acme.sh first, so a domain that was never registered — or was
/// already unregistered, e.g. by a failed `update --ssl` — is not reported as
/// a failure. acme.sh's own "not issued" / "already removed" answers are
/// tolerated too (acme.sh releases without `--info` fall back to a layout
/// guess that may miss). A host without acme.sh (only needed for `--ssl`)
/// has nothing registered, unless root's acme.sh home still holds the
/// domain's conf (see
/// [`crate::utils::ssl::is_registered_with_acme_if_installed`]): that fails
/// the step rather than leave a renewal behind silently.
///
/// # Arguments
///
/// * `site_name` - The site being deleted.
///
/// # Returns
///
/// * `Ok(true)` - The domain was unregistered
/// * `Ok(false)` - The domain was not registered (or acme.sh is not
///   installed and holds no state for it)
/// * `Err(String)` - acme.sh could not be run (other than not installed, or
///   not installed but the domain conf exists), or `--remove` failed
fn unregister_deleted_site_from_acme(site_name: &str) -> Result<bool, String> {
    if !ssl::is_registered_with_acme_if_installed(site_name)? {
        return Ok(false);
    }
    match remove_site_from_acme(site_name) {
        Ok(()) => Ok(true),
        Err(e) if is_acme_not_registered_error(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether an `acme.sh --remove` error only says the domain is not
/// registered (never issued, or already removed).
///
/// # Arguments
///
/// * `error` - The error from [`remove_site_from_acme`].
///
/// # Returns
///
/// `true` for acme.sh's "is not an issued domain" / "has already been
/// removed" messages.
fn is_acme_not_registered_error(error: &str) -> bool {
    error.contains("is not an issued domain") || error.contains("has already been removed")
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
fn deactivated_spawn_refusal(site_name: &str, configs: &SiteConfigs) -> Option<Vec<String>> {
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

/// What a name-conflict preflight protects ([`exit_on_name_conflict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewSiteAction {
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

/// Exits `1` before any change when `site_name` clashes with another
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
fn exit_on_name_conflict(site_name: &str, action: NewSiteAction) {
    let (check_case, needs_db) = match action {
        NewSiteAction::Spawn { wp } => (true, wp),
        NewSiteAction::AddWordPress => (false, true),
    };
    let configured = config_site_names(NGINX_CONF_D_PATH).unwrap_or_else(|e| {
        refuse(&[format!(
            "✗ Cannot {} '{site_name}': cannot check other sites' configs: {e}",
            action.label()
        )])
    });
    if let Some(conflict) = name_conflict(site_name, &configured, check_case, needs_db) {
        refuse(&name_conflict_refusal(site_name, action, &conflict));
    }
}

/// Message for [`exit_on_name_conflict`].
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

/// Handles `delete` of a site name with no e2sp config
/// ([`no_config_delete_decision`]): exits `0` when nothing of it exists,
/// exits `1` listing its leftovers unless `force`, and returns (so `delete`
/// removes them) when `force` is set.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `nginx_config` - Its paths (root, SSL dir).
/// * `configured` - Site names of every config in `conf.d`.
/// * `force` - `delete --force` was given.
///
/// A config whose name differs only in letter case (a site created before
/// names were lowercased) always refuses, `force` or not: e2sp never acts
/// on it.
fn exit_unless_leftovers_forced(
    site_name: &str,
    nginx_config: &nginx::config::NginxConfig,
    configured: &Result<Vec<String>, String>,
    force: bool,
) {
    if let Some(lines) = case_variant_lines(site_name, configured) {
        refuse(&lines);
    }
    let leftovers = find_leftovers(
        site_name,
        &nginx_config.root,
        nginx_config.ssl_root.as_deref(),
        &db::create_db_name(site_name),
        configured,
    );
    match no_config_delete_decision(&leftovers, force) {
        NoConfigDelete::NothingToDelete => {
            println!("✓ Site '{site_name}' does not exist; nothing to delete.");
            // Only a database another site maps to can be left: inform, keep it.
            for leftover in &leftovers {
                println!("  Note: {leftover}.");
            }
            process::exit(0);
        }
        NoConfigDelete::Refuse => refuse(&leftovers_refusal(site_name, &leftovers)),
        NoConfigDelete::CleanLeftovers => {
            exit_if_dirs_used_elsewhere(site_name, nginx_config);
            println!(
                "⚠ Site '{site_name}' has no e2sp Nginx config; removing its leftovers (--force)."
            );
        }
    }
}

/// Exits `1` with [`case_variant_refusal`] when a config in `conf.d` differs
/// from `site_name` only in letter case (a legacy mixed-case site). Used where
/// a command found no config of its own (`deactivate`, `activate`, `update`),
/// so it names the site the operator most likely meant instead of reporting
/// "nothing to do" or "does not exist". An unreadable `conf.d` adds no hint
/// (the command changes nothing either way).
///
/// # Arguments
///
/// * `site_name` - The (lowercase) site.
fn exit_on_case_variant(site_name: &str) {
    if let Some(lines) = case_variant_lines(site_name, &config_site_names(NGINX_CONF_D_PATH)) {
        refuse(&lines);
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

/// Message for `delete` refusing leftovers of a site without an e2sp config.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `leftovers` - What was found (non-empty).
fn leftovers_refusal(site_name: &str, leftovers: &[Leftover]) -> Vec<String> {
    let mut lines = vec![format!(
        "✗ Site '{site_name}' does not exist (no e2sp Nginx config), but leftovers were found:"
    )];
    lines.extend(leftovers.iter().map(|l| format!("  - {l}")));
    lines
        .push("  They may belong to a site e2sp does not manage; nothing was changed.".to_string());
    lines.push(format!(
        "  To remove them anyway: e2sp delete {site_name} --force"
    ));
    lines
}

/// Prints `lines` to stderr and exits with status `1` (a command refused to
/// act; nothing was changed).
///
/// # Arguments
///
/// * `lines` - The `✗` message and its hints.
fn refuse(lines: &[String]) -> ! {
    for line in lines {
        eprintln!("{line}");
    }
    process::exit(1);
}

/// Message for a command refusing a config without e2sp's marker.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `verb` - The refused command (`delete`, `activate`, `deactivate`).
/// * `path` - The unmanaged config file.
fn unmanaged_refusal(site_name: &str, verb: &str, path: &str) -> Vec<String> {
    vec![
        format!("✗ Site '{site_name}' is not managed by e2sp. Cannot {verb}."),
        format!(
            "  '{path}' has no e2sp marker (or is not a readable regular file); nothing was changed."
        ),
    ]
}

/// Message for a rename refused because its target already exists.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `verb` - The refused command (`activate`, `deactivate`).
/// * `source` - The config that would be renamed.
/// * `target` - The existing config the rename would overwrite.
fn target_exists_refusal(site_name: &str, verb: &str, source: &str, target: &str) -> Vec<String> {
    vec![
        format!(
            "✗ Site '{site_name}' has both '{source}' and '{target}'. Cannot {verb} without overwriting '{target}'."
        ),
        "  Remove or merge one of them by hand; nothing was changed.".to_string(),
    ]
}

/// Result of one successful `delete` step.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StepDone {
    /// The resource was removed.
    Removed,
    /// Nothing was removed, for the given (`✓`) reason.
    Skipped(String),
}

/// Prints `label...` and the step's outcome (`ok` / `failed` plus a `✓`
/// note or `✗` error), in `delete`'s output style.
///
/// # Arguments
///
/// * `label` - What the step does, e.g. `Attempting to remove SSL files`.
/// * `result` - The step's outcome; `Err` holds the `✗` message.
///
/// # Returns
///
/// `true` when the step succeeded (removed or skipped).
fn report_delete_step(label: &str, result: Result<StepDone, String>) -> bool {
    print!("{label}...");
    match result {
        Ok(done) => {
            println!("{}", " ok".bright_green());
            if let StepDone::Skipped(note) = done {
                println!("✓ {note}");
            }
            true
        }
        Err(e) => {
            println!("{}", " failed".bright_red());
            eprintln!("✗ {e}");
            false
        }
    }
}

/// Removes a site's managed config files during `delete` (continues on
/// failure, like the other `delete` steps).
///
/// # Arguments
///
/// * `configs` - The site's inspected configs.
/// * `roles` - The managed configs to remove ([`delete_decision`]); empty
///   when the site has no config.
///
/// # Returns
///
/// `true` when every removal succeeded.
fn remove_site_configs(configs: &SiteConfigs, roles: &[ConfigRole]) -> bool {
    if roles.is_empty() {
        return report_delete_step(
            "Attempting to remove Nginx configuration",
            Ok(StepDone::Skipped(
                "No Nginx configuration found, skipping removal.".into(),
            )),
        );
    }
    let mut ok = true;
    for &role in roles {
        let path = configs.path(role);
        let result = sites::remove_file(path)
            .map(|()| StepDone::Removed)
            .map_err(|e| format!("Failed to remove Nginx configuration file: {e}"));
        ok &= report_delete_step(
            &format!("Attempting to remove Nginx configuration '{path}'"),
            result,
        );
    }
    ok
}

/// `delete`'s acme.sh step: stops renewals (see
/// [`unregister_deleted_site_from_acme`]).
///
/// # Arguments
///
/// * `site_name` - The site.
fn unregister_acme_step(site_name: &str) -> Result<StepDone, String> {
    match unregister_deleted_site_from_acme(site_name) {
        Ok(true) => Ok(StepDone::Removed),
        Ok(false) => Ok(StepDone::Skipped(
            "Site is not registered with acme, skipping removal.".into(),
        )),
        Err(e) => Err(format!("Failed to remove site from acme: {e}")),
    }
}

/// `delete`'s SSL step: removes the SSL directory if there is one.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory, if known.
fn remove_ssl_dir_step(ssl_root: Option<&str>) -> Result<StepDone, String> {
    let absent = || StepDone::Skipped("No SSL directory found, skipping removal.".into());
    let Some(dir) = ssl_root else {
        return Ok(absent());
    };
    match sites::remove_directory_if_present(dir) {
        Ok(true) => Ok(StepDone::Removed),
        Ok(false) => Ok(absent()),
        Err(e) => Err(format!("Failed to remove SSL directory: {e}")),
    }
}

/// `delete`'s database step: drops `db_name` unless another configured site
/// that may use a database (not a proven static site, see
/// [`site_may_use_db`]) maps to the same name ([`db_drop_decision`]) or that
/// cannot be checked.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `db_name` - Its database name.
/// * `configured` - Site names of every config in `conf.d`.
fn drop_database_step(
    site_name: &str,
    db_name: &str,
    configured: &Result<Vec<String>, String>,
) -> Result<StepDone, String> {
    match db_drop_decision(site_name, configured, site_may_use_db) {
        DbDrop::Drop => db::drop_database(db_name)
            .map(|()| StepDone::Removed)
            .map_err(|e| format!("Failed to drop database '{db_name}': {e}")),
        DbDrop::KeepShared(sites) => Ok(StepDone::Skipped(format!(
            "Database '{db_name}' is used by site '{}'; not dropped.",
            sites.join("', '")
        ))),
        DbDrop::KeepUnknown(e) => Err(format!(
            "Database '{db_name}' not dropped: cannot check which sites use it: {e}"
        )),
    }
}

/// A directory `delete` would remove, and the other configs that use it
/// ([`dir_users`]; `Err` when that could not be checked).
type DirUse = (String, Result<Vec<String>, String>);

/// Exits `1` before any change when another config uses the site root or
/// SSL directory `delete` would remove, or that cannot be checked (fail
/// closed): removing it would break that config (a missing certificate
/// fails `nginx -t`) after the database was already dropped. Checks
/// everything nginx loads (`nginx -T`: includes, `sites-enabled`, paths
/// relative to `/etc/nginx`) plus the `conf.d` configs, deactivated ones
/// included.
///
/// # Arguments
///
/// * `site_name` - The site (its own configs are ignored).
/// * `nginx_config` - Its paths (root, SSL dir, active config).
fn exit_if_dirs_used_elsewhere(site_name: &str, nginx_config: &nginx::config::NginxConfig) {
    let dirs: Vec<&str> = [
        Some(nginx_config.root.as_str()),
        nginx_config.ssl_root.as_deref(),
    ]
    .into_iter()
    .flatten()
    // Only what exists would be removed (a dangling symlink counts).
    .filter(|dir| fs::symlink_metadata(dir).is_ok())
    .collect();
    if dirs.is_empty() {
        return;
    }
    let dump = dump_nginx_configuration();
    let own_path = nginx_config.nginx_config_file_path.as_str();
    // Unreadable or absent: no section is skipped as the site's own.
    let own_content = fs::read_to_string(own_path).ok();
    let own = own_content.as_deref().map(|content| (own_path, content));
    let uses: Vec<DirUse> = dirs
        .into_iter()
        .map(|dir| (dir.to_string(), dir_users(site_name, dir, &dump, own)))
        .collect();
    if let Some(lines) = dirs_in_use_refusal(site_name, &uses) {
        refuse(&lines);
    }
}

/// The configs that use `dir`: files in the `nginx -T` dump (the site's own
/// active config skipped) and other sites' configs in `conf.d`, sorted and
/// deduplicated.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `dir` - The directory about to be removed.
/// * `dump` - [`dump_nginx_configuration`]'s result.
/// * `own` - The site's own active config `(path, content)`, if readable.
///
/// # Errors
///
/// `nginx -T` failed or a `conf.d` config could not be read.
fn dir_users(
    site_name: &str,
    dir: &str,
    dump: &Result<String, String>,
    own: Option<(&str, &str)>,
) -> Result<Vec<String>, String> {
    let dump = dump.as_ref().map_err(|e| e.replace('\n', " "))?;
    let mut users = dump_files_referencing(dump, own, dir, NGINX_CONF_PREFIX);
    users.extend(configs_referencing(
        NGINX_CONF_D_PATH,
        site_name,
        dir,
        NGINX_CONF_PREFIX,
    )?);
    users.sort();
    users.dedup();
    Ok(users)
}

/// Message for [`exit_if_dirs_used_elsewhere`] (pure).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `uses` - Each existing directory and who references it.
///
/// # Returns
///
/// `None` when no directory is referenced and every check succeeded.
fn dirs_in_use_refusal(site_name: &str, uses: &[DirUse]) -> Option<Vec<String>> {
    let details: Vec<String> = uses
        .iter()
        .filter_map(|(dir, users)| match users {
            Ok(configs) if configs.is_empty() => None,
            Ok(configs) => Some(format!("  - {dir} is used by {}", configs.join(", "))),
            Err(e) => Some(format!("  - {dir}: cannot check which configs use it: {e}")),
        })
        .collect();
    if details.is_empty() {
        return None;
    }
    let mut lines = vec![format!(
        "✗ Cannot delete site '{site_name}': another Nginx config uses its files:"
    )];
    lines.extend(details);
    lines.push("  Removing them would break that config; nothing was changed.".to_string());
    lines.push(format!(
        "  Point that config elsewhere (or remove it), then re-run `e2sp delete {site_name}`."
    ));
    Some(lines)
}

/// Message for a `delete` whose final `nginx -t` failed (Nginx is not
/// reloaded).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `nginx_error` - The validation error.
/// * `step_failed` - A removal step also failed (adds
///   [`partial_delete_message`]).
fn invalid_after_delete_lines(
    site_name: &str,
    nginx_error: &str,
    step_failed: bool,
) -> Vec<String> {
    let mut lines = vec![
        format!(
            "✗ Nginx configuration is invalid after deleting site '{site_name}'; Nginx was not reloaded."
        ),
        format!("Nginx error: \n{nginx_error}"),
        "  Fix the configuration until `nginx -t` passes, then reload Nginx.".to_string(),
    ];
    if step_failed {
        lines.push(partial_delete_message(site_name));
    }
    lines
}

/// Message for a `delete` that finished with failed steps.
///
/// # Arguments
///
/// * `site_name` - The site.
fn partial_delete_message(site_name: &str) -> String {
    format!(
        "✗ Site '{site_name}' was only partially deleted: fix the errors above and re-run `e2sp delete {site_name}` (add --force once its config is gone)."
    )
}

/// The two config renames: `deactivate` (`.conf` → `.conf.deactivated`) and
/// `activate` (the reverse).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiteToggle {
    /// `e2sp deactivate`.
    Deactivate,
    /// `e2sp activate`.
    Activate,
}

impl SiteToggle {
    /// The command name, as used in messages.
    fn verb(self) -> &'static str {
        match self {
            Self::Deactivate => "deactivate",
            Self::Activate => "activate",
        }
    }

    /// The config renamed away from.
    fn source(self) -> ConfigRole {
        match self {
            Self::Deactivate => ConfigRole::Active,
            Self::Activate => ConfigRole::Deactivated,
        }
    }

    /// The config renamed to.
    fn target(self) -> ConfigRole {
        match self {
            Self::Deactivate => ConfigRole::Deactivated,
            Self::Activate => ConfigRole::Active,
        }
    }
}

/// Whether neither of the site's own configs exists (pure): only then may a
/// letter-case variant be the site the operator meant
/// (`exit_on_case_variant`); an already (de)activated site is not.
///
/// # Arguments
///
/// * `configs` - The site's inspected configs.
fn has_no_config(configs: &SiteConfigs) -> bool {
    configs.active == ConfigFileState::Absent && configs.deactivated == ConfigFileState::Absent
}

/// Renames a site's config for `toggle` if [`rename_decision`] allows it.
///
/// Exits `0` when there is nothing to rename (unchanged behaviour) and `1`,
/// before renaming, when the source is not managed by e2sp or the target
/// already exists (the rename would overwrite it) or the rename fails. With
/// neither own config present but a config differing only in letter case (a
/// legacy site), it exits `1` with a hint (see `exit_on_case_variant`).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `configs` - The site's inspected configs.
/// * `toggle` - Which rename.
fn toggle_site_config(site_name: &str, configs: &SiteConfigs, toggle: SiteToggle) {
    let (verb, source, target) = (
        toggle.verb(),
        configs.path(toggle.source()),
        configs.path(toggle.target()),
    );
    match rename_decision(
        configs.state(toggle.source()),
        configs.state(toggle.target()),
    ) {
        RenameDecision::Rename => {}
        RenameDecision::NothingToDo => {
            if has_no_config(configs) {
                exit_on_case_variant(site_name);
            }
            println!("Nothing to {verb} for site '{site_name}'.");
            process::exit(0);
        }
        RenameDecision::RefuseUnmanaged => refuse(&unmanaged_refusal(site_name, verb, source)),
        RenameDecision::RefuseTargetExists => {
            refuse(&target_exists_refusal(site_name, verb, source, target))
        }
    }
    // No-overwrite rename: a target created since the check is never clobbered.
    if let Err(e) = rename_noreplace(Path::new(source), Path::new(target)) {
        eprintln!("✗ Failed to {verb} site '{site_name}': {e}");
        process::exit(1);
    }
    println!("✓ Site '{site_name}' {verb}d successfully.");
}

/// Deletes an existing site and all its associated resources.
///
/// This function performs a complete cleanup of a site, including:
/// - Removing the site's root directory and all files
/// - Deleting Nginx configuration files
/// - Removing SSL certificates and directories
/// - Dropping the associated MySQL database
///
/// The function attempts to remove all resources even if some operations fail,
/// logging errors for failed operations but continuing with the cleanup process.
///
/// # Arguments
///
/// * `site_name` - The name of the site to delete.
/// * `force` - `--force`: when the site has no e2sp config, remove its
///   leftovers anyway. Never overrides an unmanaged-config refusal.
///
/// # Process Flow
///
/// 1. **Pre-validation**: Ensures Nginx configuration is valid and the site
///    is managed by e2sp ([`delete_decision`]): if `{site_name}.conf` or
///    `{site_name}.conf.deactivated` exists without e2sp's marker (or cannot
///    be read), it refuses and nothing is removed. With no config at all it
///    exits `0` if nothing of the site exists, else lists the leftovers and
///    exits `1` unless `force` (see `exit_unless_leftovers_forced`). It
///    also refuses when another config uses the site root or SSL directory
///    (see `exit_if_dirs_used_elsewhere`)
/// 2. **Resource Removal**: Attempts to delete (continues on failure):
///    - Site root directory (`/var/www/html/{site_name}`)
///    - Every managed Nginx config (`/etc/nginx/conf.d/{site_name}.conf`
///      and/or `{site_name}.conf.deactivated`)
///    - SSL certificates (`/etc/nginx/ssl/{site_name}`)
///    - MySQL database (`wp_{site_name}`)
/// 3. **Post-validation**: Verifies Nginx configuration remains valid
/// 4. **Nginx Reload**: Applies configuration changes
///
/// # Error Recovery
///
/// Unlike site creation, deletion continues even if individual operations fail.
/// This ensures maximum cleanup even in error conditions. Failed operations
/// are logged, don't stop the overall deletion process, and make it exit `1`
/// at the end.
///
/// # Panics
///
/// This function will exit the process with status code 1 if:
/// - Initial Nginx configuration validation fails
/// - A config of the site is not managed by e2sp (nothing is touched)
/// - The site has no e2sp config but leftovers exist and `force` is unset,
///   or a config differing only in letter case exists (nothing is touched)
/// - Any removal step failed (after the other steps ran and Nginx was
///   validated and reloaded). A database another configured site maps to
///   is never dropped (not a failure) unless that site is a proven static
///   e2sp site ([`site_may_use_db`]); if that cannot be checked, it is kept
///   and counts as a failure
/// - Another config in `conf.d` references the site root or SSL directory
///   it would remove, or that cannot be checked (nothing is touched; see
///   `exit_if_dirs_used_elsewhere`)
/// - Nginx configuration validation fails after deletion (Nginx is not
///   reloaded; the partial-delete message is added when a step also failed)
/// - Nginx reload fails after deletion
///
/// # Safety
///
/// ⚠️ **Warning**: This operation is destructive and cannot be undone.
/// All site data, including:
/// - WordPress files and uploads
/// - Database content
/// - SSL certificates
/// - Configuration files
///
/// will be permanently deleted.
///
/// # Example
///
/// ```no_run
/// // Delete a site and all its resources
/// delete_site("example.local", false);
/// ```
///
/// # See Also
///
/// * [`spawn_site`] - To create a new site
/// * [`deactivate_site`] - To temporarily disable without deletion
pub fn delete_site(site_name: &str, force: bool) {
    println!("Preparing to delete site: {}", site_name);
    print!("Validating Nginx configuration...");

    // Ensure Nginx is healthy before making changes
    validate_nginx_configuration().unwrap_or_else(|e| {
        println!("{}", " failed".bright_red());
        eprintln!("✗ Nginx configuration validation failed before deletion.");
        eprintln!("Make sure Nginx configuration is okay before deleting a site, since nginx reloads is required.");
        eprintln!("Nginx error: \n{}", e);
        process::exit(1);
    });
    println!("{}", " ok".bright_green());
    // Create config object to get paths
    let nginx_config = nginx::config::NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        true, // Assume SSL might be present
    );

    nginx_config.validate().unwrap_or_else(|e| {
        eprintln!("✗ Validation failed: {}", e);
        process::exit(1);
    });
    // Decide before removing anything, so a refusal leaves the site intact.
    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    // Every site configured in conf.d: guards shared DB names and case variants.
    let configured = config_site_names(NGINX_CONF_D_PATH);
    let managed_configs = match delete_decision(&configs) {
        DeleteDecision::Proceed(roles) => {
            exit_if_dirs_used_elsewhere(site_name, &nginx_config);
            roles
        }
        DeleteDecision::RefuseUnmanaged(role) => {
            refuse(&unmanaged_refusal(site_name, "delete", configs.path(role)))
        }
        DeleteDecision::NoConfig => {
            exit_unless_leftovers_forced(site_name, &nginx_config, &configured, force);
            Vec::new()
        }
    };

    // Attempt to remove all resources (continue on failure, report at the end)
    let db_name = db::create_db_name(site_name);
    let removed = [
        report_delete_step(
            "Attempting to delete site resources",
            sites::remove_directory(&nginx_config.root)
                .map(|()| StepDone::Removed)
                .map_err(|e| format!("Failed to remove site directory: {e}")),
        ),
        remove_site_configs(&configs, &managed_configs),
        report_delete_step(
            "Attempting to remove site from acme (Deactivate SSL renewal)",
            unregister_acme_step(site_name),
        ),
        report_delete_step(
            "Attempting to remove SSL files",
            remove_ssl_dir_step(nginx_config.ssl_root.as_deref()),
        ),
        report_delete_step(
            &format!("Attempting to drop database '{db_name}'"),
            drop_database_step(site_name, &db_name, &configured),
        ),
    ];

    // Validate configuration after changes; never reload an invalid one
    if let Err(e) = validate_nginx_configuration() {
        refuse(&invalid_after_delete_lines(
            site_name,
            &e,
            removed.contains(&false),
        ));
    }

    // Reload Nginx to apply changes
    reload_nginx().unwrap_or_else(|e| {
        eprintln!("✗ Failed to reload Nginx: {}", e);
        process::exit(1);
    });
    if removed.contains(&false) {
        eprintln!("{}", partial_delete_message(site_name));
        process::exit(1);
    }
}

/// Temporarily deactivates a site without deleting its resources.
///
/// This function disables a site by renaming its Nginx configuration file
/// to have a `.deactivated` extension, which prevents Nginx from loading it.
/// The site's files, database, and SSL certificates remain intact and can
/// be reactivated later using the `activate_site` function.
///
/// # Arguments
///
/// * `site_name` - The name of the site to deactivate.
///
/// # Behavior
///
/// - Validates Nginx configuration before making changes
/// - Refuses (exit 1, nothing changed) a `.conf` without e2sp's marker, or
///   when `.conf.deactivated` already exists (the rename would overwrite it)
/// - Renames the configuration file from `.conf` to `.conf.deactivated`
/// - Reloads Nginx to apply the changes
/// - Exits gracefully (status 0) if there is no `.conf` (already deactivated
///   or no such site), unless a config differing only in letter case exists
///   (a legacy site): then exits 1 with a hint
///
/// # File Operations
///
/// ```text
/// Before: /etc/nginx/conf.d/example.com.conf
/// After:  /etc/nginx/conf.d/example.com.conf.deactivated
/// ```
///
/// # Preserved Resources
///
/// The following remain untouched:
/// - Site files in `/var/www/html/{site_name}`
/// - MySQL database
/// - SSL certificates in `/etc/nginx/ssl/{site_name}`
/// - The renamed configuration file
///
/// # Use Cases
///
/// - Temporary maintenance windows
/// - Debugging site issues
/// - Staging sites that aren't currently needed
/// - Quick site suspension without data loss
///
/// # Panics
///
/// This function will exit the process with status code 1 if:
/// - Nginx configuration validation fails
/// - The config to rename is not managed by e2sp, or its target exists
/// - The rename operation fails
/// - Nginx reload fails
///
/// # Example
///
/// ```no_run
/// // Temporarily disable a site
/// deactivate_site("example.local");
/// // The site can later be reactivated with activate_site()
/// ```
///
/// # See Also
///
/// * [`activate_site`] - To re-enable the deactivated site
/// * [`delete_site`] - To permanently remove the site
pub fn deactivate_site(site_name: &str) {
    println!("Attempting to deactivate site: {}", site_name);

    // Validate Nginx before changes
    validate_nginx_configuration().unwrap_or_else(|e| {
        eprintln!("✗ Nginx configuration validation failed before deactivation.");
        eprintln!("Make sure Nginx configuration is okay, since nginx reloads is required.");
        eprintln!("Nginx error: \n{}", e);
        process::exit(1);
    });

    // Create config object to get paths
    let nginx_config = nginx::config::NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        false,
    );

    nginx_config.validate().unwrap_or_else(|e| {
        eprintln!("✗ Validation failed: {}", e);
        process::exit(1);
    });

    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    toggle_site_config(site_name, &configs, SiteToggle::Deactivate);

    // Reload Nginx to apply changes
    reload_nginx().unwrap_or_else(|e| {
        eprintln!("✗ Failed to reload Nginx: {}", e);
        process::exit(1);
    });
}

/// Reactivates a previously deactivated site.
///
/// This function re-enables a site that was previously deactivated by
/// renaming its configuration file back from `.conf.deactivated` to `.conf`,
/// allowing Nginx to load it again. All site resources (files, database,
/// SSL certificates) that were preserved during deactivation become
/// accessible again.
///
/// # Arguments
///
/// * `site_name` - The name of the site to activate.
///
/// # Behavior
///
/// - Validates Nginx configuration before making changes
/// - Refuses (exit 1, nothing changed) a `.conf.deactivated` without e2sp's
///   marker, or when `.conf` already exists (the rename would overwrite it)
/// - Renames the configuration file from `.conf.deactivated` back to `.conf`
/// - Reloads Nginx to apply the changes
/// - Exits gracefully (status 0) if there is no `.conf.deactivated` (already
///   active or no such site), unless a config differing only in letter case
///   exists (a legacy site): then exits 1 with a hint
///
/// # File Operations
///
/// ```text
/// Before: /etc/nginx/conf.d/example.com.conf.deactivated
/// After:  /etc/nginx/conf.d/example.com.conf
/// ```
///
/// # Prerequisites
///
/// The site must have been previously deactivated using [`deactivate_site`].
/// All original resources should still be present:
/// - Site files in `/var/www/html/{site_name}`
/// - MySQL database (if WordPress site)
/// - SSL certificates (if HTTPS enabled)
///
/// # Recovery Time
///
/// Activation is nearly instantaneous, requiring only:
/// 1. File rename operation
/// 2. Nginx configuration reload
///
/// The site becomes accessible immediately after Nginx reload completes.
///
/// # Panics
///
/// This function will exit the process with status code 1 if:
/// - Nginx configuration validation fails
/// - The config to rename is not managed by e2sp, or its target exists
/// - The rename operation fails
/// - Nginx reload fails
///
/// # Example
///
/// ```no_run
/// // Reactivate a previously deactivated site
/// activate_site("example.local");
/// ```
///
/// # See Also
///
/// * [`deactivate_site`] - To temporarily disable a site
/// * [`spawn_site`] - To create a new site
pub fn activate_site(site_name: &str) {
    println!("Attempting to activate site: {}", site_name);

    // Validate Nginx before changes
    validate_nginx_configuration().unwrap_or_else(|e| {
        eprintln!("✗ Nginx configuration validation failed before activation.");
        eprintln!("Make sure Nginx configuration is okay, since nginx reloads is required.");
        eprintln!("Nginx error: \n{}", e);
        process::exit(1);
    });

    // Create config object to get paths
    let nginx_config = nginx::config::NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        false,
    );

    nginx_config.validate().unwrap_or_else(|e| {
        eprintln!("✗ Validation failed: {}", e);
        process::exit(1);
    });

    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    toggle_site_config(site_name, &configs, SiteToggle::Activate);

    // Reload Nginx to apply changes
    reload_nginx().unwrap_or_else(|e| {
        eprintln!("✗ Failed to reload Nginx: {}", e);
        process::exit(1);
    });
}

/// Updates an existing site with new configurations.
///
/// Switches the site's PHP-FPM version, adds WordPress to a static site,
/// and/or enables SSL on a site that was created without it.
///
/// # Arguments
///
/// * `site_name` - The name of the site to update.
/// * `wordpress` - `Some(url)` (`--wp`) installs WordPress, downloaded from
///   `url` (wordpress.org or the configured mirror, validated by `main`
///   before any step), on an existing static site.
/// * `ssl` - If `true`, generates SSL certificates and enables HTTPS.
/// * `php` - If `Some`, rewrites every `fastcgi_pass` to that PHP-FPM version.
/// * `setup` - `Some(profile)` (`--setup`, loaded by `main` from `--profile`
///   / the config file or the built-ins) installs and configures WordPress
///   with WP-CLI after the other steps (see below).
///
/// # Behavior
///
/// Exits early (status `0`) if nothing is requested. Otherwise it validates the
/// site name and the current Nginx configuration, confirms the site exists,
/// is active and is managed by e2sp and its config is a regular file (not a symlink), backs
/// up its Nginx config, resolves the PHP version the update writes (`php`,
/// else the site's detected version; `ssl` or `setup` without `php` exits `1`
/// when it cannot be detected) and preflights its socket before any mutation.
/// With `setup` it also resolves the profile and runs the WP-CLI preflight
/// (PHP CLI of the resolved version) and, without `wp`, refuses a site that
/// has no `wp-config.php` or is already installed — all before any step.
/// Then it runs the requested steps in order PHP → WordPress → SSL:
///
/// - `php` → `update_with_php` rewrites the config's socket paths (skipped when
///   the site already uses that version), validates it and reverts on failure.
/// - `wp` → [`update_with_wordpress`] installs WordPress into the existing site
///   (failing safely if WordPress or its database already exist). It does not
///   touch the Nginx config.
/// - `ssl` → [`update_with_ssl`] issues Let's Encrypt certificates and appends
///   the HTTPS server block using the resolved PHP version, so both blocks
///   agree; it reverts the Nginx config on failure. It is skipped (and counts
///   as failed) when the PHP step failed, since its block would then disagree
///   with the HTTP block.
///
/// Otherwise each step reports its own errors and runs even if another failed.
/// Afterwards, if any successful step changed the Nginx config, the combined
/// result is validated (`nginx -t`) and Nginx is reloaded so the change takes
/// effect — even when another step failed. If that final validation fails,
/// or a failed step could not restore its own change, the config is restored
/// to the backup taken before any step ran, and Nginx is not reloaded.
///
/// `setup` runs last, only if every requested step succeeded and the final
/// Nginx apply went through (D13); otherwise it is skipped and the update
/// fails, printing a re-run command that can succeed as printed (see
/// `rerun_plan`). Its URL is `https` iff the pre-update config served HTTPS or the
/// `ssl` step succeeded. A failed setup is never reverted (see
/// [`crate::cli::setup::update::run_update_setup`]).
///
/// # Panics
///
/// Never panics; exits the process with status code `1` if the site name is
/// invalid, the Nginx configuration is invalid or unreadable, the site does
/// not exist, is deactivated or is not managed by e2sp, `ssl`/`php` would write a config
/// that is a symlink or not a regular file, `ssl` or `setup` needs
/// an undetectable PHP version, the needed PHP-FPM socket is missing,
/// WP-CLI or the setup profile fails the setup preflight, `setup` targets a
/// site without `wp-config.php` (and no `wp`) or an installed one,
/// any requested sub-step failed, the final Nginx validation/reload failed,
/// setup was skipped (a step or the reload failed), or a setup step failed
/// (nothing is reverted). Exits with `0` only when every requested step (setup included)
/// succeeded and any needed reload went through.
///
/// # Example
///
/// ```no_run
/// // Add WordPress to a static site
/// update_site("static.example.com", Some(DownloadUrl::default()), false, None, None);
///
/// // Enable SSL on an HTTP-only site, keeping its PHP version
/// update_site("http-only.example.com", None, true, None, None);
///
/// // Move a site to PHP-FPM 8.5
/// update_site("legacy.example.com", None, false, PhpVersion::parse("8.5").ok(), None);
///
/// // Add WordPress to a static site and install it (no wizard)
/// let setup = NamedProfile { name: "default".into(), profile: SetupProfile::default() };
/// update_site("static.example.com", Some(DownloadUrl::default()), false, None, Some(setup));
/// ```
pub fn update_site(
    site_name: &str,
    wordpress: Option<DownloadUrl>,
    ssl: bool,
    php: Option<PhpVersion>,
    setup: Option<NamedProfile>,
) {
    let wp = wordpress.is_some();
    if !update_requested(wp, ssl, php, setup.is_some()) {
        println!("No updates specified for site '{}'. Exiting.", site_name);
        process::exit(0);
    }
    if !validate_site_name(site_name) {
        eprintln!("✗ Invalid site name: {}", site_name);
        process::exit(1);
    }
    let base_config = build_spawn_config(site_name, ssl, PhpVersion::default_version());
    exit_unless_existing_managed_site(&base_config);
    if wp {
        exit_on_name_conflict(site_name, NewSiteAction::AddWordPress);
    }
    if writes_nginx_config(ssl, php) {
        exit_unless_regular_config_file(&base_config);
    }
    // Taken before any step runs, so the final gate can undo the combined result
    let pre_update_config =
        read_nginx_config_backup(&base_config).unwrap_or_else(|()| process::exit(1));
    let target = resolve_update_php(php, ssl, setup.is_some(), &pre_update_config);
    let nginx_config = build_spawn_config(site_name, ssl, target);
    let prepared = setup.map(|profile| prepare_update_setup_for(&profile, &nginx_config, wp));
    println!("Preparing to update site: {}", site_name);
    // Phase 2: Apply every requested sub-step, then reload and report once
    let steps = UpdateStep::requested(wp, ssl, php);
    let next = WpNextSteps::for_setup(prepared.is_some());
    let outcomes = run_update_steps(&steps, &nginx_config, next, wordpress.as_ref());
    let summary = UpdateSummary::from_outcomes(&outcomes);
    let apply = finish_update(&nginx_config, &pre_update_config, summary);
    let setup_code = prepared.map_or(0, |prepared| {
        let referenced = ssl_dir_referenced(&nginx_config);
        let after = AfterSteps::collect(&steps, &outcomes, apply, &pre_update_config, referenced);
        setup_after_update(&nginx_config, prepared, after)
    });
    let exit_code = summary.final_exit_code(apply).max(setup_code);
    exit_with_update_status(site_name, exit_code);
}

/// Whether `update` was asked to do anything (pure); `--setup` alone counts.
///
/// # Arguments
///
/// * `wp`, `ssl`, `php`, `setup` - The `update` flags.
fn update_requested(wp: bool, ssl: bool, php: Option<PhpVersion>, setup: bool) -> bool {
    wp || ssl || php.is_some() || setup
}

/// `update --setup` preflight for `nginx_config` (see
/// [`crate::cli::setup::update::prepare_update_setup`]; exits 1 on failure,
/// before any step).
///
/// # Arguments
///
/// * `profile` - Raw setup profile and its name.
/// * `nginx_config` - The update's config (site, root, resolved PHP version).
/// * `wp` - `--wp` was passed.
fn prepare_update_setup_for(
    profile: &NamedProfile,
    nginx_config: &nginx::config::NginxConfig,
    wp: bool,
) -> PreparedSetup {
    prepare_update_setup(
        &profile.profile,
        &profile.name,
        &nginx_config.site_name,
        Path::new(&nginx_config.root),
        nginx_config.php_version,
        wp,
    )
}

/// What the update steps left behind, as far as `--setup` cares (D13).
#[derive(Debug, Clone, PartialEq, Eq)]
struct AfterSteps {
    /// At least one requested step failed.
    any_step_failed: bool,
    /// The final Nginx apply succeeded or was not needed
    /// ([`NginxApply::succeeded`]).
    nginx_applied: bool,
    /// The pre-update config already served HTTPS.
    had_https_before: bool,
    /// Outcome of this update's `--ssl` step.
    ssl: SslOutcome,
    /// How to re-run when setup is skipped (see [`rerun_plan`]).
    rerun: Rerun,
}

impl AfterSteps {
    /// Collects the state from the update's results (pure).
    ///
    /// # Arguments
    ///
    /// * `steps` - The requested steps.
    /// * `outcomes` - Their outcomes, in the same order.
    /// * `apply` - Result of [`finish_update`].
    /// * `pre_update_config` - The site's Nginx config before any step ran.
    /// * `ssl_dir_referenced` - From [`ssl_dir_referenced`].
    fn collect(
        steps: &[UpdateStep],
        outcomes: &[UpdateStepOutcome],
        apply: NginxApply,
        pre_update_config: &str,
        ssl_dir_referenced: bool,
    ) -> Self {
        Self {
            any_step_failed: outcomes.iter().any(Result::is_err),
            nginx_applied: apply.succeeded(),
            had_https_before: config_has_https(pre_update_config),
            ssl: update_ssl_outcome(steps, outcomes),
            rerun: rerun_plan(steps, outcomes, apply, ssl_dir_referenced),
        }
    }
}

/// Whether the site's Nginx config on disk, as the update left it,
/// references its SSL directory (so its certificates must not be removed).
/// Fails safe: an unreadable config counts as referencing it.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
fn ssl_dir_referenced(nginx_config: &nginx::config::NginxConfig) -> bool {
    let Some(ssl_root) = &nginx_config.ssl_root else {
        return false;
    };
    fs::read_to_string(&nginx_config.nginx_config_file_path)
        .map_or(true, |config| config_references_path(&config, ssl_root))
}

/// Something the operator must do before the printed re-run command can
/// succeed, in the order it must be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RerunPrerequisite {
    /// Restoring the pre-update config failed: repair it by hand first.
    RepairNginxConfig,
    /// The valid config is on disk but Nginx was not reloaded: reload it,
    /// which makes this update's Nginx changes live (they are not repeated).
    ReloadNginx,
    /// A restore dropped this update's HTTPS block but kept its certificates,
    /// and `update --ssl` refuses while they exist: remove them first.
    RemoveSslDirectory,
    /// Like [`RerunPrerequisite::RemoveSslDirectory`], but the config on
    /// disk still references the certificates (a failed restore): remove
    /// them only once it no longer does.
    RemoveSslDirectoryOnceUnreferenced,
}

/// How to re-run a skipped `update --setup` (pure data, see [`rerun_plan`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Rerun {
    /// To do first, sorted and without duplicates.
    prerequisites: Vec<RerunPrerequisite>,
    /// Flags to repeat with `--setup`, in step order (e.g. `--php 8.5`).
    flags: Vec<String>,
    /// Steps not repeated because their feature already exists
    /// ([`StepFailure::AlreadyPresent`]).
    already_present: Vec<UpdateStep>,
}

/// Plans the re-run of a skipped `update --setup` (pure), so every printed
/// command can succeed as printed and the site URL ends up right (e.g.
/// `https` once `--ssl` sticks).
///
/// Per step: a step whose feature already exists is never repeated (it would
/// fail again); another failed or skipped step is repeated; a successful one
/// is repeated only when a restore of the pre-update config undid it
/// ([`NginxApply::Restored`] / [`NginxApply::RestoreFailed`]; never `--wp`,
/// which leaves the config alone and whose files remain). An `--ssl` step
/// that wrote certificates the restore kept (succeeded, or failed with
/// [`StepFailure::ConfigLeftModified`]) adds
/// [`RerunPrerequisite::RemoveSslDirectory`], or
/// [`RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced`] while the
/// config still references them. [`NginxApply::ReloadFailed`]
/// adds [`RerunPrerequisite::ReloadNginx`] (its changes stay on disk, so
/// nothing is repeated for them); [`NginxApply::RestoreFailed`] adds
/// [`RerunPrerequisite::RepairNginxConfig`].
///
/// # Arguments
///
/// * `steps` - The requested steps.
/// * `outcomes` - Their outcomes, in the same order.
/// * `apply` - Result of [`finish_update`].
/// * `ssl_dir_referenced` - The config on disk references the site's SSL
///   directory (see [`ssl_dir_referenced`]).
fn rerun_plan(
    steps: &[UpdateStep],
    outcomes: &[UpdateStepOutcome],
    apply: NginxApply,
    ssl_dir_referenced: bool,
) -> Rerun {
    let restored = matches!(apply, NginxApply::Restored | NginxApply::RestoreFailed);
    let mut rerun = Rerun::default();
    for (&step, outcome) in steps.iter().zip(outcomes) {
        if *outcome == Err(StepFailure::AlreadyPresent) {
            rerun.already_present.push(step);
            continue;
        }
        let undone = restored && *outcome == Ok(NginxChange::Changed);
        if outcome.is_err() || undone {
            rerun.flags.push(step.flag());
        }
        let certs_kept = undone || *outcome == Err(StepFailure::ConfigLeftModified);
        if step == UpdateStep::Ssl && restored && certs_kept {
            rerun.prerequisites.push(if ssl_dir_referenced {
                RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced
            } else {
                RerunPrerequisite::RemoveSslDirectory
            });
        }
    }
    match apply {
        NginxApply::ReloadFailed => rerun.prerequisites.push(RerunPrerequisite::ReloadNginx),
        NginxApply::RestoreFailed => rerun
            .prerequisites
            .push(RerunPrerequisite::RepairNginxConfig),
        _ => {}
    }
    rerun.prerequisites.sort_unstable();
    rerun.prerequisites.dedup();
    rerun
}

/// What the operator runs or does for one prerequisite (pure).
///
/// # Arguments
///
/// * `prerequisite` - The step to describe.
/// * `site_name` - The updated site (names its SSL directory).
fn prerequisite_text(prerequisite: RerunPrerequisite, site_name: &str) -> String {
    match prerequisite {
        RerunPrerequisite::RepairNginxConfig => format!(
            "Restore {NGINX_CONF_D_PATH}/{site_name}.conf to its pre-update contents until `sudo nginx -t` passes"
        ),
        RerunPrerequisite::ReloadNginx => {
            "Reload Nginx: sudo nginx -t && sudo systemctl reload nginx".to_string()
        }
        RerunPrerequisite::RemoveSslDirectory => format!(
            "Remove the certificates the restore kept (the re-run installs them again): sudo rm -r {SITES_SSL_PATH}/{site_name}"
        ),
        RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced => format!(
            "The site config still references {SITES_SSL_PATH}/{site_name}: once it no longer does and `sudo nginx -t` passes, remove those certificates (the re-run installs them again)"
        ),
    }
}

/// Why a step is left out of the re-run (pure).
///
/// # Arguments
///
/// * `step` - A step that failed with [`StepFailure::AlreadyPresent`]
///   (only `--ssl` and `--wp` do: a `--php` switch to the current version is
///   an `Ok` no-op, so its arm exists for exhaustiveness only).
fn already_present_note(step: UpdateStep) -> String {
    let why = match step {
        UpdateStep::Ssl => "the site already has an HTTPS block",
        UpdateStep::WordPress => "the site already has a wp-config.php",
        UpdateStep::Php(_) => "the site already uses that PHP version",
    };
    format!("  {} is not repeated: {why}.", step.flag())
}

/// The "setup skipped" remedy (pure): a note per flag left out, then the
/// re-run command from [`update_setup_command`] (with `--profile <name>`
/// unless the default), preceded by numbered prerequisites when there are
/// any.
///
/// # Arguments
///
/// * `site_name` - The updated site.
/// * `rerun` - From [`rerun_plan`].
/// * `profile_name` - The profile the setup was prepared with.
fn skipped_setup_lines(site_name: &str, rerun: &Rerun, profile_name: &str) -> Vec<String> {
    let command = update_setup_command(site_name, &rerun.flags, profile_name);
    let mut lines: Vec<String> = rerun
        .already_present
        .iter()
        .map(|&step| already_present_note(step))
        .collect();
    if rerun.prerequisites.is_empty() {
        lines.push(format!("  Fix the cause, then run: {command}"));
        return lines;
    }
    lines.push("  Fix the cause, then:".to_string());
    let todo = rerun
        .prerequisites
        .iter()
        .map(|&p| prerequisite_text(p, site_name))
        .chain(std::iter::once(format!("Run: {command}")));
    lines.extend(todo.enumerate().map(|(i, t)| format!("    {}. {t}", i + 1)));
    lines
}

/// Runs `update --setup` after the update steps, or reports why it is
/// skipped.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `prepared` - From [`prepare_update_setup_for`].
/// * `after` - State left by the update steps.
///
/// # Returns
///
/// The setup's exit status: `0` on success, `1` if skipped or failed
/// (already reported).
fn setup_after_update(
    nginx_config: &nginx::config::NginxConfig,
    prepared: PreparedSetup,
    after: AfterSteps,
) -> i32 {
    if let Err(reason) = setup_allowed(after.any_step_failed, after.nginx_applied) {
        eprintln!("✗ setup skipped: {reason}");
        skipped_setup_lines(
            &nginx_config.site_name,
            &after.rerun,
            prepared.profile_name(),
        )
        .iter()
        .for_each(|line| eprintln!("{line}"));
        return 1;
    }
    let ctx = UpdateSetupContext {
        setup: prepared,
        scheme: setup_scheme(after.had_https_before, after.ssl),
    };
    i32::from(run_update_setup(nginx_config, &ctx).is_err())
}

/// Outcome of the `--ssl` step of an update (pure).
///
/// # Arguments
///
/// * `steps` - The requested steps.
/// * `outcomes` - Their outcomes, in the same order.
///
/// # Returns
///
/// [`SslOutcome::NotRequested`] without an SSL step, else whether it
/// returned `Ok`.
fn update_ssl_outcome(steps: &[UpdateStep], outcomes: &[UpdateStepOutcome]) -> SslOutcome {
    steps
        .iter()
        .zip(outcomes)
        .find(|(step, _)| **step == UpdateStep::Ssl)
        .map_or(SslOutcome::NotRequested, |(_, outcome)| {
            if outcome.is_ok() {
                SslOutcome::Succeeded
            } else {
                SslOutcome::Failed
            }
        })
}

/// Exits with a `✗` error unless `nginx_config` is a valid, existing site
/// whose active config is managed by e2sp ([`update_refusal`]; a deactivated
/// site is named as such) and Nginx's current configuration passes `nginx -t`.
///
/// # Arguments
///
/// * `nginx_config` - The site about to be updated.
///
/// # Panics
///
/// Never panics; exits the process with status `1` on any failed check.
fn exit_unless_existing_managed_site(nginx_config: &nginx::config::NginxConfig) {
    let site_name = &nginx_config.site_name;
    nginx_config.validate().unwrap_or_else(|e| {
        eprintln!("✗ Validation failed: {}", e);
        process::exit(1);
    });
    validate_nginx_configuration().unwrap_or_else(|e| {
        eprintln!("✗ Nginx configuration validation failed before updating.");
        eprintln!("Make sure Nginx configuration is okay, since nginx reloads is required.");
        eprintln!("Nginx error: \n{}", e);
        process::exit(1);
    });
    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    let root_exists = Path::new(&nginx_config.root).exists();
    if let Some(refusal) = update_refusal(&configs, root_exists) {
        // `Missing` implies neither own config exists (`has_no_config`).
        if refusal == UpdateRefusal::Missing {
            exit_on_case_variant(site_name);
        }
        eprintln!("{}", update_refusal_message(site_name, refusal));
        process::exit(1);
    }
}

/// The `✗` line `update` prints when it refuses a site.
///
/// # Arguments
///
/// * `site_name` - The site being updated.
/// * `refusal` - Why [`update_refusal`] refused it.
fn update_refusal_message(site_name: &str, refusal: UpdateRefusal) -> String {
    match refusal {
        UpdateRefusal::Missing => format!("✗ Site '{site_name}' does not exist. Cannot update."),
        UpdateRefusal::Unmanaged => {
            format!("✗ Site '{site_name}' is not managed by e2sp. Cannot update.")
        }
        UpdateRefusal::Deactivated => format!(
            "✗ Site '{site_name}' is deactivated. Cannot update: run `e2sp activate {site_name}` first."
        ),
    }
}

/// Whether the requested `update` steps write the site's Nginx config.
///
/// Only `--ssl` (HTTPS append) and `--php` (socket rewrite) do; `--wp` never
/// touches the config, so it needs no regular-file check.
///
/// # Arguments
///
/// * `ssl` - `--ssl` was passed.
/// * `php` - The `--php` value, if any.
///
/// # Returns
///
/// `true` when at least one requested step writes the config.
fn writes_nginx_config(ssl: bool, php: Option<PhpVersion>) -> bool {
    ssl || php.is_some()
}

/// Exits with a `✗` error unless the site's config is a regular file.
///
/// Called only when a requested step writes the config (see
/// [`writes_nginx_config`]). `--ssl` appends through a symlink while every restore
/// ([`overwrite_nginx_file`]) refuses one, so a failed step could not be
/// rolled back. Rejecting it here, before any mutation or certificate
/// issuance, keeps `update` fully reversible; `spawn` is unaffected.
///
/// # Arguments
///
/// * `nginx_config` - The site about to be updated.
fn exit_unless_regular_config_file(nginx_config: &nginx::config::NginxConfig) {
    if let Err(e) = ensure_regular_nginx_file(&nginx_config.nginx_config_file_path) {
        eprintln!(
            "✗ Cannot update site '{}' safely: {}",
            nginx_config.site_name, e
        );
        eprintln!("  Replace it with a regular file (not a symlink) and retry.");
        process::exit(1);
    }
}

/// Resolves the PHP version an `update` writes and preflights its socket.
///
/// Exits (status `1`) before any mutation or certificate issuance when
/// `--ssl` or `--setup` needs the site's version but it cannot be detected
/// (see [`resolve_php_version`]), or when a version that will be written has
/// no live PHP-FPM socket.
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any.
/// * `ssl` - `--ssl` was passed (its HTTPS block uses the resolved version).
/// * `setup` - `--setup` was passed (WP-CLI runs with that version's PHP
///   CLI; it writes no socket, so it adds no FPM preflight).
/// * `current_config` - The site's current Nginx config text.
///
/// # Returns
///
/// The resolved version every config change of this update will use.
fn resolve_update_php(
    requested: Option<PhpVersion>,
    ssl: bool,
    setup: bool,
    current_config: &str,
) -> PhpVersion {
    let detected = detect_php_version(current_config);
    let target = resolve_php_version(requested, &detected, ssl || setup).unwrap_or_else(|e| {
        eprintln!("✗ {}", e);
        process::exit(1);
    });
    if fpm_preflight_needed(requested, &detected, ssl) {
        exit_unless_fpm_available(target);
    }
    target
}

/// Picks the PHP version an `update` writes (pure; no I/O).
///
/// Fails closed: `--ssl` or `--setup` without `--php` on a site whose
/// version cannot be detected is refused instead of guessing a default,
/// because the HTTPS block would be appended to a live config and a real
/// certificate issued, or WP-CLI would run with a mismatched PHP CLI.
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any; always wins.
/// * `detected` - The version detected in the site's current config.
/// * `required` - The version is used (`--ssl` writes it into a new block,
///   `--setup` runs that PHP CLI), so it must not be guessed.
///
/// # Returns
///
/// The version to use. When nothing uses it, an undetectable version
/// resolves to [`PhpVersion::default_version`].
///
/// # Errors
///
/// The user-facing reason (see [`undetectable_php_message`]) when the
/// version is `required` and detection failed.
fn resolve_php_version(
    requested: Option<PhpVersion>,
    detected: &Result<PhpVersion, PhpFpmConfigError>,
    required: bool,
) -> Result<PhpVersion, String> {
    match (requested, detected) {
        (Some(version), _) => Ok(version),
        (None, Ok(version)) => Ok(*version),
        (None, Err(_)) if !required => Ok(PhpVersion::default_version()),
        (None, Err(e)) => Err(undetectable_php_message(e)),
    }
}

/// Explains why `--ssl` / `--setup` cannot pick the site's PHP version, with a remedy
/// that actually works for that failure (pure).
///
/// `--php X.Y` helps only for [`PhpFpmConfigError::Inconsistent`]:
/// `set_php_version` unifies mixed sockets, but refuses configs with no
/// `fastcgi_pass` or a non-socket one, so those need a manual fix.
///
/// # Arguments
///
/// * `error` - Why detection failed.
///
/// # Returns
///
/// The message, without the leading `✗`.
fn undetectable_php_message(error: &PhpFpmConfigError) -> String {
    let hint = match error {
        PhpFpmConfigError::Inconsistent(_) => "pass --php X.Y to choose one",
        PhpFpmConfigError::NoFastcgiPass | PhpFpmConfigError::Unrecognized(_) => {
            "point every fastcgi_pass at a PHP-FPM socket (unix:/var/run/php/phpX.Y-fpm.sock) by hand first; --php cannot rewrite this config"
        }
    };
    format!("Cannot detect the site's PHP version ({error}); {hint}")
}

/// Whether switching the site to `target` would change its config (pure).
///
/// # Arguments
///
/// * `detected` - The version detected in the site's current config.
/// * `target` - The requested version.
///
/// # Returns
///
/// `false` only when every `fastcgi_pass` already uses `target`.
fn php_switch_needed(detected: &Result<PhpVersion, PhpFpmConfigError>, target: PhpVersion) -> bool {
    !matches!(detected, Ok(current) if *current == target)
}

/// Whether `update` must check the PHP-FPM socket before mutating (pure).
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any.
/// * `detected` - The version detected in the site's current config.
/// * `ssl` - `--ssl` was passed (its HTTPS block always names a socket).
///
/// # Returns
///
/// `true` when a socket path will be written: always for `--ssl`, and for
/// `--php` unless the site already uses that version.
fn fpm_preflight_needed(
    requested: Option<PhpVersion>,
    detected: &Result<PhpVersion, PhpFpmConfigError>,
    ssl: bool,
) -> bool {
    ssl || requested.is_some_and(|target| php_switch_needed(detected, target))
}

/// Builds the [`nginx::config::NginxConfig`] for a site from `spawn`/`update` args.
///
/// Pure (no I/O), so the `--php` wiring is unit-testable: the returned config
/// is both what [`spawn_site`] / [`update_site`] preflight and what they render.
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
fn build_spawn_config(site_name: &str, ssl: bool, php: PhpVersion) -> nginx::config::NginxConfig {
    nginx::config::NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        ssl,
    )
    .with_php_version(php)
}

/// Exits with a `✗` error unless `version`'s PHP-FPM socket is live.
///
/// Preflight for `spawn` and `update --php` / `--ssl`, called before any
/// mutation so a config is never written for a missing socket (`nginx -t`
/// passes, but PHP returns 502). The message logic lives in
/// [`crate::utils::php::ensure_fpm_available`].
///
/// # Arguments
///
/// * `version` - Version whose socket path will be written.
fn exit_unless_fpm_available(version: PhpVersion) {
    if let Err(e) = php::ensure_fpm_available(version) {
        eprintln!("✗ {}", e);
        process::exit(1);
    }
}

/// Whether a successful `update` sub-step modified the site's Nginx config.
///
/// Lets [`update_site`] decide if Nginx must be validated and reloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NginxChange {
    /// The step left the Nginx config untouched (e.g. WordPress install).
    Unchanged,
    /// The step rewrote the Nginx config; a reload is needed to apply it.
    Changed,
}

/// One sub-step `update` can run.
///
/// Adding a step means adding a variant, its [`UpdateStep::nginx_change`] arm,
/// its [`UpdateStep::run`] arm, and its place in [`UpdateStep::requested`]; the
/// compiler flags every match to update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateStep {
    /// Switch every `fastcgi_pass` to this PHP-FPM version (`--php`).
    Php(PhpVersion),
    /// Install WordPress into a static site (`--wp`).
    WordPress,
    /// Issue a certificate and append the HTTPS block (`--ssl`).
    Ssl,
}

impl UpdateStep {
    /// Lists the steps the user asked for, in execution order.
    ///
    /// # Arguments
    ///
    /// * `wp` - `--wp` was passed.
    /// * `ssl` - `--ssl` was passed.
    /// * `php` - The `--php` value, if any.
    ///
    /// # Returns
    ///
    /// The requested steps: PHP first (so the HTTPS block appended later uses
    /// the new version), then WordPress, then SSL.
    fn requested(wp: bool, ssl: bool, php: Option<PhpVersion>) -> Vec<Self> {
        let rest = [(wp, Self::WordPress), (ssl, Self::Ssl)]
            .into_iter()
            .filter_map(|(wanted, step)| wanted.then_some(step));
        php.map(Self::Php).into_iter().chain(rest).collect()
    }

    /// The `update` flag that requests this step (e.g. `--php 8.5`).
    fn flag(self) -> String {
        match self {
            Self::Php(version) => format!("--php {version}"),
            Self::WordPress => "--wp".to_string(),
            Self::Ssl => "--ssl".to_string(),
        }
    }

    /// Whether this step must be skipped because an earlier `--php` step failed.
    ///
    /// The SSL step writes the resolved PHP version into the HTTPS block; if
    /// the HTTP block could not be switched, the two would disagree.
    ///
    /// # Arguments
    ///
    /// * `php_failed` - A preceding [`UpdateStep::Php`] step failed.
    ///
    /// # Returns
    ///
    /// `true` for [`UpdateStep::Ssl`] after a failed PHP switch.
    fn blocked_by_php_failure(self, php_failed: bool) -> bool {
        php_failed && self == Self::Ssl
    }

    /// How a successful run of this step affects the Nginx config.
    ///
    /// # Returns
    ///
    /// [`NginxChange::Changed`] for steps that rewrite the site's config (a
    /// PHP switch to the version already in use is reported as unchanged by
    /// [`UpdateStep::run`]).
    fn nginx_change(self) -> NginxChange {
        match self {
            Self::Php(_) | Self::Ssl => NginxChange::Changed,
            Self::WordPress => NginxChange::Unchanged,
        }
    }

    /// Runs the step against the site.
    ///
    /// # Arguments
    ///
    /// * `nginx_config` - The site being updated (built with SSL for `Ssl`,
    ///   and with the resolved PHP version).
    /// * `next` - What the `WordPress` step tells the user to do next.
    /// * `wordpress` - Archive URL for the `WordPress` step (`Some` whenever
    ///   [`UpdateStep::requested`] listed it).
    ///
    /// # Returns
    ///
    /// The step's Nginx impact on success, or how it failed (already reported).
    fn run(
        self,
        nginx_config: &nginx::config::NginxConfig,
        next: WpNextSteps,
        wordpress: Option<&DownloadUrl>,
    ) -> UpdateStepOutcome {
        let changed = match self {
            Self::Php(version) => update_with_php(nginx_config, version)?,
            Self::WordPress => {
                refuse_existing_wordpress(nginx_config)?;
                let url = wordpress.ok_or_else(|| {
                    eprintln!(
                        "✗ Internal error: --wp without a download URL; nothing was changed."
                    );
                    StepFailure::ConfigIntact
                })?;
                update_with_wordpress(nginx_config, next, url)
                    .map(|()| true)
                    .map_err(|()| StepFailure::ConfigIntact)?
            }
            Self::Ssl => update_with_ssl(nginx_config).map(|()| true)?,
        };
        Ok(if changed {
            self.nginx_change()
        } else {
            NginxChange::Unchanged
        })
    }
}

/// Runs `steps` in order against the site, skipping SSL after a failed PHP
/// switch (see [`fold_step_outcomes`]).
///
/// # Arguments
///
/// * `steps` - The requested steps, from [`UpdateStep::requested`].
/// * `nginx_config` - The site being updated.
/// * `next` - Passed to the `WordPress` step (see [`WpNextSteps`]).
/// * `wordpress` - Archive URL for the `WordPress` step.
///
/// # Returns
///
/// One outcome per step; a skipped step counts as failed.
fn run_update_steps(
    steps: &[UpdateStep],
    nginx_config: &nginx::config::NginxConfig,
    next: WpNextSteps,
    wordpress: Option<&DownloadUrl>,
) -> Vec<UpdateStepOutcome> {
    fold_step_outcomes(
        steps,
        |step| step.run(nginx_config, next, wordpress),
        || {
            eprintln!(
                "✗ Skipping SSL: the PHP version switch failed, so the HTTPS block would not match."
            );
        },
    )
}

/// Sequencing rule of `update`, decoupled from I/O so it is unit-testable.
///
/// Every step runs, even after another failed, except one
/// [`UpdateStep::blocked_by_php_failure`]: it is not run, `on_skip` is called
/// instead, and it counts as [`StepFailure::ConfigIntact`].
///
/// # Arguments
///
/// * `steps` - The requested steps, in execution order.
/// * `run` - Runs one step and returns its outcome.
/// * `on_skip` - Reports a skipped step.
///
/// # Returns
///
/// One outcome per step, in order.
fn fold_step_outcomes(
    steps: &[UpdateStep],
    mut run: impl FnMut(UpdateStep) -> UpdateStepOutcome,
    mut on_skip: impl FnMut(),
) -> Vec<UpdateStepOutcome> {
    let mut php_failed = false;
    let mut outcomes = Vec::with_capacity(steps.len());
    for &step in steps {
        let outcome = if step.blocked_by_php_failure(php_failed) {
            on_skip();
            Err(StepFailure::ConfigIntact)
        } else {
            run(step)
        };
        php_failed |= matches!(step, UpdateStep::Php(_)) && outcome.is_err();
        outcomes.push(outcome);
    }
    outcomes
}

/// Switches every `fastcgi_pass` of the site to `target`, validating with
/// `nginx -t` and restoring the original file on failure.
///
/// The target socket was already preflighted by [`update_site`]. Nginx is not
/// reloaded here; [`update_site`] reloads once after all steps.
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
/// * `target` - The PHP-FPM version to switch to.
///
/// # Returns
///
/// * `Ok(true)` - The config was rewritten and passes `nginx -t`
/// * `Ok(false)` - The site already uses `target`; nothing changed
/// * `Err(StepFailure::ConfigIntact)` - Reading, rewriting, writing or
///   validating failed (already reported); the config holds its original
///   contents
/// * `Err(StepFailure::ConfigLeftModified)` - `nginx -t` failed and the
///   restore failed too; [`finish_update`] retries it
fn update_with_php(
    nginx_config: &nginx::config::NginxConfig,
    target: PhpVersion,
) -> Result<bool, StepFailure> {
    let site_name = &nginx_config.site_name;
    let original =
        read_nginx_config_backup(nginx_config).map_err(|()| StepFailure::ConfigIntact)?;
    if !php_switch_needed(&detect_php_version(&original), target) {
        println!("✓ Site '{site_name}' already uses PHP {target}; nothing to change");
        return Ok(false);
    }
    let rewritten = set_php_version(&original, target).map_err(|e| {
        eprintln!("✗ Cannot switch site '{site_name}' to PHP {target}: {e}");
        StepFailure::ConfigIntact
    })?;
    write_nginx_config(nginx_config, &rewritten).map_err(|()| StepFailure::ConfigIntact)?;
    if let Err(e) = validate_nginx_configuration() {
        eprintln!("✗ Nginx configuration validation failed after the PHP switch: {e}");
        return Err(StepFailure::after_restore(restore_nginx_config(
            nginx_config,
            &original,
        )));
    }
    println!("✓ Site '{site_name}' switched to PHP {target}");
    Ok(true)
}

/// Atomically replaces the site's Nginx config with `content`.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is replaced.
/// * `content` - The new full config text.
///
/// # Returns
///
/// * `Ok(())` - The new content is in place
/// * `Err(())` - The write failed (already reported); the file is unchanged
fn write_nginx_config(nginx_config: &nginx::config::NginxConfig, content: &str) -> Result<(), ()> {
    overwrite_nginx_file(&nginx_config.nginx_config_file_path, content).map_err(|e| {
        eprintln!("✗ Failed to write Nginx configuration file: {e}");
    })
}

/// How a failed `update` sub-step left the site's Nginx config. The failure
/// itself has always been reported already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepFailure {
    /// The config holds what it held before the step (never written, or
    /// restored), or the step was skipped.
    ConfigIntact,
    /// The step wrote the config and could not restore it; [`finish_update`]
    /// must retry restoring the pre-update config.
    ConfigLeftModified,
    /// The step's feature already exists (refused before any change, so the
    /// config is intact); repeating the flag can never succeed.
    AlreadyPresent,
}

impl StepFailure {
    /// Classifies a failed step from the result of its own restore attempt.
    ///
    /// # Arguments
    ///
    /// * `restored` - Result of [`restore_nginx_config`] (or a rollback built
    ///   on it).
    ///
    /// # Returns
    ///
    /// [`StepFailure::ConfigIntact`] if the restore succeeded,
    /// [`StepFailure::ConfigLeftModified`] otherwise.
    fn after_restore(restored: Result<(), ()>) -> Self {
        match restored {
            Ok(()) => Self::ConfigIntact,
            Err(()) => Self::ConfigLeftModified,
        }
    }
}

/// Result of one `update` sub-step: the Nginx impact on success, or how the
/// step failed (already reported).
type UpdateStepOutcome = Result<NginxChange, StepFailure>;

/// Where [`finish_update`] left Nginx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NginxApply {
    /// No step changed the config; Nginx was left alone.
    NotNeeded,
    /// The combined config passed `nginx -t` and Nginx was reloaded.
    Reloaded,
    /// The combined config is valid and on disk, but the reload failed: this
    /// update's Nginx changes are not live yet.
    ReloadFailed,
    /// The pre-update config was written back (not reloaded): every Nginx
    /// change of this update is undone; files the steps created are kept.
    Restored,
    /// Writing the pre-update config back failed (reported as CRITICAL).
    RestoreFailed,
}

impl NginxApply {
    /// Whether this update's Nginx changes (if any) are live as intended.
    fn succeeded(self) -> bool {
        matches!(self, Self::NotNeeded | Self::Reloaded)
    }

    /// Maps a pre-update restore result.
    ///
    /// # Arguments
    ///
    /// * `restored` - Result of [`restore_pre_update_config`].
    fn after_restore(restored: Result<(), ()>) -> Self {
        match restored {
            Ok(()) => Self::Restored,
            Err(()) => Self::RestoreFailed,
        }
    }
}

/// What [`finish_update`] does with Nginx once every sub-step ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalNginxAction {
    /// No step changed the config; leave Nginx alone.
    Nothing,
    /// Validate the combined config and reload (restoring it if invalid).
    ApplyChanges,
    /// A step left a broken config behind; restore the pre-update config and
    /// do not reload (Nginx still runs the pre-update configuration).
    RestorePreUpdate,
}

/// What [`update_site`] must do after all sub-steps ran, derived purely from
/// their outcomes so the decision is unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UpdateSummary {
    /// At least one successful step changed the Nginx config.
    needs_reload: bool,
    /// At least one requested step failed.
    any_failed: bool,
    /// A failed step left the config modified and could not restore it.
    restore_needed: bool,
}

impl UpdateSummary {
    /// Summarizes sub-step outcomes.
    ///
    /// # Arguments
    ///
    /// * `outcomes` - One entry per requested sub-step, in execution order.
    ///
    /// # Returns
    ///
    /// The summary; an empty slice means nothing to reload and nothing failed.
    fn from_outcomes(outcomes: &[UpdateStepOutcome]) -> Self {
        Self {
            needs_reload: outcomes.contains(&Ok(NginxChange::Changed)),
            any_failed: outcomes.iter().any(Result::is_err),
            restore_needed: outcomes.contains(&Err(StepFailure::ConfigLeftModified)),
        }
    }

    /// Decides what [`finish_update`] does with Nginx.
    ///
    /// A leftover broken config wins over a pending reload: reloading would
    /// apply a config no step vouched for.
    ///
    /// # Returns
    ///
    /// The [`FinalNginxAction`] to take.
    fn final_action(&self) -> FinalNginxAction {
        if self.restore_needed {
            FinalNginxAction::RestorePreUpdate
        } else if self.needs_reload {
            FinalNginxAction::ApplyChanges
        } else {
            FinalNginxAction::Nothing
        }
    }

    /// Process exit code from the sub-steps alone.
    ///
    /// # Returns
    ///
    /// `1` if any step failed, `0` otherwise.
    fn exit_code(&self) -> i32 {
        i32::from(self.any_failed)
    }

    /// Process exit code once the final validate + reload has run.
    ///
    /// # Arguments
    ///
    /// * `apply` - Result of [`finish_update`].
    ///
    /// # Returns
    ///
    /// `1` if any step failed or the update's Nginx changes are not live
    /// ([`NginxApply::succeeded`] is false), `0` otherwise.
    fn final_exit_code(&self, apply: NginxApply) -> i32 {
        if !apply.succeeded() {
            1
        } else {
            self.exit_code()
        }
    }
}

/// Applies pending Nginx changes once every sub-step ran.
///
/// Reloads (after `nginx -t`) whenever a successful step changed the config,
/// even if another step failed, so completed work is not left inactive.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
/// * `summary` - The summarized sub-step outcomes.
///
/// # Returns
///
/// Where Nginx was left (failures already reported).
fn finish_update(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
    summary: UpdateSummary,
) -> NginxApply {
    match summary.final_action() {
        FinalNginxAction::Nothing => NginxApply::NotNeeded,
        FinalNginxAction::ApplyChanges => apply_nginx_changes(nginx_config, pre_update_config),
        FinalNginxAction::RestorePreUpdate => {
            retry_pre_update_restore(nginx_config, pre_update_config)
        }
    }
}

/// Prints the update's final status line and exits with `exit_code`.
///
/// # Arguments
///
/// * `site_name` - The updated site.
/// * `exit_code` - `0` if everything succeeded, `1` otherwise.
///
/// # Returns
///
/// Never returns: the process exits with `exit_code`.
fn exit_with_update_status(site_name: &str, exit_code: i32) -> ! {
    if exit_code == 0 {
        println!("✓ Site '{}' updated successfully", site_name);
    } else {
        eprintln!("✗ Update of site '{}' finished with errors.", site_name);
    }
    process::exit(exit_code);
}

/// Second chance for a step whose own restore failed: writes
/// `pre_update_config` back without reloading.
///
/// This undoes every Nginx change of this update (none was reloaded, so the
/// running Nginx already matches it); files the steps created are kept.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
///
/// # Returns
///
/// [`NginxApply::Restored`], or [`NginxApply::RestoreFailed`] when the retry
/// failed too (reported as CRITICAL, with recovery steps).
fn retry_pre_update_restore(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
) -> NginxApply {
    eprintln!("✗ A failed step left the Nginx config modified; restoring its pre-update state.");
    NginxApply::after_restore(restore_pre_update_config(nginx_config, pre_update_config))
}

/// Restores the pre-update config without reloading Nginx and tells the
/// operator where that leaves the server.
///
/// Shared by every path that must undo an update's combined Nginx changes,
/// so the recovery guidance stays identical.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
///
/// # Returns
///
/// * `Ok(())` - The config is back to its pre-update contents
/// * `Err(())` - The restore failed (reported as CRITICAL, with recovery
///   steps)
fn restore_pre_update_config(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
) -> Result<(), ()> {
    if restore_nginx_config(nginx_config, pre_update_config).is_err() {
        eprintln!("  Nginx was not reloaded and still runs the pre-update configuration.");
        eprintln!("  Do not reload Nginx until `sudo nginx -t` passes again.");
        return Err(());
    }
    eprintln!("  Nginx was not reloaded; all Nginx changes of this update were undone.");
    eprintln!("  Files created by the update steps (certificates, WordPress) were kept.");
    Ok(())
}

/// Validates the combined Nginx configuration and reloads Nginx.
///
/// On validation failure the site's config is restored to
/// `pre_update_config` and Nginx is not reloaded; files the steps created
/// (certificates, WordPress files) are kept.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
///
/// # Returns
///
/// [`NginxApply::Reloaded`]; [`NginxApply::ReloadFailed`]; or, after a
/// failed validation, [`NginxApply::Restored`] / [`NginxApply::RestoreFailed`]
/// (failures already reported).
fn apply_nginx_changes(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
) -> NginxApply {
    // Each step validates its own edit; this gates the combined result of all steps
    if let Err(e) = validate_nginx_configuration() {
        eprintln!("✗ Nginx configuration validation failed after updating; not reloading.");
        eprintln!("Nginx error: \n{}", e);
        // Reported (with recovery steps) either way; the update fails regardless
        return NginxApply::after_restore(restore_pre_update_config(
            nginx_config,
            pre_update_config,
        ));
    }
    if let Err(e) = reload_nginx() {
        eprintln!("✗ Failed to reload Nginx: {}", e);
        eprintln!("  The config is updated and valid; apply it with:");
        eprintln!("    sudo nginx -t && sudo systemctl reload nginx");
        return NginxApply::ReloadFailed;
    }
    println!("✓ Nginx reloaded successfully");
    NginxApply::Reloaded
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
fn detect_site_php_version(content: &str) -> Option<PhpVersion> {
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
    /// `<site root>/wp-config.php` exists (managed sites only).
    has_wordpress: bool,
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
            has_wordpress: false,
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

/// Builds the `list` row for a config entry of `conf.d`.
///
/// A symlink becomes an unmanaged row without being read or followed (so a
/// dangling one cannot fail the listing). A regular entry is read once via
/// [`crate::nginx::read_regular_file_no_follow`] and skipped when its name
/// is not a valid site name, that read fails (including a FIFO or symlink
/// swapped in since the scan: never followed, never blocks) or it has no
/// `server {` block; otherwise that content is classified with
/// [`content_state`] and, if managed, its features are detected.
///
/// # Arguments
///
/// * `entry` - From [`crate::nginx::list_site_config_entries`].
/// * `sites_root` - Directory holding the site roots (`SITES_PATH`).
///
/// # Returns
///
/// The row, or `None` if the entry is skipped.
fn site_info(entry: &SiteConfigEntry, sites_root: &Path) -> Option<SiteInfo> {
    let file_name = Path::new(&entry.path).file_name()?.to_str()?;
    let (name, is_active) = split_site_config_name(file_name)?;
    if !validate_site_name(name) {
        return None;
    }
    if entry.kind == SiteConfigEntryKind::Symlink {
        return Some(SiteInfo::unmanaged(name, is_active, true));
    }
    let content = read_regular_file_no_follow(&entry.path).ok()?;
    if !content.contains("server {") {
        return None;
    }
    if content_state(&content) != ConfigFileState::Managed {
        return Some(SiteInfo::unmanaged(name, is_active, false));
    }
    Some(managed_site_info(name, is_active, &content, sites_root))
}

/// Builds the `list` row of a managed config from its content.
///
/// # Arguments
///
/// * `name` - Site name.
/// * `is_active` - Whether the config ends in `.conf`.
/// * `content` - The config's content.
/// * `sites_root` - Directory holding the site roots; WordPress is detected
///   by `<sites_root>/<name>/wp-config.php`.
fn managed_site_info(name: &str, is_active: bool, content: &str, sites_root: &Path) -> SiteInfo {
    SiteInfo {
        name: name.to_string(),
        is_managed: true,
        is_symlink: false,
        has_ssl: content.contains(NGINX_HTTPS_CONFIG_MARKER),
        has_wordpress: sites_root.join(name).join("wp-config.php").exists(),
        php_version: detect_site_php_version(content),
        is_active,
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
        println!(
            "  {} - {} - {}",
            site.name.bright_white(),
            status,
            unmanaged_label(site.is_symlink).dimmed()
        );
        return;
    }
    let features_str = format_site_features(site.has_ssl, site.has_wordpress, site.php_version)
        .iter()
        .map(colorize_feature)
        .collect::<Vec<_>>()
        .join(", ");
    println!(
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
    println!("{}", "Summary:".bold());
    println!(
        "  Total sites: {} ({} active, {} deactivated)",
        total.to_string().bright_white(),
        active.to_string().green(),
        (total - active).to_string().yellow()
    );
    if managed > 0 {
        println!("  Managed by e2sp: {}", managed.to_string().cyan());
    }
    if unmanaged > 0 {
        println!("  Not managed by e2sp: {}", unmanaged.to_string().dimmed());
    }
}

/// Lists all configured sites with their status and features.
///
/// Scans `conf.d` for `*.conf` / `*.conf.deactivated` regular files and
/// symlinks (see [`site_info`]) and prints, sorted by name:
/// - whether the site is managed by e2sp (symlinks never are; they are
///   marked `(symlink)`),
/// - for managed sites: SSL (HTTPS block), WordPress (`wp-config.php`) and
///   PHP-FPM version (`php X.Y`, or `php ?` if undetectable),
/// - active/deactivated, from the file extension,
///
/// followed by a summary. Exits 1 if the directory cannot be read.
pub fn list_sites() {
    let config_sites_path = Path::new(NGINX_CONF_D_PATH);
    if !config_sites_path.is_dir() {
        println!(
            "No Nginx configuration directory found at '{}'.",
            NGINX_CONF_D_PATH
        );
        return;
    }
    let entries = list_site_config_entries(NGINX_CONF_D_PATH).unwrap_or_else(|e| {
        eprintln!("✗ Failed to read Nginx configuration directory: {}", e);
        process::exit(1);
    });
    if entries.is_empty() {
        println!(
            "No sites found in Nginx configuration directory '{}'.",
            NGINX_CONF_D_PATH
        );
        return;
    }
    let sites_root = Path::new(SITES_PATH);
    let mut sites: Vec<SiteInfo> = entries
        .iter()
        .filter_map(|entry| site_info(entry, sites_root))
        .collect();
    sites.sort_by(|a, b| a.name.cmp(&b.name));
    if sites.is_empty() {
        println!("No valid sites found.");
        return;
    }
    println!("\n{}", "Site list:".bold().underline());
    println!();
    sites.iter().for_each(print_site_line);
    println!();
    print_list_summary(&sites);
}

/// Installs WordPress on an existing static site.
///
/// This function transforms a static HTML site into a dynamic WordPress site by
/// installing WordPress files, creating a database, and generating the necessary
/// configuration. It refuses a site whose WordPress database already exists; an
/// existing `wp-config.php` is refused before it runs, by
/// `refuse_existing_wordpress`.
///
/// # Arguments
///
/// * `nginx_config` - The Nginx configuration object containing site details and paths.
/// * `next` - Hint printed on success: the browser wizard, or (with
///   `--setup`) a note that WP-CLI finishes the install after the update.
/// * `url` - The validated archive URL (wordpress.org or the mirror).
///
/// # Returns
///
/// * `Ok(())` - WordPress was successfully installed on the site
/// * `Err(())` - Installation failed (database already exists or other issues)
///
/// # Process Flow
///
/// 1. **Pre-installation Checks** (an existing `wp-config.php` is refused
///    earlier, by `refuse_existing_wordpress`)
///    - Confirms database doesn't already exist for the site
///    - Ensures site directory exists and is accessible
///
/// 2. **WordPress File Installation**
///    - Downloads latest WordPress version
///    - Extracts WordPress files to site directory
///    - Preserves existing static files (index.html, etc.)
///    - Sets appropriate file permissions
///
/// 3. **Database Creation**
///    - Creates MySQL database with UTF8MB4 charset
///    - Names database as `wp_{site_name}` (with underscores)
///    - Grants full privileges to configured database user
///    - Handles name conflicts with numeric suffixes if needed
///
/// 4. **Configuration Generation**
///    - Creates wp-config.php with database credentials
///    - Generates unique authentication keys and salts
///    - Sets WordPress database constants
///    - Enables debug logging and `FS_METHOD` direct (see
///      [`crate::utils::sites::create_wp_config_file`])
///
/// 5. **Handover to the Web Server**
///    - Creates the `wp-content/uploads` directory WordPress does not ship
///    - Re-owns the whole tree to `www-data:www-data`, without which uploads,
///      plugin installs, and debug logging fail
///
/// # Files Created/Modified
///
/// ```text
/// /var/www/html/{site_name}/
/// ├── wp-admin/                  # WordPress admin files (created)
/// ├── wp-content/                # Themes and plugins (created)
/// │   └── uploads/               # Media directory (created, 777)
/// ├── wp-includes/               # WordPress core files (created)
/// ├── wp-config.php              # Database configuration (created)
/// ├── index.php                  # WordPress entry point (created)
/// └── (existing static files)    # Preserved during installation
/// ```
///
/// # Database Structure
///
/// Creates database: `wp_{site_name}` containing:
/// - WordPress core tables (wp_posts, wp_users, etc.)
/// - Charset: UTF8MB4 for full Unicode support
/// - Collation: utf8mb4_unicode_ci
///
/// # Error Conditions
///
/// The function will fail and return `Err(())` if:
/// - Database already exists for the site
/// - Unable to download or extract WordPress files
/// - Database creation fails (connection issues, permissions)
/// - Unable to write wp-config.php file
/// - File system operations fail (permissions, disk space)
///
/// # Rollback Behavior
///
/// On failure, the function attempts partial cleanup:
/// - Database is dropped if wp-config.php creation fails
/// - WordPress files may remain if database creation fails
/// - Original static files are preserved throughout
/// - Manual cleanup may be required for partial installations
///
/// # Safety Considerations
///
/// - Checks for existing installations before proceeding
/// - Preserves existing static content during installation
/// - Database credentials are never logged or displayed
/// - File permissions are set appropriately for security
/// - Validates each step before proceeding to the next
///
/// # Example
///
/// ```no_run
/// let nginx_config = NginxConfig::new(
///     "static-site.com".to_string(),
///     "/var/www/html/static-site.com".to_string(),
///     "/etc/nginx/conf.d".to_string(),
///     false,  // SSL configuration
/// );
///
/// match update_with_wordpress(&nginx_config, WpNextSteps::Wizard, &DownloadUrl::default()) {
///     Ok(()) => println!("WordPress installed successfully"),
///     Err(()) => eprintln!("Failed to install WordPress"),
/// }
/// ```
///
/// # Prerequisites
///
/// - Site must exist as a static site (directory created)
/// - MySQL/MariaDB server must be running and accessible
/// - Database user must have CREATE privileges
/// - Sufficient disk space for WordPress files (~50MB)
/// - Write permissions on the site directory
/// - No existing WordPress installation in the directory
///
/// # Post-Installation Requirements
///
/// After successful installation (without `--setup`, which does this via
/// WP-CLI):
/// - Navigate to site URL to complete WordPress setup wizard
/// - Configure site title, admin user, and password
/// - Choose initial theme and plugins
/// - Configure permalink structure if needed
/// - Set up regular backups for database and files
///
/// # Migration Notes
///
/// When converting a static site:
/// - Static HTML files are preserved but not linked
/// - Consider migrating static content to WordPress pages
/// - Update Nginx configuration for PHP processing if needed
/// - Configure WordPress permalinks to match old URLs if applicable
///
/// # Performance Considerations
///
/// - WordPress requires PHP-FPM for processing
/// - Database queries add latency compared to static files
/// - Consider caching solutions (Redis, Memcached) for production
/// - Regular database optimization may be needed
///
/// # Security Recommendations
///
/// Post-installation security steps:
/// - Change default "admin" username if used
/// - Enable two-factor authentication
/// - Keep WordPress and plugins updated
/// - Configure file permissions properly (755 for directories, 644 for files)
/// - Consider security plugins like Wordfence or Sucuri
///
/// # See Also
///
/// * [`put_wordpress_in_site_directory`] - Core WordPress installation logic
/// * [`crate::utils::db::create_wordpress_database`] - Database creation with retry logic
/// * [`crate::utils::sites::create_wp_config_file`] - Configuration file generation
/// * [`spawn_site`] - Creates new sites with WordPress from scratch
fn update_with_wordpress(
    nginx_config: &nginx::config::NginxConfig,
    next: WpNextSteps,
    url: &DownloadUrl,
) -> Result<(), ()> {
    let site_name = &nginx_config.site_name;

    // Check if database already exists (would indicate partial or previous installation)
    let db_name = db::create_db_name(site_name);
    match db::database_exists(&db_name, None) {
        Ok(exists) => {
            if exists {
                eprintln!(
                    "✗ Database '{}' already exists for site '{}'. Cannot update.",
                    db_name, site_name
                );
                eprintln!("  This may indicate a previous WordPress installation.");
                eprintln!("  Please check and clean up any existing database if needed.");
                return Err(());
            }
        }
        Err(e) => {
            eprintln!("✗ Failed to check database existence: {}", e);
            eprintln!("  Cannot proceed without verifying database state.");
            return Err(());
        }
    }

    println!("Attempting to install WordPress on this site...");
    println!("  Site directory: {}", nginx_config.root);
    println!("  Database name: {}", db_name);
    println!("  Download from: {}", url.host());

    // Step 1: Download and extract WordPress files to site directory
    match put_wordpress_in_site_directory(nginx_config.root.as_str(), url) {
        Ok(()) => {
            println!("✓ WordPress files installed successfully in site directory");
        }
        Err(e) => {
            eprintln!("✗ Failed to install WordPress files: {}", e);
            eprintln!("  Ensure the site directory exists and is writable.");
            return Err(());
        }
    }

    // Step 2: Create MySQL database for WordPress
    match db::create_wordpress_database(&db_name, false) {
        Ok(created_db_name) => {
            println!("✓ Database '{}' created successfully", created_db_name);

            // Note: created_db_name might differ from db_name if a suffix was added
            // due to conflicts, but we use the original for consistency
        }
        Err(e) => {
            eprintln!("✗ Failed to create database: {}", e);
            eprintln!("  WordPress files have been installed but database creation failed.");
            eprintln!("  You may need to manually clean up the WordPress files.");
            return Err(());
        }
    }

    // Step 3: Generate WordPress configuration file with database credentials
    match sites::create_wp_config_file(
        &nginx_config.root,
        &db_name,
        DB_USER,
        DB_PASSWORD,
        DB_HOST,
        DB_CHARSET,
    ) {
        Ok(()) => {
            println!("✓ WordPress configuration file (wp-config.php) created successfully");
        }
        Err(e) => {
            eprintln!("✗ Failed to create wp-config.php file: {}", e);
            eprintln!("  Attempting to clean up database...");

            // Rollback: Remove the database since configuration failed
            match db::drop_database(&db_name) {
                Ok(()) => {
                    println!("  Database '{}' has been removed.", db_name);
                }
                Err(drop_err) => {
                    eprintln!(
                        "  WARNING: Failed to remove database '{}': {}",
                        db_name, drop_err
                    );
                    eprintln!("  Manual cleanup of the database may be required.");
                }
            }

            eprintln!("  WordPress files remain in the directory and need manual cleanup.");
            return Err(());
        }
    }

    // Step 4: Create the uploads directory WordPress does not ship
    if let Err(e) = sites::create_wp_uploads_directory(&nginx_config.root) {
        eprintln!("✗ Failed to create WordPress uploads directory: {}", e);
        eprintln!("  WordPress is installed but media uploads will ask for FTP credentials.");
        return Err(());
    }
    println!("✓ WordPress uploads directory created successfully");

    // Step 5: Hand the tree to the web server, which wrote none of these files
    if let Err(e) = sites::set_web_server_ownership(&nginx_config.root) {
        eprintln!("✗ Failed to set site directory ownership: {}", e);
        eprintln!("  WordPress is installed but its files still belong to root, so uploads,");
        eprintln!("  plugin installs, and debug logging will fail. Fix it with:");
        eprintln!(
            "    sudo chown -R {}:{} {}",
            WEB_SERVER_USER, WEB_SERVER_GROUP, nginx_config.root
        );
        return Err(());
    }
    println!("✓ Site files ownership set to {}", WEB_SERVER_USER);

    println!("✓ WordPress successfully installed on site '{}'", site_name);
    next.print(site_name);

    Ok(())
}

/// Refuses `update --wp` on a site that already has a `wp-config.php`, before
/// [`update_with_wordpress`] changes anything.
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
///
/// # Errors
///
/// [`StepFailure::AlreadyPresent`] (already reported) when the file exists.
fn refuse_existing_wordpress(nginx_config: &nginx::config::NginxConfig) -> Result<(), StepFailure> {
    let wp_config_path = format!("{}/wp-config.php", nginx_config.root);
    if !Path::new(&wp_config_path).exists() {
        return Ok(());
    }
    eprintln!(
        "✗ WordPress seems to already exist for site '{}'. Cannot update.",
        nginx_config.site_name
    );
    eprintln!("  Found existing wp-config.php at: {}", wp_config_path);
    Err(StepFailure::AlreadyPresent)
}

/// What the `update --wp` step tells the user to do after installing the
/// WordPress files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WpNextSteps {
    /// No `--setup`: finish the install in the browser wizard.
    Wizard,
    /// `--setup`: WP-CLI finishes it after the update; the login summary
    /// replaces the wizard hint.
    AutomaticSetup,
}

impl WpNextSteps {
    /// Picks the variant for `update`.
    ///
    /// # Arguments
    ///
    /// * `setup` - `--setup` was passed.
    fn for_setup(setup: bool) -> Self {
        if setup {
            Self::AutomaticSetup
        } else {
            Self::Wizard
        }
    }

    /// Lines printed after the WordPress files are installed (pure).
    ///
    /// # Arguments
    ///
    /// * `site_name` - The updated site.
    fn lines(self, site_name: &str) -> Vec<String> {
        match self {
            Self::Wizard => vec![
                String::new(),
                "  Next steps:".to_string(),
                format!("  1. Navigate to http://{site_name} to complete WordPress setup"),
                "  2. Follow the installation wizard to set up your admin account".to_string(),
                "  3. Configure your site settings and install themes/plugins as needed"
                    .to_string(),
            ],
            Self::AutomaticSetup => {
                vec!["  WordPress setup (--setup) runs once the update is applied.".to_string()]
            }
        }
    }

    /// Prints [`WpNextSteps::lines`].
    fn print(self, site_name: &str) {
        self.lines(site_name)
            .iter()
            .for_each(|line| println!("{line}"));
    }
}

/// Adds SSL/HTTPS support to an existing HTTP-only site.
///
/// Issues a Let's Encrypt certificate, installs it into the site's SSL
/// directory, and appends the HTTPS server block to the site's Nginx config.
/// Nginx is **not** reloaded here: [`update_site`] validates and reloads once
/// every requested sub-step has run.
///
/// # Arguments
///
/// * `nginx_config` - The site's Nginx configuration; must be built with SSL
///   enabled so `ssl_root` is set, and with the site's resolved PHP version
///   (see [`update_site`]) so the HTTPS block matches the HTTP block.
///
/// # Returns
///
/// * `Ok(())` - The certificate is installed and the HTTPS block appended and
///   validated (Nginx config changed, reload pending)
/// * `Err(StepFailure::ConfigIntact)` - SSL enablement failed and was already
///   reported; the config is unchanged or was restored, see Rollback Behavior
/// * `Err(StepFailure::ConfigLeftModified)` - The HTTPS block could not be
///   rolled back; [`finish_update`] retries the restore
///
/// # Process Flow
///
/// 1. **Pre-flight**: refuses if certificate files or an HTTPS block already
///    exist.
/// 2. **Certificate**: creates `/etc/nginx/ssl/{site_name}/` (mode 750), issues
///    and installs the certificate via [`ssl::generate_ssl`], then hands the
///    directory to `{sudo_user}:root` (a failure here is reported, not fatal).
/// 3. **Nginx**: backs up the current config (right before editing it, so
///    nothing written during issuance is lost on rollback), appends exactly one
///    HTTPS server block (`listen 443 ssl http2`, certificate paths, TLS 1.2/1.3
///    settings, the same site locations and PHP-FPM handler) and validates it
///    with `nginx -t`.
///
/// The HTTP block is left untouched: no HTTP → HTTPS redirect and no security
/// headers are added, so the site stays reachable on both ports.
///
/// # Files Modified
///
/// ```text
/// /etc/nginx/conf.d/{site_name}.conf     # HTTPS server block appended
/// /etc/nginx/ssl/{site_name}/
/// ├── privkey.pem                        # Private key (installed by acme.sh)
/// └── fullchain.pem                      # Certificate chain (installed by acme.sh)
/// ```
///
/// # Rollback Behavior
///
/// - Issuance fails → the SSL directory created by this step is removed.
/// - Backup read, append, or post-append `nginx -t` fails → the Nginx config is
///   restored from the backup (when it was taken), then the SSL directory is
///   removed so a later `update --ssl` is not blocked by leftover certificate
///   files. If the restore itself fails, the certificates are kept because the
///   config still references them.
/// - Whenever the SSL directory is removed, the acme.sh registration is
///   removed too (`acme.sh --remove`, best effort) if this update created it.
///   A registration that predates the update is kept (acme.sh still tracks it,
///   with this update's install paths and reload command): re-run
///   `update --ssl` to reuse it, or run `e2sp delete` /
///   `acme.sh --remove -d <site>` to stop renewals. acme.sh keeps the
///   certificate files either way.
///
/// # Prerequisites
///
/// - DNS for the domain points to this server and port 80 is reachable
///   (HTTP-01 challenge)
/// - acme.sh is installed for root (see [`ssl::generate_ssl`])
///
/// # See Also
///
/// * [`check_if_https_in_nginx_config_file`] - Detects an existing HTTPS block
/// * [`validate_nginx_configuration`] - Validates Nginx syntax
fn update_with_ssl(nginx_config: &nginx::config::NginxConfig) -> Result<(), StepFailure> {
    let site_name = &nginx_config.site_name;

    // Invariant: update_site builds the config with SSL enabled, so ssl_root is Some
    let ssl_root = nginx_config.ssl_root.as_ref().unwrap();

    refuse_existing_ssl(nginx_config, ssl_root)?;

    println!("Attempting to enable SSL for this site...");

    let registered_before = acme_registration_before_update(site_name)?;
    issue_ssl_certificate(nginx_config, ssl_root, registered_before)
        .map_err(|()| StepFailure::ConfigIntact)?;
    hand_over_ssl_directory(ssl_root);

    let Ok(original_nginx_config) = read_nginx_config_backup(nginx_config) else {
        // Config untouched, so only the installed certificates need undoing
        remove_ssl_directory(ssl_root);
        release_acme_registration(site_name, registered_before);
        return Err(StepFailure::ConfigIntact);
    };
    if append_https_block(nginx_config).is_err() || validate_https_block().is_err() {
        let rolled_back = rollback_https_update(nginx_config, ssl_root, &original_nginx_config);
        // A failed restore keeps the certs (the config uses them): keep acme.sh's too
        if rolled_back.is_ok() {
            release_acme_registration(site_name, registered_before);
        }
        return Err(StepFailure::after_restore(rolled_back));
    }

    println!("✓ SSL successfully enabled for site '{}'", site_name);
    Ok(())
}

/// Refuses `update --ssl` when SSL was (partially) set up already, before
/// anything is changed.
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
/// * `ssl_root` - The site's SSL directory.
///
/// # Errors
///
/// Already reported: [`StepFailure::AlreadyPresent`] when the config has an
/// HTTPS block; [`StepFailure::ConfigIntact`] when only certificate files
/// exist (e.g. kept by a restore), naming the directory to remove.
fn refuse_existing_ssl(
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
) -> Result<(), StepFailure> {
    let site_name = &nginx_config.site_name;
    if check_if_https_in_nginx_config_file(&nginx_config.nginx_config_file_path) {
        eprintln!(
            "✗ SSL seems to already exist for site '{site_name}' (its config has an HTTPS block). Cannot update."
        );
        return Err(StepFailure::AlreadyPresent);
    }
    if ssl::check_if_ssl_files_exist(ssl_root) {
        eprintln!(
            "✗ SSL seems to already exist for site '{site_name}': certificate files are in '{ssl_root}' but its config has no HTTPS block. Cannot update."
        );
        eprintln!(
            "  If they are left over (e.g. kept by a restored update), remove them, then retry: sudo rm -r {ssl_root}"
        );
        return Err(StepFailure::ConfigIntact);
    }
    Ok(())
}

/// Checks whether acme.sh tracks the site before `update --ssl` runs it, so a
/// failure only unregisters what this update registered.
///
/// # Arguments
///
/// * `site_name` - The site being updated.
///
/// # Returns
///
/// * `Ok(bool)` - Whether acme.sh already tracked the domain
/// * `Err(StepFailure::ConfigIntact)` - acme.sh could not be run (reported);
///   nothing was changed yet
fn acme_registration_before_update(site_name: &str) -> Result<bool, StepFailure> {
    ssl::is_registered_with_acme(site_name).map_err(|e| {
        eprintln!("✗ SSL generation failed: {}", e);
        StepFailure::ConfigIntact
    })
}

/// Rolls back the acme.sh registration after a failed `update --ssl`, best
/// effort (see [`ssl::rollback_acme_registration_best_effort`]); for a
/// registration that predates the update, explains what acme.sh still does.
///
/// # Arguments
///
/// * `site_name` - The site being updated.
/// * `registered_before` - From [`acme_registration_before_update`].
fn release_acme_registration(site_name: &str, registered_before: bool) {
    if ssl::rollback_acme_registration_best_effort(site_name, registered_before)
        == Some(ssl::AcmeRollbackAction::KeepPreExisting)
    {
        ssl::print_acme_tracking_note(site_name, "update");
    }
}

/// Reads the site's current Nginx config so it can be restored later.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is backed up.
///
/// # Returns
///
/// * `Ok(String)` - The file's current contents
/// * `Err(())` - The file could not be read (already reported)
fn read_nginx_config_backup(nginx_config: &nginx::config::NginxConfig) -> Result<String, ()> {
    fs::read_to_string(&nginx_config.nginx_config_file_path).map_err(|e| {
        eprintln!(
            "✗ Failed to read existing Nginx configuration file for site '{}': {}",
            nginx_config.site_name, e
        );
        eprintln!("  Cannot proceed with the update without a backup.");
    })
}

/// Creates the SSL directory and issues + installs the certificate into it.
///
/// On issuance failure the directory is removed again, and the acme.sh
/// registration too if this update created it. That recursive removal
/// can only delete what this step created because:
/// - `ssl_root` is `/etc/nginx/ssl/{site_name}` with a site name already
///   validated as an RFC 1035 domain, so it cannot traverse elsewhere;
/// - [`sites::create_directory_if_not_exists`] refuses a path that already
///   `exists()` (a directory, file, or symlink), so the directory is always new
///   (missing parents are created by `create_dir_all`);
/// - `std::fs::remove_dir_all` removes symlinks inside it without following
///   them.
///
/// # Arguments
///
/// * `nginx_config` - The site to issue the certificate for.
/// * `ssl_root` - The site's SSL directory (`/etc/nginx/ssl/{site_name}`).
/// * `registered_before` - From [`acme_registration_before_update`].
///
/// # Returns
///
/// * `Ok(())` - `privkey.pem` and `fullchain.pem` are installed in `ssl_root`
/// * `Err(())` - Directory creation or issuance failed (already reported)
fn issue_ssl_certificate(
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
    registered_before: bool,
) -> Result<(), ()> {
    if let Err(e) = sites::create_directory_if_not_exists(ssl_root, Some(0o750)) {
        eprintln!("✗ Failed to create SSL directory: {}", e);
        if Path::new(ssl_root).exists() {
            eprintln!(
                "  '{}' is likely left over from an earlier attempt; inspect it and remove it manually before retrying.",
                ssl_root
            );
        }
        return Err(());
    }
    println!("✓ SSL directory created successfully");

    if let Err(e) = ssl::generate_ssl(nginx_config) {
        eprintln!("✗ SSL generation failed: {}", e);
        remove_ssl_directory(ssl_root);
        release_acme_registration(&nginx_config.site_name, registered_before);
        return Err(());
    }
    println!("✓ SSL certificates generated and installed successfully");
    Ok(())
}

/// Hands the SSL directory to `{sudo_user}:root`, matching what `spawn` does.
///
/// Failure is reported but not fatal: Nginx's master process runs as root and
/// can still read the certificates, so HTTPS works either way.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory.
fn hand_over_ssl_directory(ssl_root: &str) {
    let current_user = get_sudo_user();
    if let Err(e) = sites::set_path_owner_recursive(Some(&current_user), Some("root"), ssl_root) {
        eprintln!("✗ Failed to set SSL directory ownership: {}", e);
        eprintln!(
            "  HTTPS still works; fix it with: sudo chown -R {}:root {}",
            current_user, ssl_root
        );
    }
}

/// Appends the HTTPS server block to the site's config, exactly once.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file receives the HTTPS block;
///   must have `ssl_root` set.
///
/// # Returns
///
/// * `Ok(())` - The block was appended
/// * `Err(())` - Appending failed (already reported); the caller must restore
///   the backup
fn append_https_block(nginx_config: &nginx::config::NginxConfig) -> Result<(), ()> {
    let https_config = nginx_config.generate_config(nginx::config::NginxProtocol::Https);
    if let Err(e) = append_to_nginx_file(&nginx_config.nginx_config_file_path, &https_config) {
        eprintln!(
            "✗ Failed to update Nginx configuration file for HTTPS: {}",
            e
        );
        return Err(());
    }
    println!("✓ Nginx configuration file updated for HTTPS successfully");
    Ok(())
}

/// Checks the configuration with `nginx -t` right after the HTTPS append.
///
/// # Returns
///
/// * `Ok(())` - Nginx accepts the configuration
/// * `Err(())` - Validation failed (already reported); the caller must restore
///   the backup
fn validate_https_block() -> Result<(), ()> {
    validate_nginx_configuration().map_err(|e| {
        eprintln!(
            "✗ Nginx configuration validation failed after SSL update: {}",
            e
        );
    })
}

/// Writes `original_nginx_config` back to the site's config file, atomically
/// and refusing symlinks (via [`overwrite_nginx_file`]).
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is restored.
/// * `original_nginx_config` - The contents to restore.
///
/// # Returns
///
/// * `Ok(())` - The file holds the original contents again
/// * `Err(())` - The write failed (reported as CRITICAL)
fn restore_nginx_config(
    nginx_config: &nginx::config::NginxConfig,
    original_nginx_config: &str,
) -> Result<(), ()> {
    println!("Attempting to revert Nginx configuration...");
    if let Err(e) =
        overwrite_nginx_file(&nginx_config.nginx_config_file_path, original_nginx_config)
    {
        eprintln!(
            "✗ CRITICAL: Failed to revert Nginx configuration file: {}",
            e
        );
        eprintln!("  The Nginx configuration may be in an invalid state.");
        eprintln!(
            "  Manual intervention required to fix '{}'.",
            nginx_config.nginx_config_file_path
        );
        return Err(());
    }
    println!("✓ Successfully reverted Nginx configuration to original state");
    Ok(())
}

/// Undoes a failed HTTPS append: restores the Nginx config, then drops the
/// installed certificates.
///
/// The SSL directory is removed only once the config no longer references it;
/// if the restore fails the certificates are kept so the half-written config
/// is not made worse by pointing at missing files. The acme.sh registration
/// is left to the caller (`update_with_ssl`).
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is restored.
/// * `ssl_root` - The site's SSL directory, created by this update.
/// * `original_nginx_config` - The config contents read before the append.
///
/// # Returns
///
/// * `Ok(())` - The config was restored
/// * `Err(())` - The restore failed (reported); the SSL directory was kept
fn rollback_https_update(
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
    original_nginx_config: &str,
) -> Result<(), ()> {
    if restore_nginx_config(nginx_config, original_nginx_config).is_err() {
        eprintln!("  SSL files kept in '{}'.", ssl_root);
        return Err(());
    }
    remove_ssl_directory(ssl_root);
    Ok(())
}

/// What [`remove_ssl_directory`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SslDirCleanup {
    /// The directory existed and was removed.
    Removed,
    /// There was no directory to remove.
    Absent,
    /// Removal failed (already reported).
    Failed,
}

/// Removes the SSL directory created by `update_with_ssl`, reporting the
/// outcome.
///
/// Shares `delete`'s `remove_ssl_dir_step` (recursive, a symlink is removed,
/// never followed) because after installation the
/// directory holds the certificate files, which `std::fs::remove_dir` would
/// refuse to delete. acme.sh's own certificate state is left intact.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory.
///
/// # Returns
///
/// Whether the directory was removed, absent, or could not be removed.
fn remove_ssl_directory(ssl_root: &str) -> SslDirCleanup {
    match remove_ssl_dir_step(Some(ssl_root)) {
        Ok(StepDone::Removed) => {
            println!("✓ SSL directory '{}' removed", ssl_root);
            SslDirCleanup::Removed
        }
        Ok(StepDone::Skipped(_)) => {
            println!("  No SSL directory to remove at '{}'", ssl_root);
            SslDirCleanup::Absent
        }
        Err(e) => {
            eprintln!("✗ {e}");
            eprintln!("  Remove it manually before retrying `update --ssl`.");
            SslDirCleanup::Failed
        }
    }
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

    /// `--wp` alone never writes the config, so it skips the regular-file check.
    #[test]
    fn writes_nginx_config_is_false_for_wp_only() {
        assert!(!writes_nginx_config(false, None));
    }

    /// `--ssl` appends the HTTPS block, so it needs the check.
    #[test]
    fn writes_nginx_config_is_true_for_ssl() {
        assert!(writes_nginx_config(true, None));
    }

    /// `--php` rewrites the sockets, so it needs the check.
    #[test]
    fn writes_nginx_config_is_true_for_php() {
        assert!(writes_nginx_config(false, v("8.3")));
    }

    /// Both config-writing steps together still need the check.
    #[test]
    fn writes_nginx_config_is_true_for_ssl_and_php() {
        assert!(writes_nginx_config(true, v("8.3")));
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

    /// Shorthand for a failed sub-step outcome.
    const FAILED: UpdateStepOutcome = Err(StepFailure::ConfigIntact);
    /// Shorthand for a failed step that could not restore the config.
    const LEFT_MODIFIED: UpdateStepOutcome = Err(StepFailure::ConfigLeftModified);
    /// Shorthand for a successful step that left Nginx untouched.
    const UNCHANGED: UpdateStepOutcome = Ok(NginxChange::Unchanged);
    /// Shorthand for a successful step that changed the Nginx config.
    const CHANGED: UpdateStepOutcome = Ok(NginxChange::Changed);

    /// Original contents written to test config files.
    const ORIGINAL_CONFIG: &str = "server { listen 80; }\n";

    /// Builds the expected summary for terse assertions.
    fn summary(needs_reload: bool, any_failed: bool) -> UpdateSummary {
        UpdateSummary {
            needs_reload,
            any_failed,
            restore_needed: false,
        }
    }

    /// Builds an SSL-enabled config whose `.conf` file lives in `conf_dir`.
    fn config_in(conf_dir: &Path) -> nginx::config::NginxConfig {
        nginx::config::NginxConfig::new(
            "example.com".to_string(),
            "/var/www/html".to_string(),
            conf_dir.to_str().expect("utf-8 path").to_string(),
            true,
        )
    }

    /// Creates a non-empty SSL directory under `tmp`, like an installed cert.
    fn make_ssl_dir(tmp: &TempDir) -> std::path::PathBuf {
        let ssl_root = tmp.path().join("ssl");
        fs::create_dir(&ssl_root).expect("create ssl dir");
        fs::write(ssl_root.join("privkey.pem"), "key").expect("write key");
        fs::write(ssl_root.join("fullchain.pem"), "cert").expect("write cert");
        ssl_root
    }

    #[test]
    fn test_summary_of_no_steps_needs_nothing_and_succeeds() {
        let s = UpdateSummary::from_outcomes(&[]);
        assert_eq!(s, summary(false, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_successful_wordpress_step_alone_does_not_reload() {
        let s = UpdateSummary::from_outcomes(&[UNCHANGED]);
        assert_eq!(s, summary(false, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_successful_ssl_step_triggers_reload_and_succeeds() {
        let s = UpdateSummary::from_outcomes(&[CHANGED]);
        assert_eq!(s, summary(true, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_both_steps_succeeding_reload_and_succeed() {
        let s = UpdateSummary::from_outcomes(&[UNCHANGED, CHANGED]);
        assert_eq!(s, summary(true, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_failed_ssl_step_does_not_reload_and_fails() {
        let s = UpdateSummary::from_outcomes(&[FAILED]);
        assert_eq!(s, summary(false, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_failed_wordpress_step_still_reloads_successful_ssl_change_but_fails() {
        let s = UpdateSummary::from_outcomes(&[FAILED, CHANGED]);
        assert_eq!(s, summary(true, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_failed_ssl_after_successful_wordpress_fails_without_reload() {
        let s = UpdateSummary::from_outcomes(&[UNCHANGED, FAILED]);
        assert_eq!(s, summary(false, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_all_steps_failing_fails_without_reload() {
        let s = UpdateSummary::from_outcomes(&[FAILED, FAILED]);
        assert_eq!(s, summary(false, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_final_exit_code_is_zero_only_when_steps_and_nginx_succeed() {
        assert_eq!(
            summary(true, false).final_exit_code(NginxApply::Reloaded),
            0
        );
        assert_eq!(
            summary(false, false).final_exit_code(NginxApply::NotNeeded),
            0
        );
    }

    #[test]
    fn test_final_exit_code_fails_when_nginx_apply_fails() {
        for apply in [
            NginxApply::ReloadFailed,
            NginxApply::Restored,
            NginxApply::RestoreFailed,
        ] {
            assert_eq!(summary(true, false).final_exit_code(apply), 1, "{apply:?}");
            assert_eq!(summary(true, true).final_exit_code(apply), 1, "{apply:?}");
        }
    }

    #[test]
    fn test_final_exit_code_fails_when_a_step_failed() {
        assert_eq!(summary(true, true).final_exit_code(NginxApply::Reloaded), 1);
        assert_eq!(
            summary(false, true).final_exit_code(NginxApply::NotNeeded),
            1
        );
    }

    #[test]
    fn test_update_step_nginx_change_mapping() {
        assert_eq!(UpdateStep::WordPress.nginx_change(), NginxChange::Unchanged);
        assert_eq!(UpdateStep::Ssl.nginx_change(), NginxChange::Changed);
    }

    #[test]
    fn test_requested_steps_follow_flags_in_order() {
        assert_eq!(UpdateStep::requested(false, false, None), vec![]);
        assert_eq!(
            UpdateStep::requested(true, false, None),
            vec![UpdateStep::WordPress]
        );
        assert_eq!(
            UpdateStep::requested(false, true, None),
            vec![UpdateStep::Ssl]
        );
        assert_eq!(
            UpdateStep::requested(true, true, None),
            vec![UpdateStep::WordPress, UpdateStep::Ssl]
        );
    }

    /// Parses a known-good version literal for tests.
    fn ver(s: &str) -> PhpVersion {
        PhpVersion::parse(s).expect("valid test version")
    }

    #[test]
    fn test_php_step_nginx_change_is_changed() {
        assert_eq!(
            UpdateStep::Php(ver("8.3")).nginx_change(),
            NginxChange::Changed
        );
    }

    #[test]
    fn test_requested_steps_put_php_first() {
        let php = Some(ver("8.3"));
        assert_eq!(
            UpdateStep::requested(false, false, php),
            vec![UpdateStep::Php(ver("8.3"))]
        );
        assert_eq!(
            UpdateStep::requested(false, true, php),
            vec![UpdateStep::Php(ver("8.3")), UpdateStep::Ssl]
        );
        assert_eq!(
            UpdateStep::requested(true, true, php),
            vec![
                UpdateStep::Php(ver("8.3")),
                UpdateStep::WordPress,
                UpdateStep::Ssl
            ]
        );
    }

    #[test]
    fn test_only_ssl_is_blocked_by_a_failed_php_switch() {
        assert!(UpdateStep::Ssl.blocked_by_php_failure(true));
        assert!(!UpdateStep::Ssl.blocked_by_php_failure(false));
        assert!(!UpdateStep::WordPress.blocked_by_php_failure(true));
        assert!(!UpdateStep::Php(ver("8.3")).blocked_by_php_failure(true));
    }

    #[test]
    fn test_resolve_php_version_requested_wins_over_detected() {
        for ssl in [false, true] {
            assert_eq!(
                resolve_php_version(Some(ver("8.3")), &Ok(ver("8.1")), ssl),
                Ok(ver("8.3"))
            );
            let missing = Err(PhpFpmConfigError::NoFastcgiPass);
            assert_eq!(
                resolve_php_version(Some(ver("8.3")), &missing, ssl),
                Ok(ver("8.3"))
            );
        }
    }

    #[test]
    fn test_resolve_php_version_uses_detected_when_not_requested() {
        for ssl in [false, true] {
            assert_eq!(
                resolve_php_version(None, &Ok(ver("8.1")), ssl),
                Ok(ver("8.1"))
            );
        }
    }

    #[test]
    fn test_resolve_php_version_without_ssl_tolerates_undetected_version() {
        // Nothing writes the version (e.g. --wp alone), so no need to fail
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        assert_eq!(
            resolve_php_version(None, &undetected, false),
            Ok(PhpVersion::default_version())
        );
    }

    #[test]
    fn test_resolve_php_version_fails_closed_for_ssl_on_every_detection_error() {
        let errors = [
            PhpFpmConfigError::NoFastcgiPass,
            PhpFpmConfigError::Unrecognized("fastcgi_pass 127.0.0.1:9000;".to_string()),
            PhpFpmConfigError::Inconsistent(vec![ver("8.1"), ver("8.5")]),
        ];
        for e in errors {
            let message = resolve_php_version(None, &Err(e.clone()), true).expect_err("must fail");
            assert!(
                message.starts_with("Cannot detect the site's PHP version ("),
                "{message}"
            );
            assert!(message.contains(&e.to_string()), "{message}");
            assert!(!message.contains("default"), "{message}");
        }
    }

    #[test]
    fn test_undetectable_php_message_suggests_php_only_when_it_helps() {
        let mixed = PhpFpmConfigError::Inconsistent(vec![ver("8.1"), ver("8.5")]);
        assert!(undetectable_php_message(&mixed).ends_with("; pass --php X.Y to choose one"));
        let unfixable = [
            PhpFpmConfigError::NoFastcgiPass,
            PhpFpmConfigError::Unrecognized("fastcgi_pass 127.0.0.1:9000;".to_string()),
        ];
        for e in unfixable {
            let message = undetectable_php_message(&e);
            assert!(!message.contains("pass --php"), "{message}");
            assert!(
                message.contains("--php cannot rewrite this config"),
                "{message}"
            );
            assert!(
                message.contains("127.0.0.1:9000") || matches!(e, PhpFpmConfigError::NoFastcgiPass)
            );
        }
    }

    /// `--php X.Y` is the advertised remedy only where `set_php_version`
    /// accepts the config; this pins that assumption.
    #[test]
    fn test_set_php_version_supports_exactly_the_hinted_remedy() {
        let sock = |v: &str| format!("fastcgi_pass unix:/var/run/php/php{v}-fpm.sock;\n");
        let mixed = format!("{}{}", sock("8.1"), sock("8.5"));
        assert_eq!(
            set_php_version(&mixed, ver("8.3")),
            Ok(format!("{}{}", sock("8.3"), sock("8.3")))
        );
        assert!(set_php_version("server {}\n", ver("8.3")).is_err());
        assert!(set_php_version("fastcgi_pass 127.0.0.1:9000;\n", ver("8.3")).is_err());
    }

    /// Runs [`fold_step_outcomes`] with stubbed outcomes, returning the
    /// outcomes, the steps actually run and the number of skips reported.
    fn fold_with(
        steps: &[UpdateStep],
        stub: impl Fn(UpdateStep) -> UpdateStepOutcome,
    ) -> (Vec<UpdateStepOutcome>, Vec<UpdateStep>, usize) {
        let mut ran = Vec::new();
        let mut skips = 0;
        let outcomes = fold_step_outcomes(
            steps,
            |step| {
                ran.push(step);
                stub(step)
            },
            || skips += 1,
        );
        (outcomes, ran, skips)
    }

    #[test]
    fn test_fold_runs_every_step_when_php_succeeds() {
        let steps = UpdateStep::requested(true, true, Some(ver("8.3")));
        let (outcomes, ran, skips) = fold_with(&steps, |_| CHANGED);
        assert_eq!(outcomes, vec![CHANGED; 3]);
        assert_eq!(ran, steps);
        assert_eq!(skips, 0);
    }

    #[test]
    fn test_fold_skips_ssl_but_runs_wordpress_after_php_failure() {
        let steps = UpdateStep::requested(true, true, Some(ver("8.3")));
        for php_failure in [FAILED, LEFT_MODIFIED] {
            let (outcomes, ran, skips) = fold_with(&steps, |step| match step {
                UpdateStep::Php(_) => php_failure,
                _ => UNCHANGED,
            });
            assert_eq!(outcomes, vec![php_failure, UNCHANGED, FAILED]);
            assert_eq!(
                ran,
                vec![UpdateStep::Php(ver("8.3")), UpdateStep::WordPress]
            );
            assert_eq!(skips, 1);
        }
    }

    #[test]
    fn test_fold_keeps_running_after_non_php_failures() {
        let steps = UpdateStep::requested(true, true, None);
        let (outcomes, ran, skips) = fold_with(&steps, |_| FAILED);
        assert_eq!(outcomes, vec![FAILED, FAILED]);
        assert_eq!(ran, steps);
        assert_eq!(skips, 0);
    }

    #[test]
    fn test_step_failure_after_restore() {
        assert_eq!(
            StepFailure::after_restore(Ok(())),
            StepFailure::ConfigIntact
        );
        assert_eq!(
            StepFailure::after_restore(Err(())),
            StepFailure::ConfigLeftModified
        );
    }

    #[test]
    fn test_final_action_follows_outcomes() {
        let action = |o: &[UpdateStepOutcome]| UpdateSummary::from_outcomes(o).final_action();
        assert_eq!(action(&[]), FinalNginxAction::Nothing);
        assert_eq!(action(&[UNCHANGED, FAILED]), FinalNginxAction::Nothing);
        assert_eq!(action(&[CHANGED]), FinalNginxAction::ApplyChanges);
        assert_eq!(action(&[FAILED, CHANGED]), FinalNginxAction::ApplyChanges);
        assert_eq!(action(&[LEFT_MODIFIED]), FinalNginxAction::RestorePreUpdate);
        // A broken leftover config is never reloaded, even with other changes
        assert_eq!(
            action(&[CHANGED, LEFT_MODIFIED]),
            FinalNginxAction::RestorePreUpdate
        );
    }

    #[test]
    fn test_left_modified_step_fails_and_needs_restore() {
        let s = UpdateSummary::from_outcomes(&[LEFT_MODIFIED, UNCHANGED]);
        assert!(s.restore_needed && s.any_failed && !s.needs_reload);
        assert_eq!(s.final_exit_code(NginxApply::Restored), 1);
        assert_eq!(s.final_exit_code(NginxApply::RestoreFailed), 1);
    }

    #[test]
    fn test_php_switch_needed() {
        assert!(!php_switch_needed(&Ok(ver("8.5")), ver("8.5")));
        assert!(php_switch_needed(&Ok(ver("8.1")), ver("8.5")));
        assert!(php_switch_needed(
            &Err(PhpFpmConfigError::NoFastcgiPass),
            ver("8.5")
        ));
        let mixed = Err(PhpFpmConfigError::Inconsistent(vec![
            ver("8.1"),
            ver("8.5"),
        ]));
        assert!(php_switch_needed(&mixed, ver("8.5")));
    }

    #[test]
    fn test_fpm_preflight_needed_for_every_written_socket() {
        let same = Ok(ver("8.5"));
        let other = Ok(ver("8.1"));
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        // --ssl always writes a socket path
        assert!(fpm_preflight_needed(None, &same, true));
        assert!(fpm_preflight_needed(None, &undetected, true));
        assert!(fpm_preflight_needed(Some(ver("8.5")), &same, true));
        // --php writes only when it differs from the current version
        assert!(fpm_preflight_needed(Some(ver("8.5")), &other, false));
        assert!(fpm_preflight_needed(Some(ver("8.5")), &undetected, false));
        assert!(!fpm_preflight_needed(Some(ver("8.5")), &same, false));
        // --wp alone writes nothing
        assert!(!fpm_preflight_needed(None, &other, false));
    }

    #[test]
    fn test_remove_ssl_directory_deletes_non_empty_directory() {
        let tmp = TempDir::new().expect("create temp dir");
        let ssl_root = make_ssl_dir(&tmp);

        let cleanup = remove_ssl_directory(ssl_root.to_str().expect("utf-8 path"));

        assert_eq!(cleanup, SslDirCleanup::Removed);
        assert!(!ssl_root.exists());
    }

    #[test]
    fn test_remove_ssl_directory_on_missing_directory_does_not_fail() {
        let tmp = TempDir::new().expect("create temp dir");
        let ssl_root = tmp.path().join("missing");

        let cleanup = remove_ssl_directory(ssl_root.to_str().expect("utf-8 path"));

        assert_eq!(cleanup, SslDirCleanup::Absent);
        assert!(tmp.path().exists());
    }

    #[test]
    fn test_write_nginx_config_replaces_existing_file() {
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(
            write_nginx_config(&config, "server { listen 81; }\n"),
            Ok(())
        );
        let written = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert_eq!(written, "server { listen 81; }\n");
    }

    #[test]
    fn test_write_nginx_config_never_creates_a_missing_file() {
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());

        assert_eq!(write_nginx_config(&config, ORIGINAL_CONFIG), Err(()));
        assert!(!Path::new(&config.nginx_config_file_path).exists());
    }

    #[test]
    fn test_is_acme_not_registered_error_matches_acme_sh_messages() {
        // acme.sh 3.x `remove()` wording, as returned by remove_site_from_acme.
        assert!(is_acme_not_registered_error(
            "Failed to remove site a.test from acme:\nError output:\na.test is not an issued domain, skipping."
        ));
        assert!(is_acme_not_registered_error(
            "a.test has already been removed. You can remove the folder by yourself: /root/.acme.sh/a.test_ecc"
        ));
        assert!(!is_acme_not_registered_error(
            "Failed to execute acme.sh: No such file or directory"
        ));
        assert!(!is_acme_not_registered_error(""));
    }

    #[test]
    fn test_rollback_https_update_restores_config_and_removes_ssl_dir() {
        // Under /tmp: the restore goes through overwrite_nginx_file, which only
        // writes inside its allowed Nginx directories (macOS defaults to /var/folders)
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, "half-written https block")
            .expect("write config");
        let ssl_root = make_ssl_dir(&tmp);

        let result = rollback_https_update(&config, ssl_root.to_str().unwrap(), ORIGINAL_CONFIG);

        assert_eq!(result, Ok(()));
        let restored = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert_eq!(restored, ORIGINAL_CONFIG);
        assert!(!ssl_root.exists());
    }

    #[test]
    fn test_rollback_https_update_keeps_ssl_dir_when_restore_fails() {
        let tmp = TempDir::new().expect("create temp dir");
        // The config's parent directory does not exist, so the restore write fails
        let config = config_in(&tmp.path().join("missing-conf-dir"));
        let ssl_root = make_ssl_dir(&tmp);

        let result = rollback_https_update(&config, ssl_root.to_str().unwrap(), ORIGINAL_CONFIG);

        assert_eq!(result, Err(()));
        assert!(ssl_root.join("privkey.pem").exists());
        assert!(ssl_root.join("fullchain.pem").exists());
    }

    #[test]
    fn test_read_nginx_config_backup_of_missing_file_fails() {
        let tmp = TempDir::new().expect("create temp dir");
        let config = config_in(tmp.path());

        assert_eq!(read_nginx_config_backup(&config), Err(()));
    }

    #[test]
    fn test_read_nginx_config_backup_returns_contents() {
        let tmp = TempDir::new().expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(
            read_nginx_config_backup(&config),
            Ok(ORIGINAL_CONFIG.to_string())
        );
    }

    /// Creates a temp dir under `/tmp`, the only temp location
    /// `append_to_nginx_file` accepts (macOS' default temp dir is rejected).
    fn nginx_writable_tmp() -> TempDir {
        tempfile::Builder::new()
            .prefix("e2sp-commands-test-")
            .tempdir_in("/tmp")
            .expect("create temp dir under /tmp")
    }

    #[test]
    fn test_append_https_block_appends_exactly_one_block() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(append_https_block(&config), Ok(()));

        let content = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert!(content.starts_with(ORIGINAL_CONFIG));
        // One block = one opening + one closing marker
        assert_eq!(content.matches(NGINX_HTTPS_CONFIG_MARKER).count(), 2);
        assert_eq!(content.matches("listen 443").count(), 1);
    }

    #[test]
    fn test_append_https_block_to_missing_file_fails() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());

        assert_eq!(append_https_block(&config), Err(()));
        assert!(!Path::new(&config.nginx_config_file_path).exists());
    }

    // ===== update --setup =====

    #[test]
    fn test_update_requested_counts_setup_alone() {
        assert!(!update_requested(false, false, None, false));
        assert!(update_requested(false, false, None, true));
        assert!(update_requested(true, false, None, false));
        assert!(update_requested(false, true, None, false));
        assert!(update_requested(false, false, Some(ver("8.3")), false));
    }

    #[test]
    fn test_update_ssl_outcome_follows_the_ssl_step() {
        let php = UpdateStep::Php(ver("8.3"));
        let ok = Ok(NginxChange::Changed);
        let failed = Err(StepFailure::ConfigIntact);
        assert_eq!(update_ssl_outcome(&[], &[]), SslOutcome::NotRequested);
        assert_eq!(
            update_ssl_outcome(&[php, UpdateStep::WordPress], &[ok, failed]),
            SslOutcome::NotRequested
        );
        assert_eq!(
            update_ssl_outcome(&[php, UpdateStep::Ssl], &[failed, ok]),
            SslOutcome::Succeeded
        );
        assert_eq!(
            update_ssl_outcome(&[php, UpdateStep::Ssl], &[ok, failed]),
            SslOutcome::Failed
        );
        assert_eq!(
            update_ssl_outcome(&[UpdateStep::Ssl], &[Err(StepFailure::ConfigLeftModified)]),
            SslOutcome::Failed
        );
    }

    #[test]
    fn test_after_steps_collects_update_state() {
        let ok = Ok(NginxChange::Changed);
        let after = AfterSteps::collect(
            &[UpdateStep::Ssl],
            &[ok],
            NginxApply::Reloaded,
            "server {}",
            false,
        );
        assert_eq!(
            after,
            AfterSteps {
                any_step_failed: false,
                nginx_applied: true,
                had_https_before: false,
                ssl: SslOutcome::Succeeded,
                rerun: Rerun::default(),
            }
        );
        let https = format!("{NGINX_HTTPS_CONFIG_MARKER}\nserver {{}}");
        let after = AfterSteps::collect(
            &[UpdateStep::WordPress],
            &[Err(StepFailure::ConfigIntact)],
            NginxApply::ReloadFailed,
            &https,
            false,
        );
        assert_eq!(
            after,
            AfterSteps {
                any_step_failed: true,
                nginx_applied: false,
                had_https_before: true,
                ssl: SslOutcome::NotRequested,
                rerun: Rerun {
                    prerequisites: vec![RerunPrerequisite::ReloadNginx],
                    flags: vec!["--wp".to_string()],
                    already_present: vec![],
                },
            }
        );
        let none = AfterSteps::collect(&[], &[], NginxApply::NotNeeded, "", false);
        assert!(!none.any_step_failed && none.nginx_applied);
    }

    /// Outcomes used by the `rerun_plan` tests.
    const RAN_CHANGED: UpdateStepOutcome = Ok(NginxChange::Changed);
    const RAN_UNCHANGED: UpdateStepOutcome = Ok(NginxChange::Unchanged);
    const FAILED_INTACT: UpdateStepOutcome = Err(StepFailure::ConfigIntact);
    const FAILED_LEFT_MODIFIED: UpdateStepOutcome = Err(StepFailure::ConfigLeftModified);
    const PRESENT: UpdateStepOutcome = Err(StepFailure::AlreadyPresent);

    /// `--php 8.5 --wp --ssl`, in step order.
    fn all_steps() -> [UpdateStep; 3] {
        [
            UpdateStep::Php(ver("8.5")),
            UpdateStep::WordPress,
            UpdateStep::Ssl,
        ]
    }

    /// The re-run plan's flags.
    fn rerun_flags(outcomes: &[UpdateStepOutcome], apply: NginxApply) -> Vec<String> {
        rerun_plan(&all_steps(), outcomes, apply, false).flags
    }

    #[test]
    fn test_rerun_plan_is_empty_when_everything_succeeded() {
        let ok = [RAN_CHANGED, RAN_UNCHANGED, RAN_CHANGED];
        assert_eq!(
            rerun_plan(&all_steps(), &ok, NginxApply::Reloaded, false),
            Rerun::default()
        );
        assert_eq!(
            rerun_plan(
                &[UpdateStep::WordPress],
                &[RAN_UNCHANGED],
                NginxApply::NotNeeded,
                false
            ),
            Rerun::default()
        );
    }

    #[test]
    fn test_rerun_plan_repeats_failed_and_skipped_steps() {
        // A failed (or skipped) --ssl is repeated, so the URL becomes https.
        let outcomes = [RAN_CHANGED, RAN_UNCHANGED, FAILED_INTACT];
        assert_eq!(rerun_flags(&outcomes, NginxApply::Reloaded), ["--ssl"]);
        let outcomes = [RAN_CHANGED, FAILED_INTACT, RAN_CHANGED];
        assert_eq!(rerun_flags(&outcomes, NginxApply::Reloaded), ["--wp"]);
        let outcomes = [FAILED_INTACT, RAN_UNCHANGED, FAILED_INTACT];
        assert_eq!(
            rerun_flags(&outcomes, NginxApply::NotNeeded),
            ["--php 8.5", "--ssl"]
        );
    }

    #[test]
    fn test_rerun_plan_never_repeats_a_step_left_live_after_a_failed_reload() {
        // The config is valid and on disk: reloading makes --php/--ssl live,
        // and `update --ssl` would refuse the HTTPS block it finds.
        let plan = rerun_plan(
            &all_steps(),
            &[RAN_CHANGED, RAN_UNCHANGED, RAN_CHANGED],
            NginxApply::ReloadFailed,
            false,
        );
        assert_eq!(
            plan,
            Rerun {
                prerequisites: vec![RerunPrerequisite::ReloadNginx],
                flags: vec![],
                already_present: vec![],
            }
        );
    }

    #[test]
    fn test_rerun_plan_repeats_restored_steps_and_removes_kept_certificates() {
        // Restore after a failed final validation: --php and --ssl are
        // undone, --wp files remain; the certificates were kept, so they
        // must go before `--ssl` can run again.
        let plan = rerun_plan(
            &all_steps(),
            &[RAN_CHANGED, RAN_UNCHANGED, RAN_CHANGED],
            NginxApply::Restored,
            false,
        );
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(plan.prerequisites, [RerunPrerequisite::RemoveSslDirectory]);
        // An unchanged (no-op) --php needs no repeat.
        let plan = rerun_plan(
            &all_steps(),
            &[RAN_UNCHANGED, RAN_UNCHANGED, RAN_CHANGED],
            NginxApply::Restored,
            false,
        );
        assert_eq!(plan.flags, ["--ssl"]);
    }

    #[test]
    fn test_rerun_plan_after_a_step_left_the_config_modified() {
        // --ssl left the config modified (certs kept); the pre-update
        // restore also undid the successful --php.
        let outcomes = [RAN_CHANGED, RAN_UNCHANGED, FAILED_LEFT_MODIFIED];
        let plan = rerun_plan(&all_steps(), &outcomes, NginxApply::Restored, false);
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(plan.prerequisites, [RerunPrerequisite::RemoveSslDirectory]);
        // A failed --php restore keeps no certificates.
        let outcomes = [FAILED_LEFT_MODIFIED, RAN_UNCHANGED, FAILED_INTACT];
        let plan = rerun_plan(&all_steps(), &outcomes, NginxApply::Restored, false);
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert!(plan.prerequisites.is_empty());
        // The retry failed too: repair first, then remove the certificates.
        let outcomes = [RAN_CHANGED, RAN_UNCHANGED, FAILED_LEFT_MODIFIED];
        let plan = rerun_plan(&all_steps(), &outcomes, NginxApply::RestoreFailed, false);
        assert_eq!(
            plan.prerequisites,
            [
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectory
            ]
        );
    }

    #[test]
    fn test_rerun_plan_never_suggests_removing_referenced_certificates() {
        // A failed restore may leave the HTTPS block pointing at the certs.
        let outcomes = [RAN_CHANGED, RAN_UNCHANGED, FAILED_LEFT_MODIFIED];
        let plan = rerun_plan(&all_steps(), &outcomes, NginxApply::RestoreFailed, true);
        assert_eq!(
            plan.prerequisites,
            [
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced
            ]
        );
        let ok = [RAN_CHANGED, RAN_UNCHANGED, RAN_CHANGED];
        let plan = rerun_plan(&all_steps(), &ok, NginxApply::Restored, true);
        assert_eq!(
            plan.prerequisites,
            [RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced]
        );
        let text = prerequisite_text(
            RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced,
            "x.com",
        );
        assert!(
            text.contains("still references /etc/nginx/ssl/x.com"),
            "{text}"
        );
        assert!(!text.contains("rm -r"), "{text}");
        // Without a restore nothing was kept, referenced or not.
        assert!(
            rerun_plan(&all_steps(), &ok, NginxApply::Reloaded, true)
                .prerequisites
                .is_empty()
        );
    }

    #[test]
    fn test_config_references_dir_needs_a_path_inside_it() {
        let dir = "/etc/nginx/ssl/x.com";
        assert!(config_references_path(
            "ssl_certificate /etc/nginx/ssl/x.com/fullchain.pem;",
            dir
        ));
        assert!(!config_references_path("listen 443 ssl;", dir));
        assert!(!config_references_path(
            "ssl_certificate /etc/nginx/ssl/x.com.old/fullchain.pem;",
            dir
        ));
        assert!(!config_references_path("", dir));
    }

    #[test]
    fn test_ssl_dir_referenced_reads_the_config_and_fails_safe() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let ssl_root = config.ssl_root.clone().unwrap();
        // Missing (unreadable) config: assume referenced.
        assert!(ssl_dir_referenced(&config));
        fs::write(&config.nginx_config_file_path, "server { listen 80; }").unwrap();
        assert!(!ssl_dir_referenced(&config));
        let https = format!("server {{ ssl_certificate {ssl_root}/fullchain.pem; }}");
        fs::write(&config.nginx_config_file_path, https).unwrap();
        assert!(ssl_dir_referenced(&config));
        let http_only = build_spawn_config("x.com", false, ver("8.5"));
        assert!(!ssl_dir_referenced(&http_only));
    }

    #[test]
    fn test_rerun_plan_omits_features_that_already_exist() {
        let plan = rerun_plan(
            &[UpdateStep::WordPress, UpdateStep::Ssl],
            &[PRESENT, PRESENT],
            NginxApply::NotNeeded,
            false,
        );
        assert!(plan.flags.is_empty() && plan.prerequisites.is_empty());
        assert_eq!(
            plan.already_present,
            [UpdateStep::WordPress, UpdateStep::Ssl]
        );
        // Mixed with a failure that can be retried.
        let plan = rerun_plan(
            &all_steps(),
            &[FAILED_INTACT, PRESENT, FAILED_INTACT],
            NginxApply::NotNeeded,
            false,
        );
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(plan.already_present, [UpdateStep::WordPress]);
    }

    #[test]
    fn test_update_step_flag() {
        let flags: Vec<String> = all_steps().iter().map(|s| s.flag()).collect();
        assert_eq!(flags, ["--php 8.5", "--wp", "--ssl"]);
    }

    #[test]
    fn test_skipped_setup_lines_single_line_without_prerequisites() {
        let rerun = Rerun {
            flags: vec!["--ssl".to_string()],
            ..Rerun::default()
        };
        assert_eq!(
            skipped_setup_lines("x.com", &rerun, "qa"),
            ["  Fix the cause, then run: sudo e2sp update x.com --ssl --setup --profile qa"]
        );
        assert_eq!(
            skipped_setup_lines("x.com", &rerun, "default"),
            ["  Fix the cause, then run: sudo e2sp update x.com --ssl --setup"]
        );
        assert_eq!(
            skipped_setup_lines("x.com", &Rerun::default(), "rocket"),
            ["  Fix the cause, then run: sudo e2sp update x.com --setup --profile rocket"]
        );
    }

    #[test]
    fn test_skipped_setup_lines_number_prerequisites_before_the_command() {
        let reload = Rerun {
            prerequisites: vec![RerunPrerequisite::ReloadNginx],
            ..Rerun::default()
        };
        assert_eq!(
            skipped_setup_lines("x.com", &reload, "default"),
            [
                "  Fix the cause, then:",
                "    1. Reload Nginx: sudo nginx -t && sudo systemctl reload nginx",
                "    2. Run: sudo e2sp update x.com --setup",
            ]
        );
        let restored = Rerun {
            prerequisites: vec![
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectory,
            ],
            flags: vec!["--ssl".to_string()],
            already_present: vec![],
        };
        assert_eq!(
            skipped_setup_lines("x.com", &restored, "default"),
            [
                "  Fix the cause, then:",
                "    1. Restore /etc/nginx/conf.d/x.com.conf to its pre-update contents until `sudo nginx -t` passes",
                "    2. Remove the certificates the restore kept (the re-run installs them again): sudo rm -r /etc/nginx/ssl/x.com",
                "    3. Run: sudo e2sp update x.com --ssl --setup",
            ]
        );
    }

    #[test]
    fn test_skipped_setup_lines_explain_omitted_flags() {
        let rerun = Rerun {
            already_present: vec![UpdateStep::WordPress, UpdateStep::Ssl],
            ..Rerun::default()
        };
        assert_eq!(
            skipped_setup_lines("x.com", &rerun, "default"),
            [
                "  --wp is not repeated: the site already has a wp-config.php.",
                "  --ssl is not repeated: the site already has an HTTPS block.",
                "  Fix the cause, then run: sudo e2sp update x.com --setup",
            ]
        );
    }

    #[test]
    fn test_nginx_apply_success_and_restore_mapping() {
        assert!(NginxApply::NotNeeded.succeeded() && NginxApply::Reloaded.succeeded());
        for apply in [
            NginxApply::ReloadFailed,
            NginxApply::Restored,
            NginxApply::RestoreFailed,
        ] {
            assert!(!apply.succeeded(), "{apply:?}");
        }
        assert_eq!(NginxApply::after_restore(Ok(())), NginxApply::Restored);
        assert_eq!(
            NginxApply::after_restore(Err(())),
            NginxApply::RestoreFailed
        );
    }

    #[test]
    fn test_refuse_existing_wordpress_only_with_wp_config() {
        let tmp = TempDir::new().unwrap();
        let mut config = build_spawn_config("x.com", false, ver("8.5"));
        config.root = tmp.path().to_string_lossy().into_owned();
        assert_eq!(refuse_existing_wordpress(&config), Ok(()));
        fs::write(tmp.path().join("wp-config.php"), "<?php").unwrap();
        assert_eq!(
            refuse_existing_wordpress(&config),
            Err(StepFailure::AlreadyPresent)
        );
    }

    #[test]
    fn test_refuse_existing_ssl_distinguishes_https_block_from_leftover_files() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let ssl_root = make_ssl_dir(&tmp).to_string_lossy().into_owned();
        let empty_dir = tmp.path().join("no-ssl").to_string_lossy().into_owned();
        fs::write(&config.nginx_config_file_path, "server {}").unwrap();
        assert_eq!(refuse_existing_ssl(&config, &empty_dir), Ok(()));
        assert_eq!(
            refuse_existing_ssl(&config, &ssl_root),
            Err(StepFailure::ConfigIntact)
        );
        // What `check_if_https_in_nginx_config_file` looks for.
        let https = "server {}\nserver { listen 443 ssl; ssl_certificate /x/fullchain.pem; }";
        fs::write(&config.nginx_config_file_path, https).unwrap();
        assert_eq!(
            refuse_existing_ssl(&config, &empty_dir),
            Err(StepFailure::AlreadyPresent)
        );
        // Block and files: the block wins (SSL is set up).
        assert_eq!(
            refuse_existing_ssl(&config, &ssl_root),
            Err(StepFailure::AlreadyPresent)
        );
    }

    #[test]
    fn test_setup_after_update_skips_when_ssl_ok_but_nginx_apply_failed() {
        let after = AfterSteps::collect(
            &[UpdateStep::Ssl],
            &[Ok(NginxChange::Changed)],
            NginxApply::Restored,
            "server {}",
            false,
        );
        assert_eq!(after.ssl, SslOutcome::Succeeded);
        assert_eq!(after.rerun.flags, ["--ssl"]);
        let config = build_spawn_config("x.com", true, ver("8.5"));
        // The skip path returns before any WP-CLI call (none could run here).
        assert_eq!(
            setup_after_update(&config, PreparedSetup::for_tests(), after),
            1
        );
    }

    #[test]
    fn test_resolve_php_version_fails_closed_when_setup_needs_it() {
        // `--setup` passes `required = true` like `--ssl`: never a default guess.
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        assert!(resolve_php_version(None, &undetected, true).is_err());
        assert_eq!(
            resolve_php_version(Some(ver("8.4")), &undetected, true),
            Ok(ver("8.4"))
        );
    }

    #[test]
    fn test_wp_next_steps_wizard_hint_is_unchanged_without_setup() {
        assert_eq!(WpNextSteps::for_setup(false), WpNextSteps::Wizard);
        assert_eq!(
            WpNextSteps::Wizard.lines("x.com"),
            [
                "",
                "  Next steps:",
                "  1. Navigate to http://x.com to complete WordPress setup",
                "  2. Follow the installation wizard to set up your admin account",
                "  3. Configure your site settings and install themes/plugins as needed",
            ]
        );
    }

    #[test]
    fn test_wp_next_steps_with_setup_drops_the_wizard_hint() {
        assert_eq!(WpNextSteps::for_setup(true), WpNextSteps::AutomaticSetup);
        let lines = WpNextSteps::AutomaticSetup.lines("x.com");
        assert!(lines.iter().all(|l| !l.contains("wizard")), "{lines:?}");
        assert!(lines[0].contains("--setup"), "{lines:?}");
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
    fn test_update_refusal_message_per_reason() {
        assert_eq!(
            update_refusal_message("x.com", UpdateRefusal::Missing),
            "✗ Site 'x.com' does not exist. Cannot update."
        );
        assert_eq!(
            update_refusal_message("x.com", UpdateRefusal::Unmanaged),
            "✗ Site 'x.com' is not managed by e2sp. Cannot update."
        );
        assert_eq!(
            update_refusal_message("x.com", UpdateRefusal::Deactivated),
            "✗ Site 'x.com' is deactivated. Cannot update: run `e2sp activate x.com` first."
        );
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
    fn test_target_exists_refusal_names_both_files() {
        let lines = target_exists_refusal("x.com", "activate", "/c/a.deactivated", "/c/a");
        assert_eq!(
            lines[0],
            "✗ Site 'x.com' has both '/c/a.deactivated' and '/c/a'. Cannot activate without overwriting '/c/a'."
        );
        assert!(lines[1].contains("nothing was changed"), "{lines:?}");
    }

    #[test]
    fn test_site_toggle_roles_are_mirrored() {
        use ConfigRole::{Active, Deactivated};
        let d = SiteToggle::Deactivate;
        let a = SiteToggle::Activate;
        assert_eq!(
            (d.verb(), d.source(), d.target()),
            ("deactivate", Active, Deactivated)
        );
        assert_eq!(
            (a.verb(), a.source(), a.target()),
            ("activate", Deactivated, Active)
        );
    }

    #[test]
    fn test_toggle_site_config_renames_a_managed_config_both_ways() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        let deactivated = tmp.path().join("x.com.conf.deactivated");
        write_managed(&active);
        let content = fs::read(&active).unwrap();
        let active_str = active.to_str().unwrap();

        toggle_site_config(
            "x.com",
            &SiteConfigs::inspect(active_str),
            SiteToggle::Deactivate,
        );
        assert!(!active.exists());
        assert_eq!(fs::read(&deactivated).unwrap(), content);

        toggle_site_config(
            "x.com",
            &SiteConfigs::inspect(active_str),
            SiteToggle::Activate,
        );
        assert!(!deactivated.exists());
        assert_eq!(fs::read(&active).unwrap(), content);
    }

    #[test]
    fn test_remove_site_configs_removes_only_the_given_roles() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        let deactivated = tmp.path().join("x.com.conf.deactivated");
        write_managed(&active);
        write_managed(&deactivated);
        let configs = SiteConfigs::inspect(active.to_str().unwrap());

        assert!(remove_site_configs(&configs, &[ConfigRole::Deactivated]));
        assert!(active.exists());
        assert!(!deactivated.exists());

        // An already-missing file counts as removed.
        assert!(remove_site_configs(
            &configs,
            &[ConfigRole::Active, ConfigRole::Deactivated]
        ));
        assert!(!active.exists());

        // No configs: nothing to remove, must not fail or create anything.
        assert!(remove_site_configs(&configs, &[]));
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn test_leftovers_refusal_lists_each_leftover_and_the_force_hint() {
        let leftovers = [
            Leftover::SiteDir("/w/x.com".into()),
            Leftover::Database("wp_x_com".into()),
        ];
        assert_eq!(
            leftovers_refusal("x.com", &leftovers),
            [
                "✗ Site 'x.com' does not exist (no e2sp Nginx config), but leftovers were found:",
                "  - site directory /w/x.com",
                "  - database wp_x_com",
                "  They may belong to a site e2sp does not manage; nothing was changed.",
                "  To remove them anyway: e2sp delete x.com --force",
            ]
        );
    }

    #[test]
    fn test_remove_site_configs_reports_a_failed_removal() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        fs::create_dir(&active).unwrap(); // remove_file fails on a directory
        let configs = SiteConfigs::inspect(active.to_str().unwrap());
        assert!(!remove_site_configs(&configs, &[ConfigRole::Active]));
        assert!(active.exists());
    }

    #[test]
    fn test_report_delete_step_is_true_only_on_success() {
        assert!(report_delete_step("a", Ok(StepDone::Removed)));
        assert!(report_delete_step("b", Ok(StepDone::Skipped("why".into()))));
        assert!(!report_delete_step("c", Err("boom".into())));
    }

    #[test]
    fn test_remove_ssl_dir_step_skips_missing_and_removes_existing() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("ssl");
        let dir_str = dir.to_str().unwrap();
        assert!(matches!(
            remove_ssl_dir_step(None),
            Ok(StepDone::Skipped(_))
        ));
        assert!(matches!(
            remove_ssl_dir_step(Some(dir_str)),
            Ok(StepDone::Skipped(_))
        ));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("k.pem"), "k").unwrap();
        assert_eq!(remove_ssl_dir_step(Some(dir_str)), Ok(StepDone::Removed));
        assert!(!dir.exists());
    }

    #[test]
    fn test_drop_database_step_never_drops_shared_or_unverifiable_db() {
        let configured = Ok(vec!["col-a.x".to_string(), "col.a.x".to_string()]);
        assert_eq!(
            drop_database_step("col.a.x", "wp_col_a_x", &configured),
            Ok(StepDone::Skipped(
                "Database 'wp_col_a_x' is used by site 'col-a.x'; not dropped.".into()
            ))
        );
        let err = drop_database_step("solo.x", "wp_solo_x", &Err("denied".into())).unwrap_err();
        assert_eq!(
            err,
            "Database 'wp_solo_x' not dropped: cannot check which sites use it: denied"
        );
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
    fn test_remove_ssl_dir_step_removes_a_dangling_symlink() {
        let tmp = TempDir::new().unwrap();
        let link = tmp.path().join("ssl");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &link).unwrap();
        let link_str = link.to_str().unwrap();
        assert_eq!(remove_ssl_dir_step(Some(link_str)), Ok(StepDone::Removed));
        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(remove_ssl_directory(link_str), SslDirCleanup::Absent);
    }

    #[test]
    fn test_dirs_in_use_refusal_lists_users_and_unverifiable_dirs() {
        let unused: DirUse = ("/w/x".into(), Ok(vec![]));
        assert_eq!(dirs_in_use_refusal("x", &[]), None);
        assert_eq!(
            dirs_in_use_refusal("x", std::slice::from_ref(&unused)),
            None
        );
        let used: DirUse = (
            "/s/x".into(),
            Ok(vec!["/c/a.conf".into(), "/c/b.conf".into()]),
        );
        let unknown: DirUse = ("/w/x".into(), Err("denied".into()));
        assert_eq!(
            dirs_in_use_refusal("x", &[unknown, used, unused]),
            Some(vec![
                "✗ Cannot delete site 'x': another Nginx config uses its files:".to_string(),
                "  - /w/x: cannot check which configs use it: denied".to_string(),
                "  - /s/x is used by /c/a.conf, /c/b.conf".to_string(),
                "  Removing them would break that config; nothing was changed.".to_string(),
                "  Point that config elsewhere (or remove it), then re-run `e2sp delete x`."
                    .to_string(),
            ])
        );
    }

    #[test]
    fn test_invalid_after_delete_lines_adds_partial_message_only_on_failure() {
        let ok = invalid_after_delete_lines("x.com", "boom", false);
        assert_eq!(
            ok,
            [
                "✗ Nginx configuration is invalid after deleting site 'x.com'; Nginx was not reloaded.",
                "Nginx error: \nboom",
                "  Fix the configuration until `nginx -t` passes, then reload Nginx.",
            ]
        );
        let failed = invalid_after_delete_lines("x.com", "boom", true);
        assert_eq!(failed[..3], ok[..]);
        assert_eq!(failed[3], partial_delete_message("x.com"));
        assert_eq!(failed.len(), 4);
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

    #[test]
    fn test_has_no_config_only_when_both_configs_are_absent() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        let deactivated = tmp.path().join("x.com.conf.deactivated");
        let inspect = || SiteConfigs::inspect(active.to_str().unwrap());
        assert!(has_no_config(&inspect()));
        write_managed(&deactivated);
        assert!(!has_no_config(&inspect()));
        fs::remove_file(&deactivated).unwrap();
        fs::write(&active, "server {}").unwrap();
        assert!(!has_no_config(&inspect()));
    }

    #[test]
    fn test_dir_users_fails_closed_when_the_nginx_dump_failed() {
        let failed: Result<String, String> = Err("nginx -T failed:\nboom".into());
        assert_eq!(
            dir_users("x.com", "/etc/nginx/ssl/x.com", &failed, None),
            Err("nginx -T failed: boom".into())
        );
    }

    #[test]
    fn test_partial_delete_message_suggests_a_rerun() {
        assert_eq!(
            partial_delete_message("x.com"),
            "✗ Site 'x.com' was only partially deleted: fix the errors above and re-run `e2sp delete x.com` (add --force once its config is gone)."
        );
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

    /// The `list` row of `dir/name`, classified as `list` would.
    fn row(dir: &Path, name: &str) -> Option<SiteInfo> {
        let entries = list_site_config_entries(dir.to_str().unwrap()).unwrap();
        let path = dir.join(name).to_string_lossy().into_owned();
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
        assert!(info("wp.e2sp.test").has_wordpress);
        assert!(!info("static.e2sp.test").has_wordpress);
        assert!(!info("missing.e2sp.test").has_wordpress);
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
                path: path.to_string_lossy().into_owned(),
                kind: SiteConfigEntryKind::Regular,
            };
            assert_eq!(site_info(&entry, d), None, "{path:?}");
        }
    }
}
