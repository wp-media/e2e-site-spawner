//! The `--wp` step of `update`: files, database, `wp-config.php`, uploads
//! directory, owner.

use std::path::Path;

use crate::cli::commands::leftover_hint;
use crate::cli::update_steps::StepFailure;
use crate::constants::{
    DB_CHARSET, DB_HOST, DB_PASSWORD, DB_USER, WEB_SERVER_GROUP, WEB_SERVER_USER,
};
use crate::nginx;
use crate::utils::db;
use crate::utils::download_url::DownloadUrl;
use crate::utils::sites::{self, FileCreationError, put_wordpress_in_site_directory};
use crate::utils::term::{err, out};

/// Prints [`leftover_hint`], if any, on stderr.
///
/// # Arguments
///
/// * `error` - The creation error, already reported.
pub(super) fn print_leftover_hint(error: &FileCreationError) {
    if let Some(hint) = leftover_hint(error) {
        err!("{hint}");
    }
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
/// * [`crate::cli::spawn::spawn_site`] - Creates new sites with WordPress from scratch
pub(super) fn update_with_wordpress(
    nginx_config: &nginx::config::NginxConfig,
    next: WpNextSteps,
    url: &DownloadUrl,
) -> Result<(), ()> {
    let site_name = &nginx_config.site_name;

    if let Err(e) = sites::check_wp_uploads_path(&nginx_config.root) {
        err!("✗ Cannot install WordPress: {}", e);
        err!("  WordPress was not installed. Correct the path named above, then retry.");
        return Err(());
    }

    // Check if database already exists (would indicate partial or previous installation)
    let db_name = db::create_db_name(site_name);
    match db::database_exists(&db_name, None) {
        Ok(exists) => {
            if exists {
                err!(
                    "✗ Database '{}' already exists for site '{}'. Cannot update.",
                    db_name,
                    site_name
                );
                err!("  This may indicate a previous WordPress installation.");
                err!("  Please check and clean up any existing database if needed.");
                return Err(());
            }
        }
        Err(e) => {
            err!("✗ Failed to check database existence: {}", e);
            err!("  Cannot proceed without verifying database state.");
            return Err(());
        }
    }

    out!("Attempting to install WordPress on this site...");
    out!("  Site directory: {}", nginx_config.root);
    out!("  Database name: {}", db_name);
    out!("  Download from: {}", url.host());

    // Step 1: Download and extract WordPress files to site directory
    match put_wordpress_in_site_directory(nginx_config.root.as_str(), url) {
        Ok(()) => {
            out!("✓ WordPress files installed successfully in site directory");
        }
        Err(e) => {
            err!("✗ Failed to install WordPress files: {}", e);
            err!("  Ensure the site directory exists and is writable.");
            return Err(());
        }
    }

    // Step 2: Create MySQL database for WordPress
    match db::create_wordpress_database(&db_name, false) {
        Ok(created_db_name) => {
            out!("✓ Database '{}' created successfully", created_db_name);

            // Note: created_db_name might differ from db_name if a suffix was added
            // due to conflicts, but we use the original for consistency
        }
        Err(e) => {
            err!("✗ Failed to create database: {}", e);
            err!("  WordPress files have been installed but database creation failed.");
            err!("  You may need to manually clean up the WordPress files.");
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
            out!("✓ WordPress configuration file (wp-config.php) created successfully");
        }
        Err(e) => {
            err!("✗ Failed to create wp-config.php file: {}", e);
            print_leftover_hint(&e);
            err!("  Attempting to clean up database...");

            // Rollback: Remove the database since configuration failed
            match db::drop_database(&db_name) {
                Ok(_) => {
                    out!("  Database '{}' has been removed.", db_name);
                }
                Err(drop_err) => {
                    err!(
                        "  WARNING: Failed to remove database '{}': {}",
                        db_name,
                        drop_err
                    );
                    err!("  Manual cleanup of the database may be required.");
                }
            }

            err!("  WordPress files remain in the directory and need manual cleanup.");
            return Err(());
        }
    }

    // Step 4: Create the uploads directory WordPress does not ship
    if let Err(e) = sites::create_wp_uploads_directory(&nginx_config.root) {
        err!("✗ Failed to create WordPress uploads directory: {}", e);
        print_leftover_hint(&e);
        err!("  WordPress is installed but media uploads will ask for FTP credentials.");
        return Err(());
    }
    out!("✓ WordPress uploads directory created successfully");

    // Step 5: Hand the tree to the web server, which wrote none of these files
    if let Err(e) = sites::set_web_server_ownership(&nginx_config.root) {
        err!("✗ Failed to set site directory ownership: {}", e);
        err!("  WordPress is installed but its files still belong to root, so uploads,");
        err!("  plugin installs, and debug logging will fail. Fix it with:");
        err!(
            "    sudo chown -R {}:{} {}",
            WEB_SERVER_USER,
            WEB_SERVER_GROUP,
            nginx_config.root
        );
        return Err(());
    }
    out!("✓ Site files ownership set to {}", WEB_SERVER_USER);

    out!("✓ WordPress successfully installed on site '{}'", site_name);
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
pub(super) fn refuse_existing_wordpress(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), StepFailure> {
    let wp_config_path = format!("{}/wp-config.php", nginx_config.root);
    if !Path::new(&wp_config_path).exists() {
        return Ok(());
    }
    err!(
        "✗ WordPress seems to already exist for site '{}'. Cannot update.",
        nginx_config.site_name
    );
    err!("  Found existing wp-config.php at: {}", wp_config_path);
    Err(StepFailure::AlreadyPresent)
}

/// What the `update --wp` step tells the user to do after installing the
/// WordPress files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WpNextSteps {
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
    pub(super) fn for_setup(setup: bool) -> Self {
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
        self.lines(site_name).iter().for_each(|line| out!("{line}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands::build_spawn_config;
    use crate::cli::update_steps::ver;
    use std::fs;
    use tempfile::TempDir;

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
}
