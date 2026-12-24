//! Global constants for the e2e-site-spawner application.
//!
//! This module contains all configuration constants used throughout the application,
//! including file paths, templates, and database settings. These constants provide
//! centralized configuration management, making it easy to adjust settings without
//! modifying code logic.
//!
//! # Organization
//!
//! Constants are grouped by their functional area:
//! - **Nginx Configuration**: Paths and templates for web server setup
//! - **WordPress**: Download URLs and installation settings
//! - **Database**: MySQL/MariaDB connection and configuration parameters
//!
//! # Usage
//!
//! ```ignore
//! use crate::constants::{SITES_PATH, DB_USER};
//!
//! println!("Sites will be created in: {}", SITES_PATH);
//! println!("WordPress database user: {}", DB_USER);
//! ```

use std::time::Duration;

// ============================================================================
// Nginx Configuration Constants
// ============================================================================

/// Base directory where all WordPress sites are installed.
///
/// This is the document root for all spawned sites. Each site will be created
/// as a subdirectory within this path, named after the site's domain.
///
/// # Default Value
/// `/var/www/html` - Standard web content directory on Unix/Linux systems
///
/// # Directory Structure
/// ```text
/// /var/www/html/
/// ├── example.com/       # First site
/// ├── blog.example.com/  # Second site
/// └── test.example.com/  # Third site
/// ```
///
/// # Requirements
/// - Directory must exist and be writable by the web server user
/// - Typically owned by `www-data` or `nginx` user
/// - Recommended permissions: 755
pub const SITES_PATH: &str = "/var/www/html";

/// Base directory for SSL certificate storage.
///
/// This directory contains subdirectories for each site's SSL certificates.
/// Certificates are organized by domain name to prevent conflicts.
///
/// # Default Value
/// `/etc/nginx/ssl` - Standard SSL certificate location for Nginx
///
/// # Directory Structure
/// ```text
/// /etc/nginx/ssl/
/// ├── example.com/
/// │   ├── privkey.pem     # Private key
/// │   └── fullchain.pem   # Certificate chain
/// └── blog.example.com/
///     ├── privkey.pem
///     └── fullchain.pem
/// ```
///
/// # Security
/// - Should have restricted permissions (typically 700)
/// - Only readable by root and nginx process
/// - Contains sensitive private key material
pub const SITES_SSL_PATH: &str = "/etc/nginx/ssl";

/// Nginx's configuration prefix (Debian `--conf-path=/etc/nginx/nginx.conf`):
/// relative `include` and `ssl_certificate*` paths resolve against it, so a
/// config may name `/etc/nginx/ssl/<site>` as `ssl/<site>`.
pub const NGINX_CONF_PREFIX: &str = "/etc/nginx";

/// Configuration home where acme.sh keeps its per-certificate state.
///
/// The tool always runs as root and the QA fleet installs acme.sh as root, so
/// acme.sh stores every certificate it manages below this directory.
///
/// # Default Value
/// `/root/.acme.sh` - acme.sh's `LE_CONFIG_HOME` for the root user
///
/// # Directory Structure
/// ```text
/// /root/.acme.sh/
/// ├── account.conf
/// └── example.com_ecc/        # ECC certs (acme.sh default); RSA ones: `example.com/`
///     ├── example.com.conf    # Renewal configuration
///     ├── example.com.key     # Private key
///     └── fullchain.cer       # Certificate + intermediates
/// ```
///
/// # Note
/// acme.sh can be pointed elsewhere through `LE_CONFIG_HOME`/`CERT_HOME`. Those
/// overrides are honoured by querying `acme.sh --info` first, so this constant is
/// only the fallback used with acme.sh releases older than 3.0.2 (2022-02-04),
/// which have no `--info` command.
pub const ACME_CONFIG_HOME: &str = "/root/.acme.sh";

/// Where acme.sh's official installer puts the script for root
/// (`$LE_WORKING_DIR/acme.sh`, `LE_WORKING_DIR` defaulting to `~/.acme.sh`).
///
/// The installer only adds a shell alias, not a `PATH` entry, so `sudo` cannot
/// find the script by name unless it was symlinked; e2sp then runs this file
/// directly, but only if it passes the trust checks in
/// [`crate::utils::acme_bin`].
pub const ACME_SH_FALLBACK_PATH: &str = "/root/.acme.sh/acme.sh";

/// Directory outside every site in which Nginx looks for ACME HTTP-01 tokens
/// first: `<ACME_CHALLENGE_ROOT>/.well-known/acme-challenge/<token>`. A token
/// that is not there is looked up in the site's own directory, so everything
/// works without this directory.
///
/// Site roots are writable by any local user, who could redirect what acme.sh
/// writes there as root. So `spawn --ssl` and `update --ssl` give acme.sh this
/// directory as webroot, and `migrate-acme` moves the sites that got HTTPS from an
/// older e2sp (`docs/plans/acme-challenge-dir.md`).
pub const ACME_CHALLENGE_ROOT: &str = "/var/lib/e2sp/acme";

/// Directory for Nginx site configuration files.
///
/// Each spawned site gets its own `.conf` file in this directory.
/// Nginx automatically includes all `.conf` files from this directory.
///
/// # Default Value
/// `/etc/nginx/conf.d` - Standard Nginx configuration directory
///
/// # File Naming
/// Configuration files are named as `{domain}.conf`
/// - `example.com.conf`
/// - `blog.example.com.conf`
///
/// # Nginx Include
/// Ensure your main nginx.conf includes:
/// ```nginx
/// include /etc/nginx/conf.d/*.conf;
/// ```
pub const NGINX_CONF_D_PATH: &str = "/etc/nginx/conf.d";

/// HTTP configuration template for Nginx sites.
///
/// This template is used for sites without SSL certificates.
/// It configures Nginx to serve the site over HTTP (port 80).
///
/// # Template Variables
/// The template contains placeholders that are replaced during site creation:
/// - `!{{site_name}}!` - The domain name
/// - `!{{site_path}}!` - The document root path
/// - `!{{acme_root}}!` - [`ACME_CHALLENGE_ROOT`]
/// - `!{{php_fpm_socket}}!` - The PHP-FPM socket path
///
/// # Contents
/// Loaded at compile time from `./assets/http.conf.template`
///
/// # Features
/// - Basic HTTP server configuration
/// - PHP-FPM integration for WordPress
/// - Standard WordPress rewrite rules
/// - Security headers and restrictions
pub const NGINX_HTTP_TEMPLATE: &str = include_str!("./assets/http.conf.template");

/// HTTPS configuration template for Nginx sites with SSL.
///
/// This template is used for sites with SSL certificates enabled.
/// It configures Nginx to serve the site over HTTPS (port 443) with
/// TLS encryption.
///
/// # Template Variables
/// The template contains placeholders that are replaced during site creation:
/// - `!{{site_name}}!` - The domain name
/// - `!{{site_path}}!` - The document root path
/// - `!{{acme_root}}!` - [`ACME_CHALLENGE_ROOT`]
/// - `!{{php_fpm_socket}}!` - The PHP-FPM socket path
/// - `!{{ssl_path}}!` - Path to SSL certificates
///
/// # Contents
/// Loaded at compile time from `./assets/https.conf.template`
///
/// # Features
/// - TLS 1.2/1.3 configuration
/// - SSL certificate paths
/// - HTTP/2 support
/// - Security headers (HSTS, etc.)
/// - HTTP to HTTPS redirect
pub const NGINX_HTTPS_TEMPLATE: &str = include_str!("./assets/https.conf.template");

/// Marker comment identifying HTTP configurations.
///
/// This unique marker is embedded in HTTP configuration files to identify
/// them as generated by the e2e-site-spawner. Used for:
/// - Configuration validation
/// - Cleanup operations
/// - Distinguishing managed vs manually created configs
///
/// # Format
/// Appears as a comment in nginx configuration files:
/// ```nginx
/// # ######E2SP-HTTP-CONFIGURATION######
/// server {
///     # ... configuration ...
/// }
/// ```
pub const NGINX_HTTP_CONFIG_MARKER: &str = "######E2SP-HTTP-CONFIGURATION######";

/// Marker comment identifying HTTPS configurations.
///
/// This unique marker is embedded in HTTPS configuration files to identify
/// them as generated by the e2e-site-spawner. Used for:
/// - Configuration validation
/// - Cleanup operations
/// - Distinguishing managed vs manually created configs
///
/// # Format
/// Appears as a comment in nginx configuration files:
/// ```nginx
/// # ######E2SP-HTTPS-CONFIGURATION######
/// server {
///     # ... HTTPS configuration ...
/// }
/// ```
pub const NGINX_HTTPS_CONFIG_MARKER: &str = "######E2SP-HTTPS-CONFIGURATION######";

/// Default HTML index file template.
///
/// This HTML content is used as a placeholder index.html file when creating
/// sites in HTML-only mode (without WordPress). Provides a simple landing page
/// indicating the site has been successfully created.
///
/// # Contents
/// Loaded at compile time from `./assets/default-index.html`
///
/// # Usage
/// Used when spawning a site with the `--no-wp` flag, creating a static HTML
/// site instead of installing WordPress.
///
/// # Features
/// - Responsive design
/// - E2E Site Spawner branding
/// - Instructions for next steps
pub const HTML_DEFAULT_INDEX_FILE: &str = include_str!("./assets/default-index.html");

// ============================================================================
// WordPress Configuration Constants
// ============================================================================

/// Default WordPress archive: the latest stable release from wordpress.org
/// (a `.tar.gz` whose top-level directory is `wordpress/`).
///
/// Used unless `[wordpress] download_url` in [`E2SP_CONFIG_PATH`] names a
/// mirror (see [`crate::utils::download_url::DownloadUrl`]). A pinned
/// release lives at `https://wordpress.org/wordpress-{version}.tar.gz`.
pub const LATEST_WORDPRESS_URL: &str = "https://wordpress.org/latest.tar.gz";

/// Media uploads directory, relative to the WordPress site root.
///
/// WordPress does **not** ship this directory in its release archive: it is
/// created on demand the first time a file is uploaded. When PHP-FPM cannot
/// create it, WordPress falls back to asking for FTP credentials, so the
/// spawner creates it up front and hands it to [`WEB_SERVER_USER`] along with
/// the rest of the site tree.
///
/// # Default Value
/// `wp-content/uploads`
pub const WP_UPLOADS_RELATIVE_PATH: &str = "wp-content/uploads";

/// Unix permissions applied to the WordPress uploads directory.
///
/// # Default Value
/// `0o777` - rwxrwxrwx
///
/// [`WEB_SERVER_USER`] ownership alone would be enough for WordPress to write
/// media. The wider mode matches the `0777` used for site roots under
/// [`SITES_PATH`] and lets QA drop fixtures into the directory over SSH
/// without sudo.
///
/// # ⚠️ Security Warning
/// World-writable uploads are only acceptable because the QA LNMP fleet is a
/// controlled, disposable environment. Never carry this mode over to a
/// production host.
pub const WP_UPLOADS_PERMISSIONS: u32 = 0o777;

/// Marker comment delimiting the e2sp-managed block inside `wp-config.php`.
///
/// The block holds the constants this tool enforces on every spawned site
/// (debug logging and direct filesystem writes). The marker makes the block
/// easy to spot when debugging a QA site and distinguishes it from values
/// inherited from `wp-config-sample.php`.
///
/// # Format
/// ```php
/// /* ######E2SP-WP-CONFIGURATION###### */
/// define( 'WP_DEBUG', true );
/// // ...
/// /* ######E2SP-WP-CONFIGURATION###### */
/// ```
pub const WP_CONFIG_E2SP_MARKER: &str = "######E2SP-WP-CONFIGURATION######";

// ============================================================================
// Filesystem Ownership Constants
// ============================================================================

/// System user that runs Nginx and the PHP-FPM worker processes.
///
/// Site files must be owned by this user so WordPress can write uploads,
/// install plugins and themes, and create `wp-content/debug.log` without
/// falling back to FTP credentials.
///
/// # Default Value
/// `www-data` - Debian/Ubuntu web server account
pub const WEB_SERVER_USER: &str = "www-data";

/// System group that runs Nginx and the PHP-FPM worker processes.
///
/// # Default Value
/// `www-data` - Debian/Ubuntu web server group
pub const WEB_SERVER_GROUP: &str = "www-data";

// ============================================================================
// Database Configuration Constants
// ============================================================================

/// MySQL/MariaDB root user for administrative operations.
///
/// Used for creating databases and granting privileges. This user must have
/// sufficient privileges to:
/// - CREATE databases
/// - GRANT privileges to other users
/// - FLUSH privileges
///
/// # Security Warning
/// In production environments, consider using a dedicated admin user
/// instead of root for better security isolation.
pub const DB_ROOT_USER: &str = "root";

/// WordPress database user name.
///
/// This is the MySQL/MariaDB user that WordPress will use to connect to
/// its database. This user is granted full privileges on each WordPress
/// database but has no privileges on other databases.
///
/// # Privileges
/// The WordPress user is granted:
/// - ALL PRIVILEGES on `wp_*` databases
/// - No global privileges
/// - Access only from localhost
///
/// # Security
/// - Should be created with a strong password in production
/// - Limited to localhost connections only
/// - Cannot access system databases
pub const DB_USER: &str = "wordpress";

/// Default password for the WordPress database user.
///
/// This password is used for all WordPress database connections in the
/// development environment.
///
/// # ⚠️ Security Warning
/// This default password is for **development environments only**.
/// In production:
/// - Generate unique, strong passwords for each site
/// - Store passwords securely (environment variables, secrets manager)
/// - Never commit production passwords to version control
///
/// # Password Requirements
/// For production, passwords should:
/// - Be at least 12 characters long
/// - Include mixed case, numbers, and special characters
/// - Be unique per installation
pub const DB_PASSWORD: &str = "pleaseadvise";

/// Database server hostname or IP address.
///
/// Specifies where the MySQL/MariaDB server is running.
///
/// # Default Value
/// `localhost` - Database on the same server
///
/// # Alternative Values
/// - `127.0.0.1` - IPv4 loopback
/// - `::1` - IPv6 loopback
/// - `mysql.example.com` - Remote database server
/// - `192.168.1.100` - Database server by IP
///
/// # Connection Method
/// - `localhost` uses Unix socket (faster for local connections)
/// - IP addresses use TCP/IP connection
pub const DB_HOST: &str = "localhost";

/// MySQL/MariaDB server port number.
///
/// Standard port for MySQL/MariaDB connections.
///
/// # Default Value
/// `3306` - Standard MySQL/MariaDB port
///
/// # Common Alternatives
/// - `3307` - Common alternative when 3306 is in use
/// - `33060` - MySQL X Protocol port
///
/// # Firewall Considerations
/// If using a remote database, ensure this port is:
/// - Open in the firewall
/// - Not exposed to the public internet
/// - Preferably accessed through VPN or private network
pub const DB_PORT: u16 = 3306;

/// Character set for WordPress databases.
///
/// UTF8MB4 provides full Unicode support including emojis and special characters.
///
/// # Default Value
/// `utf8mb4` - Full 4-byte UTF-8 support
///
/// # Why UTF8MB4?
/// - Supports all Unicode characters (including emojis 🎉)
/// - Required for modern WordPress installations
/// - Backward compatible with utf8 (3-byte UTF-8)
/// - Recommended by WordPress.org
///
/// # Compatibility
/// Requires:
/// - MySQL 5.5.3+ or MariaDB 5.5+
/// - WordPress 4.2+
pub const DB_CHARSET: &str = "utf8mb4";

/// Collation for WordPress databases.
///
/// Defines how string comparison and sorting works in the database.
///
/// # Default Value
/// `utf8mb4_general_ci` - Case-insensitive, accent-insensitive collation
///
/// # Collation Characteristics
/// - `utf8mb4` - Character set
/// - `general` - General purpose sorting rules
/// - `ci` - Case Insensitive
///
/// # Alternatives
/// - `utf8mb4_unicode_ci` - More accurate but slightly slower
/// - `utf8mb4_bin` - Binary comparison (case-sensitive)
/// - `utf8mb4_unicode_520_ci` - Unicode 5.2.0 standard
///
/// # WordPress Compatibility
/// WordPress works with any utf8mb4 collation, but `utf8mb4_general_ci`
/// provides the best balance of performance and compatibility.
pub const DB_COLLATION: &str = "utf8mb4_general_ci";

/// Server-side limit, in seconds, of every lock wait of e2sp's own MySQL
/// session (`SET SESSION lock_wait_timeout`, sent on connect).
///
/// Bounds the metadata-lock waits of `CREATE`/`DROP DATABASE` (e.g. another
/// session's open transaction on a table of the database), which otherwise
/// last a day (MariaDB default) or a year (MySQL). On expiry the server
/// answers error 1205 ([`crate::utils::db::DbError::LockWaitTimeout`]) and
/// the statement changes nothing. 60 s outlasts any brief lock of a QA site
/// yet fails a stuck one while the operator still waits. Both servers open the
/// locked grant tables without this limit in some statements (both:
/// `FLUSH PRIVILEGES`; MariaDB also `GRANT`/`REVOKE`), which then keep waiting:
/// [`DB_IO_TIMEOUT`] is the backstop there.
pub const DB_LOCK_WAIT_TIMEOUT_SECS: u32 = 60;

/// Client-side limit of each read or write on the MySQL connection: bounds a
/// hung server and the waits `lock_wait_timeout` does not cover
/// ([`crate::utils::db::DbError::IoTimeout`]). Also the limit of connecting as
/// a whole (connect, handshake, session setup): a Unix-socket `connect()`
/// blocks while a frozen server's accept backlog is full
/// ([`crate::utils::db::DbError::ConnectionError`]).
///
/// Twice [`DB_LOCK_WAIT_TIMEOUT_SECS`], so a lock wait ends with the server's
/// clear error 1205 first, with 60 s left for the statement itself (dropping
/// a QA WordPress database takes well under a second).
pub const DB_IO_TIMEOUT: Duration = Duration::from_secs(120);

/// Limit of the TCP connect, used only when no MySQL Unix socket exists. The
/// mysql crate has no such limit for a Unix socket: [`DB_IO_TIMEOUT`] bounds
/// that.
pub const DB_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

// The read timeout must leave the server's lock-wait error time to arrive,
// and the mysql crate rejects zero timeouts.
const _: () = assert!(
    DB_LOCK_WAIT_TIMEOUT_SECS >= 1
        && (DB_LOCK_WAIT_TIMEOUT_SECS as u64) < DB_IO_TIMEOUT.as_secs()
        && DB_CONNECT_TIMEOUT.as_secs() >= 1
);

/// PHP version used for new sites when no `--php` option is given.
///
/// Must be in the strict `X.Y` form accepted by
/// [`crate::utils::php::PhpVersion`]; a unit test enforces this.
///
/// When changing it, also change `FALLBACK_DEFAULT` in `src/utils/php.rs`;
/// the `default_constant_parses_and_matches_fallback` test fails if they
/// disagree.
///
/// # Default Value
/// `8.5` - PHP 8.5 (GA 2025-11-20)
pub const DEFAULT_PHP_VERSION: &str = "8.5";

/// Directory holding the PHP-FPM Unix sockets (`php<X.Y>-fpm.sock`).
///
/// Debian/Ubuntu PHP-FPM packages create one socket per installed and
/// running version here. `/var/run` is a symlink to `/run` on these systems.
///
/// # Default Value
/// `/var/run/php`
pub const PHP_FPM_SOCKET_DIR: &str = "/var/run/php";

// ============================================================================
// WP-CLI Runner Constants (`utils::wp_cli`)
// ============================================================================

/// Absolute path of the WP-CLI phar (official install location).
///
/// Must be a root-owned regular file that is not group/world-writable; see
/// [`crate::utils::wp_cli::check_phar`]. It is run through the site's PHP CLI,
/// never executed directly.
pub const WP_CLI_PATH: &str = "/usr/local/bin/wp";

/// Directory holding the versioned PHP CLI binaries (`php<X.Y>`).
///
/// Debian/Ubuntu `php<X.Y>-cli` packages install `/usr/bin/php<X.Y>`.
pub const PHP_CLI_DIR: &str = "/usr/bin";

/// Absolute path of util-linux `runuser`, used to drop root before running WP-CLI.
///
/// Absolute so root never resolves it through `PATH`.
pub const RUNUSER_BIN: &str = "/usr/sbin/runuser";

/// Absolute path of coreutils `env`, used (`env -i`) to give WP-CLI a clean environment.
pub const ENV_BIN: &str = "/usr/bin/env";

/// Root-owned state directory for WP-CLI; holds the `www-data`-owned `home/`
/// and `cache/` subdirectories (see
/// [`crate::utils::wp_cli::ensure_wp_cli_state_dir`]).
pub const WP_CLI_STATE_DIR: &str = "/var/cache/e2sp/wp-cli";

/// Wall-clock limit of one nginx command (`-t`, `-T`, `-s reload`; see
/// `nginx::command`) and of the `openssl` check whether a certificate has
/// expired ([`crate::utils::ssl::certificate_expiry`]: before an
/// `acme.sh --install-cert` and in the live HTTPS check).
///
/// All are local and take well under a second, even with hundreds of sites.
/// But nginx resolves upstream names while loading its configuration (the
/// system resolver waits 5 s per attempt by default), so broken DNS slows it
/// down; 60 s tolerates that and still ends a hang.
pub const NGINX_TIMEOUT: Duration = Duration::from_secs(60);

/// Where the running Nginx keeps the pid of its master (Debian and Ubuntu:
/// `pid /run/nginx.pid;`).
pub const NGINX_PID_PATH: &str = "/run/nginx.pid";

/// How long Nginx may take to end an earlier reload, and then to load its configuration
/// ([`crate::nginx::reload_proof`]). Normally 0.2 s; a port in use takes 2.5 s, as
/// Nginx tries it five times.
pub const NGINX_RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// Most bytes kept of each output stream of an nginx command.
///
/// `nginx -T` prints every loaded config file and `delete` must see all of
/// it: thousands of sites fit. A larger dump is refused, never parsed
/// ([`crate::nginx::config::dump_nginx_configuration`]).
pub const NGINX_OUTPUT_LIMIT: usize = 64 << 20;

/// Wall-clock limit of a WP-CLI step (or PHP check) that works only on the
/// local site and database (`core install`, `option update`, …).
///
/// These take seconds; the limit only stops a genuine hang (e.g. a MariaDB
/// lock wait: `lock_wait_timeout` defaults to a day). On expiry e2sp kills
/// the step's whole process group
/// ([`crate::utils::wp_cli::WpCliError::TimedOut`]).
pub const WP_CLI_LOCAL_TIMEOUT: Duration = Duration::from_secs(300);

/// Wall-clock limit of a WP-CLI step that downloads from wordpress.org
/// (`language core install`; plugin installs must use it too).
///
/// WordPress bounds the translations API call to 3 s (tried over https, then
/// http) and WP-CLI's `LanguagePackUpgrader` the package download to 600 s
/// (`download_url($package, 600)`). With PHP's curl extension that is a total
/// limit; without it (Requests' `fsockopen` transport) it is an idle limit per
/// read, so a trickling connection never ends. 900 s lets WordPress's own
/// limits fire first and bounds everything else.
pub const WP_CLI_NETWORK_TIMEOUT: Duration = Duration::from_secs(900);

/// Wall-clock limit of the WordPress archive extraction (`tar` as the web
/// server user, see [`crate::utils::sites::put_wordpress_in_site_directory`]).
///
/// Purely local (~40 MB gzip into the site root): seconds normally, so this
/// only ends a hang (e.g. a stuck filesystem); on expiry the extraction's
/// process group is killed and `spawn` rolls back. The download before it is
/// bounded by curl's own limits plus a backstop derived from them.
pub const WORDPRESS_EXTRACT_TIMEOUT: Duration = Duration::from_secs(300);

/// Wall-clock limit of `acme.sh --issue` (see [`crate::utils::ssl::generate_ssl`]).
///
/// An HTTP-01 issuance normally takes well under a minute, and acme.sh's own
/// bounded retries (acme.sh 3.1.8: up to 20 attempts per CA request with
/// 2/5/10/20 s backoff, 30 authorization polls 2 s apart, 10 finalize and
/// 30 certificate polls) end most failures within minutes. But its CA
/// requests run `curl` without `--max-time`, so a stalled connection never
/// ends, and it honours a CA `Retry-After` of up to 600 s. 900 s lets
/// acme.sh report its own failures first and still ends a true hang; on
/// expiry its process group is killed and the SSL step fails (rollback).
pub const ACME_ISSUE_TIMEOUT: Duration = Duration::from_secs(900);

/// Wall-clock limit of the local acme.sh commands (`--version`, `--info`,
/// `--install-cert`, `--remove`).
///
/// They only read or write acme.sh's own files, except that
/// `--install-cert` runs the reload command (`systemctl reload nginx`): a
/// second or so normally; this only stops a hang, e.g. in a rollback that
/// would otherwise never finish.
pub const ACME_LOCAL_TIMEOUT: Duration = Duration::from_secs(300);

/// Wall-clock limit of one local TLS handshake (see
/// [`crate::utils::tls_probe`]); milliseconds normally.
pub const TLS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for a reloaded Nginx to serve HTTPS: a reload is
/// asynchronous, but takes well under a second even with many sites.
pub const HTTPS_LIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Limit of one request that asks Nginx for a challenge file, redirects included
/// (see [`crate::utils::challenge_probe`]); milliseconds normally, as the file is
/// static.
pub const CHALLENGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for a reloaded Nginx to serve a challenge file (see
/// [`HTTPS_LIVE_TIMEOUT`]).
pub const CHALLENGE_LIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// No further address of Nginx is asked for a challenge file later than this after
/// the first ([`crate::utils::challenge_check`]). Normally an address takes a
/// second, so this is enough for about 50; the last one can take 30 s more.
pub const CHALLENGE_CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// Limit of one request that asks PHP-FPM for the `wp-config.php` that keeps a site
/// closed (see [`crate::utils::guard_probe`]); a millisecond normally.
pub const GUARD_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for PHP to run that file instead of an older one in OPcache: a
/// little more than `opcache.revalidate_freq = 60`, a usual setting (PHP's own is 2).
pub const GUARD_LIVE_TIMEOUT: Duration = Duration::from_secs(65);

/// Lock file that keeps e2sp runs apart ([`crate::utils::host_lock`]). `/run`
/// belongs to root and is emptied at boot; the file itself is never deleted.
pub const HOST_LOCK_PATH: &str = "/run/e2sp.lock";

/// How long a run waits for the host lock unless `--wait` says otherwise.
///
/// Covers a run that hangs in its longest step and then hits every limit of
/// the rollback, with all waits that need no fault (2380 s, checked below), plus
/// [`NORMAL_STEPS`]. A run in which every step hangs needs about two hours: not worth
/// waiting for.
pub const HOST_LOCK_WAIT: Duration = Duration::from_secs(2470);

/// Time for all that ran normally in such a run, e.g. the certificate and the
/// download.
const NORMAL_STEPS: Duration = Duration::from_secs(90);

/// Longest `--wait`: a day.
pub const HOST_LOCK_MAX_WAIT: Duration = Duration::from_secs(86_400);

/// The longer of two limits, in seconds (`Ord::max` is not `const`).
const fn longer_secs(a: Duration, b: Duration) -> u64 {
    if a.as_secs() > b.as_secs() {
        a.as_secs()
    } else {
        b.as_secs()
    }
}

/// Longest check that Nginx serves challenge files: the last address, asked just before
/// the limit, can take 30 s more ([`CHALLENGE_CHECK_TIMEOUT`]).
const CHALLENGE_CHECK_SECS: u64 = CHALLENGE_CHECK_TIMEOUT.as_secs() + 30;

/// Longest check that the HTTPS block of e2sp works: the last round, begun just before
/// the limit, asks two addresses ([`crate::utils::tls_probe`]). A block with more
/// `listen` lines takes longer.
const HTTPS_CHECK_SECS: u64 = HTTPS_LIVE_TIMEOUT.as_secs() + 2 * TLS_PROBE_TIMEOUT.as_secs();

/// Longest wait for PHP to run the `wp-config.php` that keeps a site closed: the last
/// question can be asked just before the limit.
const GUARD_CHECK_SECS: u64 = GUARD_LIVE_TIMEOUT.as_secs() + GUARD_REQUEST_TIMEOUT.as_secs();

// A limit that outgrows the wait must not go unnoticed. The checks for challenges, for
// HTTPS and for PHP can take their whole time without a fault (many addresses, HTTPS
// that does not work, an earlier site of the same name), so they are always added.
// The proof of a reload before a registration moves ([`NGINX_RELOAD_TIMEOUT`]) takes its
// time only after a fault, else 0.2 s: one of the normal steps.
//
// `spawn`. The rollback runs acme.sh at most twice (`--remove`, once per kind of key),
// waits for MySQL at most five times (connect, `DROP`, `REVOKE`, then connect and
// `KILL`) and runs nginx twice (`-t`, reload). It never asks for HTTPS.
const _: () = assert!(
    HOST_LOCK_WAIT.as_secs()
        >= longer_secs(ACME_ISSUE_TIMEOUT, WP_CLI_NETWORK_TIMEOUT)
            + 2 * ACME_LOCAL_TIMEOUT.as_secs()
            + 5 * DB_IO_TIMEOUT.as_secs()
            + 2 * NGINX_TIMEOUT.as_secs()
            + CHALLENGE_CHECK_SECS
            + GUARD_CHECK_SECS
            + NORMAL_STEPS.as_secs()
);

// `update --ssl` with a certificate request that hangs. Every command of the checks for
// challenges is counted at its limit, too: before the certificate a reload and two checks
// (each `-T`, names looked up once more, all addresses) or `-t`, a reload and one
// check, then the hanging `--issue`, then the undo: two `--remove`, `-t`, reload, and
// the last two again at the end of the update. There is no HTTPS block to ask for
// then, and with `--setup` no WordPress is added, so PHP is not asked.
const _: () = assert!(
    HOST_LOCK_WAIT.as_secs()
        >= ACME_ISSUE_TIMEOUT.as_secs()
            + 2 * ACME_LOCAL_TIMEOUT.as_secs()
            + 9 * NGINX_TIMEOUT.as_secs()
            + 2 * CHALLENGE_CHECK_SECS
            + NORMAL_STEPS.as_secs()
);

// `update` that gets its certificate and hangs later. Added up although no single run
// has all of it: three checks for challenges (the third one settles the renewals),
// three for HTTPS (an `--ssl` that was there before, the URLs, the address of the
// wizard), PHP, and the database that is dropped if `wp-config.php` cannot be written.
const _: () = assert!(
    HOST_LOCK_WAIT.as_secs()
        >= longer_secs(ACME_ISSUE_TIMEOUT, WP_CLI_NETWORK_TIMEOUT)
            + 5 * DB_IO_TIMEOUT.as_secs()
            + 3 * CHALLENGE_CHECK_SECS
            + 3 * HTTPS_CHECK_SECS
            + GUARD_CHECK_SECS
            + NORMAL_STEPS.as_secs()
);

/// `migrate-acme` begins with no further site later than this after its start; a
/// repeat does the rest.
pub const MIGRATION_TIMEOUT: Duration = Duration::from_secs(1200);

/// `migrate-acme` asks for no further name of a site later than this after it has begun
/// with the site.
pub const MIGRATION_SITE_TIMEOUT: Duration = Duration::from_secs(300);

// `migrate-acme`: the last site, begun just before the limit, with a last check begun
// just before its own: `-T` and the names looked up once more, all addresses; then the
// undo: `-t` and reload. If its reload hangs, no check follows: `-t`, reload, and the wait
// for its proof, before and after, instead. A deactivated site needs one `-T`. What follows
// the last site (`cli::migrate::last_look`) only reads small files, without acme.sh or
// Nginx: one of the normal steps.
const _: () = assert!(
    HOST_LOCK_WAIT.as_secs()
        >= MIGRATION_TIMEOUT.as_secs()
            + MIGRATION_SITE_TIMEOUT.as_secs()
            + CHALLENGE_CHECK_SECS
            + 6 * NGINX_TIMEOUT.as_secs()
            + 2 * NGINX_RELOAD_TIMEOUT.as_secs()
            + NORMAL_STEPS.as_secs()
);

// ===== WordPress setup profile defaults (`--setup`, built-in `default` profile) =====
//
// Used by `crate::utils::setup_profile::resolve` for every field a profile
// leaves unset. `{site}` is rendered to the site name, and only in the title
// and email templates.

/// Name of the built-in setup profile used when `--profile` is not given.
pub const DEFAULT_SETUP_PROFILE: &str = "default";

/// Optional config file: `[profiles.<name>]` setup profiles and the
/// `[wordpress]` download settings.
///
/// Loaded once per WordPress-installing or `--setup` run by
/// [`crate::utils::setup_config::load_config`], which refuses it unless it
/// and its two parent directories are root-owned and not
/// group/world-writable (and the file not group/world-readable when it holds
/// a user password, custom `options` or a `download_url`). Missing →
/// built-in `default` profile and [`LATEST_WORDPRESS_URL`].
pub const E2SP_CONFIG_PATH: &str = "/etc/e2sp/config.toml";

/// Default site title template (`blogname`); `{site}` becomes the site name.
pub const DEFAULT_SETUP_TITLE: &str = "{site}";

/// Default WordPress administrator login.
pub const DEFAULT_SETUP_ADMIN_USER: &str = "test";

/// Default administrator email template; `{site}` becomes the site name.
pub const DEFAULT_SETUP_ADMIN_EMAIL: &str = "admin@{site}";

/// Whether `--setup` creates the second, non-administrator user by default.
pub const DEFAULT_SETUP_NON_ADMIN: bool = true;

/// Default login of the non-administrator user.
pub const DEFAULT_SETUP_NON_ADMIN_USER: &str = "non-admin";

/// Default email template of the non-administrator user; `{site}` becomes the
/// site name.
pub const DEFAULT_SETUP_NON_ADMIN_EMAIL: &str = "non-admin@{site}";

/// Default role of the non-administrator user.
pub const DEFAULT_SETUP_NON_ADMIN_ROLE: &str = "contributor";

/// Default WordPress locale (`en_US` is bundled, so no language pack is installed).
pub const DEFAULT_SETUP_LOCALE: &str = "en_US";

/// Default WordPress timezone (`timezone_string`).
pub const DEFAULT_SETUP_TIMEZONE: &str = "UTC";

/// Default permalink structure; works with the generated `try_files … /index.php?$args`.
pub const DEFAULT_SETUP_PERMALINK_STRUCTURE: &str = "/%postname%/";

/// Default search-engine visibility (`blog_public`); QA sites must not be indexed.
pub const DEFAULT_SETUP_BLOG_PUBLIC: bool = false;
