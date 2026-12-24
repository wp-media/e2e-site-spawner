//! Shared utility layer for the e2e-site-spawner.
//!
//! This module centralizes helpers that are reused across CLI commands,
//! Nginx integration, and provisioning workflows. Each submodule focuses
//! on a specific concern (database, filesystem, SSL, validation), keeping
//! the rest of the codebase lightweight and cohesive.

/// Locates the `acme.sh` executable (`PATH`, then a trusted root install).
pub mod acme_bin;

/// Reads acme.sh's record of a domain, and changes the webroot in it.
pub mod acme_conf;

/// acme.sh's two directories of a domain (RSA, ECC) and its registrations there.
pub mod acme_dir;

/// Runs a command under a wall-clock limit, killing its whole process group
/// on expiry (WP-CLI, acme.sh, WordPress download/extraction).
pub mod bounded_process;

/// Whether the CA gets the challenge files outside the sites for a site, on every
/// address on which the site is served.
pub mod challenge_check;

/// The root-owned directory outside the sites for ACME HTTP-01 tokens.
pub mod challenge_dir;

/// Checks that the running Nginx serves the tokens of a directory (local request).
pub mod challenge_probe;

/// Database helpers for creating/dropping MySQL databases and validating names.
pub mod db;

/// Records warnings for the `--json` document, from anywhere in the code.
pub mod diag;

/// Atomic no-overwrite renames (`renameat2(RENAME_NOREPLACE)`).
pub mod fs_atomic;

/// Creates files and directories, undoing a creation that fails halfway.
pub mod fs_new;

/// One lock per host, so that e2sp runs take turns.
pub mod host_lock;

/// Leftovers of a site name without an e2sp config (`delete` guard).
pub mod leftovers;

/// Hides secrets in what a child printed.
pub mod redact;

/// Handle-based file operations in a site's world-writable tree (no symlinks).
pub mod safe_dir;

/// Filesystem helpers for site directories, file creation, and revert logic.
pub mod sites;

/// SSL/TLS helpers for certificate generation and housekeeping.
pub mod ssl;

/// Print macros that survive a closed pipe (`out!`, `out_part!`, `err!`).
pub mod term;

/// Checks the running Nginx serves a site over HTTPS (local TLS handshake).
pub mod tls_probe;

/// Input validation helpers (site names, paths, etc.).
pub mod validators;

/// PHP version parsing and PHP-FPM socket discovery.
pub mod php;

/// Has PHP-FPM run one script, without Nginx (FastCGI over its Unix socket).
pub mod fpm;

/// Asks PHP whether it runs the `wp-config.php` that keeps a site closed.
pub mod guard_probe;

/// Sandboxed WP-CLI runner (runs `wp` and PHP checks as the web server user).
pub mod wp_cli;

/// WordPress setup profile model: defaults, `{site}` rendering, validation.
pub mod setup_profile;

/// WordPress setup: plans WP-CLI steps from a resolved profile and runs them.
pub mod wp_setup;

/// Switches an installed WordPress' `siteurl`/`home` to `https://`: reads,
/// decides (pure) and plans the WP-CLI writes.
pub mod wp_urls;

/// Tells whether a database holds a WordPress that is only half installed.
pub mod wp_tables;

/// Keeps a new WordPress closed to visitors until `--setup` has installed it.
pub mod wp_guard;

/// Finds the `wp-config.php` files that may use a database.
pub mod wp_config_scan;

/// Validated WordPress archive URL (wordpress.org or a configured mirror).
pub mod download_url;

/// Loads setup profiles from the root-owned config file (trust checks + TOML).
pub mod setup_config;

/// Ownership/permission rules for files root trusts (config, acme.sh).
pub mod trust;

/// Makes text written by others (site PHP, child processes) safe to print.
pub mod untrusted;

/// Type-only TOML visitors: config errors name types, never quote values.
pub mod toml_safe;
