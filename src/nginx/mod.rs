//! Nginx integration layer for e2e-site-spawner.
//!
//! This module exposes the building blocks used to generate, validate,
//! and apply Nginx configurations for managed sites.

/// Where a site config looks for ACME challenges: recognised and replaced as
/// exact text.
pub mod challenge;

/// Whether the text of a site config proves that renewals work, for a site that Nginx
/// does not serve.
pub mod challenge_proof;

/// Runs the `nginx` program under a time limit.
mod command;

/// Public Nginx configuration primitives (structs, enums, helpers).
pub mod config;

/// Cross-site checks over `conf.d` (database-name collisions, letter-case
/// variants of legacy sites).
pub mod conf_scan;

/// Which configs use a directory that is to be removed.
pub mod dir_use;

/// Which directives do not change what e2sp's locations for ACME challenges answer.
mod harmless;

/// Whether e2sp's HTTPS block in a site config is active (parsed, not
/// searched).
pub mod https_block;

/// The files that Nginx loads, each where it is included.
mod includes;

/// On which addresses the CA of a certificate can reach Nginx, and which `server`
/// blocks answer there (parsed).
pub mod listen;

/// Managed-marker guard deciding what lifecycle commands may do to a site's
/// config files.
pub mod managed;

/// Detection and rewriting of the PHP-FPM version in existing site configs.
pub mod php_fpm;

/// A reload after which Nginx is known to run the configuration on the disk.
pub mod reload_proof;

/// Whether the text of a `server` block has to do with a site.
pub mod site_tie;

/// Names of the temporary files through which a config is replaced, and those
/// that a killed run left.
pub mod temp_files;

/// Whether a path needs a directory, also through symlinks.
mod path_entry;

mod utils;

pub use command::ReloadError;

#[allow(unused)]
pub use utils::*;
