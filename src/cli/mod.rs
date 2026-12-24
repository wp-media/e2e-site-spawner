//! Command-line interface (CLI) layer for the e2e-site-spawner.
//!
//! This module glues together argument parsing and command dispatching,
//! exposing the submodules that implement those responsibilities.

/// Argument parsing utilities.
///
/// Provides the structures and helpers for defining CLI arguments,
/// subcommands, and flags.
pub mod args;

/// Command implementations.
///
/// Contains the logic behind each CLI subcommand (spawn, delete, etc.).
pub mod commands;

/// `delete`: checks, removal of everything a site has, final nginx reload.
pub mod delete;

/// `--json` I/O: reserves stdout for the document and writes it.
pub mod json_output;

/// Takes the host lock for a command, or refuses it.
pub mod locking;

/// What a command reports back, and the `--json` document (pure).
pub mod outcome;

/// What a panic (a bug) prints, and how it ends the run.
pub mod panic_guard;

/// What a failed `spawn` leaves behind, and the commands that remove it (pure).
pub mod recovery;

/// After `spawn --ssl` and `update --ssl`: renewals work, and without the site
/// directory.
mod renewal;

/// `migrate-acme`: ACME challenges of older sites, out of the site directories.
pub mod migrate;

/// `spawn`: checks, creation, and the one rollback.
pub mod spawn;

/// `spawn` preflight for an SSL directory or database that already exists.
mod spawn_checks;

/// `deactivate` and `activate`.
pub mod toggle;

/// `update`: checks, steps, final nginx result, switch to https URLs, setup.
pub mod update;

/// Reloads nginx when nothing had to be changed on the disk.
mod catch_up;

/// `update` sub-steps and their outcomes, shared by [`update`] and
/// [`setup::update`].
mod update_steps;

/// `update --ssl` on an installed WordPress: switches its URLs to `https://`
/// once HTTPS is live.
mod https_urls;

/// `--setup` glue: profile resolution, WP-CLI preflight, setup run and
/// login summary.
pub mod setup;
