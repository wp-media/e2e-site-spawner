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

/// `--json` I/O: reserves stdout for the document and writes it.
pub mod json_output;

/// What a command reports back, and the `--json` document (pure).
pub mod outcome;

/// What a panic (a bug) prints, and how it ends the run.
pub mod panic_guard;

/// `spawn` preflight for an SSL directory or database that already exists.
mod spawn_checks;

/// `update` sub-steps and their outcomes, shared by [`commands`] and
/// [`setup::update`].
mod update_steps;

/// `update --ssl` on an installed WordPress: switches its URLs to `https://`
/// once HTTPS is live.
mod https_urls;

/// `--setup` glue: profile resolution, WP-CLI preflight, setup run and
/// login summary.
pub mod setup;
