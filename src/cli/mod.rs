//! Command-line interface (CLI) layer for the e2e-site-spawner.
//!
//! This module glues together argument parsing and command dispatching,
//! exposing the submodules that implement those responsibilities.

use std::process;

use outcome::{CommandError, exit_code};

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

/// `spawn`: checks, creation, and the one rollback.
pub mod spawn;

/// `spawn` preflight for an SSL directory or database that already exists.
mod spawn_checks;

/// `deactivate` and `activate`.
pub mod toggle;

/// `update`: checks, steps, final nginx result, switch to https URLs, setup.
pub mod update;

/// `update` sub-steps and their outcomes, shared by [`commands`] and
/// [`setup::update`].
mod update_steps;

/// `update --ssl` on an installed WordPress: switches its URLs to `https://`
/// once HTTPS is live.
mod https_urls;

/// `--setup` glue: profile resolution, WP-CLI preflight, setup run and
/// login summary.
pub mod setup;

/// The value of `result`, or the end of the process with the error's exit code
/// (its text is already printed).
///
/// A shim for commands that do not return errors yet; J5.1 of
/// `docs/plans/json-output.md` removes it.
#[expect(clippy::exit, reason = "until J5.1 of docs/plans/json-output.md")]
fn or_exit<T>(result: Result<T, CommandError>) -> T {
    result.unwrap_or_else(|error| process::exit(exit_code(&Err(error)).into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The error case ends the process: the golden tests check its exit code.
    #[test]
    fn or_exit_returns_the_value() {
        assert_eq!(or_exit(Ok(7)), 7);
    }
}
