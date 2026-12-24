//! Gives a command its turn on the host ([`crate::utils::host_lock`]), or
//! refuses it.

use std::path::Path;

use clap::ArgMatches;

use crate::cli::args::{lock_wait, optional_site_name};
use crate::cli::outcome::{CommandError, ErrorCode};
use crate::constants::HOST_LOCK_PATH;
use crate::utils::host_lock::{LockError, with_lock};

/// Runs `work` under the host lock, i.e. while no other command does. Call it
/// after the checks of the host that need no lock and before anything about the
/// site is looked at: what was true before the wait may be wrong after it.
///
/// # Arguments
///
/// * `command` - Subcommand.
/// * `args` - Its matches.
/// * `work` - Everything about the site, a rollback included.
///
/// # Errors
///
/// `busy` or `lock_failed`, already printed, without calling `work`: nothing
/// was changed. Else the error of `work`.
pub fn with_host_lock<T>(
    command: &str,
    args: &ArgMatches,
    work: impl FnOnce() -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let words = std::iter::once(command).chain(optional_site_name(args));
    let task = words.collect::<Vec<_>>().join(" ");
    let path = Path::new(HOST_LOCK_PATH);
    with_lock(path, &task, lock_wait(args), work).unwrap_or_else(|e| Err(refusal(&e)))
}

/// Prints and returns the refusal of a run that did not get the lock.
fn refusal(error: &LockError) -> CommandError {
    let (code, advice) = match error {
        LockError::Busy { .. } => (
            ErrorCode::Busy,
            "Nothing was changed. Try again later, or wait longer: --wait <SECONDS>.",
        ),
        LockError::Unusable { .. } => (
            ErrorCode::LockFailed,
            "Nothing was changed. While no e2sp runs, remove what is at that path (e2sp makes a new file); its directory must exist and be writable.",
        ),
    };
    CommandError::refusal(code, &[format!("✗ {error}."), format!("  {advice}")])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::SiteState;
    use std::time::Duration;

    #[test]
    fn each_error_has_its_code_and_changed_nothing() {
        let busy = LockError::Busy {
            active: String::new(),
            waited: Duration::ZERO,
        };
        let unusable = LockError::Unusable {
            path: "/x".into(),
            cause: std::io::Error::other("why"),
        };
        for (error, code) in [(busy, ErrorCode::Busy), (unusable, ErrorCode::LockFailed)] {
            let refused = refusal(&error);
            assert_eq!(refused.code(), code);
            assert_eq!(refused.state(), SiteState::Unchanged);
        }
    }
}
