//! Gives a command its turn on the host ([`crate::utils::host_lock`]), or
//! refuses it.

use std::path::Path;

use clap::ArgMatches;

use crate::cli::args::{lock_wait, site_name};
use crate::cli::outcome::{CommandError, ErrorCode};
use crate::constants::HOST_LOCK_PATH;
use crate::utils::host_lock::{HostLock, LockError, acquire};

/// Takes the host lock for `command`. Call it after the checks of the host that
/// need no lock and before anything about the site is looked at: what was true
/// before the wait may be wrong after it.
///
/// # Arguments
///
/// * `command` - Subcommand.
/// * `args` - Its matches.
///
/// # Returns
///
/// The lock; keep it until everything is done, a rollback included.
///
/// # Errors
///
/// `busy` or `lock_failed`, already printed; nothing was changed.
pub fn lock_host(command: &str, args: &ArgMatches) -> Result<HostLock, CommandError> {
    let task = format!("{command} {}", site_name(args));
    acquire(Path::new(HOST_LOCK_PATH), &task, lock_wait(args)).map_err(|e| refusal(&e))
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
            "Nothing was changed. e2sp needs it to keep two runs apart: it must be a regular file, or absent in a writable directory.",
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
