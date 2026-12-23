//! Warnings for the `--json` document (`warnings`): whoever notices something
//! the run goes on without records it here, however deep in the call stack, and
//! `main` puts all of it into the document at the end, also after a failure.
//!
//! Also what the steps of `update` leave for its error: the error lines, which
//! they print where they fail, and what they took back. `cli::update` takes both
//! after each step.
//!
//! One list per thread, so parallel tests never see each other's. Helper
//! threads record nothing: whoever waits for them does.

use std::cell::RefCell;
use std::path::Path;

use crate::cli::outcome::{RollbackStep, Warning, WarningCode};
use crate::utils::term::err;

thread_local! {
    /// What this thread recorded since the last [`take`], in order.
    static RECORDED: RefCell<Vec<Warning>> = const { RefCell::new(Vec::new()) };

    /// The error lines since the last [`take_error_lines`], in order.
    static ERROR_LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };

    /// What was taken back since the last [`take_undone`], in order.
    static UNDONE: RefCell<Vec<RollbackStep>> = const { RefCell::new(Vec::new()) };
}

/// Prints `text` to stderr as it is, then [`record_error_line`]s it.
pub fn error_line(text: &str) {
    err!("{text}");
    record_error_line(text);
}

/// Records `text` as a part of the current step's error without printing it.
///
/// # Arguments
///
/// * `text` - One or more lines for people, maybe untrusted. Never a password.
pub fn record_error_line(text: &str) {
    ERROR_LINES.with_borrow_mut(|lines| lines.push(text.to_string()));
}

/// Removes and returns every error line recorded so far, oldest first.
pub fn take_error_lines() -> Vec<String> {
    ERROR_LINES.take()
}

/// Records something the current step took back, or tried to; prints nothing.
pub fn record_undone(step: RollbackStep) {
    UNDONE.with_borrow_mut(|undone| undone.push(step));
}

/// Removes and returns everything taken back so far, oldest first.
pub fn take_undone() -> Vec<RollbackStep> {
    UNDONE.take()
}

/// Prints `text` to stderr as it is, then [`record`]s it.
///
/// # Arguments
///
/// See [`record`].
pub fn warn(code: WarningCode, path: Option<&Path>, text: &str) {
    err!("{text}");
    record(code, path, text);
}

/// Records a warning without printing it.
///
/// # Arguments
///
/// * `code` - Stable code.
/// * `path` - The file or directory it is about, if any.
/// * `text` - Message for people, maybe untrusted (see [`Warning::new`]). Never
///   a password.
pub fn record(code: WarningCode, path: Option<&Path>, text: &str) {
    let warning = Warning::new(code, path, text);
    RECORDED.with_borrow_mut(|recorded| recorded.push(warning));
}

/// Removes and returns everything recorded so far, oldest first.
pub fn take() -> Vec<Warning> {
    RECORDED.take()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_keep_their_order_and_are_taken_once() {
        let path = Path::new("/a");
        warn(WarningCode::IndexNotCreated, Some(path), "⚠ one");
        record(WarningCode::GrantNotRevoked, None, "two");
        let expected = [
            Warning::new(WarningCode::IndexNotCreated, Some(path), "one"),
            Warning::new(WarningCode::GrantNotRevoked, None, "two"),
        ];
        assert_eq!(take(), expected);
        assert_eq!(take(), []);
    }

    #[test]
    fn error_lines_are_taken_once_and_are_no_warnings() {
        error_line("✗ one");
        record_error_line("  two");
        assert_eq!(take(), []);
        assert_eq!(take_error_lines(), ["✗ one", "  two"]);
        assert_eq!(take_error_lines(), [""; 0]);
    }

    #[test]
    fn undone_steps_are_taken_once_in_order() {
        use crate::cli::outcome::StepCode;
        let steps = [
            RollbackStep::failed(StepCode::NginxConfig, "x"),
            RollbackStep::done(StepCode::NginxConfig),
        ];
        steps.iter().cloned().for_each(record_undone);
        assert_eq!(take_undone(), steps);
        assert_eq!(take_undone(), []);
    }

    #[test]
    fn a_panic_loses_no_warning() {
        let panicked = std::panic::catch_unwind(|| {
            record(WarningCode::GrantNotRevoked, None, "x");
            panic!("test");
        });
        assert!(panicked.is_err());
        assert_eq!(take().len(), 1);
    }

    #[test]
    fn threads_do_not_share_warnings() {
        record(WarningCode::GrantNotRevoked, None, "mine");
        let other = std::thread::spawn(|| {
            let before = take();
            record(WarningCode::GrantNotRevoked, None, "theirs");
            before
        });
        assert_eq!(other.join().unwrap(), []);
        assert_eq!(take().len(), 1);
    }
}
