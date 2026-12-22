//! Turns a panic, i.e. a bug in e2sp, into a failed run: a message without
//! run-time data on stderr, the outcome `internal_error` and exit code 1.
//!
//! A panic in a helper thread (`bounded_process`, `utils::db`) does not end
//! the run: whoever waits for the thread returns an error. Only the message of
//! [`crate::cli::panic_guard::install_hook`] is the same.

use std::any::Any;
use std::backtrace::{Backtrace, BacktraceStatus};
use std::panic::{self, AssertUnwindSafe, Location, PanicHookInfo};
use std::thread;

use crate::cli::outcome::{CommandError, ErrorCode, Outcome, SiteState};
use crate::utils::term::err;

// Nothing could be caught: no document, no rollback.
#[cfg(panic = "abort")]
compile_error!("e2sp needs `panic = \"unwind\"` (the default) in every Cargo profile");

/// Shown instead of a panic message that was built at run time.
const HIDDEN_MESSAGE: &str = "message hidden, it may contain a password";

/// Replaces std's panic report by [`report_panic`], for every thread.
pub fn install_hook() {
    panic::set_hook(Box::new(report_panic));
}

/// Path of e2sp's own source files, as Cargo compiles them.
const OWN_SOURCE: &str = "src/";

/// Prints where e2sp panicked; for a place outside its source, e.g. in std,
/// also which of its functions led there ([`own_frame`]). The message is shown only when it is part of
/// the program ([`constant_message`]). A backtrace follows if
/// `RUST_BACKTRACE` asks for one: it names functions and source files, never
/// values.
///
/// # Arguments
///
/// * `info` - From the panic runtime.
fn report_panic(info: &PanicHookInfo<'_>) {
    let thread = thread::current();
    let message = constant_message(info.payload());
    let outside = info
        .location()
        .is_none_or(|place| !place.file().starts_with(OWN_SOURCE));
    let trace = outside.then(|| Backtrace::force_capture().to_string());
    let caller = trace.as_deref().and_then(own_frame);
    let line = panic_line(thread.name(), info.location(), caller, message);
    err!("{line}");
    let backtrace = Backtrace::capture();
    if backtrace.status() == BacktraceStatus::Captured {
        err!("{backtrace}");
    }
}

/// The innermost function of e2sp in a backtrace, this module's own left out
/// (pure). An inlined one may be missing; its caller is named then.
///
/// # Arguments
///
/// * `backtrace` - [`Backtrace`] as text: `<number>: <function>` per frame.
///
/// # Returns
///
/// `None` if no frame names one: std does not promise this format, and a
/// binary stripped of its symbols has no names (the release build keeps them).
fn own_frame(backtrace: &str) -> Option<&str> {
    backtrace
        .lines()
        .filter_map(|line| line.trim_start().split_once(": "))
        .map(|(_, function)| function)
        .find(|f| f.starts_with("e2sp::") && !f.starts_with("e2sp::cli::panic_guard::"))
}

/// The panic message if it is a constant of the program (pure). One with
/// values in it can quote anything, e.g. the string a bad slice index hit.
///
/// # Arguments
///
/// * `payload` - `&'static str` for a constant message, `String` otherwise.
fn constant_message(payload: &(dyn Any + Send)) -> Option<&'static str> {
    payload.downcast_ref::<&'static str>().copied()
}

/// The line about a panic (pure).
///
/// # Arguments
///
/// * `thread` - Name of the thread, if it has one.
/// * `location` - Where in the source.
/// * `caller` - From [`own_frame`].
/// * `message` - From [`constant_message`].
fn panic_line(
    thread: Option<&str>,
    location: Option<&Location<'_>>,
    caller: Option<&str>,
    message: Option<&str>,
) -> String {
    let place = location.map_or_else(|| "an unknown place".to_string(), ToString::to_string);
    let caller = caller.map_or_else(String::new, |f| format!(", called from {f}"));
    format!(
        "✗ Internal error at {place}{caller} (e2sp {}, thread '{}'): {}",
        env!("CARGO_PKG_VERSION"),
        thread.unwrap_or("unnamed"),
        message.unwrap_or(HIDDEN_MESSAGE)
    )
}

/// Calls `run`; a panic in it becomes the outcome `internal_error`, reported
/// on stderr.
///
/// # Arguments
///
/// * `command` - Subcommand; `None` when the command line did not parse.
/// * `run` - Does the work.
///
/// # Returns
///
/// The outcome of `run`, or [`internal_error`].
pub fn guarded(command: Option<&str>, run: impl FnOnce() -> Outcome) -> Outcome {
    // Unwind safe: after a panic nothing `run` worked on is used again.
    panic::catch_unwind(AssertUnwindSafe(run))
        .unwrap_or_else(|_| Err(internal_error(state_after_panic(command))))
}

/// What a panic may have left behind (pure). Nobody knows how far a changing
/// command got, so its state is never [`SiteState::Unchanged`].
///
/// # Arguments
///
/// * `command` - See [`guarded`].
fn state_after_panic(command: Option<&str>) -> SiteState {
    match command {
        None | Some("list") => SiteState::Unchanged,
        Some(_) => SiteState::Partial,
    }
}

/// Reports that a panic ended the run; [`report_panic`] already said where.
///
/// # Arguments
///
/// * `state` - What the run left behind.
fn internal_error(state: SiteState) -> CommandError {
    let consequence = match state {
        SiteState::Unchanged => "Nothing was changed.",
        SiteState::RolledBack | SiteState::Partial => {
            "The command did not finish, and what it changed may still be there: check the site before you run e2sp for it again."
        }
    };
    let text = format!(
        "✗ e2sp stopped because of an internal error. This is a bug in e2sp.\n  {consequence}"
    );
    CommandError::report(ErrorCode::InternalError, state, &text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::{CommandOutput, exit_code};

    /// Part of the panic messages that must not be shown.
    const SECRET: &str = "s3cr3t";

    /// The payload `run` panics with.
    fn payload(run: impl FnOnce()) -> Box<dyn Any + Send> {
        panic::catch_unwind(AssertUnwindSafe(run)).unwrap_err()
    }

    #[test]
    fn only_constant_messages_are_shown() {
        let message = |run: fn()| constant_message(&*payload(run));
        assert_eq!(message(|| panic!("constant")), Some("constant"));
        let unwrap = "called `Option::unwrap()` on a `None` value";
        let nothing = || std::env::var_os("E2SP_TEST_NEVER_SET");
        assert_eq!(
            constant_message(&*payload(|| drop(nothing().unwrap()))),
            Some(unwrap)
        );
        assert_eq!(message(|| panic!("{}", SECRET.to_string())), None);
        // Quotes the whole string.
        assert_eq!(message(|| _ = SECRET.repeat(2).split_at(99)), None);
        assert_eq!(message(|| _ = SECRET.parse::<u8>().unwrap()), None);
        assert_eq!(message(|| panic::panic_any(7)), None);
    }

    #[test]
    fn panic_line_names_place_version_thread_and_message() {
        let here = Location::caller();
        let line = panic_line(Some("main"), Some(here), Some("e2sp::f"), Some("why"));
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            line,
            format!(
                "✗ Internal error at {here}, called from e2sp::f (e2sp {version}, thread 'main'): why"
            )
        );
        assert_eq!(
            panic_line(None, None, None, None),
            format!(
                "✗ Internal error at an unknown place (e2sp {version}, thread 'unnamed'): {HIDDEN_MESSAGE}"
            )
        );
    }

    #[test]
    fn own_frame_is_the_innermost_function_outside_this_module() {
        let trace = "   0: std::backtrace::Backtrace::force_capture\n\
                     \x20  1: e2sp::cli::panic_guard::report_panic\n\
                     \x20            at ./src/cli/panic_guard.rs:9:9\n\
                     \x20  2: core::str::slice_error_fail\n\
                     \x20 13: e2sp::utils::a::b\n\
                     \x20 14: e2sp::main\n";
        assert_eq!(own_frame(trace), Some("e2sp::utils::a::b"));
        assert_eq!(own_frame("   0: <unknown>\n   1: <unknown>\n"), None);
        assert_eq!(own_frame(""), None);
    }

    #[test]
    fn guarded_passes_every_outcome_on() {
        let refused = || {
            let state = SiteState::Unchanged;
            Err(CommandError::new(ErrorCode::NotRoot, state, "x"))
        };
        assert_eq!(guarded(Some("spawn"), refused), refused());
        let done = Ok(CommandOutput::default());
        assert_eq!(guarded(None, || Ok(CommandOutput::default())), done);
    }

    /// `unchanged` only where nothing can have been changed.
    #[test]
    fn guarded_turns_a_panic_into_an_internal_error() {
        for (command, state) in [
            (None, SiteState::Unchanged),
            (Some("list"), SiteState::Unchanged),
            (Some("spawn"), SiteState::Partial),
            (Some("update"), SiteState::Partial),
            (Some("delete"), SiteState::Partial),
            (Some("activate"), SiteState::Partial),
            (Some("deactivate"), SiteState::Partial),
            (Some("a later command"), SiteState::Partial),
        ] {
            let outcome = guarded(command, || panic!("test"));
            assert_eq!(outcome, Err(internal_error(state)), "{command:?}");
            assert_eq!(exit_code(&outcome), 1);
        }
    }
}
