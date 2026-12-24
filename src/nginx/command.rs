//! Runs the `nginx` program under a time limit; every nginx command of e2sp
//! (`nginx -t`, `nginx -T`, `nginx -s reload`) goes through
//! [`crate::nginx::command::run_nginx`].
//!
//! All three load the whole configuration first (`-s reload` too, before it
//! signals the master), and loading resolves upstream names and reads
//! certificates, so slow DNS or storage can stall any of them.
//!
//! The run is killed as a process group (see
//! [`crate::utils::bounded_process`]). That never reaches the Nginx service:
//! these commands start no server, `-s reload` only signals the master, and
//! new workers are forked by that master.
//!
//! nginx cannot ask for the passphrase of a certificate key (its group is not
//! the terminal's foreground group): the command fails at once. Such a key
//! needs `ssl_password_file`; a running Nginx could not reload it either.

use std::fmt;
use std::process::{Command, Output};
use std::time::Duration;

use crate::constants::{NGINX_OUTPUT_LIMIT, NGINX_TIMEOUT};
use crate::utils::bounded_process::{self, Input, ProcError, timed_out_message};
use crate::utils::untrusted::quoted_block;

/// Runs `nginx <args>` (found on `PATH`) within [`NGINX_TIMEOUT`], keeping at
/// most [`NGINX_OUTPUT_LIMIT`] of each output stream.
///
/// # Arguments
///
/// * `args` - Arguments; they also name the run in errors.
///
/// # Returns
///
/// The finished run, whatever its exit status. Check
/// [`bounded_process::is_truncated`] before parsing its output.
///
/// # Errors
///
/// nginx could not be started, or was killed at the limit
/// (see [`run_error`]).
pub fn run_nginx(args: &[&str]) -> Result<Output, String> {
    run_within(Command::new("nginx"), args, LIMITS)
}

/// The limits of every nginx command.
const LIMITS: (Duration, usize) = (NGINX_TIMEOUT, NGINX_OUTPUT_LIMIT);

/// Why [`crate::nginx::reload_nginx`] did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadError {
    /// `nginx -s reload` was killed at its time limit: Nginx may have reloaded
    /// all the same, as the signal is sent before the command ends.
    TimedOut(String),
    /// It could not be run (or, hardly possible, not be waited for): Nginx
    /// counts as not reloaded.
    Failed(String),
    /// It ran and failed, so Nginx was not reloaded.
    Refused {
        /// The exit status in words.
        message: String,
        /// What nginx said, as a [`quoted_block`]; already printed.
        output: String,
    },
    /// The signal was sent, but Nginx is not seen to have loaded its configuration
    /// ([`crate::nginx::reload_proof`], the only one that looks).
    NotLoaded(String),
}

impl ReloadError {
    /// The error of a run that failed.
    ///
    /// # Arguments
    ///
    /// * `message` - The exit status in words.
    /// * `run` - The finished run.
    pub fn refused(message: String, run: &Output) -> Self {
        Self::Refused {
            message,
            output: quoted_block(&String::from_utf8_lossy(&run.stderr)),
        }
    }

    /// The message together with nginx's output, for whoever does not see what
    /// was printed: the `--json` document.
    pub fn with_output(&self) -> String {
        match self {
            Self::Refused { message, output } => format!("{message}{output}"),
            Self::TimedOut(_) | Self::Failed(_) | Self::NotLoaded(_) => self.to_string(),
        }
    }
}

impl fmt::Display for ReloadError {
    /// The message alone; it says which case it is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut(message)
            | Self::Failed(message)
            | Self::NotLoaded(message)
            | Self::Refused { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for ReloadError {}

/// Runs `nginx -s reload` as [`run_nginx`] does, but tells a timeout from other
/// failures.
///
/// # Returns
///
/// The finished run, whatever its exit status.
///
/// # Errors
///
/// See [`ReloadError`].
pub fn run_reload() -> Result<Output, ReloadError> {
    reload_within(Command::new("nginx"), LIMITS)
}

/// [`run_reload`] on any program (tests pass a stub) and limits.
///
/// # Arguments
///
/// * `program` - The program.
/// * `limits` - See [`run_within`].
///
/// # Errors
///
/// See [`ReloadError`].
fn reload_within(program: Command, limits: (Duration, usize)) -> Result<Output, ReloadError> {
    run_typed(program, &["-s", "reload"], limits).map_err(|error| {
        let kind = match error {
            ProcError::TimedOut { .. } => ReloadError::TimedOut,
            ProcError::NotFound(_) | ProcError::Spawn(_) => ReloadError::Failed,
        };
        kind(run_error(error))
    })
}

/// [`run_nginx`] on any program (tests pass a stub) and limits.
///
/// # Arguments
///
/// * `program` - The program; `args` are appended to it.
/// * `args` - nginx's arguments.
/// * `limits` - Wall-clock limit, and bytes kept of each output stream.
///
/// # Errors
///
/// See [`run_nginx`].
pub(super) fn run_within(
    program: Command,
    args: &[&str],
    limits: (Duration, usize),
) -> Result<Output, String> {
    run_typed(program, args, limits).map_err(run_error)
}

/// [`run_within`] with the error as it is.
///
/// # Arguments
///
/// See [`run_within`].
///
/// # Errors
///
/// See [`bounded_process::run_with_output_limit`].
fn run_typed(
    mut program: Command,
    args: &[&str],
    (time, output): (Duration, usize),
) -> Result<Output, ProcError> {
    program.args(args);
    let label = format!("nginx {}", args.join(" "));
    bounded_process::run_with_output_limit(&label, program, Input::Null, time, output)
}

/// Message for a run that did not finish (pure). A timeout shows nginx's
/// stderr only: the stdout of `nginx -T` is the whole configuration.
fn run_error(error: ProcError) -> String {
    match error {
        ProcError::TimedOut {
            label,
            after,
            stderr,
            ..
        } => timed_out_message(&label, after, &stderr),
        other => other.to_string(),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::time::Instant;

    /// Limits no test run reaches.
    pub const AMPLE: (Duration, usize) = (Duration::from_secs(10), NGINX_OUTPUT_LIMIT);

    /// `/bin/sh` running `script` in place of nginx; nginx's arguments are
    /// `$1`, `$2`, ….
    pub fn stub(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script, "nginx"]);
        cmd
    }

    #[test]
    fn run_within_passes_args_and_returns_any_exit_status() {
        let script = r#"echo "$#:$*"; echo notice >&2; exit 3"#;
        let out = run_within(stub(script), &["-s", "reload"], AMPLE).expect("ran");
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(out.stdout, b"2:-s reload\n");
        assert_eq!(out.stderr, b"notice\n");
    }

    #[test]
    fn run_within_kills_a_hanging_nginx_and_never_shows_its_stdout() {
        let started = Instant::now();
        let limits = (Duration::from_secs(1), NGINX_OUTPUT_LIMIT);
        let script = "echo 'proxy_password s3cr3t'; echo 'host lookup' >&2; sleep 30";
        let error = run_within(stub(script), &["-T"], limits).expect_err("timeout");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(
            error.starts_with("nginx -T timed out after 1 s and was killed"),
            "{error}"
        );
        assert!(error.contains("host lookup"), "{error}");
        assert!(!error.contains("s3cr3t"), "{error}");
    }

    #[test]
    fn run_within_reports_a_missing_program() {
        let missing = Command::new("/nonexistent/e2sp-nginx");
        let error = run_within(missing, &["-t"], AMPLE).expect_err("missing");
        assert_eq!(error, "cannot start /nonexistent/e2sp-nginx: not found");
    }

    /// Only a timeout leaves open whether nginx reloaded.
    #[test]
    fn reload_within_tells_a_timeout_from_other_failures() {
        let out = reload_within(stub(r#"echo "$*"; exit 1"#), AMPLE).expect("ran");
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(out.stdout, b"-s reload\n");

        let limits = (Duration::from_secs(1), NGINX_OUTPUT_LIMIT);
        let hung = reload_within(stub("sleep 30"), limits).expect_err("timeout");
        assert!(matches!(hung, ReloadError::TimedOut(_)), "{hung:?}");
        let expected = "nginx -s reload timed out after 1 s and was killed";
        assert!(hung.to_string().starts_with(expected), "{hung}");

        let missing = Command::new("/nonexistent/e2sp-nginx");
        let missing = reload_within(missing, AMPLE).expect_err("missing");
        let cause = "cannot start /nonexistent/e2sp-nginx: not found";
        assert_eq!(missing, ReloadError::Failed(cause.into()));
        assert_eq!(missing.with_output(), cause);
    }

    /// nginx's output is printed apart, so the message alone lacks it.
    #[test]
    fn a_refused_reload_keeps_what_nginx_said() {
        let script = "echo out; printf '\\033[31m[emerg] x\\033[0m\\n[warn] y\\n' >&2; exit 1";
        let run = reload_within(stub(script), AMPLE).expect("ran");
        let error = ReloadError::refused("status 1".into(), &run);
        assert_eq!(error.to_string(), "status 1");
        let quoted = "status 1\n    | [emerg] x\n    | [warn] y";
        assert_eq!(error.with_output(), quoted);

        let silent = reload_within(stub("exit 1"), AMPLE).expect("ran");
        let error = ReloadError::refused("status 1".into(), &silent);
        assert_eq!(error.with_output(), "status 1");
    }
}
