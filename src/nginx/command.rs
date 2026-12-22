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

use std::process::{Command, Output};
use std::time::Duration;

use crate::constants::{NGINX_OUTPUT_LIMIT, NGINX_TIMEOUT};
use crate::utils::bounded_process::{self, Input, ProcError, timed_out_message};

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
    let limits = (NGINX_TIMEOUT, NGINX_OUTPUT_LIMIT);
    run_within(Command::new("nginx"), args, limits)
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
    mut program: Command,
    args: &[&str],
    (time, output): (Duration, usize),
) -> Result<Output, String> {
    program.args(args);
    let label = format!("nginx {}", args.join(" "));
    bounded_process::run_with_output_limit(&label, program, Input::Null, time, output)
        .map_err(run_error)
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
}
