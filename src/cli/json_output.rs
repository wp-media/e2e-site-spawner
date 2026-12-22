//! `--json` I/O: keeps stdout free for the one document and writes it.
//!
//! [`crate::cli::json_output::StdoutGuard::take`] points descriptor 1 at
//! stderr, so whatever e2sp or a child process prints lands there, as a live
//! log. Descriptor 1 is never
//! switched back: text still buffered at exit cannot follow the document.
//! What the document contains: [`crate::cli::outcome`].

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

use crate::cli::outcome::{EXIT_FAILURE, Outcome, document, exit_code};
use crate::utils::term::err;

/// Whether the command line asks for JSON: `--json` or `--json=…` before the
/// first `--`. For command lines clap rejects: they must be answered in JSON
/// too, even if `--json` itself is the mistake.
///
/// # Arguments
///
/// * `args` - The whole command line, program path included.
pub fn asks_for_json(args: impl IntoIterator<Item = OsString>) -> bool {
    args.into_iter()
        .skip(1)
        .take_while(|arg| arg != "--")
        .any(|arg| arg == "--json" || arg.as_bytes().starts_with(b"--json="))
}

/// The original stdout, reserved for the document.
pub struct StdoutGuard {
    /// Duplicate of the original descriptor 1. Close-on-exec, so no child can
    /// write to it or keep it open.
    stdout: File,
}

impl StdoutGuard {
    /// Reserves stdout and sends everything printed from now on to stderr,
    /// without colours. Call it before anything is printed or started.
    ///
    /// # Errors
    ///
    /// When a descriptor cannot be duplicated; stdout is unchanged then.
    pub fn take() -> io::Result<Self> {
        // `try_clone_to_owned` sets close-on-exec and never returns 0, 1 or 2.
        let stdout = io::stdout().as_fd().try_clone_to_owned()?;
        nix::unistd::dup2_stdout(io::stderr())?;
        colored::control::set_override(false);
        Ok(Self {
            stdout: File::from(stdout),
        })
    }

    /// Writes the document of `outcome` as the last act of the run.
    ///
    /// # Arguments
    ///
    /// * `command` - Subcommand; `None` when the command line did not parse.
    /// * `outcome` - How it ended.
    ///
    /// # Returns
    ///
    /// The exit code of `outcome`, or 1 if the document could not be written
    /// (reader gone, disk full): stderr then says so.
    pub fn finish(self, command: Option<&str>, outcome: &Outcome) -> ExitCode {
        let written = document(command, outcome)
            .map_err(io::Error::from)
            .and_then(|document| self.write(&document));
        if let Err(e) = written {
            err!("✗ The JSON result could not be written to stdout: {e}");
            return ExitCode::from(EXIT_FAILURE);
        }
        ExitCode::from(exit_code(outcome))
    }

    /// Writes `document`, after the text a print without line end left in
    /// std's buffer (it goes to stderr).
    ///
    /// # Errors
    ///
    /// The write error; a part of the document may have been written.
    fn write(mut self, document: &str) -> io::Result<()> {
        let _ = io::stdout().flush();
        self.stdout.write_all(document.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::CommandOutput;
    use crate::utils::term::{out, out_part};
    use std::os::unix::ffi::OsStringExt;
    use std::process::{Command, Output, Stdio};

    #[test]
    fn json_is_asked_for_before_the_first_double_dash_only() {
        let asks = |args: &[&str]| asks_for_json(args.iter().map(OsString::from));
        for yes in [
            &["e2sp", "list", "--json"][..],
            &["e2sp", "--json"],
            &["e2sp", "list", "--json=x"],
            &["e2sp", "list", "--json="],
            &["e2sp", "--json", "--", "x"],
        ] {
            assert!(asks(yes), "{yes:?}");
        }
        for no in [
            &[][..],
            &["--json"], // The program path.
            &["e2sp", "list"],
            &["e2sp", "list", "--", "--json"],
            &["e2sp", "list", "--jsonx"],
            &["e2sp", "list", "-json"],
            &["e2sp", "list", "json"],
        ] {
            assert!(!asks(no), "{no:?}");
        }
        let not_utf8 = OsString::from_vec(b"\xff--json".to_vec());
        assert!(!asks_for_json(["e2sp".into(), not_utf8.clone()]));
        assert!(asks_for_json([
            "e2sp".into(),
            not_utf8,
            "--json=\u{fffd}".into()
        ]));
    }

    /// Turns [`guard_helper`] on.
    const HELPER_ENV: &str = "E2SP_TEST_STDOUT_GUARD_HELPER";

    /// Not a test by itself: the process [`run_guard_helper`] starts, because
    /// the guard changes a descriptor of the whole process.
    #[test]
    #[expect(clippy::exit, reason = "libtest must not print after the document")]
    fn guard_helper() {
        if std::env::var_os(HELPER_ENV).is_none() {
            return;
        }
        colored::control::set_override(true);
        let guard = StdoutGuard::take().unwrap();
        out!("{}", colored::Colorize::red("line"));
        let script = "echo child; ls -l /proc/self/fd";
        let child = Command::new("sh").args(["-c", script]).status();
        assert!(child.unwrap().success());
        out_part!("unfinished");
        let code = guard.finish(Some("helper"), &Ok(CommandOutput::default()));
        out_part!("late");
        std::process::exit(i32::from(code != ExitCode::SUCCESS));
    }

    /// Runs [`guard_helper`] in its own process with `stdout`.
    fn run_guard_helper(stdout: impl Into<Stdio>) -> Output {
        let test = "cli::json_output::tests::guard_helper";
        Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(HELPER_ENV, "1")
            .stdout(stdout)
            .stderr(Stdio::piped())
            .spawn()
            .and_then(std::process::Child::wait_with_output)
            .unwrap()
    }

    /// Prints of e2sp, also unfinished or late ones, and of a child that
    /// inherits stdout go to stderr, uncoloured. stdout gets only the document.
    #[test]
    fn everything_but_the_document_goes_to_stderr() {
        let out = run_guard_helper(Stdio::piped());
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let (before, document) = stdout.split_once('{').unwrap();
        for printed in ["line", "child", "unfinished"] {
            assert!(!before.contains(printed), "{before}"); // Only libtest's text.
        }
        assert!(document.ends_with("}\n"), "{document}");
        assert_eq!(document.lines().count(), 1, "{document}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.starts_with("line\nchild\n"), "{stderr}");
        assert!(stderr.ends_with("unfinishedlate"), "{stderr}");
    }

    /// With stdout on a file, that file is the only open copy of it: the child
    /// must not list it.
    #[test]
    fn children_do_not_inherit_the_reserved_stdout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reserved-stdout");
        let out = run_guard_helper(File::create(&path).unwrap());
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(std::fs::read_to_string(&path).unwrap().ends_with("}\n"));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(" 1 -> "), "no listing: {stderr}");
        assert!(!stderr.contains("reserved-stdout"), "{stderr}");
    }
}
