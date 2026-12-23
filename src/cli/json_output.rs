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
use std::time::Duration;

use crate::cli::outcome::{EXIT_DOCUMENT_LOST, Outcome, document, exit_code, lost_document_lines};
use crate::utils::term::err;

/// Pause before writing again to a non-blocking stdout without room.
const RETRY_PAUSE: Duration = Duration::from_millis(10);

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
    /// The exit code of `outcome`, or [`EXIT_DOCUMENT_LOST`] if the document
    /// could not be written (reader gone, disk full): stderr then says so,
    /// followed by [`lost_document_lines`].
    pub fn finish(self, command: Option<&str>, outcome: &Outcome) -> ExitCode {
        let written = document(command, outcome)
            .map_err(io::Error::from)
            .and_then(|document| self.write(&document));
        if let Err(e) = written {
            err!("✗ The JSON result could not be written to stdout: {e}");
            let lines = lost_document_lines(outcome);
            lines.iter().for_each(|line| err!("{line}"));
            return ExitCode::from(EXIT_DOCUMENT_LOST);
        }
        ExitCode::from(exit_code(outcome))
    }

    /// Writes `document`, after the text a print without line end left in
    /// std's buffer (it goes to stderr).
    ///
    /// # Errors
    ///
    /// The write error; a part of the document may have been written.
    fn write(self, document: &str) -> io::Result<()> {
        let _ = io::stdout().flush();
        write_fully(&self.stdout, document.as_bytes())
    }
}

/// `write_all` that also completes on a non-blocking descriptor: whoever
/// started e2sp may have set the pipe up like that. Waits as long as the
/// reader takes, as a blocking write does; a reader that leaves ends the wait
/// with the error of the next write.
///
/// # Arguments
///
/// * `target` - Where to write.
/// * `rest` - What to write.
///
/// # Errors
///
/// The write error, e.g. the reader is gone; a part may have been written.
fn write_fully(mut target: impl Write, mut rest: &[u8]) -> io::Result<()> {
    while !rest.is_empty() {
        match target.write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(RETRY_PAUSE),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::CommandOutput;
    use crate::utils::term::{out, out_part};
    use std::os::unix::ffi::OsStringExt;
    use std::process::{Command, Output, Stdio};

    /// A pipe whose write end does not block.
    fn non_blocking_pipe() -> (io::PipeReader, io::PipeWriter) {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        let (reader, writer) = io::pipe().unwrap();
        fcntl(&writer, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        (reader, writer)
    }

    /// More than a pipe holds, to a reader that starts late and is slow.
    #[test]
    fn a_non_blocking_pipe_gets_everything() {
        use std::io::Read;
        let (mut reader, writer) = non_blocking_pipe();
        let data: Vec<u8> = (0..300_000_u32).map(|i| (i % 251) as u8).collect();
        let expected = data.clone();
        let writing = std::thread::spawn(move || write_fully(&writer, &data));
        let (mut received, mut chunk) = (Vec::new(), [0; 7_000]);
        loop {
            std::thread::sleep(Duration::from_millis(5));
            match reader.read(&mut chunk).unwrap() {
                0 => break,
                n => received.extend_from_slice(&chunk[..n]),
            }
        }
        writing.join().unwrap().unwrap();
        assert!(received == expected, "{} bytes", received.len());
    }

    /// The reader leaves while the writer waits for room: an error, no hang.
    #[test]
    fn a_reader_that_leaves_ends_the_wait() {
        let (reader, writer) = non_blocking_pipe();
        let writing = std::thread::spawn(move || write_fully(&writer, &[0; 300_000]));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!writing.is_finished());
        drop(reader);
        let error = writing.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    /// What [`ScriptedTarget`] answers to one write.
    enum Answer {
        /// Takes that many bytes.
        Take(usize),
        /// Fails.
        Fail(io::ErrorKind),
    }

    /// A target that answers as told, the last answer first, and what it took.
    struct ScriptedTarget(Vec<Answer>, Vec<u8>);

    impl Write for &mut ScriptedTarget {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            match self.0.pop().unwrap() {
                Answer::Take(n) => {
                    self.1.extend_from_slice(&data[..n]);
                    Ok(n)
                }
                Answer::Fail(kind) => Err(kind.into()),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            unreachable!("the document is not buffered")
        }
    }

    #[test]
    fn write_fully_repeats_interrupted_and_partial_writes_only() {
        use io::ErrorKind::{Interrupted, StorageFull, WouldBlock, WriteZero};
        let run = |mut answers: Vec<Answer>| {
            answers.reverse();
            let mut target = ScriptedTarget(answers, Vec::new());
            let result = write_fully(&mut target, b"document").map_err(|e| e.kind());
            (result, target.1, target.0.len())
        };
        let started = std::time::Instant::now();
        let bumpy = vec![
            Answer::Fail(Interrupted),
            Answer::Take(3),
            Answer::Fail(WouldBlock),
            Answer::Fail(WouldBlock),
            Answer::Take(1),
            Answer::Take(4),
        ];
        assert_eq!(run(bumpy), (Ok(()), b"document".to_vec(), 0));
        assert!(started.elapsed() >= 2 * RETRY_PAUSE);
        for (answer, kind) in [
            (Answer::Fail(StorageFull), StorageFull),
            (Answer::Take(0), WriteZero),
        ] {
            let answers = vec![Answer::Take(2), answer];
            assert_eq!(run(answers), (Err(kind), b"do".to_vec(), 0));
        }
    }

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

    /// Turns [`guard_helper`] on; with the value `full`, its stdout is
    /// `/dev/full` (libtest could not start on that).
    const HELPER_ENV: &str = "E2SP_TEST_STDOUT_GUARD_HELPER";

    /// Not a test by itself: the process [`run_guard_helper`] starts, because
    /// the guard changes a descriptor of the whole process.
    #[test]
    #[expect(clippy::exit, reason = "libtest must not print after the document")]
    fn guard_helper() {
        let Some(mode) = std::env::var_os(HELPER_ENV) else {
            return;
        };
        if mode == "full" {
            let full = File::options().write(true).open("/dev/full").unwrap();
            nix::unistd::dup2_stdout(full).unwrap();
        }
        colored::control::set_override(true);
        let guard = StdoutGuard::take().unwrap();
        out!("{}", colored::Colorize::red("line"));
        let script = "echo child; ls -l /proc/self/fd";
        let child = Command::new("sh").args(["-c", script]).status();
        assert!(child.unwrap().success());
        out_part!("unfinished");
        let output = CommandOutput {
            if_lost: vec!["how to recover".into()],
            ..CommandOutput::default()
        };
        let code = guard.finish(Some("helper"), &Ok(output));
        out_part!("late");
        let code = (0..=u8::MAX).find(|&n| ExitCode::from(n) == code);
        std::process::exit(code.unwrap().into());
    }

    /// Runs [`guard_helper`] in its own process with `mode` and `stdout`.
    fn run_guard_helper(mode: &str, stdout: impl Into<Stdio>) -> Output {
        let test = "cli::json_output::tests::guard_helper";
        Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(HELPER_ENV, mode)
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
        let out = run_guard_helper("1", Stdio::piped());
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
        assert!(!stderr.contains("how to recover"), "{stderr}");
    }

    #[test]
    fn a_lost_document_is_reported_with_its_hints() {
        let out = run_guard_helper("full", Stdio::piped());
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        let report = "✗ The JSON result could not be written to stdout: ";
        let (_, report) = stderr.split_once(report).unwrap();
        assert!(report.ends_with("\nhow to recover\nlate"), "{stderr}");
    }

    /// With stdout on a file, that file is the only open copy of it: the child
    /// must not list it.
    #[test]
    fn children_do_not_inherit_the_reserved_stdout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reserved-stdout");
        let out = run_guard_helper("1", File::create(&path).unwrap());
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(std::fs::read_to_string(&path).unwrap().ends_with("}\n"));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(" 1 -> "), "no listing: {stderr}");
        assert!(!stderr.contains("reserved-stdout"), "{stderr}");
    }
}
