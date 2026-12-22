//! Printing that survives a missing reader: `out!`, `out_part!` and `err!`
//! replace `println!`, `print!` and `eprintln!`, which panic when the
//! text cannot be written (closed pipe as in `e2sp spawn … | head -1`, full
//! disk). Such a panic would leave a half-created site and skip its rollback.
//! Losing text must never stop an operation or change its exit code. The one
//! exception, a login with a generated password, uses
//! [`crate::utils::term::write_stdout`].
//!
//! Everything else is as with the std macros: same buffering (stdout by line,
//! stderr not at all), same order, arguments evaluated once and always, also
//! when nobody reads. `main.rs` denies the std macros outside tests. Two
//! kinds of text do not come through here and ignore errors too: clap's help
//! and usage errors, and nginx's own output of a reload
//! ([`crate::nginx::reload_nginx`]).

use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

/// A standard stream of e2sp, the target of the macros in this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

impl Stream {
    /// Writes `text`; a failed write is ignored. `writeln!`/`write!` with a
    /// `Stream` as target call it by this name.
    ///
    /// # Arguments
    ///
    /// * `text` - The formatted text, with its line end if it needs one.
    pub fn write_fmt(self, text: fmt::Arguments<'_>) {
        match self {
            Self::Stdout => write_ignoring_errors(io::stdout(), text),
            Self::Stderr => write_ignoring_errors(io::stderr(), text),
        }
    }
}

/// Writes `text` to `writer` and drops the result: there is nobody to tell.
///
/// # Arguments
///
/// * `writer` - Receives the text, maybe only its start.
/// * `text` - The formatted text.
fn write_ignoring_errors(mut writer: impl Write, text: fmt::Arguments<'_>) {
    let _ = writer.write_fmt(text);
}

/// Writes `text` to stdout at once and reports a failure, for text whose loss
/// matters. It does not go through std's buffer: a line that failed there
/// stays and may still appear later. A non-blocking stdout without room fails.
/// Success only means that the system took the text, not that someone read it.
///
/// # Arguments
///
/// * `text` - Complete lines.
///
/// # Errors
///
/// The write error, also when text printed before cannot be written. A part of
/// `text` may have been written.
pub fn write_stdout(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let direct = File::from(stdout.as_fd().try_clone_to_owned()?);
    write_after(&mut stdout, direct, text)
}

/// Writes out what `buffered` still holds, then `text` to `direct`.
///
/// # Arguments
///
/// * `buffered` - Earlier text for the same target.
/// * `direct` - The target, unbuffered.
/// * `text` - The text.
///
/// # Errors
///
/// The first write error; nothing of `text` is written if `buffered` fails.
fn write_after(buffered: &mut impl Write, mut direct: impl Write, text: &str) -> io::Result<()> {
    buffered.flush()?;
    direct.write_all(text.as_bytes())
}

/// `println!` that ignores a failed write (see [`crate::utils::term`]).
macro_rules! out {
    ($($arg:tt)*) => {
        ::std::writeln!($crate::utils::term::Stream::Stdout, $($arg)*)
    };
}

/// `print!` (no line end) that ignores a failed write (see
/// [`crate::utils::term`]).
macro_rules! out_part {
    ($($arg:tt)*) => {
        ::std::write!($crate::utils::term::Stream::Stdout, $($arg)*)
    };
}

/// `eprintln!` that ignores a failed write (see [`crate::utils::term`]).
macro_rules! err {
    ($($arg:tt)*) => {
        ::std::writeln!($crate::utils::term::Stream::Stderr, $($arg)*)
    };
}

pub(crate) use {err, out, out_part};

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes `room` bytes, then fails with `kind`, like a pipe whose reader
    /// leaves or a disk that fills up.
    struct FailingWriter {
        written: Vec<u8>,
        room: usize,
        kind: io::ErrorKind,
    }

    impl Write for FailingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let n = data.len().min(self.room);
            if n == 0 {
                return Err(self.kind.into());
            }
            self.room -= n;
            self.written.extend_from_slice(&data[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(self.kind.into())
        }
    }

    #[test]
    fn a_failed_write_is_ignored_at_any_point_of_the_text() {
        let kinds = [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::StorageFull,
            io::ErrorKind::WouldBlock,
        ];
        for kind in kinds {
            for (room, expected) in [(0, ""), (3, "✓"), (4, "✓ "), (99, "✓ site 1\n")] {
                let mut writer = FailingWriter {
                    written: Vec::new(),
                    room,
                    kind,
                };
                write_ignoring_errors(&mut writer, format_args!("✓ {} {}\n", "site", 1));
                assert_eq!(writer.written, expected.as_bytes(), "{kind:?} after {room}");
            }
        }
    }

    /// Text that fails is never left in the buffer, where it could surface
    /// later, and never overtakes text printed before it.
    #[test]
    fn checked_text_goes_out_after_the_buffer_or_fails() {
        let mut buffered = io::BufWriter::new(Vec::new());
        buffered.write_all(b"before\n").unwrap();
        let mut direct = Vec::new();
        write_after(&mut buffered, &mut direct, "text\n").unwrap();
        assert_eq!(buffered.get_ref(), b"before\n");
        assert_eq!(direct, b"text\n");

        let failing = |room| FailingWriter {
            written: Vec::new(),
            room,
            kind: io::ErrorKind::WouldBlock,
        };
        let (mut stuck, mut direct) = (failing(0), Vec::new());
        let error = write_after(&mut stuck, &mut direct, "text\n").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(direct.is_empty());

        let mut full = failing(2);
        assert!(write_after(&mut buffered, &mut full, "text\n").is_err());
        assert_eq!(full.written, b"te");
    }

    /// The forms the code uses, as statement and as `()` expression. What
    /// reaches which stream is checked on the binary (golden files).
    #[test]
    fn macros_accept_the_std_forms_and_evaluate_arguments_once() {
        let mut calls = 0;
        let mut next = || {
            calls += 1;
            calls
        };
        out!();
        err!();
        out_part!("{}, ", next());
        out!("{} {name:>4}", next(), name = "x",);
        let () = err!("{}", next());
        let line = "captured";
        [line].iter().for_each(|line| out!("{line}"));
        assert_eq!(calls, 3);
    }
}
