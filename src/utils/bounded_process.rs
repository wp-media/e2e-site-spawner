//! Runs one external command under a wall-clock limit, killing everything it
//! started when the limit expires. Shared by WP-CLI (`utils::wp_cli`),
//! acme.sh (`utils::ssl`) and the WordPress download/extraction
//! (`utils::sites`).
//!
//! The caller builds the [`std::process::Command`] (program, args, cwd,
//! env); [`crate::utils::bounded_process::run`] owns its stdio, process
//! group and parent-death signal:
//!
//! - stdin is `/dev/null`, a file, or data written by a helper thread (never
//!   an inherited terminal); stdout/stderr are drained by helper threads, so
//!   large input or output cannot deadlock on full pipes while this thread
//!   watches the clock;
//! - each output stream is captured up to
//!   [`crate::utils::bounded_process::OUTPUT_LIMIT`] (another limit:
//!   [`crate::utils::bounded_process::run_with_output_limit`]); the rest is read and
//!   discarded (a chatty command neither blocks nor is killed, and cannot
//!   exhaust root's memory) and the text ends with a marker. Whoever
//!   **parses** output must first check
//!   [`crate::utils::bounded_process::is_truncated`];
//! - the child leads its own process group, so on expiry the whole group
//!   (e.g. `runuser` and the command it runs, or `acme.sh` and its `curl`)
//!   is killed with `SIGKILL` and reaped;
//! - Ctrl-C, `SIGTERM` or a hangup to e2sp (which no longer reach the
//!   child's group directly) first `SIGKILL` the whole group, then e2sp dies
//!   of the signal as before (handler in the `signals` submodule: only for
//!   signals not ignored at start; no rollback);
//! - if e2sp dies otherwise (e.g. `SIGKILL`), the direct child gets
//!   `SIGTERM` (parent-death signal).
//!
//! Known limits: a process that leaves the group (`setsid`, `setpgid`) is
//! not killed; if it keeps the output pipes open, the run still times out
//! and the pipe threads are detached after
//! [`crate::utils::bounded_process::KILL_GRACE`]. When e2sp dies without a
//! forwarded signal (e.g. `SIGKILL`), only the direct child is signalled:
//! `runuser` forwards the `SIGTERM` to its command (unless it has not set up
//! its handler yet); a shell script such as acme.sh (no `trap`) dies but
//! leaves its current child (e.g. `curl`) running until it ends on its own.
//! A detached stdin writer keeps its copy of the data (possibly a secret; not
//! zeroized, like the rest of the codebase) in memory until e2sp exits. A run
//! that exits but leaves a process holding the pipes until the deadline is
//! reported as [`crate::utils::bounded_process::ProcError::TimedOut`] (fails
//! closed on purpose).

use std::borrow::Cow;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::prctl::set_pdeathsig;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::{Pid, getpid, getppid};

use crate::utils::untrusted::quoted;

mod signals;

pub use signals::reset_sigchld;

/// How often a running command is checked for completion or expiry.
pub const WAIT_POLL: Duration = Duration::from_millis(10);

/// How long the pipe threads may take to drain after the command's process
/// group was killed; past it they are detached instead of joined, so a pipe
/// held open by a process outside the group cannot hang e2sp.
pub const KILL_GRACE: Duration = Duration::from_secs(2);

/// Most bytes kept of each output stream; far above what any command e2sp
/// runs prints when healthy.
pub const OUTPUT_LIMIT: usize = 1 << 20;

/// Appended to a stream that exceeded its output limit.
const TRUNCATED_MARKER: &str = "\n[output truncated by e2sp]\n";

/// Whether captured output (as bytes or lossy text) was cut at its
/// output limit (pure), so it must not be parsed as if complete.
///
/// A command can print the marker itself; that only makes its output refused.
pub fn is_truncated(output: impl AsRef<[u8]>) -> bool {
    output.as_ref().ends_with(TRUNCATED_MARKER.as_bytes())
}

/// Captured output without its last line if that was cut off at the output limit
/// (pure): a part of a line, e.g. of a password in it, can no longer be
/// recognized. Complete output stays as it is.
///
/// # Returns
///
/// For a cut output: its complete lines, then the marker of [`is_truncated`].
pub fn without_cut_line(text: &str) -> Cow<'_, str> {
    let Some(kept) = text.strip_suffix(TRUNCATED_MARKER) else {
        return Cow::Borrowed(text);
    };
    let complete = kept.rfind('\n').map_or("", |end| &kept[..end]);
    Cow::Owned(format!("{complete}{TRUNCATED_MARKER}"))
}

/// `text` as a truncated capture, for tests of callers that parse output.
#[cfg(test)]
pub(crate) fn truncated(text: &str) -> String {
    format!("{text}{TRUNCATED_MARKER}")
}

/// What the child reads on stdin.
///
/// `Debug` is implemented by hand so [`Input::Data`] (e.g. a password) is
/// never printed.
pub enum Input {
    /// `/dev/null`.
    Null,
    /// Written to a pipe by a helper thread, then closed. Never appears in
    /// any error.
    Data(String),
    /// Read directly from this file (e.g. an archive for `tar -x`).
    File(File),
}

impl fmt::Debug for Input {
    /// `Null`, `Data("***")` or `File(<fd info>)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Data(_) => f.write_str("Data(\"***\")"),
            Self::File(file) => f.debug_tuple("File").field(file).finish(),
        }
    }
}

/// Why a bounded run produced no [`Output`]. None of them ever contains
/// stdin data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcError {
    /// The program does not exist (holds the program as given).
    NotFound(String),
    /// The command could not be started, fed, read or waited for (the
    /// message names the label or program and the cause).
    Spawn(String),
    /// The command outlived its limit (or kept its output pipes open that
    /// long) and its process group was killed.
    TimedOut {
        /// Label of the run.
        label: String,
        /// The limit that expired.
        after: Duration,
        /// stdout captured before the kill (lossy UTF-8; empty if the pipe
        /// could not be drained).
        stdout: String,
        /// stderr captured before the kill (as `stdout`).
        stderr: String,
    },
}

impl fmt::Display for ProcError {
    /// One-line, user-facing description; a timeout ends with the captured
    /// output (stdout, then stderr, each trimmed), if any.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(program) => write!(f, "cannot start {program}: not found"),
            Self::Spawn(msg) => f.write_str(msg),
            Self::TimedOut {
                label,
                after,
                stdout,
                stderr,
            } => {
                let output = [stdout.trim(), stderr.trim()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                f.write_str(&timed_out_message(label, *after, &output))
            }
        }
    }
}

impl std::error::Error for ProcError {}

impl ProcError {
    /// The same error with any captured output dropped (pure), for commands
    /// whose output may hold secrets: a timeout then shows only the label and
    /// the limit.
    pub fn without_output(self) -> Self {
        match self {
            Self::TimedOut { label, after, .. } => Self::TimedOut {
                label,
                after,
                stdout: String::new(),
                stderr: String::new(),
            },
            other => other,
        }
    }
}

impl From<ProcError> for io::Error {
    /// Keeps the kind callers branch on: [`io::ErrorKind::NotFound`],
    /// [`io::ErrorKind::TimedOut`], else [`io::ErrorKind::Other`]; the
    /// message is the [`fmt::Display`] text.
    fn from(err: ProcError) -> Self {
        let kind = match err {
            ProcError::NotFound(_) => io::ErrorKind::NotFound,
            ProcError::TimedOut { .. } => io::ErrorKind::TimedOut,
            ProcError::Spawn(_) => io::ErrorKind::Other,
        };
        io::Error::new(kind, err.to_string())
    }
}

/// `<label> timed out after <limit> and was killed[: <output>]` (pure);
/// `output` is untrusted: shown through [`quoted`], omitted when blank.
pub fn timed_out_message(label: &str, after: Duration, output: &str) -> String {
    let head = format!(
        "{label} timed out after {} and was killed",
        fmt_limit(after)
    );
    match quoted(output) {
        tail if tail.is_empty() => head,
        tail => format!("{head}:{tail}"),
    }
}

/// Formats a limit for messages (pure): whole seconds as `N s`, else
/// milliseconds as `N ms` (only tests use sub-second limits).
pub fn fmt_limit(limit: Duration) -> String {
    if limit.subsec_nanos() == 0 {
        format!("{} s", limit.as_secs())
    } else {
        format!("{} ms", limit.as_millis())
    }
}

/// Runs `cmd` with `input` on stdin, within `limit` from spawn to completion.
///
/// Complete means the child exited **and** its output pipes are closed (a
/// leftover process holding them keeps the run going until the deadline).
///
/// # Arguments
///
/// * `label` - Name for errors, e.g. `acme.sh --issue`.
/// * `cmd` - Program, args, cwd and env; its stdio, process group and
///   `pre_exec` are replaced (see the module docs).
/// * `input` - What the child reads on stdin.
/// * `limit` - Wall-clock limit.
///
/// # Returns
///
/// The child's status, stdout and stderr, whatever the exit status; each
/// stream cut at [`OUTPUT_LIMIT`] (see [`is_truncated`]).
///
/// # Errors
///
/// * [`ProcError::Spawn`] if `limit` is out of range (nothing runs).
/// * [`ProcError::NotFound`] / [`ProcError::Spawn`] if it cannot start.
/// * [`ProcError::TimedOut`] if not complete within `limit` (the process
///   group is killed and reaped first).
/// * [`ProcError::Spawn`] if output could not be read, or if the command
///   exited 0 although its stdin data could not be fully written for a
///   reason other than the child closing it (`BrokenPipe` is ignored): a
///   success on partial input is not trusted. A non-zero exit is returned
///   as is, its own error being the real cause.
pub fn run(label: &str, cmd: Command, input: Input, limit: Duration) -> Result<Output, ProcError> {
    run_with_output_limit(label, cmd, input, limit, OUTPUT_LIMIT)
}

/// [`run`], keeping at most `output_limit` bytes of stdout and of stderr (see
/// [`is_truncated`]).
///
/// # Errors
///
/// See [`run`].
pub fn run_with_output_limit(
    label: &str,
    cmd: Command,
    input: Input,
    limit: Duration,
    output_limit: usize,
) -> Result<Output, ProcError> {
    let deadline = Instant::now()
        .checked_add(limit)
        .ok_or_else(|| ProcError::Spawn(format!("time limit of {label} out of range")))?;
    let (stdin, data) = split_input(input);
    let mut forwarding = signals::Forwarding::install();
    let window = signals::SpawnWindow::open();
    let mut child = spawn_with_mask(cmd, stdin, window.child_mask())?;
    forwarding.track(&child);
    drop(window);
    let writer = start_stdin_writer(&mut child, label, data)?;
    let pipes = start_capped_readers(&mut child, label, writer, output_limit)?;
    match wait_until(deadline, || run_complete(&child, &pipes)) {
        Ok(true) => finish(&mut child, pipes, label),
        Ok(false) => Err(stop_timed_out(&mut child, pipes, label, limit)),
        Err(e) => {
            // Already reaped: skip the kill and leave the pipe threads
            // detached (they end with the pipes).
            if may_kill_group(&e) {
                stop_group(&mut child, pipes);
            } else {
                signals::release(&child);
            }
            Err(ProcError::Spawn(format!("waiting for {label}: {e}")))
        }
    }
}

/// Splits `input` into the child's stdin and the data a writer thread feeds
/// through a pipe (pure).
fn split_input(input: Input) -> (Stdio, Option<String>) {
    match input {
        Input::Null => (Stdio::null(), None),
        Input::Data(data) => (Stdio::piped(), Some(data)),
        Input::File(file) => (Stdio::from(file), None),
    }
}

/// Prepares `cmd` for a bounded run: `stdin`, piped stdout/stderr, a new
/// process group (so a timeout can kill everything it started, see
/// [`kill_group`]) and `SIGTERM` if e2sp dies first (see [`die_with_parent`]).
///
/// `child_mask` (from the spawn window, see the `signals` submodule) is set
/// in the child before exec: std inherits the spawning thread's signal mask
/// (it never resets it, on neither the fork/exec nor the `posix_spawn`
/// path), and a child with `SIGINT`/`SIGTERM`/`SIGHUP` blocked would ignore
/// them.
fn configure(cmd: &mut Command, stdin: Stdio, child_mask: Option<libc::sigset_t>) {
    cmd.stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let parent = getpid();
    // SAFETY: the closure runs between fork and exec and only makes the
    // async-signal-safe `pthread_sigmask`, `prctl` and `getppid` calls; it
    // allocates nothing (`sigset_t` is copied in).
    unsafe {
        cmd.pre_exec(move || {
            if let Some(mask) = child_mask
                && libc::pthread_sigmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            die_with_parent(parent)
        });
    }
}

/// In the forked child, before exec: asks for `SIGTERM` when the spawning
/// thread exits, and fails the spawn if `parent` is already gone (it died
/// before the request took effect, so the signal would never come).
///
/// The signal follows the thread that spawned the child: e2sp runs commands
/// on its main thread, whose exit is the process's.
///
/// Runs after `fork`, so it must not allocate: errors are raw OS errors.
///
/// # Errors
///
/// The `prctl` errno, or `ESRCH` if the parent is gone.
fn die_with_parent(parent: Pid) -> io::Result<()> {
    set_pdeathsig(Signal::SIGTERM)?;
    if getppid() != parent {
        return Err(Errno::ESRCH.into());
    }
    Ok(())
}

/// Configures (see [`configure`]) and starts `cmd`, keeping the signal mask.
///
/// # Errors
///
/// [`ProcError::NotFound`] if the program does not exist, else
/// [`ProcError::Spawn`].
pub fn spawn(cmd: Command, stdin: Stdio) -> Result<Child, ProcError> {
    spawn_with_mask(cmd, stdin, None)
}

/// [`spawn`], setting the child's signal mask to `child_mask` if given.
///
/// # Errors
///
/// See [`spawn`].
fn spawn_with_mask(
    mut cmd: Command,
    stdin: Stdio,
    child_mask: Option<libc::sigset_t>,
) -> Result<Child, ProcError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    configure(&mut cmd, stdin, child_mask);
    cmd.spawn().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => ProcError::NotFound(program),
        _ => ProcError::Spawn(format!("cannot start {program}: {e}")),
    })
}

/// Starts the stdin writer for `child` when there is data.
///
/// A duplicate of the pipe's write end is held until the thread runs, so if
/// it cannot start the child is killed **before** it could see an early EOF
/// and act on empty input (e.g. an empty password).
///
/// # Returns
///
/// `None` when there is no data, else the writer's handle.
///
/// # Errors
///
/// [`ProcError::Spawn`] if the fd cannot be duplicated or the thread cannot
/// start (the child's group is killed and the child reaped first).
fn start_stdin_writer(
    child: &mut Child,
    label: &str,
    data: Option<String>,
) -> Result<Option<StdinWriter>, ProcError> {
    let (Some(data), Some(pipe)) = (data, child.stdin.take()) else {
        return Ok(None);
    };
    let _guard = match pipe.as_fd().try_clone_to_owned() {
        Ok(guard) => guard,
        Err(e) => return Err(abort_child(child, label, &e)),
    };
    match spawn_stdin_writer(pipe, data) {
        Ok(handle) => Ok(Some(handle)),
        Err(e) => Err(abort_child(child, label, &e)),
    }
}

/// Kills the group of `child` and reaps it after stdin could not be fed.
///
/// # Returns
///
/// The [`ProcError::Spawn`] to report (kill/wait errors are irrelevant: the
/// child may already have exited).
fn abort_child(child: &mut Child, label: &str, cause: &io::Error) -> ProcError {
    kill_group(child);
    let _ = reap(child);
    ProcError::Spawn(format!("cannot feed stdin of {label}: {cause}"))
}

/// Sends `SIGKILL` to the process group `child` leads (see [`configure`]),
/// i.e. everything it started unless it left the group.
///
/// Callers kill before reaping `child`: an exited but unreaped child is a
/// zombie that keeps its pid, and so the group id, reserved, so the signal
/// can never reach a group that reused the id. Errors are ignored: the group
/// may hold only the zombie.
fn kill_group(child: &mut Child) {
    match child_pid(child) {
        Ok(pid) => {
            let _ = killpg(pid, Signal::SIGKILL);
        }
        // Unreachable on Linux (pids fit in i32); at least kill the child.
        Err(_) => {
            let _ = child.kill();
        }
    }
}

/// The pid of `child` as a [`Pid`].
///
/// # Errors
///
/// [`io::ErrorKind::Other`] if it does not fit (never on Linux).
fn child_pid(child: &Child) -> io::Result<Pid> {
    i32::try_from(child.id())
        .map(Pid::from_raw)
        .map_err(|_| io::Error::other("child pid out of range"))
}

/// Whether `child` has exited, **without reaping it** (`waitid` with
/// `WNOWAIT`), so its pid stays reserved for [`kill_group`] until
/// [`finish`] or [`stop_group`] reaps it.
///
/// Raw `libc::waitid`, reading only `si_pid`, never the status: nix's
/// `waitid` rejects exits by signals it does not know (e.g. realtime
/// signals) with `EINVAL`. The status is decoded later by `Child::wait`.
///
/// # Errors
///
/// The `waitid` error; `ECHILD` means the child was already reaped (see
/// [`may_kill_group`]).
fn has_exited(child: &Child) -> io::Result<bool> {
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: `siginfo_t` is plain data for which all-zero bytes are valid;
    // `waitid` only writes into the exclusive reference for this call.
    // `si_pid` reads the field the kernel sets for an exited child and that
    // stays 0 (from the zeroing) when `WNOHANG` finds none, as POSIX
    // requires callers to check.
    let exited_pid = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        if libc::waitid(libc::P_PID, child.id(), &mut info, flags) != 0 {
            return Err(io::Error::last_os_error());
        }
        info.si_pid()
    };
    Ok(exited_pid != 0)
}

/// Whether the group may still be killed after waiting failed with `err`
/// (pure).
///
/// `ECHILD` means the child is already reaped (e.g. e2sp inherited `SIGCHLD`
/// ignored, so the kernel reaps automatically): its pid, and so the group
/// id, may already be reused, so it must not be signalled.
fn may_kill_group(err: &io::Error) -> bool {
    err.raw_os_error() != Some(libc::ECHILD)
}

/// Handle of the stdin writer thread.
type StdinWriter = JoinHandle<io::Result<()>>;

/// Writes `data` to `pipe` on a new thread, then closes the pipe.
///
/// # Returns
///
/// The thread handle; its result is `Ok` also when the child closed stdin
/// early (`BrokenPipe`).
///
/// # Errors
///
/// The OS error if the thread cannot be created.
fn spawn_stdin_writer(mut pipe: ChildStdin, data: String) -> io::Result<StdinWriter> {
    thread::Builder::new()
        .name("proc-stdin".to_string())
        .spawn(move || match pipe.write_all(data.as_bytes()) {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
            _ => Ok(()),
        })
}

/// Waits for the stdin writer (if any).
///
/// # Errors
///
/// [`ProcError::Spawn`] if writing failed (not `BrokenPipe`) or the thread
/// panicked. The message never includes the data.
fn join_stdin_writer(label: &str, writer: Option<StdinWriter>) -> Result<(), ProcError> {
    let Some(handle) = writer else {
        return Ok(());
    };
    match handle.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(ProcError::Spawn(format!("writing stdin of {label}: {e}"))),
        Err(_) => Err(ProcError::Spawn(format!(
            "stdin writer of {label} panicked"
        ))),
    }
}

/// Handle of a thread draining one output pipe.
type OutputReader = JoinHandle<io::Result<Vec<u8>>>;

/// The threads moving data through a running child's pipes.
struct PipeThreads {
    /// Writes stdin data (if any).
    stdin: Option<StdinWriter>,
    /// Collects stdout.
    stdout: OutputReader,
    /// Collects stderr.
    stderr: OutputReader,
}

impl PipeThreads {
    /// Whether every thread is done (all pipes closed or drained).
    fn finished(&self) -> bool {
        self.stdout.is_finished()
            && self.stderr.is_finished()
            && self.stdin.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

/// Starts one thread per output pipe of `child`, each keeping at most
/// `output_limit` bytes.
///
/// # Errors
///
/// [`ProcError::Spawn`] if a pipe is missing or a thread cannot start (the
/// child's group is killed and the child reaped first).
fn start_capped_readers(
    child: &mut Child,
    label: &str,
    stdin: Option<StdinWriter>,
    output_limit: usize,
) -> Result<PipeThreads, ProcError> {
    let started = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => spawn_reader(out, "proc-stdout", output_limit)
            .and_then(|stdout| Ok((stdout, spawn_reader(err, "proc-stderr", output_limit)?))),
        _ => Err(io::Error::other("output pipes missing")),
    };
    match started {
        Ok((stdout, stderr)) => Ok(PipeThreads {
            stdin,
            stdout,
            stderr,
        }),
        Err(e) => {
            kill_group(child);
            let _ = reap(child);
            Err(ProcError::Spawn(format!(
                "cannot read output of {label}: {e}"
            )))
        }
    }
}

/// [`start_capped_readers`] keeping everything, for tests.
#[cfg(test)]
fn start_output_readers(
    child: &mut Child,
    label: &str,
    stdin: Option<StdinWriter>,
) -> Result<PipeThreads, ProcError> {
    start_capped_readers(child, label, stdin, usize::MAX)
}

/// Reads `pipe` to EOF on a new thread named `name` (see [`read_capped`]).
///
/// # Errors
///
/// The OS error if the thread cannot be created.
fn spawn_reader(
    pipe: impl Read + Send + 'static,
    name: &str,
    output_limit: usize,
) -> io::Result<OutputReader> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || read_capped(pipe, output_limit))
}

/// Reads `source` to EOF keeping its first `limit` bytes; anything beyond is
/// discarded and [`TRUNCATED_MARKER`] appended.
///
/// # Errors
///
/// The first read error.
fn read_capped(mut source: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    source.by_ref().take(limit as u64).read_to_end(&mut kept)?;
    if io::copy(&mut source, &mut io::sink())? > 0 {
        kept.extend_from_slice(TRUNCATED_MARKER.as_bytes());
    }
    Ok(kept)
}

/// Calls `done` until it returns `true` or `deadline` passes, sleeping
/// [`WAIT_POLL`] (at most until `deadline`) in between. `done` is always
/// called at least once, also after the deadline.
///
/// # Returns
///
/// `true` if `done` returned `true`, `false` on expiry.
///
/// # Errors
///
/// The first error of `done`.
pub fn wait_until(
    deadline: Instant,
    mut done: impl FnMut() -> io::Result<bool>,
) -> io::Result<bool> {
    loop {
        if done()? {
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        thread::sleep(WAIT_POLL.min(deadline - now));
    }
}

/// Whether the run is complete: `child` exited (left unreaped, see
/// [`has_exited`]) and every pipe thread finished.
///
/// # Errors
///
/// The `waitid` error.
fn run_complete(child: &Child, pipes: &PipeThreads) -> io::Result<bool> {
    Ok(has_exited(child)? && pipes.finished())
}

/// Kills the run's process group, reaps the child and drains the pipe
/// threads for up to [`KILL_GRACE`] (detaching them if still blocked).
///
/// # Returns
///
/// The captured `(stdout, stderr)` when the threads finished (a stream that
/// failed to read is empty), else `None`.
fn stop_group(child: &mut Child, pipes: PipeThreads) -> Option<(Vec<u8>, Vec<u8>)> {
    kill_group(child);
    let _ = reap(child);
    let grace = Instant::now() + KILL_GRACE;
    let drained = wait_until(grace, || Ok(pipes.finished())).unwrap_or(false);
    drained.then(|| {
        (
            join_reader(pipes.stdout).unwrap_or_default(),
            join_reader(pipes.stderr).unwrap_or_default(),
        )
    })
}

/// Stops a run that outlived `limit` (see [`stop_group`]).
///
/// # Returns
///
/// The [`ProcError::TimedOut`] to report, with whatever output was captured.
fn stop_timed_out(
    child: &mut Child,
    pipes: PipeThreads,
    label: &str,
    limit: Duration,
) -> ProcError {
    let (stdout, stderr) = stop_group(child, pipes).unwrap_or_default();
    ProcError::TimedOut {
        label: label.to_string(),
        after: limit,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}

/// Reaps a complete run and collects its output.
///
/// # Errors
///
/// [`ProcError::Spawn`] if waiting or reading failed, or the command exited
/// 0 while writing its stdin failed (see [`run`]).
fn finish(child: &mut Child, pipes: PipeThreads, label: &str) -> Result<Output, ProcError> {
    let status = reap(child).map_err(|e| ProcError::Spawn(format!("waiting for {label}: {e}")))?;
    let read = |reader| {
        join_reader(reader).map_err(|e| ProcError::Spawn(format!("reading output of {label}: {e}")))
    };
    let output = Output {
        status,
        stdout: read(pipes.stdout)?,
        stderr: read(pipes.stderr)?,
    };
    let written = join_stdin_writer(label, pipes.stdin);
    match written {
        Err(e) if output.status.success() => Err(e),
        _ => Ok(output),
    }
}

/// Reaps `child` after it stopped being the group the signal handler may
/// kill (see the `signals` submodule): once reaped, its pid and group id may
/// be reused.
///
/// # Errors
///
/// The `wait` error.
fn reap(child: &mut Child) -> io::Result<ExitStatus> {
    signals::release(child);
    child.wait()
}

/// Joins an output reader.
///
/// # Errors
///
/// The read error, or [`io::ErrorKind::Other`] if the thread panicked.
fn join_reader(reader: OutputReader) -> io::Result<Vec<u8>> {
    reader
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("reader thread panicked")))
}

/// Exit code of `status`, or `-1` when the direct child was killed by a
/// signal (pure).
pub fn exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::db::full_backlog::{abandon_connect, connect_thread};
    use std::fs;
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use tempfile::TempDir;

    /// Secret used to prove stdin never leaks.
    const SECRET: &str = "s3cr3t-P@ss";

    /// Limit used where a test expects expiry: long enough for `sh` to start
    /// its background job and write the pid file (also on a loaded host),
    /// short enough to be fast.
    const TINY: Duration = Duration::from_secs(1);

    /// Limit used where a test expects completion.
    const AMPLE: Duration = Duration::from_secs(10);

    /// `/bin/sh -c <script>` as a `Command`.
    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    }

    /// Runs `script` with `input` within [`AMPLE`].
    fn run_sh(script: &str, input: Input) -> Result<Output, ProcError> {
        run("l", sh(script), input, AMPLE)
    }

    /// Whether `pid` is gone or a zombie (killed; its new parent reaps it).
    fn process_dead(pid: i32) -> bool {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            // Field 3 (state) follows the `(comm)` field.
            Ok(stat) => stat
                .rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('Z')),
        }
    }

    /// Waits up to 5 s for `pid` to die (see [`process_dead`]).
    fn dies_soon(pid: i32) -> bool {
        wait_until(Instant::now() + Duration::from_secs(5), || {
            Ok(process_dead(pid))
        })
        .expect("never errors")
    }

    /// Pid written by a test script to `file`.
    fn read_pid(file: &Path) -> i32 {
        fs::read_to_string(file)
            .expect("pid file")
            .trim()
            .parse()
            .expect("pid")
    }

    /// Script that starts a 30 s `sleep` in the background (same process
    /// group), records its pid in `file` (atomically: a complete file or
    /// none), then runs `tail`.
    fn background_sleep(file: &Path, tail: &str) -> Command {
        let f = file.display();
        sh(&format!(
            "sleep 30 & echo $! > '{f}.tmp'; mv '{f}.tmp' '{f}'; {tail}"
        ))
    }

    // --- run: completion ----------------------------------------------------

    #[test]
    fn run_returns_status_and_both_streams() {
        let out = run_sh("echo out; echo err >&2; exit 3", Input::Null).expect("ran");
        assert_eq!(exit_code(out.status), 3);
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr, b"err\n");
    }

    #[test]
    fn run_feeds_data_on_stdin() {
        let out = run_sh("cat", Input::Data("hello\n".into())).expect("ran");
        assert_eq!(out.stdout, b"hello\n");
    }

    #[test]
    fn run_feeds_a_file_on_stdin() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("in");
        fs::write(&path, "from file\n").expect("write");
        let file = File::open(&path).expect("open");
        let out = run_sh("cat", Input::File(file)).expect("ran");
        assert_eq!(out.stdout, b"from file\n");
    }

    #[test]
    fn run_without_input_gives_dev_null() {
        // `cat` would block on an inherited TTY; with /dev/null it ends at once.
        let out = run_sh("cat; echo done", Input::Null).expect("ran");
        assert_eq!(out.stdout, b"done\n");
    }

    #[test]
    fn run_keeps_the_callers_cwd_and_env() {
        let dir = TempDir::new().expect("tempdir");
        let mut cmd = sh("pwd; echo \"$E2SP_T\"");
        cmd.current_dir(dir.path()).env("E2SP_T", "v");
        let out = run("l", cmd, Input::Null, AMPLE).expect("ran");
        let real = fs::canonicalize(dir.path()).expect("canonical");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{}\nv\n", real.display())
        );
    }

    #[test]
    fn run_handles_large_output_with_large_input() {
        let big = "y".repeat(1 << 20);
        let out =
            run_sh("cat; cat /dev/zero | head -c 1048576 >&2", Input::Data(big)).expect("ran");
        assert_eq!(out.stdout.len(), 1 << 20);
        assert_eq!(out.stderr.len(), 1 << 20);
    }

    #[test]
    fn read_capped_marks_only_what_exceeds_the_limit() {
        for exact in ["", "abc", "abcd"] {
            let kept = read_capped(exact.as_bytes(), 4).expect("read");
            assert_eq!(kept, exact.as_bytes());
            assert!(!is_truncated(&kept));
        }
        let kept = read_capped("abcde".as_bytes(), 4).expect("read");
        assert_eq!(kept, format!("abcd{TRUNCATED_MARKER}").as_bytes());
        assert!(is_truncated(&kept));
        // Still recognised when the cut splits a multi-byte character.
        let kept = read_capped("abc\u{e9}\u{e9}".as_bytes(), 4).expect("read");
        assert!(is_truncated(String::from_utf8_lossy(&kept).as_ref()));
    }

    #[test]
    fn a_line_cut_at_the_limit_is_dropped() {
        for (kept, complete) in [
            ("one\ntwo\nthr", "one\ntwo"),
            ("one\ntwo\n", "one\ntwo"),
            ("\nthr", ""),
            ("thr", ""),
            ("", ""),
        ] {
            let text = without_cut_line(&truncated(kept)).into_owned();
            assert_eq!(text, truncated(complete), "{kept:?}");
        }
        for whole in ["", "one\ntwo", "one\n", "[output truncated by e2sp]\n"] {
            assert_eq!(without_cut_line(whole), whole);
        }
    }

    #[test]
    fn output_limit_applies_per_stream_and_lets_the_command_finish() {
        // 4 MiB exceeds any pipe buffer: blocks if the reader stops early.
        let script = "head -c 4194304 /dev/zero; echo short >&2; exit 3";
        let out = run_with_output_limit("l", sh(script), Input::Null, AMPLE, 100).expect("ran");
        assert_eq!(exit_code(out.status), 3);
        assert!(is_truncated(&out.stdout));
        assert_eq!(out.stdout.len(), 100 + TRUNCATED_MARKER.len());
        assert_eq!(out.stderr, b"short\n");
    }

    #[test]
    fn run_drains_and_caps_a_chatty_command_without_failing_it() {
        // 64 MiB per stream: blocks forever if the reader stops at the cap.
        let out = run_sh(
            "head -c 67108864 /dev/zero; head -c 67108864 /dev/zero >&2; echo end; exit 3",
            Input::Null,
        )
        .expect("completes");
        assert_eq!(exit_code(out.status), 3);
        for stream in [&out.stdout, &out.stderr] {
            assert!(is_truncated(stream));
            assert_eq!(stream.len(), OUTPUT_LIMIT + TRUNCATED_MARKER.len());
        }
    }

    #[test]
    fn run_times_out_an_endless_writer_with_capped_output() {
        let err = run("l", sh("exec cat /dev/zero"), Input::Null, TINY).unwrap_err();
        let ProcError::TimedOut { stdout, .. } = err else {
            panic!("{err:?}");
        };
        assert!(is_truncated(&stdout));
        assert_eq!(stdout.len(), OUTPUT_LIMIT + TRUNCATED_MARKER.len());
    }

    #[test]
    fn run_ignores_broken_pipe_when_child_skips_stdin() {
        // 4 MiB exceeds any pipe buffer, so the writer must hit EPIPE.
        let big = "x".repeat(4 << 20);
        let ok = run_sh("exit 0", Input::Data(big.clone())).expect("ran");
        assert!(ok.status.success());
        let failed = run_sh("echo e >&2; exit 2", Input::Data(big)).expect("ran");
        assert_eq!(exit_code(failed.status), 2);
    }

    #[test]
    fn run_maps_signal_exit_to_minus_one() {
        let out = run_sh("kill -9 $$", Input::Null).expect("ran");
        assert_eq!(exit_code(out.status), -1);
    }

    #[test]
    fn realtime_signal_exit_is_reported_like_any_signal() {
        // Signal 40 (SIGRTMIN+6 on glibc) is unknown to nix's `Signal`.
        let rt = run_sh("kill -s 40 $$; sleep 1", Input::Null).expect("ran");
        assert_eq!(rt.status.signal(), Some(40));
    }

    #[test]
    fn run_missing_program_is_not_found() {
        let cmd = Command::new("/nonexistent/e2sp-test-bin");
        assert_eq!(
            run("l", cmd, Input::Null, AMPLE),
            Err(ProcError::NotFound("/nonexistent/e2sp-test-bin".into()))
        );
    }

    #[test]
    fn run_unstartable_program_is_a_spawn_error() {
        let dir = TempDir::new().expect("tempdir");
        let err = run("l", Command::new(dir.path()), Input::Null, AMPLE).unwrap_err();
        assert!(
            matches!(&err, ProcError::Spawn(m) if m.starts_with("cannot start ")),
            "{err:?}"
        );
    }

    #[test]
    fn child_leads_its_own_process_group() {
        // `$$` is the shell's pid; field 5 of /proc/<pid>/stat is its pgid.
        let out = run_sh("echo $$ $(cut -d' ' -f5 /proc/$$/stat)", Input::Null).expect("ok");
        let text = String::from_utf8_lossy(&out.stdout);
        let ids: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(ids.len(), 2, "{text}");
        assert_eq!(ids[0], ids[1], "pid and pgid differ: {text}");
    }

    // --- run: limits ---------------------------------------------------------

    #[test]
    fn run_completes_under_limit() {
        let started = Instant::now();
        let out = run(
            "l",
            sh("sleep 0.2; echo hi"),
            Input::Data("x".into()),
            AMPLE,
        )
        .expect("ok");
        assert_eq!(out.stdout, b"hi\n");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn run_times_out_and_kills_the_group() {
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let script = background_sleep(&pid_file, "echo progress; echo started >&2; wait");
        let started = Instant::now();
        let err = run("slow step", script, Input::Null, TINY).unwrap_err();
        // The killed group closed the pipes: no wait for the kill grace.
        assert!(
            started.elapsed() < TINY + KILL_GRACE,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            err,
            ProcError::TimedOut {
                label: "slow step".into(),
                after: TINY,
                stdout: "progress\n".into(),
                stderr: "started\n".into(),
            }
        );
        assert!(dies_soon(read_pid(&pid_file)), "background sleep survived");
    }

    #[test]
    fn run_times_out_when_a_leftover_holds_the_pipes() {
        // The shell exits at once; its background job keeps stdout open.
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let err = run(
            "l",
            background_sleep(&pid_file, "exit 0"),
            Input::Null,
            TINY,
        )
        .unwrap_err();
        assert!(matches!(err, ProcError::TimedOut { .. }), "{err:?}");
        assert!(dies_soon(read_pid(&pid_file)), "leftover survived");
    }

    #[test]
    fn run_times_out_with_unread_stdin_without_leaking_it() {
        // 4 MiB fills the pipe: the writer blocks until the kill (EPIPE).
        let big = format!("{SECRET}{}", "x".repeat(4 << 20));
        let started = Instant::now();
        let err = run("l", sh("sleep 30"), Input::Data(big), TINY).unwrap_err();
        assert!(matches!(err, ProcError::TimedOut { .. }), "{err:?}");
        assert!(
            started.elapsed() < TINY + KILL_GRACE,
            "{:?}",
            started.elapsed()
        );
        assert!(!err.to_string().contains(SECRET));
        assert!(!format!("{err:?}").contains(SECRET));
    }

    #[test]
    fn run_times_out_reading_a_blocking_file() {
        // A FIFO with a writer that never writes: `cat` blocks on stdin.
        let dir = TempDir::new().expect("tempdir");
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let reader = thread::spawn({
            let fifo = fifo.clone();
            move || File::open(fifo).expect("open read end")
        });
        let _writer = fs::OpenOptions::new()
            .write(true)
            .open(&fifo)
            .expect("open write end");
        let file = reader.join().expect("thread");
        let err = run("l", sh("cat"), Input::File(file), TINY).unwrap_err();
        assert!(matches!(err, ProcError::TimedOut { .. }), "{err:?}");
    }

    #[test]
    fn run_rejects_out_of_range_limit() {
        let dir = TempDir::new().expect("tempdir");
        let marker = dir.path().join("ran");
        let script = sh(&format!("touch '{}'", marker.display()));
        let err = run("l", script, Input::Null, Duration::MAX).unwrap_err();
        assert_eq!(err, ProcError::Spawn("time limit of l out of range".into()));
        assert!(!marker.exists(), "nothing may run");
    }

    #[test]
    fn child_gets_sigterm_when_its_spawning_thread_exits() {
        // The parent-death signal follows the spawning thread (in e2sp the
        // main thread, i.e. the process). `exec`: a forked `sleep` would
        // outlive the shell the signal kills.
        let mut child = thread::spawn(|| spawn(sh("exec sleep 30"), Stdio::null()).expect("spawn"))
            .join()
            .expect("thread");
        let started = Instant::now();
        let status = child.wait().expect("wait");
        assert_eq!(status.signal(), Some(Signal::SIGTERM as i32));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    // --- fatal signals to e2sp (helper process) ---------------------------------

    /// Env var with the pid file of the helper's grandchild (see
    /// [`signal_helper`]); its presence turns the helper on.
    const HELPER_PIDFILE_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_PIDFILE";

    /// Env var switching the helper to "check the dispositions are restored".
    const HELPER_RESTORE_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_RESTORE";

    /// Env var switching the helper to "reset an ignored `SIGCHLD`, then run".
    const HELPER_SIGCHLD_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_SIGCHLD";

    /// Env var switching the helper to "spawn a missing program in a loop
    /// while other threads allocate" (value: the ready file it creates).
    const HELPER_SPAWN_LOOP_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_SPAWN_LOOP";

    /// Env var switching the helper to "hand a signal over to its spawn
    /// window" (value: the directory for its pid and tid files).
    const HELPER_HAND_OVER_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_HAND_OVER";

    /// Env var switching the helper to "abandon a MySQL connect, start
    /// children, exit" (see [`abandoned_connect_exit_helper`]).
    const HELPER_ABANDONED_EXIT_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_ABANDONED_EXIT";

    /// Env var switching the helper to "abandon a MySQL connect, then run"
    /// (value: the directory for its pid and tid files).
    const HELPER_ABANDONED_RUN_ENV: &str = "E2SP_TEST_SIGNAL_HELPER_ABANDONED_RUN";

    /// Full name of [`signal_helper`] for `--exact`.
    const HELPER_TEST: &str = "utils::bounded_process::tests::signal_helper";

    /// Current disposition of `sig` (`sa_sigaction`).
    fn disposition(sig: libc::c_int) -> libc::sighandler_t {
        // SAFETY: all-zero `sigaction` is valid; a null `act` only queries.
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) },
            0
        );
        old.sa_sigaction
    }

    /// Body of the helper process the signal tests start (this test binary
    /// re-run with `--exact` on this test); a no-op in normal test runs.
    ///
    /// Default mode: runs a shell whose FOREGROUND child (pid written to the
    /// pid file) is a long `sleep`, like acme.sh running `curl`; the test
    /// then signals this process. Restore mode: a run leaves every forwarded
    /// signal's disposition as it found it. SIGCHLD mode: [`reset_sigchld`]
    /// undoes an inherited `SIG_IGN`, so a run can wait for its child.
    /// Spawn-loop mode: see [`spawn_loop_helper`]. Hand-over mode: see
    /// [`hand_over_helper`]. Abandoned-connect modes: see
    /// [`abandoned_connect_exit_helper`] and [`abandoned_connect_run_helper`].
    #[test]
    fn signal_helper() {
        if let Some(ready) = std::env::var_os(HELPER_SPAWN_LOOP_ENV) {
            spawn_loop_helper(Path::new(&ready));
        }
        if let Some(dir) = std::env::var_os(HELPER_HAND_OVER_ENV) {
            hand_over_helper(Path::new(&dir));
            return;
        }
        if std::env::var_os(HELPER_ABANDONED_EXIT_ENV).is_some() {
            abandoned_connect_exit_helper();
        }
        if let Some(dir) = std::env::var_os(HELPER_ABANDONED_RUN_ENV) {
            abandoned_connect_run_helper(Path::new(&dir));
            return;
        }
        if std::env::var_os(HELPER_RESTORE_ENV).is_some() {
            let before = signals::FORWARDED.map(disposition);
            run("helper", sh("true"), Input::Null, AMPLE).expect("ran");
            assert_eq!(signals::FORWARDED.map(disposition), before);
            return;
        }
        if std::env::var_os(HELPER_SIGCHLD_ENV).is_some() {
            assert_eq!(disposition(libc::SIGCHLD), libc::SIG_IGN, "precondition");
            reset_sigchld();
            assert_eq!(disposition(libc::SIGCHLD), libc::SIG_DFL);
            let out = run("helper", sh("exit 3"), Input::Null, AMPLE).expect("ran");
            assert_eq!(exit_code(out.status), 3);
            return;
        }
        let Some(pidfile) = std::env::var_os(HELPER_PIDFILE_ENV) else {
            return;
        };
        run_foreground_sleep(Path::new(&pidfile));
    }

    /// Runs a shell whose FOREGROUND child is a long `sleep` (pid written to
    /// `pid_file`), like acme.sh running `curl`.
    fn run_foreground_sleep(pid_file: &Path) {
        let f = pid_file.display();
        let script = format!(
            "sh -c 'echo $$ > \"{f}.tmp\" && mv \"{f}.tmp\" \"{f}\" && exec sleep 600'; echo done"
        );
        let _ = run("helper", sh(&script), Input::Null, Duration::from_secs(60));
    }

    /// Exit code of [`abandoned_connect_exit_helper`] when all went well.
    const ABANDONED_EXIT_CODE: i32 = 7;

    /// Children started while a MySQL connect is abandoned.
    const ABANDONED_CHILDREN: usize = 100;

    /// How many sockets a child of [`run`] inherits.
    fn inherited_sockets() -> usize {
        let mut ls = Command::new("ls");
        ls.args(["-l", "/proc/self/fd"]);
        let out = run("helper", ls, Input::Null, AMPLE).expect("ran");
        String::from_utf8_lossy(&out.stdout)
            .matches("socket:")
            .count()
    }

    /// Abandoned-connect helper body (never returns): with a thread blocked in
    /// a MySQL `connect()`, children start and end normally (the thread holds
    /// no lock `fork` takes) and do not inherit its socket; then
    /// `process::exit`, as e2sp does on a failure, with the thread still
    /// blocked.
    #[expect(clippy::exit, reason = "the test is about this call")]
    fn abandoned_connect_exit_helper() -> ! {
        let sockets = inherited_sockets();
        let (_backlog, tid) = abandon_connect();
        assert_eq!(inherited_sockets(), sockets);
        for _ in 0..ABANDONED_CHILDREN {
            let out = run("helper", sh("exit 3"), Input::Null, AMPLE).expect("ran");
            assert_eq!(exit_code(out.status), 3);
        }
        assert_eq!(connect_thread(), Some(tid), "no longer blocked");
        std::process::exit(ABANDONED_EXIT_CODE)
    }

    /// Abandoned-connect helper body: writes the id of a thread blocked in a
    /// MySQL `connect()` to `dir/tid`, then runs a foreground `sleep` (pid in
    /// `dir/sleep.pid`) for the test to signal.
    fn abandoned_connect_run_helper(dir: &Path) {
        let (_backlog, tid) = abandon_connect();
        fs::write(dir.join("tid"), tid.to_string()).expect("tid file");
        run_foreground_sleep(&dir.join("sleep.pid"));
    }

    /// Pid file of the hand-over helper's foreground `sleep` in `dir`.
    fn hand_over_sleep_file(dir: &Path) -> std::path::PathBuf {
        dir.join("sleep.pid")
    }

    /// Hand-over helper body, one deterministic hand-over with a real group:
    /// opens a spawn window, spawns a shell whose FOREGROUND child is a long
    /// `sleep` (its own group; the parent-death signal would reach only the
    /// shell), writes the id of an idle thread to `dir/tid`, waits until the
    /// test's signal to that thread was handed over, then tracks the group
    /// and closes the window, which must kill the group and die of the
    /// signal. Returns (after cleaning up) only if it did not.
    fn hand_over_helper(dir: &Path) {
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            // SAFETY: `gettid` has no preconditions.
            tx.send(unsafe { libc::gettid() }).expect("send tid");
            loop {
                thread::park();
            }
        });
        let tid = rx.recv().expect("tid");
        let mut forwarding = signals::Forwarding::install();
        let window = signals::SpawnWindow::open();
        let f = hand_over_sleep_file(dir).display().to_string();
        let script = sh(&format!(
            "sh -c 'echo $$ > \"{f}.tmp\" && mv \"{f}.tmp\" \"{f}\" && exec sleep 600'; echo done"
        ));
        let mut child = spawn_with_mask(script, Stdio::null(), window.child_mask()).expect("spawn");
        let started = wait_until(Instant::now() + AMPLE, || Ok(Path::new(&f).exists()));
        if started.expect("ok") {
            let tmp = dir.join("tid.tmp");
            fs::write(&tmp, tid.to_string()).expect("tid file");
            fs::rename(&tmp, dir.join("tid")).expect("tid file");
            let pending = wait_until(Instant::now() + AMPLE, || Ok(signals::signal_pending()));
            let _ = pending.expect("ok");
        }
        forwarding.track(&child);
        drop(window);
        kill_group(&mut child);
        let _ = reap(&mut child);
    }

    /// Allocating threads in the spawn-loop helper.
    const ALLOCATORS: usize = 4;

    /// Spawn-loop helper body (never returns): [`ALLOCATORS`] threads
    /// allocate and free 64 KiB blocks (holding malloc arena locks much of
    /// the time) while this thread starts a missing program over and over,
    /// so it is nearly always inside a spawn window, whose `fork` takes every
    /// arena lock. A handler that waited for the window on an allocating
    /// thread holding such a lock would deadlock that `fork`. Writes
    /// the allocators' thread ids to `ready` (atomically) after the first
    /// run, for the test to aim at.
    fn spawn_loop_helper(ready: &Path) -> ! {
        let (tids, rx) = std::sync::mpsc::channel();
        for _ in 0..ALLOCATORS {
            let tids = tids.clone();
            thread::spawn(move || {
                // SAFETY: `gettid` has no preconditions.
                tids.send(unsafe { libc::gettid() }).expect("send tid");
                loop {
                    let block: Vec<u8> = Vec::with_capacity(64 << 10);
                    std::hint::black_box(block);
                }
            });
        }
        let tids: Vec<String> = rx.iter().take(ALLOCATORS).map(|t| t.to_string()).collect();
        // A large env makes `spawn` allocate (and so the window last) longer
        // before its `fork`: the moment the deadlock needed.
        let missing = || {
            let mut cmd = Command::new("/nonexistent/e2sp-test-bin");
            cmd.envs((0..2000).map(|i| (format!("E2SP_T{i}"), "v")));
            cmd
        };
        let _ = run("helper", missing(), Input::Null, AMPLE);
        let tmp = ready.with_extension("tmp");
        fs::write(&tmp, tids.join(" ")).expect("ready file");
        fs::rename(&tmp, ready).expect("ready file");
        loop {
            let _ = run("helper", missing(), Input::Null, AMPLE);
        }
    }

    /// A running helper ([`signal_helper`]). Dropping it kills the helper
    /// and, if its `sleep` is still alive, that sleep's whole process group,
    /// so a failing test never leaks them.
    struct Helper {
        /// The helper process.
        child: Child,
        /// Pid of its grandchild `sleep`, once known.
        sleep: Option<i32>,
        /// Its `TMPDIR`: helpers end by a signal or `process::exit`, which
        /// drops none of their own `TempDir`s. Removed after [`Helper::drop`].
        _tmp: TempDir,
    }

    impl Helper {
        /// Starts the helper with `env` set. In the child, every forwarded
        /// signal is first reset to `SIG_DFL` (the test may itself run under
        /// `nohup` or as a background job), then `ignored` are set to
        /// `SIG_IGN` (as `nohup` does for `SIGHUP`).
        fn start(env: (&str, &Path), ignored: &'static [libc::c_int]) -> Self {
            let tmp = TempDir::new().expect("tempdir");
            let mut cmd = Command::new(std::env::current_exe().expect("test binary"));
            cmd.args([HELPER_TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(env.0, env.1)
                .env("TMPDIR", tmp.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // SAFETY: only the async-signal-safe `signal` between fork and exec.
            unsafe {
                cmd.pre_exec(move || {
                    for sig in signals::FORWARDED {
                        libc::signal(sig, libc::SIG_DFL);
                    }
                    for &sig in ignored {
                        libc::signal(sig, libc::SIG_IGN);
                    }
                    Ok(())
                });
            }
            Self {
                child: cmd.spawn().expect("helper"),
                sleep: None,
                _tmp: tmp,
            }
        }

        /// Waits (up to [`AMPLE`]) for the helper's `sleep` to be running.
        fn wait_for_sleep(&mut self, pid_file: &Path) -> i32 {
            let ready = wait_until(Instant::now() + AMPLE, || Ok(pid_file.exists()));
            assert!(ready.expect("ok"), "the helper's sleep never started");
            let pid = read_pid(pid_file);
            self.sleep = Some(pid);
            pid
        }

        /// Sends `sig` to the helper process only (not to any group).
        fn signal(&self, sig: libc::c_int) {
            // SAFETY: plain `kill` of our own child process.
            assert_eq!(
                unsafe { libc::kill(self.child.id() as libc::pid_t, sig) },
                0
            );
        }

        /// Sends `sig` to thread `tid` of the helper only (`tgkill`), so its
        /// handler runs on that thread.
        ///
        /// # Returns
        ///
        /// `false` if the thread is gone (`ESRCH`: an earlier signal already
        /// ended the helper); any other failure panics.
        fn signal_thread(&self, tid: libc::pid_t, sig: libc::c_int) -> bool {
            let pid = self.child.id() as libc::pid_t;
            // SAFETY: plain `tgkill` of a thread of our own child process.
            if unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, sig) } == 0 {
                return true;
            }
            let err = io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(libc::ESRCH), "tgkill {tid}: {err}");
            false
        }

        /// Waits up to [`AMPLE`] for the helper to exit (killing it on expiry).
        fn exit_status(&mut self) -> ExitStatus {
            let deadline = Instant::now() + AMPLE;
            let exited = wait_until(deadline, || self.child.try_wait().map(|s| s.is_some()));
            if !exited.expect("try_wait") {
                let _ = self.child.kill();
            }
            self.child.wait().expect("wait")
        }
    }

    impl Drop for Helper {
        /// Kills the helper and the group of a surviving `sleep`.
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
            let Some(sleep) = self.sleep.filter(|&pid| !process_dead(pid)) else {
                return;
            };
            // SAFETY: plain queries/signals; the group is the run's own one
            // (it leads a new group), never this test process's.
            unsafe {
                let pgid = libc::getpgid(sleep);
                if pgid > 0 && pgid != libc::getpgrp() {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
        }
    }

    #[test]
    fn fatal_signal_kills_the_whole_group_then_e2sp_dies_of_it() {
        for sig in signals::FORWARDED {
            let dir = TempDir::new().expect("tempdir");
            let pid_file = dir.path().join("sleep.pid");
            let mut helper = Helper::start((HELPER_PIDFILE_ENV, &pid_file), &[]);
            let sleep = helper.wait_for_sleep(&pid_file);
            helper.signal(sig);
            assert_eq!(helper.exit_status().signal(), Some(sig), "signal {sig}");
            assert!(dies_soon(sleep), "foreground sleep survived signal {sig}");
        }
    }

    #[test]
    fn signal_during_spawn_windows_with_allocating_threads_kills_e2sp() {
        // A handler that waited for the window on an allocating thread
        // holding a malloc arena lock would deadlock the spawn's `fork`.
        for round in 0..SPAWN_LOOP_ROUNDS {
            let dir = TempDir::new().expect("tempdir");
            let ready = dir.path().join("ready");
            let mut helper = Helper::start((HELPER_SPAWN_LOOP_ENV, &ready), &[]);
            let started = wait_until(Instant::now() + AMPLE, || Ok(ready.exists()));
            assert!(started.expect("ok"), "round {round}: helper never ran");
            let tids = fs::read_to_string(&ready).expect("tids");
            let tids: Vec<libc::pid_t> = tids.split(' ').map(|t| t.parse().expect("tid")).collect();
            // Vary the moment within the spawn loop's cycle; aim at every
            // allocating thread, so one is likely inside malloc.
            thread::sleep(Duration::from_millis(round % 7 * 3));
            let sent: Vec<bool> = tids
                .iter()
                .map(|&tid| helper.signal_thread(tid, libc::SIGTERM))
                .collect();
            assert!(sent[0], "round {round}: helper gone before any signal");
            let status = helper.exit_status();
            assert_eq!(status.signal(), Some(libc::SIGTERM), "round {round}");
        }
    }

    /// Helper processes [`signal_during_spawn_windows_with_allocating_threads_kills_e2sp`]
    /// signals.
    const SPAWN_LOOP_ROUNDS: u64 = 20;

    #[test]
    fn handed_over_signal_kills_the_tracked_group_then_e2sp_dies_of_it() {
        let dir = TempDir::new().expect("tempdir");
        let mut helper = Helper::start((HELPER_HAND_OVER_ENV, dir.path()), &[]);
        let sleep = helper.wait_for_sleep(&hand_over_sleep_file(dir.path()));
        let tid_file = dir.path().join("tid");
        let ready = wait_until(Instant::now() + AMPLE, || Ok(tid_file.exists()));
        assert!(ready.expect("ok"), "the helper never wrote its tid");
        let tid = fs::read_to_string(&tid_file)
            .expect("tid")
            .parse()
            .expect("tid");
        assert!(
            helper.signal_thread(tid, libc::SIGTERM),
            "helper gone early"
        );
        assert_eq!(helper.exit_status().signal(), Some(libc::SIGTERM));
        assert!(dies_soon(sleep), "the tracked group survived the hand-over");
    }

    #[test]
    fn children_and_exit_work_with_an_abandoned_mysql_connect() {
        let mut helper = Helper::start((HELPER_ABANDONED_EXIT_ENV, Path::new("1")), &[]);
        assert_eq!(helper.exit_status().code(), Some(ABANDONED_EXIT_CODE));
    }

    #[test]
    fn fatal_signal_with_an_abandoned_mysql_connect_kills_the_group_and_e2sp() {
        for sig in signals::FORWARDED {
            // To the process (Ctrl-C), and forced onto the blocked thread.
            for on_blocked_thread in [false, true] {
                let dir = TempDir::new().expect("tempdir");
                let mut helper = Helper::start((HELPER_ABANDONED_RUN_ENV, dir.path()), &[]);
                let sleep = helper.wait_for_sleep(&dir.path().join("sleep.pid"));
                if on_blocked_thread {
                    let tid = read_pid(&dir.path().join("tid"));
                    assert!(helper.signal_thread(tid, sig), "blocked thread is gone");
                } else {
                    helper.signal(sig);
                }
                let case = format!("signal {sig}, on the blocked thread: {on_blocked_thread}");
                assert_eq!(helper.exit_status().signal(), Some(sig), "{case}");
                assert!(dies_soon(sleep), "sleep survived: {case}");
            }
        }
    }

    #[test]
    fn ignored_signal_stays_ignored() {
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("sleep.pid");
        let mut helper = Helper::start((HELPER_PIDFILE_ENV, &pid_file), &[libc::SIGHUP]);
        let sleep = helper.wait_for_sleep(&pid_file);
        helper.signal(libc::SIGHUP);
        thread::sleep(Duration::from_millis(300));
        assert!(
            helper.child.try_wait().expect("try_wait").is_none(),
            "SIGHUP acted on"
        );
        assert!(!process_dead(sleep), "group killed on an ignored SIGHUP");
        helper.signal(libc::SIGTERM);
        assert_eq!(helper.exit_status().signal(), Some(libc::SIGTERM));
        assert!(dies_soon(sleep), "foreground sleep survived SIGTERM");
    }

    #[test]
    fn dispositions_are_restored_after_a_run() {
        const NONE: &[libc::c_int] = &[];
        const HUP: &[libc::c_int] = &[libc::SIGHUP];
        for ignored in [NONE, HUP] {
            let mut helper = Helper::start((HELPER_RESTORE_ENV, Path::new("1")), ignored);
            assert!(helper.exit_status().success(), "ignored {ignored:?}");
        }
    }

    #[test]
    fn reset_sigchld_undoes_an_inherited_ignore() {
        const CHLD: &[libc::c_int] = &[libc::SIGCHLD];
        let mut helper = Helper::start((HELPER_SIGCHLD_ENV, Path::new("1")), CHLD);
        assert!(helper.exit_status().success());
    }

    /// The calling thread's blocked-signal mask.
    fn thread_mask() -> libc::sigset_t {
        // SAFETY: all-zero `sigset_t` is valid; a null `set` only queries.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask) },
            0
        );
        mask
    }

    /// Whether `sig` is in `mask`.
    fn in_mask(mask: &libc::sigset_t, sig: libc::c_int) -> bool {
        // SAFETY: reads a valid `sigset_t`.
        unsafe { libc::sigismember(mask, sig) == 1 }
    }

    /// Blocked signals of the child of a run (`SigBlk` of
    /// `/proc/self/status`, as a bit mask: bit `N - 1` is signal `N`).
    fn child_blocked() -> u64 {
        // `grep` itself, no shell: a shell may reset its mask at start.
        let mut grep = Command::new("grep");
        grep.args(["^SigBlk:", "/proc/self/status"]);
        let out = run("l", grep, Input::Null, AMPLE).expect("ran");
        let text = String::from_utf8_lossy(&out.stdout);
        let hex = text.trim().trim_start_matches("SigBlk:").trim();
        u64::from_str_radix(hex, 16).expect("hex mask")
    }

    #[test]
    fn spawn_window_keeps_the_childs_mask_and_restores_the_threads() {
        // In fresh threads, so this test's own mask is never touched.
        thread::spawn(|| {
            let before = thread_mask();
            let blocked = child_blocked();
            for sig in signals::FORWARDED {
                assert_eq!(blocked & (1 << (sig - 1)), 0, "child has {sig} blocked");
            }
            let after = thread_mask();
            for sig in signals::FORWARDED {
                assert_eq!(in_mask(&after, sig), in_mask(&before, sig), "{sig}");
            }
        })
        .join()
        .expect("unblocked thread");
        thread::spawn(|| {
            // A signal the caller blocked stays blocked, in both.
            // SAFETY: valid sets, exclusively borrowed.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGHUP);
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            }
            let blocked = child_blocked();
            assert_ne!(blocked & (1 << (libc::SIGHUP - 1)), 0);
            assert_eq!(blocked & (1 << (libc::SIGINT - 1)), 0);
            let after = thread_mask();
            assert!(in_mask(&after, libc::SIGHUP));
            assert!(!in_mask(&after, libc::SIGINT));
        })
        .join()
        .expect("thread with SIGHUP blocked");
    }

    // --- internals -------------------------------------------------------------

    #[test]
    fn abort_child_kills_and_reaps() {
        let mut child = spawn(sh("sleep 30"), Stdio::piped()).expect("spawn");
        let started = Instant::now();
        let err = abort_child(&mut child, "l", &io::Error::other("boom"));
        assert_eq!(err, ProcError::Spawn("cannot feed stdin of l: boom".into()));
        assert!(started.elapsed().as_secs() < 10);
        // Already reaped: the status is cached and reports the kill signal.
        let status = child.try_wait().expect("try_wait").expect("exited");
        assert_eq!(exit_code(status), -1);
    }

    #[test]
    fn abort_child_kills_the_whole_group() {
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let mut child = spawn(background_sleep(&pid_file, "wait"), Stdio::piped()).expect("spawn");
        assert!(wait_until(Instant::now() + AMPLE, || Ok(pid_file.exists())).expect("ok"));
        abort_child(&mut child, "l", &io::Error::other("boom"));
        assert!(dies_soon(read_pid(&pid_file)), "background sleep survived");
    }

    #[test]
    fn start_stdin_writer_without_data_is_none() {
        let mut child = spawn(sh("exit 0"), Stdio::null()).expect("spawn");
        assert!(matches!(
            start_stdin_writer(&mut child, "l", None),
            Ok(None)
        ));
        child.wait().expect("wait");
    }

    #[test]
    fn finish_distrusts_success_on_unwritten_stdin_only() {
        let failed_writer = || Some(thread::spawn(|| Err(io::Error::other("disk on fire"))));
        let mut ok = spawn(sh("exit 0"), Stdio::null()).expect("spawn");
        let pipes = start_output_readers(&mut ok, "l", failed_writer()).expect("readers");
        assert_eq!(
            finish(&mut ok, pipes, "l"),
            Err(ProcError::Spawn("writing stdin of l: disk on fire".into()))
        );
        let mut failed = spawn(sh("exit 4"), Stdio::null()).expect("spawn");
        let pipes = start_output_readers(&mut failed, "l", failed_writer()).expect("readers");
        let out = finish(&mut failed, pipes, "l").expect("the exit wins");
        assert_eq!(exit_code(out.status), 4);
    }

    #[test]
    fn wait_until_done_at_once_does_not_sleep() {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(60);
        assert!(wait_until(deadline, || Ok(true)).expect("ok"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn wait_until_expired_deadline_checks_once() {
        let mut calls = 0;
        let expired = wait_until(Instant::now(), || {
            calls += 1;
            Ok(false)
        });
        assert!(!expired.expect("ok"));
        assert_eq!(calls, 1);
    }

    #[test]
    fn wait_until_polls_until_true_or_deadline() {
        let mut calls = 0;
        let deadline = Instant::now() + Duration::from_secs(60);
        let done = wait_until(deadline, || {
            calls += 1;
            Ok(calls == 3)
        });
        assert!(done.expect("ok"));
        assert_eq!(calls, 3);

        let started = Instant::now();
        let never = wait_until(started + Duration::from_millis(50), || Ok(false));
        assert!(!never.expect("ok"));
        assert!(started.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn wait_until_propagates_errors() {
        let deadline = Instant::now() + Duration::from_secs(60);
        let err = wait_until(deadline, || Err(io::Error::other("boom"))).unwrap_err();
        assert_eq!(err.to_string(), "boom");
    }

    #[test]
    fn group_kill_skipped_only_when_child_is_already_reaped() {
        assert!(!may_kill_group(&io::Error::from_raw_os_error(libc::ECHILD)));
        assert!(may_kill_group(&io::Error::from_raw_os_error(libc::EINTR)));
        assert!(may_kill_group(&io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(may_kill_group(&io::Error::other("x")));
    }

    #[test]
    fn has_exited_reports_running_then_exited_without_reaping() {
        let mut child = spawn(sh("sleep 0.3"), Stdio::null()).expect("spawn");
        assert!(!has_exited(&child).expect("running"));
        let deadline = Instant::now() + AMPLE;
        assert!(wait_until(deadline, || has_exited(&child)).expect("ok"));
        // Not reaped: asking again still works and the status is intact.
        assert!(has_exited(&child).expect("still a zombie"));
        assert!(child.wait().expect("reap").success());
        let gone = has_exited(&child).unwrap_err();
        assert!(!may_kill_group(&gone), "{gone:?}");
    }

    #[test]
    fn exited_leader_stays_unreaped_until_the_group_is_killed() {
        // The shell exits at once, but a holder that left the group
        // (`setsid`) keeps the pipes open, so the run never completes.
        let dir = TempDir::new().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let f = pid_file.display();
        let script = sh(&format!(
            "setsid sleep 30 & echo $! > '{f}.tmp'; mv '{f}.tmp' '{f}'; exit 0"
        ));
        let mut child = spawn(script, Stdio::null()).expect("spawn");
        let leader = child_pid(&child).expect("pid").as_raw();
        let pipes = start_output_readers(&mut child, "l", None).expect("readers");
        let done = wait_until(Instant::now() + TINY, || run_complete(&child, &pipes));
        assert!(!done.expect("ok"), "pipes are still held");
        // Exited but not reaped: a zombie keeps the pid and group id reserved.
        assert!(has_exited(&child).expect("waitid"));
        let stat = fs::read_to_string(format!("/proc/{leader}/stat")).expect("still listed");
        assert!(
            stat.rsplit_once(") ")
                .is_some_and(|(_, r)| r.starts_with('Z')),
            "{stat}"
        );
        let holder = read_pid(&pid_file);
        assert!(!process_dead(holder));
        // Release the pipes first (the holder is outside the group), then stop.
        let _ = nix::sys::signal::kill(Pid::from_raw(holder), Signal::SIGKILL);
        assert!(stop_group(&mut child, pipes).is_some(), "pipes drained");
        assert!(
            !Path::new(&format!("/proc/{leader}")).exists(),
            "leader reaped"
        );
    }

    // --- pure helpers ------------------------------------------------------------

    #[test]
    fn fmt_limit_whole_seconds_or_millis() {
        assert_eq!(fmt_limit(Duration::from_secs(900)), "900 s");
        assert_eq!(fmt_limit(Duration::ZERO), "0 s");
        assert_eq!(fmt_limit(Duration::from_millis(300)), "300 ms");
        assert_eq!(fmt_limit(Duration::from_millis(1500)), "1500 ms");
    }

    #[test]
    fn timed_out_message_with_and_without_output() {
        let after = Duration::from_secs(900);
        assert_eq!(
            timed_out_message("acme.sh --issue", after, " \n"),
            "acme.sh --issue timed out after 900 s and was killed"
        );
        assert_eq!(
            timed_out_message("acme.sh --issue", after, "Pending\n"),
            "acme.sh --issue timed out after 900 s and was killed: Pending"
        );
    }

    #[test]
    fn display_of_each_error() {
        assert_eq!(
            ProcError::NotFound("tar".into()).to_string(),
            "cannot start tar: not found"
        );
        assert_eq!(ProcError::Spawn("boom".into()).to_string(), "boom");
        let timed_out = |stdout: &str, stderr: &str| ProcError::TimedOut {
            label: "l".into(),
            after: Duration::from_secs(5),
            stdout: stdout.into(),
            stderr: stderr.into(),
        };
        assert_eq!(
            timed_out("", "").to_string(),
            "l timed out after 5 s and was killed"
        );
        assert_eq!(
            timed_out("out\n", "").to_string(),
            "l timed out after 5 s and was killed: out"
        );
        assert_eq!(
            timed_out("", "err\n").to_string(),
            "l timed out after 5 s and was killed: err"
        );
        assert_eq!(
            timed_out("out\n", "err\n").to_string(),
            "l timed out after 5 s and was killed:\n    | out\n    | err"
        );
    }

    #[test]
    fn without_output_drops_only_captured_output() {
        let timed_out = ProcError::TimedOut {
            label: "l".into(),
            after: Duration::from_secs(1),
            stdout: SECRET.into(),
            stderr: SECRET.into(),
        };
        let quiet = timed_out.without_output();
        assert_eq!(quiet.to_string(), "l timed out after 1 s and was killed");
        assert!(!format!("{quiet:?}").contains(SECRET));
        let spawn = ProcError::Spawn("boom".into());
        assert_eq!(spawn.clone().without_output(), spawn);
    }

    #[test]
    fn io_error_conversion_keeps_the_kind() {
        let kind = |e: ProcError| io::Error::from(e).kind();
        assert_eq!(
            kind(ProcError::NotFound("x".into())),
            io::ErrorKind::NotFound
        );
        assert_eq!(kind(ProcError::Spawn("x".into())), io::ErrorKind::Other);
        let timed_out = ProcError::TimedOut {
            label: "l".into(),
            after: Duration::from_secs(1),
            stdout: String::new(),
            stderr: String::new(),
        };
        let err = io::Error::from(timed_out);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "l timed out after 1 s and was killed");
    }

    #[test]
    fn input_debug_hides_data() {
        let shown = format!("{:?}", Input::Data(SECRET.into()));
        assert_eq!(shown, "Data(\"***\")");
        assert_eq!(format!("{:?}", Input::Null), "Null");
    }

    #[test]
    fn split_input_maps_each_variant() {
        assert_eq!(split_input(Input::Null).1, None);
        assert_eq!(split_input(Input::Data("d".into())).1, Some("d".into()));
        let file = File::open("/dev/null").expect("open");
        assert_eq!(split_input(Input::File(file)).1, None);
    }
}
