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
//! - the child leads its own process group, so on expiry the whole group
//!   (e.g. `runuser` and the command it runs, or `acme.sh` and its `curl`)
//!   is killed with `SIGKILL` and reaped;
//! - if e2sp dies first (e.g. Ctrl-C, which no longer reaches the child's
//!   group), the direct child gets `SIGTERM` (parent-death signal).
//!
//! Known limits: a process that leaves the group (`setsid`, `setpgid`) is
//! not killed; if it keeps the output pipes open, the run still times out
//! and the pipe threads are detached after
//! [`crate::utils::bounded_process::KILL_GRACE`]. On e2sp's death only the
//! direct child is signalled: `runuser` forwards the `SIGTERM` to its
//! command (unless e2sp dies in the few milliseconds before `runuser` has
//! set up its handler); a shell script such as acme.sh (no `trap`) dies but
//! leaves its current child (e.g. `curl`) running until it ends on its own.
//! A detached stdin writer keeps its copy of the data (possibly a secret; not
//! zeroized, like the rest of the codebase) in memory until e2sp exits. A run
//! that exits but leaves a process holding the pipes until the deadline is
//! reported as [`crate::utils::bounded_process::ProcError::TimedOut`] (fails
//! closed on purpose).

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

/// How often a running command is checked for completion or expiry.
pub const WAIT_POLL: Duration = Duration::from_millis(10);

/// How long the pipe threads may take to drain after the command's process
/// group was killed; past it they are detached instead of joined, so a pipe
/// held open by a process outside the group cannot hang e2sp.
pub const KILL_GRACE: Duration = Duration::from_secs(2);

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
/// `output` is trimmed and omitted when blank.
pub fn timed_out_message(label: &str, after: Duration, output: &str) -> String {
    let head = format!(
        "{label} timed out after {} and was killed",
        fmt_limit(after)
    );
    match output.trim() {
        "" => head,
        tail => format!("{head}: {tail}"),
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
/// The child's status, stdout and stderr, whatever the exit status.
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
    let deadline = Instant::now()
        .checked_add(limit)
        .ok_or_else(|| ProcError::Spawn(format!("time limit of {label} out of range")))?;
    let (stdin, data) = split_input(input);
    let mut child = spawn(cmd, stdin)?;
    let writer = start_stdin_writer(&mut child, label, data)?;
    let pipes = start_output_readers(&mut child, label, writer)?;
    match wait_until(deadline, || run_complete(&child, &pipes)) {
        Ok(true) => finish(&mut child, pipes, label),
        Ok(false) => Err(stop_timed_out(&mut child, pipes, label, limit)),
        Err(e) => {
            // Already reaped: skip the kill and leave the pipe threads
            // detached (they end with the pipes).
            if may_kill_group(&e) {
                stop_group(&mut child, pipes);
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
fn configure(cmd: &mut Command, stdin: Stdio) {
    cmd.stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let parent = getpid();
    // SAFETY: the closure runs between fork and exec and only makes the
    // async-signal-safe `prctl` and `getppid` syscalls; it allocates nothing.
    unsafe {
        cmd.pre_exec(move || die_with_parent(parent));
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

/// Configures (see [`configure`]) and starts `cmd`.
///
/// # Errors
///
/// [`ProcError::NotFound`] if the program does not exist, else
/// [`ProcError::Spawn`].
pub fn spawn(mut cmd: Command, stdin: Stdio) -> Result<Child, ProcError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    configure(&mut cmd, stdin);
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
    let _ = child.wait();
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

/// Starts one thread per output pipe of `child`.
///
/// # Errors
///
/// [`ProcError::Spawn`] if a pipe is missing or a thread cannot start (the
/// child's group is killed and the child reaped first).
fn start_output_readers(
    child: &mut Child,
    label: &str,
    stdin: Option<StdinWriter>,
) -> Result<PipeThreads, ProcError> {
    let started = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => spawn_reader(out, "proc-stdout")
            .and_then(|stdout| Ok((stdout, spawn_reader(err, "proc-stderr")?))),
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
            let _ = child.wait();
            Err(ProcError::Spawn(format!(
                "cannot read output of {label}: {e}"
            )))
        }
    }
}

/// Reads `pipe` to EOF on a new thread named `name`.
///
/// # Errors
///
/// The OS error if the thread cannot be created.
fn spawn_reader(mut pipe: impl Read + Send + 'static, name: &str) -> io::Result<OutputReader> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let mut buf = Vec::new();
            pipe.read_to_end(&mut buf).map(|_| buf)
        })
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
    let _ = child.wait();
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
    let status = child
        .wait()
        .map_err(|e| ProcError::Spawn(format!("waiting for {label}: {e}")))?;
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
        // main thread, i.e. the process).
        let mut child = thread::spawn(|| spawn(sh("sleep 30"), Stdio::null()).expect("spawn"))
            .join()
            .expect("thread");
        let started = Instant::now();
        let status = child.wait().expect("wait");
        assert_eq!(status.signal(), Some(Signal::SIGTERM as i32));
        assert!(started.elapsed() < Duration::from_secs(10));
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
            "l timed out after 5 s and was killed: out\nerr"
        );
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
