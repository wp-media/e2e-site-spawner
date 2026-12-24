//! A reload of Nginx that is proven: afterwards it runs the configuration that was
//! on the disk when [`crate::nginx::reload_proof::reload_nginx_proven`] was called.
//!
//! `nginx -s reload` only sends a signal and exits 0. If the master cannot use the
//! configuration (a port in use, which `nginx -t` does not see), it says so in its
//! error log and goes on with the old one. What it does otherwise is visible in
//! `/proc`: it starts new workers and tells all old ones to stop. So a reload
//! counts once there is a worker that was not there before, and none that was goes on
//! serving. Each half alone is no proof: a worker that crashes is replaced, too, by one
//! with the old configuration. (Not told apart: every worker crashed right after a
//! reload that failed. On a host with one worker that takes one crash.)
//!
//! - **A reload that somebody else asked for** may have read the configuration before
//!   the caller changed it. So the master must be idle before the workers are noted.
//! - **Workers that exit slowly** (open connections) do not matter: once told to stop
//!   they rename themselves and accept nothing more.
//! - **Nginx restarted meanwhile, no or an old pid file**: an error, never a proof.
//! - systemd is not needed.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::constants::{NGINX_PID_PATH, NGINX_RELOAD_TIMEOUT};
use crate::nginx::{ReloadError, reload_nginx_quietly};

/// Pause between two looks at the processes.
const POLL: Duration = Duration::from_millis(10);

/// What the command line of the master begins with.
const MASTER_TITLE: &str = "nginx: master process";

/// The whole command line of a worker that takes connections. Told to stop, it
/// becomes `nginx: worker process is shutting down`.
const SERVING_TITLE: &str = "nginx: worker process";

/// Reloads Nginx and waits until it is proven that it has loaded the configuration
/// on the disk. Prints nothing but nginx's output if `nginx -s reload` fails.
///
/// Call it after the change of the configuration. Afterwards no old worker answers
/// new connections, so nobody has to wait for that any more.
///
/// # Errors
///
/// See [`ReloadError`]; [`ReloadError::NotLoaded`] if Nginx got the signal, but is not
/// seen to have loaded the configuration within [`NGINX_RELOAD_TIMEOUT`]. It takes at
/// most twice that, plus `nginx -s reload`.
pub fn reload_nginx_proven() -> Result<(), ReloadError> {
    let processes = Processes {
        proc: Path::new("/proc").to_path_buf(),
        pid_file: Path::new(NGINX_PID_PATH).to_path_buf(),
    };
    prove(&processes, reload_nginx_quietly, NGINX_RELOAD_TIMEOUT)
}

/// [`reload_nginx_proven`] on any processes.
///
/// # Arguments
///
/// * `processes` - Where to look.
/// * `reload` - Asks for the reload.
/// * `limit` - For the wait before and the wait after that, each.
///
/// # Errors
///
/// See [`reload_nginx_proven`].
fn prove(
    processes: &Processes,
    reload: impl FnOnce() -> Result<(), ReloadError>,
    limit: Duration,
) -> Result<(), ReloadError> {
    let master = processes.master().map_err(ReloadError::Failed)?;
    let look = || processes.look(master);
    let busy = "it is still busy with an earlier reload";
    let before = wait_for(limit, || {
        let now = look()?;
        Ok(now.is_idle.then_some(now.workers))
    });
    let before = before.and_then(|before| before.ok_or_else(|| busy.to_string()));
    let before = before.map_err(|why| {
        ReloadError::Failed(format!("Nginx cannot be reloaded for certain: {why}"))
    })?;
    reload()?;
    let loaded = wait_for(limit, || Ok(verdict(&before, &look()?)));
    match loaded {
        Ok(Some(true)) => Ok(()),
        Ok(Some(false)) => Err(not_loaded("it goes on with an older one")),
        Ok(None) => Err(not_loaded("its old worker processes were not replaced")),
        Err(why) => Err(not_loaded(&why)),
    }
}

/// The error of a reload that was asked for, but is not proven.
fn not_loaded(why: &str) -> ReloadError {
    ReloadError::NotLoaded(format!(
        "Nginx is not seen to have loaded its configuration: {why} (see its error log)"
    ))
}

/// Calls `ask` until it has an answer.
///
/// # Returns
///
/// `None` if there is none within `limit`.
///
/// # Errors
///
/// The first one of `ask`.
fn wait_for<T>(
    limit: Duration,
    mut ask: impl FnMut() -> Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    let started = Instant::now();
    loop {
        let answer = ask()?;
        if answer.is_some() || started.elapsed() >= limit {
            return Ok(answer);
        }
        thread::sleep(POLL);
    }
}

/// A process: its pid may be used again, but not with the same start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Process {
    /// Its pid.
    pid: u32,
    /// When it started, in clock ticks since the host did.
    started: u64,
}

/// What the master and its workers are doing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Now {
    /// The master waits for signals, and there is none for a reload.
    is_idle: bool,
    /// The workers that take connections.
    workers: HashSet<Process>,
}

/// Whether Nginx has loaded the configuration it was told to load (pure).
///
/// # Arguments
///
/// * `before` - The workers that took connections before the signal, which found the
///   master idle.
/// * `now` - Afterwards.
///
/// # Returns
///
/// `Some(false)` if it never will: the signal wakes the master before it is sent, so
/// a master that is idle again has dealt with it. `None` if that is not known yet.
fn verdict(before: &HashSet<Process>, now: &Now) -> Option<bool> {
    let has_new = now.workers.difference(before).next().is_some();
    let has_old = now.workers.intersection(before).next().is_some();
    match (has_new, has_old) {
        (true, false) => Some(true),
        (false, _) if now.is_idle => Some(false),
        _ => None,
    }
}

/// Where the processes are looked up. The tests have their own files.
struct Processes {
    /// `/proc`.
    proc: PathBuf,
    /// [`NGINX_PID_PATH`].
    pid_file: PathBuf,
}

impl Processes {
    /// The master of the running Nginx.
    ///
    /// # Errors
    ///
    /// The pid file cannot be read, or names no master of Nginx: it does not run, or
    /// did not end properly.
    fn master(&self) -> Result<Process, String> {
        let file = self.pid_file.display();
        let pid = fs::read_to_string(&self.pid_file).map_err(|e| {
            format!(
                "Nginx does not seem to run, or has lost its pid file: '{file}' cannot be read: {e}"
            )
        })?;
        let master = pid.trim().parse().ok().and_then(|pid| {
            let (_, started) = self.parent_and_start(pid)?;
            let is_master = self.command_line(pid).starts_with(MASTER_TITLE);
            is_master.then_some(Process { pid, started })
        });
        master.ok_or_else(|| {
            format!("Nginx does not seem to run, or has lost its pid file: '{file}' does not name its master process")
        })
    }

    /// What `master` and its workers are doing.
    ///
    /// # Errors
    ///
    /// It has ended.
    fn look(&self, master: Process) -> Result<Now, String> {
        let gone = || "it was stopped or restarted meanwhile".to_string();
        // Before the workers: they are complete once it is idle.
        let status = self.read(master.pid, "status").ok_or_else(gone)?;
        let workers = self.serving_workers(master.pid)?;
        let (_, started) = self.parent_and_start(master.pid).ok_or_else(gone)?;
        if started != master.started {
            return Err(gone());
        }
        Ok(Now {
            is_idle: is_idle(&status),
            workers,
        })
    }

    /// The children of `master` that take connections.
    ///
    /// # Errors
    ///
    /// The list of processes cannot be read.
    fn serving_workers(&self, master: u32) -> Result<HashSet<Process>, String> {
        let entries = fs::read_dir(&self.proc)
            .map_err(|e| format!("'{}' cannot be read: {e}", self.proc.display()))?;
        let pids = entries.filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok());
        // One that ends meanwhile takes no more connections.
        let worker = |pid| {
            let (parent, started) = self.parent_and_start(pid)?;
            let serves = parent == master && self.command_line(pid) == SERVING_TITLE;
            serves.then_some(Process { pid, started })
        };
        Ok(pids.filter_map(worker).collect())
    }

    /// Parent and start time of a process; `None` if it has ended.
    fn parent_and_start(&self, pid: u32) -> Option<(u32, u64)> {
        parse_stat(&self.read(pid, "stat")?)
    }

    /// The command line of a process, empty if it has ended.
    fn command_line(&self, pid: u32) -> String {
        let line = self.read(pid, "cmdline").unwrap_or_default();
        // Nginx overwrites it, and does not shorten it.
        line.trim_end_matches(['\0', ' ']).to_string()
    }

    /// The file `name` of a process; `None` if it has ended.
    fn read(&self, pid: u32, name: &str) -> Option<String> {
        let path = self.proc.join(pid.to_string()).join(name);
        let content = fs::read(path).ok()?;
        Some(String::from_utf8_lossy(&content).into_owned())
    }
}

/// Parent and start time in `/proc/<pid>/stat` (pure). The name of the program, in
/// parentheses, can hold anything.
fn parse_stat(stat: &str) -> Option<(u32, u64)> {
    let (_, fields) = stat.rsplit_once(')')?;
    // After the name (field 2): state (3), parent (4), …, start time (22).
    let mut fields = fields.split_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let started = fields.nth(17)?.parse().ok()?;
    Some((parent, started))
}

/// Whether the master with this `/proc/<pid>/status` waits for signals and has none
/// for a reload, SIGHUP (pure). It blocks that all the time but in the wait. `false`
/// if a field is missing.
fn is_idle(status: &str) -> bool {
    const SIGHUP: u64 = 1; // Signal 1 is the lowest bit.
    let field = |name: &str| {
        let value = status.lines().find_map(|line| line.strip_prefix(name));
        value.map(str::trim)
    };
    let lacks_sighup = |name| {
        let mask = field(name).and_then(|mask| u64::from_str_radix(mask, 16).ok());
        mask.is_some_and(|mask| mask & SIGHUP == 0)
    };
    field("State:").is_some_and(|state| state.starts_with('S'))
        && ["SigBlk:", "SigPnd:", "ShdPnd:"]
            .into_iter()
            .all(lacks_sighup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// The master in the tests, and its start time.
    const MASTER: Process = Process {
        pid: 60,
        started: 100,
    };

    /// Status of a master that waits, and of one that is busy with a reload.
    const IDLE: &str = "State:\tS (sleeping)\nSigPnd:\t0000000000000000\n\
                        ShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\n";
    const BUSY: &str = "State:\tS (sleeping)\nSigPnd:\t0000000000000000\n\
                        ShdPnd:\t0000000000000000\nSigBlk:\t0000000018016a07\n";

    const STOPPING: &str = "nginx: worker process is shutting down";

    /// A `/proc` of its own.
    struct Fake(TempDir);

    impl Fake {
        /// A master that waits, with these serving workers (all started at 200).
        fn new(workers: &[u32]) -> Self {
            let fake = Self(TempDir::new().unwrap());
            fs::write(fake.0.path().join("pid"), "60\n").unwrap();
            fake.process(MASTER, 1, "nginx: master process /usr/sbin/nginx");
            fake.status(IDLE);
            workers.iter().for_each(|pid| fake.worker(*pid, 200));
            fake
        }

        fn processes(&self) -> Processes {
            Processes {
                proc: self.0.path().to_path_buf(),
                pid_file: self.0.path().join("pid"),
            }
        }

        /// Writes a process as the kernel shows it.
        fn process(&self, process: Process, parent: u32, title: &str) {
            let dir = self.0.path().join(process.pid.to_string());
            fs::create_dir_all(&dir).unwrap();
            let zeros = "0 ".repeat(17);
            let (pid, started) = (process.pid, process.started);
            let stat = format!("{pid} (a) b ()) S {parent} {zeros}{started} 1 2 3\n");
            fs::write(dir.join("stat"), stat).unwrap();
            fs::write(dir.join("cmdline"), format!("{title}\0\0")).unwrap();
        }

        fn worker(&self, pid: u32, started: u64) {
            self.process(Process { pid, started }, MASTER.pid, SERVING_TITLE);
        }

        fn stop(&self, pid: u32) {
            let worker = Process { pid, started: 200 };
            self.process(worker, MASTER.pid, STOPPING);
        }

        fn end(&self, pid: u32) {
            fs::remove_dir_all(self.0.path().join(pid.to_string())).unwrap();
        }

        /// Sets what the master does.
        fn status(&self, status: &str) {
            let path = self.0.path().join(MASTER.pid.to_string()).join("status");
            fs::write(path, status).unwrap();
        }

        /// The result if `reload` is what Nginx does.
        fn prove(&self, reload: impl FnOnce(&Self)) -> Result<(), ReloadError> {
            let run = || {
                reload(self);
                Ok(())
            };
            prove(&self.processes(), run, Duration::from_millis(60))
        }
    }

    /// The text of an error that must be of that kind.
    fn not_loaded_text(result: Result<(), ReloadError>) -> String {
        match result {
            Err(ReloadError::NotLoaded(text)) => text,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn new_workers_and_no_old_ones_prove_the_reload() {
        // Old ones that still have connections do not matter.
        let fake = Fake::new(&[61, 62]);
        let proven = fake.prove(|nginx| {
            nginx.stop(61);
            nginx.end(62);
            nginx.worker(71, 300);
        });
        assert_eq!(proven, Ok(()));
        // The pid of an old one, used again.
        let fake = Fake::new(&[61]);
        assert_eq!(fake.prove(|nginx| nginx.worker(61, 300)), Ok(()));
    }

    /// E.g. a port in use: the master is done, and nothing has changed. The answer
    /// does not take the whole limit.
    #[test]
    fn a_master_that_keeps_its_workers_has_not_loaded_it() {
        let fake = Fake::new(&[61]);
        let started = Instant::now();
        let refused = prove(&fake.processes(), || Ok(()), Duration::from_secs(60));
        assert!(started.elapsed() < Duration::from_secs(30));
        let text = not_loaded_text(refused);
        assert!(text.contains("older one (see its error log)"), "{text}");
    }

    /// A worker that crashed is replaced by one with the old configuration.
    #[test]
    fn a_replaced_worker_is_no_proof() {
        let fake = Fake::new(&[61, 62]);
        let text = not_loaded_text(fake.prove(|nginx| {
            nginx.end(61);
            nginx.worker(71, 300);
        }));
        assert!(text.contains("were not replaced"), "{text}");
    }

    #[test]
    fn a_reload_that_takes_too_long_is_no_proof() {
        let fake = Fake::new(&[61]);
        let text = not_loaded_text(fake.prove(|nginx| nginx.status(BUSY)));
        assert!(text.contains("were not replaced"), "{text}");
    }

    /// Else the workers of that reload, with an older configuration, would count.
    #[test]
    fn a_reload_of_somebody_else_must_be_over_first() {
        let fake = Fake::new(&[61]);
        fake.status(BUSY);
        let Err(ReloadError::Failed(text)) = fake.prove(|_| panic!("reloaded")) else {
            panic!("proven")
        };
        assert!(text.contains("an earlier reload"), "{text}");
    }

    #[test]
    fn a_restart_is_no_proof() {
        let fake = Fake::new(&[61]);
        let text = not_loaded_text(fake.prove(|nginx| nginx.end(MASTER.pid)));
        assert!(text.contains("restarted meanwhile"), "{text}");
        let fake = Fake::new(&[61]);
        let again = Process {
            started: 300,
            ..MASTER
        };
        let text = not_loaded_text(fake.prove(|nginx| {
            nginx.process(again, 1, MASTER_TITLE);
            nginx.end(61);
            nginx.worker(71, 300);
        }));
        assert!(text.contains("restarted meanwhile"), "{text}");
    }

    /// Nothing gets a signal that might be somebody else's process.
    #[test]
    fn without_a_master_nothing_is_reloaded() {
        let fake = Fake::new(&[]);
        let refused = || {
            let Err(ReloadError::Failed(text)) = fake.prove(|_| panic!("reloaded")) else {
                panic!("proven")
            };
            text
        };
        // An old pid file whose pid somebody else has now, or nobody.
        fake.process(MASTER, 1, "/usr/bin/vim nginx: master process");
        assert!(refused().contains("does not name its master"));
        fake.end(MASTER.pid);
        assert!(refused().contains("does not name its master"));
        fs::write(fake.0.path().join("pid"), "").unwrap();
        assert!(refused().contains("does not name its master"));
        fs::remove_file(fake.0.path().join("pid")).unwrap();
        assert!(refused().contains("cannot be read"));
    }

    #[test]
    fn a_reload_that_is_refused_is_told_as_it_is() {
        let fake = Fake::new(&[61]);
        let refused = || Err(ReloadError::Failed("why".into()));
        let result = prove(&fake.processes(), refused, Duration::ZERO);
        assert_eq!(result, Err(ReloadError::Failed("why".into())));
    }

    /// Of all children only workers that serve count, and nobody else's.
    #[test]
    fn only_workers_of_the_master_that_serve_are_counted() {
        let fake = Fake::new(&[61]);
        fake.stop(62);
        let other = |pid| Process { pid, started: 200 };
        fake.process(other(63), MASTER.pid, "nginx: cache manager process");
        fake.process(other(64), 1, SERVING_TITLE);
        let now = fake.processes().look(MASTER).unwrap();
        assert_eq!(now.workers, HashSet::from([other(61)]));
        assert!(now.is_idle);
    }

    #[test]
    fn the_master_is_idle_only_while_it_waits_without_a_signal() {
        assert!(is_idle(IDLE) && !is_idle(BUSY));
        for (from, to) in [
            ("S (sleeping)", "R (running)"),
            ("ShdPnd:\t0000000000000000", "ShdPnd:\t0000000000000001"),
            ("SigPnd:\t0000000000000000", "SigPnd:\t0000000000000001"),
            ("SigBlk:", "Other:"),
        ] {
            let status = IDLE.replace(from, to);
            assert_ne!(status, IDLE);
            assert!(!is_idle(&status), "{status}");
        }
        // Another signal says nothing about a reload.
        let child = IDLE.replace("ShdPnd:\t0000000000000000", "ShdPnd:\t0000000000010000");
        assert!(is_idle(&child));
    }

    #[test]
    fn stat_is_read_after_the_name_of_the_program() {
        let own = fs::read_to_string("/proc/self/stat").unwrap();
        let (parent, started) = parse_stat(&own).unwrap();
        assert_eq!(parent, std::os::unix::process::parent_id());
        assert!(started > 0);
        for broken in ["", "1 (x)", "1 (x) S 2 3"] {
            assert_eq!(parse_stat(broken), None, "{broken}");
        }
    }

    /// The real Nginx: a change on the disk is what it runs afterwards, also right
    /// after other reloads; a port in use is noticed, and the way back works.
    #[test]
    #[ignore]
    fn the_running_nginx_proves_its_reloads_as_root() {
        let _root = crate::test_support::root_test_lock();
        for _ in 0..10 {
            assert_eq!(reload_nginx_quietly(), Ok(()));
            assert_eq!(reload_nginx_proven(), Ok(()));
        }
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let config = "/etc/nginx/conf.d/reload-proof.e2sp.test.conf";
        fs::write(config, format!("server {{ listen 127.0.0.1:{port}; }}\n")).unwrap();
        let refused = reload_nginx_proven();
        fs::remove_file(config).unwrap();
        let text = not_loaded_text(refused);
        assert!(text.contains("older one"), "{text}");
        assert_eq!(reload_nginx_proven(), Ok(()));
    }
}
