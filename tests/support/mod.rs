//! Safety gates shared by the root-only `#[ignore]` tests of both test
//! crates: `tests/integration_tests.rs` (`mod support`) and the unit tests
//! (`src/main.rs` includes this file as `crate::test_support`). One copy, so
//! the gates behave the same everywhere. It must not use the e2sp crate.
//!
//! Root tests mutate shared system state (nginx `conf.d` + reloads, the
//! database server, acme.sh's home, the WordPress fixture), so within one test
//! binary they run one at a time ([`root_test_lock`]); `cargo test` runs the
//! binaries themselves one after another.

#![allow(dead_code, reason = "each including test crate uses a subset")]

use std::ffi::OsStr;
use std::fs::Permissions;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Env var the e2e image sets (`ENV E2SP_E2E=1`). Only the exact value `1`
/// means "inside the image" (see [`is_e2e_image_value`]).
pub const E2E_IMAGE_ENV: &str = "E2SP_E2E";

/// Marker the fake (`docker/common/fake-acme.sh`) prints in `acme.sh --version`.
pub const FAKE_ACME_MARKER: &str = "e2sp-fake-acme";

/// Serializes the root tests of one test binary (see [`root_test_lock`]).
static ROOT_LOCK: Mutex<()> = Mutex::new(());

/// Takes the binary-wide root-test lock; hold the guard for the whole test.
/// Bind it first (`let _root = root_test_lock();`) so it is dropped last,
/// after the test's cleanup guards. A test that panicked while holding it
/// only poisons it: the next test still gets it.
pub fn root_test_lock() -> MutexGuard<'static, ()> {
    lock_ignoring_poison(&ROOT_LOCK)
}

/// Locks `mutex`, recovering the guard if a previous holder panicked (the
/// `()` it guards has no state to corrupt).
pub fn lock_ignoring_poison(mutex: &Mutex<()>) -> MutexGuard<'_, ()> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Creates `path` with `content` and `mode`, safe to execute at once. Use it
/// for every program a test writes and then runs, directly or through e2sp.
///
/// A short-lived child writes the file, so this process never has it open for
/// writing. If it had, a child forked meanwhile by another thread would hold a
/// copy of that descriptor until its own `exec`, and running the program in
/// that window fails with `ETXTBSY` ("Text file busy"), scripts included.
///
/// # Panics
/// When the file cannot be written.
pub fn write_executable(path: &Path, content: &[u8], mode: u32) {
    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", r#"cat > "$1""#, "sh"])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("start sh");
    let mut stdin = writer.stdin.take().expect("piped stdin");
    let sent = stdin.write_all(content);
    drop(stdin); // End of input: `cat` ends.
    let status = writer.wait().expect("wait for sh");
    assert!(status.success(), "write {}: {status}", path.display());
    sent.expect("send the content");
    std::fs::set_permissions(path, Permissions::from_mode(mode)).expect("chmod");
}

/// Where the running nginx writes the pid of its master (Debian, Ubuntu).
const NGINX_PID_FILE: &str = "/run/nginx.pid";

/// How long nginx may take for its reloads, also on a busy host.
const RELOADS_LIMIT: Duration = Duration::from_secs(30);

/// Waits until nginx has carried out every reload it was asked for. Call it
/// before a change on the disk that nginx must not notice.
///
/// `nginx -s reload` only sends a signal. The master pauses 100 ms in every
/// reload, keeps the next signal waiting meanwhile, and then loads what is on
/// the disk *by then*. The last reload of a `spawn` can therefore load what a
/// later command has changed, even if nginx serves the new site already: an
/// earlier reload of the same `spawn` can have done that.
///
/// # Panics
/// If nginx does not run, or is not done within [`RELOADS_LIMIT`].
pub fn wait_for_pending_reloads() {
    let pid = std::fs::read_to_string(NGINX_PID_FILE).expect(NGINX_PID_FILE);
    let path = format!("/proc/{}/status", pid.trim());
    let started = Instant::now();
    loop {
        let status = std::fs::read_to_string(&path).expect(&path);
        if no_reload_pending(&status) {
            return;
        }
        assert!(started.elapsed() < RELOADS_LIMIT, "still busy:\n{status}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Runs `reload`, which may change configs and must reload nginx, and waits until
/// nothing but the config on the disk by then can answer a new connection.
///
/// One answer by the new config does not prove that: the master starts the new
/// workers, pauses 100 ms, and only then tells the old ones to stop, so both
/// accept connections meanwhile. Nor does [`wait_for_pending_reloads`]: an old
/// worker that has not read that message yet still accepts (measured: after 11
/// of 60 reloads). So this waits for each old worker, too.
///
/// # Panics
/// If nginx does not run, or is not done within [`RELOADS_LIMIT`].
pub fn reload_completely(reload: impl FnOnce()) {
    // A reload still going on could start workers with the old config later.
    wait_for_pending_reloads();
    let old = nginx_workers();
    assert!(!old.is_empty(), "nginx has no workers");
    reload();
    wait_for_pending_reloads();
    let started = Instant::now();
    while old.iter().any(|pid| accepts_connections(&cmdline(pid))) {
        assert!(started.elapsed() < RELOADS_LIMIT, "old workers: {old:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The pids of the children of the nginx master.
fn nginx_workers() -> Vec<String> {
    let master = std::fs::read_to_string(NGINX_PID_FILE).expect(NGINX_PID_FILE);
    std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.bytes().all(|b| b.is_ascii_digit()))
        .filter(|pid| {
            // A process may end meanwhile: then it is no worker any more.
            let status = std::fs::read_to_string(format!("/proc/{pid}/status"));
            status.is_ok_and(|status| is_child_of(&status, master.trim()))
        })
        .collect()
}

/// Whether `/proc/<pid>/status` names `parent` as the parent.
fn is_child_of(status: &str, parent: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .is_some_and(|ppid| ppid.trim() == parent)
}

/// The command line of `pid`, empty if it has ended.
fn cmdline(pid: &str) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default()
}

/// Whether the process with this command line is an nginx worker that takes new
/// connections. Told to stop, it renames itself to `nginx: worker process is
/// shutting down` and then closes its listening sockets, with no `accept` in
/// between.
fn accepts_connections(cmdline: &str) -> bool {
    cmdline.trim_end_matches(['\0', ' ']) == "nginx: worker process"
}

/// Whether the nginx master with this `/proc/<pid>/status` waits for signals and
/// has none for a reload (SIGHUP). It blocks SIGHUP all the time but in that
/// wait. A signal wakes it before the sender's `kill` returns, so it does not
/// count as asleep between getting the signal and acting on it.
///
/// # Panics
/// If a field is missing.
fn no_reload_pending(status: &str) -> bool {
    const SIGHUP: u64 = 1; // Signal 1 is the lowest bit.
    let field = |name: &str| {
        let value = status.lines().find_map(|line| line.strip_prefix(name));
        value
            .unwrap_or_else(|| panic!("no {name} in {status}"))
            .trim()
    };
    let has_sighup = |name| u64::from_str_radix(field(name), 16).expect(name) & SIGHUP != 0;
    field("State:").starts_with('S')
        && !["SigBlk:", "SigPnd:", "ShdPnd:"]
            .into_iter()
            .any(has_sighup)
}

/// The command-line clients of MariaDB and MySQL, in lookup order. MariaDB's
/// own name first: its `mysql` alias is deprecated (and prints a warning).
pub const DB_CLIENTS: [&str; 2] = ["mariadb", "mysql"];

/// First of `names` found as a file in one of the directories of `path` (a
/// `PATH` value); an earlier name wins over an earlier directory.
pub fn first_in_path<'a>(names: &[&'a str], path: &OsStr) -> Option<&'a str> {
    names
        .iter()
        .copied()
        .find(|name| std::env::split_paths(path).any(|dir| dir.join(name).is_file()))
}

/// The installed database client ([`DB_CLIENTS`]) as a command: as root
/// without options it connects over the Unix socket, like e2sp.
///
/// # Panics
/// When neither client is on `PATH`: a test must not read that as "absent".
pub fn db_client() -> std::process::Command {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let name = first_in_path(&DB_CLIENTS, &path)
        .unwrap_or_else(|| panic!("none of {DB_CLIENTS:?} is on PATH"));
    std::process::Command::new(name)
}

/// Whether an [`E2E_IMAGE_ENV`] value means "inside the e2e image": exactly
/// `1`. Unset, empty, `0` or anything else does not, so a stray value can
/// neither turn skips into failures nor enable image-only tests elsewhere.
pub fn is_e2e_image_value(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| v == "1")
}

/// Whether this process runs inside the e2e image ([`E2E_IMAGE_ENV`] is `1`).
pub fn in_e2e_image() -> bool {
    is_e2e_image_value(std::env::var_os(E2E_IMAGE_ENV).as_deref())
}

/// Whether an `acme.sh --version` run (exit status `success`, `stdout`)
/// identifies the e2sp fake.
pub fn is_fake_acme_version(success: bool, stdout: &[u8]) -> bool {
    success && String::from_utf8_lossy(stdout).contains(FAKE_ACME_MARKER)
}

/// Whether the `acme.sh` on PATH is the e2sp fake (`false` if it is missing
/// or cannot run).
pub fn acme_is_fake() -> bool {
    std::process::Command::new("acme.sh")
        .arg("--version")
        .output()
        .is_ok_and(|o| is_fake_acme_version(o.status.success(), &o.stdout))
}

/// Env var naming the image's acme.sh: `fake`, or `pebble` for the real one
/// against Pebble (`ENV E2SP_E2E_ACME`, docker/nginx/Dockerfile).
pub const E2E_ACME_ENV: &str = "E2SP_E2E_ACME";

/// Let's Encrypt's API host, i.e. what `acme.sh --server letsencrypt` calls.
pub const LETS_ENCRYPT_HOST: &str = "acme-v02.api.letsencrypt.org";

/// Terms of service in Pebble's ACME directory (no real CA has them); same as
/// in docker/common/pebble/start-acme.sh.
pub const PEBBLE_MARKER: &str = "Do%20what%20thou%20wilt";

/// acme.sh as its documented root installer leaves it: not on `PATH`.
pub const INSTALLED_ACME: &str = "/root/.acme.sh/acme.sh";

/// Whether the two env values describe an image built with `ACME=pebble`.
pub fn is_pebble_image_value(image: Option<&OsStr>, acme: Option<&OsStr>) -> bool {
    is_e2e_image_value(image) && acme.is_some_and(|v| v == "pebble")
}

/// Whether this process runs inside an e2e image built with `ACME=pebble`.
pub fn in_pebble_image() -> bool {
    is_pebble_image_value(
        std::env::var_os(E2E_IMAGE_ENV).as_deref(),
        std::env::var_os(E2E_ACME_ENV).as_deref(),
    )
}

/// Whether there is at least one address and all are loopback.
pub fn only_loopback(addrs: &[IpAddr]) -> bool {
    !addrs.is_empty() && addrs.iter().all(IpAddr::is_loopback)
}

/// The addresses `host` resolves to here (empty when it does not resolve).
pub fn addresses_of(host: &str) -> Vec<IpAddr> {
    (host, 443)
        .to_socket_addrs()
        .map(|addrs| addrs.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// Checks that the real acme.sh is installed and that Let's Encrypt's API is
/// the local Pebble: loopback addresses only, Pebble's directory behind it.
///
/// # Errors
/// What is wrong; then no certificate may be requested.
pub fn check_pebble_acme() -> Result<(), String> {
    let addrs = addresses_of(LETS_ENCRYPT_HOST);
    if !only_loopback(&addrs) {
        return Err(format!("{LETS_ENCRYPT_HOST} resolves to {addrs:?}"));
    }
    let run = |program: &str, args: &[&str]| {
        let out = std::process::Command::new(program).args(args).output();
        out.map_err(|e| format!("{program}: {e}"))
    };
    let version = run(INSTALLED_ACME, &["--version"])?;
    if !version.status.success() || is_fake_acme_version(true, &version.stdout) {
        return Err(format!("{INSTALLED_ACME} is not a working real acme.sh"));
    }
    let url = format!("https://{LETS_ENCRYPT_HOST}/directory");
    let directory = run("curl", &["-fsS", "--max-time", "10", &url])?;
    if !String::from_utf8_lossy(&directory.stdout).contains(PEBBLE_MARKER) {
        return Err(format!("{url} is not Pebble: {directory:?}"));
    }
    Ok(())
}

/// Returns `true` in an `ACME=pebble` image; otherwise prints
/// `SKIPPED (<test>): needs the real acme.sh with Pebble …` and returns
/// `false`. Gate of tests that only the real acme.sh can prove. List each in
/// docker/common/pebble/tests.txt (a meta-test checks it).
///
/// # Panics
/// In that image when [`check_pebble_acme`] fails.
pub fn pebble_acme_or_skip(test: &str) -> bool {
    if !in_pebble_image() {
        print_skip(
            test,
            "needs the real acme.sh with Pebble (e2e image built with ACME=pebble)",
        );
        return false;
    }
    if let Err(problem) = check_pebble_acme() {
        panic!("{test}: {E2E_ACME_ENV}=pebble, but {problem}");
    }
    true
}

/// Gate of tests that must pass with the fake and with the real acme.sh
/// alike: [`pebble_acme_or_skip`] in an `ACME=pebble` image, else
/// [`fake_acme_or_skip`]. Listed like the tests of the former.
///
/// # Panics
/// Inside the e2e image when its acme.sh is not the one it was built with.
pub fn fake_or_pebble_acme_or_skip(test: &str) -> bool {
    if in_pebble_image() {
        pebble_acme_or_skip(test)
    } else {
        fake_acme_or_skip(test)
    }
}

/// CA behaviours Pebble cannot produce; each is a port of the proxy in front
/// of it (docker/common/pebble/proxy.conf).
#[derive(Debug, Clone, Copy)]
pub enum AcmeFault {
    /// `newOrder` is refused with 429 `rateLimited`.
    RateLimited = 14444,
    /// One request gets `badNonce`, its repetition works.
    OneBadNonce = 14445,
    /// Every request gets `badNonce`.
    OnlyBadNonces = 14446,
    /// The challenge request, sent once the token is written, is never
    /// answered (while a [`StalledCa`] exists).
    StalledChallenge = 14447,
}

impl AcmeFault {
    /// A directory to use as `CURL_HOME`: its `.curlrc` sends acme.sh's
    /// requests to this fault's port instead of the healthy one.
    pub fn curl_home(self) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let port = self as u16;
        let route = format!("connect-to = \"{LETS_ENCRYPT_HOST}:443:127.0.0.1:{port}\"\n");
        std::fs::write(dir.path().join(".curlrc"), route).expect("write .curlrc");
        dir
    }
}

/// The server behind [`AcmeFault::StalledChallenge`]: accepts connections (in
/// the kernel's backlog) and never answers, like a hung CA.
pub struct StalledCa {
    /// `CURL_HOME` of the acme.sh run to stall.
    pub curl_home: tempfile::TempDir,
    /// Keeps the port open.
    _listener: std::net::TcpListener,
}

impl StalledCa {
    /// Starts listening (port 14999, see proxy.conf).
    pub fn start() -> Self {
        Self {
            curl_home: AcmeFault::StalledChallenge.curl_home(),
            _listener: std::net::TcpListener::bind("127.0.0.1:14999").expect("bind 14999"),
        }
    }
}

/// Names of the HTTP-01 tokens in `webroot` (empty without the directory).
pub fn challenge_tokens(webroot: &str) -> Vec<String> {
    std::fs::read_dir(format!("{webroot}/.well-known/acme-challenge"))
        .map(|entries| {
            entries
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Removes the file or directory tree at `path` if it exists; reports
/// (never panics on) other errors, as it runs from `Drop`.
pub fn remove_test_path(path: &str) {
    let p = Path::new(path);
    let removed = match std::fs::symlink_metadata(p) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(e) = removed {
        eprintln!("cleanup failed: remove {path} manually: {e}");
    }
}

/// e2sp's `ACME_CHALLENGE_ROOT`: the webroot outside the sites.
pub const CHALLENGE_ROOT: &str = "/var/lib/e2sp/acme";

/// Holds nothing but the directory outside the sites for HTTP-01 tokens.
pub const CHALLENGE_PARENT: &str = "/var/lib/e2sp";

/// Takes [`CHALLENGE_PARENT`] away for a test, which may then create its own.
/// On drop that one is removed and the one from before is put back.
pub struct WithoutChallengeDir {
    /// Where the one from before is meanwhile, if there was one.
    aside: Option<String>,
}

impl WithoutChallengeDir {
    /// Moves the directory aside.
    pub fn new() -> Self {
        let aside = format!("{CHALLENGE_PARENT}.e2sp-test-aside");
        assert!(!Path::new(&aside).exists(), "{aside} exists");
        let aside = match std::fs::rename(CHALLENGE_PARENT, &aside) {
            Ok(()) => Some(aside),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("{CHALLENGE_PARENT}: {e}"),
        };
        Self { aside }
    }
}

impl Drop for WithoutChallengeDir {
    /// Removes the test's directory and puts the other one back.
    fn drop(&mut self) {
        remove_test_path(CHALLENGE_PARENT);
        if let Some(aside) = &self.aside
            && let Err(e) = std::fs::rename(aside, CHALLENGE_PARENT)
        {
            eprintln!("cleanup failed: move {aside} to {CHALLENGE_PARENT} manually: {e}");
        }
    }
}

/// Prints `SKIPPED (<test>): <reason>` straight to the stderr handle:
/// libtest has no runtime skip and captures `eprintln!` of passing tests,
/// so this keeps the skip visible. Best effort: a closed stderr must not
/// fail the (skipped) test.
pub fn print_skip(test: &str, reason: &str) {
    let _ = writeln!(std::io::stderr(), "SKIPPED ({test}): {reason}");
}

/// Returns `true` when `acme.sh` is the e2sp fake; otherwise prints
/// `SKIPPED (<test>): acme.sh is not the e2sp fake` and returns `false`.
/// Gate every test that makes e2sp run `acme.sh --issue`: anywhere else
/// (e.g. a QA VM) that would request a real certificate.
///
/// # Panics
/// Inside the e2e image ([`in_e2e_image`]) when `acme.sh` is not the
/// working fake: there a skip would hide a broken fake.
pub fn fake_acme_or_skip(test: &str) -> bool {
    let is_fake = acme_is_fake();
    assert!(
        is_fake || !in_e2e_image(),
        "{test}: {E2E_IMAGE_ENV}=1 but `acme.sh --version` is not the working e2sp fake"
    );
    if !is_fake {
        print_skip(test, "acme.sh is not the e2sp fake");
    }
    is_fake
}

/// Returns `true` inside the e2e image; otherwise prints
/// `SKIPPED (<test>): <why>; runs only in the e2e image (E2SP_E2E=1)` and
/// returns `false`. For tests whose side effects (`why`) a real host must
/// never see, e.g. writing `/etc/e2sp/config.toml`.
pub fn e2e_image_or_skip(test: &str, why: &str) -> bool {
    if in_e2e_image() {
        return true;
    }
    print_skip(
        test,
        &format!("{why}; runs only in the e2e image ({E2E_IMAGE_ENV}=1)"),
    );
    false
}

/// Env var naming the not-installed WordPress fixture site the `qa_*`
/// tests use (`e2sp-e2e-run-tests` spawns it and sets both vars).
pub const FIXTURE_SITE_ENV: &str = "E2SP_TEST_SITE";

/// Env var with the fixture site's root directory.
pub const FIXTURE_ROOT_ENV: &str = "E2SP_TEST_SITE_ROOT";

/// The WordPress fixture site of the `qa_*` tests.
#[derive(Debug, PartialEq)]
pub struct Fixture {
    /// Site name (e.g. `qa-fixture.e2sp.test`).
    pub site: String,
    /// Site root directory.
    pub root: String,
}

/// The fixture named by the two env values, if both are set and non-empty.
pub fn fixture_from(site: Option<String>, root: Option<String>) -> Option<Fixture> {
    match (site, root) {
        (Some(site), Some(root)) if !site.is_empty() && !root.is_empty() => {
            Some(Fixture { site, root })
        }
        _ => None,
    }
}

/// Returns the fixture from [`FIXTURE_SITE_ENV`] / [`FIXTURE_ROOT_ENV`];
/// when either is unset or empty prints `SKIPPED (<test>): …` and returns
/// `None` (e.g. `sudo` dropped them, or no fixture was spawned).
///
/// # Panics
/// Inside the e2e image ([`in_e2e_image`]) without the fixture: there the
/// runner always provides it, so a skip would hide a broken run.
pub fn fixture_or_skip(test: &str) -> Option<Fixture> {
    let var = |name: &str| std::env::var(name).ok();
    let fixture = fixture_from(var(FIXTURE_SITE_ENV), var(FIXTURE_ROOT_ENV));
    if fixture.is_none() {
        assert!(
            !in_e2e_image(),
            "{test}: {E2E_IMAGE_ENV}=1 but {FIXTURE_SITE_ENV}/{FIXTURE_ROOT_ENV} are not set"
        );
        print_skip(
            test,
            &format!(
                "needs the WordPress fixture ({FIXTURE_SITE_ENV} + {FIXTURE_ROOT_ENV}; set by e2sp-e2e-run-tests)"
            ),
        );
    }
    fixture
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Weak};

    #[test]
    fn write_executable_creates_the_exact_file_with_its_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a 'quoted' $name");
        // More than a pipe holds, no final newline, not UTF-8.
        let content = [&b"\xff\0'$(x)\n"[..], &[b'x'; 200_000]].concat();
        for mode in [0o755, 0o777] {
            write_executable(&path, &content, mode);
            assert_eq!(std::fs::read(&path).unwrap(), content);
            let got = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(got & 0o7777, mode);
        }
    }

    #[test]
    #[should_panic(expected = "/missing/stub")]
    fn write_executable_panics_when_it_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        write_executable(&dir.path().join("missing/stub"), b"x", 0o755);
    }

    /// Spawns `true` until the owner of `alive` drops it. Each child waits
    /// before its `exec`, so it keeps every descriptor this process had open
    /// at the fork for that long.
    fn fork_slow_children(alive: &Weak<()>) {
        use std::os::unix::process::CommandExt;
        while alive.strong_count() > 0 {
            let mut child = std::process::Command::new("true");
            let wait = || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                Ok(())
            };
            // SAFETY: the closure only sleeps (`nanosleep`), nothing else runs
            // between fork and exec.
            unsafe { child.pre_exec(wait) };
            assert!(child.status().unwrap().success());
        }
    }

    /// Other threads fork all the time; with a plain `fs::write` this fails
    /// with "Text file busy". The large script makes a fork during the write
    /// near certain.
    #[test]
    fn write_executable_file_runs_while_other_threads_fork() {
        let dir = tempfile::tempdir().unwrap();
        let script = format!("#!/bin/sh\nexit 7\n{}", "#\n".repeat(4 << 20));
        let owner = Arc::new(());
        let alive = Arc::downgrade(&owner);
        let runs = std::thread::scope(|scope| {
            let _owner = owner; // Dropped on a panic too: the threads end.
            for _ in 0..4 {
                scope.spawn(|| fork_slow_children(&alive));
            }
            ["a", "b", "c", "d", "e"].map(|name| {
                let path = dir.path().join(name);
                write_executable(&path, script.as_bytes(), 0o755);
                std::process::Command::new(path).status()
            })
        });
        for run in runs {
            assert_eq!(run.expect("the stub starts").code(), Some(7));
        }
    }

    /// The states of a real master (nginx 1.26) around two reloads.
    #[test]
    fn a_reload_is_pending_until_the_master_waits_again() {
        let status = |state: &str, pending: &str, blocked: &str| {
            format!(
                "Name:\tnginx\nState:\t{state}\nSigPnd:\t0000000000000000\n\
                 ShdPnd:\t{pending}\nSigBlk:\t{blocked}\nSigIgn:\t0000000040001000\n"
            )
        };
        let (none, all) = ("0000000000000000", "0000000018016a07");
        let (asleep, running) = ("S (sleeping)", "R (running)");
        assert!(no_reload_pending(&status(asleep, none, none)));
        // The end of an old worker (SIGCHLD) is no reload.
        assert!(no_reload_pending(&status(asleep, "0000000000010000", none)));
        for busy in [
            status(asleep, none, all),                // Pauses in a reload.
            status(asleep, "0000000000000001", all),  // The next one waits.
            status(asleep, "0000000000000001", none), // Has just been asked.
            status(running, none, none),              // Wakes up for one.
            status("T (stopped)", none, none),
        ] {
            assert!(!no_reload_pending(&busy), "{busy}");
        }
        let own_thread = status(asleep, none, none)
            .replace("SigPnd:\t0000000000000000", "SigPnd:\t0000000000000001");
        assert!(!no_reload_pending(&own_thread));
    }

    #[test]
    #[should_panic(expected = "no SigBlk:")]
    fn an_unknown_status_format_is_not_read_as_done() {
        no_reload_pending("State:\tS (sleeping)\nSigPnd:\t0\nShdPnd:\t0\n");
    }

    #[test]
    fn only_a_worker_that_was_not_told_to_stop_takes_connections() {
        assert!(accepts_connections("nginx: worker process\0"));
        assert!(accepts_connections("nginx: worker process\0\0 "));
        for other in [
            "nginx: worker process is shutting down\0",
            "nginx: master process nginx\0",
            "nginx\0-t\0",
            "", // It has ended.
        ] {
            assert!(!accepts_connections(other), "{other}");
        }
    }

    #[test]
    fn a_child_is_told_by_its_exact_parent() {
        let status = "Name:\tnginx\nPid:\t30\nPPid:\t123\nTracerPid:\t12\n";
        assert!(is_child_of(status, "123"));
        for other in ["12", "30", "1234", ""] {
            assert!(!is_child_of(status, other), "{other}");
        }
        assert!(!is_child_of("", ""));
    }

    #[test]
    fn first_in_path_prefers_the_earlier_name() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let path = std::env::join_paths([a.path(), b.path()]).unwrap();
        assert_eq!(first_in_path(&DB_CLIENTS, &path), None);
        // A directory of that name is not a client.
        std::fs::create_dir(a.path().join("mariadb")).unwrap();
        std::fs::write(a.path().join("mysql"), "").unwrap();
        assert_eq!(first_in_path(&DB_CLIENTS, &path), Some("mysql"));
        // The name's rank counts, not the directory's.
        std::fs::write(b.path().join("mariadb"), "").unwrap();
        assert_eq!(first_in_path(&DB_CLIENTS, &path), Some("mariadb"));
        assert_eq!(first_in_path(&DB_CLIENTS, OsStr::new("")), None);
    }

    #[test]
    fn e2e_image_value_is_exactly_one() {
        assert!(is_e2e_image_value(Some(OsStr::new("1"))));
        for other in ["", "0", "true", "yes", " 1", "1 ", "11"] {
            assert!(!is_e2e_image_value(Some(OsStr::new(other))), "{other:?}");
        }
        assert!(!is_e2e_image_value(None));
    }

    #[test]
    fn fake_acme_version_needs_success_and_marker() {
        let fake = b"https://github.com/acmesh-official/acme.sh\nv3.1.8\ne2sp-fake-acme (offline emulator)\n";
        assert!(is_fake_acme_version(true, fake));
        assert!(!is_fake_acme_version(false, fake));
        assert!(!is_fake_acme_version(
            true,
            b"https://github.com/acmesh-official/acme.sh\nv3.1.8\n"
        ));
        assert!(!is_fake_acme_version(true, b""));
    }

    #[test]
    fn pebble_image_needs_both_values() {
        let some = |v: &'static str| Some(OsStr::new(v));
        assert!(is_pebble_image_value(some("1"), some("pebble")));
        for (image, acme) in [
            (some("1"), some("fake")),
            (some("1"), some("")),
            (some("1"), None),
            (some("0"), some("pebble")),
            (None, some("pebble")),
        ] {
            assert!(!is_pebble_image_value(image, acme), "{image:?} {acme:?}");
        }
    }

    #[test]
    fn only_loopback_refuses_any_other_address_and_none() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(only_loopback(&[ip("127.0.0.1"), ip("::1")]));
        assert!(!only_loopback(&[]));
        assert!(!only_loopback(&[ip("127.0.0.1"), ip("172.65.32.248")]));
        assert!(!only_loopback(&[ip("2606:4700:60::1")]));
    }

    #[test]
    fn addresses_of_a_literal_and_of_an_unresolvable_name() {
        assert_eq!(
            addresses_of("127.0.0.1"),
            ["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert!(addresses_of("not a host name").is_empty());
    }

    #[test]
    fn curl_home_routes_lets_encrypt_to_the_fault_port() {
        let home = AcmeFault::RateLimited.curl_home();
        assert_eq!(
            std::fs::read_to_string(home.path().join(".curlrc")).unwrap(),
            "connect-to = \"acme-v02.api.letsencrypt.org:443:127.0.0.1:14444\"\n"
        );
    }

    #[test]
    fn challenge_tokens_lists_files_or_nothing() {
        let webroot = tempfile::tempdir().unwrap();
        let root = webroot.path().to_str().unwrap();
        assert!(challenge_tokens(root).is_empty());
        let dir = webroot.path().join(".well-known/acme-challenge");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(challenge_tokens(root).is_empty());
        std::fs::write(dir.join("tok"), "").unwrap();
        assert_eq!(challenge_tokens(root), ["tok"]);
    }

    #[test]
    fn fixture_needs_both_values_non_empty() {
        let some = |v: &str| Some(v.to_string());
        assert_eq!(
            fixture_from(some("a.test"), some("/var/www/html/a.test")),
            Some(Fixture {
                site: "a.test".into(),
                root: "/var/www/html/a.test".into()
            })
        );
        assert_eq!(fixture_from(some("a.test"), None), None);
        assert_eq!(fixture_from(None, some("/r")), None);
        assert_eq!(fixture_from(some(""), some("/r")), None);
        assert_eq!(fixture_from(some("a.test"), some("")), None);
        assert_eq!(fixture_from(None, None), None);
    }

    #[test]
    fn lock_survives_a_panicking_holder() {
        let mutex = std::sync::Arc::new(Mutex::new(()));
        let held = std::sync::Arc::clone(&mutex);
        let crashed = std::thread::spawn(move || {
            let _guard = lock_ignoring_poison(&held);
            panic!("test panicked while holding the root lock");
        })
        .join();
        assert!(crashed.is_err());
        assert!(mutex.is_poisoned());
        drop(lock_ignoring_poison(&mutex));
    }

    #[test]
    fn root_test_lock_is_reacquirable() {
        drop(root_test_lock());
        drop(root_test_lock());
    }
}
