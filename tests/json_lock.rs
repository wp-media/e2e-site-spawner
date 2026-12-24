//! The host lock and `--wait` (`docs/plans/json-output.md`, J3) as callers see
//! them: runs take turns, one that gives up changed nothing, and the lock is
//! free as soon as its owner ends. Its unit tests: `src/utils/host_lock.rs`.
//!
//! Every document goes through the strict reader in `support/json.rs`.

/// Strict reader of the document.
#[path = "support/json.rs"]
mod json;
/// Runs, guards and failures shared with the other root tests.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigHandler, Signal, kill, killpg, signal};
use nix::unistd::{Pid, getpgid};

use json::{DeleteResult, Document, ErrorObject, MigrationResult, SpawnResult, UpdateResult};
use spawn_env::*;
use support::{e2e_image_or_skip, fake_acme_or_skip, root_test_lock};

/// The lock file of e2sp.
const LOCK: &str = "/run/e2sp.lock";

/// How long a condition may take that needs no time limit of e2sp to pass.
const PATIENCE: Duration = Duration::from_secs(60);

/// Every command that takes the lock, with a site name.
const LOCKING: [&[&str]; 6] = [
    &["spawn", "lock-none.e2sp.test", "--no-wp"],
    &["delete", "lock-none.e2sp.test"],
    &["deactivate", "lock-none.e2sp.test"],
    &["activate", "lock-none.e2sp.test"],
    &["update", "lock-none.e2sp.test", "--ssl"],
    &["migrate-acme"],
];

/// [`e2e_image_or_skip`]: on a real host these tests would block e2sp.
fn image_or_skip(test: &str) -> bool {
    e2e_image_or_skip(test, "it holds or replaces e2sp's host lock")
}

/// Waits until `done`; panics with `what` after [`PATIENCE`].
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < PATIENCE, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Takes the lock like another run of e2sp whose entry is `entry`; dropping the
/// file frees it. Declare it after the [`Site`], whose cleanup needs the lock.
fn hold_lock(entry: &str) -> File {
    let mut options = OpenOptions::new();
    let options = options.write(true).create(true).truncate(false);
    let mut file = options.open(LOCK).unwrap();
    file.try_lock().unwrap();
    file.set_len(0).unwrap();
    file.write_all(entry.as_bytes()).unwrap();
    file
}

/// Pid of the run that took the lock last.
fn owner() -> Option<u32> {
    let entry = std::fs::read_to_string(LOCK).ok()?;
    entry.split(' ').next()?.parse().ok()
}

/// An e2sp in the background, killed on drop if it still runs.
struct Running {
    child: Child,
    /// Holds what it prints to stdout and stderr.
    dir: tempfile::TempDir,
}

impl Running {
    /// Starts `e2sp <args>` with `env` on top of the environment.
    fn start(args: &[&str], env: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let stdout = File::create(dir.path().join("stdout")).unwrap();
        Self::start_into(args, env, stdout, dir)
    }

    /// [`Self::start`] with another stdout; `dir` gets the log.
    fn start_into(
        args: &[&str],
        env: &[(&str, &str)],
        stdout: impl Into<Stdio>,
        dir: tempfile::TempDir,
    ) -> Self {
        let mut command = Command::new(E2SP);
        command.args(args).envs(env.iter().copied()).stdout(stdout);
        command.stderr(File::create(dir.path().join("stderr")).unwrap());
        // The tests may have been started with SIGINT ignored.
        // SAFETY: only calls sigaction, which is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                signal(Signal::SIGINT, SigHandler::SigDfl)?;
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        Self { child, dir }
    }

    /// What it printed to stderr so far.
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("stderr")).unwrap()
    }

    /// Waits until it says that it waits for the lock.
    fn wait_until_waiting(&self) {
        wait_until("the waiting line", || self.log().ends_with("...\n"));
    }

    /// Waits until it has the lock.
    fn wait_until_locked(&self) {
        wait_until("the lock", || owner() == Some(self.child.id()));
    }

    /// Whether it still runs.
    fn runs(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Sends `signal`, then waits for the end.
    fn end_with(&mut self, signal: Signal) -> ExitStatus {
        let pid = i32::try_from(self.child.id()).unwrap();
        kill(Pid::from_raw(pid), signal).unwrap();
        self.child.wait().unwrap()
    }

    /// Waits for the end.
    fn finish(mut self) -> Output {
        let status = self.child.wait().unwrap();
        let read = |name| std::fs::read(self.dir.path().join(name)).unwrap();
        Output {
            status,
            stdout: read("stdout"),
            stderr: read("stderr"),
        }
    }
}

impl Drop for Running {
    /// Kills it, best effort.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The error of a failed `spawn --json`.
fn spawn_error(out: &Output) -> ErrorObject {
    let document: Document<SpawnResult> = json::document(out);
    assert_eq!(document.command.as_deref(), Some("spawn"));
    assert_eq!(document.result, None);
    document.error.expect("error")
}

/// Asserts that `spawn --json` was refused with `code` and changed nothing.
fn assert_refused(out: &Output, code: &str) -> ErrorObject {
    let error = spawn_error(out);
    assert_eq!((&*error.code, &*error.state), (code, "unchanged"));
    assert!(error.recovery.is_empty() && error.rollback.is_none());
    error
}

/// Asserts that a human run ended with exit code 1 and exactly `expected` on
/// stderr, and nothing on stdout.
fn assert_human_refusal(out: &Output, expected: &str) {
    assert_eq!(String::from_utf8_lossy(&out.stderr), expected);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{out:?}");
}

/// Seconds since 1970.
fn unix_now() -> u64 {
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

// ===== Without root =====

/// `list` never waits, so it has no `--wait`; a bad value is a usage error.
#[test]
fn wait_is_checked_before_anything_runs() {
    for args in [
        &["list", "--json", "--wait", "1"][..],
        &["spawn", "a.test", "--json", "--wait", "86401"],
    ] {
        let document: Document<SpawnResult> = json::document(&e2sp(args));
        assert_eq!(document.error.expect("error").code, "usage", "{args:?}");
    }
}

// ===== As root =====

/// Another run is active: `spawn` says so once, touches nothing, and goes on
/// when it is its turn. Its own entry replaces the longer old one.
#[test]
#[ignore]
fn a_spawn_waits_for_its_turn_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("a_spawn_waits_for_its_turn_as_root") {
        return;
    }
    let site = Site::fresh("lock-turn.e2sp.test");
    let other = "delete a-rather-long-name-of-another-site.e2sp.test";
    let lock = hold_lock(&format!("4711 {} {other}\n", unix_now() - 95));
    let mut run = Running::start(&["spawn", site.0, "--no-wp", "--json"], &[]);
    run.wait_until_waiting();
    // Longer than its pause between two attempts.
    std::thread::sleep(Duration::from_millis(1200));
    assert!(run.runs());
    Site::assert_absent(site.0);
    let waiting = run.log();
    let facts = waiting
        .strip_prefix(&format!(
            "Waiting for another e2sp run (pid 4711, {other}, running for "
        ))
        .and_then(|rest| rest.strip_suffix(" s)...\n"));
    let seconds: u64 = facts.expect(&waiting).parse().unwrap();
    assert!((95..125).contains(&seconds), "{waiting}");

    let pid = run.child.id();
    drop(lock);
    let out = run.finish();
    let document: Document<SpawnResult> = json::document(&out);
    assert!(document.ok, "{document:?}");
    let log = String::from_utf8(out.stderr).unwrap();
    assert!(log.starts_with(&waiting));
    assert_eq!(log.matches("Waiting for").count(), 1, "{log}");
    let entry = std::fs::read_to_string(LOCK).unwrap();
    let (owner, rest) = entry.split_once(' ').unwrap();
    assert_eq!(owner, pid.to_string());
    assert!(rest.ends_with(&format!(" spawn {}\n", site.0)), "{entry}");
    assert_eq!(entry.lines().count(), 1, "{entry}");
}

/// Two spawns of one name at once: the second waits for the first, then finds
/// the site. Before the lock it could revert what the first one made.
#[test]
#[ignore]
fn two_spawns_of_one_name_take_turns_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("two_spawns_of_one_name_take_turns_as_root") {
        return;
    }
    let site = Site::fresh("lock-twice.e2sp.test");
    let args = ["spawn", site.0, "--no-wp", "--json"];
    // Its second `nginx -t` runs with the config in place.
    let slow = Stubs::nginx("-t", 2, "sleep 2");
    let first = Running::start(&args, &[("PATH", &slow.path())]);
    first.wait_until_locked();
    let second = Running::start(&args, &[]);
    second.wait_until_waiting();
    let first = first.finish();
    let error = assert_refused(&second.finish(), "site_exists");
    assert!(error.message.contains(site.0), "{error:?}");
    let first: Document<SpawnResult> = json::document(&first);
    assert!(first.ok, "{first:?}");
    assert!(Path::new(&format!("{CONF_D}/{}.conf", site.0)).exists());
}

/// Without patience every command gives up at once and changes nothing, while
/// `list` works.
#[test]
#[ignore]
fn wait_zero_gives_up_at_once_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("wait_zero_gives_up_at_once_as_root") {
        return;
    }
    let started = unix_now() + 3600; // A clock that was set back.
    let _lock = hold_lock(&format!("4711 {started} spawn \u{1b}[31mx\u{202e}\n"));
    let active = "Another e2sp run is active (pid 4711, spawn x\\u{202e}, running for 0 s).";
    let advice = "Nothing was changed. Try again later, or wait longer: --wait <SECONDS>.";
    for args in LOCKING {
        let out = e2sp(&[args, &["--wait", "0"]].concat());
        assert_human_refusal(&out, &format!("✗ {active}\n  {advice}\n"));
    }
    let out = e2sp(&[LOCKING[0], &["--wait", "0", "--json"]].concat());
    let error = assert_refused(&out, "busy");
    assert_eq!(error.message, active);
    assert_eq!(error.details, [advice]);
    let out = e2sp(&[LOCKING[1], &["--wait", "0", "--json"]].concat());
    let delete: Document<DeleteResult> = json::document(&out);
    assert_eq!((delete.error, delete.result), (Some(error), None));
    let out = e2sp(&[LOCKING[4], &["--wait", "0", "--json"]].concat());
    let update: Document<UpdateResult> = json::document(&out);
    assert_eq!(update.command.as_deref(), Some("update"));
    let error = update.error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("busy", "unchanged"));
    assert_eq!((&*error.message, update.result), (active, None));
    let out = e2sp(&[LOCKING[5], &["--wait", "0", "--json"]].concat());
    let migration: Document<MigrationResult> = json::document(&out);
    assert_eq!(migration.command.as_deref(), Some("migrate-acme"));
    assert_eq!((migration.error, migration.result), (Some(error), None));
    Site::assert_absent("lock-none.e2sp.test");
    for args in [&["list"][..], &["list", "--json"]] {
        assert!(e2sp(args).status.success());
    }
}

/// The wait ends at its limit. An entry nobody can read is left out.
#[test]
#[ignore]
fn a_wait_ends_as_busy_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("a_wait_ends_as_busy_as_root") {
        return;
    }
    let _lock = hold_lock("nonsense");
    let started = Instant::now();
    let out = e2sp(&["delete", "lock-none.e2sp.test", "--wait", "1"]);
    let waited = started.elapsed();
    assert_human_refusal(
        &out,
        "Waiting for another e2sp run...\n\
         ✗ Another e2sp run is still active after 1 s of waiting.\n  \
         Nothing was changed. Try again later, or wait longer: --wait <SECONDS>.\n",
    );
    assert!(waited >= Duration::from_secs(1) && waited < Duration::from_secs(20));
}

/// Ctrl-C while waiting: no document, nothing changed, and the lock still
/// belongs to the other run.
#[test]
#[ignore]
fn sigint_ends_the_wait_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("sigint_ends_the_wait_as_root") {
        return;
    }
    let site = Site::fresh("lock-sigint.e2sp.test");
    let lock = hold_lock("4711 5 spawn other.test\n");
    let mut run = Running::start(&["spawn", site.0, "--no-wp", "--json"], &[]);
    run.wait_until_waiting();
    assert_eq!(
        run.end_with(Signal::SIGINT).signal(),
        Some(Signal::SIGINT as i32)
    );
    assert!(run.finish().stdout.is_empty());
    Site::assert_absent(site.0);
    let content = std::fs::read_to_string(LOCK).unwrap();
    assert_eq!(content, "4711 5 spawn other.test\n");
    drop(lock);
    let out = e2sp(&["delete", site.0, "--wait", "0"]);
    assert!(out.status.success(), "{out:?}");
}

/// Paths of `/proc/<pid>/fd` entries that are the lock file, for all processes.
fn lock_descriptors() -> Vec<PathBuf> {
    let entries = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries("/proc".into())
        .flat_map(|process| entries(process.path().join("fd")))
        .map(|entry| entry.path())
        .filter(|path| std::fs::read_link(path).is_ok_and(|to| to == Path::new(LOCK)))
        .collect()
}

/// `kill -9` in the middle of `acme.sh --issue`: only e2sp itself had the lock
/// file open, so the lock is free at once, although a grandchild lives on.
#[test]
#[ignore]
fn a_killed_run_frees_the_lock_as_root() {
    let _root = root_test_lock();
    let test = "a_killed_run_frees_the_lock_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("lock-killed.e2sp.test");
    let args = ["spawn", site.0, "--no-wp", "--ssl", "--json"];
    let mut run = Running::start(&args, &[("E2SP_FAKE_ACME_FAIL", "hang")]);
    let hangs = format!("{}/hang.pid", Site::acme_dir(site.0));
    let mut hung = None;
    wait_until("acme.sh hangs", || {
        hung = std::fs::read_to_string(&hangs)
            .ok()
            .and_then(|pid| pid.trim().parse().ok());
        hung.is_some()
    });
    let hung = Pid::from_raw(hung.unwrap());
    let group = getpgid(Some(hung)).unwrap();
    let open = lock_descriptors();
    let own = format!("/proc/{}/fd/", run.child.id());

    let status = run.end_with(Signal::SIGKILL);
    let next = e2sp(&["deactivate", site.0, "--wait", "0"]);
    let hung_lived = kill(hung, None).is_ok();
    let _ = killpg(group, Signal::SIGKILL);

    assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(open[0].to_string_lossy().starts_with(&own), "{open:?}");
    assert!(next.status.success(), "{next:?}");
    assert!(hung_lived, "nothing outlived e2sp: the test proves less");
}

/// The lock covers the rollback: nobody else can run before it is done.
#[test]
#[ignore]
fn the_rollback_has_the_lock_as_root() {
    let _root = root_test_lock();
    let test = "the_rollback_has_the_lock_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("lock-rollback.e2sp.test");
    let slow = Stubs::new().with(
        "acme.sh",
        "[ \"$1\" != --remove ] || { : > \"$dir/removing\"; sleep 3; }\n\
         exec /usr/local/bin/acme.sh \"$@\"",
    );
    let args = ["spawn", site.0, "--no-wp", "--ssl", "--json"];
    let run = Running::start(&args, &[("PATH", &slow.path()), ACME_REFUSES]);
    let removing = slow.0.path().join("removing");
    wait_until("the rollback", || removing.exists());
    let other = e2sp(&["delete", site.0, "--wait", "0"]);
    let error = spawn_error(&run.finish());
    assert_eq!((&*error.code, &*error.state), ("ssl_failed", "rolled_back"));
    let refused = String::from_utf8_lossy(&other.stderr);
    let expected = format!(", spawn {}, running for ", site.0);
    assert!(refused.contains(&expected), "{refused}");
    assert_eq!(other.status.code(), Some(1));
    assert_unregistered(&site);
}

/// A reader that does not read the document yet blocks no other run.
#[test]
#[ignore]
fn the_document_is_written_without_the_lock_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("the_document_is_written_without_the_lock_as_root") {
        return;
    }
    let site = Site::fresh("lock-reader.e2sp.test");
    let (mut reader, stdout) = std::io::pipe().unwrap();
    // Fill the pipe, so that not even a short document fits.
    let size = nix::fcntl::fcntl(&stdout, nix::fcntl::FcntlArg::F_GETPIPE_SZ).unwrap();
    let filling = vec![b'x'; usize::try_from(size).unwrap()];
    (&stdout).write_all(&filling).unwrap();
    let args = ["spawn", site.0, "--no-wp", "--json"];
    let dir = tempfile::tempdir().unwrap();
    let mut run = Running::start_into(&args, &[], stdout, dir);
    run.wait_until_locked();
    let next = e2sp(&["deactivate", site.0, "--wait", "60"]);
    assert!(next.status.success(), "{next:?}");
    assert!(run.runs(), "it did not wait for its reader");
    let mut read = Vec::new();
    reader.read_to_end(&mut read).unwrap();
    let out = Output {
        status: run.child.wait().unwrap(),
        stdout: read.split_off(filling.len()),
        stderr: Vec::new(),
    };
    let document: Document<SpawnResult> = json::document(&out);
    assert!(document.ok, "{document:?}");
}

/// Puts the lock file back to normal after a test replaced it.
struct OddLock;

impl Drop for OddLock {
    /// Removes whatever is there; the next run creates the file.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(LOCK);
        let _ = std::fs::remove_dir(LOCK);
    }
}

/// A lock file that cannot be used stops every command but `list`, at once and
/// without following a link.
#[test]
#[ignore]
fn an_unusable_lock_file_is_refused_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("an_unusable_lock_file_is_refused_as_root") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, "precious").unwrap();
    let _odd = OddLock;
    let _ = std::fs::remove_file(LOCK);
    let make_link = || symlink(&target, LOCK).unwrap();
    let make_dir = || std::fs::create_dir(LOCK).unwrap();
    let kinds: [(&dyn Fn(), &str); 2] = [
        (&make_dir, "Is a directory (os error 21)"),
        (&make_link, "it is a symbolic link"),
    ];
    for (make, cause) in kinds {
        make();
        let message = format!("Cannot use the lock file {LOCK}: {cause}.");
        for args in LOCKING {
            let out = e2sp(args);
            let log = String::from_utf8_lossy(&out.stderr);
            assert!(log.starts_with(&format!("✗ {message}\n")), "{log}");
            assert_eq!(out.status.code(), Some(1));
        }
        let out = e2sp(&[LOCKING[0], &["--json"]].concat());
        assert_eq!(assert_refused(&out, "lock_failed").message, message);
        assert!(e2sp(&["list"]).status.success());
        drop(OddLock);
    }
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    Site::assert_absent("lock-none.e2sp.test");
}

/// What can be refused without the lock is refused at once, also while another
/// run is active; questions about the site wait for it.
#[test]
#[ignore]
fn host_checks_come_before_the_lock_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("host_checks_come_before_the_lock_as_root") {
        return;
    }
    let broken = Stubs::new().with("acme.sh", "exit 1");
    let _lock = hold_lock("4711 5 spawn other.test\n");
    let out = broken.e2sp(&["spawn", "lock-none.e2sp.test", "--ssl", "--json"]);
    assert_refused(&out, "acme_unavailable");
    let out = e2sp(&["spawn", "not_a_name", "--json", "--wait", "0"]);
    assert_refused(&out, "busy");
}

/// State of a site as one text: its config files with their content, its other
/// paths, and its database. A shell command; `$site` and `$db` are set.
const STATE: &str = r#"cd /etc/nginx/conf.d && grep -H '' "$site".conf*
    ls -d "/var/www/html/$site"* "/etc/nginx/ssl/$site" "/root/.acme.sh/${site}_ecc/$site.conf"
    $(command -v mariadb || command -v mysql) -N -e "SHOW DATABASES LIKE '$db'""#;

/// Programs on `PATH` that note for every call whether anybody has the lock,
/// then run the real one. One of them also waits in the background for the lock
/// and records the site's [`STATE`] at that moment.
struct LockWatch {
    stubs: Stubs,
    site: &'static str,
    /// Name of the site's database.
    db: String,
}

impl LockWatch {
    /// Watches runs for `site`.
    fn new(site: &'static str) -> Self {
        let db = format!("wp_{}", site.replace(['.', '-'], "_"));
        let note = r#"flock -n -E 9 /run/e2sp.lock true
case $? in 9) held=held ;; 0) held=free ;; *) held=error ;; esac
echo "$held $(basename "$0") $*" >> "$dir/calls"
"#;
        // Its own session and no open pipes: e2sp neither kills nor awaits it.
        let nginx = format!(
            r#"{note}
record() {{
    site='{site}' db='{db}' setsid flock -w 120 /run/e2sp.lock \
        sh -c '({STATE_QUOTED}) > "$1/tmp" 2>/dev/null; mv "$1/tmp" "$1/released"' sh "$dir" \
        </dev/null >/dev/null 2>&1 &
}}
[ "$*" != -t ] || echo run >> "$dir/checks"
if [ -e "$dir/fail" ]; then
    if [ "$*" = -t ] && [ "$(wc -l < "$dir/checks")" -eq 2 ]; then
        record; sleep 1
        echo 'nginx: injected' >&2; exit 1
    fi
elif [ ! -e "$dir/recording" ]; then
    : > "$dir/recording"; record
fi
exec /usr/sbin/nginx "$@""#,
            STATE_QUOTED = STATE.replace('\'', r"'\''"),
        );
        let stubs = Stubs::new()
            .wordpress(&WORDPRESS_FILES, note)
            .with("nginx", &nginx)
            .with(
                "acme.sh",
                &format!("{note}exec /usr/local/bin/acme.sh \"$@\""),
            );
        Self { stubs, site, db }
    }

    /// Path of the file `name` of the scripts.
    fn file(&self, name: &str) -> PathBuf {
        self.stubs.0.path().join(name)
    }

    /// The site's [`STATE`] now.
    fn state(&self) -> String {
        let mut shell = Command::new("sh");
        shell.args(["-c", STATE]).env("site", self.site);
        let out = shell.env("db", &self.db).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    /// Runs `e2sp <args>`; with `fail` its second `nginx -t` fails, slowly.
    /// Asserts that every program ran under the lock, among them `expected`,
    /// and that nothing of the site changed once the lock was free.
    fn run(&self, args: &[&str], fail: bool, expected: &[&str]) -> Output {
        for name in ["calls", "checks", "fail", "recording", "released"] {
            let _ = std::fs::remove_file(self.file(name));
        }
        if fail {
            std::fs::write(self.file("fail"), "").unwrap();
        }
        let out = self.stubs.e2sp(args);
        assert_eq!(out.status.success(), !fail, "{args:?}: {out:?}");
        wait_until("the state at the release", || {
            self.file("released").exists()
        });
        let calls = std::fs::read_to_string(self.file("calls")).unwrap();
        // The check of acme.sh itself comes before the lock.
        let unlocked =
            |line: &&str| !line.starts_with("held ") && *line != "free acme.sh --version";
        let unlocked: Vec<&str> = calls.lines().filter(unlocked).collect();
        assert!(unlocked.is_empty(), "{args:?}: {unlocked:?}");
        for call in expected {
            assert!(calls.contains(&format!("held {call}")), "{call}: {calls}");
        }
        let released = std::fs::read_to_string(self.file("released")).unwrap();
        assert_eq!(
            released,
            self.state(),
            "{args:?} changed it without the lock"
        );
        out
    }
}

/// Every command has the lock from its first program to its last change, also
/// when it undoes what it did.
#[test]
#[ignore]
fn every_command_works_under_the_lock_as_root() {
    let _root = root_test_lock();
    let test = "every_command_works_under_the_lock_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("lock-held.e2sp.test");
    let name = site.0;
    let watch = LockWatch::new(name);
    let run = |args: &[&str], expected: &[&str]| watch.run(args, false, expected);
    let undone = |args: &[&str]| {
        let before = watch.state();
        watch.run(args, true, &["nginx -t"]);
        assert_eq!(watch.state(), before, "{args:?} was not undone");
    };
    let switch = ["nginx -t", "nginx -s reload"];

    watch.run(&["spawn", name, "--no-wp"], true, &switch[..1]);
    assert_eq!(watch.state(), "", "the spawn was not reverted");
    run(&["spawn", name, "--no-wp"], &switch);
    undone(&["deactivate", name]);
    run(&["deactivate", name], &switch);
    undone(&["activate", name]);
    run(&["activate", name], &switch);
    undone(&["update", name, "--php", "8.3"]);
    let issue = [
        "nginx -t",
        "nginx -s reload",
        "curl ",
        "acme.sh --issue",
        "acme.sh --install-cert",
    ];
    run(&["update", name, "--php", "8.3", "--wp", "--ssl"], &issue);
    let state = watch.state();
    for part in [
        "php8.3-fpm",
        "/etc/nginx/ssl/",
        "\nwp_lock_held_e2sp_test\n",
    ] {
        assert!(state.contains(part), "{part}: {state}");
    }
    let removal = ["nginx -T", "nginx -s reload", "acme.sh --remove"];
    run(&["delete", name], &removal);
    assert_eq!(watch.state(), "", "the delete left something");
    // Nothing left to delete, but nginx is reloaded all the same.
    run(&["delete", name], &switch);
    assert_unregistered(&site);
}

/// What [`fill`] writes. e2sp prints no NUL, whatever a random password holds.
const FILLING: u8 = b'\0';

/// Empties the pipe, then fills it with [`FILLING`] so that `room` more bytes fit and
/// the write after them blocks. Its other users do not write now.
fn fill_but(room: usize, reader: &mut std::io::PipeReader, mut writer: &std::io::PipeWriter) {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    /// One page, the smallest pipe: nothing new fits once it is full.
    const PAGE: usize = 4096;
    fcntl(&*reader, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
    let emptied = reader.read_to_end(&mut Vec::new());
    assert_eq!(emptied.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    fcntl(&*reader, FcntlArg::F_SETFL(OFlag::empty())).unwrap();
    let size = fcntl(writer, FcntlArg::F_SETPIPE_SZ(PAGE as i32)).unwrap();
    assert_eq!(size, PAGE as i32);
    writer.write_all(&vec![FILLING; PAGE - room]).unwrap();
}

/// A reader that does not read the login summary yet blocks no other run.
#[test]
#[ignore]
fn the_login_is_printed_without_the_lock_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("the_login_is_printed_without_the_lock_as_root") {
        return;
    }
    // The last command of the setup, and what is still printed with the lock.
    const LAST: &str = "user create";
    const LAST_LINE: &str = "✓ create user non-admin\n";
    let site = Site::fresh("lock-login.e2sp.test");
    let wp_cli = SimulatedWpCli::install();
    wp_cli.set("waits", LAST);
    let (mut reader, stdout) = std::io::pipe().unwrap();
    let mut run = Running::start_into(
        &["spawn", site.0, "--setup"],
        &[],
        stdout.try_clone().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    wait_until("the last step", || {
        assert!(run.runs(), "{}", run.log());
        SimulatedWpCli::waiting().exists()
    });
    fill_but(LAST_LINE.len(), &mut reader, &stdout);
    SimulatedWpCli::go_on();
    let next = e2sp(&["deactivate", "lock-none.e2sp.test", "--wait", "30"]);
    let blocked = run.runs();
    drop(stdout);
    let mut printed = String::new();
    reader.read_to_string(&mut printed).unwrap();
    assert!(next.status.success(), "{next:?}");
    assert!(blocked, "it did not wait for its reader");
    assert!(run.child.wait().unwrap().success(), "{}", run.log());
    let after_filling = printed.rsplit_once(char::from(FILLING)).unwrap().1;
    assert!(after_filling.starts_with(LAST_LINE), "{after_filling}");
    assert!(after_filling.contains("\n  Password: "), "{after_filling}");
}

/// A lock file open to others, e.g. made by `sudo touch`, is tightened and
/// used: afterwards no other user can lock it. One of another user is refused,
/// and the advice works.
#[test]
#[ignore]
fn only_root_can_use_the_lock_file_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("only_root_can_use_the_lock_file_as_root") {
        return;
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let _odd = OddLock;
    let deactivate = || e2sp(&["deactivate", "lock-none.e2sp.test", "--wait", "0"]);
    let foreign_lock = || {
        let args = ["-u", "www-data", "--", "flock", "-n", LOCK, "true"];
        Command::new("runuser").args(args).status().unwrap()
    };
    let mode = |mode| std::fs::set_permissions(LOCK, PermissionsExt::from_mode(mode)).unwrap();
    drop(OddLock);
    std::fs::write(LOCK, "").unwrap();
    mode(0o644);
    assert!(foreign_lock().success(), "the test proves nothing");
    let out = deactivate();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::metadata(LOCK).unwrap().mode() & 0o7777, 0o600);
    assert!(!foreign_lock().success());

    for bits in [0o600, 0o644] {
        std::os::unix::fs::chown(LOCK, Some(65534), Some(65534)).unwrap();
        mode(bits);
        assert_human_refusal(
            &deactivate(),
            &format!(
                "✗ Cannot use the lock file {LOCK}: it belongs to uid 65534, not to uid 0.\n  \
                 Nothing was changed. While no e2sp runs, remove what is at that path (e2sp makes \
                 a new file); its directory must exist and be writable.\n"
            ),
        );
        let metadata = std::fs::metadata(LOCK).unwrap();
        assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (65534, bits));
    }
    std::fs::remove_file(LOCK).unwrap();
    assert!(deactivate().status.success());
    let metadata = std::fs::metadata(LOCK).unwrap();
    assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (0, 0o600));
}
