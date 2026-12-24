//! Contract tests of `--json`: what a program that starts e2sp can rely on
//! (`docs/plans/json-output.md`, "Contract tests"). Every document goes through
//! the strict reader in `support/json.rs`.

/// Strict reader of the document.
#[path = "support/json.rs"]
mod json;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use json::{Document, ListResult, Site, document};
use support::{e2e_image_or_skip, fixture_or_skip, root_test_lock};

/// The e2sp binary under test.
const E2SP: &str = env!("CARGO_BIN_EXE_e2sp");

/// Where nginx loads the site configs from.
const CONF_D: &str = "/etc/nginx/conf.d";

/// `result` of a run that must have none.
type NoResult = serde_json::Value;

/// Starts `e2sp <args>` with the given streams.
fn start(args: &[&str], stdout: impl Into<Stdio>, stderr: impl Into<Stdio>) -> Child {
    let mut command = Command::new(E2SP);
    command.args(args).stdout(stdout).stderr(stderr);
    command.spawn().unwrap()
}

/// Runs `e2sp <args>`.
fn e2sp(args: &[&str]) -> Output {
    let child = start(args, Stdio::piped(), Stdio::piped());
    child.wait_with_output().unwrap()
}

/// What a run printed to stderr.
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The code of a refused run that touched nothing.
fn refusal(document: Document<NoResult>) -> String {
    assert_eq!(document.result, None);
    assert!(document.warnings.is_empty());
    let error = document.error.expect("error");
    assert_eq!(error.state, "unchanged");
    assert!(error.recovery.is_empty() && error.rollback.is_none());
    error.code
}

/// Whether the tests run as root (then `list` works).
fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

// ===== The strict reader =====

/// A valid document must fail as soon as any field is missing or unknown.
#[test]
fn strict_reader_refuses_missing_and_unknown_fields() {
    let valid = serde_json::json!({
        "schema_version": 1, "e2sp_version": "0", "command": null, "ok": false,
        "result": {"sites": [{
            "name": "a", "active": true, "managed": false, "symlink": false,
            "ssl": null, "has_wordpress": null, "php_version": null,
        }]},
        "error": {
            "code": "x", "message": "x", "details": [], "state": "x", "recovery": [],
            "rollback": [{"step": "x", "ok": true, "message": null}],
        },
        "warnings": [{"code": "x", "path": null, "message": "x"}],
    });
    let accepted = |value: &serde_json::Value| {
        serde_json::from_value::<Document<ListResult>>(value.clone()).is_ok()
    };
    assert!(accepted(&valid));
    for object in [
        "",
        "/result",
        "/result/sites/0",
        "/error",
        "/error/rollback/0",
        "/warnings/0",
    ] {
        let fields = valid.pointer(object).unwrap().as_object().unwrap();
        for field in fields.keys() {
            let mut missing = valid.clone();
            let changed = missing.pointer_mut(object).unwrap();
            changed.as_object_mut().unwrap().remove(field);
            assert!(!accepted(&missing), "{object}/{field} missing");
        }
        let mut unknown = valid.clone();
        unknown.pointer_mut(object).unwrap()["new"] = true.into();
        assert!(!accepted(&unknown), "unknown field in {object}");
    }
}

// ===== Without root =====

/// The document is alone on stdout; the banner goes to stderr, never coloured.
#[test]
fn not_root_is_a_document() {
    if is_root() {
        return;
    }
    let mut command = Command::new(E2SP);
    let out = command.args(["list", "--json"]).env("CLICOLOR_FORCE", "1");
    let out = out.output().unwrap();
    let document = document(&out);
    assert_eq!(document.command.as_deref(), Some("list"));
    assert_eq!(refusal(document), "not_root");
    let log = stderr(&out);
    assert!(log.contains("ELEVATED PRIVILEGES REQUIRED"), "{log}");
    assert!(!log.contains('\u{1b}'), "{log}");
}

/// The arguments `command` requires, by the usage line of its `--help`: a value
/// that fits each.
fn required_values(command: &str) -> Vec<&'static str> {
    let help = String::from_utf8(e2sp(&[command, "--help"]).stdout).unwrap();
    let usage = help.lines().find(|line| line.starts_with("Usage: "));
    let required = usage.expect("usage").matches('<').count();
    vec!["contract.e2sp.test"; required]
}

/// A new command without `--json`, or one that does not answer with a document
/// of its name, fails here.
#[test]
fn every_command_answers_with_a_document() {
    if is_root() {
        return; // It would really run them.
    }
    for command in json::commands(E2SP) {
        let args = [&[&*command], &*required_values(&command), &["--json"]].concat();
        let document = document(&e2sp(&args));
        assert_eq!(document.command.as_deref(), Some(&*command));
        assert_eq!(refusal(document), "not_root", "{args:?}");
    }
}

/// Its flag is refused like any unknown one. Fails once a command gets `--json`: then
/// take it out of the list, so that all other tests cover it.
#[test]
fn a_command_without_json_refuses_the_flag() {
    for command in json::WITHOUT_JSON {
        let out = e2sp(&[command, "--json"]);
        assert_eq!(refusal(document(&out)), "usage", "{command}");
        assert!(stderr(&out).contains("unexpected argument '--json'"));
    }
}

/// Whatever clap rejects before a `--`, `--json` itself included. A flag that
/// does not go with `--json` is among them.
#[test]
fn usage_errors_are_documents() {
    let hostile = "\u{1b}[31m\"\\\u{202e}\u{7}";
    for args in [
        &["list", "--json=x"][..],
        &["list", "--json="],
        &["list", "--json", "--json"],
        &["list", "--json", "extra"],
        &["list", "--json", "--", "extra"],
        &["list", hostile, "--json"],
        &["--json"],
        &["--json", "list"],
        &["frobnicate", "--json"],
        &["spawn", "--json"],
        &["spawn", "x.e2sp.test", "--php", "abc", "--json"],
        &["update", "x.e2sp.test", "--profile", "qa", "--json"],
    ] {
        let out = e2sp(args);
        assert_eq!(refusal(document(&out)), "usage", "{args:?}");
        assert!(stderr(&out).contains("error: "), "{args:?}: {out:?}");
    }
}

#[test]
fn usage_error_with_an_argument_that_is_not_utf8() {
    let mut command = Command::new(E2SP);
    command.args(["list", "--json"]);
    let out = command.arg(OsStr::from_bytes(b"\xff")).output().unwrap();
    assert_eq!(refusal(document(&out)), "usage");
}

/// `--json` after `--` is a value, and help and version stay text.
#[test]
fn text_answers_stay_text() {
    let out = e2sp(&["list", "--", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "{out:?}");
    for args in [
        &["list", "--json", "--help"][..],
        &["--help", "--json"],
        &["--version", "--json"],
    ] {
        let out = e2sp(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(!out.stdout.is_empty() && out.stderr.is_empty(), "{args:?}");
        assert!(!out.stdout.starts_with(b"{"), "{args:?}: {out:?}");
    }
}

/// A stdout that takes nothing: a full disk, and a pipe without a reader.
fn unwritable() -> [(&'static str, Stdio); 2] {
    let full = File::options().write(true).open("/dev/full").unwrap();
    let (_reader, writer) = std::io::pipe().unwrap();
    [("full disk", full.into()), ("no reader", writer.into())]
}

/// Exit 3 whatever the run would end with, and stderr says why.
fn assert_loss_is_reported(args: &[&str]) {
    for (name, stdout) in unwritable() {
        let out = start(args, stdout, Stdio::piped());
        let out = out.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{args:?}, {name}: {out:?}");
        let log = stderr(&out);
        assert!(log.contains("could not be written"), "{name}: {log}");
    }
}

#[test]
fn a_lost_document_is_reported() {
    assert_loss_is_reported(&["list", "--json"]);
    assert_loss_is_reported(&["list", "--json=x"]);
}

/// Nobody reads the log: the document is complete all the same.
#[test]
fn an_unwritable_log_does_not_harm_the_document() {
    for (name, log) in unwritable() {
        let out = start(&["list", "--json=x"], Stdio::piped(), log);
        let out = out.wait_with_output().unwrap();
        assert_eq!(refusal(document(&out)), "usage", "{name}");
    }
}

/// Descriptors closed at start (`>&-`): std opens /dev/null in their place, so
/// no descriptor the run opens later can be taken for a standard stream.
#[test]
fn closed_descriptors() {
    let run = |redirect: &str| {
        let script = format!("exec \"$@\" {redirect}");
        let mut command = Command::new("sh");
        command.args(["-c", &script, "sh", E2SP, "list", "--json=x"]);
        command.output().unwrap()
    };
    for redirect in ["<&-", "2>&-", "<&- 2>&-"] {
        assert_eq!(refusal(document(&run(redirect))), "usage", "{redirect}");
    }
    for redirect in [">&-", "<&- >&- 2>&-"] {
        let out = run(redirect);
        assert_eq!(out.status.code(), Some(2), "{redirect}");
        assert!(out.stdout.is_empty());
    }
    let log = stderr(&run(">&-"));
    assert!(log.contains("unexpected value"), "{log}");
    assert!(!log.contains("schema_version"), "{log}");
}

/// A full pipe: writing to it blocks or, with `O_NONBLOCK` in `flags`, fails.
fn full_pipe(flags: libc::c_int) -> (std::io::PipeReader, std::io::PipeWriter) {
    let (reader, writer) = std::io::pipe().unwrap();
    let set_flags = |flags: libc::c_int| {
        // SAFETY: changes the status flags of an open descriptor.
        assert_eq!(
            unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, flags) },
            0
        );
    };
    set_flags(libc::O_NONBLOCK);
    let full = loop {
        if let Err(e) = (&writer).write(&[b'x'; 4096]) {
            break e;
        }
    };
    assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);
    set_flags(flags);
    (reader, writer)
}

/// Starts `e2sp <args>` with every signal at its default: under `nohup` or in
/// the background of a script, the tests inherit ignored ones.
fn start_with_default_signals(
    args: &[&str],
    stdout: impl Into<Stdio>,
    log: impl Into<Stdio>,
) -> Child {
    use nix::sys::signal::{SigHandler, SigSet, Signal, signal};
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(E2SP);
    command.args(args).stdout(stdout).stderr(log);
    let reset = || {
        for name in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            // SAFETY: installs no handler.
            unsafe { signal(name, SigHandler::SigDfl) }?;
        }
        Ok(SigSet::empty().thread_set_mask()?)
    };
    // SAFETY: `reset` only makes async-signal-safe calls (sigaction,
    // pthread_sigmask) and does not allocate.
    unsafe { command.pre_exec(reset) };
    command.spawn().unwrap()
}

/// Waits for `child`, whose output fits its pipe. Kills it after 20 s, which
/// shows as `SIGKILL` in the result.
fn wait_or_kill(mut child: Child) -> Output {
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().unwrap()
}

/// Killed in the middle of the run (blocked on its log): no document at all,
/// and the caller sees the signal.
#[test]
fn a_signal_leaves_stdout_empty() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGKILL] {
        let (_reader, log) = full_pipe(0);
        let child = start_with_default_signals(&["list", "--json"], Stdio::piped(), log);
        let fd = |n| std::fs::read_link(format!("/proc/{}/fd/{n}", child.id())).ok();
        let started = Instant::now();
        // Its stdout is switched to the log: e2sp runs.
        while fd(1).is_none() || fd(1) != fd(2) {
            assert!(started.elapsed() < Duration::from_secs(20), "not switched");
            std::thread::sleep(Duration::from_millis(5));
        }
        let pid = i32::try_from(child.id()).unwrap();
        // SAFETY: `pid` is our own child, not waited for yet.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        let out = wait_or_kill(child);
        assert_eq!(out.status.signal(), Some(signal), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
    }
}

/// CPU time `child` used, in clock ticks (10 ms).
fn cpu_ticks(child: &Child) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
    let after_name = stat.rsplit_once(") ").unwrap().1;
    let fields: Vec<&str> = after_name.split(' ').collect();
    // utime and stime: fields 14 and 15, the name is the 2nd.
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

/// Starts a run whose document finds no room on its non-blocking stdout, with
/// every signal at its default. Returns it while it waits, with the reader.
fn waiting_for_room() -> (std::io::PipeReader, Child) {
    let (reader, stdout) = full_pipe(libc::O_NONBLOCK);
    let mut child = start_with_default_signals(&["list", "--json=x"], stdout, Stdio::null());
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "did not wait");
    (reader, child)
}

/// Whoever starts e2sp may make its pipe non-blocking (node.js does): a slow
/// reader still gets the whole document, and waiting costs nothing.
#[test]
fn a_non_blocking_stdout_gets_the_whole_document() {
    let (mut reader, mut child) = waiting_for_room();
    assert!(cpu_ticks(&child) < 10, "busy while waiting");
    let mut stdout = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut stdout).unwrap();
    let start = stdout.iter().position(|&byte| byte != b'x').unwrap();
    let out = Output {
        status: child.wait().unwrap(),
        stdout: stdout.split_off(start),
        stderr: Vec::new(),
    };
    assert_eq!(refusal(document(&out)), "usage");
}

/// While e2sp waits for room, a reader that leaves or a signal ends it.
#[test]
fn waiting_for_room_can_be_ended() {
    let (reader, child) = waiting_for_room();
    drop(reader);
    assert_eq!(wait_or_kill(child).status.code(), Some(3));

    let (_reader, child) = waiting_for_room();
    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY: `pid` is our own child, not waited for yet.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    assert_eq!(wait_or_kill(child).status.signal(), Some(libc::SIGTERM));
}

/// Text for people has limits; an argument can be far longer.
#[test]
fn a_huge_argument_is_cut_in_the_document() {
    let huge = "\u{1f600}\n".repeat(20_000);
    let out = e2sp(&["list", "--json", &huge]);
    assert!(out.stdout.len() < 200_000, "{} bytes", out.stdout.len());
    let document: Document<NoResult> = document(&out);
    let error = document.error.unwrap();
    assert_eq!(error.details.last().unwrap(), "[truncated]");
    let one_line = "\u{1f600}".repeat(20_000);
    let out = e2sp(&["list", "--json", &one_line]);
    let document: Document<NoResult> = json::document(&out);
    let message = document.error.unwrap().message;
    assert!(message.len() <= 4096 && message.ends_with("\u{1f600} [truncated]"));
}

// ===== As root, in the Docker e2e image =====
// Only there: the tests compare the whole list and hide the real config
// directory. Nothing reloads nginx meanwhile, so it never sees the files.

/// Marker comments e2sp writes into the configs it manages.
const HTTP_MARKER: &str = "######E2SP-HTTP-CONFIGURATION######";

/// See [`HTTP_MARKER`].
const HTTPS_MARKER: &str = "######E2SP-HTTPS-CONFIGURATION######";

/// [`e2e_image_or_skip`] with the reason above.
fn image_or_skip(test: &str) -> bool {
    e2e_image_or_skip(test, "it needs a host without other sites")
}

/// Path a test creates; removed on drop, also after a panic.
struct TestPath(PathBuf);

impl TestPath {
    /// Creates `<conf.d>/<name>` with `content`. Panics if it exists.
    fn config(name: impl AsRef<OsStr>, content: &[u8]) -> Self {
        let path = Path::new(CONF_D).join(name.as_ref());
        let mut file = File::create_new(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let guard = Self(path);
        file.write_all(content).unwrap();
        guard
    }

    /// Creates the dangling symlink `<conf.d>/<name>`.
    fn symlink(name: &str) -> Self {
        let path = Path::new(CONF_D).join(name);
        std::os::unix::fs::symlink("/nonexistent/e2sp", &path).unwrap();
        Self(path)
    }

    /// Creates `/var/www/html/<site>` with an empty `wp-config.php`.
    fn wordpress(site: &str) -> Self {
        let path = Path::new("/var/www/html").join(site);
        std::fs::create_dir(&path).unwrap();
        let guard = Self(path);
        std::fs::write(guard.0.join("wp-config.php"), "").unwrap();
        guard
    }
}

impl Drop for TestPath {
    /// Removes the path, best effort.
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = std::fs::remove_dir_all(&self.0);
        } else {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// A row of an inspected (managed) or, with `None`, not inspected config:
/// `(ssl, has_wordpress, php_version)`.
fn site(name: &str, active: bool, inspected: Option<(bool, bool, Option<&str>)>) -> Site {
    Site {
        name: name.into(),
        active,
        managed: inspected.is_some(),
        symlink: false,
        ssl: inspected.map(|(ssl, _, _)| ssl),
        has_wordpress: inspected.map(|(_, wordpress, _)| wordpress),
        php_version: inspected.and_then(|(_, _, php)| php.map(str::to_string)),
    }
}

/// Runs `list --json`, which must succeed.
fn list() -> (Document<ListResult>, Output) {
    let out = e2sp(&["list", "--json"]);
    let document = document(&out);
    assert!(document.ok, "{document:?}");
    assert_eq!(document.command.as_deref(), Some("list"));
    (document, out)
}

/// Every kind of site, sorted, next to files that are no sites or try to break
/// the document. The log is what `list` prints for people.
#[test]
#[ignore]
fn list_shows_every_site_and_names_skipped_files_as_root() {
    let _root = root_test_lock();
    let test = "list_shows_every_site_and_names_skipped_files_as_root";
    if !image_or_skip(test) {
        return;
    }
    let fixture = fixture_or_skip(test).expect("fixture in the e2e image");
    let ssl = format!(
        "{HTTP_MARKER}\n{HTTPS_MARKER}\nserver {{\nfastcgi_pass unix:/var/run/php/php8.3-fpm.sock;\n}}\n"
    );
    let no_php = format!("{HTTP_MARKER}\nserver {{\n}}\n");
    let hand_written = b"server {\n# \"}],\"ok\":false,\\u0000 \x1b[31m\x00\n}\n";
    let long = "a".repeat(250);
    let _files = [
        TestPath::config("json-b.e2sp.test.conf.deactivated", no_php.as_bytes()),
        TestPath::config("json-b.e2sp.test.conf", ssl.as_bytes()),
        TestPath::wordpress("json-b.e2sp.test"),
        TestPath::config("json-a.e2sp.test.conf", hand_written),
        TestPath::symlink("json-c.e2sp.test.conf"),
        TestPath::config("json-brace.e2sp.test.conf", b"server\n{\n}\n"),
        // Not listed:
        TestPath::config("json-d.e2sp.test.conf", b"server {\n# \xff\xfe\n}\n"),
        TestPath::config("json-e.e2sp.test.conf", b"gzip on;\n"),
        TestPath::config("\u{1}\"\\\n\u{1b}]0;t\u{7}\u{202e}{.conf", b"server{}"),
        TestPath::config(OsString::from_vec(b"\xff\xc3.conf".to_vec()), b"server{}"),
        TestPath::config(format!("{long}.conf"), b"server {\n}\n"),
        TestPath::config("json-notes.txt", b"server {\n}\n"),
    ];

    let (document, out) = list();
    let mut link = site("json-c.e2sp.test", true, None);
    link.symlink = true;
    let sites = [
        site("json-a.e2sp.test", true, None),
        site("json-b.e2sp.test", true, Some((true, true, Some("8.3")))),
        site("json-b.e2sp.test", false, Some((false, true, None))),
        site("json-brace.e2sp.test", true, None),
        link,
        site(&fixture.site, true, Some((false, true, Some("8.5")))),
    ];
    assert_eq!(document.result.unwrap().sites, sites);

    let messages: Vec<&str> = document
        .warnings
        .iter()
        .map(|warning| warning.message.as_str())
        .collect();
    let skipped = |name: &str, why: &str| format!("'{CONF_D}/{name}' is not listed: {why}");
    let bad_name = "its name is not a valid site name";
    let not_text = "it cannot be read: stream did not contain valid UTF-8";
    assert_eq!(
        messages,
        [
            skipped("\"\\ \\u{202e}{.conf", bad_name),
            skipped(&format!("{long}.conf"), bad_name),
            skipped("json-d.e2sp.test.conf", not_text),
            skipped("json-e.e2sp.test.conf", "it has no `server` block"),
            skipped("\u{fffd}\u{fffd}.conf", bad_name),
        ]
    );

    let codes_and_paths: Vec<_> = document
        .warnings
        .iter()
        .map(|warning| (warning.code.as_str(), warning.path.as_deref().unwrap()))
        .collect();
    let path = |name: &str| format!("{CONF_D}/{name}");
    assert_eq!(
        codes_and_paths,
        [
            // Exact, unlike the message.
            (
                "config_name_invalid",
                &*path("\u{1}\"\\\n\u{1b}]0;t\u{7}\u{202e}{.conf")
            ),
            ("config_name_invalid", &*path(&format!("{long}.conf"))),
            ("config_unreadable", &*path("json-d.e2sp.test.conf")),
            ("config_not_a_site", &*path("json-e.e2sp.test.conf")),
            ("config_name_invalid", &*path("\u{fffd}\u{fffd}.conf")),
        ]
    );

    let human = e2sp(&["list"]);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(stderr(&out), String::from_utf8(human.stdout).unwrap());
    assert_eq!(e2sp(&["list", "--json"]).stdout, out.stdout, "same again");
    assert_loss_is_reported(&["list", "--json"]);
}

/// Hides the config directory while it exists.
struct HiddenConfD;

impl HiddenConfD {
    /// Where it is meanwhile.
    const ASIDE: &str = "/etc/nginx/conf.d.e2sp-test";

    /// Moves it aside.
    fn hide() -> Self {
        assert!(!Path::new(Self::ASIDE).exists());
        Self::move_directory(CONF_D, Self::ASIDE);
        Self
    }

    /// `mv`, which copies if needed: overlayfs cannot rename a directory of
    /// the image.
    fn move_directory(from: &str, to: &str) {
        let status = Command::new("mv").args(["-T", from, to]).status();
        assert!(status.unwrap().success(), "mv {from} {to}");
    }
}

impl Drop for HiddenConfD {
    /// Puts it back, over whatever file a failed test left there.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(CONF_D);
        Self::move_directory(Self::ASIDE, CONF_D);
    }
}

/// `list` fails, with and without `--json`, and says `why`.
fn assert_unreadable_conf_d(why: &str) {
    let out = e2sp(&["list", "--json"]);
    assert_eq!(refusal(document(&out)), "filesystem_failed");
    let human = e2sp(&["list"]);
    assert_eq!(human.status.code(), Some(1));
    assert!(human.stdout.is_empty(), "{human:?}");
    assert_eq!(human.stderr, out.stderr);
    assert!(stderr(&human).contains(why), "{human:?}");
}

/// Only a directory that does not exist is an empty list with a warning.
#[test]
#[ignore]
fn list_without_a_config_directory_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("list_without_a_config_directory_as_root") {
        return;
    }
    let hidden = HiddenConfD::hide();
    let (document, _) = list();
    let _ = std::fs::write(CONF_D, "");
    assert_unreadable_conf_d("Not a directory");
    std::fs::remove_file(CONF_D).unwrap();
    std::os::unix::fs::symlink(CONF_D, CONF_D).unwrap();
    assert_unreadable_conf_d("symbolic link");
    std::fs::remove_file(CONF_D).unwrap();
    drop(hidden);
    assert_eq!(document.result.unwrap().sites, []);
    let codes: Vec<&str> = document.warnings.iter().map(|w| w.code.as_str()).collect();
    assert_eq!(codes, ["conf_dir_missing"]);
    assert_eq!(document.warnings[0].path.as_deref(), Some(CONF_D));
}

/// Takes all permissions from a path; puts them back on drop.
struct NoAccess<'a>(&'a Path, std::fs::Permissions);

impl<'a> NoAccess<'a> {
    /// `chmod 000`.
    fn to(path: &'a Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let guard = Self(path, std::fs::metadata(path).unwrap().permissions());
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o000)).unwrap();
        guard
    }
}

impl Drop for NoAccess<'_> {
    /// Restores the permissions.
    fn drop(&mut self) {
        std::fs::set_permissions(self.0, self.1.clone()).unwrap();
    }
}

/// `list --json` as a root that file permissions apply to.
fn list_without_override() -> Output {
    let mut command = Command::new("setpriv");
    command.args(["--bounding-set", "-dac_override,-dac_read_search"]);
    command.args([E2SP, "list", "--json"]).output().unwrap()
}

/// One unreadable config is a warning, an unreadable directory an error.
#[test]
#[ignore]
fn list_without_permission_to_read_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("list_without_permission_to_read_as_root") {
        return;
    }
    let config = TestPath::config("json-locked.e2sp.test.conf", b"server {\n}\n");
    {
        let _locked = NoAccess::to(&config.0);
        let document: Document<ListResult> = document(&list_without_override());
        assert!(document.ok);
        let [warning] = &document.warnings[..] else {
            panic!("{document:?}");
        };
        assert_eq!(warning.code, "config_unreadable");
        assert!(warning.message.contains("Permission denied"));
    }
    let _locked = NoAccess::to(Path::new(CONF_D));
    let out = list_without_override();
    assert_eq!(refusal(document(&out)), "filesystem_failed");
    let log = stderr(&out);
    assert!(log.starts_with("✗ Failed to read Nginx configuration"));
}
