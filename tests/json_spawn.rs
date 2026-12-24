//! `spawn --json` (`docs/plans/json-output.md`, J2.2): what a program gets on
//! stdout for each way a spawn can end, and that passwords are nowhere else.
//!
//! Every document goes through the strict reader in `support/json.rs`. Some are
//! also compared byte for byte, together with the log, with
//! `tests/golden/json/spawn/<case>.{stdout,stderr}` (rules: `support/golden.rs`).
//! The other failures are the golden cases of `human_golden.rs`, which pin their
//! text; here only code, state and rollback count.

/// Golden-file comparison.
#[path = "support/golden.rs"]
mod golden;
/// Strict reader of the document.
#[path = "support/json.rs"]
mod json;
/// Runs, guards and failures shared with `human_golden.rs`.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nix::sys::signal::Signal;

use golden::{directory_problems, golden_test};
use json::{Document, PasswordSource, SpawnResult, User, Wordpress};
use spawn_env::*;
use support::{CHALLENGE_PARENT, CHALLENGE_ROOT, WithoutChallengeDir};
use support::{e2e_image_or_skip, fake_acme_or_skip, root_test_lock, write_executable};

/// The golden files (see `golden_dir` in `human_golden.rs`).
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/json/spawn")
}

/// Parses the document of a `spawn` that got past the command line.
fn document(out: &Output) -> Document<SpawnResult> {
    let document: Document<SpawnResult> = json::document(out);
    assert_eq!(document.command.as_deref(), Some("spawn"));
    if !document.ok {
        assert_eq!(document.result, None);
    }
    document
}

/// The result of a spawn that must have worked.
fn created(document: Document<SpawnResult>) -> SpawnResult {
    assert_eq!(document.error, None);
    document.result.expect("result")
}

/// The codes of the document's warnings, in order.
fn warning_codes(document: &Document<SpawnResult>) -> Vec<&str> {
    let codes = document.warnings.iter().map(|w| w.code.as_str());
    codes.collect()
}

/// What stderr got.
fn log(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("UTF-8")
}

/// Asserts a refusal with `code` that changed nothing. Its message is in the
/// log too.
fn assert_refused(out: &Output, code: &str) -> Document<SpawnResult> {
    let document = document(out);
    let error = document.error.as_ref().expect("error");
    assert_eq!((&*error.code, &*error.state), (code, "unchanged"));
    assert!(error.recovery.is_empty() && error.rollback.is_none());
    let log = log(out);
    assert!(log.contains(&error.message), "{log}");
    document
}

/// Asserts a failure with `code` after which everything was undone by exactly
/// the steps `rollback`, in this order.
fn assert_rolled_back(out: &Output, code: &str, rollback: &[&str]) -> Document<SpawnResult> {
    let document = document(out);
    let error = document.error.as_ref().expect("error");
    assert_eq!(
        (&*error.code, &*error.state),
        (code, "rolled_back"),
        "{error:?}"
    );
    assert!(error.recovery.is_empty(), "{error:?}");
    let steps = error.rollback.as_ref().expect("rollback");
    assert!(steps.iter().all(|s| s.ok && s.message.is_none()));
    let names: Vec<&str> = steps.iter().map(|s| s.step.as_str()).collect();
    assert_eq!(names, rollback, "{code}");
    let log = log(out);
    assert!(log.contains(&error.message), "{log}");
    document
}

// ===== Without root =====

/// Every golden file belongs to exactly one case of this file, and none holds
/// a generated password.
#[test]
fn golden_directory_matches_the_cases() {
    let problems = directory_problems(&golden_dir(), include_str!("json_spawn.rs"));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A field that is missing or unknown must fail the strict reader.
#[test]
fn strict_reader_refuses_missing_and_unknown_fields() {
    let valid = serde_json::json!({
        "site": "a", "url": "a", "docroot": "a", "nginx_config": "a",
        "php_version": "8.5", "ssl": true,
        "wordpress": {
            "installed": null, "profile": null, "login_url": "a",
            "database": {"name": "a", "user": "a", "host": "a"},
            "users": [{
                "username": "a", "email": "a", "role": "a", "password": "a",
                "password_source": "generated", "created": null,
            }],
        },
    });
    let accepted =
        |value: &serde_json::Value| serde_json::from_value::<SpawnResult>(value.clone()).is_ok();
    assert!(accepted(&valid));
    let objects = [
        "",
        "/wordpress",
        "/wordpress/database",
        "/wordpress/users/0",
    ];
    for object in objects {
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

#[test]
fn not_root_is_a_document() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let args = ["spawn", "json.e2sp.test", "--ssl", "--setup", "--json"];
    let out = e2sp_coloured(&args);
    let document = document(&out);
    let error = document.error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("not_root", "unchanged"));
    let log = log(&out);
    assert!(log.contains("ELEVATED PRIVILEGES REQUIRED"), "{log}");
    assert!(!log.contains('\u{1b}'), "{log}");

    let lost = into_full_disk(&args);
    assert_eq!(lost.status.code(), Some(3));
    let log = self::log(&lost);
    assert!(log.contains("could not be written"), "{log}");
}

#[test]
fn usage_errors_are_documents() {
    for flags in [
        &["--no-wp", "--setup"][..],
        &["--profile", "qa"],
        &["--php", "8"],
        &["--json"],
    ] {
        let args = [&["spawn", "json.e2sp.test", "--json"], flags].concat();
        let document: Document<SpawnResult> = json::document(&e2sp(&args));
        assert_eq!(document.error.unwrap().code, "usage", "{flags:?}");
    }
}

// ===== Tools of the root tests =====

/// Runs `e2sp <args>` on a pipe whose reader has left.
fn into_closed_pipe(args: &[&str]) -> Output {
    let (_, writer) = std::io::pipe().unwrap();
    run_into(args, &[], writer)
}

/// [`e2e_image_or_skip`] for tests that replace programs or write the config.
fn image_or_skip(test: &str) -> bool {
    e2e_image_or_skip(test, "it replaces programs and the config of the host")
}

/// [`image_or_skip`] for tests that also request certificates.
fn image_with_acme_or_skip(test: &str) -> bool {
    image_or_skip(test) && fake_acme_or_skip(test)
}

/// Stands in for WP-CLI: records the arguments, environment and stdin of every
/// call, then passes it on to the real one. So a test knows the passwords even
/// when e2sp loses or drops them. The real phar is back on drop.
struct RecordingWpCli {
    /// Holds the record.
    dir: tempfile::TempDir,
}

/// One recorded call.
#[derive(serde::Deserialize)]
struct WpCliCall {
    /// Arguments and environment.
    visible: String,
    /// The command, e.g. `user create`.
    command: String,
    /// What it read.
    stdin: String,
}

impl RecordingWpCli {
    /// Installs the script. A call of `fails` (e.g. `user create`; empty: none)
    /// quotes its stdin on stderr and stdout, then on stderr all that was read
    /// so far, whole and with a colour code and a NUL inside, and fails. On
    /// stderr as WP-CLI has the values: without the line end.
    fn install(fails: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o755)).unwrap();
        let record = dir.path().join("calls");
        std::fs::write(&record, "").unwrap();
        // www-data appends to it.
        std::fs::set_permissions(&record, PermissionsExt::from_mode(0o666)).unwrap();
        let script = format!(
            r#"<?php
$stdin = stream_get_contents(STDIN);
$args = array_slice($argv, 1);
$words = array_values(array_filter($args, fn($arg) => $arg[0] !== '-'));
$command = implode(' ', array_slice($words, 0, 2));
$call = ['visible' => print_r([$argv, getenv()], true), 'command' => $command, 'stdin' => $stdin];
file_put_contents('{0}', json_encode($call, JSON_THROW_ON_ERROR) . "\n", FILE_APPEND);
if ($command === '{fails}') {{
    echo $stdin;
    fwrite(STDERR, "Error: injected for '" . rtrim($stdin, "\n") . "'\n");
    foreach (file('{0}') as $call) {{
        $seen = rtrim(json_decode($call)->stdin, "\n");
        fwrite(STDERR, "Seen: '$seen'\n");
        $halves = str_split($seen, 9);
        fwrite(STDERR, "Halves: '" . implode("\e[0m", $halves) . "' '" . implode("\0", $halves) . "'\n");
    }}
    exit(1);
}}
$child = proc_open([PHP_BINARY, '{REAL_WP_CLI}', ...$args], [['pipe', 'r'], STDOUT, STDERR], $pipes);
fwrite($pipes[0], $stdin);
fclose($pipes[0]);
exit(proc_close($child));
"#,
            record.display()
        );
        assert!(!Path::new(REAL_WP_CLI).exists(), "{REAL_WP_CLI} exists");
        std::fs::rename(WP_CLI, REAL_WP_CLI).unwrap();
        let guard = Self { dir };
        write_executable(Path::new(WP_CLI), script.as_bytes(), 0o755);
        guard
    }

    /// Every call so far.
    fn calls(&self) -> Vec<WpCliCall> {
        let record = std::fs::read_to_string(self.dir.path().join("calls")).unwrap();
        let calls = record.lines().map(serde_json::from_str);
        calls.collect::<Result<_, _>>().unwrap()
    }

    /// The passwords sent to WP-CLI: the administrator's, then the second
    /// user's.
    fn passwords(&self) -> Vec<String> {
        let sets_password =
            |call: &WpCliCall| ["core install", "user create"].contains(&call.command.as_str());
        let calls = self.calls().into_iter().filter(sets_password);
        calls
            .map(|call| call.stdin.strip_suffix('\n').unwrap().to_string())
            .collect()
    }
}

impl Drop for RecordingWpCli {
    /// Puts the real phar back over the script.
    fn drop(&mut self) {
        if let Err(e) = std::fs::rename(REAL_WP_CLI, WP_CLI) {
            eprintln!("cannot restore {WP_CLI}: {e}");
        }
    }
}

/// Calls `run` and collects meanwhile the command line and environment of
/// every process of the host, as any local user (or root) could.
fn watching_processes(run: impl FnOnce() -> Output) -> (Output, BTreeSet<Vec<u8>>) {
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let mut seen = BTreeSet::new();
            while !done.load(Ordering::Relaxed) {
                for process in std::fs::read_dir("/proc").unwrap().flatten() {
                    for file in ["cmdline", "environ"] {
                        // Fails for processes that have just ended.
                        seen.extend(std::fs::read(process.path().join(file)));
                    }
                }
                std::thread::sleep(Duration::from_millis(3));
            }
            seen
        });
        let out = run();
        done.store(true, Ordering::Relaxed);
        (out, watcher.join().unwrap())
    })
}

/// Whether `text` contains `secret`.
fn contains(text: &[u8], secret: &str) -> bool {
    text.windows(secret.len())
        .any(|part| part == secret.as_bytes())
}

/// Files of the host that contain `secret`, `except` for a directory name and
/// the repo and build directory: the tests know some secrets themselves, and
/// both may lie in a searched directory.
fn files_with(secret: &str, except: &Path) -> String {
    let except = except.file_name().unwrap().to_str().unwrap();
    let out = Command::new("grep")
        .args(["-rlF", "-D", "skip"])
        .arg(format!("--exclude-dir={except}"))
        .args(["-e", secret])
        .args(["/etc", "/var", "/root", "/tmp", "/run", "/usr/local"])
        .output()
        .unwrap();
    let build = Path::new(E2SP).parent().unwrap();
    let own = [Path::new(env!("CARGO_MANIFEST_DIR")), build];
    let found = String::from_utf8(out.stdout).unwrap();
    let of_the_host = |file: &&str| !own.iter().any(|dir| Path::new(file).starts_with(dir));
    found
        .lines()
        .filter(of_the_host)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Asserts that a run left none of `secrets` in its log, in the arguments or
/// environment of a process, or in a file.
fn assert_secrets_are_nowhere(
    secrets: &[String],
    out: &Output,
    processes: &BTreeSet<Vec<u8>>,
    wp_cli: &RecordingWpCli,
) {
    let site_seen = |text: &Vec<u8>| contains(text, "--prompt=admin_password");
    assert!(processes.iter().any(site_seen), "the watcher saw no WP-CLI");
    for secret in secrets {
        // The messages must not quote the secret either.
        assert!(!contains(&out.stderr, secret), "in the log");
        let shown = processes.iter().any(|text| contains(text, secret));
        assert!(!shown, "in the arguments or environment of a process");
        for call in wp_cli.calls() {
            assert!(!call.visible.contains(secret), "in {}", call.command);
        }
        assert_eq!(files_with(secret, wp_cli.dir.path()), "");
    }
}

/// Asserts that `user` can log in with the returned password, and only with
/// that, and has the returned role and address.
fn assert_login_works(site: &Site, url: &str, user: &User) {
    assert_eq!(user.created, Some(true));
    for (field, value) in [("roles", &user.role), ("user_email", &user.email)] {
        let field = format!("--field={field}");
        let out = wp(site, &["user", "get", &user.username, &field]);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), value);
    }
    let check = ["user", "check-password", &user.username, &user.password];
    let check = wp(site, &[&check[..], &["--escape-chars"]].concat());
    assert!(check.status.success(), "{}: {check:?}", user.username);
    assert!(can_log_in(site, url, &user.username, &user.password));
    assert!(!can_log_in(site, url, &user.username, "wrong-password"));
}

/// What `spawn` must report about its WordPress.
fn assert_wordpress(site: &Site, result: &SpawnResult, profile: Option<&str>) {
    let Wordpress {
        installed,
        profile: used,
        login_url,
        database,
        ..
    } = result.wordpress.as_ref().expect("wordpress");
    assert_eq!(*installed, Some(profile.is_some()));
    assert_eq!(used.as_deref(), profile);
    assert_eq!(*login_url, format!("{}/wp-admin", result.url));
    assert_eq!(database.name, database_of(site));
    assert_eq!(
        (&*database.user, &*database.host),
        ("wordpress", "localhost")
    );
    let query = format!("USE {}", database.name);
    assert!(Database::sql(&query), "{} does not exist", database.name);
}

/// Name of the database of `site`.
fn database_of(site: &Site) -> String {
    format!("wp_{}", site.0.replace(['.', '-'], "_"))
}

/// Asserts that nothing of `site` is left.
fn assert_nothing_left(site: &Site) {
    Site::assert_absent(site.0);
    let query = format!("USE {}", database_of(site));
    assert!(!Database::sql(&query), "the database is left");
}

// ===== Success =====

/// Static sites, also with a certificate and with every warning a spawn can go
/// on with. A lost document changes nothing but the exit code.
#[test]
#[ignore]
fn spawn_static_sites_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_static_sites_as_root") {
        return;
    }
    let plain = Site::fresh("json-static.e2sp.test");
    let warned = Site::fresh("json-warned.e2sp.test");
    let args = ["spawn", plain.0, "--no-wp", "--json"];
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp(&args);
        golden.check("static", 0, &out);
        let result = created(document(&out));
        for path in [&result.docroot, &result.nginx_config] {
            assert!(Path::new(path).exists(), "{path}");
        }
        golden.check("name-taken", 1, &e2sp(&args));
        assert_refused(&e2sp(&args), "site_exists");

        // After the certificate, the sudo user vanishes, and a directory
        // appears where the default page belongs.
        const USER: &str = "json-gone";
        let useradd = Command::new("useradd").arg(USER).status();
        assert!(useradd.unwrap().success());
        let root = format!("/var/www/html/{}", warned.0);
        let nginx = Stubs::nginx(
            "-t",
            3,
            &format!("userdel {USER} && mkdir {root}/index.html"),
        );
        let args = ["spawn", warned.0, "--no-wp", "--ssl", "--json"];
        let env = [("PATH", &*nginx.path()), ("SUDO_USER", USER)];
        let out = e2sp_with(&args, &env);
        golden.check("static-ssl-warnings", 0, &out);
        let document = document(&out);
        let codes = ["ssl_ownership_failed", "index_not_created"];
        assert_eq!(warning_codes(&document), codes);
        let ssl_root = format!("/etc/nginx/ssl/{}", warned.0);
        assert_eq!(document.warnings[0].path, Some(ssl_root));
        assert_eq!(
            document.warnings[1].path,
            Some(format!("{root}/index.html"))
        );
        assert!(created(document).ssl);
    });
    for (name, run) in [
        (
            "json-full.e2sp.test",
            into_full_disk as fn(&[&str]) -> Output,
        ),
        ("json-closed.e2sp.test", into_closed_pipe),
    ] {
        let site = Site::fresh(name);
        let out = run(&["spawn", site.0, "--no-wp", "--json"]);
        assert_eq!(out.status.code(), Some(3));
        let log = log(&out);
        let lost = format!("  Site '{name}' was created and works; nothing is reverted.\n");
        assert!(log.ends_with(&lost), "{log}");
        assert!(Path::new(&format!("{CONF_D}/{name}.conf")).exists());
    }
}

/// WordPress without `--setup`: no users, and the login page is the wizard.
#[test]
#[ignore]
fn spawn_wordpress_without_setup_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_wordpress_without_setup_as_root") {
        return;
    }
    let site = Site::fresh("json-wizard.e2sp.test");
    let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = stubs.e2sp(&["spawn", site.0, "--php", "8.3", "--json"]);
        golden.check("wordpress", 0, &out);
        let result = created(document(&out));
        assert_wordpress(&site, &result, None);
        assert_eq!(result.wordpress.unwrap().users, []);
    });
}

/// Spawns `site` with the default profile, under umask 077. Asserts that both logins work with
/// the returned passwords, and that these are nowhere else.
fn spawn_with_logins(site: &Site, flags: &[&str]) -> Output {
    let args = [&["spawn", site.0, "--setup", "--json"], flags].concat();
    let wp_cli = RecordingWpCli::install("");
    let (out, processes) = watching_processes(|| e2sp_limited(&UMASK_077, &args, &[]));
    let result = created(document(&out));
    assert_wordpress(site, &result, Some("default"));
    let users = &result.wordpress.as_ref().unwrap().users;
    let logins: Vec<_> = users.iter().map(|u| (&*u.username, &*u.role)).collect();
    let expected = [("test", "administrator"), ("non-admin", "contributor")];
    assert_eq!(logins, expected);

    let passwords: Vec<String> = users.iter().map(|u| u.password.clone()).collect();
    assert_eq!(passwords, wp_cli.passwords());
    assert_secrets_are_nowhere(&passwords, &out, &processes, &wp_cli);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for user in users {
        assert_eq!(user.password_source, PasswordSource::Generated);
        assert_eq!(stdout.matches(&user.password).count(), 1);
        assert_login_works(site, &result.url, user);
    }
    out
}

/// The installed WordPress, over HTTP and HTTPS. Downloads wordpress.org.
#[test]
#[ignore]
fn spawn_setup_returns_working_logins_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_setup_returns_working_logins_as_root") {
        return;
    }
    let http = Site::fresh("json-setup.e2sp.test");
    let https = Site::fresh("json-setup-ssl.e2sp.test");
    // So the log shows that the renewals are settled before there is a password: a
    // run that is killed meanwhile loses none.
    assert!(
        e2sp(&["spawn", https.0, "--no-wp", "--ssl"])
            .status
            .success()
    );
    leave_certificate(&https, &format!("/var/www/html/{}", https.0));
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("setup", 0, &spawn_with_logins(&http, &[]));
        let with_ssl = spawn_with_logins(&https, &["--ssl"]);
        golden.check("setup-ssl", 0, &with_ssl);
        let log = log(&with_ssl);
        let at = |text| log.find(text).expect(text);
        assert!(at("acme.sh renews the certificate through") < at("Setting up WordPress"));
        let result = created(document(&with_ssl));
        assert_eq!(result.url, "https://json-setup-ssl.e2sp.test");
    });
}

/// Nginx serves the site while it is made, and whoever finds a WordPress that nobody
/// has installed can take it over.
#[test]
#[ignore]
fn spawn_runs_nothing_slow_before_setup_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_runs_nothing_slow_before_setup_as_root") {
        return;
    }
    let _wp_cli = SimulatedWpCli::install();
    let site = Site::fresh("json-open.e2sp.test");
    Stubs::new()
        .wordpress(&WORDPRESS_FILES, "")
        .e2sp_with_nothing_slow_before_setup(&site, &["spawn", site.0, "--ssl", "--setup"]);
}

/// Passwords of a profile come back unchanged, whatever is in them, and work.
/// A profile can also leave one to e2sp, or the second user out. A title that is
/// WP-CLI's answer for an installed WordPress is only a title. Downloads
/// wordpress.org.
#[test]
#[ignore]
fn spawn_setup_returns_profile_passwords_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_setup_returns_profile_passwords_as_root") {
        return;
    }
    const ADMIN: &str = "a\t\"b\" 'c' \\d \\u0041 é\u{2028}\u{1f600} $HOME `x`";
    const SECOND: &str = "x\"}]},\"ok\":false,<b>&%s</b>\u{85}\u{202e}\u{7f}!";
    let _config = TestFile::create(
        CONFIG,
        "[profiles.odd]\n\
         admin_password = \"a\\t\\\"b\\\" 'c' \\\\d \\\\u0041 é\\u2028\\U0001F600 $HOME `x`\"\n\
         non_admin_user = \"Jane Doe\"\n\
         non_admin_role = \"editor\"\n\
         non_admin_password = \"x\\\"}]},\\\"ok\\\":false,<b>&%s</b>\\u0085\\u202E\\u007F!\"\n\
         [profiles.alone]\n\
         title = \"WordPress is already installed.\"\n\
         non_admin = false\n",
    );
    let odd = Site::fresh("json-odd.e2sp.test");
    let alone = Site::fresh("json-alone.e2sp.test");
    let args = |site: &Site, profile| {
        let site = site.0.to_string();
        [
            "spawn".into(),
            site,
            "--setup".into(),
            "--profile".into(),
            profile,
            "--json".into(),
        ]
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let args = args(&odd, "odd".to_string());
        let args = args.each_ref().map(String::as_str);
        let wp_cli = RecordingWpCli::install("");
        let (out, processes) = watching_processes(|| e2sp(&args));
        golden.check("setup-profile", 0, &out);
        let result = created(document(&out));
        assert_wordpress(&odd, &result, Some("odd"));
        let users = result.wordpress.unwrap().users;
        let passwords: Vec<&str> = users.iter().map(|u| u.password.as_str()).collect();
        assert_eq!(passwords, [ADMIN, SECOND]);
        let secrets = [ADMIN, SECOND].map(String::from);
        assert_secrets_are_nowhere(&secrets, &out, &processes, &wp_cli);
        for user in &users {
            assert_eq!(user.password_source, PasswordSource::Profile);
            assert_login_works(&odd, &result.url, user);
        }
    });
    let args = args(&alone, "alone".to_string());
    let out = e2sp(&args.each_ref().map(String::as_str));
    let result = created(document(&out));
    let users = &result.wordpress.as_ref().unwrap().users;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].role, "administrator");
    assert_login_works(&alone, &result.url, &users[0]);
}

/// The document with the logins is lost: the site stays and works, and the log
/// has a command per user that sets a new password. Downloads wordpress.org.
#[test]
#[ignore]
fn spawn_setup_with_a_lost_document_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_setup_with_a_lost_document_as_root") {
        return;
    }
    for (name, run) in [
        (
            "json-lost.e2sp.test",
            into_full_disk as fn(&[&str]) -> Output,
        ),
        ("json-left.e2sp.test", into_closed_pipe),
    ] {
        let site = Site::fresh(name);
        let (out, log) = {
            let wp_cli = RecordingWpCli::install("");
            let args = ["spawn", site.0, "--setup", "--json"];
            let (out, processes) = watching_processes(|| run(&args));
            let passwords = wp_cli.passwords();
            assert_eq!(passwords.len(), 2);
            assert_secrets_are_nowhere(&passwords, &out, &processes, &wp_cli);
            let log = log(&out);
            (out, log)
        };
        assert_eq!(out.status.code(), Some(3), "{log}");
        assert!(log.contains("generated passwords are lost"), "{log}");
        assert!(!log.contains("revert "), "{log}");
        for user in ["test", "non-admin"] {
            let comment = format!("    # set a new password for {user}");
            let mut after = log.lines().skip_while(|line| *line != comment);
            let command = after.nth(1).expect("a command");
            let script = format!("printf '%s\\n' 'new pass for {user}' | sh -c \"$0\"");
            let reset = Command::new("sh").args(["-c", &script, command]).output();
            assert!(reset.unwrap().status.success(), "{command}");
            let password = format!("new pass for {user}");
            assert!(can_log_in(
                &site,
                &format!("http://{name}"),
                user,
                &password
            ));
        }
    }
}

// ===== Refusals =====

/// One case per check of `main` and of the setup preflight. Its password never
/// shows, and a warning from before the refusal is in the document.
#[test]
#[ignore]
fn spawn_preflight_refusals_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_preflight_refusals_as_root") {
        return;
    }
    const SECRET: &str = "Pre-flight-pass-1";
    let site = Site::fresh("json-preflight.e2sp.test");
    let run = |flags: &[&str], env: &[(&str, &str)]| {
        let args = [&["spawn", site.0, "--setup", "--json"], flags].concat();
        let out = e2sp_with(&args, env);
        assert!(!contains(&out.stdout, SECRET) && !contains(&out.stderr, SECRET));
        out
    };
    let no_acme = run(&["--ssl"], &[("PATH", "/usr/bin:/bin")]);
    assert_refused(&no_acme, "acme_unavailable");
    {
        let _no_wp_cli = MovedAway::hide(WP_CLI);
        assert_refused(&run(&[], &[]), "wp_cli_unavailable");
    }
    {
        let broken = format!("[profiles.qa]\nadmin_password = [\"{SECRET}\"]\n");
        let _config = TestFile::create(CONFIG, &broken);
        assert_refused(&run(&[], &[]), "config_invalid");
    }
    let config = format!(
        "[profiles.mars]\ntimezone = \"Mars/Base\"\nadmin_password = \"{SECRET}\"\n\
         [profiles.bad]\nadmin_user = \"-bad\"\nadmin_password = \"{SECRET}\\n\"\n"
    );
    let _config = TestFile::create(CONFIG, &config);
    let unknown = run(&["--profile", "nope"], &[]);
    assert_refused(&unknown, "profile_invalid");
    let bad = assert_refused(&run(&["--profile", "bad"], &[]), "profile_invalid");
    assert!(bad.error.unwrap().details.len() >= 2);
    {
        let _no_php = MovedAway::hide("/usr/bin/php8.3");
        let mars = run(&["--profile", "mars", "--php", "8.3"], &[]);
        let mars = assert_refused(&mars, "profile_invalid");
        assert_eq!(warning_codes(&mars), ["php_cli_fallback"]);
    }
    let _wp_cli = FailingWpCli::install(["cli", "version"]);
    assert_refused(&run(&[], &[]), "setup_preflight_failed");
    assert_nothing_left(&site);
}

/// Every refusal of `spawn` itself (as in `golden_spawn_refusals_as_root`).
#[test]
#[ignore]
fn spawn_refusals_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_refusals_as_root") {
        return;
    }
    let site = Site::fresh("json-no.e2sp.test");
    let _socket = DbSocket;
    let conf = |name: &str| TestFile::create(format!("{CONF_D}/{name}"), "server {}\n");
    let spawn = |flags: &[&str]| e2sp(&[&["spawn", site.0, "--json"], flags].concat());
    let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
    let invalid = nginx.e2sp(&["spawn", site.0, "--json"]);
    assert_refused(&invalid, "nginx_invalid");
    let bad_name = e2sp(&["spawn", "json_no.e2sp.test", "--json"]);
    assert_refused(&bad_name, "invalid_site_name");
    let long = format!("json-{}name.e2sp.test", "long-".repeat(9));
    assert_refused(&e2sp(&["spawn", &long, "--json"]), "invalid_site_name");
    {
        let deactivated = format!("{CONF_D}/json-no.e2sp.test.conf.deactivated");
        {
            // Not e2sp's, so `activate` would refuse it as well.
            let _hand_written = conf("json-no.e2sp.test.conf.deactivated");
            assert_refused(&spawn(&[]), "site_not_managed");
        }
        std::fs::create_dir(&deactivated).unwrap();
        let directory = spawn(&[]);
        std::fs::remove_dir(&deactivated).unwrap();
        assert_refused(&directory, "site_not_managed");
        let _deactivated = TestFile::create(&deactivated, "######E2SP-HTTP-CONFIGURATION######\n");
        assert_refused(&spawn(&[]), "site_deactivated");
        // Normally its directory exists; next to an active config, `activate`
        // would not help.
        let _directory = TestFile::create(format!("/var/www/html/{}", site.0), "");
        assert_refused(&spawn(&[]), "site_deactivated");
        let _active = conf("json-no.e2sp.test.conf");
        assert_refused(&spawn(&[]), "site_exists");
    }
    for other in ["Json-No.e2sp.test.conf", "json.no.e2sp.test.conf"] {
        let _conflict = conf(other);
        assert_refused(&spawn(&[]), "name_conflict");
    }
    assert_refused(&spawn(&["--php", "7.4"]), "php_unavailable");
    {
        let ssl = format!("/etc/nginx/ssl/{}", site.0);
        let _ssl = TestFile::create(&ssl, "");
        let unused = spawn(&["--ssl"]);
        assert_refused(&unused, "leftovers_found");
        assert!(String::from_utf8_lossy(&unused.stderr).contains("rm -r"));
        // Another config uses it, or may.
        let blind = Stubs::nginx("-T", 1, NGINX_FAILS);
        let unknown = blind.e2sp(&["spawn", site.0, "--ssl", "--json"]);
        let uses = format!("# {ssl}/fullchain.pem\nserver {{}}\n");
        let user = format!("{CONF_D}/json-user.e2sp.test.conf");
        let _user = TestFile::create(&user, &uses);
        let used = spawn(&["--ssl"]);
        assert!(String::from_utf8_lossy(&used.stderr).contains(&user));
        for out in [used, unknown] {
            assert_refused(&out, "files_in_use");
            assert!(!String::from_utf8_lossy(&out.stderr).contains("rm -r"));
        }
        drop(_user);
        // The same through a symlink.
        let _link = TestLink::create("/etc/nginx/ssl", "/etc/nginx/e2sp-test-link");
        let uses = format!("# e2sp-test-link/{}/fullchain.pem\n", site.0);
        let _user = TestFile::create(&user, &uses);
        assert_refused(&spawn(&["--ssl"]), "files_in_use");
    }
    {
        let _database = Database::create("wp_json_no_e2sp_test");
        assert_refused(&spawn(&[]), "database_exists");
    }
    let broken = Command::new("sh").args(["-c", BREAK_DB]).status();
    assert!(broken.unwrap().success());
    assert_refused(&spawn(&[]), "database_failed");
    Site::assert_absent(site.0);
}

// ===== Failing steps =====

/// Rollback of a site whose config nginx never loaded.
const FILES: [&str; 2] = ["site_directory", "nginx_config"];

/// [`FILES`] of a site nginx may have loaded.
const LOADED: [&str; 3] = ["site_directory", "nginx_config", "nginx_reload"];

/// Each step every `spawn` has.
#[test]
#[ignore]
fn spawn_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_steps_fail_as_root") {
        return;
    }
    let site = Site::fresh("json-steps.e2sp.test");
    let args = ["spawn", site.0, "--no-wp", "--json"];
    let config = e2sp_limited(&FILES_OF_512_BYTES, &args, &[]);
    assert_refused(&config, "filesystem_failed");
    assert_nothing_left(&site);
    {
        let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
        let _read_only = TestMode::set("/var/www/html", 0o555);
        let directory = e2sp_limited(&WITHOUT_DAC, &args, &[]);
        assert_rolled_back(&directory, "filesystem_failed", &FILES[1..]);
    }
    assert_nothing_left(&site);
    let ownership = e2sp_limited(&WITHOUT_CHOWN, &args, &[]);
    assert_rolled_back(&ownership, "filesystem_failed", &FILES);
    assert_nothing_left(&site);
    for (command, run, code, rollback) in [
        ("-t", 2, "nginx_config_failed", &FILES[..]),
        ("-s reload", 1, "nginx_reload_failed", &FILES),
        ("-s reload", 2, "nginx_reload_failed", &LOADED),
    ] {
        let out = Stubs::nginx(command, run, NGINX_FAILS).e2sp(&args);
        let error = assert_rolled_back(&out, code, rollback).error.unwrap();
        // What nginx said, not only that it failed.
        assert_eq!(error.details.last().unwrap(), "| nginx: injected");
        assert_nothing_left(&site);
    }
}

/// Each step of `--ssl`; each site has its own name, as the fake acme.sh
/// remembers them.
#[test]
#[ignore]
fn spawn_ssl_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_ssl_steps_fail_as_root") {
        return;
    }
    let sites = [
        "json-ssl-refused.e2sp.test",
        "json-ssl-install.e2sp.test",
        "json-ssl-append.e2sp.test",
        "json-ssl-https.e2sp.test",
        "json-ssl-unknown.e2sp.test",
    ];
    let [refused, install, append, https, unknown] = sites.map(Site::fresh);
    let args = |site: &Site| ["spawn", site.0, "--no-wp", "--ssl", "--json"];
    let before_https = [
        "acme_registration",
        "ssl_directory",
        "site_directory",
        "nginx_config",
        "nginx_reload",
    ];

    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp_with(&args(&refused), &[ACME_REFUSES]);
        golden.check("ssl-refused", 1, &out);
        assert_rolled_back(&out, "ssl_failed", &before_https);
    });
    let fails = [("E2SP_FAKE_ACME_FAIL", "install")];
    let out = e2sp_with(&args(&install), &fails);
    assert_rolled_back(&out, "ssl_failed", &before_https);

    let issued = [
        "ssl_directory",
        "acme_registration",
        "site_directory",
        "nginx_config",
        "nginx_reload",
    ];
    let out = e2sp_limited(&FILES_OF_1536_BYTES, &args(&append), &[]);
    assert_rolled_back(&out, "filesystem_failed", &issued);
    let out = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&args(&https));
    let with_https = [
        "nginx_config",
        "ssl_directory",
        "acme_registration",
        "site_directory",
        "nginx_reload",
    ];
    assert_rolled_back(&out, "nginx_config_failed", &with_https);

    // Works for the preflight, then is gone.
    let vanishing = Stubs::new().with("acme.sh", "rm \"$0\"\necho v3");
    let out = vanishing.e2sp(&args(&unknown));
    assert_rolled_back(&out, "ssl_failed", &before_https[1..]);
    Site::assert_absent(unknown.0);
    for site in [&refused, &install, &append, &https] {
        assert_unregistered(site);
    }
}

/// acme.sh's record of `site`.
fn domain_conf(site: &Site) -> String {
    format!("{}/{}.conf", Site::acme_dir(site.0), site.0)
}

/// The lines that set the webroot in the file `conf`.
fn webroot_lines(conf: &str) -> Vec<String> {
    let text = std::fs::read_to_string(conf).unwrap();
    let lines = text.lines().filter(|line| line.contains("Le_Webroot"));
    lines.map(String::from).collect()
}

/// acme.sh's line for `webroot`.
fn webroot_line(webroot: &str) -> String {
    format!("Le_Webroot='{webroot}'")
}

/// Registers `site` with `webroot` before e2sp does, by an issuance that fails.
fn register_earlier(site: &Site, webroot: &str) {
    let issue = ["--issue", "-d", site.0, "--webroot", webroot];
    let out = Command::new("acme.sh")
        .args(issue)
        .args(["--server", "letsencrypt"])
        .env(ACME_REFUSES.0, ACME_REFUSES.1)
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(webroot_lines(&domain_conf(site)), [webroot_line(webroot)]);
}

/// Deletes `site` with e2sp, which leaves its certificate and a removed
/// registration; that has `webroot` then.
fn leave_certificate(site: &Site, webroot: &str) {
    assert!(e2sp(&["delete", site.0]).status.success());
    let removed = format!("{}.removed", domain_conf(site));
    let text = std::fs::read_to_string(&removed).unwrap();
    let old = webroot_lines(&removed).pop().unwrap();
    std::fs::write(&removed, text.replace(&old, &webroot_line(webroot))).unwrap();
}

/// The fake acme.sh that, after a run with `command`, moves the domain conf of
/// `site` away and leaves a symlink to it: e2sp never writes through one.
fn acme_linking_conf_after(command: &str, site: &Site) -> Stubs {
    let conf = domain_conf(site);
    let script = format!(
        "/usr/local/bin/acme.sh \"$@\"; code=$?\n\
         [ \"$1\" != {command} ] || {{ mv '{conf}' '{conf}.moved'; ln -s '{conf}.moved' '{conf}'; }}\n\
         exit $code"
    );
    Stubs::new().with("acme.sh", &script)
}

/// A registration from before the spawn has its own webroot again after every
/// failure, before the config goes; it is never removed. If that is impossible,
/// the document has the line, and no command that would remove the registration.
#[test]
#[ignore]
fn spawn_failure_keeps_an_earlier_webroot_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_failure_keeps_an_earlier_webroot_as_root") {
        return;
    }
    let earlier = tempfile::tempdir().unwrap();
    let earlier = earlier.path().to_str().unwrap();
    let args = |site: &Site| ["spawn", site.0, "--no-wp", "--ssl", "--json"];

    let refused = Site::fresh("json-acme-refused.e2sp.test");
    register_earlier(&refused, earlier);
    let out = e2sp_with(&args(&refused), &[ACME_REFUSES]);
    let undone = [
        "acme_registration",
        "ssl_directory",
        "site_directory",
        "nginx_config",
        "nginx_reload",
    ];
    assert_rolled_back(&out, "ssl_failed", &undone);
    let conf = domain_conf(&refused);
    assert_eq!(webroot_lines(&conf), [webroot_line(earlier)]);

    // The certificate was issued, and the HTTPS block fails.
    let late = Site::fresh("json-acme-late.e2sp.test");
    register_earlier(&late, earlier);
    let out = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&args(&late));
    let undone = [
        "acme_registration",
        "nginx_config",
        "ssl_directory",
        "site_directory",
        "nginx_reload",
    ];
    assert_rolled_back(&out, "nginx_config_failed", &undone);
    assert_eq!(webroot_lines(&domain_conf(&late)), [webroot_line(earlier)]);

    // The registration has been moved already.
    let moved = Site::fresh("json-acme-moved.e2sp.test");
    assert!(
        e2sp(&["spawn", moved.0, "--no-wp", "--ssl"])
            .status
            .success()
    );
    let docroot = format!("/var/www/html/{}", moved.0);
    leave_certificate(&moved, &docroot);
    let conf = domain_conf(&moved);
    std::fs::rename(format!("{conf}.removed"), &conf).unwrap();
    let download = Stubs::new().damaged_wordpress_only();
    let out = download.e2sp(&["spawn", moved.0, "--ssl", "--json"]);
    assert_rolled_back(&out, "wordpress_download_failed", &undone);
    assert!(log(&out).contains("acme.sh renews the certificate through"));
    assert_eq!(webroot_lines(&conf), [webroot_line(&docroot)]);

    let stuck = Site::fresh("json-acme-stuck.e2sp.test");
    register_earlier(&stuck, earlier);
    let stubs = acme_linking_conf_after("--issue", &stuck);
    let env = [ACME_REFUSES, ("PATH", &stubs.path())];
    let out = e2sp_with(&args(&stuck), &env);
    let error = document(&out).error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("ssl_failed", "partial"));
    assert_eq!(error.recovery, [""; 0]);
    let steps = error.rollback.expect("rollback");
    assert_eq!((&*steps[0].step, steps[0].ok), ("acme_registration", false));
    let message = steps[0].message.as_ref().expect("message");
    assert!(message.contains(&domain_conf(&stuck)), "{message}");
    assert!(message.contains(&webroot_line(earlier)), "{message}");
    assert!(steps[1..].iter().all(|step| step.ok), "{steps:?}");
}

/// Every site is created and works, but its renewals are not as they should be:
/// nginx does not serve the directory outside the sites, or acme.sh's record
/// cannot be changed. A registration with the site directory then keeps it, as
/// the config serves that, too.
#[test]
#[ignore]
fn spawn_warns_about_renewals_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_warns_about_renewals_as_root") {
        return;
    }
    let site = Site::fresh("json-renewal.e2sp.test");
    let args = ["spawn", site.0, "--no-wp", "--ssl", "--json"];
    let conf = domain_conf(&site);
    let docroot = format!("/var/www/html/{}", site.0);
    let leave_certificate = |webroot: &str| leave_certificate(&site, webroot);
    let warned = |out: &Output, code: &str, cause: &str| {
        let document = document(out);
        assert_eq!(warning_codes(&document), [code]);
        let warning = &document.warnings[0];
        assert_eq!(warning.path.as_deref(), Some(&*conf));
        assert!(warning.message.contains(cause), "{}", warning.message);
        assert!(log(out).contains(&warning.message));
        assert!(created(document).ssl);
    };
    let out = e2sp(&args);
    assert_eq!(document(&out).warnings, []);

    // Something else on an address of its own does not matter.
    leave_certificate(&docroot);
    let blocker = |site: &str| {
        let text = format!("server {{ listen 127.0.0.1:80; {site} }}\n");
        TestFile::create(format!("{CONF_D}/e2sp-test-blocker.conf"), &text)
    };
    let other = blocker("return 410;");
    assert_eq!(document(&e2sp(&args)).warnings, []);
    assert_eq!(webroot_lines(&conf), [webroot_line(CHALLENGE_ROOT)]);
    drop(other);

    // It matters if it answers for the site: the CA may be sent there.
    leave_certificate(&docroot);
    let named = blocker(&format!("server_name {}; return 410;", site.0));
    warned(&e2sp(&args), "challenge_not_served", "HTTP status 410");
    drop(named);

    // Nothing says that renewals work if no address serves the site.
    leave_certificate(&docroot);
    let everywhere = "listen 80; listen [::]:80";
    let text = format!(
        "server {{ {everywhere}; server_name {}; return 410; }}\n",
        site.0
    );
    let first = TestFile::create(format!("{CONF_D}/0-e2sp-test-blocker.conf"), &text);
    warned(&e2sp(&args), "challenge_not_served", "HTTP status 410");
    assert_eq!(webroot_lines(&conf), [webroot_line(&docroot)]);
    drop(first);

    // There the site is served as before the move, without the directory outside.
    leave_certificate(&docroot);
    // `delete` does not see that this uses the site directory.
    let blocker = blocker(&format!(
        "server_name {}; root /var/www/html/$server_name;",
        site.0
    ));
    let out = e2sp(&args);
    warned(
        &out,
        "challenge_dir_exposed",
        "on 127.0.0.1, where files in the site",
    );
    assert_eq!(webroot_lines(&conf), [webroot_line(&docroot)]);

    leave_certificate(CHALLENGE_ROOT);
    let out = e2sp(&args);
    warned(&out, "challenge_not_served", "HTTP status 404");
    assert_eq!(webroot_lines(&conf), [webroot_line(CHALLENGE_ROOT)]);
    drop(blocker);

    // Somebody else's registration is reused as it is.
    leave_certificate("/srv/elsewhere");
    std::fs::rename(format!("{conf}.removed"), &conf).unwrap();
    warned(&e2sp(&args), "challenge_not_served", "'/srv/elsewhere'");
    assert_eq!(webroot_lines(&conf), [webroot_line("/srv/elsewhere")]);

    // Nor does acme.sh say that it cannot renew this one.
    leave_certificate("");
    std::fs::rename(format!("{conf}.removed"), &conf).unwrap();
    warned(&e2sp(&args), "challenge_not_served", "'Le_Webroot'");
    assert_eq!(webroot_lines(&conf), [webroot_line("")]);

    leave_certificate(&docroot);
    let out = acme_linking_conf_after("--install-cert", &site).e2sp(&args);
    warned(&out, "challenge_dir_exposed", "symlink");
    assert_eq!(webroot_lines(&conf), [webroot_line(&docroot)]);
}

/// A directory for challenges that others could change is refused before acme.sh
/// is asked for anything.
#[test]
#[ignore]
fn spawn_refuses_an_unsafe_challenge_directory_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_refuses_an_unsafe_challenge_directory_as_root") {
        return;
    }
    let _dir = WithoutChallengeDir::new();
    std::fs::create_dir(CHALLENGE_PARENT).unwrap();
    std::fs::set_permissions(CHALLENGE_PARENT, PermissionsExt::from_mode(0o777)).unwrap();
    let site = Site::fresh("json-challenge-dir.e2sp.test");
    let calls = tempfile::NamedTempFile::new().unwrap();
    let env = [("E2SP_FAKE_ACME_LOG", calls.path().to_str().unwrap())];
    let out = e2sp_with(&["spawn", site.0, "--no-wp", "--ssl", "--json"], &env);
    let undone = [
        "ssl_directory",
        "site_directory",
        "nginx_config",
        "nginx_reload",
    ];
    let error = assert_rolled_back(&out, "filesystem_failed", &undone).error;
    let message = error.expect("error").message;
    assert!(message.contains(CHALLENGE_PARENT), "{message}");
    let calls = std::fs::read_to_string(calls.path()).unwrap();
    assert_eq!(calls, "'--version' \n");
    Site::assert_absent(site.0);
}

/// Each step of the WordPress install.
#[test]
#[ignore]
fn spawn_wordpress_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_wordpress_steps_fail_as_root") {
        return;
    }
    let site = Site::fresh("json-wp-steps.e2sp.test");
    let args = ["spawn", site.0, "--json"];
    let download = Stubs::new().with("curl", "echo 'curl: injected' >&2; exit 7");
    let out = download.e2sp(&args);
    assert_rolled_back(&out, "wordpress_download_failed", &LOADED);
    assert_nothing_left(&site);
    let out = Stubs::new().damaged_wordpress().e2sp(&args);
    assert_rolled_back(&out, "wordpress_download_failed", &LOADED);
    assert_nothing_left(&site);
    let out = Stubs::new().full_download_disk().e2sp(&args);
    assert_rolled_back(&out, "filesystem_failed", &LOADED);
    assert!(log(&out).contains("exit status: 23:"));
    assert_nothing_left(&site);
    // The archive is fine, but the web server user cannot write to the site.
    let root = format!("/var/www/html/{}", site.0);
    let locked = format!("chown root {root}; chmod 755 {root}");
    let out = Stubs::new()
        .wordpress(&WORDPRESS_FILES, &locked)
        .e2sp(&args);
    assert_rolled_back(&out, "filesystem_failed", &LOADED);
    assert_nothing_left(&site);
    {
        let _socket = DbSocket;
        let database = Stubs::new().wordpress(&WORDPRESS_FILES, BREAK_DB);
        let out = database.e2sp(&args);
        assert_rolled_back(&out, "database_failed", &LOADED);
    }
    assert_nothing_left(&site);
    {
        // Appears after the checks: not e2sp's, so it stays.
        let create = "mariadb -e 'CREATE DATABASE wp_json_wp_steps_e2sp_test' 2>/dev/null \
                      || mysql -e 'CREATE DATABASE wp_json_wp_steps_e2sp_test'";
        let database = Stubs::new().wordpress(&WORDPRESS_FILES, create);
        let out = database.e2sp(&args);
        assert_rolled_back(&out, "database_exists", &LOADED);
        assert!(Database::sql("DROP DATABASE wp_json_wp_steps_e2sp_test"));
    }
    assert_nothing_left(&site);
    let with_database = ["database", "site_directory", "nginx_config", "nginx_reload"];
    let no_directory = ["index.php", "wp-config-sample.php", "wp-content"];
    for files in [&["index.php", "wp-content/"][..], &no_directory] {
        let out = Stubs::new().wordpress(files, "").e2sp(&args);
        let error = document(&out).error.expect("error");
        let steps = error.rollback.expect("rollback");
        let steps: BTreeSet<&str> = steps.iter().map(|s| s.step.as_str()).collect();
        assert_eq!(steps, BTreeSet::from(with_database), "{files:?}");
        assert_eq!(
            (&*error.code, &*error.state),
            ("filesystem_failed", "rolled_back")
        );
        assert_nothing_left(&site);
    }
}

/// A setup step fails and quotes its stdin, a password, on both streams, and the
/// password of an earlier step, also in halves that only e2sp's cleaning would
/// put together: they are neither in the document nor in the log, nor left
/// anywhere, and human output has none either. Downloads wordpress.org.
#[test]
#[ignore]
fn spawn_setup_steps_fail_without_showing_a_password_as_root() {
    let _root = root_test_lock();
    let test = "spawn_setup_steps_fail_without_showing_a_password_as_root";
    if !image_or_skip(test) {
        return;
    }
    let site = Site::fresh("json-setup-fails.e2sp.test");
    for (command, passwords) in [("core install", 1), ("user create", 2)] {
        let wp_cli = RecordingWpCli::install(command);
        let args = ["spawn", site.0, "--setup", "--json"];
        let (out, processes) = watching_processes(|| e2sp(&args));
        let rollback = ["site_directory", "database", "nginx_config", "nginx_reload"];
        let document = assert_rolled_back(&out, "wordpress_setup_failed", &rollback);
        let error = document.error.unwrap();
        let text = [&[error.message][..], &error.details].concat().join("\n");
        assert!(text.contains("injected for '***'"), "{text}");
        assert_eq!(text.matches("Seen: '***'").count(), passwords, "{text}");
        let halves = text.matches("Halves: '***' '***'").count();
        assert_eq!(halves, passwords, "{text}");
        let secrets = wp_cli.passwords();
        assert_eq!(secrets.len(), passwords);
        for secret in &secrets {
            assert!(!contains(&out.stdout, secret), "in the document");
        }
        assert_secrets_are_nowhere(&secrets, &out, &processes, &wp_cli);
        assert_nothing_left(&site);

        // A new record: this run cannot know the passwords of the other one.
        drop(wp_cli);
        let wp_cli = RecordingWpCli::install(command);
        let human = e2sp(&["spawn", site.0, "--setup"]);
        assert_eq!(human.status.code(), Some(1));
        let shown = [human.stdout, human.stderr].concat();
        assert!(contains(&shown, "Halves: '***' '***'"));
        let secrets = wp_cli.passwords();
        assert_eq!(secrets.len(), passwords);
        assert!(secrets.iter().all(|secret| !contains(&shown, secret)));
    }
}

/// Every step of the rollback fails: `partial`, with the commands that finish
/// it. They are run as they are, and leave nothing.
#[test]
#[ignore]
fn spawn_rollback_fails_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_rollback_fails_as_root") {
        return;
    }
    let site = Site::fresh("json-stuck.e2sp.test");
    let out = {
        let _parents = ParentModes::keep();
        let args = ["spawn", site.0, "--ssl", "--setup", "--json"];
        e2sp_whose_rollback_fails(Stubs::at_fixed_path(), &args)
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("rollback-fails", 1, &out);
    });
    let error = document(&out).error.expect("error");
    assert_eq!(
        (&*error.code, &*error.state),
        ("wordpress_setup_failed", "partial")
    );
    let steps = error.rollback.expect("rollback");
    let names: Vec<&str> = steps.iter().map(|s| s.step.as_str()).collect();
    let all = [
        "site_directory",
        "database",
        "nginx_config",
        "ssl_directory",
        "acme_registration",
        "nginx_reload",
    ];
    assert_eq!(names, all);
    assert!(steps.iter().all(|s| !s.ok && s.message.is_some()));

    assert_eq!(error.recovery.len(), 7, "{:#?}", error.recovery);
    for command in &error.recovery {
        // The script in front of acme.sh is gone.
        let command = command.replace("/tmp/golden-stubs/acme.sh", "/usr/local/bin/acme.sh");
        let run = Command::new("sh").args(["-c", &command]).output().unwrap();
        assert!(run.status.success(), "{command}: {run:?}");
    }
    assert_unregistered(&site);
    assert_nothing_left(&site);
}

/// acme.sh's directory for a certificate with an RSA key, empty; removed on drop.
struct RsaDirectory(String);

impl RsaDirectory {
    /// Creates it for `site`. Panics if it exists.
    fn create(site: &Site) -> Self {
        let path = format!("/root/.acme.sh/{}", site.0);
        assert!(!Path::new(&path).exists(), "{path} already exists");
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for RsaDirectory {
    /// Removes it, if it is still empty.
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir(&self.0) {
            eprintln!("cleanup failed: remove {}: {e}", self.0);
        }
    }
}

/// A new certificate next to acme.sh's directory for one with an RSA key: only with
/// `--ecc` does the command of `recovery` find its registration.
#[test]
#[ignore]
fn spawn_recovery_unregisters_beside_an_rsa_directory_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("spawn_recovery_unregisters_beside_an_rsa_directory_as_root") {
        return;
    }
    let site = Site::fresh("json-two-keys.e2sp.test");
    let _rsa = RsaDirectory::create(&site);
    let refuse = "case \"$1\" in --install-cert | --remove) echo injected >&2; exit 1 ;; esac\n\
                  exec /usr/local/bin/acme.sh \"$@\"";
    let stubs = Stubs::new().with("acme.sh", refuse);
    let out = stubs.e2sp(&["spawn", site.0, "--no-wp", "--ssl", "--json"]);

    let error = document(&out).error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("ssl_failed", "partial"));
    let stub = stubs.0.path().join("acme.sh").display().to_string();
    let unregister = format!("{stub} --remove -d {} --ecc", site.0);
    assert_eq!(error.recovery, [&*unregister]);
    let command = unregister.replace(&stub, "/usr/local/bin/acme.sh");
    let run = Command::new("sh").args(["-c", &command]).output().unwrap();
    assert!(run.status.success(), "{run:?}");
    assert_unregistered(&site);
}

/// nginx breaks for good at the last step, so the rollback cannot reload it.
/// The document has nginx's words for both; if it is lost, the log has the
/// command that is left to run.
#[test]
#[ignore]
fn spawn_ends_partial_when_nginx_stays_broken_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_ends_partial_when_nginx_stays_broken_as_root") {
        return;
    }
    const RECOVERY: &str = "nginx -t && nginx -s reload";
    let site = Site::fresh("json-broken.e2sp.test");
    let args = ["spawn", site.0, "--no-wp", "--json"];
    let recover = || {
        let run = Command::new("sh").args(["-c", RECOVERY]).output().unwrap();
        assert!(run.status.success(), "{run:?}");
        assert_nothing_left(&site);
    };

    let error = document(&Stubs::nginx("-s reload", 2, NGINX_BREAKS).e2sp(&args)).error;
    let error = error.expect("error");
    assert_eq!(
        (&*error.code, &*error.state),
        ("nginx_reload_failed", "partial")
    );
    assert_eq!(error.details, ["| nginx: injected"]);
    let rollback = error.rollback.expect("rollback");
    let reload = rollback.last().expect("a step");
    let message = "Nginx may still serve the site: \
                   Nginx configuration validation failed: | nginx: injected";
    assert_eq!((&*reload.step, reload.ok), ("nginx_reload", false));
    assert_eq!(reload.message.as_deref(), Some(message));
    assert_eq!(error.recovery, [RECOVERY]);
    recover();

    let stubs = Stubs::nginx("-s reload", 2, NGINX_BREAKS);
    let lost = run_into(&args, &[("PATH", &stubs.path())], full_disk());
    assert_eq!(lost.status.code(), Some(3));
    let log = log(&lost);
    let end = format!("as root, in this order:\n    {RECOVERY}\n");
    assert!(log.ends_with(&end), "{log}");
    recover();
}

/// The first reload is killed at its (real) 60 s limit: nginx may have loaded
/// the site, so the rollback reloads it.
#[test]
#[ignore]
fn spawn_first_reload_killed_at_its_limit_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("spawn_first_reload_killed_at_its_limit_as_root") {
        return;
    }
    let site = Site::fresh("json-late.e2sp.test");
    let nginx = Stubs::nginx("-s reload", 1, "/usr/sbin/nginx -s reload; exec sleep 600");
    let out = nginx.e2sp(&["spawn", site.0, "--no-wp", "--json"]);
    let document = assert_rolled_back(&out, "nginx_reload_failed", &LOADED);
    let message = document.error.unwrap().message;
    assert!(message.contains("timed out after 60 s"), "{message}");
    assert_nothing_left(&site);
}

/// acme.sh prints colours, control characters, broken UTF-8, something that
/// looks like the document, and more than e2sp keeps. The document stays
/// valid, clean and small.
#[test]
#[ignore]
fn hostile_child_output_cannot_break_the_document_as_root() {
    let _root = root_test_lock();
    let test = "hostile_child_output_cannot_break_the_document_as_root";
    if !image_with_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("json-hostile.e2sp.test");
    let print = r#"{ printf '\033[31mred\033[0m \000\377\376 \033]0;title\007 \302\233 \342\200\256 \342\200\250 "\\\n'
printf '{"schema_version":1,"ok":true,"result":{"site":"evil"},"error":null}\n'
head -c 3000000 /dev/zero | tr '\000' A
yes '{"ok":true}' | head -c 3000000; }"#;
    let script = format!(
        "case \" $* \" in *' --issue '*) ;; *) exec /usr/local/bin/acme.sh \"$@\" ;; esac\n\
         {print}\n{print} >&2\nexit 1"
    );
    let stubs = Stubs::new().with("acme.sh", &script);
    let out = stubs.e2sp(&["spawn", site.0, "--no-wp", "--ssl", "--json"]);
    let document = document(&out);
    let error = document.error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("ssl_failed", "rolled_back"));
    assert!(error.details.iter().any(|line| line.contains("evil")));
    assert!(error.details.last().unwrap().contains("truncated"));
    assert!(out.stdout.len() < 200_000, "{} bytes", out.stdout.len());
    Site::assert_absent(site.0);
}

/// Ctrl-C while acme.sh hangs: no document, no rollback, and the caller sees
/// the signal.
#[test]
#[ignore]
fn sigint_leaves_stdout_empty_as_root() {
    let _root = root_test_lock();
    if !image_with_acme_or_skip("sigint_leaves_stdout_empty_as_root") {
        return;
    }
    let site = Site::fresh("json-sigint.e2sp.test");
    let mut command = Command::new(E2SP);
    command.args(["spawn", site.0, "--no-wp", "--ssl", "--json"]);
    command.env("E2SP_FAKE_ACME_FAIL", "hang");
    let hangs = PathBuf::from(format!("{}/hang.pid", Site::acme_dir(site.0)));
    let (status, stdout) = interrupt_when(command, &hangs);
    assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
    assert!(stdout.is_empty(), "{stdout:?}");
    // Nothing was reverted: that is why "outcome unknown" is all one can say.
    assert!(Path::new(&format!("{CONF_D}/{}.conf", site.0)).exists());
}
