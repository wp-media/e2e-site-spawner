//! With `--setup` no visitor reaches a new WordPress before it is installed
//! (`src/utils/wp_guard.rs`): not while `spawn` and `update` run, and not after they
//! were killed or failed. Each test stops e2sp at the moment in question, so nothing
//! here depends on winning a race.

/// Runs, guards and failures shared with the other root tests.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use spawn_env::*;
use support::{db_client, e2e_image_or_skip, root_test_lock};

/// Why these tests run in the e2e image only.
const WHY: &str = "it replaces WP-CLI and locks the database server";

/// What the note about a closed site begins with.
const CLOSED_NOTE: &str = "Until a setup has installed WordPress, the site is closed";

/// Last line of what keeps a site closed.
const GUARD_END: &str = "/* e2sp: closed until WordPress is installed (end) */";

/// Pages with which a stranger could take over a WordPress, or look into it, with
/// what he would send.
const ATTACKS: [(&str, &str); 7] = [
    ("/", ""),
    ("/wp-login.php", ""),
    ("/wp-admin/install.php", ""),
    (
        "/wp-admin/install.php?step=2",
        "weblog_title=x&user_name=evil&admin_password=Evil-pass-1&admin_password2=Evil-pass-1\
         &pw_weak=on&admin_email=evil@example.com",
    ),
    ("/wp-admin/setup-config.php", ""),
    (
        "/wp-admin/setup-config.php?step=2",
        "dbname=evil&uname=evil&pwd=evil&dbhost=localhost&prefix=wp_&language=",
    ),
    ("/wp-admin/upgrade.php?step=1", ""),
];

/// Asks for `page` of `site`, with a POST if there is `data`: headers and body.
fn ask(site: &Site, page: &str, data: &str) -> String {
    let mut curl = Command::new("curl");
    curl.args(["-sS", "-i", "-m", "20", "-H", &format!("Host: {}", site.0)]);
    if !data.is_empty() {
        curl.args(["-d", data]);
    }
    let out = curl.arg(format!("http://127.0.0.1{page}")).output();
    let out = out.unwrap();
    assert!(out.status.success(), "{page}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Path of the `wp-config.php` of `site`.
fn wp_config(site: &Site) -> String {
    format!("/var/www/html/{}/wp-config.php", site.0)
}

/// Asserts that every attack is refused and changes nothing, and that the answer
/// tells nothing but that.
fn assert_closed(site: &Site) {
    let config = || std::fs::read_to_string(wp_config(site)).unwrap();
    let before = config();
    for (page, data) in ATTACKS {
        assert_closed_answer(&ask(site, page, data));
    }
    assert_eq!(config(), before);
}

/// Asserts that `answer` is that of a closed site and tells nothing but that.
fn assert_closed_answer(answer: &str) {
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    assert!(answer.contains("\r\nRetry-After: 30\r\n"), "{answer}");
    assert!(
        answer.ends_with("\r\n\r\nService Unavailable\n"),
        "{answer}"
    );
}

/// Asserts that `site` is open at once and belongs to the users of the built-in
/// profile alone, and that its `wp-config.php` is like any other.
fn assert_open_and_ours(site: &Site) {
    let front = ask(site, "/", "");
    assert!(front.starts_with("HTTP/1.1 200 "), "{front}");
    let install = ask(site, "/wp-admin/install.php", "");
    assert!(install.contains("Already Installed"), "{install}");
    assert_eq!(
        wp_text(site, &["user", "list", "--field=user_login"]),
        "non-admin\ntest"
    );
    assert_eq!(
        wp_text(site, &["user", "get", "test", "--field=roles"]),
        "administrator"
    );

    let config = std::fs::read_to_string(wp_config(site)).unwrap();
    assert!(!config.contains("closed until"), "{config}");
    let meta = std::fs::metadata(wp_config(site)).unwrap();
    let sample = wp_config(site).replace("wp-config.php", "wp-config-sample.php");
    let sample = std::fs::metadata(sample).unwrap();
    let owner_and_mode = |meta: &std::fs::Metadata| (meta.uid(), meta.gid(), meta.mode());
    assert_eq!(owner_and_mode(&meta), owner_and_mode(&sample));
    let names = std::fs::read_dir(format!("/var/www/html/{}", site.0)).unwrap();
    let mut names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    assert!(names.all(|name| !name.starts_with('.')));
}

/// What WP-CLI prints for `args`, trimmed.
fn wp_text(site: &Site, args: &[&str]) -> String {
    let out = wp(site, args);
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Asserts that `out` succeeded and returns its password of the user `login`.
fn password_of(out: &Output, login: &str) -> String {
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    let (_, after) = text.split_once(&format!("User:     {login}\n")).unwrap();
    let line = after.lines().next().unwrap();
    let password = line.trim().strip_prefix("Password: ").unwrap();
    password.split("  (").next().unwrap().to_string()
}

/// Everything `out` printed.
fn log(out: &Output) -> String {
    [&out.stdout, &out.stderr]
        .map(|text| String::from_utf8_lossy(text).into_owned())
        .concat()
}

/// Waits until `done`; panics with `what` after 60 s.
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "never: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Starts `e2sp <args>`.
fn start(args: &[&str]) -> Child {
    start_with(&std::env::var("PATH").unwrap(), args)
}

/// Starts `e2sp <args>` with this `PATH`.
fn start_with(path: &str, args: &[&str]) -> Child {
    let mut command = Command::new(E2SP);
    command.env("PATH", path);
    command.args(args).stdout(Stdio::piped());
    command.stderr(Stdio::piped()).spawn().unwrap()
}

/// A WP-CLI that waits before `core install` until it may go on, then runs the real
/// one. Restored on drop.
struct HeldInstall(FailingWpCli);

impl HeldInstall {
    /// Exists while `core install` waits, or has waited.
    const REACHED: &str = "/tmp/closed-site/reached";
    /// `core install` goes on once it exists.
    const GO_ON: &str = "/tmp/closed-site/go-on";

    /// Installs it. `before` is PHP that runs right before the real `core install`;
    /// the site's root is in `$root`.
    fn install(before: &str) -> Self {
        let _ = std::fs::remove_dir_all("/tmp/closed-site");
        std::fs::create_dir("/tmp/closed-site").unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o777);
        std::fs::set_permissions("/tmp/closed-site", mode).unwrap();
        Self(FailingWpCli::replace(&format!(
            "<?php\n\
             if (in_array('core', $argv, true) && in_array('install', $argv, true)) {{\n\
             touch('{}');\n\
             while (!file_exists('{}')) {{ usleep(10000); clearstatcache(); }}\n\
             $root = substr(current(preg_grep('/^--path=/', $argv)), 7);\n\
             {before}\n\
             }}\n\
             pcntl_exec(PHP_BINARY, ['{REAL_WP_CLI}', ...array_slice($argv, 1)]);\n\
             exit(99);\n",
            Self::REACHED,
            Self::GO_ON,
        )))
    }

    /// Runs `e2sp <args>` and calls `meanwhile` while `core install` waits.
    fn run(&self, args: &[&str], meanwhile: impl FnOnce(&mut Child)) -> Output {
        self.run_with(&std::env::var("PATH").unwrap(), args, meanwhile)
    }

    /// [`Self::run`] with this `PATH`.
    fn run_with(&self, path: &str, args: &[&str], meanwhile: impl FnOnce(&mut Child)) -> Output {
        for file in [Self::REACHED, Self::GO_ON] {
            let _ = std::fs::remove_file(file);
        }
        let mut child = start_with(path, args);
        wait_until("core install", || Path::new(Self::REACHED).exists());
        meanwhile(&mut child);
        std::fs::write(Self::GO_ON, "").unwrap();
        child.wait_with_output().unwrap()
    }
}

/// Holds the global read lock of the database server, so that `CREATE DATABASE` waits,
/// and with it e2sp: the files of WordPress are there, but not its configuration.
struct NoNewDatabase(Child);

impl NoNewDatabase {
    /// Takes the lock.
    fn hold() -> Self {
        let mut client = db_client();
        client.args(["--unbuffered", "--skip-column-names"]);
        let client = client.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
        let mut client = client.unwrap();
        let input = client.stdin.as_mut().unwrap();
        input
            .write_all(b"FLUSH TABLES WITH READ LOCK;\nSELECT 'held';\n")
            .unwrap();
        let mut line = String::new();
        let mut output = BufReader::new(client.stdout.as_mut().unwrap());
        output.read_line(&mut line).unwrap();
        assert_eq!(line, "held\n");
        Self(client)
    }

    /// Whether a `CREATE DATABASE` waits.
    fn is_wanted() -> bool {
        let count = "SELECT COUNT(*) FROM information_schema.processlist \
                     WHERE info LIKE 'CREATE DATABASE%'";
        let out = db_client()
            .args(["--skip-column-names", "-e", count])
            .output();
        out.unwrap().stdout != b"0\n"
    }
}

impl Drop for NoNewDatabase {
    /// Ends the client, which frees the lock.
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

/// Runs `e2sp <args>`, which adds WordPress to `site`, up to the moment when the files
/// are there without a configuration, asserts that the site is closed, and kills
/// e2sp with SIGKILL.
fn kill_before_the_config(site: &Site, args: &[&str]) {
    {
        let _lock = NoNewDatabase::hold();
        let mut child = start(args);
        wait_until("CREATE DATABASE", NoNewDatabase::is_wanted);
        assert!(
            Path::new(&format!(
                "/var/www/html/{}/wp-admin/setup-config.php",
                site.0
            ))
            .exists()
        );
        assert_closed(site);
        child.kill().unwrap();
        child.wait().unwrap();
    }
    wait_until("its end", || !NoNewDatabase::is_wanted());
    let database = format!("wp_{}", site.0.replace(['.', '-'], "_"));
    assert!(Database::sql(&format!(
        "DROP DATABASE IF EXISTS {database}"
    )));
    assert_closed(site);
}

/// Killed between the files of WordPress and `wp-config.php`: nobody could have written
/// his own, and nobody can later. `update --wp` goes on, with `--setup` or for a
/// person who finishes the installation in the browser.
#[test]
#[ignore]
fn closed_before_there_is_a_config_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("closed_before_there_is_a_config_as_root", WHY) {
        return;
    }
    let site = Site::fresh("closed-update.e2sp.test");
    spawn_static(&site);
    kill_before_the_config(&site, &["update", site.0, "--wp", "--setup"]);
    // There is no WordPress yet as far as anybody is concerned.
    let list = log(&e2sp(&["list"]));
    assert!(list.contains(&format!("{} - php 8.5", site.0)), "{list}");
    let out = e2sp(&["update", site.0, "--setup"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(log(&out).contains("(use --wp --setup)"), "{out:?}");
    assert_closed(&site);
    let out = e2sp(&["update", site.0, "--wp", "--setup"]);
    let password = password_of(&out, "test");
    assert_open_and_ours(&site);
    assert!(can_log_in(
        &site,
        &format!("http://{}", site.0),
        "test",
        &password
    ));

    let site = Site::fresh("closed-spawn.e2sp.test");
    kill_before_the_config(&site, &["spawn", site.0, "--setup"]);
    let out = e2sp(&["update", site.0, "--wp"]);
    assert!(out.status.success(), "{out:?}");
    let config = std::fs::read_to_string(wp_config(&site)).unwrap();
    assert!(!config.contains("closed until"), "{config}");
    let wizard = ask(&site, "/wp-admin/install.php", "");
    assert!(wizard.starts_with("HTTP/1.1 200 "), "{wizard}");
}

/// Right before `core install`, i.e. with a complete `wp-config.php` and an empty
/// database: closed, also after e2sp was killed or `core install` failed; open as soon
/// as a setup has finished.
#[test]
#[ignore]
fn closed_until_core_install_has_run_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("closed_until_core_install_has_run_as_root", WHY) {
        return;
    }
    let held = HeldInstall::install("");
    let site = Site::fresh("closed-spawn.e2sp.test");
    let out = held.run(&["spawn", site.0, "--setup"], |_| {
        assert_closed(&site);
        // From now on PHP keeps the closed file in OPcache.
        std::thread::sleep(Duration::from_secs(3));
        assert_closed(&site);
    });
    let password = password_of(&out, "test");
    assert_open_and_ours(&site);
    let url = format!("http://{}", site.0);
    assert!(can_log_in(&site, &url, "test", &password));

    let site = Site::fresh("closed-update.e2sp.test");
    spawn_static(&site);
    let out = held.run(&["update", site.0, "--wp", "--setup"], |child| {
        assert_closed(&site);
        child.kill().unwrap();
        child.wait().unwrap();
    });
    assert!(!out.status.success());
    // The orphan of the killed run is gone too (parent-death signal).
    wait_until("the end of WP-CLI", || {
        let running = Command::new("pgrep").args(["-f", "core install"]).output();
        !running.unwrap().status.success()
    });
    assert_closed(&site);
    drop(held);

    let failing = FailingWpCli::install(["core", "install"]);
    let out = e2sp(&["update", site.0, "--setup"]);
    assert_eq!(out.status.code(), Some(1));
    let text = log(&out);
    let rerun = format!("re-run: sudo e2sp update {} --setup (", site.0);
    assert!(
        text.contains(&rerun) && text.contains(CLOSED_NOTE),
        "{text}"
    );
    assert!(!text.contains("assword"), "{text}");
    assert_closed(&site);
    drop(failing);

    let out = e2sp(&["update", site.0, "--setup"]);
    let password = password_of(&out, "test");
    assert!(!log(&out).contains(CLOSED_NOTE), "{out:?}");
    assert_open_and_ours(&site);
    let url = format!("http://{}", site.0);
    assert!(can_log_in(&site, &url, "test", &password));
}

/// `core install` dies at several points after WordPress counts as installed: the site
/// stays closed, and `update --setup` alone completes it, as if nothing had happened.
#[test]
#[ignore]
fn half_installed_closed_site_is_completed_by_a_repeat_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip(
        "half_installed_closed_site_is_completed_by_a_repeat_as_root",
        WHY,
    ) {
        return;
    }
    let site = Site::fresh("closed-half.e2sp.test");
    let failing = FailingWpCli::install(["core", "install"]);
    spawn_static(&site);
    assert!(
        !e2sp(&["update", site.0, "--wp", "--setup"])
            .status
            .success()
    );
    drop(failing);
    let closed = std::fs::read(wp_config(&site)).unwrap();
    let plugins = format!("/var/www/html/{}/wp-content/mu-plugins", site.0);
    let mut passwords = Vec::new();
    for dies_in in [
        "pre_update_option_wp_user_roles",
        "update_option_blogname",
        "user_register",
        "wp_install",
    ] {
        // Written into the file, which keeps its owner.
        std::fs::write(wp_config(&site), &closed).unwrap();
        // PHP may go on with the open file for `opcache.revalidate_freq`: e2sp never
        // closes a site that was open.
        std::thread::sleep(Duration::from_secs(3));
        // `--defaults`: WP-CLI skips the host's option files otherwise, and in the MySQL
        // image the client then looks for the wrong socket.
        wp_text(&site, &["db", "reset", "--yes", "--defaults"]);
        std::fs::create_dir_all(&plugins).unwrap();
        let plugin = format!(
            "<?php add_action('{dies_in}', function () {{ if (in_array('core', $GLOBALS['argv'])) {{ exit(1); }} }});"
        );
        std::fs::write(format!("{plugins}/dies.php"), plugin).unwrap();
        let out = e2sp(&["update", site.0, "--setup"]);
        assert_eq!(out.status.code(), Some(1), "{dies_in}: {out:?}");
        assert!(log(&out).contains(CLOSED_NOTE), "{out:?}");
        let installed = wp(&site, &["core", "is-installed"]);
        assert!(installed.status.success(), "{dies_in}");
        assert_closed(&site);
        std::fs::remove_dir_all(&plugins).unwrap();

        let out = e2sp(&["update", site.0, "--setup"]);
        let password = password_of(&out, "test");
        assert_open_and_ours(&site);
        let url = format!("http://{}", site.0);
        assert!(can_log_in(&site, &url, "test", &password), "{dies_in}");
        let second = password_of(&out, "non-admin");
        assert!(can_log_in(&site, &url, "non-admin", &second), "{dies_in}");
        for (option, value) in [
            ("blogname", site.0),
            ("siteurl", &*url),
            ("home", &url),
            ("admin_email", &format!("admin@{}", site.0)),
            ("blog_public", "0"),
        ] {
            assert_eq!(
                wp_text(&site, &["option", "get", option]),
                value,
                "{dies_in}"
            );
        }
        // The sample content is there once.
        let posts = wp_text(
            &site,
            &["post", "list", "--post_type=post", "--format=count"],
        );
        assert_eq!(posts, "1", "{dies_in}");
        let category = wp_text(&site, &["term", "list", "category", "--field=slug"]);
        assert_eq!(category, "uncategorized", "{dies_in}");
        passwords.push(password);
    }
    passwords.dedup();
    assert_eq!(passwords.len(), 4, "each run sets its own");
}

/// The guard cannot be removed, as somebody has edited it: no success, and the site
/// stays closed. After a person has done what the error says, a repeat finishes.
#[test]
#[ignore]
fn site_that_cannot_be_opened_is_a_failure_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("site_that_cannot_be_opened_is_a_failure_as_root", WHY) {
        return;
    }
    let edit = format!(
        "$file = \"$root/wp-config.php\";\n\
         file_put_contents($file, str_replace('{GUARD_END}', '', file_get_contents($file)));"
    );
    let held = HeldInstall::install(&edit);
    let site = Site::fresh("closed-stuck.e2sp.test");
    spawn_static(&site);
    let out = held.run(&["update", site.0, "--wp", "--setup"], |_| {});
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = log(&out);
    assert!(text.contains("could not be opened to visitors"), "{text}");
    assert!(text.contains("were edited; put"), "{text}");
    assert!(text.contains(CLOSED_NOTE), "{text}");
    assert_closed(&site);
    let out = held.run(&["spawn", "closed-spawn.e2sp.test", "--setup"], |_| {});
    assert!(!out.status.success(), "{out:?}");
    Site::assert_absent("closed-spawn.e2sp.test");
    drop(held);

    let config = std::fs::read_to_string(wp_config(&site)).unwrap();
    let config = config.replacen("\n}\n", &format!("\n}}\n{GUARD_END}\n"), 1);
    std::fs::write(wp_config(&site), config).unwrap();
    password_of(&e2sp(&["update", site.0, "--setup"]), "test");
    assert_open_and_ours(&site);
}

/// Settings of PHP-FPM 8.5 for one test. Taken back on drop.
struct PhpSettings;

impl PhpSettings {
    /// Where they are.
    const FILE: &str = "/etc/php/8.5/fpm/conf.d/99-closed-site.ini";

    /// Has PHP-FPM use `settings`, one per line, with an empty OPcache.
    fn set(settings: &str) -> Self {
        std::fs::write(Self::FILE, settings).unwrap();
        let guard = Self;
        Self::restart();
        guard
    }

    /// Empties the OPcache of PHP-FPM, as the restart does that e2sp asks for. Returns
    /// when none of the old processes can answer any more.
    fn restart() {
        assert!(Self::try_restart(), "PHP-FPM 8.5 did not restart");
    }

    /// [`Self::restart`]; `false` if that did not work within 60 s.
    fn try_restart() -> bool {
        let old = Self::processes();
        let Some(master) = old.first() else {
            return false;
        };
        let sent = Command::new("kill").args(["-USR2", master]).status();
        let started = Instant::now();
        while sent.as_ref().is_ok_and(|status| status.success()) {
            let new = Self::processes();
            // The master becomes a new process, too.
            if new.len() > 1 && new.iter().all(|pid| !old.contains(pid)) {
                return true;
            }
            if started.elapsed() > Duration::from_secs(60) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    /// The process ids of the master and its children; empty unless there is one
    /// master.
    fn processes() -> Vec<String> {
        let pids = |args: &[&str]| -> Vec<String> {
            let out = Command::new("pgrep").args(args).output();
            let text = out.map_or_else(|_| Vec::new(), |out| out.stdout);
            let text = String::from_utf8_lossy(&text);
            text.lines().map(str::to_string).collect()
        };
        match &pids(&["-f", r"^php-fpm: master process .*/8\.5/"])[..] {
            [master] => [vec![master.clone()], pids(&["-P", master])].concat(),
            _ => Vec::new(),
        }
    }
}

impl Drop for PhpSettings {
    /// Takes the settings back, best effort.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(Self::FILE);
        if !Self::try_restart() {
            eprintln!("PHP-FPM 8.5 still has the settings of the test");
        }
    }
}

/// Makes `site` with `--setup`, has PHP keep its open `wp-config.php` in OPcache, and
/// deletes it.
fn leave_an_open_config_in_opcache(site: &Site) {
    password_of(&e2sp(&["spawn", site.0, "--setup"]), "test");
    // PHP does not cache a file that is younger than 2 s.
    std::thread::sleep(Duration::from_secs(3));
    for _ in 0..3 {
        assert!(ask(site, "/", "").starts_with("HTTP/1.1 200 "));
    }
    assert!(e2sp(&["delete", site.0]).status.success());
}

/// The names in the directory of `site`, sorted.
fn files_of(site: &Site) -> Vec<String> {
    let names = std::fs::read_dir(format!("/var/www/html/{}", site.0)).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<String> = names.collect();
    names.sort_unstable();
    names
}

/// What e2sp says while PHP runs the file of the earlier site.
const WAITS_FOR_PHP: &str = "PHP-FPM 8.5 does not run the new wp-config.php yet; waiting up to";

/// A name is used again, and PHP never looks at the disk: it would run the open
/// `wp-config.php` of the deleted site for good. e2sp refuses before anything of
/// WordPress is there; after the restart it asks for, everything works.
#[test]
#[ignore]
fn reused_name_with_an_opcache_that_never_looks_is_refused_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip(
        "reused_name_with_an_opcache_that_never_looks_is_refused_as_root",
        WHY,
    ) {
        return;
    }
    let _php = PhpSettings::set("opcache.validate_timestamps=0\n");
    let site = Site::fresh("closed-reuse.e2sp.test");
    leave_an_open_config_in_opcache(&site);
    spawn_static(&site);
    let out = e2sp(&["update", site.0, "--wp", "--setup", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let text = log(&out);
    assert!(text.contains(WAITS_FOR_PHP), "{text}");
    assert!(text.contains(r#""code":"php_unavailable""#), "{text}");
    assert!(text.contains("sudo systemctl restart php8.5-fpm"), "{text}");
    assert_eq!(files_of(&site), ["index.html", "wp-config.php"]);
    let database = db_client()
        .args(["-e", "USE wp_closed_reuse_e2sp_test"])
        .output();
    assert!(!database.unwrap().status.success());

    PhpSettings::restart();
    let out = e2sp(&["update", site.0, "--wp", "--setup"]);
    let password = password_of(&out, "test");
    assert!(!log(&out).contains(WAITS_FOR_PHP), "{out:?}");
    assert_open_and_ours(&site);
    let url = format!("http://{}", site.0);
    assert!(can_log_in(&site, &url, "test", &password));
}

/// The same with a PHP that looks at the disk again after a while: e2sp waits, for
/// `spawn` too, and nobody gets in meanwhile.
#[test]
#[ignore]
fn reused_name_with_a_slow_opcache_is_waited_for_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("reused_name_with_a_slow_opcache_is_waited_for_as_root", WHY) {
        return;
    }
    let _php = PhpSettings::set("opcache.revalidate_freq=20\n");
    let site = Site::fresh("closed-reuse.e2sp.test");
    leave_an_open_config_in_opcache(&site);
    let held = HeldInstall::install("");
    let out = held.run(&["spawn", site.0, "--setup"], |_| assert_closed(&site));
    let password = password_of(&out, "test");
    assert!(log(&out).contains(WAITS_FOR_PHP), "{out:?}");
    assert_open_and_ours(&site);
    let url = format!("http://{}", site.0);
    assert!(can_log_in(&site, &url, "test", &password));
}

/// The open file is in the OPcache of another PHP version than the one of the new site: a
/// request that nginx got for the deleted site can still end there, so that one is asked
/// and waited for, too.
#[test]
#[ignore]
fn reused_name_with_another_php_is_waited_for_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("reused_name_with_another_php_is_waited_for_as_root", WHY) {
        return;
    }
    let _php = PhpSettings::set("opcache.revalidate_freq=20\n");
    let site = Site::fresh("closed-reuse.e2sp.test");
    leave_an_open_config_in_opcache(&site);
    let out = e2sp(&["spawn", site.0, "--setup", "--php", "8.3"]);
    password_of(&out, "test");
    assert!(log(&out).contains(WAITS_FOR_PHP), "{out:?}");
    assert_open_and_ours(&site);
}

/// PHP is asked before the setup of a site that is closed already, too: it may have the
/// file in OPcache from a time when the site was open.
#[test]
#[ignore]
fn setup_of_a_closed_site_asks_php_first_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("setup_of_a_closed_site_asks_php_first_as_root", WHY) {
        return;
    }
    let _php = PhpSettings::set("opcache.validate_timestamps=0\n");
    let site = Site::fresh("closed-again.e2sp.test");
    spawn_static(&site);
    let failing = FailingWpCli::install(["core", "install"]);
    let out = e2sp(&["update", site.0, "--wp", "--setup"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    drop(failing);
    // Open for a while. Written into the file, which keeps its owner.
    let closed = std::fs::read_to_string(wp_config(&site)).unwrap();
    let (_, rest) = closed.split_once(GUARD_END).unwrap();
    std::fs::write(wp_config(&site), format!("<?php{rest}")).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let is_open = || ask(&site, "/", "").starts_with("HTTP/1.1 302 ");
    assert!((0..3).all(|_| is_open()));
    std::fs::write(wp_config(&site), &closed).unwrap();
    assert!(is_open(), "PHP does not look at the disk");

    let out = e2sp(&["update", site.0, "--setup"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = log(&out);
    assert!(text.contains(WAITS_FOR_PHP), "{text}");
    assert!(text.contains("sudo systemctl restart php8.5-fpm"), "{text}");
    // It is not closed for PHP.
    assert!(!text.contains(CLOSED_NOTE), "{text}");
    let installed = wp(&site, &["core", "is-installed"]);
    assert!(!installed.status.success(), "{installed:?}");

    PhpSettings::restart();
    password_of(&e2sp(&["update", site.0, "--setup"]), "test");
    assert_open_and_ours(&site);
}

/// PHP cannot take the guard out of an OPcache that never looks: the setup succeeds,
/// but says that PHP has to be restarted.
#[test]
#[ignore]
fn opened_site_that_php_keeps_closed_is_told_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("opened_site_that_php_keeps_closed_is_told_as_root", WHY) {
        return;
    }
    let _php = PhpSettings::set("opcache.validate_timestamps=0\nopcache.restrict_api=/nowhere\n");
    let held = HeldInstall::install("");
    let site = Site::fresh("closed-kept.e2sp.test");
    let out = held.run(&["spawn", site.0, "--setup"], |_| {
        std::thread::sleep(Duration::from_secs(3));
        assert_closed(&site);
    });
    password_of(&out, "test");
    let text = log(&out);
    let told = "PHP-FPM 8.5 still answers for the site with 503";
    assert!(text.contains(told), "{text}");
    assert_closed_answer(&ask(&site, "/", ""));
    PhpSettings::restart();
    assert_open_and_ours(&site);
}

/// Adds WordPress to `site` with `--setup`, whose `core install` works, but is reported
/// as failed: the site stays closed, with a complete administrator `test`.
fn interrupt_after_core_install(site: &Site) {
    let script = format!(
        "<?php\n\
         $all = array_map('escapeshellarg', [PHP_BINARY, '{REAL_WP_CLI}', ...array_slice($argv, 1)]);\n\
         passthru(implode(' ', $all), $status);\n\
         $is_install = in_array('core', $argv, true) && in_array('install', $argv, true);\n\
         if ($is_install && $status === 0) {{ fwrite(STDERR, \"Error: injected\\n\"); exit(1); }}\n\
         exit($status);\n"
    );
    let _interrupted = FailingWpCli::replace(&script);
    let out = e2sp(&["update", site.0, "--wp", "--setup"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(log(&out).contains(CLOSED_NOTE), "{out:?}");
    assert_eq!(logins(site), "test");
    assert_closed(site);
}

/// The logins of `site`, one per line.
fn logins(site: &Site) -> String {
    wp_text(site, &["user", "list", "--field=user_login"])
}

/// Asserts that `out` refuses an interrupted installation and has not touched it.
///
/// # Returns
///
/// What it says.
fn assert_not_completed(site: &Site, out: &Output, users: &str) -> String {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = log(out);
    assert!(text.contains("and not only by this setup"), "{text}");
    assert_eq!(logins(site), users);
    assert_closed(site);
    text
}

/// Runs the shell `command`, which must work.
fn sh(command: &str) {
    let out = Command::new("sh").args(["-c", command]).output().unwrap();
    assert!(out.status.success(), "{command}: {out:?}");
}

/// An interrupted setup is completed only by one with the same administrator. With
/// another one e2sp names both ways out, and both work.
#[test]
#[ignore]
fn interrupted_setup_of_another_profile_has_two_ways_out_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip(
        "interrupted_setup_of_another_profile_has_two_ways_out_as_root",
        WHY,
    ) {
        return;
    }
    // The first one with the same e-mail as the built-in profile, the second one not.
    let profiles = "[profiles.same]\nadmin_user = \"boss\"\n\
                    [profiles.other]\nadmin_user = \"boss\"\nadmin_email = \"boss@{site}\"\n";
    let _config = TestFile::create(CONFIG, profiles);
    let site = Site::fresh("closed-users.e2sp.test");
    for (profile, starts_over) in [("same", false), ("other", true)] {
        respawn_static(&site);
        interrupt_after_core_install(&site);
        let args = ["update", site.0, "--setup", "--profile", profile];
        let text = assert_not_completed(&site, &e2sp(&args), "test");
        assert!(text.contains("whose admin_user is 'test'"), "{text}");
        assert!(text.contains(&format!("sudo e2sp delete {}", site.0)));
        if starts_over {
            assert!(e2sp(&["delete", site.0]).status.success());
            let args = ["spawn", site.0, "--setup", "--profile", profile];
            password_of(&e2sp(&args), "boss");
            assert_eq!(logins(&site), "boss\nnon-admin");
        } else {
            password_of(&e2sp(&["update", site.0, "--setup"]), "test");
            assert_open_and_ours(&site);
        }
    }
}

/// Somebody else was in: nothing is completed, whatever he has done, also under the
/// login of the administrator. The way out is a new site.
#[test]
#[ignore]
fn interrupted_setup_that_somebody_has_used_is_refused_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip(
        "interrupted_setup_that_somebody_has_used_is_refused_as_root",
        WHY,
    ) {
        return;
    }
    let site = Site::fresh("closed-users.e2sp.test");
    let session = "WP_Session_Tokens::get_instance( 1 )->create( time() + 9999 );";
    let forgotten = "is_string( get_password_reset_key( get_userdata( 1 ) ) ) || exit( 1 );";
    for (used, undone) in [
        (
            &["eval", session][..],
            &["user", "session", "destroy", "test", "--all"][..],
        ),
        (
            &["user", "application-password", "create", "test", "x"],
            &["user", "application-password", "delete", "test", "--all"],
        ),
        (&["eval", forgotten], &[]),
        (
            &[
                "user",
                "create",
                "evil",
                "evil@example.com",
                "--role=administrator",
            ],
            &[],
        ),
    ] {
        if !Path::new(&wp_config(&site)).exists() {
            spawn_static(&site);
            interrupt_after_core_install(&site);
        }
        wp_text(&site, used);
        let out = e2sp(&["update", site.0, "--setup"]);
        let users = if used.contains(&"evil") {
            "evil\ntest"
        } else {
            "test"
        };
        let text = assert_not_completed(&site, &out, users);
        assert!(text.contains("A person must look first"), "{text}");
        let delete = format!("sudo e2sp delete {}", site.0);
        assert!(text.contains(&delete), "{text}");
        if undone.is_empty() {
            assert!(e2sp(&["delete", site.0]).status.success());
        } else {
            wp_text(&site, undone);
        }
    }
    password_of(&e2sp(&["spawn", site.0, "--setup"]), "test");
    assert_open_and_ours(&site);
}

/// The login form accepts passwords with characters that PHP and WordPress quote, after
/// a normal setup as well as after a completed one.
#[test]
#[ignore]
fn passwords_with_quotes_work_after_every_setup_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("passwords_with_quotes_work_after_every_setup_as_root", WHY) {
        return;
    }
    let (admin, second) = (r#"It's a \back\ "q" $x 1"#, r#"\'\" \\ second's"#);
    let profile = format!(
        "[profiles.default]\nadmin_password = '''{admin}'''\nnon_admin_password = '''{second}'''\n"
    );
    let _config = TestFile::create(CONFIG, &profile);
    let site = Site::fresh("closed-quotes.e2sp.test");
    for interrupted in [false, true] {
        respawn_static(&site);
        if interrupted {
            interrupt_after_core_install(&site);
        }
        let flags: &[&str] = if interrupted {
            &["--setup"]
        } else {
            &["--wp", "--setup"]
        };
        let out = e2sp(&[&["update", site.0], flags].concat());
        assert!(out.status.success(), "{out:?}");
        let url = format!("http://{}", site.0);
        assert!(can_log_in(&site, &url, "test", admin), "{interrupted}");
        assert!(
            can_log_in(&site, &url, "non-admin", second),
            "{interrupted}"
        );
    }
}

/// `update --setup` of a site whose WordPress was added without `--setup`: whatever its
/// `wp-config.php` is, e2sp neither needs to write it nor touches it.
#[test]
#[ignore]
fn site_that_was_never_closed_needs_no_writable_config_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip(
        "site_that_was_never_closed_needs_no_writable_config_as_root",
        WHY,
    ) {
        return;
    }
    let site = Site::fresh("closed-never.e2sp.test");
    let elsewhere = "/tmp/closed-never-config.php";
    // The symlink last: OPcache would go on following it on the next site of this name.
    for kind in ["not UTF-8", "large", "symlink"] {
        respawn_static(&site);
        assert!(e2sp(&["update", site.0, "--wp"]).status.success());
        let path = wp_config(&site);
        let mut config = std::fs::read(&path).unwrap();
        let end = config.iter().position(|&byte| byte == b'\n').unwrap() + 1;
        let _link = (kind == "symlink").then(|| {
            // Its own directory is where WordPress is.
            let text = String::from_utf8(config.clone()).unwrap();
            let root = format!("'/var/www/html/{}/'", site.0);
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(elsewhere, &path).unwrap();
            let file = TestFile::create(elsewhere, &text.replace("__DIR__ . '/'", &root));
            sh(&format!("chmod 644 {elsewhere}"));
            file
        });
        match kind {
            "symlink" => {}
            "large" => {
                config.splice(end..end, b"# long line\n".repeat(200_000));
                std::fs::write(&path, &config).unwrap();
            }
            _ => {
                config.splice(end..end, *b"// cl\xe9\n");
                std::fs::write(&path, &config).unwrap();
            }
        }
        let before = std::fs::read(&path).unwrap();
        let password = password_of(&e2sp(&["update", site.0, "--setup"]), "test");
        let url = format!("http://{}", site.0);
        assert!(can_log_in(&site, &url, "test", &password), "{kind}");
        assert_eq!(logins(&site), "non-admin\ntest", "{kind}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{kind}");
        let is_link = std::fs::symlink_metadata(&path).unwrap().is_symlink();
        assert_eq!(is_link, kind == "symlink");
    }
}

/// An archive that brings a `wp-config.php` does not open the site.
#[test]
#[ignore]
fn archive_with_a_config_leaves_the_site_closed_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("archive_with_a_config_leaves_the_site_closed_as_root", WHY) {
        return;
    }
    let held = HeldInstall::install("");
    let curl = "case \" $* \" in *' --output '*' https://'*) ;; *) exec /usr/bin/curl \"$@\" ;; esac\n\
                /usr/bin/curl \"$@\" || exit\n\
                while [ \"$1\" != --output ]; do shift; done\n\
                mkdir \"$dir/tree\" && tar -xzf \"$2\" -C \"$dir/tree\" || exit 1\n\
                ln -s /etc/hostname \"$dir/tree/wordpress/wp-config.php\"\n\
                exec tar -czf \"$2\" -C \"$dir/tree\" wordpress";
    let stubs = Stubs::new().with("curl", curl);
    let site = Site::fresh("closed-archive.e2sp.test");
    spawn_static(&site);
    let args = ["update", site.0, "--wp", "--setup"];
    let out = held.run_with(&stubs.path(), &args, |_| assert_closed(&site));
    let tree = stubs.0.path().join("tree/wordpress/wp-config.php");
    assert!(tree.symlink_metadata().is_ok(), "the archive was changed");
    password_of(&out, "test");
    assert_open_and_ours(&site);
}

/// e2sp was killed between the database and `wp-config.php`: the refusal of a repeat has
/// the command that is needed, and it works.
#[test]
#[ignore]
fn database_of_a_killed_setup_has_a_way_out_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("database_of_a_killed_setup_has_a_way_out_as_root", WHY) {
        return;
    }
    let site = Site::fresh("closed-db.e2sp.test");
    spawn_static(&site);
    let args = ["update", site.0, "--wp", "--setup"];
    kill_before_the_config(&site, &args);
    let _database = Database::create("wp_closed_db_e2sp_test");
    // Not if there is anything in it: then nobody knows whose it is.
    assert!(Database::sql(
        "CREATE VIEW wp_closed_db_e2sp_test.x AS SELECT 1"
    ));
    let out = e2sp(&args);
    let text = log(&out);
    assert!(text.contains("A person must look first"), "{text}");
    assert!(!text.contains("DROP"), "{text}");
    assert!(Database::sql("DROP VIEW wp_closed_db_e2sp_test.x"));
    let out = e2sp(&args);
    assert_eq!(out.status.code(), Some(1));
    let text = log(&out);
    assert!(text.contains("the database is empty"), "{text}");
    let (_, statement) = text.split_once("e2sp command again: DROP").unwrap();
    let statement = format!("DROP{}", statement.lines().next().unwrap());
    assert_eq!(statement, "DROP DATABASE `wp_closed_db_e2sp_test`;");
    assert_closed(&site);
    assert!(Database::sql(&statement));
    password_of(&e2sp(&args), "test");
    assert_open_and_ours(&site);
}

/// Lets this host reach `site` by its name. Taken back on drop.
struct HostsEntry(Vec<u8>);

impl HostsEntry {
    /// Where names are looked up first. Docker mounts it: it can only be written.
    const FILE: &str = "/etc/hosts";

    /// Adds it.
    fn add(site: &Site) -> Self {
        let before = std::fs::read(Self::FILE).unwrap();
        let entry = format!("127.0.0.1 {}\n", site.0);
        std::fs::write(Self::FILE, [&before, entry.as_bytes()].concat()).unwrap();
        Self(before)
    }
}

impl Drop for HostsEntry {
    /// Writes the old content.
    fn drop(&mut self) {
        let _ = std::fs::write(Self::FILE, &self.0);
    }
}

/// `permalink_structure = ""` leaves the permalinks to WordPress, which asks the site
/// whether its own work: that must happen after the site was opened.
#[test]
#[ignore]
fn default_permalinks_are_those_of_wordpress_as_root() {
    let _root = root_test_lock();
    if !e2e_image_or_skip("default_permalinks_are_those_of_wordpress_as_root", WHY) {
        return;
    }
    let _config = TestFile::create(CONFIG, "[profiles.default]\npermalink_structure = \"\"\n");
    let site = Site::fresh("closed-links.e2sp.test");
    let _hosts = HostsEntry::add(&site);
    password_of(&e2sp(&["spawn", site.0, "--setup"]), "test");
    let structure = wp_text(&site, &["option", "get", "permalink_structure"]);
    assert_eq!(structure, "/%year%/%monthnum%/%day%/%postname%/");
}
