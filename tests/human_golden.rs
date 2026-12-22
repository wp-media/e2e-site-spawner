//! Golden tests: the human output of e2sp, compared in full with
//! `tests/golden/human/` (rules: `support/golden.rs`, regenerating:
//! docker/README.md). They pin the text while its code is restructured.
//!
//! The runs get a cleared environment, so the output is what a script sees,
//! without colours; the `*-coloured` cases force them.

/// Golden-file comparison.
#[path = "support/golden.rs"]
mod golden;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use golden::{directory_problems, golden_test};
use support::{
    db_client, e2e_image_or_skip, fake_acme_or_skip, fixture_or_skip, root_test_lock,
    write_executable,
};

/// The e2sp binary under test.
const E2SP: &str = env!("CARGO_BIN_EXE_e2sp");

/// Where nginx loads the site configs from.
const CONF_D: &str = "/etc/nginx/conf.d";

/// The WP-CLI phar e2sp runs.
const WP_CLI: &str = "/usr/local/bin/wp";

/// Where [`FailingWpCli`] keeps the real phar meanwhile.
const REAL_WP_CLI: &str = "/usr/local/bin/wp.golden-real";

/// The config file e2sp reads.
const CONFIG: &str = "/etc/e2sp/config.toml";

/// Makes the fake acme.sh refuse the certificate.
const ACME_REFUSES: (&str, &str) = ("E2SP_FAKE_ACME_FAIL", "issue");

/// The golden files. Read at run time: the Docker runs mount the repository at
/// the same path.
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/human")
}

/// Runs `e2sp <args>` with only `PATH`, `HOME` and `env` set.
fn e2sp_with(args: &[&str], env: &[(&str, &str)]) -> Output {
    let kept = ["PATH", "HOME"].map(|name| (name, std::env::var_os(name).unwrap_or_default()));
    let mut command = Command::new(E2SP);
    command.args(args).env_clear().envs(kept);
    command.envs(env.iter().copied()).output().unwrap()
}

/// Runs `e2sp <args>` without colours.
fn e2sp(args: &[&str]) -> Output {
    e2sp_with(args, &[])
}

/// Runs `e2sp <args>` with colours.
fn e2sp_coloured(args: &[&str]) -> Output {
    e2sp_with(args, &[("CLICOLOR_FORCE", "1")])
}

/// Every golden file belongs to exactly one case of this file, and none holds
/// a password.
#[test]
fn golden_directory_matches_the_cases() {
    let problems = directory_problems(&golden_dir(), include_str!("human_golden.rs"));
    assert!(problems.is_empty(), "{problems:#?}");
}

// ===== Without root =====

#[test]
fn golden_usage_errors() {
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("no-arguments", 2, &e2sp(&[]));
        golden.check("unknown-command", 2, &e2sp(&["frobnicate"]));
        golden.check("missing-site-name", 2, &e2sp(&["spawn"]));
    });
}

/// The privilege banner, which repeats the command line, plain and coloured.
#[test]
fn golden_not_root() {
    if nix::unistd::geteuid().is_root() {
        return; // No banner as root.
    }
    let args = ["spawn", "golden.e2sp.test", "--no-wp"];
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("not-root", 1, &e2sp(&args));
        golden.check("not-root-coloured", 1, &e2sp_coloured(&args));
    });
}

// ===== As root, in the Docker e2e image =====
// Only there: on another host the output also depends on its other sites (the
// whole `list`, nginx's warnings about every config).

/// [`e2e_image_or_skip`] with the reason above.
fn image_or_skip(test: &str) -> bool {
    e2e_image_or_skip(test, "its output depends on the other sites of the host")
}

/// Removes what one test leaves of its site, also after a panic.
struct Site(&'static str);

impl Site {
    /// Guard for `name`. Panics if any path of it exists already.
    fn fresh(name: &'static str) -> Self {
        Self::assert_absent(name);
        Self(name)
    }

    /// Panics if any path of the site `name` exists.
    fn assert_absent(name: &str) {
        let paths = [
            format!("{CONF_D}/{name}.conf"),
            format!("{CONF_D}/{name}.conf.deactivated"),
            format!("/var/www/html/{name}"),
            format!("/etc/nginx/ssl/{name}"),
            Self::acme_dir(name),
        ];
        for path in paths {
            assert!(!Path::new(&path).exists(), "{path} already exists");
        }
    }

    /// acme.sh's directory for `name`; e2sp only unregisters the domain.
    fn acme_dir(name: &str) -> String {
        format!("/root/.acme.sh/{name}_ecc")
    }
}

impl Drop for Site {
    /// Deletes the site (exit 0 if it is already gone) and acme.sh's files.
    fn drop(&mut self) {
        let out = e2sp(&["delete", self.0, "--force"]);
        if !out.status.success() {
            eprintln!("cleanup of {} failed: {out:?}", self.0);
        }
        let _ = std::fs::remove_dir_all(Self::acme_dir(self.0));
    }
}

/// A file one test creates; removed on drop.
struct TestFile(PathBuf);

impl TestFile {
    /// Creates `path` (0600, with its directory). Panics if it exists.
    fn create(path: impl Into<PathBuf>, content: &str) -> Self {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = path.into();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut options = std::fs::OpenOptions::new();
        let mut file = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let guard = Self(path);
        file.write_all(content.as_bytes()).unwrap();
        guard
    }
}

impl Drop for TestFile {
    /// Removes the file, best effort.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Drops its database when it goes out of scope.
struct Database(&'static str);

impl Database {
    /// Creates the empty database `name`. Panics if it exists.
    fn create(name: &'static str) -> Self {
        assert!(Self::sql(&format!("CREATE DATABASE {name}")), "{name}");
        Self(name)
    }

    /// Runs one statement as MySQL root; returns whether it succeeded.
    fn sql(statement: &str) -> bool {
        let status = db_client().args(["-e", statement]).status();
        status.unwrap().success()
    }
}

impl Drop for Database {
    /// Drops the database, best effort.
    fn drop(&mut self) {
        Self::sql(&format!("DROP DATABASE {}", self.0));
    }
}

/// Replaces the WP-CLI phar by a script that fails one command and passes
/// everything else on to the real one: a failure whose message depends on
/// neither WP-CLI nor the network. Restored on drop.
struct FailingWpCli;

impl FailingWpCli {
    /// Installs the script; `command` (e.g. `["user", "create"]`) fails.
    /// Panics if an earlier script was never restored.
    fn install(command: [&str; 2]) -> Self {
        assert!(!Path::new(REAL_WP_CLI).exists(), "{REAL_WP_CLI} exists");
        let [group, action] = command;
        let script = format!(
            "<?php\n\
             if (in_array('{group}', $argv, true) && in_array('{action}', $argv, true)) {{\n\
             \x20   fwrite(STDERR, \"Error: injected\\n\");\n\
             \x20   exit(1);\n\
             }}\n\
             pcntl_exec(PHP_BINARY, ['{REAL_WP_CLI}', ...array_slice($argv, 1)]);\n\
             exit(99);\n"
        );
        std::fs::rename(WP_CLI, REAL_WP_CLI).unwrap();
        let guard = Self;
        write_executable(Path::new(WP_CLI), script.as_bytes(), 0o755);
        guard
    }
}

impl Drop for FailingWpCli {
    /// Puts the real phar back over the script.
    fn drop(&mut self) {
        if let Err(e) = std::fs::rename(REAL_WP_CLI, WP_CLI) {
            eprintln!("cannot restore {WP_CLI}: {e}");
        }
    }
}

/// A file moved out of the way; moved back on drop.
struct MovedAway(&'static str);

impl MovedAway {
    /// Hides `path`. Panics if an earlier one was never moved back.
    fn hide(path: &'static str) -> Self {
        let away = Self::away(path);
        assert!(!Path::new(&away).exists(), "{away} exists");
        std::fs::rename(path, away).unwrap();
        Self(path)
    }

    /// Where `path` is meanwhile.
    fn away(path: &str) -> String {
        format!("{path}.golden-away")
    }
}

impl Drop for MovedAway {
    /// Moves the file back.
    fn drop(&mut self) {
        if let Err(e) = std::fs::rename(Self::away(self.0), self.0) {
            eprintln!("cannot restore {}: {e}", self.0);
        }
    }
}

/// Another mode for a path; the old one is restored on drop.
struct TestMode(&'static str, std::fs::Permissions);

impl TestMode {
    /// Gives `path` the permission bits `mode`.
    fn set(path: &'static str, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let guard = Self(path, std::fs::metadata(path).unwrap().permissions());
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        guard
    }
}

impl Drop for TestMode {
    /// Restores the mode, best effort (the path may be gone).
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.0, self.1.clone());
    }
}

/// Runs `spawn` and `update` of `site` with the same `flags` and `env`, panics
/// unless both print the same, and returns one of them: the checks in `main`
/// know neither the command nor the site.
fn refused_alike(site: &str, flags: &[&str], env: &[(&str, &str)]) -> Output {
    let run = |command| e2sp_with(&[&[command, site], flags].concat(), env);
    let (spawn, update) = (run("spawn"), run("update"));
    assert_eq!(spawn, update, "{flags:?}");
    spawn
}

/// Panics unless `fixture` is the only site, so `list` shows it and the
/// caller's sites and nothing a broken earlier test left.
fn assert_only_fixture_configured(fixture: &str) {
    let found: Vec<_> = std::fs::read_dir(CONF_D)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(found, [format!("{fixture}.conf")], "in {CONF_D}");
}

/// One site through every command, `update` with every flag. `list` runs while
/// there is one site of each kind: active (the fixture), deactivated with SSL,
/// hand-written. Downloads wordpress.org.
#[test]
#[ignore]
fn golden_site_lifecycle_as_root() {
    let _root = root_test_lock();
    let test = "golden_site_lifecycle_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let fixture = fixture_or_skip(test).expect("fixture in the e2e image");
    assert_only_fixture_configured(&fixture.site);
    let site = Site::fresh("golden-life.e2sp.test");

    golden_test(&golden_dir(), E2SP, |golden| {
        let spawn = ["spawn", site.0, "--no-wp"];
        golden.check("spawn-static", 0, &e2sp(&spawn));
        golden.check("spawn-existing-name", 1, &e2sp(&spawn));
        let update = ["update", site.0, "--php", "8.3", "--wp", "--ssl", "--setup"];
        golden.check("update-all", 0, &e2sp(&update));
        // Emptied, WordPress is not installed again: the coloured setup needs
        // no second download. The grant on the database survives.
        let database = "wp_golden_life_e2sp_test";
        let empty = format!("DROP DATABASE {database}; CREATE DATABASE {database}");
        assert!(Database::sql(&empty));
        let setup = e2sp_coloured(&["update", site.0, "--setup"]);
        golden.check("update-setup-coloured", 0, &setup);
        golden.check("deactivate", 0, &e2sp(&["deactivate", site.0]));
        {
            let _hand_written = TestFile::create(
                format!("{CONF_D}/golden-manual.e2sp.test.conf"),
                "server { listen 80; server_name golden-manual.e2sp.test; }\n",
            );
            golden.check("list", 0, &e2sp(&["list"]));
            golden.check("list-coloured", 0, &e2sp_coloured(&["list"]));
        }
        golden.check("activate", 0, &e2sp(&["activate", site.0]));
        golden.check("delete", 0, &e2sp(&["delete", site.0]));
    });
}

/// WordPress installed with both users. Downloads wordpress.org.
#[test]
#[ignore]
fn golden_spawn_setup_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_spawn_setup_as_root") {
        return;
    }
    let site = Site::fresh("golden-setup.e2sp.test");
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("spawn-setup", 0, &e2sp(&["spawn", site.0, "--setup"]));
        let again = e2sp(&["update", site.0, "--setup"]);
        golden.check("update-setup-installed", 1, &again);
    });
}

/// A failing setup step: the rollback with a database. Downloads wordpress.org.
#[test]
#[ignore]
fn golden_spawn_setup_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_spawn_setup_fails_as_root") {
        return;
    }
    let site = Site::fresh("golden-setup-fails.e2sp.test");
    let _wp_cli = FailingWpCli::install(["user", "create"]);
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("spawn-setup-fails", 1, &e2sp(&["spawn", site.0, "--setup"]));
    });
}

/// `spawn` and `update` with a certificate on static sites, and `delete` with
/// colours. Each site has its own name: for a known one the fake acme.sh reuses
/// the old certificate, which changes the text.
#[test]
#[ignore]
fn golden_static_ssl_as_root() {
    let _root = root_test_lock();
    let test = "golden_static_ssl_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let spawned = Site::fresh("golden-ssl.e2sp.test");
    let updated = Site::fresh("golden-ssl-update.e2sp.test");
    assert!(e2sp(&["spawn", updated.0, "--no-wp"]).status.success());

    golden_test(&golden_dir(), E2SP, |golden| {
        let spawn = e2sp(&["spawn", spawned.0, "--no-wp", "--ssl"]);
        golden.check("spawn-static-ssl", 0, &spawn);
        let delete = e2sp_coloured(&["delete", spawned.0]);
        golden.check("delete-coloured", 0, &delete);
        let update = ["update", updated.0, "--php", "8.3", "--ssl"];
        golden.check("update-ssl-fails", 1, &e2sp_with(&update, &[ACME_REFUSES]));
        // Finds what the refused run left in acme.sh and issues again.
        let retry = e2sp_coloured(&update);
        golden.check("update-ssl-coloured", 0, &retry);
    });
}

/// A refused certificate: the rollback with SSL files and registration.
#[test]
#[ignore]
fn golden_spawn_ssl_fails_as_root() {
    let _root = root_test_lock();
    let test = "golden_spawn_ssl_fails_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-ssl-fails.e2sp.test");
    let args = ["spawn", site.0, "--ssl"];
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp_with(&args, &[ACME_REFUSES]);
        golden.check("spawn-ssl-fails", 1, &out);
    });
}

/// A refusal before anything is created: the database exists.
#[test]
#[ignore]
fn golden_spawn_database_exists_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_spawn_database_exists_as_root") {
        return;
    }
    let site = Site::fresh("golden-db.e2sp.test");
    let database = Database::create("wp_golden_db_e2sp_test");
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("spawn-database-exists", 1, &e2sp(&["spawn", site.0]));
    });
    drop(database); // before the site: `delete` must find nothing of it
}

/// The checks before any site is looked at, in their order: everything is
/// broken at first, and each step repairs only what was reported last.
#[test]
#[ignore]
fn golden_preflight_order_as_root() {
    let _root = root_test_lock();
    let test = "golden_preflight_order_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-preflight.e2sp.test");
    let flags = ["--ssl", "--setup", "--profile", "nope"];
    let refused = || refused_alike(site.0, &flags, &[]);
    // A password of the wrong type: the message must not show it.
    let broken = "[profiles.qa]\nadmin_password = 20261222\n";
    let valid = "[profiles.qa]\nadmin_password = \"Golden-pass-2026\"\n";
    let broken_acme = tempfile::tempdir().unwrap();
    write_executable(
        &broken_acme.path().join("acme.sh"),
        b"#!/bin/sh\nexit 3\n",
        0o755,
    );
    let broken_acme = format!("{}:/usr/bin:/bin", broken_acme.path().display());

    golden_test(&golden_dir(), E2SP, |golden| {
        let config = TestFile::create(CONFIG, broken);
        let no_wp_cli = MovedAway::hide(WP_CLI);
        let no_acme = refused_alike(site.0, &flags, &[("PATH", "/usr/bin:/bin")]);
        golden.check("preflight-acme-missing", 1, &no_acme);
        let acme_fails = refused_alike(site.0, &flags, &[("PATH", &broken_acme)]);
        golden.check("preflight-acme-fails", 1, &acme_fails);
        golden.check("preflight-wp-cli-missing", 1, &refused());
        drop(no_wp_cli);
        {
            let _writable = TestMode::set("/usr/local/bin", 0o775);
            golden.check("preflight-wp-cli-unsafe", 1, &refused());
        }
        golden.check("preflight-config-invalid", 1, &refused());
        drop(config);
        let config = TestFile::create(CONFIG, valid);
        {
            let _readable = TestMode::set(CONFIG, 0o644);
            golden.check("preflight-config-insecure", 1, &refused());
        }
        golden.check("preflight-profile-unknown", 1, &refused());
        drop(config);
        golden.check("preflight-profile-without-config", 1, &refused());
    });
    Site::assert_absent(site.0);
}

/// `spawn --setup` refused by the setup preflight: nothing is created.
#[test]
#[ignore]
fn golden_spawn_setup_preflight_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_spawn_setup_preflight_as_root") {
        return;
    }
    let site = Site::fresh("golden-refused.e2sp.test");
    let _config = TestFile::create(
        CONFIG,
        "[profiles.bad]\nadmin_user = \"-bad\"\nadmin_email = \"none\"\n\
         [profiles.mars]\ntimezone = \"Mars/Base\"\n",
    );
    golden_test(&golden_dir(), E2SP, |golden| {
        let bad = e2sp(&["spawn", site.0, "--setup", "--profile", "bad"]);
        golden.check("spawn-setup-bad-profile", 1, &bad);
        {
            // Without its CLI, PHP 8.3 only gets a warning before the refusal.
            let _no_php = MovedAway::hide("/usr/bin/php8.3");
            let mars = ["--php", "8.3", "--setup", "--profile", "mars"];
            let mars = e2sp(&[&["spawn", site.0][..], &mars].concat());
            golden.check("spawn-setup-bad-timezone", 1, &mars);
        }
        let _wp_cli = FailingWpCli::install(["cli", "version"]);
        let no_cli = e2sp(&["spawn", site.0, "--setup"]);
        golden.check("spawn-setup-wp-cli-fails", 1, &no_cli);
    });
    Site::assert_absent(site.0);
}

/// `update --setup` refused by the setup preflight or because of the site:
/// its config stays as it was, although `--php` comes first.
#[test]
#[ignore]
fn golden_update_setup_preflight_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_update_setup_preflight_as_root") {
        return;
    }
    let site = Site::fresh("golden-update-refused.e2sp.test");
    assert!(e2sp(&["spawn", site.0, "--no-wp"]).status.success());
    let nginx_config = || std::fs::read(format!("{CONF_D}/{}.conf", site.0)).unwrap();
    let before = nginx_config();
    let _config = TestFile::create(CONFIG, "[profiles.bad]\nadmin_user = \"-bad\"\n");
    let update = ["update", site.0, "--php", "8.3", "--setup"];
    golden_test(&golden_dir(), E2SP, |golden| {
        let bad = e2sp(&[&update[..], &["--profile", "bad"]].concat());
        golden.check("update-setup-bad-profile", 1, &bad);
        golden.check("update-setup-not-wordpress", 1, &e2sp(&update));
        {
            let _wp_cli = FailingWpCli::install(["cli", "version"]);
            golden.check("update-setup-wp-cli-fails", 1, &e2sp(&update));
        }
        let wp_config = format!("/var/www/html/{}/wp-config.php", site.0);
        let _wp_config = TestFile::create(wp_config, "<?php\n");
        let _wp_cli = FailingWpCli::install(["core", "is-installed"]);
        golden.check("update-setup-state-unknown", 1, &e2sp(&update));
    });
    assert_eq!(nginx_config(), before);
}
