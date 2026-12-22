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

/// Runs `e2sp <args>` without colours through the command `wrapper`, which
/// limits what e2sp may do, with `env` set as in [`e2sp_with`].
fn e2sp_limited(wrapper: &[&str], args: &[&str], env: &[(&str, &str)]) -> Output {
    let kept = ["PATH", "HOME"].map(|name| (name, std::env::var_os(name).unwrap_or_default()));
    let mut command = Command::new(wrapper[0]);
    command.args(&wrapper[1..]).arg(E2SP).args(args);
    command.env_clear().envs(kept).envs(env.iter().copied());
    command.output().unwrap()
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

// ===== Failure paths of `spawn` =====
// Every case is offline: programs e2sp runs are replaced by scripts first on
// `PATH`. Each SSL case has its own site name (see `golden_static_ssl_as_root`).

/// Runs a command without root's right to ignore file permissions.
const WITHOUT_DAC: [&str; 3] = [
    "setpriv",
    "--bounding-set=-dac_override,-dac_read_search",
    "--inh-caps=-dac_override,-dac_read_search",
];

/// What nginx cannot open then, because it belongs to `www-data`.
const NGINX_LOGS: [&str; 2] = ["/var/log/nginx/access.log", "/var/log/nginx/error.log"];

/// Runs a command without the right to change owners.
const WITHOUT_CHOWN: [&str; 3] = ["setpriv", "--bounding-set=-chown", "--inh-caps=-chown"];

/// Runs a command that cannot write files of more than 512 bytes.
const FILES_OF_512_BYTES: [&str; 4] = ["sh", "-c", r#"trap '' XFSZ; ulimit -f 1; exec "$@""#, "sh"];

/// [`FILES_OF_512_BYTES`] with 1536 bytes: room for the HTTP block only.
const FILES_OF_1536_BYTES: [&str; 4] =
    ["sh", "-c", r#"trap '' XFSZ; ulimit -f 3; exec "$@""#, "sh"];

/// The MySQL server's socket.
const DB_SOCKET: &str = "/var/run/mysqld/mysqld.sock";

/// Shell command that makes every new MySQL connection fail in the same way on
/// MariaDB and MySQL; [`DbSocket`] undoes it.
const BREAK_DB: &str = "mv /var/run/mysqld/mysqld.sock /var/run/mysqld/mysqld.sock.golden-away \
    && : > /var/run/mysqld/mysqld.sock";

/// Puts the MySQL socket back on drop, if [`BREAK_DB`] ran. Declare it after
/// the [`Site`], whose cleanup needs the server.
struct DbSocket;

impl Drop for DbSocket {
    /// Restores the socket; nothing to do if it was never moved.
    fn drop(&mut self) {
        let away = MovedAway::away(DB_SOCKET);
        if Path::new(&away).exists() {
            std::fs::rename(away, DB_SOCKET).unwrap();
        }
    }
}

/// The empty directory of all SSL directories, removed (part of the image, it
/// cannot be renamed); made again on drop.
struct NoSslParent;

impl NoSslParent {
    /// Where it is.
    const PATH: &str = "/etc/nginx/ssl";

    /// Removes it. Panics if a site has files there.
    fn remove() -> Self {
        std::fs::remove_dir(Self::PATH).unwrap();
        Self
    }
}

impl Drop for NoSslParent {
    /// Makes it again.
    fn drop(&mut self) {
        std::fs::create_dir(Self::PATH).unwrap();
    }
}

/// Scripts that replace programs for one run.
struct Stubs(tempfile::TempDir);

impl Stubs {
    /// No script yet.
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    /// [`Stubs::new`] at a fixed path, for output that names a script.
    fn at_fixed_path() -> Self {
        let mut directory = tempfile::Builder::new();
        let directory = directory.prefix("golden-stubs").rand_bytes(0).tempdir();
        Self(directory.unwrap())
    }

    /// Adds the shell `script` as the program `name`. `$dir` is a directory for
    /// its files.
    fn with(self, name: &str, script: &str) -> Self {
        let dir = self.0.path().display();
        let script = format!("#!/bin/sh\ndir='{dir}'\n{script}\n");
        write_executable(&self.0.path().join(name), script.as_bytes(), 0o755);
        self
    }

    /// nginx that runs the shell command `action` instead of its `run`-th run
    /// with the arguments `args`. If that succeeds, the real nginx runs as well.
    fn nginx(args: &str, run: u32, action: &str) -> Self {
        Self::new().with(
            "nginx",
            &format!(
                "if [ \"$*\" = '{args}' ]; then\n\
                 echo run >> \"$dir/runs\"\n\
                 if [ \"$(wc -l < \"$dir/runs\")\" -eq {run} ]; then {action} || exit 1; fi\n\
                 fi\n\
                 exec /usr/sbin/nginx \"$@\""
            ),
        )
    }

    /// curl that runs the shell command `before` and then delivers a tiny
    /// "WordPress": `files` (paths; a trailing `/` makes a directory). The fake
    /// acme.sh, which never uses `--output`, gets the real curl. Everybody may
    /// write to the files, so that [`WITHOUT_DAC`] root can.
    fn wordpress(self, files: &[&str], before: &str) -> Self {
        let tree = self.0.path().join("tree/wordpress");
        std::fs::create_dir_all(&tree).unwrap();
        for file in files {
            match file.strip_suffix('/') {
                Some(directory) => std::fs::create_dir_all(tree.join(directory)).unwrap(),
                None => std::fs::write(tree.join(file), "<?php\n").unwrap(),
            }
        }
        self.with(
            "curl",
            &format!(
                "case \" $* \" in *' --output '*) ;; *) exec /usr/bin/curl \"$@\" ;; esac\n\
                 {before}\n\
                 while [ \"$1\" != --output ]; do shift; done\n\
                 exec tar -czf \"$2\" --mode=0777 -C \"$dir/tree\" wordpress"
            ),
        )
    }

    /// `PATH` that finds the scripts first.
    fn path(&self) -> String {
        let path = std::env::var("PATH").unwrap();
        format!("{}:{path}", self.0.path().display())
    }

    /// Runs `e2sp <args>` with the scripts.
    fn e2sp(&self, args: &[&str]) -> Output {
        e2sp_with(args, &[("PATH", &self.path())])
    }
}

/// Files of a "WordPress" that `spawn` accepts.
const WORDPRESS_FILES: [&str; 3] = ["index.php", "wp-config-sample.php", "wp-content/"];

/// nginx failing in a way its real version would not word.
const NGINX_FAILS: &str = "{ echo 'nginx: injected' >&2; false; }";

/// Every refusal of `spawn` before its first change, in the order of the
/// checks. `spawn-existing-name`, `spawn-database-exists` and `spawn-setup-*`
/// are above.
#[test]
#[ignore]
fn golden_spawn_refusals_as_root() {
    let _root = root_test_lock();
    let test = "golden_spawn_refusals_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-no.e2sp.test");
    let _socket = DbSocket;
    let conf = |name: &str| TestFile::create(format!("{CONF_D}/{name}"), "server {}\n");
    golden_test(&golden_dir(), E2SP, |golden| {
        let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
        golden.check("spawn-nginx-invalid", 1, &nginx.e2sp(&["spawn", site.0]));
        let bad_name = e2sp(&["spawn", "golden_no.e2sp.test"]);
        golden.check("spawn-invalid-name", 1, &bad_name);
        {
            let _deactivated = conf("golden-no.e2sp.test.conf.deactivated");
            golden.check("spawn-deactivated-name", 1, &e2sp(&["spawn", site.0]));
        }
        {
            let _no_ssl = NoSslParent::remove();
            let no_ssl = e2sp(&["spawn", site.0, "--ssl"]);
            golden.check("spawn-ssl-parent-missing", 1, &no_ssl);
        }
        {
            let _other_case = conf("Golden-No.e2sp.test.conf");
            golden.check("spawn-letter-case", 1, &e2sp(&["spawn", site.0]));
        }
        {
            let _same_database = conf("golden.no.e2sp.test.conf");
            golden.check("spawn-shared-database", 1, &e2sp(&["spawn", site.0]));
        }
        let no_php = e2sp(&["spawn", site.0, "--php", "7.4"]);
        golden.check("spawn-php-unavailable", 1, &no_php);
        let long = format!("golden-{}name.e2sp.test", "long-".repeat(9));
        golden.check("spawn-name-too-long", 1, &e2sp(&["spawn", &long]));
        {
            let ssl = format!("/etc/nginx/ssl/{}", site.0);
            std::fs::write(&ssl, "").unwrap();
            let ssl_exists = e2sp(&["spawn", site.0, "--ssl"]);
            std::fs::remove_file(ssl).unwrap();
            golden.check("spawn-ssl-directory-exists", 1, &ssl_exists);
        }
        assert!(
            Command::new("sh")
                .args(["-c", BREAK_DB])
                .status()
                .unwrap()
                .success()
        );
        golden.check("spawn-database-unknown", 1, &e2sp(&["spawn", site.0]));
    });
    Site::assert_absent(site.0);
}

/// `spawn` cannot read `conf.d`, or cannot check the site's SSL path. nginx is
/// replaced: without root's rights the real one would already refuse.
#[test]
#[ignore]
fn golden_spawn_unreadable_directories_as_root() {
    let _root = root_test_lock();
    let test = "golden_spawn_unreadable_directories_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-dark.e2sp.test");
    let stubs = Stubs::new().with("nginx", "exit 0");
    let spawn = |flag| {
        let args = ["spawn", site.0, flag];
        e2sp_limited(&WITHOUT_DAC, &args, &[("PATH", &stubs.path())])
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        {
            let _unreadable = TestMode::set(CONF_D, 0o311);
            golden.check("spawn-conf-dir-unreadable", 1, &spawn("--no-wp"));
        }
        let _closed = TestMode::set(NoSslParent::PATH, 0o600);
        // Checked before the database, so that is never asked for.
        golden.check("spawn-ssl-directory-unknown", 1, &spawn("--ssl"));
    });
    Site::assert_absent(site.0);
}

/// Each step every `spawn` has fails once: nothing is left.
#[test]
#[ignore]
fn golden_spawn_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_spawn_steps_fail_as_root") {
        return;
    }
    let site = Site::fresh("golden-steps.e2sp.test");
    let args = ["spawn", site.0, "--no-wp"];
    golden_test(&golden_dir(), E2SP, |golden| {
        let config = e2sp_limited(&FILES_OF_512_BYTES, &args, &[]);
        golden.check("spawn-config-fails", 1, &config);
        Site::assert_absent(site.0);
        {
            let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
            let _read_only = TestMode::set("/var/www/html", 0o555);
            let directory = e2sp_limited(&WITHOUT_DAC, &args, &[]);
            golden.check("spawn-site-directory-fails", 1, &directory);
        }
        Site::assert_absent(site.0);
        let ownership = e2sp_limited(&WITHOUT_CHOWN, &args, &[]);
        golden.check("spawn-ownership-fails", 1, &ownership);
        Site::assert_absent(site.0);
        let http = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        golden.check("spawn-http-config-invalid", 1, &http);
        Site::assert_absent(site.0);
        let first_reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        golden.check("spawn-first-reload-fails", 1, &first_reload);
        Site::assert_absent(site.0);
        {
            // A local user may do this; root then refuses to follow the link.
            let _writable = TestMode::set("/var/www/html", 0o777);
            let elsewhere = tempfile::tempdir().unwrap();
            let link = format!(
                "{{ rmdir /var/www/html/{0} && ln -s '{1}' /var/www/html/{0}; }}",
                site.0,
                elsewhere.path().display()
            );
            let final_ownership = Stubs::nginx("-s reload", 1, &link).e2sp(&args);
            golden.check("spawn-final-ownership-fails", 1, &final_ownership);
        }
        Site::assert_absent(site.0);
        let final_reload = Stubs::nginx("-s reload", 2, NGINX_FAILS).e2sp(&args);
        golden.check("spawn-final-reload-fails", 1, &final_reload);
        Site::assert_absent(site.0);
    });
}

/// Each step of `--ssl` fails once: nothing is left. The refused certificate
/// is above (`spawn-ssl-fails`).
#[test]
#[ignore]
fn golden_spawn_ssl_steps_fail_as_root() {
    let _root = root_test_lock();
    let test = "golden_spawn_ssl_steps_fail_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let directory = Site::fresh("golden-ssl-dir.e2sp.test");
    let unknown = Site::fresh("golden-ssl-unknown.e2sp.test");
    let install = Site::fresh("golden-ssl-install.e2sp.test");
    let append = Site::fresh("golden-ssl-append.e2sp.test");
    let https = Site::fresh("golden-ssl-https.e2sp.test");
    let args = |site: &Site| ["spawn", site.0, "--no-wp", "--ssl"];
    golden_test(&golden_dir(), E2SP, |golden| {
        let ssl = format!("/etc/nginx/ssl/{}", directory.0);
        let appears = Stubs::nginx("-s reload", 1, &format!("mkdir '{ssl}'"));
        let appears = appears.e2sp(&args(&directory));
        std::fs::remove_dir(ssl).unwrap(); // not e2sp's, so still there
        golden.check("spawn-ssl-directory-fails", 1, &appears);
        // Works for the preflight, then is gone.
        let vanishing = Stubs::at_fixed_path().with("acme.sh", "rm \"$0\"\necho v3");
        let vanishing = vanishing.e2sp(&args(&unknown));
        golden.check("spawn-registration-unknown", 1, &vanishing);
        let install = e2sp_with(&args(&install), &[("E2SP_FAKE_ACME_FAIL", "install")]);
        golden.check("spawn-ssl-install-fails", 1, &install);
        let append = e2sp_limited(&FILES_OF_1536_BYTES, &args(&append), &[]);
        golden.check("spawn-https-config-fails", 1, &append);
        let https = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&args(&https));
        golden.check("spawn-https-config-invalid", 1, &https);
    });
    for site in [&directory, &unknown] {
        Site::assert_absent(site.0);
    }
    for site in [&install, &append, &https] {
        assert_unregistered(site);
    }
}

/// Panics if anything of `site` is left but what `acme.sh --remove` keeps.
fn assert_unregistered(site: &Site) {
    let acme = Site::acme_dir(site.0);
    let conf = format!("{acme}/{}.conf", site.0);
    assert!(!Path::new(&conf).exists(), "{conf} is still registered");
    std::fs::remove_dir_all(acme).unwrap();
    Site::assert_absent(site.0);
}

/// Each step of the WordPress install fails once: nothing is left.
#[test]
#[ignore]
fn golden_spawn_wordpress_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_spawn_wordpress_steps_fail_as_root") {
        return;
    }
    let site = Site::fresh("golden-wp-steps.e2sp.test");
    let args = ["spawn", site.0];
    golden_test(&golden_dir(), E2SP, |golden| {
        let download = Stubs::new().with("curl", "echo 'curl: injected' >&2; exit 7");
        golden.check("spawn-download-fails", 1, &download.e2sp(&args));
        Site::assert_absent(site.0);
        {
            let _socket = DbSocket;
            let database = Stubs::new().wordpress(&WORDPRESS_FILES, BREAK_DB);
            golden.check("spawn-database-fails", 1, &database.e2sp(&args));
        }
        Site::assert_absent(site.0);
        let wp_config = Stubs::new().wordpress(&["index.php", "wp-content/"], "");
        golden.check("spawn-wp-config-fails", 1, &wp_config.e2sp(&args));
        Site::assert_absent(site.0);
        let files = ["index.php", "wp-config-sample.php", "wp-content"];
        let uploads = Stubs::new().wordpress(&files, "");
        golden.check("spawn-uploads-fails", 1, &uploads.e2sp(&args));
        Site::assert_absent(site.0);
    });
}

/// The last step of `spawn --ssl` with WordPress fails, and then every step of
/// the rollback: each is tried once, in reverse order, and reported.
#[test]
#[ignore]
fn golden_spawn_rollback_fails_as_root() {
    let _root = root_test_lock();
    let test = "golden_spawn_rollback_fails_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-stuck.e2sp.test");
    let _socket = DbSocket;
    // Restores the modes the script changes.
    let parents = ["/var/www/html", "/etc/nginx/ssl", CONF_D];
    let _modes = parents.map(|path| TestMode::set(path, 0o755));
    let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
    let _socket_dir = TestMode::set("/var/run/mysqld", 0o777);
    let read_only = parents.join(" ");
    // Reloads: first, by acme.sh, final.
    let stubs = Stubs::nginx(
        "-s reload",
        3,
        &format!("{{ {BREAK_DB} && chmod 0555 {read_only}; false; }}"),
    )
    .with(
        "acme.sh",
        "[ \"$1\" != --remove ] || { echo 'acme.sh: injected' >&2; exit 1; }\n\
         exec /usr/local/bin/acme.sh \"$@\"",
    )
    .wordpress(&WORDPRESS_FILES, "");
    golden_test(&golden_dir(), E2SP, |golden| {
        let args = ["spawn", site.0, "--ssl"];
        let out = e2sp_limited(&WITHOUT_DAC, &args, &[("PATH", &stubs.path())]);
        golden.check("spawn-rollback-fails", 1, &out);
        // It names a deleted certificate, so nginx and `delete` would refuse
        // to work. Its presence proves that the removal really failed.
        std::fs::remove_file(format!("{CONF_D}/{}.conf", site.0)).unwrap();
    });
}
