//! Golden tests: the human output of e2sp, compared in full with
//! `tests/golden/human/` (rules: `support/golden.rs`, regenerating:
//! docker/README.md). They pin the text while its code is restructured.
//!
//! The runs get a cleared environment, so the output is what a script sees,
//! without colours; the `*-coloured` cases force them.

/// Golden-file comparison.
#[path = "support/golden.rs"]
mod golden;
/// Runs, guards and failures shared with `json_spawn.rs`.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use golden::{directory_problems, golden_test};
use spawn_env::*;
use support::{
    e2e_image_or_skip, fake_acme_or_skip, fixture_or_skip, root_test_lock,
    wait_for_pending_reloads, write_executable,
};

/// The golden files. Read at run time: the Docker runs mount the repository at
/// the same path.
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/human")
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
    let _parents = ParentModes::keep();
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp_whose_rollback_fails(Stubs::new(), &["spawn", site.0, "--ssl", "--setup"]);
        golden.check("spawn-rollback-fails", 1, &out);
        // It names a deleted certificate, so nginx and `delete` would refuse
        // to work. Its presence proves that the removal really failed.
        std::fs::remove_file(format!("{CONF_D}/{}.conf", site.0)).unwrap();
    });
}

// ===== `delete` =====
// `delete` and `delete-coloured` are above. Offline, as the failures of `spawn`.

/// Every kind of site, and none. The database step cannot tell whether there
/// was one.
#[test]
#[ignore]
fn golden_delete_sites_as_root() {
    let _root = root_test_lock();
    let test = "golden_delete_sites_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-del.e2sp.test");
    let args = ["delete", site.0];
    let config = format!("{CONF_D}/{}.conf", site.0);
    let wordpress = || {
        let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
        assert!(stubs.e2sp(&["spawn", site.0]).status.success());
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_static(&site);
        golden.check("delete-static", 0, &e2sp(&args));
        golden.check("delete-nothing", 0, &e2sp(&args));
        golden.check(
            "delete-nothing-forced",
            0,
            &e2sp(&["delete", site.0, "--force"]),
        );
        wordpress();
        assert!(e2sp(&["deactivate", site.0]).status.success());
        golden.check("delete-deactivated", 0, &e2sp(&args));
        wordpress();
        std::fs::copy(&config, format!("{config}.deactivated")).unwrap();
        golden.check("delete-both-configs", 0, &e2sp(&args));
        Site::assert_absent(site.0);

        wordpress();
        let _database = Database("wp_golden_del_e2sp_test");
        let other = format!("{CONF_D}/golden.del.e2sp.test.conf");
        let _same_database = TestFile::create(other, "server {}\n");
        golden.check("delete-shared-database", 0, &e2sp(&args));
        golden.check("delete-nothing-shared-database", 0, &e2sp(&args));
    });
    Site::assert_absent(site.0);
}

/// What is left of a site without a config: listed, then removed by `--force`.
#[test]
#[ignore]
fn golden_delete_leftovers_as_root() {
    let _root = root_test_lock();
    let test = "golden_delete_leftovers_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-left.e2sp.test");
    let _socket = DbSocket;
    spawn_complete(&site);
    std::fs::remove_file(format!("{CONF_D}/{}.conf", site.0)).unwrap();
    reload_nginx();
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("delete-leftovers", 1, &e2sp(&["delete", site.0]));
        let unknown = e2sp_failing(&["database"], Stubs::new(), &["delete", site.0]);
        golden.check("delete-leftovers-unknown", 1, &unknown);
        let force = ["delete", site.0, "--force"];
        golden.check("delete-forced", 0, &e2sp(&force));
        Site::assert_deleted(site.0);

        // Too long for a database name, so only its directory can exist.
        let long = format!("golden-{}name.e2sp.test", "long-".repeat(9));
        std::fs::create_dir(format!("/var/www/html/{long}")).unwrap();
        let forced = e2sp(&["delete", &long, "--force"]);
        golden.check("delete-forced-long-name", 0, &forced);
        Site::assert_absent(&long);
    });
}

/// Every refusal of `delete` in the order of the checks; the leftovers are
/// above. The site stays as it was.
#[test]
#[ignore]
fn golden_delete_refusals_as_root() {
    let _root = root_test_lock();
    let test = "golden_delete_refusals_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-keep.e2sp.test");
    let absent = Site::fresh("golden-other.e2sp.test");
    let args = ["delete", site.0];
    let conf = |name: &str| TestFile::create(format!("{CONF_D}/{name}"), "server {}\n");
    golden_test(&golden_dir(), E2SP, |golden| {
        let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
        golden.check("delete-nginx-invalid", 1, &nginx.e2sp(&args));
        let bad_name = e2sp(&["delete", "golden_no.e2sp.test"]);
        golden.check("delete-invalid-name", 1, &bad_name);
        {
            let _no_ssl = NoSslParent::remove();
            golden.check("delete-ssl-parent-missing", 1, &e2sp(&args));
        }
        {
            let _hand_written = conf("golden-other.e2sp.test.conf.deactivated");
            let unmanaged = e2sp(&["delete", absent.0, "--force"]);
            golden.check("delete-unmanaged", 1, &unmanaged);
        }
        {
            let _other_case = conf("Golden-Other.e2sp.test.conf");
            let letter_case = e2sp(&["delete", absent.0, "--force"]);
            golden.check("delete-letter-case", 1, &letter_case);
        }
        spawn_complete(&site);
        let config = format!("{CONF_D}/{}.conf", site.0);
        let before = std::fs::read(&config).unwrap();
        {
            let uses = format!("server {{ root /var/www/html/{}; }}\n", site.0);
            let _user = TestFile::create(format!("{CONF_D}/golden-user.e2sp.test.conf"), &uses);
            golden.check("delete-files-in-use", 1, &e2sp(&args));
        }
        let nginx = Stubs::nginx("-T", 1, NGINX_FAILS);
        golden.check("delete-files-unknown", 1, &nginx.e2sp(&args));
        let no_acme = [("PATH", PATH_WITHOUT_ACME)];
        let registered = e2sp_with(&args, &no_acme);
        golden.check("delete-acme-missing", 1, &registered);
        assert_eq!(std::fs::read(&config).unwrap(), before);
        {
            // Not registered: only a warning, before the answer.
            let _untrusted = untrusted_acme();
            let warned = e2sp_with(&["delete", absent.0], &no_acme);
            golden.check("delete-acme-untrusted", 0, &warned);
        }
    });
}

/// Each removal step fails once, the others are done all the same.
#[test]
#[ignore]
fn golden_delete_steps_fail_as_root() {
    let _root = root_test_lock();
    let test = "golden_delete_steps_fail_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-part.e2sp.test");
    let fail = |step: &str| e2sp_failing(&[step], Stubs::new(), &["delete", site.0]);
    let finish = || {
        let out = e2sp(&["delete", site.0, "--force"]);
        assert!(out.status.success(), "{out:?}");
        Site::assert_deleted(site.0);
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_complete(&site);
        golden.check("delete-directory-fails", 1, &fail("site_directory"));
        finish();
        spawn_static(&site);
        golden.check("delete-nginx-config-fails", 1, &fail("nginx_config"));
        finish();
        spawn_complete(&site);
        golden.check("delete-acme-fails", 1, &fail("acme_registration"));
        finish();
        spawn_complete(&site);
        golden.check("delete-ssl-directory-fails", 1, &fail("ssl_directory"));
        finish();
        spawn_complete(&site);
        golden.check("delete-database-fails", 1, &fail("database"));
        finish();

        // Nothing of the site but its config, so that no check needs the
        // directory of the configs, which cannot be listed.
        spawn_static(&site);
        std::fs::remove_dir_all(format!("/var/www/html/{}", site.0)).unwrap();
        let nginx = Stubs::new().with("nginx", "exit 0");
        let unlisted = {
            let _unreadable = TestMode::set(CONF_D, 0o311);
            let path = [("PATH", &*nginx.path())];
            e2sp_limited(&WITHOUT_DAC, &["delete", site.0], &path)
        };
        golden.check("delete-database-unknown", 1, &unlisted);
        finish();
    });
}

/// nginx fails after the removals, alone and after a failed step, and when there
/// was nothing to remove.
#[test]
#[ignore]
fn golden_delete_nginx_fails_as_root() {
    let _root = root_test_lock();
    let test = "golden_delete_nginx_fails_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-end.e2sp.test");
    let args = ["delete", site.0];
    let run = |failing: &[&str], command: &str, run: u32| {
        spawn_static(&site);
        let nginx = Stubs::nginx(command, run, NGINX_FAILS);
        let out = e2sp_failing(failing, nginx, &args);
        assert!(e2sp(&["delete", site.0, "--force"]).status.success());
        reload_nginx();
        Site::assert_absent(site.0);
        out
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("delete-config-invalid", 1, &run(&[], "-t", 2));
        golden.check("delete-reload-fails", 1, &run(&[], "-s reload", 1));
        let invalid = run(&["database"], "-t", 2);
        golden.check("delete-partial-config-invalid", 1, &invalid);
        let reload = run(&["database"], "-s reload", 1);
        golden.check("delete-partial-reload-fails", 1, &reload);

        spawn_static(&site);
        golden.check("delete-config-unknown", 1, &e2sp_losing_nginx(&args));
        Site::assert_absent(site.0);
        reload_nginx();

        let nothing = |command, run| Stubs::nginx(command, run, NGINX_FAILS).e2sp(&args);
        golden.check("delete-nothing-config-invalid", 1, &nothing("-t", 2));
        golden.check("delete-nothing-reload-fails", 1, &nothing("-s reload", 1));
    });
}

// ===== `deactivate` and `activate` besides the normal case =====

/// Every way both commands end without renaming anything.
#[test]
#[ignore]
fn golden_toggle_refusals_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_toggle_refusals_as_root") {
        return;
    }
    let site = Site::fresh("golden-toggle.e2sp.test");
    assert!(e2sp(&["spawn", site.0, "--no-wp"]).status.success());
    let config = format!("{CONF_D}/{}.conf", site.0);
    let content = std::fs::read_to_string(&config).unwrap();
    let conf = |name: &str| TestFile::create(format!("{CONF_D}/{name}"), "server {}\n");
    let deactivate = |name: &str| e2sp(&["deactivate", name]);
    let activate = |name: &str| e2sp(&["activate", name]);

    golden_test(&golden_dir(), E2SP, |golden| {
        let broken = |command| Stubs::nginx("-t", 1, NGINX_FAILS).e2sp(&[command, site.0]);
        golden.check("deactivate-nginx-invalid", 1, &broken("deactivate"));
        golden.check("activate-nginx-invalid", 1, &broken("activate"));
        let bad_name = "golden_no.e2sp.test";
        golden.check("deactivate-invalid-name", 1, &deactivate(bad_name));
        golden.check("activate-invalid-name", 1, &activate(bad_name));
        let unknown = "golden-none.e2sp.test";
        golden.check("deactivate-unknown-site", 0, &deactivate(unknown));
        golden.check("activate-unknown-site", 1, &activate(unknown));
        {
            let _other_case = conf("Golden-None.e2sp.test.conf");
            golden.check("deactivate-letter-case", 1, &deactivate(unknown));
            golden.check("activate-letter-case", 1, &activate(unknown));
        }
        {
            let _active = conf("golden-none.e2sp.test.conf");
            golden.check("deactivate-unmanaged", 1, &deactivate(unknown));
        }
        {
            let _deactivated = conf("golden-none.e2sp.test.conf.deactivated");
            golden.check("activate-unmanaged", 1, &activate(unknown));
        }
        {
            let _twin = TestFile::create(format!("{config}.deactivated"), &content);
            golden.check("deactivate-target-exists", 1, &deactivate(site.0));
            golden.check("activate-target-exists", 1, &activate(site.0));
        }
        golden.check("activate-active-site", 0, &activate(site.0));
        assert!(deactivate(site.0).status.success());
        golden.check("deactivate-deactivated-site", 0, &deactivate(site.0));
        let refused = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&["deactivate", site.0]);
        golden.check("deactivate-deactivated-reload-fails", 1, &refused);
        let not_valid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&["deactivate", unknown]);
        golden.check("deactivate-unknown-config-invalid", 1, &not_valid);
    });
    let deactivated = std::fs::read_to_string(format!("{config}.deactivated"));
    assert_eq!(deactivated.unwrap(), content);
}

/// Each step fails: the rename; the reload, once or for good
/// (`*-config-invalid`); the check of the result (`*-not-loaded`), which undoes
/// the rename; and that undo.
#[test]
#[ignore]
fn golden_toggle_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_toggle_steps_fail_as_root") {
        return;
    }
    let site = Site::fresh("golden-toggle-fails.e2sp.test");
    assert!(e2sp(&["spawn", site.0, "--no-wp"]).status.success());
    let read_only = |command| {
        let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
        let _read_only = TestMode::set(CONF_D, 0o555);
        e2sp_limited(&WITHOUT_DAC, &[command, site.0], &[])
    };
    let reload = |command, action| Stubs::nginx("-s reload", 1, action).e2sp(&[command, site.0]);
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("deactivate-rename-fails", 1, &read_only("deactivate"));
        let refused = reload("deactivate", NGINX_FAILS);
        golden.check("deactivate-reload-fails", 1, &refused);
        golden.check("activate-rename-fails", 1, &read_only("activate"));
        golden.check("activate-reload-fails", 1, &reload("activate", NGINX_FAILS));
        let broken = reload("deactivate", NGINX_BREAKS);
        golden.check("deactivate-config-invalid", 1, &broken);
        let broken = reload("activate", NGINX_BREAKS);
        golden.check("activate-config-invalid", 1, &broken);
        let not_valid = |command| Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&[command, site.0]);
        let deactivate = not_valid("deactivate");
        golden.check("deactivate-not-loaded", 1, &deactivate);
        let undo_fails = {
            let _conf_d = TestMode::set(CONF_D, 0o755); // The script changes it.
            let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
            let fail = format!("{{ chmod 0555 {CONF_D}; echo 'nginx: injected' >&2; false; }}");
            let nginx = Stubs::nginx("-t", 2, &fail);
            let args = ["deactivate", site.0];
            e2sp_limited(&WITHOUT_DAC, &args, &[("PATH", &nginx.path())])
        };
        golden.check("deactivate-undo-fails", 1, &undo_fails);
        golden.check("activate-not-loaded", 1, &not_valid("activate"));
    });
}

// ===== `update` =====
// `update-all`, `update-ssl-{fails,coloured}` and some `update-setup-*` are
// above. Offline: WordPress is a tiny archive, WP-CLI `SimulatedWpCli`.

/// Every refusal of `update` before its first change, in the order of the
/// checks, and an `update` without anything to do.
#[test]
#[ignore]
fn golden_update_refusals_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_refusals_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-no.e2sp.test");
    let unknown = "golden-up-none.e2sp.test";
    let php = |name: &str| e2sp(&["update", name, "--php", "8.3"]);
    let conf = |name: &str| TestFile::create(format!("{CONF_D}/{name}"), "server {}\n");
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("update-invalid-name", 1, &php("golden_no.e2sp.test"));
        {
            let _no_ssl = NoSslParent::remove();
            let no_ssl = e2sp(&["update", unknown, "--ssl"]);
            golden.check("update-ssl-parent-missing", 1, &no_ssl);
        }
        let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
        let invalid = nginx.e2sp(&["update", unknown, "--wp"]);
        golden.check("update-nginx-invalid", 1, &invalid);
        golden.check("update-unknown-site", 1, &php(unknown));
        {
            let _other_case = conf("Golden-Up-None.e2sp.test.conf");
            golden.check("update-letter-case", 1, &php(unknown));
        }
        {
            let _hand_written = conf("golden-up-none.e2sp.test.conf");
            golden.check("update-unmanaged", 1, &php(unknown));
        }
        {
            let _directory = TestFile::create(format!("/var/www/html/{unknown}/x"), "");
            golden.check("update-no-config", 1, &php(unknown));
            golden.check("spawn-no-config", 1, &e2sp(&["spawn", unknown]));
        }
        std::fs::remove_dir(format!("/var/www/html/{unknown}")).unwrap();
        spawn_static(&site);
        golden.check("update-nothing", 0, &e2sp(&["update", site.0]));
        let config = config_of(&site);
        let before = std::fs::read_to_string(&config).unwrap();
        assert!(e2sp(&["deactivate", site.0]).status.success());
        golden.check("update-deactivated", 1, &php(site.0));
        assert!(e2sp(&["activate", site.0]).status.success());
        {
            let _same_database = conf("golden.up.no.e2sp.test.conf");
            let shared = e2sp(&["update", site.0, "--wp"]);
            golden.check("update-shared-database", 1, &shared);
        }
        let no_php = e2sp(&["update", site.0, "--php", "7.4"]);
        golden.check("update-php-unavailable", 1, &no_php);
        let socket = "unix:/var/run/php/php8.5-fpm.sock";
        std::fs::write(&config, before.replace(socket, "127.0.0.1:9000")).unwrap();
        let undetected = e2sp(&["update", site.0, "--ssl"]);
        golden.check("update-php-undetectable", 1, &undetected);
        // `--php` wins over the detection, so its step refuses instead.
        golden.check("update-php-not-rewritten", 1, &php(site.0));
        std::fs::write(&config, before).unwrap();
    });
}

/// `--php` alone: done, nothing to do, and each failure up to the final reload.
#[test]
#[ignore]
fn golden_update_php_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_update_php_as_root") {
        return;
    }
    let site = Site::fresh("golden-up-php.e2sp.test");
    spawn_static(&site);
    let args = ["update", site.0, "--php", "8.3"];
    let config = || std::fs::read_to_string(config_of(&site)).unwrap();
    let before = config();
    golden_test(&golden_dir(), E2SP, |golden| {
        let write = e2sp_limited(&FILES_OF_512_BYTES, &args, &[]);
        golden.check("update-php-write-fails", 1, &write);
        assert_eq!(config(), before);
        let invalid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        golden.check("update-php-config-invalid", 1, &invalid);
        assert_eq!(config(), before);
        let stuck = e2sp_with_modes(&nginx_blocking_restore(2), &args);
        golden.check("update-php-restore-fails", 1, &stuck);
        assert_ne!(config(), before);
        std::fs::write(config_of(&site), &before).unwrap();
        let combined = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&args);
        golden.check("update-final-config-invalid", 1, &combined);
        assert_eq!(config(), before);
        let stuck = e2sp_with_modes(&nginx_blocking_restore(3), &args);
        golden.check("update-final-restore-fails", 1, &stuck);
        assert_ne!(config(), before);
        std::fs::write(config_of(&site), &before).unwrap();
        let reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        golden.check("update-reload-fails", 1, &reload);
        assert_ne!(config(), before);
        std::fs::write(config_of(&site), &before).unwrap();
        golden.check("update-php", 0, &e2sp(&args));
        golden.check("update-php-unchanged", 0, &e2sp(&args));
        // Nothing to change, but nginx cannot load what is there.
        let reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        golden.check("update-php-unchanged-reload-fails", 1, &reload);
        let invalid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        golden.check("update-php-unchanged-config-invalid", 1, &invalid);
    });
}

/// `--wp`: done, and each step of it fails once.
#[test]
#[ignore]
fn golden_update_wordpress_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_update_wordpress_as_root") {
        return;
    }
    let site = Site::fresh("golden-up-wp.e2sp.test");
    let _socket = DbSocket;
    let args = ["update", site.0, "--wp"];
    let with = |files: &[&str], before: &str| Stubs::new().wordpress(files, before).e2sp(&args);
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_static(&site);
        {
            let content = format!("/var/www/html/{}/wp-content", site.0);
            std::os::unix::fs::symlink("/tmp", &content).unwrap();
            golden.check("update-wp-path-unsafe", 1, &e2sp(&args));
            std::fs::remove_file(content).unwrap();
        }
        let database = Database::create("wp_golden_up_wp_e2sp_test");
        golden.check("update-wp-database-exists", 1, &e2sp(&args));
        drop(database);
        assert!(run_shell(BREAK_DB));
        golden.check("update-wp-database-unknown", 1, &e2sp(&args));
        drop(DbSocket);
        let download = Stubs::new().with("curl", "echo 'curl: injected' >&2; exit 7");
        golden.check("update-wp-download-fails", 1, &download.e2sp(&args));
        let database = with(&WORDPRESS_FILES, BREAK_DB);
        golden.check("update-wp-database-fails", 1, &database);
        drop(DbSocket);
        respawn_static(&site);
        let config = with(&["index.php", "wp-content/"], "");
        golden.check("update-wp-config-fails", 1, &config);
        respawn_static(&site);
        let uploads = with(&["index.php", "wp-config-sample.php", "wp-content"], "");
        golden.check("update-wp-uploads-fails", 1, &uploads);
        respawn_static(&site);
        let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
        let ownership = e2sp_limited(&WITHOUT_CHOWN, &args, &[("PATH", &stubs.path())]);
        golden.check("update-wp-ownership-fails", 1, &ownership);
        respawn_static(&site);
        golden.check("update-wp", 0, &with(&WORDPRESS_FILES, ""));
        golden.check("update-wp-exists", 1, &e2sp(&args));
    });
}

/// `--wp` for a site whose name is too long for a database. It has only its
/// config: nginx would need a setting to serve it.
#[test]
#[ignore]
fn golden_update_wordpress_long_name_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("golden_update_wordpress_long_name_as_root") {
        return;
    }
    let source = Site::fresh("golden-up-src.e2sp.test");
    spawn_static(&source);
    let long = format!("golden-{}name.e2sp.test", "long-".repeat(9));
    let content = std::fs::read_to_string(config_of(&source)).unwrap();
    let _config = TestFile::create(format!("{CONF_D}/{long}.conf"), &content);
    let nginx = Stubs::new().with("nginx", "exit 0");
    golden_test(&golden_dir(), E2SP, |golden| {
        let refused = nginx.e2sp(&["update", &long, "--wp"]);
        golden.check("update-wp-name-too-long", 1, &refused);
    });
}

/// `--ssl` on a site with SSL, or parts of it, and each failure up to the
/// certificate.
#[test]
#[ignore]
fn golden_update_ssl_certificate_fails_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_ssl_certificate_fails_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-cert.e2sp.test");
    let ssl = format!("/etc/nginx/ssl/{}", site.0);
    let args = ["update", site.0, "--ssl"];
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_static(&site);
        std::fs::create_dir(&ssl).unwrap();
        golden.check("update-ssl-directory-exists", 1, &e2sp(&args));
        std::fs::write(format!("{ssl}/privkey.pem"), "").unwrap();
        golden.check("update-ssl-leftovers", 1, &e2sp(&args));
        std::fs::remove_dir_all(&ssl).unwrap();
        // Works for the preflight, then is gone.
        let vanishing = Stubs::at_fixed_path().with("acme.sh", "rm \"$0\"\necho v3");
        let vanishing = vanishing.e2sp(&args);
        golden.check("update-ssl-registration-unknown", 1, &vanishing);
        let refuses = e2sp_with(&args, &[ACME_REFUSES]);
        golden.check("update-ssl-only-fails", 1, &refuses);
        assert!(!Path::new(&ssl).exists());

        respawn_static(&site);
        let install = e2sp_with(&args, &[("E2SP_FAKE_ACME_FAIL", "install")]);
        golden.check("update-ssl-install-fails", 1, &install);

        // Tracked by acme.sh before the run: that stays.
        respawn_static(&site);
        let root = format!("/var/www/html/{}", site.0);
        let issue = ["--issue", "-d", site.0, "--webroot", &root];
        let mut acme = Command::new("acme.sh");
        let issued = acme.args(issue).args(["--server", "letsencrypt"]).output();
        assert!(issued.unwrap().status.success());
        let install = e2sp_with(&args, &[("E2SP_FAKE_ACME_FAIL", "install")]);
        golden.check("update-ssl-registered-before", 1, &install);

        // Neither the directory nor the registration can be removed.
        respawn_static(&site);
        let stuck = Stubs::new().with(
            "acme.sh",
            "case \"$1\" in\n\
             --install-cert) chmod 0555 /etc/nginx/ssl; echo 'acme.sh: injected' >&2; exit 1 ;;\n\
             --remove) echo 'acme.sh: injected' >&2; exit 1 ;;\n\
             esac\n\
             exec /usr/local/bin/acme.sh \"$@\"",
        );
        let stuck = e2sp_with_modes(&stuck, &args);
        golden.check("update-ssl-undo-fails", 1, &stuck);
        assert!(Path::new(&ssl).exists());
    });
}

/// `--ssl` fails after the certificate was installed, up to the final reload,
/// also together with `--php`: acme.sh has then reloaded nginx with the new
/// PHP version.
#[test]
#[ignore]
fn golden_update_ssl_config_fails_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_ssl_config_fails_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-https.e2sp.test");
    let config = config_of(&site);
    let ssl = ["update", site.0, "--ssl"];
    let both = ["update", site.0, "--php", "8.3", "--ssl"];
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_static(&site);
        let before = std::fs::read_to_string(&config).unwrap();
        // The config is away when it is read again.
        let vanishing = Stubs::new().with(
            "acme.sh",
            &format!(
                "/usr/local/bin/acme.sh \"$@\" || exit\n\
                 [ \"$1\" != --install-cert ] || mv '{config}' \"$dir/config\""
            ),
        );
        golden.check("update-ssl-config-unreadable", 1, &vanishing.e2sp(&ssl));
        std::fs::write(&config, &before).unwrap();

        respawn_static(&site);
        let append = e2sp_limited(&FILES_OF_1536_BYTES, &ssl, &[]);
        golden.check("update-ssl-append-fails", 1, &append);
        respawn_static(&site);
        let invalid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&ssl);
        golden.check("update-ssl-config-invalid", 1, &invalid);
        respawn_static(&site);
        let stuck = e2sp_with_modes(&nginx_blocking_restore(2), &ssl);
        golden.check("update-ssl-restore-fails", 1, &stuck);

        respawn_static(&site);
        let php = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&both);
        golden.check("update-ssl-skipped", 1, &php);
        let combined = Stubs::nginx("-t", 4, NGINX_FAILS).e2sp(&both);
        golden.check("update-php-ssl-final-config-invalid", 1, &combined);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), before);
        respawn_static(&site);
        let stuck = e2sp_with_modes(&nginx_blocking_restore(4), &both);
        golden.check("update-php-ssl-final-restore-fails", 1, &stuck);
        respawn_static(&site);
        // The first reload is acme.sh's.
        let reload = Stubs::nginx("-s reload", 2, NGINX_FAILS).e2sp(&both);
        golden.check("update-php-ssl-reload-fails", 1, &reload);
        let block_off = std::fs::read_to_string(&config).unwrap();
        let block_off = block_off.replace("listen 443 ssl", "# listen 443 ssl");
        std::fs::write(&config, block_off).unwrap();
        golden.check("update-ssl-block-disabled", 1, &e2sp(&ssl));

        // The certificate stays root's: a warning only.
        respawn_static(&site);
        const USER: &str = "golden-gone";
        assert!(run_shell(&format!("useradd {USER}")));
        // Gone after acme.sh's reload command, which names it too.
        let acme = Stubs::new().with(
            "acme.sh",
            &format!(
                "/usr/local/bin/acme.sh \"$@\" || exit\n\
                 [ \"$1\" != --install-cert ] || userdel {USER}"
            ),
        );
        let env = [("PATH", &*acme.path()), ("SUDO_USER", USER)];
        golden.check("update-ssl-ownership-fails", 0, &e2sp_with(&ssl, &env));
        golden.check("update-ssl-enabled", 0, &e2sp(&ssl));
        golden.check("update-ssl-enabled-php", 0, &e2sp(&both));
        // Whether HTTPS works cannot be told without the reload.
        let reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&ssl);
        golden.check("update-ssl-enabled-reload-fails", 1, &reload);
    });
}

/// `--ssl` on a site with the config of e2sp 0.1.x, which gets the locations for
/// challenges first: what is said about them at every end.
#[test]
#[ignore]
fn golden_update_ssl_old_site_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_ssl_old_site_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-old.e2sp.test");
    let ssl = ["update", site.0, "--ssl"];
    let both = ["update", site.0, "--php", "8.3", "--ssl"];
    let root = format!("/var/www/html/{}", site.0);
    golden_test(&golden_dir(), E2SP, |golden| {
        respawn_legacy(&site);
        let refused = e2sp_with(&ssl, &[ACME_REFUSES]);
        golden.check("update-ssl-old-refused", 1, &refused);
        let issue = ["--issue", "-d", site.0, "--webroot", &root];
        let mut acme = Command::new("acme.sh");
        let issued = acme
            .args(issue)
            .args(["--server", "letsencrypt", "--force"]);
        assert!(issued.output().unwrap().status.success());
        let install = e2sp_with(&ssl, &[("E2SP_FAKE_ACME_FAIL", "install")]);
        golden.check("update-ssl-old-registered-before", 1, &install);

        respawn_legacy(&site);
        let invalid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&ssl);
        golden.check("update-ssl-old-config-invalid", 1, &invalid);
        let reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&ssl);
        golden.check("update-ssl-old-reload-fails", 1, &reload);
        // The first reload is lost, as if nginx could not open a port.
        wait_for_pending_reloads();
        let lost = Stubs::nginx("-s reload", 1, "exit 0").e2sp(&ssl);
        golden.check("update-ssl-old-not-served", 1, &lost);
        let last = Stubs::nginx("-t", 4, NGINX_FAILS).e2sp(&ssl);
        golden.check("update-ssl-old-final-config-invalid", 1, &last);

        respawn_legacy(&site);
        let last = Stubs::nginx("-t", 5, NGINX_FAILS).e2sp(&both);
        golden.check("update-php-ssl-old-final-config-invalid", 1, &last);
        respawn_legacy(&site);
        let stuck = e2sp_with_modes(&nginx_blocking_restore(5), &both);
        golden.check("update-php-ssl-old-final-restore-fails", 1, &stuck);

        let old = respawn_legacy(&site);
        let edited = old.replace("# Serve ACME challenges", "# Challenges");
        load_config(&site, &edited);
        golden.check("update-ssl-edited", 1, &e2sp(&ssl));
        load_config(&site, &old);
        golden.check("update-ssl-old", 0, &e2sp(&ssl));
    });
}

/// `migrate-acme` on sites with the config and registration of e2sp 0.1.x: all sites,
/// where one is edited and one deactivated, a repeat, the edited one deactivated, one
/// site, and each failure.
#[test]
#[ignore]
fn golden_migrate_acme_as_root() {
    let _root = root_test_lock();
    let test = "golden_migrate_acme_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let fixture = fixture_or_skip(test).expect("fixture in the e2e image");
    assert_only_fixture_configured(&fixture.site);
    let old = Site::fresh("golden-move-a.e2sp.test");
    let edited = Site::fresh("golden-move-b.e2sp.test");
    let off = Site::fresh("golden-move-c.e2sp.test");
    for site in [&old, &edited, &off] {
        respawn_legacy_https(site);
    }
    let text = legacy_https_config_of(&edited);
    let mine = text.replace("# Serve ACME challenges", "# Mine");
    load_config(&edited, &mine);
    assert!(e2sp(&["deactivate", off.0]).status.success());
    let one = ["migrate-acme", old.0];
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("migrate-acme-all", 1, &e2sp(&["migrate-acme"]));
        golden.check("migrate-acme-again", 0, &e2sp(&one));
        assert!(e2sp(&["deactivate", edited.0]).status.success());
        let refused = e2sp(&["migrate-acme", edited.0]);
        golden.check("migrate-acme-deactivated", 1, &refused);
        make_legacy_https(&old);
        golden.check("migrate-acme-one", 0, &e2sp(&one));

        make_legacy_https(&old);
        let refused = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&one);
        golden.check("migrate-acme-not-begun", 1, &refused);
        let invalid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&one);
        golden.check("migrate-acme-config-invalid", 1, &invalid);
        let refused = Stubs::nginx("-s reload", 2, NGINX_FAILS).e2sp(&one);
        golden.check("migrate-acme-reload-fails", 1, &refused);
        let lost = Stubs::nginx("-s reload", 2, "exit 0").e2sp(&one);
        golden.check("migrate-acme-not-loaded", 1, &lost);
        set_webroot_line(&old, "Le_Webroot='/srv/golden'");
        golden.check("migrate-acme-foreign", 0, &e2sp(&one));
        let unknown = e2sp(&["migrate-acme", "golden-move-none.e2sp.test"]);
        golden.check("migrate-acme-unknown-site", 1, &unknown);
    });
}

/// Runs a shell command; returns whether it succeeded.
fn run_shell(command: &str) -> bool {
    let status = Command::new("sh").args(["-c", command]).status();
    status.unwrap().success()
}

/// Every way the URLs of an installed WordPress end after a new certificate.
#[test]
#[ignore]
fn golden_update_ssl_switches_urls_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_ssl_switches_urls_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-urls.e2sp.test");
    let args = ["update", site.0, "--ssl"];
    let http = format!("http://{}", site.0);
    let wp_cli = SimulatedWpCli::install();
    golden_test(&golden_dir(), E2SP, |golden| {
        respawn_wordpress(&site);
        golden.check("update-urls-not-installed", 0, &e2sp(&args));

        respawn_wordpress(&site);
        wp_cli.installed(&http, &http);
        golden.check("update-urls-switched", 0, &e2sp(&args));

        respawn_wordpress(&site);
        wp_cli.installed(&http, &http);
        wp_cli.set("multisite", "");
        golden.check("update-urls-multisite", 0, &e2sp(&args));

        respawn_wordpress(&site);
        wp_cli.installed(&http, "http://elsewhere.test");
        wp_cli.set("siteurl.constant", "");
        golden.check("update-urls-kept", 0, &e2sp(&args));

        respawn_wordpress(&site);
        wp_cli.set("fails", "core is-installed");
        golden.check("update-urls-unknown", 0, &e2sp(&args));

        // The first reload is acme.sh's.
        respawn_wordpress(&site);
        wp_cli.installed(&http, &http);
        let reload = Stubs::nginx("-s reload", 2, NGINX_FAILS).e2sp(&args);
        golden.check("update-urls-postponed", 1, &reload);
    });
}

/// `--ssl` on a site with HTTPS: finishes the switch of the URLs, has nothing to
/// do, or is refused; and each failure of a switch.
#[test]
#[ignore]
fn golden_update_ssl_resumed_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_ssl_resumed_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-again.e2sp.test");
    spawn_complete(&site);
    let args = ["update", site.0, "--ssl"];
    let http = format!("http://{}", site.0);
    let https = format!("https://{}", site.0);
    let wp_cli = SimulatedWpCli::install();
    let pending = || wp_cli.installed(&http, &http);
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("update-again-not-installed", 0, &e2sp(&args));
        pending();
        golden.check("update-again-switched", 0, &e2sp(&args));
        golden.check("update-again-nothing-left", 0, &e2sp(&args));
        wp_cli.installed(&https, "http://elsewhere.test");
        golden.check("update-again-kept", 0, &e2sp(&args));
        wp_cli.set("multisite", "");
        golden.check("update-again-multisite", 0, &e2sp(&args));
        wp_cli.set("fails", "eval");
        golden.check("update-again-unknown", 1, &e2sp(&args));

        pending();
        wp_cli.set("fails", "option update home");
        golden.check("update-again-write-fails", 1, &e2sp(&args));
        pending();
        wp_cli.set("siteurl.ignored", "");
        wp_cli.set("home.used", &http);
        golden.check("update-again-not-used", 1, &e2sp(&args));
        pending();
        wp_cli.set("fails-after-update", "eval");
        golden.check("update-again-not-read-back", 1, &e2sp(&args));
        pending();
        let reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        golden.check("update-again-reload-fails", 1, &reload);
        let invalid = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        golden.check("update-again-config-invalid", 1, &invalid);

        let _no_openssl = MovedAway::hide("/usr/bin/openssl");
        golden.check("update-again-not-live", 1, &e2sp(&args));
        wp_cli.installed(&https, &https);
        wp_cli.set("multisite", "");
        golden.check("update-again-refused", 1, &e2sp(&args));
        wp_cli.not_installed();
        let not_installed = e2sp(&args);
        golden.check("update-again-refused-not-installed", 1, &not_installed);
    });
}

/// `--setup` that was prepared but does not run, or fails; and the warning when
/// it installs with `http`.
#[test]
#[ignore]
fn golden_update_setup_fails_as_root() {
    let _root = root_test_lock();
    let test = "golden_update_setup_fails_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("golden-up-setup.e2sp.test");
    respawn_wordpress(&site);
    let setup = ["update", site.0, "--setup"];
    // `--php` only for its reload, during which something happens.
    let switch = |php| ["update", site.0, "--php", php, "--setup"];
    let wp_cli = SimulatedWpCli::install();
    let state = |name: &str, content: &str| {
        let path = format!("{}/{name}", SimulatedWpCli::STATE);
        format!("printf '{content}' > {path}")
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let during_reload =
            |php, action: &str| Stubs::nginx("-s reload", 1, action).e2sp(&switch(php));
        let installed = during_reload("8.3", &state("installed", ""));
        golden.check("update-setup-installed-meanwhile", 1, &installed);
        wp_cli.not_installed();
        let unknown = during_reload("8.5", &state("fails", "core is-installed"));
        golden.check("update-setup-unknown-meanwhile", 1, &unknown);
        wp_cli.not_installed();
        let wp_config = format!("/var/www/html/{}/wp-config.php", site.0);
        let gone = during_reload("8.3", &format!("mv {wp_config} {wp_config}.away"));
        golden.check("update-setup-gone-meanwhile", 1, &gone);
        std::fs::rename(format!("{wp_config}.away"), &wp_config).unwrap();

        wp_cli.not_installed();
        wp_cli.set("installed-late", "");
        golden.check("update-setup-installed-late", 1, &e2sp(&setup));
        let failing = |command: &str| {
            wp_cli.not_installed();
            wp_cli.set("fails", command);
            e2sp(&setup)
        };
        golden.check("update-setup-install-fails", 1, &failing("core install"));
        golden.check("update-setup-option-fails", 1, &failing("option get"));
        golden.check("update-setup-user-fails", 1, &failing("user create"));

        wp_cli.not_installed();
        let skipped = Stubs::nginx("-t", 2, NGINX_FAILS);
        let skipped = skipped.e2sp(&["update", site.0, "--php", "8.5", "--ssl", "--setup"]);
        golden.check("update-setup-skipped", 1, &skipped);
        let reload = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&switch("8.5"));
        golden.check("update-setup-reload-fails", 1, &reload);
        let unchanged = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&setup);
        golden.check("update-setup-unchanged-reload-fails", 1, &unchanged);
        let wordpress = e2sp(&["update", site.0, "--wp", "--setup"]);
        golden.check("update-setup-wp-exists", 1, &wordpress);

        assert!(e2sp(&["update", site.0, "--ssl"]).status.success());
        let config = std::fs::read_to_string(config_of(&site)).unwrap();
        let disabled = config.replace("listen 443 ssl", "# listen 443 ssl");
        std::fs::write(config_of(&site), disabled).unwrap();
        golden.check("update-setup-http", 0, &e2sp(&setup));
        std::fs::write(config_of(&site), config).unwrap();
    });
}
