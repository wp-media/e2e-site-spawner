// This file contains integration tests for the CLI tool, ensuring that all commands work as expected.

#[cfg(test)]
mod tests {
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
            // With root: expect domain validation error (invalid_domain has no TLD)
            // or success if domain is valid and system is configured
            let result = cmd.assert();

            // The command should at least not fail with privilege error
            let output = String::from_utf8_lossy(&result.get_output().stdout);
            assert!(!output.contains("ELEVATED PRIVILEGES REQUIRED"));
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
            // With root: might succeed or fail based on system state
            // (nginx installed, paths exist, etc.)
            let result = cmd.output().unwrap();

            if !result.status.success() {
                let stderr = String::from_utf8_lossy(&result.stderr);
                let stdout = String::from_utf8_lossy(&result.stdout);

                // Should NOT be a privilege error
                assert!(!stdout.contains("ELEVATED PRIVILEGES REQUIRED"));
                assert!(!stderr.contains("ELEVATED PRIVILEGES REQUIRED"));

                // Might fail for other valid reasons:
                // - Site already exists
                // - Nginx not installed
                // - Path issues
                // etc.
            }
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
            // With root: must NOT be a privilege error (it may still fail for other
            // reasons, e.g. the site does not exist).
            let result = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&result.stdout);
            assert!(!stdout.contains("ELEVATED PRIVILEGES REQUIRED"));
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

    /// Deletes the qa9 site on drop, so cleanup also runs when an assertion
    /// panics. Only constructed after this test's own spawn succeeded, so a
    /// pre-existing site is never deleted.
    struct DeleteSiteGuard(&'static str);

    impl Drop for DeleteSiteGuard {
        /// Runs `e2sp delete <site>` (non-interactive; no confirmation prompt).
        fn drop(&mut self) {
            let ok = cmd!()
                .args(["delete", self.0])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !ok {
                eprintln!("cleanup failed: run `sudo e2sp delete {}` manually", self.0);
            }
        }
    }

    /// Spawns a static site on PHP-FPM 8.3 for real. Run manually as root on a
    /// disposable QA VM: `sudo cargo test -- --ignored test_spawn_with_php_as_root`.
    /// Succeeds only with a live php8.3-fpm socket; otherwise it must fail with
    /// the preflight message and leave nothing behind. Only ever touches qa9,
    /// and refuses to run if qa9 already exists.
    #[test]
    #[ignore]
    fn test_spawn_with_php_as_root() {
        const DOMAIN: &str = "qa9.e2e.rocketlabsqa.ovh";
        let conf = format!("/etc/nginx/conf.d/{DOMAIN}.conf");
        let pre_existing = [
            conf.clone(),
            format!("{conf}.deactivated"),
            format!("/var/www/html/{DOMAIN}"),
        ];
        for path in &pre_existing {
            assert!(
                !std::path::Path::new(path).exists(),
                "{path} already exists; remove the qa9 site before running this test"
            );
        }
        let out = cmd!()
            .args(["spawn", DOMAIN, "--no-wp", "--php", "8.3"])
            .output()
            .unwrap();
        if out.status.success() {
            let _cleanup = DeleteSiteGuard(DOMAIN);
            let content = std::fs::read_to_string(&conf).unwrap();
            assert!(content.contains("php8.3-fpm.sock"));
            assert!(!content.contains("php8.5-fpm.sock"));
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("PHP-FPM 8.3 is not available"), "{stderr}");
            assert!(!std::path::Path::new(&conf).exists());
        }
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

    /// Spawns a static qa9 site on PHP-FPM 8.1 (legacy-style), switches it to
    /// 8.5 with `update --php 8.5`, then checks `update --php 9.9` fails without
    /// touching the file. Run manually as root on a disposable QA VM with
    /// php8.1-fpm and php8.5-fpm: `sudo cargo test -- --ignored
    /// test_update_php_as_root`. With a socket missing, the matching preflight
    /// error is asserted instead. Only ever touches qa9, and refuses to run if
    /// qa9 already exists.
    #[test]
    #[ignore]
    fn test_update_php_as_root() {
        const DOMAIN: &str = "qa9.e2e.rocketlabsqa.ovh";
        let conf = format!("/etc/nginx/conf.d/{DOMAIN}.conf");
        for path in [
            conf.clone(),
            format!("{conf}.deactivated"),
            format!("/var/www/html/{DOMAIN}"),
        ] {
            assert!(
                !std::path::Path::new(&path).exists(),
                "{path} already exists; remove the qa9 site before running this test"
            );
        }
        let spawned = cmd!()
            .args(["spawn", DOMAIN, "--no-wp", "--php", "8.1"])
            .output()
            .unwrap();
        if !spawned.status.success() {
            let stderr = String::from_utf8_lossy(&spawned.stderr);
            assert!(stderr.contains("PHP-FPM 8.1 is not available"), "{stderr}");
            return;
        }
        let _cleanup = DeleteSiteGuard(DOMAIN);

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

    /// Spawns a WordPress site with `--setup` for real. Run manually as root
    /// on a disposable QA VM with WP-CLI at /usr/local/bin/wp (root-owned,
    /// 0755) and php8.5-cli/-mysql: `sudo cargo test -- --ignored
    /// test_spawn_setup_as_root`. Only ever touches qa8, and refuses to run
    /// if qa8 already exists.
    #[test]
    #[ignore]
    fn test_spawn_setup_as_root() {
        const DOMAIN: &str = "qa8.e2e.rocketlabsqa.ovh";
        let conf = format!("/etc/nginx/conf.d/{DOMAIN}.conf");
        let root = format!("/var/www/html/{DOMAIN}");
        for path in [conf.clone(), format!("{conf}.deactivated"), root.clone()] {
            assert!(
                !std::path::Path::new(&path).exists(),
                "{path} already exists; remove the qa8 site before running this test"
            );
        }
        let out = cmd!().args(["spawn", DOMAIN, "--setup"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _cleanup = DeleteSiteGuard(DOMAIN);
        let stdout = String::from_utf8_lossy(&out.stdout);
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

    /// Turns a static qa7 site into an installed WordPress site with
    /// `update --wp --setup`, then checks `update --setup` refuses the
    /// installed site. Also checks `update --setup` refuses the static site
    /// first (no `wp-config.php`). Run manually as root on a disposable QA VM
    /// with WP-CLI at /usr/local/bin/wp (root-owned, 0755) and
    /// php8.5-fpm/-cli/-mysql: `sudo cargo test -- --ignored
    /// test_update_wp_setup_as_root`. Only ever touches qa7, and refuses to
    /// run if qa7 already exists.
    #[test]
    #[ignore]
    fn test_update_wp_setup_as_root() {
        const DOMAIN: &str = "qa7.e2e.rocketlabsqa.ovh";
        let conf = format!("/etc/nginx/conf.d/{DOMAIN}.conf");
        let root = format!("/var/www/html/{DOMAIN}");
        for path in [conf.clone(), format!("{conf}.deactivated"), root.clone()] {
            assert!(
                !std::path::Path::new(&path).exists(),
                "{path} already exists; remove the qa7 site before running this test"
            );
        }
        let spawned = cmd!().args(["spawn", DOMAIN, "--no-wp"]).output().unwrap();
        assert!(
            spawned.status.success(),
            "{}",
            String::from_utf8_lossy(&spawned.stderr)
        );
        let _cleanup = DeleteSiteGuard(DOMAIN);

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
    // fake fails them instead, so the suite cannot pass by skipping.

    /// Marker the fake prints in `acme.sh --version`.
    const FAKE_ACME_MARKER: &str = "e2sp-fake-acme";

    /// Where acme.sh (and the fake) keep per-domain state for root.
    const ACME_HOME: &str = "/root/.acme.sh";

    /// Env var the fake reads to inject a failure (`issue` or `install`).
    const FAKE_ACME_FAIL_ENV: &str = "E2SP_FAKE_ACME_FAIL";

    /// Env var the e2e image sets (`ENV E2SP_E2E=1`): the fake must be there.
    const E2E_IMAGE_ENV: &str = "E2SP_E2E";

    /// Returns `true` when `acme.sh` is the e2sp fake. Otherwise prints
    /// `SKIPPED (<test>): acme.sh is not the e2sp fake` on stderr and returns
    /// `false`. libtest has no runtime skip and captures `eprintln!` of
    /// passing tests, so the line goes straight to the stderr handle (not
    /// captured) to keep the skip visible.
    ///
    /// # Panics
    /// When [`E2E_IMAGE_ENV`] is set (non-empty) and `acme.sh` is not the
    /// working fake: inside the e2e image a skip would hide a broken fake.
    fn fake_acme_or_skip(test: &str) -> bool {
        use std::io::Write;
        let is_fake = std::process::Command::new("acme.sh")
            .arg("--version")
            .output()
            .map(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).contains(FAKE_ACME_MARKER)
            })
            .unwrap_or(false);
        let in_e2e_image = std::env::var_os(E2E_IMAGE_ENV).is_some_and(|v| !v.is_empty());
        assert!(
            is_fake || !in_e2e_image,
            "{test}: {E2E_IMAGE_ENV} is set but `acme.sh --version` is not the working e2sp fake"
        );
        if !is_fake {
            // Best effort: a closed stderr must not fail the (skipped) test.
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED ({test}): acme.sh is not the e2sp fake"
            );
        }
        is_fake
    }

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

    /// Returns whether database `name` exists (asks MariaDB over the socket).
    /// Panics if MariaDB cannot be queried, so "absent" is never assumed.
    fn database_exists(name: &str) -> bool {
        let out = std::process::Command::new("mariadb")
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
                let ok = cmd!()
                    .args(["delete", self.site.0])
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
        let mut last = String::new();
        for _ in 0..25 {
            let out = std::process::Command::new("curl")
                .args(["-sS", "-i", "--max-time", "5", "--cacert"])
                .arg(format!("{}/fullchain.pem", site.ssl_root()))
                .arg("--resolve")
                .arg(format!("{}:443:127.0.0.1", site.0))
                .arg(format!("https://{}/", site.0))
                .output()
                .unwrap();
            last = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            // Status line is `HTTP/<version> <code> ...` (the template enables HTTP/2).
            let status = last
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1));
            if out.status.success() && status == Some(expected.to_string().as_str()) {
                return last;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        panic!("https://{} never answered {expected}:\n{last}", site.0);
    }

    /// Asserts the spawn/update installed a working certificate: an HTTPS
    /// block in the config, key (0600) + fullchain in the SSL dir, and the
    /// domain tracked by acme.sh for renewal.
    fn assert_ssl_installed(site: &SslTestSite) {
        use std::os::unix::fs::PermissionsExt;
        let content = std::fs::read_to_string(site.conf()).unwrap();
        assert!(
            content.contains("######E2SP-HTTP-CONFIGURATION######"),
            "{content}"
        );
        assert!(
            content.contains("######E2SP-HTTPS-CONFIGURATION######"),
            "{content}"
        );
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
        if !fake_acme_or_skip("test_ssl_spawn_static_then_delete_as_root") {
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
        assert!(response.contains("Welcome to Your New Site!"), "{response}");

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

    /// `update --ssl` turns an HTTP-only site into an HTTPS one; a second
    /// `update --ssl` refuses and leaves the config untouched.
    #[test]
    #[ignore]
    fn test_ssl_update_enables_https_as_root() {
        if !fake_acme_or_skip("test_ssl_update_enables_https_as_root") {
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
        assert!(!http_only.contains("######E2SP-HTTPS-CONFIGURATION######"));
        assert!(!std::path::Path::new(&site.ssl_root()).exists());

        let updated = cmd!().args(["update", site.0, "--ssl"]).output().unwrap();
        assert!(
            updated.status.success(),
            "{}",
            String::from_utf8_lossy(&updated.stderr)
        );
        assert_ssl_installed(&site);
        let response = https_get(&site, 200);
        assert!(response.contains("Welcome to Your New Site!"), "{response}");

        let with_https = std::fs::read_to_string(site.conf()).unwrap();
        let again = cmd!().args(["update", site.0, "--ssl"]).output().unwrap();
        assert_eq!(again.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&again.stderr);
        assert!(stderr.contains("SSL seems to already exist"), "{stderr}");
        assert_eq!(std::fs::read_to_string(site.conf()).unwrap(), with_https);
    }

    /// A failed issuance (injected `Verify error`) reverts the spawn: no
    /// config, site dir or SSL dir is left. SSL runs before WordPress, so no
    /// DB is ever created (checked anyway). Like real acme.sh, the fake has
    /// already registered the domain, so the rollback must unregister it (see
    /// [`assert_rolled_back`]).
    #[test]
    #[ignore]
    fn test_ssl_spawn_rollback_on_issue_failure_as_root() {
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

    // ===== BEGIN P6.5: acme.sh rollback + container-only root branches =====
    // Uses the P6.3 helpers above. Root branches of older tests that reach
    // acme.sh (`delete` runs `acme.sh --remove`, `spawn --ssl` runs
    // `--issue`) live here, `#[ignore]`d and gated on the fake, so a QA VM's
    // real acme.sh (and its real sites) are never touched by `cargo test`.

    /// Called by a non-ignored test when running as root: its root branch
    /// moved to `<test>_as_root` (ignored, fake-gated). Prints a visible
    /// `SKIPPED` line (raw stderr handle: libtest captures `eprintln!`).
    fn root_branch_moved(test: &str) {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED ({test}): root branch runs as {test}_as_root (e2e image only)"
        );
    }

    /// Root branch of `test_delete_site_behavior`.
    #[test]
    #[ignore]
    fn test_delete_site_behavior_as_root() {
        if !fake_acme_or_skip("test_delete_site_behavior_as_root") {
            return;
        }
        assert!(is_running_as_root(), "the e2e image runs tests as root");
        let mut cmd = cmd!();
        cmd.arg("delete").arg(TEST_DOMAIN);
        {
            // With root: might fail if site doesn't exist
            let result = cmd.output().unwrap();

            if !result.status.success() {
                let stderr = String::from_utf8_lossy(&result.stderr);
                let stdout = String::from_utf8_lossy(&result.stdout);

                // Should not be privilege error
                assert!(!stdout.contains("ELEVATED PRIVILEGES REQUIRED"));

                // Likely "site not found" or similar
                assert!(
                    stderr.contains("not found")
                        || stderr.contains("does not exist")
                        || stdout.contains("not found")
                        || stdout.contains("does not exist")
                );
            }
        }
    }

    /// Root branch of `test_complete_lifecycle`.
    #[test]
    #[ignore]
    fn test_complete_lifecycle_as_root() {
        if !fake_acme_or_skip("test_complete_lifecycle_as_root") {
            return;
        }
        assert!(is_running_as_root(), "the e2e image runs tests as root");
        use std::time::{SystemTime, UNIX_EPOCH};

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let test_site = format!("test-{}.e2e.rocketlabsqa.ovh", timestamp);
        {
            // With root: actually test the lifecycle
            println!("Running lifecycle test with root privileges");

            // 1. Spawn the site
            let mut spawn_cmd = cmd!();
            spawn_cmd.arg("spawn").arg(&test_site).arg("--no-wp");

            let spawn_result = spawn_cmd.output().unwrap();
            if !spawn_result.status.success() {
                // Print why it failed for debugging
                eprintln!(
                    "Spawn failed: {}",
                    String::from_utf8_lossy(&spawn_result.stderr)
                );
                eprintln!("Stdout: {}", String::from_utf8_lossy(&spawn_result.stdout));

                // Common acceptable failures:
                let stderr = String::from_utf8_lossy(&spawn_result.stderr);
                assert!(
                    stderr.contains("nginx") || // Nginx not installed
                stderr.contains("WordPress") || // WordPress issues
                stderr.contains("already exists") // Site exists
                );
                return; // Skip rest of test if spawn failed for valid reasons
            }

            // 2. Deactivate the site
            let mut deactivate_cmd = cmd!();
            deactivate_cmd.arg("deactivate").arg(&test_site);
            assert!(deactivate_cmd.output().unwrap().status.success());

            // 3. Activate the site
            let mut activate_cmd = cmd!();
            activate_cmd.arg("activate").arg(&test_site);
            assert!(activate_cmd.output().unwrap().status.success());

            // 4. Delete the site
            let mut delete_cmd = cmd!();
            delete_cmd.arg("delete").arg(&test_site);
            assert!(delete_cmd.output().unwrap().status.success());
        }
    }

    /// Root + acme.sh branch of `test_ssl_requires_acme_sh`. Added: refuses a
    /// pre-existing site and deletes the site if the spawn succeeds (it does
    /// with the fake), so later tests are unaffected.
    #[test]
    #[ignore]
    fn test_ssl_requires_acme_sh_as_root() {
        if !fake_acme_or_skip("test_ssl_requires_acme_sh_as_root") {
            return;
        }
        assert!(is_running_as_root(), "the e2e image runs tests as root");
        let site = SslTestSite(TEST_DOMAIN);
        site.assert_fresh();
        let mut cleanup = SslCleanup {
            site: SslTestSite(TEST_DOMAIN),
            delete_site: false,
        };
        let mut cmd = cmd!();
        cmd.arg("spawn").arg(TEST_DOMAIN).arg("--ssl");

        // With root and acme.sh: might succeed or fail for other reasons
        let result = cmd.output().unwrap();
        cleanup.delete_site = result.status.success();
        if !result.status.success() {
            let output = String::from_utf8_lossy(&result.stdout);
            let stderr = String::from_utf8_lossy(&result.stderr);

            // Should not be privilege error
            assert!(!output.contains("ELEVATED PRIVILEGES REQUIRED"));

            // Might fail for SSL-specific reasons
            println!("SSL spawn failed (expected): {}", stderr);
        }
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
    /// conf without `Le_Webroot`, which acme.sh can never renew).
    fn assert_renewable_registration(site: &SslTestSite) {
        assert_ssl_installed(site);
        let conf = std::fs::read_to_string(site.acme_conf()).unwrap();
        assert!(conf.contains(&format!("Le_Domain='{}'", site.0)), "{conf}");
        assert!(
            conf.contains(&format!("Le_Webroot='{}'", site.root())),
            "{conf}"
        );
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
        assert_renewable_registration(site);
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
            &format!("Le_Webroot='{}'", site.root()),
            "Le_Webroot='/srv/elsewhere'",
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
        assert_renewable_registration(&site);
    }

    /// `update --ssl` on a site whose domain acme.sh already tracks with a
    /// valid cert reuses it: no "re-issuing", no `--issue` call.
    #[test]
    #[ignore]
    fn test_ssl_update_reuses_healthy_registration_as_root() {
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
        assert_renewable_registration(&site);
        let response = https_get(&site, 200);
        assert!(response.contains("Welcome to Your New Site!"), "{response}");
    }

    /// A failed `update --ssl` keeps a registration that predates it (here a
    /// leftover failed issuance) and says acme.sh still tracks it.
    #[test]
    #[ignore]
    fn test_ssl_update_failure_keeps_pre_existing_registration_as_root() {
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
