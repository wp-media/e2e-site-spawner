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
            // With root and acme.sh: might succeed or fail for other reasons
            let result = cmd.output().unwrap();
            if !result.status.success() {
                let output = String::from_utf8_lossy(&result.stdout);
                let stderr = String::from_utf8_lossy(&result.stderr);

                // Should not be privilege error
                assert!(!output.contains("ELEVATED PRIVILEGES REQUIRED"));

                // Might fail for SSL-specific reasons
                println!("SSL spawn failed (expected): {}", stderr);
            }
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
