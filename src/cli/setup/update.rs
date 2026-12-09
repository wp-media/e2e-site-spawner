//! `update --setup`: finishes the WordPress install of an existing site.
//!
//! [`prepare_update_setup`]
//! runs before any update step (profile, WP-CLI preflight, target guards);
//! [`run_update_setup`] runs
//! after the update's nginx changes were applied, and only when
//! [`setup_allowed`] says so (D13).
//!
//! Nothing here reverts: a failed setup leaves the DB rows in place (D11).
//! When `core install` succeeded but a later step failed, the site counts as
//! installed and a re-run is refused, so the remaining steps are printed as
//! exact commands to finish by hand
//! ([`manual_finish_lines`]).

use std::path::Path;

use crate::nginx::config::NginxConfig;
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::SetupProfile;
use crate::utils::wp_cli::{RunStep, WpCli};
use crate::utils::wp_setup::{
    Expectation, Scheme, SetupFailure, SetupStep, SiteUrl, WpSetupError, is_installed, plan_setup,
    run_setup,
};

use super::{
    PreparedSetup, SetupCommand, announce_setup, exit_with_lines, prepare_setup,
    print_setup_summary, setup_failure_lines, setup_summary_lines, update_setup_command,
};

/// File whose presence marks a WordPress site (created by `--wp`/`spawn`).
const WP_CONFIG_FILE: &str = "wp-config.php";

/// Message for a site without `wp-config.php`.
const NOT_WORDPRESS: &str = "not a WordPress site (use --wp --setup)";

/// Message for a site WordPress is already installed on (D11).
const ALREADY_INSTALLED: &str =
    "WordPress is already installed on this site; --setup only finishes a fresh install";

/// Characters a shell never interprets inside an unquoted word.
const SHELL_SAFE_PUNCTUATION: &str = "@%+=:,./-_";

/// What [`run_update_setup`] needs once the update steps are done.
#[derive(Debug)]
pub struct UpdateSetupContext {
    /// Validated setup and its WP-CLI runner, from [`prepare_update_setup`].
    pub setup: PreparedSetup,
    /// Scheme of the site URL (see
    /// [`crate::utils::wp_setup::setup_scheme`]).
    pub scheme: Scheme,
}

/// `update --setup` preflight, before any update step: resolves the profile,
/// runs the WP-CLI preflight and checks the site is a WordPress site that is
/// not installed yet (see [`target_check_needed`]; with `--wp` only when a
/// `wp-config.php` already exists, so an installed site is refused here
/// instead of after a skipped `--wp`). On failure prints the reason and
/// exits 1 with nothing changed.
///
/// # Arguments
///
/// * `profile` - Raw setup profile.
/// * `profile_name` - Its name, for messages.
/// * `site_name` - Validated site name.
/// * `site_root` - The site's root directory.
/// * `php` - PHP version WP-CLI runs with (the `--php` target or the
///   detected one; never a default guess).
/// * `wp_requested` - `--wp` was passed (`wp-config.php` does not exist yet).
///
/// # Returns
///
/// The [`PreparedSetup`] for [`UpdateSetupContext`].
pub fn prepare_update_setup(
    profile: &SetupProfile,
    profile_name: &str,
    site_name: &str,
    site_root: &Path,
    php: PhpVersion,
    wp_requested: bool,
) -> PreparedSetup {
    let command = SetupCommand::Update;
    let prepared = prepare_setup(profile, profile_name, site_name, site_root, php, command);
    let has_config = has_wp_config(site_root);
    if target_check_needed(wp_requested, has_config)
        && let Err(reason) = check_setup_target(&prepared.cli, has_config)
    {
        exit_with_lines(&[format!("✗ {reason}"), command.nothing_done().to_string()]);
    }
    prepared
}

/// Whether the `update --setup` preflight must check the target (pure).
///
/// Without `--wp` always. With `--wp` only when `wp-config.php` exists:
/// `--wp` then fails as already present, and setup would run on that
/// existing WordPress, so an installed one must be refused up front (a
/// missing config is what `--wp` creates).
///
/// # Arguments
///
/// * `wp_requested` - `--wp` was passed.
/// * `has_wp_config` - The site root holds `wp-config.php`.
fn target_check_needed(wp_requested: bool, has_wp_config: bool) -> bool {
    !wp_requested || has_wp_config
}

/// Whether the site root holds `wp-config.php`.
///
/// # Arguments
///
/// * `site_root` - The site's root directory.
///
/// # Returns
///
/// `true` if `<site_root>/wp-config.php` exists (symlinks followed, like
/// the `--wp` step's own check).
fn has_wp_config(site_root: &Path) -> bool {
    site_root.join(WP_CONFIG_FILE).exists()
}

/// Whether setup may run on a site (pure, D11).
///
/// # Arguments
///
/// * `has_wp_config` - The site root holds `wp-config.php`.
/// * `installed` - `wp core is-installed` succeeded (ignored without a config).
///
/// # Errors
///
/// The user-facing reason (without `✗`) for a non-WordPress or an already
/// installed site.
pub fn setup_precondition(has_wp_config: bool, installed: bool) -> Result<(), String> {
    if !has_wp_config {
        return Err(NOT_WORDPRESS.to_string());
    }
    if installed {
        return Err(ALREADY_INSTALLED.to_string());
    }
    Ok(())
}

/// Applies [`setup_precondition`], asking WP-CLI only when there is a config.
///
/// # Arguments
///
/// * `runner` - Runs `wp core is-installed`.
/// * `has_wp_config` - The site root holds `wp-config.php`.
///
/// # Errors
///
/// The reason setup must not run, including a failed installed-check (fail
/// closed: an unknown state is never treated as "not installed").
fn check_setup_target(runner: &impl RunStep, has_wp_config: bool) -> Result<(), String> {
    if !has_wp_config {
        return setup_precondition(false, false);
    }
    let installed = is_installed(runner)
        .map_err(|e| format!("cannot tell whether WordPress is installed: {e}"))?;
    setup_precondition(true, installed)
}

/// Whether `update --setup` may run after the update steps (pure, D13).
///
/// Setup stores the site URL, so it runs only when the live nginx config is
/// exactly what this update intended: every requested step succeeded and
/// the final validate + reload went through (a failed apply restores the
/// pre-update config, e.g. dropping a fresh HTTPS block).
///
/// # Arguments
///
/// * `any_step_failed` - At least one requested update step failed.
/// * `finish_ok` - The final nginx validate/reload (or restore) succeeded.
///
/// # Errors
///
/// Why setup is skipped (for `✗ setup skipped: <reason>`).
pub fn setup_allowed(any_step_failed: bool, finish_ok: bool) -> Result<(), &'static str> {
    if any_step_failed {
        return Err("a requested update step failed");
    }
    if !finish_ok {
        return Err("the Nginx changes of this update could not be applied");
    }
    Ok(())
}

/// Runs the setup of an updated site: re-checks the target (D11), runs the
/// plan and prints the login summary. Reports every failure itself (after
/// `core install` succeeded, including the login and any generated
/// password); never reverts anything.
///
/// # Arguments
///
/// * `nginx_config` - The updated site (name and root).
/// * `ctx` - Setup prepared before the update steps, plus the URL scheme.
///
/// # Errors
///
/// `Err(())` (already reported) if the target is refused or a step failed.
pub fn run_update_setup(nginx_config: &NginxConfig, ctx: &UpdateSetupContext) -> Result<(), ()> {
    let setup = &ctx.setup;
    check_setup_target(&setup.cli, has_wp_config(Path::new(&nginx_config.root)))
        .map_err(|reason| eprintln!("✗ {reason}"))?;
    let url = SiteUrl::new(ctx.scheme, &nginx_config.site_name);
    let plan = plan_setup(&setup.resolved, &url);
    announce_setup(&setup.profile_name);
    if let Err((failed, error)) = run_plan_tracking(&setup.cli, &plan) {
        update_setup_failure_lines(&error, failed, &plan, setup, &url, &nginx_config.site_name)
            .iter()
            .for_each(|line| eprintln!("{line}"));
        return Err(());
    }
    print_setup_summary(setup, &url);
    Ok(())
}

/// Runs `plan` fail-fast like [`run_setup`], also reporting where it stopped.
///
/// # Arguments
///
/// * `runner` - Executes the steps.
/// * `plan` - From [`plan_setup`].
///
/// # Returns
///
/// `Ok(())` when every step succeeded.
///
/// # Errors
///
/// The index of the failed step in `plan` and its error.
fn run_plan_tracking(
    runner: &impl RunStep,
    plan: &[SetupStep],
) -> Result<(), (usize, WpSetupError)> {
    plan.iter()
        .enumerate()
        .try_for_each(|(i, step)| run_setup(runner, std::slice::from_ref(step)).map_err(|e| (i, e)))
}

/// Lines reporting a failed `update --setup` step (pure).
///
/// # Arguments
///
/// * `error` - The failed step.
/// * `failed` - Its index in `plan`.
/// * `plan` - The whole plan that ran.
/// * `setup` - The setup that ran (runner, values, PHP version).
/// * `url` - Site URL it ran with (login line).
/// * `site_name` - For the re-run hint.
///
/// # Returns
///
/// The step failure; then, if `core install` (step 0) failed, how to re-run
/// (nothing more when it found WordPress already installed, D11); otherwise
/// the login summary (a generated password is shown here, its only chance:
/// WordPress stays installed) and the commands that finish the remaining
/// steps by hand.
fn update_setup_failure_lines(
    error: &WpSetupError,
    failed: usize,
    plan: &[SetupStep],
    setup: &PreparedSetup,
    url: &SiteUrl,
    site_name: &str,
) -> Vec<String> {
    let mut lines = setup_failure_lines(error, setup.php);
    if error.source == SetupFailure::AlreadyInstalled {
        return lines;
    }
    if failed == 0 {
        // Every update step and the reload succeeded, so `--setup` alone
        // (plus a non-default profile) re-runs it with the same scheme
        // (HTTPS is now pre-existing).
        lines.push(format!(
            "  WordPress was not installed; fix the cause and re-run: {}",
            update_setup_command(site_name, &[], &setup.profile_name)
        ));
    } else {
        lines.extend(installed_login_lines(url, setup));
        lines.extend(manual_finish_lines(&setup.cli, plan, failed));
    }
    lines
}

/// Login lines for a site whose `core install` succeeded but whose setup
/// did not finish (pure). Reuses the summary lines without their
/// "installed and configured" header.
///
/// # Arguments
///
/// * `url` - Site URL.
/// * `setup` - The setup that ran.
///
/// # Returns
///
/// A header, then login URL, user and password lines (the password value
/// only when it was generated).
fn installed_login_lines(url: &SiteUrl, setup: &PreparedSetup) -> Vec<String> {
    let summary = setup_summary_lines(url, &setup.resolved, &setup.profile_name);
    std::iter::once("  WordPress is installed; log in with:".to_string())
        .chain(summary.into_iter().skip(1))
        .collect()
}

/// Commands that finish `plan[failed..]` by hand after `core install`
/// succeeded (pure). The site is installed, so `update --setup` would refuse
/// to re-run (D11).
///
/// Each command is the exact sandboxed argv e2sp runs
/// ([`WpCli::command_argv`]), shell-quoted, from cwd `/` (D14). A failed
/// read-back step is listed from its paired write step, so the value is
/// actually written. Secret stdin ([`SetupStep::stdin_secret`]) is never
/// printed: such a step is shown reading `$VALUE`, which the operator sets
/// to the profile's value; public values are piped in literally.
///
/// # Arguments
///
/// * `cli` - The site's runner.
/// * `plan` - The whole plan.
/// * `failed` - Index of the failed step.
///
/// # Returns
///
/// A header plus a `# <label>` comment and a command per remaining step;
/// empty when `failed` is `0` (not installed: re-run instead) or out of range.
pub fn manual_finish_lines(cli: &WpCli, plan: &[SetupStep], failed: usize) -> Vec<String> {
    if failed == 0 || failed >= plan.len() {
        return Vec::new();
    }
    let start = manual_start(plan, failed);
    let mut lines = vec![
        "  WordPress is installed, so `update --setup` will refuse to run again.".to_string(),
        "  These setup steps did not complete; finish them by hand:".to_string(),
    ];
    lines.extend(plan[start..].iter().flat_map(|s| manual_step_lines(cli, s)));
    lines
}

/// First step to list by hand (pure): a read-back step
/// ([`Expectation::Equals`]) only checks the write before it, so the list
/// starts at that write. `core install` (index 0) is never included.
///
/// # Arguments
///
/// * `plan` - The whole plan.
/// * `failed` - Index of the failed step (`1..plan.len()`).
///
/// # Returns
///
/// `failed`, or `failed - 1` for a read-back step after a non-install step.
fn manual_start(plan: &[SetupStep], failed: usize) -> usize {
    let read_back = matches!(plan[failed].expect, Expectation::Equals(_));
    if read_back && failed > 1 {
        failed - 1
    } else {
        failed
    }
}

/// The comment and command for one remaining step (pure).
///
/// # Arguments
///
/// * `cli` - The site's runner (builds the exact argv).
/// * `step` - The step to finish by hand.
///
/// # Returns
///
/// `# <label>` and the shell command; a secret stdin value is replaced by
/// `"$VALUE"`, a public one is shell-quoted literally.
fn manual_step_lines(cli: &WpCli, step: &SetupStep) -> [String; 2] {
    let command = cli
        .command_argv(&step.cli)
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");
    match &step.cli.stdin {
        Some(value) if !step.stdin_secret => [
            format!("    # {}", step.cli.label),
            format!(
                "    cd / && printf '%s' {} | sudo {command}",
                shell_quote(value)
            ),
        ],
        Some(_) => [
            format!(
                "    # {} (reads the value on stdin: set VALUE to the profile's value)",
                step.cli.label
            ),
            format!("    cd / && printf '%s' \"$VALUE\" | sudo {command}"),
        ],
        None => [
            format!("    # {}", step.cli.label),
            format!("    cd / && sudo {command}"),
        ],
    }
}

/// Quotes `arg` for a POSIX shell (pure): unchanged when every character is
/// alphanumeric or in [`SHELL_SAFE_PUNCTUATION`], otherwise single-quoted
/// with embedded `'` written as `'\''`.
fn shell_quote(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || SHELL_SAFE_PUNCTUATION.contains(c));
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::setup_profile::{OptionValue, ResolvedSetup, Secret, resolve};
    use crate::utils::wp_cli::{PhpCliChoice, WpCliError, WpCliStep};
    use crate::utils::wp_setup::{SslOutcome, setup_scheme};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use tempfile::TempDir;

    const SITE: &str = "example.com";
    const ROOT: &str = "/var/www/html/example.com";

    /// Runner for [`ROOT`] with a matching PHP 8.3 CLI.
    fn cli() -> WpCli {
        WpCli::new(
            Path::new(ROOT),
            PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.3")),
        )
    }

    /// A profile with one custom option whose value must never be printed.
    fn setup_with_option() -> ResolvedSetup {
        let profile = SetupProfile {
            options: BTreeMap::from([(
                "license_key".to_string(),
                OptionValue::Str("TOP-SECRET-KEY".to_string()),
            )]),
            ..SetupProfile::default()
        };
        resolve(&profile, SITE).expect("profile resolves")
    }

    /// Plan for [`setup_with_option`] over HTTP.
    fn plan() -> (ResolvedSetup, Vec<SetupStep>) {
        let resolved = setup_with_option();
        let plan = plan_setup(&resolved, &SiteUrl::new(Scheme::Http, SITE));
        (resolved, plan)
    }

    /// A `Failed` error with `status` and `stderr`.
    fn failed(status: i32, stderr: &str) -> WpCliError {
        WpCliError::Failed {
            label: "x".to_string(),
            status,
            stderr: stderr.to_string(),
        }
    }

    /// Runner returning a fixed result and counting calls.
    struct FixedRunner {
        /// Result of every call.
        result: Result<String, WpCliError>,
        /// Number of calls.
        calls: RefCell<usize>,
    }

    impl FixedRunner {
        /// Runner returning `result`.
        fn new(result: Result<String, WpCliError>) -> Self {
            Self {
                result,
                calls: RefCell::new(0),
            }
        }
    }

    impl RunStep for FixedRunner {
        /// Counts the call and returns the fixed result.
        fn run(&self, _step: &WpCliStep) -> Result<String, WpCliError> {
            *self.calls.borrow_mut() += 1;
            self.result.clone()
        }
    }

    /// Runner failing at step index `fail_at`; otherwise prints `UTC`.
    struct FailAt {
        /// Index of the failing call.
        fail_at: usize,
        /// Number of calls.
        calls: RefCell<usize>,
    }

    impl RunStep for FailAt {
        /// Fails the `fail_at`-th call, succeeds otherwise.
        fn run(&self, _step: &WpCliStep) -> Result<String, WpCliError> {
            let n = *self.calls.borrow();
            *self.calls.borrow_mut() += 1;
            if n == self.fail_at {
                return Err(failed(1, "Error: boom"));
            }
            Ok("UTC\n".to_string())
        }
    }

    // --- guards -----------------------------------------------------------------

    #[test]
    fn setup_precondition_matrix() {
        assert_eq!(
            setup_precondition(false, false),
            Err(NOT_WORDPRESS.to_string())
        );
        assert_eq!(
            setup_precondition(false, true),
            Err(NOT_WORDPRESS.to_string())
        );
        assert_eq!(
            setup_precondition(true, true),
            Err(ALREADY_INSTALLED.to_string())
        );
        assert_eq!(setup_precondition(true, false), Ok(()));
        assert_eq!(NOT_WORDPRESS, "not a WordPress site (use --wp --setup)");
    }

    #[test]
    fn target_check_needed_matrix() {
        assert!(target_check_needed(false, false));
        assert!(target_check_needed(false, true));
        // `--wp` on an existing WordPress: an installed site must be refused.
        assert!(target_check_needed(true, true));
        // `--wp` creates the config: nothing to check yet.
        assert!(!target_check_needed(true, false));
    }

    #[test]
    fn check_setup_target_skips_wp_cli_without_config() {
        let runner = FixedRunner::new(Ok(String::new()));
        assert_eq!(
            check_setup_target(&runner, false),
            Err(NOT_WORDPRESS.to_string())
        );
        assert_eq!(*runner.calls.borrow(), 0);
    }

    #[test]
    fn check_setup_target_maps_is_installed() {
        let installed = FixedRunner::new(Ok(String::new()));
        assert_eq!(
            check_setup_target(&installed, true),
            Err(ALREADY_INSTALLED.to_string())
        );
        let fresh = FixedRunner::new(Err(failed(1, "")));
        assert_eq!(check_setup_target(&fresh, true), Ok(()));
        assert_eq!(*fresh.calls.borrow(), 1);
    }

    #[test]
    fn check_setup_target_fails_closed_when_the_check_fails() {
        for error in [
            failed(1, "Error: Error establishing a database connection."),
            failed(255, ""),
            WpCliError::Spawn("no runuser".to_string()),
        ] {
            let runner = FixedRunner::new(Err(error));
            let reason = check_setup_target(&runner, true).expect_err("fail closed");
            assert!(
                reason.starts_with("cannot tell whether WordPress is installed: "),
                "{reason}"
            );
        }
    }

    #[test]
    fn has_wp_config_checks_the_site_root() {
        let dir = TempDir::new().expect("tempdir");
        assert!(!has_wp_config(dir.path()));
        std::fs::write(dir.path().join(WP_CONFIG_FILE), "<?php").expect("write");
        assert!(has_wp_config(dir.path()));
    }

    // --- setup_allowed / scheme (D13) -------------------------------------------

    #[test]
    fn setup_allowed_only_when_steps_and_finish_succeeded() {
        assert_eq!(setup_allowed(false, true), Ok(()));
        assert_eq!(
            setup_allowed(true, true),
            Err("a requested update step failed")
        );
        assert_eq!(
            setup_allowed(true, false),
            Err("a requested update step failed")
        );
        assert_eq!(
            setup_allowed(false, false),
            Err("the Nginx changes of this update could not be applied")
        );
    }

    #[test]
    fn ssl_ok_but_finish_restored_skips_setup_so_https_is_never_stored() {
        // The --ssl step returned Ok (would pick https) ...
        assert_eq!(setup_scheme(false, SslOutcome::Succeeded), Scheme::Https);
        // ... but the final apply failed and restored the HTTP-only config.
        assert!(setup_allowed(false, false).is_err());
    }

    #[test]
    fn update_scheme_branches() {
        let cases = [
            (false, SslOutcome::NotRequested, Scheme::Http),
            (false, SslOutcome::Failed, Scheme::Http),
            (false, SslOutcome::Succeeded, Scheme::Https),
            (true, SslOutcome::NotRequested, Scheme::Https),
            (true, SslOutcome::Failed, Scheme::Https),
            (true, SslOutcome::Succeeded, Scheme::Https),
        ];
        for (had_https, ssl, want) in cases {
            assert_eq!(setup_scheme(had_https, ssl), want, "{had_https} {ssl:?}");
        }
    }

    // --- run_plan_tracking ------------------------------------------------------

    #[test]
    fn run_plan_tracking_reports_the_failed_index_and_stops() {
        let (_, plan) = plan();
        for fail_at in [0, 2, plan.len() - 1] {
            let runner = FailAt {
                fail_at,
                calls: RefCell::new(0),
            };
            let (index, error) = run_plan_tracking(&runner, &plan).expect_err("fails");
            assert_eq!(index, fail_at);
            assert_eq!(error.step, plan[fail_at].cli.label);
            assert_eq!(
                error.source,
                SetupFailure::Command(failed(1, "Error: boom"))
            );
            assert_eq!(*runner.calls.borrow(), fail_at + 1, "nothing after it runs");
        }
    }

    #[test]
    fn run_plan_tracking_runs_everything() {
        let (_, plan) = plan();
        let runner = FailAt {
            fail_at: usize::MAX,
            calls: RefCell::new(0),
        };
        assert_eq!(run_plan_tracking(&runner, &plan), Ok(()));
        assert_eq!(*runner.calls.borrow(), plan.len());
    }

    // --- manual_finish_lines ----------------------------------------------------

    #[test]
    fn manual_lines_empty_when_not_installed_or_out_of_range() {
        let (_, plan) = plan();
        assert!(manual_finish_lines(&cli(), &plan, 0).is_empty());
        assert!(manual_finish_lines(&cli(), &plan, plan.len()).is_empty());
    }

    /// Index of the step labelled `label` in `plan`.
    fn index_of(plan: &[SetupStep], label: &str) -> usize {
        plan.iter().position(|s| s.cli.label == label).expect(label)
    }

    #[test]
    fn manual_lines_cover_exactly_the_remaining_steps() {
        let (_, plan) = plan();
        for failed in 1..plan.len() {
            let start = manual_start(&plan, failed);
            let lines = manual_finish_lines(&cli(), &plan, failed);
            assert_eq!(lines.len(), 2 + 2 * (plan.len() - start), "{failed}");
            let labels: Vec<&str> = lines
                .iter()
                .filter_map(|l| l.strip_prefix("    # "))
                .collect();
            assert_eq!(labels.len(), plan.len() - start);
            for (label, step) in labels.iter().zip(&plan[start..]) {
                assert!(label.starts_with(&step.cli.label), "{label}");
            }
            assert!(lines[0].contains("refuse to run again"));
        }
    }

    #[test]
    fn failed_read_back_starts_at_its_write_step() {
        let (_, plan) = plan();
        let verify = index_of(&plan, "verify option timezone_string");
        let write = index_of(&plan, "set option timezone_string");
        assert_eq!(write + 1, verify);
        assert_eq!(manual_start(&plan, verify), write);
        // Every other step starts at itself.
        for failed in (1..plan.len()).filter(|i| *i != verify) {
            assert_eq!(manual_start(&plan, failed), failed);
        }
        let lines = manual_finish_lines(&cli(), &plan, verify);
        assert_eq!(lines[2], "    # set option timezone_string");
        assert_eq!(lines[4], "    # verify option timezone_string");
    }

    #[test]
    fn manual_command_is_the_exact_sandboxed_argv() {
        let (_, plan) = plan();
        let permalink = index_of(&plan, "set permalink structure");
        let lines = manual_finish_lines(&cli(), &plan, permalink);
        let argv = cli().command_argv(&plan[permalink].cli).join(" ");
        assert_eq!(lines[2], "    # set permalink structure");
        assert_eq!(lines[3], format!("    cd / && sudo {argv}"));
        assert!(lines[3].ends_with("rewrite structure /%postname%/ --user=test"));
        assert!(lines[3].contains("--path=/var/www/html/example.com --skip-packages"));
        assert!(lines[3].contains("sudo /usr/sbin/runuser -u www-data -- /usr/bin/env -i"));
    }

    #[test]
    fn manual_lines_pipe_public_values_literally() {
        let (_, plan) = plan();
        let lines = manual_finish_lines(&cli(), &plan, 1);
        let command_after = |comment: &str| {
            let i = lines.iter().position(|l| l == comment).expect(comment);
            lines[i + 1].clone()
        };
        let tz = command_after("    # set option timezone_string");
        assert!(
            tz.starts_with("    cd / && printf '%s' UTC | sudo "),
            "{tz}"
        );
        assert!(
            tz.ends_with("option update timezone_string --user=test"),
            "{tz}"
        );
        let public = command_after("    # set option blog_public");
        assert!(
            public.starts_with("    cd / && printf '%s' 0 | sudo "),
            "{public}"
        );
    }

    #[test]
    fn manual_lines_never_print_secret_values() {
        let (resolved, plan) = plan();
        let lines = manual_finish_lines(&cli(), &plan, 1);
        let all = lines.join("\n");
        assert!(!all.contains("TOP-SECRET-KEY"), "{all}");
        assert!(!all.contains(resolved.admin_password().expose()), "{all}");
        let option = lines
            .iter()
            .position(|l| l == "    # set option license_key (reads the value on stdin: set VALUE to the profile's value)")
            .expect("option comment");
        assert!(
            lines[option + 1].starts_with("    cd / && printf '%s' \"$VALUE\" | sudo "),
            "{}",
            lines[option + 1]
        );
        assert!(lines[option + 1].ends_with("option update license_key --user=test"));
    }

    #[test]
    fn shell_quote_cases() {
        assert_eq!(shell_quote("--user=test"), "--user=test");
        assert_eq!(shell_quote("/%postname%/"), "/%postname%/");
        assert_eq!(shell_quote("--user=Jane Doe"), "'--user=Jane Doe'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
        assert_eq!(shell_quote(""), "''");
    }

    // --- update_setup_failure_lines ---------------------------------------------

    /// A prepared setup for [`ROOT`] on PHP 8.3 (no I/O) with `resolved`.
    fn prepared_with(resolved: ResolvedSetup) -> PreparedSetup {
        PreparedSetup {
            resolved,
            cli: cli(),
            profile_name: "default".to_string(),
            php: PhpVersion::parse("8.3").expect("version"),
        }
    }

    /// [`prepared_with`] the option profile (generated password).
    fn prepared() -> PreparedSetup {
        prepared_with(setup_with_option())
    }

    /// The HTTP URL of [`SITE`].
    fn url() -> SiteUrl {
        SiteUrl::new(Scheme::Http, SITE)
    }

    /// Error for step `index` of `plan`.
    fn step_error(plan: &[SetupStep], index: usize, source: SetupFailure) -> WpSetupError {
        WpSetupError {
            step: plan[index].cli.label.clone(),
            source,
        }
    }

    #[test]
    fn failure_of_core_install_suggests_a_rerun() {
        let (_, plan) = plan();
        let error = step_error(&plan, 0, SetupFailure::Command(failed(1, "Error: db")));
        let setup = prepared();
        let lines = update_setup_failure_lines(&error, 0, &plan, &setup, &url(), SITE);
        assert!(lines[0].starts_with("✗ WordPress setup step 'install WordPress' failed"));
        assert!(lines[1].contains("php8.3-cli php8.3-mysql"));
        assert_eq!(
            lines[2],
            "  WordPress was not installed; fix the cause and re-run: sudo e2sp update example.com --setup"
        );
        assert_eq!(lines.len(), 3);
        let pw = setup.resolved.admin_password().expose();
        assert!(
            lines.iter().all(|l| !l.contains(pw)),
            "not installed: no password"
        );
    }

    #[test]
    fn core_install_rerun_hint_repeats_a_non_default_profile() {
        let (_, plan) = plan();
        let error = step_error(&plan, 0, SetupFailure::Command(failed(1, "Error: db")));
        let setup = PreparedSetup {
            profile_name: "qa".to_string(),
            ..prepared()
        };
        let lines = update_setup_failure_lines(&error, 0, &plan, &setup, &url(), SITE);
        assert_eq!(
            lines[2],
            "  WordPress was not installed; fix the cause and re-run: sudo e2sp update example.com --setup --profile qa"
        );
    }

    #[test]
    fn already_installed_at_core_install_adds_no_hint() {
        let (_, plan) = plan();
        let error = step_error(&plan, 0, SetupFailure::AlreadyInstalled);
        let lines = update_setup_failure_lines(&error, 0, &plan, &prepared(), &url(), SITE);
        assert_eq!(lines, setup_failure_lines(&error, prepared().php));
    }

    #[test]
    fn failure_after_core_install_shows_generated_password_then_manual_commands() {
        let (_, plan) = plan();
        let error = step_error(
            &plan,
            3,
            SetupFailure::Command(WpCliError::Spawn("x".into())),
        );
        let setup = prepared();
        let lines = update_setup_failure_lines(&error, 3, &plan, &setup, &url(), SITE);
        let login = installed_login_lines(&url(), &setup);
        assert_eq!(login.len(), 4);
        assert_eq!(login[0], "  WordPress is installed; log in with:");
        assert_eq!(login[1], "  Login:    http://example.com/wp-admin");
        assert_eq!(login[2], "  User:     test");
        let pw = setup.resolved.admin_password().expose();
        assert!(login[3].starts_with(&format!("  Password: {pw}  (generated")));
        let manual = manual_finish_lines(&cli(), &plan, 3);
        assert_eq!(lines.len(), 1 + login.len() + manual.len());
        assert_eq!(lines[1..=4], login[..]);
        assert_eq!(lines[5..], manual[..]);
        assert_eq!(lines.iter().filter(|l| l.contains(pw)).count(), 1);
        assert!(lines.iter().all(|l| !l.contains("re-run: sudo e2sp")));
    }

    #[test]
    fn failure_after_core_install_never_prints_a_profile_password() {
        let profile = SetupProfile {
            admin_password: Some(Secret::new("Profile-Pass-123".to_string())),
            ..SetupProfile::default()
        };
        let setup = prepared_with(resolve(&profile, SITE).expect("resolves"));
        let plan = plan_setup(&setup.resolved, &url());
        let error = step_error(&plan, 2, SetupFailure::Command(failed(1, "Error: x")));
        let lines = update_setup_failure_lines(&error, 2, &plan, &setup, &url(), SITE);
        assert!(
            lines.iter().all(|l| !l.contains("Profile-Pass-123")),
            "{lines:?}"
        );
        assert!(lines.contains(&"  Password: from profile 'default'".to_string()));
    }
}
