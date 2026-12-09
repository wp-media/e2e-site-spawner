//! CLI glue for `--setup`: resolves the profile and runs the WP-CLI preflight
//! before anything is mutated
//! ([`prepare_setup`](crate::cli::setup::prepare_setup)), runs the planned
//! setup steps ([`run_spawn_setup`](crate::cli::setup::run_spawn_setup)),
//! reports a failed step
//! ([`print_setup_failure`](crate::cli::setup::print_setup_failure)) and
//! prints the login summary
//! ([`print_setup_summary`](crate::cli::setup::print_setup_summary)).
//!
//! This is the CLI error boundary: preflight failures are reported and the
//! process exits 1. Step failures are returned so the caller can roll back.
//! Checks run through small traits ([`RunStep`](crate::utils::wp_cli::RunStep), `PreflightChecks`) and
//! messages are built by pure functions, so everything except the final
//! `process::exit` is unit-testable.
//!
//! [`update`](crate::cli::setup::update) holds the `update --setup` flow.

pub mod update;

use std::fmt;
use std::path::Path;
use std::process;

use colored::Colorize;

use crate::constants::DEFAULT_SETUP_PROFILE;
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::{ResolvedSetup, SetupError, SetupProfile, resolve};
use crate::utils::wp_cli::{PhpCliChoice, RunStep, WpCli, WpCliError, ensure_wp_cli_state_dir};
use crate::utils::wp_setup::{
    SetupFailure, SiteUrl, SslOutcome, WpSetupError, plan_setup, run_setup, setup_scheme,
};

/// Path appended to the site URL for the admin login.
const ADMIN_PATH: &str = "/wp-admin";

/// Last line of every pre-mutation failure report.
const NOTHING_CREATED: &str = "Nothing was created.";

/// A validated setup plus the runner that will apply it, built before any
/// mutation by [`prepare_setup`].
#[derive(Debug)]
pub struct PreparedSetup {
    /// Profile values, validated and rendered for the site.
    resolved: ResolvedSetup,
    /// WP-CLI runner for the site (PHP CLI matched to the site's PHP-FPM).
    cli: WpCli,
    /// Name of the profile the values came from (shown in messages).
    profile_name: String,
    /// The site's PHP-FPM version (named in remediation hints).
    php: PhpVersion,
}

impl PreparedSetup {
    /// Name of the profile the values came from.
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }
}

/// The `--profile` argument that re-selects `profile_name` in a printed
/// re-run command (pure): empty for [`DEFAULT_SETUP_PROFILE`] (implied by
/// `--setup`), otherwise ` --profile <name>`.
pub fn profile_flag(profile_name: &str) -> String {
    if profile_name == DEFAULT_SETUP_PROFILE {
        return String::new();
    }
    format!(" --profile {profile_name}")
}

#[cfg(test)]
impl PreparedSetup {
    /// A default-profile setup for `example.com` without any I/O (tests of
    /// callers that cannot run the real preflight).
    pub(crate) fn for_tests() -> Self {
        let php = PhpVersion::default_version();
        Self {
            // The built-in defaults always resolve for a valid site name.
            resolved: resolve(&SetupProfile::default(), "example.com").expect("defaults resolve"),
            cli: WpCli::new(Path::new("/nonexistent"), PhpCliChoice::Fallback),
            profile_name: "default".to_string(),
            php,
        }
    }
}

/// The checks the preflight runs; implemented by [`WpCli`], mocked in tests.
trait PreflightChecks {
    /// Creates/fixes the shared WP-CLI state dir.
    ///
    /// # Errors
    ///
    /// See [`ensure_wp_cli_state_dir`].
    fn ensure_state_dir(&self) -> Result<(), WpCliError>;

    /// Runs `wp cli version`.
    ///
    /// # Returns
    ///
    /// The version line.
    ///
    /// # Errors
    ///
    /// See [`WpCli::check`].
    fn cli_version(&self) -> Result<String, WpCliError>;

    /// Checks the PHP CLI has `mysqli`.
    ///
    /// # Errors
    ///
    /// See [`WpCli::php_check`].
    fn php_mysqli(&self) -> Result<(), WpCliError>;

    /// Whether PHP knows `tz`.
    ///
    /// # Errors
    ///
    /// See [`WpCli::timezone_is_valid`].
    fn timezone_known(&self, tz: &str) -> Result<bool, WpCliError>;
}

impl PreflightChecks for WpCli {
    /// Delegates to [`ensure_wp_cli_state_dir`] (shared, not per site).
    fn ensure_state_dir(&self) -> Result<(), WpCliError> {
        ensure_wp_cli_state_dir()
    }

    /// Delegates to [`WpCli::check`].
    fn cli_version(&self) -> Result<String, WpCliError> {
        self.check()
    }

    /// Delegates to [`WpCli::php_check`].
    fn php_mysqli(&self) -> Result<(), WpCliError> {
        self.php_check()
    }

    /// Delegates to [`WpCli::timezone_is_valid`].
    fn timezone_known(&self, tz: &str) -> Result<bool, WpCliError> {
        self.timezone_is_valid(tz)
    }
}

/// Why the WP-CLI preflight failed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreflightError {
    /// The shared WP-CLI state dir could not be created or is unsafe.
    StateDir(WpCliError),
    /// `wp cli version` did not run.
    Cli(WpCliError),
    /// The PHP CLI lacks `mysqli` or did not run.
    Php(WpCliError),
    /// The timezone check could not run.
    TimezoneCheck(WpCliError),
    /// PHP does not know the profile's timezone.
    UnknownTimezone(String),
}

impl fmt::Display for PreflightError {
    /// One-line, user-facing cause.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StateDir(e) => write!(f, "WP-CLI state directory: {e}"),
            Self::Cli(e) | Self::Php(e) | Self::TimezoneCheck(e) => write!(f, "{e}"),
            // Escaped: the value comes from the profile.
            Self::UnknownTimezone(tz) => write!(
                f,
                "timezone '{}' is not a PHP timezone identifier",
                tz.escape_default()
            ),
        }
    }
}

impl PreflightError {
    /// Whether a missing PHP package can explain this failure.
    fn php_related(&self) -> bool {
        matches!(self, Self::Cli(_) | Self::Php(_))
    }
}

/// Hint naming the PHP packages WP-CLI needs for `php` (pure).
///
/// # Arguments
///
/// * `php` - The site's PHP-FPM version.
fn php_packages_hint(php: PhpVersion) -> String {
    format!(
        "Make sure the PHP {php} CLI and its MySQL extension are installed: \
         sudo apt install php{php}-cli php{php}-mysql"
    )
}

/// Resolves `profile` for the site and runs the WP-CLI preflight. On failure
/// prints every profile error (all are collected) or the first failed
/// preflight check (checks stop at the first failure), then exits 1. Mutates
/// nothing but the shared WP-CLI state dir (intentionally outside spawn
/// rollback).
///
/// # Arguments
///
/// * `profile` - Raw profile to resolve.
/// * `profile_name` - Its name, for messages.
/// * `site_name` - Validated site name.
/// * `site_root` - WordPress root (need not exist yet).
/// * `php` - The site's PHP-FPM version (selects the PHP CLI).
///
/// # Returns
///
/// The [`PreparedSetup`] to pass to [`run_spawn_setup`].
pub fn prepare_setup(
    profile: &SetupProfile,
    profile_name: &str,
    site_name: &str,
    site_root: &Path,
    php: PhpVersion,
) -> PreparedSetup {
    let cli = WpCli::for_site(site_root, php);
    if let Some(warning) = php_fallback_warning(cli.php_choice(), php) {
        eprintln!("{} {warning}", "⚠".yellow());
    }
    match resolve_and_check(profile, profile_name, site_name, &cli, php) {
        Ok((resolved, version)) => {
            println!("✓ WordPress setup preflight passed ({version})");
            PreparedSetup {
                resolved,
                cli,
                profile_name: profile_name.to_string(),
                php,
            }
        }
        Err(lines) => exit_with_lines(&lines),
    }
}

/// Resolves the profile, then runs the preflight (no checks run when the
/// profile is invalid).
///
/// # Arguments
///
/// * `profile`, `profile_name`, `site_name`, `php` - See [`prepare_setup`].
/// * `checks` - Preflight checks to run.
///
/// # Returns
///
/// The resolved setup and the `wp cli version` line.
///
/// # Errors
///
/// The lines to print: every profile error, or the failed check with its
/// hint; both end with "Nothing was created.".
fn resolve_and_check(
    profile: &SetupProfile,
    profile_name: &str,
    site_name: &str,
    checks: &impl PreflightChecks,
    php: PhpVersion,
) -> Result<(ResolvedSetup, String), Vec<String>> {
    let resolved =
        resolve(profile, site_name).map_err(|errors| resolve_error_lines(profile_name, &errors))?;
    let version =
        preflight(checks, resolved.timezone()).map_err(|e| preflight_failure_lines(&e, php))?;
    Ok((resolved, version))
}

/// Prints `lines` to stderr and exits 1 (CLI error boundary).
///
/// # Arguments
///
/// * `lines` - Complete failure report, already formatted.
///
/// # Returns
///
/// Never returns: the process exits with status 1.
fn exit_with_lines(lines: &[String]) -> ! {
    lines.iter().for_each(|line| eprintln!("{line}"));
    process::exit(1);
}

/// Lines reporting a failed preflight check (pure).
///
/// # Arguments
///
/// * `error` - The first failed check.
/// * `php` - The site's PHP-FPM version, for the package hint.
///
/// # Returns
///
/// The cause, a package hint when PHP can explain it, and "Nothing was
/// created.".
fn preflight_failure_lines(error: &PreflightError, php: PhpVersion) -> Vec<String> {
    let mut lines = vec![format!("✗ WordPress setup preflight failed: {error}")];
    if error.php_related() {
        lines.push(format!("  {}", php_packages_hint(php)));
    }
    lines.push(NOTHING_CREATED.to_string());
    lines
}

/// Runs the checks WP-CLI needs, in dependency order, stopping at the first
/// failure (later checks are not run).
///
/// # Returns
///
/// The `wp cli version` line.
///
/// # Errors
///
/// The first failed check as a [`PreflightError`].
fn preflight(checks: &impl PreflightChecks, timezone: &str) -> Result<String, PreflightError> {
    checks
        .ensure_state_dir()
        .map_err(PreflightError::StateDir)?;
    let version = checks.cli_version().map_err(PreflightError::Cli)?;
    checks.php_mysqli().map_err(PreflightError::Php)?;
    timezone_verdict(timezone, checks.timezone_known(timezone))?;
    Ok(version)
}

/// Maps the timezone check result (pure).
///
/// # Errors
///
/// [`PreflightError::TimezoneCheck`] if the check failed to run,
/// [`PreflightError::UnknownTimezone`] if PHP rejected `timezone`.
fn timezone_verdict(timezone: &str, check: Result<bool, WpCliError>) -> Result<(), PreflightError> {
    match check {
        Ok(true) => Ok(()),
        Ok(false) => Err(PreflightError::UnknownTimezone(timezone.to_string())),
        Err(e) => Err(PreflightError::TimezoneCheck(e)),
    }
}

/// Lines describing why the profile did not resolve (pure).
///
/// # Arguments
///
/// * `profile_name` - Profile name for the header.
/// * `errors` - Every validation failure (values are never included).
///
/// # Returns
///
/// A header, one line per error, and "Nothing was created.".
pub fn resolve_error_lines(profile_name: &str, errors: &[SetupError]) -> Vec<String> {
    let header = format!("✗ Setup profile '{profile_name}' is invalid for this site:");
    std::iter::once(header)
        .chain(errors.iter().map(|e| format!("  - {e}")))
        .chain(std::iter::once(NOTHING_CREATED.to_string()))
        .collect()
}

/// Warning shown when no `php<X.Y>` CLI matches the site's PHP-FPM (pure).
///
/// # Returns
///
/// `Some(message)` for [`PhpCliChoice::Fallback`], else `None`.
fn php_fallback_warning(choice: &PhpCliChoice, php: PhpVersion) -> Option<String> {
    match choice {
        PhpCliChoice::Matching(_) => None,
        PhpCliChoice::Fallback => Some(format!(
            "php{php} CLI not found; WP-CLI will use 'php' from PATH, whose version may \
             differ from PHP-FPM {php} (install php{php}-cli to match)"
        )),
    }
}

/// SSL outcome of a `spawn` that reached setup (pure).
///
/// A failed SSL step reverts the spawn before setup, so `--ssl` here means
/// it succeeded.
fn spawn_ssl_outcome(ssl: bool) -> SslOutcome {
    if ssl {
        SslOutcome::Succeeded
    } else {
        SslOutcome::NotRequested
    }
}

/// URL WordPress is installed with for a new site: `https` iff `--ssl` (D13, pure).
///
/// # Arguments
///
/// * `site_name` - Validated site name.
/// * `ssl` - Whether `spawn --ssl` was used.
pub fn spawn_setup_url(site_name: &str, ssl: bool) -> SiteUrl {
    SiteUrl::new(setup_scheme(false, spawn_ssl_outcome(ssl)), site_name)
}

/// Plans and runs the setup steps for `url`, printing `✓` per step.
///
/// # Arguments
///
/// * `setup` - From [`prepare_setup`].
/// * `url` - From [`spawn_setup_url`].
///
/// # Errors
///
/// The first failed step; the caller reports it ([`print_setup_failure`])
/// and rolls the spawn back.
pub fn run_spawn_setup(setup: &PreparedSetup, url: &SiteUrl) -> Result<(), WpSetupError> {
    run_planned_setup(&setup.cli, &setup.resolved, &setup.profile_name, url)
}

/// Announces, plans and runs the setup through `runner`.
///
/// # Arguments
///
/// * `runner` - Executes the steps ([`WpCli`] in production).
/// * `resolved` - Validated setup values.
/// * `profile_name` - For the progress message.
/// * `url` - Site URL.
///
/// # Errors
///
/// The first failed step (later steps are not run).
fn run_planned_setup(
    runner: &impl RunStep,
    resolved: &ResolvedSetup,
    profile_name: &str,
    url: &SiteUrl,
) -> Result<(), WpSetupError> {
    announce_setup(profile_name);
    run_setup(runner, &plan_setup(resolved, url))
}

/// Prints the line that starts a setup run.
///
/// # Arguments
///
/// * `profile_name` - Profile the values come from.
fn announce_setup(profile_name: &str) {
    println!("Setting up WordPress with WP-CLI (profile '{profile_name}')...");
}

/// Prints a failed setup step and, when a command failed, the PHP package
/// hint (the usual cause of `core install` errors).
///
/// # Arguments
///
/// * `setup` - The setup that was running.
/// * `error` - From [`run_spawn_setup`].
pub fn print_setup_failure(setup: &PreparedSetup, error: &WpSetupError) {
    setup_failure_lines(error, setup.php)
        .iter()
        .for_each(|line| eprintln!("{line}"));
}

/// Lines reporting a failed setup step (pure).
///
/// # Arguments
///
/// * `error` - The failed step.
/// * `php` - The site's PHP-FPM version, for the package hint.
///
/// # Returns
///
/// `✗ WordPress setup step '<label>' failed: <cause>`, plus the package hint
/// when the WP-CLI command itself exited non-zero.
fn setup_failure_lines(error: &WpSetupError, php: PhpVersion) -> Vec<String> {
    let mut lines = vec![format!(
        "✗ WordPress setup step '{}' failed: {}",
        error.step, error.source
    )];
    if matches!(
        error.source,
        SetupFailure::Command(WpCliError::Failed { .. })
    ) {
        lines.push(format!("  {}", php_packages_hint(php)));
    }
    lines
}

/// Prints the login summary (the only place a generated password is shown).
///
/// # Arguments
///
/// * `setup` - The setup that was applied.
/// * `url` - Site URL it was installed with.
pub fn print_setup_summary(setup: &PreparedSetup, url: &SiteUrl) {
    println!();
    setup_summary_lines(url, &setup.resolved, &setup.profile_name)
        .iter()
        .for_each(|line| println!("{line}"));
}

/// Login summary lines (pure).
///
/// # Arguments
///
/// * `url` - Site URL.
/// * `setup` - Applied values.
/// * `profile_name` - Shown instead of the password when the profile set it.
///
/// # Returns
///
/// Header, login URL, user and password lines. The password itself appears
/// only when it was generated (it is not stored anywhere).
fn setup_summary_lines(url: &SiteUrl, setup: &ResolvedSetup, profile_name: &str) -> Vec<String> {
    let password = if setup.password_generated() {
        format!(
            "{}  (generated; shown only once, save it now)",
            setup.admin_password().expose()
        )
    } else {
        format!("from profile '{profile_name}'")
    };
    vec![
        "✓ WordPress is installed and configured:".to_string(),
        format!("  Login:    {url}{ADMIN_PATH}"),
        format!("  User:     {}", setup.admin_user()),
        format!("  Password: {password}"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::setup_profile::Secret;
    use crate::utils::wp_cli::WpCliStep;
    use std::cell::RefCell;
    use std::path::PathBuf;

    const SITE: &str = "example.com";

    /// Default-profile setup for [`SITE`] (password generated).
    fn default_setup() -> ResolvedSetup {
        resolve(&SetupProfile::default(), SITE).expect("defaults resolve")
    }

    /// Setup whose password comes from the profile.
    fn setup_with_password(pw: &str) -> ResolvedSetup {
        let profile = SetupProfile {
            admin_user: Some("qa".to_string()),
            admin_password: Some(Secret::new(pw.to_string())),
            ..SetupProfile::default()
        };
        resolve(&profile, SITE).expect("profile resolves")
    }

    /// Parses a known-good PHP version.
    fn v(s: &str) -> PhpVersion {
        PhpVersion::parse(s).expect("valid version")
    }

    /// A non-zero-exit [`WpCliError::Failed`] (status 1) with `stderr`.
    fn failed(stderr: &str) -> WpCliError {
        WpCliError::Failed {
            label: "x".to_string(),
            status: 1,
            stderr: stderr.to_string(),
        }
    }

    #[test]
    fn summary_shows_generated_password_once_with_login_url() {
        let setup = default_setup();
        let url = spawn_setup_url(SITE, false);
        let lines = setup_summary_lines(&url, &setup, "default");
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[1], "  Login:    http://example.com/wp-admin");
        assert_eq!(lines[2], "  User:     test");
        let pw = setup.admin_password().expose();
        assert!(
            lines[3].starts_with(&format!("  Password: {pw}  ")),
            "{}",
            lines[3]
        );
        assert_eq!(lines.iter().filter(|l| l.contains(pw)).count(), 1);
    }

    #[test]
    fn summary_never_prints_a_profile_password() {
        let setup = setup_with_password("Profile-Pass-123");
        let url = spawn_setup_url(SITE, true);
        let lines = setup_summary_lines(&url, &setup, "qa");
        assert_eq!(lines[1], "  Login:    https://example.com/wp-admin");
        assert_eq!(lines[2], "  User:     qa");
        assert_eq!(lines[3], "  Password: from profile 'qa'");
        assert!(lines.iter().all(|l| !l.contains("Profile-Pass-123")));
    }

    #[test]
    fn spawn_url_is_https_iff_ssl() {
        assert_eq!(spawn_setup_url(SITE, true).as_str(), "https://example.com");
        assert_eq!(spawn_setup_url(SITE, false).as_str(), "http://example.com");
    }

    #[test]
    fn spawn_ssl_outcome_maps_flag() {
        assert_eq!(spawn_ssl_outcome(true), SslOutcome::Succeeded);
        assert_eq!(spawn_ssl_outcome(false), SslOutcome::NotRequested);
    }

    #[test]
    fn resolve_error_lines_lists_every_error_under_a_header() {
        let long_site = format!("{}.com", "a".repeat(60));
        let profile = SetupProfile {
            admin_user: Some("-bad".to_string()),
            ..SetupProfile::default()
        };
        let errors = resolve(&profile, &long_site).expect_err("invalid");
        assert!(errors.len() >= 2, "{errors:?}");
        let lines = resolve_error_lines("default", &errors);
        assert_eq!(
            lines[0],
            "✗ Setup profile 'default' is invalid for this site:"
        );
        assert_eq!(lines.len(), errors.len() + 2);
        assert_eq!(lines.last().map(String::as_str), Some(NOTHING_CREATED));
        assert!(lines.iter().any(|l| l.starts_with("  - site name:")));
        assert!(lines.iter().any(|l| l.starts_with("  - admin_user:")));
    }

    #[test]
    fn fallback_warning_only_for_fallback() {
        let matching = PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.3"));
        assert_eq!(php_fallback_warning(&matching, v("8.3")), None);
        let warning = php_fallback_warning(&PhpCliChoice::Fallback, v("8.3")).expect("warn");
        assert!(warning.contains("php8.3 CLI not found"), "{warning}");
        assert!(warning.contains("install php8.3-cli"), "{warning}");
    }

    #[test]
    fn timezone_verdict_matrix() {
        assert_eq!(timezone_verdict("UTC", Ok(true)), Ok(()));
        assert_eq!(
            timezone_verdict("Mars/Base", Ok(false)),
            Err(PreflightError::UnknownTimezone("Mars/Base".to_string()))
        );
        assert_eq!(
            timezone_verdict("UTC", Err(failed("boom"))),
            Err(PreflightError::TimezoneCheck(failed("boom")))
        );
    }

    #[test]
    fn unknown_timezone_message_escapes_the_value() {
        let msg = PreflightError::UnknownTimezone("A\x1b[31m".to_string()).to_string();
        assert!(!msg.contains('\x1b'), "{msg}");
        assert!(msg.contains("not a PHP timezone identifier"), "{msg}");
    }

    #[test]
    fn preflight_failure_lines_hint_only_for_cli_and_php_failures() {
        let php = v("8.4");
        let hint = "  Make sure the PHP 8.4 CLI and its MySQL extension are installed: \
                    sudo apt install php8.4-cli php8.4-mysql";
        for e in [
            PreflightError::Cli(failed("")),
            PreflightError::Php(failed("x")),
        ] {
            let lines = preflight_failure_lines(&e, php);
            assert_eq!(lines.len(), 3, "{e:?}");
            assert!(lines[0].starts_with("✗ WordPress setup preflight failed: "));
            assert_eq!(lines[1], hint);
            assert_eq!(lines[2], NOTHING_CREATED);
        }
        for e in [
            PreflightError::StateDir(WpCliError::Io("x".to_string())),
            PreflightError::TimezoneCheck(failed("")),
            PreflightError::UnknownTimezone("X".to_string()),
        ] {
            let lines = preflight_failure_lines(&e, php);
            assert_eq!(lines.len(), 2, "{e:?}");
            assert_eq!(lines[1], NOTHING_CREATED);
        }
    }

    #[test]
    fn preflight_error_display_keeps_the_cause() {
        let e = PreflightError::Php(failed("PHP extension mysqli is not loaded"));
        assert!(e.to_string().contains("mysqli is not loaded"));
        let e = PreflightError::StateDir(WpCliError::Insecure("symlink".to_string()));
        assert!(e.to_string().starts_with("WP-CLI state directory: "));
    }

    // --- preflight / resolve_and_check (mocked checks) ---------------------------

    /// Scripted [`PreflightChecks`]: each check returns its configured
    /// result and records its name, so tests assert order and early return.
    struct MockChecks {
        /// Result of `ensure_state_dir`.
        state_dir: Result<(), WpCliError>,
        /// Result of `cli_version`.
        cli: Result<String, WpCliError>,
        /// Result of `php_mysqli`.
        php: Result<(), WpCliError>,
        /// Result of `timezone_known`.
        tz: Result<bool, WpCliError>,
        /// Names of the checks called, in order.
        calls: RefCell<Vec<&'static str>>,
    }

    impl MockChecks {
        /// All checks pass.
        fn passing() -> Self {
            Self {
                state_dir: Ok(()),
                cli: Ok("WP-CLI 2.12.0".to_string()),
                php: Ok(()),
                tz: Ok(true),
                calls: RefCell::new(Vec::new()),
            }
        }

        /// Checks called so far.
        fn calls(&self) -> Vec<&'static str> {
            self.calls.borrow().clone()
        }
    }

    impl PreflightChecks for MockChecks {
        /// Records and returns `state_dir`.
        fn ensure_state_dir(&self) -> Result<(), WpCliError> {
            self.calls.borrow_mut().push("state_dir");
            self.state_dir.clone()
        }

        /// Records and returns `cli`.
        fn cli_version(&self) -> Result<String, WpCliError> {
            self.calls.borrow_mut().push("cli");
            self.cli.clone()
        }

        /// Records and returns `php`.
        fn php_mysqli(&self) -> Result<(), WpCliError> {
            self.calls.borrow_mut().push("php");
            self.php.clone()
        }

        /// Records and returns `tz`.
        fn timezone_known(&self, tz: &str) -> Result<bool, WpCliError> {
            assert_eq!(tz, "UTC", "the resolved timezone is checked");
            self.calls.borrow_mut().push("tz");
            self.tz.clone()
        }
    }

    #[test]
    fn preflight_runs_every_check_in_order_and_returns_the_version() {
        let mock = MockChecks::passing();
        assert_eq!(preflight(&mock, "UTC"), Ok("WP-CLI 2.12.0".to_string()));
        assert_eq!(mock.calls(), ["state_dir", "cli", "php", "tz"]);
    }

    #[test]
    fn preflight_stops_at_the_first_failure() {
        let io = || WpCliError::Io("x".to_string());
        let cases: [(MockChecks, PreflightError, &[&str]); 5] = [
            (
                MockChecks {
                    state_dir: Err(io()),
                    ..MockChecks::passing()
                },
                PreflightError::StateDir(io()),
                &["state_dir"],
            ),
            (
                MockChecks {
                    cli: Err(failed("c")),
                    ..MockChecks::passing()
                },
                PreflightError::Cli(failed("c")),
                &["state_dir", "cli"],
            ),
            (
                MockChecks {
                    php: Err(failed("p")),
                    ..MockChecks::passing()
                },
                PreflightError::Php(failed("p")),
                &["state_dir", "cli", "php"],
            ),
            (
                MockChecks {
                    tz: Ok(false),
                    ..MockChecks::passing()
                },
                PreflightError::UnknownTimezone("UTC".to_string()),
                &["state_dir", "cli", "php", "tz"],
            ),
            (
                MockChecks {
                    tz: Err(failed("t")),
                    ..MockChecks::passing()
                },
                PreflightError::TimezoneCheck(failed("t")),
                &["state_dir", "cli", "php", "tz"],
            ),
        ];
        for (mock, want, calls) in cases {
            assert_eq!(preflight(&mock, "UTC"), Err(want));
            assert_eq!(mock.calls(), calls);
        }
    }

    #[test]
    fn resolve_and_check_succeeds_with_resolved_setup() {
        let mock = MockChecks::passing();
        let (resolved, version) =
            resolve_and_check(&SetupProfile::default(), "default", SITE, &mock, v("8.5"))
                .expect("ok");
        assert_eq!(resolved.title(), SITE);
        assert_eq!(version, "WP-CLI 2.12.0");
    }

    #[test]
    fn resolve_and_check_runs_no_check_for_an_invalid_profile() {
        let mock = MockChecks::passing();
        let profile = SetupProfile {
            admin_user: Some("-bad".to_string()),
            ..SetupProfile::default()
        };
        let lines = resolve_and_check(&profile, "qa", SITE, &mock, v("8.5")).expect_err("invalid");
        assert_eq!(lines[0], "✗ Setup profile 'qa' is invalid for this site:");
        assert_eq!(lines.last().map(String::as_str), Some(NOTHING_CREATED));
        assert!(mock.calls().is_empty());
    }

    #[test]
    fn resolve_and_check_reports_a_failed_check_with_hint() {
        let mock = MockChecks {
            php: Err(failed("mysqli missing")),
            ..MockChecks::passing()
        };
        let lines = resolve_and_check(&SetupProfile::default(), "default", SITE, &mock, v("8.3"))
            .expect_err("preflight fails");
        assert!(lines[0].contains("mysqli missing"), "{lines:?}");
        assert!(lines[1].contains("php8.3-cli php8.3-mysql"), "{lines:?}");
        assert_eq!(lines[2], NOTHING_CREATED);
    }

    // --- run_planned_setup / setup_failure_lines --------------------------------

    /// [`RunStep`] that fails at step index `fail_at` (if any) and records labels.
    struct MockRunner {
        /// Index of the step that fails, `None` = all succeed.
        fail_at: Option<usize>,
        /// Labels of the steps run, in order.
        labels: RefCell<Vec<String>>,
    }

    impl RunStep for MockRunner {
        /// Records the label; fails at `fail_at`, else prints `UTC` (what the
        /// timezone read-back expects; harmless for every other step).
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            let mut labels = self.labels.borrow_mut();
            labels.push(step.label.clone());
            if Some(labels.len() - 1) == self.fail_at {
                return Err(failed("Error: boom"));
            }
            Ok("UTC\n".to_string())
        }
    }

    #[test]
    fn run_planned_setup_runs_the_whole_plan() {
        let setup = default_setup();
        let url = spawn_setup_url(SITE, false);
        let runner = MockRunner {
            fail_at: None,
            labels: RefCell::new(Vec::new()),
        };
        assert_eq!(run_planned_setup(&runner, &setup, "default", &url), Ok(()));
        let planned: Vec<String> = plan_setup(&setup, &url)
            .into_iter()
            .map(|s| s.cli.label)
            .collect();
        assert_eq!(*runner.labels.borrow(), planned);
    }

    #[test]
    fn run_planned_setup_returns_the_first_failed_step_and_stops() {
        let setup = default_setup();
        let url = spawn_setup_url(SITE, false);
        let runner = MockRunner {
            fail_at: Some(1),
            labels: RefCell::new(Vec::new()),
        };
        let err = run_planned_setup(&runner, &setup, "default", &url).expect_err("fails");
        let labels = runner.labels.borrow();
        assert_eq!(labels.len(), 2, "no step after the failure runs");
        assert_eq!(err.step, labels[1]);
        assert_eq!(err.source, SetupFailure::Command(failed("Error: boom")));
    }

    #[test]
    fn setup_failure_lines_hint_only_for_failed_commands() {
        let php = v("8.5");
        let err = |source| WpSetupError {
            step: "install WordPress".to_string(),
            source,
        };
        let lines = setup_failure_lines(&err(SetupFailure::Command(failed("Error: db"))), php);
        assert_eq!(
            lines[0],
            "✗ WordPress setup step 'install WordPress' failed: x failed (exit 1): Error: db"
        );
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("sudo apt install php8.5-cli php8.5-mysql"));

        for source in [
            SetupFailure::AlreadyInstalled,
            SetupFailure::Mismatch {
                expected: "UTC".to_string(),
                actual: "".to_string(),
            },
            SetupFailure::Command(WpCliError::Spawn("no runuser".to_string())),
        ] {
            assert_eq!(setup_failure_lines(&err(source), php).len(), 1);
        }
    }

    #[test]
    fn profile_flag_is_empty_for_default_and_explicit_otherwise() {
        assert_eq!(profile_flag(DEFAULT_SETUP_PROFILE), "");
        assert_eq!(profile_flag("qa"), " --profile qa");
        assert_eq!(profile_flag("rocket-2_x"), " --profile rocket-2_x");
    }

    #[test]
    fn prepared_setup_exposes_its_profile_name() {
        assert_eq!(PreparedSetup::for_tests().profile_name(), "default");
    }
}
