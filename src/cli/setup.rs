//! CLI glue for `--setup`: resolves the profile and runs the WP-CLI preflight
//! before anything is mutated
//! ([`prepare_setup`](crate::cli::setup::prepare_setup)), runs the planned
//! setup steps ([`run_spawn_setup`](crate::cli::setup::run_spawn_setup)),
//! reports a failed step
//! ([`setup_failure_text`](crate::cli::setup::setup_failure_text)) and
//! prints the login summary
//! ([`print_setup_summary`](crate::cli::setup::print_setup_summary)).
//!
//! This is the CLI error boundary: preflight failures are printed and returned
//! as a [`CommandError`](crate::cli::outcome::CommandError), before anything is changed. Step failures are returned
//! so the caller can roll back.
//! Checks run through small traits ([`RunStep`](crate::utils::wp_cli::RunStep), `PreflightChecks`) and
//! messages are built by pure functions, so everything is unit-testable.
//!
//! [`update`](crate::cli::setup::update) holds the `update --setup` flow,
//! [`end`](crate::cli::setup::end) how it ended.

pub mod end;
mod incomplete;
pub mod update;

use std::fmt;
use std::io;
use std::path::Path;

use colored::Colorize;

use crate::cli::outcome::{CommandError, ErrorCode, PasswordSource, UserReport, WarningCode};
use crate::constants::DEFAULT_SETUP_PROFILE;
use crate::utils::diag;
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::{
    NonAdminUser, ResolvedSetup, Secret, SetupError, SetupProfile, resolve,
};
use crate::utils::term::{self, err, out};
use crate::utils::wp_cli::{PhpCliChoice, RunStep, WpCli, WpCliError, ensure_wp_cli_state_dir};
use crate::utils::wp_setup::{
    ADMIN_ROLE, CORE_INSTALL_LABEL, SetupFailure, SiteUrl, SslOutcome, WpSetupError, plan_setup_on,
    reset_password_step, run_setup, setup_scheme,
};

use end::Created;

/// Path appended to the site URL for the admin login.
const ADMIN_PATH: &str = "/wp-admin";

/// Last line of every `spawn` pre-mutation failure report.
const NOTHING_CREATED: &str = "Nothing was created.";

/// Last line of every `update` pre-mutation failure report (the site
/// exists, so nothing is "created" either way).
const NOTHING_CHANGED: &str = "Nothing was changed.";

/// The command whose setup preflight runs; picks the closing line of a
/// preflight refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupCommand {
    /// `spawn --setup`: the site does not exist yet.
    Spawn,
    /// `update --setup`: the site exists and is left as it was.
    Update,
}

impl SetupCommand {
    /// Closing line of a refusal before any change.
    fn nothing_done(self) -> &'static str {
        match self {
            Self::Spawn => NOTHING_CREATED,
            Self::Update => NOTHING_CHANGED,
        }
    }
}

/// Where the logins of a setup go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutput {
    /// They are printed.
    Terminal,
    /// Only into the `--json` document: a log must not hold a password.
    Document,
}

impl LoginOutput {
    /// The place for a run with (`json`) or without `--json`.
    pub fn for_run(json: bool) -> Self {
        if json { Self::Document } else { Self::Terminal }
    }
}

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
    /// An earlier setup was interrupted after WordPress counted as installed, so
    /// nobody knows how much of it there is ([`update`] only).
    interrupted: bool,
}

impl PreparedSetup {
    /// Name of the profile the values came from.
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// The users of a finished setup with their passwords, for the document
    /// only.
    pub fn users(&self) -> Vec<UserReport> {
        created_users(&self.resolved)
    }

    /// [`PreparedSetup::users`] of a setup that did not finish.
    fn users_if(&self, created: Created) -> Vec<UserReport> {
        user_reports(&self.resolved, created)
    }

    /// Lines for stderr if the document with the passwords is lost.
    pub fn lost_document_lines(&self) -> Vec<String> {
        let what = "  WordPress is installed, but its generated passwords are lost.";
        self.lost_password_lines(&self.users(), what)
    }

    /// The line `what`, then how to replace the generated passwords of `users`
    /// ([`password_reset_lines`]); empty if there is none to replace.
    fn lost_password_lines(&self, users: &[UserReport], what: &str) -> Vec<String> {
        let reset = password_reset_lines(&self.cli, users);
        if reset.is_empty() {
            return reset;
        }
        std::iter::once(what.to_string()).chain(reset).collect()
    }
}

/// The users a finished setup created, the administrator first (pure).
///
/// # Arguments
///
/// * `setup` - Applied values.
fn created_users(setup: &ResolvedSetup) -> Vec<UserReport> {
    let all = Created {
        admin: Some(true),
        non_admin: Some(true),
    };
    user_reports(setup, all)
}

/// The users of a setup, the administrator first (pure).
///
/// # Arguments
///
/// * `setup` - Values that were, or were to be, applied.
/// * `created` - Whether they exist.
fn user_reports(setup: &ResolvedSetup, created: Created) -> Vec<UserReport> {
    let admin = UserReport {
        username: setup.admin_user().to_string(),
        email: setup.admin_email().to_string(),
        role: ADMIN_ROLE,
        password: setup.admin_password().clone(),
        password_source: password_source(setup.password_generated()),
        created: created.admin,
    };
    let non_admin = setup.non_admin().map(|user| UserReport {
        username: user.login().to_string(),
        email: user.email().to_string(),
        role: user.role().as_str(),
        password: user.password().clone(),
        password_source: password_source(user.password_generated()),
        created: created.non_admin,
    });
    std::iter::once(admin).chain(non_admin).collect()
}

/// The origin of a password that was `generated` or not.
fn password_source(generated: bool) -> PasswordSource {
    if generated {
        PasswordSource::Generated
    } else {
        PasswordSource::Profile
    }
}

/// The login page of the site at `url`.
pub fn login_url(url: &impl fmt::Display) -> String {
    format!("{url}{ADMIN_PATH}")
}

/// The `--profile` argument that re-selects `profile_name` in a printed
/// re-run command (pure): empty for [`DEFAULT_SETUP_PROFILE`] (implied by
/// `--setup`), otherwise ` --profile <name>`.
fn profile_flag(profile_name: &str) -> String {
    if profile_name == DEFAULT_SETUP_PROFILE {
        return String::new();
    }
    format!(" --profile {profile_name}")
}

/// The `update` command that (re-)runs a setup, as printed in every hint
/// (pure): the single place this format is defined.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `flags` - Other `update` flags to repeat, in order (e.g. `--ssl`).
/// * `profile_name` - Profile to re-select (see [`profile_flag`]).
///
/// # Returns
///
/// `sudo e2sp update <site> [flags…] --setup [--profile <name>]`.
pub fn update_setup_command(site_name: &str, flags: &[String], profile_name: &str) -> String {
    let flags: String = flags.iter().map(|f| format!(" {f}")).collect();
    format!(
        "sudo e2sp update {site_name}{flags} --setup{}",
        profile_flag(profile_name)
    )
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
            interrupted: false,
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

    /// The stable code: a timezone PHP does not know is the profile's fault,
    /// everything else the host's.
    fn code(&self) -> ErrorCode {
        match self {
            Self::UnknownTimezone(_) => ErrorCode::ProfileInvalid,
            Self::StateDir(_) | Self::Cli(_) | Self::Php(_) | Self::TimezoneCheck(_) => {
                ErrorCode::SetupPreflightFailed
            }
        }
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

/// Resolves `profile` for the site and runs the WP-CLI preflight. Mutates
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
/// * `command` - The command preparing it (closing line of a refusal).
///
/// # Returns
///
/// The [`PreparedSetup`] to pass to [`run_spawn_setup`].
///
/// # Errors
///
/// The [`SetupRefusal`] as a [`CommandError`], already printed.
pub fn prepare_setup(
    profile: &SetupProfile,
    profile_name: &str,
    site_name: &str,
    site_root: &Path,
    php: PhpVersion,
    command: SetupCommand,
) -> Result<PreparedSetup, CommandError> {
    let cli = WpCli::for_site(site_root, php);
    if let Some(warning) = php_fallback_warning(cli.php_choice(), php) {
        let text = format!("{} {warning}", "⚠".yellow());
        diag::warn(WarningCode::PhpCliFallback, None, &text);
    }
    let (resolved, version) =
        resolve_and_check(profile, profile_name, site_name, &cli, php, command)
            .map_err(|refusal| refusal.report())?;
    out!("✓ WordPress setup preflight passed ({version})");
    Ok(PreparedSetup {
        resolved,
        cli,
        profile_name: profile_name.to_string(),
        php,
        interrupted: false,
    })
}

/// Why [`prepare_setup`] refuses.
#[derive(Debug)]
struct SetupRefusal {
    /// [`ErrorCode::ProfileInvalid`] or [`ErrorCode::SetupPreflightFailed`].
    code: ErrorCode,
    /// The complete message.
    lines: Vec<String>,
}

impl SetupRefusal {
    /// Prints the message and returns it as an error.
    fn report(&self) -> CommandError {
        CommandError::refusal(self.code, &self.lines)
    }
}

/// Resolves the profile, then runs the preflight (no checks run when the
/// profile is invalid).
///
/// # Arguments
///
/// * `profile`, `profile_name`, `site_name`, `php`, `command` - See
///   [`prepare_setup`].
/// * `checks` - Preflight checks to run.
///
/// # Returns
///
/// The resolved setup and the `wp cli version` line.
///
/// # Errors
///
/// `profile_invalid` with every profile error (all are collected), or the
/// first failed check with its [`PreflightError::code`] and hint; the lines of
/// both end with [`SetupCommand`]'s closing line.
fn resolve_and_check(
    profile: &SetupProfile,
    profile_name: &str,
    site_name: &str,
    checks: &impl PreflightChecks,
    php: PhpVersion,
    command: SetupCommand,
) -> Result<(ResolvedSetup, String), SetupRefusal> {
    let resolved = resolve(profile, site_name).map_err(|errors| SetupRefusal {
        code: ErrorCode::ProfileInvalid,
        lines: resolve_error_lines(profile_name, &errors, command),
    })?;
    let version = preflight(checks, resolved.timezone()).map_err(|e| SetupRefusal {
        code: e.code(),
        lines: preflight_failure_lines(&e, php, command),
    })?;
    Ok((resolved, version))
}

/// Lines reporting a failed preflight check (pure).
///
/// # Arguments
///
/// * `error` - The first failed check.
/// * `php` - The site's PHP-FPM version, for the package hint.
/// * `command` - Picks the closing line.
///
/// # Returns
///
/// The cause, a package hint when PHP can explain it, and the closing line.
fn preflight_failure_lines(
    error: &PreflightError,
    php: PhpVersion,
    command: SetupCommand,
) -> Vec<String> {
    let mut lines = vec![format!("✗ WordPress setup preflight failed: {error}")];
    if error.php_related() {
        lines.push(format!("  {}", php_packages_hint(php)));
    }
    lines.push(command.nothing_done().to_string());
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
/// * `command` - Picks the closing line.
///
/// # Returns
///
/// A header, one line per error, and the closing line.
fn resolve_error_lines(
    profile_name: &str,
    errors: &[SetupError],
    command: SetupCommand,
) -> Vec<String> {
    let header = format!("✗ Setup profile '{profile_name}' is invalid for this site:");
    std::iter::once(header)
        .chain(errors.iter().map(|e| format!("  - {e}")))
        .chain(std::iter::once(command.nothing_done().to_string()))
        .collect()
}

/// Warning shown when no `php<X.Y>` CLI matches the site's PHP-FPM (pure).
///
/// # Returns
///
/// `Some(message)` for [`PhpCliChoice::Fallback`], else `None`.
pub(in crate::cli) fn php_fallback_warning(
    choice: &PhpCliChoice,
    php: PhpVersion,
) -> Option<String> {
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
/// The first failed step; the caller reports it ([`setup_failure_text`])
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
    run_setup(runner, &plan_setup_on(runner, resolved, url))
}

/// Prints the line that starts a setup run.
///
/// # Arguments
///
/// * `profile_name` - Profile the values come from.
fn announce_setup(profile_name: &str) {
    out!("Setting up WordPress with WP-CLI (profile '{profile_name}')...");
}

/// The report of a failed setup step and, when PHP can explain it, the PHP
/// package hint (see [`php_hint_applies`]; pure).
///
/// # Arguments
///
/// * `setup` - The setup that was running.
/// * `error` - From [`run_spawn_setup`].
pub fn setup_failure_text(setup: &PreparedSetup, error: &WpSetupError) -> String {
    setup_failure_lines(error, setup.php).join("\n")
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
/// when [`php_hint_applies`].
fn setup_failure_lines(error: &WpSetupError, php: PhpVersion) -> Vec<String> {
    let mut lines = vec![format!(
        "✗ WordPress setup step '{}' failed: {}",
        error.step, error.source
    )];
    if php_hint_applies(error) {
        lines.push(format!("  {}", php_packages_hint(php)));
    }
    lines
}

/// Whether a missing PHP package can explain a failed setup step (pure):
/// the WP-CLI command exited non-zero and either it was `core install` (the
/// first step that needs the database through PHP) or its stderr
/// [`names_php_runtime`]. Other failures (e.g. an unknown locale) get no
/// hint.
///
/// # Arguments
///
/// * `error` - The failed step.
fn php_hint_applies(error: &WpSetupError) -> bool {
    let SetupFailure::Command(WpCliError::Failed { stderr, .. }) = &error.source else {
        return false;
    };
    error.step == CORE_INSTALL_LABEL || names_php_runtime(stderr)
}

/// Whether `text` names the PHP runtime or its MySQL extension (pure,
/// ASCII case-insensitive), not merely a `.php` file.
///
/// Splits into words at every character other than ASCII alphanumerics and
/// `.`, trims trailing dots, and matches a word `php`, `php<digits/dots>`
/// (e.g. `php8.3`, `/usr/bin/php8.3`) or one containing `mysqli`. So
/// `PHP Fatal error`, `Your PHP installation …`, `php8.3: not found` and
/// `mysqli_connect()` match, while `wp-config.php` or `/x/load.php` do not.
///
/// # Arguments
///
/// * `text` - E.g. a command's stderr.
fn names_php_runtime(text: &str) -> bool {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
        .map(|word| word.trim_end_matches('.'))
        .any(|word| {
            word.contains("mysqli")
                || word
                    .strip_prefix("php")
                    .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
        })
}

/// Prints the login summary of every user (the only place a generated
/// password is shown). The only text whose loss matters, so the only one
/// whose write is checked.
///
/// # Arguments
///
/// * `setup` - The setup that was applied.
/// * `url` - Site URL it was installed with.
///
/// # Errors
///
/// `Err(())` if the text could not be written and a password was generated;
/// stderr then says how to set a new one ([`lost_login_lines`]). The site
/// works: exit 1, but revert nothing. A lost summary without a generated
/// password is no error.
pub fn print_setup_summary(setup: &PreparedSetup, url: &SiteUrl) -> Result<(), ()> {
    let lines = full_summary_lines(url, &setup.resolved, &setup.profile_name);
    let Err(cause) = term::write_stdout(&format!("\n{}\n", lines.join("\n"))) else {
        return Ok(());
    };
    let lost = lost_login_lines(&setup.cli, &setup.resolved, &cause);
    lost.iter().for_each(|line| err!("{line}"));
    if lost.is_empty() { Ok(()) } else { Err(()) }
}

/// What the log of a `--json` run says instead of [`print_setup_summary`]:
/// logs are kept, so no password goes there.
pub fn print_setup_done() {
    out!("\n✓ WordPress is installed and configured:\n  Login: see the JSON result");
}

/// Report about a login summary that could not be written (pure).
///
/// # Arguments
///
/// * `cli` - The site's runner.
/// * `setup` - Applied values.
/// * `cause` - Why the write failed.
///
/// # Returns
///
/// What happened, then [`password_reset_lines`]; empty when no password was
/// generated: nothing is lost then.
fn lost_login_lines(cli: &WpCli, setup: &ResolvedSetup, cause: &io::Error) -> Vec<String> {
    let reset = password_reset_lines(cli, &created_users(setup));
    if reset.is_empty() {
        return reset;
    }
    let what = format!(
        "✗ The login could not be written to stdout: {cause}. WordPress is installed, but its generated passwords are lost."
    );
    std::iter::once(what).chain(reset).collect()
}

/// How to replace every generated password by hand (pure): the exact
/// sandboxed `wp user update` per user, never a password.
///
/// # Arguments
///
/// * `cli` - The site's runner.
/// * `users` - Of the setup.
///
/// # Returns
///
/// A header, then a comment and a command per user of
/// [`generated_password_logins`]; empty without any.
fn password_reset_lines(cli: &WpCli, users: &[UserReport]) -> Vec<String> {
    let commands: Vec<String> = generated_password_logins(users)
        .into_iter()
        .flat_map(|login| update::manual_step_lines(cli, &reset_password_step(login)))
        .collect();
    if commands.is_empty() {
        return commands;
    }
    let header = "  Set new ones: each command asks for the new password (or reads it from stdin) and shows it.";
    std::iter::once(header.to_string())
        .chain(commands)
        .collect()
}

/// Logins of the `users` that exist, or may, with a generated password (pure).
fn generated_password_logins(users: &[UserReport]) -> Vec<&str> {
    let lost = |user: &&UserReport| {
        user.password_source == PasswordSource::Generated && user.created != Some(false)
    };
    users
        .iter()
        .filter(lost)
        .map(|user| user.username.as_str())
        .collect()
}

/// Summary of a finished setup (pure): the admin login
/// ([`setup_summary_lines`]) with its role, then the non-admin user, if any.
///
/// # Arguments
///
/// * `url`, `setup`, `profile_name` - See [`setup_summary_lines`].
fn full_summary_lines(url: &SiteUrl, setup: &ResolvedSetup, profile_name: &str) -> Vec<String> {
    let mut lines = setup_summary_lines(url, setup, profile_name);
    lines.push(role_line(ADMIN_ROLE));
    lines.extend(
        setup
            .non_admin()
            .into_iter()
            .flat_map(|user| non_admin_lines(user, profile_name)),
    );
    lines
}

/// The non-admin user's block of the summary (pure): a blank line, then
/// login, password (its value only when generated) and role.
///
/// # Arguments
///
/// * `user` - The created user.
/// * `profile_name` - Shown instead of a password the profile set.
fn non_admin_lines(user: &NonAdminUser, profile_name: &str) -> Vec<String> {
    let password = password_text(user.password(), user.password_generated(), profile_name);
    vec![
        String::new(),
        format!("  User:     {}", user.login()),
        format!("  Password: {password}"),
        role_line(user.role().as_str()),
    ]
}

/// The `Role:` line of a summary (pure).
fn role_line(role: &str) -> String {
    format!("  Role:     {role}")
}

/// How a summary shows a password (pure): the value when it was generated
/// (it is stored nowhere else), otherwise only the profile that holds it.
///
/// # Arguments
///
/// * `password` - The user's password.
/// * `generated` - It was generated, not taken from the profile.
/// * `profile_name` - The profile the setup ran with.
fn password_text(password: &Secret, generated: bool, profile_name: &str) -> String {
    if generated {
        format!(
            "{}  (generated; shown only once, save it now)",
            password.expose()
        )
    } else {
        format!("from profile '{profile_name}'")
    }
}

/// Admin login lines (pure).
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
    let password = password_text(
        setup.admin_password(),
        setup.password_generated(),
        profile_name,
    );
    vec![
        "✓ WordPress is installed and configured:".to_string(),
        format!("  Login:    {}", login_url(url)),
        format!("  User:     {}", setup.admin_user()),
        format!("  Password: {password}"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn full_summary_lists_both_users_with_role_and_password_once() {
        let setup = default_setup();
        let user = setup.non_admin().expect("second user");
        let (admin_pw, user_pw) = (setup.admin_password().expose(), user.password().expose());
        let lines = full_summary_lines(&spawn_setup_url(SITE, false), &setup, "default");
        let once = "(generated; shown only once, save it now)";
        assert_eq!(
            lines,
            [
                "✓ WordPress is installed and configured:",
                "  Login:    http://example.com/wp-admin",
                "  User:     test",
                &format!("  Password: {admin_pw}  {once}"),
                "  Role:     administrator",
                "",
                "  User:     non-admin",
                &format!("  Password: {user_pw}  {once}"),
                "  Role:     contributor",
            ]
        );
    }

    #[test]
    fn full_summary_marks_each_password_source_on_its_own() {
        let profile = SetupProfile {
            non_admin_password: Some(Secret::new("Second-Pass-123".to_string())),
            non_admin_role: Some("editor".to_string()),
            ..SetupProfile::default()
        };
        let setup = resolve(&profile, SITE).expect("resolves");
        let lines = full_summary_lines(&spawn_setup_url(SITE, false), &setup, "qa");
        assert!(lines[3].contains("(generated;"), "{}", lines[3]);
        assert_eq!(
            lines[6..],
            [
                "  User:     non-admin",
                "  Password: from profile 'qa'",
                "  Role:     editor"
            ]
        );
        assert!(lines.iter().all(|l| !l.contains("Second-Pass-123")));
    }

    /// The document's `password_source`, with one password of each kind.
    #[test]
    fn created_users_have_their_own_password_source() {
        use PasswordSource::{Generated, Profile};
        let secret = || Some(Secret::new("From-Profile-1".to_string()));
        for (admin, second, sources) in [
            (secret(), None, [Profile, Generated]),
            (None, secret(), [Generated, Profile]),
        ] {
            let profile = SetupProfile {
                admin_password: admin,
                non_admin_password: second,
                ..SetupProfile::default()
            };
            let users = created_users(&resolve(&profile, SITE).expect("resolves"));
            let found: Vec<_> = users.iter().map(|user| user.password_source).collect();
            assert_eq!(found, sources);
            for user in users {
                let from_profile = user.password.expose() == "From-Profile-1";
                assert_eq!(from_profile, user.password_source == Profile);
            }
        }
    }

    #[test]
    fn full_summary_without_a_second_user_ends_with_the_admin() {
        let profile = SetupProfile {
            non_admin: Some(false),
            ..SetupProfile::default()
        };
        let setup = resolve(&profile, SITE).expect("resolves");
        let lines = full_summary_lines(&spawn_setup_url(SITE, false), &setup, "qa");
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[4], "  Role:     administrator");
    }

    /// [`lost_login_lines`] for a profile with these passwords (`None`:
    /// generated); no password may be in them.
    fn lost_login(admin: Option<&str>, non_admin: Option<&str>, second: bool) -> Vec<String> {
        let profile = SetupProfile {
            admin_password: admin.map(|pw| Secret::new(pw.to_string())),
            non_admin_password: non_admin.map(|pw| Secret::new(pw.to_string())),
            non_admin_user: Some("Jane Doe".to_string()),
            non_admin: Some(second),
            ..SetupProfile::default()
        };
        let setup = resolve(&profile, "example.com").expect("valid");
        let cli = WpCli::new(
            Path::new("/var/www/html/example.com"),
            PhpCliChoice::Fallback,
        );
        let lines = lost_login_lines(&cli, &setup, &io::ErrorKind::BrokenPipe.into());
        let text = lines.join("\n");
        assert!(!text.contains(setup.admin_password().expose()), "{text}");
        if let Some(user) = setup.non_admin() {
            assert!(!text.contains(user.password().expose()), "{text}");
        }
        lines
    }

    #[test]
    fn a_lost_login_names_a_reset_command_per_generated_password() {
        let both = lost_login(None, None, true);
        assert_eq!(both.len(), 6, "{both:#?}");
        assert!(both[0].starts_with("✗ The login could not be written to stdout: broken pipe."));
        assert!(both[1].contains("shows it"), "{}", both[1]);
        assert_eq!(both[2], "    # set a new password for test");
        let command = &both[3];
        assert!(command.starts_with("    cd / && sudo /usr/sbin/runuser -u www-data -- "));
        assert!(command.contains(" --path=/var/www/html/example.com "));
        assert!(command.ends_with(" user update test --skip-email --prompt=user_pass"));
        assert_eq!(both[4], "    # set a new password for Jane Doe");
        assert!(both[5].contains(" user update 'Jane Doe' --skip-email "));

        const PROFILE: Option<&str> = Some("from-the-profile");
        assert_eq!(lost_login(None, PROFILE, true)[2..], both[2..4]);
        assert_eq!(lost_login(None, None, false)[2..], both[2..4]);
        assert_eq!(lost_login(PROFILE, None, true)[2..], both[4..]);
        assert!(lost_login(PROFILE, PROFILE, true).is_empty());
        assert!(lost_login(PROFILE, None, false).is_empty());
    }

    #[test]
    fn spawn_url_is_https_iff_ssl() {
        assert_eq!(
            spawn_setup_url(SITE, true).to_string(),
            "https://example.com"
        );
        assert_eq!(
            spawn_setup_url(SITE, false).to_string(),
            "http://example.com"
        );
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
        let lines = resolve_error_lines("default", &errors, SetupCommand::Spawn);
        assert_eq!(
            lines[0],
            "✗ Setup profile 'default' is invalid for this site:"
        );
        assert_eq!(lines.len(), errors.len() + 2);
        assert_eq!(lines.last().map(String::as_str), Some(NOTHING_CREATED));
        assert!(lines.iter().any(|l| l.starts_with("  - site name:")));
        assert!(lines.iter().any(|l| l.starts_with("  - admin_user:")));
        let update = resolve_error_lines("default", &errors, SetupCommand::Update);
        assert_eq!(update.last().map(String::as_str), Some(NOTHING_CHANGED));
        assert_eq!(update[..update.len() - 1], lines[..lines.len() - 1]);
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
            let lines = preflight_failure_lines(&e, php, SetupCommand::Spawn);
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
            let lines = preflight_failure_lines(&e, php, SetupCommand::Spawn);
            assert_eq!(lines.len(), 2, "{e:?}");
            assert_eq!(lines[1], NOTHING_CREATED);
            let update = preflight_failure_lines(&e, php, SetupCommand::Update);
            assert_eq!(update, [lines[0].clone(), NOTHING_CHANGED.to_string()]);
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
        let (resolved, version) = resolve_and_check(
            &SetupProfile::default(),
            "default",
            SITE,
            &mock,
            v("8.5"),
            SetupCommand::Spawn,
        )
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
        let refusal = resolve_and_check(&profile, "qa", SITE, &mock, v("8.5"), SetupCommand::Spawn)
            .expect_err("invalid");
        assert_eq!(refusal.code, ErrorCode::ProfileInvalid);
        let lines = refusal.lines;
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
        let refusal = resolve_and_check(
            &SetupProfile::default(),
            "default",
            SITE,
            &mock,
            v("8.3"),
            SetupCommand::Update,
        )
        .expect_err("preflight fails");
        assert_eq!(refusal.code, ErrorCode::SetupPreflightFailed);
        let lines = refusal.lines;
        assert!(lines[0].contains("mysqli missing"), "{lines:?}");
        assert!(lines[1].contains("php8.3-cli php8.3-mysql"), "{lines:?}");
        assert_eq!(lines[2], NOTHING_CHANGED);
    }

    #[test]
    fn only_an_unknown_timezone_is_the_profiles_fault() {
        for error in [
            PreflightError::StateDir(failed("")),
            PreflightError::Cli(failed("")),
            PreflightError::Php(failed("")),
            PreflightError::TimezoneCheck(failed("")),
        ] {
            assert_eq!(error.code(), ErrorCode::SetupPreflightFailed, "{error:?}");
        }
        let unknown = PreflightError::UnknownTimezone("Mars/Base".to_string());
        assert_eq!(unknown.code(), ErrorCode::ProfileInvalid);
    }

    #[test]
    fn setup_refusal_reports_its_own_code_and_lines() {
        for code in [ErrorCode::ProfileInvalid, ErrorCode::SetupPreflightFailed] {
            let lines = vec!["✗ a".to_string(), "b".to_string()];
            let expected = CommandError::refusal(code, &lines);
            assert_eq!(SetupRefusal { code, lines }.report(), expected);
        }
    }

    /// An invalid profile is refused before any check runs, so this touches
    /// nothing.
    #[test]
    fn prepare_setup_hands_the_code_over() {
        let profile = SetupProfile {
            admin_user: Some("-bad".to_string()),
            ..SetupProfile::default()
        };
        let root = Path::new("/nonexistent");
        let refused = prepare_setup(&profile, "qa", SITE, root, v("8.5"), SetupCommand::Spawn);
        assert_eq!(
            refused.expect_err("invalid").code(),
            ErrorCode::ProfileInvalid
        );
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
        let planned: Vec<String> = crate::utils::wp_setup::plan_setup(&setup, &url)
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
    fn setup_failure_lines_report_timeout_without_php_hint() {
        let error = WpSetupError {
            step: "install language de_DE".to_string(),
            source: SetupFailure::Command(WpCliError::TimedOut {
                label: "install language de_DE".to_string(),
                after: std::time::Duration::from_secs(900),
                // Even stderr naming PHP gets no package hint: nothing failed.
                stderr: "PHP Warning: x".to_string(),
            }),
        };
        assert_eq!(
            setup_failure_lines(&error, v("8.5")),
            vec![
                "✗ WordPress setup step 'install language de_DE' failed: \
                 install language de_DE timed out after 900 s and was killed: PHP Warning: x"
                    .to_string()
            ]
        );
    }

    #[test]
    fn names_php_runtime_matches_runtime_words_not_php_files() {
        for yes in [
            "PHP Fatal error: Uncaught Error",
            "PHP Warning: x",
            "Your PHP installation appears to be missing the MySQL extension.",
            "missing PHP.",
            "/usr/bin/php8.3: not found",
            "php8: command not found",
            "Call to undefined function mysqli_connect()",
            "the MYSQLI extension",
        ] {
            assert!(names_php_runtime(yes), "{yes}");
        }
        for no in [
            "",
            "Error: Language 'zz_ZZ' not available.",
            "Error: in /var/www/x/wp-config.php on line 3",
            "load.php",
            "phpinfo disabled",
            "phpx",
            "MySQL server has gone away",
        ] {
            assert!(!names_php_runtime(no), "{no}");
        }
    }

    #[test]
    fn php_hint_only_for_core_install_or_php_stderr() {
        let err = |step: &str, stderr: &str| WpSetupError {
            step: step.to_string(),
            source: SetupFailure::Command(failed(stderr)),
        };
        // core install: any non-zero exit can be a missing PHP package.
        assert!(php_hint_applies(&err(CORE_INSTALL_LABEL, "Error: db")));
        // Later steps: only when stderr points at PHP (any case) or mysqli.
        assert!(php_hint_applies(&err(
            "install language fr_FR",
            "PHP Fatal error: x"
        )));
        assert!(php_hint_applies(&err(
            "set option a",
            "Call to undefined function mysqli_connect()"
        )));
        assert!(!php_hint_applies(&err(
            "install language zz_ZZ",
            "Error: Language 'zz_ZZ' not available."
        )));
        assert!(!php_hint_applies(&err("set option a", "")));
        // A PHP file path is not the PHP runtime.
        assert!(!php_hint_applies(&err(
            "set option a",
            "Error: Strange wp-config.php file: wp-settings.php is not loaded."
        )));
        let lines = setup_failure_lines(&err("install language zz_ZZ", "Error: nope"), v("8.5"));
        assert_eq!(lines.len(), 1, "{lines:?}");
        // Non-command failures never get it, even at core install.
        let installed = WpSetupError {
            step: CORE_INSTALL_LABEL.to_string(),
            source: SetupFailure::AlreadyInstalled,
        };
        assert!(!php_hint_applies(&installed));
    }

    #[test]
    fn profile_flag_is_empty_for_default_and_explicit_otherwise() {
        assert_eq!(profile_flag(DEFAULT_SETUP_PROFILE), "");
        assert_eq!(profile_flag("qa"), " --profile qa");
        assert_eq!(profile_flag("rocket-2_x"), " --profile rocket-2_x");
    }

    #[test]
    fn update_setup_command_puts_flags_before_setup_and_profile_last() {
        assert_eq!(
            update_setup_command("x.com", &[], DEFAULT_SETUP_PROFILE),
            "sudo e2sp update x.com --setup"
        );
        let flags = ["--php 8.5".to_string(), "--ssl".to_string()];
        assert_eq!(
            update_setup_command("x.com", &flags, DEFAULT_SETUP_PROFILE),
            "sudo e2sp update x.com --php 8.5 --ssl --setup"
        );
        assert_eq!(
            update_setup_command("x.com", &flags, "qa"),
            "sudo e2sp update x.com --php 8.5 --ssl --setup --profile qa"
        );
    }

    #[test]
    fn prepared_setup_exposes_its_profile_name() {
        assert_eq!(PreparedSetup::for_tests().profile_name(), "default");
    }
}
