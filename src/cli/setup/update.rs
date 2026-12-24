//! `update --setup`: finishes the WordPress install of an existing site.
//!
//! [`prepare_update_setup`]
//! runs before any update step (profile, WP-CLI preflight, target guards);
//! [`run_update_setup`] runs
//! after the update's nginx changes were applied, and only when
//! [`setup_allowed`] says so (D13); otherwise [`setup_after_update`] prints
//! a re-run command planned by `rerun_plan` from the update's [`AfterSteps`].
//!
//! Nothing here reverts: a failed setup leaves the DB rows in place (D11).
//! When `core install` succeeded but a later step failed, the site counts as
//! installed and a re-run is refused, so the remaining steps are printed as
//! exact commands to finish by hand
//! ([`manual_finish_lines`]).

use std::path::Path;

use colored::Colorize;

use crate::cli::outcome::{CommandError, ErrorCode, WarningCode};
use crate::cli::update_steps::{NginxApply, Records, StepFailure, StepOutcome, UpdateStep};
use crate::constants::{NGINX_CONF_D_PATH, SITES_SSL_PATH};
use crate::nginx::config::NginxConfig;
use crate::nginx::https_block::HttpsBlock;
use crate::utils::diag::{self, error_line};
use crate::utils::guard_probe::wait_until_closed;
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::{NonAdminUser, SetupProfile};
use crate::utils::term::err;
use crate::utils::wp_cli::{RunStep, WpCli, WpCliStep};
use crate::utils::wp_guard::has_wp_config;
use crate::utils::wp_setup::{
    ADMIN_ROLE, Expectation, NonAdminState, Scheme, SetupStep, SiteUrl, SslOutcome, StepKind,
    WpSetupError, complete_admin_steps, is_installed_before, plan_completion, plan_setup,
    plan_setup_on, restore_roles_step, run_plan_tracking, set_non_admin_role_step, setup_scheme,
};
use crate::utils::wp_tables::find_users;

use super::end::{EndedSetup, SetupEnd};
use super::incomplete::{Target, check_users, refine};
use super::{
    LoginOutput, PreparedSetup, SetupCommand, announce_setup, non_admin_lines, password_text,
    prepare_setup, print_setup_done, print_setup_summary, role_line, setup_failure_lines,
    setup_summary_lines, update_setup_command,
};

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
    /// Where the logins go.
    pub login: LoginOutput,
}

/// `update --setup` preflight, before any update step: resolves the profile,
/// runs the WP-CLI preflight and checks the site is a WordPress site that is
/// not installed yet (see [`target_check_needed`]; with `--wp` only when a
/// `wp-config.php` already exists, so an installed site is refused here
/// instead of after a skipped `--wp`).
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
///
/// # Errors
///
/// The first check that failed, printed; nothing was changed.
pub fn prepare_update_setup(
    profile: &SetupProfile,
    profile_name: &str,
    site_name: &str,
    site_root: &Path,
    php: PhpVersion,
    wp_requested: bool,
) -> Result<PreparedSetup, CommandError> {
    let command = SetupCommand::Update;
    let mut prepared = prepare_setup(profile, profile_name, site_name, site_root, php, command)?;
    let has_config = has_wp_config(site_root);
    if target_check_needed(wp_requested, has_config) {
        // Only its secrets matter here, so any URL will do
        let plan = plan_setup(&prepared.resolved, &SiteUrl::new(Scheme::Http, site_name));
        let target = Target {
            site_name,
            site_root,
            then: "run the same e2sp command again.",
        };
        let progress = check_target(&prepared, has_config, &plan, target)
            .map_err(|refusal| refusal.into_error(command))?;
        prepared.interrupted = progress == Progress::Interrupted;
    }
    Ok(prepared)
}

/// Why setup must not run on a site.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TargetRefusal {
    /// Stable code.
    pub(super) code: ErrorCode,
    /// The user-facing reason (without `✗`), one or more lines.
    pub(super) reason: String,
    /// The commands after which a repeat works; mostly none.
    pub(super) recovery: Vec<String>,
}

impl TargetRefusal {
    /// Prints the refusal of `command`'s preflight and returns it.
    fn into_error(self, command: SetupCommand) -> CommandError {
        let lines = [
            format!("✗ {}", self.reason),
            command.nothing_done().to_string(),
        ];
        CommandError::refusal(self.code, &lines).with_recovery(self.recovery)
    }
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

/// How far WordPress is on a site on which setup may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// Not installed.
    New,
    /// It counts as installed, but the site is still closed: an earlier setup was
    /// interrupted, so parts may be missing. Nothing shows that anybody else has been in.
    Interrupted,
}

/// Decides about a refused site by whether it is closed (pure).
///
/// # Arguments
///
/// * `checked` - From [`inspect_setup_target`].
/// * `closed` - From [`RunStep::is_closed`].
///
/// # Errors
///
/// The refusal, unless it is an installed WordPress on a closed site.
fn progress_of(
    checked: Result<(), TargetRefusal>,
    closed: bool,
) -> Result<Progress, TargetRefusal> {
    match checked {
        Ok(()) => Ok(Progress::New),
        Err(refusal) if closed && refusal.code == ErrorCode::WordpressAlreadyInstalled => {
            Ok(Progress::Interrupted)
        }
        Err(refusal) => Err(refusal),
    }
}

/// Applies [`setup_precondition`], asking WP-CLI only when there is a config.
///
/// # Arguments
///
/// * `runner` - Runs `wp core is-installed`.
/// * `has_wp_config` - The site root holds `wp-config.php`.
/// * `plan` - The setup about to run, for its secrets
///   ([`is_installed_before`]).
///
/// # Errors
///
/// Why setup must not run: `not_wordpress`, `wordpress_already_installed`, or
/// `setup_preflight_failed` if the installed-check failed (fail closed: an
/// unknown state is never treated as "not installed").
fn inspect_setup_target(
    runner: &impl RunStep,
    has_wp_config: bool,
    plan: &[SetupStep],
) -> Result<(), TargetRefusal> {
    let refusal = |code| {
        move |reason| TargetRefusal {
            code,
            reason,
            recovery: Vec::new(),
        }
    };
    if !has_wp_config {
        return setup_precondition(false, false).map_err(refusal(ErrorCode::NotWordpress));
    }
    let installed = is_installed_before(runner, plan)
        .map_err(|e| format!("cannot tell whether WordPress is installed: {e}"))
        .map_err(refusal(ErrorCode::SetupPreflightFailed))?;
    setup_precondition(true, installed).map_err(refusal(ErrorCode::WordpressAlreadyInstalled))
}

/// [`inspect_setup_target`] that recognizes an interrupted installation
/// ([`incomplete::refine`](super::incomplete::refine), [`Progress::Interrupted`]).
///
/// # Arguments
///
/// * `setup` - The setup about to run.
/// * `has_wp_config`, `plan` - See [`inspect_setup_target`].
/// * `target` - The site.
///
/// # Errors
///
/// See [`inspect_setup_target`]; also `wordpress_incomplete`, for an interrupted
/// installation with other users, too ([`incomplete::check_users`](super::incomplete::check_users)).
fn check_target(
    setup: &PreparedSetup,
    has_wp_config: bool,
    plan: &[SetupStep],
    target: Target,
) -> Result<Progress, TargetRefusal> {
    let cli = &setup.cli;
    let checked = inspect_setup_target(cli, has_wp_config, plan);
    let progress = progress_of(checked, cli.is_closed()).map_err(|refusal| match refusal.code {
        ErrorCode::SetupPreflightFailed => refine(refusal, cli, target),
        _ => refusal,
    })?;
    if progress == Progress::Interrupted {
        let users = find_users(cli);
        check_users(
            users.as_deref(),
            setup.resolved.admin_user(),
            target.site_name,
        )?;
    }
    Ok(progress)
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

/// Runs the setup of an updated site: re-checks the target (D11), on a closed site
/// after making sure that PHP keeps it closed ([`wait_until_closed`]), runs the plan and
/// shows the login. Reports every failure itself; never reverts
/// anything.
///
/// # Arguments
///
/// * `nginx_config` - The updated site (name and root).
/// * `ctx` - Setup prepared before the update steps, plus the URL scheme and
///   where the logins go.
///
/// # Returns
///
/// How it ended, and the commands after which a refused setup works; the text is
/// already reported.
fn run_update_setup(
    nginx_config: &NginxConfig,
    ctx: &UpdateSetupContext,
) -> (SetupEnd, Vec<String>) {
    let setup = &ctx.setup;
    let site_name = &nginx_config.site_name;
    let site_root = Path::new(&nginx_config.root);
    let url = SiteUrl::new(ctx.scheme, site_name);
    let plan = plan_setup(&setup.resolved, &url);
    let rerun = update_setup_command(site_name, &[], &setup.profile_name);
    let target = Target {
        site_name,
        site_root,
        then: &format!("run: {rerun}"),
    };
    let (cli, login) = (&setup.cli, ctx.login);
    let show = || show_login(setup, &url, login);
    if cli.is_closed()
        && let Err(why) = wait_until_closed(site_root)
    {
        error_line(&format!("✗ WordPress cannot be installed: {why}"));
        return (SetupEnd::Refused(ErrorCode::PhpUnavailable), Vec::new());
    }
    let end = match check_target(setup, has_wp_config(site_root), &plan, target) {
        Ok(Progress::New) => apply_setup(cli, setup, &url, site_name, login, show),
        Ok(Progress::Interrupted) => {
            let plan = plan_completion(&setup.resolved, &url);
            apply_plan(cli, setup, &plan, &url, site_name, login, show)
        }
        Err(refusal) => {
            error_line(&format!("✗ {}", refusal.reason));
            return (SetupEnd::Refused(refusal.code), refusal.recovery);
        }
    };
    (end, Vec::new())
}

/// Shows the login of a finished setup where it belongs.
///
/// # Errors
///
/// Only for [`LoginOutput::Terminal`]: see [`print_setup_summary`].
fn show_login(setup: &PreparedSetup, url: &SiteUrl, login: LoginOutput) -> Result<(), ()> {
    match login {
        LoginOutput::Terminal => print_setup_summary(setup, url),
        LoginOutput::Document => {
            print_setup_done();
            Ok(())
        }
    }
}

/// [`apply_plan`] with the plan for a WordPress that is not installed.
fn apply_setup(
    runner: &impl RunStep,
    setup: &PreparedSetup,
    url: &SiteUrl,
    site_name: &str,
    login: LoginOutput,
    show_login: impl FnOnce() -> Result<(), ()>,
) -> SetupEnd {
    let plan = plan_setup_on(runner, &setup.resolved, url);
    apply_plan(runner, setup, &plan, url, site_name, login, show_login)
}

/// Runs the plan of a setup, then shows the login.
///
/// # Arguments
///
/// * `runner` - Runs the steps ([`PreparedSetup`]'s own in production).
/// * `setup` - The setup.
/// * `plan` - Its plan.
/// * `url` - Site URL to install with.
/// * `site_name` - For the re-run hint.
/// * `login` - Where the logins go, also after a failed step.
/// * `show_login` - Shows them; fails if a generated password is lost.
///
/// # Returns
///
/// See [`run_update_setup`].
fn apply_plan(
    runner: &impl RunStep,
    setup: &PreparedSetup,
    plan: &[SetupStep],
    url: &SiteUrl,
    site_name: &str,
    login: LoginOutput,
    show_login: impl FnOnce() -> Result<(), ()>,
) -> SetupEnd {
    announce_setup(&setup.profile_name);
    if let Err((failed, error)) = run_plan_tracking(runner, plan) {
        let end = SetupEnd::of_failure(plan, failed, &error.source);
        if end == SetupEnd::InstallUnknown && runner.is_closed() {
            let rerun = update_setup_command(site_name, &[], &setup.profile_name);
            let lines = still_closed_lines(&error, setup, &rerun);
            lines.iter().for_each(|line| error_line(line));
            return SetupEnd::StillClosed;
        }
        match login {
            LoginOutput::Terminal => {
                let lines = update_setup_failure_lines(&error, failed, plan, setup, url, site_name);
                report_setup_failure(&lines, setup_failure_lines(&error, setup.php).len());
            }
            LoginOutput::Document => {
                let lines = document_failure_lines(&error, failed, plan, setup, site_name);
                lines.iter().for_each(|line| error_line(line));
            }
        }
        return end;
    }
    show_login().map_or(SetupEnd::LoginLost, |()| SetupEnd::Finished)
}

/// Lines about a first step that failed on a closed site (pure), with or without
/// `--json`. No login: nobody can use it, and a repeat sets new passwords.
///
/// # Arguments
///
/// * `error` - The failed step.
/// * `setup` - The setup that ran.
/// * `rerun` - Runs the setup again.
fn still_closed_lines(error: &WpSetupError, setup: &PreparedSetup, rerun: &str) -> Vec<String> {
    let mut lines = setup_failure_lines(error, setup.php);
    lines.push(format!(
        "  Fix the cause and re-run: {rerun} (it finishes the installation, also one that WordPress takes for complete)"
    ));
    lines
}

/// What a site that is still closed after a failed or skipped setup answers.
const CLOSED_NOTE: &str = "  Until a setup has installed WordPress, the site is closed: its PHP pages answer every visitor with 503.";

/// Prints the report of a failed setup step without `--json`. Only the cause is
/// recorded for the error: the rest may hold a generated password, which must
/// never get there.
///
/// # Arguments
///
/// * `lines` - From [`update_setup_failure_lines`].
/// * `cause` - How many of them, at the start, tell the cause.
fn report_setup_failure(lines: &[String], cause: usize) {
    let (cause, rest) = lines.split_at(cause);
    cause.iter().for_each(|line| error_line(line));
    rest.iter().for_each(|line| err!("{line}"));
}

/// [`update_setup_failure_lines`] for a `--json` run (pure): for the log and the
/// error in the document, so never a password. The document has them in `users`,
/// and the lines say when to use one.
///
/// # Arguments
///
/// See [`update_setup_failure_lines`].
fn document_failure_lines(
    error: &WpSetupError,
    failed: usize,
    plan: &[SetupStep],
    setup: &PreparedSetup,
    site_name: &str,
) -> Vec<String> {
    let mut lines = setup_failure_lines(error, setup.php);
    let rerun = || update_setup_command(site_name, &[], &setup.profile_name);
    match SetupEnd::of_failure(plan, failed, &error.source) {
        SetupEnd::NeverStarted => lines.push(not_installed_line(&rerun())),
        SetupEnd::InstallUnknown => {
            lines.push(
                "  WordPress may be installed all the same. Administrator login: see the JSON result."
                    .to_string(),
            );
            lines.extend(maybe_installed_lines(
                setup,
                &rerun(),
                LoginOutput::Document,
            ));
        }
        SetupEnd::Unfinished(state) => {
            lines.push("  WordPress is installed. Login: see the JSON result".to_string());
            lines.extend(finish_lines(
                &setup.cli,
                plan,
                failed,
                LoginOutput::Document,
            ));
            let user = setup.resolved.non_admin();
            if let (Some(user), Some(NonAdminState::Unknown)) = (user, state) {
                let password = "  It then has its password from the JSON result, and only its role is left to set:";
                lines.extend(existing_user_lines(setup, user, &[password.to_string()]));
            }
        }
        // The first did nothing, and the cause says so; the second has its own lines
        // (`still_closed_lines`). The rest is no failed step.
        SetupEnd::FoundInstalled
        | SetupEnd::StillClosed
        | SetupEnd::Finished
        | SetupEnd::LoginLost
        | SetupEnd::Skipped
        | SetupEnd::Refused(_) => {}
    }
    lines
}

/// What to do after a `core install` that did not install WordPress (pure).
///
/// # Arguments
///
/// * `command` - Runs the setup again.
fn not_installed_line(command: &str) -> String {
    format!("  WordPress was not installed; fix the cause and re-run: {command}")
}

/// What to do after a `core install` that failed, but may have installed
/// WordPress, with or without a complete administrator (pure).
///
/// # Arguments
///
/// * `setup` - The setup that ran.
/// * `rerun` - Runs the setup again.
/// * `login` - Where the logins go.
///
/// # Returns
///
/// How to run it again; then, for a site that counts as installed, the commands
/// of [`restore_roles_step`] and [`complete_admin_steps`]. Never a password.
fn maybe_installed_lines(setup: &PreparedSetup, rerun: &str, login: LoginOutput) -> Vec<String> {
    let mut lines = vec![
        format!("  Fix the cause and re-run: {rerun} (refused if WordPress is installed)"),
        "  If it is refused, and the login fails or has no admin rights, run these commands in this order (the second one fails if the user exists):".to_string(),
    ];
    let steps = std::iter::once(restore_roles_step()).chain(complete_admin_steps(&setup.resolved));
    lines.extend(steps.flat_map(|step| step_lines(&setup.cli, &step, login)));
    lines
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
/// The step failure, then what its [`SetupEnd`] calls for:
///
/// * `core install` never ran: how to re-run.
/// * It found WordPress installed (D11): nothing more.
/// * It may have installed WordPress: the administrator's login and
///   [`maybe_installed_lines`].
/// * A later step failed: the logins that exist, the commands that finish the
///   remaining steps by hand, and what to do about a non-admin user that may
///   exist ([`unconfirmed_user_lines`]).
///
/// A generated password is shown here, its only chance: WordPress stays.
fn update_setup_failure_lines(
    error: &WpSetupError,
    failed: usize,
    plan: &[SetupStep],
    setup: &PreparedSetup,
    url: &SiteUrl,
    site_name: &str,
) -> Vec<String> {
    let mut lines = setup_failure_lines(error, setup.php);
    // Every update step and the reload succeeded, so `--setup` alone (plus a
    // non-default profile) re-runs it with the same scheme (HTTPS is now
    // pre-existing).
    let rerun = || update_setup_command(site_name, &[], &setup.profile_name);
    match SetupEnd::of_failure(plan, failed, &error.source) {
        SetupEnd::NeverStarted => lines.push(not_installed_line(&rerun())),
        SetupEnd::InstallUnknown => {
            let header = "  WordPress may be installed all the same. If it is, log in with:";
            lines.extend(login_lines(header, url, setup));
            lines.extend(maybe_installed_lines(
                setup,
                &rerun(),
                LoginOutput::Terminal,
            ));
        }
        SetupEnd::Unfinished(state) => {
            let user = setup.resolved.non_admin();
            lines.extend(installed_login_lines(url, setup));
            if let (Some(user), Some(NonAdminState::Created)) = (user, state) {
                // Two users: say which is which, as the summary does.
                lines.push(role_line(ADMIN_ROLE));
                lines.extend(non_admin_lines(user, &setup.profile_name));
            }
            lines.extend(manual_finish_lines(&setup.cli, plan, failed));
            if let (Some(user), Some(NonAdminState::Unknown)) = (user, state) {
                lines.extend(unconfirmed_user_lines(setup, user));
            }
        }
        // As in `document_failure_lines`.
        SetupEnd::FoundInstalled
        | SetupEnd::StillClosed
        | SetupEnd::Finished
        | SetupEnd::LoginLost
        | SetupEnd::Skipped
        | SetupEnd::Refused(_) => {}
    }
    lines
}

/// Lines about a non-admin user whose creation failed or was killed (pure):
/// WordPress stores login and password first and the role after, so the user
/// may exist, with this run's password and possibly no role. The printed
/// `user create` then refuses the login, hence the separate command.
///
/// # Arguments
///
/// * `setup` - The setup that ran.
/// * `user` - Its non-admin user.
///
/// # Returns
///
/// When the case applies, the user's password (its value only when it was
/// generated), and the `user set-role` comment and command.
fn unconfirmed_user_lines(setup: &PreparedSetup, user: &NonAdminUser) -> Vec<String> {
    let password = password_text(
        user.password(),
        user.password_generated(),
        &setup.profile_name,
    );
    let password = [
        "  It then has this password, and only its role is left to set:".to_string(),
        format!("  Password: {password}"),
    ];
    existing_user_lines(setup, user, &password)
}

/// How to tell that a failed step had created the second user, and the command
/// that sets its role (pure).
///
/// # Arguments
///
/// * `setup`, `user` - See [`unconfirmed_user_lines`].
/// * `password` - The lines about its password, in between.
fn existing_user_lines(
    setup: &PreparedSetup,
    user: &NonAdminUser,
    password: &[String],
) -> Vec<String> {
    let when = format!(
        "  If 'create user {}' says the username is already registered, the failed step had already created it.",
        user.login()
    );
    let set_role = set_non_admin_role_step(&setup.resolved, user);
    std::iter::once(when)
        .chain(password.iter().cloned())
        .chain(manual_step_lines(&setup.cli, &set_role))
        .collect()
}

/// The administrator's login for a setup that did not finish (pure). Reuses the
/// summary lines without their "installed and configured" header.
///
/// # Arguments
///
/// * `header` - Says whether WordPress is installed.
/// * `url` - Site URL.
/// * `setup` - The setup that ran.
///
/// # Returns
///
/// `header`, then login URL, user and password lines (the password value
/// only when it was generated).
fn login_lines(header: &str, url: &SiteUrl, setup: &PreparedSetup) -> Vec<String> {
    let summary = setup_summary_lines(url, &setup.resolved, &setup.profile_name);
    std::iter::once(header.to_string())
        .chain(summary.into_iter().skip(1))
        .collect()
}

/// [`login_lines`] for a site whose `core install` succeeded (pure).
fn installed_login_lines(url: &SiteUrl, setup: &PreparedSetup) -> Vec<String> {
    login_lines("  WordPress is installed; log in with:", url, setup)
}

/// Commands that finish `plan[failed..]` by hand after `core install`
/// succeeded (pure). The site is installed, so `update --setup` would refuse
/// to re-run (D11).
///
/// Each command is the exact sandboxed argv e2sp runs
/// ([`WpCli::command_argv`]), shell-quoted, from cwd `/` (D14). A failed
/// read-back step is listed from its paired write step, so the value is
/// actually written. Secret stdin ([`SetupStep::stdin_secret`]) is never
/// printed: such a step is shown reading `$VALUE`, and its comment says what
/// to set it to ([`secret_stdin_hint`]); public values are piped in literally.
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
    finish_lines(cli, plan, failed, LoginOutput::Terminal)
}

/// [`manual_finish_lines`] for a run whose logins go to `login` (pure).
fn finish_lines(cli: &WpCli, plan: &[SetupStep], failed: usize, login: LoginOutput) -> Vec<String> {
    if failed == 0 || failed >= plan.len() {
        return Vec::new();
    }
    let start = manual_start(plan, failed);
    let mut lines = vec![
        "  WordPress is installed, so `update --setup` will refuse to run again.".to_string(),
        "  These setup steps did not complete; finish them by hand:".to_string(),
    ];
    let steps = plan[start..].iter();
    lines.extend(steps.flat_map(|step| step_lines(cli, step, login)));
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
pub(in crate::cli) fn manual_step_lines(cli: &WpCli, step: &SetupStep) -> [String; 2] {
    step_lines(cli, step, LoginOutput::Terminal)
}

/// [`manual_step_lines`] for a run whose logins go to `login` (pure).
fn step_lines(cli: &WpCli, step: &SetupStep, login: LoginOutput) -> [String; 2] {
    let command = shell_command(cli, &step.cli);
    match &step.cli.stdin {
        Some(value) if !step.stdin_secret => [
            format!("    # {}", step.cli.label),
            format!(
                "    cd / && printf '%s' {} | sudo {command}",
                shell_quote(value)
            ),
        ],
        Some(_) => {
            let (hint, format) = secret_stdin_hint(step.kind, login);
            [
                format!("    # {} ({hint})", step.cli.label),
                format!("    cd / && printf '{format}' \"$VALUE\" | sudo {command}"),
            ]
        }
        None => [
            format!("    # {}", step.cli.label),
            format!("    cd / && sudo {command}"),
        ],
    }
}

/// The exact command e2sp runs for `step`, quoted for a shell (pure). To be run
/// as root from `/`; without what the step reads on stdin.
pub(super) fn shell_command(cli: &WpCli, step: &WpCliStep) -> String {
    let argv = cli.command_argv(step);
    let quoted: Vec<String> = argv.iter().map(|arg| shell_quote(arg)).collect();
    quoted.join(" ")
}

/// How to feed a step's secret stdin by hand (pure).
///
/// Without `--json`, a generated password of a second user that was never created
/// is worth nothing, so the operator picks a new one instead of being shown it.
/// That of the administrator was just shown. The document has both: with them,
/// the logins it reports become true.
///
/// # Arguments
///
/// * `kind` - The step's kind.
/// * `login` - Where the logins of the run go.
///
/// # Returns
///
/// What to set `VALUE` to, and the `printf` format that sends it (`--prompt`
/// reads a line, `option update` everything).
fn secret_stdin_hint(kind: StepKind, login: LoginOutput) -> (&'static str, &'static str) {
    match kind {
        StepKind::Configure => (
            "reads the value on stdin: set VALUE to the profile's value",
            "%s",
        ),
        StepKind::CreateAdmin { .. } | StepKind::CreateNonAdmin { .. }
            if login == LoginOutput::Document =>
        {
            (
                "reads the password on stdin: set VALUE to the password of this user in the JSON result",
                r"%s\n",
            )
        }
        StepKind::CreateAdmin {
            password_generated: false,
        } => (
            "reads the password on stdin: set VALUE to the profile's admin_password",
            r"%s\n",
        ),
        StepKind::CreateAdmin {
            password_generated: true,
        } => (
            "reads the password on stdin: set VALUE to the password above",
            r"%s\n",
        ),
        StepKind::CreateNonAdmin {
            password_generated: false,
        } => (
            "reads the password on stdin: set VALUE to the profile's non_admin_password",
            r"%s\n",
        ),
        StepKind::CreateNonAdmin {
            password_generated: true,
        } => (
            "reads the password on stdin: set VALUE to a new password",
            r"%s\n",
        ),
    }
}

/// Quotes `arg` for a POSIX shell (pure): unchanged when every character is
/// alphanumeric or in [`SHELL_SAFE_PUNCTUATION`], otherwise single-quoted
/// with embedded `'` written as `'\''`.
pub(in crate::cli) fn shell_quote(arg: &str) -> String {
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

/// What the update steps left behind, as far as `--setup` cares (D13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) struct AfterSteps {
    /// At least one requested step failed.
    any_step_failed: bool,
    /// The final Nginx apply succeeded or was not needed
    /// ([`NginxApply::succeeded`]).
    nginx_applied: bool,
    /// e2sp's HTTPS block in the pre-update config.
    https_before: HttpsBlock,
    /// Outcome of this update's `--ssl` step.
    ssl: SslOutcome,
    /// How to re-run when setup is skipped (see [`rerun_plan`]).
    rerun: Rerun,
}

impl AfterSteps {
    /// Collects the state from the update's results (pure).
    ///
    /// # Arguments
    ///
    /// * `records` - Of the steps.
    /// * `apply` - Result of `cli::update::nginx::finish_update`.
    /// * `https_before` - e2sp's HTTPS block before any step ran.
    /// * `ssl_dir_referenced` - From `cli::update::ssl_dir_referenced`.
    pub(in crate::cli) fn collect(
        records: &Records,
        apply: NginxApply,
        https_before: HttpsBlock,
        ssl_dir_referenced: bool,
    ) -> Self {
        Self {
            any_step_failed: records.steps().any(|(_, outcome)| outcome.is_missing()),
            nginx_applied: apply.succeeded(),
            https_before,
            ssl: update_ssl_outcome(records),
            rerun: rerun_plan(records, apply, ssl_dir_referenced),
        }
    }
}

impl AfterSteps {
    /// The scheme to install WordPress with (pure, D13): `https` only when the
    /// HTTPS block was active or this update's `--ssl` succeeded.
    fn scheme(&self) -> Scheme {
        setup_scheme(matches!(self.https_before, HttpsBlock::Active(_)), self.ssl)
    }
}

/// Why setup uses `http://` although the config holds e2sp's HTTPS block, and
/// how to get `https` (pure).
///
/// # Arguments
///
/// * `nginx_config` - The site.
fn http_fallback_warning(nginx_config: &NginxConfig) -> String {
    let (site_name, ssl_dir) = (&nginx_config.site_name, nginx_config.ssl_dir());
    format!(
        "WordPress will use http://{site_name}: the site's HTTPS block is not recognised as active (commented out, edited, or its certificate is not {ssl_dir}/fullchain.pem).\n  \
         For https: restore the block, reload Nginx, then run: sudo e2sp update {site_name} --ssl\n  \
         If HTTPS works with another certificate: change both URLs in wp-admin > Settings > General."
    )
}

/// Something the operator must do before the printed re-run command can
/// succeed, in the order it must be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RerunPrerequisite {
    /// Restoring the pre-update config failed: repair it by hand first.
    RepairNginxConfig,
    /// The valid config is on disk but Nginx was not reloaded: reload it,
    /// which makes this update's Nginx changes live (they are not repeated).
    ReloadNginx,
    /// A restore dropped this update's HTTPS block but kept its certificates,
    /// and `update --ssl` refuses while they exist: remove them first.
    RemoveSslDirectory,
    /// Like [`RerunPrerequisite::RemoveSslDirectory`], but the config on
    /// disk still references the certificates (a failed restore): remove
    /// them only once it no longer does.
    RemoveSslDirectoryOnceUnreferenced,
}

/// How to re-run a skipped `update --setup` (pure data, see [`rerun_plan`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Rerun {
    /// To do first, sorted and without duplicates.
    prerequisites: Vec<RerunPrerequisite>,
    /// Flags to repeat with `--setup`, in step order (e.g. `--php 8.5`).
    flags: Vec<String>,
    /// Steps not repeated because their feature already exists
    /// ([`StepFailure::AlreadyPresent`]).
    already_present: Vec<UpdateStep>,
}

/// Plans the re-run of a skipped `update --setup` (pure), so every printed
/// command can succeed as printed and the site URL ends up right (e.g.
/// `https` once `--ssl` sticks).
///
/// Per step: a step whose feature already exists is never repeated (it would
/// fail again); another failed or skipped step is repeated; a successful one
/// is repeated only when a restore of the pre-update config undid it
/// ([`NginxApply::Restored`] / [`NginxApply::RestoreFailed`]; never `--wp`,
/// which leaves the config alone and whose files remain), and `--ssl` also when
/// Nginx did not load its block: it then finds that done, but still has to settle
/// the renewals (`cli::renewal`), and checks that HTTPS works before WordPress gets
/// `https://` URLs. An `--ssl` step
/// that wrote certificates the restore kept (succeeded, or failed with
/// [`StepFailure::ConfigLeftModified`]) adds
/// [`RerunPrerequisite::RemoveSslDirectory`], or
/// [`RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced`] while the
/// config still references them. [`NginxApply::ReloadFailed`]
/// and [`NginxApply::CheckFailed`] add [`RerunPrerequisite::ReloadNginx`] (what
/// is on disk stays, so nothing is repeated for it); [`NginxApply::RestoreFailed`] adds
/// [`RerunPrerequisite::RepairNginxConfig`].
///
/// # Arguments
///
/// * `records` - Of the steps.
/// * `apply` - Result of `cli::update::nginx::finish_update`.
/// * `ssl_dir_referenced` - The config on disk references the site's SSL
///   directory (see `cli::update::ssl_dir_referenced`).
fn rerun_plan(records: &Records, apply: NginxApply, ssl_dir_referenced: bool) -> Rerun {
    let restored = matches!(apply, NginxApply::Restored | NginxApply::RestoreFailed);
    let mut rerun = Rerun::default();
    for (step, outcome) in records.steps() {
        let failure = outcome.error().map(|error| error.failure);
        if failure == Some(StepFailure::AlreadyPresent) {
            rerun.already_present.push(step.clone());
            continue;
        }
        // After a failed restore the change is still on disk, but broken.
        let undone = outcome == StepOutcome::Undone
            || restored && outcome == StepOutcome::Changed && step.changes_config();
        let unfinished =
            *step == UpdateStep::Ssl && outcome == StepOutcome::Changed && !apply.succeeded();
        if outcome.is_missing() || undone || unfinished {
            rerun.flags.push(step.flag());
        }
        let certs_kept = undone || failure == Some(StepFailure::ConfigLeftModified);
        if *step == UpdateStep::Ssl && restored && certs_kept {
            rerun.prerequisites.push(if ssl_dir_referenced {
                RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced
            } else {
                RerunPrerequisite::RemoveSslDirectory
            });
        }
    }
    match apply {
        NginxApply::ReloadFailed | NginxApply::CheckFailed => {
            rerun.prerequisites.push(RerunPrerequisite::ReloadNginx)
        }
        NginxApply::RestoreFailed => rerun
            .prerequisites
            .push(RerunPrerequisite::RepairNginxConfig),
        _ => {}
    }
    rerun.prerequisites.sort_unstable();
    rerun.prerequisites.dedup();
    rerun
}

/// What the operator runs or does for one prerequisite (pure).
///
/// # Arguments
///
/// * `prerequisite` - The step to describe.
/// * `site_name` - The updated site (names its SSL directory).
fn prerequisite_text(prerequisite: RerunPrerequisite, site_name: &str) -> String {
    match prerequisite {
        RerunPrerequisite::RepairNginxConfig => format!(
            "Restore {NGINX_CONF_D_PATH}/{site_name}.conf to its pre-update contents until `sudo nginx -t` passes"
        ),
        RerunPrerequisite::ReloadNginx => {
            "Reload Nginx: sudo nginx -t && sudo systemctl reload nginx".to_string()
        }
        RerunPrerequisite::RemoveSslDirectory => format!(
            "Remove the certificates the restore kept (the re-run installs them again): sudo rm -r {SITES_SSL_PATH}/{site_name}"
        ),
        RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced => format!(
            "The site config still references {SITES_SSL_PATH}/{site_name}: once it no longer does and `sudo nginx -t` passes, remove those certificates (the re-run installs them again)"
        ),
    }
}

/// Why a step is left out of the re-run (pure).
///
/// # Arguments
///
/// * `step` - A step that failed with [`StepFailure::AlreadyPresent`]
///   (only `--ssl` and `--wp` do: a `--php` switch to the current version is
///   an `Ok` no-op, so its arm exists for exhaustiveness only).
fn already_present_note(step: &UpdateStep) -> String {
    let why = match step {
        UpdateStep::Ssl => "the site already has an HTTPS block",
        UpdateStep::WordPress(_) => "the site already has a wp-config.php",
        UpdateStep::Php(_) => "the site already uses that PHP version",
    };
    format!("  {} is not repeated: {why}.", step.flag())
}

/// The "setup skipped" remedy (pure): a note per flag left out, then the
/// re-run command from [`update_setup_command`] (with `--profile <name>`
/// unless the default), preceded by numbered prerequisites when there are
/// any.
///
/// # Arguments
///
/// * `site_name` - The updated site.
/// * `rerun` - From [`rerun_plan`].
/// * `profile_name` - The profile the setup was prepared with.
fn skipped_setup_lines(site_name: &str, rerun: &Rerun, profile_name: &str) -> Vec<String> {
    let command = update_setup_command(site_name, &rerun.flags, profile_name);
    let mut lines: Vec<String> = rerun
        .already_present
        .iter()
        .map(already_present_note)
        .collect();
    if rerun.prerequisites.is_empty() {
        lines.push(format!("  Fix the cause, then run: {command}"));
        return lines;
    }
    lines.push("  Fix the cause, then:".to_string());
    let todo = rerun
        .prerequisites
        .iter()
        .map(|&p| prerequisite_text(p, site_name))
        .chain(std::iter::once(format!("Run: {command}")));
    lines.extend(todo.enumerate().map(|(i, t)| format!("    {}. {t}", i + 1)));
    lines
}

/// Runs `update --setup` after the update steps, or reports why it is
/// skipped. Says so if the site is still closed then.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `prepared` - From `cli::update::prepare_update_setup_for`.
/// * `after` - State left by the update steps.
/// * `login` - Where the logins go.
///
/// # Returns
///
/// The setup and how it ended (already reported): [`SetupEnd::Skipped`] if a
/// step or the Nginx changes failed.
pub(in crate::cli) fn setup_after_update(
    nginx_config: &NginxConfig,
    prepared: PreparedSetup,
    after: AfterSteps,
    login: LoginOutput,
) -> EndedSetup {
    if let Err(reason) = setup_allowed(after.any_step_failed, after.nginx_applied) {
        error_line(&format!("✗ setup skipped: {reason}"));
        skipped_setup_lines(
            &nginx_config.site_name,
            &after.rerun,
            prepared.profile_name(),
        )
        .iter()
        .for_each(|line| error_line(line));
        note_if_closed(&prepared.cli);
        return EndedSetup {
            setup: prepared,
            end: SetupEnd::Skipped,
            recovery: Vec::new(),
        };
    }
    let ctx = UpdateSetupContext {
        setup: prepared,
        scheme: after.scheme(),
        login,
    };
    if after.https_before == HttpsBlock::Unrecognised && ctx.scheme == Scheme::Http {
        let text = format!("{} {}", "⚠".yellow(), http_fallback_warning(nginx_config));
        diag::warn(WarningCode::HttpsBlockInactive, None, &text);
    }
    let (end, recovery) = run_update_setup(nginx_config, &ctx);
    // Else PHP does not run what the note promises.
    if end != SetupEnd::Refused(ErrorCode::PhpUnavailable) {
        note_if_closed(&ctx.setup.cli);
    }
    EndedSetup {
        setup: ctx.setup,
        end,
        recovery,
    }
}

/// Prints [`CLOSED_NOTE`] if it applies: never after a success, which opens the site.
fn note_if_closed(runner: &impl RunStep) {
    if runner.is_closed() {
        error_line(CLOSED_NOTE);
    }
}

/// Outcome of the `--ssl` step of an update (pure).
///
/// # Arguments
///
/// * `records` - Of the steps.
///
/// # Returns
///
/// [`SslOutcome::NotRequested`] without an SSL step, or if HTTPS was there
/// before; else whether the step itself worked.
pub(in crate::cli) fn update_ssl_outcome(records: &Records) -> SslOutcome {
    match records.ssl() {
        None | Some(StepOutcome::Unchanged) => SslOutcome::NotRequested,
        Some(StepOutcome::Changed | StepOutcome::Undone) => SslOutcome::Succeeded,
        Some(StepOutcome::Failed(_) | StepOutcome::Skipped) => SslOutcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::SiteState;
    use crate::cli::update_steps::{FAILED, LEFT_MODIFIED, PRESENT, UpdatePart, ver, wp_step};
    use crate::constants::SITES_PATH;
    use crate::utils::setup_profile::{OptionValue, ResolvedSetup, Secret, resolve};
    use crate::utils::wp_cli::{PhpCliChoice, WpCliError, WpCliStep};
    use crate::utils::wp_guard::WP_CONFIG_FILE;
    use crate::utils::wp_setup::SetupFailure;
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
        /// Its error.
        error: WpCliError,
        /// Number of calls.
        calls: RefCell<usize>,
    }

    impl RunStep for FailAt {
        /// Fails the `fail_at`-th call, succeeds otherwise.
        fn run(&self, _step: &WpCliStep) -> Result<String, WpCliError> {
            let n = *self.calls.borrow();
            *self.calls.borrow_mut() += 1;
            if n == self.fail_at {
                return Err(self.error.clone());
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

    /// [`inspect_setup_target`], the reason only.
    fn check_setup_target(runner: &impl RunStep, has_wp_config: bool) -> Result<(), String> {
        inspect_setup_target(runner, has_wp_config, &plan().1).map_err(|refusal| refusal.reason)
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

    /// Code of the site that knows a secret of the profile prints it as soon as
    /// WordPress is loaded, which is before the first step.
    #[test]
    fn the_installed_check_shows_no_secret_of_the_setup() {
        let (setup, plan) = plan();
        let admin = setup.admin_password().expose();
        let leak = failed(255, &format!("Error: {admin} TOP-SECRET-KEY boom"));
        let refused = inspect_setup_target(&FixedRunner::new(Err(leak)), true, &plan);
        let reason = refused.expect_err("fail closed").reason;
        assert!(reason.contains("Error: *** *** boom"), "{reason}");
    }

    #[test]
    fn inspect_setup_target_names_each_cause() {
        let code = |result, has_wp_config| {
            inspect_setup_target(&FixedRunner::new(result), has_wp_config, &[])
                .map_err(|refusal| refusal.code)
        };
        let installed = || Ok(String::new());
        assert_eq!(code(installed(), false), Err(ErrorCode::NotWordpress));
        assert_eq!(
            code(installed(), true),
            Err(ErrorCode::WordpressAlreadyInstalled)
        );
        assert_eq!(
            code(Err(failed(255, "")), true),
            Err(ErrorCode::SetupPreflightFailed)
        );
        assert_eq!(code(Err(failed(1, "")), true), Ok(()));
    }

    #[test]
    fn target_refusal_becomes_an_error_with_the_closing_line() {
        let refusal = TargetRefusal {
            code: ErrorCode::NotWordpress,
            reason: "no".to_string(),
            recovery: vec!["repair".to_string()],
        };
        let lines = ["✗ no", "Nothing was changed."].map(String::from);
        assert_eq!(
            refusal.into_error(SetupCommand::Update),
            CommandError::refusal(ErrorCode::NotWordpress, &lines)
                .with_recovery(vec!["repair".to_string()])
        );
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
                error: failed(1, "Error: boom"),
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
            error: failed(1, "never"),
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

    /// Only an installed WordPress on a closed site is an interrupted setup.
    #[test]
    fn progress_depends_on_whether_the_site_is_closed() {
        let refused = |code| {
            Err(TargetRefusal {
                code,
                reason: "x".to_string(),
                recovery: Vec::new(),
            })
        };
        let of = |checked, closed| progress_of(checked, closed).map_err(|refusal| refusal.code);
        assert_eq!(of(Ok(()), false), Ok(Progress::New));
        assert_eq!(of(Ok(()), true), Ok(Progress::New));
        let installed = ErrorCode::WordpressAlreadyInstalled;
        assert_eq!(of(refused(installed), true), Ok(Progress::Interrupted));
        assert_eq!(of(refused(installed), false), Err(installed));
        for code in [ErrorCode::NotWordpress, ErrorCode::SetupPreflightFailed] {
            assert_eq!(of(refused(code), true), Err(code));
        }
    }

    // --- update_setup_failure_lines ---------------------------------------------

    /// A prepared setup for [`ROOT`] on PHP 8.3 (no I/O) with `resolved`.
    fn prepared_with(resolved: ResolvedSetup) -> PreparedSetup {
        PreparedSetup {
            resolved,
            cli: cli(),
            profile_name: "default".to_string(),
            php: PhpVersion::parse("8.3").expect("version"),
            interrupted: false,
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

    /// The error of a `core install` that certainly never ran.
    fn never_started(plan: &[SetupStep]) -> WpSetupError {
        let missing = WpCliError::NotFound("runuser".to_string());
        step_error(plan, 0, SetupFailure::Command(missing))
    }

    #[test]
    fn core_install_that_never_ran_suggests_a_rerun() {
        let (_, plan) = plan();
        let error = never_started(&plan);
        let setup = prepared();
        let lines = update_setup_failure_lines(&error, 0, &plan, &setup, &url(), SITE);
        assert!(lines[0].starts_with("✗ WordPress setup step 'install WordPress' failed"));
        assert_eq!(
            lines[1],
            "  WordPress was not installed; fix the cause and re-run: sudo e2sp update example.com --setup"
        );
        assert_eq!(lines.len(), 2);
        let pw = setup.resolved.admin_password().expose();
        assert!(
            lines.iter().all(|l| !l.contains(pw)),
            "not installed: no password"
        );
    }

    #[test]
    fn core_install_rerun_hint_repeats_a_non_default_profile() {
        let (_, plan) = plan();
        let setup = PreparedSetup {
            profile_name: "qa".to_string(),
            ..prepared()
        };
        let lines = |error: &WpSetupError| {
            update_setup_failure_lines(error, 0, &plan, &setup, &url(), SITE)
        };
        assert_eq!(
            lines(&never_started(&plan))[1],
            "  WordPress was not installed; fix the cause and re-run: sudo e2sp update example.com --setup --profile qa"
        );
        let unknown = step_error(&plan, 0, SetupFailure::OutputTruncated);
        let rerun = "  Fix the cause and re-run: sudo e2sp update example.com --setup --profile qa (refused if WordPress is installed)";
        assert_eq!(lines(&unknown)[5], rerun);
    }

    /// The administrator may exist, so its password is shown: it is nowhere
    /// else. The commands complete one that is missing or has no role.
    #[test]
    fn core_install_that_may_have_worked_shows_the_login() {
        let (_, plan) = plan();
        let error = step_error(&plan, 0, SetupFailure::Command(failed(1, "Error: db")));
        let setup = prepared();
        let lines = update_setup_failure_lines(&error, 0, &plan, &setup, &url(), SITE);
        assert!(lines[0].starts_with("✗ WordPress setup step 'install WordPress' failed"));
        assert!(lines[1].contains("php8.3-cli php8.3-mysql"));
        let password = setup.resolved.admin_password().expose();
        let expected = [
            "  WordPress may be installed all the same. If it is, log in with:",
            "  Login:    http://example.com/wp-admin",
            "  User:     test",
            &format!("  Password: {password}  (generated; shown only once, save it now)"),
            "  Fix the cause and re-run: sudo e2sp update example.com --setup (refused if WordPress is installed)",
            "  If it is refused, and the login fails or has no admin rights, run these commands in this order (the second one fails if the user exists):",
            "    # restore the roles of WordPress",
        ];
        assert_eq!(lines[2..9], expected);
        assert!(lines[9].starts_with("    cd / && sudo "), "{}", lines[9]);
        assert!(lines[9].ends_with(" role reset --all"), "{}", lines[9]);
        let comment =
            "    # create user test (reads the password on stdin: set VALUE to the password above)";
        assert_eq!(lines[10], comment);
        let create = "user create test admin@example.com --role=administrator --prompt=user_pass";
        assert!(lines[11].starts_with(r#"    cd / && printf '%s\n' "$VALUE" | sudo "#));
        assert!(lines[11].ends_with(create), "{}", lines[11]);
        assert_eq!(lines[12], "    # set role of user test");
        assert!(lines[13].ends_with(" user set-role test administrator"));
        assert_eq!(lines.len(), 14);
        // The second user was not reached.
        let text = lines.join("\n");
        assert_eq!(text.matches(password).count(), 1);
        assert!(!text.contains("non-admin"), "{text}");
        assert!(!text.contains(non_admin_password(&setup)));
    }

    #[test]
    fn a_profile_password_is_named_and_not_shown_after_a_failed_core_install() {
        let password = "Prof-pass-word-1";
        let profile = SetupProfile {
            admin_password: Some(Secret::new(password.to_string())),
            ..SetupProfile::default()
        };
        let setup = prepared_with(resolve(&profile, SITE).expect("resolves"));
        let plan = plan_setup(&setup.resolved, &url());
        let error = step_error(&plan, 0, SetupFailure::OutputTruncated);
        let lines = update_setup_failure_lines(&error, 0, &plan, &setup, &url(), SITE);
        let text = lines.join("\n");
        assert!(text.contains("Password: from profile 'default'"), "{text}");
        assert!(text.contains("set VALUE to the profile's admin_password)"));
        assert!(!text.contains(password), "{text}");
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

    /// Failure lines when the step labelled `label` fails in a setup of
    /// `profile`, plus that setup.
    fn lines_when_fails(profile: &SetupProfile, label: &str) -> (PreparedSetup, Vec<String>) {
        let setup = prepared_with(resolve(profile, SITE).expect("resolves"));
        let plan = plan_setup(&setup.resolved, &url());
        let index = index_of(&plan, label);
        let error = step_error(
            &plan,
            index,
            SetupFailure::Command(failed(1, "Error: boom")),
        );
        let lines = update_setup_failure_lines(&error, index, &plan, &setup, &url(), SITE);
        (setup, lines)
    }

    /// A profile whose plan ends with the custom option `x`.
    fn profile_with_option() -> SetupProfile {
        SetupProfile {
            options: BTreeMap::from([("x".to_string(), OptionValue::Int(1))]),
            ..SetupProfile::default()
        }
    }

    /// The generated password of the setup's non-admin user.
    fn non_admin_password(setup: &PreparedSetup) -> &str {
        let user = setup.resolved.non_admin().expect("second user");
        user.password().expose()
    }

    #[test]
    fn failure_after_both_users_exist_lists_both_logins() {
        let (setup, lines) = lines_when_fails(&profile_with_option(), "set option x");
        assert_eq!(lines[1..=4], installed_login_lines(&url(), &setup)[..]);
        let user = setup.resolved.non_admin().expect("second user");
        assert_eq!(lines[5], "  Role:     administrator");
        assert_eq!(lines[6..=9], non_admin_lines(user, "default")[..]);
        let pw = non_admin_password(&setup);
        assert_eq!(lines.iter().filter(|l| l.contains(pw)).count(), 1);
        assert!(
            lines.iter().all(|l| !l.contains("user create")),
            "{lines:?}"
        );
    }

    #[test]
    fn failure_before_the_second_user_shows_only_how_to_create_it() {
        let (setup, lines) = lines_when_fails(&profile_with_option(), "set permalink structure");
        let all = lines.join("\n");
        assert!(!all.contains(non_admin_password(&setup)), "never used");
        assert!(!all.contains("already registered"), "{all}");
        let comment = "    # create user non-admin (reads the password on stdin: set VALUE to a new password)";
        let at = lines.iter().position(|l| l == comment).expect("comment");
        let command = &lines[at + 1];
        assert!(
            command.starts_with(r#"    cd / && printf '%s\n' "$VALUE" | sudo "#),
            "{command}"
        );
        assert!(
            command.ends_with(
                "user create non-admin non-admin@example.com --role=contributor --prompt=user_pass --user=test"
            ),
            "{command}"
        );
    }

    #[test]
    fn failed_user_step_covers_a_user_that_may_exist() {
        let (setup, lines) = lines_when_fails(&profile_with_option(), "create user non-admin");
        let pw = non_admin_password(&setup);
        let tail = &lines[lines.len() - 5..];
        assert!(
            tail[0].contains("'create user non-admin' says the username is already registered"),
            "{tail:?}"
        );
        assert_eq!(
            tail[2],
            format!("  Password: {pw}  (generated; shown only once, save it now)")
        );
        assert_eq!(tail[3], "    # set role of user non-admin");
        assert!(
            tail[4].ends_with("user set-role non-admin contributor --user=test"),
            "{tail:?}"
        );
        assert_eq!(lines.iter().filter(|l| l.contains(pw)).count(), 1);
        // It is not listed as an existing login, and is still to be created.
        assert_eq!(lines.iter().filter(|l| l.contains("  User: ")).count(), 1);
        assert!(lines.iter().any(|l| l.contains("user create non-admin")));
    }

    #[test]
    fn manual_hint_names_the_profile_only_for_a_profile_password() {
        let profile = SetupProfile {
            non_admin_password: Some(Secret::new("Second-Pass-123".to_string())),
            ..SetupProfile::default()
        };
        let (_, lines) = lines_when_fails(&profile, "create user non-admin");
        let all = lines.join("\n");
        assert!(
            all.contains("set VALUE to the profile's non_admin_password)"),
            "{all}"
        );
        assert!(all.contains("  Password: from profile 'default'"), "{all}");
        assert!(!all.contains("Second-Pass-123"), "{all}");
    }

    #[test]
    fn disabled_second_user_is_never_mentioned() {
        let profile = SetupProfile {
            non_admin: Some(false),
            ..profile_with_option()
        };
        let (_, lines) = lines_when_fails(&profile, "set option x");
        assert!(lines.iter().all(|l| !l.contains("non-admin")), "{lines:?}");
    }

    /// Code and state when step `failed` of the plan fails because of `source`.
    fn setup_failure(source: &SetupFailure, failed: usize) -> (ErrorCode, SiteState) {
        let end = SetupEnd::of_failure(&plan().1, failed, source);
        end.failure().expect("a failure")
    }

    #[test]
    fn a_failed_setup_is_unchanged_only_if_core_install_did_nothing() {
        let text = || "x".to_string();
        let command = SetupFailure::Command;
        let failed_with = ErrorCode::WordpressSetupFailed;
        let insecure_parent = WpCliError::InsecureParent {
            dir: PathBuf::from("/x"),
            fault: crate::utils::wp_cli::ParentFault::OwnerOrMode,
            message: text(),
        };
        let never_started = [
            WpCliError::NotFound(text()),
            WpCliError::Insecure(text()),
            insecure_parent,
            WpCliError::Io(text()),
        ];
        for error in never_started {
            let source = command(error);
            let unchanged = (failed_with, SiteState::Unchanged);
            assert_eq!(setup_failure(&source, 0), unchanged, "{source:?}");
            // `core install` ran before.
            let partial = (failed_with, SiteState::Partial);
            assert_eq!(setup_failure(&source, 1), partial, "{source:?}");
        }
        let timed_out = WpCliError::TimedOut {
            label: text(),
            after: std::time::Duration::from_secs(1),
            stderr: text(),
        };
        let unexpected = WpCliError::Unexpected {
            label: text(),
            output: text(),
        };
        let mismatch = SetupFailure::Mismatch {
            expected: text(),
            actual: text(),
        };
        for source in [
            command(WpCliError::Spawn(text())),
            command(failed(1, "Error: x")),
            command(timed_out),
            command(unexpected),
            SetupFailure::OutputTruncated,
            mismatch,
        ] {
            for index in [0, 1] {
                let partial = (failed_with, SiteState::Partial);
                assert_eq!(setup_failure(&source, index), partial, "{source:?}");
            }
        }
        assert_eq!(
            setup_failure(&SetupFailure::AlreadyInstalled, 0),
            (ErrorCode::WordpressAlreadyInstalled, SiteState::Unchanged)
        );
    }

    /// The second check, right before the setup: here `wp-config.php` is gone.
    #[test]
    fn a_target_refused_at_the_last_moment_is_unchanged() {
        let sites = TempDir::new().unwrap();
        let path = sites.path().to_string_lossy().into_owned();
        let config = NginxConfig::new(SITE.to_string(), path.clone(), path, false);
        let ctx = UpdateSetupContext {
            setup: prepared(),
            scheme: Scheme::Http,
            login: LoginOutput::Terminal,
        };
        let (refused, recovery) = run_update_setup(&config, &ctx);
        assert!(recovery.is_empty());
        assert_eq!(
            refused.failure(),
            Some((ErrorCode::NotWordpress, SiteState::Unchanged))
        );
        let lines = crate::utils::diag::take_error_lines();
        assert_eq!(lines, [format!("✗ {NOT_WORDPRESS}")]);
    }

    /// The generated password is in the printed lines only.
    #[test]
    fn a_failed_setup_records_its_cause_and_no_password() {
        let setup = prepared();
        let plan = plan_setup(&setup.resolved, &url());
        let error = step_error(&plan, 1, SetupFailure::Command(failed(1, "Error: x")));
        let lines = update_setup_failure_lines(&error, 1, &plan, &setup, &url(), SITE);
        let password = setup.resolved.admin_password().expose();
        assert!(lines.iter().any(|line| line.contains(password)));
        let cause = setup_failure_lines(&error, setup.php);
        report_setup_failure(&lines, cause.len());
        let recorded = crate::utils::diag::take_error_lines();
        assert_eq!(recorded, cause);
        assert_eq!(recorded, lines[..cause.len()]);
        assert!(!recorded.join("\n").contains(password));
    }

    /// Runs [`apply_setup`] for a setup with generated passwords; `fail_at`
    /// breaks that step. Returns the setup, its result and what was recorded.
    fn apply_failing_at(
        fail_at: usize,
        error: WpCliError,
        login: Result<(), ()>,
    ) -> (PreparedSetup, Result<(), (ErrorCode, SiteState)>, String) {
        let setup = prepared();
        let runner = FailAt {
            fail_at,
            error,
            calls: RefCell::new(0),
        };
        let terminal = LoginOutput::Terminal;
        let end = apply_setup(&runner, &setup, &url(), SITE, terminal, || login);
        let result = end.failure().map_or(Ok(()), Err);
        let recorded = crate::utils::diag::take_error_lines().join("\n");
        (setup, result, recorded)
    }

    /// Whatever fails after `core install`, the printed login never gets into
    /// the error.
    #[test]
    fn a_failed_step_records_its_cause_and_never_a_password() {
        let (_, plan) = plan();
        for (failed_step, step) in plan.iter().enumerate().skip(1) {
            let error = failed(1, "Error: boom");
            let (setup, result, recorded) = apply_failing_at(failed_step, error, Ok(()));
            let partial = (ErrorCode::WordpressSetupFailed, SiteState::Partial);
            assert_eq!(result, Err(partial), "{}", step.cli.label);
            assert!(recorded.contains(&step.cli.label), "{recorded}");
            assert!(recorded.contains("Error: boom"), "{recorded}");
            let admin = setup.resolved.admin_password().expose();
            for password in [admin, non_admin_password(&setup)] {
                assert!(!recorded.contains(password), "{}", step.cli.label);
            }
        }
    }

    /// The login shown after a failed `core install` is not in the error either.
    #[test]
    fn a_failed_core_install_records_only_its_cause() {
        for error in [failed(1, "Error: boom"), WpCliError::Io("boom".into())] {
            let (setup, _, recorded) = apply_failing_at(0, error, Ok(()));
            assert!(recorded.contains("boom"), "{recorded}");
            assert!(!recorded.contains("re-run"), "{recorded}");
            assert!(!recorded.contains("Password"), "{recorded}");
            let admin = setup.resolved.admin_password().expose();
            assert!(!recorded.contains(admin), "{recorded}");
        }
    }

    /// Runs a `--json` setup of a profile with the custom option `x` whose step
    /// `label` fails; returns it and the lines in the document.
    fn document_lines(label: &str, error: WpCliError) -> (EndedSetup, Vec<String>) {
        let setup = prepared_with(resolve(&profile_with_option(), SITE).expect("resolves"));
        let plan = plan_setup(&setup.resolved, &url());
        let runner = FailAt {
            fail_at: index_of(&plan, label),
            error,
            calls: RefCell::new(0),
        };
        let shown = || panic!("a failed setup shows no login");
        let document = LoginOutput::Document;
        let end = apply_setup(&runner, &setup, &url(), SITE, document, shown);
        let lines = crate::utils::diag::take_error_lines();
        let recovery = Vec::new();
        let ended = EndedSetup {
            setup,
            end,
            recovery,
        };
        (ended, lines)
    }

    /// Whichever step fails, and whatever the child printed: the lines never
    /// hold a password, and those in use are in `users`.
    #[test]
    fn a_json_setup_that_fails_shows_no_password() {
        let setup = resolve(&profile_with_option(), SITE).expect("resolves");
        for step in plan_setup(&setup, &url()) {
            let label = &step.cli.label;
            let (ended, lines) = document_lines(label, failed(1, "Error: boom"));
            let text = lines.join("\n");
            assert!(text.contains("Error: boom"), "{text}");
            assert!(text.contains("see the JSON result"), "{text}");
            assert!(!text.contains("Password:"), "{text}");
            let resolved = &ended.setup.resolved;
            let passwords = [
                resolved.admin_password().expose(),
                non_admin_password(&ended.setup),
            ];
            assert!(passwords.iter().all(|pw| !text.contains(pw)), "{label}");
            let users = ended.users();
            let reported: Vec<&str> = users.iter().map(|u| u.password.expose()).collect();
            assert_eq!(reported, passwords, "{label}");
        }
    }

    #[test]
    fn json_lines_say_what_became_of_wordpress() {
        let install = "install WordPress";
        let (_, never) = document_lines(install, WpCliError::Io("x".into()));
        assert_eq!(
            never[1..],
            [
                "  WordPress was not installed; fix the cause and re-run: sudo e2sp update example.com --setup"
            ]
        );
        // It may have run: "was not installed" would contradict `installed`.
        let (_, unknown) = document_lines(install, WpCliError::Spawn("x".into()));
        assert_eq!(unknown.len(), 10, "{unknown:?}");
        assert!(unknown[1].contains("may be installed"), "{unknown:?}");
        assert!(unknown[2].contains("sudo e2sp update example.com --setup ("));
        assert!(unknown[3].contains("If it is refused"), "{unknown:?}");
        assert!(unknown[5].ends_with(" role reset --all"), "{unknown:?}");
        let create = "    # create user test (reads the password on stdin: set VALUE to the password of this user in the JSON result)";
        assert_eq!(unknown[6], create);
        assert!(unknown[7].ends_with(" --role=administrator --prompt=user_pass"));
        assert!(unknown[9].ends_with(" user set-role test administrator"));
        let (_, option) = document_lines("set option x", failed(1, ""));
        assert_eq!(option.len(), 1 + 1 + 4, "{option:?}");
        assert!(option.iter().all(|line| !line.contains("non-admin")));
    }

    /// The commands for the second user use the password of the document, also
    /// one from the profile, which the caller may not know.
    #[test]
    fn json_lines_finish_the_second_user_with_its_reported_password() {
        let (_, lines) = document_lines("create user non-admin", failed(1, ""));
        let comment = "    # create user non-admin (reads the password on stdin: set VALUE to the password of this user in the JSON result)";
        assert!(lines.contains(&comment.to_string()), "{lines:#?}");
        let [.., when, password, role, command] = &lines[..] else {
            panic!("{lines:?}");
        };
        assert!(when.contains("already registered"), "{when}");
        assert!(password.contains("password from the JSON result"));
        assert_eq!(role, "    # set role of user non-admin");
        assert!(command.ends_with("user set-role non-admin contributor --user=test"));
        for password_generated in [true, false] {
            let kind = StepKind::CreateNonAdmin { password_generated };
            let (hint, _) = secret_stdin_hint(kind, LoginOutput::Document);
            assert!(hint.ends_with("in the JSON result"), "{hint}");
        }
        let option = |login| secret_stdin_hint(StepKind::Configure, login);
        let document = option(LoginOutput::Document);
        assert_eq!(document, option(LoginOutput::Terminal));
    }

    #[test]
    fn a_finished_json_setup_reports_its_users() {
        let none = failed(1, "never");
        let setup = prepared();
        let runner = FailAt {
            fail_at: usize::MAX,
            error: none,
            calls: RefCell::new(0),
        };
        let document = LoginOutput::Document;
        let show = || show_login(&setup, &url(), document);
        let end = apply_setup(&runner, &setup, &url(), SITE, document, show);
        assert_eq!(end, SetupEnd::Finished);
        assert_eq!(crate::utils::diag::take_error_lines(), [""; 0]);
    }

    #[test]
    fn a_core_install_that_never_started_changed_nothing() {
        let missing = WpCliError::NotFound("runuser".to_string());
        let (_, first, _) = apply_failing_at(0, missing.clone(), Ok(()));
        let code = ErrorCode::WordpressSetupFailed;
        assert_eq!(first, Err((code, SiteState::Unchanged)));
        let (_, later, _) = apply_failing_at(1, missing, Ok(()));
        assert_eq!(later, Err((code, SiteState::Partial)));
    }

    /// WordPress stays installed, but its password is gone.
    #[test]
    fn a_lost_login_fails_a_setup_that_worked() {
        let none = || failed(1, "never");
        let (_, shown, _) = apply_failing_at(usize::MAX, none(), Ok(()));
        assert_eq!(shown, Ok(()));
        let (_, lost, _) = apply_failing_at(usize::MAX, none(), Err(()));
        let partial = (ErrorCode::WordpressSetupFailed, SiteState::Partial);
        assert_eq!(lost, Err(partial));
    }

    #[test]
    fn test_update_ssl_outcome_follows_the_ssl_step() {
        use StepOutcome::*;
        let php = || UpdateStep::Php(ver("8.3"));
        let outcome = |steps: &[UpdateStep], outcomes: &[StepOutcome]| {
            update_ssl_outcome(&Records::of(steps, outcomes))
        };
        assert_eq!(outcome(&[], &[]), SslOutcome::NotRequested);
        assert_eq!(
            outcome(&[php(), wp_step()], &[Changed, FAILED]),
            SslOutcome::NotRequested
        );
        let both = [php(), UpdateStep::Ssl];
        for (ssl, expected) in [
            (Changed, SslOutcome::Succeeded),
            (Undone, SslOutcome::Succeeded),
            (FAILED, SslOutcome::Failed),
            (LEFT_MODIFIED, SslOutcome::Failed),
            (Skipped, SslOutcome::Failed),
            // HTTPS was there before.
            (Unchanged, SslOutcome::NotRequested),
        ] {
            assert_eq!(outcome(&both, &[FAILED, ssl]), expected, "{ssl:?}");
        }
    }

    #[test]
    fn test_after_steps_collects_update_state() {
        let after = AfterSteps::collect(
            &Records::of(&[UpdateStep::Ssl], &[RAN_CHANGED]),
            NginxApply::Reloaded,
            HttpsBlock::Missing,
            false,
        );
        assert_eq!(
            after,
            AfterSteps {
                any_step_failed: false,
                nginx_applied: true,
                https_before: HttpsBlock::Missing,
                ssl: SslOutcome::Succeeded,
                rerun: Rerun::default(),
            }
        );
        let after = AfterSteps::collect(
            &Records::of(&[wp_step()], &[FAILED]),
            NginxApply::ReloadFailed,
            HttpsBlock::Unrecognised,
            false,
        );
        assert_eq!(
            after,
            AfterSteps {
                any_step_failed: true,
                nginx_applied: false,
                https_before: HttpsBlock::Unrecognised,
                ssl: SslOutcome::NotRequested,
                rerun: Rerun {
                    prerequisites: vec![RerunPrerequisite::ReloadNginx],
                    flags: vec!["--wp".to_string()],
                    already_present: vec![],
                },
            }
        );
        let none = AfterSteps::collect(
            &Records::default(),
            NginxApply::NotNeeded,
            HttpsBlock::Missing,
            false,
        );
        assert!(!none.any_step_failed && none.nginx_applied);
        // A failed reload is no failed step: the text names the real reason.
        let mut reload = Records::of(&[UpdateStep::Ssl], &[RAN_CHANGED]);
        reload.push(UpdatePart::NginxReload, FAILED, vec![]);
        let after = AfterSteps::collect(
            &reload,
            NginxApply::ReloadFailed,
            HttpsBlock::Missing,
            false,
        );
        assert!(!after.any_step_failed && !after.nginx_applied);
    }

    #[test]
    fn test_scheme_is_https_only_for_an_active_block_or_new_ssl() {
        let active = || HttpsBlock::Active(vec!["0.0.0.0:443".parse().expect("address")]);
        let ssl = [UpdateStep::Ssl];
        for (steps, outcomes, block, want) in [
            (&ssl[..0], &[][..], active(), Scheme::Https),
            (&[], &[], HttpsBlock::Unrecognised, Scheme::Http),
            (&[], &[], HttpsBlock::Missing, Scheme::Http),
            (&ssl, &[RAN_CHANGED], HttpsBlock::Missing, Scheme::Https),
            (&ssl, &[FAILED], HttpsBlock::Missing, Scheme::Http),
        ] {
            let after = AfterSteps::collect(
                &Records::of(steps, outcomes),
                NginxApply::Reloaded,
                block,
                false,
            );
            assert_eq!(after.scheme(), want, "{after:?}");
        }
    }

    #[test]
    fn test_http_fallback_warning_names_the_certificate_and_the_way_to_https() {
        // Built without `--ssl`, like `update --setup` alone.
        let config = NginxConfig::new(
            "x.com".to_string(),
            SITES_PATH.to_string(),
            NGINX_CONF_D_PATH.to_string(),
            false,
        );
        let text = http_fallback_warning(&config);
        for part in [
            "WordPress will use http://x.com:",
            "/etc/nginx/ssl/x.com/fullchain.pem",
            "sudo e2sp update x.com --ssl",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }

    /// Outcomes used by the `rerun_plan` tests.
    const RAN_CHANGED: StepOutcome = StepOutcome::Changed;

    /// `--php 8.5 --wp --ssl`, in step order.
    fn all_steps() -> [UpdateStep; 3] {
        [UpdateStep::Php(ver("8.5")), wp_step(), UpdateStep::Ssl]
    }

    /// The re-run plan of `steps` that ended with `outcomes`; like the real
    /// records, with the changes of the config undone after a restore.
    fn plan_after(
        steps: &[UpdateStep],
        outcomes: &[StepOutcome],
        apply: NginxApply,
        ssl_dir_referenced: bool,
    ) -> Rerun {
        let mut records = Records::of(steps, outcomes);
        if apply == NginxApply::Restored {
            records.undo_config_changes();
        }
        rerun_plan(&records, apply, ssl_dir_referenced)
    }

    /// The re-run plan's flags.
    fn rerun_flags(outcomes: &[StepOutcome], apply: NginxApply) -> Vec<String> {
        plan_after(&all_steps(), outcomes, apply, false).flags
    }

    #[test]
    fn test_rerun_plan_is_empty_when_everything_succeeded() {
        let ok = [RAN_CHANGED, RAN_CHANGED, RAN_CHANGED];
        assert_eq!(
            plan_after(&all_steps(), &ok, NginxApply::Reloaded, false),
            Rerun::default()
        );
        assert_eq!(
            plan_after(&[wp_step()], &[RAN_CHANGED], NginxApply::NotNeeded, false),
            Rerun::default()
        );
    }

    #[test]
    fn test_rerun_plan_repeats_failed_and_skipped_steps() {
        // A failed (or skipped) --ssl is repeated, so the URL becomes https.
        let outcomes = [RAN_CHANGED, RAN_CHANGED, FAILED];
        assert_eq!(rerun_flags(&outcomes, NginxApply::Reloaded), ["--ssl"]);
        let outcomes = [RAN_CHANGED, FAILED, RAN_CHANGED];
        assert_eq!(rerun_flags(&outcomes, NginxApply::Reloaded), ["--wp"]);
        let outcomes = [FAILED, RAN_CHANGED, StepOutcome::Skipped];
        assert_eq!(
            rerun_flags(&outcomes, NginxApply::NotNeeded),
            ["--php 8.5", "--ssl"]
        );
    }

    #[test]
    fn test_rerun_plan_repeats_only_ssl_after_a_failed_reload() {
        // The config is valid and on disk: reloading makes --php/--ssl live. But
        // `--ssl` had no chance to settle the renewals; it accepts its own block.
        let plan = plan_after(
            &all_steps(),
            &[RAN_CHANGED, RAN_CHANGED, RAN_CHANGED],
            NginxApply::ReloadFailed,
            false,
        );
        assert_eq!(
            plan,
            Rerun {
                prerequisites: vec![RerunPrerequisite::ReloadNginx],
                flags: vec!["--ssl".to_string()],
                already_present: vec![],
            }
        );
    }

    #[test]
    fn a_config_that_nginx_did_not_load_only_needs_the_reload() {
        for apply in [NginxApply::ReloadFailed, NginxApply::CheckFailed] {
            let plan = plan_after(&[], &[], apply, false);
            assert_eq!(plan.prerequisites, [RerunPrerequisite::ReloadNginx]);
            assert_eq!(plan.flags, [""; 0]);
        }
    }

    /// The changed config could not be taken back: it is still on the disk, but
    /// has to go.
    #[test]
    fn test_rerun_plan_repeats_everything_after_a_failed_restore() {
        let changed = [RAN_CHANGED; 3];
        let plan = plan_after(&all_steps(), &changed, NginxApply::RestoreFailed, true);
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(
            plan.prerequisites,
            [
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced
            ]
        );
    }

    #[test]
    fn test_rerun_plan_repeats_restored_steps_and_removes_kept_certificates() {
        // Restore after a failed final validation: --php and --ssl are
        // undone, --wp files remain; the certificates were kept, so they
        // must go before `--ssl` can run again.
        let plan = plan_after(
            &all_steps(),
            &[RAN_CHANGED, RAN_CHANGED, RAN_CHANGED],
            NginxApply::Restored,
            false,
        );
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(plan.prerequisites, [RerunPrerequisite::RemoveSslDirectory]);
        // An unchanged (no-op) --php needs no repeat.
        let plan = plan_after(
            &all_steps(),
            &[StepOutcome::Unchanged, RAN_CHANGED, RAN_CHANGED],
            NginxApply::Restored,
            false,
        );
        assert_eq!(plan.flags, ["--ssl"]);
    }

    #[test]
    fn test_rerun_plan_after_a_step_left_the_config_modified() {
        // --ssl left the config modified (certs kept); the pre-update
        // restore also undid the successful --php.
        let outcomes = [RAN_CHANGED, RAN_CHANGED, LEFT_MODIFIED];
        let plan = plan_after(&all_steps(), &outcomes, NginxApply::Restored, false);
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(plan.prerequisites, [RerunPrerequisite::RemoveSslDirectory]);
        // A failed --php restore keeps no certificates.
        let outcomes = [LEFT_MODIFIED, RAN_CHANGED, StepOutcome::Skipped];
        let plan = plan_after(&all_steps(), &outcomes, NginxApply::Restored, false);
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert!(plan.prerequisites.is_empty());
        // The retry failed too: repair first, then remove the certificates.
        let outcomes = [RAN_CHANGED, RAN_CHANGED, LEFT_MODIFIED];
        let plan = plan_after(&all_steps(), &outcomes, NginxApply::RestoreFailed, false);
        assert_eq!(
            plan.prerequisites,
            [
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectory
            ]
        );
    }

    #[test]
    fn test_rerun_plan_never_suggests_removing_referenced_certificates() {
        // A failed restore may leave the HTTPS block pointing at the certs.
        let outcomes = [RAN_CHANGED, RAN_CHANGED, LEFT_MODIFIED];
        let plan = plan_after(&all_steps(), &outcomes, NginxApply::RestoreFailed, true);
        assert_eq!(
            plan.prerequisites,
            [
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced
            ]
        );
        let ok = [RAN_CHANGED, RAN_CHANGED, RAN_CHANGED];
        let plan = plan_after(&all_steps(), &ok, NginxApply::Restored, true);
        assert_eq!(
            plan.prerequisites,
            [RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced]
        );
        let text = prerequisite_text(
            RerunPrerequisite::RemoveSslDirectoryOnceUnreferenced,
            "x.com",
        );
        assert!(
            text.contains("still references /etc/nginx/ssl/x.com"),
            "{text}"
        );
        assert!(!text.contains("rm -r"), "{text}");
        // Without a restore nothing was kept, referenced or not.
        assert!(
            plan_after(&all_steps(), &ok, NginxApply::Reloaded, true)
                .prerequisites
                .is_empty()
        );
    }

    #[test]
    fn test_rerun_plan_omits_features_that_already_exist() {
        let plan = plan_after(
            &[wp_step(), UpdateStep::Ssl],
            &[PRESENT, PRESENT],
            NginxApply::NotNeeded,
            false,
        );
        assert!(plan.flags.is_empty() && plan.prerequisites.is_empty());
        assert_eq!(plan.already_present, [wp_step(), UpdateStep::Ssl]);
        // Mixed with a failure that can be retried.
        let plan = plan_after(
            &all_steps(),
            &[FAILED, PRESENT, FAILED],
            NginxApply::NotNeeded,
            false,
        );
        assert_eq!(plan.flags, ["--php 8.5", "--ssl"]);
        assert_eq!(plan.already_present, [wp_step()]);
    }

    #[test]
    fn test_skipped_setup_lines_single_line_without_prerequisites() {
        let rerun = Rerun {
            flags: vec!["--ssl".to_string()],
            ..Rerun::default()
        };
        assert_eq!(
            skipped_setup_lines("x.com", &rerun, "qa"),
            ["  Fix the cause, then run: sudo e2sp update x.com --ssl --setup --profile qa"]
        );
        assert_eq!(
            skipped_setup_lines("x.com", &rerun, "default"),
            ["  Fix the cause, then run: sudo e2sp update x.com --ssl --setup"]
        );
        assert_eq!(
            skipped_setup_lines("x.com", &Rerun::default(), "rocket"),
            ["  Fix the cause, then run: sudo e2sp update x.com --setup --profile rocket"]
        );
    }

    #[test]
    fn test_skipped_setup_lines_number_prerequisites_before_the_command() {
        let reload = Rerun {
            prerequisites: vec![RerunPrerequisite::ReloadNginx],
            ..Rerun::default()
        };
        assert_eq!(
            skipped_setup_lines("x.com", &reload, "default"),
            [
                "  Fix the cause, then:",
                "    1. Reload Nginx: sudo nginx -t && sudo systemctl reload nginx",
                "    2. Run: sudo e2sp update x.com --setup",
            ]
        );
        let restored = Rerun {
            prerequisites: vec![
                RerunPrerequisite::RepairNginxConfig,
                RerunPrerequisite::RemoveSslDirectory,
            ],
            flags: vec!["--ssl".to_string()],
            already_present: vec![],
        };
        assert_eq!(
            skipped_setup_lines("x.com", &restored, "default"),
            [
                "  Fix the cause, then:",
                "    1. Restore /etc/nginx/conf.d/x.com.conf to its pre-update contents until `sudo nginx -t` passes",
                "    2. Remove the certificates the restore kept (the re-run installs them again): sudo rm -r /etc/nginx/ssl/x.com",
                "    3. Run: sudo e2sp update x.com --ssl --setup",
            ]
        );
    }

    #[test]
    fn test_skipped_setup_lines_explain_omitted_flags() {
        let rerun = Rerun {
            already_present: vec![wp_step(), UpdateStep::Ssl],
            ..Rerun::default()
        };
        assert_eq!(
            skipped_setup_lines("x.com", &rerun, "default"),
            [
                "  --wp is not repeated: the site already has a wp-config.php.",
                "  --ssl is not repeated: the site already has an HTTPS block.",
                "  Fix the cause, then run: sudo e2sp update x.com --setup",
            ]
        );
    }

    #[test]
    fn test_setup_after_update_skips_when_ssl_ok_but_nginx_apply_failed() {
        let after = AfterSteps::collect(
            &Records::of(&[UpdateStep::Ssl], &[StepOutcome::Undone]),
            NginxApply::Restored,
            HttpsBlock::Missing,
            false,
        );
        assert_eq!(after.ssl, SslOutcome::Succeeded);
        assert_eq!(after.rerun.flags, ["--ssl"]);
        let config = NginxConfig::new(
            "x.com".to_string(),
            SITES_PATH.to_string(),
            NGINX_CONF_D_PATH.to_string(),
            true,
        )
        .with_php_version(ver("8.5"));
        // The skip path returns before any WP-CLI call (none could run here).
        assert_eq!(
            setup_after_update(
                &config,
                PreparedSetup::for_tests(),
                after,
                LoginOutput::Terminal
            )
            .outcome(),
            StepOutcome::Skipped
        );
        let lines = crate::utils::diag::take_error_lines();
        assert!(lines[0].starts_with("✗ setup skipped: "), "{lines:?}");
    }

    // --- closed sites -----------------------------------------------------------

    /// A closed site: the call `fail_at` fails, and so does opening it with `stuck`.
    struct ClosedSite {
        /// Runs the steps.
        steps: FailAt,
        /// The site cannot be opened.
        stuck: bool,
        /// Whether it is closed, and how many steps had run when it was opened.
        closed: RefCell<(bool, usize)>,
    }

    impl ClosedSite {
        /// See the fields.
        fn new(fail_at: usize, stuck: bool) -> Self {
            Self {
                steps: FailAt {
                    fail_at,
                    error: failed(1, "Error: boom"),
                    calls: RefCell::new(0),
                },
                stuck,
                closed: RefCell::new((true, 0)),
            }
        }
    }

    impl RunStep for ClosedSite {
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            self.steps.run(step)
        }

        fn open_site(&self) -> Result<(), String> {
            if self.stuck {
                return Err("edited".to_string());
            }
            *self.closed.borrow_mut() = (false, *self.steps.calls.borrow());
            Ok(())
        }

        fn is_closed(&self) -> bool {
            self.closed.borrow().0
        }
    }

    /// Whatever keeps the site closed, a repeat is the way out, and no password is
    /// shown that it would replace. The same with `--json`.
    #[test]
    fn a_first_step_that_fails_on_a_closed_site_asks_for_a_repeat() {
        let setup = prepared();
        for login in [LoginOutput::Terminal, LoginOutput::Document] {
            for (site, cause) in [
                (ClosedSite::new(0, false), "failed (exit 1): Error: boom"),
                (
                    ClosedSite::new(usize::MAX, true),
                    "opened to visitors: edited",
                ),
            ] {
                let show = || panic!("a failed setup shows no login");
                let end = apply_setup(&site, &setup, &url(), SITE, login, show);
                assert_eq!(end, SetupEnd::StillClosed);
                assert_eq!(*site.steps.calls.borrow(), 1);
                let lines = crate::utils::diag::take_error_lines();
                assert!(lines[0].contains(cause), "{lines:?}");
                let last = lines.last().unwrap();
                assert!(last.contains("re-run: sudo e2sp update example.com --setup (it"));
                let password = setup.resolved.admin_password().expose();
                assert!(!lines.join("\n").contains(password));
                note_if_closed(&site);
                assert_eq!(crate::utils::diag::take_error_lines(), [CLOSED_NOTE]);
            }
        }
    }

    /// Open right after the first step: a later failure is one of an open site.
    #[test]
    fn a_later_failure_leaves_the_site_open() {
        let (setup, site) = (prepared(), ClosedSite::new(2, false));
        let show = || panic!("a failed setup shows no login");
        let end = apply_setup(&site, &setup, &url(), SITE, LoginOutput::Document, show);
        assert!(matches!(end, SetupEnd::Unfinished(_)), "{end:?}");
        assert_eq!(*site.closed.borrow(), (false, 1));
        crate::utils::diag::take_error_lines();
        note_if_closed(&site);
        assert_eq!(crate::utils::diag::take_error_lines(), [""; 0]);
    }
}
