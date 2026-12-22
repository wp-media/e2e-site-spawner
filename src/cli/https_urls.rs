//! `update --ssl` on an installed WordPress: switches `siteurl`/`home` to
//! `https://` once Nginx serves HTTPS.
//!
//! [`UrlSwitch::prepare`](crate::cli::https_urls::UrlSwitch::prepare) runs
//! before the update steps and
//! [`UrlSwitch::finish`](crate::cli::https_urls::UrlSwitch::finish) after the
//! final Nginx apply, never earlier: WordPress must not advertise URLs the
//! live Nginx does not serve. Nothing here ever reverts working SSL.
//!
//! Exit-code rule: `1` only when a switch was attempted and did not take
//! (like every late failure of `update`). Everything e2sp could not look into
//! (no WP-CLI, broken site) or leaves on purpose (constant, other host,
//! multisite) is a `⚠` with what to do, exit `0`: `--ssl` itself never
//! requires WP-CLI.
//!
//! A re-run finishes an incomplete switch: when the site already serves HTTPS
//! and a URL is still switchable, the `--ssl` step (which would refuse) is
//! replaced by a reload plus the switch ([`UrlSwitch::resumes`](crate::cli::https_urls::UrlSwitch::resumes)).

use std::path::Path;

use colored::Colorize;

use crate::cli::setup::php_fallback_warning;
use crate::cli::setup::update::{
    has_wp_config, manual_step_lines, run_plan_tracking, update_ssl_outcome,
};
use crate::cli::update_steps::{NginxApply, UpdateStep, UpdateStepOutcome};
use crate::constants::WP_CLI_PATH;
use crate::nginx::config::NginxConfig;
use crate::utils::php::PhpVersion;
use crate::utils::wp_cli::{RunStep, WpCli, WpCliError, check_phar, ensure_wp_cli_state_dir};
use crate::utils::wp_setup::{SetupStep, SslOutcome, WpSetupError, is_installed};
use crate::utils::wp_urls::{
    KeepReason, KeptUrl, ReportedUrl, UrlChange, UrlPlan, display_url, plan_urls, read_site_urls,
    switch_steps, unswitched,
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

/// The URL switch of one `update`, decided before its steps run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UrlSwitch {
    /// No `--ssl`, or `--setup` writes the URLs itself (it refuses an
    /// installed site).
    NotRequested,
    /// HTTPS is new: look at the site once the `--ssl` step is live.
    AfterSsl,
    /// HTTPS exists already and these changes are pending.
    Resume(UrlPlan),
    /// HTTPS exists already and nothing can be switched: the `--ssl` step
    /// refuses as always, then this state is reported.
    ReportOnly(WpUrlState),
}

/// How the update ended, as far as the URL switch cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UpdateRun {
    /// Outcome of the `--ssl` step.
    ssl: SslOutcome,
    /// `--wp` added WordPress in this run, so it cannot be installed yet.
    wordpress_added: bool,
    /// Where the final apply left Nginx.
    apply: NginxApply,
}

impl UpdateRun {
    /// Collects the facts from the update's results (pure).
    ///
    /// # Arguments
    ///
    /// * `steps` - The steps that ran.
    /// * `outcomes` - Their outcomes, in the same order.
    /// * `apply` - Result of `cli::commands::finish_update`.
    pub(super) fn collect(
        steps: &[UpdateStep],
        outcomes: &[UpdateStepOutcome],
        apply: NginxApply,
    ) -> Self {
        Self {
            ssl: update_ssl_outcome(steps, outcomes),
            wordpress_added: steps
                .iter()
                .zip(outcomes)
                .any(|(step, outcome)| matches!(step, UpdateStep::WordPress(_)) && outcome.is_ok()),
            apply,
        }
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
}

impl UrlSwitch {
    /// Decides the URL switch before any update step runs.
    ///
    /// Only a site that already serves HTTPS is inspected here (WP-CLI reads,
    /// no change); otherwise the `--ssl` step must succeed first.
    ///
    /// # Arguments
    ///
    /// * `ssl` - `--ssl` was passed.
    /// * `setup` - `--setup` was passed.
    /// * `has_https` - The site's config already has e2sp's HTTPS block.
    /// * `nginx_config` - The site (name, root, resolved PHP version).
    pub(super) fn prepare(
        ssl: bool,
        setup: bool,
        has_https: bool,
        nginx_config: &NginxConfig,
    ) -> Self {
        if !ssl || setup {
            return Self::NotRequested;
        }
        if !has_https {
            return Self::AfterSsl;
        }
        let switch = Self::for_https_site(inspect_site(nginx_config));
        if switch.resumes() {
            println!(
                "✓ SSL is already enabled for site '{}'; finishing the switch of WordPress to https",
                nginx_config.site_name
            );
        }
        switch
    }

    /// [`UrlSwitch::Resume`] if `state` has pending changes, else
    /// [`UrlSwitch::ReportOnly`] (pure).
    fn for_https_site(state: WpUrlState) -> Self {
        match state {
            WpUrlState::Installed(plan) if !plan.changes.is_empty() => Self::Resume(plan),
            other => Self::ReportOnly(other),
        }
    }

    /// Whether this run finishes an earlier switch, which replaces the
    /// `--ssl` step and needs an Nginx reload first (an earlier reload may
    /// have failed, leaving the HTTPS block on disk only).
    pub(super) fn resumes(&self) -> bool {
        matches!(self, Self::Resume(_))
    }

    /// Picks what to do once the update steps ran (pure).
    fn action(self, run: UpdateRun) -> UrlAction {
        match self {
            Self::NotRequested => UrlAction::Nothing,
            Self::ReportOnly(state) => UrlAction::Report(state),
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
    /// `1` if an attempted switch failed or did not take (reported), else `0`.
    pub(super) fn finish(self, nginx_config: &NginxConfig, run: UpdateRun) -> i32 {
        let state = match self.action(run) {
            UrlAction::Nothing => return 0,
            UrlAction::Postpone => {
                if has_wp_config(Path::new(&nginx_config.root)) {
                    eprint_lines(&postponed_lines(&nginx_config.site_name));
                }
                return 0;
            }
            UrlAction::Report(state) => state,
            UrlAction::Switch(plan) => WpUrlState::Installed(plan),
            UrlAction::InspectAndSwitch => inspect_site(nginx_config),
        };
        match state {
            WpUrlState::Installed(plan) => {
                i32::from(switch_urls(&runner_for(nginx_config), &plan, nginx_config).is_err())
            }
            other => {
                report_state(&other, nginx_config);
                0
            }
        }
    }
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
        eprintln!("{} {warning}", "⚠".yellow());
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

/// [`WpUrlState::Unknown`] with a terminal-safe cause (pure).
fn unknown(error: &WpCliError) -> WpUrlState {
    WpUrlState::Unknown(terminal_safe(&error.to_string()))
}

/// Carries out `plan`: reports the URLs left alone, writes the others and
/// checks WordPress really reports them.
///
/// # Arguments
///
/// * `cli` - The site's runner.
/// * `plan` - From [`plan_urls`].
/// * `nginx_config` - The site.
///
/// # Errors
///
/// `Err(())` (already reported) if a write or the check failed.
fn switch_urls(cli: &WpCli, plan: &UrlPlan, nginx_config: &NginxConfig) -> Result<(), ()> {
    let site_name = &nginx_config.site_name;
    plan.kept.iter().for_each(|kept| warn(&kept_line(kept)));
    if plan.changes.is_empty() {
        if plan.kept.is_empty() {
            println!("✓ WordPress already uses https:// URLs");
        }
        return Ok(());
    }
    println!("Switching WordPress to https with WP-CLI...");
    let steps = switch_steps(&plan.changes);
    if let Err((failed, error)) = run_plan_tracking(cli, &steps) {
        eprint_lines(&switch_failure_lines(
            cli,
            &error,
            &steps[failed..],
            site_name,
        ));
        return Err(());
    }
    verify_switch(cli, &plan.changes).map_err(|lines| eprint_lines(&lines))?;
    plan.changes
        .iter()
        .for_each(|change| println!("{}", switched_line(change)));
    Ok(())
}

/// Reads the URLs back after the writes: WP-CLI's `Success` does not prove
/// WordPress uses the new value.
///
/// # Arguments
///
/// * `runner` - The site's runner.
/// * `changes` - What was written.
///
/// # Errors
///
/// The lines to print when a value did not take or cannot be read.
fn verify_switch(runner: &impl RunStep, changes: &[UrlChange]) -> Result<(), Vec<String>> {
    let after = read_site_urls(runner).map_err(|e| {
        vec![
            format!(
                "✗ The WordPress URLs were written but could not be checked: {}",
                terminal_safe(&e.to_string())
            ),
            SSL_KEPT.to_string(),
        ]
    })?;
    let wrong = unswitched(changes, &after);
    if wrong.is_empty() {
        return Ok(());
    }
    Err(wrong
        .into_iter()
        .map(overridden_line)
        .chain([SSL_KEPT.to_string()])
        .collect())
}

/// Reassurance closing every failed switch.
const SSL_KEPT: &str = "  SSL stays enabled.";

/// The command that finishes an incomplete switch (see
/// [`UrlSwitch::resumes`]).
fn rerun_command(site_name: &str) -> String {
    format!("sudo e2sp update {site_name} --ssl")
}

/// Lines reporting a failed write (pure).
///
/// # Arguments
///
/// * `cli` - The site's runner (exact manual commands).
/// * `error` - The failed step.
/// * `remaining` - The failed step and those after it.
/// * `site_name` - The site.
fn switch_failure_lines(
    cli: &WpCli,
    error: &WpSetupError,
    remaining: &[SetupStep],
    site_name: &str,
) -> Vec<String> {
    let mut lines = vec![
        format!(
            "✗ WordPress was not fully switched to https: {}",
            terminal_safe(&error.source.to_string())
        ),
        SSL_KEPT.to_string(),
        format!(
            "  Fix the cause, then run: {}  (or by hand:)",
            rerun_command(site_name)
        ),
    ];
    lines.extend(remaining.iter().flat_map(|s| manual_step_lines(cli, s)));
    lines
}

/// Line for a written option WordPress still reports with another value
/// (pure).
fn overridden_line(now: &ReportedUrl) -> String {
    format!(
        "✗ WordPress still uses {} = {} although the option was updated: a plugin or custom code overrides it",
        now.option.name(),
        display_url(&now.value)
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

/// Warning text for a URL left alone (pure), with the fix when only the user
/// can apply it.
fn kept_line(kept: &KeptUrl) -> String {
    let (name, value) = (kept.option.name(), display_url(&kept.value));
    let line = format!("WordPress {name} left unchanged ({value}): {}", kept.reason);
    match &kept.reason {
        KeepReason::Constant { target } => format!(
            "{line}. To use https, set it in wp-config.php: define( '{}', '{}' );",
            kept.option.constant(),
            target.replace('\'', "\\'")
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
/// * `cause` - Terminal-safe cause.
/// * `site_name` - The site.
/// * `php` - Its PHP version, for the package names.
fn unknown_lines(cause: &str, site_name: &str, php: PhpVersion) -> Vec<String> {
    vec![
        format!("WordPress URLs not checked: {cause}"),
        "  If WordPress is installed, siteurl and home may still use http://.".to_string(),
        format!(
            "  Fix the cause (WP-CLI at {WP_CLI_PATH}, php{php}-cli, php{php}-mysql or the site itself), then run: {}",
            rerun_command(site_name)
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
        WpUrlState::NotInstalled => println!(
            "  WordPress is not installed yet; finish it at https://{site_name} so it uses https"
        ),
        WpUrlState::Multisite => warn(
            "WordPress multisite: its URLs were left unchanged; switch the network's sites to https by hand",
        ),
        WpUrlState::Unknown(cause) => {
            warn(&unknown_lines(cause, site_name, nginx_config.php_version).join("\n"));
        }
    }
}

/// Makes untrusted (possibly multi-line) text safe to print (pure): control
/// characters are escaped and continuation lines indented, so a site can
/// neither drive the terminal nor fake an e2sp status line.
fn terminal_safe(text: &str) -> String {
    text.trim()
        .lines()
        .map(|line| {
            line.chars()
                .map(|c| match c {
                    '\t' => " ".to_string(),
                    c if c.is_control() => c.escape_default().to_string(),
                    c => c.to_string(),
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n    ")
}

/// Prints `message` to stderr after a yellow `⚠`.
fn warn(message: &str) {
    eprintln!("{} {message}", "⚠".yellow());
}

/// Prints `lines` to stderr.
fn eprint_lines(lines: &[String]) {
    lines.iter().for_each(|line| eprintln!("{line}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::update_steps::{NginxChange, StepFailure, ver, wp_step};
    use crate::utils::wp_cli::{PhpCliChoice, WpCliStep};
    use crate::utils::wp_setup::SetupFailure;
    use crate::utils::wp_urls::UrlOption;
    use std::path::PathBuf;
    use tempfile::TempDir;

    const SITE: &str = "example.com";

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
            "\nE2SP-URLS:{}:0:{}:0:{}\n",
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
    fn inspect_site_without_wp_config_never_needs_wp_cli() {
        let root = TempDir::new().expect("tempdir");
        let config = NginxConfig::new(
            SITE.to_string(),
            root.path().to_string_lossy().into_owned(),
            "/nonexistent".to_string(),
            false,
        );
        assert_eq!(inspect_site(&config), WpUrlState::NotWordPress);
        assert_eq!(
            UrlSwitch::prepare(true, false, true, &config),
            UrlSwitch::ReportOnly(WpUrlState::NotWordPress)
        );
        // Nothing to inspect yet, or not this module's job.
        assert_eq!(
            UrlSwitch::prepare(true, false, false, &config),
            UrlSwitch::AfterSsl
        );
        for (ssl, setup) in [(false, false), (false, true), (true, true)] {
            assert_eq!(
                UrlSwitch::prepare(ssl, setup, true, &config),
                UrlSwitch::NotRequested
            );
        }
    }

    // --- decisions ----------------------------------------------------------------

    #[test]
    fn only_pending_changes_resume() {
        assert!(UrlSwitch::for_https_site(WpUrlState::Installed(pending())).resumes());
        for state in [
            WpUrlState::Installed(UrlPlan::default()),
            WpUrlState::NotInstalled,
            WpUrlState::NotWordPress,
            WpUrlState::Multisite,
            WpUrlState::Unknown("x".to_string()),
        ] {
            let switch = UrlSwitch::for_https_site(state.clone());
            assert!(!switch.resumes());
            assert_eq!(switch, UrlSwitch::ReportOnly(state));
        }
        assert!(!UrlSwitch::AfterSsl.resumes() && !UrlSwitch::NotRequested.resumes());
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
            UrlSwitch::ReportOnly(WpUrlState::Multisite).action(run(NginxApply::NotNeeded)),
            UrlAction::Report(WpUrlState::Multisite)
        );
    }

    #[test]
    fn update_run_collects_ssl_and_added_wordpress() {
        let steps = [UpdateStep::Php(ver("8.3")), wp_step(), UpdateStep::Ssl];
        let ok = Ok(NginxChange::Changed);
        let wp_ok = Ok(NginxChange::Unchanged);
        let collect = |outcomes: &[UpdateStepOutcome]| {
            UpdateRun::collect(&steps, outcomes, NginxApply::Reloaded)
        };
        assert_eq!(
            collect(&[ok, wp_ok, ok]),
            UpdateRun {
                wordpress_added: true,
                ..run(NginxApply::Reloaded)
            }
        );
        // An existing WordPress refused `--wp`: it may well be installed.
        assert_eq!(
            collect(&[ok, Err(StepFailure::AlreadyPresent), ok]),
            run(NginxApply::Reloaded)
        );
        assert_eq!(
            collect(&[ok, wp_ok, Err(StepFailure::ConfigIntact)]).ssl,
            SslOutcome::Failed
        );
    }

    // --- verification ---------------------------------------------------------------

    #[test]
    fn verify_switch_trusts_only_what_wordpress_reports() {
        let (http, https) = ("http://example.com", "https://example.com");
        let changes = pending().changes;
        let verify = |report| verify_switch(&installed(report), &changes);
        assert_eq!(verify(report(false, https, https)), Ok(()));

        let lines = verify(report(false, https, http)).expect_err("home overridden");
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].contains("home = http://example.com"),
            "{}",
            lines[0]
        );
        assert_eq!(lines[1], SSL_KEPT);

        let lines = verify(Err(failed(1, "Error: gone"))).expect_err("unreadable");
        assert!(lines[0].contains("could not be checked"), "{}", lines[0]);
        assert!(lines[0].contains("gone"), "{}", lines[0]);
    }

    // --- messages ---------------------------------------------------------------------

    #[test]
    fn failure_lines_print_rerun_and_exact_remaining_commands() {
        let cli = WpCli::new(
            Path::new("/var/www/html/example.com"),
            PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.3")),
        );
        let steps = switch_steps(&pending().changes);
        let error = WpSetupError {
            step: steps[1].cli.label.clone(),
            source: SetupFailure::Command(failed(1, "Error: \u{1b}[2Jboom\n✓ fake")),
        };
        let text = switch_failure_lines(&cli, &error, &steps[1..], SITE).join("\n");
        assert!(text.starts_with("✗ WordPress was not fully switched to https: x failed (exit 1)"));
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("\n    ✓ fake"), "{text}");
        assert!(text.contains(SSL_KEPT), "{text}");
        assert!(
            text.contains("sudo e2sp update example.com --ssl"),
            "{text}"
        );
        assert!(
            text.contains("printf '%s' https://example.com | sudo /usr/sbin/runuser"),
            "{text}"
        );
        assert!(text.ends_with("option update home"), "{text}");
        assert!(!text.contains("option update siteurl"), "{text}");
    }

    #[test]
    fn kept_line_names_the_constant_to_edit() {
        let mut kept = KeptUrl {
            option: UrlOption::Home,
            value: "http://example.com/it's".to_string(),
            reason: KeepReason::Constant {
                target: "https://example.com/it's".to_string(),
            },
        };
        assert!(kept_line(&kept).ends_with("define( 'WP_HOME', 'https://example.com/it\\'s' );"));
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
        let text = unknown_lines("no phar", SITE, ver("8.3")).join("\n");
        assert!(text.contains("not checked: no phar"), "{text}");
        assert!(text.contains("php8.3-cli, php8.3-mysql"), "{text}");
        assert!(text.contains(rerun), "{text}");
        assert!(postponed_lines(SITE).join("\n").contains(rerun));
    }

    #[test]
    fn terminal_safe_escapes_controls_and_indents_lines() {
        assert_eq!(
            terminal_safe(" a\tb\u{1b}[2J\r\n✓ c\u{9b}\n"),
            "a b\\u{1b}[2J\n    ✓ c\\u{9b}"
        );
        assert_eq!(terminal_safe(""), "");
    }
}
