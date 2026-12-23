//! `update`: checks everything first, runs the requested steps, applies the
//! combined nginx change once, then switches the URLs of WordPress to `https://`
//! and runs `--setup`.
//!
//! A step undoes its own change of the config if it fails
//! ([`crate::cli::update_steps::StepFailure`]); `finish_update` undoes all of
//! them if the result is not valid. Files that successful steps created stay.

mod failure;
mod ssl;
mod wordpress;

use std::fs;
use std::path::Path;

use crate::cli::commands::{
    NewSiteAction, build_spawn_config, check_case_variant, check_fpm_available,
    check_name_and_paths, check_name_conflict, check_nginx_configuration, check_site_name,
};
use crate::cli::https_urls::{UpdateRun, UrlSwitch};
use crate::cli::outcome::{CommandError, CommandOutput, ErrorCode, Outcome, SiteState};
use crate::cli::setup::PreparedSetup;
use crate::cli::setup::update::{
    AfterSteps, SetupOutcome, prepare_update_setup, setup_after_update,
};
use crate::cli::update_steps::{
    NginxApply, NginxChange, StepError, StepFailure, UpdateStep, UpdateStepOutcome,
};
use crate::constants::NGINX_CONF_D_PATH;
use crate::nginx::conf_scan::{config_references_path, config_site_names};
use crate::nginx::config::{ConfigCheckError, validate_nginx_configuration};
use crate::nginx::managed::{SiteConfigs, UpdateRefusal, update_refusal};
use crate::nginx::php_fpm::{PhpFpmConfigError, detect_php_version, set_php_version};
use crate::nginx::{self, ensure_regular_nginx_file, overwrite_nginx_file, reload_nginx};
use crate::utils::diag::{error_line, record_error_line, take_error_lines};
use crate::utils::download_url::DownloadUrl;
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::NamedProfile;
use crate::utils::term::{err, out};
use failure::{Failure, add_nginx_result, combined, state_of_done_steps};
use ssl::update_with_ssl;
use wordpress::{WpNextSteps, refuse_existing_wordpress, update_with_wordpress};

/// Updates an existing site with new configurations.
///
/// Switches the site's PHP-FPM version, adds WordPress to a static site,
/// and/or enables SSL on a site that was created without it.
///
/// # Arguments
///
/// * `site_name` - The name of the site to update.
/// * `wordpress` - `Some(url)` (`--wp`) installs WordPress, downloaded from
///   `url` (wordpress.org or the configured mirror, validated by `main`
///   before any step), on an existing static site.
/// * `ssl` - If `true`, generates SSL certificates and enables HTTPS.
/// * `php` - If `Some`, rewrites every `fastcgi_pass` to that PHP-FPM version.
/// * `setup` - `Some(profile)` (`--setup`, loaded by `main` from `--profile`
///   / the config file or the built-ins) installs and configures WordPress
///   with WP-CLI after the other steps (see below).
///
/// # Behavior
///
/// Does nothing if nothing is requested. Otherwise it validates the
/// site name and the current Nginx configuration, confirms the site exists,
/// is active and is managed by e2sp and its config is a regular file (not a symlink), backs
/// up its Nginx config, resolves the PHP version the update writes (`php`,
/// else the site's detected version; `ssl` or `setup` without `php` is refused
/// when it cannot be detected) and preflights its socket before any mutation.
/// With `setup` it also resolves the profile and runs the WP-CLI preflight
/// (PHP CLI of the resolved version) and, without `wp`, refuses a site that
/// has no `wp-config.php` or is already installed — all before any step.
/// Then it runs the requested steps in order PHP → WordPress → SSL:
///
/// - `php` → `update_with_php` rewrites the config's socket paths (skipped when
///   the site already uses that version), validates it and reverts on failure.
/// - `wp` → [`update_with_wordpress`] installs WordPress into the existing site
///   (failing safely if WordPress or its database already exist). It does not
///   touch the Nginx config.
/// - `ssl` → [`update_with_ssl`] issues Let's Encrypt certificates and appends
///   the HTTPS server block using the resolved PHP version, so both blocks
///   agree; it reverts the Nginx config on failure. It is skipped (and counts
///   as failed) when the PHP step failed, since its block would then disagree
///   with the HTTP block.
///
/// Otherwise each step reports its own errors and runs even if another failed.
/// Afterwards, if any successful step changed the Nginx config, the combined
/// result is validated (`nginx -t`) and Nginx is reloaded so the change takes
/// effect — even when another step failed. If that final validation fails,
/// or a failed step could not restore its own change, the config is restored
/// to the backup taken before any step ran, and Nginx is not reloaded. After
/// `php` and `ssl` together it may then still run the new PHP version, until
/// its next reload: acme.sh reloads Nginx when it installs the certificate.
/// The output says so.
///
/// With `ssl` (and no `setup`, which writes its own URL), an installed
/// WordPress is then switched to `https://` URLs with WP-CLI
/// (`cli::https_urls`), only once Nginx really serves HTTPS. On a site whose
/// e2sp HTTPS block is already active, `ssl` finishes a pending switch, or is
/// a no-op when nothing is left and HTTPS is live; else it refuses. Failing
/// to switch never undoes SSL; a missing WP-CLI only warns.
///
/// `setup` runs last, only if every requested step succeeded and the final
/// Nginx apply went through (D13); otherwise it is skipped and the update
/// fails, printing a re-run command that can succeed as printed (see
/// `cli::setup::update::rerun_plan`). Its URL is `https` iff the pre-update
/// config served HTTPS or the `ssl` step succeeded. A failed setup is never
/// reverted (see [`crate::cli::setup::update::run_update_setup`]).
///
/// # Returns
///
/// `Ok` only if every requested step (setup included) succeeded and any needed
/// reload went through, or if nothing was requested.
///
/// # Errors
///
/// Already printed. The first check that failed ([`check_update`]), with
/// nothing changed. Otherwise, after the steps: a step failed, the final Nginx
/// validation or reload failed, a needed switch of the WordPress URLs to
/// `https://` did not happen, or setup was skipped or failed.
///
/// # Example
///
/// ```no_run
/// // Add WordPress to a static site
/// update_site("static.example.com", Some(DownloadUrl::default()), false, None, None)?;
///
/// // Enable SSL on an HTTP-only site, keeping its PHP version
/// update_site("http-only.example.com", None, true, None, None)?;
///
/// // Move a site to PHP-FPM 8.5
/// update_site("legacy.example.com", None, false, PhpVersion::parse("8.5").ok(), None)?;
///
/// // Add WordPress to a static site and install it (no wizard)
/// let setup = NamedProfile { name: "default".into(), profile: SetupProfile::default() };
/// update_site("static.example.com", Some(DownloadUrl::default()), false, None, Some(setup))?;
/// ```
pub fn update_site(
    site_name: &str,
    wordpress: Option<DownloadUrl>,
    ssl: bool,
    php: Option<PhpVersion>,
    setup: Option<NamedProfile>,
) -> Outcome {
    if !update_requested(wordpress.is_some(), ssl, php, setup.is_some()) {
        out!("No updates specified for site '{}'. Exiting.", site_name);
        return Ok(CommandOutput::default());
    }
    let checked = check_update(site_name, wordpress.is_some(), ssl, php, setup.as_ref())?;
    out!("Preparing to update site: {}", site_name);
    apply_update(checked, wordpress, ssl, php)
}

/// This host: what the steps really run. The tests replace it.
struct Host;

/// A site that passed every check of [`check_update`].
struct CheckedUpdate {
    /// Its paths, with the PHP version every change will use; built with SSL
    /// for `--ssl`.
    config: nginx::config::NginxConfig,
    /// Its Nginx config before any step ran, so that the final gate can undo
    /// the combined result.
    pre_update_config: String,
    /// The WordPress setup; `None` without `--setup`.
    setup: Option<PreparedSetup>,
}

/// Runs every check of `update`. Changes nothing, apart from the shared WP-CLI
/// state directory.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `wp`, `ssl` - The flags.
/// * `php`, `setup` - See [`update_site`].
///
/// # Errors
///
/// The first check that failed, printed.
fn check_update(
    site_name: &str,
    wp: bool,
    ssl: bool,
    php: Option<PhpVersion>,
    setup: Option<&NamedProfile>,
) -> Result<CheckedUpdate, CommandError> {
    check_site_name(site_name)?;
    let base_config = build_spawn_config(site_name, ssl, PhpVersion::default_version());
    check_existing_managed_site(&base_config)?;
    if wp {
        check_name_conflict(site_name, NewSiteAction::AddWordPress)?;
    }
    if writes_nginx_config(ssl, php) {
        check_regular_config_file(&base_config)?;
    }
    let pre_update_config = read_pre_update_config(&base_config)?;
    let target = resolve_update_php(php, ssl, setup.is_some(), &pre_update_config)?;
    let config = build_spawn_config(site_name, ssl, target);
    let setup = setup
        .map(|profile| prepare_update_setup_for(profile, &config, wp))
        .transpose()?;
    Ok(CheckedUpdate {
        config,
        pre_update_config,
        setup,
    })
}

/// Runs the requested steps, applies their Nginx changes once, then switches
/// the WordPress URLs and runs the setup.
///
/// # Arguments
///
/// * `checked` - The site.
/// * `wordpress`, `ssl`, `php` - See [`update_site`].
///
/// # Errors
///
/// Whatever failed, printed ([`update_outcome`]).
fn apply_update(
    checked: CheckedUpdate,
    wordpress: Option<DownloadUrl>,
    ssl: bool,
    php: Option<PhpVersion>,
) -> Outcome {
    let CheckedUpdate {
        config,
        pre_update_config,
        setup,
    } = checked;
    let url_switch = UrlSwitch::prepare(ssl, setup.is_some(), &pre_update_config, &config);
    // On a site that already serves HTTPS the SSL step would only refuse
    let steps = UpdateStep::requested(wordpress, ssl && !url_switch.replaces_ssl_step(), php);
    let next = WpNextSteps::for_setup(setup.is_some());
    let (outcomes, mut failures) = run_update_steps(&steps, &config, next, &url_switch);
    let summary = UpdateSummary::from_outcomes(&outcomes).with_reload(url_switch.needs_reload());
    let running = RunningNginx::after_steps(&steps, &outcomes);
    let apply = finish_update(&config, &pre_update_config, summary, running);
    let left_modified = summary.restore_needed;
    add_nginx_result(
        &mut failures,
        apply,
        left_modified,
        running,
        take_error_lines(),
    );
    let urls = url_switch.finish(&config, UpdateRun::collect(&steps, &outcomes, apply));
    failures.extend(failure_of(urls.failure()));
    let setup = setup.map_or(SetupOutcome::NotRequested, |setup| {
        let referenced = ssl_dir_referenced(&config);
        let https_before = config.https_block_in(&pre_update_config);
        let after = AfterSteps::collect(&steps, &outcomes, apply, https_before, referenced);
        setup_after_update(&config, setup, after)
    });
    failures.extend(failure_of(setup.failure()));
    let exit_code = summary
        .final_exit_code(apply)
        .max(setup.exit_code())
        .max(urls.exit_code());
    let done = state_of_done_steps(&steps, &outcomes, apply);
    update_outcome(&config.site_name, exit_code, failures, done)
}

/// Takes the error lines printed since the last step, and makes a [`Failure`]
/// of them if there was one.
///
/// # Arguments
///
/// * `failed` - Its code and state; `None` if nothing failed.
fn failure_of(failed: Option<(ErrorCode, SiteState)>) -> Option<Failure> {
    let lines = take_error_lines();
    failed.map(|(code, state)| Failure { code, state, lines })
}

/// Whether `update` was asked to do anything (pure); `--setup` alone counts.
///
/// # Arguments
///
/// * `wp`, `ssl`, `php`, `setup` - The `update` flags.
fn update_requested(wp: bool, ssl: bool, php: Option<PhpVersion>, setup: bool) -> bool {
    wp || ssl || php.is_some() || setup
}

/// `update --setup` preflight for `nginx_config` (see
/// [`crate::cli::setup::update::prepare_update_setup`]).
///
/// # Arguments
///
/// * `profile` - Raw setup profile and its name.
/// * `nginx_config` - The update's config (site, root, resolved PHP version).
/// * `wp` - `--wp` was passed.
///
/// # Errors
///
/// The first check that failed, printed.
fn prepare_update_setup_for(
    profile: &NamedProfile,
    nginx_config: &nginx::config::NginxConfig,
    wp: bool,
) -> Result<PreparedSetup, CommandError> {
    prepare_update_setup(
        &profile.profile,
        &profile.name,
        &nginx_config.site_name,
        Path::new(&nginx_config.root),
        nginx_config.php_version,
        wp,
    )
}

/// Whether the site's Nginx config on disk, as the update left it,
/// references its SSL directory (so its certificates must not be removed).
/// Fails safe: an unreadable config counts as referencing it.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
fn ssl_dir_referenced(nginx_config: &nginx::config::NginxConfig) -> bool {
    let Some(ssl_root) = &nginx_config.ssl_root else {
        return false;
    };
    fs::read_to_string(&nginx_config.nginx_config_file_path)
        .map_or(true, |config| config_references_path(&config, ssl_root))
}

/// Refuses unless `nginx_config` is a valid, existing site
/// whose active config is managed by e2sp ([`update_refusal`]; a deactivated
/// site is named as such) and Nginx's current configuration passes `nginx -t`.
///
/// # Arguments
///
/// * `nginx_config` - The site about to be updated.
///
/// # Errors
///
/// The first failed check, printed.
fn check_existing_managed_site(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), CommandError> {
    let site_name = &nginx_config.site_name;
    check_name_and_paths(nginx_config)?;
    check_nginx_configuration("updating")?;
    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    let root_exists = Path::new(&nginx_config.root).exists();
    if let Some(refusal) = update_refusal(&configs, root_exists) {
        // `Missing` implies neither own config exists.
        if refusal == UpdateRefusal::Missing {
            check_case_variant(site_name, &config_site_names(NGINX_CONF_D_PATH))?;
        }
        let line = update_refusal_message(site_name, refusal);
        return Err(CommandError::refusal(update_refusal_code(refusal), &[line]));
    }
    Ok(())
}

/// The stable code of an [`UpdateRefusal`] (pure).
fn update_refusal_code(refusal: UpdateRefusal) -> ErrorCode {
    match refusal {
        UpdateRefusal::Missing => ErrorCode::SiteNotFound,
        UpdateRefusal::Unmanaged => ErrorCode::SiteNotManaged,
        UpdateRefusal::Deactivated => ErrorCode::SiteDeactivated,
    }
}

/// The `✗` line `update` prints when it refuses a site.
///
/// # Arguments
///
/// * `site_name` - The site being updated.
/// * `refusal` - Why [`update_refusal`] refused it.
fn update_refusal_message(site_name: &str, refusal: UpdateRefusal) -> String {
    match refusal {
        UpdateRefusal::Missing => format!("✗ Site '{site_name}' does not exist. Cannot update."),
        UpdateRefusal::Unmanaged => {
            format!("✗ Site '{site_name}' is not managed by e2sp. Cannot update.")
        }
        UpdateRefusal::Deactivated => format!(
            "✗ Site '{site_name}' is deactivated. Cannot update: run `e2sp activate {site_name}` first."
        ),
    }
}

/// Whether the requested `update` steps write the site's Nginx config.
///
/// Only `--ssl` (HTTPS append) and `--php` (socket rewrite) do; `--wp` never
/// touches the config, so it needs no regular-file check.
///
/// # Arguments
///
/// * `ssl` - `--ssl` was passed.
/// * `php` - The `--php` value, if any.
///
/// # Returns
///
/// `true` when at least one requested step writes the config.
fn writes_nginx_config(ssl: bool, php: Option<PhpVersion>) -> bool {
    ssl || php.is_some()
}

/// Refuses unless the site's config is a regular file.
///
/// Called only when a requested step writes the config (see
/// [`writes_nginx_config`]). `--ssl` appends through a symlink while every restore
/// ([`overwrite_nginx_file`]) refuses one, so a failed step could not be
/// rolled back. Rejecting it here, before any mutation or certificate
/// issuance, keeps `update` fully reversible; `spawn` is unaffected.
///
/// # Arguments
///
/// * `nginx_config` - The site about to be updated.
///
/// # Errors
///
/// `site_not_managed`, printed.
fn check_regular_config_file(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), CommandError> {
    ensure_regular_nginx_file(&nginx_config.nginx_config_file_path).map_err(|e| {
        let lines = [
            format!(
                "✗ Cannot update site '{}' safely: {e}",
                nginx_config.site_name
            ),
            "  Replace it with a regular file (not a symlink) and retry.".to_string(),
        ];
        CommandError::refusal(ErrorCode::SiteNotManaged, &lines)
    })
}

/// Resolves the PHP version an `update` writes and preflights its socket.
///
/// Runs before any mutation or certificate issuance.
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any.
/// * `ssl` - `--ssl` was passed (its HTTPS block uses the resolved version).
/// * `setup` - `--setup` was passed (WP-CLI runs with that version's PHP
///   CLI; it writes no socket, so it adds no FPM preflight).
/// * `current_config` - The site's current Nginx config text.
///
/// # Returns
///
/// The resolved version every config change of this update will use.
///
/// # Errors
///
/// Printed: `php_undetectable` when `--ssl` or `--setup` needs the site's
/// version but it cannot be detected (see [`resolve_php_version`]),
/// `php_unavailable` when a version that will be written has no live PHP-FPM
/// socket.
fn resolve_update_php(
    requested: Option<PhpVersion>,
    ssl: bool,
    setup: bool,
    current_config: &str,
) -> Result<PhpVersion, CommandError> {
    let detected = detect_php_version(current_config);
    let target = resolve_php_version(requested, &detected, ssl || setup)
        .map_err(|e| CommandError::refusal(ErrorCode::PhpUndetectable, &[format!("✗ {e}")]))?;
    if fpm_preflight_needed(requested, &detected, ssl) {
        check_fpm_available(target)?;
    }
    Ok(target)
}

/// Picks the PHP version an `update` writes (pure; no I/O).
///
/// Fails closed: `--ssl` or `--setup` without `--php` on a site whose
/// version cannot be detected is refused instead of guessing a default,
/// because the HTTPS block would be appended to a live config and a real
/// certificate issued, or WP-CLI would run with a mismatched PHP CLI.
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any; always wins.
/// * `detected` - The version detected in the site's current config.
/// * `required` - The version is used (`--ssl` writes it into a new block,
///   `--setup` runs that PHP CLI), so it must not be guessed.
///
/// # Returns
///
/// The version to use. When nothing uses it, an undetectable version
/// resolves to [`PhpVersion::default_version`].
///
/// # Errors
///
/// The user-facing reason (see [`undetectable_php_message`]) when the
/// version is `required` and detection failed.
fn resolve_php_version(
    requested: Option<PhpVersion>,
    detected: &Result<PhpVersion, PhpFpmConfigError>,
    required: bool,
) -> Result<PhpVersion, String> {
    match (requested, detected) {
        (Some(version), _) => Ok(version),
        (None, Ok(version)) => Ok(*version),
        (None, Err(_)) if !required => Ok(PhpVersion::default_version()),
        (None, Err(e)) => Err(undetectable_php_message(e)),
    }
}

/// Explains why `--ssl` / `--setup` cannot pick the site's PHP version, with a remedy
/// that actually works for that failure (pure).
///
/// `--php X.Y` helps only for [`PhpFpmConfigError::Inconsistent`]:
/// `set_php_version` unifies mixed sockets, but refuses configs with no
/// `fastcgi_pass` or a non-socket one, so those need a manual fix.
///
/// # Arguments
///
/// * `error` - Why detection failed.
///
/// # Returns
///
/// The message, without the leading `✗`.
fn undetectable_php_message(error: &PhpFpmConfigError) -> String {
    let hint = match error {
        PhpFpmConfigError::Inconsistent(_) => "pass --php X.Y to choose one",
        PhpFpmConfigError::NoFastcgiPass | PhpFpmConfigError::Unrecognized(_) => {
            "point every fastcgi_pass at a PHP-FPM socket (unix:/var/run/php/phpX.Y-fpm.sock) by hand first; --php cannot rewrite this config"
        }
    };
    format!("Cannot detect the site's PHP version ({error}); {hint}")
}

/// Whether switching the site to `target` would change its config (pure).
///
/// # Arguments
///
/// * `detected` - The version detected in the site's current config.
/// * `target` - The requested version.
///
/// # Returns
///
/// `false` only when every `fastcgi_pass` already uses `target`.
fn php_switch_needed(detected: &Result<PhpVersion, PhpFpmConfigError>, target: PhpVersion) -> bool {
    !matches!(detected, Ok(current) if *current == target)
}

/// Whether `update` must check the PHP-FPM socket before mutating (pure).
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any.
/// * `detected` - The version detected in the site's current config.
/// * `ssl` - `--ssl` was passed (its HTTPS block always names a socket).
///
/// # Returns
///
/// `true` when a socket path will be written: always for `--ssl`, and for
/// `--php` unless the site already uses that version.
fn fpm_preflight_needed(
    requested: Option<PhpVersion>,
    detected: &Result<PhpVersion, PhpFpmConfigError>,
    ssl: bool,
) -> bool {
    ssl || requested.is_some_and(|target| php_switch_needed(detected, target))
}

/// Execution of an [`UpdateStep`] (the I/O half; the type and its pure
/// helpers live in `cli::update_steps`).
impl UpdateStep {
    /// Runs the step against the site.
    ///
    /// # Arguments
    ///
    /// * `nginx_config` - The site being updated (built with SSL for `Ssl`,
    ///   and with the resolved PHP version).
    /// * `next` - What the `WordPress` step tells the user to do next.
    /// * `url_switch` - May refuse the `Ssl` step
    ///   ([`UrlSwitch::allow_ssl_step`]).
    ///
    /// # Returns
    ///
    /// The step's Nginx impact.
    ///
    /// # Errors
    ///
    /// How it failed (already reported).
    fn run(
        &self,
        nginx_config: &nginx::config::NginxConfig,
        next: WpNextSteps,
        url_switch: &UrlSwitch,
    ) -> Result<NginxChange, StepError> {
        let changed = match self {
            Self::Php(version) => {
                update_with_php(nginx_config, *version, validate_nginx_configuration)?
            }
            Self::WordPress(url) => {
                refuse_existing_wordpress(nginx_config)?;
                update_with_wordpress(&Host, nginx_config, next, url).map(|()| true)?
            }
            Self::Ssl => {
                url_switch.allow_ssl_step(nginx_config)?;
                update_with_ssl(&Host, nginx_config).map(|()| true)?
            }
        };
        Ok(if changed {
            self.nginx_change()
        } else {
            NginxChange::Unchanged
        })
    }
}

/// Runs `steps` in order against the site, skipping SSL after a failed PHP
/// switch (see [`fold_step_outcomes`]).
///
/// # Arguments
///
/// * `steps` - The requested steps, from [`UpdateStep::requested`].
/// * `nginx_config` - The site being updated.
/// * `next` - Passed to the `WordPress` step (see [`WpNextSteps`]).
/// * `url_switch` - May refuse the SSL step ([`UrlSwitch::allow_ssl_step`]).
///
/// # Returns
///
/// One outcome per step, a skipped one counting as failed; and the failures of
/// those that ran, in order.
fn run_update_steps(
    steps: &[UpdateStep],
    nginx_config: &nginx::config::NginxConfig,
    next: WpNextSteps,
    url_switch: &UrlSwitch,
) -> (Vec<UpdateStepOutcome>, Vec<Failure>) {
    let mut failures = Vec::new();
    let outcomes = fold_step_outcomes(
        steps,
        |step| {
            let result = step.run(nginx_config, next, url_switch);
            let error = result.as_ref().err();
            failures.extend(failure_of(error.map(|e| (e.code, e.state))));
            result.map_err(|e| e.failure)
        },
        || {
            err!(
                "✗ Skipping SSL: the PHP version switch failed, so the HTTPS block would not match."
            );
        },
    );
    (outcomes, failures)
}

/// Sequencing rule of `update`, decoupled from I/O so it is unit-testable.
///
/// Every step runs, even after another failed, except one
/// [`UpdateStep::blocked_by_php_failure`]: it is not run, `on_skip` is called
/// instead, and it counts as [`StepFailure::ConfigIntact`].
///
/// # Arguments
///
/// * `steps` - The requested steps, in execution order.
/// * `run` - Runs one step and returns its outcome.
/// * `on_skip` - Reports a skipped step.
///
/// # Returns
///
/// One outcome per step, in order.
fn fold_step_outcomes(
    steps: &[UpdateStep],
    mut run: impl FnMut(&UpdateStep) -> UpdateStepOutcome,
    mut on_skip: impl FnMut(),
) -> Vec<UpdateStepOutcome> {
    let mut php_failed = false;
    let mut outcomes = Vec::with_capacity(steps.len());
    for step in steps {
        let outcome = if step.blocked_by_php_failure(php_failed) {
            on_skip();
            Err(StepFailure::ConfigIntact)
        } else {
            run(step)
        };
        php_failed |= matches!(step, UpdateStep::Php(_)) && outcome.is_err();
        outcomes.push(outcome);
    }
    outcomes
}

/// Switches every `fastcgi_pass` of the site to `target`, validating with
/// `nginx -t` and restoring the original file on failure.
///
/// The target socket was already preflighted by [`update_site`]. Nginx is not
/// reloaded here; [`update_site`] reloads once after all steps.
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
/// * `target` - The PHP-FPM version to switch to.
/// * `validate` - Runs `nginx -t`.
///
/// # Returns
///
/// * `Ok(true)` - The config was rewritten and passes `nginx -t`
/// * `Ok(false)` - The site already uses `target`; nothing changed
///
/// # Errors
///
/// Already reported. `filesystem_failed` (config not read or not written) or
/// `php_undetectable` (no `fastcgi_pass` that can be rewritten), with nothing
/// changed; `nginx_config_failed` if `nginx -t` rejects the result, with the
/// original config restored, or else `ConfigLeftModified`: [`finish_update`]
/// retries it.
fn update_with_php(
    nginx_config: &nginx::config::NginxConfig,
    target: PhpVersion,
    validate: impl FnOnce() -> Result<(), ConfigCheckError>,
) -> Result<bool, StepError> {
    let site_name = &nginx_config.site_name;
    let file_failed = |()| StepError::unchanged(ErrorCode::FilesystemFailed);
    let original = read_nginx_config_backup(nginx_config).map_err(file_failed)?;
    if !php_switch_needed(&detect_php_version(&original), target) {
        out!("✓ Site '{site_name}' already uses PHP {target}; nothing to change");
        return Ok(false);
    }
    let rewritten = set_php_version(&original, target).map_err(|e| {
        error_line(&format!(
            "✗ Cannot switch site '{site_name}' to PHP {target}: {e}"
        ));
        StepError::unchanged(ErrorCode::PhpUndetectable)
    })?;
    write_nginx_config(nginx_config, &rewritten).map_err(file_failed)?;
    if let Err(e) = validate() {
        error_line(&format!(
            "✗ Nginx configuration validation failed after the PHP switch: {e}"
        ));
        let code = ErrorCode::NginxConfigFailed;
        let restored = restore_nginx_config(nginx_config, &original);
        let restored = restored.map(|()| SiteState::RolledBack);
        return Err(StepError::after_restore(code, restored));
    }
    out!("✓ Site '{site_name}' switched to PHP {target}");
    Ok(true)
}

/// Atomically replaces the site's Nginx config with `content`.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is replaced.
/// * `content` - The new full config text.
///
/// # Returns
///
/// * `Ok(())` - The new content is in place
/// * `Err(())` - The write failed (already reported); the file is unchanged
fn write_nginx_config(nginx_config: &nginx::config::NginxConfig, content: &str) -> Result<(), ()> {
    overwrite_nginx_file(&nginx_config.nginx_config_file_path, content).map_err(|e| {
        error_line(&format!("✗ Failed to write Nginx configuration file: {e}"));
    })
}

/// What [`finish_update`] does with Nginx once every sub-step ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalNginxAction {
    /// No step changed the config; leave Nginx alone.
    Nothing,
    /// Validate the combined config and reload (restoring it if invalid).
    ApplyChanges,
    /// A step left a broken config behind; restore the pre-update config and
    /// do not reload (what Nginx runs meanwhile: [`RunningNginx`]).
    RestorePreUpdate,
}

/// What the running Nginx may have loaded when an update restores the
/// pre-update config without a reload of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunningNginx {
    /// The site's pre-update config: nothing reloaded Nginx since.
    PreUpdate,
    /// Possibly the new PHP version: acme.sh reloads Nginx when it installs
    /// the certificate, after the PHP step wrote its change.
    MaybeNewPhp,
}

impl RunningNginx {
    /// Derives it from the steps (pure).
    ///
    /// "Maybe", because a failed SSL step does not tell whether acme.sh got
    /// as far as its reload. An SSL step refused as already present never
    /// ran acme.sh.
    ///
    /// # Arguments
    ///
    /// * `steps` - The requested steps.
    /// * `outcomes` - Their outcomes, in the same order.
    fn after_steps(steps: &[UpdateStep], outcomes: &[UpdateStepOutcome]) -> Self {
        let any = |matching: fn(&UpdateStep, &UpdateStepOutcome) -> bool| {
            steps.iter().zip(outcomes).any(|(s, o)| matching(s, o))
        };
        let php_written =
            any(|s, o| matches!(s, UpdateStep::Php(_)) && *o == Ok(NginxChange::Changed));
        let acme_may_have_run =
            any(|s, o| *s == UpdateStep::Ssl && *o != Err(StepFailure::AlreadyPresent));
        if php_written && acme_may_have_run {
            Self::MaybeNewPhp
        } else {
            Self::PreUpdate
        }
    }

    /// What to tell once the pre-update config is back on disk (pure).
    fn restored_lines(self) -> &'static [&'static str] {
        match self {
            Self::PreUpdate => &[
                "  Nginx was not reloaded; all Nginx changes of this update were undone.",
                FILES_KEPT,
            ],
            Self::MaybeNewPhp => &[
                "  The config file is back to its pre-update state, but acme.sh may already have reloaded Nginx with the new PHP version.",
                "  Once the Nginx configuration is valid, run: sudo nginx -t && sudo systemctl reload nginx",
                FILES_KEPT,
            ],
        }
    }

    /// What to tell when the pre-update config could not be restored (pure).
    fn restore_failed_lines(self) -> [&'static str; 2] {
        let running = match self {
            Self::PreUpdate => {
                "  Nginx was not reloaded and still runs the pre-update configuration."
            }
            Self::MaybeNewPhp => {
                "  acme.sh may already have reloaded Nginx with the new PHP version; the rest of this update is not live."
            }
        };
        [
            running,
            "  Do not reload Nginx until `sudo nginx -t` passes again.",
        ]
    }
}

/// Which files outlive a restore of the pre-update config. A failed step
/// cleans up after itself and reports what it could not remove.
const FILES_KEPT: &str =
    "  Files the successful steps created (certificates, WordPress) were kept.";

/// What [`update_site`] must do after all sub-steps ran, derived purely from
/// their outcomes so the decision is unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UpdateSummary {
    /// At least one successful step changed the Nginx config.
    needs_reload: bool,
    /// At least one requested step failed.
    any_failed: bool,
    /// A failed step left the config modified and could not restore it.
    restore_needed: bool,
}

impl UpdateSummary {
    /// Summarizes sub-step outcomes.
    ///
    /// # Arguments
    ///
    /// * `outcomes` - One entry per requested sub-step, in execution order.
    ///
    /// # Returns
    ///
    /// The summary; an empty slice means nothing to reload and nothing failed.
    fn from_outcomes(outcomes: &[UpdateStepOutcome]) -> Self {
        Self {
            needs_reload: outcomes.contains(&Ok(NginxChange::Changed)),
            any_failed: outcomes.iter().any(Result::is_err),
            restore_needed: outcomes.contains(&Err(StepFailure::ConfigLeftModified)),
        }
    }

    /// Also requires a reload when `reload` is set (pure), e.g. to be sure an
    /// HTTPS block already on disk is live before WordPress relies on it.
    ///
    /// # Arguments
    ///
    /// * `reload` - Reload even if no step changed the config.
    fn with_reload(self, reload: bool) -> Self {
        Self {
            needs_reload: self.needs_reload || reload,
            ..self
        }
    }

    /// Decides what [`finish_update`] does with Nginx.
    ///
    /// A leftover broken config wins over a pending reload: reloading would
    /// apply a config no step vouched for.
    ///
    /// # Returns
    ///
    /// The [`FinalNginxAction`] to take.
    fn final_action(&self) -> FinalNginxAction {
        if self.restore_needed {
            FinalNginxAction::RestorePreUpdate
        } else if self.needs_reload {
            FinalNginxAction::ApplyChanges
        } else {
            FinalNginxAction::Nothing
        }
    }

    /// Process exit code from the sub-steps alone.
    ///
    /// # Returns
    ///
    /// `1` if any step failed, `0` otherwise.
    fn exit_code(&self) -> i32 {
        i32::from(self.any_failed)
    }

    /// Process exit code once the final validate + reload has run.
    ///
    /// # Arguments
    ///
    /// * `apply` - Result of [`finish_update`].
    ///
    /// # Returns
    ///
    /// `1` if any step failed or the update's Nginx changes are not live
    /// ([`NginxApply::succeeded`] is false), `0` otherwise.
    fn final_exit_code(&self, apply: NginxApply) -> i32 {
        if !apply.succeeded() {
            1
        } else {
            self.exit_code()
        }
    }
}

/// Applies pending Nginx changes once every sub-step ran.
///
/// Reloads (after `nginx -t`) whenever a successful step changed the config,
/// even if another step failed, so completed work is not left inactive.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
/// * `summary` - The summarized sub-step outcomes.
/// * `running` - What Nginx may run by now, for the messages of a restore.
///
/// # Returns
///
/// Where Nginx was left (failures already reported).
fn finish_update(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
    summary: UpdateSummary,
    running: RunningNginx,
) -> NginxApply {
    match summary.final_action() {
        FinalNginxAction::Nothing => NginxApply::NotNeeded,
        FinalNginxAction::ApplyChanges => {
            apply_nginx_changes(nginx_config, pre_update_config, running)
        }
        FinalNginxAction::RestorePreUpdate => {
            retry_pre_update_restore(nginx_config, pre_update_config, running)
        }
    }
}

/// Prints the update's final status line and returns its outcome.
///
/// # Arguments
///
/// * `site_name` - The updated site.
/// * `exit_code` - `0` if everything succeeded, `1` otherwise.
/// * `failures` - Everything that failed, already printed.
/// * `done` - What the steps that worked have left.
///
/// # Errors
///
/// For any `exit_code` but `0`: see [`combined`].
fn update_outcome(
    site_name: &str,
    exit_code: i32,
    failures: Vec<Failure>,
    done: SiteState,
) -> Outcome {
    if exit_code == 0 {
        out!("✓ Site '{}' updated successfully", site_name);
        return Ok(CommandOutput::default());
    }
    err!("✗ Update of site '{}' finished with errors.", site_name);
    Err(combined(failures, done))
}

/// Second chance for a step whose own restore failed: writes
/// `pre_update_config` back without reloading.
///
/// This undoes every change of this update to the config file; files the
/// steps created are kept.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
/// * `running` - What Nginx may run by now, for the messages.
///
/// # Returns
///
/// [`NginxApply::Restored`], or [`NginxApply::RestoreFailed`] when the retry
/// failed too (reported as CRITICAL, with recovery steps).
fn retry_pre_update_restore(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
    running: RunningNginx,
) -> NginxApply {
    error_line("✗ A failed step left the Nginx config modified; restoring its pre-update state.");
    NginxApply::after_restore(restore_pre_update_config(
        nginx_config,
        pre_update_config,
        running,
    ))
}

/// Restores the pre-update config without reloading Nginx and tells the
/// operator where that leaves the server.
///
/// Shared by every path that must undo an update's combined Nginx changes,
/// so the recovery guidance stays identical.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
/// * `running` - What Nginx may run by now; selects the messages.
///
/// # Returns
///
/// * `Ok(())` - The config is back to its pre-update contents
/// * `Err(())` - The restore failed (reported as CRITICAL, with recovery
///   steps)
fn restore_pre_update_config(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
    running: RunningNginx,
) -> Result<(), ()> {
    let restored = restore_nginx_config(nginx_config, pre_update_config);
    let lines = match restored {
        Ok(()) => running.restored_lines(),
        Err(()) => &running.restore_failed_lines(),
    };
    for line in lines {
        error_line(line);
    }
    restored
}

/// Validates the combined Nginx configuration and reloads Nginx.
///
/// On validation failure the site's config is restored to
/// `pre_update_config` and Nginx is not reloaded; files the successful steps
/// created (certificates, WordPress files) are kept.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `pre_update_config` - The site's Nginx config before any step ran.
/// * `running` - What Nginx may run by now, for the messages of a restore.
///
/// # Returns
///
/// [`NginxApply::Reloaded`]; [`NginxApply::ReloadFailed`]; or, after a
/// failed validation, [`NginxApply::Restored`] / [`NginxApply::RestoreFailed`]
/// (failures already reported).
fn apply_nginx_changes(
    nginx_config: &nginx::config::NginxConfig,
    pre_update_config: &str,
    running: RunningNginx,
) -> NginxApply {
    // Each step validates its own edit; this gates the combined result of all steps
    if let Err(e) = validate_nginx_configuration() {
        error_line("✗ Nginx configuration validation failed after updating; not reloading.");
        error_line(&format!("Nginx error: \n{e}"));
        // Reported (with recovery steps) either way; the update fails regardless
        return NginxApply::after_restore(restore_pre_update_config(
            nginx_config,
            pre_update_config,
            running,
        ));
    }
    if let Err(e) = reload_nginx() {
        let text = |error: &str| format!("✗ Failed to reload Nginx: {error}");
        err!("{}", text(&e.to_string()));
        record_error_line(&text(&e.with_output())); // nginx's own is printed already
        error_line("  The config is updated and valid; apply it with:");
        error_line("    sudo nginx -t && sudo systemctl reload nginx");
        return NginxApply::ReloadFailed;
    }
    out!("✓ Nginx reloaded successfully");
    NginxApply::Reloaded
}

/// [`read_nginx_config_backup`] as a check before the first step.
///
/// # Arguments
///
/// * `nginx_config` - The site about to be updated.
///
/// # Errors
///
/// `filesystem_failed`, printed.
fn read_pre_update_config(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<String, CommandError> {
    read_nginx_config_backup(nginx_config).map_err(|()| {
        let text = take_error_lines().join("\n");
        CommandError::new(ErrorCode::FilesystemFailed, SiteState::Unchanged, &text)
    })
}

/// Reads the site's current Nginx config so it can be restored later.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is backed up.
///
/// # Returns
///
/// * `Ok(String)` - The file's current contents
/// * `Err(())` - The file could not be read (already reported)
fn read_nginx_config_backup(nginx_config: &nginx::config::NginxConfig) -> Result<String, ()> {
    fs::read_to_string(&nginx_config.nginx_config_file_path).map_err(|e| {
        error_line(&format!(
            "✗ Failed to read existing Nginx configuration file for site '{}': {}",
            nginx_config.site_name, e
        ));
        error_line("  Cannot proceed with the update without a backup.");
    })
}

/// Writes `original_nginx_config` back to the site's config file, atomically
/// and refusing symlinks (via [`overwrite_nginx_file`]). A file that already
/// holds it (e.g. after an append that failed and was cut off) is not written:
/// on a full disk that would fail and report an intact config as broken.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is restored.
/// * `original_nginx_config` - The contents to restore.
///
/// # Returns
///
/// * `Ok(())` - The file holds the original contents again
/// * `Err(())` - The write failed (reported as CRITICAL)
fn restore_nginx_config(
    nginx_config: &nginx::config::NginxConfig,
    original_nginx_config: &str,
) -> Result<(), ()> {
    out!("Attempting to revert Nginx configuration...");
    let conf_path = &nginx_config.nginx_config_file_path;
    if !file_content_is(conf_path, original_nginx_config)
        && let Err(e) = overwrite_nginx_file(conf_path, original_nginx_config)
    {
        error_line(&format!(
            "✗ CRITICAL: Failed to revert Nginx configuration file: {e}"
        ));
        error_line("  The Nginx configuration may be in an invalid state.");
        error_line(&format!(
            "  Manual intervention required to fix '{}'.",
            nginx_config.nginx_config_file_path
        ));
        return Err(());
    }
    out!("✓ Successfully reverted Nginx configuration to original state");
    Ok(())
}

/// Whether the file at `path` can be read and holds exactly `content`.
///
/// # Arguments
///
/// * `path` - The file to compare.
/// * `content` - The expected contents.
fn file_content_is(path: &str, content: &str) -> bool {
    fs::read(path).is_ok_and(|bytes| bytes == content.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::spawn::spawn_site;
    use crate::cli::update_steps::{ver, wp_step};
    use crate::test_support::{e2e_image_or_skip, root_test_lock};
    use tempfile::TempDir;

    #[test]
    fn check_regular_config_file_refuses_a_symlink() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap().to_string();
        let config = nginx::config::NginxConfig::new("a.test".into(), root.clone(), root, false);
        let path = Path::new(&config.nginx_config_file_path);
        std::os::unix::fs::symlink("/dev/null", path).unwrap();
        let refused = check_regular_config_file(&config).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::SiteNotManaged);
        fs::remove_file(path).unwrap();
        fs::write(path, "").unwrap();
        assert_eq!(check_regular_config_file(&config), Ok(()));
    }

    #[test]
    fn update_refusal_codes() {
        for (refusal, code) in [
            (UpdateRefusal::Missing, ErrorCode::SiteNotFound),
            (UpdateRefusal::Unmanaged, ErrorCode::SiteNotManaged),
            (UpdateRefusal::Deactivated, ErrorCode::SiteDeactivated),
        ] {
            assert_eq!(update_refusal_code(refusal), code);
        }
    }

    /// `--wp` alone never writes the config, so it skips the regular-file check.
    #[test]
    fn writes_nginx_config_is_false_for_wp_only() {
        assert!(!writes_nginx_config(false, None));
    }

    /// `--ssl` appends the HTTPS block, so it needs the check.
    #[test]
    fn writes_nginx_config_is_true_for_ssl() {
        assert!(writes_nginx_config(true, None));
    }

    /// `--php` rewrites the sockets, so it needs the check.
    #[test]
    fn writes_nginx_config_is_true_for_php() {
        assert!(writes_nginx_config(false, Some(ver("8.3"))));
    }

    /// Both config-writing steps together still need the check.
    #[test]
    fn writes_nginx_config_is_true_for_ssl_and_php() {
        assert!(writes_nginx_config(true, Some(ver("8.3"))));
    }

    /// Shorthand for a failed sub-step outcome.
    const FAILED: UpdateStepOutcome = Err(StepFailure::ConfigIntact);

    /// Shorthand for a failed step that could not restore the config.
    const LEFT_MODIFIED: UpdateStepOutcome = Err(StepFailure::ConfigLeftModified);

    /// Shorthand for a successful step that left Nginx untouched.
    const UNCHANGED: UpdateStepOutcome = Ok(NginxChange::Unchanged);

    /// Shorthand for a successful step that changed the Nginx config.
    const CHANGED: UpdateStepOutcome = Ok(NginxChange::Changed);

    /// Original contents written to test config files.
    pub(super) const ORIGINAL_CONFIG: &str = "server { listen 80; }\n";

    /// Builds the expected summary for terse assertions.
    fn summary(needs_reload: bool, any_failed: bool) -> UpdateSummary {
        UpdateSummary {
            needs_reload,
            any_failed,
            restore_needed: false,
        }
    }

    /// Builds an SSL-enabled config whose `.conf` file lives in `conf_dir`.
    pub(super) fn config_in(conf_dir: &Path) -> nginx::config::NginxConfig {
        nginx::config::NginxConfig::new(
            "example.com".to_string(),
            "/var/www/html".to_string(),
            conf_dir.to_str().expect("utf-8 path").to_string(),
            true,
        )
    }

    #[test]
    fn test_with_reload_only_ever_adds_the_reload() {
        assert_eq!(summary(false, true).with_reload(true), summary(true, true));
        assert_eq!(
            summary(true, false).with_reload(false),
            summary(true, false)
        );
        assert_eq!(
            summary(false, false).with_reload(false),
            summary(false, false)
        );
        // A pending restore still wins over the reload.
        let restore = UpdateSummary {
            restore_needed: true,
            ..summary(false, true)
        };
        assert_eq!(
            restore.with_reload(true).final_action(),
            FinalNginxAction::RestorePreUpdate
        );
    }

    #[test]
    fn test_summary_of_no_steps_needs_nothing_and_succeeds() {
        let s = UpdateSummary::from_outcomes(&[]);
        assert_eq!(s, summary(false, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_successful_wordpress_step_alone_does_not_reload() {
        let s = UpdateSummary::from_outcomes(&[UNCHANGED]);
        assert_eq!(s, summary(false, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_successful_ssl_step_triggers_reload_and_succeeds() {
        let s = UpdateSummary::from_outcomes(&[CHANGED]);
        assert_eq!(s, summary(true, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_both_steps_succeeding_reload_and_succeed() {
        let s = UpdateSummary::from_outcomes(&[UNCHANGED, CHANGED]);
        assert_eq!(s, summary(true, false));
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn test_failed_ssl_step_does_not_reload_and_fails() {
        let s = UpdateSummary::from_outcomes(&[FAILED]);
        assert_eq!(s, summary(false, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_failed_wordpress_step_still_reloads_successful_ssl_change_but_fails() {
        let s = UpdateSummary::from_outcomes(&[FAILED, CHANGED]);
        assert_eq!(s, summary(true, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_failed_ssl_after_successful_wordpress_fails_without_reload() {
        let s = UpdateSummary::from_outcomes(&[UNCHANGED, FAILED]);
        assert_eq!(s, summary(false, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_all_steps_failing_fails_without_reload() {
        let s = UpdateSummary::from_outcomes(&[FAILED, FAILED]);
        assert_eq!(s, summary(false, true));
        assert_eq!(s.exit_code(), 1);
    }

    #[test]
    fn test_final_exit_code_is_zero_only_when_steps_and_nginx_succeed() {
        assert_eq!(
            summary(true, false).final_exit_code(NginxApply::Reloaded),
            0
        );
        assert_eq!(
            summary(false, false).final_exit_code(NginxApply::NotNeeded),
            0
        );
    }

    #[test]
    fn test_final_exit_code_fails_when_nginx_apply_fails() {
        for apply in [
            NginxApply::ReloadFailed,
            NginxApply::Restored,
            NginxApply::RestoreFailed,
        ] {
            assert_eq!(summary(true, false).final_exit_code(apply), 1, "{apply:?}");
            assert_eq!(summary(true, true).final_exit_code(apply), 1, "{apply:?}");
        }
    }

    #[test]
    fn test_final_exit_code_fails_when_a_step_failed() {
        assert_eq!(summary(true, true).final_exit_code(NginxApply::Reloaded), 1);
        assert_eq!(
            summary(false, true).final_exit_code(NginxApply::NotNeeded),
            1
        );
    }

    #[test]
    fn test_resolve_php_version_requested_wins_over_detected() {
        for ssl in [false, true] {
            assert_eq!(
                resolve_php_version(Some(ver("8.3")), &Ok(ver("8.1")), ssl),
                Ok(ver("8.3"))
            );
            let missing = Err(PhpFpmConfigError::NoFastcgiPass);
            assert_eq!(
                resolve_php_version(Some(ver("8.3")), &missing, ssl),
                Ok(ver("8.3"))
            );
        }
    }

    #[test]
    fn test_resolve_php_version_uses_detected_when_not_requested() {
        for ssl in [false, true] {
            assert_eq!(
                resolve_php_version(None, &Ok(ver("8.1")), ssl),
                Ok(ver("8.1"))
            );
        }
    }

    #[test]
    fn test_resolve_php_version_without_ssl_tolerates_undetected_version() {
        // Nothing writes the version (e.g. --wp alone), so no need to fail
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        assert_eq!(
            resolve_php_version(None, &undetected, false),
            Ok(PhpVersion::default_version())
        );
    }

    #[test]
    fn test_resolve_php_version_fails_closed_for_ssl_on_every_detection_error() {
        let errors = [
            PhpFpmConfigError::NoFastcgiPass,
            PhpFpmConfigError::Unrecognized("fastcgi_pass 127.0.0.1:9000;".to_string()),
            PhpFpmConfigError::Inconsistent(vec![ver("8.1"), ver("8.5")]),
        ];
        for e in errors {
            let message = resolve_php_version(None, &Err(e.clone()), true).expect_err("must fail");
            assert!(
                message.starts_with("Cannot detect the site's PHP version ("),
                "{message}"
            );
            assert!(message.contains(&e.to_string()), "{message}");
            assert!(!message.contains("default"), "{message}");
        }
    }

    #[test]
    fn test_undetectable_php_message_suggests_php_only_when_it_helps() {
        let mixed = PhpFpmConfigError::Inconsistent(vec![ver("8.1"), ver("8.5")]);
        assert!(undetectable_php_message(&mixed).ends_with("; pass --php X.Y to choose one"));
        let unfixable = [
            PhpFpmConfigError::NoFastcgiPass,
            PhpFpmConfigError::Unrecognized("fastcgi_pass 127.0.0.1:9000;".to_string()),
        ];
        for e in unfixable {
            let message = undetectable_php_message(&e);
            assert!(!message.contains("pass --php"), "{message}");
            assert!(
                message.contains("--php cannot rewrite this config"),
                "{message}"
            );
            assert!(
                message.contains("127.0.0.1:9000") || matches!(e, PhpFpmConfigError::NoFastcgiPass)
            );
        }
    }

    /// `--php X.Y` is the advertised remedy only where `set_php_version`
    /// accepts the config; this pins that assumption.
    #[test]
    fn test_set_php_version_supports_exactly_the_hinted_remedy() {
        let sock = |v: &str| format!("fastcgi_pass unix:/var/run/php/php{v}-fpm.sock;\n");
        let mixed = format!("{}{}", sock("8.1"), sock("8.5"));
        assert_eq!(
            set_php_version(&mixed, ver("8.3")),
            Ok(format!("{}{}", sock("8.3"), sock("8.3")))
        );
        assert!(set_php_version("server {}\n", ver("8.3")).is_err());
        assert!(set_php_version("fastcgi_pass 127.0.0.1:9000;\n", ver("8.3")).is_err());
    }

    /// Runs [`fold_step_outcomes`] with stubbed outcomes, returning the
    /// outcomes, the steps actually run and the number of skips reported.
    fn fold_with(
        steps: &[UpdateStep],
        stub: impl Fn(&UpdateStep) -> UpdateStepOutcome,
    ) -> (Vec<UpdateStepOutcome>, Vec<UpdateStep>, usize) {
        let mut ran = Vec::new();
        let mut skips = 0;
        let outcomes = fold_step_outcomes(
            steps,
            |step| {
                ran.push(step.clone());
                stub(step)
            },
            || skips += 1,
        );
        (outcomes, ran, skips)
    }

    #[test]
    fn test_fold_runs_every_step_when_php_succeeds() {
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, Some(ver("8.3")));
        let (outcomes, ran, skips) = fold_with(&steps, |_| CHANGED);
        assert_eq!(outcomes, vec![CHANGED; 3]);
        assert_eq!(ran, steps);
        assert_eq!(skips, 0);
    }

    #[test]
    fn test_fold_skips_ssl_but_runs_wordpress_after_php_failure() {
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, Some(ver("8.3")));
        for php_failure in [FAILED, LEFT_MODIFIED] {
            let (outcomes, ran, skips) = fold_with(&steps, |step| match step {
                UpdateStep::Php(_) => php_failure,
                _ => UNCHANGED,
            });
            assert_eq!(outcomes, vec![php_failure, UNCHANGED, FAILED]);
            assert_eq!(ran, vec![UpdateStep::Php(ver("8.3")), wp_step()]);
            assert_eq!(skips, 1);
        }
    }

    #[test]
    fn test_fold_keeps_running_after_non_php_failures() {
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, None);
        let (outcomes, ran, skips) = fold_with(&steps, |_| FAILED);
        assert_eq!(outcomes, vec![FAILED, FAILED]);
        assert_eq!(ran, steps);
        assert_eq!(skips, 0);
    }

    #[test]
    fn test_final_action_follows_outcomes() {
        let action = |o: &[UpdateStepOutcome]| UpdateSummary::from_outcomes(o).final_action();
        assert_eq!(action(&[]), FinalNginxAction::Nothing);
        assert_eq!(action(&[UNCHANGED, FAILED]), FinalNginxAction::Nothing);
        assert_eq!(action(&[CHANGED]), FinalNginxAction::ApplyChanges);
        assert_eq!(action(&[FAILED, CHANGED]), FinalNginxAction::ApplyChanges);
        assert_eq!(action(&[LEFT_MODIFIED]), FinalNginxAction::RestorePreUpdate);
        // A broken leftover config is never reloaded, even with other changes
        assert_eq!(
            action(&[CHANGED, LEFT_MODIFIED]),
            FinalNginxAction::RestorePreUpdate
        );
    }

    #[test]
    fn test_running_nginx_may_have_the_new_php_only_after_php_and_acme() {
        let php_ssl = UpdateStep::requested(None, true, Some(ver("8.5")));
        let after = |outcomes: &[UpdateStepOutcome]| RunningNginx::after_steps(&php_ssl, outcomes);
        // acme.sh may have reloaded before its step failed.
        for ssl in [CHANGED, FAILED, LEFT_MODIFIED] {
            assert_eq!(after(&[CHANGED, ssl]), RunningNginx::MaybeNewPhp);
        }
        // No PHP change on disk, SSL skipped after a failed one, or refused.
        for outcomes in [
            [UNCHANGED, CHANGED],
            [FAILED, FAILED],
            [LEFT_MODIFIED, FAILED],
            [CHANGED, Err(StepFailure::AlreadyPresent)],
        ] {
            assert_eq!(after(&outcomes), RunningNginx::PreUpdate, "{outcomes:?}");
        }
        for (ssl, php) in [(false, Some(ver("8.5"))), (true, None), (false, None)] {
            let steps = UpdateStep::requested(None, ssl, php);
            let outcomes = vec![CHANGED; steps.len()];
            let running = RunningNginx::after_steps(&steps, &outcomes);
            assert_eq!(running, RunningNginx::PreUpdate, "{steps:?}");
        }
    }

    #[test]
    fn test_running_nginx_lines_claim_only_what_is_known() {
        let old = RunningNginx::PreUpdate;
        assert_eq!(
            old.restored_lines(),
            [
                "  Nginx was not reloaded; all Nginx changes of this update were undone.",
                "  Files the successful steps created (certificates, WordPress) were kept.",
            ]
        );
        assert!(old.restore_failed_lines()[0].contains("still runs the pre-update"));

        let new_php = RunningNginx::MaybeNewPhp;
        let restored = new_php.restored_lines();
        assert!(restored[0].contains("acme.sh may already have reloaded Nginx"));
        assert!(restored[1].ends_with("run: sudo nginx -t && sudo systemctl reload nginx"));
        assert_eq!(restored[2], old.restored_lines()[1]);
        let failed = new_php.restore_failed_lines();
        assert!(failed[0].contains("acme.sh may already have reloaded Nginx"));
        assert_eq!(failed[1], old.restore_failed_lines()[1]);
        for line in restored.iter().chain(&failed) {
            assert!(!line.contains("was not reloaded"), "{line}");
            assert!(!line.contains("still runs"), "{line}");
        }
    }

    #[test]
    fn test_left_modified_step_fails_and_needs_restore() {
        let s = UpdateSummary::from_outcomes(&[LEFT_MODIFIED, UNCHANGED]);
        assert!(s.restore_needed && s.any_failed && !s.needs_reload);
        assert_eq!(s.final_exit_code(NginxApply::Restored), 1);
        assert_eq!(s.final_exit_code(NginxApply::RestoreFailed), 1);
    }

    #[test]
    fn test_php_switch_needed() {
        assert!(!php_switch_needed(&Ok(ver("8.5")), ver("8.5")));
        assert!(php_switch_needed(&Ok(ver("8.1")), ver("8.5")));
        assert!(php_switch_needed(
            &Err(PhpFpmConfigError::NoFastcgiPass),
            ver("8.5")
        ));
        let mixed = Err(PhpFpmConfigError::Inconsistent(vec![
            ver("8.1"),
            ver("8.5"),
        ]));
        assert!(php_switch_needed(&mixed, ver("8.5")));
    }

    #[test]
    fn test_fpm_preflight_needed_for_every_written_socket() {
        let same = Ok(ver("8.5"));
        let other = Ok(ver("8.1"));
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        // --ssl always writes a socket path
        assert!(fpm_preflight_needed(None, &same, true));
        assert!(fpm_preflight_needed(None, &undetected, true));
        assert!(fpm_preflight_needed(Some(ver("8.5")), &same, true));
        // --php writes only when it differs from the current version
        assert!(fpm_preflight_needed(Some(ver("8.5")), &other, false));
        assert!(fpm_preflight_needed(Some(ver("8.5")), &undetected, false));
        assert!(!fpm_preflight_needed(Some(ver("8.5")), &same, false));
        // --wp alone writes nothing
        assert!(!fpm_preflight_needed(None, &other, false));
    }

    #[test]
    fn test_write_nginx_config_replaces_existing_file() {
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(
            write_nginx_config(&config, "server { listen 81; }\n"),
            Ok(())
        );
        let written = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert_eq!(written, "server { listen 81; }\n");
    }

    #[test]
    fn test_write_nginx_config_never_creates_a_missing_file() {
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());

        assert_eq!(write_nginx_config(&config, ORIGINAL_CONFIG), Err(()));
        assert!(!Path::new(&config.nginx_config_file_path).exists());
    }

    /// A replaced file gets a new inode, so the same one proves no write.
    #[test]
    fn test_restore_nginx_config_does_not_rewrite_an_intact_config() {
        use std::os::unix::fs::MetadataExt;
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        let path = &config.nginx_config_file_path;
        fs::write(path, ORIGINAL_CONFIG).expect("write config");
        let inode = || fs::metadata(path).expect("stat config").ino();
        let before = inode();

        assert_eq!(restore_nginx_config(&config, ORIGINAL_CONFIG), Ok(()));
        assert_eq!(inode(), before);

        fs::write(path, "other").expect("write config");
        assert_eq!(restore_nginx_config(&config, ORIGINAL_CONFIG), Ok(()));
        assert!(file_content_is(path, ORIGINAL_CONFIG));
    }

    #[test]
    fn test_file_content_is_needs_an_exact_readable_match() {
        let tmp = TempDir::new().expect("create temp dir");
        let path = tmp.path().join("a.conf").to_string_lossy().into_owned();
        assert!(!file_content_is(&path, ""));
        fs::write(&path, "server {}").expect("write");
        assert!(file_content_is(&path, "server {}"));
        assert!(!file_content_is(&path, "server {"));
    }

    #[test]
    fn test_read_nginx_config_backup_of_missing_file_fails() {
        let tmp = TempDir::new().expect("create temp dir");
        let config = config_in(tmp.path());

        assert_eq!(read_nginx_config_backup(&config), Err(()));
    }

    #[test]
    fn test_read_nginx_config_backup_returns_contents() {
        let tmp = TempDir::new().expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(
            read_nginx_config_backup(&config),
            Ok(ORIGINAL_CONFIG.to_string())
        );
    }

    /// Creates a temp dir under `/tmp`, the only temp location
    /// `append_to_nginx_file` accepts (macOS' default temp dir is rejected).
    pub(super) fn nginx_writable_tmp() -> TempDir {
        tempfile::Builder::new()
            .prefix("e2sp-commands-test-")
            .tempdir_in("/tmp")
            .expect("create temp dir under /tmp")
    }

    /// [`update_with_php`] to 8.3 on a config with `content`: its result and
    /// what the config then holds. `validate` gets the config's directory.
    fn php_step(
        content: &str,
        validate: impl FnOnce(&Path) -> Result<(), ConfigCheckError>,
    ) -> (Result<bool, StepError>, String) {
        let tmp = nginx_writable_tmp();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        let config = config_in(&conf_d);
        fs::write(&config.nginx_config_file_path, content).unwrap();
        let result = update_with_php(&config, ver("8.3"), || validate(tmp.path()));
        // A failed restore: see below.
        let moved = tmp.path().join("away/example.com.conf");
        let after = fs::read_to_string(&config.nginx_config_file_path)
            .or_else(|_| fs::read_to_string(moved));
        (result, after.unwrap())
    }

    /// A config on PHP `version`.
    fn on_php(version: &str) -> String {
        format!("server {{\n    fastcgi_pass unix:/var/run/php/php{version}-fpm.sock;\n}}\n")
    }

    #[test]
    fn php_step_switches_or_has_nothing_to_do() {
        let switched = php_step(&on_php("8.5"), |_| Ok(()));
        assert_eq!(switched, (Ok(true), on_php("8.3")));
        let same = php_step(&on_php("8.3"), |_| panic!("nothing to check"));
        assert_eq!(same, (Ok(false), on_php("8.3")));
    }

    #[test]
    fn php_step_failures_have_their_code_and_state() {
        let invalid = || Err(ConfigCheckError::Invalid("injected".into()));
        let tcp = "server {\n    fastcgi_pass 127.0.0.1:9000;\n}\n";
        let not_rewritten = php_step(tcp, |_| panic!("nothing to check"));
        let refused = StepError::unchanged(ErrorCode::PhpUndetectable);
        assert_eq!(not_rewritten, (Err(refused), tcp.to_string()));

        let undone = php_step(&on_php("8.5"), |_| invalid());
        let code = ErrorCode::NginxConfigFailed;
        let rolled_back = StepError::undone(code, SiteState::RolledBack);
        assert_eq!(undone, (Err(rolled_back), on_php("8.5")));

        // The directory is gone, so nothing can be written there.
        let stuck = php_step(&on_php("8.5"), |tmp| {
            fs::rename(tmp.join("conf.d"), tmp.join("away")).unwrap();
            invalid()
        });
        let left = StepError::after_restore(code, Err(()));
        assert_eq!(stuck, (Err(left), on_php("8.3")));
        take_error_lines();
    }

    #[test]
    fn php_step_without_a_usable_config_file_changes_nothing() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        let step = || update_with_php(&config, ver("8.3"), || panic!("nothing to check"));
        let expected = Err(StepError::unchanged(ErrorCode::FilesystemFailed));
        assert_eq!(step(), expected, "missing");
        // Read through the symlink, but never written.
        let target = tmp.path().join("target");
        fs::write(&target, on_php("8.5")).unwrap();
        std::os::unix::fs::symlink(&target, &config.nginx_config_file_path).unwrap();
        assert_eq!(step(), expected, "symlink");
        assert_eq!(fs::read_to_string(target).unwrap(), on_php("8.5"));
        take_error_lines();
    }

    #[test]
    fn an_unreadable_config_is_refused_with_the_printed_text() {
        let tmp = TempDir::new().unwrap();
        let refused = read_pre_update_config(&config_in(tmp.path())).unwrap_err();
        let text = "Failed to read existing Nginx configuration file for site 'example.com': \
                    No such file or directory (os error 2)\n\
                    Cannot proceed with the update without a backup.";
        let expected = CommandError::new(ErrorCode::FilesystemFailed, SiteState::Unchanged, text);
        assert_eq!(refused, expected);
    }

    #[test]
    fn an_undetectable_version_is_refused_before_the_socket_is_checked() {
        let refused = resolve_update_php(None, true, false, "server {}").unwrap_err();
        assert_eq!(refused.code(), ErrorCode::PhpUndetectable);
        assert_eq!(refused.state(), SiteState::Unchanged);
        // `--wp` alone needs neither version nor socket.
        let version = resolve_update_php(None, false, false, "server {}");
        assert_eq!(version, Ok(PhpVersion::default_version()));
    }

    /// Lines printed by a step that worked never reach a later failure.
    #[test]
    fn a_failure_has_only_the_lines_since_the_last_step() {
        error_line("✗ harmless");
        assert_eq!(failure_of(None), None);
        error_line("✗ cause");
        let failed = failure_of(Some((ErrorCode::SslFailed, SiteState::Partial)));
        let expected = Failure {
            code: ErrorCode::SslFailed,
            state: SiteState::Partial,
            lines: vec!["✗ cause".to_string()],
        };
        assert_eq!(failed, Some(expected));
    }

    #[test]
    fn the_exit_code_decides_between_result_and_error() {
        let done = update_outcome("x.com", 0, vec![], SiteState::Partial);
        assert_eq!(done, Ok(CommandOutput::default()));
        let failed = update_outcome("x.com", 1, vec![], SiteState::Partial);
        assert_eq!(failed, Err(combined(vec![], SiteState::Partial)));
    }

    // ===== update --setup =====

    #[test]
    fn test_update_requested_counts_setup_alone() {
        assert!(!update_requested(false, false, None, false));
        assert!(update_requested(false, false, None, true));
        assert!(update_requested(true, false, None, false));
        assert!(update_requested(false, true, None, false));
        assert!(update_requested(false, false, Some(ver("8.3")), false));
    }

    #[test]
    fn test_config_references_dir_needs_a_path_inside_it() {
        let dir = "/etc/nginx/ssl/x.com";
        assert!(config_references_path(
            "ssl_certificate /etc/nginx/ssl/x.com/fullchain.pem;",
            dir
        ));
        assert!(!config_references_path("listen 443 ssl;", dir));
        assert!(!config_references_path(
            "ssl_certificate /etc/nginx/ssl/x.com.old/fullchain.pem;",
            dir
        ));
        assert!(!config_references_path("", dir));
    }

    #[test]
    fn test_ssl_dir_referenced_reads_the_config_and_fails_safe() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let ssl_root = config.ssl_root.clone().unwrap();
        // Missing (unreadable) config: assume referenced.
        assert!(ssl_dir_referenced(&config));
        fs::write(&config.nginx_config_file_path, "server { listen 80; }").unwrap();
        assert!(!ssl_dir_referenced(&config));
        let https = format!("server {{ ssl_certificate {ssl_root}/fullchain.pem; }}");
        fs::write(&config.nginx_config_file_path, https).unwrap();
        assert!(ssl_dir_referenced(&config));
        let http_only = build_spawn_config("x.com", false, ver("8.5"));
        assert!(!ssl_dir_referenced(&http_only));
    }

    #[test]
    fn test_resolve_php_version_fails_closed_when_setup_needs_it() {
        // `--setup` passes `required = true` like `--ssl`: never a default guess.
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        assert!(resolve_php_version(None, &undetected, true).is_err());
        assert_eq!(
            resolve_php_version(Some(ver("8.4")), &undetected, true),
            Ok(ver("8.4"))
        );
    }

    #[test]
    fn test_update_refusal_message_per_reason() {
        assert_eq!(
            update_refusal_message("x.com", UpdateRefusal::Missing),
            "✗ Site 'x.com' does not exist. Cannot update."
        );
        assert_eq!(
            update_refusal_message("x.com", UpdateRefusal::Unmanaged),
            "✗ Site 'x.com' is not managed by e2sp. Cannot update."
        );
        assert_eq!(
            update_refusal_message("x.com", UpdateRefusal::Deactivated),
            "✗ Site 'x.com' is deactivated. Cannot update: run `e2sp activate x.com` first."
        );
    }

    // ===== As root =====

    /// The site of the root test, deleted on drop.
    struct RootSite;

    impl RootSite {
        /// Its name.
        const NAME: &str = "update-codes.e2sp.test";
    }

    impl Drop for RootSite {
        /// Deletes it, best effort.
        fn drop(&mut self) {
            let _ = crate::cli::delete::delete_site(Self::NAME, true);
        }
    }

    /// What really fails reaches the error with its code, state and text: alone,
    /// next to a step that worked, and twice.
    #[test]
    #[ignore]
    fn update_errors_have_code_and_state_as_root() {
        let _root = root_test_lock();
        let test = "update_errors_have_code_and_state_as_root";
        if !e2e_image_or_skip(test, "it needs PHP 8.1, 8.3 and 8.5") {
            return;
        }
        let site = RootSite::NAME;
        let config = build_spawn_config(site, true, PhpVersion::default_version());
        assert!(!Path::new(&config.root).exists());
        let _site = RootSite;
        assert!(spawn_site(site, false, None, ver("8.5"), None).is_ok());
        let wordpress = || Some(DownloadUrl::default());
        let failed = |outcome: Outcome| outcome.map_err(|e| (e.code(), e.state())).unwrap_err();
        let (unchanged, partial) = (SiteState::Unchanged, SiteState::Partial);

        let ssl_root = config.ssl_dir();
        fs::create_dir(&ssl_root).unwrap();
        fs::write(format!("{ssl_root}/privkey.pem"), "").unwrap();
        let leftovers = ErrorCode::LeftoversFound;
        let ssl = update_site(site, None, true, None, None);
        assert_eq!(failed(ssl), (leftovers, unchanged));
        let with_php = update_site(site, None, true, Some(ver("8.3")), None);
        assert_eq!(failed(with_php), (leftovers, partial));

        fs::write(format!("{}/wp-config.php", config.root), "<?php\n").unwrap();
        let wp = update_site(site, wordpress(), false, None, None);
        assert_eq!(failed(wp), (ErrorCode::AlreadyEnabled, unchanged));
        let both = update_site(site, wordpress(), true, None, None).unwrap_err();
        let file = format!("{}/wp-config.php", config.root);
        let text = [
            format!("✗ WordPress seems to already exist for site '{site}'. Cannot update."),
            format!("  Found existing wp-config.php at: {file}"),
            format!(
                "✗ SSL seems to already exist for site '{site}': certificate files are in '{ssl_root}' but its config has no HTTPS block. Cannot update."
            ),
            format!(
                "  If they are left over (e.g. kept by a restored update), remove them, then retry: sudo rm -r {ssl_root}"
            ),
        ];
        let expected = CommandError::new(ErrorCode::UpdateFailed, unchanged, &text.join("\n"));
        assert_eq!(both, expected);

        let done = update_site(site, None, false, Some(ver("8.1")), None);
        assert_eq!(done, Ok(CommandOutput::default()));
    }
}
