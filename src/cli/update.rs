//! `update`: checks everything first, runs the requested steps, applies the
//! combined nginx change once, then switches the URLs of WordPress to `https://`
//! and runs `--setup`.
//!
//! Every part leaves a record ([`crate::cli::update_steps::Records`]); what
//! happens next, the exit code and the error come only from them.
//!
//! A step undoes its own change of the config if it fails
//! ([`crate::cli::update_steps::StepFailure`]); `nginx::finish_update` undoes all
//! of them if the result is not valid. Files that successful steps created stay.

pub(super) mod challenge;
mod failure;
pub(super) mod nginx;
mod php;
mod report;
mod ssl;
mod wordpress;

use std::fs;
use std::path::Path;

use crate::cli::commands::{
    NewSiteAction, build_spawn_config, check_case_variant, check_name_and_paths,
    check_name_conflict, check_nginx_configuration, check_site_name, check_way_to_site,
};
use crate::cli::delete::own_command;
use crate::cli::https_urls::{UpdateRun, UrlSwitch, check_https_now};
use crate::cli::outcome::{CommandError, CommandOutput, ErrorCode, Outcome, SiteState};
use crate::cli::recovery::{Left, recovery_commands};
use crate::cli::renewal::{settle_left_over, settle_renewals};
use crate::cli::setup::end::EndedSetup;
use crate::cli::setup::update::{AfterSteps, prepare_update_setup, setup_after_update};
use crate::cli::setup::{LoginOutput, PreparedSetup};
use crate::cli::spawn::acme_path;
use crate::cli::update_steps::{
    NginxApply, Records, StepError, StepOutcome, UpdatePart, UpdateStep,
};
use crate::constants::{NGINX_CONF_D_PATH, NGINX_CONF_PREFIX};
use crate::nginx::conf_scan::{config_site_names, config_uses_path};
use crate::nginx::config::{NginxConfig, validate_nginx_configuration};
use crate::nginx::ensure_regular_nginx_file;
use crate::nginx::managed::{SiteConfigs, UpdateRefusal, update_refusal};
use crate::utils::acme_bin::acme_binary;
use crate::utils::acme_dir::{AcmeDir, EarlierRegistrations};
use crate::utils::db::create_db_name;
use crate::utils::diag::{error_line, take_error_lines, take_undone};
use crate::utils::download_url::DownloadUrl;
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::NamedProfile;
use crate::utils::term::{err, out};
use challenge::{AddedLocations, serve_challenges};
use failure::{left_behind, update_error};
use nginx::{finish_update, load_config, needs_ssl_again, read_nginx_config_backup};
use php::{resolve_update_php, update_with_php};
use report::{nothing_requested, update_report, with_setup};
use ssl::{check_ssl_fits, update_with_ssl};
use wordpress::{NewWordpress, WpNextSteps, refuse_existing_wordpress, update_with_wordpress};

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
/// * `setup` - `Some` (`--setup`) installs and configures WordPress with WP-CLI
///   after the other steps (see below).
///
/// # Behavior
///
/// Without any flag it only checks the name and the site. Otherwise it validates the
/// site name and the current Nginx configuration, confirms the site exists,
/// is active and is managed by e2sp and its config is a regular file (not a symlink), backs
/// up its Nginx config, resolves the PHP version the update writes (`php`,
/// else the site's detected version; `ssl` or `setup` without `php` is refused
/// when it cannot be detected) and preflights its socket before any mutation.
/// With `setup` it also resolves the profile and runs the WP-CLI preflight
/// (PHP CLI of the resolved version) and, without `wp`, refuses a site that
/// has no `wp-config.php` or is already installed — all before any step.
/// Then it runs the requested steps in order PHP → SSL → WordPress:
///
/// - `php` → `update_with_php` rewrites the config's socket paths (skipped when
///   the site already uses that version), validates it and reverts on failure.
/// - `wp` → [`update_with_wordpress`] installs WordPress into the existing site
///   (failing safely if WordPress or its database already exist). It does not
///   touch the Nginx config.
/// - `ssl` → [`serve_challenges`] has Nginx serve the directory for ACME
///   challenges, then [`update_with_ssl`] issues Let's Encrypt certificates and appends
///   the HTTPS server block using the resolved PHP version, so both blocks
///   agree; it reverts the Nginx config on failure. It is skipped (and counts
///   as failed) when the PHP step failed, since its block would then disagree
///   with the HTTP block.
///
/// Otherwise each step reports its own errors and runs even if another failed, but
/// `wp` with `setup` does not: nobody would finish its installation.
/// Before `wp`, if any successful step changed the Nginx config, the combined
/// result is validated (`nginx -t`) and Nginx is reloaded so the change takes
/// effect — even when another step failed. If that final validation fails,
/// or a failed step could not restore its own change, the config is restored
/// to the backup taken before any step ran (plus the challenge locations that a
/// registration may need, [`AddedLocations::fallback`]), and Nginx is not reloaded. After
/// `php` and `ssl` together it may then still run the new PHP version, until
/// its next reload: acme.sh reloads Nginx when it installs the certificate.
/// The output says so. If no step changed the config, Nginx is reloaded
/// silently, also if a step failed: an earlier run may have been killed before
/// its reload.
///
/// With `ssl` (and no `setup`, which writes its own URL), an installed
/// WordPress is then switched to `https://` URLs with WP-CLI
/// (`cli::https_urls`), only once Nginx really serves HTTPS. On a site whose
/// e2sp HTTPS block is already active, `ssl` finishes a pending switch, or is
/// a no-op when nothing is left and HTTPS is live; else the update fails. Both finish
/// the renewals too, if an earlier run did not get there
/// (`cli::renewal::settle_left_over`). Failing
/// to switch never undoes SSL; a missing WP-CLI only warns.
///
/// `setup` runs last, only if every requested step succeeded and the final
/// Nginx apply went through (D13); otherwise it is skipped and the update
/// fails, printing a re-run command that can succeed as printed (see
/// `cli::setup::update::rerun_plan`). Its URL is `https` iff the pre-update
/// config served HTTPS or the `ssl` step succeeded. A failed setup is never
/// reverted (see [`crate::cli::setup::end::SetupEnd`]).
///
/// # Returns
///
/// An [`UpdateReport`](crate::cli::outcome::UpdateReport), if every requested
/// step (setup included) succeeded and any needed reload went through, or if
/// nothing was requested.
///
/// # Errors
///
/// Already printed. The first check that failed ([`check_site`],
/// [`check_update`]), with nothing changed. Otherwise, after the steps: a step failed, the final Nginx
/// validation or reload failed, a needed switch of the WordPress URLs to
/// `https://` did not happen, or setup was skipped or failed. Such an error has
/// the report too.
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
/// let profile = NamedProfile { name: "default".into(), profile: SetupProfile::default() };
/// let setup = SetupRequest { profile, login: LoginOutput::Terminal };
/// update_site("static.example.com", Some(DownloadUrl::default()), false, None, Some(setup))?;
/// ```
pub fn update_site(
    site_name: &str,
    wordpress: Option<DownloadUrl>,
    ssl: bool,
    php: Option<PhpVersion>,
    setup: Option<SetupRequest>,
) -> Outcome {
    if !update_requested(wordpress.is_some(), ssl, php, setup.is_some()) {
        check_site(site_name, ssl)?;
        out!("No updates specified for site '{}'. Exiting.", site_name);
        return Ok(nothing_requested(site_name));
    }
    let login = setup
        .as_ref()
        .map_or(LoginOutput::Terminal, |setup| setup.login);
    let profile = setup.as_ref().map(|setup| &setup.profile);
    let checked = check_update(site_name, wordpress.is_some(), ssl, php, profile)?;
    out!("Preparing to update site: {}", site_name);
    apply_update(checked, wordpress, ssl, php, login)
}

/// What `--setup` asks for.
pub struct SetupRequest {
    /// The profile, loaded by `main` from the config file or the built-ins.
    pub profile: NamedProfile,
    /// Where the logins go.
    pub login: LoginOutput,
}

/// This host: what the steps really run. The tests replace it.
pub(super) struct Host;

/// A site that passed every check of [`check_update`].
struct CheckedUpdate {
    /// Its paths, with the PHP version every change will use; built with SSL
    /// for `--ssl`.
    config: NginxConfig,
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
/// * `php` - See [`update_site`].
/// * `setup` - The profile of `--setup`.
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
    let base_config = check_site(site_name, ssl)?;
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

/// The checks of every `update`, whatever it is asked for: the name, the host's
/// Nginx configuration, and that the site exists, is e2sp's and is active.
///
/// # Arguments
///
/// * `site_name`, `ssl` - See [`check_update`].
///
/// # Returns
///
/// The site's paths; its PHP version is not known yet.
///
/// # Errors
///
/// The first check that failed, printed.
fn check_site(site_name: &str, ssl: bool) -> Result<NginxConfig, CommandError> {
    check_site_name(site_name)?;
    let config = build_spawn_config(site_name, ssl, PhpVersion::default_version());
    check_existing_managed_site(&config)?;
    Ok(config)
}

/// Runs the requested steps, applies their Nginx changes once, then switches
/// the WordPress URLs and runs the setup.
///
/// # Arguments
///
/// * `checked` - The site.
/// * `wordpress`, `ssl`, `php` - See [`update_site`].
/// * `login` - Where the logins of the setup go.
///
/// # Errors
///
/// Whatever failed, printed ([`update_outcome`]), with its `recovery` and the
/// report, which may hold logins.
fn apply_update(
    checked: CheckedUpdate,
    wordpress: Option<DownloadUrl>,
    ssl: bool,
    php: Option<PhpVersion>,
    login: LoginOutput,
) -> Outcome {
    let CheckedUpdate {
        config,
        pre_update_config,
        setup,
    } = checked;
    let load = |problem: &str| load_config(&Host, problem);
    let url_switch = UrlSwitch::prepare(ssl, setup.is_some(), &pre_update_config, &config, load);
    let mut records = Records::default();
    url_switch.record_replaced_step(&mut records);
    // On a site that already serves HTTPS the SSL step would only refuse
    let run_ssl = ssl && !url_switch.replaces_ssl_step();
    let steps = UpdateStep::requested(wordpress, run_ssl, php);
    let mut parts = SiteUpdate {
        config: &config,
        pre_update_config: &pre_update_config,
        next: WpNextSteps::for_setup(setup.is_some()),
        url_switch,
        setup,
        login,
        ended_setup: None,
        registrations: None,
        locations: AddedLocations::default(),
        needs_ssl_again: false,
    };
    run_parts(&mut parts, &steps, &mut records);
    let setup = parts.ended_setup;
    let report = with_setup(update_report(&config, &records), &config, setup.as_ref());
    let Err(error) = update_outcome(&config.site_name, &records) else {
        return Ok(with_lost_logins(report::updated(report), setup.as_ref()));
    };
    let before = parts.registrations.as_ref();
    let new = before.map(EarlierRegistrations::made_since);
    let left = left_behind(&records, removable(&config, new.as_deref()));
    let acme = acme_path(acme_binary());
    let mut recovery = recovery_commands(&left, &config, &acme);
    // After the reload, or it finds that HTTPS does not work.
    if parts.needs_ssl_again {
        recovery.push(ssl_command(&own_command(), &config.site_name));
    }
    recovery.extend_from_slice(setup.as_ref().map_or(&[], EndedSetup::recovery));
    Err(error
        .with_recovery(recovery)
        .with_output(with_lost_logins(report::failed(report), setup.as_ref())))
}

/// `output` that also says, if the document is lost, how to replace the
/// passwords only the document has.
fn with_lost_logins(mut output: CommandOutput, setup: Option<&EndedSetup>) -> CommandOutput {
    let lines = setup.map(EndedSetup::lost_document_lines);
    output.if_lost.extend(lines.unwrap_or_default());
    output
}

/// The parts of an `update` that change something. A trait, so that the tests
/// can let each of them end in any way.
trait UpdateParts {
    /// Runs a requested step. `records`: of everything before it.
    fn run_step(&mut self, step: &UpdateStep, records: &Records) -> StepOutcome;
    /// Applies the changes of the Nginx config, and records a failure
    /// ([`finish_update`]).
    fn finish_nginx(&mut self, records: &mut Records) -> NginxApply;
    /// Switches the URLs of WordPress; `None` if that does not apply.
    fn switch_urls(&mut self, records: &Records, apply: NginxApply) -> Option<StepOutcome>;
    /// Runs the setup; `None` without `--setup`.
    fn run_setup(&mut self, records: &Records, apply: NginxApply) -> Option<StepOutcome>;
}

/// Runs all parts in order and records each.
///
/// # Arguments
///
/// * `parts` - The parts.
/// * `steps` - The requested steps, from [`UpdateStep::requested`].
/// * `records` - Gets a record per part that applies.
fn run_parts(parts: &mut impl UpdateParts, steps: &[UpdateStep], records: &mut Records) {
    // Between `--wp` and `--setup` the site answers nobody (`utils::wp_guard`), so
    // everything about Nginx, which can take minutes, comes first.
    let split = steps
        .iter()
        .take_while(|step| step.changes_config())
        .count();
    let (of_nginx, others) = steps.split_at(split);
    run_steps(of_nginx, records, |step, before| {
        parts.run_step(step, before)
    });
    let apply = parts.finish_nginx(records);
    run_steps(others, records, |step, before| parts.run_step(step, before));
    let urls = parts.switch_urls(records, apply);
    record(records, UpdatePart::WordpressUrls, urls);
    let setup = parts.run_setup(records, apply);
    record(records, UpdatePart::Setup, setup);
}

/// Sequencing rule of `update`, decoupled from I/O so it is unit-testable.
///
/// Every step runs, even after another failed, except one
/// [`UpdateStep::blocked_by_php_failure`]: it is reported as skipped.
///
/// # Arguments
///
/// * `steps` - The requested steps, in execution order.
/// * `records` - Gets one record per step.
/// * `run` - Runs one step; also gets the records so far.
fn run_steps(
    steps: &[UpdateStep],
    records: &mut Records,
    mut run: impl FnMut(&UpdateStep, &Records) -> StepOutcome,
) {
    for step in steps {
        let php_failed = records.php().is_some_and(StepOutcome::is_missing);
        let outcome = if step.blocked_by_php_failure(php_failed) {
            error_line(
                "✗ Skipping SSL: the PHP version switch failed, so the HTTPS block would not match.",
            );
            StepOutcome::Skipped
        } else {
            run(step, records)
        };
        record(records, UpdatePart::Step(step.clone()), Some(outcome));
    }
}

/// Records a part together with the error lines printed, and what was taken
/// back, since the last one.
///
/// # Arguments
///
/// * `records` - Gets the record.
/// * `part`, `outcome` - What ended, and how; `None` if it did not apply.
fn record(records: &mut Records, part: UpdatePart, outcome: Option<StepOutcome>) {
    let lines = take_error_lines();
    records.add_undone(take_undone());
    if let Some(outcome) = outcome {
        records.push(part, outcome, lines);
    }
}

/// Why `--wp --setup` adds no WordPress after a failure.
const NOBODY_WOULD_FINISH: &str = "✗ Skipping WordPress: an earlier step failed, so --setup would not finish its installation, and anybody could.";

/// The parts as they really are.
struct SiteUpdate<'a> {
    /// The site being updated (built with SSL for `--ssl`, and with the
    /// resolved PHP version).
    config: &'a NginxConfig,
    /// Its Nginx config before any step ran.
    pre_update_config: &'a str,
    /// What the `WordPress` step tells the user to do next.
    next: WpNextSteps,
    /// What `--ssl` means for the URLs; may refuse the `Ssl` step
    /// ([`UrlSwitch::allow_ssl_step`]).
    url_switch: UrlSwitch,
    /// The WordPress setup, until it ran; `None` without `--setup`.
    setup: Option<PreparedSetup>,
    /// Where its logins go.
    login: LoginOutput,
    /// The setup once it ended, for the report.
    ended_setup: Option<EndedSetup>,
    /// The acme.sh registrations from before the `Ssl` step ran it; `None`: it did
    /// not run.
    registrations: Option<EarlierRegistrations>,
    /// The challenge locations that the `Ssl` step added.
    locations: AddedLocations,
    /// See [`needs_ssl_again`].
    needs_ssl_again: bool,
}

impl UpdateParts for SiteUpdate<'_> {
    fn run_step(&mut self, step: &UpdateStep, records: &Records) -> StepOutcome {
        let changed = match step {
            UpdateStep::Php(version) => {
                update_with_php(self.config, *version, validate_nginx_configuration)
            }
            UpdateStep::WordPress(url) => {
                if let Err(error) = refuse_existing_wordpress(self.config) {
                    return StepOutcome::Failed(error);
                }
                if self.setup.is_some() && records.any_missing() {
                    error_line(NOBODY_WOULD_FINISH);
                    return StepOutcome::Skipped;
                }
                // Before the files are there: it can take a while if HTTPS does not work.
                let serves_https = || check_https_now(self.config).is_ok();
                let next = self.next.with_https_if(serves_https);
                let host = NewWordpress(next.access());
                update_with_wordpress(&host, self.config, next, url).map(|()| true)
            }
            UpdateStep::Ssl => self.add_ssl().map(|()| true),
        };
        match changed {
            Ok(true) => StepOutcome::Changed,
            Ok(false) => StepOutcome::Unchanged,
            Err(error) => StepOutcome::Failed(error),
        }
    }

    fn finish_nginx(&mut self, records: &mut Records) -> NginxApply {
        let reload = self.url_switch.reload();
        let site_root = &self.config.root;
        let fallback = self.locations.fallback(self.pre_update_config, site_root);
        // The hints of a skipped setup have a command that does it, too.
        let ssl_rerun = self
            .setup
            .is_none()
            .then(|| ssl_command("sudo e2sp", &self.config.site_name));
        let ssl_rerun = ssl_rerun.as_deref();
        let apply = finish_update(&Host, self.config, &fallback, reload, ssl_rerun, records);
        self.needs_ssl_again = needs_ssl_again(records, apply);
        if has_new_https(records, apply) {
            settle_renewals(self.config);
        } else if apply.succeeded() && self.url_switch.had_https() {
            settle_left_over(self.config);
        }
        apply
    }

    fn switch_urls(&mut self, records: &Records, apply: NginxApply) -> Option<StepOutcome> {
        let run = UpdateRun::collect(records, apply);
        self.url_switch.clone().finish(self.config, run)
    }

    fn run_setup(&mut self, records: &Records, apply: NginxApply) -> Option<StepOutcome> {
        let setup = self.setup.take()?;
        let referenced = ssl_dir_referenced(self.config);
        let https_before = self.config.https_block_in(self.pre_update_config);
        let after = AfterSteps::collect(records, apply, https_before, referenced);
        let ended = setup_after_update(self.config, setup, after, self.login);
        Some(self.ended_setup.insert(ended).outcome())
    }
}

impl SiteUpdate<'_> {
    /// The `--ssl` step.
    ///
    /// # Errors
    ///
    /// Already reported: [`UrlSwitch::allow_ssl_step`], [`check_ssl_fits`],
    /// [`serve_challenges`], [`update_with_ssl`].
    fn add_ssl(&mut self) -> Result<(), StepError> {
        self.url_switch.allow_ssl_step(self.config)?;
        let before = check_ssl_fits(&Host, self.config)?;
        let locations = &mut self.locations;
        serve_challenges(&Host, self.config, locations)?;
        let before = self.registrations.insert(before);
        update_with_ssl(&Host, self.config, before, locations)
    }
}

/// The command that finishes what an earlier `--ssl` could not (pure).
///
/// # Arguments
///
/// * `e2sp` - How to start this program.
/// * `site_name` - The site, a valid name.
fn ssl_command(e2sp: &str, site_name: &str) -> String {
    format!("{e2sp} update {site_name} --ssl")
}

/// Whether Nginx runs an HTTPS block of this update (pure). From then on nothing takes
/// the config back.
fn has_new_https(records: &Records, apply: NginxApply) -> bool {
    apply == NginxApply::Reloaded && records.ssl() == Some(StepOutcome::Changed)
}

/// Prints the update's final status line and returns its outcome, without the
/// report.
///
/// # Arguments
///
/// * `site_name` - The updated site.
/// * `records` - Of the whole run.
///
/// # Errors
///
/// If any part failed: see [`update_error`].
fn update_outcome(site_name: &str, records: &Records) -> Outcome {
    let Some(error) = update_error(records) else {
        out!("✓ Site '{}' updated successfully", site_name);
        return Ok(CommandOutput::default());
    };
    err!("✗ Update of site '{}' finished with errors.", site_name);
    Err(error)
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
    nginx_config: &NginxConfig,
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
fn ssl_dir_referenced(nginx_config: &NginxConfig) -> bool {
    let Some(ssl_root) = &nginx_config.ssl_root else {
        return false;
    };
    fs::read_to_string(&nginx_config.nginx_config_file_path).map_or(true, |config| {
        config_uses_path(&config, ssl_root, NGINX_CONF_PREFIX)
    })
}

/// What only this run can have made, if a step that makes it failed or was taken
/// back, and what nothing uses now: see [`left_behind`].
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `new` - The site's acme.sh registrations that this run made; `None`: it did not
///   ask acme.sh for a certificate.
///
/// # Returns
///
/// The certificate is left out while the config refers to it: acme.sh must go
/// on renewing it then.
fn removable(nginx_config: &NginxConfig, new: Option<&[&AcmeDir]>) -> Vec<Left> {
    let mut removable = vec![Left::Database(create_db_name(&nginx_config.site_name))];
    if let Some(new) = new
        && !ssl_dir_referenced(nginx_config)
    {
        removable.push(Left::SslDirectory);
        removable.extend(new.iter().map(|dir| Left::AcmeRegistration(dir.key_type)));
    }
    removable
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
fn check_existing_managed_site(nginx_config: &NginxConfig) -> Result<(), CommandError> {
    let site_name = &nginx_config.site_name;
    check_name_and_paths(nginx_config)?;
    check_way_to_site(nginx_config)?;
    check_nginx_configuration("updating")?;
    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    if let Some(refusal) = update_refusal(&configs) {
        // `Missing` implies neither own config exists.
        if refusal == UpdateRefusal::Missing {
            check_case_variant(site_name, &config_site_names(NGINX_CONF_D_PATH))?;
        }
        let mut lines = vec![update_refusal_message(site_name, refusal)];
        if refusal == UpdateRefusal::Missing {
            lines.extend(no_config_hint(nginx_config));
        }
        return Err(CommandError::refusal(update_refusal_code(refusal), &lines));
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

/// What to do about a directory of a site that has no config.
///
/// # Arguments
///
/// * `nginx_config` - The site.
///
/// # Returns
///
/// `None` if there is no such directory.
fn no_config_hint(nginx_config: &NginxConfig) -> Option<String> {
    let (site_name, root) = (&nginx_config.site_name, &nginx_config.root);
    fs::symlink_metadata(root).ok()?;
    Some(format!(
        "  '{root}' is there, but no Nginx config: `e2sp delete {site_name}` lists what is left of the site."
    ))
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
/// ([`crate::nginx::overwrite_nginx_file`]) refuses one, so a failed step could not be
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
fn check_regular_config_file(nginx_config: &NginxConfig) -> Result<(), CommandError> {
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

/// [`read_nginx_config_backup`] as a check before the first step.
///
/// # Arguments
///
/// * `nginx_config` - The site about to be updated.
///
/// # Errors
///
/// `filesystem_failed`, printed.
fn read_pre_update_config(nginx_config: &NginxConfig) -> Result<String, CommandError> {
    read_nginx_config_backup(nginx_config).map_err(|()| {
        let text = take_error_lines().join("\n");
        CommandError::new(ErrorCode::FilesystemFailed, SiteState::Unchanged, &text)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::spawn::spawn_site;
    use crate::cli::update_steps::{FAILED, LEFT_MODIFIED, ver, wp_step};
    use crate::nginx::conf_scan::config_references_path;
    use crate::test_support::{e2e_image_or_skip, root_test_lock};
    use crate::utils::acme_dir::KeyType;
    use crate::utils::diag;
    use tempfile::TempDir;

    #[test]
    fn check_regular_config_file_refuses_a_symlink() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap().to_string();
        let config = NginxConfig::new("a.test".into(), root.clone(), root, false);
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

    /// Original contents written to test config files.
    pub(super) const ORIGINAL_CONFIG: &str = "server { listen 80; }\n";

    /// Builds an SSL-enabled config whose `.conf` file lives in `conf_dir`.
    pub(super) fn config_in(conf_dir: &Path) -> NginxConfig {
        NginxConfig::new(
            "example.com".to_string(),
            "/var/www/html".to_string(),
            conf_dir.to_str().expect("utf-8 path").to_string(),
            true,
        )
    }

    /// Creates a temp dir under `/tmp`, the only temp location
    /// `append_to_nginx_file` accepts (macOS' default temp dir is rejected).
    pub(super) fn nginx_writable_tmp() -> TempDir {
        tempfile::Builder::new()
            .prefix("e2sp-commands-test-")
            .tempdir_in("/tmp")
            .expect("create temp dir under /tmp")
    }

    // ===== Order and records of the parts =====

    /// [`run_steps`] with steps that end as `stub` says: the records, the steps
    /// that ran, and the lines of the skipped ones.
    fn steps_with(
        steps: &[UpdateStep],
        stub: impl Fn(&UpdateStep) -> StepOutcome,
    ) -> (Vec<StepOutcome>, Vec<UpdateStep>, Vec<String>) {
        let mut ran = Vec::new();
        let mut records = Records::default();
        run_steps(steps, &mut records, |step, _| {
            ran.push(step.clone());
            stub(step)
        });
        let outcomes = records.steps().map(|(_, outcome)| outcome).collect();
        let lines = records.iter().flat_map(|r| r.lines.clone()).collect();
        (outcomes, ran, lines)
    }

    #[test]
    fn test_fold_runs_every_step_when_php_succeeds() {
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, Some(ver("8.3")));
        let (outcomes, ran, skips) = steps_with(&steps, |_| StepOutcome::Changed);
        assert_eq!(outcomes, vec![StepOutcome::Changed; 3]);
        assert_eq!(ran, steps);
        assert_eq!(skips.len(), 0);
    }

    #[test]
    fn test_fold_skips_ssl_but_runs_wordpress_after_php_failure() {
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, Some(ver("8.3")));
        for php_failure in [FAILED, LEFT_MODIFIED] {
            let (outcomes, ran, skips) = steps_with(&steps, |step| match step {
                UpdateStep::Php(_) => php_failure,
                _ => StepOutcome::Changed,
            });
            let expected = [php_failure, StepOutcome::Skipped, StepOutcome::Changed];
            assert_eq!(outcomes, expected);
            assert_eq!(ran, vec![UpdateStep::Php(ver("8.3")), wp_step()]);
            assert_eq!(skips.len(), 1);
            assert!(skips[0].starts_with("✗ Skipping SSL: "), "{skips:?}");
        }
    }

    #[test]
    fn test_fold_keeps_running_after_non_php_failures() {
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, None);
        let (outcomes, ran, skips) = steps_with(&steps, |_| FAILED);
        assert_eq!(outcomes, vec![FAILED, FAILED]);
        assert_eq!(ran, steps);
        assert_eq!(skips.len(), 0);
    }

    /// A registration must not be moved for a config that Nginx does not run.
    #[test]
    fn https_is_new_only_if_nginx_has_loaded_it() {
        use NginxApply::*;
        let ssl = |outcome| Records::of(&[UpdateStep::Ssl], &[outcome]);
        let changed = ssl(StepOutcome::Changed);
        assert!(has_new_https(&changed, Reloaded));
        for apply in [
            NotNeeded,
            CheckFailed,
            ReloadFailed,
            Restored,
            RestoreFailed,
        ] {
            assert!(!has_new_https(&changed, apply), "{apply:?}");
        }
        for outcome in [StepOutcome::Unchanged, StepOutcome::Undone, FAILED] {
            assert!(!has_new_https(&ssl(outcome), Reloaded), "{outcome:?}");
        }
        assert!(!has_new_https(&Records::default(), Reloaded));
    }

    /// Parts that end as given. Each prints one error line with its name.
    struct FakeParts {
        /// How every step ends.
        step: StepOutcome,
        /// Where Nginx is left, and whether that is recorded as a failure.
        nginx: NginxApply,
        /// How the switch of the URLs ends.
        urls: Option<StepOutcome>,
        /// How the setup ends.
        setup: Option<StepOutcome>,
        /// What the switch and the setup were told: number of records, Nginx.
        told: Vec<(usize, NginxApply)>,
        /// The parts in the order in which they ran.
        ran: Vec<String>,
    }

    impl UpdateParts for FakeParts {
        fn run_step(&mut self, step: &UpdateStep, _: &Records) -> StepOutcome {
            self.ran.push(step.flag());
            error_line(&format!("✗ {}", step.flag()));
            self.step
        }

        fn finish_nginx(&mut self, records: &mut Records) -> NginxApply {
            self.ran.push("nginx".into());
            if !self.nginx.succeeded() {
                let error = StepError::partial(ErrorCode::NginxReloadFailed);
                let lines = vec!["✗ nginx".to_string()];
                records.push(UpdatePart::NginxReload, StepOutcome::Failed(error), lines);
            }
            self.nginx
        }

        fn switch_urls(&mut self, records: &Records, apply: NginxApply) -> Option<StepOutcome> {
            self.told.push((records.iter().count(), apply));
            self.ran.push("urls".into());
            error_line("✗ urls");
            self.urls
        }

        fn run_setup(&mut self, records: &Records, apply: NginxApply) -> Option<StepOutcome> {
            self.told.push((records.iter().count(), apply));
            self.ran.push("setup".into());
            error_line("✗ setup");
            self.setup
        }
    }

    /// Parts that all worked; URLs and setup do not apply.
    fn parts() -> FakeParts {
        FakeParts {
            step: StepOutcome::Changed,
            nginx: NginxApply::Reloaded,
            urls: None,
            setup: None,
            told: vec![],
            ran: vec![],
        }
    }

    /// Between the files of WordPress and its setup anybody could install it, so
    /// nothing about Nginx comes there.
    #[test]
    fn wordpress_comes_after_everything_about_nginx() {
        let mut parts = parts();
        let steps = UpdateStep::requested(Some(DownloadUrl::default()), true, Some(ver("8.3")));
        run_parts(&mut parts, &steps, &mut Records::default());
        // No URLs are switched with `--setup`.
        let expected = ["--php 8.3", "--ssl", "nginx", "--wp", "urls", "setup"];
        assert_eq!(parts.ran, expected);
        take_error_lines();
    }

    /// The outcome of `update --ssl` with `parts`.
    fn outcome_of(parts: &mut FakeParts) -> Outcome {
        let mut records = Records::default();
        run_parts(parts, &[UpdateStep::Ssl], &mut records);
        assert_eq!(
            take_error_lines(),
            [""; 0],
            "none is left for the next part"
        );
        update_outcome("x.com", &records)
    }

    /// A part that failed with `code` and left `state`.
    fn failed_with(code: ErrorCode, state: SiteState) -> StepOutcome {
        StepOutcome::Failed(StepError::undone(code, state))
    }

    /// Each part alone: its code, its state and its own lines reach the error.
    #[test]
    fn a_failure_of_each_part_is_the_error_of_the_update() {
        use ErrorCode::*;
        use SiteState::*;
        assert_eq!(outcome_of(&mut parts()), Ok(CommandOutput::default()));
        let unchanged = || FakeParts {
            step: StepOutcome::Unchanged,
            ..parts()
        };
        let step = |state| FakeParts {
            step: failed_with(SslFailed, state),
            ..parts()
        };
        let urls = |state| FakeParts {
            urls: Some(failed_with(WordpressUrlsFailed, state)),
            ..unchanged()
        };
        let setup = |state| FakeParts {
            setup: Some(failed_with(WordpressSetupFailed, state)),
            ..unchanged()
        };
        let nginx = FakeParts {
            nginx: NginxApply::ReloadFailed,
            ..unchanged()
        };
        for (mut parts, code, state, text) in [
            (step(Unchanged), SslFailed, Unchanged, "✗ --ssl"),
            (step(RolledBack), SslFailed, RolledBack, "✗ --ssl"),
            (step(Partial), SslFailed, Partial, "✗ --ssl"),
            (nginx, NginxReloadFailed, Partial, "✗ nginx"),
            (urls(Unchanged), WordpressUrlsFailed, Unchanged, "✗ urls"),
            (urls(Partial), WordpressUrlsFailed, Partial, "✗ urls"),
            (setup(Unchanged), WordpressSetupFailed, Unchanged, "✗ setup"),
            (setup(Partial), WordpressSetupFailed, Partial, "✗ setup"),
        ] {
            let expected = CommandError::new(code, state, text);
            assert_eq!(outcome_of(&mut parts), Err(expected), "{text}");
        }
    }

    /// The later parts see all records before them, and what became of Nginx.
    #[test]
    fn several_failures_are_one_error_in_the_order_of_the_run() {
        let mut parts = FakeParts {
            nginx: NginxApply::ReloadFailed,
            urls: Some(StepOutcome::Skipped),
            setup: Some(failed_with(ErrorCode::NotWordpress, SiteState::Unchanged)),
            ..parts()
        };
        let text = "✗ nginx\n✗ setup";
        let expected = CommandError::new(ErrorCode::UpdateFailed, SiteState::Partial, text);
        assert_eq!(outcome_of(&mut parts), Err(expected));
        let reload_failed = NginxApply::ReloadFailed;
        assert_eq!(parts.told, [(2, reload_failed), (3, reload_failed)]);
    }

    /// Whatever a step takes back is in the error, also if the part itself has no
    /// record.
    #[test]
    fn the_error_has_what_the_parts_took_back() {
        use crate::cli::outcome::{RollbackStep, StepCode};
        take_undone(); // Of another test, if all run in one thread.
        let mut records = Records::default();
        let undone = [
            RollbackStep::done(StepCode::NginxConfig),
            RollbackStep::failed(StepCode::SslDirectory, "x"),
        ];
        diag::record_undone(undone[0].clone());
        let failed = failed_with(ErrorCode::SslFailed, SiteState::Partial);
        let step = UpdatePart::Step(UpdateStep::Ssl);
        record(&mut records, step, Some(failed));
        diag::record_undone(undone[1].clone());
        record(&mut records, UpdatePart::Setup, None);
        let expected = CommandError::new(ErrorCode::SslFailed, SiteState::Partial, "");
        let expected = expected.with_rollback(undone.to_vec());
        assert_eq!(update_outcome("x.com", &records), Err(expected));
    }

    /// A lost document of a run that may have set passwords says so, after what it
    /// says in any case.
    #[test]
    fn lost_logins_are_added_to_what_is_lost() {
        use crate::cli::setup::end::SetupEnd;
        let output = || CommandOutput {
            if_lost: vec!["  done".to_string()],
            ..CommandOutput::default()
        };
        let with = |end| {
            let ended = EndedSetup::for_tests(end);
            with_lost_logins(output(), Some(&ended)).if_lost
        };
        assert_eq!(with_lost_logins(output(), None), output());
        assert_eq!(with(SetupEnd::Skipped), ["  done"]);
        let finished = with(SetupEnd::Finished);
        assert_eq!(finished[0], "  done");
        assert!(finished[1].contains("generated passwords are lost"));
    }

    // ===== Checks =====

    /// A script whose list of flags is empty must not get a success for a site
    /// that does not exist. The checks after the name need a host with nginx.
    #[test]
    fn an_update_without_a_flag_checks_the_name_too() {
        let refused = update_site("not a name", None, false, None, None).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::InvalidSiteName);
    }

    #[test]
    fn only_a_directory_without_config_gets_the_hint() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let config = NginxConfig {
            root: tmp.path().join("site").to_str().unwrap().into(),
            ..config
        };
        assert_eq!(no_config_hint(&config), None);
        fs::create_dir(&config.root).unwrap();
        let hint = no_config_hint(&config).unwrap();
        assert!(hint.contains(&config.root), "{hint}");
        assert!(hint.contains("`e2sp delete example.com`"), "{hint}");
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
        let relative = "server { ssl_certificate ssl/example.com/fullchain.pem; }";
        fs::write(&config.nginx_config_file_path, relative).unwrap();
        assert!(ssl_dir_referenced(&config));
        let http_only = build_spawn_config("x.com", false, ver("8.5"));
        assert!(!ssl_dir_referenced(&http_only));
    }

    /// `recovery` must neither remove certificates the config refers to, nor stop
    /// their renewals, nor forget a registration from before the run.
    #[test]
    fn only_an_unused_certificate_of_this_run_is_removable() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let write = |text: &str| fs::write(&config.nginx_config_file_path, text).unwrap();
        let database = || Left::Database("wp_example_com".into());
        let [_, new] = &AcmeDir::both(tmp.path(), "example.com");
        // Unreadable: nobody knows.
        assert_eq!(removable(&config, Some(&[new])), [database()]);
        write("# /etc/nginx/ssl/example.com/fullchain.pem");
        assert_eq!(removable(&config, Some(&[new])), [database()]);
        write(ORIGINAL_CONFIG);
        // acme.sh was not asked for one.
        assert_eq!(removable(&config, None), [database()]);
        let directory = || Left::SslDirectory;
        assert_eq!(removable(&config, Some(&[])), [database(), directory()]);
        let registration = Left::AcmeRegistration(KeyType::Ecc);
        let all = [database(), directory(), registration];
        assert_eq!(removable(&config, Some(&[new])), all);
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
            format!(
                "✗ SSL seems to already exist for site '{site}': certificate files are in '{ssl_root}' but its config has no HTTPS block. Cannot update."
            ),
            format!(
                "  If they are left over (e.g. kept by a restored update), remove them, then retry: sudo rm -r {ssl_root}"
            ),
            format!("✗ WordPress seems to already exist for site '{site}'. Cannot update."),
            format!("  Found existing wp-config.php at: {file}"),
        ];
        let expected = CommandError::new(ErrorCode::UpdateFailed, unchanged, &text.join("\n"));
        assert_eq!(both.with_output(CommandOutput::default()), expected);

        let done = update_site(site, None, false, Some(ver("8.1")), None);
        let done = serde_json::to_value(done.unwrap().result).unwrap();
        assert_eq!(
            (&done["php_version"], &done["ssl"]),
            (&"8.1".into(), &false.into())
        );
        assert_eq!(done["steps"][0]["status"], "changed");
    }
}
