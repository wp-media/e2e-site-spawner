//! `delete`: checks everything first (`check_delete`), then removes whatever
//! carries the site's name, one step after the other. A failed step stops
//! nothing: the others still run, and the end reports it.
//!
//! What the `--json` document says for each ending:
//! `docs/plans/json-output.md`, J4.2.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use colored::*;

use crate::cli::catch_up::catch_up;
use crate::cli::commands::{
    check_case_variant, check_name_and_paths, check_way_to_site, unmanaged_refusal,
};
use crate::cli::outcome::{
    CommandError, CommandOutput, DeleteReport, ErrorCode, KeepReason, Outcome, Report, SiteState,
    StepCode, StepReport, StepStatus,
};
use crate::cli::recovery::RELOAD_NGINX;
use crate::cli::setup::update::shell_quote;
use crate::constants::{NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::conf_scan::{
    DbDrop, case_variants, config_site_names, db_drop_decision, site_may_use_db,
};
use crate::nginx::config::{
    ConfigCheckError, NginxConfig, dump_nginx_configuration, validate_nginx_configuration,
};
use crate::nginx::dir_use::dir_users;
use crate::nginx::managed::{ConfigRole, DeleteDecision, SiteConfigs, delete_decision};
use crate::nginx::temp_files::temp_files_of;
use crate::nginx::{ReloadError, reload_nginx, reload_nginx_quietly};
use crate::utils::acme_dir::AcmeDir;
use crate::utils::db::DroppedDatabase;
use crate::utils::leftovers::{
    Leftover, NoConfigDelete, find_leftovers, no_config_delete_decision,
};
use crate::utils::ssl::{self, remove_registration};
use crate::utils::term::{err, out, out_part};
use crate::utils::trust::ROOT_UID;
use crate::utils::{db, sites};

/// Deletes a site: its directory, its managed nginx configs (active and
/// deactivated), its acme.sh registration, SSL directory and database, all of
/// them found by the site's name. **Cannot be undone.**
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `force` - `--force`: when the site has no e2sp config, remove its
///   leftovers anyway. Never overrides any other refusal.
///
/// # Returns
///
/// A [`DeleteReport`]. That nothing of the site exists is no error; nginx is
/// reloaded all the same, as an interrupted earlier run may not have done it.
///
/// # Errors
///
/// Printed. Before any change, see [`check_delete`]. Later, `partial`, with the
/// report: a step failed, or nginx did not take the change over (see
/// [`failure`]).
pub fn delete_site(site_name: &str, force: bool) -> Outcome {
    out!("Preparing to delete site: {site_name}");
    let nginx_config = NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        true, // Assume SSL might be present
    );
    check_nginx_before_delete()?;
    check_name_and_paths(&nginx_config)?;
    check_way_to_site(&nginx_config)?;
    let site = Site::inspect(nginx_config);
    let (existed, steps, lost) = match check_delete(&site, force)? {
        Checked::Remove(approved) => {
            let mut steps = remove_everything(&site, &approved);
            let nginx = load_without_site(site_name, any_failed(&steps));
            steps.extend(nginx);
            let lost = format!("  Site '{site_name}' was deleted.");
            (true, steps, lost)
        }
        Checked::Nothing(shared) => {
            let lost = format!("  Site '{site_name}' did not exist; nothing was changed.");
            (false, finish_absent_site(&site, &shared), lost)
        }
    };
    match failure(&site, &steps) {
        None => Ok(output(site_name, existed, steps, lost)),
        Some(error) => Err(error.with_output(output(site_name, existed, steps, String::new()))),
    }
}

/// The command's output around its [`DeleteReport`].
///
/// # Arguments
///
/// * `site_name`, `existed`, `steps` - The report.
/// * `if_lost` - What stderr says if the document is lost; empty: nothing.
fn output(
    site_name: &str,
    existed: bool,
    steps: Vec<StepReport>,
    if_lost: String,
) -> CommandOutput {
    let if_lost = Some(if_lost).filter(|line| !line.is_empty());
    CommandOutput {
        result: Some(Report::Delete(DeleteReport {
            site: site_name.to_string(),
            existed,
            steps,
        })),
        if_lost: if_lost.into_iter().collect(),
        ..CommandOutput::default()
    }
}

/// What the checks and the removal know about the site.
struct Site {
    /// Its name and paths; the SSL directory is always set.
    nginx: NginxConfig,
    /// Its configs, as found before any change.
    configs: SiteConfigs,
    /// Site names of every config in `conf.d`: guards shared database names
    /// and letter-case variants.
    configured: Result<Vec<String>, String>,
}

impl Site {
    /// Looks at the configs on the disk.
    fn inspect(nginx: NginxConfig) -> Self {
        Self {
            configs: SiteConfigs::inspect(&nginx.nginx_config_file_path),
            configured: config_site_names(NGINX_CONF_D_PATH),
            nginx,
        }
    }

    /// Its name.
    fn name(&self) -> &str {
        &self.nginx.site_name
    }

    /// The temporary files of its config that a killed run left. None if `conf.d`
    /// cannot be read: `delete` fails or refuses for that anyway, as it then
    /// cannot tell who uses the database.
    fn temp_configs(&self) -> Vec<PathBuf> {
        let config = Path::new(&self.nginx.nginx_config_file_path);
        temp_files_of(config, ROOT_UID).unwrap_or_default()
    }
}

/// The answer of [`check_delete`].
enum Checked {
    /// Nothing of the site exists. The leftovers can only be a database that
    /// belongs to another site ([`Leftover::SharedDatabase`]).
    Nothing(Vec<Leftover>),
    /// The site, or its leftovers, may be removed.
    Remove(Approved),
}

/// What [`check_delete`] found out for the removal.
struct Approved {
    /// The managed configs to remove; none for leftovers.
    configs: Vec<ConfigRole>,
    /// The domain's acme.sh registrations: up to one per type of key.
    registrations: Vec<AcmeDir>,
}

/// Refuses unless `nginx -t` passes: nginx must be reloaded afterwards.
///
/// # Errors
///
/// `nginx_invalid`, printed.
fn check_nginx_before_delete() -> Result<(), CommandError> {
    out_part!("Validating Nginx configuration...");
    validate_nginx_configuration().map_err(|e| {
        out!("{}", " failed".bright_red());
        let lines = [
            "✗ Nginx configuration validation failed before deletion.".to_string(),
            "Make sure Nginx configuration is okay before deleting a site, since nginx reloads is required.".to_string(),
            format!("Nginx error: \n{e}"),
        ];
        CommandError::refusal(ErrorCode::NginxInvalid, &lines)
    })?;
    out!("{}", " ok".bright_green());
    Ok(())
}

/// Decides, before anything is removed, whether the site may be deleted.
///
/// acme.sh is asked once: after the files-in-use check for a managed site;
/// without a config, after the letter-case check, as the list of leftovers
/// needs the answer.
///
/// # Arguments
///
/// * `site` - The site.
/// * `force` - `delete --force` was given.
///
/// # Returns
///
/// What to do; nothing is printed about it yet.
///
/// # Errors
///
/// `site_not_managed` (a config of the site is not e2sp's), or the error of
/// [`check_dirs_unused_elsewhere`], [`check_acme_registration`] or
/// [`check_leftovers_forced`]; printed.
fn check_delete(site: &Site, force: bool) -> Result<Checked, CommandError> {
    match delete_decision(&site.configs) {
        DeleteDecision::Proceed(configs) => {
            check_dirs_unused_elsewhere(site.name(), &site.nginx)?;
            let registrations = ssl::registrations_if_installed(site.name());
            let registrations = check_acme_registration(site.name(), registrations)?;
            Ok(Checked::Remove(Approved {
                configs,
                registrations,
            }))
        }
        DeleteDecision::RefuseUnmanaged(role) => {
            let lines = unmanaged_refusal(site.name(), "delete", site.configs.path(role));
            Err(CommandError::refusal(ErrorCode::SiteNotManaged, &lines))
        }
        DeleteDecision::NoConfig => {
            check_leftovers_forced(site.name(), &site.nginx, &site.configured, force)
        }
    }
}

/// Runs every removal step, whether or not an earlier one failed.
///
/// # Arguments
///
/// * `site` - The site.
/// * `approved` - From [`check_delete`].
///
/// # Returns
///
/// One entry per step, in order.
fn remove_everything(site: &Site, approved: &Approved) -> Vec<StepReport> {
    let mut steps = vec![report_delete_step(
        Removal::SiteDirectory,
        "Attempting to delete site resources",
        remove_site_dir_step(&site.nginx.root),
    )];
    steps.extend(remove_site_configs(&site.configs, &approved.configs));
    steps.extend(remove_temp_configs(&site.temp_configs()));
    steps.push(report_delete_step(
        Removal::AcmeRegistration,
        "Attempting to remove site from acme (Deactivate SSL renewal)",
        unregister_acme_step(&approved.registrations),
    ));
    steps.push(report_delete_step(
        Removal::SslDirectory,
        "Attempting to remove SSL files",
        remove_ssl_dir_step(site.nginx.ssl_root.as_deref()),
    ));
    let db_name = db::create_db_name(site.name());
    steps.push(report_delete_step(
        Removal::Database,
        &format!("Attempting to drop database '{db_name}'"),
        drop_database_step(site.name(), &db_name, &site.configured),
    ));
    steps
}

/// Whether a step failed.
fn any_failed(steps: &[StepReport]) -> bool {
    steps.iter().any(|step| step.status() == StepStatus::Failed)
}

/// Makes nginx drop the site, unless the configuration is not valid now, and
/// prints how the run ended if it did not work.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `step_failed` - A removal step failed.
///
/// # Returns
///
/// The entry of a failed `nginx -t` or reload; `None` if nginx was reloaded.
fn load_without_site(site_name: &str, step_failed: bool) -> Option<StepReport> {
    if let Err(e) = validate_nginx_configuration() {
        let lines = after_delete_check_lines(site_name, &e, step_failed);
        err!("{}", lines.join("\n"));
        return Some(config_failed(site_name, &e));
    }
    if let Err(e) = reload_nginx() {
        err!("✗ Failed to reload Nginx: {e}");
        return Some(reload_failed(&e));
    }
    if step_failed {
        err!("{}", partial_delete_message(site_name));
    }
    None
}

/// Ends the `delete` of a site of which nothing exists, after an earlier run that
/// may have been killed: temporary files of its config are removed, a grant left by
/// its database is revoked, and nginx, which may still serve the site from memory,
/// is reloaded ([`catch_up`]).
///
/// # Arguments
///
/// * `site` - The site.
/// * `shared` - From [`Checked::Nothing`].
///
/// # Returns
///
/// An entry for the config if there were temporary files, one for the database if
/// it is kept or left a grant, and one if nginx was not reloaded.
fn finish_absent_site(site: &Site, shared: &[Leftover]) -> Vec<StepReport> {
    let site_name = site.name();
    let swept = sweep_temp_configs(&site.temp_configs());
    let mut steps: Vec<StepReport> = swept.iter().map(config_entry).collect();
    steps.extend(shared.iter().filter_map(kept_leftover));
    let revoked = revoke_leftover_grant(site);
    steps.extend(revoked.iter().map(|done| done.report(StepCode::Database)));
    let problem = format!(
        "Site '{site_name}' does not exist, but Nginx could not be reloaded and may still serve it."
    );
    let nginx = (validate_nginx_configuration, reload_nginx_quietly);
    if let Err(failed) = catch_up(&problem, nginx) {
        let step = StepCode::NginxReload;
        steps.push(StepReport::failed(step, failed.code, &failed.text));
        return steps;
    }
    if any_failed(&steps) {
        err!("{}", partial_delete_message(site_name));
        return steps;
    }
    out!("✓ Site '{site_name}' does not exist; nothing to delete.");
    for leftover in shared {
        out!("  Note: {leftover}.");
    }
    let done = swept.iter().flatten().chain(&revoked);
    done.filter_map(StepDone::note)
        .for_each(|note| out!("  Note: {note}"));
    steps
}

/// Removes the temporary files of a config that does not exist itself.
///
/// # Arguments
///
/// * `files` - From [`Site::temp_configs`].
///
/// # Returns
///
/// `None` without files. They do not make the config `removed`, as it was not
/// there; the note names them.
///
/// # Errors
///
/// Why a file could not be removed, printed.
fn sweep_temp_configs(files: &[PathBuf]) -> Option<Result<StepDone, String>> {
    let first = files.first()?;
    let (dir, count) = (first.parent().unwrap_or(first).display(), files.len());
    let failures: Vec<String> = files
        .iter()
        .filter_map(|file| remove_temp_config(file).err())
        .collect();
    if failures.is_empty() {
        let note = format!(
            "The Nginx configuration was gone already; {count} temporary file(s) that an interrupted run had left in {dir} were removed."
        );
        return Some(Ok(StepDone::absent(note)));
    }
    let failures = failures.join("\n");
    err!("✗ {failures}");
    Some(Err(failures))
}

/// Removes one temporary config file.
///
/// # Errors
///
/// The message, without `✗`.
fn remove_temp_config(file: &Path) -> Result<(), String> {
    let path = file.display();
    fs::remove_file(file)
        .map_err(|e| format!("Failed to remove temporary Nginx configuration file '{path}': {e}"))
}

/// The document's entry of [`sweep_temp_configs`].
fn config_entry(swept: &Result<StepDone, String>) -> StepReport {
    let removal = Removal::NginxConfig;
    match swept {
        Ok(done) => done.report(removal.step()),
        Err(e) => StepReport::failed(removal.step(), removal.failure_code(), e),
    }
}

/// Revokes the grant that an earlier `delete`, killed after its `DROP DATABASE`,
/// left for a site of which nothing else exists. Never touches a name that
/// another site may use.
///
/// # Arguments
///
/// * `site` - The site.
///
/// # Returns
///
/// The outcome of the database step; `None` if there was no such grant.
fn revoke_leftover_grant(site: &Site) -> Option<StepDone> {
    let db_name = db::create_db_name(site.name());
    db::validate_db_name(&db_name).ok()?;
    match db_drop_decision(site.name(), &site.configured, site_may_use_db) {
        DbDrop::Drop => {
            db::revoke_orphaned_grant(&db_name).then(|| absent_database(&db_name, true))
        }
        DbDrop::KeepShared(_) | DbDrop::KeepUnknown(_) => None,
    }
}

/// The entry of a leftover that `delete` keeps for another site; `None` for any
/// other.
fn kept_leftover(leftover: &Leftover) -> Option<StepReport> {
    match leftover {
        Leftover::SharedDatabase { name, sites } => {
            Some(kept_for_other_sites(name, sites).report(StepCode::Database))
        }
        _ => None,
    }
}

/// The entry of a final `nginx -t` that did not succeed.
fn config_failed(site_name: &str, error: &ConfigCheckError) -> StepReport {
    let text = after_delete_check_lines(site_name, error, false).join("\n");
    StepReport::failed(StepCode::NginxReload, ErrorCode::NginxConfigFailed, &text)
}

/// The entry of a failed reload, with nginx's output, which is already printed.
fn reload_failed(error: &ReloadError) -> StepReport {
    let text = format!("Failed to reload Nginx: {}", error.with_output());
    StepReport::failed(StepCode::NginxReload, ErrorCode::NginxReloadFailed, &text)
}

/// The error of a `delete` in which something failed, by the table in
/// `docs/plans/json-output.md`, J4.2; the text for people is already printed.
///
/// # Arguments
///
/// * `site` - The site, as found before the removal.
/// * `steps` - Every step, a failed `nginx_reload` last.
///
/// # Returns
///
/// `None` if no step failed.
fn failure(site: &Site, steps: &[StepReport]) -> Option<CommandError> {
    let failed: Vec<&StepReport> = steps
        .iter()
        .filter(|step| step.status() == StepStatus::Failed)
        .collect();
    let nginx = failed
        .iter()
        .find(|step| step.step() == StepCode::NginxReload)
        .and_then(|step| step.error_code());
    let removals_failed = failed.len() > usize::from(nginx.is_some());
    let mut text: Vec<String> = failed.iter().map(|step| step.text()).collect();
    let code = if removals_failed {
        text.insert(0, partial_delete_summary(site.name()));
        ErrorCode::DeleteIncomplete
    } else {
        nginx?
    };
    let rerun = (removals_failed && rerun_is_accepted(site, steps))
        .then(|| rerun_command(&own_command(), site.name()));
    Some(
        CommandError::new(code, SiteState::Partial, &text.join("\n"))
            .with_recovery(recovery(nginx, rerun)),
    )
}

/// The commands that finish an incomplete `delete` (pure).
///
/// # Arguments
///
/// * `nginx` - Why nginx was not reloaded; `None` if it was.
/// * `rerun` - The command that removes the rest, if a removal failed.
///
/// # Returns
///
/// Nothing if the nginx configuration is broken: a person must repair it first,
/// as every e2sp command refuses to work until then.
fn recovery(nginx: Option<ErrorCode>, rerun: Option<String>) -> Vec<String> {
    let reload = match nginx {
        Some(ErrorCode::NginxConfigFailed) => return Vec::new(),
        Some(_) => Some(RELOAD_NGINX.to_string()),
        None => None,
    };
    rerun.into_iter().chain(reload).collect()
}

/// Whether `delete --force` will act on what is left. If not, a person must look:
///
/// - the site directory cannot be reached or is refused, as it may be somebody
///   else's ([`sites::may_remove_site`]);
/// - without a config of its own, a name that differs from a configured one only in
///   letter case is always refused ([`check_leftovers_forced`]).
///
/// # Arguments
///
/// * `site` - The site, as found before the removal.
/// * `steps` - The steps of this run.
fn rerun_is_accepted(site: &Site, steps: &[StepReport]) -> bool {
    let has_config = steps
        .iter()
        .any(|step| step.step() == StepCode::NginxConfig && step.status() == StepStatus::Failed);
    let configured = site.configured.as_deref().unwrap_or_default();
    sites::may_remove_site(&site.nginx.root)
        && (has_config || case_variants(site.name(), configured).is_empty())
}

/// The shell command that removes what is left of the site. `--force` is only
/// needed, and only matters, once its config is gone.
///
/// # Arguments
///
/// * `e2sp` - From [`own_command`].
/// * `site_name` - The site, a valid name.
fn rerun_command(e2sp: &str, site_name: &str) -> String {
    format!("{e2sp} delete {site_name} --force")
}

/// The word that starts this very program in a shell of the same user. For
/// `recovery`.
pub(super) fn own_command() -> String {
    let path = std::env::var_os("PATH").unwrap_or_default();
    command_word(std::env::current_exe().ok(), &path)
}

/// `e2sp` if that starts `program`, else its quoted path (pure, apart from
/// looking at the files).
///
/// # Arguments
///
/// * `program` - Path of the program. If it is unknown or gone (e.g. replaced
///   by an upgrade meanwhile), `e2sp` is the best guess.
/// * `search_path` - `PATH`.
fn command_word(program: Option<PathBuf>, search_path: &OsStr) -> String {
    const NAME: &str = "e2sp";
    let real = |path: &Path| fs::canonicalize(path).ok();
    let found = std::env::split_paths(search_path)
        .map(|dir| dir.join(NAME))
        .find(|path| path.is_file());
    let program = program.filter(|program| program.is_file());
    match program.as_deref().and_then(Path::to_str) {
        Some(path) if found.and_then(|found| real(&found)) != real(Path::new(path)) => {
            shell_quote(path)
        }
        _ => NAME.to_string(),
    }
}

/// Stops acme.sh renewals for a site being deleted.
///
/// How the domain is registered was found out before anything was removed
/// ([`acme_delete_decision`]), so a host without a usable acme.sh never gets
/// here with a registration. acme.sh's own "not issued" / "already removed"
/// answers are tolerated (acme.sh releases without `--info` fall back to a
/// layout guess that may miss).
///
/// # Arguments
///
/// * `registrations` - The domain's registrations, all of which are removed.
///
/// # Returns
///
/// * `Ok(true)` - The domain was unregistered
/// * `Ok(false)` - The domain was not registered
///
/// # Errors
///
/// `acme.sh --remove` could not be run or failed; the others were still removed.
fn unregister_deleted_site_from_acme(registrations: &[AcmeDir]) -> Result<bool, String> {
    let mut removed = false;
    let mut errors = Vec::new();
    for registration in registrations {
        match remove_registration(registration) {
            Ok(()) => removed = true,
            // Gone meanwhile, or acme.sh says so (in words that depend on its release).
            Err(e) if !registration.is_registered() || is_acme_not_registered_error(&e) => {}
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(removed)
    } else {
        Err(errors.join("\n"))
    }
}

/// Decides, before `delete` removes anything, whether the domain's acme.sh
/// registrations can be handled (pure).
///
/// `registrations` comes from
/// [`crate::utils::ssl::registrations_if_installed`], which fails
/// when a registration exists on disk but acme.sh is missing or untrusted
/// (or acme.sh could not be run). Refusing then, instead of failing the
/// acme step after the site was removed, keeps a re-run possible: a partial
/// delete would leave only leftovers that a plain re-run refuses. `--force`
/// does not bypass this: it would leave a renewal behind for a removed site.
///
/// # Arguments
///
/// * `site_name` - The site being deleted.
/// * `registrations` - Those of the domain, or why they are unknown or
///   unhandleable.
///
/// # Returns
///
/// * `Ok(Vec)` - Proceed; the registrations
/// * `Err(lines)` - The refusal (nothing was changed)
fn acme_delete_decision(
    site_name: &str,
    registrations: Result<Vec<AcmeDir>, String>,
) -> Result<Vec<AcmeDir>, Vec<String>> {
    registrations.map_err(|e| {
        vec![
            format!("✗ Cannot delete site '{site_name}': {e}"),
            format!(
                "  Nothing was changed (--force does not bypass this); once acme.sh is fixed or the domain unregistered, re-run: e2sp delete {site_name}"
            ),
        ]
    })
}

/// Whether an `acme.sh --remove` error only says the domain is not
/// registered (never issued, or already removed).
///
/// # Arguments
///
/// * `error` - The error from [`remove_registration`].
///
/// # Returns
///
/// `true` for acme.sh's "is not an issued domain" / "has already been
/// removed" messages.
fn is_acme_not_registered_error(error: &str) -> bool {
    error.contains("is not an issued domain") || error.contains("has already been removed")
}

/// Handles `delete` of a site name with no e2sp config
/// ([`no_config_delete_decision`]): finds that nothing of it exists,
/// refuses its leftovers unless `force`, and lets `delete` remove them when
/// `force` is set and [`check_acme_registration`] allows it.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `nginx_config` - Its paths (root, SSL dir).
/// * `configured` - Site names of every config in `conf.d`.
/// * `force` - `delete --force` was given.
///
/// # Returns
///
/// What to do. acme.sh is asked for the registrations once, after the
/// letter-case refusal, and shared with the leftovers list.
///
/// # Errors
///
/// `leftovers_found`, `name_conflict`, or the error of
/// [`check_dirs_unused_elsewhere`] or [`check_acme_registration`]; printed.
///
/// A config whose name differs only in letter case (a site created before
/// names were lowercased) always refuses, `force` or not: e2sp never acts
/// on it.
fn check_leftovers_forced(
    site_name: &str,
    nginx_config: &NginxConfig,
    configured: &Result<Vec<String>, String>,
    force: bool,
) -> Result<Checked, CommandError> {
    check_case_variant(site_name, configured)?;
    let registrations = ssl::registrations_if_installed(site_name);
    let leftovers = find_leftovers(
        site_name,
        &nginx_config.root,
        nginx_config.ssl_root.as_deref(),
        &db::create_db_name(site_name),
        configured,
        registrations
            .as_ref()
            .map(|found| !found.is_empty())
            .map_err(String::clone),
    );
    match no_config_delete_decision(&leftovers, force) {
        NoConfigDelete::NothingToDelete => Ok(Checked::Nothing(leftovers)),
        NoConfigDelete::Refuse => Err(CommandError::refusal(
            ErrorCode::LeftoversFound,
            &leftovers_refusal(site_name, &leftovers),
        )),
        NoConfigDelete::CleanLeftovers => {
            check_dirs_unused_elsewhere(site_name, nginx_config)?;
            let registrations = check_acme_registration(site_name, registrations)?;
            out!(
                "⚠ Site '{site_name}' has no e2sp Nginx config; removing its leftovers (--force)."
            );
            Ok(Checked::Remove(Approved {
                configs: Vec::new(),
                registrations,
            }))
        }
    }
}

/// [`acme_delete_decision`] with its refusal as an error (nothing changed).
///
/// # Arguments
///
/// * `site_name` - The site being deleted.
/// * `registrations` - From [`crate::utils::ssl::registrations_if_installed`].
///
/// # Returns
///
/// The registrations.
///
/// # Errors
///
/// `acme_unavailable`, printed.
fn check_acme_registration(
    site_name: &str,
    registrations: Result<Vec<AcmeDir>, String>,
) -> Result<Vec<AcmeDir>, CommandError> {
    acme_delete_decision(site_name, registrations)
        .map_err(|lines| CommandError::refusal(ErrorCode::AcmeUnavailable, &lines))
}

/// Message for `delete` refusing leftovers of a site without an e2sp config.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `leftovers` - What was found (non-empty).
fn leftovers_refusal(site_name: &str, leftovers: &[Leftover]) -> Vec<String> {
    let mut lines = vec![format!(
        "✗ Site '{site_name}' does not exist (no e2sp Nginx config), but leftovers were found:"
    )];
    lines.extend(leftovers.iter().map(|l| format!("  - {l}")));
    lines
        .push("  They may belong to a site e2sp does not manage; nothing was changed.".to_string());
    lines.push(format!(
        "  To remove them anyway: e2sp delete {site_name} --force"
    ));
    lines
}

/// Result of one successful `delete` step.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StepDone {
    /// The resource was removed.
    Removed,
    /// There was nothing to remove, as the (`✓`) line says, if any.
    Absent(Option<String>),
    /// The resource is, or may be, there, and is kept on purpose for the reason
    /// the (`✓`) line explains.
    Kept(KeepReason, String),
}

impl StepDone {
    /// [`Self::Removed`] or [`Self::Absent`], by whether something was there.
    fn by_presence(existed: bool) -> Self {
        if existed {
            Self::Removed
        } else {
            Self::Absent(None)
        }
    }

    /// [`Self::Absent`] with a line that says so.
    fn absent(note: impl Into<String>) -> Self {
        Self::Absent(Some(note.into()))
    }

    /// The line for people, if any.
    fn note(&self) -> Option<&str> {
        match self {
            Self::Removed => None,
            Self::Absent(note) => note.as_deref(),
            Self::Kept(_, note) => Some(note),
        }
    }

    /// The document's entry for `step`.
    fn report(&self, step: StepCode) -> StepReport {
        match self {
            Self::Removed => StepReport::removed(step),
            Self::Absent(note) => StepReport::absent(step, note.as_deref().unwrap_or("")),
            Self::Kept(reason, note) => StepReport::kept(step, *reason, note),
        }
    }
}

/// A part of a site that `delete` removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// The site directory.
    SiteDirectory,
    /// A config file.
    NginxConfig,
    /// The acme.sh registration.
    AcmeRegistration,
    /// The SSL directory.
    SslDirectory,
    /// The database and its grant.
    Database,
}

impl Removal {
    /// Its name in the document.
    fn step(self) -> StepCode {
        match self {
            Self::SiteDirectory => StepCode::SiteDirectory,
            Self::NginxConfig => StepCode::NginxConfig,
            Self::AcmeRegistration => StepCode::AcmeRegistration,
            Self::SslDirectory => StepCode::SslDirectory,
            Self::Database => StepCode::Database,
        }
    }

    /// The error code if it cannot be removed.
    fn failure_code(self) -> ErrorCode {
        match self {
            Self::SiteDirectory | Self::NginxConfig | Self::SslDirectory => {
                ErrorCode::FilesystemFailed
            }
            Self::AcmeRegistration => ErrorCode::SslFailed,
            Self::Database => ErrorCode::DatabaseFailed,
        }
    }
}

/// Prints `label...` and the step's outcome (`ok` / `failed` plus a `✓`
/// note or `✗` error), in `delete`'s output style.
///
/// # Arguments
///
/// * `removal` - The part of the site it removes.
/// * `label` - What the step does, e.g. `Attempting to remove SSL files`.
/// * `result` - The step's outcome; `Err` holds the `✗` message.
///
/// # Returns
///
/// The document's entry.
fn report_delete_step(
    removal: Removal,
    label: &str,
    result: Result<StepDone, String>,
) -> StepReport {
    out_part!("{label}...");
    match result {
        Ok(done) => {
            out!("{}", " ok".bright_green());
            if let Some(note) = done.note() {
                out!("✓ {note}");
            }
            done.report(removal.step())
        }
        Err(e) => {
            out!("{}", " failed".bright_red());
            err!("✗ {e}");
            StepReport::failed(removal.step(), removal.failure_code(), &e)
        }
    }
}

/// `delete`'s first step: removes the site directory.
///
/// # Arguments
///
/// * `root` - The site directory.
fn remove_site_dir_step(root: &str) -> Result<StepDone, String> {
    sites::remove_site_directory(root)
        .map(StepDone::by_presence)
        .map_err(|e| format!("Failed to remove site directory: {e}"))
}

/// Removes a site's managed config files during `delete` (continues on
/// failure, like the other `delete` steps).
///
/// # Arguments
///
/// * `configs` - The site's inspected configs.
/// * `roles` - The managed configs to remove ([`delete_decision`]); empty
///   when the site has no config.
///
/// # Returns
///
/// One entry per config, or a single one if there is none.
fn remove_site_configs(configs: &SiteConfigs, roles: &[ConfigRole]) -> Vec<StepReport> {
    if roles.is_empty() {
        let note = "No Nginx configuration found, skipping removal.";
        return vec![report_delete_step(
            Removal::NginxConfig,
            "Attempting to remove Nginx configuration",
            Ok(StepDone::absent(note)),
        )];
    }
    let remove = |role: &ConfigRole| {
        let path = configs.path(*role);
        let result = sites::remove_file(path)
            .map(|()| StepDone::Removed)
            .map_err(|e| format!("Failed to remove Nginx configuration file: {e}"));
        let label = format!("Attempting to remove Nginx configuration '{path}'");
        report_delete_step(Removal::NginxConfig, &label, result)
    };
    roles.iter().map(remove).collect()
}

/// Removes the temporary files of a site's config, which hold a copy of it.
///
/// # Arguments
///
/// * `files` - From [`Site::temp_configs`].
///
/// # Returns
///
/// One entry per file, like for a config.
fn remove_temp_configs(files: &[PathBuf]) -> Vec<StepReport> {
    let remove = |file: &PathBuf| {
        let path = file.display();
        let label = format!("Attempting to remove temporary Nginx configuration '{path}'");
        let result = remove_temp_config(file).map(|()| StepDone::Removed);
        report_delete_step(Removal::NginxConfig, &label, result)
    };
    files.iter().map(remove).collect()
}

/// `delete`'s acme.sh step: stops renewals (see
/// [`unregister_deleted_site_from_acme`]).
///
/// # Arguments
///
/// * `registrations` - From [`acme_delete_decision`].
fn unregister_acme_step(registrations: &[AcmeDir]) -> Result<StepDone, String> {
    match unregister_deleted_site_from_acme(registrations) {
        Ok(true) => Ok(StepDone::Removed),
        Ok(false) => Ok(StepDone::absent(
            "Site is not registered with acme, skipping removal.",
        )),
        Err(e) => Err(format!("Failed to remove site from acme: {e}")),
    }
}

/// `delete`'s SSL step: removes the SSL directory if there is one.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory, if known.
fn remove_ssl_dir_step(ssl_root: Option<&str>) -> Result<StepDone, String> {
    let absent = || StepDone::absent("No SSL directory found, skipping removal.");
    let Some(dir) = ssl_root else {
        return Ok(absent());
    };
    match sites::remove_directory_if_present(dir) {
        Ok(true) => Ok(StepDone::Removed),
        Ok(false) => Ok(absent()),
        Err(e) => Err(format!("Failed to remove SSL directory: {e}")),
    }
}

/// `delete`'s database step: drops `db_name` unless another configured site
/// that may use a database (not a proven static site, see
/// [`site_may_use_db`]) maps to the same name ([`db_drop_decision`]) or that
/// cannot be checked. A name no database can have (a static site with a very
/// long name) means there is none.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `db_name` - Its database name.
/// * `configured` - Site names of every config in `conf.d`.
fn drop_database_step(
    site_name: &str,
    db_name: &str,
    configured: &Result<Vec<String>, String>,
) -> Result<StepDone, String> {
    if let Err(e) = db::validate_db_name(db_name) {
        return Ok(StepDone::absent(format!(
            "No database to drop: '{db_name}' cannot exist ({e})."
        )));
    }
    match db_drop_decision(site_name, configured, site_may_use_db) {
        DbDrop::Drop => db::drop_database_if_present(db_name)
            .map(|dropped| match dropped {
                DroppedDatabase::Dropped => StepDone::Removed,
                DroppedDatabase::Absent { grant_revoked } => {
                    absent_database(db_name, grant_revoked)
                }
            })
            .map_err(|e| format!("Failed to drop database '{db_name}': {e}")),
        DbDrop::KeepShared(sites) => Ok(kept_for_other_sites(db_name, &sites)),
        DbDrop::KeepUnknown(e) => Err(format!(
            "Database '{db_name}' not dropped: cannot check which sites use it: {e}"
        )),
    }
}

/// The database `db_name` that was not there. A grant on its name that had to be
/// revoked does not make it `removed`: no data was there.
fn absent_database(db_name: &str, grant_revoked: bool) -> StepDone {
    if grant_revoked {
        StepDone::absent(format!(
            "Database '{db_name}' was gone already; the grant left on its name was revoked."
        ))
    } else {
        StepDone::Absent(None)
    }
}

/// The database `db_name`, kept because the other `sites` use it.
fn kept_for_other_sites(db_name: &str, sites: &[String]) -> StepDone {
    let sites = sites.join("', '");
    let note = format!("Database '{db_name}' is used by site '{sites}'; not dropped.");
    StepDone::Kept(KeepReason::UsedByOtherSite, note)
}

/// A directory `delete` would remove, and the other configs that use it
/// ([`dir_users`]; `Err` when that could not be checked).
type DirUse = (String, Result<Vec<String>, String>);

/// Refuses, before any change, when another config uses the site root or
/// SSL directory `delete` would remove, or that cannot be checked (fail
/// closed): removing it would break that config (a missing certificate
/// fails `nginx -t`) after the database was already dropped. Checks
/// everything nginx loads (`nginx -T`: includes, `sites-enabled`, paths
/// relative to `/etc/nginx`) plus the `conf.d` configs, deactivated ones
/// included.
///
/// # Arguments
///
/// * `site_name` - The site (its own configs are ignored).
/// * `nginx_config` - Its paths (root, SSL dir, active config).
///
/// # Errors
///
/// `files_in_use`, printed.
fn check_dirs_unused_elsewhere(
    site_name: &str,
    nginx_config: &NginxConfig,
) -> Result<(), CommandError> {
    let dirs: Vec<&str> = [
        Some(nginx_config.root.as_str()),
        nginx_config.ssl_root.as_deref(),
    ]
    .into_iter()
    .flatten()
    // Only what exists would be removed (a dangling symlink counts).
    .filter(|dir| fs::symlink_metadata(dir).is_ok())
    .collect();
    if dirs.is_empty() {
        return Ok(());
    }
    let dump = dump_nginx_configuration();
    let own_path = nginx_config.nginx_config_file_path.as_str();
    // Unreadable or absent: no section is skipped as the site's own.
    let own_content = fs::read_to_string(own_path).ok();
    let own = own_content.as_deref().map(|content| (own_path, content));
    let uses: Vec<DirUse> = dirs
        .into_iter()
        .map(|dir| (dir.to_string(), dir_users(site_name, dir, &dump, own)))
        .collect();
    match dirs_in_use_refusal(site_name, &uses) {
        None => Ok(()),
        Some(lines) => Err(CommandError::refusal(ErrorCode::FilesInUse, &lines)),
    }
}

/// Message for [`check_dirs_unused_elsewhere`] (pure).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `uses` - Each existing directory and who references it.
///
/// # Returns
///
/// `None` when no directory is referenced and every check succeeded.
fn dirs_in_use_refusal(site_name: &str, uses: &[DirUse]) -> Option<Vec<String>> {
    let details: Vec<String> = uses
        .iter()
        .filter_map(|(dir, users)| match users {
            Ok(configs) if configs.is_empty() => None,
            Ok(configs) => Some(format!("  - {dir} is used by {}", configs.join(", "))),
            Err(e) => Some(format!("  - {dir}: cannot check which configs use it: {e}")),
        })
        .collect();
    if details.is_empty() {
        return None;
    }
    let in_use = uses
        .iter()
        .any(|(_, users)| users.as_ref().is_ok_and(|configs| !configs.is_empty()));
    let (reason, closing) = if in_use {
        (
            "another Nginx config uses its files:",
            [
                "  Removing them would break that config; nothing was changed.".to_string(),
                format!(
                    "  Point that config elsewhere (or remove it), then re-run `e2sp delete {site_name}`."
                ),
            ],
        )
    } else {
        (
            "cannot check whether another Nginx config uses its files:",
            [
                "  Removing them could break such a config; nothing was changed.".to_string(),
                format!("  Fix the cause above, then re-run `e2sp delete {site_name}`."),
            ],
        )
    };
    let mut lines = vec![format!("✗ Cannot delete site '{site_name}': {reason}")];
    lines.extend(details);
    lines.extend(closing);
    Some(lines)
}

/// Message for a `delete` whose final `nginx -t` did not succeed.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `error` - What the check found.
/// * `step_failed` - A removal step also failed.
fn after_delete_check_lines(
    site_name: &str,
    error: &ConfigCheckError,
    step_failed: bool,
) -> Vec<String> {
    match error {
        ConfigCheckError::Invalid(e) => invalid_after_delete_lines(site_name, e, step_failed),
        ConfigCheckError::NotChecked(e) => unchecked_after_delete_lines(site_name, e, step_failed),
    }
}

/// Message for a `delete` whose final `nginx -t` did not run to its end, so
/// nothing is known about the configuration (Nginx is not reloaded).
///
/// # Arguments
///
/// See [`invalid_after_delete_lines`].
fn unchecked_after_delete_lines(
    site_name: &str,
    nginx_error: &str,
    step_failed: bool,
) -> Vec<String> {
    let mut lines = vec![
        format!(
            "✗ Nginx configuration could not be checked after deleting site '{site_name}'; Nginx was not reloaded."
        ),
        format!("Nginx error: \n{nginx_error}"),
        "  Fix the cause, then run: sudo nginx -t && sudo systemctl reload nginx".to_string(),
    ];
    if step_failed {
        lines.push(partial_delete_message(site_name));
    }
    lines
}

/// Message for a `delete` whose final `nginx -t` failed (Nginx is not
/// reloaded).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `nginx_error` - The validation error.
/// * `step_failed` - A removal step also failed (adds
///   [`partial_delete_message`]).
fn invalid_after_delete_lines(
    site_name: &str,
    nginx_error: &str,
    step_failed: bool,
) -> Vec<String> {
    let mut lines = vec![
        format!(
            "✗ Nginx configuration is invalid after deleting site '{site_name}'; Nginx was not reloaded."
        ),
        format!("Nginx error: \n{nginx_error}"),
        "  Fix the configuration until `nginx -t` passes, then reload Nginx.".to_string(),
    ];
    if step_failed {
        lines.push(partial_delete_message(site_name));
    }
    lines
}

/// Message for a `delete` that finished with failed steps.
///
/// # Arguments
///
/// * `site_name` - The site.
fn partial_delete_message(site_name: &str) -> String {
    format!(
        "✗ {}: fix the errors above and re-run `e2sp delete {site_name}` (add --force once its config is gone).",
        partial_delete_summary(site_name)
    )
}

/// `error.message` of a `delete` with a failed removal step.
fn partial_delete_summary(site_name: &str) -> String {
    format!("Site '{site_name}' was only partially deleted")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Writes a managed (HTTP-marker) config at `path`.
    fn write_managed(path: &Path) {
        let marker = crate::constants::NGINX_HTTP_CONFIG_MARKER;
        fs::write(path, format!("# {marker}\n")).unwrap();
    }

    /// How each of `steps` ended.
    fn statuses(steps: &[StepReport]) -> Vec<StepStatus> {
        steps.iter().map(StepReport::status).collect()
    }

    #[test]
    fn check_acme_registration_passes_the_answer_on() {
        let check = |answer| check_acme_registration("a.test", answer).map_err(|e| e.code());
        let both = || AcmeDir::both(Path::new("/h"), "a.test").to_vec();
        assert_eq!(check(Ok(both())), Ok(both()));
        assert_eq!(check(Ok(vec![])), Ok(vec![]));
        assert_eq!(check(Err("broken".into())), Err(ErrorCode::AcmeUnavailable));
    }

    #[test]
    fn test_is_acme_not_registered_error_matches_acme_sh_messages() {
        // acme.sh 3.x `remove()` wording, as returned by remove_registration.
        assert!(is_acme_not_registered_error(
            "Failed to remove site a.test from acme:\nError output:\na.test is not an issued domain, skipping."
        ));
        assert!(is_acme_not_registered_error(
            "a.test has already been removed. You can remove the folder by yourself: /root/.acme.sh/a.test_ecc"
        ));
        assert!(!is_acme_not_registered_error(
            "Failed to execute acme.sh: No such file or directory"
        ));
        assert!(!is_acme_not_registered_error(""));
    }

    #[test]
    fn test_acme_delete_decision_proceeds_with_the_known_registration() {
        let both = || AcmeDir::both(Path::new("/h"), "a.test").to_vec();
        assert_eq!(acme_delete_decision("a.test", Ok(both())), Ok(both()));
        assert_eq!(acme_delete_decision("a.test", Ok(vec![])), Ok(vec![]));
    }

    #[test]
    fn test_acme_delete_decision_refuses_an_unhandleable_registration() {
        let cause = "acme.sh was not found (…), but /root/.acme.sh/a.test_ecc/a.test.conf registers 'a.test' for renewal";
        let lines = acme_delete_decision("a.test", Err(cause.into())).unwrap_err();

        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0], format!("✗ Cannot delete site 'a.test': {cause}"));
        assert!(lines[1].contains("Nothing was changed"), "{lines:?}");
        assert!(lines[1].contains("--force does not bypass"), "{lines:?}");
        assert!(
            lines[1].ends_with("re-run: e2sp delete a.test"),
            "{lines:?}"
        );
    }

    #[test]
    fn test_unregister_acme_step_never_runs_acme_sh_for_an_unregistered_domain() {
        // acme.sh is not installed on dev hosts: any run would be an Err.
        assert_eq!(unregister_deleted_site_from_acme(&[]), Ok(false));
        // One that vanished meanwhile, whatever acme.sh says or if there is none.
        let gone = AcmeDir::both(Path::new("/nonexistent"), "gone.e2sp.test");
        assert_eq!(unregister_deleted_site_from_acme(&gone), Ok(false));
        assert_eq!(
            unregister_acme_step(&[]),
            Ok(StepDone::absent(
                "Site is not registered with acme, skipping removal."
            ))
        );
    }

    #[test]
    fn test_remove_site_configs_removes_only_the_given_roles() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        let deactivated = tmp.path().join("x.com.conf.deactivated");
        write_managed(&active);
        write_managed(&deactivated);
        let configs = SiteConfigs::inspect(active.to_str().unwrap());

        let steps = remove_site_configs(&configs, &[ConfigRole::Deactivated]);
        assert_eq!(statuses(&steps), [StepStatus::Removed]);
        assert!(active.exists());
        assert!(!deactivated.exists());

        // An already-missing file counts as removed.
        let both = [ConfigRole::Active, ConfigRole::Deactivated];
        let steps = remove_site_configs(&configs, &both);
        assert_eq!(statuses(&steps), [StepStatus::Removed; 2]);
        assert!(!active.exists());

        // No configs: nothing to remove, must not fail or create anything.
        let steps = remove_site_configs(&configs, &[]);
        assert_eq!(statuses(&steps), [StepStatus::Absent]);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    /// A file that can be removed and, a directory, one that cannot.
    fn temp_configs_in(tmp: &TempDir) -> [PathBuf; 2] {
        let [file, stuck] = ["file", "stuck"].map(|name| tmp.path().join(name));
        fs::write(&file, "").unwrap();
        fs::create_dir(&stuck).unwrap();
        [file, stuck]
    }

    #[test]
    fn each_temporary_config_has_an_entry_like_a_config() {
        let tmp = TempDir::new().unwrap();
        let files = temp_configs_in(&tmp);
        let steps = remove_temp_configs(&files);
        assert_eq!(statuses(&steps), [StepStatus::Removed, StepStatus::Failed]);
        assert!(
            steps
                .iter()
                .all(|step| step.step() == StepCode::NginxConfig)
        );
        assert_eq!(steps[1].error_code(), Some(ErrorCode::FilesystemFailed));
        assert!(steps[1].text().contains("stuck"), "{}", steps[1].text());
        assert!(!files[0].exists());
        assert_eq!(remove_temp_configs(&[]), []);
    }

    /// The document says `existed: false`: nothing may be called `removed`.
    #[test]
    fn temporary_configs_of_an_absent_site_are_one_note_or_a_failure() {
        assert_eq!(sweep_temp_configs(&[]), None);
        let tmp = TempDir::new().unwrap();
        let [file, stuck] = temp_configs_in(&tmp);
        let swept = sweep_temp_configs(std::slice::from_ref(&file)).unwrap();
        assert!(!file.exists());
        let entry = config_entry(&swept);
        assert_eq!(
            (entry.step(), entry.status()),
            (StepCode::NginxConfig, StepStatus::Absent)
        );
        assert!(
            entry.text().contains("; 1 temporary file(s)"),
            "{}",
            entry.text()
        );

        // One cannot be removed: the others still are.
        fs::write(&file, "").unwrap();
        let entry = config_entry(&sweep_temp_configs(&[stuck, file.clone()]).unwrap());
        assert_eq!(entry.error_code(), Some(ErrorCode::FilesystemFailed));
        assert!(entry.text().contains("stuck") && !file.exists());
    }

    #[test]
    fn test_leftovers_refusal_lists_each_leftover_and_the_force_hint() {
        let leftovers = [
            Leftover::SiteDir("/w/x.com".into()),
            Leftover::Database("wp_x_com".into()),
        ];
        assert_eq!(
            leftovers_refusal("x.com", &leftovers),
            [
                "✗ Site 'x.com' does not exist (no e2sp Nginx config), but leftovers were found:",
                "  - site directory /w/x.com",
                "  - database wp_x_com",
                "  They may belong to a site e2sp does not manage; nothing was changed.",
                "  To remove them anyway: e2sp delete x.com --force",
            ]
        );
    }

    #[test]
    fn test_remove_site_configs_reports_a_failed_removal() {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        fs::create_dir(&active).unwrap(); // remove_file fails on a directory
        let configs = SiteConfigs::inspect(active.to_str().unwrap());
        let steps = remove_site_configs(&configs, &[ConfigRole::Active]);
        assert_eq!(steps[0].error_code(), Some(ErrorCode::FilesystemFailed));
        assert_eq!(statuses(&steps), [StepStatus::Failed]);
        assert!(active.exists());
    }

    #[test]
    fn test_report_delete_step_returns_the_entry_of_each_ending() {
        let step = StepCode::Database;
        let report = |result| report_delete_step(Removal::Database, "a", result);
        let reason = KeepReason::UsedByOtherSite;
        for (result, entry) in [
            (Ok(StepDone::Removed), StepReport::removed(step)),
            (Ok(StepDone::Absent(None)), StepReport::absent(step, "")),
            (Ok(StepDone::absent("why")), StepReport::absent(step, "why")),
            (
                Ok(StepDone::Kept(reason, "why".into())),
                StepReport::kept(step, reason, "why"),
            ),
            (
                Err("boom".into()),
                StepReport::failed(step, ErrorCode::DatabaseFailed, "boom"),
            ),
        ] {
            assert_eq!(report(result), entry);
        }
    }

    #[test]
    fn each_removal_step_has_its_failure_code() {
        let codes = [
            (Removal::SiteDirectory, ErrorCode::FilesystemFailed),
            (Removal::NginxConfig, ErrorCode::FilesystemFailed),
            (Removal::SslDirectory, ErrorCode::FilesystemFailed),
            (Removal::AcmeRegistration, ErrorCode::SslFailed),
            (Removal::Database, ErrorCode::DatabaseFailed),
        ];
        for (removal, code) in codes {
            assert_eq!(removal.failure_code(), code);
        }
    }

    #[test]
    fn each_removal_step_has_its_name_in_the_document() {
        for (removal, name) in [
            (Removal::SiteDirectory, "site_directory"),
            (Removal::NginxConfig, "nginx_config"),
            (Removal::AcmeRegistration, "acme_registration"),
            (Removal::SslDirectory, "ssl_directory"),
            (Removal::Database, "database"),
        ] {
            assert_eq!(serde_json::to_value(removal.step()).unwrap(), name);
        }
    }

    #[test]
    fn remove_site_dir_step_tells_removed_from_absent() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("site");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("index.php"), "").unwrap();
        let root = root.to_str().unwrap();
        assert_eq!(remove_site_dir_step(root), Ok(StepDone::Removed));
        assert_eq!(remove_site_dir_step(root), Ok(StepDone::Absent(None)));
        let below_a_file = tmp.path().join("file");
        fs::write(&below_a_file, "").unwrap();
        let refused = remove_site_dir_step(below_a_file.join("x").to_str().unwrap());
        assert!(
            refused
                .unwrap_err()
                .starts_with("Failed to remove site directory: ")
        );
    }

    /// Only a database of another site is kept; nothing else has an entry.
    #[test]
    fn kept_leftover_reads_like_the_step_that_keeps_it() {
        let sites = vec!["a-b.x".to_string(), "a_b.x".to_string()];
        let shared = Leftover::SharedDatabase {
            name: "wp_a_b_x".into(),
            sites,
        };
        let note = "Database 'wp_a_b_x' is used by site 'a-b.x', 'a_b.x'; not dropped.";
        let reason = KeepReason::UsedByOtherSite;
        let entry = StepReport::kept(StepCode::Database, reason, note);
        assert_eq!(kept_leftover(&shared), Some(entry));
        assert_eq!(kept_leftover(&Leftover::Database("wp_a".into())), None);
    }

    /// Only a revoked grant is worth a line.
    #[test]
    fn absent_database_tells_of_a_revoked_grant() {
        assert_eq!(absent_database("wp_a", false), StepDone::Absent(None));
        let note = "Database 'wp_a' was gone already; the grant left on its name was revoked.";
        assert_eq!(absent_database("wp_a", true), StepDone::absent(note));
    }

    /// No server is asked about a name that another site uses or may use, or
    /// that no database can have.
    #[test]
    fn revoke_leftover_grant_spares_the_names_of_other_sites() {
        let other = Ok(vec!["a-test".to_string()]);
        for configured in [other, Err("denied".to_string())] {
            assert_eq!(revoke_leftover_grant(&site(configured)), None);
        }
        let mut long = site(Ok(Vec::new()));
        long.nginx.site_name = "a".repeat(62);
        assert_eq!(revoke_leftover_grant(&long), None);
    }

    // ===== The error at the end =====

    /// The site `a.test` next to the `configured` ones.
    fn site(configured: Result<Vec<String>, String>) -> Site {
        let nginx = NginxConfig::new("a.test".into(), "/w".into(), "/c".into(), true);
        Site {
            configs: SiteConfigs::inspect("/nonexistent/a.test.conf"),
            configured,
            nginx,
        }
    }

    /// The document of a run with `steps`, `null` where it has no error.
    fn error_of(site: &Site, steps: &[StepReport]) -> serde_json::Value {
        serde_json::to_value(failure(site, steps)).unwrap()
    }

    /// A failed final `nginx -t`.
    fn invalid() -> StepReport {
        config_failed("a.test", &ConfigCheckError::Invalid("boom".into()))
    }

    /// A failed final reload.
    fn not_reloaded() -> StepReport {
        reload_failed(&ReloadError::Refused {
            message: "status 1".into(),
            output: "\n    | boom".into(),
        })
    }

    /// Every row of the plan's outcome table.
    #[test]
    fn failure_follows_the_outcome_table() {
        let site = site(Ok(vec!["a.test".into()]));
        let removed = StepReport::removed(StepCode::NginxConfig);
        let kept = StepReport::kept(StepCode::Database, KeepReason::UsedByOtherSite, "x");
        let failed = StepReport::failed(
            StepCode::SiteDirectory,
            ErrorCode::FilesystemFailed,
            "busy\nmore",
        );
        assert_eq!(failure(&site, &[removed.clone(), kept.clone()]), None);

        let rerun = rerun_command(&own_command(), "a.test");
        let reload = "nginx -t && nginx -s reload";
        let incomplete = "Site 'a.test' was only partially deleted";
        let broken =
            "Nginx configuration is invalid after deleting site 'a.test'; Nginx was not reloaded.";
        for (steps, code, message, detail, recovery) in [
            (
                vec![invalid()],
                "nginx_config_failed",
                broken,
                "boom",
                vec![],
            ),
            (
                vec![kept, not_reloaded()],
                "nginx_reload_failed",
                "Failed to reload Nginx: status 1",
                "| boom",
                vec![reload],
            ),
            (
                vec![failed.clone(), removed],
                "delete_incomplete",
                incomplete,
                "more",
                vec![&*rerun],
            ),
            (
                vec![failed.clone(), invalid()],
                "delete_incomplete",
                incomplete,
                "boom",
                vec![],
            ),
            (
                vec![failed, not_reloaded()],
                "delete_incomplete",
                incomplete,
                "| boom",
                vec![&*rerun, reload],
            ),
        ] {
            let error = error_of(&site, &steps);
            assert_eq!(error["code"], code, "{error}");
            assert_eq!(error["message"], message);
            assert_eq!(error["state"], "partial");
            assert_eq!(error["recovery"], serde_json::json!(recovery));
            assert_eq!(error["rollback"], serde_json::Value::Null);
            let details = error["details"].as_array().unwrap();
            assert!(details.iter().any(|line| line == detail), "{error}");
        }
    }

    /// `delete --force` would refuse the name for the other site's sake, unless
    /// the site's own config is still there.
    #[test]
    fn no_rerun_is_suggested_that_would_be_refused() {
        let failed =
            |removal: Removal| StepReport::failed(removal.step(), removal.failure_code(), "x");
        let twin = site(Ok(vec!["a.test".into(), "A.test".into()]));
        let recovery = |site, step| error_of(site, &[failed(step)])["recovery"].clone();
        assert_eq!(recovery(&twin, Removal::Database), serde_json::json!([]));
        for (site, step) in [
            (&twin, Removal::NginxConfig),
            (&site(Err("denied".into())), Removal::Database),
        ] {
            assert_eq!(recovery(site, step).as_array().unwrap().len(), 1);
        }
    }

    /// Nor if the site directory would be refused again, whatever else failed: here
    /// it is behind a symlink that others could have made.
    #[test]
    fn no_rerun_is_suggested_for_a_directory_that_is_refused() {
        let tmp = TempDir::new().unwrap();
        let link = tmp.path().join("html");
        std::os::unix::fs::symlink("/var", &link).unwrap();
        let mut site = site(Ok(vec!["a.test".into()]));
        site.nginx.root = link.join("a.test").to_string_lossy().into_owned();
        for removal in [
            Removal::SiteDirectory,
            Removal::Database,
            Removal::NginxConfig,
        ] {
            let failed = StepReport::failed(removal.step(), removal.failure_code(), "x");
            let error = error_of(&site, &[failed]);
            assert_eq!(error["recovery"], serde_json::json!([]), "{removal:?}");
        }
    }

    #[test]
    fn command_word_is_short_only_if_that_starts_the_same_program() {
        let tmp = TempDir::new().unwrap();
        let dir = |name: &str| {
            let dir = tmp.path().join(name);
            fs::create_dir(&dir).unwrap();
            dir
        };
        let (installed, linked, other) = (dir("a dir"), dir("linked"), dir("other"));
        let program = installed.join("e2sp");
        fs::write(&program, "").unwrap();
        fs::write(other.join("e2sp"), "").unwrap();
        std::os::unix::fs::symlink(&program, linked.join("e2sp")).unwrap();
        let word = |program: &Path, dirs: &[&PathBuf]| {
            command_word(Some(program.into()), &std::env::join_paths(dirs).unwrap())
        };
        let full = format!("'{}'", program.display());
        assert_eq!(word(&program, &[&installed, &other]), "e2sp");
        assert_eq!(word(&program, &[&linked]), "e2sp");
        assert_eq!(word(&program, &[&other, &installed]), full);
        assert_eq!(word(&program, &[]), full);
        // Replaced meanwhile, as Linux names it, and unknown.
        let gone = installed.join("e2sp (deleted)");
        assert_eq!(word(&gone, &[&other]), "e2sp");
        assert_eq!(command_word(None, OsStr::new("")), "e2sp");
    }

    #[test]
    fn output_names_the_loss_only_if_there_is_something_to_say() {
        let lost = |line: &str| output("a.test", true, Vec::new(), line.into()).if_lost;
        assert_eq!(lost("  x"), ["  x"]);
        assert_eq!(lost(""), [""; 0]);
    }

    #[test]
    fn test_remove_ssl_dir_step_skips_missing_and_removes_existing() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("ssl");
        let dir_str = dir.to_str().unwrap();
        assert!(matches!(
            remove_ssl_dir_step(None),
            Ok(StepDone::Absent(Some(_)))
        ));
        assert!(matches!(
            remove_ssl_dir_step(Some(dir_str)),
            Ok(StepDone::Absent(Some(_)))
        ));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("k.pem"), "k").unwrap();
        assert_eq!(remove_ssl_dir_step(Some(dir_str)), Ok(StepDone::Removed));
        assert!(!dir.exists());
    }

    #[test]
    fn test_drop_database_step_never_drops_shared_or_unverifiable_db() {
        let configured = Ok(vec!["col-a.x".to_string(), "col.a.x".to_string()]);
        assert_eq!(
            drop_database_step("col.a.x", "wp_col_a_x", &configured),
            Ok(StepDone::Kept(
                KeepReason::UsedByOtherSite,
                "Database 'wp_col_a_x' is used by site 'col-a.x'; not dropped.".into()
            ))
        );
        let err = drop_database_step("solo.x", "wp_solo_x", &Err("denied".into())).unwrap_err();
        assert_eq!(
            err,
            "Database 'wp_solo_x' not dropped: cannot check which sites use it: denied"
        );
    }

    /// A static site whose name is too long for a database can be deleted,
    /// without asking the server or `conf.d`.
    #[test]
    fn test_drop_database_step_skips_an_impossible_name() {
        let site = "a".repeat(62);
        let db_name = db::create_db_name(&site);
        for configured in [Ok(vec![site.clone()]), Err("denied".to_string())] {
            let done = drop_database_step(&site, &db_name, &configured);
            assert!(
                matches!(&done, Ok(StepDone::Absent(Some(why))) if why.contains("cannot exist")),
                "{done:?}"
            );
        }
    }

    #[test]
    fn test_remove_ssl_dir_step_removes_a_dangling_symlink() {
        let tmp = TempDir::new().unwrap();
        let link = tmp.path().join("ssl");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &link).unwrap();
        let link_str = link.to_str().unwrap();
        assert_eq!(remove_ssl_dir_step(Some(link_str)), Ok(StepDone::Removed));
        assert!(fs::symlink_metadata(&link).is_err());
        assert!(matches!(
            remove_ssl_dir_step(Some(link_str)),
            Ok(StepDone::Absent(Some(_)))
        ));
    }

    #[test]
    fn test_dirs_in_use_refusal_lists_users_and_unverifiable_dirs() {
        let unused: DirUse = ("/w/x".into(), Ok(vec![]));
        assert_eq!(dirs_in_use_refusal("x", &[]), None);
        assert_eq!(
            dirs_in_use_refusal("x", std::slice::from_ref(&unused)),
            None
        );
        let used: DirUse = (
            "/s/x".into(),
            Ok(vec!["/c/a.conf".into(), "/c/b.conf".into()]),
        );
        let unknown: DirUse = ("/w/x".into(), Err("denied".into()));
        assert_eq!(
            dirs_in_use_refusal("x", &[unknown, used, unused]),
            Some(vec![
                "✗ Cannot delete site 'x': another Nginx config uses its files:".to_string(),
                "  - /w/x: cannot check which configs use it: denied".to_string(),
                "  - /s/x is used by /c/a.conf, /c/b.conf".to_string(),
                "  Removing them would break that config; nothing was changed.".to_string(),
                "  Point that config elsewhere (or remove it), then re-run `e2sp delete x`."
                    .to_string(),
            ])
        );
    }

    #[test]
    fn test_dirs_in_use_refusal_claims_no_use_when_nothing_could_be_checked() {
        let unknown: DirUse = ("/w/x".into(), Err("nginx -T timed out".into()));
        let unused: DirUse = ("/s/x".into(), Ok(vec![]));
        assert_eq!(
            dirs_in_use_refusal("x", &[unknown, unused]),
            Some(vec![
                "✗ Cannot delete site 'x': cannot check whether another Nginx config uses its files:"
                    .to_string(),
                "  - /w/x: cannot check which configs use it: nginx -T timed out".to_string(),
                "  Removing them could break such a config; nothing was changed.".to_string(),
                "  Fix the cause above, then re-run `e2sp delete x`.".to_string(),
            ])
        );
    }

    #[test]
    fn test_after_delete_check_lines_say_invalid_only_when_nginx_said_so() {
        let invalid = ConfigCheckError::Invalid("boom".into());
        let hung = ConfigCheckError::NotChecked("nginx -t timed out".into());
        for step_failed in [false, true] {
            assert_eq!(
                after_delete_check_lines("x.com", &invalid, step_failed),
                invalid_after_delete_lines("x.com", "boom", step_failed)
            );
        }
        let lines = after_delete_check_lines("x.com", &hung, false);
        assert_eq!(
            lines,
            [
                "✗ Nginx configuration could not be checked after deleting site 'x.com'; Nginx was not reloaded.",
                "Nginx error: \nnginx -t timed out",
                "  Fix the cause, then run: sudo nginx -t && sudo systemctl reload nginx",
            ]
        );
        let partial = after_delete_check_lines("x.com", &hung, true);
        assert_eq!(partial[..3], lines[..]);
        assert_eq!(partial[3..], [partial_delete_message("x.com")]);
    }

    #[test]
    fn test_invalid_after_delete_lines_adds_partial_message_only_on_failure() {
        let ok = invalid_after_delete_lines("x.com", "boom", false);
        assert_eq!(
            ok,
            [
                "✗ Nginx configuration is invalid after deleting site 'x.com'; Nginx was not reloaded.",
                "Nginx error: \nboom",
                "  Fix the configuration until `nginx -t` passes, then reload Nginx.",
            ]
        );
        let failed = invalid_after_delete_lines("x.com", "boom", true);
        assert_eq!(failed[..3], ok[..]);
        assert_eq!(failed[3], partial_delete_message("x.com"));
        assert_eq!(failed.len(), 4);
    }

    #[test]
    fn test_dir_users_fails_closed_when_the_nginx_dump_failed() {
        let failed: Result<String, String> = Err("nginx -T failed:\nboom".into());
        assert_eq!(
            dir_users("x.com", "/etc/nginx/ssl/x.com", &failed, None),
            Err("nginx -T failed: boom".into())
        );
    }

    #[test]
    fn test_partial_delete_message_suggests_a_rerun() {
        assert_eq!(
            partial_delete_message("x.com"),
            "✗ Site 'x.com' was only partially deleted: fix the errors above and re-run `e2sp delete x.com` (add --force once its config is gone)."
        );
    }
}
