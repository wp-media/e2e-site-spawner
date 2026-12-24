//! What an `update` does with Nginx once its steps ran: checks and reloads the
//! combined config, or restores the pre-update one; and the backup and restore
//! that the steps use too.

use std::fs;

use super::Host;
use crate::cli::catch_up::{NotCaughtUp, catch_up, text as catch_up_text};
use crate::cli::outcome::{ErrorCode, RollbackStep, SiteState, StepCode};
use crate::cli::update_steps::{
    NginxApply, Records, Reload, StepError, StepFailure, StepOutcome, UpdateStep,
};
use crate::nginx::config::{ConfigCheckError, NginxConfig, validate_nginx_configuration};
use crate::nginx::{ReloadError, overwrite_nginx_file, reload_nginx, reload_nginx_quietly};
use crate::utils::diag::{
    error_line, record_error_line, record_undone, take_error_lines, take_undone,
};
use crate::utils::term::{err, out};

/// Runs the nginx program. A trait, so that the tests can make it fail.
pub(in crate::cli) trait NginxHost {
    /// See [`validate_nginx_configuration`].
    fn check(&self) -> Result<(), ConfigCheckError>;
    /// See [`reload_nginx`].
    fn reload(&self) -> Result<(), ReloadError>;
    /// See [`reload_nginx_quietly`].
    fn reload_quietly(&self) -> Result<(), ReloadError>;
}

impl NginxHost for Host {
    fn check(&self) -> Result<(), ConfigCheckError> {
        validate_nginx_configuration()
    }

    fn reload(&self) -> Result<(), ReloadError> {
        reload_nginx()
    }

    fn reload_quietly(&self) -> Result<(), ReloadError> {
        reload_nginx_quietly()
    }
}

/// What the site's config becomes if the result of all steps cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Fallback {
    /// The config from before the update, maybe with new challenge locations.
    pub(super) config: String,
    /// Whether it has them: an acme.sh registration may need them, so they are not
    /// undone. Nginx has loaded them already.
    pub(super) keeps_locations: bool,
}

/// What [`finish_update`] does with Nginx once every sub-step ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalNginxAction {
    /// No step changed the config, and the reload was done or tried before the
    /// steps; leave Nginx alone.
    Nothing,
    /// No step changed the config: have Nginx load what is on the disk
    /// ([`catch_up`]), also if a step failed. An earlier run may have ended
    /// before its reload, and nobody else would tell.
    CatchUp,
    /// Validate the combined config and reload (restoring it if invalid).
    ApplyChanges,
    /// A step left a broken config behind; restore the pre-update config and
    /// do not reload (what Nginx runs meanwhile: [`RunningNginx`]).
    RestorePreUpdate,
}

impl FinalNginxAction {
    /// Decides it from what the steps did.
    ///
    /// A leftover broken config wins over a pending reload: reloading would
    /// apply a config no step vouched for.
    ///
    /// # Arguments
    ///
    /// * `records` - Of the requested steps.
    /// * `reload` - What to do if no step changed the config.
    fn after(records: &mut Records, reload: Reload) -> Self {
        if records.left_modified().is_some() {
            Self::RestorePreUpdate
        } else if records.config_changed() || reload == Reload::Always {
            Self::ApplyChanges
        } else if reload == Reload::Done {
            Self::Nothing
        } else {
            Self::CatchUp
        }
    }
}

/// What the running Nginx may have loaded when an update writes the [`Fallback`]
/// without a reload of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunningNginx {
    /// The site's pre-update config, maybe with new challenge locations: nothing
    /// else was loaded since.
    PreUpdate,
    /// Possibly the new PHP version: after the PHP step wrote its change, the
    /// `--ssl` step reloads Nginx if it adds challenge locations, and acme.sh does
    /// when it installs the certificate.
    MaybeNewPhp,
}

impl RunningNginx {
    /// Derives it from the steps (pure).
    ///
    /// "Maybe", because a failed SSL step does not tell whether it got as far as
    /// a reload. One refused as already present did not.
    ///
    /// # Arguments
    ///
    /// * `records` - Of the requested steps, before or after
    ///   [`Records::undo_config_changes`].
    fn after_steps(records: &Records) -> Self {
        let php_written = matches!(
            records.php(),
            Some(StepOutcome::Changed | StepOutcome::Undone)
        );
        let ssl_may_have_reloaded = match records.ssl() {
            None | Some(StepOutcome::Unchanged | StepOutcome::Skipped) => false,
            Some(StepOutcome::Failed(error)) => error.failure != StepFailure::AlreadyPresent,
            Some(StepOutcome::Changed | StepOutcome::Undone) => true,
        };
        if php_written && ssl_may_have_reloaded {
            Self::MaybeNewPhp
        } else {
            Self::PreUpdate
        }
    }

    /// What to tell once the fallback is on the disk (pure).
    ///
    /// # Arguments
    ///
    /// * `keeps_locations` - See [`Fallback`].
    fn restored_lines(self, keeps_locations: bool) -> &'static [&'static str] {
        match (self, keeps_locations) {
            (Self::PreUpdate, false) => &[
                "  Nginx was not reloaded; all Nginx changes of this update were undone.",
                FILES_KEPT,
            ],
            (Self::PreUpdate, true) => &[LOCATIONS_KEPT, FILES_KEPT],
            (Self::MaybeNewPhp, false) => &[
                "  The config file is back to its pre-update state, but acme.sh may already have reloaded Nginx with the new PHP version.",
                RELOAD_LATER,
                FILES_KEPT,
            ],
            (Self::MaybeNewPhp, true) => &[
                LOCATIONS_KEPT,
                "  Nginx has already been reloaded with the new PHP version.",
                RELOAD_LATER,
                FILES_KEPT,
            ],
        }
    }

    /// What to tell when the fallback could not be written (pure).
    ///
    /// # Arguments
    ///
    /// * `keeps_locations` - See [`Fallback`].
    fn restore_failed_lines(self, keeps_locations: bool) -> [&'static str; 2] {
        let running = match (self, keeps_locations) {
            (Self::PreUpdate, false) => {
                "  Nginx was not reloaded and still runs the pre-update configuration."
            }
            (Self::PreUpdate, true) => {
                "  Nginx still runs the pre-update configuration, with new lines for ACME challenges."
            }
            (Self::MaybeNewPhp, false) => {
                "  acme.sh may already have reloaded Nginx with the new PHP version; the rest of this update is not live."
            }
            (Self::MaybeNewPhp, true) => {
                "  Nginx has already been reloaded with the new PHP version and new lines for ACME challenges; the rest of this update is not live."
            }
        };
        [
            running,
            "  Do not reload Nginx until `sudo nginx -t` passes again.",
        ]
    }
}

/// What a restore leaves in the config, see [`Fallback`].
const LOCATIONS_KEPT: &str = "  All Nginx changes of this update were undone, except the lines for ACME challenges: acme.sh may need them to renew a certificate.";

/// How to finish a restore after which Nginx may run something else.
const RELOAD_LATER: &str =
    "  Once the Nginx configuration is valid, run: sudo nginx -t && sudo systemctl reload nginx";

/// Whether Nginx may run the new PHP version although the config was restored
/// (pure).
///
/// # Arguments
///
/// * `records` - Of the whole run.
pub(super) fn may_run_undone_php(records: &Records) -> bool {
    records.php() == Some(StepOutcome::Undone)
        && RunningNginx::after_steps(records) == RunningNginx::MaybeNewPhp
}

/// Which files outlive a restore of the pre-update config. A failed step
/// cleans up after itself and reports what it could not remove.
const FILES_KEPT: &str = "  Files the successful steps created (certificates) were kept.";

/// The code of the final Nginx result, if that is a failure (pure).
fn nginx_code(apply: NginxApply) -> Option<ErrorCode> {
    match apply {
        NginxApply::NotNeeded | NginxApply::Reloaded => None,
        NginxApply::ReloadFailed => Some(ErrorCode::NginxReloadFailed),
        NginxApply::CheckFailed | NginxApply::Restored | NginxApply::RestoreFailed => {
            Some(ErrorCode::NginxConfigFailed)
        }
    }
}

/// What the final Nginx result left (pure): `Partial` if the running Nginx may
/// differ from the config on the disk (a failed reload may have worked all the
/// same, and the config may be of an earlier run; or it has the new PHP version
/// although the config has not), or if the restore failed.
fn nginx_state(apply: NginxApply, running: RunningNginx) -> SiteState {
    match (apply, running) {
        (NginxApply::ReloadFailed | NginxApply::CheckFailed | NginxApply::RestoreFailed, _)
        | (NginxApply::Restored, RunningNginx::MaybeNewPhp) => SiteState::Partial,
        (NginxApply::NotNeeded | NginxApply::Reloaded, _)
        | (NginxApply::Restored, RunningNginx::PreUpdate) => SiteState::Unchanged,
    }
}

/// Applies pending Nginx changes once every step ran, and records the result.
///
/// Reloads (after `nginx -t`) whenever a successful step changed the config,
/// even if another step failed, so completed work is not left inactive. If
/// nothing changed, Nginx is reloaded too, silently: "nothing to change" must
/// mean that it runs what is on the disk, whatever became of the other steps.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `nginx_config` - The updated site.
/// * `fallback` - What the config becomes if the result cannot be used.
/// * `reload` - See [`FinalNginxAction::after`].
/// * `ssl_rerun` - The command that finishes `--ssl` after a failed reload
///   ([`needs_ssl_again`]); `None` if somebody else prints it.
/// * `records` - Of the steps; see [`record_result`] for what is added.
///
/// # Returns
///
/// Where Nginx was left (failures already reported).
pub(super) fn finish_update(
    host: &impl NginxHost,
    nginx_config: &NginxConfig,
    fallback: &Fallback,
    reload: Reload,
    ssl_rerun: Option<&str>,
    records: &mut Records,
) -> NginxApply {
    let running = RunningNginx::after_steps(records);
    let step_failed = records.failures().next().is_some();
    let problem = not_loaded_problem(&nginx_config.site_name, step_failed);
    let apply = match FinalNginxAction::after(records, reload) {
        FinalNginxAction::Nothing => NginxApply::NotNeeded,
        FinalNginxAction::CatchUp => {
            load_unchanged(host, &problem, check_failure_is_known(records))
        }
        FinalNginxAction::ApplyChanges => {
            if records.config_changed() {
                apply_nginx_changes(host, nginx_config, fallback, running)
            } else {
                reload_unchanged(host, &problem)
            }
        }
        FinalNginxAction::RestorePreUpdate => retry_restore(nginx_config, fallback, running),
    };
    if let Some(command) = ssl_rerun.filter(|_| needs_ssl_again(records, apply)) {
        error_line(&format!(
            "  Then finish the renewals of the certificate: {command}"
        ));
    }
    record_result(records, apply, running, take_error_lines());
    records.add_undone(take_undone());
    apply
}

/// Whether `--ssl` must be repeated once Nginx is reloaded (pure): the HTTPS block is
/// written, but Nginx did not load it, so nobody could check how acme.sh renews the
/// certificate, or move an earlier registration out of the site.
///
/// # Arguments
///
/// * `records` - Of the steps.
/// * `apply` - Where Nginx was left.
pub(super) fn needs_ssl_again(records: &Records, apply: NginxApply) -> bool {
    apply == NginxApply::ReloadFailed && records.ssl() == Some(StepOutcome::Changed)
}

/// What it means if Nginx cannot load a config that no step changed (pure).
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `step_failed` - A step failed, so maybe the config should have changed.
fn not_loaded_problem(site_name: &str, step_failed: bool) -> String {
    let unchanged = if step_failed {
        format!("This update did not change the Nginx config of site '{site_name}'")
    } else {
        format!("The Nginx config of site '{site_name}' needed no change")
    };
    format!("{unchanged}, but Nginx could not be reloaded and may still use an older one.")
}

/// Whether a failed `nginx -t` at the end is a fault that a step has reported
/// already (pure): the step met it, took its change back, and Nginx was left
/// alone. Without this the same fault would be one failure or two, depending on
/// when it began.
///
/// Not if another step relies on Nginx running the config as it was, i.e. is
/// `Unchanged`: an earlier run may have ended before its reload.
///
/// # Arguments
///
/// * `records` - Of the steps.
fn check_failure_is_known(records: &Records) -> bool {
    let relies_on_nginx =
        |(_, outcome): (&UpdateStep, StepOutcome)| outcome == StepOutcome::Unchanged;
    let met_it = |(_, outcome): (&UpdateStep, StepOutcome)| {
        outcome.error().is_some_and(|error| {
            error.code == ErrorCode::NginxConfigFailed && error.failure == StepFailure::ConfigIntact
        })
    };
    records.steps().any(met_it) && !records.steps().any(relies_on_nginx)
}

/// Has Nginx load the site's config, which no step changed.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `problem` - From [`not_loaded_problem`].
/// * `check_failure_is_known` - See the function of that name.
///
/// # Returns
///
/// [`NginxApply::Reloaded`], silently; else which part failed, reported unless
/// that is known.
fn load_unchanged(
    host: &impl NginxHost,
    problem: &str,
    check_failure_is_known: bool,
) -> NginxApply {
    let checked = host.check();
    if checked.is_err() && check_failure_is_known {
        return NginxApply::CheckFailed;
    }
    let Err(failed) = catch_up(problem, (|| checked, || host.reload_quietly())) else {
        return NginxApply::Reloaded;
    };
    record_error_line(&failed.text); // printed already
    if failed.code == ErrorCode::NginxReloadFailed {
        NginxApply::ReloadFailed
    } else {
        NginxApply::CheckFailed
    }
}

/// [`catch_up`] with `host`.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `problem` - See [`catch_up`].
///
/// # Errors
///
/// [`NotCaughtUp`], printed.
pub(super) fn load_config(host: &impl NginxHost, problem: &str) -> Result<(), NotCaughtUp> {
    catch_up(problem, (|| host.check(), || host.reload_quietly()))
}

/// Records the final Nginx result, if it failed, unless a step has reported the
/// same already ([`check_failure_is_known`]).
///
/// If a step had left the config modified, which is why it was restored, that
/// step has failed already: the result belongs to its record. A restore that
/// worked undoes the changes of the other steps. Else it joins what failed
/// before the steps, if anything did ([`Records::push_nginx_failure`]).
///
/// # Arguments
///
/// * `records` - Of the steps.
/// * `apply` - Where Nginx was left.
/// * `running` - What Nginx may run by now.
/// * `lines` - The error lines printed meanwhile.
fn record_result(
    records: &mut Records,
    apply: NginxApply,
    running: RunningNginx,
    lines: Vec<String>,
) {
    let state = nginx_state(apply, running);
    let known = apply == NginxApply::CheckFailed && check_failure_is_known(records);
    if let Some((error, step_lines)) = records.left_modified() {
        error.state = error.state.max(state);
        step_lines.extend(lines);
    } else if let Some(code) = nginx_code(apply).filter(|_| !known) {
        records.push_nginx_failure(StepError::undone(code, state), lines);
    }
    if apply == NginxApply::Restored {
        records.undo_config_changes();
    }
}

/// Second chance for a step whose own restore failed: writes the fallback without
/// reloading.
///
/// This undoes every change of this update to the config file, maybe but for its
/// challenge locations; files the steps created are kept.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `fallback` - See [`finish_update`].
/// * `running` - What Nginx may run by now, for the messages.
///
/// # Returns
///
/// [`NginxApply::Restored`], or [`NginxApply::RestoreFailed`] when the retry
/// failed too (reported as CRITICAL, with recovery steps).
fn retry_restore(
    nginx_config: &NginxConfig,
    fallback: &Fallback,
    running: RunningNginx,
) -> NginxApply {
    error_line("✗ A failed step left the Nginx config modified; restoring its pre-update state.");
    restore_fallback(nginx_config, fallback, running)
}

/// Writes the fallback without reloading Nginx and tells the operator where that
/// leaves the server.
///
/// Shared by every path that must undo an update's combined Nginx changes,
/// so the recovery guidance stays identical.
///
/// # Arguments
///
/// * `nginx_config` - The updated site.
/// * `fallback` - See [`finish_update`].
/// * `running` - What Nginx may run by now; selects the messages.
///
/// # Returns
///
/// See [`retry_restore`].
fn restore_fallback(
    nginx_config: &NginxConfig,
    fallback: &Fallback,
    running: RunningNginx,
) -> NginxApply {
    let restored = restore_nginx_config(nginx_config, &fallback.config);
    let lines = match restored {
        Ok(()) => running.restored_lines(fallback.keeps_locations),
        Err(()) => &running.restore_failed_lines(fallback.keeps_locations),
    };
    for line in lines {
        error_line(line);
    }
    NginxApply::after_restore(restored)
}

/// Validates the combined Nginx configuration and reloads Nginx.
///
/// On validation failure the site's config becomes the fallback and Nginx is not
/// reloaded; files the successful steps created (certificates) are
/// kept.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `nginx_config` - The updated site.
/// * `fallback` - See [`finish_update`].
/// * `running` - What Nginx may run by now, for the messages of a restore.
///
/// # Returns
///
/// [`NginxApply::Reloaded`]; [`NginxApply::ReloadFailed`]; or, after a
/// failed validation, [`NginxApply::Restored`] / [`NginxApply::RestoreFailed`]
/// (failures already reported).
fn apply_nginx_changes(
    host: &impl NginxHost,
    nginx_config: &NginxConfig,
    fallback: &Fallback,
    running: RunningNginx,
) -> NginxApply {
    // Each step validates its own edit; this gates the combined result of all steps
    if let Err(e) = host.check() {
        error_line("✗ Nginx configuration validation failed after updating; not reloading.");
        error_line(&format!("Nginx error: \n{e}"));
        // Reported (with recovery steps) either way; the update fails regardless
        return restore_fallback(nginx_config, fallback, running);
    }
    reload_checked(host)
}

/// [`apply_nginx_changes`] if no step changed the config ([`Reload::Always`]):
/// there is nothing to restore, and nothing to say about undone changes.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `problem` - From [`not_loaded_problem`].
///
/// # Returns
///
/// [`NginxApply::Reloaded`]; else, reported, [`NginxApply::CheckFailed`] or
/// [`NginxApply::ReloadFailed`].
fn reload_unchanged(host: &impl NginxHost, problem: &str) -> NginxApply {
    if let Err(e) = host.check() {
        error_line(&catch_up_text(problem, &e.to_string()));
        return NginxApply::CheckFailed;
    }
    reload_checked(host)
}

/// Reloads Nginx once the config passed its check, and says how that went.
///
/// # Arguments
///
/// * `host` - Runs nginx.
///
/// # Returns
///
/// [`NginxApply::Reloaded`] or [`NginxApply::ReloadFailed`].
fn reload_checked(host: &impl NginxHost) -> NginxApply {
    if let Err(e) = host.reload() {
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
pub(super) fn read_nginx_config_backup(nginx_config: &NginxConfig) -> Result<String, ()> {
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
/// The one place that takes a config back, so it also records that
/// ([`record_undone`]).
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
pub(in crate::cli) fn restore_nginx_config(
    nginx_config: &NginxConfig,
    original_nginx_config: &str,
) -> Result<(), ()> {
    out!("Attempting to revert Nginx configuration...");
    let conf_path = &nginx_config.nginx_config_file_path;
    if !file_content_is(conf_path, original_nginx_config)
        && let Err(e) = overwrite_nginx_file(conf_path, original_nginx_config)
    {
        let cause = format!("Failed to revert Nginx configuration file: {e}");
        error_line(&format!("✗ CRITICAL: {cause}"));
        record_undone(RollbackStep::failed(StepCode::NginxConfig, &cause));
        error_line("  The Nginx configuration may be in an invalid state.");
        error_line(&format!(
            "  Manual intervention required to fix '{}'.",
            nginx_config.nginx_config_file_path
        ));
        return Err(());
    }
    out!("✓ Successfully reverted Nginx configuration to original state");
    record_undone(RollbackStep::done(StepCode::NginxConfig));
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
    use super::super::tests::{ORIGINAL_CONFIG, config_in, nginx_writable_tmp};
    use super::*;
    use crate::cli::update_steps::NginxApply::*;
    use crate::cli::update_steps::StepOutcome::{Changed, Skipped, Unchanged};
    use crate::cli::update_steps::{FAILED, LEFT_MODIFIED, PRESENT, UpdatePart, ver, wp_step};
    use tempfile::TempDir;

    #[test]
    fn test_running_nginx_may_have_the_new_php_only_after_php_and_acme() {
        let php_ssl = UpdateStep::requested(None, true, Some(ver("8.5")));
        let after =
            |outcomes: &[StepOutcome]| RunningNginx::after_steps(&Records::of(&php_ssl, outcomes));
        // acme.sh may have reloaded before its step failed.
        for ssl in [Changed, FAILED, LEFT_MODIFIED] {
            assert_eq!(after(&[Changed, ssl]), RunningNginx::MaybeNewPhp);
            assert_eq!(
                after(&[StepOutcome::Undone, ssl]),
                RunningNginx::MaybeNewPhp
            );
        }
        // No PHP change on disk, SSL skipped after a failed one, refused, or
        // there already.
        for outcomes in [
            [Unchanged, Changed],
            [FAILED, Skipped],
            [LEFT_MODIFIED, Skipped],
            [Changed, PRESENT],
            [Changed, Unchanged],
        ] {
            assert_eq!(after(&outcomes), RunningNginx::PreUpdate, "{outcomes:?}");
        }
        for (ssl, php) in [(false, Some(ver("8.5"))), (true, None), (false, None)] {
            let steps = UpdateStep::requested(None, ssl, php);
            let outcomes = vec![Changed; steps.len()];
            let running = RunningNginx::after_steps(&Records::of(&steps, &outcomes));
            assert_eq!(running, RunningNginx::PreUpdate, "{steps:?}");
        }
    }

    #[test]
    fn undone_php_may_run_only_if_acme_reloaded_nginx() {
        use StepOutcome::Undone;
        let php_ssl = UpdateStep::requested(None, true, Some(ver("8.5")));
        for (outcomes, expected) in [
            ([Undone, FAILED], true),
            ([Undone, Undone], true),
            ([Undone, PRESENT], false),
            // Not restored: the config has the new version too.
            ([Changed, Changed], false),
            ([Unchanged, Undone], false),
        ] {
            let records = Records::of(&php_ssl, &outcomes);
            assert_eq!(may_run_undone_php(&records), expected, "{outcomes:?}");
        }
    }

    #[test]
    fn test_running_nginx_lines_claim_only_what_is_known() {
        let old = RunningNginx::PreUpdate;
        assert_eq!(
            old.restored_lines(false),
            [
                "  Nginx was not reloaded; all Nginx changes of this update were undone.",
                "  Files the successful steps created (certificates) were kept.",
            ]
        );
        assert!(old.restore_failed_lines(false)[0].contains("still runs the pre-update"));

        let new_php = RunningNginx::MaybeNewPhp;
        let restored = new_php.restored_lines(false);
        assert!(restored[0].contains("acme.sh may already have reloaded Nginx"));
        assert!(restored[1].ends_with("run: sudo nginx -t && sudo systemctl reload nginx"));
        assert_eq!(restored[2], old.restored_lines(false)[1]);
        let failed = new_php.restore_failed_lines(false);
        assert!(failed[0].contains("acme.sh may already have reloaded Nginx"));
        assert_eq!(failed[1], old.restore_failed_lines(false)[1]);
        for line in restored.iter().chain(&failed) {
            assert!(!line.contains("was not reloaded"), "{line}");
            assert!(!line.contains("still runs"), "{line}");
        }
    }

    /// Challenge locations that stay are named, and what they made Nginx load.
    #[test]
    fn lines_about_kept_locations_do_not_say_that_all_is_undone() {
        let (old, new_php) = (RunningNginx::PreUpdate, RunningNginx::MaybeNewPhp);
        assert_eq!(old.restored_lines(true), [LOCATIONS_KEPT, FILES_KEPT]);
        let restored = new_php.restored_lines(true);
        assert_eq!(restored[0], LOCATIONS_KEPT);
        assert!(restored[1].contains("already been reloaded with the new PHP version"));
        assert_eq!(restored[2..], [RELOAD_LATER, FILES_KEPT]);
        for running in [old, new_php] {
            let lines = running.restore_failed_lines(true);
            assert!(lines[0].contains("new lines for ACME challenges"));
            assert_eq!(lines[1], running.restore_failed_lines(false)[1]);
        }
    }

    /// `--wp --ssl` that ended with `outcomes`.
    fn wp_ssl(outcomes: [StepOutcome; 2]) -> Records {
        Records::of(&[wp_step(), UpdateStep::Ssl], &outcomes)
    }

    #[test]
    fn test_final_action_follows_outcomes() {
        use FinalNginxAction::*;
        for (outcomes, action) in [
            // Nothing to change, or nothing in the config.
            ([Unchanged, Unchanged], CatchUp),
            ([Changed, Unchanged], CatchUp),
            // An earlier run may have changed it without a reload, and a repeat
            // that fails for another reason must not leave it so.
            ([Changed, FAILED], CatchUp),
            ([FAILED, FAILED], CatchUp),
            ([PRESENT, Skipped], CatchUp),
            ([Changed, Changed], ApplyChanges),
            // Completed work is not left inactive.
            ([FAILED, Changed], ApplyChanges),
            ([Changed, LEFT_MODIFIED], RestorePreUpdate),
        ] {
            let mut records = wp_ssl(outcomes);
            let after = FinalNginxAction::after(&mut records, Reload::Quietly);
            assert_eq!(after, action, "{outcomes:?}");
        }
        assert_eq!(
            FinalNginxAction::after(&mut Records::default(), Reload::Quietly),
            CatchUp
        );
        // A broken leftover config is never reloaded, even with other changes.
        let steps = [UpdateStep::Php(ver("8.3")), UpdateStep::Ssl];
        let mut both = Records::of(&steps, &[Changed, LEFT_MODIFIED]);
        let after = FinalNginxAction::after(&mut both, Reload::Quietly);
        assert_eq!(after, RestorePreUpdate);
        // Once is enough, but a change needs its own reload.
        let done = |records: &mut Records| FinalNginxAction::after(records, Reload::Done);
        assert_eq!(done(&mut wp_ssl([Unchanged, Unchanged])), Nothing);
        assert_eq!(done(&mut wp_ssl([FAILED, PRESENT])), Nothing);
        assert_eq!(done(&mut wp_ssl([Unchanged, Changed])), ApplyChanges);
    }

    #[test]
    fn test_with_reload_only_ever_adds_the_reload() {
        use FinalNginxAction::*;
        for (outcomes, action) in [
            ([Unchanged, FAILED], ApplyChanges),
            ([Unchanged, Changed], ApplyChanges),
            // A pending restore still wins over the reload.
            ([Unchanged, LEFT_MODIFIED], RestorePreUpdate),
        ] {
            let mut records = wp_ssl(outcomes);
            let after = FinalNginxAction::after(&mut records, Reload::Always);
            assert_eq!(after, action, "{outcomes:?}");
        }
    }

    #[test]
    fn every_result_but_a_reload_has_a_code() {
        for (apply, code) in [
            (NotNeeded, None),
            (Reloaded, None),
            (ReloadFailed, Some(ErrorCode::NginxReloadFailed)),
            (CheckFailed, Some(ErrorCode::NginxConfigFailed)),
            (Restored, Some(ErrorCode::NginxConfigFailed)),
            (RestoreFailed, Some(ErrorCode::NginxConfigFailed)),
        ] {
            assert_eq!(nginx_code(apply), code, "{apply:?}");
            assert_eq!(apply.succeeded(), code.is_none(), "{apply:?}");
        }
    }

    #[test]
    fn a_restore_leaves_nothing_only_if_it_worked_and_nginx_has_the_old_php() {
        use SiteState::{Partial, Unchanged};
        for (apply, old_php, maybe_new_php) in [
            (NotNeeded, Unchanged, Unchanged),
            (Reloaded, Unchanged, Unchanged),
            (ReloadFailed, Partial, Partial),
            (CheckFailed, Partial, Partial),
            (Restored, Unchanged, Partial),
            (RestoreFailed, Partial, Partial),
        ] {
            assert_eq!(nginx_state(apply, RunningNginx::PreUpdate), old_php);
            assert_eq!(nginx_state(apply, RunningNginx::MaybeNewPhp), maybe_new_php);
        }
    }

    /// The failed step is not the last one: what the restore says is about the
    /// step that made it necessary.
    #[test]
    fn a_retried_restore_belongs_to_the_step_that_left_the_config_modified() {
        let steps = [UpdateStep::Php(ver("8.3")), wp_step(), UpdateStep::Ssl];
        let outcomes = [LEFT_MODIFIED, FAILED, Skipped];
        for apply in [Restored, RestoreFailed] {
            let mut records = Records::of(&steps, &outcomes);
            let lines = vec!["✗ nginx".to_string()];
            record_result(&mut records, apply, RunningNginx::PreUpdate, lines.clone());
            let all: Vec<_> = records.iter().collect();
            assert_eq!(all.len(), 3, "no record of its own");
            assert_eq!(all[0].lines, lines);
            assert_eq!(all[0].outcome, LEFT_MODIFIED);
            assert_eq!((all[1].lines.len(), all[2].lines.len()), (0, 0));
        }
        // It worked, but the running Nginx may not know.
        let left = StepError::undone(ErrorCode::NginxConfigFailed, SiteState::RolledBack);
        let failure = StepFailure::ConfigLeftModified;
        let left = StepOutcome::Failed(StepError { failure, ..left });
        let mut records = Records::of(&[steps[0].clone(), UpdateStep::Ssl], &[Changed, left]);
        record_result(&mut records, Restored, RunningNginx::MaybeNewPhp, vec![]);
        assert_eq!(records.php(), Some(StepOutcome::Undone));
        assert_eq!(records.state(), SiteState::Partial);
        let error = records.ssl().and_then(StepOutcome::error);
        assert_eq!(error.map(|e| e.state), Some(SiteState::Partial));
    }

    /// The config that a step could not restore is tried again, and may work now.
    #[test]
    fn a_config_left_modified_is_restored_at_the_end() {
        let host = FakeNginx {
            check: Ok(()),
            reload: Ok(()),
        };
        for (writable, apply, content) in [
            (true, Restored, ORIGINAL_CONFIG),
            (false, RestoreFailed, "changed"),
        ] {
            let (ended, records, on_disk) = finish_after(LEFT_MODIFIED, &host, writable);
            assert_eq!((ended, &*on_disk), (apply, content));
            assert_eq!(records.iter().count(), 1);
        }
    }

    /// nginx, as one test wants it.
    struct FakeNginx {
        /// Answer to [`NginxHost::check`].
        check: Result<(), ConfigCheckError>,
        /// Answer to [`NginxHost::reload`].
        reload: Result<(), ReloadError>,
    }

    impl NginxHost for FakeNginx {
        fn check(&self) -> Result<(), ConfigCheckError> {
            self.check.clone()
        }

        fn reload(&self) -> Result<(), ReloadError> {
            self.reload.clone()
        }

        fn reload_quietly(&self) -> Result<(), ReloadError> {
            self.reload.clone()
        }
    }

    /// A reload that nginx refuses with output of its own.
    fn refused() -> ReloadError {
        ReloadError::Refused {
            message: "status 1".into(),
            output: "\n    | why".into(),
        }
    }

    /// A [`Fallback`] to this config, without new locations.
    fn fallback(config: &str) -> Fallback {
        Fallback {
            config: config.to_string(),
            keeps_locations: false,
        }
    }

    /// [`finish_update`] after a `--php` step that changed the config: the
    /// result, the records, and the config on the disk.
    fn finish(host: &FakeNginx, writable: bool) -> (NginxApply, Records, String) {
        finish_after(Changed, host, writable)
    }

    /// [`finish`] after a `--php` step with another `outcome`.
    fn finish_after(
        outcome: StepOutcome,
        host: &FakeNginx,
        writable: bool,
    ) -> (NginxApply, Records, String) {
        let tmp = nginx_writable_tmp();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        let mut config = config_in(&conf_d);
        fs::write(&config.nginx_config_file_path, "changed").unwrap();
        let on_disk = config.nginx_config_file_path.clone();
        if !writable {
            config.nginx_config_file_path = format!("{on_disk}/missing");
        }
        let mut records = Records::of(&[UpdateStep::Php(ver("8.3"))], &[outcome]);
        take_undone(); // Of another test, if all run in one thread.
        let apply = finish_update(
            host,
            &config,
            &fallback(ORIGINAL_CONFIG),
            Reload::Quietly,
            None,
            &mut records,
        );
        assert_eq!(
            take_error_lines(),
            [""; 0],
            "all of them are in the records"
        );
        (apply, records, fs::read_to_string(on_disk).unwrap())
    }

    /// A config on the disk that no step changed, and [`finish_update`] with
    /// `records` and `reload`; `before` is a pre-update config that must never
    /// be written.
    fn finish_unchanged(host: &FakeNginx, reload: Reload, records: &mut Records) -> NginxApply {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, "on disk").unwrap();
        let apply = finish_update(host, &config, &fallback("before"), reload, None, records);
        let on_disk = fs::read_to_string(&config.nginx_config_file_path).unwrap();
        assert_eq!(on_disk, "on disk");
        assert_eq!(take_error_lines(), [""; 0]);
        apply
    }

    /// nginx whose `nginx -t` fails.
    fn invalid() -> FakeNginx {
        FakeNginx {
            check: Err(ConfigCheckError::Invalid("injected".into())),
            reload: Err(refused()),
        }
    }

    /// The only failure in `records`: its code, state and lines.
    fn only_failure(records: &Records) -> (ErrorCode, SiteState, String) {
        let failures: Vec<_> = records.failures().collect();
        let [(record, error)] = failures[..] else {
            panic!("{failures:?}")
        };
        assert_eq!(record.part, UpdatePart::NginxReload);
        (error.code, error.state, record.lines.join("\n"))
    }

    #[test]
    fn a_change_is_live_after_the_reload() {
        let works = FakeNginx {
            check: Ok(()),
            reload: Ok(()),
        };
        let (apply, records, config) = finish(&works, true);
        assert_eq!((apply, &*config), (Reloaded, "changed"));
        assert_eq!(records.rollback(), []);
        assert_eq!(records.php(), Some(Changed));
        assert_eq!(records.failures().count(), 0);
    }

    /// nginx's own output is printed by the reload itself, so only the record
    /// has it a second time.
    #[test]
    fn a_failed_reload_is_recorded_with_the_output_of_nginx() {
        let fails = FakeNginx {
            check: Ok(()),
            reload: Err(refused()),
        };
        let (apply, records, config) = finish(&fails, true);
        assert_eq!((apply, &*config), (ReloadFailed, "changed"));
        assert_eq!(records.php(), Some(Changed));
        let (code, state, text) = only_failure(&records);
        assert_eq!(
            (code, state),
            (ErrorCode::NginxReloadFailed, SiteState::Partial)
        );
        assert_eq!(
            text,
            "✗ Failed to reload Nginx: status 1\n    | why\n  \
             The config is updated and valid; apply it with:\n    \
             sudo nginx -t && sudo systemctl reload nginx"
        );
    }

    /// Else nobody would move an earlier registration out of the site.
    #[test]
    fn a_failed_reload_after_a_new_https_block_tells_to_repeat_ssl() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, "changed").unwrap();
        for (ssl, works, command, expected) in [
            (
                Changed,
                false,
                Some("sudo e2sp update x --ssl"),
                (true, true),
            ),
            // The setup prints its own.
            (Changed, false, None, (true, false)),
            (
                Changed,
                true,
                Some("sudo e2sp update x --ssl"),
                (false, false),
            ),
            (
                Unchanged,
                false,
                Some("sudo e2sp update x --ssl"),
                (false, false),
            ),
        ] {
            let host = FakeNginx {
                check: Ok(()),
                reload: if works { Ok(()) } else { Err(refused()) },
            };
            let steps = [UpdateStep::Php(ver("8.3")), UpdateStep::Ssl];
            let mut records = Records::of(&steps, &[Changed, ssl]);
            let fallback = fallback("before");
            let quietly = Reload::Quietly;
            let apply = finish_update(&host, &config, &fallback, quietly, command, &mut records);
            let told = records.failures().any(|(record, _)| {
                let last = record.lines.last().unwrap();
                last.ends_with("certificate: sudo e2sp update x --ssl")
            });
            assert_eq!((needs_ssl_again(&records, apply), told), expected);
        }
    }

    /// Nothing to change: success only if Nginx runs what is on the disk. The
    /// config is not touched, whatever fails.
    #[test]
    fn without_a_change_nginx_must_load_the_config_as_it_is() {
        let invalid = || Err(ConfigCheckError::Invalid("injected".into()));
        for (check, reload, expected, code, cause) in [
            (Ok(()), Ok(()), Reloaded, None, ""),
            (
                Ok(()),
                Err(refused()),
                ReloadFailed,
                Some(ErrorCode::NginxReloadFailed),
                "status 1\n    | why",
            ),
            (
                invalid(),
                Ok(()),
                CheckFailed,
                Some(ErrorCode::NginxConfigFailed),
                "injected",
            ),
        ] {
            let tmp = nginx_writable_tmp();
            let config = config_in(tmp.path());
            fs::write(&config.nginx_config_file_path, "on disk").unwrap();
            let mut records = Records::of(&[UpdateStep::Php(ver("8.3"))], &[Unchanged]);
            let host = FakeNginx { check, reload };
            let quietly = Reload::Quietly;
            let apply = finish_update(
                &host,
                &config,
                &fallback("before"),
                quietly,
                None,
                &mut records,
            );
            assert_eq!(apply, expected);
            let on_disk = fs::read_to_string(&config.nginx_config_file_path).unwrap();
            assert_eq!(on_disk, "on disk");
            let Some(code) = code else {
                assert_eq!(records.failures().count(), 0);
                continue;
            };
            let (failed_with, state, text) = only_failure(&records);
            assert_eq!((failed_with, state), (code, SiteState::Partial));
            let problem = "✗ The Nginx config of site 'example.com' needed no change, but";
            assert!(text.starts_with(problem) && text.contains(cause), "{text}");
        }
    }

    /// The step's failure stays, whether or not Nginx could catch up; if not,
    /// that is a second one.
    #[test]
    fn a_failed_step_does_not_keep_nginx_from_catching_up() {
        let steps = [UpdateStep::Php(ver("8.3")), wp_step()];
        let records = || Records::of(&steps, &[Unchanged, PRESENT]);
        let (works, reload_fails) = (
            FakeNginx {
                check: Ok(()),
                reload: Ok(()),
            },
            FakeNginx {
                check: Ok(()),
                reload: Err(refused()),
            },
        );
        let mut caught_up = records();
        let apply = finish_unchanged(&works, Reload::Quietly, &mut caught_up);
        assert_eq!((apply, caught_up), (Reloaded, records()));

        for (host, expected, code, cause) in [
            (
                reload_fails,
                ReloadFailed,
                ErrorCode::NginxReloadFailed,
                "| why",
            ),
            (
                invalid(),
                CheckFailed,
                ErrorCode::NginxConfigFailed,
                "injected",
            ),
        ] {
            let mut records = records();
            let apply = finish_unchanged(&host, Reload::Quietly, &mut records);
            assert_eq!(apply, expected);
            assert_eq!(records.wordpress(), Some(PRESENT));
            let failures: Vec<_> = records.failures().collect();
            let [_, (nginx, error)] = failures[..] else {
                panic!("{failures:?}")
            };
            assert_eq!(nginx.part, UpdatePart::NginxReload);
            assert_eq!(error, StepError::partial(code));
            let text = nginx.lines.join("\n");
            let problem =
                "✗ This update did not change the Nginx config of site 'example.com', but";
            assert!(text.starts_with(problem) && text.contains(cause), "{text}");
        }
    }

    /// A step that `nginx -t` made to fail, and that took its change back.
    const REJECTED: StepOutcome = StepOutcome::Failed(StepError {
        failure: StepFailure::ConfigIntact,
        code: ErrorCode::NginxConfigFailed,
        state: SiteState::RolledBack,
    });

    /// One fault is one failure, whenever it began; but a step that relies on
    /// Nginx is no less unsure because of it, and a failed reload is news.
    #[test]
    fn a_fault_that_a_step_has_met_is_not_reported_again() {
        let php_ssl = [UpdateStep::Php(ver("8.3")), UpdateStep::Ssl];
        let reload_fails = || FakeNginx {
            check: Ok(()),
            reload: Err(refused()),
        };
        for (outcomes, known) in [
            ([REJECTED, Skipped], true),
            ([Unchanged, REJECTED], false),
            ([REJECTED, Unchanged], false),
            // Another failure says nothing about Nginx.
            ([FAILED, Skipped], false),
            ([FAILED, REJECTED], true),
            ([Unchanged, Unchanged], false),
        ] {
            let before = Records::of(&php_ssl, &outcomes);
            let mut records = Records::of(&php_ssl, &outcomes);
            let apply = finish_unchanged(&invalid(), Reload::Quietly, &mut records);
            assert_eq!(apply, CheckFailed, "{outcomes:?}");
            assert_eq!(records == before, known, "{outcomes:?}");
            let expected = match known {
                true => before.state(),
                false => SiteState::Partial,
            };
            assert_eq!(records.state(), expected, "{outcomes:?}");

            let mut records = Records::of(&php_ssl, &outcomes);
            let apply = finish_unchanged(&reload_fails(), Reload::Quietly, &mut records);
            assert_eq!(apply, ReloadFailed);
            let news = |(_, error): (_, StepError)| error.code == ErrorCode::NginxReloadFailed;
            assert!(records.failures().any(news), "{outcomes:?}");
            assert_eq!(records.state(), SiteState::Partial);
        }
        // A WordPress that was added does not rely on Nginx.
        let steps = [UpdateStep::Php(ver("8.3")), wp_step()];
        assert!(check_failure_is_known(&Records::of(
            &steps,
            &[REJECTED, Changed]
        )));
        // Nor is a fault known that a step could not take back.
        assert!(!check_failure_is_known(&Records::of(
            &steps,
            &[LEFT_MODIFIED, Changed]
        )));
    }

    /// Nothing is printed for a known fault; without one the caller hears of it.
    #[test]
    fn a_known_fault_is_not_printed_again() {
        for (known, lines) in [(true, 0), (false, 1)] {
            take_error_lines(); // Of another test, if all run in one thread.
            assert_eq!(load_unchanged(&invalid(), "x", known), CheckFailed);
            assert_eq!(take_error_lines().len().min(1), lines);
        }
    }

    /// A resumed switch: Nginx may run an older config, and there is nothing to
    /// restore.
    #[test]
    fn a_failed_check_without_a_change_restores_nothing_and_does_not_say_so() {
        let mut records = Records::of(&[UpdateStep::Ssl], &[Unchanged]);
        let apply = finish_unchanged(&invalid(), Reload::Always, &mut records);
        assert_eq!(apply, CheckFailed);
        let (code, state, text) = only_failure(&records);
        assert_eq!(
            (code, state),
            (ErrorCode::NginxConfigFailed, SiteState::Partial)
        );
        assert_eq!(
            text,
            "✗ The Nginx config of site 'example.com' needed no change, but Nginx could not be \
             reloaded and may still use an older one.\nNginx error: \ninjected\n  \
             Fix the cause, then run: sudo nginx -t && sudo systemctl reload nginx"
        );
    }

    /// Without a change, the other results are those of a reload.
    #[test]
    fn a_resumed_switch_needs_the_reload() {
        for (reload, expected) in [(Ok(()), Reloaded), (Err(refused()), ReloadFailed)] {
            let mut records = Records::of(&[UpdateStep::Ssl], &[Unchanged]);
            let host = FakeNginx {
                check: Ok(()),
                reload,
            };
            let apply = finish_unchanged(&host, Reload::Always, &mut records);
            assert_eq!(apply, expected);
            assert_eq!(records.failures().count(), usize::from(!apply.succeeded()));
        }
    }

    /// The reload before the steps failed, then the one for the new PHP version.
    #[test]
    fn a_second_failed_reload_joins_the_first() {
        let mut records = Records::default();
        let first = StepError::partial(ErrorCode::NginxReloadFailed);
        records.push_nginx_failure(first, vec!["✗ first".into()]);
        records.push(UpdatePart::Step(UpdateStep::Ssl), Skipped, vec![]);
        let php = UpdatePart::Step(UpdateStep::Php(ver("8.3")));
        records.push(php, Changed, vec![]);
        let lines = vec!["✗ second".into()];
        record_result(&mut records, Restored, RunningNginx::PreUpdate, lines);
        let (code, state, text) = only_failure(&records);
        // The restore itself left nothing, but the first failure did.
        assert_eq!(
            (code, state),
            (ErrorCode::NginxConfigFailed, SiteState::Partial)
        );
        assert_eq!(text, "✗ first\n✗ second");
        assert_eq!(records.php(), Some(StepOutcome::Undone));
    }

    #[test]
    fn an_invalid_result_is_taken_back_and_recorded() {
        let invalid = FakeNginx {
            check: Err(ConfigCheckError::Invalid("injected".into())),
            reload: Err(refused()),
        };
        let (apply, records, config) = finish(&invalid, true);
        assert_eq!((apply, &*config), (Restored, ORIGINAL_CONFIG));
        let config_step = StepCode::NginxConfig;
        assert_eq!(records.rollback(), [RollbackStep::done(config_step)]);
        assert_eq!(records.php(), Some(StepOutcome::Undone));
        assert_eq!(records.state(), SiteState::RolledBack);
        let (code, _, text) = only_failure(&records);
        assert_eq!(code, ErrorCode::NginxConfigFailed);
        assert!(text.contains("injected"), "{text}");
        assert!(text.ends_with(FILES_KEPT), "{text}");

        let (apply, records, config) = finish(&invalid, false);
        assert_eq!((apply, &*config), (RestoreFailed, "changed"));
        assert_eq!(records.php(), Some(Changed));
        let (_, state, text) = only_failure(&records);
        assert_eq!(state, SiteState::Partial);
        assert!(text.contains("CRITICAL"), "{text}");
        let why = text.split_once("CRITICAL: ").unwrap().1.lines().next();
        let not_restored = RollbackStep::failed(config_step, why.unwrap());
        assert_eq!(records.rollback(), [not_restored]);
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
}
