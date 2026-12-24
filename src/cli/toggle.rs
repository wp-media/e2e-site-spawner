//! `deactivate` and `activate`: take a site offline by renaming its nginx
//! config from `<site>.conf` to `<site>.conf.deactivated`, and back. Files,
//! database, certificates and the config's content stay as they are.
//!
//! What the `--json` document says for each ending:
//! `docs/plans/json-output.md`, J4.1.

use std::io;
use std::path::Path;

use crate::cli::catch_up::catch_up;
use crate::cli::commands::{
    check_case_variant, check_name_and_paths, check_nginx_configuration, unmanaged_refusal,
};
use crate::cli::migrate::hint::warn_after_activation;
use crate::cli::outcome::{
    CommandError, CommandOutput, ErrorCode, Outcome, Report, RollbackStep, SiteState, StepCode,
    ToggleReport,
};
use crate::cli::recovery::{Aftermath, RELOAD_NGINX};
use crate::cli::setup::update::shell_quote;
use crate::constants::{NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::conf_scan::config_site_names;
use crate::nginx::config::{ConfigCheckError, NginxConfig, validate_nginx_configuration};
use crate::nginx::managed::{
    ConfigFileState, ConfigRole, RenameDecision, SiteConfigs, rename_decision,
};
use crate::nginx::{ReloadError, reload_nginx, reload_nginx_quietly};
use crate::utils::fs_atomic::rename_noreplace;
use crate::utils::term::{err, out};

/// The two config renames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiteToggle {
    /// `e2sp deactivate`: `.conf` → `.conf.deactivated`.
    Deactivate,
    /// `e2sp activate`: the reverse.
    Activate,
}

impl SiteToggle {
    /// The command name, as used in messages.
    fn verb(self) -> &'static str {
        match self {
            Self::Deactivate => "deactivate",
            Self::Activate => "activate",
        }
    }

    /// The action, as used in messages.
    fn noun(self) -> &'static str {
        match self {
            Self::Deactivate => "deactivation",
            Self::Activate => "activation",
        }
    }

    /// The config renamed away from.
    fn source(self) -> ConfigRole {
        match self {
            Self::Deactivate => ConfigRole::Active,
            Self::Activate => ConfigRole::Deactivated,
        }
    }

    /// The config renamed to.
    fn target(self) -> ConfigRole {
        match self {
            Self::Deactivate => ConfigRole::Deactivated,
            Self::Activate => ConfigRole::Active,
        }
    }

    /// What to do with the site's `configs`.
    fn decision(self, configs: &SiteConfigs) -> RenameDecision {
        rename_decision(configs.state(self.source()), configs.state(self.target()))
    }
}

/// Takes a site offline without deleting anything of it.
///
/// Nothing to do but a reload, and no error, if it has no active config: it is
/// deactivated already, or does not exist.
///
/// # Arguments
///
/// * `site_name` - The site.
///
/// # Returns
///
/// A [`ToggleReport`].
///
/// # Errors
///
/// Printed. Before any change: the nginx configuration is invalid already, the
/// name is not valid or differs from a configured site only in letter case, the
/// config is not e2sp's, or both configs exist. Later: see [`Rename::run`]
/// and [`nothing_to_do`].
pub fn deactivate_site(site_name: &str) -> Outcome {
    toggle_site(site_name, SiteToggle::Deactivate)
}

/// Puts a deactivated site back online.
///
/// Nothing to do but a reload, and no error, if it is active already. Either way a
/// warning says if its certificate needs `migrate-acme`; that is read from files, and
/// never changes how the command ends.
///
/// # Arguments
///
/// * `site_name` - The site.
///
/// # Returns
///
/// A [`ToggleReport`].
///
/// # Errors
///
/// See [`deactivate_site`]; also `site_not_found`.
pub fn activate_site(site_name: &str) -> Outcome {
    toggle_site(site_name, SiteToggle::Activate)
}

/// Checks, then renames ([`toggle_site_config`]) with the real nginx.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `toggle` - Which rename.
///
/// # Errors
///
/// See [`deactivate_site`].
fn toggle_site(site_name: &str, toggle: SiteToggle) -> Outcome {
    out!("Attempting to {} site: {site_name}", toggle.verb());
    check_nginx_configuration(toggle.noun())?;
    let nginx_config = NginxConfig::new(
        site_name.to_string(),
        SITES_PATH.to_string(),
        NGINX_CONF_D_PATH.to_string(),
        false,
    );
    check_name_and_paths(&nginx_config)?;
    let configs = SiteConfigs::inspect(&nginx_config.nginx_config_file_path);
    // Without a change nobody expects nginx's notices about a reload.
    let reload = match toggle.decision(&configs) {
        RenameDecision::NothingToDo => reload_nginx_quietly,
        _ => reload_nginx,
    };
    let nginx = (validate_nginx_configuration, reload);
    let report = toggle_site_config(site_name, &configs, toggle, nginx)?;
    if toggle == SiteToggle::Activate {
        warn_after_activation(&nginx_config);
    }
    Ok(output(report))
}

/// The command's output around its `report`.
fn output(report: ToggleReport) -> CommandOutput {
    CommandOutput {
        result: Some(Report::Toggle(report)),
        ..CommandOutput::default()
    }
}

/// Whether neither of the site's own configs exists (pure): only then may a
/// letter-case variant be the site the operator meant
/// ([`check_case_variant`]); an already (de)activated site is not.
///
/// # Arguments
///
/// * `configs` - The site's inspected configs.
fn has_no_config(configs: &SiteConfigs) -> bool {
    configs.active == ConfigFileState::Absent && configs.deactivated == ConfigFileState::Absent
}

/// What exists of a site now.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `configs` - Its configs, inspected after the last change.
/// * `changed` - This run renamed the config, and that was not undone.
fn report(site_name: &str, configs: &SiteConfigs, changed: bool) -> ToggleReport {
    let exists = !has_no_config(configs);
    ToggleReport {
        site: site_name.to_string(),
        exists,
        active: exists.then_some(configs.active != ConfigFileState::Absent),
        changed,
    }
}

/// Renames a site's config for `toggle` if [`rename_decision`] allows it.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `configs` - The site's inspected configs.
/// * `toggle` - Which rename.
/// * `nginx` - Runs `nginx -t` and `nginx -s reload`.
///
/// # Returns
///
/// What exists now; `changed` is `false` when there was nothing to rename.
///
/// # Errors
///
/// `site_not_managed`, `target_exists` (the rename would overwrite it), or see
/// [`nothing_to_do`] and [`Rename::run`]; printed.
fn toggle_site_config(
    site_name: &str,
    configs: &SiteConfigs,
    toggle: SiteToggle,
    nginx: (
        impl FnOnce() -> Result<(), ConfigCheckError>,
        impl FnOnce() -> Result<(), ReloadError>,
    ),
) -> Result<ToggleReport, CommandError> {
    let rename = Rename {
        site_name,
        configs,
        toggle,
    };
    match toggle.decision(configs) {
        RenameDecision::Rename => rename.run(nginx),
        RenameDecision::NothingToDo => nothing_to_do(site_name, configs, toggle, nginx),
        RenameDecision::RefuseUnmanaged => {
            let lines = unmanaged_refusal(site_name, toggle.verb(), rename.source());
            Err(CommandError::refusal(ErrorCode::SiteNotManaged, &lines))
        }
        RenameDecision::RefuseTargetExists => Err(rename.target_exists()),
    }
}

/// Reports a site that is in the wanted state already, once nginx has loaded that
/// state ([`catch_up`]): an earlier run may have been killed after its rename, or
/// failed to reload. A site that does not exist is not active, so only `activate`
/// refuses it.
///
/// # Arguments
///
/// See [`toggle_site_config`].
///
/// # Errors
///
/// Printed: `name_conflict` (no config, but one of a legacy site whose name
/// differs only in letter case), `site_not_found`. `partial`, with the report:
/// `nginx_config_failed`, `nginx_reload_failed`.
fn nothing_to_do(
    site_name: &str,
    configs: &SiteConfigs,
    toggle: SiteToggle,
    nginx: (
        impl FnOnce() -> Result<(), ConfigCheckError>,
        impl FnOnce() -> Result<(), ReloadError>,
    ),
) -> Result<ToggleReport, CommandError> {
    if has_no_config(configs) {
        check_case_variant(site_name, &config_site_names(NGINX_CONF_D_PATH))?;
        if toggle == SiteToggle::Activate {
            let lines = unknown_site_refusal(site_name);
            return Err(CommandError::refusal(ErrorCode::SiteNotFound, &lines));
        }
    }
    let found = report(site_name, configs, false);
    match catch_up(&not_loaded_problem(&found), nginx) {
        Ok(()) => {
            out!("Nothing to {} for site '{site_name}'.", toggle.verb());
            Ok(found)
        }
        Err(e) => Err(CommandError::new(e.code, SiteState::Partial, &e.text)
            .with_recovery(e.recovery)
            .with_output(output(found))),
    }
}

/// What a failed reload means for a site that needed no change (pure).
///
/// # Arguments
///
/// * `found` - The site.
fn not_loaded_problem(found: &ToggleReport) -> String {
    let (state, effect) = match found.active {
        Some(true) => ("is active already", "may not serve it yet"),
        Some(false) => ("is deactivated already", "may still serve it"),
        None => ("does not exist", "may still serve it"),
    };
    let site_name = &found.site;
    format!("Site '{site_name}' {state}, but Nginx could not be reloaded and {effect}.")
}

/// Message for `activate` of a site without a config.
///
/// # Arguments
///
/// * `site_name` - The site.
fn unknown_site_refusal(site_name: &str) -> Vec<String> {
    vec![
        format!("✗ Site '{site_name}' does not exist (no Nginx config). Cannot activate."),
        format!(
            "  Check the name with `e2sp list`, or create the site with `e2sp spawn {site_name}`."
        ),
    ]
}

/// Message for a rename refused because its target already exists.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `verb` - The refused command (`activate`, `deactivate`).
/// * `source` - The config that would be renamed.
/// * `target` - The existing config the rename would overwrite.
fn target_exists_refusal(site_name: &str, verb: &str, source: &str, target: &str) -> Vec<String> {
    vec![
        format!(
            "✗ Site '{site_name}' has both '{source}' and '{target}'. Cannot {verb} without overwriting '{target}'."
        ),
        "  Remove or merge one of them by hand; nothing was changed.".to_string(),
    ]
}

/// A rename that is allowed, as one transaction: it lasts only if nginx accepts
/// the configuration.
struct Rename<'a> {
    /// The site.
    site_name: &'a str,
    /// Its configs, inspected before the rename.
    configs: &'a SiteConfigs,
    /// Which rename.
    toggle: SiteToggle,
}

impl Rename<'_> {
    /// Path of the config renamed away from.
    fn source(&self) -> &str {
        self.configs.path(self.toggle.source())
    }

    /// Path of the config renamed to.
    fn target(&self) -> &str {
        self.configs.path(self.toggle.target())
    }

    /// Both configs as they are now.
    fn look_again(&self) -> SiteConfigs {
        SiteConfigs::inspect(self.configs.path(ConfigRole::Active))
    }

    /// Whether `configs` has the file renamed away from, and the one renamed to.
    fn present(&self, configs: &SiteConfigs) -> (bool, bool) {
        let exists = |role| configs.state(role) != ConfigFileState::Absent;
        (exists(self.toggle.source()), exists(self.toggle.target()))
    }

    /// Renames, has nginx check the result, and reloads it.
    ///
    /// The check comes before the reload, because `nginx -s reload` is no proof:
    /// it exits 0 for faults that only the running nginx finds, e.g. an
    /// undefined shared memory zone. After it, the same check would find nothing
    /// new. (A port held by another program is found by neither.)
    ///
    /// # Arguments
    ///
    /// * `check`, `reload` - See [`toggle_site_config`].
    ///
    /// # Errors
    ///
    /// See [`Self::not_renamed`], [`Self::undo`], [`Self::not_reloaded`].
    fn run(
        &self,
        (check, reload): (
            impl FnOnce() -> Result<(), ConfigCheckError>,
            impl FnOnce() -> Result<(), ReloadError>,
        ),
    ) -> Result<ToggleReport, CommandError> {
        // No-overwrite rename: a target created since the check is never clobbered.
        rename_noreplace(Path::new(self.source()), Path::new(self.target()))
            .map_err(|e| self.not_renamed(&e))?;
        check().map_err(|e| self.undo(&e))?;
        reload().map_err(|e| self.not_reloaded(&e))?;
        let (site_name, verb) = (self.site_name, self.toggle.verb());
        out!("✓ Site '{site_name}' {verb}d successfully.");
        Ok(report(site_name, &self.look_again(), true))
    }

    /// The refusal to overwrite the target; printed.
    fn target_exists(&self) -> CommandError {
        let verb = self.toggle.verb();
        let lines = target_exists_refusal(self.site_name, verb, self.source(), self.target());
        CommandError::refusal(ErrorCode::TargetExists, &lines)
    }

    /// The error of a failed rename, by what exists now: something else may have
    /// changed the files since they were inspected. Printed.
    ///
    /// `target_exists` if the target appeared in between. Else
    /// `filesystem_failed`: `partial` if both files exist, as
    /// [`rename_noreplace`] links and unlinks where the filesystem has no atomic
    /// no-overwrite rename, and undoes the link only as far as it can; with one
    /// file or none, nothing of this run is left.
    fn not_renamed(&self, error: &io::Error) -> CommandError {
        let now = self.look_again();
        let both = self.present(&now) == (true, true);
        if both && error.kind() == io::ErrorKind::AlreadyExists {
            return self.target_exists();
        }
        let (site_name, verb) = (self.site_name, self.toggle.verb());
        let mut text = format!("✗ Failed to {verb} site '{site_name}': {error}");
        let mut state = SiteState::Unchanged;
        if both {
            text = format!("{text}\n{}", self.both_exist_hint());
            state = SiteState::Partial;
        }
        CommandError::report(ErrorCode::FilesystemFailed, state, &text)
            .with_output(output(report(site_name, &now, both)))
    }

    /// What a person must do with two configs of one site.
    fn both_exist_hint(&self) -> String {
        format!(
            "  Both '{}' and '{}' exist now: compare them, then remove one by hand.",
            self.source(),
            self.target()
        )
    }

    /// Undoes the rename because nginx does not accept its result, or could not
    /// say so: the running nginx has not loaded it, so the way back is safe,
    /// while an unchecked configuration may keep nginx from starting again.
    /// No reload is needed. Returns the error, `nginx_config_failed`; printed.
    ///
    /// # Arguments
    ///
    /// * `cause` - Why `nginx -t` did not pass.
    fn undo(&self, cause: &ConfigCheckError) -> CommandError {
        let (site_name, verb) = (self.site_name, self.toggle.verb());
        let text = format!("✗ Cannot {verb} site '{site_name}': {cause}");
        let undone = rename_noreplace(Path::new(self.target()), Path::new(self.source()));
        let now = self.look_again();
        let (text, after, changed) = match undone {
            Ok(()) => {
                let after = Aftermath {
                    state: SiteState::RolledBack,
                    recovery: Vec::new(),
                    rollback: Some(vec![RollbackStep::done(StepCode::NginxConfig)]),
                };
                let undone = "  The change was undone: the site is as it was before.";
                (format!("{text}\n{undone}"), after, false)
            }
            Err(e) => {
                let (hint, recovery) = self.still_renamed(&now);
                let cause = format!("The change could not be undone: {e}");
                let after = Aftermath {
                    state: SiteState::Partial,
                    recovery,
                    rollback: Some(vec![RollbackStep::failed(StepCode::NginxConfig, &cause)]),
                };
                let changed = self.present(&now).1;
                (format!("{text}\n✗ {cause}\n{hint}"), after, changed)
            }
        };
        err!("{text}");
        CommandError::after_rollback(ErrorCode::NginxConfigFailed, &text, after)
            .with_output(output(report(site_name, &now, changed)))
    }

    /// What to do after a failed undo: a hint, and `recovery`. There are
    /// commands only if the renamed file is the one that exists; else something
    /// else changed the files too, and a person must look.
    ///
    /// # Arguments
    ///
    /// * `now` - The configs after the attempt.
    fn still_renamed(&self, now: &SiteConfigs) -> (String, Vec<String>) {
        match self.present(now) {
            (false, true) => {
                let commands = vec![self.undo_command(), RELOAD_NGINX.to_string()];
                let hint = "  Nginx may not start again until the config has its old name. Run as root, in this order:";
                (format!("{hint}\n    {}", commands.join("\n    ")), commands)
            }
            (true, true) => (self.both_exist_hint(), Vec::new()),
            (true, false) => {
                let hint = format!("  '{}' exists again: check it.", self.source());
                (hint, Vec::new())
            }
            (false, false) => {
                let hint = "  The site has no config any more: something else removed it.";
                (hint.to_string(), Vec::new())
            }
        }
    }

    /// The shell command that undoes the rename. It fails if the old name is
    /// taken; `mv -n` alone would skip and report success.
    fn undo_command(&self) -> String {
        let (from, to) = (shell_quote(self.target()), shell_quote(self.source()));
        format!("[ ! -e {to} ] && [ ! -L {to} ] && mv -nT {from} {to}")
    }

    /// The error of a failed reload, `nginx_reload_failed`; printed. The rename
    /// stays: nginx accepts the configuration and will use it when it is started
    /// or reloaded, which is all that is missing.
    fn not_reloaded(&self, error: &ReloadError) -> CommandError {
        let text = |cause: &str| {
            format!(
                "✗ Failed to reload Nginx: {cause}\n  The config is renamed, but Nginx may still run without this change. Start Nginx if it is stopped, else run as root:\n    {RELOAD_NGINX}"
            )
        };
        // nginx's own words are printed already; the document needs them too.
        err!("{}", text(&error.to_string()));
        let text = text(&error.with_output());
        CommandError::new(ErrorCode::NginxReloadFailed, SiteState::Partial, &text)
            .with_recovery(vec![RELOAD_NGINX.to_string()])
            .with_output(output(report(self.site_name, &self.look_again(), true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::NGINX_HTTP_CONFIG_MARKER;
    use crate::nginx::managed::ConfigRole::{Active, Deactivated};
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use tempfile::TempDir;

    const BOTH: [SiteToggle; 2] = [SiteToggle::Deactivate, SiteToggle::Activate];

    /// Both config paths of `x.com` in a new directory.
    fn config_paths() -> (TempDir, PathBuf, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let active = tmp.path().join("x.com.conf");
        let deactivated = tmp.path().join("x.com.conf.deactivated");
        (tmp, active, deactivated)
    }

    /// Writes a managed (HTTP-marker) config at `path`.
    fn write_managed(path: &Path) {
        fs::write(path, format!("# {NGINX_HTTP_CONFIG_MARKER}\n")).unwrap();
    }

    /// Runs `toggle` on the configs of `x.com` next to `active`.
    fn run(active: &Path, toggle: SiteToggle) -> Result<ToggleReport, CommandError> {
        run_on(&inspect(active), toggle, || Ok(()))
    }

    /// The configs of `x.com` as they are now.
    fn inspect(active: &Path) -> SiteConfigs {
        SiteConfigs::inspect(active.to_str().unwrap())
    }

    /// Runs `toggle` on `configs`, maybe outdated ones, with an nginx that
    /// answers `nginx -t` as `check` does and is reloaded only after success.
    fn run_on(
        configs: &SiteConfigs,
        toggle: SiteToggle,
        check: impl FnOnce() -> Result<(), ConfigCheckError>,
    ) -> Result<ToggleReport, CommandError> {
        let passed = Cell::new(false);
        let check = || check().inspect(|()| passed.set(true));
        let reload = || {
            assert!(passed.get(), "reloaded an unchecked configuration");
            Ok(())
        };
        toggle_site_config("x.com", configs, toggle, (check, reload))
    }

    /// Source and target of `toggle`.
    fn ends<'a>(toggle: SiteToggle, active: &'a Path, off: &'a Path) -> (&'a Path, &'a Path) {
        match toggle {
            SiteToggle::Deactivate => (active, off),
            SiteToggle::Activate => (off, active),
        }
    }

    /// `result` as the document has it.
    fn result(active: Option<bool>, changed: bool) -> serde_json::Value {
        serde_json::to_value(report(active, changed)).unwrap()
    }

    /// The report of `x.com`.
    fn report(active: Option<bool>, changed: bool) -> ToggleReport {
        ToggleReport {
            site: "x.com".into(),
            exists: active.is_some(),
            active,
            changed,
        }
    }

    /// The part of the document of `error` at `pointer`.
    fn shown(error: CommandError, pointer: &str) -> serde_json::Value {
        let document = crate::cli::outcome::document(Some("x"), &Err(error)).unwrap();
        let document: serde_json::Value = serde_json::from_str(&document).unwrap();
        document.pointer(pointer).unwrap().clone()
    }

    #[test]
    fn test_target_exists_refusal_names_both_files() {
        let lines = target_exists_refusal("x.com", "activate", "/c/a.deactivated", "/c/a");
        assert_eq!(
            lines[0],
            "✗ Site 'x.com' has both '/c/a.deactivated' and '/c/a'. Cannot activate without overwriting '/c/a'."
        );
        assert!(lines[1].contains("nothing was changed"), "{lines:?}");
    }

    #[test]
    fn test_site_toggle_roles_are_mirrored() {
        let d = SiteToggle::Deactivate;
        let a = SiteToggle::Activate;
        assert_eq!(
            (d.verb(), d.noun(), d.source(), d.target()),
            ("deactivate", "deactivation", Active, Deactivated)
        );
        assert_eq!(
            (a.verb(), a.noun(), a.source(), a.target()),
            ("activate", "activation", Deactivated, Active)
        );
    }

    #[test]
    fn test_toggle_site_config_renames_a_managed_config_both_ways() {
        let (_tmp, active, deactivated) = config_paths();
        write_managed(&active);
        let content = fs::read(&active).unwrap();

        let renamed = run(&active, SiteToggle::Deactivate);
        assert_eq!(renamed, Ok(report(Some(false), true)));
        assert!(!active.exists());
        assert_eq!(fs::read(&deactivated).unwrap(), content);

        let renamed = run(&active, SiteToggle::Activate);
        assert_eq!(renamed, Ok(report(Some(true), true)));
        assert!(!deactivated.exists());
        assert_eq!(fs::read(&active).unwrap(), content);
    }

    #[test]
    fn nothing_to_do_tells_an_unknown_site_from_one_in_that_state() {
        let (_tmp, active, deactivated) = config_paths();
        let unknown = run(&active, SiteToggle::Deactivate);
        assert_eq!(unknown, Ok(report(None, false)));
        let unknown = run(&active, SiteToggle::Activate).unwrap_err();
        assert_eq!(unknown.code(), ErrorCode::SiteNotFound);
        assert_eq!(unknown.state(), SiteState::Unchanged);
        let hint = shown(unknown, "/error/details/0");
        assert!(hint.as_str().unwrap().contains("`e2sp spawn x.com`"));
        write_managed(&active);
        let unchanged = run(&active, SiteToggle::Activate);
        assert_eq!(unchanged, Ok(report(Some(true), false)));
        fs::rename(&active, &deactivated).unwrap();
        let unchanged = run(&active, SiteToggle::Deactivate);
        assert_eq!(unchanged, Ok(report(Some(false), false)));
    }

    /// Without a change nginx is checked and reloaded all the same; if that
    /// fails, the result still tells what is on the disk.
    #[test]
    fn nothing_to_do_is_partial_if_nginx_cannot_catch_up() {
        for (toggle, exists, active, effect) in [
            (
                SiteToggle::Activate,
                true,
                Some(true),
                "is active already, but Nginx could not be reloaded and may not serve it yet.",
            ),
            (
                SiteToggle::Deactivate,
                true,
                Some(false),
                "is deactivated already, but Nginx could not be reloaded and may still serve it.",
            ),
            (
                SiteToggle::Deactivate,
                false,
                None,
                "does not exist, but Nginx could not be reloaded and may still serve it.",
            ),
        ] {
            let (_tmp, on, off) = config_paths();
            if exists {
                write_managed(ends(toggle, &on, &off).1);
            }
            let configs = inspect(&on);
            let failed = |error: CommandError, code, recovery: &[&str]| {
                assert_eq!((error.code(), error.state()), (code, SiteState::Partial));
                let document = shown(error, "");
                assert_eq!(document["result"], result(active, false));
                assert_eq!(
                    document["error"]["message"],
                    format!("Site 'x.com' {effect}")
                );
                assert_eq!(document["error"]["recovery"], serde_json::json!(recovery));
                assert!(document["error"]["rollback"].is_null());
            };
            let bad = || Err(ConfigCheckError::Invalid("bad".into()));
            let error = run_on(&configs, toggle, bad).unwrap_err();
            failed(error, ErrorCode::NginxConfigFailed, &[]);

            let refuse = || Err(ReloadError::TimedOut("hung".into()));
            let nginx = (|| Ok(()), refuse);
            let error = toggle_site_config("x.com", &configs, toggle, nginx).unwrap_err();
            failed(error, ErrorCode::NginxReloadFailed, &[RELOAD_NGINX]);
        }
    }

    #[test]
    fn unmanaged_and_doubled_configs_are_refused_untouched() {
        let (_tmp, active, deactivated) = config_paths();
        let refused = |toggle| {
            let error = run(&active, toggle).unwrap_err();
            assert_eq!(error.state(), SiteState::Unchanged);
            let code = error.code();
            assert!(shown(error, "/result").is_null());
            code
        };
        write_managed(&active);
        write_managed(&deactivated);
        for toggle in BOTH {
            assert_eq!(refused(toggle), ErrorCode::TargetExists);
        }
        for path in [&active, &deactivated] {
            fs::write(path, "server {}").unwrap();
        }
        for toggle in BOTH {
            assert_eq!(refused(toggle), ErrorCode::SiteNotManaged);
        }
        assert_eq!(fs::read_to_string(&active).unwrap(), "server {}");
        assert_eq!(fs::read_to_string(&deactivated).unwrap(), "server {}");
    }

    #[test]
    fn test_has_no_config_only_when_both_configs_are_absent() {
        let (_tmp, active, deactivated) = config_paths();
        let inspect = || inspect(&active);
        assert!(has_no_config(&inspect()));
        write_managed(&deactivated);
        assert!(!has_no_config(&inspect()));
        fs::remove_file(&deactivated).unwrap();
        fs::write(&active, "server {}").unwrap();
        assert!(!has_no_config(&inspect()));
    }

    /// Something else changes the files between the inspection and the rename:
    /// the error tells what exists then, and nothing is overwritten.
    #[test]
    fn a_lost_race_is_reported_as_it_is() {
        for toggle in BOTH {
            let (_tmp, active, off) = config_paths();
            let (source, target) = ends(toggle, &active, &off);
            let lost = |configs: &SiteConfigs| {
                let error = run_on(configs, toggle, || panic!("nothing to check")).unwrap_err();
                assert_eq!(error.state(), SiteState::Unchanged);
                (error.code(), shown(error, "/result"))
            };
            write_managed(source);
            let before = inspect(&active);
            fs::write(target, "other").unwrap();
            let refused = (ErrorCode::TargetExists, serde_json::Value::Null);
            assert_eq!(lost(&before), refused);
            assert_eq!(fs::read_to_string(target).unwrap(), "other");
            assert!(source.exists());

            // The other one did the same rename, then removed the site.
            fs::rename(source, target).unwrap();
            let now = Some(toggle == SiteToggle::Activate);
            let failed = |active| (ErrorCode::FilesystemFailed, result(active, false));
            assert_eq!(lost(&before), failed(now));
            fs::remove_file(target).unwrap();
            assert_eq!(lost(&before), failed(None));
        }
    }

    /// Without `renameat2`, a link may be left; only then a person must remove
    /// one of two files.
    #[test]
    fn a_failed_rename_is_partial_only_if_both_files_exist() {
        for toggle in BOTH {
            let (_tmp, active, off) = config_paths();
            let (source, target) = ends(toggle, &active, &off);
            write_managed(source);
            let configs = inspect(&active);
            let rename = Rename {
                site_name: "x.com",
                configs: &configs,
                toggle,
            };
            let failed = || rename.not_renamed(&io::ErrorKind::Other.into());
            assert_eq!(failed().state(), SiteState::Unchanged);
            let was_active = Some(toggle == SiteToggle::Deactivate);
            assert_eq!(shown(failed(), "/result"), result(was_active, false));
            assert_eq!(shown(failed(), "/error/details"), serde_json::json!([]));

            fs::hard_link(source, target).unwrap();
            assert_eq!(failed().code(), ErrorCode::FilesystemFailed);
            assert_eq!(failed().state(), SiteState::Partial);
            assert_eq!(shown(failed(), "/result"), result(Some(true), true));
            let hint = shown(failed(), "/error/details/0");
            assert!(hint.as_str().unwrap().contains("compare them"), "{hint}");
            assert_eq!(shown(failed(), "/error/recovery"), serde_json::json!([]));
        }
    }

    /// Refused, or not checked at all: the config has its old name again, and
    /// nginx is not reloaded.
    #[test]
    fn a_rename_that_nginx_does_not_accept_is_undone() {
        for toggle in BOTH {
            for cause in [ConfigCheckError::Invalid, ConfigCheckError::NotChecked] {
                let (_tmp, active, off) = config_paths();
                let (source, target) = ends(toggle, &active, &off);
                write_managed(source);
                let error = run_on(&inspect(&active), toggle, || {
                    assert!(target.exists() && !source.exists());
                    Err(cause("bad:\n    | nginx: why".into()))
                })
                .unwrap_err();
                assert!(source.exists() && !target.exists());
                assert_eq!(error.code(), ErrorCode::NginxConfigFailed);
                assert_eq!(error.state(), SiteState::RolledBack);
                let document = shown(error, "");
                let was_active = Some(toggle == SiteToggle::Deactivate);
                assert_eq!(document["result"], result(was_active, false));
                let error = &document["error"];
                let message = format!("Cannot {} site 'x.com': bad:", toggle.verb());
                assert_eq!(error["message"], message);
                assert_eq!(error["details"][0], "| nginx: why");
                assert_eq!(error["recovery"], serde_json::json!([]));
                let done =
                    serde_json::json!([{"step": "nginx_config", "ok": true, "message": null}]);
                assert_eq!(error["rollback"], done);
            }
        }
    }

    /// Something else touches the files during the check. No command is given
    /// for what a person must decide.
    #[test]
    fn a_failed_undo_is_partial_and_overwrites_nothing() {
        for toggle in BOTH {
            let (_tmp, active, off) = config_paths();
            let (source, target) = ends(toggle, &active, &off);
            let spoiled = |spoil: &dyn Fn()| {
                let _ = fs::remove_file(target);
                write_managed(source);
                let error = run_on(&inspect(&active), toggle, || {
                    spoil();
                    Err(ConfigCheckError::Invalid("bad".into()))
                })
                .unwrap_err();
                assert_eq!(error.code(), ErrorCode::NginxConfigFailed);
                assert_eq!(error.state(), SiteState::Partial);
                let document = shown(error, "");
                assert_eq!(document["error"]["recovery"], serde_json::json!([]));
                assert_eq!(document["error"]["rollback"][0]["ok"], false);
                document["result"].clone()
            };
            let taken = spoiled(&|| fs::write(source, "other").unwrap());
            assert_eq!(taken, result(Some(true), true));
            assert_eq!(fs::read_to_string(source).unwrap(), "other");
            fs::remove_file(source).unwrap();
            let gone = spoiled(&|| fs::remove_file(target).unwrap());
            assert_eq!(gone, result(None, false));
            let was_active = Some(toggle == SiteToggle::Deactivate);
            let back = spoiled(&|| fs::rename(target, source).unwrap());
            assert_eq!(back, result(was_active, false));
        }
    }

    /// The command, run by a shell: renames back, and fails without touching
    /// anything if the old name is taken, also by a directory or dangling link.
    #[test]
    fn recovery_undoes_the_rename_or_fails() {
        for toggle in BOTH {
            let (_tmp, active, off) = config_paths();
            let (source, target) = ends(toggle, &active, &off);
            write_managed(target);
            let configs = inspect(&active);
            let rename = Rename {
                site_name: "x.com",
                configs: &configs,
                toggle,
            };
            let (hint, recovery) = rename.still_renamed(&configs);
            assert_eq!(recovery[1..], [RELOAD_NGINX]);
            assert!(hint.contains(&recovery[0]), "{hint}");
            let undo = || {
                let shell = Command::new("sh").args(["-c", &recovery[0]]).status();
                shell.unwrap().success()
            };
            fs::create_dir(source).unwrap();
            assert!(!undo() && target.exists());
            fs::remove_dir(source).unwrap();
            std::os::unix::fs::symlink("/nonexistent", source).unwrap();
            assert!(!undo() && target.exists());
            fs::remove_file(source).unwrap();
            assert!(undo() && source.exists() && !target.exists());
        }
    }

    /// The rename stays, however the reload failed.
    #[test]
    fn a_failed_reload_is_partial_and_can_be_repeated() {
        let refused = ReloadError::Refused {
            message: "status 1".into(),
            output: "\n    | nginx: why".into(),
        };
        let late = ReloadError::TimedOut("late".into());
        let missing = ReloadError::Failed("missing".into());
        for (reload, cause) in [(refused, "status 1"), (late, "late"), (missing, "missing")] {
            let (_tmp, active, off) = config_paths();
            write_managed(&active);
            let nginx = (|| Ok(()), || Err(reload));
            let toggle = SiteToggle::Deactivate;
            let error = toggle_site_config("x.com", &inspect(&active), toggle, nginx).unwrap_err();
            assert!(off.exists() && !active.exists());
            assert_eq!(error.code(), ErrorCode::NginxReloadFailed);
            assert_eq!(error.state(), SiteState::Partial);
            let document = shown(error, "");
            assert_eq!(document["result"], result(Some(false), true));
            let error = &document["error"];
            assert_eq!(error["message"], format!("Failed to reload Nginx: {cause}"));
            assert_eq!(error["recovery"], serde_json::json!([RELOAD_NGINX]));
            let quoted = error["details"][0] == "| nginx: why";
            assert_eq!(quoted, cause == "status 1");
        }
    }
}
