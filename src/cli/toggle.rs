//! `deactivate` and `activate`: take a site offline by renaming its nginx
//! config from `<site>.conf` to `<site>.conf.deactivated`, and back. Files,
//! database, certificates and the config's content stay as they are.
//!
//! What the `--json` document says for each ending:
//! `docs/plans/json-output.md`, J4.1.

use std::io;
use std::path::Path;

use crate::cli::commands::{
    check_case_variant, check_name_and_paths, check_nginx_configuration, unmanaged_refusal,
};
use crate::cli::outcome::{
    CommandError, CommandOutput, ErrorCode, Outcome, Report, SiteState, ToggleReport,
};
use crate::cli::recovery::RELOAD_NGINX;
use crate::cli::setup::update::shell_quote;
use crate::constants::{NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::conf_scan::config_site_names;
use crate::nginx::config::{ConfigCheckError, NginxConfig, validate_nginx_configuration};
use crate::nginx::managed::{
    ConfigFileState, ConfigRole, RenameDecision, SiteConfigs, config_file_state, rename_decision,
};
use crate::nginx::{ReloadError, reload_nginx};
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
}

/// Takes a site offline without deleting anything of it.
///
/// Nothing to do, and no error, if it has no active config: it is deactivated
/// already, or does not exist.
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
/// config is not e2sp's, or both configs exist. Later: the rename failed, or
/// nginx did not take it over ([`load_config`]; the rename stays).
pub fn deactivate_site(site_name: &str) -> Outcome {
    toggle_site(site_name, SiteToggle::Deactivate)
}

/// Puts a deactivated site back online.
///
/// Nothing to do, and no error, if it has no deactivated config: it is active
/// already, or does not exist.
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
/// See [`deactivate_site`].
pub fn activate_site(site_name: &str) -> Outcome {
    toggle_site(site_name, SiteToggle::Activate)
}

/// Checks, renames, reloads nginx.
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
    let report = toggle_site_config(site_name, &configs, toggle)?;
    if report.changed
        && let Err(e) = load_config(reload_nginx(), validate_nginx_configuration)
    {
        err!("{}", e.printed);
        return Err(e.into_error(&configs, toggle).with_output(output(report)));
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

/// Renames a site's config for `toggle` if [`rename_decision`] allows it.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `configs` - The site's inspected configs.
/// * `toggle` - Which rename.
///
/// # Returns
///
/// What exists now; `changed` is `false` when there was nothing to rename.
///
/// # Errors
///
/// `site_not_managed`, `target_exists` (the rename would overwrite it),
/// `name_conflict` (no config, but one of a legacy site whose name differs only
/// in letter case), or see [`rename_failed`]; printed.
fn toggle_site_config(
    site_name: &str,
    configs: &SiteConfigs,
    toggle: SiteToggle,
) -> Result<ToggleReport, CommandError> {
    let (verb, source, target) = (
        toggle.verb(),
        configs.path(toggle.source()),
        configs.path(toggle.target()),
    );
    match rename_decision(
        configs.state(toggle.source()),
        configs.state(toggle.target()),
    ) {
        RenameDecision::Rename => {}
        RenameDecision::NothingToDo => return nothing_to_do(site_name, configs, toggle),
        RenameDecision::RefuseUnmanaged => {
            let lines = unmanaged_refusal(site_name, verb, source);
            return Err(CommandError::refusal(ErrorCode::SiteNotManaged, &lines));
        }
        RenameDecision::RefuseTargetExists => {
            let lines = target_exists_refusal(site_name, verb, source, target);
            return Err(CommandError::refusal(ErrorCode::TargetExists, &lines));
        }
    }
    // No-overwrite rename: a target created since the check is never clobbered.
    rename_noreplace(Path::new(source), Path::new(target))
        .map_err(|e| rename_failed(site_name, &e, target, toggle))?;
    out!("✓ Site '{site_name}' {verb}d successfully.");
    Ok(ToggleReport {
        site: site_name.to_string(),
        exists: true,
        active: Some(toggle.target() == ConfigRole::Active),
        changed: true,
    })
}

/// Reports a site that is in the wanted state already, or does not exist.
///
/// # Arguments
///
/// See [`toggle_site_config`].
///
/// # Errors
///
/// `name_conflict`, see [`toggle_site_config`].
fn nothing_to_do(
    site_name: &str,
    configs: &SiteConfigs,
    toggle: SiteToggle,
) -> Result<ToggleReport, CommandError> {
    let exists = !has_no_config(configs);
    if !exists {
        check_case_variant(site_name, &config_site_names(NGINX_CONF_D_PATH))?;
    }
    out!("Nothing to {} for site '{site_name}'.", toggle.verb());
    Ok(ToggleReport {
        site: site_name.to_string(),
        exists,
        active: exists.then_some(toggle.target() == ConfigRole::Active),
        changed: false,
    })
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

/// The error of a failed rename; printed.
///
/// `unchanged`, unless the target exists now: where the filesystem has no
/// atomic no-overwrite rename, [`rename_noreplace`] links and unlinks, and
/// undoes the link only as far as it can. A target of someone else
/// (`AlreadyExists`) is no change of this run.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `error` - Why the rename failed.
/// * `target` - The path it was to be renamed to.
/// * `toggle` - Which rename.
fn rename_failed(
    site_name: &str,
    error: &io::Error,
    target: &str,
    toggle: SiteToggle,
) -> CommandError {
    let line = format!("✗ Failed to {} site '{site_name}': {error}", toggle.verb());
    let left = error.kind() != io::ErrorKind::AlreadyExists
        && config_file_state(target) != ConfigFileState::Absent;
    err!("{line}");
    let (state, text) = if left {
        let text = format!("{line}\n'{target}' may be left; remove or merge it by hand.");
        (SiteState::Partial, text)
    } else {
        (SiteState::Unchanged, line)
    };
    let report = ToggleReport {
        site: site_name.to_string(),
        exists: true,
        active: Some(left || toggle.source() == ConfigRole::Active),
        changed: left,
    };
    CommandError::new(ErrorCode::FilesystemFailed, state, &text).with_output(output(report))
}

/// Why the running nginx did not take over a rename.
#[derive(Debug, PartialEq, Eq)]
struct NotLoaded {
    /// nginx refuses the configuration, i.e. the rename broke it.
    broken: bool,
    /// What stderr gets.
    printed: String,
    /// The same for the document, with nginx's words if they are printed
    /// already.
    text: String,
}

impl NotLoaded {
    /// The error. The rename stays, so the state is `partial`.
    ///
    /// If the configuration is broken, no command can finish the job, and every
    /// e2sp command but `list` would refuse to work: `recovery` then undoes the
    /// rename, as the configuration was valid before it. Else it reloads nginx.
    ///
    /// # Arguments
    ///
    /// * `configs` - The site's config paths.
    /// * `toggle` - The rename.
    fn into_error(self, configs: &SiteConfigs, toggle: SiteToggle) -> CommandError {
        let reload = RELOAD_NGINX.to_string();
        let (code, recovery) = if self.broken {
            let undo = undo_command(configs, toggle);
            (ErrorCode::NginxConfigFailed, vec![undo, reload])
        } else {
            (ErrorCode::NginxReloadFailed, vec![reload])
        };
        CommandError::new(code, SiteState::Partial, &self.text).with_recovery(recovery)
    }
}

/// Judges the reload after a rename (pure, apart from `check`).
///
/// A successful `nginx -s reload` is no proof: it parses the configuration and
/// signals the running nginx, which refuses e.g. an undefined shared memory
/// zone or a log file it cannot open only then, and goes on with the old one.
/// `nginx -t` finds those too.
///
/// # Arguments
///
/// * `reload` - How the reload ended.
/// * `check` - Runs `nginx -t`. Not called if nginx did not answer the reload:
///   it would hang or fail as well.
///
/// # Errors
///
/// See [`NotLoaded`].
fn load_config(
    reload: Result<(), ReloadError>,
    check: impl FnOnce() -> Result<(), ConfigCheckError>,
) -> Result<(), NotLoaded> {
    match reload {
        Ok(()) => check().map_err(|e| {
            let text = format!("✗ Nginx may not have loaded the change: {e}");
            NotLoaded {
                broken: matches!(e, ConfigCheckError::Invalid(_)),
                printed: text.clone(),
                text,
            }
        }),
        Err(e) => Err(NotLoaded {
            broken: matches!(e, ReloadError::Refused { .. })
                && matches!(check(), Err(ConfigCheckError::Invalid(_))),
            printed: format!("✗ Failed to reload Nginx: {e}"),
            text: format!("✗ Failed to reload Nginx: {}", e.with_output()),
        }),
    }
}

/// The shell command that undoes the rename (pure). `-n`: like the rename, it
/// never overwrites.
///
/// # Arguments
///
/// * `configs` - The site's config paths.
/// * `toggle` - The rename to undo.
fn undo_command(configs: &SiteConfigs, toggle: SiteToggle) -> String {
    let path = |role| shell_quote(configs.path(role));
    format!("mv -n {} {}", path(toggle.target()), path(toggle.source()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::NGINX_HTTP_CONFIG_MARKER;
    use crate::nginx::managed::ConfigRole::{Active, Deactivated};
    use std::fs;
    use std::path::PathBuf;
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
        let configs = SiteConfigs::inspect(active.to_str().unwrap());
        toggle_site_config("x.com", &configs, toggle)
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
        for toggle in BOTH {
            assert_eq!(run(&active, toggle), Ok(report(None, false)));
        }
        write_managed(&active);
        let unchanged = run(&active, SiteToggle::Activate);
        assert_eq!(unchanged, Ok(report(Some(true), false)));
        fs::rename(&active, &deactivated).unwrap();
        let unchanged = run(&active, SiteToggle::Deactivate);
        assert_eq!(unchanged, Ok(report(Some(false), false)));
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
        let inspect = || SiteConfigs::inspect(active.to_str().unwrap());
        assert!(has_no_config(&inspect()));
        write_managed(&deactivated);
        assert!(!has_no_config(&inspect()));
        fs::remove_file(&deactivated).unwrap();
        fs::write(&active, "server {}").unwrap();
        assert!(!has_no_config(&inspect()));
    }

    /// The target counts as this run's unless the error says otherwise.
    #[test]
    fn a_failed_rename_is_partial_only_if_its_link_may_be_left() {
        use io::ErrorKind::{AlreadyExists, Other};
        let (_tmp, target, _) = config_paths();
        let failed = |kind: io::ErrorKind, toggle| {
            let error = rename_failed("x.com", &kind.into(), target.to_str().unwrap(), toggle);
            assert_eq!(error.code(), ErrorCode::FilesystemFailed);
            let state = error.state();
            (state, shown(error, "/result"))
        };
        let result = |active: bool, changed: bool| {
            serde_json::json!({
                "site": "x.com", "exists": true, "active": active, "changed": changed,
            })
        };
        let (unchanged, partial) = (SiteState::Unchanged, SiteState::Partial);
        let (off, on) = (SiteToggle::Deactivate, SiteToggle::Activate);
        assert_eq!(failed(Other, off), (unchanged, result(true, false)));
        assert_eq!(failed(Other, on), (unchanged, result(false, false)));
        write_managed(&target);
        assert_eq!(failed(AlreadyExists, on), (unchanged, result(false, false)));
        // Both names exist: nginx reads the active one.
        assert_eq!(failed(Other, off), (partial, result(true, true)));
        assert_eq!(failed(Other, on), (partial, result(true, true)));
    }

    /// nginx is asked again only if it answered, and only its refusal makes the
    /// configuration broken.
    #[test]
    fn a_reload_counts_only_with_a_valid_configuration() {
        let valid = || Ok(());
        let invalid = || Err(ConfigCheckError::Invalid("bad".into()));
        let unknown = || Err(ConfigCheckError::NotChecked("late".into()));
        let not_asked = || -> Result<(), ConfigCheckError> { panic!("nginx -t would hang") };
        let refused = || {
            Err(ReloadError::Refused {
                message: "status 1".into(),
                output: "\n    | nginx: why".into(),
            })
        };
        let not_loaded = |broken, printed: &str, text: &str| {
            Err(NotLoaded {
                broken,
                printed: printed.into(),
                text: text.into(),
            })
        };
        assert_eq!(load_config(Ok(()), valid), Ok(()));
        for (check, broken, cause) in [
            (load_config(Ok(()), invalid), true, "bad"),
            (load_config(Ok(()), unknown), false, "late"),
        ] {
            let text = format!("✗ Nginx may not have loaded the change: {cause}");
            assert_eq!(check, not_loaded(broken, &text, &text));
        }
        let printed = "✗ Failed to reload Nginx: status 1";
        let text = format!("{printed}\n    | nginx: why");
        for (reload, broken) in [
            (load_config(refused(), invalid), true),
            (load_config(refused(), unknown), false),
            (load_config(refused(), valid), false),
        ] {
            assert_eq!(reload, not_loaded(broken, printed, &text));
        }
        for error in [ReloadError::TimedOut, ReloadError::Failed] {
            let reload = load_config(Err(error("x".into())), not_asked);
            let text = "✗ Failed to reload Nginx: x";
            assert_eq!(reload, not_loaded(false, text, text));
        }
    }

    #[test]
    fn recovery_undoes_the_rename_only_if_the_configuration_is_broken() {
        let configs = SiteConfigs::inspect("/nonexistent/x.com.conf");
        let error = |broken, toggle| {
            let not_loaded = NotLoaded {
                broken,
                printed: "not in the document".into(),
                text: "✗ a\n    | nginx: why".into(),
            };
            let error = not_loaded.into_error(&configs, toggle);
            assert_eq!(error.state(), SiteState::Partial);
            error
        };
        let undo = |toggle| match toggle {
            SiteToggle::Deactivate => {
                "mv -n /nonexistent/x.com.conf.deactivated /nonexistent/x.com.conf"
            }
            SiteToggle::Activate => {
                "mv -n /nonexistent/x.com.conf /nonexistent/x.com.conf.deactivated"
            }
        };
        for toggle in BOTH {
            let broken = error(true, toggle);
            assert_eq!(broken.code(), ErrorCode::NginxConfigFailed);
            let broken = shown(broken, "/error");
            assert_eq!(broken["message"], "a");
            assert_eq!(broken["details"], serde_json::json!(["| nginx: why"]));
            let commands = serde_json::json!([undo(toggle), RELOAD_NGINX]);
            assert_eq!(broken["recovery"], commands);

            let not_reloaded = error(false, toggle);
            assert_eq!(not_reloaded.code(), ErrorCode::NginxReloadFailed);
            let commands = shown(not_reloaded, "/error/recovery");
            assert_eq!(commands, serde_json::json!([RELOAD_NGINX]));
        }
    }
}
