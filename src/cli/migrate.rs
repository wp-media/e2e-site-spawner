//! `migrate-acme`: moves the ACME challenges of sites that got HTTPS from an older e2sp
//! out of the site directories, where acme.sh, as root, writes what local users can
//! redirect (`docs/plans/acme-challenge-dir.md`, P5).
//!
//! One site after the other, sorted by name. A failure does not stop the others. A
//! deactivated site moves only if its config proves that renewals will work, as Nginx
//! cannot be asked about it. At the end all registrations are read once more
//! (`last_look`).

pub(super) mod hint;
mod last_look;
pub(super) mod registered;
mod site;
mod steps;

use std::time::{Duration, Instant};

use crate::cli::catch_up::catch_up;
use crate::cli::commands::{
    check_case_variant, check_nginx_configuration, check_site_name, unmanaged_refusal,
};
use crate::cli::delete::own_command;
use crate::cli::outcome::{
    CommandError, CommandOutput, ErrorCode, MigrationReport, Outcome, Report, SiteState, StepStatus,
};
use crate::constants::{MIGRATION_TIMEOUT, NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::conf_scan::config_site_names;
use crate::nginx::config::NginxConfig;
use crate::nginx::managed::{SiteConfigs, UpdateRefusal, deactivated_config_path, update_refusal};
use crate::nginx::reload_proof::reload_nginx_proven;
use crate::utils::challenge_dir::ensure_challenge_dir;
use crate::utils::diag::{record_error_line, take_error_lines, take_undone};
use crate::utils::term::{err, out};
use crate::utils::validators::validate_site_name;
use last_look::{note_waiting, read_again, warn_about_foreign};
use registered::Registered;
use site::{Ended, MigrationHost, Moved, ThisHost, move_site, site_failed};

/// What e2sp can do with a site that it manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Move it.
    Active,
    /// Move it, if its text is proof enough: Nginx cannot be asked about it.
    Deactivated,
    /// Nothing: its name has capital letters, from before e2sp lowercased them.
    CapitalLetters,
}

/// Moves one site, or all that e2sp manages.
///
/// # Arguments
///
/// * `only` - The site; `None`: all.
///
/// # Returns
///
/// [`Report::Migration`], also as a part of the error.
///
/// # Errors
///
/// Printed. Before any change: the Nginx configuration is invalid or is not loaded, a
/// named site is not one of e2sp's, the directory for challenges cannot be used. Later:
/// `migration_incomplete` if a site failed or was skipped.
pub fn migrate_acme(only: Option<&str>) -> Outcome {
    let began = Instant::now();
    check_nginx_configuration("moving ACME challenges")?;
    let sites = match only {
        Some(name) => vec![named_site(name)?],
        None => managed_sites()?,
    };
    if sites.is_empty() {
        out!("e2sp manages no site: nothing to move.");
        return Ok(output(Vec::new()));
    }
    prepare_host()?;
    let host = ThisHost::default();
    let mut ended = migrate_each(
        &sites,
        || began.elapsed(),
        |name, kind| migrate_site(&host, &config_of(name, kind), kind),
    );
    // `None`: acme.sh has not answered, which failed every site.
    if let Some(cert_home) = host.cert_home() {
        read_again(&mut ended, &cert_home, |name| site_config(name).root);
        note_waiting(&mut ended, &cert_home, |name| site_config(name).root);
        if only.is_none() {
            let names: Vec<_> = sites.iter().map(|(name, _)| name.as_str()).collect();
            warn_about_foreign(&cert_home, &names);
        }
    }
    let repeat = repeat_command(&own_command(), &ended, only);
    finish(ended).map_err(|e| e.with_recovery(repeat))
}

/// The command that brings further sites in order without anything else having to be
/// done (pure). It is the same as this run, so its success means that all are.
///
/// # Arguments
///
/// * `e2sp` - How to start this program.
/// * `ended` - How the sites ended.
/// * `only` - See [`migrate_acme`].
///
/// # Returns
///
/// Empty if every site that is not in order needs a person first.
fn repeat_command(
    e2sp: &str,
    ended: &[(MigrationReport, SiteState)],
    only: Option<&str>,
) -> Vec<String> {
    let mut reports = ended.iter().map(|(report, _)| report);
    let helps = reports.any(|site| site.needs_repeat || site.status == StepStatus::Skipped);
    let command = || {
        let site = only.map_or(String::new(), |name| format!(" {name}"));
        format!("{e2sp} migrate-acme{site}")
    };
    helps.then(command).into_iter().collect()
}

/// Makes sure that what follows can be judged: the directory is there, and Nginx runs
/// the configuration on the disk.
///
/// # Errors
///
/// `filesystem_failed`, `nginx_reload_failed`; printed. No site has been touched.
fn prepare_host() -> Result<(), CommandError> {
    ensure_challenge_dir().map_err(|e| {
        let lines = [
            format!("✗ The directory for ACME challenges cannot be used: {e}"),
            "  No site was changed.".to_string(),
        ];
        CommandError::refusal(ErrorCode::FilesystemFailed, &lines)
    })?;
    let problem = "No site was changed: Nginx must run the configuration on the disk first.";
    // It was checked just before. No `recovery`: the reload is what has just failed, a
    // repeat does it again, and nothing of this run is left.
    catch_up(problem, (|| Ok(()), reload_nginx_proven))
        .map_err(|e| CommandError::new(e.code, SiteState::Unchanged, &e.text))
}

/// The paths of a site.
fn site_config(name: &str) -> NginxConfig {
    let (sites, configs) = (SITES_PATH.to_string(), NGINX_CONF_D_PATH.to_string());
    NginxConfig::new(name.to_string(), sites, configs, true)
}

/// [`site_config`] with the path of the config that a site of this kind has.
fn config_of(name: &str, kind: Kind) -> NginxConfig {
    let mut config = site_config(name);
    if kind == Kind::Deactivated {
        config.nginx_config_file_path = deactivated_config_path(&config.nginx_config_file_path);
    }
    config
}

/// The site that was asked for.
///
/// # Errors
///
/// `invalid_site_name`, `name_conflict`, `site_not_found`, `site_not_managed`; printed.
fn named_site(name: &str) -> Result<(String, Kind), CommandError> {
    check_site_name(name)?;
    let path = site_config(name).nginx_config_file_path;
    let kind = match update_refusal(&SiteConfigs::inspect(&path)) {
        None => Kind::Active,
        Some(UpdateRefusal::Deactivated) => Kind::Deactivated,
        Some(UpdateRefusal::Missing) => {
            check_case_variant(name, &config_site_names(NGINX_CONF_D_PATH))?;
            let line = format!("✗ Site '{name}' does not exist. Nothing to move.");
            return Err(CommandError::refusal(ErrorCode::SiteNotFound, &[line]));
        }
        Some(UpdateRefusal::Unmanaged) => {
            let lines = unmanaged_refusal(name, "move its ACME challenges", &path);
            return Err(CommandError::refusal(ErrorCode::SiteNotManaged, &lines));
        }
    };
    Ok((name.to_string(), kind))
}

/// Every site that e2sp manages, sorted by name.
///
/// # Errors
///
/// `filesystem_failed`, printed: `conf.d` cannot be read.
fn managed_sites() -> Result<Vec<(String, Kind)>, CommandError> {
    let names = config_site_names(NGINX_CONF_D_PATH).map_err(|e| {
        let line = format!("✗ The sites cannot be listed: {e}");
        CommandError::refusal(ErrorCode::FilesystemFailed, &[line])
    })?;
    let inspect = |name: String| {
        let configs = SiteConfigs::inspect(&site_config(&name).nginx_config_file_path);
        let kind = kind_of(&name, update_refusal(&configs))?;
        Some((name, kind))
    };
    Ok(names.into_iter().filter_map(inspect).collect())
}

/// What to do with a config found in `conf.d` (pure).
///
/// # Arguments
///
/// * `name` - Its site.
/// * `refusal` - From [`update_refusal`].
///
/// # Returns
///
/// `None` if e2sp does not manage it, or cannot have made it.
fn kind_of(name: &str, refusal: Option<UpdateRefusal>) -> Option<Kind> {
    let kind = match refusal {
        None => Kind::Active,
        Some(UpdateRefusal::Deactivated) => Kind::Deactivated,
        Some(UpdateRefusal::Missing | UpdateRefusal::Unmanaged) => return None,
    };
    let has_capitals = name.bytes().any(|byte| byte.is_ascii_uppercase());
    let kind = if has_capitals {
        Kind::CapitalLetters
    } else {
        kind
    };
    validate_site_name(name).then_some(kind)
}

/// Runs `migrate` on every site for which there is time.
///
/// # Arguments
///
/// * `sites` - The sites.
/// * `elapsed` - Time since the run began.
/// * `migrate` - Moves one.
///
/// # Returns
///
/// A report on each, and what is left of the changes.
fn migrate_each(
    sites: &[(String, Kind)],
    elapsed: impl Fn() -> Duration,
    mut migrate: impl FnMut(&str, Kind) -> Ended,
) -> Vec<(MigrationReport, SiteState)> {
    let mut run = |(name, kind): &(String, Kind)| {
        if elapsed() > MIGRATION_TIMEOUT {
            err!("✗ Site '{name}' was skipped: no time left.");
            let why = "No time left: run the command again.";
            let report = MigrationReport::new(name, StepStatus::Skipped, None, why);
            return (report, SiteState::Unchanged);
        }
        // Of whatever ran before.
        take_error_lines();
        let ended = migrate(name, *kind);
        take_undone();
        let (status, code) = match ended.result {
            Ok(Moved::Changed) => (StepStatus::Changed, None),
            Ok(Moved::Unchanged) => (StepStatus::Unchanged, None),
            Err(code) => (StepStatus::Failed, Some(code)),
        };
        let messages = take_error_lines().join("\n");
        let report = MigrationReport::new(name, status, code, &messages);
        (report, ended.state)
    };
    sites.iter().map(&mut run).collect()
}

/// Moves one site, or says why not.
///
/// # Arguments
///
/// * `host` - The host.
/// * `site` - The site, from [`config_of`].
/// * `kind` - What can be done with it.
fn migrate_site(host: &impl MigrationHost, site: &NginxConfig, kind: Kind) -> Ended {
    let began = Instant::now();
    let name = &site.site_name;
    let confs = match host.registrations(name) {
        Ok(confs) => confs,
        Err(e) => {
            site_failed(site, &e);
            return Ended::refused(ErrorCode::AcmeUnavailable);
        }
    };
    let found = Registered::read(confs, &site.root);
    for line in &found.left_alone {
        out!("  Site '{name}': left alone: {line}");
        record_error_line(&format!("Left alone: {line}"));
    }
    let ended = match kind {
        _ if found.is_empty() => Ended {
            result: Ok(Moved::Unchanged),
            state: SiteState::Unchanged,
        },
        Kind::Active | Kind::Deactivated => move_site(host, site, &found, began),
        Kind::CapitalLetters => refuse_capital_letters(site),
    };
    if ended.result == Ok(Moved::Unchanged) {
        out!("✓ Site '{name}': nothing to change");
    }
    ended
}

/// Refuses a site from before e2sp lowercased names: no command acts on it.
fn refuse_capital_letters(site: &NginxConfig) -> Ended {
    site_failed(
        site,
        "its name has capital letters, from before e2sp lowercased them, and e2sp never acts on such a site. Rename or remove it by hand.",
    );
    Ended::refused(ErrorCode::NameConflict)
}

/// Prints the summary and returns the outcome.
///
/// # Errors
///
/// `migration_incomplete` if a site failed or was skipped.
fn finish(ended: Vec<(MigrationReport, SiteState)>) -> Outcome {
    let state = ended.iter().map(|(_, state)| *state).max();
    let state = state.unwrap_or(SiteState::Unchanged);
    let with_state = |(mut report, state): (MigrationReport, _)| {
        report.state = (report.status == StepStatus::Failed).then_some(state);
        report
    };
    let sites: Vec<_> = ended.into_iter().map(with_state).collect();
    out!("{}", summary(&sites));
    let Some(text) = incomplete(&sites) else {
        return Ok(output(sites));
    };
    let error = CommandError::report(ErrorCode::MigrationIncomplete, state, &text);
    Err(error.with_output(output(sites)))
}

/// The names of the sites that ended like this (pure).
fn with_status(sites: &[MigrationReport], status: StepStatus) -> Vec<&str> {
    let with_it = sites.iter().filter(|site| site.status == status);
    with_it.map(|site| site.site.as_str()).collect()
}

/// How many sites ended how (pure).
fn summary(sites: &[MigrationReport]) -> String {
    let count = |status| with_status(sites, status).len();
    format!(
        "\nSites: {} ({} changed, {} unchanged, {} failed, {} skipped)",
        sites.len(),
        count(StepStatus::Changed),
        count(StepStatus::Unchanged),
        count(StepStatus::Failed),
        count(StepStatus::Skipped)
    )
}

/// What is left to do (pure).
///
/// # Returns
///
/// `None` if nothing is.
fn incomplete(sites: &[MigrationReport]) -> Option<String> {
    let failed = with_status(sites, StepStatus::Failed);
    let skipped = with_status(sites, StepStatus::Skipped);
    let mut lines = Vec::new();
    if !failed.is_empty() {
        lines.push(format!(
            "✗ Not in order: {}. The cause is given for each site: solve it, then run this again.",
            failed.join(", ")
        ));
    }
    if !skipped.is_empty() {
        let mark = if lines.is_empty() { "✗ " } else { "  " };
        lines.push(format!(
            "{mark}Not begun, as there was no time left: {}. Run this again.",
            skipped.join(", ")
        ));
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The command's output around its report.
fn output(sites: Vec<MigrationReport>) -> CommandOutput {
    CommandOutput {
        result: Some(Report::Migration { sites }),
        ..CommandOutput::default()
    }
}

#[cfg(test)]
mod tests {
    use super::site::tests::{FakeHost, IN_SITE, ROOT, old_config};
    use super::*;
    use crate::utils::diag::error_line;
    use std::cell::Cell;

    /// Sites that can be moved.
    fn active(names: &[&str]) -> Vec<(String, Kind)> {
        let site = |name: &&str| (name.to_string(), Kind::Active);
        names.iter().map(site).collect()
    }

    /// A site that ended like this.
    fn ended(result: Result<Moved, ErrorCode>, state: SiteState) -> Ended {
        Ended { result, state }
    }

    /// What each site is by its config: only e2sp's count.
    #[test]
    fn only_managed_sites_with_a_valid_name_are_looked_at() {
        use UpdateRefusal::{Deactivated, Missing, Unmanaged};
        for (name, refusal, expected) in [
            ("a.test", None, Some(Kind::Active)),
            ("a.test", Some(Deactivated), Some(Kind::Deactivated)),
            ("a.test", Some(Unmanaged), None),
            ("a.test", Some(Missing), None),
            ("Leg.test", None, Some(Kind::CapitalLetters)),
            ("Leg.test", Some(Deactivated), Some(Kind::CapitalLetters)),
            ("Leg.test", Some(Unmanaged), None),
            ("-x", None, None),
        ] {
            assert_eq!(kind_of(name, refusal), expected, "{name} {refusal:?}");
        }
    }

    #[test]
    fn a_failure_does_not_stop_the_others() {
        let results = |name: &str, _| match name {
            "a.test" => {
                error_line("✗ Site 'a.test': why");
                ended(Err(ErrorCode::NginxConfigFailed), SiteState::RolledBack)
            }
            "b.test" => ended(Ok(Moved::Changed), SiteState::Partial),
            _ => ended(Ok(Moved::Unchanged), SiteState::Unchanged),
        };
        let sites = active(&["a.test", "b.test", "c.test"]);
        let reports = migrate_each(&sites, || Duration::ZERO, results);
        let failed = (StepStatus::Failed, Some(ErrorCode::NginxConfigFailed));
        let report = |name, (status, code), text| MigrationReport::new(name, status, code, text);
        let expected = vec![
            report("a.test", failed, "✗ Site 'a.test': why"),
            report("b.test", (StepStatus::Changed, None), ""),
            report("c.test", (StepStatus::Unchanged, None), ""),
        ];
        assert!(reports.iter().map(|(report, _)| report).eq(&expected));
        let error = finish(reports).unwrap_err();
        assert_eq!(error.code(), ErrorCode::MigrationIncomplete);
        assert_eq!(error.state(), SiteState::Partial);
    }

    #[test]
    fn a_site_is_not_begun_without_time_and_that_is_no_success() {
        let now = Cell::new(Duration::ZERO);
        let begun = Cell::new(0);
        let slow = |_: &str, _| {
            now.set(now.get() + MIGRATION_TIMEOUT / 2 + Duration::from_secs(1));
            begun.set(begun.get() + 1);
            ended(Ok(Moved::Changed), SiteState::Partial)
        };
        let sites = active(&["a.test", "b.test", "c.test", "d.test"]);
        let reports = migrate_each(&sites, || now.get(), slow);
        assert_eq!(begun.get(), 2);
        let statuses: Vec<_> = reports.iter().map(|(report, _)| report.status).collect();
        use StepStatus::{Changed, Skipped};
        assert_eq!(statuses, [Changed, Changed, Skipped, Skipped]);
        let error = finish(reports).unwrap_err();
        assert_eq!(error.code(), ErrorCode::MigrationIncomplete);
    }

    #[test]
    fn success_needs_every_site() {
        let done = |_: &str, _| ended(Ok(Moved::Unchanged), SiteState::Unchanged);
        let reports = migrate_each(&active(&["a.test"]), || MIGRATION_TIMEOUT, done);
        assert!(finish(reports).is_ok());
        assert!(finish(Vec::new()).is_ok());
    }

    #[test]
    fn the_end_names_what_is_left() {
        let report = |name, status| MigrationReport::new(name, status, None, "");
        use StepStatus::{Changed, Failed, Skipped};
        let failed = [
            report("a", Changed),
            report("b", Failed),
            report("c", Failed),
        ];
        assert_eq!(
            summary(&failed),
            "\nSites: 3 (1 changed, 0 unchanged, 2 failed, 0 skipped)"
        );
        assert_eq!(
            incomplete(&failed).unwrap(),
            "✗ Not in order: b, c. The cause is given for each site: solve it, then run this again."
        );
        let both = incomplete(&[report("b", Failed), report("d", Skipped)]).unwrap();
        assert!(both.contains("\n  Not begun"), "{both}");
        let skipped = incomplete(&[report("d", Skipped)]).unwrap();
        assert!(skipped.starts_with("✗ Not begun"), "{skipped}");
        assert_eq!(incomplete(&[report("a", Changed)]), None);
    }

    /// Only the repeat itself, and only if it helps.
    #[test]
    fn a_repeat_is_offered_if_it_is_all_that_a_site_needs() {
        use StepStatus::{Changed, Failed, Skipped};
        let report = |status| MigrationReport::new("a.test", status, None, "");
        let of = |report, only| repeat_command("/x/e2sp", &[(report, SiteState::Unchanged)], only);
        assert_eq!(of(report(Skipped), None), ["/x/e2sp migrate-acme"]);
        assert_eq!(
            of(report(Skipped), Some("a.test")),
            ["/x/e2sp migrate-acme a.test"]
        );
        for status in [Changed, Failed] {
            assert_eq!(of(report(status), None), [""; 0]);
        }
        let mut again = report(Failed);
        again.needs_repeat = true;
        assert_eq!(of(again, None), ["/x/e2sp migrate-acme"]);
    }

    /// The state of the error is that of all sites together.
    #[test]
    fn only_a_failed_site_has_a_state() {
        let report = |name, status| MigrationReport::new(name, status, None, "");
        let ended = vec![
            (report("a", StepStatus::Changed), SiteState::Partial),
            (report("b", StepStatus::Failed), SiteState::RolledBack),
            (report("c", StepStatus::Skipped), SiteState::Unchanged),
        ];
        let error = finish(ended).unwrap_err();
        assert_eq!(error.state(), SiteState::Partial);
        let document = crate::cli::outcome::document(Some("migrate-acme"), &Err(error)).unwrap();
        let sites = r#""result":{"sites":[{"site":"a","status":"changed","code":null,"state":null,"messages":[]},{"site":"b","status":"failed","code":null,"state":"rolled_back","messages":[]},{"site":"c","status":"skipped","code":null,"state":null,"messages":[]}]}"#;
        assert!(document.contains(sites), "{document}");
    }

    /// Whatever its registration is: nothing is changed, and Nginx is not asked.
    #[test]
    fn a_site_with_capital_letters_is_left_as_it_is() {
        let outside = &[(crate::constants::ACME_CHALLENGE_ROOT, "no")][..];
        for registrations in [IN_SITE, outside] {
            let host = FakeHost::new(&old_config(), registrations);
            let refused = migrate_site(&host, &host.site, Kind::CapitalLetters);
            assert_eq!(refused, Ended::refused(ErrorCode::NameConflict));
            assert_eq!(*host.calls.borrow(), ["acme"]);
        }
    }

    /// Without a registration that concerns e2sp there is nothing to do for any site.
    #[test]
    fn a_site_without_such_a_registration_is_in_order() {
        let foreign = &[("/srv/x", "no")][..];
        let dns = &[("dns_cf", "*.a.test")][..];
        for (registrations, lines) in [(&[][..], 0), (foreign, 1), (dns, 0)] {
            for kind in [Kind::Active, Kind::Deactivated, Kind::CapitalLetters] {
                take_error_lines();
                let host = FakeHost::new(&old_config(), registrations);
                let done = migrate_site(&host, &host.site, kind);
                assert_eq!(done, ended(Ok(Moved::Unchanged), SiteState::Unchanged));
                assert_eq!(*host.calls.borrow(), ["acme"]);
                assert_eq!(take_error_lines().len(), lines);
            }
        }
    }

    #[test]
    fn acme_sh_that_cannot_be_asked_fails_the_site() {
        take_error_lines();
        let host = FakeHost::new(&old_config(), IN_SITE).failing(&[("acme", 0)]);
        let refused = migrate_site(&host, &host.site, Kind::Active);
        assert_eq!(refused, Ended::refused(ErrorCode::AcmeUnavailable));
        assert_eq!(take_error_lines(), ["✗ Site 'a.test': injected"]);
    }

    #[test]
    fn the_paths_are_those_of_the_site() {
        let site = site_config("a.test");
        assert_eq!(site.root, ROOT);
        assert_eq!(site.nginx_config_file_path, "/etc/nginx/conf.d/a.test.conf");
        let path = |kind| config_of("a.test", kind).nginx_config_file_path;
        assert_eq!(path(Kind::Active), site.nginx_config_file_path);
        let deactivated = "/etc/nginx/conf.d/a.test.conf.deactivated";
        assert_eq!(path(Kind::Deactivated), deactivated);
    }
}
