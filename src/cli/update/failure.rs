//! The error of a failed `update`, made from its records (pure). Contract:
//! `docs/plans/json-output.md`, J5.2 "Combining".

use std::collections::BTreeSet;

use super::nginx::may_run_undone_php;
use crate::cli::outcome::{CommandError, ErrorCode, SiteState};
use crate::cli::recovery::Left;
use crate::cli::update_steps::{
    Records, StepError, StepFailure, StepOutcome, StepRecord, UpdatePart,
};

/// The error of an `update`, if any part failed; else it succeeded.
///
/// # Arguments
///
/// * `records` - Of the whole run.
///
/// # Returns
///
/// `code`: that of the only failure, else `update_failed`. `message`: the first
/// line of the first one; `details`: all other lines of the failures. `state`:
/// what the whole run has left. `rollback`: whatever was taken back.
/// `recovery`: see [`left_behind`], for which somebody must look at the disk
/// first.
pub(super) fn update_error(records: &Records) -> Option<CommandError> {
    let failures: Vec<(&StepRecord, StepError)> = records.failures().collect();
    let code = match failures.as_slice() {
        [] => return None,
        [(_, only)] => only.code,
        _ => ErrorCode::UpdateFailed,
    };
    let lines: Vec<&str> = failures
        .iter()
        .flat_map(|(record, _)| &record.lines)
        .map(String::as_str)
        .collect();
    Some(
        CommandError::new(code, records.state(), &lines.join("\n"))
            .with_rollback(records.rollback().to_vec()),
    )
}

/// What a failed `update` left and `recovery` removes or finishes (pure).
///
/// # Arguments
///
/// * `records` - Of the whole run.
/// * `removable` - What only this run can have made, and nothing uses now. It
///   counts if it is there still.
///
/// # Returns
///
/// The certificate of an HTTPS block that was taken back: `update --ssl` refuses
/// to run while its files exist, and acme.sh would renew it. What a step
/// tried to remove in vain. The reload, if Nginx did not load the config, or may
/// run a PHP version or challenge locations that were taken back. Nothing if the
/// config could not be restored: a person must repair it first.
pub(super) fn left_behind(records: &Records, removable: Vec<Left>) -> BTreeSet<Left> {
    if records.config_is_broken() {
        return BTreeSet::new();
    }
    let certificates_stay = certificates_stay(records);
    let is_there = |left: &Left| match left {
        Left::AcmeRegistration(_) | Left::SslDirectory if certificates_stay => true,
        _ => removal_failed(records, left),
    };
    let not_reloaded = records
        .failures()
        .any(|(_, error)| error.code == ErrorCode::NginxReloadFailed);
    let reload = not_reloaded
        || early_reload_failed(records)
        || may_run_undone_php(records)
        || removal_failed(records, &Left::NginxReload);
    removable
        .into_iter()
        .filter(is_there)
        .chain(reload.then_some(Left::NginxReload))
        .collect()
}

/// Whether a step tried to remove `left` and could not (pure).
fn removal_failed(records: &Records, left: &Left) -> bool {
    let mut undone = records.rollback().iter();
    undone.any(|entry| Some(entry.step()) == left.removed_by() && !entry.is_ok())
}

/// Whether the reload before the steps failed and `--php` was then taken back
/// (pure). Both are one record, with the code of the second failure; only the
/// first makes it `partial`. Nginx still has not loaded the config.
fn early_reload_failed(records: &Records) -> bool {
    let of_nginx = |record: &StepRecord| record.part == UpdatePart::NginxReload;
    records.php() == Some(StepOutcome::Undone)
        && records
            .failures()
            .any(|(record, error)| of_nginx(record) && error.state == SiteState::Partial)
}

/// Whether the `--ssl` step of this run made certificates that outlive its HTTPS
/// block (pure): the block was taken back at the end, not by the step itself.
fn certificates_stay(records: &Records) -> bool {
    match records.ssl() {
        Some(StepOutcome::Undone) => true,
        Some(StepOutcome::Failed(error)) => error.failure == StepFailure::ConfigLeftModified,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::SiteState::{Partial, RolledBack, Unchanged};
    use crate::cli::outcome::{RollbackStep, StepCode};
    use crate::cli::recovery::{RELOAD_NGINX, recovery_commands};
    use crate::cli::update_steps::{FAILED, LEFT_MODIFIED, PRESENT, UpdateStep, ver, wp_step};
    use crate::nginx::config::NginxConfig;
    use crate::utils::acme_dir::KeyType;

    /// `--ssl` that failed, was undone and said why in two lines.
    fn ssl() -> StepRecord {
        StepRecord {
            part: UpdatePart::Step(UpdateStep::Ssl),
            outcome: StepOutcome::Failed(StepError::undone(ErrorCode::SslFailed, RolledBack)),
            lines: vec!["✗ no certificate".into(), "  why".into()],
        }
    }

    /// `--php` that ended with `outcome` after one error line.
    fn php(outcome: StepOutcome) -> StepRecord {
        StepRecord {
            part: UpdatePart::Step(UpdateStep::Php(ver("8.3"))),
            outcome,
            lines: vec!["✗ no version".into()],
        }
    }

    /// The error of a run with these records.
    fn error_of<const N: usize>(all: [StepRecord; N]) -> Option<CommandError> {
        let mut records = Records::default();
        for record in all {
            records.push(record.part, record.outcome, record.lines);
        }
        update_error(&records)
    }

    #[test]
    fn one_failure_gives_its_code_and_several_their_own() {
        let refused = || StepOutcome::Failed(StepError::unchanged(ErrorCode::PhpUndetectable));
        assert_eq!(
            error_of([ssl()]),
            Some(CommandError::new(
                ErrorCode::SslFailed,
                RolledBack,
                "✗ no certificate\n  why"
            ))
        );
        assert_eq!(
            error_of([php(refused()), ssl()]),
            Some(CommandError::new(
                ErrorCode::UpdateFailed,
                RolledBack,
                "no version\n✗ no certificate\n  why"
            ))
        );
        // What the other steps left counts as well.
        let mut added = php(StepOutcome::Changed);
        added.part = UpdatePart::Step(wp_step());
        let state = |other| error_of([other, php(refused())]).map(|error| error.state());
        assert_eq!(state(added), Some(Partial));
        assert_eq!(state(php(StepOutcome::Unchanged)), Some(Unchanged));
    }

    /// Only the lines of failures get into the error.
    #[test]
    fn what_did_not_fail_is_no_error() {
        use StepOutcome::{Changed, Skipped, Undone};
        assert_eq!(error_of([]), None);
        assert_eq!(error_of([php(Changed)]), None);
        for other in [Changed, StepOutcome::Unchanged, Undone, Skipped] {
            let error = error_of([php(other), ssl()]).unwrap();
            assert_eq!(error.code(), ErrorCode::SslFailed, "{other:?}");
            let alone = error_of([ssl()]).unwrap();
            let lines = |error: &CommandError| format!("{error:?}").contains("no version");
            assert!(!lines(&error) && !lines(&alone), "{error:?}");
        }
    }

    /// `--php --ssl` that ended with `outcomes`; `nginx` is the code of a failed
    /// `nginx_reload`, `restores` tells for each restore of the config whether it
    /// worked.
    fn run(outcomes: [StepOutcome; 2], nginx: Option<ErrorCode>, restores: &[bool]) -> Records {
        let steps = [UpdateStep::Php(ver("8.3")), UpdateStep::Ssl];
        let mut records = Records::of(&steps, &outcomes);
        if let Some(code) = nginx {
            let state = if restores == [true] {
                RolledBack
            } else {
                Partial
            };
            let failed = StepOutcome::Failed(StepError::undone(code, state));
            records.push(UpdatePart::NginxReload, failed, vec![]);
        }
        let config = StepCode::NginxConfig;
        let step = |worked: &bool| match worked {
            true => RollbackStep::done(config),
            false => RollbackStep::failed(config, "x"),
        };
        records.add_undone(restores.iter().map(step).collect());
        records
    }

    /// The commands for `records` of the site `x.com`, if its SSL directory, but
    /// not its registration, is `unused_ssl_dir`.
    fn recovery(records: &Records, unused_ssl_dir: Option<&str>) -> Vec<String> {
        let removable = unused_ssl_dir.map(|_| Left::SslDirectory);
        commands(records, removable.into_iter().collect())
    }

    /// The commands for `records` of the site `x.com`.
    fn commands(records: &Records, removable: Vec<Left>) -> Vec<String> {
        let paths = ["/var/www/html", "/etc/nginx/conf.d"].map(String::from);
        let [sites, conf_d] = paths;
        let config = NginxConfig::new("x.com".into(), sites, conf_d, true);
        recovery_commands(&left_behind(records, removable), &config, "/a/acme.sh")
    }

    /// Everything a step can have made.
    fn everything() -> Vec<Left> {
        let database = Left::Database("wp_x_com".into());
        let registration = Left::AcmeRegistration(KeyType::Rsa);
        vec![Left::SslDirectory, database, registration]
    }

    /// acme.sh must forget the certificate before its directory is gone, or it
    /// may renew it in between.
    #[test]
    fn recovery_unregisters_the_certificate_before_it_removes_it() {
        use StepOutcome::{Unchanged, Undone};
        let invalid = Some(ErrorCode::NginxConfigFailed);
        for records in [
            run([Unchanged, Undone], invalid, &[true]),
            run([Unchanged, LEFT_MODIFIED], None, &[false, true]),
        ] {
            let expected = ["/a/acme.sh --remove -d x.com", "rm -r /etc/nginx/ssl/x.com"];
            assert_eq!(commands(&records, everything()), expected);
        }
        let broken = run([Unchanged, LEFT_MODIFIED], None, &[false, false]);
        assert_eq!(commands(&broken, everything()), [""; 0]);
    }

    /// A step that failed names exactly what it could not remove.
    #[test]
    fn recovery_removes_what_a_failed_step_could_not() {
        use StepCode::{AcmeRegistration, Database, SslDirectory};
        let steps = [SslDirectory, AcmeRegistration, Database];
        let starts = ["rm -r /etc/nginx/ssl/", "/a/acme.sh --remove", "mysql -e"];
        for (stuck, start) in steps.into_iter().zip(starts) {
            let mut records = run([StepOutcome::Unchanged, FAILED], None, &[]);
            let undone = steps.map(|step| match step == stuck {
                true => RollbackStep::failed(step, "x"),
                false => RollbackStep::done(step),
            });
            records.add_undone(undone.to_vec());
            let found = commands(&records, everything());
            assert!(!found.is_empty(), "{stuck:?}");
            assert!(found.iter().all(|c| c.starts_with(start)), "{found:?}");
            // In use, or older than the run.
            assert_eq!(commands(&records, vec![]), [""; 0]);
        }
    }

    /// Nginx goes on running challenge locations that were taken back.
    #[test]
    fn recovery_reloads_nginx_if_a_step_could_not() {
        for (worked, expected) in [(true, vec![]), (false, vec![RELOAD_NGINX])] {
            let mut records = run([StepOutcome::Unchanged, FAILED], None, &[true]);
            records.add_undone(vec![if worked {
                RollbackStep::done(StepCode::NginxReload)
            } else {
                RollbackStep::failed(StepCode::NginxReload, "x")
            }]);
            assert_eq!(recovery(&records, None), expected);
        }
    }

    /// The second failure of nginx hides the code of the first, not its command.
    #[test]
    fn recovery_reloads_nginx_if_the_early_reload_failed_too() {
        use ErrorCode::{NginxConfigFailed, NginxReloadFailed};
        for (early, expected) in [(true, vec![RELOAD_NGINX]), (false, vec![])] {
            let mut records = Records::default();
            if early {
                records.push_nginx_failure(StepError::partial(NginxReloadFailed), vec![]);
            }
            let php = UpdatePart::Step(UpdateStep::Php(ver("8.3")));
            records.push(php, StepOutcome::Undone, vec![]);
            // What another step left does not matter here.
            let files = StepOutcome::Failed(StepError::partial(ErrorCode::DatabaseFailed));
            records.push(UpdatePart::Step(wp_step()), files, vec![]);
            let second = StepError::undone(NginxConfigFailed, RolledBack);
            records.push_nginx_failure(second, vec![]);
            assert_eq!(recovery(&records, None), expected, "early: {early}");
        }
    }

    /// Every rule of the plan for `recovery`.
    #[test]
    fn recovery_reloads_nginx_and_removes_unused_certificates() {
        use ErrorCode::{NginxConfigFailed, NginxReloadFailed};
        use StepOutcome::{Changed, Skipped, Unchanged, Undone};
        const DIR: &str = "/etc/nginx/ssl/x.com";
        const REMOVE: &str = "rm -r /etc/nginx/ssl/x.com";
        let (reload, invalid) = (Some(NginxReloadFailed), Some(NginxConfigFailed));
        for (records, expected) in [
            // The last reload failed, or the one before the steps.
            (run([Changed, Changed], reload, &[]), vec![RELOAD_NGINX]),
            (run([Unchanged, Skipped], reload, &[]), vec![RELOAD_NGINX]),
            // Nothing was changed, but `nginx -t` fails.
            (run([Unchanged, Unchanged], invalid, &[]), vec![]),
            // The combined config was taken back.
            (run([Undone, PRESENT], invalid, &[true]), vec![]),
            (run([Unchanged, Undone], invalid, &[true]), vec![REMOVE]),
            (
                run([Undone, Undone], invalid, &[true]),
                vec![REMOVE, RELOAD_NGINX],
            ),
            // acme.sh ran, but the step removed its certificates.
            (run([Undone, FAILED], invalid, &[true]), vec![RELOAD_NGINX]),
            // The second restore worked.
            (
                run([Unchanged, LEFT_MODIFIED], None, &[false, true]),
                vec![REMOVE],
            ),
            (
                run([Undone, LEFT_MODIFIED], None, &[false, true]),
                vec![REMOVE, RELOAD_NGINX],
            ),
            (run([LEFT_MODIFIED, Skipped], None, &[false, true]), vec![]),
            // A person must repair the config, whatever else failed.
            (run([Changed, Changed], invalid, &[false]), vec![]),
            (run([Changed, LEFT_MODIFIED], None, &[false, false]), vec![]),
            (run([Changed, Skipped], reload, &[false]), vec![]),
            // Steps that undid their own changes.
            (run([FAILED, Skipped], None, &[true]), vec![]),
            (run([Unchanged, FAILED], None, &[true]), vec![]),
            // Nor could nginx catch up.
            (run([FAILED, Skipped], reload, &[]), vec![RELOAD_NGINX]),
            (run([FAILED, Skipped], invalid, &[]), vec![]),
        ] {
            assert_eq!(recovery(&records, Some(DIR)), expected, "{records:?}");
            // The config refers to the certificates, or nobody can tell.
            let kept: Vec<&str> = expected.into_iter().filter(|c| *c != REMOVE).collect();
            assert_eq!(recovery(&records, None), kept, "{records:?}");
        }
    }

    #[test]
    fn the_error_has_what_was_taken_back_and_null_for_nothing() {
        let records = run([FAILED, StepOutcome::Skipped], None, &[false, true]);
        let error = update_error(&records).unwrap();
        let expected = CommandError::new(ErrorCode::FilesystemFailed, Unchanged, "");
        let undone = records.rollback().to_vec();
        assert_eq!(undone.len(), 2);
        assert_ne!(error, expected);
        assert_eq!(error, expected.with_rollback(undone));
        let untouched = run([FAILED, StepOutcome::Skipped], None, &[]);
        let expected = CommandError::new(ErrorCode::FilesystemFailed, Unchanged, "");
        assert_eq!(update_error(&untouched), Some(expected));
    }
}
