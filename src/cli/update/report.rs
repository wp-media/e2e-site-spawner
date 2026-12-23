//! `result` of `update --json`: what the site has now, read from the disk, and
//! what became of each part, from the records. Contract:
//! `docs/plans/json-output.md`, J5.2 and J5.3.

use std::fmt::Display;
use std::fs;
use std::path::Path;

use crate::cli::commands::{database_report, detect_site_php_version};
use crate::cli::outcome::{
    CommandOutput, Report, SiteState, StepCode, StepReport, UpdateReport, WordpressReport,
};
use crate::cli::setup::end::EndedSetup;
use crate::cli::setup::login_url;
use crate::cli::setup::update::has_wp_config;
use crate::cli::update_steps::{Records, StepOutcome, StepRecord, UpdatePart, UpdateStep};
use crate::nginx::config::NginxConfig;
use crate::nginx::https_block::HttpsBlock;
use crate::utils::wp_setup::{Scheme, SiteUrl, config_has_https};

/// The report of a finished run.
///
/// # Arguments
///
/// * `config` - The site. Only its name and paths count: the rest is what was
///   wanted, not what is there.
/// * `records` - Of the whole run.
///
/// # Returns
///
/// `url`, `ssl` and `php_version` are `None` if the site's config cannot be read.
pub(super) fn update_report(config: &NginxConfig, records: &Records) -> UpdateReport {
    let on_disk = fs::read_to_string(&config.nginx_config_file_path).ok();
    let on_disk = on_disk.as_deref();
    let url = on_disk.map(|text| site_url(config, text));
    let php_version = on_disk.and_then(detect_site_php_version);
    UpdateReport {
        site: config.site_name.clone(),
        url: url.as_ref().map(ToString::to_string),
        php_version: php_version.map(|version| version.to_string()),
        ssl: on_disk.map(config_has_https),
        steps: records.iter().map(step_report).collect(),
        wordpress: wordpress_report(config, records, url),
    }
}

/// The address of the site whose config on the disk is `text` (pure): `https`
/// only if e2sp's HTTPS block is active. `http` works in any case, as `update`
/// adds no redirect.
fn site_url(config: &NginxConfig, text: &str) -> SiteUrl {
    let scheme = match config.https_block_in(text) {
        HttpsBlock::Active(_) => Scheme::Https,
        HttpsBlock::Missing | HttpsBlock::Unrecognised => Scheme::Http,
    };
    SiteUrl::new(scheme, &config.site_name)
}

/// `report` with what `--setup` knows about WordPress, if it was asked for: that
/// is more than [`wordpress_report`] can say.
///
/// # Arguments
///
/// * `report` - From [`update_report`].
/// * `config` - The site.
/// * `setup` - The ended setup; `None` without `--setup`.
///
/// # Returns
///
/// `wordpress` is `None` without a `wp-config.php`, but never if that would lose
/// the logins of this run.
pub(super) fn with_setup(
    mut report: UpdateReport,
    config: &NginxConfig,
    setup: Option<&EndedSetup>,
) -> UpdateReport {
    let Some(setup) = setup else {
        return report;
    };
    let users = setup.users();
    let there = has_wp_config(Path::new(&config.root)) || !users.is_empty();
    report.wordpress = there.then(|| WordpressReport {
        installed: setup.installed(),
        profile: Some(setup.profile_name().to_string()),
        login_url: login_page(config, report.url.as_ref()),
        database: database_report(&config.site_name),
        users,
    });
    report
}

/// The login page of the site at `url`; with `http` if that is unknown (pure).
fn login_page(config: &NginxConfig, url: Option<&impl Display>) -> String {
    match url {
        Some(url) => login_url(url),
        None => login_url(&SiteUrl::new(Scheme::Http, &config.site_name)),
    }
}

/// `result.wordpress` without `--setup`: `None` unless `--wp` was asked for and there is a
/// `wp-config.php` now.
///
/// # Arguments
///
/// * `config`, `records` - See [`update_report`].
/// * `url` - Address of the site; `None` if unknown.
fn wordpress_report(
    config: &NginxConfig,
    records: &Records,
    url: Option<SiteUrl>,
) -> Option<WordpressReport> {
    let step = records.wordpress()?;
    if !has_wp_config(Path::new(&config.root)) {
        return None;
    }
    Some(WordpressReport {
        installed: is_wordpress_installed(step),
        profile: None,
        login_url: login_page(config, url.as_ref()),
        database: database_report(&config.site_name),
        users: Vec::new(),
    })
}

/// Whether the WordPress of a site with a `wp-config.php` is installed, by how
/// `--wp` ended (pure).
///
/// # Returns
///
/// `Some(false)` if this run made the file: also if a later part of the step
/// failed, as it does nothing before it knows that there is none. `None` if it
/// was there before: nobody asked WordPress.
fn is_wordpress_installed(step: StepOutcome) -> Option<bool> {
    let made_by_this_run = match step {
        StepOutcome::Changed => true,
        StepOutcome::Failed(error) => error.state == SiteState::Partial,
        StepOutcome::Unchanged | StepOutcome::Undone | StepOutcome::Skipped => false,
    };
    made_by_this_run.then_some(false)
}

/// The entry of one part in `result.steps` (pure).
fn step_report(record: &StepRecord) -> StepReport {
    let step = step_code(&record.part);
    let text = record.lines.join("\n");
    match record.outcome {
        StepOutcome::Changed => StepReport::changed(step, &text),
        StepOutcome::Unchanged => StepReport::unchanged(step, &text),
        StepOutcome::Undone => StepReport::undone(step, &text),
        StepOutcome::Skipped => StepReport::skipped(step, &text),
        StepOutcome::Failed(error) => StepReport::failed(step, error.code, &text),
    }
}

/// The name of a part in the document (pure).
fn step_code(part: &UpdatePart) -> StepCode {
    match part {
        UpdatePart::Step(UpdateStep::Php(_)) => StepCode::Php,
        UpdatePart::Step(UpdateStep::WordPress(_)) => StepCode::Wordpress,
        UpdatePart::Step(UpdateStep::Ssl) => StepCode::Ssl,
        UpdatePart::NginxReload => StepCode::NginxReload,
        UpdatePart::WordpressUrls => StepCode::WordpressUrls,
        UpdatePart::Setup => StepCode::Setup,
    }
}

/// The output of an `update` without any flag: nobody looked at the site.
///
/// # Arguments
///
/// * `site_name` - As given, maybe not a valid name.
pub(super) fn nothing_requested(site_name: &str) -> CommandOutput {
    let report = UpdateReport {
        site: site_name.to_string(),
        url: None,
        php_version: None,
        ssl: None,
        steps: Vec::new(),
        wordpress: None,
    };
    let lost = "  No update was requested; nothing was changed.";
    output(report, Some(lost.to_string()))
}

/// The output of an `update` in which nothing failed.
pub(super) fn updated(report: UpdateReport) -> CommandOutput {
    let site_name = &report.site;
    let lost = format!("  The update of site '{site_name}' is done; nothing is undone.");
    output(report, Some(lost))
}

/// The output that belongs to the error of a failed `update`. If the document is
/// lost, `recovery` is all that is missing: the log has the errors.
pub(super) fn failed(report: UpdateReport) -> CommandOutput {
    output(report, None)
}

/// The command's output around `report`.
///
/// # Arguments
///
/// * `report` - The `result`.
/// * `if_lost` - What stderr says if the document is lost.
fn output(report: UpdateReport, if_lost: Option<String>) -> CommandOutput {
    CommandOutput {
        result: Some(Report::Update(Box::new(report))),
        if_lost: if_lost.into_iter().collect(),
        ..CommandOutput::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::ErrorCode;
    use crate::cli::setup::end::SetupEnd;
    use crate::cli::update_steps::{PRESENT, StepError, ver, wp_step};
    use crate::nginx::config::NginxProtocol;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    /// `x.com` in a temporary directory: its config has `content`, and its
    /// directory a `wp-config.php` if `wordpress`.
    fn site(content: Option<&str>, wordpress: bool) -> (TempDir, NginxConfig) {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let config = NginxConfig::new("x.com".into(), path.clone(), path, true);
        if let Some(content) = content {
            fs::write(&config.nginx_config_file_path, content).unwrap();
        }
        fs::create_dir(&config.root).unwrap();
        if wordpress {
            fs::write(format!("{}/wp-config.php", config.root), "<?php\n").unwrap();
        }
        (tmp, config)
    }

    /// The config text of `x.com` on PHP `version`, with an HTTPS block if `ssl`.
    fn config_text(version: &str, ssl: bool) -> String {
        let config = NginxConfig::new("x.com".into(), "/a".into(), "/b".into(), true)
            .with_php_version(ver(version));
        let http = config.generate_config(NginxProtocol::Http);
        let https = ssl.then(|| config.generate_config(NginxProtocol::Https));
        format!("{http}\n{}", https.unwrap_or_default())
    }

    /// Records of `--wp` that ended with `outcome`.
    fn wordpress(outcome: StepOutcome) -> Records {
        Records::of(&[wp_step()], &[outcome])
    }

    /// `(url, php_version, ssl)` for a config with `content`. The site itself was
    /// asked for with SSL and the default PHP version.
    fn found(content: Option<&str>) -> Value {
        let (_tmp, config) = site(content, false);
        let report = update_report(&config, &Records::default());
        json!([report.url, report.php_version, report.ssl])
    }

    #[test]
    fn the_disk_counts_and_not_the_request() {
        let http = config_text("8.1", false);
        let https = config_text("8.3", true);
        assert_eq!(found(Some(&http)), json!(["http://x.com", "8.1", false]));
        assert_eq!(found(Some(&https)), json!(["https://x.com", "8.3", true]));
        assert_eq!(found(None), json!([null, null, null]));
        let no_php = found(Some("server {}"));
        assert_eq!(no_php, json!(["http://x.com", null, false]));
        // Configured, as `list` says, but HTTPS may not work.
        let disabled = https.replace("listen 443 ssl", "# listen 443 ssl");
        assert_eq!(found(Some(&disabled)), json!(["http://x.com", "8.3", true]));
    }

    #[test]
    fn wordpress_is_reported_only_if_asked_for_and_there() {
        let text = config_text("8.3", true);
        let report = |records: &Records, content, there| {
            let (_tmp, config) = site(content, there);
            update_report(&config, records).wordpress
        };
        let added = wordpress(StepOutcome::Changed);
        assert_eq!(report(&Records::default(), Some(&text), true), None);
        assert_eq!(report(&added, Some(&text), false), None);
        let found = serde_json::to_value(report(&added, Some(&text), true)).unwrap();
        let expected = json!({
            "installed": false,
            "profile": null,
            "login_url": "https://x.com/wp-admin",
            "database": {"name": "wp_x_com", "user": "wordpress", "host": "localhost"},
            "users": [],
        });
        assert_eq!(found, expected);
        let unreadable = report(&added, None, true).unwrap();
        assert_eq!(unreadable.login_url, "http://x.com/wp-admin");
    }

    /// `result.wordpress` after a `--setup` that ended with `end`, for a site
    /// with a `wp-config.php` if `there`.
    fn after_setup(end: SetupEnd, content: Option<&str>, there: bool) -> Value {
        let (_tmp, config) = site(content, there);
        let setup = EndedSetup::for_tests(end);
        // Whatever `--wp` says about WordPress counts no more.
        let report = update_report(&config, &wordpress(StepOutcome::Changed));
        let report = with_setup(report, &config, Some(&setup));
        serde_json::to_value(report.wordpress).unwrap()
    }

    #[test]
    fn a_setup_reports_its_profile_and_logins() {
        let text = config_text("8.3", true);
        let found = after_setup(SetupEnd::Finished, Some(&text), true);
        assert_eq!(found["installed"], true);
        assert_eq!(found["profile"], "default");
        assert_eq!(found["login_url"], "https://x.com/wp-admin");
        assert_eq!(found["users"][0]["role"], "administrator");
        let created = |user: &Value| user["created"] == true;
        assert!(found["users"].as_array().unwrap().iter().all(created));
        let skipped = after_setup(SetupEnd::Skipped, None, true);
        assert_eq!(skipped["installed"], false);
        assert_eq!(skipped["profile"], "default");
        assert_eq!(skipped["login_url"], "http://x.com/wp-admin");
        assert_eq!(skipped["users"], json!([]));
    }

    /// Without `wp-config.php` there is no WordPress to report, unless that
    /// would lose a password that may be in use.
    #[test]
    fn a_setup_without_wp_config_is_null_but_never_loses_a_login() {
        let gone = SetupEnd::Refused(ErrorCode::NotWordpress);
        assert_eq!(after_setup(gone, None, false), Value::Null);
        assert_eq!(after_setup(SetupEnd::Skipped, None, false), Value::Null);
        let unknown = after_setup(SetupEnd::InstallUnknown, None, false);
        assert_eq!(unknown["installed"], Value::Null);
        assert_eq!(unknown["users"][0]["created"], Value::Null);
        assert_eq!(unknown["users"][1]["created"], false);
        let (_tmp, config) = site(None, true);
        let report = || update_report(&config, &wordpress(StepOutcome::Changed));
        assert_eq!(with_setup(report(), &config, None), report());
    }

    #[test]
    fn only_a_wordpress_of_this_run_is_known_not_to_be_installed() {
        let failed = |error| StepOutcome::Failed(error);
        let code = ErrorCode::FilesystemFailed;
        for (step, installed) in [
            (StepOutcome::Changed, Some(false)),
            (failed(StepError::partial(code)), Some(false)),
            (failed(StepError::unchanged(code)), None),
            (PRESENT, None),
        ] {
            assert_eq!(is_wordpress_installed(step), installed, "{step:?}");
        }
    }

    /// Every part and every outcome, with the lines of the part.
    #[test]
    fn each_record_becomes_an_entry() {
        let failed = StepOutcome::Failed(StepError::partial(ErrorCode::NginxReloadFailed));
        let php = UpdatePart::Step(UpdateStep::Php(ver("8.3")));
        let mut records = Records::default();
        records.push(php, StepOutcome::Undone, vec![]);
        records.push(UpdatePart::Step(wp_step()), StepOutcome::Changed, vec![]);
        let why = vec!["✗ skipped".to_string(), "  why".to_string()];
        records.push(UpdatePart::Step(UpdateStep::Ssl), StepOutcome::Skipped, why);
        records.push(UpdatePart::NginxReload, failed, vec!["✗ bad".into()]);
        records.push(UpdatePart::WordpressUrls, StepOutcome::Unchanged, vec![]);
        records.push(UpdatePart::Setup, StepOutcome::Skipped, vec![]);
        let (_tmp, config) = site(None, false);
        let steps = serde_json::to_value(update_report(&config, &records).steps).unwrap();
        let entry = |step, status, code: Value, messages: &[&str]| json!({"step": step, "status": status, "code": code, "messages": messages});
        let reload = "nginx_reload_failed".into();
        let expected = [
            entry("php", "undone", Value::Null, &[]),
            entry("wordpress", "changed", Value::Null, &[]),
            entry("ssl", "skipped", Value::Null, &["skipped", "why"]),
            entry("nginx_reload", "failed", reload, &["bad"]),
            entry("wordpress_urls", "unchanged", Value::Null, &[]),
            entry("setup", "skipped", Value::Null, &[]),
        ];
        assert_eq!(steps, json!(expected));
    }

    #[test]
    fn without_a_request_only_the_name_is_known() {
        let output = nothing_requested("not a name");
        assert_eq!(output.if_lost.len(), 1);
        let result = serde_json::to_value(output.result).unwrap();
        let expected = json!({"site": "not a name", "url": null, "php_version": null,
            "ssl": null, "steps": [], "wordpress": null});
        assert_eq!(result, expected);
    }

    /// The error of a failed run is in the log already.
    #[test]
    fn a_lost_document_of_a_success_leaves_a_line() {
        let (_tmp, config) = site(None, false);
        let report = || update_report(&config, &Records::default());
        assert!(updated(report()).if_lost[0].contains("site 'x.com' is done"));
        assert_eq!(failed(report()).if_lost, [""; 0]);
        assert_eq!(updated(report()).result, failed(report()).result);
    }
}
