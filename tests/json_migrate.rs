//! `migrate-acme --json` (`docs/plans/json-output.md`, "Results"): what a program gets on
//! stdout for each way a run can end. What the command does to the sites is tested in
//! `migrate_acme.rs`.
//!
//! Every document goes through the strict reader in `support/json.rs`. Most are also
//! compared byte for byte, together with the log, with
//! `tests/golden/json/migrate/<case>.{stdout,stderr}` (rules: `support/golden.rs`).
//! A `skipped` site needs a run of 20 minutes: `cli::migrate` tests it with a clock of
//! its own.

/// Golden-file comparison.
#[path = "support/golden.rs"]
mod golden;
/// Strict reader of the document.
#[path = "support/json.rs"]
mod json;
/// Runs, guards and failures shared with the other test files.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use nix::sys::signal::Signal;

use golden::{directory_problems, golden_test};
use json::{Document, ErrorObject, MigrationResult};
use spawn_env::*;
use support::{
    CHALLENGE_PARENT, CHALLENGE_ROOT, WithoutChallengeDir, e2e_image_or_skip, fake_acme_or_skip,
    root_test_lock,
};

/// For every site.
const ALL: [&str; 2] = ["migrate-acme", "--json"];

/// The golden files (see `golden_dir` in `human_golden.rs`).
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/json/migrate")
}

/// Parses the document of a run that got past the command line.
fn document(out: &Output) -> Document<MigrationResult> {
    let document: Document<MigrationResult> = json::document(out);
    assert_eq!(document.command.as_deref(), Some("migrate-acme"));
    if let Some(result) = &document.result {
        result.assert_valid();
        // Success means that every site is in order, and nothing else does.
        assert_eq!(document.ok, result.left().is_empty(), "{result:?}");
    }
    document
}

/// The end of each site in `result`: name, status, code, state.
fn ends(result: &MigrationResult) -> Vec<(&str, &str, Option<&str>, Option<&str>)> {
    result
        .sites
        .iter()
        .map(|site| {
            let (code, state) = (site.code.as_deref(), site.state.as_deref());
            (&*site.site, &*site.status, code, state)
        })
        .collect()
}

/// The error and the result of a run in which a site is not in order.
fn incomplete(out: &Output, state: &str) -> (ErrorObject, MigrationResult) {
    let document = document(out);
    let error = document.error.expect("error");
    let expected = ("migration_incomplete", state);
    assert_eq!((&*error.code, &*error.state), expected, "{error:?}");
    assert_eq!(error.rollback, None);
    (error, document.result.expect("result"))
}

/// Asserts that a run was refused before the first site.
fn assert_refused(out: &Output, code: &str) {
    let document = document(out);
    let error = document.error.expect("error");
    assert_eq!((&*error.code, &*error.state), (code, "unchanged"));
    assert_eq!((error.recovery.len(), error.rollback), (0, None));
    assert_eq!((document.result, document.warnings), (None, vec![]));
}

/// Runs the commands of `error.recovery` as given; each must work.
fn recover(error: &ErrorObject) {
    assert!(!error.recovery.is_empty());
    for command in &error.recovery {
        let run = Command::new("sh").args(["-c", command]).output().unwrap();
        assert!(run.status.success(), "{command}: {run:?}");
    }
}

/// [`e2e_image_or_skip`] and [`fake_acme_or_skip`].
fn may_run(test: &str) -> bool {
    e2e_image_or_skip(test, "it breaks nginx for a moment and moves every site")
        && fake_acme_or_skip(test)
}

/// Has `config` edited, so that e2sp leaves it as it is.
fn edited(config: &str) -> String {
    config.replace("# Serve ACME challenges", "# mine")
}

// ===== Without root =====

/// Every golden file belongs to exactly one case of this file.
#[test]
fn golden_directory_matches_the_cases() {
    let problems = directory_problems(&golden_dir(), include_str!("json_migrate.rs"));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A field that is missing or unknown must fail the strict reader.
#[test]
fn strict_reader_refuses_missing_and_unknown_fields() {
    let valid = serde_json::json!({"sites": [
        {"site": "a", "status": "unchanged", "code": null, "state": null, "messages": []},
    ]});
    let accepted = |value: &serde_json::Value| {
        serde_json::from_value::<MigrationResult>(value.clone()).is_ok()
    };
    assert!(accepted(&valid));
    for field in valid["sites"][0].as_object().unwrap().keys() {
        let mut missing = valid.clone();
        let site = missing["sites"][0].as_object_mut().unwrap();
        site.remove(field);
        assert!(!accepted(&missing), "{field} missing");
    }
    for object in ["", "/sites/0"] {
        let mut unknown = valid.clone();
        unknown.pointer_mut(object).unwrap()["new"] = true.into();
        assert!(!accepted(&unknown), "{object}");
    }
}

#[test]
fn not_root_is_a_document() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let one = ["migrate-acme", "json-move.e2sp.test", "--json"];
    for args in [&ALL[..], &one] {
        assert_refused(&e2sp_coloured(args), "not_root");
        assert_eq!(into_full_disk(args).status.code(), Some(3));
    }
}

#[test]
fn usage_errors_are_documents() {
    for args in [
        &["migrate-acme", "--json=yes"][..],
        &["migrate-acme", "--json", "--json"],
        &["migrate-acme", "--json", "--force"],
        &["migrate-acme", "a.test", "b.test", "--json"],
        &["migrate-acme", "--json", "--wait", "x"],
    ] {
        let document: Document<MigrationResult> = json::document(&e2sp(args));
        assert_eq!(document.error.unwrap().code, "usage", "{args:?}");
        assert_eq!(document.result, None);
    }
}

// ===== As root =====

/// A site of each kind in one run, then one site at a time: moved, in order, deactivated
/// with and without a proof, and edited.
#[test]
#[ignore]
fn every_kind_of_site_has_its_entry_as_root() {
    let _root = root_test_lock();
    if !may_run("every_kind_of_site_has_its_entry_as_root") {
        return;
    }
    let names = [
        "json-move-a.e2sp.test",
        "json-move-b.e2sp.test",
        "json-move-c.e2sp.test",
        "json-move-d.e2sp.test",
    ];
    let sites @ [a, b, c, d] = &names.map(Site::fresh);
    let of = |site: &Site| e2sp(&["migrate-acme", site.0, "--json"]);
    sites[..3]
        .iter()
        .for_each(|site| drop(respawn_legacy_https(site)));
    load_config(b, &edited(&legacy_https_config_of(b)));
    assert!(e2sp(&["deactivate", c.0]).status.success());
    let code = "challenge_not_served";
    let edited_site = (b.0, "failed", Some(code), Some("unchanged"));
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp(&ALL);
        golden.check("all", 1, &out);
        let (error, result) = incomplete(&out, "partial");
        let [first, last] = [a, c].map(|site| (site.0, "changed", None, None));
        assert_eq!(ends(&result)[..3], [first, edited_site, last]);
        assert_eq!(result.left(), [b.0]);
        // A person must look.
        assert_eq!(error.recovery, [""; 0]);

        for site in [a, c] {
            let document = document(&of(site));
            let expected = [(site.0, "unchanged", None, None)];
            assert_eq!(ends(&document.result.unwrap()), expected);
        }
        golden.check("one-in-order", 0, &of(a));
    });

    // Not in a golden file: the reason is the text of `nginx::challenge_proof`.
    respawn_legacy_https(d);
    load_config(d, &edited(&legacy_https_config_of(d)));
    assert!(e2sp(&["deactivate", d.0]).status.success());
    let (error, result) = incomplete(&of(d), "unchanged");
    let refused = (d.0, "failed", Some("site_deactivated"), Some("unchanged"));
    assert_eq!(ends(&result), [refused]);
    // Nobody but a person puts it online.
    assert_eq!(error.recovery, [""; 0]);
    let command = format!("sudo e2sp activate {}", d.0);
    let messages = result.sites[0].messages.join(" ");
    assert!(messages.contains(&command), "{messages}");
}

/// A failed site says itself what is left of it. The other sites do not hide that.
#[test]
#[ignore]
fn a_failed_site_tells_what_is_left_of_it_as_root() {
    let _root = root_test_lock();
    if !may_run("a_failed_site_tells_what_is_left_of_it_as_root") {
        return;
    }
    let [a, b] = ["json-move-left-a.e2sp.test", "json-move-left-b.e2sp.test"].map(Site::fresh);
    respawn_legacy_https(&a);
    respawn_legacy_https(&b);
    // The config of `a` is refused, `b` is moved.
    let out = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&ALL);
    let (_, result) = incomplete(&out, "partial");
    let expected = [
        (
            a.0,
            "failed",
            Some("nginx_config_failed"),
            Some("rolled_back"),
        ),
        (b.0, "changed", None, None),
    ];
    assert_eq!(ends(&result)[..2], expected);

    // The record cannot be written: the new lines stay, which renewals need.
    let conf = format!("{}/{}.conf", Site::acme_dir(a.0), a.0);
    let moved = format!("{conf}.elsewhere");
    std::fs::rename(&conf, &moved).unwrap();
    {
        let _link = TestLink::create(&moved, &conf);
        let out = e2sp(&["migrate-acme", a.0, "--json"]);
        let (error, result) = incomplete(&out, "partial");
        let expected = [(a.0, "failed", Some("filesystem_failed"), Some("partial"))];
        assert_eq!(
            (ends(&result), error.recovery.len()),
            (expected.to_vec(), 0)
        );
    }
    std::fs::rename(&moved, &conf).unwrap();
}

/// Where the same command once more is all it takes, `recovery` has it, and it works.
#[test]
#[ignore]
fn recovery_repeats_the_run_if_that_is_enough_as_root() {
    let _root = root_test_lock();
    if !may_run("recovery_repeats_the_run_if_that_is_enough_as_root") {
        return;
    }
    let names = ["json-move-back-a.e2sp.test", "json-move-back-b.e2sp.test"];
    let [a, b] = names.map(Site::fresh);
    respawn_legacy_https(&a);
    respawn_legacy_https(&b);
    golden_test(&golden_dir(), E2SP, |golden| {
        // acme.sh has written the record back.
        let out = cron_writes_back(&a).e2sp(&ALL);
        golden.check("written-back", 1, &out);
        let (error, result) = incomplete(&out, "partial");
        let expected = (
            a.0,
            "failed",
            Some("challenge_dir_exposed"),
            Some("partial"),
        );
        assert_eq!(ends(&result)[0], expected);
        assert_eq!(error.recovery, [format!("{E2SP} migrate-acme")]);
        recover(&error);
        assert_eq!(webroot_of(&a).as_deref(), Some(CHALLENGE_ROOT));

        // The certificate is also for a site that comes later.
        make_legacy_https(&a);
        make_legacy_https(&b);
        let conf = format!("{}/{}.conf", Site::acme_dir(a.0), a.0);
        let registration = registration_of(&a).unwrap();
        std::fs::write(&conf, format!("{registration}Le_Alt='{}'\n", b.0)).unwrap();
        let out = e2sp(&ALL);
        golden.check("waits-for-a-later-site", 1, &out);
        let (error, result) = incomplete(&out, "partial");
        let waits = (
            a.0,
            "failed",
            Some("challenge_not_served"),
            Some("rolled_back"),
        );
        assert_eq!(ends(&result)[..2], [waits, (b.0, "changed", None, None)]);
        assert_eq!(error.recovery, [format!("{E2SP} migrate-acme")]);
        // Nobody can read the document: the log has the command.
        make_legacy_https(&b);
        let lost = into_full_disk(&ALL);
        assert_eq!(lost.status.code(), Some(3));
        let log = String::from_utf8_lossy(&lost.stderr);
        assert!(
            log.contains(&format!("\n    {E2SP} migrate-acme\n")),
            "{log}"
        );
        recover(&error);
        assert_eq!(webroot_of(&a).as_deref(), Some(CHALLENGE_ROOT));
    });
}

/// It is told, not changed, and no failure: `ok` alone does not say that nothing is
/// exposed.
#[test]
#[ignore]
fn a_foreign_domain_is_a_warning_as_root() {
    let _root = root_test_lock();
    if !may_run("a_foreign_domain_is_a_warning_as_root") {
        return;
    }
    let site = Site::fresh("json-move-ours.e2sp.test");
    respawn_legacy_https(&site);
    let foreign = ForeignRegistration::create("json-move-theirs.e2sp.test");
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp(&ALL);
        golden.check("foreign-domain", 0, &out);
        let document = document(&out);
        let [warning] = &document.warnings[..] else {
            panic!("{document:?}");
        };
        assert_eq!(warning.code, "challenge_dir_exposed");
        assert_eq!(warning.path, Some(foreign.conf()));
        let ours = (site.0, "changed", None, None);
        assert_eq!(ends(&document.result.unwrap())[0], ours);
    });
    // Not with a name.
    let out = e2sp(&["migrate-acme", site.0, "--json"]);
    assert_eq!(document(&out).warnings, []);
}

/// `result` is `null`, and nothing has changed: a repeat is safe once the cause is gone.
#[test]
#[ignore]
fn an_error_before_any_site_has_no_result_as_root() {
    let _root = root_test_lock();
    if !may_run("an_error_before_any_site_has_no_result_as_root") {
        return;
    }
    let site = Site::fresh("json-move-early.e2sp.test");
    respawn_legacy_https(&site);
    let before = (
        std::fs::read(config_of(&site)).unwrap(),
        registration_of(&site),
    );
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&ALL);
        golden.check("not-begun", 1, &out);
        assert_refused(&out, "nginx_reload_failed");
        let out = Stubs::nginx("-t", 1, NGINX_FAILS).e2sp(&ALL);
        assert_refused(&out, "nginx_invalid");
        let unknown = ["migrate-acme", "json-move-none.e2sp.test", "--json"];
        let out = e2sp(&unknown);
        golden.check("unknown-site", 1, &out);
        assert_refused(&out, "site_not_found");
        assert_refused(
            &e2sp(&["migrate-acme", "a b", "--json"]),
            "invalid_site_name",
        );
        let out = e2sp_with(&ALL, &[("PATH", PATH_WITHOUT_ACME)]);
        assert_refused(&out, "acme_unavailable");
        let elsewhere = tempfile::tempdir().unwrap();
        let _dir = WithoutChallengeDir::new();
        std::os::unix::fs::symlink(elsewhere.path(), CHALLENGE_PARENT).unwrap();
        assert_refused(&e2sp(&ALL), "filesystem_failed");
    });
    let after = (
        std::fs::read(config_of(&site)).unwrap(),
        registration_of(&site),
    );
    assert_eq!(after, before);
}

/// Text from configs and records cannot break the document, nor look like a part of it.
#[test]
#[ignore]
fn hostile_text_stays_text_as_root() {
    let _root = root_test_lock();
    if !may_run("hostile_text_stays_text_as_root") {
        return;
    }
    let site = Site::fresh("json-move-hostile.e2sp.test");
    respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let hostile = "\u{1b}[31m\"}]}{\"ok\":true\u{202e}\u{7}\u{85}\u{2028}";
    // Quotes end a path there.
    let path = hostile.replace('"', "");
    set_webroot_line(&site, &format!("Le_Webroot='/var/www/{path}'"));
    let one = ["migrate-acme", site.0, "--json"];
    let (_, result) = incomplete(&e2sp(&one), "unchanged");
    let exposed = Some("challenge_dir_exposed");
    assert_eq!(ends(&result)[0].2, exposed);
    let message = &result.sites[0].messages[0];
    assert!(message.contains("ok:true"), "{message}");

    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    let root = format!("Le_Domain='{0}'\nLe_Webroot='/var/www/html/{0}'\n", site.0);
    std::fs::write(conf, root).unwrap();
    assert!(e2sp(&["deactivate", site.0]).status.success());
    let config = old.replacen(
        "   index ",
        &format!("   include '{hostile}';\n   index "),
        1,
    );
    std::fs::write(format!("{}.deactivated", config_of(&site)), config).unwrap();
    let (_, result) = incomplete(&e2sp(&one), "unchanged");
    assert_eq!(ends(&result)[0].2, Some("site_deactivated"));
    let messages = result.sites[0].messages.join(" ");
    assert!(messages.contains("\"ok\":true"), "{messages}");
}

/// A document that cannot be written has exit code 3, and the site is moved. A run that
/// is killed has none.
#[test]
#[ignore]
fn a_lost_document_changes_nothing_for_the_sites_as_root() {
    let _root = root_test_lock();
    if !may_run("a_lost_document_changes_nothing_for_the_sites_as_root") {
        return;
    }
    let site = Site::fresh("json-move-lost.e2sp.test");
    respawn_legacy_https(&site);
    let one = ["migrate-acme", site.0, "--json"];
    let (reader, no_reader) = std::io::pipe().unwrap();
    drop(reader);
    let full = std::process::Stdio::from(full_disk());
    for stdout in [full, no_reader.into()] {
        make_legacy_https(&site);
        let out = run_into(&one, &[], stdout);
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(log.contains("could not be written"), "{log}");
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    }
    let stubs = Stubs::hanging_reload();
    let mut killed = Command::new(E2SP);
    killed.args(one).env("PATH", stubs.path());
    let hangs = stubs.0.path().join("hangs");
    let (status, stdout) = stop_when(killed, &hangs, Signal::SIGTERM);
    assert_eq!(status.signal(), Some(Signal::SIGTERM as i32));
    assert_eq!(stdout, b"");
}
