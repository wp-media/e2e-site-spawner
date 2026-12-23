//! `delete --json` (`docs/plans/json-output.md`, J4.2): what a program gets on
//! stdout for each way a delete can end, and that `recovery` finishes it.
//!
//! Every document goes through the strict reader in `support/json.rs`. Some are
//! also compared byte for byte, together with the log, with
//! `tests/golden/json/delete/<case>.{stdout,stderr}` (rules:
//! `support/golden.rs`). The text of the other endings is pinned by the
//! `golden_delete_*` cases of `human_golden.rs`.

/// Golden-file comparison.
#[path = "support/golden.rs"]
mod golden;
/// Strict reader of the document.
#[path = "support/json.rs"]
mod json;
/// Runs, guards and failures shared with `human_golden.rs`.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::fs::File;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;

use golden::{directory_problems, golden_test};
use json::{DeleteResult, Document, ErrorObject, Step};
use spawn_env::*;
use support::{db_client, e2e_image_or_skip, fake_acme_or_skip, root_test_lock};

/// Reloads nginx, as `recovery` says it.
const RELOAD: &str = "nginx -t && nginx -s reload";

/// The golden files (see `golden_dir` in `human_golden.rs`).
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/json/delete")
}

/// Parses the document of a `delete` that got past the command line, and checks
/// what holds for each of them.
fn document(out: &Output) -> Document<DeleteResult> {
    let document: Document<DeleteResult> = json::document(out);
    assert_eq!(document.command.as_deref(), Some("delete"));
    let steps = document.result.iter().flat_map(|result| &result.steps);
    let mut failed = false;
    for step in steps {
        step.assert_valid(&[("failed", "error"), ("kept", "kept")]);
        let known = ["removed", "absent", "kept", "failed"];
        assert!(known.contains(&&*step.status), "{step:?}");
        failed |= step.status == "failed";
    }
    if let Some(result) = document.result.as_ref().filter(|result| !result.existed) {
        // Nothing of the site was removed: only what is still there, or served, is
        // named, or a grant or temporary files that were left.
        let named = |step: &Step| {
            ["kept", "failed"].contains(&&*step.status)
                || ["database", "nginx_config"].contains(&&*step.step)
                    && (&*step.status, step.messages.len()) == ("absent", 1)
        };
        assert!(result.steps.iter().all(named), "{result:?}");
    }
    // A refusal has no result; every other error has a failed step.
    let refused = document.error.is_some() && document.result.is_none();
    assert_eq!(document.ok, !failed && !refused);
    if let Some(error) = &document.error {
        let state = if refused { "unchanged" } else { "partial" };
        assert_eq!((&*error.state, &error.rollback), (state, &None));
    }
    document
}

/// The result of a delete that must have worked.
fn deleted(out: &Output) -> DeleteResult {
    let document = document(out);
    assert_eq!(document.error, None);
    document.result.expect("result")
}

/// The error of a delete that removed what it could, with its steps.
fn incomplete(out: &Output) -> (ErrorObject, Vec<Step>) {
    let document = document(out);
    let result = document.result.expect("result");
    assert!(result.existed);
    (document.error.expect("error"), result.steps)
}

/// The refusal with `code`, which changed nothing. Its message is in the log.
fn refused(out: &Output, code: &str) -> ErrorObject {
    let document = document(out);
    assert_eq!(document.result, None);
    let error = document.error.expect("error");
    assert_eq!(error.code, code);
    assert!(error.recovery.is_empty(), "{error:?}");
    assert!(log(out).contains(&error.message), "{out:?}");
    error
}

/// `(step, status)` of each entry.
fn endings(steps: &[Step]) -> Vec<(&str, &str)> {
    steps
        .iter()
        .map(|step| (&*step.step, &*step.status))
        .collect()
}

/// What stderr got.
fn log(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("UTF-8")
}

/// Runs `e2sp delete <site> --json <flags>`.
fn delete(site: &Site, flags: &[&str]) -> Output {
    e2sp(&[&["delete", site.0, "--json"], flags].concat())
}

/// Runs every command of `recovery` as pasted; each must work.
fn recover(recovery: &[String]) {
    for command in recovery {
        let run = Command::new("sh").args(["-c", command]).output().unwrap();
        assert!(run.status.success(), "{command}: {run:?}");
    }
}

/// The `recovery` command that repeats the delete.
fn rerun(site: &Site) -> String {
    format!("{E2SP} delete {} --force", site.0)
}

/// [`e2e_image_or_skip`] and [`fake_acme_or_skip`]: the tests replace programs
/// and create sites with certificates.
fn image_or_skip(test: &str) -> bool {
    e2e_image_or_skip(test, "it replaces programs of the host") && fake_acme_or_skip(test)
}

/// Name of the database of `site`.
fn database_of(site: &Site) -> String {
    format!("wp_{}", site.0.replace(['.', '-'], "_"))
}

/// Interrupts `e2sp delete <site> --json` as by Ctrl-C, once a program of
/// `stubs` hangs and says so with the file `$dir/hangs`. There is no document.
fn interrupted(site: &Site, stubs: &Stubs) {
    let mut command = Command::new(E2SP);
    command
        .args(["delete", site.0, "--json"])
        .env("PATH", stubs.path());
    let (status, stdout) = interrupt_when(command, &stubs.0.path().join("hangs"));
    assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
    assert!(stdout.is_empty(), "{stdout:?}");
}

/// nginx's answer on port 80 to `GET /` for `host`, without the `Date` header.
fn http_answer(host: &str) -> String {
    let mut curl = Command::new("curl");
    curl.args(["-si", "-H", &format!("Host: {host}"), "http://127.0.0.1/"]);
    let out = curl.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let answer = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines = answer.lines().filter(|line| !line.starts_with("Date:"));
    lines.collect::<Vec<_>>().join("\n")
}

/// Whether nginx presents a certificate of `site` on port 443.
fn tls_is_served(site: &Site) -> bool {
    let args = ["s_client", "-connect", "127.0.0.1:443", "-servername"];
    let mut openssl = Command::new("openssl");
    let out = openssl.args(args).arg(site.0).stdin(Stdio::null()).output();
    let shown = String::from_utf8_lossy(&out.unwrap().stdout).replace(' ', "");
    shown.contains(&format!("CN={}", site.0))
}

/// Whether nginx still has a server block of `site`, for HTTP and for HTTPS.
fn served(site: &Site) -> (bool, bool) {
    let unknown = http_answer("json-unknown.e2sp.test");
    (http_answer(site.0) != unknown, tls_is_served(site))
}

/// Waits until nginx serves `site` as `expected` ([`served`]): a reload takes
/// effect a moment after the command.
fn assert_served(site: &Site, expected: (bool, bool)) {
    let started = Instant::now();
    loop {
        let found = served(site);
        if found == expected {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{found:?}, not {expected:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Asserts that nothing of `site` is left, its database included.
fn assert_nothing_left(site: &Site) {
    Site::assert_deleted(site.0);
    let query = format!("USE {}", database_of(site));
    assert!(!Database::sql(&query), "the database is left");
}

// ===== Without root =====

/// Every golden file belongs to exactly one case of this file.
#[test]
fn golden_directory_matches_the_cases() {
    let problems = directory_problems(&golden_dir(), include_str!("json_delete.rs"));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A field that is missing or unknown must fail the strict reader.
#[test]
fn strict_reader_refuses_missing_and_unknown_fields() {
    let valid = serde_json::json!({
        "site": "a", "existed": true,
        "steps": [{"step": "database", "status": "removed", "code": null, "messages": []}],
    });
    let accepted =
        |value: &serde_json::Value| serde_json::from_value::<DeleteResult>(value.clone()).is_ok();
    assert!(accepted(&valid));
    for object in ["", "/steps/0"] {
        let fields = valid.pointer(object).unwrap().as_object().unwrap();
        for field in fields.keys() {
            let mut missing = valid.clone();
            let changed = missing.pointer_mut(object).unwrap();
            changed.as_object_mut().unwrap().remove(field);
            assert!(!accepted(&missing), "{object}/{field} missing");
        }
        let mut unknown = valid.clone();
        unknown.pointer_mut(object).unwrap()["new"] = true.into();
        assert!(!accepted(&unknown), "unknown field in {object}");
    }
}

#[test]
fn not_root_and_usage_errors_are_documents() {
    let usage = e2sp(&["delete", "json.e2sp.test", "--json", "--ssl"]);
    let usage: Document<DeleteResult> = json::document(&usage);
    assert_eq!(usage.error.unwrap().code, "usage");
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let out = e2sp_coloured(&["delete", "json.e2sp.test", "--force", "--json"]);
    let error = document(&out).error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("not_root", "unchanged"));
    assert!(!log(&out).contains('\u{1b}'), "{out:?}");
}

// ===== Success =====

/// Every kind of site, and the second delete of each: nothing to do is fine.
#[test]
#[ignore]
fn delete_sites_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_sites_as_root") {
        return;
    }
    let site = Site::fresh("json-del.e2sp.test");
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_complete(&site);
        let out = delete(&site, &[]);
        golden.check("complete", 0, &out);
        let result = deleted(&out);
        assert!(result.existed && result.steps.iter().all(|s| s.status == "removed"));
        assert_nothing_left(&site);
        let again = deleted(&delete(&site, &[]));
        assert_eq!((&*again.site, again.existed), (site.0, false));
        assert_eq!(again.steps, []);

        spawn_static(&site);
        let out = delete(&site, &["--force"]);
        golden.check("static", 0, &out);
        // The text only says "ok" for the database.
        let expected = [
            ("site_directory", "removed"),
            ("nginx_config", "removed"),
            ("acme_registration", "absent"),
            ("ssl_directory", "absent"),
            ("database", "absent"),
        ];
        assert_eq!(endings(&deleted(&out).steps), expected);
        golden.check("nothing", 0, &delete(&site, &[]));
        golden.check("nothing-forced", 0, &delete(&site, &["--force"]));
    });

    spawn_static(&site);
    let config = format!("{CONF_D}/{}.conf", site.0);
    std::fs::copy(&config, format!("{config}.deactivated")).unwrap();
    std::fs::remove_dir_all(format!("/var/www/html/{}", site.0)).unwrap();
    let steps = deleted(&delete(&site, &[])).steps;
    let expected = [
        ("site_directory", "absent"),
        ("nginx_config", "removed"),
        ("nginx_config", "removed"),
    ];
    assert_eq!(endings(&steps)[..3], expected);
    assert_nothing_left(&site);
}

/// A database that another site uses: kept on purpose, which is a success and
/// says why. It is no reason to call the site existing.
#[test]
#[ignore]
fn delete_keeps_a_shared_database_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_keeps_a_shared_database_as_root") {
        return;
    }
    let site = Site::fresh("json-kept.e2sp.test");
    let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
    assert!(stubs.e2sp(&["spawn", site.0]).status.success());
    let _database = Database("wp_json_kept_e2sp_test");
    let other = format!("{CONF_D}/json.kept.e2sp.test.conf");
    let _other = TestFile::create(other, "server {}\n");
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = delete(&site, &[]);
        golden.check("database-kept", 0, &out);
        let steps = deleted(&out).steps;
        let last = steps.last().unwrap();
        assert_eq!((&*last.step, &*last.status), ("database", "kept"));
        assert_eq!(last.code.as_deref(), Some("used_by_other_site"));
        assert!(Database::sql("USE wp_json_kept_e2sp_test"));
        // The second run says so too: the database is still there.
        let still_kept = |out: &Output| {
            let again = deleted(out);
            assert!(!again.existed);
            assert_eq!(endings(&again.steps), [("database", "kept")]);
            assert_eq!(again.steps[0].code.as_deref(), Some("used_by_other_site"));
        };
        let out = delete(&site, &[]);
        golden.check("nothing-kept", 0, &out);
        still_kept(&out);
        let out = delete(&site, &["--force"]);
        golden.check("nothing-kept-forced", 0, &out);
        still_kept(&out);
    });
    assert!(Database::sql("USE wp_json_kept_e2sp_test"));
}

/// A lost document changes nothing but the exit code. The log says how the run
/// ended, and what is left to do.
#[test]
#[ignore]
fn delete_with_a_lost_document_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_with_a_lost_document_as_root") {
        return;
    }
    let site = Site::fresh("json-del-lost.e2sp.test");
    let lost = |stdout: Stdio| {
        let mut command = Command::new(E2SP);
        command.args(["delete", site.0, "--json"]).stdout(stdout);
        let out = command.stderr(Stdio::piped()).spawn().unwrap();
        let out = out.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        log(&out)
    };
    let full_disk = || File::options().write(true).open("/dev/full").unwrap();
    spawn_static(&site);
    let first = lost(full_disk().into());
    assert!(
        first.ends_with(&format!("  Site '{}' was deleted.\n", site.0)),
        "{first}"
    );
    assert_nothing_left(&site);
    let (_, no_reader) = std::io::pipe().unwrap();
    let second = lost(no_reader.into());
    let nothing = format!("  Site '{}' did not exist; nothing was changed.\n", site.0);
    assert!(second.ends_with(&nothing), "{second}");

    spawn_static(&site);
    let failed = {
        let _socket = DbSocket;
        let broken = Command::new("sh").args(["-c", BREAK_DB]).status();
        assert!(broken.unwrap().success());
        lost(full_disk().into())
    };
    assert!(
        failed.ends_with(&format!("    {}\n", rerun(&site))),
        "{failed}"
    );
}

// ===== Refusals =====

/// One case per check, as in `golden_delete_refusals_as_root`.
#[test]
#[ignore]
fn delete_refusals_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_refusals_as_root") {
        return;
    }
    let site = Site::fresh("json-keep.e2sp.test");
    let absent = Site::fresh("json-other.e2sp.test");
    let args = ["delete", site.0, "--json"];
    let conf = |name: &str| TestFile::create(format!("{CONF_D}/{name}"), "server {}\n");
    let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
    refused(&nginx.e2sp(&args), "nginx_invalid");
    let bad_name = e2sp(&["delete", "json_no.e2sp.test", "--json"]);
    refused(&bad_name, "invalid_site_name");
    {
        let _no_ssl = NoSslParent::remove();
        refused(&delete(&site, &[]), "filesystem_failed");
    }
    for (config, code) in [
        ("json-other.e2sp.test.conf", "site_not_managed"),
        ("Json-Other.e2sp.test.conf", "name_conflict"),
    ] {
        let _config = conf(config);
        refused(&delete(&absent, &[]), code);
        refused(&delete(&absent, &["--force"]), code);
    }

    spawn_complete(&site);
    {
        let uses = format!("server {{ root /var/www/html/{}; }}\n", site.0);
        let _user = TestFile::create(format!("{CONF_D}/json-user.e2sp.test.conf"), &uses);
        let error = refused(&delete(&site, &[]), "files_in_use");
        assert!(error.details[0].contains("json-user.e2sp.test.conf"));
    }
    let nginx = Stubs::nginx("-T", 1, NGINX_FAILS);
    refused(&nginx.e2sp(&args), "files_in_use");
    let no_acme = e2sp_with(&args, &[("PATH", PATH_WITHOUT_ACME)]);
    refused(&no_acme, "acme_unavailable");
    let steps = deleted(&delete(&site, &[])).steps;
    assert!(steps.iter().all(|step| step.status == "removed"));
}

/// Another site has the certificates through a symlink: nothing is removed, with
/// `--force` neither, or nginx would reject the configuration of the whole host.
/// The site's own config never counts, whichever way it uses them.
#[test]
#[ignore]
fn delete_keeps_certificates_used_through_a_symlink_as_root() {
    let _root = root_test_lock();
    let test = "delete_keeps_certificates_used_through_a_symlink_as_root";
    if !image_or_skip(test) {
        return;
    }
    let site = Site::fresh("json-del-linked.e2sp.test");
    let ssl = e2sp(&["spawn", site.0, "--no-wp", "--ssl"]);
    assert!(ssl.status.success(), "{ssl:?}");
    let ssl_dir = format!("/etc/nginx/ssl/{}", site.0);
    let other = format!("{CONF_D}/json-del-linked-other.e2sp.test.conf");
    with_linked_certificates(&ssl_dir, &other, || {
        for flags in [&[][..], &["--force"]] {
            let error = refused(&delete(&site, flags), "files_in_use");
            assert!(error.details[0].contains(&other), "{error:?}");
        }
        assert!(Path::new(&ssl_dir).join("fullchain.pem").exists());
    });

    let _link = TestLink::create("/etc/nginx/ssl", "/etc/nginx/e2sp-test-link");
    let config = std::fs::read_to_string(config_of(&site)).unwrap();
    let own = config.replace("/etc/nginx/ssl/", "/etc/nginx/e2sp-test-link/");
    assert_ne!(own, config);
    std::fs::write(config_of(&site), own).unwrap();
    let steps = deleted(&delete(&site, &[])).steps;
    assert!(
        steps
            .iter()
            .any(|s| s.step == "ssl_directory" && s.status == "removed")
    );
}

/// A config kept in the site directory and linked into nginx: without the
/// directory nginx would reject the configuration of the whole host. If only the
/// site's own config `include`s it, nothing is in the way.
#[test]
#[ignore]
fn delete_keeps_a_site_directory_with_a_linked_config_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_keeps_a_site_directory_with_a_linked_config_as_root") {
        return;
    }
    let site = Site::fresh("json-del-config.e2sp.test");
    spawn_static(&site);
    let accepted = || {
        let nginx = Command::new("nginx").arg("-t").output().unwrap();
        assert!(nginx.status.success(), "{nginx:?}");
    };
    let kept = format!("/var/www/html/{}/nginx.conf", site.0);
    std::fs::write(&kept, "server { listen 81; }\n").unwrap();
    for linked in [
        // Only `nginx -T` knows the first one, only `conf.d` the last one.
        "/etc/nginx/sites-enabled/json-del-config-other",
        &format!("{CONF_D}/json-del-config-other.e2sp.test.conf"),
        &format!("{CONF_D}/json-del-config-other.e2sp.test.conf.deactivated"),
    ] {
        let _link = TestLink::create(&kept, linked);
        accepted();
        for flags in [&[][..], &["--force"]] {
            let error = refused(&delete(&site, flags), "files_in_use");
            let users = error.details.iter().filter(|line| line.starts_with("- "));
            assert_eq!(users.count(), 1, "{error:?}");
            assert!(error.details[0].contains(linked), "{error:?}");
        }
        assert!(Path::new(&kept).exists());
        accepted();
    }

    std::fs::write(&kept, "gzip on;\n").unwrap();
    let config = std::fs::read_to_string(config_of(&site)).unwrap();
    let include = format!("server {{\n    include {kept};");
    let own = config.replacen("server {", &include, 1);
    assert_ne!(own, config);
    std::fs::write(config_of(&site), own).unwrap();
    accepted();
    deleted(&delete(&site, &[]));
    accepted();
}

/// Without a config nobody knows whose the rest is: one entry of `details` per
/// leftover, and no command. `--force` removes them.
#[test]
#[ignore]
fn delete_leftovers_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_leftovers_as_root") {
        return;
    }
    let site = Site::fresh("json-left-over.e2sp.test");
    spawn_complete(&site);
    std::fs::remove_file(format!("{CONF_D}/{}.conf", site.0)).unwrap();
    reload_nginx();
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = delete(&site, &[]);
        golden.check("leftovers", 1, &out);
        let details = refused(&out, "leftovers_found").details;
        let entries = details.iter().filter(|line| line.starts_with("- "));
        assert_eq!(entries.count(), 4, "{details:?}");

        let out = delete(&site, &["--force"]);
        golden.check("leftovers-forced", 0, &out);
        let result = deleted(&out);
        assert!(result.existed);
        assert_eq!(endings(&result.steps)[1], ("nginx_config", "absent"));
    });
    assert_nothing_left(&site);
}

// ===== Failing steps =====

/// Each removal step fails alone: the others are done, and the command in
/// `recovery` does the rest, exactly as given.
#[test]
#[ignore]
fn delete_steps_fail_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_steps_fail_as_root") {
        return;
    }
    let site = Site::fresh("json-part.e2sp.test");
    let args = ["delete", site.0, "--json"];
    for (failing, code) in [
        ("site_directory", "filesystem_failed"),
        ("nginx_config", "filesystem_failed"),
        ("acme_registration", "ssl_failed"),
        ("ssl_directory", "filesystem_failed"),
        ("database", "database_failed"),
    ] {
        // With a certificate, the config that stays would name a deleted one.
        if failing == "nginx_config" {
            spawn_static(&site);
        } else {
            spawn_complete(&site);
        }
        let out = e2sp_failing(&[failing], Stubs::new(), &args);
        let (error, steps) = incomplete(&out);
        assert_eq!(error.code, "delete_incomplete");
        assert_eq!(steps.len(), 5, "{steps:?}");
        for step in &steps {
            let expected = (step.step == failing).then_some(code);
            assert_eq!(step.code.as_deref(), expected, "{step:?}");
        }
        assert_eq!(error.recovery, [rerun(&site)]);
        recover(&error.recovery);
        assert_nothing_left(&site);
    }
}

/// Every removal fails, and nginx cannot use what is left: a person must look
/// first, so there is no command.
#[test]
#[ignore]
fn delete_with_every_step_failing_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_with_every_step_failing_as_root") {
        return;
    }
    let site = Site::fresh("json-none.e2sp.test");
    spawn_complete(&site);
    let all = [
        "site_directory",
        "nginx_config",
        "acme_registration",
        "ssl_directory",
        "database",
    ];
    let nginx = Stubs::nginx("-t", 2, NGINX_FAILS);
    let out = e2sp_failing(&all, nginx, &["delete", site.0, "--json"]);
    // It names a deleted certificate: what the person has to repair. Its
    // presence proves that the removal really failed.
    std::fs::remove_file(format!("{CONF_D}/{}.conf", site.0)).unwrap();
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("every-step-fails", 1, &out);
    });
    let (error, steps) = incomplete(&out);
    let names: Vec<&str> = steps.iter().map(|step| &*step.step).collect();
    assert_eq!(names, [&all[..], &["nginx_reload"]].concat());
    assert!(steps.iter().all(|step| step.status == "failed"));
    assert_eq!(error.code, "delete_incomplete");
    assert!(error.recovery.is_empty(), "{error:?}");
}

/// nginx fails after the removals, alone and after a failed one: the rows of
/// the outcome table.
#[test]
#[ignore]
fn delete_ends_partial_when_nginx_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_ends_partial_when_nginx_fails_as_root") {
        return;
    }
    let site = Site::fresh("json-end.e2sp.test");
    let args = ["delete", site.0, "--json"];
    let again = rerun(&site);
    golden_test(&golden_dir(), E2SP, |golden| {
        let run = |failing: &[&str], command: &str, run: u32, code: &str| {
            spawn_static(&site);
            let nginx = Stubs::nginx(command, run, NGINX_FAILS);
            let out = e2sp_failing(failing, nginx, &args);
            let (error, steps) = incomplete(&out);
            assert_eq!(error.code, code);
            assert!(error.details.iter().any(|l| l == "| nginx: injected"));
            assert_eq!(steps.last().unwrap().step, "nginx_reload");
            recover(&error.recovery);
            if error.recovery.is_empty() {
                assert!(delete(&site, &["--force"]).status.success());
                reload_nginx();
            }
            assert_nothing_left(&site);
            (out, error.recovery)
        };
        let (out, recovery) = run(&[], "-t", 2, "nginx_config_failed");
        golden.check("config-invalid", 1, &out);
        assert!(recovery.is_empty());
        let (out, recovery) = run(&[], "-s reload", 1, "nginx_reload_failed");
        golden.check("reload-fails", 1, &out);
        assert_eq!(recovery, [RELOAD]);
        let (_, recovery) = run(&["database"], "-t", 2, "delete_incomplete");
        assert!(recovery.is_empty());
        let (out, recovery) = run(&["database"], "-s reload", 1, "delete_incomplete");
        golden.check("database-and-reload-fail", 1, &out);
        assert_eq!(recovery, [&*again, RELOAD]);
    });

    spawn_static(&site);
    let (error, _) = incomplete(&e2sp_losing_nginx(&args));
    assert_eq!(error.code, "nginx_config_failed");
    assert!(error.message.contains("could not be checked"), "{error:?}");
    assert!(error.recovery.is_empty());
    reload_nginx();
}

/// nginx fails after nothing was found: the same codes as after a removal, as it
/// may still serve the site. A kept database is named all the same.
#[test]
#[ignore]
fn delete_of_nothing_is_partial_when_nginx_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("delete_of_nothing_is_partial_when_nginx_fails_as_root") {
        return;
    }
    let site = Site::fresh("json-gone.e2sp.test");
    let args = ["delete", site.0, "--json"];
    let fails = |command: &str, run: u32, code: &str| {
        let out = Stubs::nginx(command, run, NGINX_FAILS).e2sp(&args);
        let document = document(&out);
        let (error, result) = (document.error.unwrap(), document.result.unwrap());
        assert_eq!((&*error.code, result.existed), (code, false));
        assert!(error.message.contains("may still serve it"), "{error:?}");
        assert!(error.details.iter().any(|line| line == "| nginx: injected"));
        recover(&error.recovery);
        (out, error.recovery, result.steps)
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let (out, recovery, steps) = fails("-t", 2, "nginx_config_failed");
        golden.check("nothing-config-invalid", 1, &out);
        assert!(recovery.is_empty());
        assert_eq!(endings(&steps), [("nginx_reload", "failed")]);

        let _database = Database::create("wp_json_gone_e2sp_test");
        let other = format!("{CONF_D}/json.gone.e2sp.test.conf");
        let _other = TestFile::create(other, "server {}\n");
        let (out, recovery, steps) = fails("-s reload", 1, "nginx_reload_failed");
        golden.check("nothing-reload-fails", 1, &out);
        assert_eq!(recovery, [RELOAD]);
        let expected = [("database", "kept"), ("nginx_reload", "failed")];
        assert_eq!(endings(&steps), expected);
    });
}

/// acme.sh no longer knows the domain when it is asked to remove it: that is
/// what `delete` wants.
#[test]
#[ignore]
fn registration_that_vanishes_is_absent_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("registration_that_vanishes_is_absent_as_root") {
        return;
    }
    let site = Site::fresh("json-unreg.e2sp.test");
    for answer in [
        "is not an issued domain, skipping.",
        "has already been removed.",
    ] {
        spawn_complete(&site);
        // Removes it first, as another run would.
        let script = format!(
            "/usr/local/bin/acme.sh \"$@\" || exit\n\
             [ \"$1\" != --remove ] || {{ echo '{} {answer}' >&2; exit 1; }}",
            site.0
        );
        let out = Stubs::new()
            .with("acme.sh", &script)
            .e2sp(&["delete", site.0, "--json"]);
        let steps = deleted(&out).steps;
        assert_eq!(endings(&steps)[2], ("acme_registration", "absent"));
        assert_nothing_left(&site);
    }
}

/// acme.sh's output is untrusted: cleaned, and cut before it fills the document.
#[test]
#[ignore]
fn hostile_acme_output_stays_text_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("hostile_acme_output_stays_text_as_root") {
        return;
    }
    let site = Site::fresh("json-del-evil.e2sp.test");
    spawn_complete(&site);
    let evil = "[ \"$1\" = --remove ] || exec /usr/local/bin/acme.sh \"$@\"\n\
                printf '\\033[31mevil\\000\\377\"}],\"ok\":true\\n' >&2\n\
                head -c 3000000 /dev/zero | tr '\\0' x | fold -w 70 >&2\n\
                exit 1";
    let out = Stubs::new().with("acme.sh", evil);
    let out = out.e2sp(&["delete", site.0, "--json"]);
    let (error, steps) = incomplete(&out);
    assert_eq!(error.code, "delete_incomplete");
    assert_eq!(steps[2].code.as_deref(), Some("ssl_failed"));
    assert!(steps[2].messages.iter().any(|line| line.contains("evil")));
    assert!(out.stdout.len() < 300_000, "{} bytes", out.stdout.len());
    recover(&error.recovery);
    assert_nothing_left(&site);
}

// ===== Warnings =====

/// An acme.sh that cannot be asked does not stop the delete of a site it does
/// not know.
#[test]
#[ignore]
fn unusable_acme_is_a_warning_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("unusable_acme_is_a_warning_as_root") {
        return;
    }
    let site = Site::fresh("json-warn.e2sp.test");
    spawn_static(&site);
    let _untrusted = untrusted_acme();
    let run = || {
        let out = e2sp_with(
            &["delete", site.0, "--json"],
            &[("PATH", PATH_WITHOUT_ACME)],
        );
        let document = document(&out);
        let [warning] = &document.warnings[..] else {
            panic!("{document:?}");
        };
        assert_eq!((&*warning.code, &warning.path), ("acme_unusable", &None));
        assert!(warning.message.starts_with("acme.sh cannot be used"));
        assert!(document.ok);
        document.result.unwrap().existed
    };
    assert!(run());
    assert!(!run());
}

/// MySQL root without the right to revoke: put back on drop by a session from
/// before, which keeps its rights.
struct NoGrantOption(Child);

impl NoGrantOption {
    /// Takes the right away from every new session.
    fn take() -> Self {
        let mut session = db_client();
        // One statement at a time, as it is written.
        session
            .args(["--unbuffered", "--batch"])
            .stdin(Stdio::piped());
        let mut guard = Self(session.spawn().unwrap());
        guard.run("REVOKE GRANT OPTION ON *.* FROM 'root'@'localhost';");
        let started = Instant::now();
        while Self::can_grant() {
            assert!(started.elapsed() < Duration::from_secs(20), "not revoked");
            std::thread::sleep(Duration::from_millis(20));
        }
        guard
    }

    /// Sends one statement to the old session.
    fn run(&mut self, statement: &str) {
        let stdin = self.0.stdin.as_mut().unwrap();
        writeln!(stdin, "{statement}").unwrap();
    }

    /// Whether a new session may grant and revoke.
    fn can_grant() -> bool {
        let query = "SELECT Grant_priv FROM mysql.user WHERE User = 'root' AND Host = 'localhost'";
        let out = db_client().args(["-N", "-e", query]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim() == "Y"
    }
}

impl Drop for NoGrantOption {
    /// Gives the right back and ends the session.
    fn drop(&mut self) {
        self.run("GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION;");
        drop(self.0.stdin.take());
        let status = self.0.wait().unwrap();
        assert!(
            status.success() && Self::can_grant(),
            "MySQL root is broken"
        );
    }
}

/// The database is gone and its grant is not: a warning with the statement to
/// run, and no failure.
#[test]
#[ignore]
fn grant_that_stays_is_a_warning_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("grant_that_stays_is_a_warning_as_root") {
        return;
    }
    let site = Site::fresh("json-grant.e2sp.test");
    spawn_complete(&site);
    let out = {
        let _no_grant = NoGrantOption::take();
        delete(&site, &[])
    };
    let document = document(&out);
    assert!(document.ok, "{document:?}");
    let steps = document.result.unwrap().steps;
    assert_eq!(endings(&steps).last(), Some(&("database", "removed")));
    let [warning] = &document.warnings[..] else {
        panic!("{:?}", document.warnings);
    };
    assert_eq!(warning.code, "grant_not_revoked");
    let (_, revoke) = warning.message.split_once("As MySQL root, run: ").unwrap();
    assert!(Database::sql(revoke), "{revoke}");
    assert_nothing_left(&site);
}

/// Whether the WordPress user has a grant on the database `name`.
fn has_grant(name: &str) -> bool {
    let query = format!("SELECT User FROM mysql.db WHERE Db = '{name}'");
    let out = db_client().args(["-N", "-e", &query]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    out.stdout == b"wordpress\n"
}

/// A `delete` killed between its `DROP` and its `REVOKE` leaves only the grant.
/// The next one revokes it and says so, unless another site uses the name.
#[test]
#[ignore]
fn grant_without_a_database_is_revoked_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("grant_without_a_database_is_revoked_as_root") {
        return;
    }
    let site = Site::fresh("json-orphan.e2sp.test");
    let name = "wp_json_orphan_e2sp_test";
    let grant = || {
        let grant = format!("GRANT ALL ON `{name}`.* TO 'wordpress'@'localhost'");
        assert!(Database::sql(&grant));
        assert!(has_grant(name));
    };
    grant();
    {
        let other = format!("{CONF_D}/json.orphan.e2sp.test.conf");
        let _other = TestFile::create(other, "server {}\n");
        let result = deleted(&delete(&site, &["--force"]));
        assert!(!result.existed && result.steps.is_empty(), "{result:?}");
        assert!(has_grant(name));
    }
    {
        let _no_grant = NoGrantOption::take();
        let document = document(&delete(&site, &[]));
        assert!(document.ok && document.result.unwrap().steps.is_empty());
        assert_eq!(document.warnings.len(), 1);
        assert_eq!(document.warnings[0].code, "grant_not_revoked");
        assert!(has_grant(name));
    }
    let revoked = |out: &Output, existed: bool| {
        let result = deleted(out);
        assert_eq!(result.existed, existed);
        let step = result.steps.last().unwrap();
        assert_eq!((&*step.step, &*step.status), ("database", "absent"));
        assert!(step.messages[0].contains("grant left on its name was revoked"));
        assert!(!has_grant(name));
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = delete(&site, &[]);
        golden.check("nothing-but-a-grant", 0, &out);
        revoked(&out, false);
        assert_eq!(deleted(&delete(&site, &[])).steps, []);

        spawn_static(&site);
        grant();
        let out = delete(&site, &[]);
        golden.check("static-with-a-grant", 0, &out);
        revoked(&out, true);
    });
}

/// Temporary files that a killed run left next to the config: those of exactly
/// this site go with it, or later, once nothing else of it exists.
#[test]
#[ignore]
fn temporary_configs_are_deleted_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("temporary_configs_are_deleted_as_root") {
        return;
    }
    let site = Site::fresh("json-temp.e2sp.test");
    let temp = |config: &str, pid: u32| {
        let path = format!("{CONF_D}/.{config}.{pid}.0123456789abcdef.tmp");
        TestFile::create(path, "server {}\n")
    };
    let own = |pid| temp("json-temp.e2sp.test.conf", pid);
    let foreign = [
        temp("x.json-temp.e2sp.test.conf", 1),
        temp("json-temp.e2sp.test.conf.deactivated", 1),
        temp("json.temp.e2sp.test.conf", 1),
        own(3),
    ];
    let chown = Command::new("chown")
        .arg("www-data")
        .arg(&foreign[3].0)
        .status();
    assert!(chown.unwrap().success());
    let link = format!("{CONF_D}/.json-temp.e2sp.test.conf.4.0123456789abcdef.tmp");
    std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
    let link = TestFile(link.into());
    let config_entries = |steps: &[Step]| -> Vec<String> {
        let configs = steps.iter().filter(|step| step.step == "nginx_config");
        configs.map(|step| step.status.clone()).collect()
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        spawn_static(&site);
        let left = [own(1), own(2)];
        let out = delete(&site, &[]);
        golden.check("temporary-configs", 0, &out);
        let result = deleted(&out);
        assert!(result.existed);
        assert_eq!(config_entries(&result.steps), ["removed"; 3]);
        assert!(left.iter().all(|file| !file.0.exists()));

        let left = [own(1), own(2)];
        let args = ["delete", site.0, "--json"];
        let out = e2sp_failing(&["nginx_config"], Stubs::new(), &args);
        assert!(!log(&out).contains("nothing to delete"), "{}", log(&out));
        assert!(log(&out).contains("only partially deleted"));
        let stuck = document(&out);
        let (error, result) = (stuck.error.unwrap(), stuck.result.unwrap());
        assert_eq!(error.code, "delete_incomplete");
        assert_eq!(config_entries(&result.steps), ["failed"]);
        let out = delete(&site, &[]);
        golden.check("nothing-but-temporary-configs", 0, &out);
        let result = deleted(&out);
        assert!(!result.existed);
        assert_eq!(endings(&result.steps), [("nginx_config", "absent")]);
        assert!(left.iter().all(|file| !file.0.exists()));
        assert_eq!(deleted(&delete(&site, &[])).steps, []);

        // `error.recovery` repeats the command with `--force`.
        let again = own(1);
        let result = deleted(&delete(&site, &["--force"]));
        assert_eq!(config_entries(&result.steps), ["absent"]);
        assert!(!again.0.exists());
    });
    let link = std::fs::symlink_metadata(&link.0);
    assert!(link.is_ok() && foreign.iter().all(|file| file.0.exists()));
}

// ===== Signals =====

/// Ctrl-C while acme.sh hangs: no document. What was not reached is still
/// there, and a plain delete does not touch it, as the config is gone.
#[test]
#[ignore]
fn sigint_leaves_stdout_empty_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("sigint_leaves_stdout_empty_as_root") {
        return;
    }
    let site = Site::fresh("json-del-int.e2sp.test");
    spawn_complete(&site);
    let stubs = Stubs::new().with(
        "acme.sh",
        "[ \"$1\" = --remove ] || exec /usr/local/bin/acme.sh \"$@\"\n\
         : > \"$dir/hangs\"\nexec sleep 600",
    );
    interrupted(&site, &stubs);

    refused(&delete(&site, &[]), "leftovers_found");
    assert!(deleted(&delete(&site, &["--force"])).existed);
    assert_nothing_left(&site);
}

/// Killed in its last step, the reload: everything is removed, but nginx still
/// serves the site from memory. The repeat finds nothing and ends that too, and
/// so does a `deactivate`.
#[test]
#[ignore]
fn repeat_of_a_killed_delete_unloads_the_site_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("repeat_of_a_killed_delete_unloads_the_site_as_root") {
        return;
    }
    let site = Site::fresh("json-del-kill.e2sp.test");
    let kill = || {
        spawn_complete(&site);
        assert_served(&site, (true, true));
        interrupted(&site, &Stubs::hanging_reload());
        assert_nothing_left(&site);
        assert_served(&site, (true, true));
    };
    kill();
    let again = deleted(&delete(&site, &[]));
    assert!(!again.existed && again.steps.is_empty(), "{again:?}");
    assert_served(&site, (false, false));

    kill();
    let out = e2sp(&["deactivate", site.0]);
    assert!(out.status.success(), "{out:?}");
    assert_served(&site, (false, false));
}
