//! `update --json` (`docs/plans/json-output.md`, J5.2): what a program gets on
//! stdout for each way an update can end, and that `recovery` finishes it.
//!
//! Every document goes through the strict reader in `support/json.rs`. Some are
//! also compared byte for byte, together with the log, with
//! `tests/golden/json/update/<case>.{stdout,stderr}` (rules:
//! `support/golden.rs`). The text of the other endings is pinned by the
//! `golden_update_*` cases of `human_golden.rs`.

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

use std::collections::BTreeSet;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;

use golden::{directory_problems, golden_test};
use json::{Document, ErrorObject, Step, UpdateResult};
use spawn_env::*;
use support::{
    INSTALLED_ACME, e2e_image_or_skip, fake_acme_or_skip, pebble_acme_or_skip, root_test_lock,
};

/// Reloads nginx, as `recovery` says it.
const RELOAD: &str = "nginx -t && nginx -s reload";

/// nginx that checks the configuration, but never reloads it.
const RELOADS_FAIL: &str = "[ \"$1\" != -s ] || { echo 'nginx: injected' >&2; exit 1; }\n\
     exec /usr/sbin/nginx \"$@\"";

/// acme.sh that cannot install the certificate, after which neither the SSL
/// directory can be removed nor, before the file `$dir/repaired` exists, the
/// registration.
const ACME_STUCK: &str = "case \"$1\" in\n\
     --install-cert) chmod 0555 /etc/nginx/ssl; echo 'acme.sh: injected' >&2; exit 1 ;;\n\
     --remove) [ -e \"$dir/repaired\" ] || { echo 'acme.sh: injected' >&2; exit 1; } ;;\n\
     esac\n\
     exec /usr/local/bin/acme.sh \"$@\"";

/// nginx whose second check and every reload fail.
const CHECK_2_AND_RELOADS_FAIL: &str = "echo \"$*\" >> \"$dir/runs\"\n\
     case \"$1:$(grep -cx -e -t \"$dir/runs\")\" in\n\
     -t:2|-s:*) echo 'nginx: injected' >&2; exit 1 ;;\n\
     esac\n\
     exec /usr/sbin/nginx \"$@\"";

/// The password e2sp writes into `wp-config.php`; the document leaves it out.
const DB_PASSWORD: &str = "pleaseadvise";

/// The golden files (see `golden_dir` in `human_golden.rs`).
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/json/update")
}

/// Parses the document of an `update` that got past the command line, and checks
/// what holds for each of them.
fn document(out: &Output) -> Document<UpdateResult> {
    let document: Document<UpdateResult> = json::document(out);
    assert_eq!(document.command.as_deref(), Some("update"));
    for stream in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(DB_PASSWORD));
    }
    let steps = document.result.iter().flat_map(|result| &result.steps);
    let steps: Vec<&Step> = steps.collect();
    for step in &steps {
        step.assert_valid(&[("failed", "error")]);
        let known = ["changed", "unchanged", "undone", "skipped", "failed"];
        assert!(known.contains(&&*step.status), "{step:?}");
    }
    let names: BTreeSet<&str> = steps.iter().map(|step| &*step.step).collect();
    assert_eq!(names.len(), steps.len(), "a step is named once: {steps:?}");
    if let Some(error) = &document.error {
        assert!(log(out).contains(&error.message), "{out:?}");
        assert_error_follows(error, document.result.is_none(), &steps);
    } else {
        let accomplished = |step: &&Step| !["failed", "undone"].contains(&&*step.status);
        assert!(steps.iter().all(accomplished), "{steps:?}");
    }
    document
}

/// Checks the rules by which the error follows from the steps.
fn assert_error_follows(error: &ErrorObject, refused: bool, steps: &[&Step]) {
    if refused {
        assert_eq!(error.state, "unchanged");
        assert_eq!((error.recovery.len(), &error.rollback), (0, &None));
        return;
    }
    let failed: Vec<_> = steps.iter().filter_map(|step| step.code.as_ref()).collect();
    let code = match failed[..] {
        [only] => only,
        _ => "update_failed",
    };
    assert!(!failed.is_empty());
    assert_eq!(error.code, code);
    if steps.iter().any(|step| step.status == "changed") {
        assert_eq!(error.state, "partial", "{error:?}");
    }
    assert_ne!(error.rollback, Some(vec![]), "nothing is `null`");
    let undone = error.rollback.is_some();
    assert!(error.state != "rolled_back" || undone, "{error:?}");
}

/// The result of an update that must have worked, without a warning.
fn updated(out: &Output) -> UpdateResult {
    let document = document(out);
    assert_eq!((document.error, document.warnings), (None, vec![]));
    document.result.expect("result")
}

/// The error of an update that got past its checks, with `code` and `state`, and
/// its result.
fn failed(out: &Output, code: &str, state: &str) -> (ErrorObject, UpdateResult) {
    let document = document(out);
    let error = document.error.expect("error");
    assert_eq!((&*error.code, &*error.state), (code, state), "{error:?}");
    (error, document.result.expect("result"))
}

/// Asserts a refusal with `code` before the first step.
fn assert_refused(out: &Output, code: &str) {
    let document = document(out);
    assert_eq!(document.error.expect("error").code, code);
    assert_eq!(document.result, None);
}

/// `(step, status)` of each entry.
fn endings(result: &UpdateResult) -> Vec<(&str, &str)> {
    let steps = result.steps.iter();
    steps.map(|step| (&*step.step, &*step.status)).collect()
}

/// `(step, ok)` of each entry of `error.rollback`; a failed one says why.
fn rollback(error: &ErrorObject) -> Vec<(&str, bool)> {
    let steps = error.rollback.iter().flatten();
    steps
        .map(|step| {
            assert_eq!(step.ok, step.message.is_none(), "{step:?}");
            (&*step.step, step.ok)
        })
        .collect()
}

/// Asserts what the document says the site has now.
fn assert_site(result: &UpdateResult, url: &str, php: &str, ssl: bool) {
    let found = (result.url.as_deref(), result.php_version.as_deref());
    assert_eq!((found, result.ssl), ((Some(url), Some(php)), Some(ssl)));
}

/// What stderr got.
fn log(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("UTF-8")
}

/// The arguments of `e2sp update <site> --json <flags>`.
fn update_args<'a>(site: &'a Site, flags: &[&'a str]) -> Vec<&'a str> {
    [&["update", site.0, "--json"], flags].concat()
}

/// Runs `e2sp update <site> --json <flags>`.
fn update(site: &Site, flags: &[&str]) -> Output {
    e2sp(&update_args(site, flags))
}

/// Runs the commands of `error.recovery` as pasted; each must work.
fn recover(error: &ErrorObject) {
    for command in &error.recovery {
        let run = Command::new("sh").args(["-c", command]).output().unwrap();
        assert!(run.status.success(), "{command}: {run:?}");
    }
}

/// [`e2e_image_or_skip`] and [`fake_acme_or_skip`].
fn may_run(test: &str) -> bool {
    e2e_image_or_skip(
        test,
        "it breaks nginx for a moment and needs PHP 8.3 and 8.5",
    ) && fake_acme_or_skip(test)
}

// ===== Without root =====

/// Every golden file belongs to exactly one case of this file.
#[test]
fn golden_directory_matches_the_cases() {
    let problems = directory_problems(&golden_dir(), include_str!("json_update.rs"));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A field that is missing or unknown must fail the strict reader.
#[test]
fn strict_reader_refuses_missing_and_unknown_fields() {
    let valid = serde_json::json!({"site": "a", "url": null, "php_version": null, "ssl": null,
        "steps": [], "wordpress": null});
    let accepted =
        |value: &serde_json::Value| serde_json::from_value::<UpdateResult>(value.clone()).is_ok();
    assert!(accepted(&valid));
    for field in valid.as_object().unwrap().keys() {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(!accepted(&missing), "{field} missing");
    }
    let mut unknown = valid;
    unknown["new"] = true.into();
    assert!(!accepted(&unknown));
}

#[test]
fn not_root_is_a_document() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let args = ["update", "json-up.e2sp.test", "--php", "8.3", "--json"];
    let out = e2sp_coloured(&args);
    let document: Document<UpdateResult> = json::document(&out);
    let error = document.error.expect("error");
    assert_eq!((&*error.code, &*error.state), ("not_root", "unchanged"));
    assert_eq!(document.result, None);
    assert_eq!(into_full_disk(&args).status.code(), Some(3));
}

/// `--setup` has no document yet, so it is refused before anything runs.
#[test]
fn usage_errors_are_documents() {
    for args in [
        &["--json"][..],
        &["a.e2sp.test", "--json=yes"],
        &["a.e2sp.test", "--json", "--no-wp"],
        &["a.e2sp.test", "--json", "--setup"],
        &[
            "a.e2sp.test",
            "--setup",
            "--profile",
            "qa",
            "--wp",
            "--json",
        ],
    ] {
        let out = e2sp(&[&["update"], args].concat());
        let document: Document<UpdateResult> = json::document(&out);
        assert_eq!(document.error.unwrap().code, "usage", "{args:?}");
    }
}

// ===== As root =====

/// Refusals before the first step, and an update without a flag, which looks at
/// nothing.
#[test]
#[ignore]
fn update_refusals_as_root() {
    let _root = root_test_lock();
    if !may_run("update_refusals_as_root") {
        return;
    }
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp(&["update", "not a name", "--json"]);
        golden.check("nothing-requested", 0, &out);
        let result = updated(&out);
        assert_eq!((result.site.as_str(), result.url), ("not a name", None));
        assert_eq!((result.steps, result.ssl), (vec![], None));
        let unknown = e2sp(&["update", "json-none.e2sp.test", "--php", "8.3", "--json"]);
        golden.check("unknown-site", 1, &unknown);
        assert_refused(&unknown, "site_not_found");
    });
    let site = Site::fresh("json-up-no.e2sp.test");
    spawn_static(&site);
    let php = ["--php", "8.3"];
    let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
    assert_refused(&nginx.e2sp(&update_args(&site, &php)), "nginx_invalid");
    assert_refused(&update(&site, &["--php", "7.4"]), "php_unavailable");
    let no_acme = Stubs::new().with("acme.sh", "exit 1");
    let out = no_acme.e2sp(&update_args(&site, &["--ssl"]));
    assert_refused(&out, "acme_unavailable");
    assert!(e2sp(&["deactivate", site.0]).status.success());
    assert_refused(&update(&site, &php), "site_deactivated");
}

/// `--php` alone: done, nothing to do, and each failure from `nginx -t` on.
/// `recovery` is run as given.
#[test]
#[ignore]
fn update_php_as_root() {
    let _root = root_test_lock();
    if !may_run("update_php_as_root") {
        return;
    }
    let site = Site::fresh("json-up-php.e2sp.test");
    spawn_static(&site);
    let url = format!("http://{}", site.0);
    let before = std::fs::read_to_string(config_of(&site)).unwrap();
    let args = update_args(&site, &["--php", "8.3"]);
    let restore = || std::fs::write(config_of(&site), &before).unwrap();
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        golden.check("one-step-fails", 1, &out);
        let (error, result) = failed(&out, "nginx_config_failed", "rolled_back");
        assert_site(&result, &url, "8.5", false);
        assert_eq!(endings(&result), [("php", "failed")]);
        assert_eq!(rollback(&error), [("nginx_config", true)]);
        assert!(error.recovery.is_empty());
        // The same document if the fault stays: it is one failure.
        let stays = Stubs::nginx("-t", 2, NGINX_BREAKS).e2sp(&args);
        assert_eq!((&stays.stdout, &stays.stderr), (&out.stdout, &out.stderr));
        // But if only the reload fails after that, it is another one.
        let stubs = Stubs::new().with("nginx", CHECK_2_AND_RELOADS_FAIL);
        let (error, result) = failed(&stubs.e2sp(&args), "update_failed", "partial");
        let two = [("php", "failed"), ("nginx_reload", "failed")];
        assert_eq!(endings(&result), two);
        assert_eq!(error.recovery, [RELOAD]);
        recover(&error);

        let out = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&args);
        golden.check("undone", 1, &out);
        let (error, result) = failed(&out, "nginx_config_failed", "rolled_back");
        assert_site(&result, &url, "8.5", false);
        let undone = [("php", "undone"), ("nginx_reload", "failed")];
        assert_eq!(endings(&result), undone);
        assert_eq!(rollback(&error), [("nginx_config", true)]);
        assert!(error.recovery.is_empty());

        let out = e2sp_with_modes(&nginx_blocking_restore(3), &args);
        golden.check("restore-fails", 1, &out);
        let (error, result) = failed(&out, "nginx_config_failed", "partial");
        // It is on the disk, whatever the update wanted to do about it.
        assert_site(&result, &url, "8.3", false);
        let changed = [("php", "changed"), ("nginx_reload", "failed")];
        assert_eq!(endings(&result), changed);
        assert_eq!(rollback(&error), [("nginx_config", false)]);
        assert!(error.recovery.is_empty(), "a person must look");
        restore();

        // Neither the step's own restore works nor the one at the end.
        let out = e2sp_with_modes(&nginx_blocking_restore(2), &args);
        let (error, _) = failed(&out, "nginx_config_failed", "partial");
        let twice = [("nginx_config", false), ("nginx_config", false)];
        assert_eq!(rollback(&error), twice);
        assert!(error.recovery.is_empty(), "a person must look");
        restore();

        let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        golden.check("reload-fails", 1, &out);
        let (error, result) = failed(&out, "nginx_reload_failed", "partial");
        assert_site(&result, &url, "8.3", false);
        assert_eq!(endings(&result), changed);
        assert_eq!(
            (&error.recovery[..], &error.rollback),
            (&[RELOAD.to_string()][..], &None)
        );
        recover(&error);
        restore();

        let out = e2sp(&args);
        golden.check("php", 0, &out);
        let result = updated(&out);
        assert_site(&result, &url, "8.3", false);
        assert_eq!(endings(&result), [("php", "changed")]);
        assert_eq!(result.wordpress, None);

        // Nothing to change: `ok` only if nginx has loaded what is there.
        let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        golden.check("unchanged-reload-fails", 1, &out);
        let (error, result) = failed(&out, "nginx_reload_failed", "partial");
        let unchanged = [("php", "unchanged"), ("nginx_reload", "failed")];
        assert_eq!(endings(&result), unchanged);
        assert_eq!(error.recovery, [RELOAD]);
        recover(&error);
        let out = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        let (error, _) = failed(&out, "nginx_config_failed", "partial");
        assert_eq!((error.recovery.len(), error.rollback), (0, None));
        assert_eq!(endings(&updated(&e2sp(&args))), [("php", "unchanged")]);
    });
}

/// `--wp`: done, refused, and each failure; what `wordpress` says for each.
#[test]
#[ignore]
fn update_wordpress_as_root() {
    let _root = root_test_lock();
    if !may_run("update_wordpress_as_root") {
        return;
    }
    let site = Site::fresh("json-up-wp.e2sp.test");
    let _socket = DbSocket;
    let args = update_args(&site, &["--wp"]);
    let with = |files: &[&str], before: &str| Stubs::new().wordpress(files, before).e2sp(&args);
    let installed = |result: &UpdateResult| result.wordpress.as_ref().map(|wp| wp.installed);
    spawn_static(&site);
    {
        let _database = Database::create("wp_json_up_wp_e2sp_test");
        let (_, result) = failed(&update(&site, &["--wp"]), "database_exists", "unchanged");
        assert_eq!(result.wordpress, None);
    }
    let download = Stubs::new().with("curl", "echo 'curl: injected' >&2; exit 7");
    let (error, result) = failed(
        &download.e2sp(&args),
        "wordpress_download_failed",
        "partial",
    );
    assert_eq!((error.rollback, result.wordpress), (None, None));
    let (error, _) = failed(
        &with(&WORDPRESS_FILES, BREAK_DB),
        "database_failed",
        "partial",
    );
    assert_eq!((error.rollback, error.recovery.len()), (None, 0));
    drop(DbSocket);
    respawn_static(&site);
    // No sample to make `wp-config.php` from: the database is dropped again.
    let config = with(&["index.php", "wp-content/"], "");
    let (error, result) = failed(&config, "filesystem_failed", "partial");
    assert_eq!(rollback(&error), [("database", true)]);
    assert_eq!(result.wordpress, None);
    respawn_static(&site);
    let uploads = with(&["index.php", "wp-config-sample.php", "wp-content"], "");
    let (error, result) = failed(&uploads, "filesystem_failed", "partial");
    assert_eq!(
        (error.rollback, installed(&result)),
        (None, Some(Some(false)))
    );
    // Its files are of this run, so nobody is told about their URLs.
    respawn_static(&site);
    let uploads = Stubs::new().wordpress(&["index.php", "wp-config-sample.php", "wp-content"], "");
    let both = uploads.e2sp(&update_args(&site, &["--wp", "--ssl"]));
    let (_, result) = failed(&both, "filesystem_failed", "partial");
    let expected = [("wordpress", "failed"), ("ssl", "changed")];
    assert_eq!(endings(&result), expected);
    assert_eq!(document(&both).warnings, vec![]);
    assert_eq!(installed(&result), Some(Some(false)));

    respawn_static(&site);
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = with(&WORDPRESS_FILES, "");
        golden.check("wordpress", 0, &out);
        let result = updated(&out);
        assert_eq!(endings(&result), [("wordpress", "changed")]);
        assert_eq!(installed(&result), Some(Some(false)));

        // Both flags are refused by their steps, which are independent.
        let ssl_dir = format!("{}/{}", NoSslParent::PATH, site.0);
        std::fs::create_dir(&ssl_dir).unwrap();
        std::fs::write(format!("{ssl_dir}/privkey.pem"), "").unwrap();
        let out = update(&site, &["--wp", "--ssl"]);
        golden.check("two-steps-fail", 1, &out);
        let (error, result) = failed(&out, "update_failed", "unchanged");
        assert_eq!(
            endings(&result),
            [("wordpress", "failed"), ("ssl", "failed")]
        );
        let codes = result
            .steps
            .iter()
            .map(|step| step.code.as_deref().unwrap());
        assert!(codes.eq(["already_enabled", "leftovers_found"]));
        assert_eq!((error.recovery.len(), &error.rollback), (0, &None));
        // It was there before, and nobody asked whether it is installed.
        assert_eq!(installed(&result), Some(None));

        // nginx has to catch up also after a failed step.
        for (nginx, code, recovery) in [
            (
                Stubs::nginx("-s reload", 1, NGINX_FAILS),
                "nginx_reload_failed",
                vec![RELOAD.to_string()],
            ),
            (
                Stubs::nginx("-t", 2, NGINX_FAILS),
                "nginx_config_failed",
                vec![],
            ),
        ] {
            let (error, result) = failed(&nginx.e2sp(&args), "update_failed", "partial");
            let expected = [("wordpress", "failed"), ("nginx_reload", "failed")];
            assert_eq!(endings(&result), expected);
            assert_eq!(result.steps[1].code.as_deref(), Some(code));
            assert_eq!((error.recovery, error.rollback), (recovery, None));
        }
    });
}

/// The config that `--php` could not restore is restored at the end, when that
/// works again: `--wp` runs in between.
#[test]
#[ignore]
fn update_restore_retried_as_root() {
    let _root = root_test_lock();
    if !may_run("update_restore_retried_as_root") {
        return;
    }
    let site = Site::fresh("json-up-retry.e2sp.test");
    spawn_static(&site);
    let before = std::fs::read(config_of(&site)).unwrap();
    let stubs = nginx_blocking_restore(2).wordpress(&WORDPRESS_FILES, &unblock_restore());
    let out = e2sp_with_modes(
        &stubs,
        &update_args(&site, &["--php", "8.3", "--wp", "--ssl"]),
    );
    let (error, result) = failed(&out, "nginx_config_failed", "partial");
    assert_eq!(
        endings(&result),
        [
            ("php", "failed"),
            ("wordpress", "changed"),
            ("ssl", "skipped")
        ]
    );
    assert_eq!(result.steps[2].messages.len(), 1, "it says why");
    assert_eq!(
        rollback(&error),
        [("nginx_config", false), ("nginx_config", true)]
    );
    assert!(error.recovery.is_empty());
    assert_eq!(result.php_version.as_deref(), Some("8.5"));
    assert_eq!(std::fs::read(config_of(&site)).unwrap(), before);
}

/// `--ssl` from a refused certificate to a site that serves HTTPS, also with
/// `--php`: what is taken back, and that `recovery` clears the way.
#[test]
#[ignore]
fn update_ssl_as_root() {
    let _root = root_test_lock();
    if !may_run("update_ssl_as_root") {
        return;
    }
    let site = Site::fresh("json-up-ssl.e2sp.test");
    spawn_static(&site);
    let (http, https) = (format!("http://{}", site.0), format!("https://{}", site.0));
    let ssl_dir = format!("{}/{}", NoSslParent::PATH, site.0);
    let registration = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    let ssl = update_args(&site, &["--ssl"]);
    let both = update_args(&site, &["--php", "8.3", "--ssl"]);
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp_with(&ssl, &[ACME_REFUSES]);
        golden.check("ssl-refused", 1, &out);
        let (error, result) = failed(&out, "ssl_failed", "rolled_back");
        assert_site(&result, &http, "8.5", false);
        let certificate = [("ssl_directory", true), ("acme_registration", true)];
        assert_eq!(rollback(&error), certificate);
        assert!(error.recovery.is_empty() && !Path::new(&ssl_dir).exists());

        respawn_static(&site);
        let out = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&ssl);
        let (error, _) = failed(&out, "nginx_config_failed", "rolled_back");
        let all = [("nginx_config", true), certificate[0], certificate[1]];
        assert_eq!(rollback(&error), all);
        // The same if the fault stays.
        respawn_static(&site);
        let out = Stubs::nginx("-t", 2, NGINX_BREAKS).e2sp(&ssl);
        let (error, result) = failed(&out, "nginx_config_failed", "rolled_back");
        assert_eq!(endings(&result), [("ssl", "failed")]);
        assert_eq!(rollback(&error), all);
        assert!(error.recovery.is_empty() && !Path::new(&ssl_dir).exists());

        let remove = format!("rm -r {ssl_dir}");
        // Neither can be removed by the step itself, until the cause is gone.
        respawn_static(&site);
        let stuck = Stubs::new().with("acme.sh", ACME_STUCK);
        let out = e2sp_with_modes(&stuck, &ssl);
        let (error, _) = failed(&out, "ssl_failed", "partial");
        let undone = [("ssl_directory", false), ("acme_registration", false)];
        assert_eq!(rollback(&error), undone);
        let acme = stuck.0.path().join("acme.sh");
        let unregister = format!("{} --remove -d {}", acme.display(), site.0);
        assert_eq!(error.recovery, [unregister, remove.clone()]);
        std::fs::write(stuck.0.path().join("repaired"), "").unwrap();
        recover(&error);
        assert!(!Path::new(&ssl_dir).exists() && !Path::new(&registration).exists());

        // A registration from before the run is not this run's to remove.
        respawn_static(&site);
        let root = format!("/var/www/html/{}", site.0);
        let issue = ["--issue", "-d", site.0, "--webroot", &root];
        let mut acme = Command::new("acme.sh");
        let issued = acme.args(issue).args(["--server", "letsencrypt"]).output();
        assert!(issued.unwrap().status.success());
        let out = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&ssl);
        let (error, _) = failed(&out, "nginx_config_failed", "partial");
        assert_eq!(error.recovery, [remove.as_str()]);
        recover(&error);
        assert!(Path::new(&registration).exists());

        // nginx rejects both changes together. acme.sh has reloaded it with the
        // new PHP version.
        respawn_static(&site);
        let out = Stubs::nginx("-t", 4, NGINX_FAILS).e2sp(&both);
        golden.check("both-undone", 1, &out);
        let (error, result) = failed(&out, "nginx_config_failed", "partial");
        assert_site(&result, &http, "8.5", false);
        assert_eq!(
            endings(&result),
            [
                ("php", "undone"),
                ("ssl", "undone"),
                ("nginx_reload", "failed")
            ]
        );
        assert_eq!(rollback(&error), [("nginx_config", true)]);
        let unregister = format!("/usr/local/bin/acme.sh --remove -d {}", site.0);
        let certificate = [unregister, remove];
        assert_eq!(error.recovery[..2], certificate);
        assert_eq!(error.recovery[2..], [RELOAD]);
        assert!(Path::new(&registration).exists());
        recover(&error);
        assert!(!Path::new(&ssl_dir).exists() && !Path::new(&registration).exists());

        // `recovery` cleared the way; acme.sh reuses its key.
        let result = updated(&e2sp(&both));
        assert_site(&result, &https, "8.3", true);
        assert_eq!(endings(&result), [("php", "changed"), ("ssl", "changed")]);

        let out = e2sp(&ssl);
        golden.check("ssl-live", 0, &out);
        let result = updated(&out);
        assert_site(&result, &https, "8.3", true);
        assert_eq!(endings(&result), [("ssl", "unchanged")]);

        // Without the reload nobody can tell whether HTTPS works.
        let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&ssl);
        let (error, result) = failed(&out, "nginx_reload_failed", "partial");
        let not_loaded = [("nginx_reload", "failed"), ("ssl", "skipped")];
        assert_eq!(endings(&result), not_loaded);
        assert_eq!(error.recovery, [RELOAD]);

        // HTTPS was live when a step met a fault that stays: also one failure.
        let back = update_args(&site, &["--php", "8.5", "--ssl"]);
        let out = Stubs::nginx("-t", 3, NGINX_BREAKS).e2sp(&back);
        let (error, result) = failed(&out, "nginx_config_failed", "rolled_back");
        assert_eq!(endings(&result), [("ssl", "unchanged"), ("php", "failed")]);
        assert!(error.recovery.is_empty());

        // Only that reload fails: the one after `--php` makes everything live,
        // but HTTPS was never judged.
        let with_php = [not_loaded[0], not_loaded[1], ("php", "changed")];
        let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&back);
        let (error, result) = failed(&out, "nginx_reload_failed", "partial");
        assert_eq!(endings(&result), with_php);
        assert_site(&result, &https, "8.5", true);
        assert_eq!(
            (&error.recovery[..], &error.rollback),
            (&[RELOAD.to_string()][..], &None)
        );
        recover(&error);
        // Both fail: one entry has the lines of both.
        let out = Stubs::new().with("nginx", RELOADS_FAIL).e2sp(&both);
        let (error, result) = failed(&out, "nginx_reload_failed", "partial");
        assert_eq!(endings(&result), with_php);
        let failures = result.steps[0].messages.iter();
        let injected = failures.filter(|line| line.contains("injected"));
        assert_eq!(injected.count(), 2);
        assert_eq!(error.recovery, [RELOAD]);
        recover(&error);

        // The certificates are in use, so `recovery` must not remove them.
        respawn_static(&site);
        let out = e2sp_with_modes(&nginx_blocking_restore(4), &both);
        let (error, result) = failed(&out, "nginx_config_failed", "partial");
        assert_site(&result, &https, "8.3", true);
        assert_eq!(rollback(&error), [("nginx_config", false)]);
        assert!(error.recovery.is_empty() && Path::new(&ssl_dir).exists());
    });
}

/// `recovery` after a certificate that was taken back, with the real acme.sh: the
/// domain is not renewed any more, and a later `--ssl` works.
#[test]
#[ignore]
fn test_pebble_recovery_unregisters_an_undone_certificate_as_root() {
    let _root = root_test_lock();
    let test = "test_pebble_recovery_unregisters_an_undone_certificate_as_root";
    if !pebble_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("json-up-pebble.e2sp.test");
    spawn_static(&site);
    let is_listed = || {
        let list = Command::new(INSTALLED_ACME).arg("--list").output().unwrap();
        assert!(list.status.success(), "{list:?}");
        String::from_utf8_lossy(&list.stdout).contains(site.0)
    };
    let args = update_args(&site, &["--ssl"]);
    let out = Stubs::nginx("-t", 3, NGINX_FAILS).e2sp(&args);
    let (error, result) = failed(&out, "nginx_config_failed", "partial");
    let expected = [("ssl", "undone"), ("nginx_reload", "failed")];
    assert_eq!(endings(&result), expected);
    assert!(is_listed(), "it would be renewed");
    assert_eq!(error.recovery.len(), 2, "{error:?}");
    recover(&error);
    assert!(!is_listed());
    let result = updated(&e2sp(&args));
    assert_site(&result, &format!("https://{}", site.0), "8.5", true);
    assert!(is_listed());
}

/// An HTTPS block that somebody moved to another port still uses the
/// certificates: `--ssl` is refused, and nothing says to remove them, which would
/// break nginx for every site. The same for any other mention of them.
#[test]
#[ignore]
fn update_ssl_never_advises_to_remove_used_certificates_as_root() {
    let _root = root_test_lock();
    if !may_run("update_ssl_never_advises_to_remove_used_certificates_as_root") {
        return;
    }
    let site = Site::fresh("json-up-port.e2sp.test");
    spawn_static(&site);
    let config = || std::fs::read_to_string(config_of(&site)).unwrap();
    let write = |content: &str| std::fs::write(config_of(&site), content).unwrap();
    let ssl_dir = format!("{}/{}", NoSslParent::PATH, site.0);
    let http_only = config();
    updated(&update(&site, &["--ssl"]));
    let moved = config().replace("listen 443 ssl", "listen 8443 ssl");
    let mentioned = format!("{http_only}# old: {ssl_dir}/fullchain.pem\n");
    for (content, ssl) in [(moved, true), (mentioned, false)] {
        write(&content);
        let out = update(&site, &["--ssl"]);
        let (error, result) = failed(&out, "already_enabled", "unchanged");
        assert_site(&result, &format!("http://{}", site.0), "8.5", ssl);
        assert!(error.recovery.is_empty() && !log(&out).contains("rm -r"));
        assert_eq!(config(), content);
        assert!(Path::new(&ssl_dir).join("fullchain.pem").exists());
        let nginx = Command::new("nginx").arg("-t").output().unwrap();
        assert!(nginx.status.success(), "{nginx:?}");
    }
    // Now nothing uses them, and the advice clears the way.
    write(&http_only);
    let out = update(&site, &["--ssl"]);
    failed(&out, "leftovers_found", "unchanged");
    assert!(log(&out).contains(&format!("sudo rm -r {ssl_dir}")));
    std::fs::remove_dir_all(&ssl_dir).unwrap();
    updated(&update(&site, &["--ssl"]));
}

/// `--ssl` on a site with HTTPS and an installed WordPress: a switch of its URLs
/// is resumed, has nothing to do or fails, with the warnings of each.
#[test]
#[ignore]
fn update_resumes_the_url_switch_as_root() {
    let _root = root_test_lock();
    if !may_run("update_resumes_the_url_switch_as_root") {
        return;
    }
    let site = Site::fresh("json-up-urls.e2sp.test");
    spawn_complete(&site);
    let http = format!("http://{}", site.0);
    let https = format!("https://{}", site.0);
    let wp_cli = SimulatedWpCli::install();
    let ssl = || update(&site, &["--ssl"]);
    let entries = |status| [("ssl", "unchanged"), ("wordpress_urls", status)];
    let warned = |out: &Output| -> Vec<String> {
        let warnings = document(out).warnings.into_iter();
        warnings
            .map(|warning| {
                assert_eq!(warning.path, None);
                warning.code
            })
            .collect()
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        wp_cli.installed(&http, "http://elsewhere.test");
        let out = ssl();
        golden.check("urls-resumed", 0, &out);
        let result = document(&out).result.unwrap();
        assert_site(&result, &https, "8.5", true);
        assert_eq!(endings(&result), entries("changed"));
        assert_eq!(warned(&out), ["wordpress_url_kept"]);
        let stored = Path::new(SimulatedWpCli::STATE).join("siteurl");
        assert_eq!(std::fs::read_to_string(stored).unwrap(), https);
        // Nobody asked for WordPress.
        assert_eq!(result.wordpress, None);

        wp_cli.installed(&https, &https);
        assert_eq!(endings(&updated(&ssl())), entries("unchanged"));
        wp_cli.set("multisite", "");
        let out = ssl();
        assert_eq!(warned(&out), ["wordpress_multisite"]);
        assert_eq!(
            endings(&document(&out).result.unwrap()),
            entries("unchanged")
        );

        // The refusal says why; the warning says it for the URLs.
        wp_cli.set("fails", "eval");
        let out = ssl();
        golden.check("urls-unknown", 1, &out);
        let (error, result) = failed(&out, "already_enabled", "unchanged");
        assert_eq!(
            endings(&result),
            [("ssl", "failed"), ("wordpress_urls", "skipped")]
        );
        assert_eq!(warned(&out), ["wordpress_urls_unknown"]);
        assert_eq!(log(&out).matches(&error.message).count(), 1);

        // One of the two is switched.
        wp_cli.installed(&http, &http);
        wp_cli.set("fails", "option update home");
        let (error, result) = failed(&ssl(), "wordpress_urls_failed", "partial");
        assert_eq!(endings(&result), entries("failed"));
        assert_eq!((error.recovery.len(), error.rollback), (0, None));
        wp_cli.installed(&http, &http);
        wp_cli.set("fails", "option update");
        failed(&ssl(), "wordpress_urls_failed", "unchanged");

        // The reload before the switch fails: it is left for later.
        wp_cli.installed(&http, &http);
        let args = update_args(&site, &["--ssl"]);
        let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
        let (error, result) = failed(&out, "nginx_reload_failed", "partial");
        let postponed = [
            ("ssl", "unchanged"),
            ("nginx_reload", "failed"),
            ("wordpress_urls", "skipped"),
        ];
        assert_eq!(endings(&result), postponed);
        recover(&error);
        // The same with `nginx -t`: there was no change to take back.
        let out = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&args);
        let (error, result) = failed(&out, "nginx_config_failed", "partial");
        assert_eq!(endings(&result), postponed);
        assert_eq!((error.recovery.len(), error.rollback), (0, None));
        assert_eq!(endings(&updated(&ssl())), entries("changed"));

        // Nothing to switch, but nginx did not load the HTTPS block: what was
        // found out about WordPress is told all the same.
        let not_loaded = |status| {
            let args = update_args(&site, &["--ssl"]);
            let out = Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args);
            let (_, result) = failed(&out, "nginx_reload_failed", "partial");
            let expected = [
                ("nginx_reload", "failed"),
                ("ssl", "skipped"),
                ("wordpress_urls", status),
            ];
            assert_eq!(endings(&result), expected);
            warned(&out)
        };
        assert_eq!(not_loaded("unchanged"), [""; 0]);
        wp_cli.set("fails", "eval");
        assert_eq!(not_loaded("skipped"), ["wordpress_urls_unknown"]);
        wp_cli.not_installed();
        assert_eq!(not_loaded("unchanged"), [""; 0]);
        wp_cli.installed(&https, &https);

        // The site changes its PHP version, for which there is no CLI then.
        let result = updated(&update(&site, &["--php", "8.3", "--ssl"]));
        let with_php = [entries("")[0], ("php", "changed"), entries("unchanged")[1]];
        assert_eq!(endings(&result), with_php);
        let _no_php = MovedAway::hide("/usr/bin/php8.3");
        assert_eq!(warned(&ssl()), ["php_cli_fallback"]);
    });
}

/// A new certificate for a WordPress that cannot be asked: `ok`, exit 0, and
/// only the `skipped` entry and a warning tell that something is left to do.
#[test]
#[ignore]
fn new_ssl_with_unknown_urls_is_ok_but_skipped_as_root() {
    let _root = root_test_lock();
    let test = "new_ssl_with_unknown_urls_is_ok_but_skipped_as_root";
    if !may_run(test) {
        return;
    }
    let site = Site::fresh("json-up-new.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    wp_cli.set("fails", "core is-installed");
    let document = document(&update(&site, &["--ssl"]));
    assert!(document.ok);
    let codes: Vec<&str> = document.warnings.iter().map(|w| &*w.code).collect();
    assert_eq!(codes, ["wordpress_urls_unknown"]);
    assert_eq!(
        endings(&document.result.unwrap()),
        [("ssl", "changed"), ("wordpress_urls", "skipped")]
    );
}

/// The PHP version that nginx runs `site` with.
fn served_php(site: &Site) -> String {
    let host = format!("Host: {}", site.0);
    let page = "http://127.0.0.1/version.php";
    let curl = Command::new("curl")
        .args(["-s", "-H", &host, page])
        .output();
    String::from_utf8_lossy(&curl.unwrap().stdout).into_owned()
}

/// Waits until nginx runs `site` with PHP `version`: a reload takes effect a
/// moment after the command.
fn assert_served_by(site: &Site, version: &str) {
    let started = Instant::now();
    while served_php(site) != version {
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(10), "{}", served_php(site));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Killed between its change and nginx's reload: no document. The repeat finds
/// the config changed and makes nginx follow.
#[test]
#[ignore]
fn repeat_of_a_killed_update_reaches_nginx_as_root() {
    let _root = root_test_lock();
    if !may_run("repeat_of_a_killed_update_reaches_nginx_as_root") {
        return;
    }
    let site = Site::fresh("json-up-killed.e2sp.test");
    spawn_static(&site);
    let version = "<?php echo PHP_MAJOR_VERSION, '.', PHP_MINOR_VERSION;";
    std::fs::write(format!("/var/www/html/{}/version.php", site.0), version).unwrap();
    assert_served_by(&site, "8.5");
    let args = update_args(&site, &["--php", "8.3"]);
    let stubs = Stubs::hanging_reload();
    let mut killed = Command::new(E2SP);
    killed.args(&args).env("PATH", stubs.path());
    let (status, stdout) = interrupt_when(killed, &stubs.0.path().join("hangs"));
    assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
    assert!(stdout.is_empty(), "{stdout:?}");
    assert_eq!(served_php(&site), "8.5");

    let result = updated(&e2sp(&args));
    assert_eq!(endings(&result), [("php", "unchanged")]);
    assert_eq!(result.php_version.as_deref(), Some("8.3"));
    assert_served_by(&site, "8.3");
}

/// Exit 3 whatever happened, and the log ends with what only the document knew.
#[test]
#[ignore]
fn a_lost_document_leaves_what_to_do_as_root() {
    let _root = root_test_lock();
    if !may_run("a_lost_document_leaves_what_to_do_as_root") {
        return;
    }
    let site = Site::fresh("json-up-lost.e2sp.test");
    spawn_static(&site);
    let args = update_args(&site, &["--php", "8.3"]);
    let lost = |env: &[(&str, &str)], args: &[&str]| {
        let out = run_into(args, env, full_disk());
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        log(&out)
    };
    let stubs = Stubs::nginx("-s reload", 1, NGINX_FAILS);
    let log = lost(&[("PATH", &stubs.path())], &args);
    let end = format!("as root, in this order:\n    {RELOAD}\n");
    assert!(log.ends_with(&end), "{log}");
    let log = lost(&[], &args);
    let end = format!(
        "  The update of site '{}' is done; nothing is undone.\n",
        site.0
    );
    assert!(log.ends_with(&end), "{log}");
    let log = lost(&[], &["update", site.0, "--json"]);
    let end = "  No update was requested; nothing was changed.\n";
    assert!(log.ends_with(end), "{log}");
}

/// nginx prints colours, control characters, broken UTF-8, something that looks
/// like the document, and more than e2sp keeps: the document stays valid, clean
/// and small.
#[test]
#[ignore]
fn hostile_nginx_output_cannot_break_the_document_as_root() {
    let _root = root_test_lock();
    let test = "hostile_nginx_output_cannot_break_the_document_as_root";
    if !may_run(test) {
        return;
    }
    let site = Site::fresh("json-up-hostile.e2sp.test");
    spawn_static(&site);
    let print = r#"{ printf '\033[31mred\033[0m \000\377\376 \033]0;title\007 \302\233 \342\200\256 \342\200\250 "\\\n'
printf '{"schema_version":1,"ok":true,"result":{"site":"evil"},"error":null}\n'
head -c 3000000 /dev/zero | tr '\000' A; }"#;
    let nginx = Stubs::nginx("-t", 2, &format!("{{ {print}; {print} >&2; false; }}"));
    let out = nginx.e2sp(&update_args(&site, &["--php", "8.3"]));
    let (error, result) = failed(&out, "nginx_config_failed", "rolled_back");
    assert!(error.details.iter().any(|line| line.contains("evil")));
    assert_eq!(endings(&result), [("php", "failed")]);
    assert!(out.stdout.len() < 200_000, "{} bytes", out.stdout.len());
}
