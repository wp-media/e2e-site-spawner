//! `update --json` (`docs/plans/json-output.md`, J5.2 and J5.3): what a program gets on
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
use json::{Document, ErrorObject, PasswordSource, Step, UpdateResult, User, Wordpress};
use spawn_env::*;
use support::{
    CHALLENGE_PARENT, CHALLENGE_ROOT, INSTALLED_ACME, WithoutChallengeDir, e2e_image_or_skip,
    fake_acme_or_skip, pebble_acme_or_skip, root_test_lock,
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

/// acme.sh that cannot install the certificate nor, before the file
/// `$dir/repaired` exists, remove the registration.
const ACME_KEEPS_REGISTRATION: &str = "case \"$1\" in\n\
     --install-cert) echo 'acme.sh: injected' >&2; exit 1 ;;\n\
     --remove) [ -e \"$dir/repaired\" ] || { echo 'acme.sh: injected' >&2; exit 1; } ;;\n\
     esac\n\
     exec /usr/local/bin/acme.sh \"$@\"";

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
    assert_passwords_are_nowhere_else(out, &document);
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

/// Asserts that no password of `document` is in the log or in another field.
fn assert_passwords_are_nowhere_else(out: &Output, document: &Document<UpdateResult>) {
    let mut rest: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let wordpress = document.result.iter().flat_map(|result| &result.wordpress);
    let users: Vec<&User> = wordpress.flat_map(|wordpress| &wordpress.users).collect();
    for index in 0..users.len() {
        rest["result"]["wordpress"]["users"][index]["password"] = "".into();
    }
    for user in users {
        assert!(!has_text(&rest, &user.password), "in another field: {rest}");
        assert!(!log(out).contains(&user.password), "in the log");
    }
}

/// Whether any string in `value` contains `text`.
fn has_text(value: &serde_json::Value, text: &str) -> bool {
    use serde_json::Value;
    match value {
        Value::String(string) => string.contains(text),
        Value::Array(items) => items.iter().any(|item| has_text(item, text)),
        Value::Object(fields) => fields.values().any(|field| has_text(field, text)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Checks the rules by which the error follows from the steps.
fn assert_error_follows(error: &ErrorObject, refused: bool, steps: &[&Step]) {
    if refused {
        assert_eq!((&*error.state, &error.rollback), ("unchanged", &None));
        // The one refusal whose cause a command can take away.
        assert!(error.recovery.is_empty() || error.code == "wordpress_incomplete");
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

/// Whatever does not parse, a profile without `--setup` included.
#[test]
fn usage_errors_are_documents() {
    for args in [
        &["--json"][..],
        &["a.e2sp.test", "--json=yes"],
        &["a.e2sp.test", "--json", "--no-wp"],
        &["a.e2sp.test", "--json", "--profile", "qa"],
        &["a.e2sp.test", "--setup", "--profile", "a b", "--json"],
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
    let site = Site::fresh("json-up-no.e2sp.test");
    spawn_static(&site);
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = update(&site, &[]);
        golden.check("nothing-requested", 0, &out);
        let result = updated(&out);
        assert_eq!((result.site.as_str(), result.url), (site.0, None));
        assert_eq!((result.steps, result.ssl), (vec![], None));
        let unknown = e2sp(&["update", "json-none.e2sp.test", "--php", "8.3", "--json"]);
        golden.check("unknown-site", 1, &unknown);
        assert_refused(&unknown, "site_not_found");
    });
    let php = ["--php", "8.3"];
    // A list of flags that happens to be empty changes no refusal.
    for flags in [&php[..], &[]] {
        let refused = |name: &str, code| {
            let out = e2sp(&[&["update", name, "--json"], flags].concat());
            assert_refused(&out, code);
        };
        refused("not a name", "invalid_site_name");
        refused("json-none.e2sp.test", "site_not_found");
        {
            let hand_written = format!("{CONF_D}/json-none.e2sp.test.conf");
            let _config = TestFile::create(hand_written, "server {}\n");
            refused("json-none.e2sp.test", "site_not_managed");
        }
        let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
        assert_refused(&nginx.e2sp(&update_args(&site, flags)), "nginx_invalid");
    }
    assert_refused(&update(&site, &["--php", "7.4"]), "php_unavailable");
    let no_acme = Stubs::new().with("acme.sh", "exit 1");
    let out = no_acme.e2sp(&update_args(&site, &["--ssl"]));
    assert_refused(&out, "acme_unavailable");
    assert!(e2sp(&["deactivate", site.0]).status.success());
    assert_refused(&update(&site, &php), "site_deactivated");
    assert_refused(&update(&site, &[]), "site_deactivated");
}

/// A site directory without any config is no site for any command: `spawn` and
/// `delete` call it a leftover, `update` and `activate` find no site, and for
/// `deactivate` there is nothing to do.
#[test]
#[ignore]
fn a_directory_without_config_is_no_site_as_root() {
    let _root = root_test_lock();
    if !may_run("a_directory_without_config_is_no_site_as_root") {
        return;
    }
    let site = Site::fresh("json-up-bare.e2sp.test");
    std::fs::create_dir(format!("/var/www/html/{}", site.0)).unwrap();
    let ended = |args: &[&str]| -> (Option<i32>, serde_json::Value) {
        let out = e2sp(&[&[args[0], site.0, "--json"], &args[1..]].concat());
        (
            out.status.code(),
            serde_json::from_slice(&out.stdout).unwrap(),
        )
    };
    for (args, code) in [
        (&["spawn"][..], "leftovers_found"),
        (&["spawn", "--no-wp", "--ssl"], "leftovers_found"),
        (&["delete"], "leftovers_found"),
        (&["activate"], "site_not_found"),
        (&["update"], "site_not_found"),
        (&["update", "--wp"], "site_not_found"),
        (&["update", "--ssl"], "site_not_found"),
    ] {
        let (status, document) = ended(args);
        assert_eq!(
            (status, &document["error"]["code"]),
            (Some(1), &code.into())
        );
        assert_eq!(document["error"]["state"], "unchanged", "{args:?}");
    }
    let (status, document) = ended(&["deactivate"]);
    assert_eq!(
        (status, &document["result"]["exists"]),
        (Some(0), &false.into())
    );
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
    let damaged = Stubs::new().damaged_wordpress().e2sp(&args);
    failed(&damaged, "wordpress_download_failed", "partial");
    let full = Stubs::new().full_download_disk().e2sp(&args);
    let (error, result) = failed(&full, "filesystem_failed", "partial");
    assert!(log(&full).contains("exit status: 23:"));
    assert_eq!((error.rollback, result.wordpress), (None, None));
    // The archive is fine, but the web server user cannot write to the site.
    let root = format!("/var/www/html/{}", site.0);
    let locked = with(
        &WORDPRESS_FILES,
        &format!("chown root {root}; chmod 755 {root}"),
    );
    let (error, result) = failed(&locked, "filesystem_failed", "partial");
    assert_eq!((error.rollback, result.wordpress), (None, None));
    respawn_static(&site);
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
    let expected = [("ssl", "changed"), ("wordpress", "failed")];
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
            [("ssl", "failed"), ("wordpress", "failed")]
        );
        let codes = result
            .steps
            .iter()
            .map(|step| step.code.as_deref().unwrap());
        assert!(codes.eq(["leftovers_found", "already_enabled"]));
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
            let expected = [("nginx_reload", "failed"), ("wordpress", "failed")];
            assert_eq!(endings(&result), expected);
            assert_eq!(result.steps[0].code.as_deref(), Some(code));
            assert_eq!((error.recovery, error.rollback), (recovery, None));
        }
    });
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
        let unregister = format!("{} --remove -d {} --ecc", acme.display(), site.0);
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
        let unregister = format!("/usr/local/bin/acme.sh --remove -d {} --ecc", site.0);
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

// ===== --ssl on a site of e2sp 0.1.x (docs/plans/acme-challenge-dir.md, P4) =====

/// What e2sp writes for the port 80 block of `site` today, with PHP 8.5.
fn current_config_of(site: &Site) -> String {
    respawn_static(site);
    std::fs::read_to_string(config_of(site)).unwrap()
}

/// Asserts that nothing for challenges was left anywhere.
fn assert_no_challenge_files(site: &Site) {
    let in_site = format!("/var/www/html/{}/.well-known", site.0);
    assert!(!Path::new(&in_site).exists(), "{in_site}");
    let tokens = support::challenge_tokens(CHALLENGE_ROOT);
    assert_eq!(tokens, Vec::<String>::new());
}

/// The config serves the directory outside the site before acme.sh uses it. A
/// registration from before keeps the site directory until the end, then moves.
#[test]
#[ignore]
fn update_ssl_moves_challenges_of_an_old_site_as_root() {
    let _root = root_test_lock();
    if !may_run("update_ssl_moves_challenges_of_an_old_site_as_root") {
        return;
    }
    let site = Site::fresh("json-up-old.e2sp.test");
    let new = current_config_of(&site);
    let https = format!("https://{}", site.0);
    // Notes where nginx looks for challenges when acme.sh begins.
    let noting = || {
        let config = config_of(&site);
        let script = format!(
            "[ \"$1\" != --issue ] || cp '{config}' \"$dir/config\"\n\
             exec /usr/local/bin/acme.sh \"$@\""
        );
        Stubs::new().with("acme.sh", &script)
    };
    for (flags, php, steps) in [
        (&["--ssl"][..], "8.5", vec![("ssl", "changed")]),
        (
            &["--ssl", "--php", "8.3"],
            "8.3",
            vec![("php", "changed"), ("ssl", "changed")],
        ),
    ] {
        respawn_legacy(&site);
        let stubs = noting();
        let out = stubs.e2sp(&update_args(&site, flags));
        let result = updated(&out);
        assert_site(&result, &https, php, true);
        assert_eq!(endings(&result), steps);
        assert_eq!(document(&out).warnings, []);
        let new = new.replace("php8.5", &format!("php{php}"));
        let at_issue = std::fs::read_to_string(stubs.0.path().join("config")).unwrap();
        assert_eq!(at_issue, new);
        let now = std::fs::read_to_string(config_of(&site)).unwrap();
        assert!(now.starts_with(&new) && now.len() > new.len(), "{now}");
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
        assert_no_challenge_files(&site);
    }

    respawn_legacy(&site);
    register_with_site_directory(&site, &[]);
    let stubs = noting();
    let out = stubs.e2sp(&update_args(&site, &["--ssl"]));
    assert_site(&updated(&out), &https, "8.5", true);
    assert!(
        !stubs.0.path().join("config").exists(),
        "asked the CA again"
    );
    assert!(log(&out).contains("not through the site directory"));
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// How an `--ssl` that failed on an old site ends.
struct Undone {
    /// `error.code` and `error.state`.
    error: (&'static str, &'static str),
    /// `error.rollback`.
    rollback: Vec<(&'static str, bool)>,
    /// Whether the port 80 block keeps the new locations.
    keeps_locations: bool,
    /// Whether acme.sh tracks the site.
    registered: bool,
}

/// Every end of a failed `--ssl` on an old site: never the old config together
/// with a registration that needs the new one, and `recovery` leaves nothing
/// broken: a repeat works.
#[test]
#[ignore]
fn a_failed_ssl_never_leaves_an_old_config_with_a_registration_as_root() {
    let _root = root_test_lock();
    if !may_run("a_failed_ssl_never_leaves_an_old_config_with_a_registration_as_root") {
        return;
    }
    let site = Site::fresh("json-up-undo.e2sp.test");
    let new = current_config_of(&site);
    let certificate = [("ssl_directory", true), ("acme_registration", true)];
    let locations = [("nginx_config", true), ("nginx_reload", true)];
    let stuck = || Stubs::new().with("acme.sh", ACME_KEEPS_REGISTRATION);
    let (nothing, refuses) = ([].as_slice(), [ACME_REFUSES].as_slice());

    // Before the run: `earlier` registers the site. Then `stubs` or `env` make it
    // fail.
    for (case, earlier, stubs, env, end) in [
        (
            "refused",
            None,
            Stubs::new(),
            refuses,
            Undone {
                error: ("ssl_failed", "rolled_back"),
                rollback: [certificate, locations].concat(),
                keeps_locations: false,
                registered: false,
            },
        ),
        (
            "refused, but registered before",
            Some(refuses),
            Stubs::new(),
            refuses,
            Undone {
                error: ("ssl_failed", "rolled_back"),
                rollback: vec![("ssl_directory", true)],
                keeps_locations: true,
                registered: true,
            },
        ),
        (
            "the registration cannot be removed",
            None,
            stuck(),
            nothing,
            Undone {
                error: ("ssl_failed", "partial"),
                rollback: vec![("ssl_directory", true), ("acme_registration", false)],
                keeps_locations: true,
                registered: true,
            },
        ),
        (
            "nginx rejects the HTTPS block",
            None,
            Stubs::nginx("-t", 3, NGINX_FAILS),
            nothing,
            Undone {
                error: ("nginx_config_failed", "rolled_back"),
                rollback: [&locations[..1], &certificate, &locations].concat(),
                keeps_locations: false,
                registered: false,
            },
        ),
        (
            "nginx rejects the locations",
            None,
            Stubs::nginx("-t", 2, NGINX_FAILS),
            nothing,
            Undone {
                error: ("nginx_config_failed", "rolled_back"),
                rollback: locations[..1].to_vec(),
                keeps_locations: false,
                registered: false,
            },
        ),
        (
            "nginx cannot be reloaded for the locations",
            None,
            Stubs::nginx("-s reload", 1, NGINX_FAILS),
            nothing,
            Undone {
                error: ("nginx_reload_failed", "rolled_back"),
                rollback: locations.to_vec(),
                keeps_locations: false,
                registered: false,
            },
        ),
        (
            "nginx may go on with the locations",
            None,
            Stubs::nginx("-s reload", 2, NGINX_FAILS),
            refuses,
            Undone {
                error: ("ssl_failed", "partial"),
                rollback: [&certificate, &locations[..1], &[("nginx_reload", false)]].concat(),
                keeps_locations: false,
                registered: false,
            },
        ),
        (
            "the last check fails",
            None,
            Stubs::nginx("-t", 4, NGINX_FAILS),
            nothing,
            Undone {
                error: ("nginx_config_failed", "partial"),
                rollback: locations[..1].to_vec(),
                keeps_locations: true,
                registered: true,
            },
        ),
    ] {
        let old = respawn_legacy(&site);
        if let Some(env) = earlier {
            register_with_site_directory(&site, env);
        }
        let path = stubs.path();
        let env = [env, &[("PATH", &*path)]].concat();
        let out = e2sp_with(&update_args(&site, &["--ssl"]), &env);
        let (error, result) = failed(&out, end.error.0, end.error.1);
        assert_eq!(rollback(&error), end.rollback, "{case}");
        let config = std::fs::read_to_string(config_of(&site)).unwrap();
        let expected = if end.keeps_locations { &new } else { &old };
        assert_eq!(config, *expected, "{case}");
        let webroot = end.registered.then_some(CHALLENGE_ROOT);
        assert_eq!(webroot_of(&site).as_deref(), webroot, "{case}");
        assert_site(&result, &format!("http://{}", site.0), "8.5", false);
        assert_no_challenge_files(&site);

        std::fs::write(stubs.0.path().join("repaired"), "").unwrap();
        recover(&error);
        if earlier.is_none() {
            assert_eq!(webroot_of(&site), None, "{case}");
        }
        assert_eq!(std::fs::read_to_string(config_of(&site)).unwrap(), config);
        let result = updated(&update(&site, &["--ssl"]));
        assert_site(&result, &format!("https://{}", site.0), "8.5", true);
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT), "{case}");
    }
}

/// The same together with `--php`, which keeps or loses its change on its own.
#[test]
#[ignore]
fn a_failed_ssl_of_an_old_site_with_php_as_root() {
    let _root = root_test_lock();
    if !may_run("a_failed_ssl_of_an_old_site_with_php_as_root") {
        return;
    }
    let site = Site::fresh("json-up-undo-php.e2sp.test");
    let new = current_config_of(&site);
    let both = update_args(&site, &["--php", "8.3", "--ssl"]);
    let config = || std::fs::read_to_string(config_of(&site)).unwrap();

    // Undone, but for the switch.
    respawn_legacy(&site);
    let out = e2sp_with(&both, &[ACME_REFUSES]);
    let (error, result) = failed(&out, "ssl_failed", "partial");
    assert_eq!(endings(&result), [("php", "changed"), ("ssl", "failed")]);
    assert_eq!(config(), legacy_config_of(&site, "8.3"));
    assert_eq!((webroot_of(&site), error.recovery), (None, vec![]));

    // The last check fails: the switch is taken back, too, but nginx runs it.
    respawn_legacy(&site);
    let out = Stubs::nginx("-t", 5, NGINX_FAILS).e2sp(&both);
    let (error, result) = failed(&out, "nginx_config_failed", "partial");
    let ends = [
        ("php", "undone"),
        ("ssl", "undone"),
        ("nginx_reload", "failed"),
    ];
    assert_eq!(endings(&result), ends);
    assert_eq!(config(), new);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    assert_eq!(error.recovery.len(), 3, "{error:?}");
    recover(&error);
    assert_eq!((config(), webroot_of(&site)), (new.clone(), None));

    // `--ssl` has failed and its registration is older; then the last check fails.
    respawn_legacy(&site);
    register_with_site_directory(&site, &[ACME_REFUSES]);
    let stubs = Stubs::nginx("-t", 4, NGINX_FAILS);
    let env = [ACME_REFUSES, ("PATH", &stubs.path())];
    let (_, result) = failed(&e2sp_with(&both, &env), "update_failed", "partial");
    let ends = [
        ("php", "undone"),
        ("ssl", "failed"),
        ("nginx_reload", "failed"),
    ];
    assert_eq!(endings(&result), ends);
    assert_eq!(config(), new);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));

    // Nothing can be written back: the config with everything stays.
    respawn_legacy(&site);
    let out = e2sp_with_modes(&nginx_blocking_restore(5), &both);
    let (error, result) = failed(&out, "nginx_config_failed", "partial");
    assert_site(&result, &format!("https://{}", site.0), "8.3", true);
    assert_eq!(error.recovery, [""; 0]);
    assert!(config().starts_with(&new.replace("php8.5", "php8.3")));
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// What stops `--ssl` on an old site before the certificate.
#[test]
#[ignore]
fn an_old_site_without_certificate_is_as_before_as_root() {
    let _root = root_test_lock();
    if !may_run("an_old_site_without_certificate_is_as_before_as_root") {
        return;
    }
    let _dir = WithoutChallengeDir::new();
    let site = Site::fresh("json-up-early.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let old = respawn_legacy(&site);
    let config = || std::fs::read_to_string(config_of(&site)).unwrap();

    std::fs::create_dir(CHALLENGE_PARENT).unwrap();
    let open = std::os::unix::fs::PermissionsExt::from_mode(0o777);
    std::fs::set_permissions(CHALLENGE_PARENT, open).unwrap();
    let (error, _) = failed(&e2sp(&ssl), "filesystem_failed", "unchanged");
    assert!(error.message.contains(CHALLENGE_PARENT), "{error:?}");
    std::fs::remove_dir(CHALLENGE_PARENT).unwrap();
    assert_eq!((config(), webroot_of(&site)), (old.clone(), None));

    // Rejected by nginx, and it cannot be taken back, nor at the end.
    let out = e2sp_with_modes(&nginx_blocking_restore(2), &ssl);
    let (error, _) = failed(&out, "nginx_config_failed", "partial");
    let twice = [("nginx_config", false), ("nginx_config", false)];
    assert_eq!(rollback(&error), twice);
    assert_eq!((error.recovery, webroot_of(&site)), (vec![], None));

    // Somebody else creates the SSL directory meanwhile.
    let old = respawn_legacy(&site);
    let ssl_dir = format!("{}/{}", NoSslParent::PATH, site.0);
    let stubs = Stubs::nginx("-s reload", 1, &format!("mkdir {ssl_dir}"));
    let (error, _) = failed(&stubs.e2sp(&ssl), "filesystem_failed", "rolled_back");
    let locations = [("nginx_config", true), ("nginx_reload", true)];
    assert_eq!(rollback(&error), locations);
    assert_eq!((config(), webroot_of(&site)), (old, None));
    assert!(error.recovery.is_empty() && Path::new(&ssl_dir).exists());
}

/// Every address on which nginx serves the site must serve the challenges; what
/// answers elsewhere does not matter.
#[test]
#[ignore]
fn every_address_of_an_old_site_must_serve_challenges_as_root() {
    let _root = root_test_lock();
    if !may_run("every_address_of_an_old_site_must_serve_challenges_as_root") {
        return;
    }
    let site = Site::fresh("json-up-where.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let config = || std::fs::read_to_string(config_of(&site)).unwrap();
    let old = respawn_legacy(&site);
    let block = |listen: &str| {
        let root = format!("/var/www/html/{}", site.0);
        format!(
            "server {{ listen {listen}; server_name {}; root {root}; }}\n",
            site.0
        )
    };
    let refused = |address: &str| {
        let out = e2sp(&ssl);
        let (error, _) = failed(&out, "challenge_not_served", "rolled_back");
        let locations = [("nginx_config", true), ("nginx_reload", true)];
        assert_eq!(rollback(&error), locations);
        assert!(error.message.contains(address), "{error:?}");
        let details = error.details.join("\n");
        assert!(
            details.contains(&format!("root {CHALLENGE_ROOT};")),
            "{details}"
        );
        assert_eq!((config(), registration_of(&site)), (old.clone(), None));
        assert_no_challenge_files(&site);
    };
    {
        // The same site once more, on an address of its own.
        let _other = OtherConfig::load(&block("127.0.0.7:80"));
        refused("on 127.0.0.7, where files in the site directory are served");
    }
    {
        // nginx cannot open the port, says so only in its log, and goes on with the
        // old configuration.
        support::wait_for_pending_reloads();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let path = format!("{CONF_D}/e2sp-test-other.conf");
        let text = format!("server {{ listen 127.0.0.1:{port}; return 404; }}\n");
        let _other = TestFile::create(path, &text);
        refused("on 127.0.0.1, where files in the site directory are served");
    }
    reload_nginx();
    // Something else on addresses of its own, also on the first one of the host. The
    // fake CA would ask there, so there is a certificate already.
    register_with_site_directory(&site, &[]);
    let status = "server { listen 127.0.0.1:80; listen localhost:8088; return 404; }\n\
                  server { listen 127.0.0.3; server_name status.e2sp.test; return 410; }\n";
    let _other = OtherConfig::load(status);
    let out = e2sp(&ssl);
    assert_eq!(updated(&out).ssl, Some(true));
    assert_eq!(document(&out).warnings, []);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// As for `spawn`: nothing that takes time comes between WordPress and its setup.
#[test]
#[ignore]
fn update_runs_nothing_slow_before_setup_as_root() {
    let _root = root_test_lock();
    if !may_run("update_runs_nothing_slow_before_setup_as_root") {
        return;
    }
    let _wp_cli = SimulatedWpCli::install();
    let site = Site::fresh("json-up-open.e2sp.test");
    respawn_legacy(&site);
    let args = ["update", site.0, "--php", "8.3", "--wp", "--ssl", "--setup"];
    Stubs::new()
        .wordpress(&WORDPRESS_FILES, "")
        .e2sp_with_nothing_slow_before_setup(&site, &args);
}

/// Neither a symlink that the site can make nor another `server` block prevents a
/// certificate. A block that names the site, but answers too rarely to be judged,
/// does.
#[test]
#[ignore]
fn only_an_address_of_the_site_can_refuse_it_as_root() {
    let _root = root_test_lock();
    if !may_run("only_an_address_of_the_site_can_refuse_it_as_root") {
        return;
    }
    let site = Site::fresh("json-up-others.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let root = format!("/var/www/html/{}", site.0);
    respawn_legacy(&site);
    {
        let limited = format!(
            "limit_req_zone $binary_remote_addr zone=e2sp_test:1m rate=1r/m;\n\
             server {{ listen 127.0.0.9:80; server_name {}; root {root}; limit_req zone=e2sp_test; }}\n",
            site.0
        );
        let _other = OtherConfig::load(&limited);
        let out = e2sp(&ssl);
        let (error, _) = failed(&out, "challenge_not_served", "rolled_back");
        assert!(error.message.contains("could not check"), "{error:?}");
        assert!(error.message.contains("HTTP status 503"), "{error:?}");
    }
    // The fake CA would ask the other block, so there is a certificate already.
    register_with_site_directory(&site, &[]);
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), format!("{root}/.well-known")).unwrap();
    let _other = OtherConfig::load("server { listen localhost:80; return 404; }\n");
    let out = e2sp(&ssl);
    let document = document(&out);
    assert_eq!(document.error, None);
    assert_eq!(document.result.expect("result").ssl, Some(true));
    let warnings = document.warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].code, "challenge_not_served");
    let text = &warnings[0].message;
    assert!(
        text.contains("on 127.0.0.1") && text.contains("nobody can tell"),
        "{text}"
    );
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
}

/// A directory in which anybody could write, with a symlink that makes it serve the
/// challenges of `site`.
fn open_directory_linked_to(site: &Site) -> tempfile::TempDir {
    let open = tempfile::tempdir().unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o777);
    std::fs::set_permissions(open.path(), mode).unwrap();
    std::fs::create_dir(open.path().join(".well-known")).unwrap();
    let in_site = format!("/var/www/html/{}/.well-known/acme-challenge", site.0);
    let link = open.path().join(".well-known/acme-challenge");
    std::os::unix::fs::symlink(in_site, link).unwrap();
    open
}

/// A default block whose directory is open to everybody, as Debian's, serves the
/// site's files once any local user has made a symlink there: a warning. Not so a
/// block whose own text leads into the site: the CA may be sent there.
#[test]
#[ignore]
fn a_symlink_of_somebody_else_cannot_refuse_a_site_as_root() {
    let _root = root_test_lock();
    if !may_run("a_symlink_of_somebody_else_cannot_refuse_a_site_as_root") {
        return;
    }
    let site = Site::fresh("json-up-linked.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let root = format!("/var/www/html/{}", site.0);
    respawn_legacy(&site);
    register_with_site_directory(&site, &[]);
    for block in [
        format!("server_name *.e2sp.test; root {root};"),
        "root /var/www/html/$host;".to_string(),
    ] {
        let _other = OtherConfig::load(&format!("server {{ listen 127.0.0.8:80; {block} }}\n"));
        let (error, _) = failed(&e2sp(&ssl), "challenge_not_served", "rolled_back");
        assert!(error.message.contains("on 127.0.0.8"), "{block}: {error:?}");
        assert_eq!(webroot_of(&site).as_ref(), Some(&root));
    }

    let open = open_directory_linked_to(&site);
    let default = format!(
        "server {{ listen 127.0.0.8:80; server_name _; root {}; }}\n",
        open.path().display()
    );
    let _other = OtherConfig::load(&default);
    let document = document(&e2sp(&ssl));
    assert_eq!(document.error, None);
    assert_eq!(document.result.expect("result").ssl, Some(true));
    let warnings = document.warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].code, "challenge_not_served");
    let text = &warnings[0].message;
    assert!(
        text.contains("on 127.0.0.8") && text.contains("symbolic link"),
        "{text}"
    );
    // Else the attacker could go on redirecting what root writes into the site.
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// What makes a block the site's can be in another file, or the block can be one that
/// only has port 443 of the address.
#[test]
#[ignore]
fn a_block_of_the_site_is_found_wherever_its_text_is_as_root() {
    let _root = root_test_lock();
    if !may_run("a_block_of_the_site_is_found_wherever_its_text_is_as_root") {
        return;
    }
    let site = Site::fresh("json-up-text.e2sp.test");
    let root = format!("/var/www/html/{}", site.0);
    let old = respawn_legacy(&site);
    register_with_site_directory(&site, &[]);
    let of_site = format!("server_name {}; root {root};", site.0);
    let snippet = "e2sp-test-snippet.conf";
    let certificate = tempfile::tempdir().unwrap();
    let [key, cert] = ["key", "cert"].map(|name| certificate.path().join(name));
    let mut openssl = Command::new("openssl");
    let made = openssl
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert);
    assert!(made.output().unwrap().status.success());
    let tls = format!(
        "ssl_certificate {}; ssl_certificate_key {};",
        cert.display(),
        key.display()
    );
    for (included, blocks) in [
        (
            "listen 127.0.0.8:80;",
            format!("server {{ include {snippet}; {of_site} }}"),
        ),
        (
            &of_site,
            "server { listen 127.0.0.8:80; include 'e2sp-test-*[t].conf'; }".to_string(),
        ),
        (
            "",
            format!(
                "server {{ listen 127.0.0.8:80; server_name _; return 301 https://$host$request_uri; }}
                 server {{ listen 443 ssl; {tls} {of_site} }}"
            ),
        ),
        (
            "",
            "server { listen 127.0.0.8:80; server_name ~^(?<d>.+)$; root /var/www/html;
                 location / { try_files /$d$uri =404; } }"
                .to_string(),
        ),
    ] {
        let _snippet = TestFile::create(format!("/etc/nginx/{snippet}"), included);
        let _other = OtherConfig::load(&blocks);
        let out = e2sp(&update_args(&site, &["--ssl"]));
        let (error, _) = failed(&out, "challenge_not_served", "rolled_back");
        assert!(error.message.contains("on 127.0.0.8"), "{blocks}: {error:?}");
        assert_eq!(webroot_of(&site).as_ref(), Some(&root));
        assert_eq!(std::fs::read_to_string(config_of(&site)).unwrap(), old);
    }
}

/// `$host` is common in blocks that never look into the site. With it a symlink
/// must not be more than a warning, either.
#[test]
#[ignore]
fn common_texts_do_not_let_a_symlink_refuse_a_site_as_root() {
    let _root = root_test_lock();
    if !may_run("common_texts_do_not_let_a_symlink_refuse_a_site_as_root") {
        return;
    }
    let site = Site::fresh("json-up-common.e2sp.test");
    let cache_key = "set $cache_key \"$scheme$host$request_uri\";";
    let snippet = "e2sp-test-snippet.conf";
    let _snippet = TestFile::create(format!("/etc/nginx/{snippet}"), cache_key);
    for (default, more) in [
        (
            "location = /old { rewrite ^ https://$host/ permanent; }",
            "",
        ),
        (cache_key, ""),
        (
            "",
            "server { listen 80; server_name other.e2sp.test; include e2sp-test-snippet.conf; }",
        ),
        (
            "",
            "server { listen 127.0.0.8:80; server_name *.dev.e2sp.test; root /srv/$host; }",
        ),
    ] {
        respawn_legacy(&site);
        register_with_site_directory(&site, &[]);
        let open = open_directory_linked_to(&site);
        let _other = OtherConfig::load(&format!(
            "server {{ listen 127.0.0.8:80; server_name _; root {}; {default} }}\n{more}\n",
            open.path().display()
        ));
        let out = e2sp(&update_args(&site, &["--ssl"]));
        let document = document(&out);
        assert_eq!(document.error, None, "{default}{more}");
        let warnings: Vec<_> = document.warnings.iter().map(|w| &w.code).collect();
        assert_eq!(warnings, ["challenge_not_served"], "{default}{more}");
        // Also after the HTTPS block has port 443 of all addresses.
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    }
}

/// A neighbour with the rules of WP Super Cache, which also has the IPv6 address: its
/// path has `$http_host`, but its directory cannot lead to the site. So neither a
/// symlink of the site nor one of the neighbour is more than a warning.
#[test]
#[ignore]
fn a_neighbour_with_a_cache_plugin_cannot_refuse_a_site_as_root() {
    let _root = root_test_lock();
    if !may_run("a_neighbour_with_a_cache_plugin_cannot_refuse_a_site_as_root") {
        return;
    }
    let site = Site::fresh("json-up-cache.e2sp.test");
    let well_known = format!("/var/www/html/{}/.well-known", site.0);
    let load = |root: &Path| {
        OtherConfig::load(&format!(
            // By its wildcard it answers for the site, else Debian's default block would.
            "server {{ listen 80; listen [::]:80; server_name other.e2sp.test *.e2sp.test; root {};
                 location / {{ try_files /wp-content/cache/supercache/$http_host/$uri/index.html
                     $uri $uri/ =404; }} }}\n",
            root.display()
        ))
    };
    let is_warned = |expected: &str| {
        let document = document(&e2sp(&update_args(&site, &["--ssl"])));
        assert_eq!(document.error, None);
        assert_eq!(document.result.expect("result").ssl, Some(true));
        let warnings = document.warnings;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].code, "challenge_not_served");
        let text = &warnings[0].message;
        assert!(text.contains("on ::1") && text.contains(expected), "{text}");
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    };
    {
        // Nobody can tell what is served.
        respawn_legacy(&site);
        register_with_site_directory(&site, &[]);
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &well_known).unwrap();
        let neighbour = tempfile::tempdir_in("/var/www/html").unwrap();
        let _other = load(neighbour.path());
        is_warned("nobody can tell");
    }
    // The site's files are served, by a symlink in the neighbour.
    respawn_legacy(&site);
    register_with_site_directory(&site, &[]);
    let open = open_directory_linked_to(&site);
    let _other = load(open.path());
    is_warned("symbolic link");
}

/// nginx whose last reload of an `--ssl` on an old site fails: after that for the
/// challenge locations, and acme.sh's.
fn last_reload_fails() -> Stubs {
    Stubs::nginx("-s reload", 3, NGINX_FAILS)
}

/// An `--ssl` that ended before it could move the registration out of the site: the
/// next one does it, although it has nothing else to do. It asks nginx for nothing
/// once that is done.
#[test]
#[ignore]
fn a_repeated_ssl_settles_what_is_left_of_the_renewals_as_root() {
    let _root = root_test_lock();
    if !may_run("a_repeated_ssl_settles_what_is_left_of_the_renewals_as_root") {
        return;
    }
    let site = Site::fresh("json-up-again.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let root = format!("/var/www/html/{}", site.0);
    let moves = |out: &Output| log(out).contains("not through the site directory");
    respawn_legacy(&site);
    register_with_site_directory(&site, &[]);
    let out = last_reload_fails().e2sp(&ssl);
    failed(&out, "nginx_reload_failed", "partial");
    reload_nginx();
    assert_eq!(webroot_of(&site).as_ref(), Some(&root));

    let asking = || {
        let script = "touch \"$dir/asked\"\nexec /usr/bin/curl \"$@\"";
        Stubs::new().with("curl", script)
    };
    for is_left in [true, false] {
        let stubs = asking();
        let out = stubs.e2sp(&ssl);
        let result = updated(&out);
        assert_eq!(endings(&result), [("ssl", "unchanged")]);
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
        let asked = stubs.0.path().join("asked").exists();
        assert_eq!((moves(&out), asked), (is_left, is_left));
    }

    // Another way to prove the domain is somebody else's choice.
    set_webroot_line(&site, "Le_Webroot='dns_cf'");
    updated(&e2sp(&ssl));
    assert_eq!(webroot_of(&site).as_deref(), Some("dns_cf"));

    // The config of an older e2sp must not get such a registration. The site can
    // make nginx's answer look right.
    let current = std::fs::read_to_string(config_of(&site)).unwrap();
    let https = &current[current.find("######E2SP-HTTPS").unwrap()..];
    let mixed = format!("{}\n{https}", legacy_config_of(&site, "8.5"));
    load_config(&site, &mixed);
    set_webroot_line(&site, &format!("Le_Webroot='{root}'"));
    std::fs::create_dir(format!("{root}/.well-known")).unwrap();
    let outside = format!("{CHALLENGE_ROOT}/.well-known/acme-challenge");
    let link = format!("{root}/.well-known/acme-challenge");
    std::os::unix::fs::symlink(outside, link).unwrap();
    let document = document(&e2sp(&ssl));
    assert_eq!(document.error, None);
    assert_left_to_migration(&site, &document.warnings, "challenge_dir_exposed");
    assert_eq!(webroot_of(&site).as_ref(), Some(&root));
    assert_eq!(std::fs::read_to_string(config_of(&site)).unwrap(), mixed);
}

/// Asserts that the only warning is `code`, about the registration of `site`, and that
/// it names `migrate-acme`.
fn assert_left_to_migration(site: &Site, warnings: &[json::Warning], code: &str) {
    let [warning] = warnings else {
        panic!("{warnings:?}");
    };
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    assert_eq!((&*warning.code, &warning.path), (code, &Some(conf)));
    let command = format!("run: sudo e2sp migrate-acme {}", site.0);
    assert!(warning.message.ends_with(&command), "{warning:?}");
}

/// `--ssl` on a site with HTTPS from an older e2sp, or with an edited config: still
/// "nothing to change" and exit 0, but the command that is needed is named. As told, it
/// brings the site in order, and then there is no word.
#[test]
#[ignore]
fn a_repeated_ssl_names_the_migration_that_a_site_needs_as_root() {
    let _root = root_test_lock();
    if !may_run("a_repeated_ssl_names_the_migration_that_a_site_needs_as_root") {
        return;
    }
    let site = Site::fresh("json-up-migrate.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let ssl_of = |code: Option<&str>| {
        let before = (
            std::fs::read(config_of(&site)).unwrap(),
            registration_of(&site),
        );
        let out = e2sp(&ssl);
        let document = document(&out);
        assert_eq!(document.error, None);
        assert_eq!(endings(&document.result.unwrap()), [("ssl", "unchanged")]);
        match code {
            Some(code) => assert_left_to_migration(&site, &document.warnings, code),
            None => assert_eq!(document.warnings, []),
        }
        let after = (
            std::fs::read(config_of(&site)).unwrap(),
            registration_of(&site),
        );
        assert_eq!(after, before);
        out
    };
    respawn_legacy_https(&site);
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = ssl_of(Some("challenge_dir_exposed"));
        golden.check("ssl-needs-migration", 0, &out);
    });
    let old = legacy_https_config_of(&site);
    let edited = old.replace("# Serve ACME challenges", "# mine");
    load_config(&site, &edited);
    ssl_of(Some("challenge_dir_exposed"));

    // An old config from a backup: its renewals fail.
    load_config(&site, &old);
    assert!(e2sp(&["migrate-acme", site.0]).status.success());
    ssl_of(None);
    load_config(&site, &old);
    ssl_of(Some("challenge_not_served"));
    // An edited one that nginx serves was moved after nginx had been asked.
    let current = legacy_https_to_current(&site);
    load_config(&site, &current.replace("# Serve ACME challenges", "# mine"));
    ssl_of(None);

    // Another open directory, with the current config: the same words as `activate`.
    load_config(&site, &current);
    set_webroot_line(&site, "Le_Webroot='/var/www/html'");
    let told = document(&ssl_of(Some("challenge_dir_exposed"))).warnings;
    let activate = e2sp(&["activate", site.0, "--json"]);
    let activate: serde_json::Value = serde_json::from_slice(&activate.stdout).unwrap();
    assert_eq!(activate["warnings"][0]["message"], *told[0].message);
}

/// Has e2sp bring the config of `site` up to date; its text.
fn legacy_https_to_current(site: &Site) -> String {
    assert!(e2sp(&["migrate-acme", site.0]).status.success());
    std::fs::read_to_string(config_of(site)).unwrap()
}

/// What is told after a last reload that failed is enough, in that order.
#[test]
#[ignore]
fn recovery_after_the_last_reload_failed_finishes_the_renewals_as_root() {
    let _root = root_test_lock();
    if !may_run("recovery_after_the_last_reload_failed_finishes_the_renewals_as_root") {
        return;
    }
    let site = Site::fresh("json-up-finish.e2sp.test");
    let command = format!("update {} --ssl", site.0);
    for flags in [&["--ssl"][..], &["--php", "8.3", "--ssl"]] {
        respawn_legacy(&site);
        register_with_site_directory(&site, &[]);
        let out = last_reload_fails().e2sp(&update_args(&site, flags));
        let (error, _) = failed(&out, "nginx_reload_failed", "partial");
        assert_eq!(error.recovery, [RELOAD, &format!("{E2SP} {command}")]);
        let hint = format!("  Then finish the renewals of the certificate: sudo e2sp {command}\n");
        assert!(log(&out).contains(&hint), "{out:?}");
        assert_ne!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
        recover(&error);
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    }
}

/// The command printed for a setup that was skipped because nginx did not load the
/// HTTPS block finishes the renewals, too.
#[test]
#[ignore]
fn update_setup_after_a_failed_reload_settles_the_renewals_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_after_a_failed_reload_settles_the_renewals_as_root") {
        return;
    }
    let site = Site::fresh("json-up-rerun.e2sp.test");
    respawn_wordpress(&site);
    load_config(&site, &legacy_config_of(&site, "8.5"));
    register_with_site_directory(&site, &[]);
    let _wp_cli = SimulatedWpCli::install();
    let args = update_args(&site, &["--ssl", "--setup"]);
    let out = last_reload_fails().e2sp(&args);
    failed(&out, "nginx_reload_failed", "partial");
    let command = format!("Run: sudo e2sp update {} --ssl --setup", site.0);
    assert!(log(&out).contains(&command), "{out:?}");
    let renewals = "Then finish the renewals";
    assert!(!log(&out).contains(renewals), "one command is enough");
    reload_nginx();
    let result = updated(&e2sp(&args));
    assert_eq!(
        endings(&result),
        [("ssl", "unchanged"), ("setup", "changed")]
    );
    assert_site(&result, &format!("https://{}", site.0), "8.5", true);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// The same on a site that an interrupted `--wp --setup` has left closed: the commands
/// of `recovery` work as given, then the printed one, and only that opens the site.
#[test]
#[ignore]
fn a_failed_reload_on_a_closed_site_has_a_way_out_as_root() {
    let _root = root_test_lock();
    if !may_run("a_failed_reload_on_a_closed_site_has_a_way_out_as_root") {
        return;
    }
    let site = Site::fresh("json-up-shut.e2sp.test");
    respawn_legacy(&site);
    register_with_site_directory(&site, &[]);
    let wp_cli = SimulatedWpCli::install();
    wp_cli.set("fails", "core install");
    let out = Stubs::new()
        .wordpress(&WORDPRESS_FILES, "")
        .e2sp(&update_args(&site, &["--wp", "--setup"]));
    failed(&out, "wordpress_setup_failed", "partial");
    wp_cli.set("fails", "");
    let is_closed = || {
        let config = format!("/var/www/html/{}/wp-config.php", site.0);
        let config = std::fs::read_to_string(config).unwrap();
        config.contains("closed until WordPress is installed")
    };

    let both = update_args(&site, &["--ssl", "--setup"]);
    let out = last_reload_fails().e2sp(&both);
    let (error, result) = failed(&out, "nginx_reload_failed", "partial");
    let command = format!("update {} --ssl", site.0);
    assert_eq!(error.recovery, [RELOAD, &format!("{E2SP} {command}")]);
    assert_eq!(endings(&result).last(), Some(&("setup", "skipped")));
    let log = log(&out);
    // One command to run, and one note.
    let printed = format!("Run: sudo e2sp {command} --setup\n");
    assert!(log.contains(&printed), "{log}");
    assert_eq!(log.matches("sudo e2sp ").count(), 1, "{log}");
    assert_eq!(log.matches("the site is closed").count(), 1, "{log}");

    recover(&error);
    assert!(is_closed());
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    let result = updated(&e2sp(&both));
    let expected = [("ssl", "unchanged"), ("setup", "changed")];
    assert_eq!(endings(&result), expected);
    assert_site(&result, &format!("https://{}", site.0), "8.5", true);
    assert!(!is_closed());
}

/// The wizard stores the address it is opened with: `https` once that works, whether
/// this update enabled it or an earlier one, and not before.
#[test]
#[ignore]
fn the_printed_address_of_the_wizard_works_as_root() {
    let _root = root_test_lock();
    if !may_run("the_printed_address_of_the_wizard_works_as_root") {
        return;
    }
    let site = Site::fresh("json-up-wizard.e2sp.test");
    let both = &["--wp", "--ssl"][..];
    for (is_https, flags, failing_reload, scheme) in [
        (false, both, None, "https"),
        (true, &["--wp"], None, "https"),
        (false, both, Some(2), "http"),
    ] {
        respawn_static(&site);
        if is_https {
            updated(&update(&site, &["--ssl"]));
        }
        let mut stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
        if let Some(run) = failing_reload {
            stubs = stubs.with_nginx("-s reload", run, NGINX_FAILS);
        }
        let out = stubs.e2sp(&update_args(&site, flags));
        let code = document(&out).error.map(|error| error.code);
        let expected = failing_reload.map(|_| "nginx_reload_failed".to_string());
        assert_eq!(code, expected, "{out:?}");
        let expected = format!("Navigate to {scheme}://{} to", site.0);
        assert!(log(&out).contains(&expected), "{flags:?}: {out:?}");
    }
}

/// An edited config is never changed: refused with the lines to add, and once a
/// person has added them it works.
#[test]
#[ignore]
fn an_edited_config_is_only_used_if_it_serves_challenges_as_root() {
    let _root = root_test_lock();
    if !may_run("an_edited_config_is_only_used_if_it_serves_challenges_as_root") {
        return;
    }
    let site = Site::fresh("json-up-edited.e2sp.test");
    let ssl = update_args(&site, &["--ssl"]);
    let config = || std::fs::read_to_string(config_of(&site)).unwrap();
    let old = respawn_legacy(&site);
    let edited = old.replace("# Serve ACME challenges", "# Challenges, do not touch");
    assert_ne!(edited, old);
    load_config(&site, &edited);
    let out = e2sp(&ssl);
    let (error, _) = failed(&out, "challenge_not_served", "unchanged");
    assert_eq!((error.rollback, error.recovery), (None, vec![]));
    assert_eq!((config(), registration_of(&site)), (edited.clone(), None));
    assert_no_challenge_files(&site);

    // As told: the lines in the place of the location that is there. Nginx is
    // not reloaded by hand.
    let lines: Vec<String> = error
        .details
        .iter()
        .skip_while(|line| !line.starts_with("# Serve ACME"))
        .take_while(|line| !line.starts_with("Add them"))
        .cloned()
        .collect();
    let start = edited.find("   # Challenges, do not touch").unwrap();
    let end = start + edited[start..].find("}\n").unwrap() + 2;
    let by_hand = format!(
        "{}{}\n{}",
        &edited[..start],
        lines.join("\n"),
        &edited[end..]
    );
    std::fs::write(config_of(&site), &by_hand).unwrap();
    // It stays as it is also after a failure.
    let out = Stubs::nginx("-t", 4, NGINX_FAILS).e2sp(&ssl);
    let (error, _) = failed(&out, "nginx_config_failed", "partial");
    assert_eq!(config(), by_hand);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    recover(&error);

    let out = e2sp(&ssl);
    assert_eq!(updated(&out).ssl, Some(true));
    assert_eq!(document(&out).warnings, []);
    assert!(config().starts_with(&by_hand));
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// Killed while nginx loads the locations, or while acme.sh waits for the CA:
/// config and registration fit together, and a repeat works.
#[test]
#[ignore]
fn a_killed_ssl_of_an_old_site_can_be_repeated_as_root() {
    let _root = root_test_lock();
    if !may_run("a_killed_ssl_of_an_old_site_can_be_repeated_as_root") {
        return;
    }
    let site = Site::fresh("json-up-old-killed.e2sp.test");
    let new = current_config_of(&site);
    let ssl = update_args(&site, &["--ssl"]);
    let ssl_dir = format!("{}/{}", NoSslParent::PATH, site.0);
    let hang = format!("{}/hang.pid", Site::acme_dir(site.0));
    for (stubs, env, hangs, webroot) in [
        (Stubs::hanging_reload(), ("X", ""), None, None),
        (
            Stubs::new(),
            ("E2SP_FAKE_ACME_FAIL", "hang"),
            Some(&hang),
            Some(CHALLENGE_ROOT),
        ),
    ] {
        respawn_legacy(&site);
        let mut killed = Command::new(E2SP);
        killed.args(&ssl).env("PATH", stubs.path()).envs([env]);
        let hangs = hangs.map_or(stubs.0.path().join("hangs"), PathBuf::from);
        let (status, _) = interrupt_when(killed, &hangs);
        assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
        assert_eq!(std::fs::read_to_string(config_of(&site)).unwrap(), new);
        assert_eq!(webroot_of(&site).as_deref(), webroot);
        // As the refusal of the repeat would say.
        let _ = std::fs::remove_dir(&ssl_dir);
        assert!(!Path::new(&ssl_dir).exists());
        assert_eq!(updated(&e2sp(&ssl)).ssl, Some(true));
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    }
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
    let args = update_args(&site, &["--ssl"]);
    let assert_in_use = |out: &Output, user: &str| {
        let (error, _) = failed(out, "files_in_use", "unchanged");
        assert!(error.recovery.is_empty() && !log(out).contains("rm -r"));
        assert!(log(out).contains(user), "{error:?}");
        assert!(Path::new(&ssl_dir).join("fullchain.pem").exists());
    };
    // The site's own config includes the file that uses them.
    let tls = format!(
        "listen 443 ssl; ssl_certificate {ssl_dir}/fullchain.pem; \
         ssl_certificate_key {ssl_dir}/privkey.pem;"
    );
    {
        let snippet = "/etc/nginx/snippets/json-up-port.conf";
        let _snippet = TestFile::create(snippet, &tls);
        let include = format!("server {{\n    include {snippet};");
        write(&http_only.replacen("server {", &include, 1));
        assert_in_use(&e2sp(&args), &format!("- {snippet}"));
        write(&http_only);
    }
    // So does another config, active or not.
    for suffix in ["conf", "conf.deactivated"] {
        let other = format!("{CONF_D}/json-up-other.e2sp.test.{suffix}");
        let _other = TestFile::create(&other, &format!("server {{ {tls} }}\n"));
        assert_in_use(&e2sp(&args), &format!("- {other}"));
    }
    let linked = format!("{CONF_D}/json-up-linked.e2sp.test.conf");
    with_linked_certificates(&ssl_dir, &linked, || {
        assert_in_use(&e2sp(&args), &format!("- {linked}"));
    });
    // Nobody can tell.
    let blind = Stubs::nginx("-T", 1, NGINX_FAILS);
    assert_in_use(&blind.e2sp(&args), "nginx: injected");

    // Now nothing uses them, and the advice clears the way. The same without
    // certificates, as a killed `--ssl` can leave it.
    let remove = format!("rm -r {ssl_dir}");
    for _ in 0..2 {
        let out = e2sp(&args);
        failed(&out, "leftovers_found", "unchanged");
        assert!(log(&out).contains(&format!("sudo {remove}")));
        let removed = Command::new("sh").args(["-c", &remove]).status();
        assert!(removed.unwrap().success());
        std::fs::create_dir(&ssl_dir).unwrap();
    }
    std::fs::remove_dir(&ssl_dir).unwrap();
    updated(&update(&site, &["--ssl"]));
}

/// Replaces the certificate of `site` by a self-signed one that has expired.
fn install_expired_certificate(site: &Site) {
    let file = |name: &str| format!("{}/{}/{name}.pem", NoSslParent::PATH, site.0);
    let made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-nodes"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-subj", &format!("/CN={}", site.0)])
        .args(["-not_before", "20200101000000Z"])
        .args(["-not_after", "20210101000000Z"])
        .args(["-keyout", &file("privkey"), "-out", &file("fullchain")])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

/// HTTPS that is set up, but does not work, has one code, whatever is wrong and
/// whichever entry finds it: it must not look like something that is done.
#[test]
#[ignore]
fn https_that_does_not_work_has_its_own_code_as_root() {
    let _root = root_test_lock();
    if !may_run("https_that_does_not_work_has_its_own_code_as_root") {
        return;
    }
    let site = Site::fresh("json-up-dead.e2sp.test");
    spawn_complete(&site);
    let (http, https) = (format!("http://{}", site.0), format!("https://{}", site.0));
    let wp_cli = SimulatedWpCli::install();
    let refused = |flags: &[&str]| {
        let out = update(&site, flags);
        let (error, result) = failed(&out, "https_not_working", "unchanged");
        assert_eq!((error.recovery.len(), error.rollback), (0, None));
        result
    };
    let enabled = std::fs::read_to_string(config_of(&site)).unwrap();
    let disabled = enabled.replace("listen 443", "# listen 443");
    std::fs::write(config_of(&site), disabled).unwrap();
    let result = refused(&["--ssl"]);
    assert_eq!(endings(&result), [("ssl", "failed")]);
    assert_site(&result, &http, "8.5", true);
    std::fs::write(config_of(&site), enabled).unwrap();

    install_expired_certificate(&site);
    wp_cli.installed(&https, &https);
    let result = refused(&["--ssl"]);
    let found = [("ssl", "failed"), ("wordpress_urls", "unchanged")];
    assert_eq!(endings(&result), found);
    // A switch is pending: the certificate is only looked at before it.
    wp_cli.installed(&http, &http);
    let result = refused(&["--ssl"]);
    let found = [("ssl", "unchanged"), ("wordpress_urls", "failed")];
    assert_eq!(endings(&result), found);
    wp_cli.not_installed();
    let found = [("ssl", "failed"), ("setup", "skipped")];
    assert_eq!(endings(&refused(&["--ssl", "--setup"])), found);
}

/// A config that only mentions the SSL directory has no HTTPS block: the command
/// printed for the skipped setup asks for `--ssl` again, or WordPress would get
/// an `http` address. It works as printed once the cause is fixed.
#[test]
#[ignore]
fn update_setup_repeats_ssl_without_an_https_block_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_repeats_ssl_without_an_https_block_as_root") {
        return;
    }
    let site = Site::fresh("json-up-mention.e2sp.test");
    let _wp_cli = SimulatedWpCli::install();
    respawn_wordpress(&site);
    let config = std::fs::read_to_string(config_of(&site)).unwrap();
    let mention = format!("{config}# old: {}/{}/x\n", NoSslParent::PATH, site.0);
    std::fs::write(config_of(&site), mention).unwrap();
    let flags = ["--ssl", "--setup"];
    let out = update(&site, &flags);
    let (_, result) = failed(&out, "already_enabled", "unchanged");
    assert_eq!(endings(&result), [("ssl", "failed"), ("setup", "skipped")]);
    let command = format!("then run: sudo e2sp update {} --ssl --setup\n", site.0);
    assert!(log(&out).contains(&command), "{}", log(&out));
    assert!(!log(&out).contains("is not repeated"), "{}", log(&out));
    std::fs::write(config_of(&site), config).unwrap();
    let result = updated(&update(&site, &flags));
    let https = format!("https://{}", site.0);
    assert_site(&result, &https, "8.5", true);
    assert_eq!(wordpress(&result).login_url, format!("{https}/wp-admin"));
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

        // HTTPS works, so only the switch failed; a warning would repeat it.
        wp_cli.set("fails", "eval");
        let out = ssl();
        golden.check("urls-unknown", 1, &out);
        let (error, result) = failed(&out, "wordpress_urls_failed", "unchanged");
        assert_eq!(endings(&result), entries("failed"));
        assert_eq!(warned(&out), [""; 0]);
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

// ===== --setup =====

/// `(role, created)` of each user.
fn logins(wordpress: &Wordpress) -> Vec<(&str, Option<bool>)> {
    let users = wordpress.users.iter();
    users.map(|user| (&*user.role, user.created)).collect()
}

/// Both users of the default profile with their `created`.
fn both(admin: Option<bool>, second: Option<bool>) -> [(&'static str, Option<bool>); 2] {
    [("administrator", admin), ("contributor", second)]
}

/// The `wordpress` of `result`, which must be there and name the profile.
fn wordpress(result: &UpdateResult) -> &Wordpress {
    let wordpress = result.wordpress.as_ref().expect("wordpress");
    assert_eq!(wordpress.profile.as_deref(), Some("default"));
    let url = result.url.as_deref().expect("url");
    assert_eq!(wordpress.login_url, format!("{url}/wp-admin"));
    wordpress
}

/// The passwords of `wordpress`, which must be generated ones.
fn generated_passwords(wordpress: &Wordpress) -> Vec<String> {
    let password = |user: &User| {
        assert_eq!(user.password_source, PasswordSource::Generated);
        user.password.clone()
    };
    wordpress.users.iter().map(password).collect()
}

/// Shell command of a stub that writes `content` to the state file `name` of
/// [`SimulatedWpCli`].
fn state(name: &str, content: &str) -> String {
    format!("printf '{content}' > {}/{name}", SimulatedWpCli::STATE)
}

/// `--setup` that works, and every way it can end otherwise once the update has
/// passed its checks: what the document says about WordPress and its users.
#[test]
#[ignore]
fn update_setup_ends_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_ends_as_root") {
        return;
    }
    let site = Site::fresh("json-up-setup.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    let args = update_args(&site, &["--setup"]);
    let (yes, no) = (Some(true), Some(false));
    let setup_failed = "wordpress_setup_failed";
    // Something happens between the check before the steps and the one after.
    let during_reload = |action: &str| {
        wp_cli.not_installed();
        Stubs::nginx("-s reload", 1, action).e2sp(&args)
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = e2sp(&args);
        golden.check("setup", 0, &out);
        let result = updated(&out);
        assert_eq!(endings(&result), [("setup", "changed")]);
        assert_eq!(wordpress(&result).installed, yes);
        assert_eq!(logins(wordpress(&result)), both(yes, yes));
        assert_eq!(generated_passwords(wordpress(&result)), wp_cli.passwords());

        let refused = |out: &Output, code: &str| {
            let (error, result) = failed(out, code, "unchanged");
            assert_eq!(endings(&result), [("setup", "failed")]);
            assert_eq!((error.recovery.len(), error.rollback), (0, None));
            result
        };
        let result = refused(
            &during_reload(&state("installed", "")),
            "wordpress_already_installed",
        );
        assert_eq!(wordpress(&result).installed, yes);
        assert_eq!(wordpress(&result).users, []);
        let unknown = during_reload(&state("fails", "core is-installed"));
        let result = refused(&unknown, "setup_preflight_failed");
        assert_eq!(wordpress(&result).installed, None);
        assert_eq!(wordpress(&result).users, []);
        let wp_config = format!("/var/www/html/{}/wp-config.php", site.0);
        let gone = during_reload(&format!("mv {wp_config} {wp_config}.away"));
        std::fs::rename(format!("{wp_config}.away"), &wp_config).unwrap();
        assert_eq!(refused(&gone, "not_wordpress").wordpress, None);
        wp_cli.not_installed();
        wp_cli.set("installed-late", "");
        let result = refused(&e2sp(&args), "wordpress_already_installed");
        assert_eq!(wordpress(&result).installed, yes);
        assert_eq!(wordpress(&result).users, []);

        // `runuser` vanishes right before `core install`.
        let vanished = std::thread::scope(|scope| {
            let run = scope.spawn(|| during_reload(&state("waits", "core is-installed")));
            SimulatedWpCli::wait_until_waiting();
            let _no_runuser = MovedAway::hide("/usr/sbin/runuser");
            SimulatedWpCli::go_on();
            run.join().unwrap()
        });
        let result = refused(&vanished, setup_failed);
        assert_eq!(wordpress(&result).installed, no);
        assert_eq!(wordpress(&result).users, []);
        assert_eq!(wp_cli.passwords(), [""; 0]);

        // From here on `core install` has run.
        let failing = |command: &str| {
            wp_cli.not_installed();
            wp_cli.set("fails", command);
            e2sp(&args)
        };
        let partial = |out: &Output| {
            let (error, result) = failed(out, setup_failed, "partial");
            assert_eq!(endings(&result), [("setup", "failed")]);
            assert_eq!((error.recovery.len(), error.rollback), (0, None));
            result
        };
        let out = failing("core install");
        golden.check("setup-install-fails", 1, &out);
        let result = partial(&out);
        assert_eq!(wordpress(&result).installed, None);
        assert_eq!(logins(wordpress(&result)), both(None, no));
        let out = failing("option get");
        golden.check("setup-option-fails", 1, &out);
        let result = partial(&out);
        assert_eq!(wordpress(&result).installed, yes);
        assert_eq!(logins(wordpress(&result)), both(yes, no));
        let out = failing("user create");
        golden.check("setup-user-fails", 1, &out);
        let result = partial(&out);
        assert_eq!(wordpress(&result).installed, yes);
        assert_eq!(logins(wordpress(&result)), both(yes, None));
        assert_eq!(generated_passwords(wordpress(&result)), wp_cli.passwords());
    });
}

/// `core install` fails on a site that is still closed to visitors: a repeat completes
/// it, whatever WordPress thinks of it, and until then nobody knows if it is installed.
/// Only then the site is open.
#[test]
#[ignore]
fn update_setup_completes_a_closed_site_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_completes_a_closed_site_as_root") {
        return;
    }
    let site = Site::fresh("json-up-closed.e2sp.test");
    spawn_static(&site);
    let wp_cli = SimulatedWpCli::install();
    let is_closed = || {
        let config = format!("/var/www/html/{}/wp-config.php", site.0);
        let config = std::fs::read_to_string(config).unwrap();
        config.contains("closed until WordPress is installed")
    };
    let note = "Until a setup has installed WordPress, the site is closed: its PHP pages answer every visitor with 503.";
    let failing = |stubs: Stubs, flags: &[&str], code: &str| {
        let (error, result) = failed(&stubs.e2sp(&update_args(&site, flags)), code, "partial");
        assert!(is_closed());
        (error, result)
    };

    wp_cli.set("fails", "core install");
    let archive = Stubs::new().wordpress(&WORDPRESS_FILES, "");
    let (error, result) = failing(archive, &["--wp", "--setup"], "wordpress_setup_failed");
    assert_eq!(error.details.last().unwrap(), note);
    assert_eq!(error.recovery, [""; 0]);
    let rerun = format!("re-run: sudo e2sp update {} --setup (", site.0);
    assert!(error.details.join("\n").contains(&rerun), "{error:?}");
    assert_eq!(wordpress(&result).installed, None);
    assert_eq!(logins(wordpress(&result)), both(None, Some(false)));

    // As if WP-CLI had been killed after WordPress counted as installed.
    wp_cli.installed("", "");
    wp_cli.set("fails", "eval");
    let (error, result) = failing(Stubs::new(), &["--setup"], "wordpress_setup_failed");
    assert!(
        error
            .message
            .contains("finish the interrupted installation")
    );
    assert_eq!(error.details.last().unwrap(), note);
    assert_eq!(logins(wordpress(&result)), both(None, Some(false)));

    // Skipped: nobody has looked at how complete it is.
    wp_cli.installed("", "");
    let broken = Stubs::nginx("-s reload", 1, NGINX_FAILS);
    let flags = ["--php", "8.3", "--setup"];
    let (_, result) = failing(broken, &flags, "nginx_reload_failed");
    assert_eq!(endings(&result).last(), Some(&("setup", "skipped")));
    assert_eq!(wordpress(&result).installed, None);
    assert_eq!(wordpress(&result).users, []);

    let result = updated(&update(&site, &["--setup"]));
    assert_eq!(logins(wordpress(&result)), both(Some(true), Some(true)));
    assert!(!is_closed());
    assert_refused(&update(&site, &["--setup"]), "wordpress_already_installed");
}

/// The title is WP-CLI's answer for an installed WordPress, and WP-CLI repeats
/// it: only the answer itself counts.
#[test]
#[ignore]
fn update_setup_with_a_misleading_title_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_with_a_misleading_title_as_root") {
        return;
    }
    let title = "[profiles.default]\ntitle = \"WordPress is already installed.\"\n";
    let _config = TestFile::create(CONFIG, title);
    let site = Site::fresh("json-up-title.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    let result = updated(&update(&site, &["--setup"]));
    let yes = Some(true);
    assert_eq!(logins(wordpress(&result)), both(yes, yes));

    wp_cli.not_installed();
    wp_cli.set("installed-late", "");
    let out = update(&site, &["--setup"]);
    let (_, result) = failed(&out, "wordpress_already_installed", "unchanged");
    assert_eq!(wordpress(&result).users, []);
}

/// `--setup` next to other flags: with all of them, skipped because one or nginx
/// failed, and on a site that serves HTTPS or has its HTTPS block disabled.
#[test]
#[ignore]
fn update_setup_with_other_flags_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_with_other_flags_as_root") {
        return;
    }
    let site = Site::fresh("json-up-with.e2sp.test");
    let wp_cli = SimulatedWpCli::install();
    let (http, https) = (format!("http://{}", site.0), format!("https://{}", site.0));
    let yes = Some(true);
    let not_installed = |result: &UpdateResult| {
        assert_eq!(wordpress(result).installed, Some(false));
        assert_eq!(wordpress(result).users, []);
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        // One step fails before WordPress is added.
        spawn_static(&site);
        let all = update_args(&site, &["--php", "8.3", "--wp", "--ssl", "--setup"]);
        let stubs = || Stubs::new().wordpress(&WORDPRESS_FILES, "");
        let path = stubs();
        let out = e2sp_with(&all, &[ACME_REFUSES, ("PATH", &path.path())]);
        golden.check("setup-skipped", 1, &out);
        let (error, result) = failed(&out, "ssl_failed", "partial");
        let skipped = [
            ("php", "changed"),
            ("ssl", "failed"),
            ("wordpress", "skipped"),
            ("setup", "skipped"),
        ];
        assert_eq!(endings(&result), skipped);
        assert!(!result.steps[2].messages.is_empty(), "it says why");
        assert!(!result.steps[3].messages.is_empty(), "it says why");
        assert!(error.recovery.is_empty());
        // Nobody would finish it, but anybody could.
        assert_eq!(result.wordpress, None);
        // If WordPress is there, `--wp` fails.
        let out = path.e2sp(&update_args(&site, &["--wp"]));
        let added = updated(&out).wordpress.expect("wordpress");
        assert_eq!(added.installed, Some(false));
        let out = update(&site, &["--wp", "--setup"]);
        let (_, result) = failed(&out, "already_enabled", "unchanged");
        let skipped = [("wordpress", "failed"), ("setup", "skipped")];
        assert_eq!(endings(&result), skipped);
        not_installed(&result);
        // No WordPress to report about.
        respawn_static(&site);
        let no_download = Stubs::new().with("curl", "echo 'curl: injected' >&2; exit 7");
        let out = no_download.e2sp(&update_args(&site, &["--wp", "--setup"]));
        let (_, result) = failed(&out, "wordpress_download_failed", "partial");
        assert_eq!(endings(&result), skipped);
        assert_eq!(result.wordpress, None);

        respawn_wordpress(&site);
        for (stub, code, recovery) in [
            (
                "-s reload",
                "nginx_reload_failed",
                &[RELOAD.to_string()][..],
            ),
            ("-t", "nginx_config_failed", &[]),
        ] {
            let run = if stub == "-t" { 2 } else { 1 };
            let nginx = Stubs::nginx(stub, run, NGINX_FAILS);
            let out = nginx.e2sp(&update_args(&site, &["--setup"]));
            let (error, result) = failed(&out, code, "partial");
            let not_loaded = [("nginx_reload", "failed"), ("setup", "skipped")];
            assert_eq!(endings(&result), not_loaded);
            assert_eq!(error.recovery, recovery);
            not_installed(&result);
        }

        // nginx breaks for good during `--php`: one fault, told once, and the
        // failed step is why the setup did not run.
        let nginx = Stubs::nginx("-t", 2, NGINX_BREAKS);
        let out = nginx.e2sp(&update_args(&site, &["--php", "8.3", "--setup"]));
        let (error, result) = failed(&out, "nginx_config_failed", "rolled_back");
        assert_eq!(endings(&result), [("php", "failed"), ("setup", "skipped")]);
        assert_eq!(
            result.steps[1].messages[0],
            "setup skipped: a requested update step failed"
        );
        assert!(error.recovery.is_empty());
        not_installed(&result);

        // `--wp` fails after it wrote `wp-config.php`.
        respawn_static(&site);
        let files = ["index.php", "wp-config-sample.php", "wp-content"];
        let broken = Stubs::new().wordpress(&files, "");
        let out = broken.e2sp(&update_args(&site, &["--wp", "--setup"]));
        let (_, result) = failed(&out, "filesystem_failed", "partial");
        assert_eq!(endings(&result), skipped);
        not_installed(&result);

        // Everything at once. The setup writes the `https` URL itself.
        respawn_static(&site);
        let result = updated(&stubs().e2sp(&all));
        let done = [
            ("php", "changed"),
            ("ssl", "changed"),
            ("wordpress", "changed"),
            ("setup", "changed"),
        ];
        assert_eq!(endings(&result), done);
        assert_site(&result, &https, "8.3", true);
        assert_eq!(logins(wordpress(&result)), both(yes, yes));

        // HTTPS was there before: a finished `--ssl`, and no URLs to switch.
        wp_cli.not_installed();
        let result = updated(&update(&site, &["--ssl", "--setup"]));
        let live = [("ssl", "unchanged"), ("setup", "changed")];
        assert_eq!(endings(&result), live);
        assert_site(&result, &https, "8.3", true);
        assert_eq!(logins(wordpress(&result)), both(yes, yes));

        // The block is commented out, so WordPress gets `http`.
        wp_cli.not_installed();
        let config = std::fs::read_to_string(config_of(&site)).unwrap();
        let disabled = config.replace("listen 443 ssl", "# listen 443 ssl");
        std::fs::write(config_of(&site), disabled).unwrap();
        let out = update(&site, &["--setup"]);
        golden.check("setup-http", 0, &out);
        let document = document(&out);
        let codes: Vec<&str> = document.warnings.iter().map(|w| &*w.code).collect();
        assert_eq!(codes, ["https_block_inactive"]);
        let result = document.result.unwrap();
        assert_site(&result, &http, "8.3", true);
        assert_eq!(logins(wordpress(&result)), both(yes, yes));
    });
}

/// Each check of `--setup` before the first step. No profile password shows.
#[test]
#[ignore]
fn update_setup_refusals_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_refusals_as_root") {
        return;
    }
    const SECRET: &str = "Pre-flight-pass-1";
    let site = Site::fresh("json-up-refused.e2sp.test");
    spawn_static(&site);
    let setup = |flags: &[&str], code: &str| {
        let out = update(&site, &[&["--setup"], flags].concat());
        assert_refused(&out, code);
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(SECRET));
        }
    };
    {
        let _no_wp_cli = MovedAway::hide(WP_CLI);
        setup(&[], "wp_cli_unavailable");
    }
    let wp_cli = SimulatedWpCli::install();
    setup(&[], "not_wordpress");
    {
        let broken = format!("[profiles.qa]\nadmin_password = [\"{SECRET}\"]\n");
        let _config = TestFile::create(CONFIG, &broken);
        setup(&[], "config_invalid");
    }
    let bad = format!("[profiles.bad]\nadmin_user = \"-bad\"\nadmin_password = \"{SECRET}\"\n");
    let _config = TestFile::create(CONFIG, &bad);
    setup(&["--profile", "nope"], "profile_invalid");
    setup(&["--profile", "bad"], "profile_invalid");
    wp_cli.set("fails", "cli version");
    setup(&[], "setup_preflight_failed");
    respawn_wordpress(&site);
    wp_cli.set("fails", "core is-installed");
    setup(&[], "setup_preflight_failed");
    wp_cli.installed("http://a", "http://a");
    setup(&[], "wordpress_already_installed");
    setup(&["--wp"], "wordpress_already_installed");
}

/// WP-CLI, i.e. any code of the site, prints every password of the run on both
/// streams and fails. They stay in `users`, whoever made them.
#[test]
#[ignore]
fn hostile_wp_cli_cannot_show_a_password_as_root() {
    let _root = root_test_lock();
    if !may_run("hostile_wp_cli_cannot_show_a_password_as_root") {
        return;
    }
    const ADMIN: &str = "a\"b' \\d $HOME `x` <b>";
    const SECOND: &str = "x\"}]},\"ok\":true";
    let site = Site::fresh("json-up-leak.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    let config = format!(
        "[profiles.odd]\nadmin_password = '''{ADMIN}'''\nnon_admin_password = '''{SECOND}'''\n\
         [profiles.odd.options]\nlast = \"x\"\n"
    );
    let _config = TestFile::create(CONFIG, &config);
    for (command, given) in [
        ("core install", 1),
        ("option update blog_public", 1),
        ("user create", 2),
        ("option update last", 2),
    ] {
        for profile in ["odd", "default"] {
            if (command, profile) == ("option update last", "default") {
                continue; // It has no such option.
            }
            wp_cli.not_installed();
            wp_cli.set("leaks", command);
            let out = update(&site, &["--setup", "--profile", profile]);
            // It also checks that the passwords are nowhere else.
            let (error, result) = failed(&out, "wordpress_setup_failed", "partial");
            let hidden = [&[error.message][..], &error.details].concat().join("\n");
            assert_eq!(hidden.matches("***").count(), given, "{hidden}");
            let users = result.wordpress.unwrap().users;
            let passwords: Vec<&str> = users.iter().map(|user| &*user.password).collect();
            let seen = wp_cli.passwords();
            assert_eq!(seen.len(), given);
            assert_eq!(passwords[..given], seen, "{command}");
            if profile == "odd" {
                assert_eq!(passwords, [ADMIN, SECOND]);
                assert_eq!(users[1].password_source, PasswordSource::Profile);
            }
        }
    }
}

/// Whether `text` has one of `passwords`, exactly.
fn shows_any(text: &[u8], passwords: &[String]) -> bool {
    let text = String::from_utf8_lossy(text);
    passwords.iter().any(|password| text.contains(password))
}

/// Something that e2sp drops when it prints the output keeps the halves of a
/// password apart: e2sp must not put them together.
#[test]
#[ignore]
fn halves_of_a_password_are_never_put_together_as_root() {
    let _root = root_test_lock();
    if !may_run("halves_of_a_password_are_never_put_together_as_root") {
        return;
    }
    let site = Site::fresh("json-up-halves.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    for between in ["\u{1b}[0m", "\0", "\u{1b}]0;x\u{7}"] {
        for (command, given) in [("core install", 1), ("user create", 2)] {
            let leaking = || {
                wp_cli.not_installed();
                wp_cli.set("leaks", command);
                wp_cli.set("halves", between);
            };
            leaking();
            let out = update(&site, &["--setup"]);
            // It also checks that the passwords are nowhere else.
            let (error, _) = failed(&out, "wordpress_setup_failed", "partial");
            let hidden = [&[error.message][..], &error.details].concat().join("\n");
            assert_eq!(hidden.matches("***").count(), given, "{hidden}");
            assert_eq!(wp_cli.passwords().len(), given);
            assert!(!shows_any(&out.stderr, &wp_cli.passwords()));

            // Without `--json` the login is shown, but not in the quoted output.
            leaking();
            let out = e2sp(&["update", site.0, "--setup"]);
            let quoted = |line: &&str| line.starts_with("    | ") || line.starts_with('✗');
            let log = log(&out);
            let quoted: Vec<&str> = log.lines().filter(quoted).collect();
            let quoted = quoted.join("\n");
            assert_eq!(quoted.matches("***").count(), given, "{log}");
            assert!(!shows_any(quoted.as_bytes(), &wp_cli.passwords()));
        }
    }
}

/// The document with the logins is lost, after a success and after a failure:
/// the log has a command per password in use, and no password.
#[test]
#[ignore]
fn a_lost_document_of_a_setup_says_how_to_log_in_as_root() {
    let _root = root_test_lock();
    if !may_run("a_lost_document_of_a_setup_says_how_to_log_in_as_root") {
        return;
    }
    let site = Site::fresh("json-up-lost-login.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    let args = update_args(&site, &["--setup"]);
    for (fails, resets) in [
        ("", &["test", "non-admin"][..]),
        ("option get", &["test"]),
        ("user create", &["test", "non-admin"]),
        ("core install", &["test"]),
    ] {
        wp_cli.not_installed();
        wp_cli.set("fails", fails);
        let out = into_full_disk(&args);
        assert_eq!(out.status.code(), Some(3), "{fails}: {out:?}");
        let log = log(&out);
        let (_, end) = log.split_once("could not be written").expect("a report");
        let named: Vec<&str> = end
            .lines()
            .filter_map(|line| line.strip_prefix("    # set a new password for "))
            .collect();
        assert_eq!(named, resets, "{fails}: {end}");
        assert!(end.contains("generated passwords are lost"), "{end}");
        for password in wp_cli.passwords() {
            assert!(!log.contains(&password), "{fails}");
        }
    }
}

/// Killed while WP-CLI works: no document. What a repeat answers depends on how
/// far the setup was.
#[test]
#[ignore]
fn repeat_of_a_killed_setup_as_root() {
    let _root = root_test_lock();
    if !may_run("repeat_of_a_killed_setup_as_root") {
        return;
    }
    let site = Site::fresh("json-up-setup-killed.e2sp.test");
    let wp_cli = SimulatedWpCli::install();
    let args = update_args(&site, &["--wp", "--setup"]);
    let kill_at = |command: &str| {
        respawn_static(&site);
        wp_cli.not_installed();
        wp_cli.set("waits", command);
        let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
        let mut killed = Command::new(E2SP);
        killed.args(&args).env("PATH", stubs.path());
        let (status, stdout) = interrupt_when(killed, &SimulatedWpCli::waiting());
        assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
        assert!(stdout.is_empty(), "{stdout:?}");
        SimulatedWpCli::go_on();
    };
    spawn_static(&site);
    // WordPress is there, but not installed: `--wp` has to be left out.
    kill_at("core install");
    let (_, result) = failed(&e2sp(&args), "already_enabled", "unchanged");
    let skipped = [("wordpress", "failed"), ("setup", "skipped")];
    assert_eq!(endings(&result), skipped);
    assert_eq!(wordpress(&result).installed, Some(false));
    let result = updated(&update(&site, &["--setup"]));
    let yes = Some(true);
    assert_eq!(logins(wordpress(&result)), both(yes, yes));

    // It is installed, and nobody has its password.
    kill_at("user create");
    assert_refused(&e2sp(&args), "wordpress_already_installed");
    assert_refused(&update(&site, &["--setup"]), "wordpress_already_installed");
}

/// Asserts that WordPress of `site` accepts exactly the returned password.
fn assert_login_works(site: &Site, url: &str, user: &User) {
    let role = wp(site, &["user", "get", &user.username, "--field=roles"]);
    assert_eq!(String::from_utf8_lossy(&role.stdout).trim_end(), user.role);
    let check = ["user", "check-password", &user.username, &user.password];
    let check = wp(site, &[&check[..], &["--escape-chars"]].concat());
    assert!(check.status.success(), "{}: {check:?}", user.username);
    assert!(can_log_in(site, url, &user.username, &user.password));
    assert!(!can_log_in(site, url, &user.username, "wrong-password"));
}

/// The example of a partial setup in the plan, with the real WordPress: the
/// administrator can log in, and the commands in `details` create the second
/// user with the password in the document. Downloads wordpress.org.
#[test]
#[ignore]
fn update_partial_setup_is_finished_by_hand_as_root() {
    let _root = root_test_lock();
    if !may_run("update_partial_setup_is_finished_by_hand_as_root") {
        return;
    }
    let site = Site::fresh("json-up-partial.e2sp.test");
    spawn_static(&site);
    let out = {
        let _wp_cli = FailingWpCli::install(["user", "create"]);
        update(&site, &["--wp", "--setup"])
    };
    let (error, result) = failed(&out, "wordpress_setup_failed", "partial");
    let url = format!("http://{}", site.0);
    assert_site(&result, &url, "8.5", false);
    let steps = [("wordpress", "changed"), ("setup", "failed")];
    assert_eq!(endings(&result), steps);
    assert_eq!(result.steps[1].code.as_deref(), Some(&*error.code));
    assert_eq!((error.recovery.len(), &error.rollback), (0, &None));
    let wordpress = wordpress(&result);
    assert_eq!(wordpress.installed, Some(true));
    assert_eq!(logins(wordpress), both(Some(true), None));
    generated_passwords(wordpress);
    let [admin, second] = &wordpress.users[..] else {
        panic!("{wordpress:?}");
    };
    assert_login_works(&site, &url, admin);

    let create = |line: &String| line.starts_with("# create user non-admin (");
    let at = error.details.iter().position(create).unwrap();
    let mut finish = Command::new("sh");
    finish.args(["-c", &error.details[at + 1]]);
    let run = finish.env("VALUE", &second.password).output().unwrap();
    assert!(run.status.success(), "{run:?}");
    assert_login_works(&site, &url, second);
    assert_refused(&update(&site, &["--setup"]), "wordpress_already_installed");
}

/// Empties the database of `site` (grants stay) and makes its next `core install` die in the hook
/// `dies_in`, with the real WordPress.
fn break_install(site: &Site, dies_in: &str) {
    let database = format!("wp_{}", site.0.replace(['.', '-'], "_"));
    assert!(Database::sql(&format!("DROP DATABASE {database}")));
    assert!(Database::sql(&format!("CREATE DATABASE {database}")));
    let plugins = format!("/var/www/html/{}/wp-content/mu-plugins", site.0);
    std::fs::create_dir_all(&plugins).unwrap();
    let plugin = format!(
        "<?php add_action('{dies_in}', function () {{ fwrite(STDERR, \"Error: injected\\n\"); exit(1); }});"
    );
    std::fs::write(format!("{plugins}/dies.php"), plugin).unwrap();
}

/// The cause is fixed, but `site` counts as installed.
fn assert_repeat_is_refused(site: &Site) {
    std::fs::remove_dir_all(format!("/var/www/html/{}/wp-content/mu-plugins", site.0)).unwrap();
    assert_refused(&update(site, &["--setup"]), "wordpress_already_installed");
}

/// Runs the commands in `text` that complete the administrator, as they are, with
/// `password`. The one for the roles must work. Returns whether each other one did.
fn complete_admin(text: &str, password: &str) -> [bool; 2] {
    let run = |comment: &str| {
        let mut lines = text.lines().map(str::trim_start);
        lines.find(|line| line.starts_with(comment)).expect(comment);
        let command = lines.next().unwrap();
        assert!(!command.contains(password), "{command}");
        let mut shell = Command::new("sh");
        shell.args(["-c", command]).env("VALUE", password);
        shell.output().unwrap().status.success()
    };
    assert!(run("# restore the roles of WordPress"));
    [
        run("# create user test (reads the password"),
        run("# set role of user test"),
    ]
}

/// `core install` dies before WordPress has roles, its administrator, before the
/// administrator has its role, or when all is done: a repeat is refused, and the
/// login of the first run works, at the latest after the commands it named. With
/// the real WordPress; downloads wordpress.org.
#[test]
#[ignore]
fn update_half_installed_administrator_is_completed_by_hand_as_root() {
    let _root = root_test_lock();
    if !may_run("update_half_installed_administrator_is_completed_by_hand_as_root") {
        return;
    }
    let site = Site::fresh("json-up-half.e2sp.test");
    spawn_static(&site);
    updated(&update(&site, &["--wp"]));
    let url = format!("http://{}", site.0);
    let role = || {
        let role = wp(&site, &["user", "get", "test", "--field=roles"]);
        String::from_utf8_lossy(&role.stdout).trim_end().to_string()
    };
    let cases = [
        // There are no roles yet either.
        ("pre_update_option_wp_user_roles", "", [true, true]),
        ("update_option_blogname", "", [true, true]),
        ("user_register", "subscriber", [false, true]),
        ("wp_install", "administrator", [false, true]),
    ];
    for (dies_in, left, works) in cases {
        break_install(&site, dies_in);
        let out = update(&site, &["--setup"]);
        let (error, result) = failed(&out, "wordpress_setup_failed", "partial");
        let wordpress = wordpress(&result);
        assert_eq!(wordpress.installed, None);
        assert_eq!(logins(wordpress), both(None, Some(false)));
        assert_repeat_is_refused(&site);
        assert_eq!(role(), left, "{dies_in}");
        let admin = &wordpress.users[0];
        let details = error.details.join("\n");
        assert_eq!(complete_admin(&details, &admin.password), works);
        assert_login_works(&site, &url, admin);
    }

    // Without `--json` the password is shown, as nobody else has it.
    for (dies_in, _, works) in cases {
        break_install(&site, dies_in);
        let out = e2sp(&["update", site.0, "--setup"]);
        assert_eq!(out.status.code(), Some(1));
        assert_repeat_is_refused(&site);
        let log = log(&out);
        let password = log.lines().find_map(|l| l.strip_prefix("  Password: "));
        let (password, _) = password.unwrap().split_once("  (generated").unwrap();
        assert_eq!(complete_admin(&log, password), works, "{dies_in}");
        assert!(can_log_in(&site, &url, "test", password), "{dies_in}");
        assert_eq!(role(), "administrator");
    }

    // The document is lost, and there is no user whose password could be set.
    break_install(&site, "update_option_blogname");
    let out = into_full_disk(&update_args(&site, &["--setup"]));
    assert_eq!(out.status.code(), Some(3));
    assert_repeat_is_refused(&site);
    let log = log(&out);
    assert!(log.contains("If the user is missing"), "{log}");
    let password = "New-pass-word-1";
    assert_eq!(complete_admin(&log, password), [true, true]);
    assert!(can_log_in(&site, &url, "test", password));
    assert_eq!(role(), "administrator");
}

/// The name of the database of `site`.
fn database_of(site: &Site) -> String {
    format!("wp_{}", site.0.replace(['.', '-'], "_"))
}

/// Runs `sql` in the database of `site`.
fn sql_in(site: &Site, sql: &str) {
    assert!(Database::sql(&format!("USE {}; {sql}", database_of(site))));
}

/// Gives `site` an empty database and interrupts `update --setup` right before
/// its `core install` runs the first query with `sql` in it, with the real
/// WordPress.
fn interrupt_before(site: &Site, sql: &str) {
    const HANGS: &str = "/tmp/e2sp-test-install-hangs";
    let _ = std::fs::remove_file(HANGS);
    sql_in(
        site,
        &format!("DROP DATABASE {0}; CREATE DATABASE {0}", database_of(site)),
    );
    let plugins = format!("/var/www/html/{}/wp-content/mu-plugins", site.0);
    std::fs::create_dir_all(&plugins).unwrap();
    let plugin = format!(
        "<?php add_filter('query', function ($sql) {{ if (str_contains($sql, '{sql}')) {{ touch('{HANGS}'); sleep(60); }} return $sql; }});"
    );
    std::fs::write(format!("{plugins}/hangs.php"), plugin).unwrap();
    let mut killed = Command::new(E2SP);
    killed.args(update_args(site, &["--setup"]));
    let (status, stdout) = interrupt_when(killed, Path::new(HANGS));
    assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
    assert!(stdout.is_empty(), "{stdout:?}");
    std::fs::remove_file(HANGS).unwrap();
    std::fs::remove_dir_all(plugins).unwrap();
}

/// The error of `update <site> --setup <flags>`, which must refuse because the
/// installation is incomplete. Without `--json` the text is the same.
fn incomplete(site: &Site, flags: &[&str]) -> ErrorObject {
    let flags = [&["--setup"], flags].concat();
    let document = document(&update(site, &flags));
    assert_eq!(document.result, None);
    let error = document.error.expect("error");
    assert_eq!(error.code, "wordpress_incomplete", "{error:?}");
    let human = e2sp(&[&["update", site.0], &flags[..]].concat());
    assert_eq!(human.status.code(), Some(1));
    for line in error.details.iter().chain([&error.message]) {
        assert!(log(&human).contains(line), "{line}");
    }
    error
}

/// `core install` is interrupted before WordPress has its options table: nothing
/// but `recovery`, run as given, helps; then both logins work. As soon as
/// something could be lost, or another site may use the database, a person must
/// look. With the real WordPress; downloads wordpress.org.
#[test]
#[ignore]
fn update_setup_after_an_interrupted_install_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_after_an_interrupted_install_as_root") {
        return;
    }
    let site = Site::fresh("json-up-cut.e2sp.test");
    let other = Site::fresh("json-up-cut-other.e2sp.test");
    spawn_static(&site);
    updated(&update(&site, &["--wp"]));
    interrupt_before(&site, "CREATE TABLE wp_options");

    let reset = " db reset --yes --defaults";
    let config = format!("/etc/nginx/conf.d/{}.conf", site.0);
    let before = std::fs::read_to_string(&config).unwrap();
    for flags in [&[][..], &["--php", "8.3"], &["--ssl"], &["--wp"]] {
        let error = incomplete(&site, flags);
        assert_eq!(error.recovery.len(), 1, "{error:?}");
        assert!(error.recovery[0].ends_with(reset), "{error:?}");
        assert!(error.details[1].ends_with(reset), "{error:?}");
    }
    assert_eq!(std::fs::read_to_string(&config).unwrap(), before);

    // Each of these is enough to keep the command out of `recovery`.
    let a_person_must_look = |why: &str| {
        let error = incomplete(&site, &[]);
        assert!(error.recovery.is_empty(), "{error:?}");
        assert!(error.details[0].contains(why), "{error:?}");
        assert!(error.details[1].contains("everything"), "{error:?}");
    };
    sql_in(&site, "INSERT INTO wp_users (user_login) VALUES ('a')");
    a_person_must_look("there is data in the tables");
    sql_in(&site, "DELETE FROM wp_users; CREATE TABLE shop (id INT)");
    a_person_must_look("tables or views");
    sql_in(
        &site,
        "DROP TABLE shop, wp_links; CREATE VIEW wp_links AS SELECT 1 AS a",
    );
    a_person_must_look("tables or views");
    sql_in(&site, "DROP VIEW wp_links");
    // The reset would delete these too.
    for (create, drop) in [
        ("PROCEDURE keep() SELECT 1", "PROCEDURE keep"),
        (
            "FUNCTION keep() RETURNS INT DETERMINISTIC RETURN 1",
            "FUNCTION keep",
        ),
        (
            "EVENT keep ON SCHEDULE EVERY 1 YEAR DO SELECT 1",
            "EVENT keep",
        ),
        (
            "TRIGGER keep BEFORE INSERT ON wp_users FOR EACH ROW SET NEW.user_login = ''",
            "TRIGGER keep",
        ),
    ] {
        sql_in(&site, &format!("CREATE {create}"));
        a_person_must_look("routines, events or triggers");
        sql_in(&site, &format!("DROP {drop}"));
    }
    // Nor can anybody tell if the account of the site may not see them.
    let on_database = format!("ON `{}`.*", database_of(&site));
    for right in ["EXECUTE", "EVENT", "TRIGGER"] {
        sql_in(
            &site,
            &format!("REVOKE {right} {on_database} FROM wordpress@localhost"),
        );
        a_person_must_look("than its user can see");
        sql_in(
            &site,
            &format!("GRANT {right} {on_database} TO wordpress@localhost"),
        );
    }
    // Nor by the rights of another account whose name differs only in case.
    let hidden = "EXECUTE, EVENT, TRIGGER";
    sql_in(
        &site,
        &format!(
            "REVOKE {hidden} {on_database} FROM wordpress@localhost; \
             GRANT SELECT ON mysql.* TO wordpress@localhost; \
             CREATE USER WORDPRESS@localhost; GRANT ALL {on_database} TO WORDPRESS@localhost"
        ),
    );
    a_person_must_look("than its user can see");
    sql_in(
        &site,
        &format!(
            "DROP USER WORDPRESS@localhost; REVOKE SELECT ON mysql.* FROM wordpress@localhost; \
             GRANT {hidden} {on_database} TO wordpress@localhost"
        ),
    );
    // The names in grants are patterns. A weaker one may be the one that counts.
    sql_in(&site, "GRANT SELECT ON `wp_%`.* TO wordpress@localhost");
    a_person_must_look("than its user can see");
    sql_in(&site, "REVOKE SELECT ON `wp_%`.* FROM wordpress@localhost");
    // With `_` escaped it is still the grant for this database.
    let escaped = format!("ON `{}`.*", database_of(&site).replace('_', "\\_"));
    let regrant = |from: &str, to: &str| {
        let revoke = format!("REVOKE ALL PRIVILEGES {from} FROM wordpress@localhost");
        let grant = format!("GRANT ALL PRIVILEGES {to} TO wordpress@localhost");
        sql_in(&site, &format!("{revoke}; {grant}"));
    };
    regrant(&on_database, &escaped);
    assert_eq!(incomplete(&site, &[]).recovery.len(), 1);
    regrant(&escaped, &on_database);
    // With rights on some tables only, the others are hidden too.
    sql_in(
        &site,
        &format!(
            "CREATE TABLE shop (id INT); REVOKE ALL PRIVILEGES {on_database} FROM wordpress@localhost; \
             GRANT ALL ON wp_users TO wordpress@localhost; GRANT ALL ON wp_usermeta TO wordpress@localhost"
        ),
    );
    a_person_must_look("than its user can see");
    sql_in(
        &site,
        &format!(
            "DROP TABLE shop; REVOKE ALL ON wp_users FROM wordpress@localhost; \
             REVOKE ALL ON wp_usermeta FROM wordpress@localhost; \
             GRANT ALL PRIVILEGES {on_database} TO wordpress@localhost"
        ),
    );
    let root = format!("/var/www/html/{}", other.0);
    std::fs::create_dir(&root).unwrap();
    let names_it = format!("<?php define('DB_NAME', '{}');", database_of(&site));
    std::fs::write(format!("{root}/wp-config.php"), names_it).unwrap();
    a_person_must_look(other.0);
    std::fs::remove_dir_all(&root).unwrap();
    {
        // Another name, but the same database name.
        let name = "json-up.cut.e2sp.test";
        let server = format!("server {{ listen 80; server_name {name}; }}\n");
        let _config = TestFile::create(format!("/etc/nginx/conf.d/{name}.conf"), &server);
        a_person_must_look(name);
    }

    recover(&incomplete(&site, &[]));
    let result = updated(&update(&site, &["--setup"]));
    let url = format!("http://{}", site.0);
    for user in &wordpress(&result).users {
        assert_login_works(&site, &url, user);
    }
    assert_eq!(logins(wordpress(&result)), both(Some(true), Some(true)));
}

/// `core install` is interrupted when WordPress has its options table, but no
/// address in it. An empty one changes nothing: `recovery` helps. With a row, here
/// the `cron` of WordPress itself, a person must look. With the real WordPress;
/// downloads wordpress.org.
#[test]
#[ignore]
fn update_setup_after_an_interrupted_install_with_options_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_after_an_interrupted_install_with_options_as_root") {
        return;
    }
    let site = Site::fresh("json-up-cut-late.e2sp.test");
    spawn_static(&site);
    updated(&update(&site, &["--wp"]));
    let option_names = || {
        let sql = "SELECT option_name FROM wp_options";
        let names = wp(
            &site,
            &["db", "query", sql, "--skip-column-names", "--defaults"],
        );
        assert!(names.status.success(), "{names:?}");
        String::from_utf8(names.stdout).unwrap()
    };

    interrupt_before(&site, "INSERT INTO wp_options (option_name");
    assert_eq!(option_names(), "cron\n");
    let error = incomplete(&site, &[]);
    assert!(error.recovery.is_empty(), "{error:?}");
    assert!(error.details[0].contains("there is data in the tables"));

    interrupt_before(&site, "CREATE TABLE wp_postmeta");
    assert_eq!(option_names(), "");
    let error = incomplete(&site, &[]);
    assert_eq!(error.recovery.len(), 1, "{error:?}");
    recover(&error);
    let result = updated(&update(&site, &["--setup"]));
    let url = format!("http://{}", site.0);
    for user in &wordpress(&result).users {
        assert_login_works(&site, &url, user);
    }
    assert_eq!(logins(wordpress(&result)), both(Some(true), Some(true)));
}

/// The tables appear after the check before the steps: the check right before
/// `core install` says the same, and nothing is lost by its `recovery` either.
#[test]
#[ignore]
fn update_setup_finds_an_interrupted_install_late_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_finds_an_interrupted_install_late_as_root") {
        return;
    }
    let site = Site::fresh("json-up-late.e2sp.test");
    spawn_static(&site);
    updated(&update(&site, &["--wp"]));
    let create = format!(
        "mysql {} -e 'CREATE TABLE wp_users (id INT)'",
        database_of(&site)
    );
    let args = update_args(&site, &["--php", "8.3", "--setup"]);
    let out = Stubs::nginx("-s reload", 1, &create).e2sp(&args);
    let (error, result) = failed(&out, "wordpress_incomplete", "partial");
    assert_eq!(endings(&result), [("php", "changed"), ("setup", "failed")]);
    assert_eq!(wordpress(&result).installed, None);
    assert_eq!(wordpress(&result).users, []);
    assert_eq!(error.recovery.len(), 1, "{error:?}");
    let then = format!("Then run: sudo e2sp update {} --setup", site.0);
    assert_eq!(error.details.last(), Some(&then));
    recover(&error);
    let result = updated(&update(&site, &["--setup"]));
    assert_eq!(logins(wordpress(&result)), both(Some(true), Some(true)));
}

/// All flags together, with the real WordPress: both logins work over HTTPS.
/// Downloads wordpress.org.
#[test]
#[ignore]
fn update_setup_returns_working_logins_as_root() {
    let _root = root_test_lock();
    if !may_run("update_setup_returns_working_logins_as_root") {
        return;
    }
    let site = Site::fresh("json-up-logins.e2sp.test");
    spawn_static(&site);
    let result = updated(&update(
        &site,
        &["--php", "8.3", "--wp", "--ssl", "--setup"],
    ));
    let url = format!("https://{}", site.0);
    assert_site(&result, &url, "8.3", true);
    let wordpress = wordpress(&result);
    assert_eq!(logins(wordpress), both(Some(true), Some(true)));
    generated_passwords(wordpress);
    for user in &wordpress.users {
        assert_login_works(&site, &url, user);
    }
}
