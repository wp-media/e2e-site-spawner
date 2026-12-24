//! `activate --json` and `deactivate --json` (`docs/plans/json-output.md`,
//! J4.1): what a program gets on stdout for each way they can end.
//!
//! Every document goes through the strict reader in `support/json.rs`. Most are
//! also compared byte for byte, together with the log, with
//! `tests/golden/json/toggle/<case>.{stdout,stderr}` (rules: `support/golden.rs`).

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
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;

use golden::{directory_problems, golden_test};
use json::{Document, ErrorObject, ListResult, RollbackStep, ToggleResult};
use spawn_env::*;
use support::{
    CHALLENGE_ROOT, e2e_image_or_skip, fake_acme_or_skip, root_test_lock, wait_for_pending_reloads,
};

/// Both commands, in an order that starts with an active site.
const COMMANDS: [&str; 2] = ["deactivate", "activate"];

/// Makes nginx load the configuration as it is.
const RELOAD: &str = "nginx -t && nginx -s reload";

/// The golden files (see `golden_dir` in `human_golden.rs`).
fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/json/toggle")
}

/// Runs `e2sp <command> <site> --json`.
fn toggle(command: &str, site: &str) -> Output {
    e2sp(&[command, site, "--json"])
}

/// Parses the document of a `command` that got past the command line.
fn document(command: &str, out: &Output) -> Document<ToggleResult> {
    let document: Document<ToggleResult> = json::document(out);
    assert_eq!(document.command.as_deref(), Some(command));
    document
}

/// The result `command` must have for `site`.
fn result(site: &str, active: Option<bool>, changed: bool) -> ToggleResult {
    ToggleResult {
        site: site.to_string(),
        exists: active.is_some(),
        active,
        changed,
    }
}

/// Asserts that `command` worked, or had nothing to do, with `expected`.
fn assert_done(command: &str, out: &Output, expected: ToggleResult) {
    let document = document(command, out);
    assert!(document.ok && document.warnings.is_empty());
    assert_eq!(document.result, Some(expected));
}

/// Asserts that `command` failed with `code` and `state`. Its message is in the
/// log too.
fn failed(
    command: &str,
    out: &Output,
    code: &str,
    state: &str,
) -> (ErrorObject, Option<ToggleResult>) {
    let document = document(command, out);
    let error = document.error.expect("error");
    assert_eq!((&*error.code, &*error.state), (code, state), "{error:?}");
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains(&error.message), "{log}");
    (error, document.result)
}

/// Asserts a refusal with `code` before the first change.
fn assert_refused(command: &str, out: &Output, code: &str) {
    let (error, result) = failed(command, out, code, "unchanged");
    assert_eq!((error.recovery.len(), result), (0, None));
    assert_eq!(error.rollback, None);
}

// ===== Without root =====

/// Every golden file belongs to exactly one case of this file.
#[test]
fn golden_directory_matches_the_cases() {
    let problems = directory_problems(&golden_dir(), include_str!("json_toggle.rs"));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A field that is missing or unknown must fail the strict reader.
#[test]
fn strict_reader_refuses_missing_and_unknown_fields() {
    let valid = serde_json::json!({"site": "a", "exists": false, "active": null, "changed": false});
    let accepted =
        |value: &serde_json::Value| serde_json::from_value::<ToggleResult>(value.clone()).is_ok();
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
    for command in COMMANDS {
        let args = [command, "toggle.e2sp.test", "--json"];
        let document = document(command, &e2sp_coloured(&args));
        let error = document.error.expect("error");
        assert_eq!((&*error.code, &*error.state), ("not_root", "unchanged"));
        assert_eq!(document.result, None);
        assert_eq!(into_full_disk(&args).status.code(), Some(3));
    }
}

#[test]
fn usage_errors_are_documents() {
    for command in COMMANDS {
        for args in [
            &["--json"][..],
            &["toggle.e2sp.test", "--json=yes"],
            &["toggle.e2sp.test", "--json", "--force"],
        ] {
            let out = e2sp(&[&[command], args].concat());
            let document: Document<ToggleResult> = json::document(&out);
            assert_eq!(document.error.unwrap().code, "usage", "{args:?}");
        }
    }
}

// ===== Tools of the root tests =====

/// [`e2e_image_or_skip`]: the tests replace programs and break nginx's
/// configuration for a moment.
fn image_or_skip(test: &str) -> bool {
    e2e_image_or_skip(test, "it breaks the nginx configuration of the host")
}

/// Path of the active config of `site`.
fn active_config(site: &str) -> String {
    format!("{CONF_D}/{site}.conf")
}

/// Path of the deactivated config of `site`.
fn deactivated_config(site: &str) -> String {
    format!("{CONF_D}/{site}.conf.deactivated")
}

/// The page [`spawn_static`] adds to a site.
const PAGE: &str = "toggle.txt";

/// Creates the static site `name` with a page that names it.
fn spawn_static(name: &'static str) -> Site {
    let site = Site::fresh(name);
    let spawned = e2sp(&["spawn", name, "--no-wp"]);
    assert!(spawned.status.success(), "{spawned:?}");
    std::fs::write(format!("/var/www/html/{name}/{PAGE}"), name).unwrap();
    assert_served(name, true);
    site
}

/// Asserts that nginx serves `site`, or stops to. Waits for it: a reload takes
/// effect a moment after the command.
fn assert_served(site: &str, expected: bool) {
    let host = format!("Host: {site}");
    let page = format!("http://127.0.0.1/{PAGE}");
    let served = || {
        let out = Command::new("curl")
            .args(["-s", "-H", &host, &page])
            .output();
        out.unwrap().stdout == site.as_bytes()
    };
    let started = Instant::now();
    while served() != expected {
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(10), "{site}: not {expected}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether `nginx -t` accepts the configuration.
fn nginx_is_valid() -> bool {
    let check = Command::new("nginx").arg("-t").output();
    check.unwrap().status.success()
}

/// Runs the commands of `error.recovery` as they are; each must work.
fn recover(error: &ErrorObject) {
    for command in &error.recovery {
        let run = Command::new("sh").args(["-c", command]).output().unwrap();
        assert!(run.status.success(), "{command}: {run:?}");
    }
}

/// Asserts which of its two configs `site` has, and that it still holds
/// `content`.
fn assert_config(site: &str, active: bool, content: &str) {
    let paths = [active_config(site), deactivated_config(site)];
    let [present, absent] = if active {
        paths
    } else {
        let [first, second] = paths;
        [second, first]
    };
    assert_eq!(std::fs::read_to_string(present).unwrap(), content);
    assert!(!Path::new(&absent).exists(), "{absent}");
}

/// The rollback step of the config.
fn config_step(ok: bool, message: Option<&str>) -> RollbackStep {
    RollbackStep {
        step: "nginx_config".to_string(),
        ok,
        message: message.map(str::to_string),
    }
}

/// What `list --json` says about `site`: `active`, or `None` if it is not
/// there.
fn listed(site: &str) -> Option<bool> {
    let list: Document<ListResult> = json::document(&e2sp(&["list", "--json"]));
    let sites = list.result.unwrap().sites;
    sites.iter().find(|s| s.name == site).map(|s| s.active)
}

// ===== As root =====

/// Both commands on a site in either state, and on an unknown one.
#[test]
#[ignore]
fn toggle_reports_every_state_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("toggle_reports_every_state_as_root") {
        return;
    }
    let guard = spawn_static("toggle.e2sp.test");
    let site = guard.0;
    let config = std::fs::read_to_string(active_config(site)).unwrap();
    let unknown = "toggle-none.e2sp.test";
    golden_test(&golden_dir(), E2SP, |golden| {
        let [off, on] = COMMANDS;
        let out = toggle(on, site);
        golden.check("activate-unchanged", 0, &out);
        assert_done(on, &out, result(site, Some(true), false));

        let out = toggle(off, site);
        golden.check("deactivate", 0, &out);
        assert_done(off, &out, result(site, Some(false), true));
        assert_config(site, false, &config);
        assert_eq!(listed(site), Some(false));
        assert_served(site, false);

        let out = toggle(off, site);
        golden.check("deactivate-unchanged", 0, &out);
        assert_done(off, &out, result(site, Some(false), false));

        // The name is case-insensitive; the document has the stored one.
        let out = toggle(on, "Toggle.E2SP.test");
        golden.check("activate", 0, &out);
        assert_done(on, &out, result(site, Some(true), true));
        assert_config(site, true, &config);
        assert_eq!(listed(site), Some(true));
        assert_served(site, true);

        let out = toggle(off, unknown);
        golden.check("deactivate-unknown", 0, &out);
        assert_done(off, &out, result(unknown, None, false));
        let out = toggle(on, unknown);
        golden.check("activate-unknown", 1, &out);
        assert_refused(on, &out, "site_not_found");
    });
}

/// Every refusal, for both commands: nothing is renamed, `result` is `null`.
#[test]
#[ignore]
fn toggle_refusals_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("toggle_refusals_as_root") {
        return;
    }
    let site = spawn_static("toggle-no.e2sp.test");
    let config = std::fs::read_to_string(active_config(site.0)).unwrap();
    let other = "toggle-hand.e2sp.test";
    for command in COMMANDS {
        let nginx = Stubs::nginx("-t", 1, NGINX_FAILS);
        let invalid = nginx.e2sp(&[command, site.0, "--json"]);
        assert_refused(command, &invalid, "nginx_invalid");
        for name in ["toggle_no.e2sp.test", "../toggle", ""] {
            assert_refused(command, &toggle(command, name), "invalid_site_name");
        }
        let _other_case = TestFile::create(active_config("Toggle-Hand.e2sp.test"), "server {}\n");
        assert_refused(command, &toggle(command, other), "name_conflict");
    }
    golden_test(&golden_dir(), E2SP, |golden| {
        {
            let _twin = TestFile::create(deactivated_config(site.0), &config);
            let out = toggle("deactivate", site.0);
            golden.check("deactivate-both-configs", 1, &out);
            assert_refused("deactivate", &out, "target_exists");
            let out = toggle("activate", site.0);
            golden.check("activate-both-configs", 1, &out);
            assert_refused("activate", &out, "target_exists");
        }
        {
            let _by_hand = TestFile::create(active_config(other), "server {}\n");
            let out = toggle("deactivate", other);
            golden.check("deactivate-unmanaged", 1, &out);
            assert_refused("deactivate", &out, "site_not_managed");
        }
        let _by_hand = TestFile::create(deactivated_config(other), "server {}\n");
        let out = toggle("activate", other);
        golden.check("activate-unmanaged", 1, &out);
        assert_refused("activate", &out, "site_not_managed");
    });
    {
        // A symlink to a managed config is not the site's own.
        let link = deactivated_config(other);
        std::os::unix::fs::symlink(active_config(site.0), &link).unwrap();
        let _link = TestFile(link.into());
        assert_refused("activate", &toggle("activate", other), "site_not_managed");
    }
    assert_config(site.0, true, &config);
    assert_served(site.0, true);
}

/// The rename itself fails: nothing changed, and `result` says so.
#[test]
#[ignore]
fn toggle_rename_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("toggle_rename_fails_as_root") {
        return;
    }
    let site = spawn_static("toggle-stuck.e2sp.test");
    let config = std::fs::read_to_string(active_config(site.0)).unwrap();
    for (command, active) in COMMANDS.into_iter().zip([true, false]) {
        {
            let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
            let _read_only = TestMode::set(CONF_D, 0o555);
            let out = e2sp_limited(&WITHOUT_DAC, &[command, site.0, "--json"], &[]);
            let (error, found) = failed(command, &out, "filesystem_failed", "unchanged");
            assert_eq!(found, Some(result(site.0, Some(active), false)));
            assert!(error.recovery.is_empty());
        }
        assert_config(site.0, active, &config);
        assert!(toggle(command, site.0).status.success());
    }
}

/// nginx refuses one reload: the config is renamed, and `recovery` finishes the
/// job. If the document is lost, the log has the command.
#[test]
#[ignore]
fn toggle_reload_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("toggle_reload_fails_as_root") {
        return;
    }
    let site = spawn_static("toggle-reload.e2sp.test");
    let args = |command| [command, site.0, "--json"];
    let refuse = |command| {
        wait_for_pending_reloads();
        Stubs::nginx("-s reload", 1, NGINX_FAILS).e2sp(&args(command))
    };
    let finish = |command, out: &Output, active| {
        let (error, found) = failed(command, out, "nginx_reload_failed", "partial");
        assert_eq!(found, Some(result(site.0, Some(active), true)));
        assert_eq!(error.details[0], "| nginx: injected");
        assert_eq!(error.rollback, None);
        assert_eq!(error.recovery, [RELOAD]);
        assert!(!String::from_utf8_lossy(&out.stderr).contains('✓'));
        assert_eq!(listed(site.0), Some(active));
        assert_served(site.0, !active);
        recover(&error);
        assert_served(site.0, active);
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = refuse("deactivate");
        golden.check("deactivate-reload-fails", 1, &out);
        finish("deactivate", &out, false);
        let out = refuse("activate");
        golden.check("activate-reload-fails", 1, &out);
        finish("activate", &out, true);
    });

    let stubs = Stubs::nginx("-s reload", 1, NGINX_FAILS);
    let lost = run_into(&args("deactivate"), &[("PATH", &stubs.path())], full_disk());
    assert_eq!(lost.status.code(), Some(3));
    let log = String::from_utf8(lost.stderr).unwrap();
    let end = format!("as root, in this order:\n    {RELOAD}\n");
    assert!(log.ends_with(&end), "{log}");
    assert_eq!(listed(site.0), Some(false));
}

/// The rename breaks nginx's configuration, for real: it is undone, nginx goes
/// on as before, could start again, and e2sp still works.
#[test]
#[ignore]
fn toggle_that_breaks_nginx_is_undone_as_root() {
    let _root = root_test_lock();
    let test = "toggle_that_breaks_nginx_is_undone_as_root";
    if !image_or_skip(test) {
        return;
    }
    let site = spawn_static("toggle-broken.e2sp.test");
    // The template ends without a newline, maybe in a comment.
    let append = |path: String, line: &str| {
        let content = format!("{}\n{line}", std::fs::read_to_string(&path).unwrap());
        std::fs::write(path, &content).unwrap();
        content
    };
    let undone = |command, was_active: bool, content: &str, cause: &str| {
        let out = toggle(command, site.0);
        let (error, found) = failed(command, &out, "nginx_config_failed", "rolled_back");
        assert_eq!(found, Some(result(site.0, Some(was_active), false)));
        let details = error.details.join("\n");
        assert!(details.contains(cause), "{details}");
        assert!(error.recovery.is_empty());
        assert_eq!(error.rollback, Some(vec![config_step(true, None)]));
        assert!(!String::from_utf8_lossy(&out.stderr).contains('✓'));
        assert!(nginx_is_valid());
        assert_config(site.0, was_active, content);
        assert_served(site.0, was_active);
    };

    // Another config needs what the site's config defines. `nginx -s reload`
    // notices a missing log format, but not a missing zone.
    for (definition, use_it) in [
        (
            "log_format toggle_e2sp $status;\n",
            "access_log /dev/null toggle_e2sp;",
        ),
        (
            "limit_req_zone $binary_remote_addr zone=toggle_e2sp:1m rate=1r/s;\n",
            "limit_req zone=toggle_e2sp;",
        ),
    ] {
        let content = append(active_config(site.0), definition);
        let needs_it =
            format!("server {{ listen 80; server_name toggle-needs.e2sp.test; {use_it} }}\n");
        let _needs_it = TestFile::create(active_config("toggle-needs.e2sp.test"), &needs_it);
        undone("deactivate", true, &content, "toggle_e2sp");
    }
    assert!(toggle("deactivate", site.0).status.success());
    // Else nginx may read the config only after the next change to it.
    assert_served(site.0, false);
    // Something the site's config needs is gone since.
    let content = append(
        deactivated_config(site.0),
        "include /nonexistent/toggle.conf;\n",
    );
    undone("activate", false, &content, "/nonexistent/toggle.conf");

    // The documents, with a wording of nginx that no version changes.
    std::fs::write(
        deactivated_config(site.0),
        content.replace("include /nonexistent/toggle.conf;\n", ""),
    )
    .unwrap();
    let breaks = |command| {
        let nginx = Stubs::nginx("-t", 2, NGINX_FAILS);
        nginx.e2sp(&[command, site.0, "--json"])
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        golden.check("activate-breaks-nginx", 1, &breaks("activate"));
        assert!(toggle("activate", site.0).status.success());
        golden.check("deactivate-breaks-nginx", 1, &breaks("deactivate"));
    });
}

/// The rename breaks nginx and cannot be undone: `partial`, and `recovery`, run
/// as given, brings the old name back.
#[test]
#[ignore]
fn toggle_whose_undo_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("toggle_whose_undo_fails_as_root") {
        return;
    }
    let site = spawn_static("toggle-undo.e2sp.test");
    let config = std::fs::read_to_string(active_config(site.0)).unwrap();
    let stuck = |command| {
        // Restores the mode the script changes.
        let _conf_d = TestMode::set(CONF_D, 0o755);
        let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
        let fail = format!("{{ chmod 0555 {CONF_D}; echo 'nginx: injected' >&2; false; }}");
        let nginx = Stubs::nginx("-t", 2, &fail);
        let args = [command, site.0, "--json"];
        e2sp_limited(&WITHOUT_DAC, &args, &[("PATH", &nginx.path())])
    };
    let recovered = |command, out: &Output, was_active: bool| {
        let (error, found) = failed(command, out, "nginx_config_failed", "partial");
        assert_eq!(found, Some(result(site.0, Some(!was_active), true)));
        let cause = "The change could not be undone: Permission denied (os error 13)";
        assert_eq!(error.rollback, Some(vec![config_step(false, Some(cause))]));
        assert_config(site.0, !was_active, &config);
        assert_eq!(error.recovery.len(), 2);
        recover(&error);
        assert_config(site.0, was_active, &config);
        assert_served(site.0, was_active);
    };
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = stuck("deactivate");
        golden.check("deactivate-undo-fails", 1, &out);
        recovered("deactivate", &out, true);
        assert!(toggle("deactivate", site.0).status.success());
        assert_served(site.0, false);
        let out = stuck("activate");
        golden.check("activate-undo-fails", 1, &out);
        recovered("activate", &out, false);
    });
}

/// nginx prints colours, control characters, broken UTF-8, something that looks
/// like the document, and more than e2sp keeps: the document stays valid, clean
/// and small.
#[test]
#[ignore]
fn hostile_nginx_output_cannot_break_the_document_as_root() {
    let _root = root_test_lock();
    let test = "hostile_nginx_output_cannot_break_the_document_as_root";
    if !image_or_skip(test) {
        return;
    }
    let site = spawn_static("toggle-hostile.e2sp.test");
    let print = r#"{ printf '\033[31mred\033[0m \000\377\376 \033]0;title\007 \302\233 \342\200\256 \342\200\250 "\\\n'
printf '{"schema_version":1,"ok":true,"result":{"site":"evil"},"error":null}\n'
head -c 3000000 /dev/zero | tr '\000' A; }"#;
    let nginx = Stubs::nginx(
        "-s reload",
        1,
        &format!("{{ {print}; {print} >&2; false; }}"),
    );
    let out = nginx.e2sp(&["deactivate", site.0, "--json"]);
    let document = document("deactivate", &out);
    let error = document.error.expect("error");
    assert_eq!(
        (&*error.code, &*error.state),
        ("nginx_reload_failed", "partial")
    );
    assert_eq!(document.result, Some(result(site.0, Some(false), true)));
    assert!(error.details.iter().any(|line| line.contains("evil")));
    assert_eq!(error.recovery, [RELOAD]);
    assert!(out.stdout.len() < 200_000, "{} bytes", out.stdout.len());
}

/// Ctrl-C while nginx hangs: no document, although the config is renamed.
#[test]
#[ignore]
fn sigint_leaves_stdout_empty_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("sigint_leaves_stdout_empty_as_root") {
        return;
    }
    let site = spawn_static("toggle-sigint.e2sp.test");
    let nginx = Stubs::nginx("-s reload", 1, ": > \"$dir/hangs\"; exec sleep 600");
    let mut command = Command::new(E2SP);
    command.args(["deactivate", site.0, "--json"]);
    command.env("PATH", nginx.path());
    let (status, stdout) = interrupt_when(command, &nginx.0.path().join("hangs"));
    assert_eq!(status.signal(), Some(Signal::SIGINT as i32));
    assert!(stdout.is_empty(), "{stdout:?}");
    assert_eq!(listed(site.0), Some(false));
}

/// Runs `command` until its reload, which never reaches nginx: `kill` ends it
/// there, else the reload fails. The config is renamed and nginx does not know.
fn renamed_only(command: &str, site: &Site, kill: bool) {
    if kill {
        let stubs = Stubs::hanging_reload();
        let mut e2sp = Command::new(E2SP);
        e2sp.args([command, site.0, "--json"])
            .env("PATH", stubs.path());
        let (status, stdout) = interrupt_when(e2sp, &stubs.0.path().join("hangs"));
        assert!(!status.success() && stdout.is_empty(), "{status:?}");
    } else {
        wait_for_pending_reloads();
        let nginx = Stubs::nginx("-s reload", 1, NGINX_FAILS);
        let out = nginx.e2sp(&[command, site.0, "--json"]);
        failed(command, &out, "nginx_reload_failed", "partial");
    }
    let active = command == "activate";
    assert_eq!(listed(site.0), Some(active));
    assert_served(site.0, !active);
}

/// A run that ended between its rename and nginx's reload, killed or not: the
/// repeat finds the config in place, but reports success only once nginx follows.
#[test]
#[ignore]
fn repeat_of_an_unfinished_toggle_reaches_nginx_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("repeat_of_an_unfinished_toggle_reaches_nginx_as_root") {
        return;
    }
    let site = spawn_static("toggle-again.e2sp.test");
    for kill in [true, false] {
        for (command, active) in COMMANDS.into_iter().zip([false, true]) {
            renamed_only(command, &site, kill);
            let out = toggle(command, site.0);
            assert_done(command, &out, result(site.0, Some(active), false));
            assert_served(site.0, active);
        }
    }
}

/// Nothing to rename, and nginx cannot be checked or reloaded: `partial`, with
/// what is on the disk, and `recovery` makes nginx follow.
#[test]
#[ignore]
fn unchanged_toggle_is_partial_when_nginx_fails_as_root() {
    let _root = root_test_lock();
    if !image_or_skip("unchanged_toggle_is_partial_when_nginx_fails_as_root") {
        return;
    }
    let site = spawn_static("toggle-same.e2sp.test");
    let fails = |command: &str, name: &str, active, args: &str, run| {
        let out = Stubs::nginx(args, run, NGINX_FAILS).e2sp(&[command, name, "--json"]);
        let code = if run == 2 {
            "nginx_config_failed"
        } else {
            "nginx_reload_failed"
        };
        let (error, found) = failed(command, &out, code, "partial");
        assert_eq!(found, Some(result(name, active, false)));
        assert_eq!(error.rollback, None);
        assert!(error.details.iter().any(|line| line == "| nginx: injected"));
        let expected: &[&str] = if run == 2 { &[] } else { &[RELOAD] };
        assert_eq!(error.recovery, expected);
        (out, error)
    };
    let none = "toggle-none.e2sp.test";
    golden_test(&golden_dir(), E2SP, |golden| {
        let (out, _) = fails("activate", site.0, Some(true), "-t", 2);
        golden.check("activate-unchanged-config-invalid", 1, &out);
        let (out, _) = fails("deactivate", none, None, "-s reload", 1);
        golden.check("deactivate-unknown-reload-fails", 1, &out);
        renamed_only("deactivate", &site, false);
        let (out, error) = fails("deactivate", site.0, Some(false), "-s reload", 1);
        golden.check("deactivate-unchanged-reload-fails", 1, &out);
        assert_served(site.0, true);
        recover(&error);
        assert_served(site.0, false);
    });
}

/// `activate` names `migrate-acme` for a certificate whose renewals write into the site,
/// or may fail. It says so from files alone: acme.sh is never run and need not be there.
/// The site is activated all the same, and one in order gets no word.
#[test]
#[ignore]
fn activate_names_the_migration_that_a_site_needs_as_root() {
    let _root = root_test_lock();
    let test = "activate_names_the_migration_that_a_site_needs_as_root";
    if !image_or_skip(test) || !fake_acme_or_skip(test) {
        return;
    }
    let guard = Site::fresh("toggle-acme.e2sp.test");
    let site = guard.0;
    let new = respawn_legacy_https(&guard);
    let old = legacy_https_config_of(&guard);
    let conf = format!("{}/{site}.conf", Site::acme_dir(site));
    let watched = || Stubs::new().with("acme.sh", "echo \"$*\" >>\"$dir/acme\"; exit 1");
    let activate = |expected: Option<&str>| {
        let stubs = watched();
        let registration = registration_of(&guard);
        // Without a word: nobody can migrate it while it is deactivated.
        let out = toggle("deactivate", site);
        assert_done("deactivate", &out, result(site, Some(false), true));
        let out = stubs.e2sp(&["activate", site, "--json"]);
        assert!(!stubs.0.path().join("acme").exists(), "asked acme.sh");
        assert_eq!(registration_of(&guard), registration);
        let document = document("activate", &out);
        assert_eq!(document.result, Some(result(site, Some(true), true)));
        let warnings = document.warnings.iter();
        let warnings: Vec<_> = warnings.map(|w| (&*w.code, w.path.as_deref())).collect();
        let expected: Vec<_> = expected.iter().map(|code| (*code, Some(&*conf))).collect();
        assert_eq!(warnings, expected);
        for warning in &document.warnings {
            let command = format!("run: sudo e2sp migrate-acme {site}");
            assert!(warning.message.ends_with(&command), "{warning:?}");
        }
        out
    };
    let outside = || set_webroot_line(&guard, &format!("Le_Webroot='{CHALLENGE_ROOT}'"));
    golden_test(&golden_dir(), E2SP, |golden| {
        let out = activate(Some("challenge_dir_exposed"));
        golden.check("activate-needs-migration", 0, &out);
        // The same for a repeat that has nothing to do, and without any acme.sh.
        let path = [("PATH", PATH_WITHOUT_ACME)];
        let again = e2sp_with(&["activate", site, "--json"], &path);
        assert_eq!(document("activate", &again).warnings.len(), 1);

        // As told; then the site is in order.
        assert!(e2sp(&["migrate-acme", site]).status.success());
        activate(None);

        // An old config from a backup, and an HTTPS block without the lines.
        load_config(&guard, &old);
        outside();
        let out = activate(Some("challenge_not_served"));
        golden.check("activate-renewals-in-doubt", 0, &out);
    });
    let http = new.find("######E2SP-HTTPS").unwrap();
    let lines = "    location ^~ /.well-known/acme-challenge/ {";
    let edited = new[http..].replacen(lines, "    location ^~ /other/ {", 1);
    load_config(&guard, &format!("{}{edited}", &new[..http]));
    activate(Some("challenge_not_served"));
    load_config(&guard, &new);
    activate(None);
    // Somebody else's choice.
    set_webroot_line(&guard, "Le_Webroot='dns_cf'");
    activate(None);

    // Refused or undone: no word about renewals.
    set_webroot_line(&guard, &format!("Le_Webroot='/var/www/html/{site}'"));
    assert!(e2sp(&["deactivate", site]).status.success());
    let out = Stubs::nginx("-t", 2, NGINX_FAILS).e2sp(&["activate", site, "--json"]);
    failed("activate", &out, "nginx_config_failed", "rolled_back");
    assert_eq!(document("activate", &out).warnings, []);

    // Without a certificate there is nothing to say.
    let plain = spawn_static("toggle-plain.e2sp.test");
    assert!(e2sp(&["deactivate", plain.0]).status.success());
    let out = toggle("activate", plain.0);
    assert_done("activate", &out, result(plain.0, Some(true), true));
}
