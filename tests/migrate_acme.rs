//! `migrate-acme` (`docs/plans/acme-challenge-dir.md`, P5) on real sites with the
//! config and the registration of e2sp 0.1.x: every end that a stub can cause, and
//! kills in between. After each of them the CA gets the files of whichever directory
//! acme.sh writes to. The output is pinned by `golden_migrate_acme_as_root`
//! (`human_golden.rs`), renewals by the real acme.sh are in `integration_tests.rs`.

/// Runs, guards and failures shared with the other test files.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Output};

use nix::sys::signal::Signal;

use spawn_env::*;
use support::{
    CHALLENGE_PARENT, CHALLENGE_ROOT, WithoutChallengeDir, challenge_tokens, e2e_image_or_skip,
    fake_acme_or_skip, reload_completely, root_test_lock, wait_for_pending_reloads,
};

/// [`e2e_image_or_skip`] and [`fake_acme_or_skip`].
fn may_run(test: &str) -> bool {
    e2e_image_or_skip(test, "it breaks nginx for a moment and moves every site")
        && fake_acme_or_skip(test)
}

/// Everything `out` printed.
fn text(out: &Output) -> String {
    let [stdout, stderr] = [&out.stdout, &out.stderr].map(|bytes| String::from_utf8_lossy(bytes));
    format!("{stdout}{stderr}")
}

/// `e2sp migrate-acme <site>` with `stubs` ended with this exit code; its output.
fn migrate_with(stubs: &Stubs, site: &Site, code: i32) -> String {
    let out = stubs.e2sp(&["migrate-acme", site.0]);
    let text = text(&out);
    assert_eq!(out.status.code(), Some(code), "{text}");
    text
}

/// [`migrate_with`] without stubs.
fn migrate(site: &Site, code: i32) -> String {
    migrate_with(&Stubs::new(), site, code)
}

/// The site directory.
fn root_of(site: &Site) -> String {
    format!("/var/www/html/{}", site.0)
}

/// The config on the disk.
fn config(site: &Site) -> String {
    std::fs::read_to_string(config_of(site)).unwrap()
}

/// What the CA gets for a file that acme.sh puts into its webroot for `site`: the HTTP
/// status, over HTTP and HTTPS.
fn answers_to_ca(site: &Site) -> [String; 2] {
    let dir = format!("{}/.well-known/acme-challenge", webroot_of(site).unwrap());
    let is_new = !Path::new(&dir).exists();
    std::fs::create_dir_all(&dir).unwrap();
    let token = TestFile::create(format!("{dir}/token-of-the-ca"), "token");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o644);
    std::fs::set_permissions(&token.0, mode).unwrap();
    let ask = |scheme: &str| {
        let mut curl = Command::new("curl");
        for port in [80, 443] {
            curl.args(["--resolve", &format!("{}:{port}:127.0.0.1", site.0)]);
        }
        let url = format!("{scheme}://{}/.well-known/acme-challenge", site.0);
        curl.args(["-ksS", "-o", "/dev/null", "-w", "%{http_code}"]);
        let out = curl.arg(format!("{url}/token-of-the-ca")).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let answers = ["http", "https"].map(ask);
    drop(token);
    if is_new {
        support::remove_test_path(&format!("{}/.well-known", webroot_of(site).unwrap()));
    }
    answers
}

/// Asserts that `site` is moved, and that a repeat has nothing to do and leaves nginx
/// alone but for the reload at its start.
fn assert_moved(site: &Site, new: &str) {
    assert_eq!(config(site), new);
    assert_eq!(webroot_of(site).as_deref(), Some(CHALLENGE_ROOT));
    assert_eq!(answers_to_ca(site), ["200", "200"]);
    let stubs = Stubs::nginx("-s reload", 2, "echo again >\"$dir/again\"");
    let out = migrate_with(&stubs, site, 0);
    assert!(out.contains("nothing to change"), "{out}");
    assert!(out.contains("(0 changed, 1 unchanged, "), "{out}");
    assert!(!stubs.0.path().join("again").exists(), "reloaded again");
    assert_eq!(config(site), new);
    assert!(!Path::new(&format!("{}/.well-known", root_of(site))).exists());
}

/// Asserts that nothing of `site` is moved, and that renewals over HTTP work.
fn assert_not_moved(site: &Site, old: &str, why: &str) {
    assert_eq!(config(site), old, "{why}");
    assert_eq!(webroot_of(site), Some(root_of(site)), "{why}");
    wait_for_pending_reloads();
    assert_eq!(answers_to_ca(site)[0], "200", "{why}");
}

/// The certificate is kept, and the CA is not asked for another one.
#[test]
#[ignore]
fn an_old_site_is_moved_once_as_root() {
    let _root = root_test_lock();
    if !may_run("an_old_site_is_moved_once_as_root") {
        return;
    }
    let site = Site::fresh("migrate-old.e2sp.test");
    let new = respawn_legacy_https(&site);
    let certificate = || std::fs::read(format!("{}/{}/fullchain.pem", NoSslParent::PATH, site.0));
    let before = certificate().unwrap();
    let registration = registration_of(&site).unwrap();
    let stubs = Stubs::new().with(
        "acme.sh",
        "echo \"$1\" >>\"$dir/acme\"; exec /usr/local/bin/acme.sh \"$@\"",
    );
    let out = migrate_with(&stubs, &site, 0);
    assert!(out.contains("not through the site directory"), "{out}");
    let asked = std::fs::read_to_string(stubs.0.path().join("acme")).unwrap();
    assert_eq!(asked, "--version\n--info\n");
    assert_eq!(certificate().unwrap(), before);
    let moved = registration.replace(&root_of(&site), CHALLENGE_ROOT);
    assert_eq!(registration_of(&site), Some(moved));
    assert_moved(&site, &new);
}

/// Every failure before the registration: config and registration are as before, and
/// renewals work.
#[test]
#[ignore]
fn a_failed_move_changes_nothing_as_root() {
    let _root = root_test_lock();
    if !may_run("a_failed_move_changes_nothing_as_root") {
        return;
    }
    let site = Site::fresh("migrate-fails.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    // As if the disk was full, etc.: before any site.
    for (stubs, says) in [
        (
            Stubs::nginx("-t", 1, NGINX_FAILS),
            "validation failed before",
        ),
        (
            Stubs::nginx("-s reload", 1, NGINX_FAILS),
            "No site was changed",
        ),
        // It exits 0, but nginx never gets the signal.
        (
            Stubs::new().with(
                "nginx",
                "[ \"$1\" != -s ] || exit 0\nexec /usr/sbin/nginx \"$@\"",
            ),
            "goes on with an older one",
        ),
    ] {
        let out = migrate_with(&stubs, &site, 1);
        assert!(
            out.contains(says) && out.contains("injected") != out.contains("older"),
            "{out}"
        );
        assert!(!out.contains("Sites: "), "{out}");
        assert_not_moved(&site, &old, says);
    }
    for (stubs, says) in [
        (Stubs::nginx("-t", 2, NGINX_FAILS), "injected"),
        (Stubs::nginx("-s reload", 2, NGINX_FAILS), "injected"),
        // Lost, as if nginx could not open a port.
        (
            Stubs::nginx("-s reload", 2, "exit 0"),
            "goes on with an older one",
        ),
    ] {
        let out = migrate_with(&stubs, &site, 1);
        assert!(out.contains(says) && out.contains(", 1 failed, "), "{out}");
        assert!(out.contains("Successfully reverted"), "{out}");
        assert_not_moved(&site, &old, says);
    }
    {
        // `nginx -t` makes an empty one.
        let _pid = MovedAway::hide("/run/nginx.pid");
        let out = migrate(&site, 1);
        assert!(out.contains("has lost its pid file"), "{out}");
    }
    assert_not_moved(&site, &old, "no pid file");
    migrate(&site, 0);
    assert_moved(&site, &new);
}

/// The directory outside the sites can be somebody else's: nothing is changed.
#[test]
#[ignore]
fn an_unsafe_directory_stops_the_move_as_root() {
    let _root = root_test_lock();
    if !may_run("an_unsafe_directory_stops_the_move_as_root") {
        return;
    }
    let site = Site::fresh("migrate-dir.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let elsewhere = tempfile::tempdir().unwrap();
    {
        let _dir = WithoutChallengeDir::new();
        std::os::unix::fs::symlink(elsewhere.path(), CHALLENGE_PARENT).unwrap();
        let out = migrate(&site, 1);
        assert!(out.contains(CHALLENGE_PARENT), "{out}");
        assert!(out.contains("No site was changed"), "{out}");
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }
    assert_not_moved(&site, &old, "symlink");
    // One that is not there is made.
    let _dir = WithoutChallengeDir::new();
    migrate(&site, 0);
    assert_moved(&site, &new);
}

/// Another block answers for the site on an address of its own: the CA may be sent
/// there, so the site stays as it is, with the lines to add.
#[test]
#[ignore]
fn an_address_that_does_not_serve_the_directory_refuses_the_site_as_root() {
    let _root = root_test_lock();
    if !may_run("an_address_that_does_not_serve_the_directory_refuses_the_site_as_root") {
        return;
    }
    let site = Site::fresh("migrate-where.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    {
        let block = format!(
            "server {{ listen 127.0.0.7:80; server_name {}; root {}; }}\n",
            site.0,
            root_of(&site)
        );
        let _other = OtherConfig::load(&block);
        let out = migrate(&site, 1);
        assert!(out.contains("on 127.0.0.7, where files"), "{out}");
        assert!(out.contains("another `server` block"), "{out}");
        assert!(out.contains(&format!("root {CHALLENGE_ROOT};")), "{out}");
        assert_not_moved(&site, &old, "other address");
    }
    migrate(&site, 0);
    assert_moved(&site, &new);
}

/// Removes on drop the files that a killed e2sp has left for the CA outside the sites:
/// those that were not there before. Nothing else does, and later tests look for them.
struct LeftTokens(Vec<String>);

impl LeftTokens {
    /// Notes what is there now.
    fn since_now() -> Self {
        Self(challenge_tokens(CHALLENGE_ROOT))
    }
}

impl Drop for LeftTokens {
    fn drop(&mut self) {
        let now = challenge_tokens(CHALLENGE_ROOT).into_iter();
        for token in now.filter(|token| !self.0.contains(token)) {
            let path = format!("{CHALLENGE_ROOT}/.well-known/acme-challenge/{token}");
            support::remove_test_path(&path);
        }
    }
}

/// Killed at every program that runs once the config has changed: renewals work, also
/// after a reload by somebody else, and a repeat finishes the site.
#[test]
#[ignore]
fn a_killed_move_can_renew_and_is_finished_by_a_repeat_as_root() {
    let _root = root_test_lock();
    if !may_run("a_killed_move_can_renew_and_is_finished_by_a_repeat_as_root") {
        return;
    }
    let _tokens = LeftTokens::since_now();
    let site = Site::fresh("migrate-killed.e2sp.test");
    let new = respawn_legacy_https(&site);
    let hang = "{ : >\"$dir/hangs\"; exec sleep 600; }";
    let asking =
        format!("case \" $* \" in *acme-challenge*) {hang} ;; esac\nexec /usr/bin/curl \"$@\"");
    for (at, stubs) in [
        ("the check", Stubs::nginx("-t", 2, hang)),
        ("the reload", Stubs::nginx("-s reload", 2, hang)),
        ("the question", Stubs::new().with("curl", &asking)),
    ] {
        make_legacy_https(&site);
        let mut killed = Command::new(E2SP);
        killed
            .args(["migrate-acme", site.0])
            .env("PATH", stubs.path());
        let hangs = stubs.0.path().join("hangs");
        let (status, _) = stop_when(killed, &hangs, Signal::SIGKILL);
        assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
        assert_eq!(config(&site), new, "{at}");
        assert_eq!(webroot_of(&site), Some(root_of(&site)), "{at}");
        assert_eq!(answers_to_ca(&site)[0], "200", "{at}");
        reload_completely(reload_nginx);
        assert_eq!(answers_to_ca(&site), ["200", "200"], "{at}");

        let out = migrate(&site, 0);
        assert!(out.contains("(1 changed, "), "{at}: {out}");
        assert_moved(&site, &new);
    }
}

/// A registration that e2sp cannot write: the config stays, as it serves both
/// directories. One in another form is told, and nothing is changed for it.
#[test]
#[ignore]
fn a_registration_that_stays_fails_the_site_but_renews_as_root() {
    let _root = root_test_lock();
    if !may_run("a_registration_that_stays_fails_the_site_but_renews_as_root") {
        return;
    }
    let site = Site::fresh("migrate-stuck.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    let moved = format!("{conf}.elsewhere");
    std::fs::rename(&conf, &moved).unwrap();
    {
        let _link = TestLink::create(&moved, &conf);
        let out = migrate(&site, 1);
        assert!(out.contains("cannot be changed: it is a symlink"), "{out}");
        assert!(out.contains("keeps the new lines"), "{out}");
        assert_eq!(config(&site), new);
        assert_eq!(webroot_of(&site), Some(root_of(&site)));
        assert_eq!(answers_to_ca(&site), ["200", "200"]);
    }
    std::fs::rename(&moved, &conf).unwrap();

    load_config(&site, &old);
    let root = root_of(&site);
    set_webroot_line(&site, &format!("Le_Webroot='{root},{root}'"));
    let registration = registration_of(&site);
    let out = migrate(&site, 1);
    assert!(
        out.contains("not written the way e2sp can change it"),
        "{out}"
    );
    assert_eq!((config(&site), registration_of(&site)), (old, registration));

    // Another way to prove the domain is somebody else's choice.
    set_webroot_line(&site, "Le_Webroot='dns_cf'");
    let out = migrate(&site, 0);
    assert!(out.contains("nothing to change"), "{out}");
    assert_eq!(webroot_of(&site).as_deref(), Some("dns_cf"));
    set_webroot_line(&site, &format!("Le_Webroot='{root}'"));
    migrate(&site, 0);
    assert_moved(&site, &new);
}

/// The site directory in another spelling is the site directory. Any other one below
/// `/var/www` is open to local users as well: never "nothing to change", for an active
/// site or a deactivated one.
#[test]
#[ignore]
fn a_webroot_in_another_open_directory_fails_the_site_as_root() {
    let _root = root_test_lock();
    if !may_run("a_webroot_in_another_open_directory_fails_the_site_as_root") {
        return;
    }
    let site = Site::fresh("migrate-open.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let set = |webroot: &str| set_webroot_line(&site, &format!("Le_Webroot='{webroot}'"));
    for is_active in [true, false] {
        if !is_active {
            deactivate_with(&site, &old);
        }
        for webroot in ["/var/www/html", "/var/www/html/migrate-other.e2sp.test"] {
            set(webroot);
            let out = migrate(&site, 1);
            assert!(out.contains(&format!("writes into '{webroot}'")), "{out}");
            assert!(!out.contains("nothing to change"), "{out}");
            // As told.
            let line = format!("Le_Webroot='{}'", root_of(&site));
            assert!(out.contains(&line), "{out}");
            assert_eq!(webroot_of(&site).as_deref(), Some(webroot));
        }
        set(&format!("/var/www//html/./{}/", site.0));
        let out = migrate(&site, 0);
        assert!(out.contains("(1 changed, "), "{out}");
        assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    }
    activate(&site);
    assert_moved(&site, &new);
}

/// A certificate that is also for another site of e2sp, which still has its old config:
/// that site comes first, as told, and nobody has to edit a config.
#[test]
#[ignore]
fn a_certificate_for_two_sites_waits_for_the_other_one_as_root() {
    let _root = root_test_lock();
    if !may_run("a_certificate_for_two_sites_waits_for_the_other_one_as_root") {
        return;
    }
    let [a, b] = ["migrate-two-a.e2sp.test", "migrate-two-b.e2sp.test"].map(Site::fresh);
    let new = respawn_legacy_https(&a);
    respawn_legacy_https(&b);
    let conf = format!("{}/{}.conf", Site::acme_dir(a.0), a.0);
    let registration = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{registration}Le_Alt='{}'\n", b.0)).unwrap();
    let out = migrate(&a, 1);
    let commands = format!(
        "sudo e2sp migrate-acme {} && sudo e2sp migrate-acme {}",
        b.0, a.0
    );
    assert!(out.contains(&commands), "{out}");
    assert_not_moved(&a, &legacy_https_config_of(&a), "the other site is old");
    migrate(&b, 0);
    migrate(&a, 0);
    assert_moved(&a, &new);
}

/// An old config from a backup, whose renewals fail.
#[test]
#[ignore]
fn an_old_config_with_a_moved_registration_is_repaired_as_root() {
    let _root = root_test_lock();
    if !may_run("an_old_config_with_a_moved_registration_is_repaired_as_root") {
        return;
    }
    let site = Site::fresh("migrate-backup.e2sp.test");
    let new = respawn_legacy_https(&site);
    migrate(&site, 0);
    load_config(&site, &legacy_https_config_of(&site));
    assert_ne!(answers_to_ca(&site)[0], "200");
    // The site can make nginx's answer look right, which is no reason to stop.
    let outside = format!("{CHALLENGE_ROOT}/.well-known");
    let link = TestLink::create(&outside, &format!("{}/.well-known", root_of(&site)));
    assert_eq!(answers_to_ca(&site)[0], "200");
    let out = migrate(&site, 0);
    assert!(out.contains("(1 changed, "), "{out}");
    drop(link);
    assert_moved(&site, &new);
}

/// Never changed: refused with the lines, and once a person has added them, the
/// registration moves.
#[test]
#[ignore]
fn an_edited_config_moves_once_it_has_the_lines_as_root() {
    let _root = root_test_lock();
    if !may_run("an_edited_config_moves_once_it_has_the_lines_as_root") {
        return;
    }
    let site = Site::fresh("migrate-edited.e2sp.test");
    let new = respawn_legacy_https(&site);
    let edited = legacy_https_config_of(&site).replace("# Serve ACME challenges", "# mine");
    load_config(&site, &edited);
    let out = migrate(&site, 1);
    assert!(
        out.contains("was edited, so e2sp does not change it"),
        "{out}"
    );
    assert!(out.contains("    # Serve ACME challenges\n"), "{out}");
    assert_not_moved(&site, &edited, "edited");

    // Not reloaded by hand: the run does that.
    let by_hand = new.replace("# Serve ACME challenges", "# mine");
    std::fs::write(config_of(&site), &by_hand).unwrap();
    let out = migrate(&site, 0);
    assert!(out.contains("(1 changed, "), "{out}");
    // Both blocks have the lines, so nobody is told to add them.
    assert!(!out.contains('⚠'), "{out}");
    assert_eq!(config(&site), by_hand);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
}

/// A certificate for several names moves only if each of them serves the directory.
#[test]
#[ignore]
fn every_name_of_the_certificate_is_asked_for_as_root() {
    let _root = root_test_lock();
    if !may_run("every_name_of_the_certificate_is_asked_for_as_root") {
        return;
    }
    let site = Site::fresh("migrate-names.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let other = "migrate-other-name.e2sp.test";
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    // The fake acme.sh writes no `Le_Alt`.
    let registration = std::fs::read_to_string(&conf).unwrap();
    let two = format!("{registration}Le_Alt='{other}'\n");
    std::fs::write(&conf, &two).unwrap();
    let out = migrate(&site, 1);
    assert!(out.contains(&format!("challenges for '{other}'")), "{out}");
    assert_not_moved(&site, &old, "a name of nobody");

    let name = format!("server_name {};", site.0);
    let both = |config: &str| config.replace(&name, &format!("server_name {} {other};", site.0));
    assert_ne!(both(&old), old);
    load_config(&site, &both(&old));
    migrate(&site, 0);
    assert_moved(&site, &both(&new));
}

/// Nginx goes on with an old config although the reload exits 0, and the site makes that
/// one look right: without the proof the registration would move, and renewals stop with
/// that symlink.
#[test]
#[ignore]
fn a_config_that_nginx_has_not_loaded_proves_nothing_as_root() {
    let _root = root_test_lock();
    if !may_run("a_config_that_nginx_has_not_loaded_proves_nothing_as_root") {
        return;
    }
    let site = Site::fresh("migrate-taken.e2sp.test");
    let new = respawn_legacy_https(&site);
    let outside = format!("{CHALLENGE_ROOT}/.well-known");
    let link = TestLink::create(&outside, &format!("{}/.well-known", root_of(&site)));
    {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let block = format!("server {{ listen 127.0.0.1:{port}; return 404; }}\n");
        let _other = TestFile::create(format!("{CONF_D}/e2sp-test-other.conf"), &block);
        std::fs::write(config_of(&site), &new).unwrap();
        for args in [&["migrate-acme", site.0][..], &["update", site.0, "--ssl"]] {
            let out = text(&e2sp(args));
            assert!(out.contains("goes on with an older one"), "{args:?}: {out}");
            assert_eq!(webroot_of(&site), Some(root_of(&site)), "{args:?}");
        }
    }
    drop(link);
    migrate(&site, 0);
    assert_moved(&site, &new);
}

/// The deactivated config of `site`.
fn off(site: &Site) -> String {
    format!("{}.deactivated", config_of(site))
}

/// Gives `site` this config and deactivates it.
fn deactivate_with(site: &Site, config: &str) {
    load_config(site, config);
    deactivate(site);
}

/// Deactivates `site`.
fn deactivate(site: &Site) {
    let out = e2sp(&["deactivate", site.0]);
    assert!(out.status.success(), "{out:?}");
}

/// Activates `site` as e2sp says it. nginx may still have to carry out the reload.
fn activate(site: &Site) {
    let out = e2sp(&["activate", site.0]);
    assert!(out.status.success(), "{out:?}");
    wait_for_pending_reloads();
}

/// Runs `run` and asserts that it asks nginx only for what a deactivated site needs:
/// one `-t`, the reload at the start, and `-T`.
fn with_nginx_watched(run: impl FnOnce(&Stubs)) {
    let script = "echo \"$*\" >>\"$dir/calls\"\nexec /usr/sbin/nginx \"$@\"";
    let stubs = Stubs::new().with("nginx", script);
    run(&stubs);
    let calls = std::fs::read_to_string(stubs.0.path().join("calls")).unwrap();
    assert_eq!(calls, "-t\n-s reload\n-T\n");
}

/// A deactivated site whose text proves everything moves, without a word to nginx about
/// it; a repeat has nothing to do; once it is active, renewals work. One without a
/// certificate is in order.
#[test]
#[ignore]
fn a_deactivated_site_with_a_proof_is_moved_as_root() {
    let _root = root_test_lock();
    if !may_run("a_deactivated_site_with_a_proof_is_moved_as_root") {
        return;
    }
    let site = Site::fresh("migrate-off.e2sp.test");
    let new = respawn_legacy_https(&site);
    deactivate(&site);
    with_nginx_watched(|stubs| {
        let out = migrate_with(stubs, &site, 0);
        assert!(out.contains("(1 changed, "), "{out}");
        assert!(out.contains("once it is activated"), "{out}");
    });
    assert_eq!(std::fs::read_to_string(off(&site)).unwrap(), new);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    assert!(!Path::new(&config_of(&site)).exists());
    with_nginx_watched(|stubs| {
        let out = migrate_with(stubs, &site, 0);
        assert!(out.contains("nothing to change"), "{out}");
    });
    activate(&site);
    assert_moved(&site, &new);

    let plain = Site::fresh("migrate-off-plain.e2sp.test");
    spawn_static(&plain);
    deactivate(&plain);
    let out = migrate(&plain, 0);
    assert!(out.contains("nothing to change"), "{out}");
}

/// Each thing that the text must prove, missing: neither the config nor the registration
/// changes, and as told, the site moves once it is active if nginx serves the directory.
#[test]
#[ignore]
fn a_deactivated_site_without_a_proof_stays_as_root() {
    let _root = root_test_lock();
    if !may_run("a_deactivated_site_without_a_proof_stays_as_root") {
        return;
    }
    let site = Site::fresh("migrate-doubt.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let root = root_of(&site);
    let refused = |why: &str| {
        let before = std::fs::read(off(&site)).unwrap();
        let out = migrate(&site, 1);
        assert!(out.contains(why), "{out}");
        assert!(
            out.contains(&format!(
                "sudo e2sp activate {0} && sudo e2sp migrate-acme {0}",
                site.0
            )),
            "{out}"
        );
        assert_eq!(std::fs::read(off(&site)).unwrap(), before, "{why}");
        assert_eq!(webroot_of(&site), Some(root.clone()), "{why}");
    };
    let http_end = old.find("######E2SP-HTTPS").unwrap();
    let ssl = format!("{}/{}", NoSslParent::PATH, site.0);
    let by_hand = format!(
        "server {{ listen 443 ssl; server_name {}; root {root};\n\
         ssl_certificate {ssl}/fullchain.pem; ssl_certificate_key {ssl}/privkey.pem; }}\n",
        site.0
    );
    let redirect = |config: &str| {
        let line = "listen 80;\n   return 301 https://$host$request_uri;";
        config.replacen("listen 80;", line, 1)
    };
    let edited = old.replacen("# Serve ACME challenges", "# mine", 1);
    let https_edited = old.replacen("    # Your original locations\n", "", 1);
    let elsewhere = redirect(&old).replacen("$host", "b.e2sp.test", 1);
    let included = old.replacen("   index ", "   include mime.types;\n   index ", 1);
    for (config, why) in [
        // 1. The port 80 block.
        (
            edited.clone(),
            "a `server` block that was written or edited",
        ),
        // 2. Every block with TLS: e2sp's edited one, one without e2sp's, one next to it.
        (redirect(&https_edited), "a `server` block for HTTPS"),
        (
            redirect(&old[..http_end]) + "\n" + &by_hand,
            "a `server` block for HTTPS",
        ),
        (
            format!("{old}\n{}", by_hand.replace("443", "8443")),
            "a `server` block for HTTPS",
        ),
        // 3. No other text.
        (included, "`include mime.types`"),
        // 4. No redirect to somewhere else.
        (elsewhere, "where this line sends the CA"),
    ] {
        assert_ne!(config, old);
        deactivate_with(&site, &config);
        refused(why);
        activate(&site);
        assert_eq!(
            answers_to_ca(&site)[0],
            if config.contains("return 301") {
                "301"
            } else {
                "200"
            }
        );
    }

    // 5. Every name of the certificate.
    deactivate_with(&site, &old);
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    let registration = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{registration}Le_Alt='b.e2sp.test'\n")).unwrap();
    refused("its certificate is also for 'b.e2sp.test'");
    std::fs::write(&conf, registration).unwrap();

    // 6. Another config serves the site meanwhile, by its directory or a variable, so
    // renewals work. After a move they would not.
    for (directory, why) in [
        (root.clone(), "also uses the site directory"),
        ("/var/www/html/$host".to_string(), "another `server` block"),
    ] {
        let block = format!("server {{ listen 80; server_name *.e2sp.test; root {directory}; }}\n");
        let _other = OtherConfig::load(&block);
        assert_eq!(answers_to_ca(&site)[0], "200");
        refused(why);
        assert_eq!(answers_to_ca(&site)[0], "200");
    }
    // Also one that nginx does not load now.
    {
        let path = format!("{CONF_D}/e2sp-test-other.conf.deactivated");
        let _other = TestFile::create(path, &format!("server {{ root {root}; }}\n"));
        refused("e2sp-test-other.conf.deactivated' also uses");
    }
    migrate(&site, 0);
    activate(&site);
    assert_moved(&site, &new);
}

/// Every line that e2sp takes for harmless (`nginx::harmless`), in both blocks of a
/// deactivated site and around them: the site moves, and nginx serves the token.
#[test]
#[ignore]
fn harmless_lines_let_the_ca_through_as_root() {
    let _root = root_test_lock();
    if !may_run("harmless_lines_let_the_ca_through_as_root") {
        return;
    }
    // Before the site, so that nginx still finds it when that is removed.
    let dhparam = tempfile::NamedTempFile::new().unwrap();
    let site = Site::fresh("migrate-harmless.e2sp.test");
    let new = respawn_legacy_https(&site);
    let ssl = format!("{}/{}", NoSslParent::PATH, site.0);
    let made = Command::new("openssl")
        .args(["dhparam", "-dsaparam", "-out"])
        .args([dhparam.path().to_str().unwrap(), "2048"])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    // The lines as a person copies them from a new config.
    let start = new.find("   # Serve ACME challenges").unwrap();
    let locations = &new[start..new.find("   # WordPress front controller").unwrap()];
    let others = "location ~ /\\. { deny all; }\n\
         location / { deny all; location ~ . { return 403; } }\n\
         location @down { return 503; }\n";
    let block = |listen: &str| {
        let lines = include_str!("support/harmless/server.conf")
            .replace("!{{listen}}!", listen)
            .replace("!{{site_name}}!", site.0)
            .replace("!{{ssl_path}}!", &ssl)
            .replace("!{{dhparam}}!", dhparam.path().to_str().unwrap());
        format!("server {{\n{lines}\n{locations}\n{others}}}\n")
    };
    let marker = new.lines().next().unwrap();
    let around = include_str!("support/harmless/around.conf");
    let config = format!("{marker}\n{around}\n{}{}", block("80"), block("443 ssl"));
    deactivate_with(&site, &config);

    let out = migrate(&site, 0);
    assert!(out.contains("(1 changed, "), "{out}");
    assert_eq!(std::fs::read_to_string(off(&site)).unwrap(), config);
    assert_eq!(webroot_of(&site).as_deref(), Some(CHALLENGE_ROOT));
    activate(&site);
    // The status alone is no proof: the `error_page` of the lines has 200.
    let path = ".well-known/acme-challenge/token";
    let token = TestFile::create(format!("{CHALLENGE_ROOT}/{path}"), "the key");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o644);
    std::fs::set_permissions(&token.0, mode).unwrap();
    for (scheme, port) in [("http", 80), ("https", 443)] {
        let address = format!("{}:{port}:127.0.0.1", site.0);
        let url = format!("{scheme}://{}/{path}", site.0);
        // As the CA does it, and with everything packed that can be.
        for options in [&[][..], &["--compressed"][..]] {
            let mut curl = Command::new("curl");
            curl.args(["-ksS", "--resolve", &address, &url]);
            let out = curl.args(options).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), "the key", "{out:?}");
        }
    }
}

/// A rule for the whole block that the CA only gets past because another location lifts
/// it, or because the token is in the site directory: the new location would inherit it.
/// The real acme.sh in the same cases: `test_pebble_migration_refuses_a_deactivated_site_
/// with_a_rule_for_all_as_root`.
#[test]
#[ignore]
fn a_rule_for_the_whole_block_refuses_a_deactivated_site_as_root() {
    let _root = root_test_lock();
    if !may_run("a_rule_for_the_whole_block_refuses_a_deactivated_site_as_root") {
        return;
    }
    let site = Site::fresh("migrate-rule.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    for (rule, named) in [
        (
            "if (!-f $request_filename) { return 404; }",
            "`if (!-f $request_filename)`",
        ),
        (
            "if (!-e $request_filename) { return 404; }",
            "`if (!-e $request_filename)`",
        ),
        ("deny all;", "`deny all`"),
        ("satisfy any; auth_basic QA; deny all;", "`satisfy any`"),
        ("limit_rate 1;", "`limit_rate 1`"),
    ] {
        let config = old
            .replacen(
                "    listen 443 ssl http2;",
                &format!("    listen 443 ssl http2;\n    {rule}"),
                1,
            )
            .replacen(
                "\n    location / {",
                "\n    location / {\n        allow all; auth_basic off; limit_rate 0;",
                1,
            );
        deactivate_with(&site, &config);
        let out = migrate(&site, 1);
        assert!(out.contains(named), "{out}");
        assert!(out.contains("sudo e2sp activate "), "{out}");
        assert_eq!(std::fs::read_to_string(off(&site)).unwrap(), config);
        assert_eq!(webroot_of(&site), Some(root_of(&site)));
        activate(&site);
        assert_eq!(answers_to_ca(&site), ["200", "200"], "{rule}");
    }
    // The same for a rule in another file, for all sites. One that nothing lifts, or that
    // only `location = /robots.txt` does, is in nobody's way: it counts today as well.
    let lifting = old.replacen(
        "\n    location / {",
        "\n    location / {\n        allow all;",
        1,
    );
    for (config, is_moved) in [(&lifting, false), (&old, true)] {
        deactivate_with(&site, config);
        let rule = OtherConfig::load("deny all;\n");
        let out = migrate(&site, if is_moved { 0 } else { 1 });
        assert_eq!(out.contains("line for all sites"), !is_moved, "{out}");
        assert_eq!(
            webroot_of(&site) == Some(root_of(&site)),
            !is_moved,
            "{out}"
        );
        drop(rule);
        activate(&site);
    }
    assert_moved(&site, &new);
}

/// Killed between the config and the registration of a deactivated site: once it is
/// active, renewals work, and a repeat finishes it.
#[test]
#[ignore]
fn a_killed_move_of_a_deactivated_site_can_renew_as_root() {
    let _root = root_test_lock();
    if !may_run("a_killed_move_of_a_deactivated_site_can_renew_as_root") {
        return;
    }
    let site = Site::fresh("migrate-off-killed.e2sp.test");
    let new = respawn_legacy_https(&site);
    deactivate(&site);
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    // e2sp has read the registration by `nginx -T`. The next time is right before its
    // change, after that of the config, and a pipe without a writer stops it there.
    let swap = format!("{{ mv {conf} {conf}.away && mkfifo {conf}; }}");
    let stubs = Stubs::nginx("-T", 1, &swap);
    let mut run = Command::new(E2SP)
        .args(["migrate-acme", site.0])
        .env("PATH", stubs.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    let is_new = || std::fs::read_to_string(off(&site)).unwrap() == new;
    while !is_new() && started.elapsed().as_secs() < 60 {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let ended_early = run.try_wait().unwrap();
    run.kill().unwrap();
    let status = run.wait().unwrap();
    std::fs::rename(format!("{conf}.away"), &conf).unwrap();
    assert_eq!(ended_early, None);
    assert_eq!(status.signal(), Some(Signal::SIGKILL as i32));
    assert!(is_new());
    assert_eq!(webroot_of(&site), Some(root_of(&site)));

    activate(&site);
    assert_eq!(answers_to_ca(&site), ["200", "200"]);
    deactivate(&site);
    let out = migrate(&site, 0);
    assert!(out.contains("(1 changed, "), "{out}");
    activate(&site);
    assert_moved(&site, &new);
}

/// Both `.conf` and `.conf.deactivated`: the active one counts, and the other is told.
/// If the active one is written by hand, the name is no site of e2sp.
#[test]
#[ignore]
fn a_site_with_both_configs_is_moved_by_its_active_one_as_root() {
    let _root = root_test_lock();
    if !may_run("a_site_with_both_configs_is_moved_by_its_active_one_as_root") {
        return;
    }
    let site = Site::fresh("migrate-both.e2sp.test");
    let new = respawn_legacy_https(&site);
    let old = legacy_https_config_of(&site);
    let second = TestFile::create(off(&site), &old);
    let out = migrate(&site, 0);
    assert!(out.contains("(1 changed, "), "{out}");
    assert!(out.contains("also has a deactivated config"), "{out}");
    assert_eq!(std::fs::read_to_string(&second.0).unwrap(), old);
    assert_eq!(answers_to_ca(&site), ["200", "200"]);
    // Put in its place by hand: renewals fail until this command runs again, as told.
    load_config(&site, &old);
    drop(second);
    assert_ne!(answers_to_ca(&site)[0], "200");
    migrate(&site, 0);
    assert_moved(&site, &new);

    deactivate_with(&site, &old);
    set_webroot_line(&site, &format!("Le_Webroot='{}'", root_of(&site)));
    let by_hand = format!(
        "server {{ listen 80; server_name {}; root {}; }}\n",
        site.0,
        root_of(&site)
    );
    let active = TestFile::create(config_of(&site), &by_hand);
    let out = migrate(&site, 1);
    assert!(out.contains("is not managed by e2sp"), "{out}");
    // All sites: it is none of them, but acme.sh writes into its directory.
    let out = text(&e2sp(&["migrate-acme"]));
    assert!(
        out.contains(&format!("⚠ '{}' is no site that e2sp manages", site.0)),
        "{out}"
    );
    assert_eq!(std::fs::read_to_string(off(&site)).unwrap(), old);
    assert_eq!(webroot_of(&site), Some(root_of(&site)));
    drop(active);
}

/// The end of a run reads the registrations again: one that acme.sh has written back
/// meanwhile fails its site, and a repeat moves it. Then the registrations of domains
/// that are no sites, which are only told, and only by a run for all sites. A repeat on a
/// host in order changes nothing, deactivated sites included.
#[test]
#[ignore]
fn the_end_of_a_run_finds_what_is_still_exposed_as_root() {
    let _root = root_test_lock();
    if !may_run("the_end_of_a_run_finds_what_is_still_exposed_as_root") {
        return;
    }
    let [a, b, c] = [
        "migrate-end-a.e2sp.test",
        "migrate-end-b.e2sp.test",
        "migrate-end-c.e2sp.test",
    ]
    .map(Site::fresh);
    let new = respawn_legacy_https(&a);
    respawn_legacy_https(&b);
    respawn_legacy_https(&c);
    deactivate(&b);
    let conf = format!("{}/{}.conf", Site::acme_dir(a.0), a.0);
    let before = registration_of(&a).unwrap();
    // While the last site is checked, cron ends a renewal that began before the run.
    let stubs = Stubs::new();
    std::fs::write(stubs.0.path().join("before"), &before).unwrap();
    let cron = format!(
        "[ \"$1\" != -T ] || ! grep -q '{CHALLENGE_ROOT}' {conf} || [ -e \"$dir/done\" ] || {{ cp \"$dir/before\" {conf}; : >\"$dir/done\"; }}\nexec /usr/sbin/nginx \"$@\""
    );
    let stubs = stubs.with("nginx", &cron);
    let out = stubs.e2sp(&["migrate-acme"]);
    let text_of_run = text(&out);
    assert!(stubs.0.path().join("done").exists());
    assert_eq!(out.status.code(), Some(1), "{text_of_run}");
    assert!(
        text_of_run.contains("names the site directory again"),
        "{text_of_run}"
    );
    assert!(
        text_of_run.contains(&format!("Not in order: {}.", a.0)),
        "{text_of_run}"
    );
    assert!(text_of_run.contains("(2 changed, "), "{text_of_run}");
    assert_eq!(registration_of(&a), Some(before));
    // The config serves the site directory, too.
    assert_eq!(answers_to_ca(&a), ["200", "200"]);

    // A certificate of somebody else, with a webroot below `/var/www`.
    let domain = "migrate-end-foreign.e2sp.test";
    let foreign = format!("Le_Domain='{domain}'\nLe_Webroot='/var/www/html/{domain}'\n");
    let dir = Site::acme_dir(domain);
    let foreign_conf = TestFile::create(format!("{dir}/{domain}.conf"), &foreign);
    let told = format!("⚠ '{domain}' is no site that e2sp manages");
    let out = migrate(&a, 0);
    assert!(
        out.contains("(1 changed, ") && !out.contains(&told),
        "{out}"
    );
    let out = e2sp(&["migrate-acme"]);
    let all = text(&out);
    assert_eq!(out.status.code(), Some(0), "{all}");
    assert!(
        all.contains(&told) && all.contains(&format!("{}", foreign_conf.0.display())),
        "{all}"
    );
    assert!(
        all.contains("(0 changed, ") && all.contains(" 0 failed, 0 skipped)"),
        "{all}"
    );
    assert_eq!(std::fs::read_to_string(&foreign_conf.0).unwrap(), foreign);
    drop(foreign_conf);
    std::fs::remove_dir(dir).unwrap();
    let out = text(&e2sp(&["migrate-acme"]));
    assert!(!out.contains('⚠'), "{out}");
    assert_eq!(webroot_of(&b).as_deref(), Some(CHALLENGE_ROOT));
    assert_moved(&a, &new);
}

/// Without a name: every site of e2sp in order of the names, whatever became of the one
/// before; nobody else's.
#[test]
#[ignore]
fn all_sites_are_moved_and_a_failure_stops_none_as_root() {
    let _root = root_test_lock();
    if !may_run("all_sites_are_moved_and_a_failure_stops_none_as_root") {
        return;
    }
    let [a, b, c] = [
        "migrate-a.e2sp.test",
        "migrate-b.e2sp.test",
        "migrate-c.e2sp.test",
    ]
    .map(Site::fresh);
    let new = respawn_legacy_https(&a);
    respawn_legacy_https(&c);
    respawn_legacy_https(&b);
    let edited = legacy_https_config_of(&b).replace("# Serve ACME challenges", "# mine");
    load_config(&b, &edited);
    let foreign = "server { listen 80; server_name migrate-d.e2sp.test; }\n";
    let _foreign = OtherConfig::load(foreign);

    // The fixture of the test run can be there, too.
    let out = e2sp(&["migrate-acme"]);
    let text = text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains("(2 changed, ") && text.contains(" 1 failed, 0 skipped)"),
        "{text}"
    );
    assert!(text.contains(&format!("Not in order: {}.", b.0)), "{text}");
    assert!(
        !text.contains("migrate-d") && !text.contains("e2sp-test-other"),
        "{text}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let at = |site: &Site| stdout.find(&format!("✓ Site '{}'", site.0));
    assert!(
        at(&a).unwrap() < at(&c).unwrap() && at(&b).is_none(),
        "{stdout}"
    );
    assert_not_moved(&b, &edited, "edited");
    assert_eq!(webroot_of(&c).as_deref(), Some(CHALLENGE_ROOT));
    assert_moved(&a, &new);
}

/// It takes turns with every other run, for all sites or one, and is named there.
#[test]
#[ignore]
fn it_has_the_host_lock_as_root() {
    let _root = root_test_lock();
    if !may_run("it_has_the_host_lock_as_root") {
        return;
    }
    let site = Site::fresh("migrate-lock.e2sp.test");
    spawn_static(&site);
    let stubs = Stubs::hanging_reload();
    let hangs = stubs.0.path().join("hangs");
    std::thread::scope(|scope| {
        let mut hanging = Command::new(E2SP);
        hanging
            .args(["migrate-acme", site.0])
            .env("PATH", stubs.path());
        let next = scope.spawn(|| {
            let started = std::time::Instant::now();
            while !hangs.exists() && started.elapsed().as_secs() < 60 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            e2sp(&["migrate-acme", "--wait", "0"])
        });
        let mut hanging = hanging.spawn().unwrap();
        let next = next.join().unwrap();
        let pid = nix::unistd::Pid::from_raw(hanging.id().try_into().unwrap());
        nix::sys::signal::kill(pid, Signal::SIGKILL).unwrap();
        hanging.wait().unwrap();
        assert_eq!(next.status.code(), Some(1), "{next:?}");
        let run = format!("migrate-acme {}", site.0);
        assert!(text(&next).contains(&run), "{next:?}");
    });
}

/// What is refused before anything is looked at.
#[test]
#[ignore]
fn a_name_that_is_no_site_of_e2sp_is_refused_as_root() {
    let _root = root_test_lock();
    if !may_run("a_name_that_is_no_site_of_e2sp_is_refused_as_root") {
        return;
    }
    let refused = |name: &str, says: &str| {
        let out = e2sp(&["migrate-acme", name]);
        let text = text(&out);
        assert_eq!(out.status.code(), Some(1), "{text}");
        assert!(text.contains(says), "{name}: {text}");
    };
    refused("migrate-none.e2sp.test", "does not exist");
    refused("a b", "Invalid site name");
    let by_hand = |name: &str, text| TestFile::create(format!("{CONF_D}/{name}.conf"), text);
    let _foreign = by_hand(
        "migrate-theirs.e2sp.test",
        "server { listen 80; server_name x; }\n",
    );
    refused("migrate-theirs.e2sp.test", "is not managed by e2sp");
    let _capital = by_hand(
        "Migrate-Old.e2sp.test",
        "server { listen 80; server_name y; }\n",
    );
    refused("migrate-old.e2sp.test", "differs only in letter case");
    let path = [("PATH", PATH_WITHOUT_ACME)];
    let out = e2sp_with(&["migrate-acme"], &path);
    assert!(text(&out).contains("'acme.sh' is not usable"), "{out:?}");
}
