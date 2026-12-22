//! Safety gates shared by the root-only `#[ignore]` tests of both test
//! crates: `tests/integration_tests.rs` (`mod support`) and the unit tests
//! (`src/main.rs` includes this file as `crate::test_support`). One copy, so
//! the gates behave the same everywhere. It must not use the e2sp crate.
//!
//! Root tests mutate shared system state (nginx `conf.d` + reloads, the
//! database server, acme.sh's home, the WordPress fixture), so within one test
//! binary they run one at a time ([`root_test_lock`]); `cargo test` runs the
//! binaries themselves one after another.

#![allow(dead_code, reason = "each including test crate uses a subset")]

use std::ffi::OsStr;
use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Env var the e2e image sets (`ENV E2SP_E2E=1`). Only the exact value `1`
/// means "inside the image" (see [`is_e2e_image_value`]).
pub const E2E_IMAGE_ENV: &str = "E2SP_E2E";

/// Marker the fake (`docker/common/fake-acme.sh`) prints in `acme.sh --version`.
pub const FAKE_ACME_MARKER: &str = "e2sp-fake-acme";

/// Serializes the root tests of one test binary (see [`root_test_lock`]).
static ROOT_LOCK: Mutex<()> = Mutex::new(());

/// Takes the binary-wide root-test lock; hold the guard for the whole test.
/// Bind it first (`let _root = root_test_lock();`) so it is dropped last,
/// after the test's cleanup guards. A test that panicked while holding it
/// only poisons it: the next test still gets it.
pub fn root_test_lock() -> MutexGuard<'static, ()> {
    lock_ignoring_poison(&ROOT_LOCK)
}

/// Locks `mutex`, recovering the guard if a previous holder panicked (the
/// `()` it guards has no state to corrupt).
pub fn lock_ignoring_poison(mutex: &Mutex<()>) -> MutexGuard<'_, ()> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The command-line clients of MariaDB and MySQL, in lookup order. MariaDB's
/// own name first: its `mysql` alias is deprecated (and prints a warning).
pub const DB_CLIENTS: [&str; 2] = ["mariadb", "mysql"];

/// First of `names` found as a file in one of the directories of `path` (a
/// `PATH` value); an earlier name wins over an earlier directory.
pub fn first_in_path<'a>(names: &[&'a str], path: &OsStr) -> Option<&'a str> {
    names
        .iter()
        .copied()
        .find(|name| std::env::split_paths(path).any(|dir| dir.join(name).is_file()))
}

/// The installed database client ([`DB_CLIENTS`]) as a command: as root
/// without options it connects over the Unix socket, like e2sp.
///
/// # Panics
/// When neither client is on `PATH`: a test must not read that as "absent".
pub fn db_client() -> std::process::Command {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let name = first_in_path(&DB_CLIENTS, &path)
        .unwrap_or_else(|| panic!("none of {DB_CLIENTS:?} is on PATH"));
    std::process::Command::new(name)
}

/// Whether an [`E2E_IMAGE_ENV`] value means "inside the e2e image": exactly
/// `1`. Unset, empty, `0` or anything else does not, so a stray value can
/// neither turn skips into failures nor enable image-only tests elsewhere.
pub fn is_e2e_image_value(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| v == "1")
}

/// Whether this process runs inside the e2e image ([`E2E_IMAGE_ENV`] is `1`).
pub fn in_e2e_image() -> bool {
    is_e2e_image_value(std::env::var_os(E2E_IMAGE_ENV).as_deref())
}

/// Whether an `acme.sh --version` run (exit status `success`, `stdout`)
/// identifies the e2sp fake.
pub fn is_fake_acme_version(success: bool, stdout: &[u8]) -> bool {
    success && String::from_utf8_lossy(stdout).contains(FAKE_ACME_MARKER)
}

/// Whether the `acme.sh` on PATH is the e2sp fake (`false` if it is missing
/// or cannot run).
pub fn acme_is_fake() -> bool {
    std::process::Command::new("acme.sh")
        .arg("--version")
        .output()
        .is_ok_and(|o| is_fake_acme_version(o.status.success(), &o.stdout))
}

/// Prints `SKIPPED (<test>): <reason>` straight to the stderr handle:
/// libtest has no runtime skip and captures `eprintln!` of passing tests,
/// so this keeps the skip visible. Best effort: a closed stderr must not
/// fail the (skipped) test.
pub fn print_skip(test: &str, reason: &str) {
    let _ = writeln!(std::io::stderr(), "SKIPPED ({test}): {reason}");
}

/// Returns `true` when `acme.sh` is the e2sp fake; otherwise prints
/// `SKIPPED (<test>): acme.sh is not the e2sp fake` and returns `false`.
/// Gate every test that makes e2sp run `acme.sh --issue`: anywhere else
/// (e.g. a QA VM) that would request a real certificate.
///
/// # Panics
/// Inside the e2e image ([`in_e2e_image`]) when `acme.sh` is not the
/// working fake: there a skip would hide a broken fake.
pub fn fake_acme_or_skip(test: &str) -> bool {
    let is_fake = acme_is_fake();
    assert!(
        is_fake || !in_e2e_image(),
        "{test}: {E2E_IMAGE_ENV}=1 but `acme.sh --version` is not the working e2sp fake"
    );
    if !is_fake {
        print_skip(test, "acme.sh is not the e2sp fake");
    }
    is_fake
}

/// Returns `true` inside the e2e image; otherwise prints
/// `SKIPPED (<test>): <why>; runs only in the e2e image (E2SP_E2E=1)` and
/// returns `false`. For tests whose side effects (`why`) a real host must
/// never see, e.g. writing `/etc/e2sp/config.toml`.
pub fn e2e_image_or_skip(test: &str, why: &str) -> bool {
    if in_e2e_image() {
        return true;
    }
    print_skip(
        test,
        &format!("{why}; runs only in the e2e image ({E2E_IMAGE_ENV}=1)"),
    );
    false
}

/// Env var naming the not-installed WordPress fixture site the `qa_*`
/// tests use (`e2sp-e2e-run-tests` spawns it and sets both vars).
pub const FIXTURE_SITE_ENV: &str = "E2SP_TEST_SITE";

/// Env var with the fixture site's root directory.
pub const FIXTURE_ROOT_ENV: &str = "E2SP_TEST_SITE_ROOT";

/// The WordPress fixture site of the `qa_*` tests.
#[derive(Debug, PartialEq)]
pub struct Fixture {
    /// Site name (e.g. `qa-fixture.e2sp.test`).
    pub site: String,
    /// Site root directory.
    pub root: String,
}

/// The fixture named by the two env values, if both are set and non-empty.
pub fn fixture_from(site: Option<String>, root: Option<String>) -> Option<Fixture> {
    match (site, root) {
        (Some(site), Some(root)) if !site.is_empty() && !root.is_empty() => {
            Some(Fixture { site, root })
        }
        _ => None,
    }
}

/// Returns the fixture from [`FIXTURE_SITE_ENV`] / [`FIXTURE_ROOT_ENV`];
/// when either is unset or empty prints `SKIPPED (<test>): …` and returns
/// `None` (e.g. `sudo` dropped them, or no fixture was spawned).
///
/// # Panics
/// Inside the e2e image ([`in_e2e_image`]) without the fixture: there the
/// runner always provides it, so a skip would hide a broken run.
pub fn fixture_or_skip(test: &str) -> Option<Fixture> {
    let var = |name: &str| std::env::var(name).ok();
    let fixture = fixture_from(var(FIXTURE_SITE_ENV), var(FIXTURE_ROOT_ENV));
    if fixture.is_none() {
        assert!(
            !in_e2e_image(),
            "{test}: {E2E_IMAGE_ENV}=1 but {FIXTURE_SITE_ENV}/{FIXTURE_ROOT_ENV} are not set"
        );
        print_skip(
            test,
            &format!(
                "needs the WordPress fixture ({FIXTURE_SITE_ENV} + {FIXTURE_ROOT_ENV}; set by e2sp-e2e-run-tests)"
            ),
        );
    }
    fixture
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_in_path_prefers_the_earlier_name() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let path = std::env::join_paths([a.path(), b.path()]).unwrap();
        assert_eq!(first_in_path(&DB_CLIENTS, &path), None);
        // A directory of that name is not a client.
        std::fs::create_dir(a.path().join("mariadb")).unwrap();
        std::fs::write(a.path().join("mysql"), "").unwrap();
        assert_eq!(first_in_path(&DB_CLIENTS, &path), Some("mysql"));
        // The name's rank counts, not the directory's.
        std::fs::write(b.path().join("mariadb"), "").unwrap();
        assert_eq!(first_in_path(&DB_CLIENTS, &path), Some("mariadb"));
        assert_eq!(first_in_path(&DB_CLIENTS, OsStr::new("")), None);
    }

    #[test]
    fn e2e_image_value_is_exactly_one() {
        assert!(is_e2e_image_value(Some(OsStr::new("1"))));
        for other in ["", "0", "true", "yes", " 1", "1 ", "11"] {
            assert!(!is_e2e_image_value(Some(OsStr::new(other))), "{other:?}");
        }
        assert!(!is_e2e_image_value(None));
    }

    #[test]
    fn fake_acme_version_needs_success_and_marker() {
        let fake = b"https://github.com/acmesh-official/acme.sh\nv3.1.8\ne2sp-fake-acme (offline emulator)\n";
        assert!(is_fake_acme_version(true, fake));
        assert!(!is_fake_acme_version(false, fake));
        assert!(!is_fake_acme_version(
            true,
            b"https://github.com/acmesh-official/acme.sh\nv3.1.8\n"
        ));
        assert!(!is_fake_acme_version(true, b""));
    }

    #[test]
    fn fixture_needs_both_values_non_empty() {
        let some = |v: &str| Some(v.to_string());
        assert_eq!(
            fixture_from(some("a.test"), some("/var/www/html/a.test")),
            Some(Fixture {
                site: "a.test".into(),
                root: "/var/www/html/a.test".into()
            })
        );
        assert_eq!(fixture_from(some("a.test"), None), None);
        assert_eq!(fixture_from(None, some("/r")), None);
        assert_eq!(fixture_from(some(""), some("/r")), None);
        assert_eq!(fixture_from(some("a.test"), some("")), None);
        assert_eq!(fixture_from(None, None), None);
    }

    #[test]
    fn lock_survives_a_panicking_holder() {
        let mutex = std::sync::Arc::new(Mutex::new(()));
        let held = std::sync::Arc::clone(&mutex);
        let crashed = std::thread::spawn(move || {
            let _guard = lock_ignoring_poison(&held);
            panic!("test panicked while holding the root lock");
        })
        .join();
        assert!(crashed.is_err());
        assert!(mutex.is_poisoned());
        drop(lock_ignoring_poison(&mutex));
    }

    #[test]
    fn root_test_lock_is_reacquirable() {
        drop(root_test_lock());
        drop(root_test_lock());
    }
}
