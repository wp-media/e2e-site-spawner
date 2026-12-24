//! Asks PHP whether it really runs the `wp-config.php` that keeps a site closed
//! ([`crate::utils::wp_guard`]).
//!
//! OPcache keeps compiled files by their path. If a site was deleted and a new one has
//! its name, PHP can go on running the old, open `wp-config.php`, although the new one
//! is on the disk: until `opcache.revalidate_freq` is over, or for good with
//! `opcache.validate_timestamps=0`, or if the old one was a symlink to a file that is
//! still there. It names the same database, so any visitor could install the new
//! WordPress.
//!
//! **Every running PHP-FPM is asked**, whichever version the site uses: each has an
//! OPcache of its own. A request that Nginx got for the deleted site, e.g. an upload that
//! goes on for minutes, still ends at the version *that* one had, and nobody can tell
//! which that was; taken over when only the new site's version was asked. A later `--php`
//! leads to another one, too. All of them share one time limit, and right answers take
//! a millisecond each.
//!
//! **Asked several times in a row** (`ANSWERS`). OPcache is shared by all processes of
//! a PHP-FPM, but each remembers for itself where a symlink led to
//! (`realpath_cache_ttl`). So if the old `wp-config.php` was a symlink to a file that is
//! still there, the answers make it unlikely, but do not prove, that PHP stays with the
//! new file (known limit, see `docs/plans/wp-auto-setup.md`).

use std::cell::Cell;
use std::fmt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::constants::{GUARD_LIVE_TIMEOUT, GUARD_REQUEST_TIMEOUT, PHP_FPM_SOCKET_DIR};
use crate::utils::fpm::{Answer, FpmError, run_script};
use crate::utils::php::{PhpVersion, installed_fpm_versions};
use crate::utils::term::out;
use crate::utils::wp_guard::{WP_CONFIG_FILE, is_guard_answer};

/// Right answers in a row that count.
const ANSWERS: usize = 10;

/// Pause after a wrong answer.
const RETRY_PAUSE: Duration = Duration::from_millis(250);

/// How often PHP is asked whether it still runs the guard of a site that was opened. A
/// request that has just begun may still run it, but takes it out of OPcache.
const OPEN_TRIES: usize = 3;

/// Why a site does not count as closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotClosed {
    /// No PHP-FPM was found, so nobody could be asked.
    NoPhp,
    /// This one runs something else, or cannot be asked.
    Php(PhpVersion, Wrong),
}

/// Any answer but that of the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wrong {
    /// What PHP did instead, to follow "it".
    did: String,
    /// PHP-FPM itself says that it cannot open the file, see [`cannot_open`].
    cannot_open: bool,
}

impl Wrong {
    /// Anything that has nothing to do with opening the file.
    fn other(did: impl ToString) -> Self {
        Self {
            did: did.to_string(),
            cannot_open: false,
        }
    }
}

impl fmt::Display for NotClosed {
    /// The cause, and on a second line what to do.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPhp => write!(f, "no PHP-FPM socket was found in '{PHP_FPM_SOCKET_DIR}'"),
            Self::Php(
                version,
                Wrong {
                    did,
                    cannot_open: true,
                },
            ) => write!(
                f,
                "PHP-FPM {version} does not run the {WP_CONFIG_FILE} that keeps the site closed (it {did}): it cannot open the file, e.g. because of 'chroot' or 'open_basedir' in its pool, which a restart does not change. e2sp asks every PHP-FPM that runs, as a request to an earlier site with this name can still end there.\n  \
                 Let it read the site's directory, or, if no site uses it, stop it (sudo systemctl stop php{version}-fpm), then run the same e2sp command again."
            ),
            Self::Php(version, Wrong { did, .. }) => write!(
                f,
                "PHP-FPM {version} does not run the {WP_CONFIG_FILE} that keeps the site closed (it {did}). It probably still has the one of an earlier site with this name in OPcache, and then any visitor could install WordPress.\n  \
                 Restart it (sudo systemctl restart php{version}-fpm), then run the same e2sp command again. If that does not help and no site uses this version, stop it."
            ),
        }
    }
}

/// Waits until every running PHP-FPM answers for the site with the guard. Prints only
/// that it has to wait.
///
/// Milliseconds normally. Ends within [`GUARD_LIVE_TIMEOUT`] +
/// [`GUARD_REQUEST_TIMEOUT`].
///
/// # Arguments
///
/// * `site_root` - Root directory of a site that was closed on the disk
///   ([`crate::utils::wp_guard::close_new_site`]).
///
/// # Errors
///
/// The first PHP-FPM that did something else to the end.
pub(crate) fn wait_until_closed(site_root: &Path) -> Result<(), NotClosed> {
    let began = Instant::now();
    let versions = installed_fpm_versions(Path::new(PHP_FPM_SOCKET_DIR));
    let clock = Clock {
        elapsed: &|| began.elapsed(),
        pause: &thread::sleep,
    };
    wait_for_all(&versions, GUARD_LIVE_TIMEOUT, &clock, |version| {
        ask(version, site_root)
    })
}

/// Whether PHP still answers with the guard, although the site was just opened. That
/// needs `opcache.restrict_api` with `opcache.validate_timestamps=0` or a long
/// `opcache.revalidate_freq`: the guard cannot take itself out of OPcache then.
///
/// # Arguments
///
/// * `site_root` - Root directory of the site.
/// * `version` - The PHP-FPM version it uses.
pub(crate) fn is_still_closed(site_root: &Path, version: PhpVersion) -> bool {
    stays_closed(thread::sleep, || ask(version, site_root))
}

/// [`is_still_closed`] without its I/O.
///
/// # Arguments
///
/// * `pause` - Waits.
/// * `ask` - One question.
fn stays_closed(pause: impl Fn(Duration), ask: impl Fn() -> Result<Answer, FpmError>) -> bool {
    (0..OPEN_TRIES).all(|tried| {
        if tried > 0 {
            pause(RETRY_PAUSE);
        }
        ask().is_ok_and(|answer| is_guard_answer(answer.status, &answer.body))
    })
}

/// Asks the PHP-FPM `version` for the `wp-config.php` of the site.
///
/// # Errors
///
/// See [`run_script`].
fn ask(version: PhpVersion, site_root: &Path) -> Result<Answer, FpmError> {
    let socket = version.fpm_socket_path_in(Path::new(PHP_FPM_SOCKET_DIR));
    let site = site_root.file_name().unwrap_or_default().to_string_lossy();
    let script = site_root.join(WP_CONFIG_FILE);
    run_script(&socket, &site, &script, GUARD_REQUEST_TIMEOUT)
}

/// The time of one check; tests have their own.
struct Clock<'a> {
    /// Time since the check began.
    elapsed: &'a dyn Fn() -> Duration,
    /// Waits.
    pause: &'a dyn Fn(Duration),
}

/// [`wait_until_closed`] without its I/O.
///
/// # Arguments
///
/// * `versions` - Whom to ask.
/// * `patience` - No question is asked later than this.
/// * `clock` - Began with the check.
/// * `ask` - One question.
///
/// # Errors
///
/// See [`wait_until_closed`].
fn wait_for_all(
    versions: &[PhpVersion],
    patience: Duration,
    clock: &Clock,
    ask: impl Fn(PhpVersion) -> Result<Answer, FpmError>,
) -> Result<(), NotClosed> {
    if versions.is_empty() {
        return Err(NotClosed::NoPhp);
    }
    let is_told = Cell::new(false);
    for &version in versions {
        let ask_in_time = |_| match (clock.elapsed)() {
            elapsed if elapsed > patience => Err(Wrong::other("answers too slowly")),
            _ => check(ask(version)),
        };
        while let Err(wrong) = (0..ANSWERS).try_for_each(ask_in_time) {
            if (clock.elapsed)() + RETRY_PAUSE > patience {
                return Err(NotClosed::Php(version, wrong));
            }
            if !is_told.replace(true) {
                let limit = patience.as_secs();
                out!(
                    "PHP-FPM {version} does not run the new {WP_CONFIG_FILE} yet; waiting up to {limit} s..."
                );
            }
            (clock.pause)(RETRY_PAUSE);
        }
    }
    Ok(())
}

/// Whether an answer proves that this PHP-FPM lets nobody in: it runs the guard, or
/// not at all (its OPcache is empty when it starts again).
///
/// # Errors
///
/// What it did instead.
fn check(answer: Result<Answer, FpmError>) -> Result<(), Wrong> {
    match answer {
        Ok(answer) if is_guard_answer(answer.status, &answer.body) => Ok(()),
        Err(FpmError::NotRunning) => Ok(()),
        Ok(answer) => Err(Wrong {
            did: format!("answered with HTTP status {}", answer.status),
            cannot_open: cannot_open(&answer),
        }),
        Err(error) => Err(Wrong::other(error)),
    }
}

/// Whether PHP-FPM itself, not a script, says that there is no such file, or that it may
/// not run it (pure).
///
/// Still a refusal: that can have a cause that goes away by itself, e.g. a `.user.ini` of
/// the deleted site, which PHP remembers for `user_ini.cache_ttl` (300 s). Then PHP may go
/// on with the old `wp-config.php` in OPcache.
fn cannot_open(answer: &Answer) -> bool {
    matches!(
        (answer.status, &answer.body[..]),
        (404, b"File not found.\n" | b"No input file specified.\n") | (403, b"Access denied.\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// The versions asked in the tests.
    const PHP: [&str; 2] = ["8.1", "8.5"];

    /// Runs [`wait_for_all`] with 1 s of patience for [`PHP`]; `answers` gets the version
    /// and the number of questions asked before.
    ///
    /// # Returns
    ///
    /// The result, whom it asked, and how long it waited.
    fn run(
        answers: impl Fn(&str, usize) -> Result<Answer, FpmError>,
    ) -> (Result<(), NotClosed>, Vec<String>, Duration) {
        let time = Cell::new(Duration::ZERO);
        let asked = RefCell::new(Vec::new());
        let clock = Clock {
            elapsed: &|| time.get(),
            pause: &|pause| time.set(time.get() + pause),
        };
        let versions = PHP.map(|version| PhpVersion::parse(version).unwrap());
        let ask = |version: PhpVersion| {
            let count = asked.borrow().len();
            asked.borrow_mut().push(version.to_string());
            answers(&version.to_string(), count)
        };
        let result = wait_for_all(&versions, Duration::from_secs(1), &clock, ask);
        (result, asked.into_inner(), time.get())
    }

    /// The guard's answer.
    fn guard() -> Result<Answer, FpmError> {
        page(503, "Service Unavailable\n")
    }

    /// Any answer.
    fn page(status: u16, body: &str) -> Result<Answer, FpmError> {
        let body = body.as_bytes().to_vec();
        Ok(Answer { status, body })
    }

    /// [`NotClosed::Php`].
    fn stale(version: &str, did: &str) -> Result<(), NotClosed> {
        let version = PhpVersion::parse(version).unwrap();
        Err(NotClosed::Php(version, Wrong::other(did)))
    }

    #[test]
    fn every_version_is_asked_without_a_pause() {
        let (result, asked, waited) = run(|_, _| guard());
        assert_eq!((result, waited), (Ok(()), Duration::ZERO));
        assert_eq!(asked.len(), 2 * ANSWERS);
        assert!(asked[..ANSWERS].iter().all(|version| version == "8.1"));
        assert!(asked[ANSWERS..].iter().all(|version| version == "8.5"));
    }

    /// One that does not run lets nobody in either.
    #[test]
    fn a_stopped_php_is_no_obstacle() {
        let (result, ..) = run(|version, _| match version {
            "8.1" => Err(FpmError::NotRunning),
            _ => guard(),
        });
        assert_eq!(result, Ok(()));
    }

    /// Also if it is not the version of the site, and whatever it answers.
    #[test]
    fn an_old_file_is_waited_for_and_then_refused() {
        for (status, body) in [(200, ""), (500, "x"), (404, "<p>None</p>"), (503, "")] {
            let (result, asked, waited) = run(|version, _| match version {
                "8.1" => page(status, body),
                _ => guard(),
            });
            assert_eq!(
                result,
                stale("8.1", &format!("answered with HTTP status {status}"))
            );
            assert_eq!((asked.len(), waited), (5, Duration::from_secs(1)));
        }
        let (result, ..) = run(|_, _| Err(FpmError::TimedOut(Duration::from_secs(5))));
        assert_eq!(result, stale("8.1", "did not answer within 5 s"));
    }

    /// A right answer between wrong ones proves nothing: another process has given it.
    #[test]
    fn the_answers_must_be_right_in_a_row() {
        let (result, asked, _) = run(|_, count| match count {
            0 | 3 | 12 => page(200, ""),
            _ => guard(),
        });
        assert_eq!((result, asked.len()), (Ok(()), 13 + 2 * ANSWERS));
        let (result, ..) = run(|_, count| match count % ANSWERS {
            9 => page(200, ""),
            _ => guard(),
        });
        assert!(result.is_err());
    }

    /// Many slow answers must not add up.
    #[test]
    fn right_answers_that_take_too_long_are_refused() {
        let time = Cell::new(Duration::ZERO);
        let clock = Clock {
            elapsed: &|| time.get(),
            pause: &|_| panic!("the time is over"),
        };
        let ask = |_| {
            time.set(time.get() + Duration::from_millis(300));
            guard()
        };
        let versions = [PhpVersion::parse("8.5").unwrap()];
        let result = wait_for_all(&versions, Duration::from_secs(1), &clock, ask);
        assert_eq!(result, stale("8.5", "answers too slowly"));
        assert_eq!(time.get(), Duration::from_millis(1200));
    }

    #[test]
    fn nobody_to_ask_is_a_refusal() {
        let clock = Clock {
            elapsed: &|| Duration::ZERO,
            pause: &|_| panic!("there is nothing to wait for"),
        };
        let result = wait_for_all(&[], Duration::ZERO, &clock, |_| guard());
        assert_eq!(result, Err(NotClosed::NoPhp));
    }

    #[test]
    fn the_refusal_names_the_way_out() {
        let text = stale("8.1", "answered with HTTP status 500")
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("PHP-FPM 8.1 does not")
                && text.contains("(it answered with HTTP status 500)")
        );
        assert!(text.contains("sudo systemctl restart php8.1-fpm"), "{text}");
    }

    /// A restart would change nothing, so the text says what does.
    #[test]
    fn a_php_that_cannot_open_the_file_is_refused_with_that_cause() {
        for (status, body) in [
            (404, "File not found.\n"),
            (404, "No input file specified.\n"),
            (403, "Access denied.\n"),
        ] {
            let (result, ..) = run(|version, _| match version {
                "8.1" => page(status, body),
                _ => guard(),
            });
            let text = result.unwrap_err().to_string();
            assert!(text.contains(&format!("HTTP status {status}")), "{text}");
            assert!(text.contains("'open_basedir'"), "{text}");
            assert!(text.contains("systemctl stop php8.1-fpm"), "{text}");
            assert!(!text.contains("systemctl restart"), "{text}");
        }
    }

    /// Only if it is the guard every time: any other answer means that the site is open.
    #[test]
    fn an_opened_site_is_still_closed_only_if_the_guard_stays() {
        for (answers, closed) in [
            (vec![guard(), guard(), guard()], true),
            (vec![guard(), guard(), page(200, "")], false),
            (vec![page(500, "x")], false),
            (vec![Err(FpmError::NotRunning)], false),
        ] {
            let expected = answers.len();
            let (pauses, answers) = (Cell::new(0), RefCell::new(answers.into_iter()));
            let ask = || answers.borrow_mut().next().unwrap();
            assert_eq!(stays_closed(|_| pauses.set(pauses.get() + 1), ask), closed);
            assert_eq!(pauses.get() + 1, expected);
        }
    }
}
