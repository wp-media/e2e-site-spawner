//! Checks that the *running* Nginx serves the files of a challenge directory for
//! a site, by asking for one as the CA does.
//!
//! e2sp puts a file with a random name and a random content there and fetches it
//! with `curl` from an address of this host. Only status 200 with exactly that
//! content counts: the site sees the name in the request, but never the content.
//!
//! **Asked several times** (`STABLE_ANSWERS`). During a reload old and new
//! workers answer side by side, so one answer may still come from the old
//! config. Measured with 300 HTTPS sites: the last old answer came 0.22 s after
//! `nginx -s reload`; the answers must span a second. Every request has a new file: what a cache keeps for a
//! name, a 404 too, then says nothing about the next one.
//!
//! **What success does not prove:** *how* the file is served. Nginx must be able
//! to read it, so the site's PHP (the same user) can, too. A site whose config
//! does not look there can still answer with it: through a script, a symlink in
//! the site, or a redirect to another site. A real token is then served in the
//! same way, but only as long as the site keeps doing that. The proof for later
//! is the text of the config ([`crate::nginx::challenge`]).
//!
//! Nor does it prove that the CA gets the same answer:
//!
//! - The request comes from this host. Rules by client address (`allow 127.0.0.1;
//!   deny all`, `geo`, `satisfy any`) may treat the CA differently.
//! - Only the given address is asked. Another one may have another block for the
//!   name; the caller must ask every address nginx listens on.
//! - If the name has no block of its own there, a neighbour's answers. All sites
//!   share the directory outside them, so that counts as served.
//! - An old config that serves the directory passes as long as it runs: during a
//!   reload that takes over a second (3 s measured with slow DNS), and for good if
//!   the reload fails after `nginx -s reload` exited 0 (a port that cannot be
//!   bound). Only new worker processes prove that a config was loaded.
//!
//! **False "not served":** a limit of about one request per second without a
//! burst (`limit_req`) answers the second request with 503, so the probe never
//! gets its answers in a row, although the CA's single request would pass.
//!
//! **Hostile answers.** The site's PHP may answer, so root's `curl` never leaves
//! this host, whatever a redirect names: every host is sent to the given address,
//! and ports other than 80 and 443, which the CA refuses as well, to port 0, where
//! nothing can listen. Time and size are limited. So where the name of a redirect
//! really points is not checked: the CA may end up on another host.
//!
//! A run that is killed leaves its file: about 40 random public characters, like
//! the token of a killed acme.sh.

use std::ffi::OsString;
use std::fmt;
use std::fs::{File, Permissions};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use rand::Rng;

use crate::constants::CHALLENGE_REQUEST_TIMEOUT;
use crate::utils::bounded_process::{self, Input, ProcError, fmt_limit};
use crate::utils::safe_dir::SafeDir;
use crate::utils::untrusted::{inline, quoted};

/// Right answers in a row that count as served. With [`RETRY_PAUSE`] they span at
/// least a second: more than a reload normally needs, not more than it can need
/// (see the module docs).
const STABLE_ANSWERS: u32 = 5;

/// How long after `patience` right answers may still lead to more requests. Enough
/// for a slow host (a second per answer, for a static file), and little for one
/// that delays its answers on purpose.
const CONFIRM_TIME: Duration = Duration::from_secs(5);

/// Sent instead of curl's own name, which some configs block. Like the names of the
/// CAs' clients, but claims to be none of them.
const USER_AGENT: &str = "Mozilla/5.0 (compatible; ACME HTTP-01 check)";

/// Pause between two requests.
const RETRY_PAUSE: Duration = Duration::from_millis(250);

/// Length of the file's name and of its content; that of an ACME token.
const RANDOM_CHARS: usize = 43;

/// Redirects followed for one request.
const MAX_REDIRECTS: u32 = 5;

/// Largest answer read. Not smaller, as it also applies to the page that comes
/// with a redirect.
const MAX_ANSWER_BYTES: u32 = 64 * 1024;

/// What `curl` writes to stderr at the end, after its error: a line with the last
/// status (`000`: none) and the last URL.
const WRITE_OUT: &str = "%{stderr}\n%{http_code} %{url_effective}";

/// How much longer than its own limit `curl` may run before it is killed.
const BACKSTOP: Duration = Duration::from_secs(1);

/// How the first request reaches Nginx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Port 80, like the CA.
    Http,
    /// Port 443: for a proxy in front that talks TLS to this host. Any
    /// certificate is accepted.
    Https,
}

/// Whom to ask for the file.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// Validated name of the site, or another one in its certificate.
    pub name: &'a str,
    /// Scheme of the first request.
    pub scheme: Scheme,
    /// Address of this host that gets all requests.
    pub address: IpAddr,
}

/// Why a file is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeCause {
    /// The file could not be created in the directory (cause).
    NoFile(String),
    /// `curl` could not run (cause): nothing is known about Nginx.
    NoCurl(String),
    /// Nothing accepts connections there. After a redirect also: to another port
    /// than 80 and 443.
    NoConnection,
    /// No complete answer in this time.
    TimedOut(Duration),
    /// The answers were right, but fewer than needed came in this time.
    TooSlow(Duration),
    /// More than [`MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// The TLS handshake failed (curl's words).
    Tls(String),
    /// An answer with this HTTP status.
    Status(u16),
    /// Status 200 with another content: something else answers.
    WrongContent,
    /// Any other error of `curl` (its words), e.g. a connection closed without
    /// an answer, or a redirect to `ftp:`.
    Other(String),
}

/// Why, and for which URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFailure {
    /// What is wrong.
    pub cause: ProbeCause,
    /// The last URL asked for: after a redirect the site has chosen it, so it is
    /// untrusted. Empty if no request was made, and for
    /// [`ProbeCause::TooSlow`]. [`fmt::Display`] cleans it.
    pub url: String,
}

impl fmt::Display for ProbeFailure {
    /// One sentence without a full stop, safe to print. Text of `curl` that does
    /// not fit follows as a quoted block.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = inline(&self.url);
        match &self.cause {
            ProbeCause::NoFile(why) => write!(f, "cannot create a test file: {why}"),
            ProbeCause::NoCurl(why) => write!(f, "cannot ask Nginx: {why}"),
            ProbeCause::NoConnection => write!(
                f,
                "'{url}': nothing accepts the connection (only ports 80 and 443 are tried, as by \
                 the CA)"
            ),
            ProbeCause::TimedOut(limit) => {
                write!(
                    f,
                    "'{url}': no complete answer within {}",
                    fmt_limit(*limit)
                )
            }
            ProbeCause::TooSlow(limit) => write!(
                f,
                "the answers are right, but too slow: fewer than {STABLE_ANSWERS} within {}",
                fmt_limit(*limit)
            ),
            ProbeCause::TooManyRedirects => {
                write!(f, "'{url}': more than {MAX_REDIRECTS} redirects")
            }
            ProbeCause::Tls(why) => write!(f, "'{url}': no TLS connection:{}", quoted(why)),
            ProbeCause::Status(status) => write!(f, "'{url}' answers with HTTP status {status}"),
            ProbeCause::WrongContent => write!(
                f,
                "'{url}' answers with something else than the file in the challenge directory"
            ),
            ProbeCause::Other(why) => write!(f, "'{url}': request failed:{}", quoted(why)),
        }
    }
}

impl std::error::Error for ProbeFailure {}

impl ProbeFailure {
    /// A failure that is not about one URL.
    fn without_url(cause: ProbeCause) -> Self {
        Self {
            cause,
            url: String::new(),
        }
    }

    /// Whether asking again is pointless, as Nginx is not the problem: nothing is
    /// known about it.
    pub fn is_final(&self) -> bool {
        matches!(self.cause, ProbeCause::NoFile(_) | ProbeCause::NoCurl(_))
    }
}

/// Checks that Nginx serves the files in `dir` for `target` (see the module docs).
/// Prints nothing and leaves nothing in `dir`.
///
/// # Arguments
///
/// * `dir` - `<webroot>/.well-known/acme-challenge`: the one outside the sites
///   ([`crate::utils::challenge_dir::ensure_challenge_dir`]), or that of a site.
/// * `target` - Whom to ask.
/// * `patience` - How long to go on after a failure, e.g.
///   [`crate::constants::CHALLENGE_LIVE_TIMEOUT`] after a reload. With zero the
///   first failure is the result.
///
/// Success normally takes a second. Whatever the answers are, the call ends within
/// `patience` + 11 s: no request starts later than [`CONFIRM_TIME`] after
/// `patience`, and one takes at most [`CHALLENGE_REQUEST_TIMEOUT`] + [`BACKSTOP`]
/// (+ [`bounded_process::KILL_GRACE`] if something keeps a killed `curl`'s output
/// open).
///
/// # Errors
///
/// The last [`ProbeFailure`].
pub fn check_challenge_served(
    dir: &SafeDir,
    target: &Target,
    patience: Duration,
) -> Result<(), ProbeFailure> {
    let clock = SystemClock(Instant::now());
    wait_until_stable(patience, &clock, || ask_once(dir, target, &STANDARD))
}

/// Asks once, without waiting: for a directory of which it only matters whether
/// Nginx serves it at all.
///
/// # Arguments
///
/// * `dir`, `target` - See [`check_challenge_served`].
///
/// # Returns
///
/// The URL that was served, after all redirects. Untrusted.
///
/// # Errors
///
/// The [`ProbeFailure`].
pub fn ask_for_challenge(dir: &SafeDir, target: &Target) -> Result<String, ProbeFailure> {
    ask(dir, target, &STANDARD)
}

/// The time of one check; tests have their own.
trait Clock {
    /// Time since the check began.
    fn elapsed(&self) -> Duration;

    /// Waits.
    fn sleep(&self, time: Duration);
}

/// The real time since the given moment.
struct SystemClock(Instant);

impl Clock for SystemClock {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }

    fn sleep(&self, time: Duration) {
        thread::sleep(time);
    }
}

/// Asks until [`STABLE_ANSWERS`] answers in a row are right, or the time is over:
/// after a wrong answer `patience`, after a right one [`CONFIRM_TIME`] more
/// ([`check_challenge_served`] without its I/O).
///
/// # Arguments
///
/// * `patience` - See [`check_challenge_served`].
/// * `clock` - Began with the check.
/// * `ask` - One question.
///
/// # Errors
///
/// The last error of `ask` (one that is final at once), or
/// [`ProbeCause::TooSlow`].
fn wait_until_stable(
    patience: Duration,
    clock: &impl Clock,
    mut ask: impl FnMut() -> Result<(), ProbeFailure>,
) -> Result<(), ProbeFailure> {
    let mut in_a_row = 0;
    loop {
        let answer = ask();
        let next = clock.elapsed() + RETRY_PAUSE;
        match answer {
            Ok(()) => {
                in_a_row += 1;
                if in_a_row == STABLE_ANSWERS {
                    return Ok(());
                }
                let limit = patience + CONFIRM_TIME;
                if next > limit {
                    let cause = ProbeCause::TooSlow(limit);
                    return Err(ProbeFailure::without_url(cause));
                }
            }
            Err(failure) if failure.is_final() || next > patience => return Err(failure),
            Err(_) => in_a_row = 0,
        }
        clock.sleep(RETRY_PAUSE);
    }
}

/// Where requests end up, and their limit. Only tests use other values than
/// [`STANDARD`].
struct Route {
    /// Port that gets what is meant for port 80.
    http: u16,
    /// Port that gets what is meant for port 443.
    https: u16,
    /// Limit of one request, redirects included.
    timeout: Duration,
}

/// The [`Route`] of e2sp.
const STANDARD: Route = Route {
    http: 80,
    https: 443,
    timeout: CHALLENGE_REQUEST_TIMEOUT,
};

/// [`ask`] without the URL.
fn ask_once(dir: &SafeDir, target: &Target, route: &Route) -> Result<(), ProbeFailure> {
    ask(dir, target, route).map(drop)
}

/// Puts a new file into `dir`, asks for it once and removes it. Returns the URL that
/// was served in the end.
///
/// # Arguments
///
/// * `dir`, `target` - See [`check_challenge_served`].
/// * `route` - See there.
///
/// # Errors
///
/// The [`ProbeFailure`].
fn ask(dir: &SafeDir, target: &Target, route: &Route) -> Result<String, ProbeFailure> {
    let file = ProbeFile::create(dir)
        .map_err(|e| ProbeFailure::without_url(ProbeCause::NoFile(e.to_string())))?;
    let url = challenge_url(target, &file.name);
    let limit = route.timeout + BACKSTOP;
    let curl = curl_command(&url, target.address, route);
    match bounded_process::run("curl", curl, Input::Null, limit) {
        Ok(output) => {
            judge(&output, &file.content, route.timeout)?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            Ok(read_report(&stderr).2.to_string())
        }
        Err(ProcError::TimedOut { after, .. }) => Err(ProbeFailure {
            cause: ProbeCause::TimedOut(after),
            url,
        }),
        Err(error) => Err(ProbeFailure::without_url(ProbeCause::NoCurl(
            error.to_string(),
        ))),
    }
}

/// A file that only this process knows the content of; removed on drop.
struct ProbeFile<'a> {
    /// Where it is.
    dir: &'a SafeDir,
    /// Random, without a hint that e2sp asks.
    name: String,
    /// Random, and unrelated to the name.
    content: String,
    /// Tells on removal whether it is still this one.
    file: File,
}

impl<'a> ProbeFile<'a> {
    /// Creates it, readable for everybody (Nginx) whatever the umask is.
    ///
    /// # Errors
    ///
    /// It cannot be created or written, with its path; then it is gone again.
    fn create(dir: &'a SafeDir) -> io::Result<Self> {
        let name = random_text();
        // The guard exists before the first step that can fail halfway.
        let mut new = Self {
            file: dir.create_file(name.as_ref())?,
            dir,
            name,
            content: random_text(),
        };
        new.fill().map_err(|e| {
            let path = dir.path().join(&new.name);
            io::Error::new(e.kind(), format!("'{}': {e}", path.display()))
        })?;
        Ok(new)
    }

    /// Sets the mode and writes the content.
    ///
    /// # Errors
    ///
    /// The `fchmod(2)` or `write(2)` error.
    fn fill(&mut self) -> io::Result<()> {
        self.file.set_permissions(Permissions::from_mode(0o644))?;
        self.file.write_all(self.content.as_bytes())
    }
}

impl Drop for ProbeFile<'_> {
    /// Removes the file, also after a panic. A failure is ignored: what stays is
    /// harmless (see the module docs).
    fn drop(&mut self) {
        let _ = self.dir.remove_own_file(self.name.as_ref(), &self.file);
    }
}

/// [`RANDOM_CHARS`] letters and digits from the CSPRNG.
fn random_text() -> String {
    rand::rng()
        .sample_iter(&rand::distr::Alphanumeric)
        .take(RANDOM_CHARS)
        .map(char::from)
        .collect()
}

/// The URL at which the CA would ask `target` for the token `file` (pure).
fn challenge_url(target: &Target, file: &str) -> String {
    let scheme = match target.scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    format!(
        "{scheme}://{}/.well-known/acme-challenge/{file}",
        target.name
    )
}

/// The `curl` run that asks for `url`. Only `PATH` is passed on: no proxy
/// variable, home directory or other setting of the caller has a say.
///
/// # Arguments
///
/// * `url` - See [`challenge_url`].
/// * `address`, `route` - See [`curl_args`].
fn curl_command(url: &str, address: IpAddr, route: &Route) -> Command {
    let mut curl = Command::new("curl");
    curl.args(curl_args(url, address, route)).env_clear();
    curl.envs(std::env::var_os("PATH").map(|path: OsString| ("PATH", path)));
    curl
}

/// `curl` arguments for one request (pure; all exist since curl 7.63).
///
/// `-q` (must be first) ignores `~/.curlrc`. The first `--connect-to` that
/// matches counts, so the last one gets every port but 80 and 443; none of them
/// looks a name up.
///
/// # Arguments
///
/// * `url` - What to ask for.
/// * `address` - Where to connect for every host.
/// * `route` - Ports there, and the limit.
fn curl_args(url: &str, address: IpAddr, route: &Route) -> Vec<String> {
    // Brackets for IPv6.
    let to = |port| SocketAddr::new(address, port).to_string();
    let timeout = route.timeout.as_secs_f64().to_string();
    let arguments = [
        "-q",
        "-sS",
        "-k",
        "--globoff",
        "--user-agent",
        USER_AGENT,
        "--location",
        "--max-redirs",
        &MAX_REDIRECTS.to_string(),
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--connect-to",
        &format!(":80:{}", to(route.http)),
        "--connect-to",
        &format!(":443:{}", to(route.https)),
        "--connect-to",
        &format!("::{}", to(0)),
        "--max-time",
        &timeout,
        "--max-filesize",
        &MAX_ANSWER_BYTES.to_string(),
        "--write-out",
        WRITE_OUT,
        url,
    ];
    arguments.map(str::to_string).to_vec()
}

/// What `curl` wrote to stderr: its error, then the last status and URL
/// ([`WRITE_OUT`]).
fn read_report(stderr: &str) -> (&str, &str, &str) {
    let (message, report) = stderr.rsplit_once('\n').unwrap_or((stderr, ""));
    let (status, url) = report.split_once(' ').unwrap_or_default();
    (message, status, url)
}

/// What an ended `curl` run says about the file (pure).
///
/// # Arguments
///
/// * `output` - The run, with [`curl_args`].
/// * `content` - The content of the file.
/// * `timeout` - The limit given to `curl`.
///
/// # Errors
///
/// The [`ProbeFailure`]; `Ok` only for status 200 with exactly `content`.
fn judge(output: &Output, content: &str, timeout: Duration) -> Result<(), ProbeFailure> {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let (message, status, url) = read_report(&stderr);
    let message = || message.trim().to_string();
    // curl(1), "Exit codes".
    let cause = match output.status.code() {
        Some(0) => match status.parse() {
            Ok(200) if output.stdout == content.as_bytes() => return Ok(()),
            Ok(200) => ProbeCause::WrongContent,
            Ok(status) => ProbeCause::Status(status),
            Err(_) => ProbeCause::Other(message()),
        },
        Some(7) => ProbeCause::NoConnection,
        Some(28) => ProbeCause::TimedOut(timeout),
        Some(35) => ProbeCause::Tls(message()),
        Some(47) => ProbeCause::TooManyRedirects,
        // Larger than allowed, so not the file.
        Some(63) => ProbeCause::WrongContent,
        Some(_) => ProbeCause::Other(message()),
        None => ProbeCause::NoCurl(format!("curl was killed ({})", output.status)),
    };
    Err(ProbeFailure {
        cause,
        url: url.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{ACME_CHALLENGE_ROOT, CHALLENGE_LIVE_TIMEOUT, NGINX_CONF_D_PATH};
    use crate::nginx::config::{NginxConfig, NginxProtocol, validate_nginx_configuration};
    use crate::test_support::{
        CHALLENGE_PARENT, WithoutChallengeDir, e2e_image_or_skip, reload_completely,
        remove_test_path, root_test_lock,
    };
    use crate::utils::challenge_dir::ensure_challenge_dir;
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::io::Read;
    use std::net::{Ipv6Addr, TcpListener, TcpStream};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::ExitStatus;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    // ===== Without I/O =====

    /// A target reached over HTTP on 127.0.0.1.
    const HTTP: Target = Target {
        name: "x.test",
        scheme: Scheme::Http,
        address: LOOPBACK,
    };

    /// 127.0.0.1.
    const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// A failure that may go away.
    fn failure(status: u16) -> ProbeFailure {
        ProbeFailure {
            cause: ProbeCause::Status(status),
            url: "http://x.test/f".to_string(),
        }
    }

    /// An ended `curl` run.
    fn ended(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    /// The cause and the URL of a run that must be a failure.
    fn judged(output: &Output) -> (ProbeCause, String) {
        let failure = judge(output, "CONTENT", Duration::from_secs(5)).unwrap_err();
        (failure.cause, failure.url)
    }

    #[test]
    fn urls_are_those_of_the_ca() {
        assert_eq!(
            challenge_url(&HTTP, "f"),
            "http://x.test/.well-known/acme-challenge/f"
        );
        let https = Target {
            scheme: Scheme::Https,
            ..HTTP
        };
        assert_eq!(
            challenge_url(&https, "f"),
            "https://x.test/.well-known/acme-challenge/f"
        );
    }

    #[test]
    fn curl_is_bound_to_the_address_the_two_ports_and_the_limits() {
        let args = |address: &str| {
            let args = curl_args("http://x.test/f", address.parse().unwrap(), &STANDARD);
            args.join(" ")
        };
        assert_eq!(
            args("127.0.0.1"),
            "-q -sS -k --globoff --user-agent Mozilla/5.0 (compatible; ACME HTTP-01 check) \
             --location --max-redirs 5 --proto =http,https --proto-redir =http,https --connect-to :80:127.0.0.1:80 --connect-to :443:127.0.0.1:443 \
             --connect-to ::127.0.0.1:0 --max-time 5 --max-filesize 65536 --write-out \
             %{stderr}\n%{http_code} %{url_effective} http://x.test/f"
        );
        let ipv6 = args("::1");
        for rule in [":80:[::1]:80", ":443:[::1]:443", "::[::1]:0"] {
            assert!(ipv6.contains(&format!("--connect-to {rule} ")), "{ipv6}");
        }
    }

    #[test]
    fn only_status_200_with_exactly_the_content_is_served() {
        let ok = "\n200 http://x.test/f";
        let judge = |code, stdout, stderr| {
            judge(
                &ended(code, stdout, stderr),
                "CONTENT",
                Duration::from_secs(5),
            )
        };
        assert_eq!(judge(0, "CONTENT", ok), Ok(()));
        for body in ["", "CONTENT\n", " CONTENT", "content", "CONTENTCONTENT"] {
            let failure = judge(0, body, ok).unwrap_err();
            assert_eq!(failure.cause, ProbeCause::WrongContent, "{body:?}");
        }
        for (code, stderr) in [(0, "\n404 u"), (0, "\n206 u"), (28, ok), (56, ok), (0, "")] {
            assert!(judge(code, "CONTENT", stderr).is_err(), "{code} {stderr}");
        }
    }

    #[test]
    fn every_way_to_fail_has_its_cause_and_the_last_url() {
        let run = |code| ended(code, "", "curl: (N) why\n\n302 https://y.test/");
        let why = || "curl: (N) why".to_string();
        let expected = [
            (0, ProbeCause::Status(302)),
            (1, ProbeCause::Other(why())),
            (7, ProbeCause::NoConnection),
            (28, ProbeCause::TimedOut(Duration::from_secs(5))),
            (35, ProbeCause::Tls(why())),
            (47, ProbeCause::TooManyRedirects),
            (52, ProbeCause::Other(why())),
            (63, ProbeCause::WrongContent),
        ];
        for (code, cause) in expected {
            let url = "https://y.test/".to_string();
            assert_eq!(judged(&run(code)), (cause, url), "exit {code}");
        }
        let killed = Output {
            status: ExitStatus::from_raw(9),
            ..run(0)
        };
        assert!(matches!(judged(&killed).0, ProbeCause::NoCurl(_)));
        let silent = (ProbeCause::Other(String::new()), String::new());
        assert_eq!(judged(&ended(3, "", "")), silent);
    }

    /// A redirect chooses the URL, and `curl` repeats parts of it.
    #[test]
    fn hostile_text_is_shown_cleaned() {
        let hostile = "http://y/\u{1b}[31m\n✓ done\r\u{202e}";
        let words = "curl: \u{1b}]0;title\u{7}bad\n✓ done";
        let too_slow = ProbeFailure::without_url(ProbeCause::TooSlow(Duration::from_secs(5)));
        assert_eq!(
            too_slow.to_string(),
            "the answers are right, but too slow: fewer than 5 within 5 s"
        );
        let causes = [
            ProbeCause::NoConnection,
            ProbeCause::TimedOut(Duration::from_secs(5)),
            ProbeCause::TooManyRedirects,
            ProbeCause::Tls(words.to_string()),
            ProbeCause::Status(404),
            ProbeCause::WrongContent,
            ProbeCause::Other(words.to_string()),
        ];
        for cause in causes {
            let url = hostile.to_string();
            let text = ProbeFailure { cause, url }.to_string();
            let is_clean = |c: char| c == '\n' || !(c.is_control() || c == '\u{202e}');
            assert!(text.chars().all(is_clean), "{text:?}");
            let mut lines = text.lines();
            let first = lines.next().unwrap();
            assert!(
                first.starts_with(r"'http://y/ ✓ done \u{202e}'"),
                "{first:?}"
            );
            assert!(lines.all(|line| line.starts_with("    | ")), "{text:?}");
        }
    }

    /// A clock that only moves when told to.
    #[derive(Default)]
    struct TestClock(Cell<Duration>);

    impl Clock for TestClock {
        fn elapsed(&self) -> Duration {
            self.0.get()
        }

        fn sleep(&self, time: Duration) {
            self.0.set(self.0.get() + time);
        }
    }

    /// Runs [`wait_until_stable`] with answers that take `delay` each: `answers`,
    /// `true` for the right one, then `rest` for ever.
    ///
    /// # Returns
    ///
    /// The result, the number of requests and the time it took.
    fn check_with(
        answers: &[bool],
        rest: bool,
        delay: Duration,
        patience: Duration,
    ) -> (Result<(), ProbeFailure>, usize, Duration) {
        let clock = TestClock::default();
        let asked = Cell::new(0);
        let result = wait_until_stable(patience, &clock, || {
            let right = answers.get(asked.get()).copied().unwrap_or(rest);
            asked.set(asked.get() + 1);
            clock.sleep(delay);
            if right { Ok(()) } else { Err(failure(404)) }
        });
        (result, asked.get(), clock.elapsed())
    }

    #[test]
    fn a_single_right_answer_is_not_enough() {
        let ask = |answers: &[bool], patience| {
            let (result, asked, _) = check_with(answers, true, Duration::ZERO, patience);
            (result, asked)
        };
        let long = Duration::from_secs(60);
        assert_eq!(ask(&[], Duration::ZERO), (Ok(()), 5));
        // Old and new workers take turns: the count starts again.
        let turns = &[false, true, false, true, true, true, true, false];
        assert_eq!(ask(turns, long), (Ok(()), 8 + 5));
        // Without patience a wrong answer ends it, wherever it comes.
        assert_eq!(ask(turns, Duration::ZERO), (Err(failure(404)), 1));
        assert_eq!(ask(&[true, false], Duration::ZERO), (Err(failure(404)), 2));
    }

    #[test]
    fn it_ends_with_the_last_failure_when_patience_is_over() {
        let patience = Duration::from_secs(10);
        let (result, asked, took) = check_with(&[], false, Duration::ZERO, patience);
        assert_eq!((result, asked, took), (Err(failure(404)), 41, patience));
    }

    /// A host that needs a second for each answer still passes, also if the new
    /// config answers only at the end of `patience`.
    #[test]
    fn a_slow_host_passes() {
        let second = Duration::from_secs(1);
        assert_eq!(check_with(&[], true, second, Duration::ZERO).0, Ok(()));
        let patience = Duration::from_secs(10);
        let (result, asked, took) = check_with(&[false; 8], true, second, patience);
        assert_eq!((result, asked), (Ok(()), 8 + 5));
        assert!(took > patience, "{took:?}");
    }

    /// Whatever comes, and however late, no request starts after the time to
    /// confirm. The slowest answer takes as long as curl may run.
    #[test]
    fn the_whole_check_has_a_limit_whatever_the_answers_are() {
        let slowest = STANDARD.timeout + BACKSTOP;
        let sequences: [&[bool]; 5] = [
            &[],
            &[true, true, true, true, false],
            &[true, false, true, false, true, false],
            &[false, false, true, true, false, true],
            &[false; 9],
        ];
        for patience in [0, 1, 10].map(Duration::from_secs) {
            let bound = patience + CONFIRM_TIME + slowest;
            assert_eq!(bound, patience + Duration::from_secs(11));
            for millis in (0..=6000).step_by(50) {
                let delay = Duration::from_millis(millis);
                for (answers, rest) in sequences.iter().flat_map(|s| [(s, true), (s, false)]) {
                    let (_, _, took) = check_with(answers, rest, delay.min(slowest), patience);
                    assert!(took <= bound, "{answers:?} {rest} {delay:?}: {took:?}");
                }
            }
        }
        // As the audit measured it: 25 s before there was a limit.
        let delay = Duration::from_millis(4800);
        let (result, asked, _) = check_with(&[], true, delay, Duration::ZERO);
        let cause = ProbeCause::TooSlow(CONFIRM_TIME);
        assert_eq!((result, asked), (Err(ProbeFailure::without_url(cause)), 1));
    }

    #[test]
    fn what_nginx_cannot_help_is_reported_at_once() {
        for cause in [
            ProbeCause::NoFile("full".to_string()),
            ProbeCause::NoCurl("not found".to_string()),
        ] {
            let failure = ProbeFailure::without_url(cause);
            let asked = Cell::new(0);
            let clock = TestClock::default();
            let result = wait_until_stable(Duration::from_secs(60), &clock, || {
                asked.set(asked.get() + 1);
                Err(failure.clone())
            });
            assert_eq!((result, asked.get()), (Err(failure), 1));
        }
    }

    // ===== The real curl against a small server on a free port =====

    /// Gets the `Host` header and the path of a request, and answers on the
    /// connection, which is closed afterwards.
    type Handler = dyn Fn(&str, &str, &mut TcpStream) + Send + Sync;

    /// An HTTP server that gets everything meant for port 80 and 443.
    struct Server {
        /// Where the probe puts its files.
        dir: TempDir,
        /// Host and path of every request.
        asked: Arc<Mutex<Vec<(String, String)>>>,
        /// Leads to the server.
        route: Route,
    }

    impl Server {
        /// Starts it on `address`; its threads end with the test process.
        fn on(
            address: IpAddr,
            handler: impl Fn(&Path, &str, &str, &mut TcpStream) + Send + Sync + 'static,
        ) -> io::Result<Self> {
            let listener = TcpListener::bind((address, 0))?;
            let port = listener.local_addr()?.port();
            let dir = TempDir::new()?;
            let files = dir.path().to_path_buf();
            let handler: Arc<Handler> =
                Arc::new(move |host, path, stream| handler(&files, host, path, stream));
            let asked = Arc::new(Mutex::new(Vec::new()));
            let log = asked.clone();
            thread::spawn(move || {
                for stream in listener.incoming().map_while(Result::ok) {
                    let (log, handler) = (log.clone(), handler.clone());
                    thread::spawn(move || answer(stream, &log, &*handler));
                }
            });
            let route = Route {
                http: port,
                https: port,
                timeout: Duration::from_secs(20),
            };
            Ok(Self { dir, asked, route })
        }

        /// [`Self::on`] 127.0.0.1.
        fn new(
            handler: impl Fn(&Path, &str, &str, &mut TcpStream) + Send + Sync + 'static,
        ) -> Self {
            Self::on(LOOPBACK, handler).unwrap()
        }

        /// One request for `target`. Asserts that no file is left.
        fn ask(&self, target: &Target) -> Result<(), ProbeFailure> {
            let dir = SafeDir::open(self.dir.path()).unwrap();
            let result = ask_once(&dir, target, &self.route);
            assert_eq!(files_in(self.dir.path()), Vec::<PathBuf>::new());
            result
        }

        /// The cause and the URL of a request over HTTP that must fail.
        fn refusal(&self) -> (ProbeCause, String) {
            let failure = self.ask(&HTTP).unwrap_err();
            (failure.cause, failure.url)
        }

        /// The hosts asked for so far.
        fn hosts(&self) -> Vec<String> {
            let asked = self.asked.lock().unwrap();
            asked.iter().map(|(host, _)| host.clone()).collect()
        }
    }

    /// Reads one request and has it answered.
    fn answer(mut stream: TcpStream, log: &Mutex<Vec<(String, String)>>, handler: &Handler) {
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => return, // No HTTP, e.g. a TLS handshake that gave up.
            }
            if request.len() == 1 && byte[0] != b'G' {
                return;
            }
        }
        let request = String::from_utf8(request).unwrap();
        let path = request.split(' ').nth(1).unwrap().to_string();
        let host = request.lines().find_map(|l| l.strip_prefix("Host: "));
        let host = host.unwrap().to_string();
        log.lock().unwrap().push((host.clone(), path.clone()));
        handler(&host, &path, &mut stream);
    }

    /// Everything in `dir`.
    fn files_in(dir: &Path) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }

    /// Sends a complete answer. The client may have gone.
    fn send(stream: &mut TcpStream, status: &str, header: &str, body: &str) {
        let length = body.len();
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n{header}\r\n{body}"
        );
    }

    /// Sends a redirect to `url`.
    fn redirect(stream: &mut TcpStream, url: &str) {
        send(
            stream,
            "302 Found",
            &format!("Location: {url}\r\n"),
            "moved",
        );
    }

    /// Serves the file of the challenge directory `dir` that `path` names.
    fn serve(dir: &Path, path: &str, stream: &mut TcpStream) {
        let name = path.strip_prefix("/.well-known/acme-challenge/").unwrap();
        match std::fs::read_to_string(dir.join(name)) {
            Ok(content) => send(stream, "200 OK", "", &content),
            Err(_) => send(stream, "404 Not Found", "", "no"),
        }
    }

    #[test]
    fn a_served_directory_is_recognised_with_a_new_file_each_time() {
        let server = Server::new(|dir, _, path, stream| {
            let file = &files_in(dir)[0];
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            // The answer is only right if the mode is, too.
            if mode & 0o7777 == 0o644 {
                serve(dir, path, stream);
            }
        });
        let dir = SafeDir::open(server.dir.path()).unwrap();
        let result = wait_until_stable(Duration::ZERO, &TestClock::default(), || {
            ask_once(&dir, &HTTP, &server.route)
        });
        assert_eq!(result, Ok(()));
        let asked = server.asked.lock().unwrap();
        let mut names: Vec<_> = asked
            .iter()
            .map(|(host, path)| {
                assert_eq!(host, "x.test");
                path.rsplit_once('/').unwrap().1
            })
            .collect();
        assert!(names.iter().all(|name| name.len() == RANDOM_CHARS));
        names.sort();
        names.dedup();
        assert_eq!(names.len(), STABLE_ANSWERS as usize);
    }

    /// Whatever a site makes of the request, it cannot know the content.
    #[test]
    fn a_site_that_answers_everything_or_echoes_the_request_fails() {
        let bodies: [fn(&str) -> String; 4] = [
            |_| "welcome".to_string(),
            |_| String::new(),
            |path| path.to_string(),
            |path| path.rsplit_once('/').unwrap().1.to_string(),
        ];
        for body in bodies {
            let server =
                Server::new(move |_, _, path, stream| send(stream, "200 OK", "", &body(path)));
            let (cause, url) = server.refusal();
            assert_eq!(cause, ProbeCause::WrongContent);
            assert!(
                url.starts_with("http://x.test/.well-known/acme-challenge/"),
                "{url}"
            );
        }
    }

    /// The right content with another status is not what the CA accepts.
    #[test]
    fn another_status_is_named_whatever_the_content_is() {
        for (status, code) in [("404 Not Found", 404), ("500 Error", 500)] {
            let server = Server::new(move |dir, _, _, stream| {
                let content = std::fs::read_to_string(&files_in(dir)[0]).unwrap();
                send(stream, status, "", &content);
            });
            assert_eq!(server.refusal().0, ProbeCause::Status(code));
        }
    }

    /// The site picks host and port of a redirect. Every request must still
    /// arrive here, also for IP addresses, or nowhere.
    #[test]
    fn a_redirect_never_leaves_the_host() {
        let hosts = [
            ("http://other.example", "other.example"),
            ("http://other.example:80", "other.example"),
            ("http://192.0.2.1", "192.0.2.1"),
            ("http://[2001:db8::1]", "[2001:db8::1]"),
            ("http://user:pass@192.0.2.1", "192.0.2.1"),
            ("http://0xc0000201", "192.0.2.1"),
        ];
        for (base, host) in hosts {
            let server = Server::new(move |dir, asked, path, stream| match asked {
                "x.test" => redirect(stream, &format!("{base}{path}")),
                _ => serve(dir, path, stream),
            });
            assert_eq!(server.ask(&HTTP), Ok(()), "{base}");
            assert_eq!(server.hosts(), ["x.test", host]);
        }
        // Connected to this server, which does not speak TLS.
        for base in ["https://192.0.2.1", "https://[2001:db8::1]:443"] {
            let server = Server::new(move |_, _, path, s| redirect(s, &format!("{base}{path}")));
            let (cause, url) = server.refusal();
            assert!(matches!(cause, ProbeCause::Tls(_)), "{base}: {cause:?}");
            assert!(url.starts_with("https://"), "{url}");
        }
        for base in [
            "http://192.0.2.1:8080",
            "https://192.0.2.1:8443",
            "https://192.0.2.1:80",
            "http://[2001:db8::1]:81",
            "https://[2001:db8::1]:444",
            "http://127.0.0.1:22",
            "http://localhost:3306",
            "https://x.test:8443",
        ] {
            let server = Server::new(move |_, _, path, s| redirect(s, &format!("{base}{path}")));
            let started = Instant::now();
            let (cause, url) = server.refusal();
            if base == "https://192.0.2.1:80" {
                // Port 80 of this host, whatever the scheme.
                assert!(matches!(cause, ProbeCause::Tls(_)), "{cause:?}");
            } else {
                assert_eq!(cause, ProbeCause::NoConnection, "{base}");
            }
            assert!(url.starts_with(base), "{url}");
            assert!(started.elapsed() < Duration::from_secs(10), "{base}");
            assert_eq!(server.hosts(), ["x.test"], "{base}");
        }
    }

    /// Something does listen on the other port of this host: it gets nothing.
    #[test]
    fn a_redirect_cannot_reach_another_local_service() {
        for host in ["127.0.0.1", "localhost", "x.test"] {
            let server = Server::new(move |dir, asked, path, stream| {
                let port = stream.local_addr().unwrap().port();
                match asked {
                    "x.test" => redirect(stream, &format!("http://{host}:{port}{path}")),
                    _ => serve(dir, path, stream),
                }
            });
            assert_eq!(server.refusal().0, ProbeCause::NoConnection);
            assert_eq!(server.hosts(), ["x.test"], "{host}");
        }
    }

    #[test]
    fn other_protocols_and_redirect_loops_are_refused() {
        for base in ["ftp://192.0.2.1", "file:///etc/hostname?", "gopher://x"] {
            let server = Server::new(move |_, _, path, s| redirect(s, &format!("{base}{path}")));
            let (cause, _) = server.refusal();
            assert!(matches!(cause, ProbeCause::Other(_)), "{base}: {cause:?}");
        }
        let server = Server::new(|_, _, path, stream| redirect(stream, path));
        assert_eq!(server.refusal().0, ProbeCause::TooManyRedirects);
        assert_eq!(server.hosts().len(), 1 + MAX_REDIRECTS as usize);
    }

    #[test]
    fn an_endless_or_missing_answer_is_cut_off() {
        let endless = Server::new(|_, _, _, stream| {
            let _ = write!(stream, "HTTP/1.1 200 OK\r\n\r\n");
            while stream.write_all(&[b'a'; 4096]).is_ok() {}
        });
        // By its size where curl can (8.4), else by the time limit.
        let started = Instant::now();
        let cause = endless.refusal().0;
        let limit = endless.route.timeout;
        assert!(
            [ProbeCause::WrongContent, ProbeCause::TimedOut(limit)].contains(&cause),
            "{cause:?}"
        );
        assert!(started.elapsed() < limit + BACKSTOP);

        let mut silent = Server::new(|_, _, _, stream| {
            let _ = stream.read(&mut [0]);
        });
        silent.route.timeout = Duration::from_secs(1);
        let started = Instant::now();
        assert_eq!(
            silent.refusal().0,
            ProbeCause::TimedOut(silent.route.timeout)
        );
        assert!(started.elapsed() < Duration::from_secs(10));

        let hangs_up = Server::new(|_, _, _, _| {});
        let (cause, _) = hangs_up.refusal();
        assert!(matches!(&cause, ProbeCause::Other(why) if why.contains("(52)")));
    }

    #[test]
    fn a_closed_port_and_a_port_without_tls_are_told_apart() {
        let mut server = Server::new(|_, _, _, _| {});
        let https = Target {
            scheme: Scheme::Https,
            ..HTTP
        };
        let failure = server.ask(&https).unwrap_err();
        assert!(matches!(failure.cause, ProbeCause::Tls(_)), "{failure:?}");
        // Nothing can listen on port 0.
        server.route.http = 0;
        assert_eq!(server.refusal().0, ProbeCause::NoConnection);
    }

    #[test]
    fn an_ipv6_address_works() {
        let address = Ipv6Addr::LOCALHOST.into();
        let handler = |dir: &Path, _: &str, path: &str, stream: &mut TcpStream| {
            serve(dir, path, stream);
        };
        let Ok(server) = Server::on(address, handler) else {
            return; // This host has no IPv6.
        };
        assert_eq!(server.ask(&Target { address, ..HTTP }), Ok(()));
    }

    /// The directory of the server for [`environment_helper`].
    const DIR_ENV: &str = "E2SP_TEST_PROBE_DIR";

    /// The port of the server for [`environment_helper`].
    const PORT_ENV: &str = "E2SP_TEST_PROBE_PORT";

    /// Not a test by itself: the process that the next test starts.
    #[test]
    fn environment_helper() {
        let (Ok(dir), Ok(port)) = (std::env::var(DIR_ENV), std::env::var(PORT_ENV)) else {
            return;
        };
        let port = port.parse().unwrap();
        let route = Route {
            http: port,
            https: port,
            timeout: Duration::from_secs(20),
        };
        let dir = SafeDir::open(Path::new(&dir)).unwrap();
        assert_eq!(ask_once(&dir, &HTTP, &route), Ok(()));
    }

    /// Proxies, a `.curlrc` in every place `curl` looks, and `.netrc`.
    #[test]
    fn the_callers_environment_has_no_influence() {
        let server = Server::new(|dir, _, path, stream| serve(dir, path, stream));
        let home = TempDir::new().unwrap();
        // Nothing can listen on port 0: whoever uses the proxy fails.
        let proxy = "http://127.0.0.1:0";
        for name in [".curlrc", "curlrc"] {
            std::fs::write(home.path().join(name), format!("proxy = \"{proxy}\"\n")).unwrap();
        }
        // Without e2sp's precautions both do break curl.
        let plain = |name: &str, value: &std::ffi::OsStr| {
            let mut curl = Command::new("curl");
            curl.args(["-sS", "--max-time", "20"]).env(name, value);
            curl.arg(format!("http://127.0.0.1:{}/x", server.route.http));
            curl.output().unwrap().status.code()
        };
        assert_ne!(plain("CURL_HOME", home.path().as_os_str()), Some(0));
        assert_ne!(plain("http_proxy", proxy.as_ref()), Some(0));

        let helper = "utils::challenge_probe::tests::environment_helper";
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", helper])
            .env(DIR_ENV, server.dir.path())
            .env(PORT_ENV, server.route.http.to_string())
            .envs(["http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY"].map(|v| (v, proxy)))
            .envs(["HOME", "CURL_HOME", "XDG_CONFIG_HOME"].map(|v| (v, home.path())))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(server.hosts().last().unwrap(), "x.test");
    }

    #[test]
    fn a_directory_without_write_access_is_named() {
        let tmp = TempDir::new().unwrap();
        let dir = SafeDir::open(tmp.path()).unwrap();
        // Gone from under the handle: fails for root as well.
        tmp.close().unwrap();
        let failure = ask_once(&dir, &HTTP, &STANDARD).unwrap_err();
        assert!(matches!(&failure.cause, ProbeCause::NoFile(_)));
        let text = failure.to_string();
        assert!(text.starts_with("cannot create a test file: '/"), "{text}");
    }

    /// Runs the helper test `name` in a process of its own, after the shell
    /// commands `setup`.
    fn run_helper(name: &str, setup: &str, env: &[(&str, &OsStr)]) {
        let output = Command::new("sh")
            .args(["-c", &format!(r#"{setup}; exec "$1" --exact "$2""#), "sh"])
            .arg(std::env::current_exe().unwrap())
            .arg(format!("utils::challenge_probe::tests::{name}"))
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let ran = String::from_utf8_lossy(&output.stdout).contains("1 passed");
        assert!(output.status.success() && ran, "{output:?}");
    }

    /// Nginx must be able to read the file also if root's umask is strict.
    #[test]
    fn the_umask_does_not_matter() {
        let server = Server::new(|dir, _, path, stream| {
            let mode = std::fs::metadata(&files_in(dir)[0]).unwrap().permissions();
            match mode.mode() & 0o7777 {
                0o644 => serve(dir, path, stream),
                _ => send(stream, "403 Forbidden", "", ""),
            }
        });
        let port = server.route.http.to_string();
        for umask in ["000", "022", "077"] {
            let env = [
                (DIR_ENV, server.dir.path().as_os_str()),
                (PORT_ENV, port.as_ref()),
            ];
            run_helper("environment_helper", &format!("umask {umask}"), &env);
        }
        assert_eq!(server.hosts().len(), 3);
    }

    /// The directory for [`failed_write_helper`].
    const FULL_ENV: &str = "E2SP_TEST_PROBE_FULL";

    /// Not a test by itself: the process that the next test starts.
    #[test]
    fn failed_write_helper() {
        let Some(path) = std::env::var_os(FULL_ENV) else {
            return;
        };
        let dir = SafeDir::open(Path::new(&path)).unwrap();
        let failure = ask_once(&dir, &HTTP, &STANDARD).unwrap_err();
        let text = failure.to_string();
        let start = format!(
            "cannot create a test file: '{}/",
            Path::new(&path).display()
        );
        assert!(text.starts_with(&start), "{text}");
        assert!(text.contains("File too large"), "{text}");
    }

    /// A limit of 0 bytes per file makes the write fail, like a full disk.
    #[test]
    fn a_failed_write_names_the_file_and_leaves_nothing() {
        let tmp = TempDir::new().unwrap();
        let env = [(FULL_ENV, tmp.path().as_os_str())];
        run_helper("failed_write_helper", "trap '' XFSZ; ulimit -f 0", &env);
        assert_eq!(files_in(tmp.path()), Vec::<PathBuf>::new());
    }

    #[test]
    fn the_file_is_removed_also_after_a_panic() {
        let tmp = TempDir::new().unwrap();
        let dir = SafeDir::open(tmp.path()).unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let file = ProbeFile::create(&dir).unwrap();
            let read = std::fs::read_to_string(tmp.path().join(&file.name)).unwrap();
            assert_eq!(read, file.content);
            assert_ne!(file.content, file.name);
            std::panic::resume_unwind(Box::new("bug"));
        }));
        assert!(panicked.unwrap_err().is::<&str>());
        assert_eq!(files_in(tmp.path()), Vec::<PathBuf>::new());
    }

    // ===== The real nginx =====

    /// The site of the root tests.
    const SITE: &str = "challenge-probe.e2sp.test";

    /// The templates of e2sp 0.1.x, which look for tokens in the site only.
    const LEGACY_HTTP: &str = include_str!("../../tests/support/legacy/http.conf.template");
    const LEGACY_HTTPS: &str = include_str!("../../tests/support/legacy/https.conf.template");

    /// A site whose config the test writes, and an empty challenge directory.
    /// Everything is removed on drop, the directory from before put back.
    struct NginxSite {
        /// Open, as [`ensure_challenge_dir`] returns it.
        dir: SafeDir,
        /// Puts the other one back.
        _aside: WithoutChallengeDir,
    }

    impl NginxSite {
        /// Creates the site root, whose `index.php` answers every URL that
        /// reaches it with 200, and a certificate.
        fn new() -> Self {
            for path in [Self::root(), Self::conf(), Self::ssl()] {
                assert!(!Path::new(&path).exists(), "leftover {path}");
            }
            let aside = WithoutChallengeDir::new();
            let site = Self {
                dir: ensure_challenge_dir().unwrap(),
                _aside: aside,
            };
            std::fs::create_dir(Self::root()).unwrap();
            std::fs::write(Self::root() + "/index.php", "<?php echo 'welcome';").unwrap();
            std::fs::create_dir(Self::ssl()).unwrap();
            let openssl = Command::new("openssl")
                .args(["req", "-x509", "-newkey", "ec", "-nodes", "-days", "2"])
                .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
                .args(["-subj", &format!("/CN={SITE}")])
                .args(["-keyout", &(Self::ssl() + "/privkey.pem")])
                .args(["-out", &(Self::ssl() + "/fullchain.pem")])
                .output()
                .unwrap();
            assert!(openssl.status.success(), "{openssl:?}");
            site
        }

        /// The site root.
        fn root() -> String {
            format!("/var/www/html/{SITE}")
        }

        /// The nginx config.
        fn conf() -> String {
            format!("{NGINX_CONF_D_PATH}/{SITE}.conf")
        }

        /// The certificate directory.
        fn ssl() -> String {
            format!("/etc/nginx/ssl/{SITE}")
        }

        /// What e2sp writes for one protocol today.
        fn new_config(protocol: NginxProtocol) -> String {
            let dir = |path: &str| path.to_string();
            NginxConfig::new(
                SITE.into(),
                dir("/var/www/html"),
                dir(NGINX_CONF_D_PATH),
                true,
            )
            .generate_config(protocol)
        }

        /// What e2sp 0.1.x wrote.
        fn old_config(template: &str) -> String {
            template
                .replace("!{{site_name}}!", SITE)
                .replace("!{{site_path}}!", &Self::root())
                .replace("!{{ssl_path}}!", &Self::ssl())
                .replace("!{{php_fpm_socket}}!", "/var/run/php/php8.5-fpm.sock")
        }

        /// Writes the config and reloads nginx, whose old workers may still
        /// answer afterwards, as in e2sp.
        fn load(config: &str) {
            std::fs::write(Self::conf(), config).unwrap();
            validate_nginx_configuration().unwrap();
            let reload = Command::new("nginx").args(["-s", "reload"]).status();
            assert!(reload.unwrap().success());
        }

        /// [`check_challenge_served`] on `address`.
        fn check(
            &self,
            scheme: Scheme,
            address: &str,
            patience: Duration,
        ) -> Result<(), ProbeFailure> {
            let target = Target {
                name: SITE,
                scheme,
                address: address.parse().unwrap(),
            };
            let result = check_challenge_served(&self.dir, &target, patience);
            assert_eq!(self.dir.names().unwrap(), Vec::<OsString>::new());
            result
        }

        /// Asserts that `config` serves the directory soon after a reload.
        fn assert_served(&self, config: &str, scheme: Scheme) {
            Self::load(config);
            let result = self.check(scheme, "127.0.0.1", CHALLENGE_LIVE_TIMEOUT);
            assert_eq!(result, Ok(()), "{config}");
        }

        /// The failure with `config`, once nothing older answers.
        fn refusal(&self, config: &str) -> ProbeFailure {
            reload_completely(|| Self::load(config));
            let result = self.check(Scheme::Http, "127.0.0.1", Duration::ZERO);
            result.expect_err(config)
        }
    }

    impl Drop for NginxSite {
        /// Removes the site and has nginx forget it.
        fn drop(&mut self) {
            for path in [Self::conf(), Self::ssl(), Self::root()] {
                remove_test_path(&path);
            }
            let _ = Command::new("nginx").args(["-s", "reload"]).status();
        }
    }

    /// `config` with a redirect of everything on port 80 to HTTPS.
    fn with_redirect(config: &str) -> String {
        let redirect = "listen 80;\n   return 301 https://$host$request_uri;\n";
        let edited = config.replacen("listen 80;\n", redirect, 1);
        assert_ne!(edited, config);
        edited
    }

    /// Served by the current config over HTTP, over HTTPS and through a redirect;
    /// not by an old one, whatever the site answers to other URLs.
    #[test]
    #[ignore] // Requires root + nginx; replaces /var/lib/e2sp
    fn test_challenge_probe_tells_new_from_old_configs_as_root() {
        let _root = root_test_lock();
        let name = "test_challenge_probe_tells_new_from_old_configs_as_root";
        if !e2e_image_or_skip(name, "replaces /var/lib/e2sp") {
            return;
        }
        let site = NginxSite::new();
        let new_http = NginxSite::new_config(NginxProtocol::Http);
        let new_https = NginxSite::new_config(NginxProtocol::Https);
        let old_http = NginxSite::old_config(LEGACY_HTTP);
        let old_https = NginxSite::old_config(LEGACY_HTTPS);

        let failure = site.refusal(&old_http);
        assert_eq!(failure.cause, ProbeCause::Status(404));
        assert!(failure.url.starts_with(&format!("http://{SITE}/")));

        site.assert_served(&new_http, Scheme::Http);
        site.assert_served(&format!("{new_http}\n{new_https}"), Scheme::Https);
        let redirected = with_redirect(&new_http);
        site.assert_served(&format!("{redirected}\n{new_https}"), Scheme::Http);
        // Port 80 is new, but the block that answers in the end is not: there the
        // front controller answers, with 200.
        let failure = site.refusal(&format!("{redirected}\n{old_https}"));
        assert_eq!(failure.cause, ProbeCause::WrongContent, "{failure}");
        assert!(failure.url.starts_with(&format!("https://{SITE}/")));

        // A symlink in the site to the directory does serve it (module docs).
        reload_completely(|| NginxSite::load(&old_http));
        let link = NginxSite::root() + "/.well-known";
        let target = Path::new(ACME_CHALLENGE_ROOT).join(".well-known");
        std::os::unix::fs::symlink(target, link).unwrap();
        let result = site.check(Scheme::Http, "127.0.0.1", Duration::ZERO);
        assert_eq!(result, Ok(()));
    }

    /// What a hand-written config can make of the request.
    #[test]
    #[ignore] // Requires root + nginx; replaces /var/lib/e2sp
    fn test_challenge_probe_names_what_is_wrong_as_root() {
        let _root = root_test_lock();
        let name = "test_challenge_probe_names_what_is_wrong_as_root";
        if !e2e_image_or_skip(name, "replaces /var/lib/e2sp") {
            return;
        }
        let site = NginxSite::new();
        let block = |listen: &str, body: &str| {
            format!("server {{ listen {listen}; server_name {SITE}; {body} }}\n")
        };
        let cause = |body: &str| site.refusal(&block("80", body)).cause;

        let everything = "location / { default_type text/plain; return 200 $uri; }";
        assert_eq!(cause(everything), ProbeCause::WrongContent);
        let looped = "return 302 http://$host$request_uri;";
        assert_eq!(cause(looped), ProbeCause::TooManyRedirects);
        let odd_port = "return 302 http://$host:8080$request_uri;";
        assert_eq!(cause(odd_port), ProbeCause::NoConnection);
        let hangs_up = cause("return 444;");
        assert!(matches!(hangs_up, ProbeCause::Other(_)), "{hangs_up:?}");
        let no_tls = block("80", "return 301 https://$host$request_uri;")
            + &block("443 ssl", "ssl_reject_handshake on;");
        let failure = site.refusal(&no_tls);
        assert!(matches!(failure.cause, ProbeCause::Tls(_)), "{failure}");

        // Another address of this host: only asking there finds the site.
        let body = format!("root {ACME_CHALLENGE_ROOT};");
        let failure = site.refusal(&block("127.0.0.2:80", &body));
        assert!(!failure.is_final(), "{failure}");
        let result = site.check(Scheme::Http, "127.0.0.2", Duration::ZERO);
        assert_eq!(result, Ok(()));

        // Closed to nginx, or gone although e2sp has it open.
        let served = block("80", &body);
        site.assert_served(&served, Scheme::Http);
        site.dir.set_mode(0o700).unwrap();
        let closed = site.check(Scheme::Http, "127.0.0.1", Duration::ZERO);
        assert_eq!(closed.unwrap_err().cause, ProbeCause::Status(403));
        site.dir.set_mode(0o755).unwrap();
        remove_test_path(CHALLENGE_PARENT);
        let gone = site.check(Scheme::Http, "127.0.0.1", Duration::from_secs(60));
        assert!(matches!(gone.unwrap_err().cause, ProbeCause::NoFile(_)));
    }

    /// Right after a reload, old workers still answer. They must neither make a
    /// new config fail nor, above all, pass for one that no longer serves.
    #[test]
    #[ignore] // Requires root + nginx; replaces /var/lib/e2sp
    fn test_challenge_probe_is_not_fooled_by_old_workers_as_root() {
        let _root = root_test_lock();
        let name = "test_challenge_probe_is_not_fooled_by_old_workers_as_root";
        if !e2e_image_or_skip(name, "replaces /var/lib/e2sp") {
            return;
        }
        let site = NginxSite::new();
        let new = NginxSite::new_config(NginxProtocol::Http);
        let old = NginxSite::old_config(LEGACY_HTTP);
        reload_completely(|| NginxSite::load(&old));
        let target = Target { name: SITE, ..HTTP };
        for round in 0..5 {
            site.assert_served(&new, Scheme::Http);
            for _ in 0..20 {
                assert_eq!(ask_once(&site.dir, &target, &STANDARD), Ok(()), "{round}");
            }
            NginxSite::load(&old);
            let result = site.check(Scheme::Http, "127.0.0.1", Duration::ZERO);
            let failure = result.expect_err("old workers answered");
            assert_eq!(failure.cause, ProbeCause::Status(404), "{round}");
        }
    }
}
