//! Whether the CA gets the files of
//! [`crate::constants::ACME_CHALLENGE_ROOT`] for a site, on whichever address of
//! this host it asks.
//!
//! Every address on which the *site* is served must serve them: another `server`
//! block with a `listen` of its own may answer there
//! ([`crate::nginx::listen`]). An address on which not even a file in the site
//! directory is served has nothing to do with the site (Debian's default block on
//! `[::]:80`, a status page on `127.0.0.1:80`): the CA cannot have used it before
//! either, so it does not count. If a block there names the site, though, the caller
//! is told (`Served::unless`). To find that out, a file is put into the site for a
//! moment, but only where the other one was not served.
//!
//! **What is served alone never refuses a site**, nor that nobody can tell: any local
//! user can make a default block with an open `root` serve the site's files, by a
//! symlink, and any PHP of the site can hide what is served. So the config must also
//! say that a block that answers there, at the end of all redirects, names the site
//! or may look into its directory ([`crate::nginx::site_tie::SiteTie`]). If it does not, the caller is told, no more:
//! the renewal fails if the DNS sends the CA there, but it relied on somebody's
//! symlink before.
//!
//! Refused although the CA might get through: a port that wants the PROXY protocol
//! (`listen … proxy_protocol`) and names the site or is the only one, and a host
//! with so many addresses that do not answer that [`crate::constants::CHALLENGE_CHECK_TIMEOUT`] ends
//! the check.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::constants::{CHALLENGE_CHECK_TIMEOUT, CHALLENGE_REQUEST_TIMEOUT, WEB_SERVER_USER};
use crate::nginx::challenge_proof::lifted_rule_for_all_sites;
use crate::nginx::config::dump_nginx_configuration;
use crate::nginx::dir_use::dir_users;
use crate::nginx::listen::WebServers;
use crate::nginx::site_tie::SiteTie;
use crate::utils::challenge_dir::ensure_challenge_dir;
use crate::utils::challenge_probe::{
    ProbeCause, ProbeFailure, Scheme, Target, ask_for_challenge, check_challenge_served,
};
use crate::utils::safe_dir::SafeDir;
use crate::utils::untrusted::inline;

/// The directory outside the sites is served wherever the site is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Served {
    /// Another address where the CA must not be sent (what it answers), as it does
    /// not serve the directory outside. Either a block there names the site, but
    /// does not serve that, either; or no block there has to do with the site, but
    /// files of the site are served, or nobody can tell.
    pub unless: Option<String>,
}

/// Why the directory outside the sites is not known to be served for the site.
/// [`fmt::Display`] is a part of a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotServed {
    /// On some address only files in the site directory are.
    OnlySite(String),
    /// Neither is, on no address.
    Neither(String),
    /// Nobody can tell: this is not about Nginx's answers.
    Unknown(String),
}

impl fmt::Display for NotServed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::OnlySite(why) | Self::Neither(why) | Self::Unknown(why)) = self;
        f.write_str(why)
    }
}

/// Checks that the running Nginx serves the directory outside the sites for a site
/// (see the module docs; for what that does not prove:
/// [`crate::utils::challenge_probe`]). Prints nothing.
///
/// # Arguments
///
/// * `name` - Validated name of the site.
/// * `site_root` - The site directory.
/// * `patience` - How long to wait for a reload that was just asked for
///   ([`crate::constants::CHALLENGE_LIVE_TIMEOUT`]), else zero.
///
/// Normally takes a second per address, and ends within
/// [`CHALLENGE_CHECK_TIMEOUT`] + 30 s, plus `nginx -T`.
///
/// # Errors
///
/// See [`NotServed`].
pub fn check_served_to_ca(
    name: &str,
    site_root: &Path,
    patience: Duration,
) -> Result<Served, NotServed> {
    let outside = ensure_challenge_dir().map_err(|e| NotServed::Unknown(e.to_string()))?;
    let dump = dump_nginx_configuration().map_err(NotServed::Unknown)?;
    let host = Host {
        name,
        site_root,
        outside,
        servers: servers_of_nginx(&dump, name, site_root).map_err(NotServed::Unknown)?,
        began: Instant::now(),
    };
    check(&host, patience)
}

/// Whether Nginx may serve a site now although its own config is deactivated: another
/// config uses the site directory, active or not, or the block that answers for one of
/// the names has to do with the site (e.g. `root /var/www/html/$host`). Then renewals may
/// work today, by something that need not look into the directory outside the sites.
/// Or whether a rule for all sites would count for the CA only after a move
/// ([`lifted_rule_for_all_sites`]).
///
/// Reads what Nginx loads and `conf.d`; asks Nginx nothing.
///
/// # Arguments
///
/// * `site_name` - Validated site name; its own configs do not count.
/// * `site_root` - The site directory.
/// * `names` - All names of the certificates.
/// * `config` - The site's deactivated config.
///
/// # Returns
///
/// What it is, a sentence for people without its full stop; `None` if there is nothing.
///
/// # Errors
///
/// It cannot be checked.
pub fn who_serves_deactivated<'a>(
    site_name: &str,
    site_root: &Path,
    names: impl IntoIterator<Item = &'a str>,
    config: &str,
) -> Result<Option<String>, String> {
    let dump = dump_nginx_configuration();
    for dir in names_of_dir(site_root).map_err(|e| format!("the site directory: {e}"))? {
        let users = dir_users(site_name, &dir.to_string_lossy(), &dump, None)?;
        if !users.is_empty() {
            let users = users.join("', '");
            return Ok(Some(format!("'{users}' also uses the site directory")));
        }
    }
    let dump = dump?;
    for name in names {
        let servers = servers_of_nginx(&dump, name, site_root)?;
        if let Some(address) = tied_address(&servers, name) {
            return Ok(Some(format!(
                "on {address}, another `server` block that names the site or may look into its directory answers for '{name}'"
            )));
        }
    }
    let rule = lifted_rule_for_all_sites(&dump, config)?;
    Ok(rule.map(|rule| {
        format!(
            "Nginx has this line for all sites, and a location in the site's config has another rule for itself, which e2sp's lines for ACME challenges would not have: `{}`",
            inline(&rule)
        )
    }))
}

/// `dir`, and where it is if it is a symlink or below one: a config can use either.
///
/// # Errors
///
/// That cannot be found out. A directory that is not there is no error.
fn names_of_dir(dir: &Path) -> io::Result<BTreeSet<PathBuf>> {
    let real = match fs::canonicalize(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        real => Some(real?),
    };
    Ok([dir.to_path_buf()].into_iter().chain(real).collect())
}

/// The first address on which the block that answers for `name`, over HTTP or HTTPS, has
/// to do with the site (pure).
fn tied_address(servers: &WebServers, name: &str) -> Option<IpAddr> {
    let urls = ["http", "https"].map(|scheme| format!("{scheme}://{name}/"));
    let is_tied = |address| {
        urls.iter()
            .any(|url| servers.tie(address, url) > SiteTie::None)
    };
    let mut addresses = servers.addresses().into_iter();
    addresses.find(|address| is_tied(*address))
}

/// The `server` blocks that Nginx loads, their host names looked up. For the
/// other arguments see [`check_served_to_ca`].
///
/// # Arguments
///
/// * `dump` - From [`dump_nginx_configuration`].
///
/// # Errors
///
/// A host name is unknown, or see [`WebServers::of`].
fn servers_of_nginx(dump: &str, name: &str, site_root: &Path) -> Result<WebServers, String> {
    WebServers::of(dump, name, site_root, |host| {
        // `nginx -T` has just looked it up, within its own time limit.
        let resolved = (host, 0)
            .to_socket_addrs()
            .map_err(|e| format!("'{host}', on which Nginx listens, cannot be looked up: {e}"))?;
        Ok(resolved.map(|address| address.ip()).collect())
    })
}

/// What [`check`] asks. A trait, so that the tests can answer.
trait Asked {
    /// Where Nginx listens on port 80 or 443.
    fn addresses(&self) -> Vec<IpAddr>;
    /// What the block that answers has to do with the site ([`WebServers::tie`]).
    fn tie(&self, address: IpAddr, url: &str) -> SiteTie;
    /// Time since the check began.
    fn elapsed(&self) -> Duration;
    /// Whether port 80 of `address` accepts connections. The CA begins there.
    fn accepts(&self, address: IpAddr) -> bool;
    /// Whether the directory outside the sites is served
    /// ([`check_challenge_served`]).
    fn outside(&self, address: IpAddr, patience: Duration) -> Result<(), ProbeFailure>;
    /// The URL at which the site directory is served, if it is; an error if nobody can
    /// tell.
    fn site(&self, address: IpAddr) -> Result<Option<String>, String>;
}

/// [`check_served_to_ca`] without its I/O.
///
/// # Arguments
///
/// * `host` - Answers.
/// * `patience` - For the first address; by the second the reload is over.
///
/// # Errors
///
/// See [`check_served_to_ca`].
fn check(host: &impl Asked, mut patience: Duration) -> Result<Served, NotServed> {
    let mut is_served = false;
    let mut result = Served::default();
    let mut refusal = None;
    for address in host.addresses() {
        if host.elapsed() > CHALLENGE_CHECK_TIMEOUT {
            let limit = CHALLENGE_CHECK_TIMEOUT.as_secs();
            return Err(NotServed::Unknown(format!(
                "not all addresses of Nginx could be asked within {limit} s"
            )));
        }
        if !host.accepts(address) {
            continue;
        }
        let Err(failure) = host.outside(address, std::mem::take(&mut patience)) else {
            is_served = true;
            continue;
        };
        let why = format!("on {address}, {failure}");
        let site = host.site(address);
        // The block that did not serve the directory outside, and who served the site
        // instead, or, if nobody can tell, who was asked first. All can be different,
        // as a block may redirect to another, maybe only if a file is not there.
        let instead = match &site {
            Ok(Some(url)) => url,
            _ => "",
        };
        let ties = [failure.url.as_str(), instead].map(|url| host.tie(address, url));
        let tie = ties.into_iter().max().unwrap_or_default();
        let doubt = match (site, tie) {
            // See the module docs for why these two are no refusals.
            (Ok(Some(_)), SiteTie::None) => Some(format!(
                "{why}, but files in the site directory are served, although no `server` block there has to do with the site: look for a symbolic link or a script there"
            )),
            (Err(unknown), SiteTie::None) => Some(format!("{why}, and {unknown}")),
            (Ok(Some(_)), _) => {
                return Err(NotServed::OnlySite(format!(
                    "on {address}, where files in the site directory are served, {failure}"
                )));
            }
            (Err(unknown), _) => return Err(NotServed::Unknown(unknown)),
            (Ok(None), _) => (tie == SiteTie::Names).then(|| why.clone()),
        };
        result.unless = result.unless.or(doubt);
        refusal.get_or_insert(why);
    }
    let nowhere = || "Nginx accepts no connection on port 80".to_string();
    is_served
        .then_some(result)
        .ok_or_else(|| NotServed::Neither(refusal.unwrap_or_else(nowhere)))
}

/// This host and the site.
struct Host<'a> {
    /// See [`check_served_to_ca`].
    name: &'a str,
    /// See [`check_served_to_ca`].
    site_root: &'a Path,
    /// From [`ensure_challenge_dir`].
    outside: SafeDir,
    /// From [`servers_of_nginx`].
    servers: WebServers,
    /// When the check began.
    began: Instant,
}

impl Host<'_> {
    /// The first request goes to port 80, like the CA's.
    fn target(&self, address: IpAddr) -> Target<'_> {
        Target {
            name: self.name,
            scheme: Scheme::Http,
            address,
        }
    }
}

impl Asked for Host<'_> {
    fn addresses(&self) -> Vec<IpAddr> {
        self.servers.addresses().into_iter().collect()
    }

    fn tie(&self, address: IpAddr, url: &str) -> SiteTie {
        self.servers.tie(address, url)
    }

    fn elapsed(&self) -> Duration {
        self.began.elapsed()
    }

    fn accepts(&self, address: IpAddr) -> bool {
        let address = SocketAddr::new(address, 80);
        TcpStream::connect_timeout(&address, CHALLENGE_REQUEST_TIMEOUT).is_ok()
    }

    fn outside(&self, address: IpAddr, patience: Duration) -> Result<(), ProbeFailure> {
        check_challenge_served(&self.outside, &self.target(address), patience)
    }

    fn site(&self, address: IpAddr) -> Result<Option<String>, String> {
        let unknown = |why: String| {
            format!(
                "nobody can tell whether files in the site directory are served on {address}: {why}"
            )
        };
        let inside = SiteChallengeDir::open(self.site_root).map_err(|e| unknown(e.to_string()))?;
        match ask_for_challenge(&inside.dir, &self.target(address)) {
            Ok(url) => Ok(Some(url)),
            Err(failure) if failure.is_final() || is_refused_for_now(&failure) => {
                Err(unknown(failure.to_string()))
            }
            Err(_) => Ok(None),
        }
    }
}

/// Whether Nginx only had too many requests just now (`limit_req`): that does not
/// tell what it serves.
fn is_refused_for_now(failure: &ProbeFailure) -> bool {
    matches!(failure.cause, ProbeCause::Status(429 | 503))
}

/// The challenge directory of a site. What of it had to be created is removed on
/// drop.
struct SiteChallengeDir {
    /// `<site>/.well-known/acme-challenge`.
    dir: SafeDir,
    /// The new levels, with the directory that holds each.
    created: Vec<(SafeDir, &'static str)>,
}

impl SiteChallengeDir {
    /// Opens it, creating what is missing. Follows no symlink inside the site.
    ///
    /// # Errors
    ///
    /// The site or a level cannot be opened or created.
    fn open(site_root: &Path) -> io::Result<Self> {
        let mut opened = Self {
            dir: SafeDir::open(site_root)?,
            created: Vec::new(),
        };
        for name in [".well-known", "acme-challenge"] {
            let is_new = opened.dir.lacks(name);
            let level = opened.dir.subdir_or_create(name)?;
            let holder = std::mem::replace(&mut opened.dir, level);
            if is_new {
                // So that a run that is killed leaves nothing that the site cannot
                // remove. Best effort: only root can do it.
                let _ = opened.dir.give_new_to(WEB_SERVER_USER);
                opened.created.push((holder, name));
            }
        }
        Ok(opened)
    }
}

impl Drop for SiteChallengeDir {
    /// Best effort: an empty directory does no harm, and one that somebody has put
    /// something into stays.
    fn drop(&mut self) {
        for (holder, name) in self.created.iter().rev() {
            let _ = holder.remove_empty_dir(name.as_ref());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::root_test_lock;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    /// What one address answers.
    #[derive(Clone, Copy)]
    struct Answers {
        /// See [`Asked::accepts`].
        accepts: bool,
        /// Whether [`Asked::outside`] succeeds.
        outside: bool,
        /// See [`Asked::site`]; `None`: nobody can tell.
        site: Option<bool>,
        /// What the block that answers for the directory outside has to do with the site.
        tie: SiteTie,
        /// The same of the block that gets the first request.
        first_tie: SiteTie,
        /// The same of the block that answers for the site directory, if another one.
        site_tie: Option<SiteTie>,
    }

    /// The new directory is served.
    const SERVED: Answers = Answers {
        accepts: true,
        outside: true,
        site: None,
        tie: SiteTie::None,
        first_tie: SiteTie::None,
        site_tie: None,
    };
    /// Only the site directory is, by a block for it.
    const OLD: Answers = Answers {
        outside: false,
        site: Some(true),
        tie: SiteTie::MayServe,
        ..SERVED
    };
    /// Neither is.
    const OTHER: Answers = Answers {
        site: Some(false),
        tie: SiteTie::None,
        ..OLD
    };
    /// No connection.
    const CLOSED: Answers = Answers {
        accepts: false,
        ..OLD
    };

    /// `10.0.0.1`, `10.0.0.2`, … with their answers.
    struct FakeHost {
        addresses: Vec<IpAddr>,
        answers: Vec<Answers>,
        /// How long each address takes.
        pace: Duration,
        /// The patience each address was asked with.
        asked: RefCell<Vec<Duration>>,
    }

    impl FakeHost {
        fn new(answers: &[Answers]) -> Self {
            let address = |i| IpAddr::from([10, 0, 0, i as u8 + 1]);
            Self {
                addresses: (0..answers.len()).map(address).collect(),
                answers: answers.to_vec(),
                pace: Duration::from_secs(1),
                asked: RefCell::default(),
            }
        }

        fn at(&self, address: IpAddr) -> Answers {
            let index = self.addresses.iter().position(|a| *a == address);
            self.answers[index.unwrap()]
        }
    }

    /// The address on which something else may serve the deactivated `a.test`, if Nginx
    /// loads this file.
    fn tied(config: &str) -> Option<String> {
        let dump = format!("# configuration file /etc/nginx/nginx.conf:\n{config}\n");
        let root = Path::new("/var/www/html/a.test");
        let servers = servers_of_nginx(&dump, "a.test", root).unwrap();
        tied_address(&servers, "a.test").map(|address| address.to_string())
    }

    #[test]
    fn a_block_that_may_serve_a_deactivated_site_is_found() {
        for (config, expected) in [
            (
                "server { listen 80; server_name a.test; root /srv; }",
                Some("127.0.0.1"),
            ),
            // By a variable, only for this name, on one address or over HTTPS.
            (
                "server { listen 80 default_server; root /var/www/html/$host; }",
                Some("127.0.0.1"),
            ),
            (
                "server { listen 80; server_name b.test; } \
                 server { listen 80; server_name *.test; root /var/www/html/$host; }",
                Some("127.0.0.1"),
            ),
            (
                "server { listen 80; } server { listen 10.0.0.5:80; server_name a.test; }",
                Some("10.0.0.5"),
            ),
            (
                "server { listen 80; } server { listen 443 ssl; server_name a.test; }",
                Some("127.0.0.1"),
            ),
            // Debian's default block, and another site.
            (
                "server { listen 80 default_server; root /var/www/html; \
                 location / { try_files $uri $uri/ =404; } }",
                None,
            ),
            (
                "server { listen 80; server_name b.test; root /var/www/html/b.test; } \
                 server { listen 80; server_name $host; root /var/www/html/$host; }",
                Some("127.0.0.1"),
            ),
            ("events {}", None),
        ] {
            assert_eq!(tied(config).as_deref(), expected, "{config}");
        }
    }

    #[test]
    fn a_directory_is_known_by_its_real_name_too() {
        let dir = TempDir::new().unwrap();
        let real = fs::canonicalize(dir.path()).unwrap().join("real");
        fs::create_dir(&real).unwrap();
        assert_eq!(names_of_dir(&real).unwrap(), [real.clone()].into());
        let link = real.with_file_name("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(names_of_dir(&link).unwrap(), [link, real.clone()].into());
        let none = real.join("none");
        assert_eq!(names_of_dir(&none).unwrap(), [none.clone()].into());
        let endless = real.join("endless");
        std::os::unix::fs::symlink(&endless, &endless).unwrap();
        assert!(names_of_dir(&endless).is_err());
    }

    impl Asked for FakeHost {
        fn addresses(&self) -> Vec<IpAddr> {
            self.addresses.clone()
        }

        fn tie(&self, address: IpAddr, url: &str) -> SiteTie {
            let answers = self.at(address);
            match url {
                "" => answers.first_tie,
                "http://a.test/x" => answers.tie,
                "http://a.test/site" => answers.site_tie.unwrap_or(answers.tie),
                _ => panic!("{url}"),
            }
        }

        fn elapsed(&self) -> Duration {
            self.pace * self.asked.borrow().len() as u32
        }

        fn accepts(&self, address: IpAddr) -> bool {
            self.at(address).accepts
        }

        fn outside(&self, address: IpAddr, patience: Duration) -> Result<(), ProbeFailure> {
            assert!(self.accepts(address));
            self.asked.borrow_mut().push(patience);
            self.at(address).outside.then_some(()).ok_or(ProbeFailure {
                cause: ProbeCause::Status(404),
                url: "http://a.test/x".into(),
            })
        }

        fn site(&self, address: IpAddr) -> Result<Option<String>, String> {
            let served = self.at(address).site.ok_or("nobody can tell")?;
            Ok(served.then(|| "http://a.test/site".into()))
        }
    }

    /// The result for these answers.
    fn result(answers: &[Answers]) -> Result<Served, NotServed> {
        check(&FakeHost::new(answers), Duration::ZERO)
    }

    #[test]
    fn every_address_that_serves_the_site_must_serve_the_directory() {
        for answers in [
            &[SERVED][..],
            &[SERVED, SERVED],
            // These do not serve the site.
            &[OTHER, SERVED],
            &[SERVED, OTHER],
            &[CLOSED, SERVED, CLOSED],
        ] {
            assert_eq!(result(answers), Ok(Served::default()));
        }
        for answers in [[SERVED, OLD], [OTHER, OLD], [CLOSED, OLD]] {
            let why = "on 10.0.0.2, where files in the site directory are served, \
                       'http://a.test/x' answers with HTTP status 404";
            assert_eq!(result(&answers), Err(NotServed::OnlySite(why.into())));
        }
    }

    #[test]
    fn served_nowhere_is_an_error_with_the_first_reason() {
        let neither = |why: &str| Err(NotServed::Neither(why.into()));
        let nothing = "Nginx accepts no connection on port 80";
        assert_eq!(result(&[]), neither(nothing));
        assert_eq!(result(&[CLOSED]), neither(nothing));
        let first = "on 10.0.0.2, 'http://a.test/x' answers with HTTP status 404";
        assert_eq!(result(&[CLOSED, OTHER, OTHER]), neither(first));
    }

    /// The CA may be sent there by the DNS, which e2sp does not ask.
    #[test]
    fn another_answer_for_the_name_is_told_although_the_site_is_served() {
        let other = Answers {
            tie: SiteTie::Names,
            ..OTHER
        };
        let served = result(&[SERVED, OTHER, other, other]).unwrap();
        let why = "on 10.0.0.3, 'http://a.test/x' answers with HTTP status 404";
        assert_eq!(served.unless.as_deref(), Some(why));
        let named = Answers {
            tie: SiteTie::Names,
            ..SERVED
        };
        // A block for any host, with nothing for this one, is none of the site.
        let may = Answers {
            tie: SiteTie::MayServe,
            ..OTHER
        };
        assert_eq!(result(&[named, OTHER, may]), Ok(Served::default()));
    }

    /// Only for an address of the site: else any PHP of it could prevent its
    /// certificate by a symlink, on every host with Debian's default block.
    #[test]
    fn nobody_can_tell_is_an_error_only_where_a_block_names_the_site() {
        let unknown = Answers {
            site: None,
            ..OTHER
        };
        for tie in [SiteTie::Names, SiteTie::MayServe] {
            let expected = NotServed::Unknown("nobody can tell".into());
            let of_site = Answers { tie, ..unknown };
            assert_eq!(result(&[SERVED, of_site]), Err(expected));
        }

        let unless = result(&[unknown, SERVED]).unwrap().unless.unwrap();
        let why =
            "on 10.0.0.1, 'http://a.test/x' answers with HTTP status 404, and nobody can tell";
        assert_eq!(unless, why);
        assert!(matches!(result(&[unknown]), Err(NotServed::Neither(_))));
    }

    /// Any local user can make a default block with an open directory do that.
    #[test]
    fn files_of_the_site_in_a_block_of_somebody_else_are_told_but_no_obstacle() {
        let linked = Answers {
            tie: SiteTie::None,
            ..OLD
        };
        for answers in [[SERVED, linked], [linked, SERVED]] {
            let why = result(&answers).unwrap().unless.unwrap();
            assert!(
                why.contains("404, but files in the site directory"),
                "{why}"
            );
        }
        for tie in [SiteTie::Names, SiteTie::MayServe] {
            let of_site = Answers { tie, ..linked };
            let refused = result(&[SERVED, of_site]);
            assert!(matches!(refused, Err(NotServed::OnlySite(_))), "{tie:?}");
        }
        // It proves nothing where the directory outside is served nowhere.
        assert!(matches!(result(&[linked]), Err(NotServed::Neither(_))));
    }

    /// A block that redirects to another one does not refuse if that serves a file by
    /// somebody's symlink; but the site is named there.
    #[test]
    fn only_a_block_that_answers_can_refuse() {
        let redirects = Answers {
            first_tie: SiteTie::Names,
            ..OTHER
        };
        let unless = |answers| result(&[SERVED, answers]).unwrap().unless.unwrap();
        assert!(unless(redirects).ends_with("404"));
        let linked = Answers {
            site: Some(true),
            ..redirects
        };
        assert!(unless(linked).contains("symbolic link"));
        let site_answers = Answers {
            tie: SiteTie::Names,
            first_tie: SiteTie::None,
            ..linked
        };
        // Redirects only if a file is not there.
        let site_answers_at_first = Answers {
            tie: SiteTie::None,
            site_tie: Some(SiteTie::Names),
            ..linked
        };
        for answers in [site_answers, site_answers_at_first] {
            let refused = result(&[SERVED, answers]);
            assert!(matches!(refused, Err(NotServed::OnlySite(_))));
        }
        let hidden = Answers {
            site: None,
            ..redirects
        };
        let refused = result(&[SERVED, hidden]);
        assert!(matches!(refused, Err(NotServed::Unknown(_))));
    }

    #[test]
    fn too_many_requests_say_nothing_about_what_is_served() {
        let failure = |cause| ProbeFailure {
            cause,
            url: String::new(),
        };
        for status in [429, 503] {
            assert!(is_refused_for_now(&failure(ProbeCause::Status(status))));
        }
        for cause in [ProbeCause::Status(404), ProbeCause::WrongContent] {
            assert!(!is_refused_for_now(&failure(cause)));
        }
    }

    /// The reload is over by the time the first address has answered.
    #[test]
    fn only_the_first_open_address_gets_the_patience() {
        let host = FakeHost::new(&[CLOSED, OTHER, SERVED, SERVED]);
        let patience = Duration::from_secs(9);
        assert!(check(&host, patience).is_ok());
        let zero = Duration::ZERO;
        assert_eq!(*host.asked.borrow(), [patience, zero, zero]);
    }

    #[test]
    fn many_slow_addresses_end_at_the_limit() {
        let mut host = FakeHost::new(&[SERVED; 50]);
        assert!(check(&host, Duration::ZERO).is_ok());
        host.asked.take();
        host.pace = Duration::from_secs(11);
        let error = check(&host, Duration::ZERO).unwrap_err();
        assert!(error.to_string().contains("within 60 s"), "{error}");
        assert!(matches!(error, NotServed::Unknown(_)));
        assert_eq!(host.asked.borrow().len(), 6);
    }

    #[test]
    fn what_was_created_in_the_site_is_removed_again() {
        let site = TempDir::new().unwrap();
        let names = |path: &Path| fs::read_dir(path).unwrap().count();
        let opened = SiteChallengeDir::open(site.path()).unwrap();
        assert!(site.path().join(".well-known/acme-challenge").is_dir());
        drop(opened);
        assert_eq!(names(site.path()), 0);
        // What was there stays, and so does what others put there meanwhile.
        fs::create_dir(site.path().join(".well-known")).unwrap();
        drop(SiteChallengeDir::open(site.path()).unwrap());
        assert_eq!(names(&site.path().join(".well-known")), 0);
        let opened = SiteChallengeDir::open(site.path()).unwrap();
        let theirs = site.path().join(".well-known/acme-challenge/token");
        fs::write(&theirs, "").unwrap();
        drop(opened);
        assert!(theirs.exists());
    }

    /// What a killed run leaves must not be root's: neither could the site remove it,
    /// nor its own tools put challenges there. What was there keeps its owner.
    #[test]
    #[ignore]
    fn what_is_created_in_the_site_belongs_to_the_web_server_as_root() {
        let _root = root_test_lock();
        let user = nix::unistd::User::from_name(WEB_SERVER_USER);
        let web_server = user.unwrap().unwrap().uid.as_raw();
        let site = TempDir::new().unwrap();
        let outer = site.path().join(".well-known");
        let inner = outer.join("acme-challenge");
        let owner = |path: &Path| fs::metadata(path).unwrap().uid();
        let opened = SiteChallengeDir::open(site.path()).unwrap();
        assert_eq!([&outer, &inner].map(|path| owner(path)), [web_server; 2]);
        assert_eq!(owner(site.path()), 0);
        drop(opened);
        fs::create_dir(&outer).unwrap();
        let _opened = SiteChallengeDir::open(site.path()).unwrap();
        assert_eq!((owner(&outer), owner(&inner)), (0, web_server));
    }

    #[test]
    fn a_planted_symlink_is_not_followed() {
        let (site, victim) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let link = site.path().join(".well-known");
        std::os::unix::fs::symlink(victim.path(), &link).unwrap();
        assert!(SiteChallengeDir::open(site.path()).is_err());
        assert_eq!(fs::read_dir(victim.path()).unwrap().count(), 0);
        assert!(link.is_symlink());
    }
}
