//! Whether the text of a site config alone proves that its renewals work with
//! [`crate::constants::ACME_CHALLENGE_ROOT`] as well as with the site directory (pure).
//! Asked for a site that Nginx does not serve, so that nobody can look.
//!
//! The proof holds for **every** `server` block, as each may answer the CA, some only
//! after a redirect: each has e2sp's two locations, word by word, and names every name
//! of the certificate; nothing brings in text that is not seen here; and whatever else is
//! in the block or around it is known not to matter:
//!
//! - **Directives** that a location inherits: only those of [`crate::nginx::harmless`].
//! - **`rewrite` and `return`**, which run before Nginx picks the location: only to the
//!   same path of a block in this file.
//! - **`if`:** only if both its condition and what it does are the same wherever the token
//!   is. One that refuses requests did so before, too, unless an `error_page` answers in
//!   its place, maybe from the site directory.
//! - **What is inside of other locations** does not matter (tried with nginx 1.24 and
//!   1.26): `^~` keeps regular expressions out, a nested location is only looked for in the
//!   one that Nginx has picked, and only a path that begins with that of e2sp's location,
//!   which is refused, is picked before it.
//!
//! Comments and spaces do not count, so lines that a person has added are as good as
//! e2sp's. Whatever is not understood is no proof. What the other files of Nginx say for
//! all sites is not in the text: see
//! [`crate::nginx::challenge_proof::lifted_rule_for_all_sites`].

use std::fmt;

use crate::nginx::challenge::lines_to_add;
use crate::nginx::harmless::{
    is_harmless, is_harmless_around_servers, is_lifted_in, is_predictable_condition,
};
use crate::nginx::includes::{ConfigFiles, Directive, parse};
use crate::utils::untrusted::inline;

/// The files that e2sp's templates include: for PHP only.
const TEMPLATE_INCLUDES: [&str; 2] = ["snippets/fastcgi-php.conf", "fastcgi_params"];

/// The path of all tokens.
const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

/// Regular expressions of a `rewrite` that match every path, and how the new URL has to
/// end to have that path again.
const WHOLE_PATHS: [(&str, &str); 4] = [
    ("^(.*)$", "$1"),
    ("^(.*)", "$1"),
    ("^/(.*)$", "/$1"),
    ("^/(.*)", "/$1"),
];

/// Variables with the path that was asked for. For a token there is no difference: its
/// path has only letters, digits, `/`, `.`, `-` and `_`, and no arguments.
const PATH_VARIABLES: [&str; 3] = ["$request_uri", "$uri", "$document_uri"];

/// Why the text proves nothing. [`fmt::Display`] is a sentence without its full stop,
/// clean for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unproven {
    /// It has no `server` block.
    NoServer,
    /// A `server` block does not have exactly e2sp's locations for challenges.
    Locations {
        /// That block serves HTTPS.
        tls: bool,
    },
    /// This directive brings in text or a program that is not seen here.
    Unseen(String),
    /// This directive answers or changes the request before Nginx picks the location.
    Redirected(String),
    /// This directive may keep the token from the CA after a move, but not before.
    Doubtful(String),
    /// A `server` block does not have this name of the certificate.
    Name(String),
}

impl fmt::Display for Unproven {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServer => write!(f, "it has no `server` block"),
            Self::Locations { tls } => write!(
                f,
                "a `server` block{} that was written or edited by hand does not have e2sp's lines for ACME challenges",
                if *tls { " for HTTPS" } else { "" }
            ),
            Self::Unseen(directive) => write!(
                f,
                "e2sp cannot see what this line adds: `{}`",
                inline(directive)
            ),
            Self::Redirected(directive) => write!(
                f,
                "e2sp cannot tell where this line sends the CA: `{}`",
                inline(directive)
            ),
            Self::Doubtful(directive) => write!(
                f,
                "e2sp cannot tell whether the CA gets the challenge files in spite of this line: `{}`",
                inline(directive)
            ),
            Self::Name(name) => write!(
                f,
                "its certificate is also for '{}', which is not in every `server_name`",
                inline(name)
            ),
        }
    }
}

/// Looks for the proof (see the module docs).
///
/// # Arguments
///
/// * `config` - The site's Nginx config.
/// * `site_root` - The site directory as the config names it, no trailing `/`.
/// * `names` - All names of the certificates.
///
/// # Errors
///
/// The first thing that speaks against it.
pub fn prove_challenges_served<'a>(
    config: &str,
    site_root: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), Unproven> {
    let config = parse(config);
    if let Some(unseen) = find(&config, &is_unseen) {
        return Err(Unproven::Unseen(unseen.words.join(" ")));
    }
    let servers = Server::all_in(&config);
    if servers.is_empty() {
        return Err(Unproven::NoServer);
    }
    let around = || config.iter().filter(|directive| !is_server(directive));
    if let Some(doubtful) = around().find(|directive| !is_harmless_around_servers(directive)) {
        return Err(Unproven::Doubtful(doubtful.words.join(" ")));
    }
    let file = SiteFile {
        names: names.into_iter().collect(),
        any_tls: servers.iter().any(Server::has_tls),
        error_pages: around().filter_map(error_page).collect(),
    };
    for server in &servers {
        if !server.has_locations(site_root) {
            let tls = server.has_tls();
            return Err(Unproven::Locations { tls });
        }
        if let Some(name) = file.names.iter().find(|name| !server.is_named(name)) {
            return Err(Unproven::Name(name.to_string()));
        }
        server.check_directives(&file)?;
    }
    Ok(())
}

/// A rule for all sites in the files that Nginx loads (e.g. `deny all;` in `http`) that a
/// location of the site may lift for itself: the new location for challenges would inherit
/// it. A rule that no location lifts counted for the CA before, too, except a filter by
/// content type (e.g. `sub_filter_types text/plain;`): the new location has another type.
/// Pure.
///
/// # Arguments
///
/// * `dump` - From [`crate::nginx::config::dump_nginx_configuration`], without the site.
/// * `config` - The site's Nginx config.
///
/// # Returns
///
/// The first one, as it is written there.
///
/// # Errors
///
/// The files cannot be read: see [`ConfigFiles::included`].
pub fn lifted_rule_for_all_sites(dump: &str, config: &str) -> Result<Option<String>, String> {
    let config = parse(config);
    // What answers for one path only does not answer for the tokens.
    let is_for_tokens = |inner: &&Directive| matches!(&inner.words[..], [name, how, ..] if name == "location" && how != "=");
    let locations: Vec<_> = Server::all_in(&config)
        .iter()
        .flat_map(|server| server.0)
        .filter(is_for_tokens)
        .collect();
    let files = ConfigFiles::of(dump);
    let rules = files.for_all_sites()?.into_iter();
    let mut doubtful = rules.filter(|rule| !is_server(rule) && !is_harmless_around_servers(rule));
    let found = doubtful.find(|rule| {
        locations
            .iter()
            .any(|location| is_lifted_in(location, rule))
    });
    Ok(found.map(|rule| rule.words.join(" ")))
}

/// Whether a `server` block with TLS in `config` does not have e2sp's locations for
/// challenges, or has another one for some of them; also a block next to e2sp's own.
/// Whether they are all it takes only the proof knows.
///
/// # Arguments
///
/// See [`prove_challenges_served`].
pub fn any_tls_block_lacks_locations(config: &str, site_root: &str) -> bool {
    let config = parse(config);
    let servers = Server::all_in(&config);
    servers
        .iter()
        .any(|server| server.has_tls() && !server.has_lines(site_root))
}

/// Whether `config` has `server` blocks, and each of them e2sp's locations for challenges,
/// as [`any_tls_block_lacks_locations`] sees it.
///
/// # Arguments
///
/// See [`prove_challenges_served`].
pub fn every_block_has_locations(config: &str, site_root: &str) -> bool {
    let config = parse(config);
    let servers = Server::all_in(&config);
    !servers.is_empty() && servers.iter().all(|server| server.has_lines(site_root))
}

/// The first directive that `is_it` accepts, at any depth.
fn find<'a>(
    directives: &'a [Directive],
    is_it: &impl Fn(&Directive) -> bool,
) -> Option<&'a Directive> {
    directives.iter().find_map(|directive| {
        let inner = || find(directive.block.as_deref()?, is_it);
        is_it(directive).then_some(directive).or_else(inner)
    })
}

/// Whether `directive` brings in what is not seen here: a file that e2sp's templates do
/// not include, or Lua code, which can also hide what follows it from the parser.
fn is_unseen(directive: &Directive) -> bool {
    match directive.words.as_slice() {
        [name, files @ ..] if name == "include" => !files
            .iter()
            .all(|file| TEMPLATE_INCLUDES.contains(&file.as_str())),
        [name, ..] => name.contains("_by_lua"),
        [] => false,
    }
}

/// The directives of a `server` block.
struct Server<'a>(&'a [Directive]);

impl<'a> Server<'a> {
    /// Every one in a config file.
    fn all_in(config: &'a [Directive]) -> Vec<Self> {
        let servers = config.iter().filter(|directive| is_server(directive));
        servers
            .filter_map(|directive| directive.block.as_deref().map(Self))
            .collect()
    }

    /// The arguments of its directives `name`.
    fn arguments(&self, name: &str) -> impl Iterator<Item = &'a [String]> {
        self.0.iter().filter_map(move |directive| {
            let (first, arguments) = directive.words.split_first()?;
            (first == name).then_some(arguments)
        })
    }

    /// Whether it serves HTTPS, on any port.
    fn has_tls(&self) -> bool {
        let listens = |arguments: &[String]| arguments.iter().any(|argument| argument == "ssl");
        self.arguments("listen").any(listens) || self.arguments("ssl_certificate").count() > 0
    }

    /// Whether `name` is one of its names, exactly.
    fn is_named(&self, name: &str) -> bool {
        let mut names = self.arguments("server_name").flatten();
        names.any(|own| own.eq_ignore_ascii_case(name))
    }

    /// Whether it has each of e2sp's locations for challenges once, and no other one for a
    /// path in that directory, which Nginx would pick instead.
    fn has_lines(&self, site_root: &str) -> bool {
        let wanted = parse(&lines_to_add(site_root));
        let count = |location| self.0.iter().filter(|own| *own == location).count();
        let is_other = |own: &Directive| {
            let is_location = own.words.first().is_some_and(|name| name == "location");
            let path = own.words.last().filter(|_| is_location);
            path.is_some_and(|path| path.starts_with(CHALLENGE_PATH)) && !wanted.contains(own)
        };
        wanted.iter().all(|location| count(location) == 1) && !self.0.iter().any(is_other)
    }

    /// [`Self::has_lines`], and nothing else in it, at any depth, is about that path or
    /// that location: stricter than Nginx, for the proof.
    fn has_locations(&self, site_root: &str) -> bool {
        let wanted = parse(&lines_to_add(site_root));
        let is_other = |directive: &Directive| {
            let mut words = directive.words.iter();
            let is_about = words.any(|word| {
                word.contains("well-known")
                    || word.contains("acme-challenge")
                    || word.contains("@e2sp_site_challenge")
            });
            is_about && !wanted.contains(directive)
        };
        let mut rest = self.0.iter().filter(|own| !wanted.contains(own));
        self.has_lines(site_root)
            && !rest.any(|directive| find(std::slice::from_ref(directive), &is_other).is_some())
    }

    /// Checks everything in it but its locations and names (see the module docs).
    ///
    /// # Errors
    ///
    /// The first directive that may matter.
    fn check_directives(&self, file: &SiteFile) -> Result<(), Unproven> {
        for directive in self.0 {
            match (directive.words.as_slice(), &directive.block) {
                ([name, ..], _) if name == "location" => {}
                ([name, condition @ ..], Some(block))
                    if name == "if" && is_predictable_condition(condition) =>
                {
                    for inner in block {
                        self.check_directive(inner, false, file)?;
                    }
                }
                _ => self.check_directive(directive, true, file)?,
            }
        }
        Ok(())
    }

    /// [`Self::check_directives`] for one that is no `location` and no `if`.
    ///
    /// # Arguments
    ///
    /// * `is_always` - It is not in an `if`.
    fn check_directive(
        &self,
        directive: &Directive,
        is_always: bool,
        file: &SiteFile,
    ) -> Result<(), Unproven> {
        let words: Vec<&str> = directive.words.iter().map(String::as_str).collect();
        let text = || words.join(" ");
        let (is_fine, doubt): (_, fn(String) -> Unproven) = match words[..] {
            ["rewrite" | "return", ..] => {
                let answer = Answer::of(&words);
                let is_fine = answer.is_some_and(|answer| self.is_fine(&answer, is_always, file));
                (is_fine, Unproven::Redirected)
            }
            _ => (is_harmless(directive), Unproven::Doubtful),
        };
        is_fine.then_some(()).ok_or_else(|| doubt(text()))
    }

    /// Whether the CA gets the same with this answer, wherever the token is.
    ///
    /// # Arguments
    ///
    /// See [`Self::check_directive`].
    fn is_fine(&self, answer: &Answer, is_always: bool, file: &SiteFile) -> bool {
        let leads_back = match answer.origin {
            Some(origin) => self.is_served_here(origin, file),
            // Nobody gets a token there.
            None => !is_always,
        };
        leads_back && !self.has_error_page(answer.code, file)
    }

    /// Whether an `error_page` for `code`, here or around the block, answers instead.
    fn has_error_page(&self, code: &str, file: &SiteFile) -> bool {
        let own = self.0.iter().filter_map(error_page);
        let mut all = own.chain(file.error_pages.iter().copied());
        all.any(|arguments| arguments.iter().any(|argument| argument == code))
    }

    /// Whether `origin` (scheme and host) is one that the blocks of this file serve.
    fn is_served_here(&self, origin: &str, file: &SiteFile) -> bool {
        let Some((scheme, host)) = origin.split_once("://") else {
            return false;
        };
        let is_scheme = match scheme {
            "http" | "$scheme" => true,
            "https" => file.any_tls,
            _ => false,
        };
        // Nginx puts the first name of the block there.
        let own = self.arguments("server_name").flatten().next();
        let host = match host {
            "$host" | "$http_host" => return is_scheme,
            "$server_name" => own.map_or("", String::as_str),
            host => host,
        };
        let mut names = file.names.iter();
        is_scheme && names.any(|name| name.eq_ignore_ascii_case(host))
    }
}

/// What all `server` blocks of a site config have in common.
struct SiteFile<'a> {
    /// See [`prove_challenges_served`].
    names: Vec<&'a str>,
    /// Whether one of them serves HTTPS.
    any_tls: bool,
    /// The arguments of each `error_page` around them.
    error_pages: Vec<&'a [String]>,
}

/// Whether `directive` is a `server` block.
fn is_server(directive: &Directive) -> bool {
    directive.words == ["server"] && directive.block.is_some()
}

/// The arguments of an `error_page`.
fn error_page(directive: &Directive) -> Option<&[String]> {
    let (name, arguments) = directive.words.split_first()?;
    (name == "error_page").then_some(arguments)
}

/// What a `return`, or a `rewrite` to another URL, answers.
struct Answer<'a> {
    /// The HTTP status.
    code: &'a str,
    /// If it is a redirect: scheme and host of the new URL, whose path is the one that
    /// was asked for.
    origin: Option<&'a str>,
}

impl<'a> Answer<'a> {
    /// Reads it (pure); `None` if it leads to another path, or nobody knows where.
    fn of(words: &[&'a str]) -> Option<Self> {
        let redirect = |code, origin: Option<_>| origin.map(|_| Self { code, origin });
        match *words {
            ["return", code, url] if code.starts_with('3') => {
                redirect(code, origin_of(url, &PATH_VARIABLES))
            }
            ["return", url] if !url.starts_with(|c: char| c.is_ascii_digit()) => {
                redirect("302", origin_of(url, &PATH_VARIABLES))
            }
            ["return", code, ..] => Some(Self { code, origin: None }),
            ["rewrite", regex, url, ref flag @ ..] => {
                let is_permanent = flag.contains(&"permanent");
                let whole = WHOLE_PATHS.iter().find(|(whole, _)| *whole == regex);
                let by_regex = whole.and_then(|(_, path)| origin_of(url, &[path]));
                redirect(
                    if is_permanent { "301" } else { "302" },
                    by_regex.or_else(|| origin_of(url, &PATH_VARIABLES)),
                )
            }
            _ => None,
        }
    }
}

/// What is before the path in `url`, if that is one of `paths` (pure). A `?` at the end
/// only drops the arguments, and the CA sends none.
fn origin_of<'a>(url: &'a str, paths: &[&str]) -> Option<&'a str> {
    let url = url.strip_suffix('?').unwrap_or(url);
    paths.iter().find_map(|path| url.strip_suffix(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx::challenge::{ChallengeLocations, with_locations};
    use crate::nginx::config::{NginxConfig, NginxProtocol};
    use crate::nginx::php_fpm::set_php_version;
    use crate::utils::php::PhpVersion;

    const ROOT: &str = "/var/www/html/a.test";

    /// The line that a test puts others next to: in the port 80 block.
    const HTTP_ANCHOR: &str = "   client_max_body_size 500M;\n";

    /// The same in the HTTPS block.
    const HTTPS_ANCHOR: &str = "\n    client_max_body_size 500M;\n";

    /// What e2sp writes for a site with HTTPS.
    fn current() -> String {
        let site = NginxConfig::new("a.test".into(), "/var/www/html".into(), "/x".into(), true);
        let block = |protocol| site.generate_config(protocol);
        let (http, https) = (block(NginxProtocol::Http), block(NginxProtocol::Https));
        format!("{http}\n{https}")
    }

    /// [`prove_challenges_served`] for a certificate for `a.test`.
    fn prove(config: &str) -> Result<(), Unproven> {
        prove_challenges_served(config, ROOT, ["a.test"])
    }

    /// [`current`] with `line` in the port 80 block.
    fn with_http(line: &str) -> String {
        let new = current().replacen(HTTP_ANCHOR, &format!("{HTTP_ANCHOR}{line}\n"), 1);
        assert_ne!(new, current());
        new
    }

    /// [`current`] with `line` in the HTTPS block.
    fn with_https(line: &str) -> String {
        let new = current().replacen(HTTPS_ANCHOR, &format!("{HTTPS_ANCHOR}{line}\n"), 1);
        assert_ne!(new, current());
        new
    }

    /// A `server` block with TLS that somebody has written, and `lines` in it.
    fn by_hand(lines: &str) -> String {
        format!("server {{ listen 443 ssl; server_name a.test; root {ROOT};\n{lines}}}\n")
    }

    /// `config` with the locations of an older e2sp in both blocks.
    fn outdated(config: &str) -> String {
        use crate::nginx::challenge::LocationText::Old;
        let old = ChallengeLocations {
            http: Old,
            https: Some(Old),
        };
        with_locations(config, ROOT, old).unwrap()
    }

    #[test]
    fn the_text_of_e2sp_is_a_proof_with_or_without_https() {
        assert_eq!(prove(&current()), Ok(()));
        let http = current();
        let http = &http[..http.find("######E2SP-HTTPS").unwrap()];
        assert_eq!(prove(http), Ok(()));
        // Harmless changes.
        assert_eq!(prove(&with_http("allow all; # .well-known")), Ok(()));
        let refuses_bots = "if ($http_user_agent ~* bot) { return 403; }";
        assert_eq!(prove(&with_https(refuses_bots)), Ok(()));
        let map = format!("map $a $b {{ default 1; }}\n{}", current());
        assert_eq!(prove(&map), Ok(()));
        // Comments are not a part of the proof.
        let mine = current().replace("# Serve ACME challenges", "# mine");
        assert_eq!(prove(&mine), Ok(()));
    }

    #[test]
    fn each_server_block_needs_the_locations() {
        let old = outdated(&current());
        assert_eq!(prove(&old), Err(Unproven::Locations { tls: false }));
        // A block written by hand, before or after e2sp's, with TLS or not.
        let lines = lines_to_add(ROOT);
        for tls in [true, false] {
            let block = |lines| {
                let listen = if tls { "443 ssl" } else { "80" };
                by_hand(lines).replace("443 ssl", listen)
            };
            for (lines, expected) in [("", Err(Unproven::Locations { tls })), (&*lines, Ok(()))] {
                let block = block(lines);
                for config in [current() + "\n" + &block, block.clone() + &current()] {
                    assert_eq!(prove(&config), expected, "{config}");
                }
            }
        }
        // Commented out, for another site, or not quite the same.
        let commented = lines.replace("    ", "    # ");
        assert!(prove(&by_hand(&commented)).is_err());
        assert!(prove(&by_hand(&lines_to_add("/var/www/html/b.test"))).is_err());
        assert!(prove(&by_hand(&lines.replace("^~ ", ""))).is_err());
        assert!(prove(&by_hand(&lines.repeat(2))).is_err());
        for config in ["", "# server {}", "map $a $b { default 1; }"] {
            assert_eq!(prove(config), Err(Unproven::NoServer), "{config}");
        }
    }

    #[test]
    fn another_location_for_challenges_is_no_proof() {
        for line in [
            "location = /.well-known/acme-challenge/x { root /srv; }",
            "location /x { location ~ well-known { root /srv; } }",
            "if ($uri ~ acme-challenge) { set $a b; }",
            "error_page 404 @e2sp_site_challenge;",
        ] {
            let refused = |tls| Err(Unproven::Locations { tls });
            assert_eq!(prove(&with_http(line)), refused(false), "{line}");
            assert_eq!(prove(&with_https(line)), refused(true), "{line}");
        }
    }

    #[test]
    fn text_that_is_not_seen_is_no_proof() {
        for line in [
            "include snippets/mine.conf;",
            // Next to those of the templates, but not one of them.
            "include fastcgi.conf;",
            "location /x { include /etc/nginx/snippets/fastcgi-php.conf; }",
            "rewrite_by_lua_file /srv/x.lua;",
            "location /x { content_by_lua_block { -- don't } }",
        ] {
            for config in [
                with_http(line),
                with_https(line),
                format!("{line}\n{}", current()),
            ] {
                let refused = prove(&config);
                assert!(matches!(refused, Err(Unproven::Unseen(_))), "{refused:?}");
            }
        }
    }

    #[test]
    fn redirects_must_lead_to_a_block_of_the_file() {
        for line in [
            "return 301 https://$host$request_uri;",
            "return 301 https://a.test$request_uri;",
            "return 302 $scheme://$http_host$request_uri;",
            "if ($scheme = http) { return 301 https://$server_name$request_uri; }",
            "rewrite ^ https://$host$request_uri? permanent;",
            "if ($host != a.test) { return 404; }",
            // The path of a token is the same in all of these.
            "return 301 https://$host$uri;",
            "return 301 https://$host$document_uri;",
            "rewrite ^(.*)$ https://$host$1 permanent;",
            "rewrite ^/(.*) https://a.test/$1? redirect;",
            "if ($scheme = http) { rewrite ^/(.*)$ https://$server_name/$1; }",
            "rewrite ^(.*) https://$host$1 last;",
            // Nginx has picked another location then.
            "location /x { rewrite ^ /y last; return 301 /z; }",
        ] {
            assert_eq!(prove(&with_http(line)), Ok(()), "{line}");
        }
        for line in [
            "return 301 https://$host/a.test$request_uri;",
            "return 301 https://www.a.test$request_uri;",
            "return 301 /x$request_uri;",
            "return $target;",
            "return 404;",
            "return 200 /x;",
            "return https://b.test/;",
            "rewrite ^/(.*)$ /a.test/$1 last;",
            "if ($scheme = http) { rewrite ^ /x; }",
            "return 301 ftp://$host$request_uri;",
            // `$1` is something else, or there is one `/` too few or too many.
            "return 301 https://$host$1;",
            "rewrite ^/(.*)$ https://$host$1 permanent;",
            "rewrite ^(.*)$ https://$host/$1 permanent;",
            "rewrite ^/x(.*)$ https://$host$1 permanent;",
            "rewrite ^/old/(.*)$ https://$host/$1 permanent;",
            "rewrite ^(.*)$ https://$host$2 permanent;",
            "rewrite ^(.*)$ $1 last;",
            "rewrite ^/(.*)$ https://b.test/$1 permanent;",
            "rewrite ^ https://$host;",
        ] {
            let refused = prove(&with_http(line));
            let expected = matches!(refused, Err(Unproven::Redirected(_)));
            assert!(expected, "{line}: {refused:?}");
        }
        // To HTTPS, which this file does not serve.
        let redirecting = with_http("return 301 https://$host$request_uri;");
        let http = &redirecting[..redirecting.find("######E2SP-HTTPS").unwrap()];
        assert!(matches!(prove(http), Err(Unproven::Redirected(_))));
    }

    /// Nginx puts the first name of the block there, whatever name was asked for. That one
    /// can be anywhere.
    #[test]
    fn the_first_name_of_the_block_must_be_in_the_certificate() {
        let line = "return 301 https://$server_name$request_uri;";
        let named = |names: &str| {
            let names = format!("server_name {names};");
            with_http(line).replacen("server_name a.test;", &names, 1)
        };
        assert_eq!(prove(&named("a.test www.a.test")), Ok(()));
        let refused = Err(Unproven::Redirected(line.trim_end_matches(';').into()));
        assert_eq!(prove(&named("www.a.test a.test")), refused);
        let both = |config: &str| prove_challenges_served(config, ROOT, ["a.test", "www.a.test"]);
        let config = named("www.a.test a.test");
        let config = config.replacen("server_name a.test;", "server_name a.test www.a.test;", 1);
        assert_eq!(both(&config), Ok(()));
    }

    /// Each of these let a renewal through that the new location refuses: found with the
    /// real acme.sh.
    #[test]
    fn a_line_that_only_other_locations_lift_is_no_proof() {
        for (line, named) in [
            (
                "if (!-f $request_filename) { return 404; }",
                "if (!-f $request_filename)",
            ),
            (
                "if (!-e $request_filename) { return 404; }",
                "if (!-e $request_filename)",
            ),
            ("deny all;", "deny all"),
            ("auth_basic QA; satisfy any; deny all;", "auth_basic QA"),
        ] {
            let refused = Err(Unproven::Doubtful(named.into()));
            assert_eq!(prove(&with_http(line)), refused, "{line}");
            let lifted = "location / {\n        allow all; auth_basic off;";
            let https = with_https(line).replace("location / {", lifted);
            assert_eq!(prove(&https), refused, "{line}");
        }
        // Around the blocks it counts for both.
        for line in [
            "deny all;",
            "limit_req zone=x;",
            "http { }",
            "if ($uri) { }",
        ] {
            let refused = prove(&format!("{line}\n{}", current()));
            assert!(matches!(refused, Err(Unproven::Doubtful(_))), "{line}");
        }
    }

    /// Both what an `if` asks and what it does must be the same wherever the token is.
    #[test]
    fn an_if_is_judged_with_all_that_is_in_it() {
        for line in [
            "if ($request_method = POST) { set $skip 1; break; }",
            "if ($request_method = POST) { }",
        ] {
            assert_eq!(prove(&with_https(line)), Ok(()), "{line}");
        }
        for (line, named) in [
            ("if ($bad) { return 403; }", "if ($bad)"),
            (
                "if ($uri) { set $x $request_filename; }",
                "set $x $request_filename",
            ),
            ("if ($uri) { limit_rate 1; }", "limit_rate 1"),
            ("if ($uri) { if ($uri) { break; } }", "if ($uri)"),
            ("if ($uri);", "if ($uri)"),
        ] {
            let refused = Err(Unproven::Doubtful(named.into()));
            assert_eq!(prove(&with_https(line)), refused, "{line}");
        }
    }

    /// An `error_page` can turn a refusal or a redirect into the file of the site
    /// directory, but not one outside.
    #[test]
    fn an_error_page_for_what_an_if_or_a_redirect_answers_is_no_proof() {
        let page = "error_page 404 418 = @x; location @x { try_files $uri =404; }";
        let redirect = page.replace("418", "301");
        for (lines, code) in [
            (page, "418"),
            (&*redirect, "301"),
            ("error_page 302 = @x;", "302"),
            ("error_page 302 = @x;", "none"),
        ] {
            let early = match code {
                "418" => "if ($uri) { return 418; }",
                "301" => "return 301 https://$host$request_uri;",
                "none" => "return https://$host$request_uri;",
                _ => "rewrite ^ https://$host$request_uri;",
            };
            let (inside, _) = lines.split_once(" location").unwrap_or((lines, ""));
            for config in [
                with_http(&format!("{lines} {early}")),
                format!("{inside}\n{}", with_http(early)),
            ] {
                let refused = prove(&config);
                assert!(
                    matches!(refused, Err(Unproven::Redirected(_))),
                    "{refused:?}"
                );
            }
            assert_eq!(prove(&with_http(early)), Ok(()));
            assert_eq!(prove(&with_http(lines)), Ok(()));
        }
    }

    /// What is in other locations is not for the CA: seen with the real nginx by
    /// `harmless_lines_let_the_ca_through_as_root` (`tests/migrate_acme.rs`).
    #[test]
    fn what_other_locations_say_does_not_matter() {
        for line in [
            "location ~ /\\. { deny all; }",
            "location ^~ /x { deny all; return 403; auth_basic x; }",
            "location /y { location ~ . { deny all; } if (-f $request_filename) { return 403; } }",
            "location @x { internal; }",
        ] {
            assert_eq!(prove(&with_http(line)), Ok(()), "{line}");
            assert_eq!(prove(&with_https(line)), Ok(()), "{line}");
        }
    }

    /// Whatever e2sp has ever written, brought up to date as `migrate-acme` does it.
    #[test]
    fn every_config_that_e2sp_has_written_is_a_proof() {
        const LEGACY_HTTP: &str = include_str!("../../tests/support/legacy/http.conf.template");
        const LEGACY_HTTPS: &str = include_str!("../../tests/support/legacy/https.conf.template");
        let legacy = |template: &str| {
            template
                .replace("!{{site_name}}!", "a.test")
                .replace("!{{site_path}}!", ROOT)
                .replace("!{{ssl_path}}!", "/etc/nginx/ssl/a.test")
                .replace("!{{php_fpm_socket}}!", "/var/run/php/php8.1-fpm.sock")
        };
        let now = current();
        let end = now.find("######E2SP-HTTPS").unwrap();
        let (http, https) = (legacy(LEGACY_HTTP), legacy(LEGACY_HTTPS));
        for (written, is_old) in [
            (http.clone(), true),
            (format!("{http}\n{https}"), true),
            // `update --ssl` on an old site.
            (format!("{http}\n{}", &now[end..]), true),
            (now[..end].to_string(), false),
            (now.clone(), false),
        ] {
            for php in ["5.6", "7.0", "7.4", "8.1", "8.3", "8.5", "10.12"] {
                let php = PhpVersion::parse(php).unwrap();
                let written = set_php_version(&written, php).unwrap();
                assert_eq!(prove(&written).is_err(), is_old, "{php}: {written}");
                let wanted = ChallengeLocations::of(&written, ROOT).migrated().unwrap();
                let new = with_locations(&written, ROOT, wanted).unwrap();
                assert_eq!(prove(&new), Ok(()), "{php}: {written}");
            }
        }
    }

    #[test]
    fn every_block_needs_every_name_of_the_certificate() {
        let names = ["a.test", "www.a.test"];
        let prove = |config: &str| prove_challenges_served(config, ROOT, names);
        let missing = Err(Unproven::Name("www.a.test".into()));
        assert_eq!(prove(&current()), missing);
        let one = "server_name a.test;";
        let both = "server_name WWW.a.test a.test;";
        assert_eq!(prove(&current().replacen(one, both, 1)), missing);
        assert_eq!(prove(&current().replace(one, both)), Ok(()));
        let wildcard = current().replace(one, "server_name *.a.test;");
        assert!(prove(&wildcard).is_err());
    }

    /// Also one next to e2sp's own, which its marker does not tell.
    #[test]
    fn a_tls_block_without_the_locations_is_found() {
        let lacks = |config: &str| any_tls_block_lacks_locations(config, ROOT);
        assert!(!lacks(&current()));
        assert!(lacks(&outdated(&current())));
        assert!(lacks(&(current() + "\n" + &by_hand(""))));
        assert!(!lacks(&(current() + "\n" + &by_hand(&lines_to_add(ROOT)))));
        assert!(!lacks("server { listen 80; }"));
        // Twice, or next to one that Nginx picks instead: not next to any other.
        let lines = lines_to_add(ROOT);
        let one_token = "location = /.well-known/acme-challenge/x { }";
        assert!(lacks(&by_hand(&lines.repeat(2))));
        assert!(lacks(&by_hand(&format!("{lines}{one_token}"))));
        for other in ["location ^~ /.well-known/ { }", "location ~ well-known { }"] {
            assert!(!lacks(&by_hand(&format!("{lines}{other}"))), "{other}");
        }
        assert!(lacks("server { ssl_certificate x; }"));
    }

    #[test]
    fn a_rule_for_all_sites_matters_if_a_location_lifts_it() {
        let find = |rule: &str, config: &str| {
            let main = "events { } http { include conf.d/*.conf; server { deny all; } }";
            let dump = format!(
                "# configuration file /etc/nginx/nginx.conf:\n{main}\n# configuration file /etc/nginx/conf.d/0.conf:\n{rule}\n"
            );
            lifted_rule_for_all_sites(&dump, config).unwrap()
        };
        let lifting =
            |line: &str| current().replace("location / {", &format!("location / {{ {line}"));
        for (rule, line) in [
            ("deny all;", "allow all;"),
            ("auth_basic QA;", "auth_basic off;"),
            ("auth_basic QA;", "satisfy any; allow all;"),
            ("limit_req zone=x;", "limit_req zone=x burst=9;"),
        ] {
            let found = find(rule, &lifting(line));
            assert_eq!(found.as_deref(), rule.strip_suffix(';'), "{line}");
            // It counts today, too: `location = /robots.txt` is not for the CA.
            assert_eq!(find(rule, &current()), None, "{rule}");
        }
        // The CA may have been answered by any location whose path is not one file's.
        for location in ["location ~ .", "location ^~ /.well", "location ~* \\.x$"] {
            let config = format!("server {{ {location} {{ allow all; }} }}");
            let found = find("deny all;", &config);
            assert_eq!(found.as_deref(), Some("deny all"), "{location}");
        }
        for rule in ["", "gzip on;", "allow all;", "map $a $b { }", "brotli on;"] {
            assert_eq!(find(rule, &lifting("allow all; gzip off;")), None, "{rule}");
        }
        let own = |line: &str| format!("server {{ {line} }}");
        assert_eq!(
            find("brotli on;", &own("location / { brotli off; }")),
            Some("brotli on".into())
        );
        let itself = "# configuration file /n/n.conf:\nhttp { include n.conf; }\n";
        assert!(lifted_rule_for_all_sites(itself, "").is_err());
    }

    #[test]
    fn every_block_is_looked_at() {
        let has = |config: &str| every_block_has_locations(config, ROOT);
        let lines = lines_to_add(ROOT);
        assert!(has(&current()));
        assert!(has(&(current() + "\n" + &by_hand(&lines))));
        assert!(!has(&(current() + "\n" + &by_hand(""))));
        assert!(!has(&outdated(&current())));
        let plain = by_hand("").replace("443 ssl", "80");
        assert!(!has(&(plain + &by_hand(&lines))));
        assert!(!has("x"));
    }

    #[test]
    fn reasons_are_clean_text() {
        for (why, says) in [
            (Unproven::NoServer, "no `server` block"),
            (
                Unproven::Locations { tls: true },
                "block for HTTPS that was",
            ),
            (Unproven::Locations { tls: false }, "block that was"),
            (Unproven::Unseen("include a\u{1b}[1m".into()), "`include a"),
            (Unproven::Redirected("rewrite ^ /".into()), "`rewrite ^ /`"),
            (Unproven::Doubtful("deny\u{1b} all".into()), " line: `deny"),
            (Unproven::Name("b.test".into()), "'b.test'"),
        ] {
            let text = why.to_string();
            assert!(text.contains(says) && !text.contains('\u{1b}'), "{text}");
        }
    }
}
