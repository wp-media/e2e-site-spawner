//! Whether the text of a site config alone proves that its renewals work with
//! [`crate::constants::ACME_CHALLENGE_ROOT`] as well as with the site directory (pure).
//! Asked for a site that Nginx does not serve, so that nobody can look.
//!
//! The proof holds for **every** `server` block, as each may answer the CA, some only
//! after a redirect: each has e2sp's two locations, word by word, and names every name
//! of the certificate; nothing brings in text that is not seen here, and nothing sends
//! the request elsewhere before Nginx picks the location. Comments and spaces do not
//! count, so lines that a person has added are as good as e2sp's. Whatever is not
//! understood is no proof.

use std::fmt;

use crate::nginx::challenge::lines_to_add;
use crate::nginx::includes::{Directive, parse};
use crate::utils::untrusted::inline;

/// The files that e2sp's templates include: for PHP only.
const TEMPLATE_INCLUDES: [&str; 2] = ["snippets/fastcgi-php.conf", "fastcgi_params"];

/// The path of all tokens.
const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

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
    let names: Vec<&str> = names.into_iter().collect();
    let any_tls = servers.iter().any(Server::has_tls);
    for server in &servers {
        if !server.has_locations(site_root) {
            let tls = server.has_tls();
            return Err(Unproven::Locations { tls });
        }
        if let Some(name) = names.iter().find(|name| !server.is_named(name)) {
            return Err(Unproven::Name(name.to_string()));
        }
        if let Some(redirect) = server.unknown_redirect(&names, any_tls) {
            return Err(Unproven::Redirected(redirect.words.join(" ")));
        }
    }
    Ok(())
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
        let servers = config
            .iter()
            .filter(|directive| directive.words == ["server"]);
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

    /// The first `rewrite` or `return` that runs before Nginx picks the location and does
    /// not certainly lead to the same path of a block in this file. An `if` that only
    /// refuses requests is no such thing: it did so before, whatever the directory.
    ///
    /// # Arguments
    ///
    /// * `names` - See [`prove_challenges_served`].
    /// * `any_tls` - Whether a block in this file serves HTTPS.
    fn unknown_redirect(&self, names: &[&str], any_tls: bool) -> Option<&'a Directive> {
        let is_if = |directive: &&Directive| directive.words.first().is_some_and(|w| w == "if");
        let conditional = self.0.iter().filter(is_if);
        let conditional = conditional.filter_map(|directive| directive.block.as_deref());
        let always = self.0.iter().map(|directive| (directive, true));
        let sometimes = conditional.flatten().map(|directive| (directive, false));
        let leads_away = |directive: &Directive, is_always: bool| {
            let words: Vec<&str> = directive.words.iter().map(String::as_str).collect();
            let url = match words[..] {
                ["rewrite", _, url, ..] => url,
                ["return", code, url] if code.starts_with('3') => url,
                ["return", url] if !url.starts_with(|c: char| c.is_ascii_digit()) => url,
                ["rewrite", ..] => return true,
                // Nobody gets a token there.
                ["return", ..] => return is_always,
                _ => return false,
            };
            !self.is_same_path_here(url, names, any_tls)
        };
        let mut early = always.chain(sometimes);
        let found = early.find(|&(directive, is_always)| leads_away(directive, is_always));
        found.map(|(directive, _)| directive)
    }

    /// Whether `url` is the path that was asked for, on a host that the blocks of this
    /// file have in their names.
    fn is_same_path_here(&self, url: &str, names: &[&str], any_tls: bool) -> bool {
        let Some((scheme, rest)) = url.split_once("://") else {
            return false;
        };
        let is_scheme = match scheme {
            "http" | "$scheme" => true,
            "https" => any_tls,
            _ => false,
        };
        let path = rest.strip_suffix('?').unwrap_or(rest);
        let Some(host) = path.strip_suffix("$request_uri") else {
            return false;
        };
        // Nginx puts the first name of the block there.
        let own = self.arguments("server_name").flatten().next();
        let host = match host {
            "$host" | "$http_host" => return is_scheme,
            "$server_name" => own.map_or("", String::as_str),
            host => host,
        };
        is_scheme && names.iter().any(|name| name.eq_ignore_ascii_case(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx::challenge::{ChallengeLocations, with_locations};
    use crate::nginx::config::{NginxConfig, NginxProtocol};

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
        assert_eq!(prove(&with_https("if ($bad) { return 403; }")), Ok(()));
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
            "if ($bad) { return 404; }",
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
            (Unproven::Name("b.test".into()), "'b.test'"),
        ] {
            let text = why.to_string();
            assert!(text.contains(says) && !text.contains('\u{1b}'), "{text}");
        }
    }
}
