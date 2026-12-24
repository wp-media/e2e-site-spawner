//! On which addresses of this host the CA of a certificate can reach Nginx, i.e.
//! port 80, or 443 after a redirect (pure).
//!
//! Nginx picks the `server` block by address first: a block with `listen
//! 10.0.0.5:80` takes every request to that address away from all blocks with
//! `listen 80`, whatever name is asked for. So one address says nothing about
//! another, and the blocks of all sites count, not only those that name the site:
//! a block for `_` or `*.example.com` may answer for it.
//!
//! The open sockets of Nginx would not tell: it opens only `0.0.0.0:80` if any
//! block has `listen 80`, and tells the other addresses apart itself (nginx 1.26).
//!
//! Which blocks are the site's only the config tells
//! ([`crate::nginx::listen::SiteTie`]), never an answer: any local user can make
//! Debian's default block (`root /var/www/html`) serve the files of a site, by a
//! symlink.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use crate::nginx::conf_scan::{config_references_path, dump_sections};
use crate::nginx::https_block::{Token, loopback_for, tokenize};

/// Port of a `listen` without one, and of a `server` block without `listen`.
const HTTP_PORT: u16 = 80;

/// The ports that the CA uses.
const WEB_PORTS: [u16; 2] = [HTTP_PORT, 443];

/// Variables with the name that was asked for.
const HOST_VARIABLES: [&str; 4] = ["$host", "${host}", "$http_host", "${http_host}"];

/// What the `server` blocks of an address have to do with a site, by their text. The
/// closest tie of them counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum SiteTie {
    /// Nothing. Not seen: a symlink above the site, and a program behind
    /// `proxy_pass` or PHP that reads its files.
    #[default]
    None,
    /// A block may look for files in the site directory: `root`, `alias`,
    /// `try_files`, `rewrite` or `set` has the site's name in a path, or a variable
    /// that may stand for it (`root /srv/$host`).
    MayServe,
    /// A `server_name` is the site, exactly.
    Names,
}

/// Where to connect to reach what listens on [`WEB_PORTS`], each address with
/// what the blocks there have to do with the site.
///
/// Every `listen` counts wherever it is, so also one in an `include`d file (whose
/// block is not known then) or a `stream` block. In the same way
/// [`SiteTie::MayServe`] of a directive outside of `server` blocks counts for all
/// addresses: any of them may include or inherit it. A wildcard is an address of the
/// loopback that no other `listen` has, so that its own blocks answer (for IPv6
/// there is only `::1`). Host names and short forms like `127.1` take one, too, so
/// they are looked up first.
///
/// # Arguments
///
/// * `dump` - From [`crate::nginx::config::dump_nginx_configuration`].
/// * `site` - Validated site name.
/// * `look_up` - The addresses of a host name, as Nginx gets them when it loads the
///   config.
///
/// # Errors
///
/// That of `look_up`.
pub fn web_addresses(
    dump: &str,
    site: &str,
    look_up: impl Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> Result<BTreeMap<IpAddr, SiteTie>, String> {
    let mut found: BTreeMap<IpAddr, SiteTie> = BTreeMap::new();
    let mut everywhere = SiteTie::None;
    for (_, text) in dump_sections(dump) {
        let listening = listening_blocks(text, site);
        everywhere = everywhere.max(listening.everywhere);
        for (host, tie) in listening.hosts {
            let addresses = host
                .parse()
                .map_or_else(|_| look_up(&host), |ip| Ok(vec![ip]))?;
            for address in addresses {
                join(&mut found, address, tie);
            }
        }
    }
    let (wildcards, mut found): (BTreeMap<_, _>, BTreeMap<_, _>) =
        found.into_iter().partition(|(ip, _)| ip.is_unspecified());
    for (wildcard, tie) in wildcards {
        if let Some(ip) = reach_wildcard(wildcard, &found) {
            join(&mut found, ip, tie);
        }
    }
    found
        .values_mut()
        .for_each(|tie| *tie = everywhere.max(*tie));
    Ok(found)
}

/// Notes a block with this `tie` at `address`.
fn join(found: &mut BTreeMap<IpAddr, SiteTie>, address: IpAddr, tie: SiteTie) {
    let known = found.entry(address).or_default();
    *known = tie.max(*known);
}

/// An address on which the blocks of `wildcard` answer, as it is none of `taken`.
/// All of `127.0.0.0/8` is this host.
fn reach_wildcard(wildcard: IpAddr, taken: &BTreeMap<IpAddr, SiteTie>) -> Option<IpAddr> {
    let mut loopback = (1..=u8::MAX).map(|last| IpAddr::from([127, 0, 0, last]));
    match wildcard {
        IpAddr::V4(_) => loopback.find(|ip| !taken.contains_key(ip)),
        IpAddr::V6(_) => loopback_for(wildcard),
    }
}

/// An open `{` block.
#[derive(Default)]
struct Block {
    /// It is a `server`.
    is_server: bool,
    /// It has a `listen`, whatever that is.
    listens: bool,
    /// [`web_host`] of each.
    hosts: Vec<String>,
    /// What it has to do with the site, the blocks inside of it included.
    tie: SiteTie,
}

/// What [`listening_blocks`] finds in a config file.
#[derive(Default)]
struct Listening {
    /// The host part of every TCP `listen` on one of [`WEB_PORTS`], a wildcard as
    /// `0.0.0.0` or `::`, with the tie of its block.
    hosts: Vec<(String, SiteTie)>,
    /// The tie of what is outside of all `server` blocks; never
    /// [`SiteTie::Names`].
    everywhere: SiteTie,
}

/// Reads the blocks of a config file.
fn listening_blocks(config: &str, site: &str) -> Listening {
    let mut found = Listening::default();
    let mut words: Vec<String> = Vec::new();
    // The first one is the file itself: an included one may begin inside a block.
    let mut open = vec![Block::default()];
    for token in tokenize(config).into_iter().chain([Token::Close]) {
        match token {
            Token::Word(word) => words.push(word),
            Token::Open => open.push(Block {
                is_server: std::mem::take(&mut words) == ["server"],
                ..Block::default()
            }),
            Token::Close => {
                words.clear();
                let mut block = open.pop().unwrap_or_default();
                if block.is_server && !block.listens {
                    block.hosts.push(Ipv4Addr::UNSPECIFIED.to_string());
                }
                // A name counts for its own block only. Where that is unknown, it is
                // one more thing that may lead to the site.
                let inherited = block.tie.min(SiteTie::MayServe);
                match open.last_mut() {
                    _ if block.is_server => {}
                    Some(outer) => outer.tie = outer.tie.max(inherited),
                    None => found.everywhere = found.everywhere.max(inherited),
                }
                let hosts = block.hosts.into_iter().map(|host| (host, block.tie));
                found.hosts.extend(hosts);
            }
            Token::End => {
                let directive = std::mem::take(&mut words);
                if let Some(block) = open.last_mut() {
                    block.read(&directive, site);
                }
            }
        }
    }
    found
}

impl Block {
    /// Notes what the simple directive `directive` of this block says.
    fn read(&mut self, directive: &[String], site: &str) {
        match directive {
            [name, address, parameters @ ..] if name == "listen" => {
                self.listens = true;
                self.hosts.extend(web_host(address, parameters));
            }
            [name, names @ ..] if name == "server_name" => {
                if names.iter().any(|name| name.eq_ignore_ascii_case(site)) {
                    self.tie = SiteTie::Names;
                }
            }
            [name, arguments @ ..] if may_lead_to(name, arguments, site) => {
                self.tie = self.tie.max(SiteTie::MayServe);
            }
            _ => {}
        }
    }
}

/// Whether the directive `name` may make a block look for files in the directory of
/// `site` ([`SiteTie::MayServe`]).
fn may_lead_to(name: &str, arguments: &[String], site: &str) -> bool {
    let in_site = format!("/{site}");
    let any = |matches: &dyn Fn(&str) -> bool| arguments.iter().any(|word| matches(word));
    let names_it = || any(&|word| word == site || config_references_path(word, &in_site));
    match name {
        "root" | "alias" => names_it() || any(&|word| word.contains('$')),
        // `$uri` and the like are everywhere, and say nothing.
        "try_files" | "rewrite" | "set" => {
            names_it() || any(&|word| HOST_VARIABLES.iter().any(|host| word.contains(host)))
        }
        _ => false,
    }
}

/// The host of one `listen`.
///
/// # Arguments
///
/// * `address` - Its first argument.
/// * `parameters` - The others.
///
/// # Returns
///
/// `None` for other ports than [`WEB_PORTS`], a Unix socket, UDP (`quic`, `udp`),
/// and what Nginx would refuse.
fn web_host(address: &str, parameters: &[String]) -> Option<String> {
    let is_udp = parameters.iter().any(|p| p == "quic" || p == "udp");
    if is_udp || address.starts_with("unix:") {
        return None;
    }
    let (host, ports) = split_address(address)?;
    let is_web = WEB_PORTS.iter().any(|port| ports.contains(port));
    is_web.then(|| match host {
        "*" => Ipv4Addr::UNSPECIFIED.to_string(),
        "[::]" => Ipv6Addr::UNSPECIFIED.to_string(),
        host => host.trim_matches(['[', ']']).to_ascii_lowercase(),
    })
}

/// Host and ports of a `listen` address: `80`, `10.0.0.5`, `*:80`, `[::1]:443`,
/// `localhost:8000-8010`. Like Nginx it first tries whether all of it is a port.
fn split_address(address: &str) -> Option<(&str, RangeInclusive<u16>)> {
    if let Some(ports) = port_range(address) {
        return Some(("*", ports));
    }
    match address.rsplit_once(':') {
        // Else the colon is inside of `[::1]`.
        Some((host, ports)) if !ports.ends_with(']') => Some((host, port_range(ports)?)),
        _ => Some((address, HTTP_PORT..=HTTP_PORT)),
    }
}

/// `80` or `80-90`.
fn port_range(text: &str) -> Option<RangeInclusive<u16>> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    Some(first.parse().ok()?..=last.parse().ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names that the tests know; Nginx also takes short forms of an address.
    fn look_up(host: &str) -> Result<Vec<IpAddr>, String> {
        let addresses: &[&str] = match host {
            "localhost" => &["127.0.0.1", "::1"],
            "web.example.com" => &["10.0.0.9"],
            "127.1" => &["127.0.0.1"],
            "0" => &["0.0.0.0"],
            _ => return Err(format!("{host} is unknown")),
        };
        Ok(addresses.iter().map(|ip| ip.parse().unwrap()).collect())
    }

    /// [`web_addresses`] of one file for `a.test`.
    fn marked(config: &str) -> Vec<(String, bool)> {
        let dump = format!("# configuration file /etc/nginx/nginx.conf:\n{config}\n");
        let found = web_addresses(&dump, "a.test", look_up).unwrap();
        found
            .iter()
            .map(|(ip, tie)| (ip.to_string(), *tie == SiteTie::Names))
            .collect()
    }

    /// The addresses alone.
    fn found(config: &str) -> Vec<String> {
        marked(config).into_iter().map(|(ip, _)| ip).collect()
    }

    /// The same of a whole dump.
    fn found_in(dump: &str) -> Vec<String> {
        let found = web_addresses(dump, "a.test", look_up).unwrap();
        found.keys().map(ToString::to_string).collect()
    }

    #[test]
    fn an_address_of_a_block_that_names_the_site_is_marked() {
        let mark = |address: &str, named| (address.to_string(), named);
        // Whatever the order, and in any of several blocks.
        let config = "server { server_name b.test A.test; listen 10.0.0.5; }
            server { listen 80; server_name b.test; }
            server { listen web.example.com; server_name a.test; }
            server { listen 10.0.0.6; server_name *.test xa.test a.test.b; }
            server { listen 10.0.0.5; server_name c.test; }";
        let expected = [
            mark("10.0.0.5", true),
            mark("10.0.0.6", false),
            mark("10.0.0.9", true),
            mark("127.0.0.1", false),
        ];
        assert_eq!(marked(config), expected);
        assert_eq!(
            marked("server { server_name a.test; }"),
            [mark("127.0.0.1", true)]
        );
        // The names of another block do not count.
        let nested = "http { server_name a.test; server { listen 80; } }";
        assert_eq!(marked(nested), [mark("127.0.0.1", false)]);
    }

    /// The [`SiteTie`] of `[::]:80` to `a.test`, next to the site's own block.
    fn tie_of(block: &str) -> SiteTie {
        let site = "server { listen 80; server_name a.test; root /var/www/html/a.test; }";
        let dump = format!("# configuration file /x:\n{site}\n{block}\n");
        let found = web_addresses(&dump, "a.test", look_up).unwrap();
        assert_eq!(found[&IpAddr::from([127, 0, 0, 1])], SiteTie::Names);
        found[&IpAddr::from(Ipv6Addr::LOCALHOST)]
    }

    #[test]
    fn a_block_that_may_look_into_the_site_directory_is_told_from_others() {
        let block = |text: &str| format!("server {{ listen [::]:80; {text} }}");
        for text in [
            "server_name *.test; root /var/www/html/a.test;",
            "location / { if ($x) { root '/var/www/html/a.test/public'; } }",
            "location /x/ { alias /var/www/html/a.test/; }",
            "root /var/www/html/$host;",
            "root /srv/${site};",
            "root /var/www/html; try_files /a.test$uri =404;",
            "root /var/www/html; try_files /$http_host$uri =404;",
            "root /var/www/html; rewrite ^(.*)$ /${host}$1 last;",
            "set $site a.test; root /var/www/html; try_files /$site$uri =404;",
        ] {
            assert_eq!(tie_of(&block(text)), SiteTie::MayServe, "{text}");
        }
        for text in [
            // Debian's default block.
            "server_name _; root /var/www/html; location / { try_files $uri $uri/ =404; }",
            "server_name b.test; root /var/www/html/b.test; index a.test;",
            "root /var/www/html/a.test.old; # root /var/www/html/a.test;",
            "root /var/www/html/xa.test;",
            "return 301 https://$host$request_uri;",
        ] {
            assert_eq!(tie_of(&block(text)), SiteTie::None, "{text}");
        }
        assert_eq!(tie_of(&block("server_name a.test;")), SiteTie::Names);
    }

    /// Its blocks are not known: it may be inherited, or included in any of them.
    #[test]
    fn what_is_outside_of_a_server_block_counts_everywhere() {
        let other = "server { listen [::]:80; include x.conf; }";
        for outside in [
            format!("http {{ root /var/www/html/a.test; {other} }}"),
            format!("{other}\n# configuration file /x.conf:\nserver_name a.test;"),
            format!("{other}\n# configuration file /x.conf:\nroot /srv/$host;"),
            format!("{other}\n# configuration file /x.conf:\nlocation / {{ alias /srv/a.test/; }}"),
        ] {
            assert_eq!(tie_of(&outside), SiteTie::MayServe, "{outside}");
        }
        let harmless =
            format!("http {{ map $host $x {{ a.test 1; }} include /etc/a.test; {other} }}");
        assert_eq!(tie_of(&harmless), SiteTie::None);
    }

    /// Else only the block with the name would be asked, and never the wildcard's.
    #[test]
    fn a_wildcard_is_not_reached_where_a_host_name_leads() {
        let site = "server { listen 80; server_name a.test; }";
        for status in ["localhost:80", "127.1:80"] {
            let v6 = (status == "localhost:80").then(|| ("::1".to_string(), false));
            let expected: Vec<_> = [("127.0.0.1", false), ("127.0.0.2", true)]
                .map(|(ip, named)| (ip.to_string(), named))
                .into_iter()
                .chain(v6)
                .collect();
            let config = format!("server {{ listen {status}; }} {site}");
            assert_eq!(marked(&config), expected, "{status}");
        }
        // Also a wildcard.
        assert_eq!(found("server { listen 0:80; }"), ["127.0.0.1"]);
        let unknown = "# configuration file /x:\nserver { listen no.test; }\n";
        let error = web_addresses(unknown, "a.test", look_up).unwrap_err();
        assert_eq!(error, "no.test is unknown");
    }

    #[test]
    fn every_form_of_listen_is_read_like_nginx_does() {
        for (listen, expected) in [
            // Every IPv4 address.
            ("80", "127.0.0.1"),
            ("443 ssl http2", "127.0.0.1"),
            ("*:80", "127.0.0.1"),
            ("*", "127.0.0.1"),
            ("0.0.0.0:443 ssl", "127.0.0.1"),
            ("80 default_server reuseport", "127.0.0.1"),
            ("\"80\"", "127.0.0.1"),
            // Every IPv6 address.
            ("[::]:80", "::1"),
            ("[::]:443 ssl ipv6only=on", "::1"),
            ("[::]", "::1"),
            // One address, port 80 if none is given.
            ("10.0.0.5:80", "10.0.0.5"),
            ("10.0.0.5", "10.0.0.5"),
            ("10.0.0.5:443 ssl default_server", "10.0.0.5"),
            ("[2001:DB8::1]:80", "2001:db8::1"),
            ("[::1]", "::1"),
            // Names.
            ("127.1:80", "127.0.0.1"),
            ("Web.example.com:443 ssl", "10.0.0.9"),
            // Port ranges (nginx 1.15.10).
            ("75-85", "127.0.0.1"),
            ("10.0.0.5:400-500", "10.0.0.5"),
            // A proxy in front has to speak that protocol, but the port is open.
            ("10.0.0.5:80 proxy_protocol", "10.0.0.5"),
        ] {
            let config = format!("server {{ listen {listen}; }}");
            assert_eq!(found(&config), [expected], "{listen}");
        }
    }

    #[test]
    fn what_the_ca_cannot_reach_does_not_count() {
        for listen in [
            "8080",
            "8443 ssl",
            "10.0.0.5:8080",
            "[::]:8080",
            "localhost:8080",
            "81-442",
            "unix:/run/nginx.sock",
            "unix:/run/80:80",
            "443 quic reuseport",
            "443 udp",
            // Nginx refuses these.
            "10.0.0.5:x",
            "80-x:80-x",
            "10.0.0.5:99999",
        ] {
            let config = format!("server {{ listen {listen}; }}");
            assert_eq!(found(&config), [""; 0], "{listen}");
        }
    }

    #[test]
    fn a_block_without_listen_has_port_80() {
        assert_eq!(found("http { server { root /a; } }"), ["127.0.0.1"]);
        assert_eq!(found("http { server { location / { } } }"), ["127.0.0.1"]);
        assert_eq!(found("server { listen 8080; location / { } }"), [""; 0]);
        // Not a block for requests.
        assert_eq!(found("upstream u { server 10.0.0.5:80; }"), [""; 0]);
        assert_eq!(found("events { } http { }"), [""; 0]);
    }

    #[test]
    fn all_blocks_and_all_their_listens_count_once() {
        let config = "http {
            server { listen 80; listen [::]:80; listen 10.0.0.5:443 ssl; server_name a.test; }
            server { listen 80; listen 10.0.0.5:80; server_name b.test; }
            server { listen 10.0.0.6; return 404; }
        }
        stream { server { listen 10.0.0.7:443; proxy_pass x; } }";
        let expected = ["10.0.0.5", "10.0.0.6", "10.0.0.7", "127.0.0.1", "::1"];
        assert_eq!(found(config), expected);
    }

    #[test]
    fn comments_do_not_count_and_included_files_do() {
        let dump = "# configuration file /etc/nginx/nginx.conf:
http {
    # server { listen 10.0.0.9:80; }
    server { # listen 10.0.0.8:80;
        include snippets/listen.conf; listen 10.0.0.4:80;
    }
}

# configuration file /etc/nginx/snippets/listen.conf:
listen 10.0.0.5:80; # for a.test

";
        assert_eq!(found_in(dump), ["10.0.0.4", "10.0.0.5"]);
        assert_eq!(found_in(""), [""; 0]);
    }

    /// Nginx sends a request to `127.0.0.1` to the block that names it, not to
    /// those with `listen 80`.
    #[test]
    fn a_wildcard_is_reached_where_no_other_listen_is_in_the_way() {
        let status = "server { listen 127.0.0.1:80; }";
        let config = format!("server {{ listen 80; }} {status}");
        assert_eq!(found(&config), ["127.0.0.1", "127.0.0.2"]);
        let more = format!("{config} server {{ listen 127.0.0.2:443 ssl; }}");
        assert_eq!(found(&more), ["127.0.0.1", "127.0.0.2", "127.0.0.3"]);
        // Without a wildcard nothing else is reachable.
        assert_eq!(found(status), ["127.0.0.1"]);
        assert_eq!(
            found("server { listen [::]:80; listen [::1]:80; }"),
            ["::1"]
        );
    }
}
