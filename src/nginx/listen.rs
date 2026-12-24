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

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use crate::nginx::conf_scan::dump_sections;
use crate::nginx::https_block::{Token, loopback_for, tokenize};

/// Port of a `listen` without one, and of a `server` block without `listen`.
const HTTP_PORT: u16 = 80;

/// The ports that the CA uses.
const WEB_PORTS: [u16; 2] = [HTTP_PORT, 443];

/// Where to connect to reach what listens on [`WEB_PORTS`], each address with
/// whether a block there names the site (`server_name`, exactly).
///
/// Every `listen` counts wherever it is, so also one in an `include`d file (whose
/// block is not known then) or a `stream` block. A wildcard is an address of the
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
) -> Result<BTreeMap<IpAddr, bool>, String> {
    let mut found: BTreeMap<IpAddr, bool> = BTreeMap::new();
    for (_, text) in dump_sections(dump) {
        for (host, names_site) in listen_hosts(text, site) {
            let addresses = host
                .parse()
                .map_or_else(|_| look_up(&host), |ip| Ok(vec![ip]))?;
            for address in addresses {
                *found.entry(address).or_default() |= names_site;
            }
        }
    }
    let (wildcards, mut found): (BTreeMap<_, _>, BTreeMap<_, _>) =
        found.into_iter().partition(|(ip, _)| ip.is_unspecified());
    for (wildcard, names_site) in wildcards {
        if let Some(ip) = reach_wildcard(wildcard, &found) {
            *found.entry(ip).or_default() |= names_site;
        }
    }
    Ok(found)
}

/// An address on which the blocks of `wildcard` answer, as it is none of `taken`.
/// All of `127.0.0.0/8` is this host.
fn reach_wildcard(wildcard: IpAddr, taken: &BTreeMap<IpAddr, bool>) -> Option<IpAddr> {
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
    /// It names the site.
    names_site: bool,
}

/// The host part of every TCP `listen` on one of [`WEB_PORTS`] in a config file, a
/// wildcard as `0.0.0.0` or `::`, with whether its block names `site`.
fn listen_hosts(config: &str, site: &str) -> Vec<(String, bool)> {
    let mut found = Vec::new();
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
                let names_site = block.names_site;
                found.extend(block.hosts.into_iter().map(|host| (host, names_site)));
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
                self.names_site |= names.iter().any(|name| name.eq_ignore_ascii_case(site));
            }
            _ => {}
        }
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
            .map(|(ip, named)| (ip.to_string(), *named))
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
