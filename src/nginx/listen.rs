//! On which addresses of this host the CA of a certificate can reach Nginx, i.e.
//! port 80, or 443 after a redirect, and which `server` block answers there (pure).
//!
//! Nginx picks the block by address and port first: one with `listen 10.0.0.5:80`
//! takes every request to that port away from all blocks with `listen 80`, whatever
//! name is asked for; port 443 of the address still belongs to those with `listen
//! 443`. So one address says nothing about another, and the blocks of all sites
//! count, not only those that name the site: a block for `_` or `*.example.com` may
//! answer for it. Only then does the name count (`WebServers::answering`).
//!
//! The open sockets of Nginx would not tell: it opens only `0.0.0.0:80` if any
//! block has `listen 80`, and tells the other addresses apart itself (nginx 1.26).
//!
//! Which blocks are the site's only the config tells
//! ([`crate::nginx::site_tie::SiteTie`]), never an answer: any local user can make
//! Debian's default block (`root /var/www/html`) serve the files of a site, by a
//! symlink.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::Path;

use crate::nginx::https_block::loopback_for;
use crate::nginx::includes::{ConfigFiles, Directive};
use crate::nginx::site_tie::{DirTie, SitePath, SiteTie, UriTie};

/// Port of a `listen` without one, and of a `server` block without `listen`.
const HTTP_PORT: u16 = 80;

/// Port of `https://` URLs.
const HTTPS_PORT: u16 = 443;

/// The ports that the CA uses.
const WEB_PORTS: [u16; 2] = [HTTP_PORT, HTTPS_PORT];

/// The `server` blocks on [`WEB_PORTS`].
#[derive(Debug, Default)]
pub struct WebServers {
    /// The site.
    site: SitePath,
    /// In the order in which Nginx reads them.
    servers: Vec<Server>,
    /// What they listen on, in the same order.
    sockets: Vec<Socket>,
}

/// A `server` block.
#[derive(Debug, Default)]
struct Server {
    /// Its `server_name`s.
    names: Vec<String>,
    /// What it has to do with the site.
    tie: SiteTie,
}

/// An address on which a block listens.
#[derive(Debug)]
struct Socket {
    /// The address; unspecified for a wildcard.
    address: IpAddr,
    /// The ports.
    ports: RangeInclusive<u16>,
    /// It has `default_server`.
    is_default: bool,
    /// Index of the block.
    server: usize,
}

impl WebServers {
    /// Reads them from what Nginx loads.
    ///
    /// Counts `stream` blocks, too. What cannot belong to a `server` block (see
    /// [`ConfigFiles::each_top_file`]) counts for all of them: any may have it.
    ///
    /// # Arguments
    ///
    /// * `dump` - From [`crate::nginx::config::dump_nginx_configuration`].
    /// * `site` - Validated site name.
    /// * `site_root` - The site directory.
    /// * `look_up` - The addresses of a host name, as Nginx gets them when it loads
    ///   the config. Also gets short forms like `127.1`.
    ///
    /// # Errors
    ///
    /// That of `look_up`, or files that include each other without end.
    pub fn of(
        dump: &str,
        site: &str,
        site_root: &Path,
        look_up: impl Fn(&str) -> Result<Vec<IpAddr>, String>,
    ) -> Result<Self, String> {
        let site = SitePath::new(site, site_root);
        let (blocks, outside) = read_blocks(&ConfigFiles::of(dump), &site)?;
        let any_behind = blocks
            .iter()
            .any(|block| block.is_behind && block.direct_tie(&outside) > SiteTie::None);
        let mut found = Self {
            site,
            ..Self::default()
        };
        for (server, block) in blocks.into_iter().enumerate() {
            for listen in &block.web_listens {
                let addresses = listen.addresses(&look_up)?.into_iter();
                found.sockets.extend(addresses.map(|address| Socket {
                    address,
                    ports: listen.ports.clone(),
                    is_default: listen.is_default,
                    server,
                }));
            }
            let tie = block.whole_tie(&outside, any_behind);
            let names = block.names;
            found.servers.push(Server { names, tie });
        }
        Ok(found)
    }

    /// Where to connect to reach every block on [`WEB_PORTS`]. A wildcard is an
    /// address of the loopback that no other `listen` has, so that its own blocks
    /// answer (for IPv6 there is only `::1`).
    pub fn addresses(&self) -> BTreeSet<IpAddr> {
        let all = self.sockets.iter().map(|socket| socket.address);
        let (wildcards, mut found): (BTreeSet<_>, BTreeSet<_>) =
            all.partition(IpAddr::is_unspecified);
        for wildcard in wildcards {
            found.extend(reach_wildcard(wildcard, &found));
        }
        found
    }

    /// What the block that answers has to do with the site. If the config does not
    /// tell which one it is, the closest tie of them.
    ///
    /// # Arguments
    ///
    /// * `address` - Where the request goes.
    /// * `url` - What is asked for, e.g. after a redirect; if empty, the site over
    ///   HTTP. Untrusted.
    pub fn tie(&self, address: IpAddr, url: &str) -> SiteTie {
        let (host, port) = host_and_port(url).unwrap_or((&self.site.name, HTTP_PORT));
        let answering = self.answering(address, port, host).into_iter();
        answering.map(|server| server.tie).max().unwrap_or_default()
    }

    /// The blocks that may answer a request: as Nginx does it, but without its order
    /// of wildcards and regular expressions.
    ///
    /// # Arguments
    ///
    /// * `address`, `port` - Where the request goes.
    /// * `host` - The name asked for.
    fn answering(&self, address: IpAddr, port: u16, host: &str) -> Vec<&Server> {
        let on = |wanted: IpAddr| -> Vec<&Socket> {
            let sockets = self.sockets.iter();
            sockets
                .filter(|socket| socket.address == wanted && socket.ports.contains(&port))
                .collect()
        };
        // The last one gets IPv4 as well with `ipv6only=off`.
        let v4 = address.is_ipv4().then_some(Ipv4Addr::UNSPECIFIED.into());
        let levels = [Some(address), v4, Some(Ipv6Addr::UNSPECIFIED.into())];
        let mut here = levels.into_iter().flatten().map(on);
        let here = here.find(|sockets| !sockets.is_empty()).unwrap_or_default();

        let server = |socket: &&Socket| &self.servers[socket.server];
        if let Some(exact) = here.iter().map(server).find(|s| s.is_named(host)) {
            return vec![exact];
        }
        let default = here.iter().find(|socket| socket.is_default);
        let default = default.or(here.first()).map(server);
        let others = here.iter().map(server).filter(|s| s.may_match(host));
        others.chain(default).collect()
    }
}

impl Server {
    /// Whether `host` is one of its names, exactly.
    fn is_named(&self, host: &str) -> bool {
        self.names.iter().any(|name| is_exactly(name, host))
    }

    /// Whether `host` may be meant by a pattern in its names. Regular expressions
    /// are not evaluated.
    fn may_match(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.names.iter().any(|name| {
            let name = name.to_ascii_lowercase();
            name.starts_with(['~', '$'])
                || name
                    .strip_prefix('*')
                    .is_some_and(|end| host.ends_with(end))
                || (name.starts_with('.') && host.ends_with(&name))
                || name
                    .strip_suffix('*')
                    .is_some_and(|start| host.starts_with(start))
        })
    }
}

/// Whether the `server_name` `name` is `host`; `.a.test` is `a.test`, too.
fn is_exactly(name: &str, host: &str) -> bool {
    let name = name.strip_prefix('.').unwrap_or(name);
    name.eq_ignore_ascii_case(host)
}

/// Host and port of a URL of `curl`; `None` if it has none.
fn host_and_port(url: &str) -> Option<(&str, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default = if scheme.eq_ignore_ascii_case("https") {
        HTTPS_PORT
    } else {
        HTTP_PORT
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let (host, port) = match host.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().unwrap_or(default)),
        _ => (host, default),
    };
    // Nginx ignores the dot of a fully qualified name.
    Some((host.strip_suffix('.').unwrap_or(host), port))
}

/// An address on which the blocks of `wildcard` answer, as it is none of `taken`.
/// All of `127.0.0.0/8` is this host.
fn reach_wildcard(wildcard: IpAddr, taken: &BTreeSet<IpAddr>) -> Option<IpAddr> {
    let mut loopback = (1..=u8::MAX).map(|last| IpAddr::from([127, 0, 0, last]));
    match wildcard {
        IpAddr::V4(_) => loopback.find(|ip| !taken.contains(ip)),
        IpAddr::V6(_) => loopback_for(wildcard),
    }
}

/// The `server` blocks of a config, and what is around all of them. What of a file
/// is outside of a block counts for each, but is also one if it has a `listen`.
///
/// # Errors
///
/// See [`ConfigFiles::included`].
fn read_blocks(files: &ConfigFiles, site: &SitePath) -> Result<(Vec<Block>, Block), String> {
    let mut reader = Reader {
        files,
        site,
        servers: Vec::new(),
    };
    let mut outside = Block::default();
    files.each_top_file(|content| {
        let mut top = Block::default();
        reader.read(content, &mut top, 0)?;
        outside.inherit(&top);
        if top.listens {
            reader.servers.push(top);
        }
        Ok::<(), String>(())
    })?;
    Ok((reader.servers, outside))
}

/// Collects the `server` blocks of a config.
struct Reader<'a> {
    /// All files.
    files: &'a ConfigFiles,
    /// The site.
    site: &'a SitePath,
    /// The blocks so far.
    servers: Vec<Block>,
}

impl Reader<'_> {
    /// Reads directives.
    ///
    /// # Arguments
    ///
    /// * `content` - The directives.
    /// * `block` - What they are in; gets what they say about it.
    /// * `depth` - How many files are being read.
    ///
    /// # Errors
    ///
    /// See [`ConfigFiles::included`].
    fn read(
        &mut self,
        content: &[Directive],
        block: &mut Block,
        depth: usize,
    ) -> Result<(), String> {
        for Directive {
            words,
            block: inner,
        } in content
        {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            match (words.as_slice(), inner) {
                (["include", mask], None) => {
                    for file in self.files.included(mask, depth)? {
                        self.read(file, block, depth + 1)?;
                    }
                }
                (["server"], Some(inner)) => {
                    let mut server = Block::default();
                    self.read(inner, &mut server, depth)?;
                    if !server.listens {
                        server.read(&["listen", "80"], self.site);
                    }
                    self.servers.push(server);
                }
                // Its directives are for all servers, like those next to it.
                (["http"], Some(inner)) => self.read(inner, block, depth)?,
                (_, Some(inner)) => {
                    let mut nested = Block::default();
                    self.read(inner, &mut nested, depth)?;
                    block.contain(&nested);
                }
                (words, None) => block.read(words, self.site),
            }
        }
        Ok(())
    }
}

/// A `server` block while it is read, or what is around it or in it.
#[derive(Debug, Default)]
struct Block {
    /// It has a `listen`, whatever that is.
    listens: bool,
    /// Those on [`WEB_PORTS`].
    web_listens: Vec<Listen>,
    /// It listens where only this host can reach it, or on another port.
    is_behind: bool,
    /// It has a `proxy_pass`.
    is_proxy: bool,
    /// Its `server_name`s.
    names: Vec<String>,
    /// Its own `root`, which replaces an inherited one.
    root: Option<DirTie>,
    /// The closest of every other `root` and `alias`: those of the blocks inside of it
    /// and its own `alias`.
    inner_dirs: Option<DirTie>,
    /// The closest URI, the blocks inside of it included.
    uris: UriTie,
    /// It has the name of the site, or may have it.
    named: SiteTie,
}

/// A TCP `listen` on one of [`WEB_PORTS`].
#[derive(Debug, PartialEq, Eq)]
struct Listen {
    /// Its host, a wildcard as `0.0.0.0` or `::`.
    host: String,
    /// Its ports.
    ports: RangeInclusive<u16>,
    /// It has `default_server`.
    is_default: bool,
}

impl Listen {
    /// Reads a `listen`.
    ///
    /// # Arguments
    ///
    /// * `address` - Its first argument.
    /// * `parameters` - The others.
    ///
    /// # Returns
    ///
    /// `None` for other ports than [`WEB_PORTS`], a Unix socket, and what Nginx would
    /// refuse.
    fn on_web_port(address: &str, parameters: &[&str]) -> Option<Self> {
        if address.starts_with("unix:") {
            return None;
        }
        let (host, ports) = split_address(address)?;
        let is_web = WEB_PORTS.iter().any(|port| ports.contains(port));
        is_web.then(|| Self {
            host: match host {
                "*" => Ipv4Addr::UNSPECIFIED.to_string(),
                "[::]" => Ipv6Addr::UNSPECIFIED.to_string(),
                host => host.trim_matches(['[', ']']).to_ascii_lowercase(),
            },
            ports,
            is_default: parameters
                .iter()
                .any(|p| ["default_server", "default"].contains(p)),
        })
    }

    /// Its addresses. For `look_up` and errors see [`WebServers::of`].
    fn addresses(
        &self,
        look_up: impl Fn(&str) -> Result<Vec<IpAddr>, String>,
    ) -> Result<Vec<IpAddr>, String> {
        match self.host.parse() {
            Ok(address) => Ok(vec![address]),
            Err(_) => look_up(&self.host),
        }
    }

    /// Whether only this host can connect.
    fn is_loopback(&self) -> bool {
        let address: Result<IpAddr, _> = self.host.parse();
        self.host == "localhost" || address.is_ok_and(|ip| ip.is_loopback())
    }
}

impl Block {
    /// Notes what the simple directive `words` of this block says.
    fn read(&mut self, words: &[&str], site: &SitePath) {
        match words {
            ["listen", address, parameters @ ..] => {
                self.listens = true;
                if parameters.iter().any(|p| ["quic", "udp"].contains(p)) {
                    return; // The CA uses TCP.
                }
                let listen = Listen::on_web_port(address, parameters);
                self.is_behind |= listen.as_ref().is_none_or(Listen::is_loopback);
                self.web_listens.extend(listen);
            }
            ["server_name", names @ ..] => {
                self.names.extend(names.iter().map(ToString::to_string));
                if names.iter().any(|name| is_exactly(name, &site.name)) {
                    self.named = SiteTie::Names;
                }
            }
            ["root", dir] => self.root = Some(site.dir_tie(dir)),
            ["alias", dir] => self.inner_dirs = self.inner_dirs.max(Some(site.dir_tie(dir))),
            ["proxy_pass", ..] => self.is_proxy = true,
            [name, arguments @ ..] => self.uris = self.uris.max(site.uri_tie(name, arguments)),
            [] => {}
        }
    }

    /// Adds what a block inside of this one says.
    fn contain(&mut self, inner: &Self) {
        self.is_proxy |= inner.is_proxy;
        self.inner_dirs = self.inner_dirs.max(inner.root).max(inner.inner_dirs);
        self.uris = self.uris.max(inner.uris);
        self.named = self.named.max(inner.named.min(SiteTie::MayServe));
    }

    /// Adds what a file says outside of its `server` blocks.
    fn inherit(&mut self, file: &Self) {
        self.root = self.root.max(file.root);
        self.inner_dirs = self.inner_dirs.max(file.inner_dirs);
        self.uris = self.uris.max(file.uris);
        // A name counts for its own block only. Where that is unknown, it is one more
        // thing that may lead to the site.
        self.named = self.named.max(file.named.min(SiteTie::MayServe));
    }

    /// The tie of this `server` block with all that it inherits, but without what a
    /// proxy in it may lead to.
    ///
    /// # Arguments
    ///
    /// * `outside` - What is around it.
    fn direct_tie(&self, outside: &Self) -> SiteTie {
        let root = self.root.or(outside.root);
        let dirs = root.max(self.inner_dirs).max(outside.inner_dirs);
        // Nginx has a directory for a block without any, but the text does not name it.
        let dirs = dirs.unwrap_or(DirTie::MayHold);
        let by_path = match (dirs, self.uris.max(outside.uris)) {
            (DirTie::MayServe, _) | (_, UriTie::MayServe) | (DirTie::MayHold, UriTie::BelowDir) => {
                SiteTie::MayServe
            }
            _ => SiteTie::None,
        };
        self.named.max(outside.named).max(by_path)
    }

    /// [`Self::direct_tie`], or that of a proxy.
    ///
    /// # Arguments
    ///
    /// * `outside` - What is around it.
    /// * `any_behind` - Whether a proxy may lead to the site.
    fn whole_tie(&self, outside: &Self, any_behind: bool) -> SiteTie {
        let by_proxy = if self.is_proxy && any_behind {
            SiteTie::MayServe
        } else {
            SiteTie::None
        };
        self.direct_tie(outside).max(by_proxy)
    }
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

    /// Where e2sp puts `a.test`.
    fn site_root() -> &'static Path {
        Path::new("/var/www/html/a.test")
    }

    /// The blocks of a dump, for `a.test`.
    fn servers(dump: &str) -> WebServers {
        WebServers::of(dump, "a.test", site_root(), look_up).unwrap()
    }

    /// The addresses in one file, and whether `a.test` belongs to a block that names
    /// it there.
    fn marked(config: &str) -> Vec<(String, bool)> {
        let dump = format!("# configuration file /etc/nginx/nginx.conf:\n{config}\n");
        let found = servers(&dump);
        let is_named = |ip| found.tie(ip, "") == SiteTie::Names;
        let addresses = found.addresses().into_iter();
        addresses.map(|ip| (ip.to_string(), is_named(ip))).collect()
    }

    /// The addresses alone.
    fn found(config: &str) -> Vec<String> {
        marked(config).into_iter().map(|(ip, _)| ip).collect()
    }

    /// The same of a whole dump.
    fn found_in(dump: &str) -> Vec<String> {
        let addresses = servers(dump).addresses().into_iter();
        addresses.map(|ip| ip.to_string()).collect()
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
        let found = servers(&dump);
        assert_eq!(found.tie([127, 0, 0, 1].into(), ""), SiteTie::Names);
        found.tie(Ipv6Addr::LOCALHOST.into(), "")
    }

    #[test]
    fn a_block_that_may_look_into_the_site_directory_is_told_from_others() {
        let block = |text: &str| format!("server {{ listen [::]:80; {text} }}");
        for text in [
            "server_name *.test; root /var/www/html/a.test;",
            "location / { if ($x) { root '/var/www/html/a.test/public'; } }",
            "location /x/ { alias /var/www/html/a.test/; }",
            "root /var/www/html/$host;",
            "root /var/www/html/${site};",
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
            // Leads to the site only through a symlink.
            "root /srv/${site};",
            "return 301 https://$host$request_uri;",
        ] {
            assert_eq!(tie_of(&block(text)), SiteTie::None, "{text}");
        }
        assert_eq!(tie_of(&block("server_name a.test;")), SiteTie::Names);
    }

    /// It is inherited, or included in every block here.
    #[test]
    fn what_is_outside_of_a_server_block_counts_everywhere() {
        let other = "server { listen [::]:80; include x.conf; }";
        for outside in [
            format!("http {{ root /var/www/html/a.test; {other} }}"),
            format!("{other}\n# configuration file /x.conf:\nroot /var/www/html/$host;"),
            format!("{other}\n# configuration file /x.conf:\nlocation / {{ alias /srv/a.test/; }}"),
        ] {
            assert_eq!(tie_of(&outside), SiteTie::MayServe, "{outside}");
        }
        let included = format!("{other}\n# configuration file /x.conf:\nserver_name a.test;");
        assert_eq!(tie_of(&included), SiteTie::Names);
        let harmless =
            format!("http {{ map $host $x {{ a.test 1; }} include /etc/a.test; {other} }}");
        assert_eq!(tie_of(&harmless), SiteTie::None);
    }

    /// Rows of (what, text of a block on `[::]:80`), next to the site's own.
    #[track_caller]
    fn assert_ties(rows: &[(&str, &str)], expected: SiteTie) {
        for (what, text) in rows {
            let block = format!("server {{ listen 80; listen [::]:80; {text} }}");
            assert_eq!(tie_of(&block), expected, "{what}");
        }
    }

    /// Goal: a symlink cannot refuse a site through the block of a neighbour whose
    /// paths have variables, as its directories do not hold the site.
    #[test]
    fn variables_below_the_directory_of_a_neighbour_do_not_count() {
        assert_ties(
            &[
                (
                    "WP Super Cache",
                    r"server_name b.test; root /var/www/html/b.test; set $cache_uri $request_uri;
                    location / { try_files /wp-content/cache/supercache/$http_host/$cache_uri/index.html $uri $uri/ /index.php?$args; }
                    location ~ \.php$ { try_files $fastcgi_script_name =404; fastcgi_pass unix:/run/php.sock; }",
                ),
                (
                    "rocket-nginx, also in maintenance",
                    r#"server_name b.test; root /var/www/html/b.test; set $rocket_bypass 1;
                    set $rocket_end "/wp-content/cache/wp-rocket/$http_host/$rocket_uri_path";
                    set $rocket_url "$rocket_end/index.html"; set $rocket_file "$document_root$rocket_url";
                    if ($rocket_bypass = 0) { rewrite .* "$rocket_url" last; } return 503;"#,
                ),
                (
                    "phpMyAdmin next to an open directory",
                    r"server_name _; root /var/www/html; location / { try_files $uri $uri/ =404; }
                    location ~ ^/phpmyadmin/(.*)$ { alias /usr/share/phpmyadmin/$1; }",
                ),
                (
                    "directories of users",
                    r"server_name _; root /var/www/html;
                    location ~ ^/~(.+?)(/.*)?$ { alias /home/$1/public_html$2; }",
                ),
                (
                    "error pages by status",
                    "server_name _; root /var/www/html; error_page 404 500 /errors/$status.html;",
                ),
                (
                    "multisite in directories",
                    r"server_name b.test; root /var/www/html/b.test; if (!-e $request_filename) {
                    rewrite /wp-admin$ $scheme://$host$uri/ permanent; rewrite ^(/[^/]+)?(/wp-.*) $2 last;
                    rewrite ^(/[^/]+)?(/.*\.php) $2 last; }",
                ),
                (
                    "files of a multisite",
                    r"server_name b.test; root /var/www/html/b.test; location ~ ^/files/(.*)$ {
                    try_files /wp-content/blogs.dir/$blogid/$uri /wp-includes/ms-files.php?file=$1; }",
                ),
                (
                    "WebP next to the picture",
                    r"server_name b.test; root /var/www/html/b.test;
                    location ~* ^(/wp-content/.+)\.(png|jpe?g)$ { try_files $1$webp $uri =404; }",
                ),
                (
                    "no root of its own, but in every location",
                    "location / { root /srv/app; try_files /$lang$uri =404; }",
                ),
            ],
            SiteTie::None,
        );
    }

    /// Goal: a block that serves the site through a variable still can refuse it,
    /// wherever in the block the directory is.
    #[test]
    fn variables_below_a_directory_that_may_hold_the_site_count() {
        assert_ties(
            &[
                (
                    "in the open directory",
                    "root /var/www/html; location / { try_files /$d$uri =404; }",
                ),
                (
                    "far above the site",
                    "root /var; rewrite ^ /www/html/$d$uri last;",
                ),
                (
                    "a location has the directory",
                    "root /srv; error_page 404 /$d$uri; location /x { root /var/www/html; }",
                ),
                (
                    "a location has the directory as alias",
                    "root /srv; location / { alias /var/www/html/; try_files /$d$uri =404; }",
                ),
                (
                    "a redirect to a path",
                    "root /var/www/html; location / { return 302 /$d$uri; }",
                ),
                ("no directory at all", "try_files /$d$uri =404;"),
                ("a relative one", "root html; try_files /$d$uri =404;"),
                ("an unknown one", "root $r; location = /x { root /srv; }"),
                ("one with a start on the way", "root /var/www/html/a$x;"),
                (
                    "a capture in an alias",
                    r"root /srv; location ~ ^/(.*)$ { alias /var/www/html/$d/$1; }",
                ),
                (
                    "the name of the site, wherever that is",
                    "root /srv; location / { try_files /a.test$uri =404; }",
                ),
                (
                    "out of the directory of a neighbour",
                    "root /var/www/html/b.test; try_files /../$host$uri =404;",
                ),
            ],
            SiteTie::MayServe,
        );
    }

    /// The directory and the variable can be on different sides of the `server` block.
    #[test]
    fn what_is_inherited_counts_with_the_directory_of_the_block() {
        let tie = |outside: &str, inside: &str| {
            tie_of(&format!(
                "http {{ {outside} server {{ listen [::]:80; {inside} }} }}"
            ))
        };
        let page = "error_page 404 /$lang.html;";
        for (outside, inside, expected) in [
            (page, "root /var/www/html;", SiteTie::MayServe),
            (page, "root /var/www/html/b.test;", SiteTie::None),
            ("root /var/www/html;", page, SiteTie::MayServe),
            ("root /srv;", page, SiteTie::None),
            // Its own one replaces that.
            (
                "root /var/www/html;",
                "root /srv; try_files /$x =404;",
                SiteTie::None,
            ),
        ] {
            assert_eq!(tie(outside, inside), expected, "{outside} {inside}");
        }
    }

    /// The block behind a proxy, too, with all that it inherits.
    #[test]
    fn a_block_behind_a_proxy_counts_by_its_directories() {
        let proxy = "server { listen [::]:80; location / { proxy_pass http://127.0.0.1:8080; } }";
        let tie = |outside: &str, behind: &str| {
            tie_of(&format!(
                "http {{ {outside} {proxy} server {{ listen 8080; {behind} }} }}"
            ))
        };
        let paths = "location / { try_files /$http_host$uri =404; }";
        for (outside, root, expected) in [
            ("", "root /var/www/html;", SiteTie::MayServe),
            ("root /var/www/html;", "", SiteTie::MayServe),
            (
                "root /var/www/html;",
                "location /x { root /srv; }",
                SiteTie::MayServe,
            ),
            ("", "root /var/www/html/b.test;", SiteTie::None),
            ("root /srv;", "", SiteTie::None),
        ] {
            let behind = format!("{root} {paths}");
            assert_eq!(tie(outside, &behind), expected, "{outside} {behind}");
        }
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
        let error = WebServers::of(unknown, "a.test", site_root(), look_up).unwrap_err();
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

    /// `nginx.conf` as Debian has it, with these other files.
    fn debian(files: &[(&str, &str)]) -> WebServers {
        let main = "events {} http { include /etc/nginx/mime.types;
            include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; }";
        // The site as e2sp makes it, before `--ssl` or after it (`conf.d/a.test.conf`).
        let site = "server { listen 80; server_name a.test; root /var/www/html/a.test; }";
        let all = [
            ("nginx.conf", main),
            ("mime.types", "types { }"),
            ("conf.d/a.test.conf", site),
        ];
        let is_replaced = |name: &str| files.iter().any(|(other, _)| *other == name);
        let all = all.iter().filter(|(name, _)| !is_replaced(name));
        let sections = all
            .chain(files)
            .map(|(name, text)| format!("# configuration file /etc/nginx/{name}:\n{text}\n"));
        servers(&sections.collect::<String>())
    }

    /// Asked over HTTP, without a redirect.
    const HTTP: &str = "http://a.test/.well-known/acme-challenge/x";
    /// Where a redirect to HTTPS ends.
    const HTTPS: &str = "https://a.test/.well-known/acme-challenge/x";

    /// Checks the tie on `10.0.0.5` to `a.test`.
    #[track_caller]
    fn assert_tie(url: &str, files: &[(&str, &str)], expected: SiteTie) {
        let tie = debian(files).tie([10, 0, 0, 5].into(), url);
        assert_eq!(tie, expected, "{url}: {files:?}");
    }

    /// Goal: an address that serves the site through the config can refuse it.
    #[test]
    fn a_block_that_serves_the_site_is_recognised_in_realistic_configs() {
        let site_dir = "/var/www/html/a.test";
        let own = format!("server_name a.test; root {site_dir};");
        for (what, url, files, expected) in [
            (
                "listen in an included file",
                HTTP,
                vec![
                    ("sites-enabled/x", format!("server {{ include snippets/ip.conf; {own} }}")),
                    ("snippets/ip.conf", "listen 10.0.0.5:80;".into()),
                ],
                SiteTie::Names,
            ),
            (
                "name and root in an included file",
                HTTP,
                vec![
                    ("sites-enabled/x", "server { listen 10.0.0.5:80; include 'snippets/[a]?/s*.conf'; }".into()),
                    ("snippets/ab/site.conf", own.clone()),
                ],
                SiteTie::Names,
            ),
            (
                "a wildcard block has port 443",
                HTTPS,
                vec![(
                    "sites-enabled/x",
                    format!("server {{ listen 10.0.0.5:80; server_name _; return 301 https://$host$request_uri; }}
                        server {{ listen 443 ssl; {own} }}"),
                )],
                SiteTie::Names,
            ),
            (
                "the redirect goes to a block of another name",
                "https://www.a.test:443/x",
                vec![(
                    "sites-enabled/x",
                    format!("server {{ listen 10.0.0.5:80; server_name a.test; return 301 https://www.a.test$request_uri; }}
                        server {{ listen 443 ssl; server_name other.test; }}
                        server {{ listen 443 ssl; server_name www.a.test; root {site_dir}; }}"),
                )],
                SiteTie::MayServe,
            ),
            (
                "directory from a capture of the name",
                HTTP,
                vec![(
                    "sites-enabled/x",
                    r"server { listen 10.0.0.5:80; server_name ~^(?<d>.+)$; root /var/www/html;
                        location / { try_files /$d$uri =404; } }".into(),
                )],
                SiteTie::MayServe,
            ),
            (
                "the same with a number, not the first block",
                HTTP,
                vec![(
                    "sites-enabled/x",
                    r"server { listen 10.0.0.5:80; server_name b.test; }
                        server { listen 10.0.0.5:80; server_name ~^(.+)$; root /var/www/html/$1; }".into(),
                )],
                SiteTie::MayServe,
            ),
            (
                "directory from a map",
                HTTP,
                vec![(
                    "sites-enabled/x",
                    "map $host $dir { hostnames; default none; .test a.test; }
                        server { listen 10.0.0.5:80; server_name _; root /var/www/html;
                        location / { try_files /$dir$uri =404; } }".into(),
                )],
                SiteTie::MayServe,
            ),
            (
                "all subdomains from directories of their name",
                HTTP,
                vec![(
                    "sites-enabled/x",
                    "server { listen 10.0.0.5:80 default_server; server_name b.test; }
                        server { listen 10.0.0.5:80; server_name *.test; root /var/www/html/$host; }".into(),
                )],
                SiteTie::MayServe,
            ),
            (
                "root for all blocks",
                HTTP,
                vec![(
                    "conf.d/0.conf",
                    "root /var/www/html/$host; server { listen 10.0.0.5:80; server_name _; }".into(),
                )],
                SiteTie::MayServe,
            ),
            (
                "Nginx as its own proxy, for TLS",
                HTTPS,
                vec![(
                    "sites-enabled/x",
                    format!("server {{ listen 10.0.0.5:443 ssl; server_name _; location / {{ proxy_pass http://127.0.0.1:8080; }} }}
                        server {{ listen 8080; {own} }}"),
                )],
                SiteTie::MayServe,
            ),
            (
                "a stream block that chooses by name",
                HTTPS,
                vec![(
                    "sites-enabled/x",
                    format!("stream {{ map $ssl_preread_server_name $to {{ default 127.0.0.1:8443; }}
                        server {{ listen 10.0.0.5:443; ssl_preread on; proxy_pass $to; }} }}
                        server {{ listen 127.0.0.1:8443 ssl; {own} }}"),
                )],
                SiteTie::MayServe,
            ),
            (
                "a default block in front of the first one",
                HTTP,
                vec![(
                    "sites-enabled/x",
                    format!("server {{ listen 10.0.0.5:80; server_name b.test; }}
                        server {{ listen 10.0.0.5:80 default_server; server_name _; root {site_dir}; }}"),
                )],
                SiteTie::MayServe,
            ),
            (
                "IPv4 on the IPv6 wildcard",
                HTTPS,
                vec![("sites-enabled/x", format!("server {{ listen [::]:443 ssl ipv6only=off; {own} }}"))],
                SiteTie::Names,
            ),
        ] {
            let files: Vec<_> = files.iter().map(|(name, text)| (*name, text.as_str())).collect();
            let tie = debian(&files).tie([10, 0, 0, 5].into(), url);
            assert_eq!(tie, expected, "{what}");
        }
    }

    /// Goal: a symlink in a block with an open directory cannot refuse a site. None of
    /// these serves it by itself.
    #[test]
    fn common_configs_of_others_have_nothing_to_do_with_the_site() {
        let default = "server { listen 10.0.0.5:80 default_server; server_name _;
            root /var/www/html; index index.html;
            location / { try_files $uri $uri/ =404; } }";
        let with = |text: &str| default.replace("index index.html;", text);
        let of_debian = |name: &'static str, text: String| {
            vec![("sites-enabled/default", default.to_string()), (name, text)]
        };
        let redirect = "return 301 https://$host$request_uri;";
        for (what, files) in [
            ("Debian's default", vec![("sites-enabled/default", default.into())]),
            (
                "the site has HTTPS on all addresses already",
                of_debian(
                    "conf.d/a.test.conf",
                    "server { listen 80; server_name a.test; root /var/www/html/a.test; }
                        server { listen 443 ssl; server_name a.test; root /var/www/html/a.test; }".into(),
                ),
            ),
            (
                "an old redirect of one page",
                vec![(
                    "sites-enabled/default",
                    with("location = /old { rewrite ^ https://$host/ permanent; }
                        location = /b { rewrite ^/(.*)$ /blog/$1 last; } location = /c { return 301 $scheme://$host/; }
                        location = /d { return 302 /login?from=$host; } location = /e { return 200 $host; }"),
                )],
            ),
            (
                "PHP, status and errors",
                vec![(
                    "sites-enabled/default",
                    with(r"error_page 404 /404.html; error_page 497 https://$host$request_uri;
                        location ~ \.php$ { try_files $fastcgi_script_name =404; fastcgi_param HOST $host;
                        fastcgi_pass unix:/run/php.sock; } location /a { try_files $uri /index.php?h=$host&$args; }
                        location /s { stub_status; }"),
                )],
            ),
            (
                "a cache key in the block itself",
                vec![("sites-enabled/default", with("set $cache_key \"$scheme$host$request_uri\"; set $skip 0;"))],
            ),
            (
                "a cache key in a file of another site",
                vec![
                    ("sites-enabled/default", default.into()),
                    ("sites-enabled/b", "server { listen 80; server_name b.test; include snippets/cache.conf; }".into()),
                    ("snippets/cache.conf", "set $cache_key \"$scheme$host$request_uri\"; try_files /c/$cache_key $uri;".into()),
                ],
            ),
            (
                "another site on the address, with WP Rocket's rules",
                of_debian(
                    "sites-enabled/b",
                    "server { listen 10.0.0.5:80; server_name b.test www.b.test; root /var/www/html/b.test;
                        set $rocket_uri \"/wp-content/cache/wp-rocket/$http_host$uri/index.html\";
                        location / { try_files $rocket_uri $uri $uri/ /index.php?$args; } }".into(),
                ),
            ),
            (
                "directories by name, for other names",
                of_debian("sites-enabled/b", "server { listen 10.0.0.5:80; server_name *.dev.test b.*; root /srv/$host; }".into()),
            ),
            (
                "another block has its own root",
                of_debian("conf.d/0.conf", "root /srv/$host;".into()),
            ),
            (
                "everything to HTTPS, on another address",
                of_debian("sites-enabled/r", format!("server {{ listen 10.0.0.6:80; server_name a.test; {redirect} }}")),
            ),
            (
                "a proxy for an application",
                of_debian("sites-enabled/p", "server { listen 10.0.0.5:80; server_name _; location / { proxy_pass http://127.0.0.1:3000; } }
                    server { listen 127.0.0.1:81; location / { stub_status; } }".into()),
            ),
        ] {
            let files: Vec<_> = files.iter().map(|(name, text)| (*name, text.as_str())).collect();
            let found = debian(&files);
            for url in ["", HTTP] {
                assert_eq!(found.tie([10, 0, 0, 5].into(), url), SiteTie::None, "{what}");
            }
            // The site's own block answers on every other address.
            assert_eq!(found.tie([10, 0, 0, 7].into(), HTTP), SiteTie::Names, "{what}");
        }
    }

    #[test]
    fn the_url_says_which_block_answers() {
        for (url, expected) in [
            ("http://a.test/x", ("a.test", 80)),
            ("HTTPS://A.test", ("A.test", 443)),
            ("https://a.test:80?x:1", ("a.test", 80)),
            ("https://u:p@a.test:8443/@b", ("a.test", 8443)),
            ("http://a.test.:/", ("a.test", 80)),
            ("https://[::1]:80/", ("[::1]", 80)),
            ("http://[::1]/", ("[::1]", 80)),
        ] {
            assert_eq!(host_and_port(url), Some(expected), "{url}");
        }
        assert_eq!(host_and_port(""), None);
        let block = [(
            "sites-enabled/x",
            "server { listen 10.0.0.5:80; server_name .A.test; }",
        )];
        assert_tie(HTTP, &block, SiteTie::Names);
        assert_tie("http://b.a.test/", &block, SiteTie::Names);
        // Nothing listens there.
        assert_tie(HTTPS, &block, SiteTie::None);
        assert_tie("https://a.test:8443/", &block, SiteTie::None);
    }

    /// The second part of a file that such a comment has cut.
    #[test]
    fn a_text_of_unknown_place_counts_for_every_block() {
        let cut = [
            (
                "sites-enabled/default",
                "server { listen 10.0.0.5:80; root /srv;",
            ),
            ("pasted", "location / { alias /var/www/html/a.test/; } }"),
        ];
        assert_tie(HTTP, &cut, SiteTie::MayServe);
    }

    #[test]
    fn files_without_an_end_are_an_error() {
        let endless = "# configuration file /x:\ninclude /x;\n";
        let error = WebServers::of(endless, "a.test", site_root(), look_up).unwrap_err();
        assert!(error.contains("include each other"), "{error}");
    }
}
