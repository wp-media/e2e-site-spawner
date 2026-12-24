//! Decides from a site's config whether e2sp's HTTPS block is really active
//! (pure): an uncommented `server` that listens with TLS on port 443, names
//! the site and uses the certificate e2sp installed. Plain text searches
//! cannot tell: a disabled (commented-out) block still contains every word.
//!
//! Everything this parser does not understand (an `include`d `listen`, a
//! variable, unbalanced braces) means "not active", so callers fall back to
//! refusing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::constants::{NGINX_CONF_PREFIX, NGINX_HTTPS_CONFIG_MARKER};
use crate::nginx::conf_scan::normalize_config_path;
use crate::utils::wp_setup::config_has_https;

/// The only port an `https://<site>` URL without a port reaches.
const HTTPS_PORT: u16 = 443;

/// File name of the certificate chain e2sp installs in the SSL directory.
const FULLCHAIN_FILE: &str = "fullchain.pem";

/// A lexical element of an nginx config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    /// A word, quotes removed.
    Word(String),
    /// `;`
    End,
    /// `{`
    Open,
    /// `}`
    Close,
}

/// A simple directive: its name, then its arguments.
type Directive = Vec<String>;

/// Splits a config into tokens the way nginx does: `#` starts a comment only
/// at the start of a word, quotes group, `\` escapes and `${` belongs to a
/// variable.
pub(super) fn tokenize(config: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = config.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            ';' => tokens.push(Token::End),
            '{' => tokens.push(Token::Open),
            '}' => tokens.push(Token::Close),
            '#' => while chars.next_if(|&c| c != '\n').is_some() {},
            '"' | '\'' => {
                let mut word = String::new();
                while let Some(inner) = chars.next().filter(|&inner| inner != c) {
                    match inner {
                        '\\' => push_escaped(&mut word, chars.next()),
                        _ => word.push(inner),
                    }
                }
                tokens.push(Token::Word(word));
            }
            first => tokens.push(Token::Word(unquoted_word(first, &mut chars))),
        }
    }
    tokens
}

/// Adds to `word` what nginx reads for a `\` followed by `next`: it drops the `\`
/// only before a quote or another `\`, and knows `\t`, `\r` and `\n`; before
/// anything else, a space included, it stays (measured with nginx 1.26).
fn push_escaped(word: &mut String, next: Option<char>) {
    match next {
        Some(c @ ('"' | '\'' | '\\')) => word.push(c),
        Some('t') => word.push('\t'),
        Some('r') => word.push('\r'),
        Some('n') => word.push('\n'),
        other => {
            word.push('\\');
            word.extend(other);
        }
    }
}

/// The words of a config, without quotes, escapes and comments (pure).
///
/// # Arguments
///
/// * `config` - Content of an nginx config file.
pub fn words(config: &str) -> impl Iterator<Item = String> {
    tokenize(config)
        .into_iter()
        .filter_map(|token| match token {
            Token::Word(word) => Some(word),
            _ => None,
        })
}

/// Reads the rest of an unquoted word that starts with `first`.
fn unquoted_word(first: char, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut word = String::new();
    let mut current = Some(first);
    while let Some(c) = current {
        match c {
            '\\' => push_escaped(&mut word, chars.next()),
            _ => word.push(c),
        }
        let in_variable = c == '$';
        current = chars.next_if(|&next| {
            (in_variable && next == '{') || !(next.is_whitespace() || matches!(next, ';' | '{'))
        });
    }
    word
}

/// The simple directives directly inside each top-level `server` block (not
/// those of nested blocks such as `location`).
///
/// # Returns
///
/// `None` if the braces do not balance (nothing can be concluded).
fn server_blocks(config: &str) -> Option<Vec<Vec<Directive>>> {
    let mut servers: Vec<Vec<Directive>> = Vec::new();
    let mut words: Directive = Vec::new();
    // Whether each open block is a top-level `server`.
    let mut open: Vec<bool> = Vec::new();
    for token in tokenize(config) {
        match token {
            Token::Word(word) => words.push(word),
            Token::Open => {
                let is_server = open.is_empty() && words == ["server"];
                if is_server {
                    servers.push(Vec::new());
                }
                open.push(is_server);
                words.clear();
            }
            Token::Close => {
                open.pop()?;
                words.clear();
            }
            Token::End => {
                let directive = std::mem::take(&mut words);
                if open == [true]
                    && let Some(server) = servers.last_mut()
                {
                    server.push(directive);
                }
            }
        }
    }
    open.is_empty().then_some(servers)
}

/// Whether `config` holds a `server` block, however it is written: `server {`,
/// `server{`, the brace on another line, comments in between.
///
/// When in doubt yes, because it decides whether `list` shows a site: a block
/// that is commented out, nested or never closed counts too. `include`d files
/// are not followed.
///
/// # Arguments
///
/// * `config` - Content of an nginx config file.
pub fn has_server_block(config: &str) -> bool {
    let in_text = config
        .split("server")
        .skip(1)
        .any(|rest| rest.trim_start().starts_with('{'));
    let server = Token::Word("server".to_string());
    in_text
        || tokenize(config)
            .windows(2)
            .any(|pair| pair[0] == server && pair[1] == Token::Open)
}

/// Whether `config` sets up TLS itself, on any port: an active (not commented
/// out) `listen … ssl` or `ssl_certificate`, in whatever block. Unlike
/// [`https_block`] it does not ask whose block that is or whether it works.
///
/// # Arguments
///
/// * `config` - The site's nginx config.
pub fn has_tls(config: &str) -> bool {
    listens_with_tls(config) || has_directive(config, |name, _| name == "ssl_certificate")
}

/// Whether `config` has an active `listen … ssl`, on any port, in whatever
/// block.
fn listens_with_tls(config: &str) -> bool {
    let ssl = Token::Word("ssl".to_string());
    has_directive(config, |name, args| name == "listen" && args.contains(&ssl))
}

/// Whether `is_it` accepts the name and the arguments of any active directive.
fn has_directive(config: &str, is_it: impl Fn(&str, &[Token]) -> bool) -> bool {
    tokenize(config)
        .split(|token| !matches!(token, Token::Word(_)))
        .any(|directive| match directive {
            [Token::Word(name), args @ ..] => is_it(name, args),
            _ => false,
        })
}

/// Whether e2sp's HTTPS block is there, but commented out, all of it or only its
/// `listen`: then nothing in `config` listens with TLS.
///
/// Not if no commented-out `listen … ssl` follows the marker: it may be in an
/// `include`d file, or the block is gone.
///
/// # Arguments
///
/// * `config` - The site's nginx config.
pub fn is_https_block_disabled(config: &str) -> bool {
    let Some((_, block)) = config.split_once(NGINX_HTTPS_CONFIG_MARKER) else {
        return false;
    };
    let mut comments = block
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('#'))
        .map(|line| line.trim_start_matches(['#', ' ', '\t']));
    !listens_with_tls(config) && comments.any(listens_with_tls)
}

/// The address of a `listen` directive serving TLS on port 443, if it is one
/// that can be connected to.
///
/// # Arguments
///
/// * `args` - The arguments of `listen`.
///
/// # Returns
///
/// `None` without the `ssl` parameter, for another port, a host name or a
/// Unix socket, and with `proxy_protocol` (it answers no plain TLS client).
fn tls_listen_address(args: &[String]) -> Option<SocketAddr> {
    let (address, params) = args.split_first()?;
    let has = |name: &str| params.iter().any(|p| p == name);
    if !has("ssl") || has("proxy_protocol") {
        return None;
    }
    let any_v4 = |port: &str| {
        let port = port.parse().ok()?;
        Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
    };
    address
        .parse()
        .ok()
        .or_else(|| any_v4(address.strip_prefix("*:").unwrap_or(address)))
        .filter(|addr: &SocketAddr| addr.port() == HTTPS_PORT)
}

/// Whether `server` names `site` and uses the certificate in `ssl_root`.
fn serves_site(server: &[Directive], site: &str, ssl_root: &str) -> bool {
    let args_of = |name: &'static str| {
        server
            .iter()
            .filter(move |d| d.first().is_some_and(|first| first == name))
            .flat_map(|d| &d[1..])
    };
    let certificate = format!("{ssl_root}/{FULLCHAIN_FILE}");
    args_of("server_name").any(|name| name.eq_ignore_ascii_case(site))
        && args_of("ssl_certificate").any(|path| {
            normalize_config_path(path, NGINX_CONF_PREFIX).as_deref() == Some(certificate.as_str())
        })
}

/// State of e2sp's HTTPS block in a site's config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpsBlock {
    /// No e2sp HTTPS marker.
    Missing,
    /// Active: Nginx serves the site on these addresses once the config is
    /// live.
    Active(Vec<SocketAddr>),
    /// The marker is there but the block is not recognised as active
    /// (commented out, edited, another certificate): HTTPS may not work.
    Unrecognised,
}

/// Classifies e2sp's HTTPS block in `config`.
///
/// # Arguments
///
/// * `config` - The site's nginx config.
/// * `site` - Validated site name.
/// * `ssl_root` - The site's SSL directory.
pub fn https_block(config: &str, site: &str, ssl_root: &str) -> HttpsBlock {
    if !config_has_https(config) {
        return HttpsBlock::Missing;
    }
    let addresses = active_https_addresses(config, site, ssl_root);
    if addresses.is_empty() {
        HttpsBlock::Unrecognised
    } else {
        HttpsBlock::Active(addresses)
    }
}

/// Addresses on which `config` actively serves `site` over HTTPS with e2sp's
/// certificate.
///
/// # Arguments
///
/// * `config` - The site's nginx config.
/// * `site` - Validated site name.
/// * `ssl_root` - The site's SSL directory.
///
/// # Returns
///
/// The `listen` addresses (wildcards as `0.0.0.0` / `[::]`), in order; empty
/// if the block is missing, commented out, altered beyond recognition or
/// the config cannot be parsed.
fn active_https_addresses(config: &str, site: &str, ssl_root: &str) -> Vec<SocketAddr> {
    server_blocks(config)
        .unwrap_or_default()
        .iter()
        .filter(|server| serves_site(server, site, ssl_root))
        .flatten()
        .filter(|directive| directive.first().is_some_and(|name| name == "listen"))
        .filter_map(|directive| tls_listen_address(&directive[1..]))
        .collect()
}

/// Loopback address that reaches a wildcard `listen` of the same family.
///
/// # Returns
///
/// `None` if `address` is not a wildcard (connect to it directly).
pub fn loopback_for(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(ip) if ip.is_unspecified() => Some(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(ip) if ip.is_unspecified() => Some(Ipv6Addr::LOCALHOST.into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_what_nginx_reads() {
        let config = "root \"/a b/c\"; # no /x\nserver{listen 80;} include d\\ e/*;";
        let words: Vec<String> = words(config).collect();
        let expected = [
            "root", "/a b/c", "server", "listen", "80", "include", "d\\ e/*",
        ];
        assert_eq!(words, expected);
    }

    /// Each pair as nginx 1.26 names the file of an `include` in its error.
    #[test]
    fn escapes_are_read_like_nginx_does() {
        for (written, read) in [
            (r"/d\ e", r"/d\ e"),
            (r"/s\;b", r"/s\;b"),
            (r"/o\{b", r"/o\{b"),
            (r"/x\.b", r"/x\.b"),
            (r"/b\\b", r"/b\b"),
            (r"/a\\tb", r"/a\tb"),
            (r"/q\'b", "/q'b"),
            (r#"/q\"b"#, "/q\"b"),
            (r"/t\tb", "/t\tb"),
            (r"/r\rb", "/r\rb"),
            (r"/n\nb", "/n\nb"),
        ] {
            for config in [written.to_string(), format!("\"{written}\"")] {
                assert_eq!(words(&config).collect::<Vec<_>>(), [read], "{config}");
            }
        }
        assert_eq!(words("a\\").collect::<Vec<_>>(), ["a\\"]);
    }

    use crate::nginx::config::{NginxConfig, NginxProtocol};

    const SITE: &str = "example.com";
    const SSL_ROOT: &str = "/etc/nginx/ssl/example.com";

    /// [`active_https_addresses`] as strings.
    fn addresses(config: &str) -> Vec<String> {
        active_https_addresses(config, SITE, SSL_ROOT)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// e2sp's own HTTP + HTTPS config for [`SITE`].
    fn generated() -> String {
        let config = NginxConfig::new(
            SITE.to_string(),
            "/var/www/html/example.com".to_string(),
            "/etc/nginx/conf.d".to_string(),
            true,
        );
        format!(
            "{}\n{}",
            config.generate_config(NginxProtocol::Http),
            config.generate_config(NginxProtocol::Https)
        )
    }

    /// A minimal matching server with these `listen` lines.
    fn server(listens: &str) -> String {
        format!(
            "server {{ {listens} server_name {SITE}; ssl_certificate {SSL_ROOT}/fullchain.pem; }}"
        )
    }

    #[test]
    fn the_generated_block_is_active() {
        assert_eq!(addresses(&generated()), ["0.0.0.0:443"]);
    }

    #[test]
    fn a_commented_out_block_is_not_active() {
        let config = generated();
        let start = config.rfind("server {").expect("https server");
        let disabled: String = config[start..]
            .lines()
            .map(|line| format!("# {line}\n"))
            .collect();
        let text = format!("{}{disabled}", &config[..start]);
        assert!(text.contains("listen 443") && text.contains("ssl_certificate"));
        assert!(addresses(&text).is_empty());
        // Only the `listen` disabled.
        assert!(addresses(&config.replace("listen 443", "#listen 443")).is_empty());
    }

    #[test]
    fn a_block_is_disabled_if_its_listen_is_a_comment() {
        let config = generated();
        let start = config.find(NGINX_HTTPS_CONFIG_MARKER).unwrap();
        let (http, https) = config.split_at(start);
        let commented = |prefix: &str| -> String {
            let lines = https.lines().map(|line| format!("{prefix}{line}\n"));
            http.to_string() + &lines.collect::<String>()
        };
        for disabled in [
            commented("# "),
            commented("#"),
            commented("#\t"),
            commented("\t## "),
            config.replace("listen 443", "#listen 443"),
        ] {
            assert!(is_https_block_disabled(&disabled), "{disabled}");
        }
        for other in [
            // Active, or edited: something listens with TLS.
            config.clone(),
            config.replace("listen 443", "listen 8443"),
            format!("{}\nserver {{ listen 8443 ssl; }}", commented("# ")),
            // Its `listen` is somewhere else.
            config.replace("listen 443 ssl http2;", "include listen.conf;"),
            // The block is gone, or was never there.
            format!("{http}{NGINX_HTTPS_CONFIG_MARKER}\n{NGINX_HTTPS_CONFIG_MARKER}\n"),
            format!("{http}{NGINX_HTTPS_CONFIG_MARKER}\n# listen 80;\n"),
            format!("{http}# listen 443 ssl;\n"),
            format!("# listen 443 ssl;\n{http}{NGINX_HTTPS_CONFIG_MARKER}\n"),
        ] {
            assert!(!is_https_block_disabled(&other), "{other}");
        }
    }

    #[test]
    fn https_block_needs_the_marker_and_an_active_server() {
        let state = |config: &str| https_block(config, SITE, SSL_ROOT);
        let config = generated();
        let HttpsBlock::Active(listens) = state(&config) else {
            panic!("the generated block is active");
        };
        assert_eq!(listens, ["0.0.0.0:443".parse().expect("address")]);
        assert_eq!(state(&server("listen 443 ssl;")), HttpsBlock::Missing);
        for edited in [
            config.replace("listen 443", "#listen 443"),
            config.replace(SSL_ROOT, "/etc/nginx/ssl/wildcard"),
        ] {
            assert_eq!(state(&edited), HttpsBlock::Unrecognised);
        }
    }

    #[test]
    fn tls_is_found_on_any_port_and_in_any_block() {
        for config in [
            "server { listen 8443 ssl; }",
            "server{listen [::]:443 http2 ssl;}",
            "server { listen 443 quic; ssl_certificate /x/fullchain.pem; }",
            "ssl_certificate /x/fullchain.pem;\nserver { listen 80; }",
            // Braces that do not balance hide nothing.
            "} server { listen 80; } server { listen 8443 ssl; ",
            &generated(),
        ] {
            assert!(has_tls(config), "{config}");
        }
        for config in [
            "",
            "server { listen 80; server_name ssl; }",
            "server { listen 443; }",
            "server {\n# listen 443 ssl;\n  #ssl_certificate /x/fullchain.pem;\n}",
            "server { location / { proxy_ssl_certificate /x/client.pem; } }",
            "server { ssl_certificate_key /x/privkey.pem; ssl_protocols TLSv1.3; }",
        ] {
            assert!(!has_tls(config), "{config}");
        }
    }

    #[test]
    fn custom_and_ipv6_listens_are_recognised() {
        assert_eq!(
            addresses(&server(
                "listen 10.0.0.5:443 ssl; listen [::]:443 ssl http2; listen *:443 ssl default_server; listen [::1]:443 ssl;"
            )),
            ["10.0.0.5:443", "[::]:443", "0.0.0.0:443", "[::1]:443"]
        );
    }

    #[test]
    fn unusable_listens_are_ignored() {
        for listen in [
            "listen 443;",
            "listen 80;",
            "listen 8443 ssl;",
            "listen 10.0.0.5 ssl;",
            "listen localhost:443 ssl;",
            "listen unix:/run/x.sock ssl;",
            "listen 443 ssl proxy_protocol;",
            "listen;",
            "",
        ] {
            assert!(addresses(&server(listen)).is_empty(), "{listen}");
        }
    }

    #[test]
    fn the_server_must_be_the_sites_own() {
        let listen = "listen 443 ssl;";
        let own = server(listen);
        assert_eq!(addresses(&own), ["0.0.0.0:443"]);
        for other in [
            own.replace("server_name example.com", "server_name www.example.com"),
            own.replace("ssl/example.com/", "ssl/other.test/"),
            own.replace("ssl_certificate ", "ssl_certificate_key "),
            // The pieces spread over two servers.
            format!("server {{ {listen} }} {}", server("listen 80;")),
            // Not a top-level server.
            format!("location / {{ {own} }}"),
            format!("{own} }}"),
            format!("{own} server {{"),
        ] {
            assert!(addresses(&other).is_empty(), "{other}");
        }
    }

    #[test]
    fn names_and_paths_are_compared_like_nginx_does() {
        let config = "server{listen 443 ssl;server_name a.test Example.COM;\
             ssl_certificate \"ssl//example.com/fullchain.pem\";}";
        assert_eq!(addresses(config), ["0.0.0.0:443"]);
    }

    #[test]
    fn nested_blocks_do_not_leak_into_the_server() {
        let config = format!(
            "server {{ server_name {SITE}; ssl_certificate {SSL_ROOT}/fullchain.pem; \
             location / {{ listen 443 ssl; }} }}"
        );
        assert!(addresses(&config).is_empty());
    }

    #[test]
    fn tokenize_handles_comments_quotes_escapes_and_variables() {
        let word = |w: &str| Token::Word(w.to_string());
        assert_eq!(
            tokenize("a#b \"c;{#\\\"d\" ${x}y \\;z; # end { ;\n~\\.php$ {}"),
            [
                word("a#b"),
                word("c;{#\"d"),
                word("${x}y"),
                word("\\;z"),
                Token::End,
                word("~\\.php$"),
                Token::Open,
                Token::Close,
            ]
        );
        assert_eq!(tokenize("'open"), [word("open")]);
    }

    #[test]
    fn server_blocks_are_found_however_they_are_written() {
        for config in [
            "server {\n}\n",
            "server{listen 80;}",
            "upstream x { server 127.0.0.1:81; }\nserver\r\n\t{\n}",
            "server # main\n{\n}",
            "\"server\" {}",
            "# server {\n# }\n",
            "server {",
            "init_by_lua_block { -- don't\n}\nserver{ }",
        ] {
            assert!(has_server_block(config), "{config}");
        }
        for config in [
            "",
            "gzip on;\n",
            "server_tokens off;\n",
            "upstream x { server 127.0.0.1:81; }",
            "# the server\ngeo $x { }",
            "map $server_name $x { }",
        ] {
            assert!(!has_server_block(config), "{config}");
        }
    }

    #[test]
    fn loopback_only_for_wildcards() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(loopback_for(ip("0.0.0.0")), Some(ip("127.0.0.1")));
        assert_eq!(loopback_for(ip("::")), Some(ip("::1")));
        assert_eq!(loopback_for(ip("10.0.0.5")), None);
    }
}
