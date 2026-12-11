//! The WordPress archive URL: wordpress.org's latest release by default, or
//! a mirror set by `[wordpress] download_url` in the config file.
//!
//! Root hands the URL to `curl` on the command line, so it is validated
//! strictly and without dependencies ([`DownloadUrl::parse`](crate::utils::download_url::DownloadUrl::parse), pure):
//! `https://` only, a plain host (optional port), a path, printable ASCII,
//! at most [`DOWNLOAD_URL_MAX_LEN`](crate::utils::download_url::DOWNLOAD_URL_MAX_LEN) bytes. Refused outright:
//! - credentials (`user:pass@`) and query strings / fragments: argv is
//!   visible to every local user (`ps`, `/proc/<pid>/cmdline`) during the
//!   download, so a token or credential must never appear anywhere in the
//!   URL, path included (a static mirror needs none); a validator cannot
//!   tell a token from a harmless parameter, so these are refused outright;
//! - anything that could read as a curl option (a leading `-` fails the
//!   `https://` rule).
//!
//! Errors name the broken rule only, never the URL (it comes from a
//! root-only file and may reveal internal hosts/paths).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::constants::LATEST_WORDPRESS_URL;

/// Longest accepted URL, in bytes (well above any real mirror path).
pub const DOWNLOAD_URL_MAX_LEN: usize = 2048;

/// The only accepted scheme prefix (lowercase, as written).
const HTTPS_PREFIX: &str = "https://";

/// Longest DNS name (RFC 1035) accepted as host.
const HOST_MAX_LEN: usize = 253;

/// Longest DNS label (RFC 1035).
const LABEL_MAX_LEN: usize = 63;

/// A validated `https://` archive URL (see the module docs).
///
/// `Debug` shows only the host: the path may hold a token.
#[derive(Clone, PartialEq, Eq)]
pub struct DownloadUrl(String);

/// Why a download URL was refused; `Display` names the rule, never the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadUrlError {
    /// The URL is empty.
    Empty,
    /// Longer than [`DOWNLOAD_URL_MAX_LEN`] bytes.
    TooLong,
    /// Holds a space, control or non-ASCII character.
    NotPrintableAscii,
    /// Does not start with `https://` (other scheme, leading `-`, …).
    NotHttps,
    /// Holds `user:password@` credentials.
    Credentials,
    /// Holds a query string (`?`) or fragment (`#`).
    QueryOrFragment,
    /// The host is missing or malformed.
    InvalidHost,
    /// The port is not a number in 1-65535.
    InvalidPort,
    /// No path to an archive (`https://host` or `https://host/`).
    MissingPath,
}

impl fmt::Display for DownloadUrlError {
    /// One-line rule description (no value from the URL).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rule = match self {
            Self::Empty => "must not be empty",
            Self::TooLong => {
                return write!(f, "must be at most {DOWNLOAD_URL_MAX_LEN} bytes long");
            }
            Self::NotPrintableAscii => {
                "must be printable ASCII without spaces or control characters (percent-encode the rest)"
            }
            Self::NotHttps => "must start with https:// (other schemes are refused)",
            Self::Credentials => {
                "must not contain user:password@ credentials (curl's argv is visible to every local user)"
            }
            Self::QueryOrFragment => {
                "must not contain a query string ('?') or fragment ('#'): tokens are not supported (curl's argv is visible to every local user)"
            }
            Self::InvalidHost => {
                "must name a host: letters, digits, '-' and '.' (a numeric one must be a dotted-quad IPv4 address; no trailing dot) or a [bracketed] IPv6 address, optionally :port"
            }
            Self::InvalidPort => "port must be a number from 1 to 65535",
            Self::MissingPath => "must include the archive's path, e.g. https://host/latest.tar.gz",
        };
        f.write_str(rule)
    }
}

impl std::error::Error for DownloadUrlError {}

impl DownloadUrl {
    /// Validates `url` (pure; rules in the module docs, checked in order).
    ///
    /// # Errors
    /// The first [`DownloadUrlError`] rule `url` breaks.
    pub fn parse(url: &str) -> Result<Self, DownloadUrlError> {
        check_shape(url)?;
        let rest = url
            .strip_prefix(HTTPS_PREFIX)
            .ok_or(DownloadUrlError::NotHttps)?;
        if rest.contains(['?', '#']) {
            return Err(DownloadUrlError::QueryOrFragment);
        }
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        check_authority(authority)?;
        if path.len() <= 1 {
            return Err(DownloadUrlError::MissingPath);
        }
        Ok(Self(url.to_string()))
    }

    /// The URL, for curl's argv.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The host (and port) part, safe to print: credentials are refused.
    pub fn host(&self) -> &str {
        let rest = self.0.strip_prefix(HTTPS_PREFIX).unwrap_or(&self.0);
        rest.split('/').next().unwrap_or(rest)
    }
}

impl Default for DownloadUrl {
    /// [`LATEST_WORDPRESS_URL`] (valid; pinned by a test).
    fn default() -> Self {
        Self(LATEST_WORDPRESS_URL.to_string())
    }
}

impl fmt::Debug for DownloadUrl {
    /// `DownloadUrl(https://<host>/…)`: the path is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DownloadUrl({HTTPS_PREFIX}{}/…)", self.host())
    }
}

/// Length and character rules.
fn check_shape(url: &str) -> Result<(), DownloadUrlError> {
    if url.is_empty() {
        return Err(DownloadUrlError::Empty);
    }
    if url.len() > DOWNLOAD_URL_MAX_LEN {
        return Err(DownloadUrlError::TooLong);
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(DownloadUrlError::NotPrintableAscii);
    }
    Ok(())
}

/// `host[:port]` rules; `@` anywhere in it means credentials.
fn check_authority(authority: &str) -> Result<(), DownloadUrlError> {
    if authority.contains('@') {
        return Err(DownloadUrlError::Credentials);
    }
    let (host, port) = split_host_port(authority)?;
    if !(is_ipv6_literal(host) || is_hostname(host)) {
        return Err(DownloadUrlError::InvalidHost);
    }
    match port {
        None => Ok(()),
        Some(p) if is_valid_port(p) => Ok(()),
        Some(_) => Err(DownloadUrlError::InvalidPort),
    }
}

/// Splits `host[:port]` / `[v6][:port]`; a `]` followed by anything but
/// `:port` is an invalid host.
fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), DownloadUrlError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(DownloadUrlError::InvalidHost)?;
        let (host, after) = authority.split_at(end + 1);
        return match after.strip_prefix(':') {
            Some(port) => Ok((host, Some(port))),
            None if after.is_empty() => Ok((host, None)),
            None => Err(DownloadUrlError::InvalidHost),
        };
    }
    Ok(match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    })
}

/// `[…]` holding a valid IPv6 address (std's parser: no zone id), so a
/// malformed one is refused here rather than by curl after the spawn
/// started.
fn is_ipv6_literal(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .is_some_and(|inner| inner.parse::<Ipv6Addr>().is_ok())
}

/// Dot-separated labels of letters, digits and inner `-` (1-63 each,
/// ≤ 253 in all; no trailing dot). A name whose last label starts with a
/// digit must be a dotted-quad IPv4 address (std's parser: no octal, hex,
/// short or single-number forms): curl would reinterpret `0x7f.1`,
/// `2130706433` or `1` as some other address.
fn is_hostname(host: &str) -> bool {
    let numeric_tld = host
        .rsplit('.')
        .next()
        .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_digit()));
    if numeric_tld {
        return host.parse::<Ipv4Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= HOST_MAX_LEN
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= LABEL_MAX_LEN
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 1-5 ASCII digits whose value is 1-65535.
fn is_valid_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use DownloadUrlError::*;

    /// Asserts `url` is refused with `want`.
    fn refused(url: &str, want: DownloadUrlError) {
        assert_eq!(DownloadUrl::parse(url), Err(want), "{url:?}");
    }

    #[test]
    fn default_is_the_valid_wordpress_org_url() {
        let url = DownloadUrl::default();
        assert_eq!(url.as_str(), LATEST_WORDPRESS_URL);
        assert_eq!(DownloadUrl::parse(LATEST_WORDPRESS_URL), Ok(url));
    }

    #[test]
    fn accepts_plain_https_archive_urls() {
        for url in [
            "https://wordpress.org/wordpress-6.8.3.tar.gz",
            "https://mirror.example.com/wp/latest.tar.gz",
            "https://MIRROR.Example.COM/a",
            "https://mirror.example.com:8443/latest.tar.gz",
            "https://10.0.0.5/wp.tar.gz",
            "https://localhost/wp.tar.gz",
            "https://[::1]/wp.tar.gz",
            "https://[2001:db8::1]:443/wp.tar.gz",
            "https://[::ffff:10.0.0.1]/a",
            "https://a-b.c-d.example/x/",
            "https://h/%20encoded%7Bpath%7D/w~p_1.tar.gz",
            "https://h/a@b/c.tar.gz", // '@' in the path is not userinfo
            "https://h/a:b;c=d,e!$&'()*+/x",
            "https://h:65535/a",
            "https://h:1/a",
            "https://h/wp-{a,b}[1-2].tar.gz", // curl runs with --globoff
        ] {
            let parsed = DownloadUrl::parse(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(parsed.as_str(), url);
        }
    }

    #[test]
    fn refuses_empty_too_long_and_non_printable() {
        refused("", Empty);
        let at_limit = format!("https://h/{}", "a".repeat(DOWNLOAD_URL_MAX_LEN - 10));
        assert_eq!(at_limit.len(), DOWNLOAD_URL_MAX_LEN);
        assert!(DownloadUrl::parse(&at_limit).is_ok());
        refused(&format!("{at_limit}a"), TooLong);
        for url in [
            "https://h/a b",
            " https://h/a",
            "https://h/a\t",
            "https://h/a\n",
            "https://h/a\r\n-o/etc/x",
            "https://h/\u{1b}[31m",
            "https://h/\u{7f}",
            "https://h/a\u{0}",
            "https://h/é.tar.gz",
            "https://bücher.example/a",
            "https://h/a\u{a0}",
        ] {
            refused(url, NotPrintableAscii);
        }
    }

    #[test]
    fn refuses_other_schemes_and_option_lookalikes() {
        for url in [
            "http://wordpress.org/latest.tar.gz",
            "HTTPS://wordpress.org/latest.tar.gz",
            "Https://h/a",
            "file:///tmp/wp.tar.gz",
            "ftp://h/a",
            "ftps://h/a",
            "sftp://h/a",
            "scp://h/a",
            "gopher://h/a",
            "dict://h/a",
            "ldap://h/a",
            "//h/a",
            "h/a",
            "wordpress.org/latest.tar.gz",
            "https:/h/a",
            "https:h/a",
            "-o/etc/passwd",
            "--config=/root/x",
            "-https://h/a",
            "https//h/a",
        ] {
            refused(url, NotHttps);
        }
    }

    #[test]
    fn refuses_credentials() {
        for url in [
            "https://user:pass@h/a",
            "https://user@h/a",
            "https://:pass@h/a",
            "https://@h/a",
            "https://u:p@[::1]/a",
            "https://h@evil.example/a",
            "https://u%40x:p@h/a",
        ] {
            refused(url, Credentials);
        }
    }

    #[test]
    fn refuses_query_strings_and_fragments() {
        for url in [
            "https://h/a.tar.gz?token=abc",
            "https://h/a?",
            "https://h/a#frag",
            "https://h/a#",
            "https://h?x=1",
            "https://h#x",
            "https://u:p@h/a?x", // query found first: either way refused
        ] {
            refused(url, QueryOrFragment);
        }
    }

    #[test]
    fn refuses_malformed_hosts() {
        for url in [
            "https:///a",
            "https://:443/a",
            "https://.h/a",
            "https://h./a",
            "https://a..b/a",
            "https://-h/a",
            "https://h-/a",
            "https://a.-b/a",
            "https://h_x/a",
            "https://h%2e/a",
            "https://h\\x/a",
            "https://[]/a",
            "https://[::1/a",
            "https://[::1]x/a",
            "https://[::1]]/a",
            "https://[g::1]/a",
            "https://[1.2.3.4]/a",
            "https://h{a,b}/a",
            "https://h[1-2]/a",
            "https://h!/a",
            // Malformed IPv6 literals curl would only reject after the
            // spawn started.
            "https://[:]/a",
            "https://[:ff0]/a",
            "https://[fff:]/a",
            "https://[1a0.:]/a",
            "https://[:.:]/a",
            "https://[::1%25eth0]/a",
            "https://[1:2:3:4:5:6:7:8:9]/a",
            // Numeric hosts curl would reinterpret as another address.
            "https://0x7f.1/a",
            "https://2130706433/a",
            "https://1/a",
            "https://127.1/a",
            "https://010.0.0.1/a",
            "https://1.2.3.256/a",
            "https://1.2.3.4.5/a",
            "https://a.b.1/a",
            "https://h.123abc/a",
            "https://0x7f000001/a",
        ] {
            refused(url, InvalidHost);
        }
        for url in [
            "https://127.0.0.1/a",
            "https://0.0.0.0/a",
            "https://255.255.255.255:8443/a",
            "https://123abc.example/a",
            "https://h.x1/a",
            "https://[2001:db8:0:0:0:0:0:1]/a",
            "https://[::]/a",
        ] {
            assert!(DownloadUrl::parse(url).is_ok(), "{url}");
        }
        let long_label = format!("https://{}.example/a", "a".repeat(LABEL_MAX_LEN + 1));
        refused(&long_label, InvalidHost);
        let ok_label = format!("https://{}.example/a", "a".repeat(LABEL_MAX_LEN));
        assert!(DownloadUrl::parse(&ok_label).is_ok());
        let long_host = format!("https://{}a/x", "a.".repeat(HOST_MAX_LEN / 2 + 1));
        refused(&long_host, InvalidHost);
    }

    #[test]
    fn refuses_bad_ports() {
        for url in [
            "https://h:/a",
            "https://h:0/a",
            "https://h:65536/a",
            "https://h:99999/a",
            "https://h:000443/a",
            "https://h:+443/a",
            "https://h:-1/a",
            "https://h:44a/a",
            "https://h:1:2/a",
            "https://[::1]:/a",
            "https://[::1]:0/a",
        ] {
            refused(url, InvalidPort);
        }
    }

    #[test]
    fn refuses_a_missing_path() {
        for url in [
            "https://h",
            "https://h/",
            "https://h:8443",
            "https://[::1]/",
        ] {
            refused(url, MissingPath);
        }
    }

    #[test]
    fn errors_name_the_rule_never_the_url() {
        let token = "Tk-unique-SECRET-91";
        let cases = [
            format!("http://h/{token}"),
            format!("https://{token}:x@h/a"),
            format!("https://h/a?t={token}"),
            format!("https://h/{token} x"),
            format!("https://{token}_/a"),
            format!("https://h:{token}/a"),
        ];
        for url in cases {
            let err = DownloadUrl::parse(&url).expect_err(&url);
            let shown = err.to_string();
            assert!(!shown.contains(token), "{shown}");
            assert!(!shown.contains("Tk-"), "{shown}");
        }
        assert_eq!(
            NotHttps.to_string(),
            "must start with https:// (other schemes are refused)"
        );
        assert_eq!(TooLong.to_string(), "must be at most 2048 bytes long");
    }

    #[test]
    fn host_and_debug_hide_the_path() {
        let url = DownloadUrl::parse("https://m.example:8443/Tk-secret/wp.tar.gz").unwrap();
        assert_eq!(url.host(), "m.example:8443");
        assert_eq!(format!("{url:?}"), "DownloadUrl(https://m.example:8443/…)");
        assert_eq!(DownloadUrl::default().host(), "wordpress.org");
        let v6 = DownloadUrl::parse("https://[::1]:443/a").unwrap();
        assert_eq!(v6.host(), "[::1]:443");
    }
}
