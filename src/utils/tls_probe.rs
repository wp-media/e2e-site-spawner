//! Checks that the *running* Nginx serves a site over HTTPS with the
//! certificate e2sp installed.
//!
//! The config alone does not prove it: `nginx -s reload` exits 0 even when
//! the master then keeps its old configuration (e.g. port 443 is taken by
//! another program). So a TLS handshake with the site's name (SNI) is made
//! from this host and the served certificate compared with the installed
//! file. Comparing instead of validating needs no CA, no DNS and no HTTP
//! request (no site PHP runs).
//!
//! Uses `openssl s_client`: acme.sh itself requires `openssl`, so every host
//! where `--ssl` works has it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::constants::TLS_PROBE_TIMEOUT;
use crate::nginx::https_block::loopback_for;
use crate::utils::bounded_process::{self, Input, is_truncated};

/// First line of a PEM certificate.
const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";

/// Last line of a PEM certificate.
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Pause between two rounds while waiting for Nginx to apply a reload.
const RETRY_PAUSE: Duration = Duration::from_millis(250);

/// The base64 body of the first certificate in `pem` without whitespace
/// (pure): the site's own certificate, both in a full chain file and in
/// `s_client` output.
///
/// # Returns
///
/// `None` if there is no complete, non-empty certificate.
fn first_certificate(pem: &str) -> Option<String> {
    let (_, rest) = pem.split_once(PEM_BEGIN)?;
    let (body, _) = rest.split_once(PEM_END)?;
    let body: String = body.split_whitespace().collect();
    (!body.is_empty()).then_some(body)
}

/// `openssl s_client` arguments for one handshake (pure).
///
/// # Arguments
///
/// * `address` - Where to connect.
/// * `site` - Validated site name, sent as SNI.
fn s_client_args(address: SocketAddr, site: &str) -> [String; 5] {
    [
        "s_client".to_string(),
        "-connect".to_string(),
        address.to_string(),
        "-servername".to_string(),
        site.to_string(),
    ]
}

/// The certificate served at `address` for `site`.
///
/// # Returns
///
/// `None` if nothing answers TLS there (or openssl cannot run). The exit
/// status is ignored: only a certificate counts.
fn served_certificate(address: SocketAddr, site: &str) -> Option<String> {
    let mut openssl = Command::new("openssl");
    openssl.args(s_client_args(address, site));
    let label = "openssl s_client";
    let output = bounded_process::run(label, openssl, Input::Null, TLS_PROBE_TIMEOUT).ok()?;
    if is_truncated(&output.stdout) {
        return None;
    }
    first_certificate(&String::from_utf8_lossy(&output.stdout))
}

/// This host's own address on the route to `remote`: connecting a UDP socket
/// only selects a route, no packet is sent.
///
/// # Returns
///
/// `None` without such a route.
fn own_address_towards(remote: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = match remote {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((remote, 9)).ok()?;
    socket.local_addr().ok().map(|local| local.ip())
}

/// Addresses to try for one `listen` address: itself, or for a wildcard the
/// loopback, then the host's own address. Another config listening on one
/// specific address takes that address away from the wildcard, so loopback
/// alone could miss a site that is served fine.
fn probe_targets(listen: SocketAddr) -> Vec<SocketAddr> {
    let Some(loopback) = loopback_for(listen.ip()) else {
        return vec![listen];
    };
    // Documentation addresses (RFC 5737 / 3849): route lookup only.
    let remote: IpAddr = match listen.ip() {
        IpAddr::V4(_) => Ipv4Addr::new(192, 0, 2, 1).into(),
        IpAddr::V6(_) => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
    };
    let mut targets = vec![SocketAddr::new(loopback, listen.port())];
    targets.extend(
        own_address_towards(remote)
            .filter(|ip| *ip != loopback)
            .map(|ip| SocketAddr::new(ip, listen.port())),
    );
    targets
}

/// Whether `site` is served over HTTPS with the certificate in `fullchain`,
/// on at least one of `listens`.
///
/// # Arguments
///
/// * `listens` - From
///   [`crate::nginx::https_block::active_https_addresses`].
/// * `site` - Validated site name.
/// * `fullchain` - The installed certificate chain.
/// * `patience` - How long to retry (a reload is asynchronous); at least one
///   round is always made.
///
/// # Returns
///
/// `false` also when it cannot be determined (no `listens`, unreadable
/// certificate, no openssl).
pub fn serves_https(
    listens: &[SocketAddr],
    site: &str,
    fullchain: &Path,
    patience: Duration,
) -> bool {
    let installed = std::fs::read_to_string(fullchain)
        .ok()
        .and_then(|pem| first_certificate(&pem));
    let Some(installed) = installed else {
        return false;
    };
    let targets: Vec<SocketAddr> = listens.iter().copied().flat_map(probe_targets).collect();
    any_serves(&targets, &installed, patience, |target| {
        served_certificate(target, site)
    })
}

/// Rounds over `targets` until one returns `installed` or `patience` is over
/// ([`serves_https`] without its I/O).
///
/// # Arguments
///
/// * `targets` - Addresses to try.
/// * `installed` - Expected certificate body.
/// * `patience` - No new round starts after it.
/// * `served` - Certificate body served at an address, if any.
fn any_serves(
    targets: &[SocketAddr],
    installed: &str,
    patience: Duration,
    served: impl Fn(SocketAddr) -> Option<String>,
) -> bool {
    let started = Instant::now();
    loop {
        if targets
            .iter()
            .any(|&t| served(t).as_deref() == Some(installed))
        {
            return true;
        }
        if targets.is_empty() || started.elapsed() + RETRY_PAUSE > patience {
            return false;
        }
        thread::sleep(RETRY_PAUSE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use tempfile::TempDir;

    /// PEM text of a certificate with this body.
    fn pem(body: &str) -> String {
        format!("{PEM_BEGIN}\n{body}\n{PEM_END}\n")
    }

    /// Parses a socket address.
    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("address")
    }

    #[test]
    fn first_certificate_takes_the_leaf_whatever_the_wrapping() {
        let chain = format!("CONNECTED\n{}{}", pem("QUJD\nREVG"), pem("SU5U"));
        assert_eq!(first_certificate(&chain).as_deref(), Some("QUJDREVG"));
        for bad in ["", "no peer certificate available", PEM_BEGIN, &pem(" ")] {
            assert_eq!(first_certificate(bad), None, "{bad}");
        }
    }

    #[test]
    fn s_client_args_support_ipv6_and_send_the_name() {
        assert_eq!(
            s_client_args(addr("[::1]:443"), "x.test"),
            ["s_client", "-connect", "[::1]:443", "-servername", "x.test"]
        );
    }

    #[test]
    fn specific_addresses_are_probed_as_is_wildcards_via_loopback() {
        assert_eq!(probe_targets(addr("10.9.8.7:443")), [addr("10.9.8.7:443")]);
        let v4 = probe_targets(addr("0.0.0.0:443"));
        assert_eq!(v4[0], addr("127.0.0.1:443"));
        assert!(v4.len() <= 2 && v4.iter().all(|t| !t.ip().is_unspecified()));
        assert_eq!(probe_targets(addr("[::]:443"))[0], addr("[::1]:443"));
    }

    #[test]
    fn any_serves_needs_the_installed_certificate_on_one_target() {
        let targets = [addr("127.0.0.1:443"), addr("10.0.0.5:443")];
        let second = |t: SocketAddr| (t == targets[1]).then(|| "OWN".to_string());
        assert!(any_serves(&targets, "OWN", Duration::ZERO, second));
        assert!(!any_serves(&targets, "NEW", Duration::ZERO, second));
        assert!(!any_serves(&[], "OWN", Duration::from_secs(60), second));
    }

    #[test]
    fn any_serves_waits_for_a_reload_but_not_forever() {
        let targets = [addr("127.0.0.1:443")];
        let rounds = Cell::new(0);
        let third = |_| {
            rounds.set(rounds.get() + 1);
            (rounds.get() == 3).then(|| "OWN".to_string())
        };
        assert!(any_serves(&targets, "OWN", Duration::from_secs(30), third));
        assert_eq!(rounds.get(), 3);

        let started = Instant::now();
        assert!(!any_serves(&targets, "OWN", RETRY_PAUSE * 2, |_| None));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn serves_https_is_false_without_certificate_or_listener() {
        let dir = TempDir::new().expect("tempdir");
        let file = dir.path().join("fullchain.pem");
        // A port this test owns but never answers TLS on: closed at once.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port");
        assert!(!serves_https(&[port], "x.test", &file, Duration::ZERO));
        std::fs::write(&file, pem("QUJD")).expect("write");
        assert!(!serves_https(&[port], "x.test", &file, Duration::ZERO));
        assert!(!serves_https(&[], "x.test", &file, Duration::ZERO));
    }
}
