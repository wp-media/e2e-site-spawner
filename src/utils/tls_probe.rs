//! Checks that the *running* Nginx serves a site over HTTPS with the
//! certificate e2sp installed.
//!
//! The config alone does not prove it: `nginx -s reload` exits 0 even when
//! the master then keeps its old configuration (e.g. port 443 is taken by
//! another program). So a TLS handshake with the site's name (SNI) is made
//! from this host and the served certificate compared with the installed
//! file. Comparing instead of validating needs no CA, no DNS and no HTTP
//! request (no site PHP runs); the expiry date is checked on the file.
//!
//! Uses `openssl s_client`: acme.sh itself requires `openssl`, so every host
//! where `--ssl` works should have it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::constants::TLS_PROBE_TIMEOUT;
use crate::nginx::https_block::loopback_for;
use crate::utils::bounded_process::{self, Input, ProcError, is_truncated};
use crate::utils::ssl::{CertificateExpiry, certificate_expiry};

/// First line of a PEM certificate.
const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";

/// Last line of a PEM certificate.
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Pause between two rounds while waiting for Nginx to apply a reload.
const RETRY_PAUSE: Duration = Duration::from_millis(250);

/// Why a site's HTTPS does not count as live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpsProblem {
    /// The installed certificate file is missing, unreadable or empty.
    CertificateUnreadable,
    /// The installed certificate has expired: browsers refuse it even though
    /// Nginx serves it.
    CertificateExpired,
    /// Nginx serves the installed certificate, but `openssl` could not tell
    /// whether it has expired (cause).
    ExpiryUnknown(String),
    /// `openssl` could not run (cause): nothing is known about Nginx.
    ProbeFailed(String),
    /// No tried address answered with the installed certificate.
    NotServed,
}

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
/// `Ok(None)` if nothing answers TLS there in time. The exit status is
/// ignored: only a certificate counts.
///
/// # Errors
///
/// [`HttpsProblem::ProbeFailed`] if openssl cannot run.
fn served_certificate(address: SocketAddr, site: &str) -> Result<Option<String>, HttpsProblem> {
    let mut openssl = Command::new("openssl");
    openssl.args(s_client_args(address, site));
    let label = "openssl s_client";
    match bounded_process::run(label, openssl, Input::Null, TLS_PROBE_TIMEOUT) {
        Ok(output) if is_truncated(&output.stdout) => Ok(None),
        Ok(output) => Ok(first_certificate(&String::from_utf8_lossy(&output.stdout))),
        Err(ProcError::TimedOut { .. }) => Ok(None),
        Err(error) => Err(HttpsProblem::ProbeFailed(error.to_string())),
    }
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

/// Checks that `site` is served over HTTPS with the unexpired certificate in
/// `fullchain`, on at least one of `listens`.
///
/// # Arguments
///
/// * `listens` - From [`crate::nginx::https_block::https_block`].
/// * `site` - Validated site name.
/// * `fullchain` - The installed certificate chain.
/// * `patience` - How long to retry (a reload is asynchronous); returns at the
///   first success, and at least one round is always made.
///
/// # Errors
///
/// The [`HttpsProblem`]; only [`HttpsProblem::NotServed`] is waited for.
pub fn check_https(
    listens: &[SocketAddr],
    site: &str,
    fullchain: &Path,
    patience: Duration,
) -> Result<(), HttpsProblem> {
    let installed = std::fs::read_to_string(fullchain)
        .ok()
        .and_then(|pem| first_certificate(&pem))
        .ok_or(HttpsProblem::CertificateUnreadable)?;
    require_valid_and_served(certificate_expiry(fullchain, 0), || {
        let targets: Vec<SocketAddr> = listens.iter().copied().flat_map(probe_targets).collect();
        wait_until_served(&targets, &installed, patience, |target| {
            served_certificate(target, site)
        })
    })
}

/// Combines the certificate's expiry with whether it is served.
///
/// # Arguments
///
/// * `expiry` - Whether the installed certificate has expired.
/// * `served` - Checks that Nginx serves it; not called if it has expired.
///
/// # Errors
///
/// [`HttpsProblem::CertificateExpired`], else the error of `served` (more
/// useful than an unknown expiry), else [`HttpsProblem::ExpiryUnknown`].
fn require_valid_and_served(
    expiry: CertificateExpiry,
    served: impl FnOnce() -> Result<(), HttpsProblem>,
) -> Result<(), HttpsProblem> {
    match expiry {
        CertificateExpiry::Expiring => Err(HttpsProblem::CertificateExpired),
        CertificateExpiry::Valid => served(),
        CertificateExpiry::Unknown(cause) => served().and(Err(HttpsProblem::ExpiryUnknown(cause))),
    }
}

/// Rounds over `targets` until one returns `installed` or `patience` is over
/// ([`check_https`] without its I/O).
///
/// # Arguments
///
/// * `targets` - Addresses to try.
/// * `installed` - Expected certificate body.
/// * `patience` - No new round starts after it.
/// * `served` - Certificate body served at an address, if any.
///
/// # Errors
///
/// [`HttpsProblem::NotServed`], or at once the error of `served`.
fn wait_until_served(
    targets: &[SocketAddr],
    installed: &str,
    patience: Duration,
    served: impl Fn(SocketAddr) -> Result<Option<String>, HttpsProblem>,
) -> Result<(), HttpsProblem> {
    let started = Instant::now();
    loop {
        for &target in targets {
            if served(target)?.as_deref() == Some(installed) {
                return Ok(());
            }
        }
        if targets.is_empty() || started.elapsed() + RETRY_PAUSE > patience {
            return Err(HttpsProblem::NotServed);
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
    fn one_target_must_serve_the_installed_certificate() {
        let targets = [addr("127.0.0.1:443"), addr("10.0.0.5:443")];
        let second = |t: SocketAddr| Ok((t == targets[1]).then(|| "OWN".to_string()));
        let check = |targets: &[SocketAddr], installed, patience| {
            wait_until_served(targets, installed, patience, second)
        };
        assert_eq!(check(&targets, "OWN", Duration::ZERO), Ok(()));
        let not_served = Err(HttpsProblem::NotServed);
        assert_eq!(check(&targets, "NEW", Duration::ZERO), not_served);
        assert_eq!(check(&[], "OWN", Duration::from_secs(60)), not_served);
    }

    #[test]
    fn a_reload_is_waited_for_but_not_forever() {
        let targets = [addr("127.0.0.1:443")];
        let rounds = Cell::new(0);
        let third = |_| {
            rounds.set(rounds.get() + 1);
            Ok((rounds.get() == 3).then(|| "OWN".to_string()))
        };
        let patience = Duration::from_secs(30);
        assert_eq!(wait_until_served(&targets, "OWN", patience, third), Ok(()));
        assert_eq!(rounds.get(), 3);

        let started = Instant::now();
        assert_eq!(
            wait_until_served(&targets, "OWN", RETRY_PAUSE * 2, |_| Ok(None)),
            Err(HttpsProblem::NotServed)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_probe_that_cannot_run_is_reported_at_once() {
        let targets = [addr("127.0.0.1:443"), addr("10.0.0.5:443")];
        let rounds = Cell::new(0);
        let broken = HttpsProblem::ProbeFailed("no openssl".to_string());
        let result = wait_until_served(&targets, "OWN", Duration::from_secs(60), |_| {
            rounds.set(rounds.get() + 1);
            Err(broken.clone())
        });
        assert_eq!((result, rounds.get()), (Err(broken.clone()), 1));
    }

    #[test]
    fn https_is_confirmed_only_with_a_known_expiry() {
        let unknown = || CertificateExpiry::Unknown("killed".to_string());
        let not_served = || Err(HttpsProblem::NotServed);
        let check = |expiry, served| require_valid_and_served(expiry, || served);
        assert_eq!(check(CertificateExpiry::Valid, Ok(())), Ok(()));
        assert_eq!(check(CertificateExpiry::Valid, not_served()), not_served());
        assert_eq!(
            check(unknown(), Ok(())),
            Err(HttpsProblem::ExpiryUnknown("killed".to_string()))
        );
        assert_eq!(check(unknown(), not_served()), not_served());
        assert_eq!(
            require_valid_and_served(CertificateExpiry::Expiring, || panic!("asked")),
            Err(HttpsProblem::CertificateExpired)
        );
    }

    #[test]
    fn a_missing_or_unusable_certificate_is_told_apart() {
        let dir = TempDir::new().expect("tempdir");
        let file = dir.path().join("fullchain.pem");
        let check = || check_https(&[], "x.test", &file, Duration::ZERO);
        assert_eq!(check(), Err(HttpsProblem::CertificateUnreadable));
        std::fs::write(&file, "no certificate").expect("write");
        assert_eq!(check(), Err(HttpsProblem::CertificateUnreadable));
        // Not parseable by openssl: counts as expired; without openssl the
        // check goes on and finds no listener.
        std::fs::write(&file, pem("QUJD")).expect("write");
        assert!(matches!(
            check(),
            Err(HttpsProblem::CertificateExpired | HttpsProblem::NotServed)
        ));
    }

    #[test]
    fn a_port_without_tls_serves_no_certificate() {
        // A port this test owned but nobody listens on any more.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port");
        assert!(matches!(
            served_certificate(port, "x.test"),
            Ok(None) | Err(HttpsProblem::ProbeFailed(_))
        ));
    }
}
