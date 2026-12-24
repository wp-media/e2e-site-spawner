#!/bin/sh
# Pebble start hook of the e2sp e2e entrypoint (docker/common/entrypoint.sh),
# only in images built with ACME=pebble. Makes Let's Encrypt's API name mean
# the local Pebble, inside this container only.
#
# Contract: exit 0 only once root's `curl` gets Pebble's directory from the
# real Let's Encrypt URL AND every CA acme.sh knows resolves to loopback, so
# that no test can reach a real CA, whatever breaks later (fail closed).
#
# Env: E2SP_E2E_TIMEOUT  seconds to wait for the services (default 30;
#                        validated by the entrypoint).
set -eu

LIB_DIR=/usr/local/lib/e2sp-e2e
RUN_DIR=/run/e2sp-e2e/acme
LOG_DIR=/var/log/e2sp-e2e
ACME_SH=/root/.acme.sh/acme.sh
LE_HOST=acme-v02.api.letsencrypt.org
LE_DIRECTORY="https://$LE_HOST/directory"
# Pebble's terms of service, in no real CA's directory (same marker as
# `PEBBLE_MARKER` in tests/support/mod.rs).
PEBBLE_MARKER=Do%20what%20thou%20wilt

# die MSG... — log and abort the container start.
die() { printf '[e2sp-e2e] ERROR: %s\n' "$*" >&2; exit 1; }

# ca_hosts — host names of every CA in acme.sh (its `CA_…="https://…"` lines
# and ZeroSSL's account API), read from the script so that an upgrade cannot
# add one unnoticed.
ca_hosts() {
    sed -nE 's#^(CA_[A-Z0-9_]+|_ZERO_EAB_ENDPOINT)="https://([^/"]+).*#\2#p' "$ACME_SH" | sort -u
}

# only_loopback HOST — whether HOST resolves, and to loopback addresses only.
only_loopback() {
    _addrs=$(getent ahosts "$1" | awk '{print $1}') || return 1
    [ -n "$_addrs" ] || return 1
    for _addr in $_addrs; do
        case "$_addr" in 127.* | ::1) ;; *) return 1 ;; esac
    done
}

# block_real_cas — map every CA host to loopback in /etc/hosts and verify it.
# Appends (Docker bind-mounts the file); skips what a restart finds in place.
block_real_cas() {
    hosts=$(ca_hosts)
    printf '%s\n' "$hosts" | grep -qxF "$LE_HOST" || die "no $LE_HOST in $ACME_SH"
    for host in $hosts; do
        only_loopback "$host" || printf '127.0.0.1 %s\n::1 %s\n' "$host" "$host" >>/etc/hosts
        only_loopback "$host" || die "$host does not resolve to loopback only"
    done
}

# trust_certificate — create the certificate Pebble and the proxy present for
# Let's Encrypt's name, new on every start, and add it to the system store.
trust_certificate() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
        -subj "/CN=e2sp e2e Pebble" -addext "subjectAltName=DNS:$LE_HOST,DNS:localhost" \
        -keyout "$RUN_DIR/tls.key" -out "$RUN_DIR/tls.crt" 2>/dev/null \
        || die "openssl cannot create the ACME server certificate"
    cp "$RUN_DIR/tls.crt" /usr/local/share/ca-certificates/e2sp-e2e-pebble.crt
    update-ca-certificates >/dev/null 2>&1 || die "update-ca-certificates failed"
}

# start_servers — DNS (every name is 127.0.0.1 unless a test changes it),
# Pebble and the proxy in front of it.
#   PEBBLE_VA_NOSLEEP          no random 0-5 s sleep before a validation
#   PEBBLE_WFE_NONCEREJECT=0   no random badNonce (default 5 %)
#   PEBBLE_AUTHZREUSE=0        validate every order (default: reuse at 50 %);
#                              needs the patch in docker/nginx/Dockerfile
start_servers() {
    pebble-challtestsrv -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
        -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
        -http01 "" -https01 "" -tlsalpn01 "" -doh "" >"$LOG_DIR/challtestsrv.log" 2>&1 &
    PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 PEBBLE_AUTHZREUSE=0 \
        pebble -config "$LIB_DIR/pebble/pebble.json" -dnsserver 127.0.0.1:8053 \
        >"$LOG_DIR/pebble.log" 2>&1 &
    nginx -c "$LIB_DIR/pebble/proxy.conf" || die "the proxy in front of Pebble failed to start"
}

# wait_until CMD... — poll CMD until it succeeds; 1 after $E2SP_E2E_TIMEOUT s.
wait_until() {
    deadline=$(($(date +%s) + ${E2SP_E2E_TIMEOUT:-30}))
    until "$@"; do
        [ "$(date +%s)" -lt "$deadline" ] || return 1
        sleep 0.1
    done
}

# dns_ready — whether the test DNS server's control API answers.
dns_ready() { curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:8055/dns-request-history -d '{"host":"x"}' 2>/dev/null; }

# le_is_pebble — whether the real Let's Encrypt URL is served by Pebble.
le_is_pebble() { curl -fsS --max-time 5 "$LE_DIRECTORY" 2>/dev/null | grep -qF "$PEBBLE_MARKER"; }

install -d -m 0700 /run/e2sp-e2e "$RUN_DIR"
block_real_cas
# Without root's .curlrc (-q) the name must lead nowhere: /etc/hosts alone
# keeps a test off the real CA.
! curl -q -fsS --max-time 5 -o /dev/null "$LE_DIRECTORY" 2>/dev/null \
    || die "$LE_DIRECTORY answers without the Pebble routing"
# Accounts of a previous run (`docker stop` + `start`): Pebble forgot them.
rm -rf /root/.acme.sh/ca
trust_certificate
start_servers
wait_until dns_ready || die "the test DNS server does not answer (log: $LOG_DIR/challtestsrv.log)"
wait_until le_is_pebble || die "$LE_DIRECTORY is not Pebble (logs: $LOG_DIR/pebble.log, acme-proxy.error.log)"
# The root of the certificates it issues, new on every start.
curl -fsS --cacert "$RUN_DIR/tls.crt" -o "$RUN_DIR/root.pem" https://localhost:15000/roots/0 \
    || die "cannot fetch Pebble's root certificate"
printf '[e2sp-e2e] acme.sh %s + Pebble ready\n' "$("$ACME_SH" --version | tail -n 1)" >&2
