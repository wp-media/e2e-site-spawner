#!/bin/sh
# Offline stand-in for acme.sh in the e2sp e2e image (installed as
# /usr/local/bin/acme.sh). NEVER install it on a real host.
#
# Emulates exactly the argv shapes e2sp sends (src/utils/ssl.rs,
# src/main.rs) and rejects anything else with exit 1 + the argv on stderr, so
# argv drift in e2sp fails loudly instead of passing silently:
#   --version
#   --info         -d D
#   --issue        -d D --webroot W --server letsencrypt [--force]
#   --install-cert -d D [--ecc] --key-file K --fullchain-file F --reloadcmd CMD --server letsencrypt
#   --remove       -d D [--ecc]
# Option order is free; each option must appear exactly once.
#
# Behaviour mirrors acme.sh 3.0.7 to 3.1.8 (ECC default): --issue keeps its state in
# $ACME_HOME/<D>_ecc/ (<D>.conf, <D>.key, <D>.cer, ca.cer, fullchain.cer), also if
# $ACME_HOME/<D>/, the directory of an RSA certificate, exists. The other commands
# use <D>_ecc/ with --ecc or if there is no <D>/, else <D>/, even an empty one
# (measured, see docs/plans/acme-challenge-dir.md). --issue proves HTTP-01
# locally: it writes a token under <W>/.well-known/acme-challenge/ and fetches
# it from nginx on 127.0.0.1, so a site nginx does not serve fails with
# "Verification error" like the real CA would. The certificate is self-signed.
# Deliberately stricter than acme.sh: a missing webroot is an error (the real
# one would create it).
#
# Like acme.sh 3.x `issue()`, --issue creates <D>_ecc/ and saves <D>.conf
# (Le_Domain, Le_Webroot, Le_API) BEFORE verifying, and keeps them when
# verification fails (`_on_issue_err` does not remove them). Then, still before it
# verifies, it makes a new <D>.key, unless there is one and Le_Keylength in the conf is
# that of an ECC key (--remove takes the conf away, so not after that). Without --force
# it refuses to replace one ("Domain key exists"). So a refused --force leaves the
# older certificate next to a new key, like the real one.
#
# Env: E2SP_FAKE_ACME_FAIL  inject a failure: `issue` (verification fails
#                           after the domain conf is saved, no cert),
#                           `install` (files installed, then "Reload error")
#                           or `hang` (--issue saves the conf, then runs a
#                           foreground `sleep 600` (pid in <D>_ecc/hang.pid):
#                           a hung issuance, for e2sp's timeout and Ctrl-C).
#                           Unset/empty = none; other values: exit 1 (except
#                           for --version, so a bad value fails the tests
#                           instead of turning the fake into "not the fake").
#      E2SP_FAKE_ACME_LOG   if set, append each invocation's argv (one line)
#                           to this file, so tests can tell which acme.sh
#                           commands e2sp ran (e.g. that it did not --issue).
# opt_* are assigned through eval in set_opt (shellcheck cannot see that).
# shellcheck disable=SC2154
set -eu

# Options are "set or unset" state: never inherit them from the environment.
unset opt_d opt_webroot opt_server opt_force opt_ecc opt_key_file opt_fullchain_file opt_reloadcmd

ACME_HOME=/root/.acme.sh
MARKER=e2sp-fake-acme
FAIL="${E2SP_FAKE_ACME_FAIL:-}"

# err MSG... — acme.sh-style error line on stderr.
err() { printf '[%s] %s\n' "$MARKER" "$*" >&2; }

# reject_argv REASON — report an unsupported invocation (with its argv), exit 1.
reject_argv() { err "unsupported argv ($1): $ORIG_ARGV"; exit 1; }

# check_fail_mode — only the documented injection values are accepted.
check_fail_mode() {
    case "$FAIL" in
        '' | issue | install | hang) ;;
        *) err "E2SP_FAKE_ACME_FAIL must be empty, 'issue', 'install' or 'hang', got '$FAIL'"; exit 1 ;;
    esac
}

# set_opt NAME VALUE — store an option value once; a repeat is a drift error.
set_opt() {
    eval "_seen=\${opt_$1+x}"
    [ -z "$_seen" ] || reject_argv "duplicate option for $1"
    eval "opt_$1=\$2"
}

# parse_opts ALLOWED ARG... — parse the options after the command; ALLOWED is
# a space-separated list of option names (d webroot server force ecc key_file
# fullchain_file reloadcmd) this command accepts.
parse_opts() {
    _allowed=" $1 "
    shift
    while [ $# -gt 0 ]; do
        case "$1" in
            -d) _name=d ;;
            --webroot) _name=webroot ;;
            --server) _name=server ;;
            --key-file) _name=key_file ;;
            --fullchain-file) _name=fullchain_file ;;
            --reloadcmd) _name=reloadcmd ;;
            --force) _name=force ;;
            --ecc) _name=ecc ;;
            *) reject_argv "unknown argument '$1'" ;;
        esac
        case "$_allowed" in *" $_name "*) ;; *) reject_argv "'$1' not expected here" ;; esac
        if [ "$_name" = force ] || [ "$_name" = ecc ]; then
            set_opt "$_name" 1
            shift
            continue
        fi
        [ $# -ge 2 ] || reject_argv "'$1' needs a value"
        set_opt "$_name" "$2"
        shift 2
    done
}

# require_opts NAME... — every listed option must have been given.
require_opts() {
    for _n in "$@"; do
        eval "_seen=\${opt_$_n+x}"
        [ -n "$_seen" ] || reject_argv "missing required option for $_n"
    done
}

# check_common — validate the domain and, when given, the CA server; choose the
# directory like acme.sh's `_initpath`.
check_common() {
    case "$opt_d" in
        '' | [.-]* | *[!A-Za-z0-9.-]*) reject_argv "invalid domain '$opt_d'" ;;
    esac
    if [ -n "${opt_server+x}" ] && [ "$opt_server" != letsencrypt ]; then
        reject_argv "server must be letsencrypt"
    fi
    DOMAIN_PATH="$ACME_HOME/${opt_d}_ecc"
    if [ "$command" != --issue ] && [ -z "${opt_ecc+x}" ] \
        && { [ -d "$ACME_HOME/$opt_d" ] || [ ! -d "$DOMAIN_PATH" ]; }; then
        DOMAIN_PATH="$ACME_HOME/$opt_d"
    fi
    DOMAIN_CONF="$DOMAIN_PATH/$opt_d.conf"
}

# save_conf KEY VALUE — set KEY=VALUE in the domain conf (one line per key).
save_conf() {
    touch "$DOMAIN_CONF"
    grep -v "^$1=" "$DOMAIN_CONF" >"$DOMAIN_CONF.tmp" || true
    printf "%s='%s'\n" "$1" "$2" >>"$DOMAIN_CONF.tmp"
    mv "$DOMAIN_CONF.tmp" "$DOMAIN_CONF"
}

# cmd_version — real output (project URL + version) plus the fake's marker.
cmd_version() {
    echo "https://github.com/acmesh-official/acme.sh"
    echo "v3.1.8"
    echo "$MARKER (offline emulator for the e2sp Docker e2e stack)"
}

# cmd_info — like acme.sh: always print DOMAIN_CONF, then the conf's keys.
cmd_info() {
    echo "DOMAIN_CONF=$DOMAIN_CONF"
    [ -f "$DOMAIN_CONF" ] && cat "$DOMAIN_CONF"
    return 0
}

# verify_http01 — serve a token from the webroot and fetch it through nginx
# (127.0.0.1:80, Host = domain). Removes what it created, like acme.sh.
verify_http01() {
    _challenge="$opt_webroot/.well-known/acme-challenge"
    if [ ! -d "$opt_webroot/.well-known" ]; then
        _created="$opt_webroot/.well-known"
    elif [ ! -d "$_challenge" ]; then
        _created="$_challenge"
    else
        _created=""
    fi
    _token=$(openssl rand -hex 16)
    # Readable for nginx under any umask, as acme.sh does it.
    (umask ugo+rx && mkdir -p "$_challenge" && printf '%s' "$_token" >"$_challenge/$_token")
    chmod a+r "$_challenge/$_token"
    # A few tries, 1 s apart (POSIX sleep): `nginx -s reload` (just run by
    # e2sp) returns before the new workers serve the site's server block.
    _try=0
    while [ "$_try" -lt 5 ]; do
        _got=$(curl -fsS --max-time 5 --resolve "$opt_d:80:127.0.0.1" \
            "http://$opt_d/.well-known/acme-challenge/$_token" 2>&1) || true
        [ "$_got" = "$_token" ] && break
        _try=$((_try + 1))
        [ "$_try" -ge 5 ] || sleep 1
    done
    rm -rf "${_created:-$_challenge/$_token}"
    [ "$_got" = "$_token" ] || { err "$opt_d: Invalid status. Verification error details: Invalid response from http://$opt_d/.well-known/acme-challenge/$_token: $_got"; return 1; }
}

# save_issue_conf — create the domain dir and save the issue settings, as
# acme.sh does before it verifies the domain.
save_issue_conf() {
    mkdir -p "$DOMAIN_PATH"
    save_conf Le_Domain "$opt_d"
    save_conf Le_Webroot "$opt_webroot"
    save_conf Le_API "https://acme-v02.api.letsencrypt.org/directory"
}

# create_domain_key — a new ECC P-256 key, if needed (see the head comment).
create_domain_key() {
    if [ -s "$DOMAIN_PATH/$opt_d.key" ]; then
        grep -q "^Le_Keylength='ec-256'$" "$DOMAIN_CONF" && return 0
        if [ -z "${opt_force+x}" ]; then
            err "Domain key exists, do you want to overwrite it?"
            err "If so, add '--force' and try again."
            return 1
        fi
    fi
    (umask 077 && openssl ecparam -name prime256v1 -genkey -out "$DOMAIN_PATH/$opt_d.key" 2>/dev/null) \
        || { err "openssl failed to create the key"; return 1; }
    save_conf Le_Keylength ec-256
}

# issue_self_signed — write a 90-day self-signed cert for the domain's key in
# acme.sh's layout.
issue_self_signed() {
    openssl req -x509 -key "$DOMAIN_PATH/$opt_d.key" \
        -days 90 -subj "/CN=$opt_d" -addext "subjectAltName=DNS:$opt_d" \
        -out "$DOMAIN_PATH/$opt_d.cer" 2>/dev/null \
        || { err "openssl failed to create the certificate"; return 1; }
    chmod 600 "$DOMAIN_PATH/$opt_d.key"
    cp "$DOMAIN_PATH/$opt_d.cer" "$DOMAIN_PATH/ca.cer"
    cp "$DOMAIN_PATH/$opt_d.cer" "$DOMAIN_PATH/fullchain.cer"
}

# cmd_issue — save the domain conf, make a key (or refuse to replace one),
# HTTP-01 check, then issue; exit 2 if already issued (no --force). A failure
# leaves the conf behind (like acme.sh).
cmd_issue() {
    [ -d "$opt_webroot" ] || { err "webroot does not exist: $opt_webroot"; return 1; }
    if [ -z "${opt_force+x}" ] && [ -f "$DOMAIN_CONF" ] && [ -f "$DOMAIN_PATH/fullchain.cer" ]; then
        echo "Domains not changed. Skipping. Add '--force' to force renewal."
        return 2
    fi
    save_issue_conf
    create_domain_key
    if [ "$FAIL" = issue ]; then
        err "$opt_d: Invalid status. Verification error details: injected by E2SP_FAKE_ACME_FAIL=issue"
        return 1
    fi
    if [ "$FAIL" = hang ]; then
        echo "Pending, The CA is processing your order, please just wait. (1/30)"
        # A FOREGROUND child, like acme.sh's curl (a background job of a
        # non-interactive shell ignores SIGINT and would hide signal bugs):
        # it writes its pid atomically, then becomes the sleep.
        # shellcheck disable=SC2016 # $$ and $1 belong to the inner shell.
        sh -c 'echo $$ >"$1.tmp" && mv "$1.tmp" "$1" && exec sleep 600' sh "$DOMAIN_PATH/hang.pid"
        return 1
    fi
    verify_http01
    issue_self_signed
    echo "Cert success. Your cert is in: $DOMAIN_PATH/$opt_d.cer"
}

# cmd_install_cert — copy key/fullchain to the targets, then run the
# reloadcmd from the cert dir (acme.sh `eval`s it in a subshell).
cmd_install_cert() {
    [ -d "$DOMAIN_PATH" ] || { err "The domain '$opt_d' is not a cert name. Cannot find path: '$DOMAIN_PATH'"; return 1; }
    # Same keys as acme.sh's installcert (cert/CA paths are not given by e2sp;
    # the reloadcmd is base64-wrapped like acme.sh's _savedomainconf).
    save_conf Le_RealCertPath ""
    save_conf Le_RealCACertPath ""
    save_conf Le_RealKeyPath "$opt_key_file"
    save_conf Le_ReloadCmd "__ACME_BASE64__START_$(printf '%s' "$opt_reloadcmd" | base64 -w 0)__ACME_BASE64__END_"
    save_conf Le_RealFullChainPath "$opt_fullchain_file"
    (umask 077 && cat "$DOMAIN_PATH/$opt_d.key" >"$opt_key_file") || return 1
    chmod 600 "$opt_key_file"
    cat "$DOMAIN_PATH/fullchain.cer" >"$opt_fullchain_file" || return 1
    if [ "$FAIL" = install ]; then
        err "Reload error for: $opt_d (injected by E2SP_FAKE_ACME_FAIL=install)"
        return 1
    fi
    (cd "$DOMAIN_PATH" && sh -c "$opt_reloadcmd") || { err "Reload error for: $opt_d"; return 1; }
    echo "Reload successful"
}

# cmd_remove — stop tracking the domain (conf → conf.removed); files stay.
cmd_remove() {
    if [ ! -f "$DOMAIN_CONF" ]; then
        if [ -f "$DOMAIN_CONF.removed" ]; then
            err "$opt_d has already been removed. You can remove the folder by yourself: $DOMAIN_PATH"
        else
            err "$opt_d is not an issued domain, skipping."
        fi
        return 1
    fi
    mv "$DOMAIN_CONF" "$DOMAIN_CONF.removed"
    echo "$opt_d has been removed. The key and cert files are in $DOMAIN_PATH"
}

# Argv for diagnostics, each argument single-quoted so boundaries stay visible.
ORIG_ARGV=$(printf "'%s' " "$@")
if [ -n "${E2SP_FAKE_ACME_LOG:-}" ]; then
    printf '%s\n' "$ORIG_ARGV" >>"$E2SP_FAKE_ACME_LOG"
fi
[ $# -gt 0 ] || reject_argv "no command"
command="$1"
shift
case "$command" in
    --version)
        [ $# -eq 0 ] || reject_argv "--version takes no options"
        cmd_version ;;
    --info)
        check_fail_mode; parse_opts "d" "$@"; require_opts d; check_common; cmd_info ;;
    --issue)
        check_fail_mode; parse_opts "d webroot server force" "$@"; require_opts d webroot server
        check_common; cmd_issue ;;
    --install-cert)
        check_fail_mode; parse_opts "d ecc key_file fullchain_file reloadcmd server" "$@"
        require_opts d key_file fullchain_file reloadcmd server; check_common; cmd_install_cert ;;
    --remove)
        check_fail_mode; parse_opts "d ecc" "$@"; require_opts d; check_common; cmd_remove ;;
    *) reject_argv "unknown command '$command'" ;;
esac
