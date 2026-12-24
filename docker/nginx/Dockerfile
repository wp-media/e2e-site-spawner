# syntax=docker/dockerfile:1
#
# e2sp e2e stack, nginx flavour: nginx + PHP-FPM (several versions) + MariaDB
# or MySQL + WP-CLI in ONE container, laid out like a QA LNMP host so the
# root-only `#[ignore]` tests and real CLI flows run unchanged. Test/throwaway
# use only. Build from the repo root (see docker/README.md):
#   docker build -f docker/nginx/Dockerfile -t e2sp-e2e:nginx .
#   docker build -f docker/nginx/Dockerfile --build-arg DB=mysql -t e2sp-e2e:nginx-mysql .
#   docker build -f docker/nginx/Dockerfile --build-arg ACME=pebble -t e2sp-e2e:nginx-pebble .
#
# Stages: `base` (everything else) → `db-<DB>` (one per database server) →
# `stack` (the harness) → `acme-<ACME>` (one per acme.sh) → the final stage.
# Only the selected database and acme.sh are built or pulled; the two
# arguments combine freely.

# Database server: `mariadb` or `mysql` (any other value fails the build).
ARG DB=mariadb
# acme.sh: `fake` (offline emulator) or `pebble` (the real acme.sh against
# Pebble, Let's Encrypt's test server); any other value fails the build.
ARG ACME=fake

# Dated tag = reproducible base; bump it deliberately (hub.docker.com/_/debian).
FROM debian:trixie-20261123-slim AS base

# Space-separated PHP versions. The root tests need all three for their
# success paths: test_spawn_with_php_as_root spawns on 8.3,
# test_update_php_as_root switches 8.1 → 8.5 (8.5 is also e2sp's default).
# Without one, those tests silently take their "not available" branch.
ARG PHP_VERSIONS="8.1 8.3 8.5"

# Third-party PHP repo (Debian's PHP maintainer); trixie itself only has 8.4.
# The keyring is pinned by checksum, so a swapped key fails the build.
# Key: 1505 8500 A023 5D97 F5D1 0063 B188 E2B6 95BD 4743 (expires 2028-02-04).
ADD --chmod=0644 \
    --checksum=sha256:b486fd5488185c4c46467960fa69c53d5085fec492cf76b9eaf3db33561c9d7c \
    https://packages.sury.org/php/apt.gpg /usr/share/keyrings/sury-php.gpg

# WP-CLI phar where e2sp expects it: root-owned, 0755 (checked by `check_phar`).
# Checksum from the release's .sha256 asset.
ADD --chmod=0755 \
    --checksum=sha256:9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161 \
    https://github.com/wp-cli/wp-cli/releases/download/v3.0.1/wp-cli-3.0.1.phar /usr/local/bin/wp

# - systemd-standalone-tmpfiles satisfies php-fpm's `systemd | systemd-tmpfiles`
#   so full systemd is not pulled in (nothing here uses it).
# - jq only for the README's examples (tests/readme_examples.rs).
# - /etc/nginx/ssl must exist even for `delete` (see README host requirements).
# - ca-certificates first: the sury repo is HTTPS-only. `--error-on=any` makes
#   a failed index fetch fatal instead of a warning.
# - Package versions are not pinned (DL3008): Debian/sury drop superseded
#   versions, so pins break rebuilds. The apt sources are live, so drift is
#   unbounded: every rebuild picks up the newest packages (the dated base tag
#   only fixes the base layer). Stability comes from the CI layer cache.
#   $php_pkgs is split on purpose (SC2086).
# hadolint ignore=DL3008,SC2086
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update --error-on=any; \
    apt-get install -y --no-install-recommends ca-certificates; \
    echo "deb [signed-by=/usr/share/keyrings/sury-php.gpg] https://packages.sury.org/php/ trixie main" \
        > /etc/apt/sources.list.d/sury-php.list; \
    apt-get update --error-on=any; \
    php_pkgs=""; \
    for v in $PHP_VERSIONS; do php_pkgs="$php_pkgs php$v-fpm php$v-cli php$v-mysql"; done; \
    apt-get install -y --no-install-recommends \
        curl jq openssl nginx systemd-standalone-tmpfiles tini $php_pkgs; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /var/log/apt/* /var/log/dpkg.log; \
    install -d -m 0755 /etc/nginx/ssl

# MariaDB from Debian (perl comes with it: a hard dependency).
FROM base AS db-mariadb
# hadolint ignore=DL3008
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update --error-on=any; \
    apt-get install -y --no-install-recommends mariadb-server; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /var/log/apt/* /var/log/dpkg.log

# MySQL 8.4, the 8.x LTS line (8.4.0: April 2024; 5 years of premier + 3 of
# extended support: dev.mysql.com/doc/refman/8.4/en/mysql-releases.html).
# From the official image, because Debian has no MySQL and Oracle's apt repo is
# amd64-only. The digest pins the content (bump both parts together).
FROM mysql:8.4.13.1@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea AS mysql-dist

FROM base AS db-mysql
# Not /usr/sbin/mysqld: Ubuntu hosts with MySQL installed (GitHub's runners too)
# load an AppArmor profile for that path. It also confines `RUN` steps of a
# docker-container builder, where mysqld could then not read /etc/my.cnf and
# initialised the data directory as root. /usr/libexec has no such profile, and
# mysqld finds its files (../lib64, ../share) from there too.
COPY --from=mysql-dist /usr/sbin/mysqld /usr/libexec/
COPY --from=mysql-dist /usr/bin/mysql /usr/bin/
COPY --from=mysql-dist /usr/lib64/mysql/ /usr/lib64/mysql/
COPY --from=mysql-dist /usr/share/mysql-8.4/ /usr/share/mysql-8.4/
# Debian renamed this library's soname (libaio.so.1t64), so take MySQL's own:
# `private/` is on mysqld's RUNPATH.
COPY --from=mysql-dist /usr/lib64/libaio.so.1 /usr/lib64/mysql/private/
COPY --chmod=0644 docker/common/mysql/my.cnf /etc/my.cnf
COPY --chmod=0644 docker/common/mysql/db-init.sql /usr/local/lib/e2sp-e2e/db-init-mysql.sql
# The data directory is created here, like a distro package does on install
# (root without a password until the entrypoint runs db-init-mysql.sql).
# /var/lib/mysql-files is the compiled-in secure_file_priv and must exist.
# The checks fail the build if the server cannot read my.cnf, or left a file
# that it cannot open once it runs as `mysql`.
# hadolint ignore=DL3008
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update --error-on=any; \
    apt-get install -y --no-install-recommends libncurses6 libssl3t64 libstdc++6 zlib1g; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /var/log/apt/* /var/log/dpkg.log; \
    useradd --system --user-group --no-create-home --home-dir /var/lib/mysql \
        --shell /usr/sbin/nologin mysql; \
    install -d -o mysql -g mysql -m 0750 /var/lib/mysql /var/lib/mysql-files; \
    /usr/libexec/mysqld --print-defaults | grep -qF -e --plugin-load-add=auth_socket.so \
        || { echo "ERROR: mysqld does not read /etc/my.cnf" >&2; exit 1; }; \
    /usr/libexec/mysqld --initialize-insecure --user=mysql; \
    foreign=$(find /var/lib/mysql /var/lib/mysql-files ! -user mysql); \
    [ -z "$foreign" ] || { echo "ERROR: not owned by mysql:" $foreign >&2; exit 1; }

# hadolint ignore=DL3006
FROM db-${DB} AS stack
ARG DB
# Which server the entrypoint starts.
ENV E2SP_E2E_DB=${DB}

# Web-server-agnostic parts live in docker/common; only start-web is nginx's.
COPY --chmod=0755 docker/common/entrypoint.sh /usr/local/bin/e2sp-e2e-entrypoint
COPY --chmod=0755 docker/common/run-tests.sh /usr/local/bin/e2sp-e2e-run-tests
COPY --chmod=0755 docker/common/shards.sh /usr/local/lib/e2sp-e2e/shards.sh
COPY --chmod=0644 docker/common/slow-tests.txt /usr/local/lib/e2sp-e2e/slow-tests.txt
COPY --chmod=0644 docker/common/db-init.sql /usr/local/lib/e2sp-e2e/db-init.sql
COPY --chmod=0755 docker/nginx/start-web.sh /usr/local/lib/e2sp-e2e/start-web

# The sudo/systemctl that acme.sh's reloadcmd needs (neither exists in the
# image, so nothing real is shadowed). Test image only.
COPY --chmod=0755 docker/common/shims/sudo docker/common/shims/systemctl /usr/local/bin/

# Offline SSL (no public DNS / Let's Encrypt here): a fake acme.sh that issues
# self-signed certs.
FROM stack AS acme-fake
COPY --chmod=0755 docker/common/fake-acme.sh /usr/local/bin/acme.sh

# Pebble 2.10.3 (the commit of its tag) with one character more: it compares
# `rand.Intn(100) > PEBBLE_AUTHZREUSE`, so with 0 it still reuses a valid
# authorization for 1 % of the orders. It then validates nothing, and a test
# whose domain must be refused gets a certificate. No setting avoids that: a
# negative value means the default, 50 %. The build fails unless the line is
# there exactly once. Once a release compares with `>=`, use the official image
# (ghcr.io/letsencrypt/pebble) again. The sources include all dependencies.
FROM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS pebble-dist
ADD https://github.com/letsencrypt/pebble.git#5caaab384f267491d407b1ecaf2286cb69078fc4 /src
WORKDIR /src
RUN --network=none set -eu; \
    compare='rand.Intn(100) > wfe.authzReusePercent'; \
    [ "$(grep -cF "$compare" wfe/wfe.go)" = 1 ]; \
    sed -i "s/$compare/rand.Intn(100) >= wfe.authzReusePercent/" wfe/wfe.go; \
    CGO_ENABLED=0 go build -mod=vendor -trimpath -o /app ./cmd/pebble

# Its test DNS server: the official multi-arch image, a static binary. The digest
# pins the content (bump tag and digest together, and Pebble's commit with them).
FROM ghcr.io/letsencrypt/pebble-challtestsrv:2.10.3@sha256:0152c8cb506e2ecba2900ed47d23932e27e3e6575a7d2c8ef93c7719ee3dea4c AS challtestsrv-dist

FROM stack AS acme-pebble
COPY --from=pebble-dist /app /usr/local/bin/pebble
COPY --from=challtestsrv-dist /app /usr/local/bin/pebble-challtestsrv
# Release 3.1.8 by commit; the script alone is what e2sp uses (the rest of the
# repository is DNS, deploy and notify hooks).
ADD --chmod=0755 \
    --checksum=sha256:b605e8d65db2002d4c54d1f065d67c3317b7758cf1fe2ebb61bbefc5635d2c7b \
    https://raw.githubusercontent.com/acmesh-official/acme.sh/b97f768379c96213161ff2f8d2ae8a67dbf0411b/acme.sh /tmp/acme.sh/acme.sh
# acme.sh's own installer, as root, like the documented installation: script in
# /root/.acme.sh, not on PATH (e2sp's fallback path). Without cron (the tests
# renew) and account e-mail (optional). Without network: the installer only
# asks GitHub for a hash used by upgrades, which stay off (AUTO_UPGRADE unset).
# The checks fail the build if the result is not what e2sp accepts and expects.
RUN --network=none set -eu; \
    cd /tmp/acme.sh; \
    HOME=/root ./acme.sh --install --nocron; \
    cd /; rm -rf /tmp/acme.sh; \
    [ "$(/root/.acme.sh/acme.sh --version | tail -n 1)" = v3.1.8 ]; \
    [ "$(stat -c '%U %a' /root /root/.acme.sh /root/.acme.sh/acme.sh | tr '\n' ' ')" = 'root 700 root 700 root 755 ' ]; \
    if command -v acme.sh || grep '^AUTO_UPGRADE' /root/.acme.sh/account.conf; then exit 1; fi
COPY --chmod=0644 docker/common/pebble/curlrc /root/.curlrc
COPY --chmod=0644 docker/common/pebble/pebble.json docker/common/pebble/proxy.conf docker/common/pebble/tests.txt /usr/local/lib/e2sp-e2e/pebble/
COPY --chmod=0755 docker/common/pebble/start-acme.sh /usr/local/lib/e2sp-e2e/pebble/start-acme

# hadolint ignore=DL3006
FROM acme-${ACME}
ARG ACME
# E2SP_E2E tells tests they run in this image: the SSL tests then fail (not
# skip) if acme.sh is not the one E2SP_E2E_ACME names, so a broken or wrong
# one cannot pass silently.
ENV E2SP_E2E=1 E2SP_E2E_ACME=${ACME}

# tini is PID 1: reaps the background daemons and forwards signals to the
# whole process group (-g), so `docker stop` is fast and no `--init` is needed.
ENTRYPOINT ["/usr/bin/tini", "-g", "--", "/usr/local/bin/e2sp-e2e-entrypoint"]
CMD ["/bin/bash"]
