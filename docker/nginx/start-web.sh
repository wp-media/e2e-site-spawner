#!/bin/sh
# nginx start hook for the e2sp e2e entrypoint (docker/common/entrypoint.sh).
# Contract: start the web server in the background; exit 0 only once it runs.
# e2sp reloads with `nginx -s reload`, which needs this master and its pid file.
set -eu

nginx -t -q
nginx # daemonizes; master writes /run/nginx.pid
i=0
until [ -s /run/nginx.pid ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "[e2sp-e2e] ERROR: nginx wrote no pid file" >&2; exit 1; }
    sleep 0.1
done
echo "[e2sp-e2e] nginx ready" >&2
