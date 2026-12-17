#!/bin/sh
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
#
# Run the hostile-client probes of dev/http-front-end-probe.clj against
# `serve` of a tik server: a native tik-server binary, or `bb` for the same
# verb under babashka, whose HTTP front end is the http-kit babashka ships
# (ADR 0056), so the two runtimes answer each probe side by side. It makes a scratch
# store, serves its board and MCP on a loopback port, and runs every probe
# but accept-loop against it; then it serves again with a descriptor limit
# of 128 and runs accept-loop alone.
#
#   sh dev/http-front-end-probe.sh <server>
#   sh dev/http-front-end-probe.sh target/tik-server
#   sh dev/http-front-end-probe.sh bb
#   PROBES="header-flood slow-body" sh dev/http-front-end-probe.sh target/tik-server
#
# Needs bb, ssh-keygen and openssl on PATH. Exits 1 when a probe failed.
set -eu
cd "$(dirname "$0")/.."
repo=$(pwd)
[ $# -eq 1 ] || { echo "usage: $0 <tik-server executable>|bb"; exit 2; }
server=$1
case "${server}" in bb|/*) ;; *) server="${repo}/${server}" ;; esac
work=$(mktemp -d "${TMPDIR:-/tmp}/tik-http-probe.XXXXXX")
pid=""
# shellcheck disable=SC2329 # called by the trap below
cleanup() {
  if [ -n "${pid}" ]; then kill "${pid}" 2>/dev/null || true; fi
  rm -rf "${work}"
}
trap cleanup EXIT INT TERM

store="${work}/store"
mkdir -p "${store}"
(cd "${store}" && bb --config "${repo}/bb.edn" tik init) > "${work}/init.out" 2>&1 \
  || { cat "${work}/init.out"; exit 1; }
ssh-keygen -q -t ed25519 -N "" -C probe -f "${work}/probe_key"
echo "probe namespaces=\"tik-*\" $(cat "${work}/probe_key.pub")" > "${store}/actors"
openssl rand -hex 32 > "${work}/token"
chmod 600 "${work}/token"
export TIK_ROOT="${store}" TIK_ACTOR=probe TIK_KEY="${work}/probe_key"
export XDG_STATE_HOME="${work}/state" XDG_RUNTIME_DIR="${work}/run"
mkdir -p "${XDG_STATE_HOME}" "${XDG_RUNTIME_DIR}"
chmod 700 "${XDG_RUNTIME_DIR}"

free_port() {
  bb -e '(with-open [s (java.net.ServerSocket. 0 1 (java.net.InetAddress/getLoopbackAddress))] (print (.getLocalPort s)))'
}

# stop: end the server serve started.
stop() {
  kill "${pid}" 2>/dev/null || true
  wait "${pid}" 2>/dev/null || true
  pid=""
}

# serve <descriptor limit> <log>: start serve on a free
# port, set $port and $pid, and wait until it answers.
serve() {
  limit=$1 log=$2
  port=$(free_port)
  # shellcheck disable=SC3045 # dash, bash, zsh and macOS sh all have ulimit -n
  (ulimit -n "${limit}" && if [ "${server}" = bb ]; then set -- bb --config "${repo}/bb.edn" tik; else set -- "${server}"; fi \
    && exec "$@" serve --host 127.0.0.1 --port "${port}" \
    --mcp-token-file "${work}/token" --surfaces http,mcp) > "${log}" 2>&1 &
  pid=$!
  tries=240
  until bb -e "(with-open [_ (java.net.Socket. \"127.0.0.1\" ${port})])" 2>/dev/null; do
    tries=$((tries - 1))
    if [ "${tries}" -le 0 ] || ! kill -0 "${pid}" 2>/dev/null; then
      echo "FAIL the server never listened"; cat "${log}"; exit 1
    fi
    sleep 0.25
  done
}

status=0
all="trailer-smuggling keep-alive header-flood quadratic-header unauthenticated-length past-every-limit
unauthenticated-small unauthenticated-chunked authenticated-past-small slow-clients
idle-timeout slow-body unread-answers accept-loop"
main_probes=""
run_accept=no
for p in ${PROBES:-${all}}; do
  if [ "${p}" = accept-loop ]; then run_accept=yes; else main_probes="${main_probes} ${p}"; fi
done

if [ -n "${main_probes}" ]; then
  serve 8192 "${work}/serve.log"
  # shellcheck disable=SC2086 # one word per probe
  bb dev/http-front-end-probe.clj "${port}" "${work}/token" ${main_probes} || status=1
  stop
fi
if [ "${run_accept}" = yes ]; then
  serve 128 "${work}/serve-accept.log"
  bb dev/http-front-end-probe.clj "${port}" "${work}/token" accept-loop || status=1
  stop
fi
exit "${status}"
