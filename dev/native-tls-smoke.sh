#!/bin/sh
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
#
# Check the TLS named groups of the built binaries: what their ClientHello
# offers over HTTPS and over IMAPS, that a handshake completes with a
# server that accepts one group alone, and that a run-time
# -Djdk.tls.namedGroups, which a native image ignores, makes `tik` warn and
# `tik-server` refuse to start. Every peer is a loopback listener of
# dev/native-smoke/TlsPeer.java.
#
#   sh dev/native-tls-smoke.sh [tik] [tik-server]
#
# java and keytool on PATH must be those of the JDK the binaries are built
# with, which has the ML-KEM groups from 25.0.5 on. This is no part of
# dev/native-smoke.sh because the controls of that script run it on
# babashka, whose JDK has none. tik-server must sit beside tik or on PATH
# for the check of the deprecated server verbs of `tik`.
set -eu
cd "$(dirname "$0")/.."
repo=$(pwd)
bin=${1:-target/tik}
server=${2:-target/tik-server}
case "${bin}" in /*) ;; *) bin="${repo}/${bin}" ;; esac
case "${server}" in /*) ;; *) server="${repo}/${server}" ;; esac

work=$(mktemp -d)
peer_pid=""
cleanup() {
  if [ -n "${peer_pid}" ]; then
    kill "${peer_pid}" 2>/dev/null || true
    wait "${peer_pid}" 2>/dev/null || true
  fi
  rm -rf "${work}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

failures=0
ok() { echo "ok   $1"; }
# fail <message> [file…]: count a failure and show the end of each file.
fail() {
  echo "FAIL $1"
  failures=$((failures + 1))
  shift
  for f in "$@"; do
    if [ -f "${f}" ]; then tail -n 20 "${f}" | sed 's/^/     | /'; fi
  done
}

# ------------------------------------------------------------- the peer

keytool -genkeypair -alias peer -keyalg RSA -keysize 2048 -validity 2 \
  -dname CN=127.0.0.1 -ext san=ip:127.0.0.1 \
  -keystore "${work}/peer.p12" -storetype PKCS12 -storepass smoke-peer > "${work}/keytool.out" 2>&1
keytool -exportcert -alias peer -keystore "${work}/peer.p12" -storepass smoke-peer \
  -file "${work}/peer.crt" >> "${work}/keytool.out" 2>&1
keytool -importcert -noprompt -alias peer -file "${work}/peer.crt" \
  -keystore "${work}/trust.p12" -storetype PKCS12 -storepass smoke-trust >> "${work}/keytool.out" 2>&1

java dev/native-smoke/TlsPeer.java "${work}/peer.p12" smoke-peer "${work}/ports" "${work}/peer.log" \
  SecP384r1MLKEM1024 X25519MLKEM768 x25519 x448 > "${work}/peer.out" 2>&1 &
peer_pid=$!
i=0
until [ -s "${work}/ports" ]; do
  i=$((i + 1))
  if [ "${i}" -ge 600 ] || ! kill -0 "${peer_pid}" 2>/dev/null; then
    fail "the TLS peer did not start; its JDK needs the ML-KEM groups" "${work}/peer.out"
    exit 1
  fi
  sleep 0.1
done
port() { awk -v name="$1" '$1 == name { print $2 }' "${work}/ports"; }

# ------------------------------------------------------------- the store

store="${work}/store"
mkdir -p "${store}/processes" "${work}/state"
export TIK_ROOT="${store}" XDG_STATE_HOME="${work}/state"
(cd "${store}" && "${bin}" init) > "${work}/init.out" 2>&1
cp processes/redmine-issue.edn "${store}/processes/"
"${bin}" key generate "${work}/key" > "${work}/key.pub" 2> "${work}/key.err"
echo "bridge namespaces=\"tik-event\" $(cat "${work}/key.pub")" > "${store}/actors"
echo '{:bridge {:members ["bridge"]}}' > "${store}/roles.edn"
echo '{:pin :any}' > "${store}/definitions.edn"

# redmine <name>: one sweep against the HTTPS listener <name>, which
# answers no Redmine, so the sweep fails whatever the handshake did; the
# peer's log says how that went.
redmine() {
  echo "{:url \"https://127.0.0.1:$(port "$1")\" :actor \"bridge\" :key \"k\"}" > "${work}/redmine.edn"
  TIK_ACTOR=bridge TIK_KEY="${work}/key" "${bin}" \
    -Djavax.net.ssl.trustStore="${work}/trust.p12" -Djavax.net.ssl.trustStorePassword=smoke-trust \
    bridge redmine --config "${work}/redmine.edn" > "${work}/$1.out" 2>&1 || true
}

# lines <name>: how many connections the listener <name> has logged.
lines() { grep -c "^$1 " "${work}/peer.log" || true; }

# logged <name> <before>: wait for a connection after the first <before>
# and print what the peer logged of it.
logged() {
  i=0
  while [ "$(lines "$1")" -le "$2" ] && [ "${i}" -lt 50 ]; do
    i=$((i + 1))
    sleep 0.1
  done
  grep "^$1 " "${work}/peer.log" | sed -n "$(($2 + 1))p" | cut -d' ' -f2-
}

# ------------------------------------------------------------- the offer

# SecP384r1MLKEM1024 X25519MLKEM768 x25519 secp384r1 secp256r1 secp521r1
want="11ed 11ec 001d 0018 0017 0019"

before=$(lines hello)
redmine hello
got=$(logged hello "${before}")
if [ "${got}" = "${want}" ]; then
  ok "offer: HTTPS offers ${got}"
else
  fail "offer: HTTPS offers '${got}', not '${want}'" "${work}/hello.out" "${work}/peer.log"
fi

cat > "${work}/imap.edn" <<EOT
{:imap {:host "127.0.0.1" :port $(port hello) :user "desk@example.org" :password {:command "printf %s pw"}}
 :process :track :default-actor "bridge"}
EOT
before=$(lines hello)
TIK_ACTOR=bridge TIK_KEY="${work}/key" "${bin}" bridge imap --config "${work}/imap.edn" > "${work}/imap.out" 2>&1 || true
got=$(logged hello "${before}")
if [ "${got}" = "${want}" ]; then
  ok "offer: IMAPS offers ${got}"
else
  fail "offer: IMAPS offers '${got}', not '${want}'" "${work}/imap.out" "${work}/peer.log"
fi

# ------------------------------------------------------------- handshakes

for group in SecP384r1MLKEM1024 X25519MLKEM768 x25519; do
  before=$(lines "${group}")
  redmine "${group}"
  got=$(logged "${group}" "${before}")
  if [ "${got}" = ok ]; then
    ok "handshake: completes with a server that accepts only ${group}"
  else
    fail "handshake: ${group}: '${got}'" "${work}/${group}.out" "${work}/peer.log"
  fi
done

before=$(lines x448)
redmine x448
got=$(logged x448 "${before}")
case "${got}" in
  failed*) ok "handshake: fails with a server that accepts only x448" ;;
  *) fail "handshake: x448, which is not offered: '${got}'" "${work}/x448.out" "${work}/peer.log" ;;
esac

# ------------------------------------------------------------- the check

built=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1

# run <groups> <program> <verb>: run it with the groups asked for and no
# input, its exit code in ${code} and its stderr in ${work}/check.err.
run() {
  code=0
  "$2" -Djdk.tls.namedGroups="$1" "$3" < /dev/null > "${work}/check.out" 2> "${work}/check.err" || code=$?
}

run secp384r1 "${bin}" version
if [ "${code}" -eq 0 ] && grep -q '^tik: warning: jdk.tls.namedGroups asks for secp384r1 but' "${work}/check.err"; then
  ok "check: tik warns about a list that has no effect"
else
  fail "check: tik version with a list that has no effect, exit ${code}" "${work}/check.err"
fi
run "${built}" "${bin}" version
if [ "${code}" -eq 0 ] && ! grep -q namedGroups "${work}/check.err"; then
  ok "check: tik says nothing about the list it was built with"
else
  fail "check: tik version with the built-in list, exit ${code}" "${work}/check.err"
fi
for program in "${server}" "${bin}"; do
  name="$(basename "${program}") mcp"
  run secp384r1 "${program}" mcp
  if [ "${code}" -eq 2 ] && grep -q '^tik-server: refusing to start: jdk.tls.namedGroups asks for secp384r1 but' "${work}/check.err"; then
    ok "check: ${name} refuses a list that has no effect"
  else
    fail "check: ${name} with a list that has no effect, exit ${code}" "${work}/check.err"
  fi
  run "${built}" "${program}" mcp
  if [ "${code}" -eq 0 ] && ! grep -q namedGroups "${work}/check.err"; then
    ok "check: ${name} starts with the list it was built with"
  else
    fail "check: ${name} with the built-in list, exit ${code}" "${work}/check.err"
  fi
done

if [ "${failures}" -gt 0 ]; then
  echo "${failures} check(s) failed"
  exit 1
fi
