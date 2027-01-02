#!/bin/sh
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
#
# Drive a built binary through everything a long-running local install
# uses: `serve` answering the board and MCP in both protocol eras, one
# sweep of each sync bridge (github, gitlab, redmine, odoo) and of
# `bridge imap`, `bridge pimdir`, a bridge committing what it wrote to a
# git-backed store under the store's lock, with and without the `flock`
# program, `key generate` and `key public` on a composite key, a write
# signed with a composite key and the writes it refuses, `dispatch` judging
# a silent agent session and refusing a second dispatcher, `backend` firing
# a scheduled bridge sweep, `notify`
# delivering one hint to `notify watch`, `notify channel` bounding its
# stdin, one multi-store backend
# serving two stores with their own keys and MCP tokens, and one running
# two bridge pipelines and an IMAP watch as child processes, which never
# overlap a pipeline's runs and report the one that times out. A store
# served over the sync API is worked through a replica and in direct mode,
# where every verb runs against a loopback server and `review --pick` opens
# and closes its screen on a pseudo-terminal of script(1), leaves no file under
# $XDG_STATE_HOME/tik but the empty lock of a probed checkout, and exits 69 once
# the server is stopped. A store in one SQLite database is written, served and
# migrated to files. The remote systems are the loopback fakes in
# dev/native-smoke/fakes.clj (run with babashka), so nothing real is contacted.
# native-image carries only what its build
# reached, so a namespace, class or resource the build missed fails here
# and not on somebody's machine. The release workflow runs this against
# target/tik and target/tik-server after dev/build-native.sh.
#
#   sh dev/native-smoke.sh [cli] [server]
#
# serve, backend and notify run on the server binary, which defaults to
# tik-server beside the CLI and to the CLI itself when there is none, as
# for a babashka wrapper that links both; every other verb runs on the
# CLI. Prints one ok/FAIL line per check and exits 1 when any check failed.
set -eu
cd "$(dirname "$0")/.."
repo=$(pwd)
bin=${1:-target/tik}
case "${bin}" in /*) ;; *) bin="${repo}/${bin}" ;; esac
[ -x "${bin}" ] || { echo "FAIL ${bin} is not an executable file"; exit 1; }
if [ -n "${2:-}" ]; then
  server=$2
elif [ -x "$(dirname "${bin}")/tik-server" ]; then
  server="$(dirname "${bin}")/tik-server"
else
  server=${bin}
fi
case "${server}" in /*) ;; *) server="${repo}/${server}" ;; esac
[ -x "${server}" ] || { echo "FAIL ${server} is not an executable file"; exit 1; }

# Unix socket paths hold at most 108 bytes, so the work directory stays short.
work=$(mktemp -d /tmp/tik-smoke.XXXXXX)
pids=""
cleanup() {
  for p in ${pids}; do kill "${p}" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ -n "${TIK_SMOKE_KEEP:-}" ]; then echo "kept ${work}"; else remove_work; fi
}
# wait covers only this shell's children. A backend's own children (its
# pipelines and IMAP watch) can still write into the work directory for a
# moment after the backend stops, so the removal is retried for up to ten
# seconds. The last attempt reports its error, so a process that outlives
# its backend fails the smoke instead of leaking.
remove_work() {
  i=0
  until rm -rf "${work}" 2>/dev/null; do
    i=$((i + 1))
    if [ "${i}" -ge 20 ]; then
      rm -rf "${work}"
      return
    fi
    sleep 0.5
  done
}
trap cleanup EXIT
trap 'exit 130' INT TERM

failures=0
ok() { echo "ok   $1"; }
fail() {
  echo "FAIL $1"
  failures=$((failures + 1))
  shift
  for f in "$@"; do
    [ -f "${f}" ] && sed 's/^/     | /' "${f}" | tail -n 25
  done
  return 0
}

# wait_for <seconds> <command…>: true once the command succeeds.
wait_for() {
  limit=$(( $1 * 10 )); shift
  i=0
  while [ "${i}" -lt "${limit}" ]; do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.1
    i=$((i + 1))
  done
  return 1
}

# wait_on <pid> <seconds> <command…>: like wait_for, but false at once when
# the process <pid> has ended, so a verb that dies early fails fast.
wait_on() {
  pid=$1; limit=$(( $2 * 10 )); shift 2
  i=0
  while [ "${i}" -lt "${limit}" ]; do
    if "$@" >/dev/null 2>&1; then return 0; fi
    kill -0 "${pid}" 2>/dev/null || return 1
    sleep 0.1
    i=$((i + 1))
  done
  return 1
}

# file_mode <path>: the permission bits in octal, through GNU or BSD stat.
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# sha256: the SHA-256 digest of stdin, through coreutils or Perl's shasum.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi
}

# babashka runs outside the checkout, whose bb.edn would otherwise load.
bbx() { (cd "${work}" && exec bb "$@"); }

free_port() {
  bbx -e '(with-open [s (java.net.ServerSocket. 0 1 (java.net.InetAddress/getLoopbackAddress))] (print (.getLocalPort s)))'
}

# ------------------------------------------------------------- the store

store="${work}/store"
mkdir -p "${store}/processes"
if ! (cd "${store}" && "${bin}" init) > "${work}/init.out" 2>&1; then
  fail "init: no store, so nothing else can run" "${work}/init.out"
  exit 1
fi
ok "init"
for p in ci-failure redmine-issue odoo-task; do
  cp "processes/${p}.edn" "${store}/processes/"
done
# Every write signs its event with a composite key (ADR 0055), so each
# actor that writes holds one, registered for tik-event. The OpenSSH keys
# stand in for a key a write refuses.
ssh-keygen -q -t ed25519 -N "" -C smoke -f "${work}/smoke_key"
ssh-keygen -q -t ed25519 -N "" -C bridge -f "${work}/bridge_key"
# ckey <file>: a composite key at <file>, its public key line in <file>.pub
ckey() {
  if ! "${bin}" key generate "$1" > "$1.pub" 2> "$1.err"; then
    fail "key generate: the composite key ${1##*/}, which writes need" "$1.err"
    exit 1
  fi
}
# cline <actor> <file>: the actors line granting the composite key <file> tik-event
cline() { echo "$1 namespaces=\"tik-event\" $(cat "$2.pub")"; }
# cfpr <file>: the fingerprint a composite sidecar of the key <file> carries
cfpr() { awk '{print $2}' "$1.pub" | base64 -d | sha256sum | cut -c1-64; }
ckey "${work}/smoke_ckey"
ckey "${work}/bridge_ckey"
{
  echo "smoke namespaces=\"tik-*\" $(cat "${work}/smoke_key.pub")"
  echo "bridge namespaces=\"tik-*\" $(cat "${work}/bridge_key.pub")"
  cline smoke "${work}/smoke_ckey"
  cline bridge "${work}/bridge_ckey"
} > "${store}/actors"
# The sample processes name github, gitlab, redmine and odoo as their
# bridge; here one actor signs for every bridge.
echo '{:bridge {:members ["bridge"]} :supervisor {:members ["smoke"]}}' > "${store}/roles.edn"
export TIK_ROOT="${store}"
# The notifier keeps its cursor and socket here, never in the caller's.
export XDG_STATE_HOME="${work}/state" XDG_RUNTIME_DIR="${work}/run"
mkdir -p "${XDG_STATE_HOME}" "${XDG_RUNTIME_DIR}"
chmod 700 "${XDG_RUNTIME_DIR}"

as_smoke() { TIK_ACTOR=smoke TIK_KEY="${work}/smoke_ckey" "${bin}" "$@"; }
as_bridge() { TIK_ACTOR=bridge TIK_KEY="${work}/bridge_ckey" "${bin}" "$@"; }

# A store that registers actors pins only published definitions (ADR
# 0054), so the unsigned sample definitions are refused until the store
# says it does not sign them.
if as_smoke new ci-failure --title "unpublished" --no-repo > "${work}/pin.out" 2>&1; then
  fail "pin policy: an unpublished definition was minted" "${work}/pin.out"
elif grep -q "is not published" "${work}/pin.out"; then
  ok "pin policy: an unpublished definition is refused"
else
  fail "pin policy: the refusal does not say why" "${work}/pin.out"
fi
echo '{:pin :any}' > "${store}/definitions.edn"

# A write signs its event with the composite key before it stores
# anything, so the sidecar beside the event verifies as its actor, and a
# write without a key, or with an OpenSSH key, stores nothing at all.
tickets_here() { find "${store}/tickets" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d " "; }
before=$(tickets_here)
if ! as_smoke new ci-failure --title "composite write" --no-repo > "${work}/cwrite.out" 2>&1; then
  fail "write: a composite write failed" "${work}/cwrite.out"
else
  # under babashka a warning may come first, so take the first line that is an id
  cid=$(grep -Em1 '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' "${work}/cwrite.out")
  if [ -z "${cid}" ] || [ -z "$(find "${store}/tickets/${cid}" -name "*.csig.$(cfpr "${work}/smoke_ckey")")" ]; then
    fail "write: no composite sidecar for the smoke key" "${work}/cwrite.out"
  elif ! "${bin}" verify "${cid}" > "${work}/cwrite-verify.out" 2>&1 \
       || ! grep -q "signed by smoke" "${work}/cwrite-verify.out"; then
    fail "write: the composite signature does not verify" "${work}/cwrite-verify.out"
  elif TIK_ACTOR=smoke TIK_KEY='' "${bin}" new ci-failure --title "no key" --no-repo > "${work}/cwrite-nokey.out" 2>&1 \
       || ! grep -q "no signing key" "${work}/cwrite-nokey.out"; then
    fail "write: a write without a key was not refused" "${work}/cwrite-nokey.out"
  elif TIK_ACTOR=smoke TIK_KEY="${work}/smoke_key" "${bin}" new ci-failure --title "ssh" --no-repo \
         > "${work}/cwrite-ssh.out" 2>&1 \
       || ! grep -q "OpenSSH private key" "${work}/cwrite-ssh.out"; then
    fail "write: a write with an OpenSSH key was not refused" "${work}/cwrite-ssh.out"
  elif [ "$(tickets_here)" != "$((before + 1))" ]; then
    fail "write: a refused write stored a ticket" "${work}/cwrite-nokey.out" "${work}/cwrite-ssh.out"
  else
    ok "write: signed with the composite key and verified; no key and an OpenSSH key store nothing"
  fi
fi

if "${bin}" --help > "${work}/help.out" 2>&1; then
  ok "--help"
else
  fail "--help" "${work}/help.out"
fi

# ------------------------------------------------------------- dispatch

# `dispatch check` runs the session list, the queue and ps, parses what
# they print and, for a session everything else calls stalled, starts this
# binary again to read its ticket's log. Nothing is ended: check only
# reads, and `run` starts in :mode :report.
if [ -n "${cid:-}" ]; then
  then_ms="$(( $(date +%s) - 7200 ))000"
  cat > "${work}/sessions.json" <<EOF
[{"ticket":"${cid}","id":"smoke","state":"working","status":"busy","pid":$$,
  "startedAt":${then_ms},"lastOutputAt":${then_ms},"toolPids":[]}]
EOF
  cat > "${work}/dispatch.edn" <<EOF
{:list ["cat" "${work}/sessions.json"] :end ["false" "{ticket}"]
 :queue ["echo" "{\"waiters\":[]}"] :state-dir "${work}/dispatch"}
EOF
  dispatch() { "${bin}" dispatch "$@" --role worker --config "${work}/dispatch.edn" --actor nobody; }
  if dispatch check --format json > "${work}/dispatch-check.out" 2>&1 \
     && grep -q '"verdict":"stalled"' "${work}/dispatch-check.out"; then
    ok "dispatch: check judges a silent session stalled after reading its ticket's log"
  else
    fail "dispatch: check" "${work}/dispatch-check.out"
  fi
  # Started without the function: a function in the background is a subshell,
  # and killing that leaves the dispatcher running.
  "${bin}" dispatch run --role worker --config "${work}/dispatch.edn" --actor nobody \
    > "${work}/dispatch-run.out" 2>&1 &
  dispatch_pid=$!
  pids="${pids} ${dispatch_pid}"
  dispatch_saw() { dispatch status --format json | grep '"running":true' | grep -q '"verdict":"stalled"'; }
  if wait_on "${dispatch_pid}" 60 dispatch_saw; then
    ok "dispatch: run writes its verdicts and status reads them while it holds the lock"
  else
    dispatch status --format json > "${work}/dispatch-status.out" 2>&1 || true
    fail "dispatch: run and status" "${work}/dispatch-run.out" "${work}/dispatch-status.out"
  fi
  if dispatch run > "${work}/dispatch-second.out" 2>&1 \
     || ! grep -q "another dispatcher" "${work}/dispatch-second.out"; then
    fail "dispatch: a second dispatcher was not refused" "${work}/dispatch-second.out"
  else
    ok "dispatch: a second dispatcher is refused"
  fi
  kill "${dispatch_pid}" 2>/dev/null || true
  wait "${dispatch_pid}" 2>/dev/null || true
else
  fail "dispatch: no ticket to judge a session of"
fi

# In :mode :run the binary starts itself to ask for the plan and for what
# the prompt holds, and runs the configured start command with the prompt
# on stdin. The command here notes its ticket and lists a session for it.
cp processes/dispatch-policy.edn "${store}/processes/"
cat > "${store}/processes/smoke-turn.edn" <<'EOF'
{:process/id :smoke-turn :process/version 1 :process/guard-vocab 2
 :process/roles {:worker {:members ["smoke"]}}
 :process/facts {[:note] :string}
 :process/stages [{:stage/id :todo :waits-on :worker :guards []}
                  {:stage/id :done :after [:todo] :stage/sticky? true :guards [[:fact [:note]]]}]}
EOF
minted() { grep -Em1 '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' "$1"; }
if as_smoke new dispatch-policy --title "every role" --no-repo > "${work}/run-policy.out" 2>&1 \
   && as_smoke new smoke-turn --title "smoke turn" --no-repo > "${work}/run-ticket.out" 2>&1 \
   && as_smoke dispatch policy set standing '{:order :oldest-first}' --role every-role --yes \
        --ticket "$(minted "${work}/run-policy.out")" > "${work}/run-set.out" 2>&1; then
  tid=$(minted "${work}/run-ticket.out")
  echo '[]' > "${work}/run-sessions.json"
  cat > "${work}/run-start.sh" <<EOF
echo "\$1" >> "${work}/run-started"
cat > "${work}/run-prompt"
echo "[{\\"ticket\\":\\"\$1\\",\\"id\\":\\"smoke\\",\\"state\\":\\"working\\",\\"status\\":\\"idle\\",\\"pid\\":$$}]" > "${work}/run-sessions.json"
EOF
  cat > "${work}/dispatch-start.edn" <<EOF
{:mode :run :interval "PT1S" :state-dir "${work}/dispatch-start"
 :list ["cat" "${work}/run-sessions.json"] :end ["false" "{ticket}"]
 :start ["sh" "${work}/run-start.sh" "{ticket}"] :readings ["echo" "{\"cap\":1}"]
 :prompt {:start "{title} {why} {explain} {status}" :wake "{ticket}"}}
EOF
  "${bin}" dispatch run --role worker --config "${work}/dispatch-start.edn" --actor smoke \
    > "${work}/dispatch-start.out" 2>&1 &
  dispatch_pid=$!
  pids="${pids} ${dispatch_pid}"
  start_status() { "${bin}" dispatch status --role worker --config "${work}/dispatch-start.edn" --format json; }
  # the session is idle, so only its mark keeps the next looks from waking it
  started_saw() { start_status | grep '"outcome":"started"' | grep -q '"verdict":"ended-turn"'; }
  if wait_on "${dispatch_pid}" 120 started_saw && sleep 3 && started_saw \
     && [ "$(cat "${work}/run-started")" = "${tid}" ] && grep -q "smoke turn" "${work}/run-prompt"; then
    ok "dispatch: run starts the ticket the signed policy names, once, with its prompt on stdin"
  else
    start_status > "${work}/dispatch-start-status.out" 2>&1 || true
    fail "dispatch: run in :mode :run" "${work}/dispatch-start.out" "${work}/dispatch-start-status.out" "${work}/run-prompt"
  fi
  kill "${dispatch_pid}" 2>/dev/null || true
  wait "${dispatch_pid}" 2>/dev/null || true
else
  fail "dispatch: no policy in force for :mode :run" "${work}/run-policy.out" "${work}/run-ticket.out" "${work}/run-set.out"
fi

# ------------------------------------------------------------- two binaries

# The CLI and the server name one build, which carries its commit and the
# digest of the kernel it derives with; the server checks that before it
# starts a tik child.
if "${bin}" version --edn > "${work}/version-cli.edn" 2>&1 \
   && "${server}" version --edn > "${work}/version-server.edn" 2>&1 \
   && grep -q ':kernel "sha256-' "${work}/version-cli.edn" \
   && cmp -s "${work}/version-cli.edn" "${work}/version-server.edn"; then
  ok "version --edn: the CLI and the server name one build and kernel"
else
  fail "version --edn" "${work}/version-cli.edn" "${work}/version-server.edn"
fi
if [ "${server}" != "${bin}" ]; then
  if "${server}" ls > "${work}/server-ls.out" 2>&1; then
    fail "tik-server ran the CLI verb ls" "${work}/server-ls.out"
  elif grep -q 'the tik CLI runs it' "${work}/server-ls.out"; then
    ok "tik-server refuses a CLI verb and names the CLI"
  else
    fail "tik-server ls: no pointer to the CLI" "${work}/server-ls.out"
  fi
  # A server verb given to the CLI still runs, through tik-server, for one
  # deprecation period; help exits 0 there.
  if "${bin}" serve --help > "${work}/shim.out" 2> "${work}/shim.err" \
     && grep -q 'moved to tik-server' "${work}/shim.err" \
     && grep -q 'tik-server webhook github' "${work}/shim.out"; then
    ok "tik serve runs through tik-server and says so"
  else
    fail "tik serve did not reach tik-server" "${work}/shim.err" "${work}/shim.out"
  fi
fi

# ------------------------------------------------------------- deep EDN

# The EDN reader recurses per collection and per prefix (tag, ##, discard,
# metadata, namespaced map); a chain of any of them past the depth limit
# must be refused as too deep, not overflow the native stack.
chain() { yes "$1" | head -n 200000 | tr -d '\n'; printf '%s' "$2"; }
deep_ok=0
for kind in vector discard meta tag symbolic nsmap comment; do
  f="${work}/deep-${kind}.edn"
  case "${kind}" in
    vector) chain '[' '1' > "${f}" ;;
    discard) chain '#_ ' '{}' > "${f}" ;;
    meta) chain '^:a ' '{}' > "${f}" ;;
    tag) chain '#inst ' '{}' > "${f}" ;;
    symbolic) chain '## ' 'Inf' > "${f}" ;;
    nsmap) chain '#:a{:b ' '1' > "${f}" ;;
    comment) { printf ';"\n'; chain '[' '1'; } > "${f}" ;;
  esac
  if "${bin}" lint "${f}" > "${f}.out" 2>&1; then
    deep_ok=1
    fail "deep EDN: lint accepted the ${kind} chain" "${f}.out"
  elif ! grep -q 'nesting too deep' "${f}.out" || grep -q 'bug in tik' "${f}.out"; then
    deep_ok=1
    fail "deep EDN: the ${kind} chain was not refused as too deep" "${f}.out"
  fi
done
[ "${deep_ok}" -eq 0 ] && ok "deep EDN: every chain past the depth limit is refused as too deep"

# A tag no reader names is refused by name, before its depth is measured.
f="${work}/deep-unknown-tag.edn"
chain '#foo ' '{}' > "${f}"
if ! "${bin}" lint "${f}" > "${f}.out" 2>&1 \
  && grep -q 'no reader is given' "${f}.out" && ! grep -q 'bug in tik' "${f}.out"; then
  ok "deep EDN: a chain of a tag no reader names is refused by name"
else
  fail "deep EDN: the unknown tag chain was not refused by name" "${f}.out"
fi

# ------------------------------------------------------------- the fakes

# exec, so the pid below is babashka's own and cleanup stops it.
(cd "${work}" && exec bb "${repo}/dev/native-smoke/fakes.clj" "${work}/ports.edn" \
  "${work}/requests.log") > "${work}/fakes.out" 2>&1 &
fakes_pid=$!
pids="${pids} ${fakes_pid}"
if ! wait_on "${fakes_pid}" 60 test -s "${work}/ports.edn"; then
  fail "the fake remotes did not start" "${work}/fakes.out"
  exit 1
fi
http_port=$(bbx -e "(print (:http (clojure.edn/read-string (slurp \"${work}/ports.edn\"))))")
imap_port=$(bbx -e "(print (:imap (clojure.edn/read-string (slurp \"${work}/ports.edn\"))))")
fake="http://127.0.0.1:${http_port}"

# Most secrets arrive through a {:command …} spec, as the local bridge
# configs fetch theirs from a password manager, so resolving one starts a
# process from inside the binary. The Redmine key is a systemd credential,
# the way a unit with LoadCredential= hands one over.
mkdir -p "${work}/credentials"
printf 'rm-smoke-key\n' > "${work}/credentials/redmine-key"
chmod 400 "${work}/credentials/redmine-key"
export CREDENTIALS_DIRECTORY="${work}/credentials"

# `ssh` for the GitLab :tunnel is a loopback forwarder.
mkdir -p "${work}/bin"
cat > "${work}/bin/ssh" <<EOF
#!/bin/sh
cd "${work}" && exec bb "${repo}/dev/native-smoke/fake-ssh.clj" "\$@"
EOF
chmod +x "${work}/bin/ssh"
export FAKE_SSH_LOG="${work}/requests.log"
cat > "${work}/github.edn" <<EOF
{:repos ["acme/widgets"] :api "${fake}/github" :actor "bridge"
 :token {:command "printf %s gh-smoke-token"} :actions {:lookback "P14D"}}
EOF
cat > "${work}/gitlab.edn" <<EOF
{:url "${fake}/gitlab" :projects ["acme/widgets"] :actor "bridge"
 :token {:command ["printf" "%s" "gl-smoke-token"]} :pipelines {:lookback "P14D"}}
EOF
cat > "${work}/gitlab-tunnel.edn" <<EOF
{:url "https://gitlab.invalid/gitlab" :projects ["acme/widgets"] :actor "bridge"
 :tunnel {:ssh "smoke@gitlab.invalid" :target "127.0.0.1:${http_port}"}
 :token {:command "printf %s gl-smoke-token"} :pipelines {:lookback "P14D"}}
EOF
cat > "${work}/redmine.edn" <<EOF
{:url "${fake}/redmine" :actor "bridge" :key {:credential "redmine-key"}
 :query {:assigned_to_id "me"} :users {11 "smoke"}}
EOF
cat > "${work}/odoo.edn" <<EOF
{:url "${fake}/odoo" :db "smoke" :actor "bridge" :process :odoo-task
 :user {:command "printf %s smoke@example.org"}
 :password {:command "printf %s odoo-smoke-pw"}
 :closed-stages ["Done"] :users {45 "smoke"}}
EOF
cat > "${work}/imap.edn" <<EOF
{:imap {:host "127.0.0.1" :port ${imap_port} :tls false
        :user "desk@example.org" :password {:command "printf %s imap-smoke-pw"}}
 :process :track :default-actor "bridge"}
EOF

# ------------------------------------------------------------- bridges

# sweep <bridge> <args…>: one sweep mints at least one ticket, and a
# second sweep over the unchanged remote writes nothing.
sweep() {
  name=$1; shift
  out="${work}/${name}.out"
  if ! as_bridge bridge "$@" > "${out}" 2>&1; then
    fail "bridge ${name}: the sweep exited non-zero" "${out}" "${work}/requests.log"
    return 0
  fi
  if ! grep -q "new ticket" "${out}"; then
    fail "bridge ${name}: the sweep minted no ticket" "${out}" "${work}/requests.log"
    return 0
  fi
  if ! as_bridge bridge "$@" > "${out}.again" 2>&1; then
    fail "bridge ${name}: the second sweep exited non-zero" "${out}.again"
    return 0
  fi
  if grep -q "new ticket\|event(s) ->" "${out}.again"; then
    fail "bridge ${name}: a second sweep over the same remote wrote again" "${out}.again"
    return 0
  fi
  short=$(grep -m1 -o 'new ticket [0-9a-f]*' "${out}" | cut -d' ' -f3)
  if ! "${bin}" status "${short}" > "${out}.status" 2>&1 \
     || ! grep -q '^stage: *[a-z]' "${out}.status"; then
    fail "bridge ${name}: ticket ${short} derives no stage" "${out}.status"
    return 0
  fi
  ok "bridge ${name}: ticket ${short} at $(sed -n 's/^stage: *\([^ ]*\).*/\1/p' "${out}.status")"
}

sweep github github --config "${work}/github.edn"
sweep gitlab gitlab --config "${work}/gitlab.edn"
PATH="${work}/bin:${PATH}" sweep gitlab-tunnel gitlab --config "${work}/gitlab-tunnel.edn"
sweep redmine redmine --config "${work}/redmine.edn"
sweep odoo odoo --config "${work}/odoo.edn"
sweep imap imap --config "${work}/imap.edn"

# Composite keys: deriving the public key expands the ML-DSA-87 seed on
# briko.composite's backend, which the native image reaches only when
# tik.main requires briko.composite.bc; without it the binary fails here
# with "Could not locate briko/composite/bc__init.class". babashka signs
# through openssl, which needs ML-DSA-87 (3.5 or later) for this check;
# only that backend may skip it, so a native binary always runs it.
if "${bin}" key generate "${work}/composite_key" > "${work}/composite.pub" 2> "${work}/composite.err"; then
  if [ "$(file_mode "${work}/composite_key")" != 600 ]; then
    fail "key generate: the key file is not rw-------" "${work}/composite.err"
  elif ! grep -q '^mldsa87-p384 [A-Za-z0-9+/]*=*$' "${work}/composite.pub"; then
    fail "key generate: no mldsa87-p384 public key line" "${work}/composite.pub" "${work}/composite.err"
  elif ! "${bin}" key public "${work}/composite_key" > "${work}/composite.again" 2> "${work}/composite.err" \
       || ! cmp -s "${work}/composite.pub" "${work}/composite.again"; then
    fail "key public: the public key read back differs" "${work}/composite.again" "${work}/composite.err"
  elif "${bin}" key public --key "${work}/bridge_key" > /dev/null 2> "${work}/composite.ssh" \
       || ! grep -q "OpenSSH private key (ssh-ed25519)" "${work}/composite.ssh"; then
    fail "key public: an OpenSSH key was not refused" "${work}/composite.ssh"
  else
    ok "key: a composite key generated, read back, and an OpenSSH key refused"
  fi
elif grep -q "ML-DSA-87 backend openssl failed" "${work}/composite.err" \
     && ! openssl list -signature-algorithms 2>/dev/null | grep -q ML-DSA-87; then
  echo "skip key: this openssl has no ML-DSA-87 for babashka's composite keys"
else
  fail "key generate: no composite key" "${work}/composite.err"
fi

# A pimdir store built from the vendored storage-v1 schema holding one
# message under its BLAKE3 name, computed once and written here, since
# neither sh nor python's standard library speaks BLAKE3. babashka has
# no SQLite driver, so a tik run through bb says so and the check is
# skipped; the binary must read the store.
pimdir="${work}/pimdir"
pimdir_name=eyyk6djo3lxstnhn5dfw3rj2k6gpja6zdu2rjwb7ym3xdrljkp4a
mkdir -p "${pimdir}/objects/ey"
chmod 700 "${pimdir}" "${pimdir}/objects" "${pimdir}/objects/ey"
printf 'From: smoke@example.org\r\nSubject: pimdir smoke\r\nDate: Wed, 02 Dec 2026 10:00:00 +0000\r\nMessage-ID: <pimdir-smoke@example.org>\r\n\r\nPlease help.\r\n' \
  > "${pimdir}/objects/ey/${pimdir_name}"
if python3 - "${pimdir}" "${pimdir_name}" test/pimdir/0001_init.sql > "${work}/pimdir-fixture.out" 2>&1 <<'EOF'
import os, sqlite3, sys
root, name, schema = sys.argv[1], sys.argv[2], sys.argv[3]
db = os.path.join(root, "pimdir.db")
c = sqlite3.connect(db)
c.executescript(open(schema).read())
c.execute("PRAGMA user_version = 1")
c.execute("INSERT INTO store_meta (id, format_version, version, read_version, produce_version,"
          " store_id, incarnation, hash_algo, created_at, derivation)"
          " VALUES (1, 'storage-v1', 1, 1, 1, '0123456789abcdef0123456789abcdef', 1, 'blake3',"
          " strftime('%Y-%m-%dT%H:%M:%fZ','now'), 3)")
c.execute("INSERT INTO collections (id, account, kind, name) VALUES ('smoke/INBOX', 'smoke', 'message/rfc822', 'INBOX')")
c.execute("INSERT INTO objects (hash, size, refcount) VALUES (?, 143, 1)", (name,))
c.execute("INSERT INTO items (collection, link_id, seq, object, level)"
          " VALUES ('smoke/INBOX', 'pimdir-smoke@example.org', 1, (SELECT id FROM objects WHERE hash = ?), 2)", (name,))
c.commit()
c.close()
os.chmod(db, 0o600)
EOF
then
  cat > "${work}/pimdir.edn" <<EOF
{:pimdir {:root "${pimdir}" :account "smoke" :collections ["smoke/INBOX"]
          :since "2026-01-01T00:00:00Z"}
 :process :track :default-actor "bridge"}
EOF
  if as_bridge bridge pimdir --config "${work}/pimdir.edn" > "${work}/pimdir.probe" 2>&1 \
     || ! grep -q "needs the tik binary or the JVM" "${work}/pimdir.probe"; then
    # the probe sweep already ingested; a fresh cursor makes the shared
    # sweep check see a first sweep again, and the ticket a duplicate
    rm -rf "${XDG_STATE_HOME}/tik/bridge-pimdir"
    sweep_dup() {
      if ! grep -q "new ticket" "${work}/pimdir.probe"; then
        fail "bridge pimdir: the first sweep minted no ticket" "${work}/pimdir.probe"
      elif ! as_bridge bridge pimdir --config "${work}/pimdir.edn" > "${work}/pimdir.out" 2>&1; then
        fail "bridge pimdir: a full sweep without a cursor exited non-zero" "${work}/pimdir.out"
      elif ! grep -q ":dup 1" "${work}/pimdir.out"; then
        fail "bridge pimdir: a full sweep without a cursor wrote again" "${work}/pimdir.out"
      elif ! as_bridge bridge pimdir --config "${work}/pimdir.edn" > "${work}/pimdir.again" 2>&1 \
           || ! grep -q "delta sweep, 0 item(s)" "${work}/pimdir.again"; then
        fail "bridge pimdir: a second sweep did not follow the change feed" "${work}/pimdir.again"
      else
        ok "bridge pimdir: one ticket, a duplicate on a full re-read, an empty delta"
      fi
    }
    sweep_dup
  else
    echo "skip bridge pimdir: this tik has no SQLite driver (babashka)"
  fi
else
  fail "bridge pimdir: python3 could not build the fixture store" "${work}/pimdir-fixture.out"
fi


for remote in github gitlab redmine odoo; do
  if ! grep -q "^http [A-Z]* /${remote}/.* 200$" "${work}/requests.log"; then
    fail "the ${remote} fake answered no request with 200" "${work}/requests.log"
  fi
done
if ! grep -q "^ssh -L 127.0.0.1:[0-9]*:127.0.0.1:${http_port} smoke@gitlab.invalid" "${work}/requests.log"; then
  fail "the GitLab tunnel never started ssh" "${work}/requests.log"
fi
if ! grep -q "^imap UID FETCH" "${work}/requests.log"; then
  fail "the IMAP fake served no message" "${work}/requests.log"
fi

if "${bin}" ls --all --edn > "${work}/ls.edn" 2>&1 \
   && [ "$(grep -o ':id ' "${work}/ls.edn" | wc -l)" -ge 6 ]; then
  ok "ls lists the tickets the bridges minted"
else
  fail "ls does not list the minted tickets" "${work}/ls.edn"
fi

# ------------------------------------------------------------- git commit

# A bridge config with a :git block commits what the sweep wrote, under
# the store's lock in the git directory: held by flock(1) where the PATH
# holds it, and in-process where it does not, as on macOS. Each variant
# sweeps once while another process holds the lock, which must defer the
# commit, and once more after the holder is gone, which must commit the
# files the first sweep left pending. A blob the sweep stores beside a
# ticket is written outside the store's recorded writes, so no bridge
# commit names it, and the checks leave tickets/*/blobs/ out.
git_store() {
  s="${work}/$1"
  mkdir -p "${s}/processes"
  (cd "${s}" && "${bin}" init) > "${s}.init" 2>&1 || return 1
  cp processes/ci-failure.edn "${s}/processes/"
  cp "${store}/actors" "${store}/roles.edn" "${store}/definitions.edn" "${s}/"
  printf '/tik.db*\n' > "${s}/.gitignore"
  git -C "${s}" init -q
  git -C "${s}" checkout -q -b main
  git -C "${s}" add -A
  git -C "${s}" commit -q -m "the store" >> "${s}.init" 2>&1
}

# hold_lock <kind> <file>: start a process holding the lock on <file>,
# true once it holds it. flock takes flock(2), bb a JVM file lock (fcntl),
# perl flock(2) through Perl's own call. The holder lets go once
# release_lock creates the release file and removes the held file after
# it did; it never keeps this script's output open. A kill would not do:
# bb is often a wrapper script whose child keeps the lock.
hold_lock() {
  rm -f "${work}/held" "${work}/release"
  case "$1" in
    flock) sh -c 'exec 8> "$1" && flock 8 && touch "$2" && while [ ! -e "$3" ]; do sleep 0.1; done && exec 8>&- && rm -f "$2"' \
             sh "$2" "${work}/held" "${work}/release" > /dev/null 2>&1 & ;;
    bb) bbx -e "(let [ch (java.nio.channels.FileChannel/open (.toPath (java.io.File. \"$2\")) (into-array java.nio.file.OpenOption [java.nio.file.StandardOpenOption/CREATE java.nio.file.StandardOpenOption/WRITE]))] (when (.tryLock ch) (spit \"${work}/held\" \"\") (while (not (.exists (java.io.File. \"${work}/release\"))) (Thread/sleep 100)) (.close ch) (.delete (java.io.File. \"${work}/held\"))))" > /dev/null 2>&1 & ;;
    perl) perl -e 'use Fcntl qw(:DEFAULT :flock); sysopen(my $f, $ARGV[0], O_RDWR|O_CREAT) or die; flock($f, LOCK_EX) or die; open(my $h, ">", $ARGV[1]); close $h; select(undef, undef, undef, 0.1) until -e $ARGV[2]; close $f; unlink $ARGV[1]' \
            "$2" "${work}/held" "${work}/release" > /dev/null 2>&1 & ;;
  esac
  wait_on $! 60 test -e "${work}/held"
}

# release_lock: let the holder go and wait until it has.
release_lock() {
  touch "${work}/release"
  wait_for 30 test ! -e "${work}/held"
}

# commit_variant <name> <holder kind> [PATH]: the deferred and the
# committed sweep on a fresh store, with the lock first held by <holder kind>.
commit_variant() {
  name=$1; kind=$2; path=${3:-${PATH}}
  out="${work}/commit-${name}"
  if ! git_store "gstore-${name}"; then
    fail "git commit ${name}: no git-backed store" "${work}/gstore-${name}.init"
    return 0
  fi
  s="${work}/gstore-${name}"
  cat > "${out}.edn" <<CFG
{:repos ["acme/widgets"] :api "${fake}/github" :actor "bridge"
 :token {:command "printf %s gh-smoke-token"} :actions {:lookback "P14D"}
 :git {:lock "tik-bridge.lock" :lock-timeout 1}}
CFG
  if ! hold_lock "${kind}" "${s}/.git/tik-bridge.lock"; then
    fail "git commit ${name}: ${kind} could not take the lock"
    return 0
  fi
  held_exit=0
  PATH="${path}" TIK_ROOT="${s}" as_bridge bridge github --config "${out}.edn" > "${out}.held" 2>&1 \
    || held_exit=$?
  if ! release_lock; then
    fail "git commit ${name}: ${kind} did not let go of the lock"
    return 0
  fi
  if [ "${held_exit}" -ne 0 ] || ! grep -q '^git: commit deferred: the lock .* was not free within 1 s' "${out}.held"; then
    fail "git commit ${name}: a sweep did not defer while ${kind} held the lock" "${out}.held"
    return 0
  fi
  if [ "$(git -C "${s}" rev-list --count HEAD)" != 1 ]; then
    fail "git commit ${name}: a sweep committed while ${kind} held the lock" "${out}.held"
    return 0
  fi
  if ! PATH="${path}" TIK_ROOT="${s}" as_bridge bridge github --config "${out}.edn" > "${out}.free" 2>&1 \
     || ! grep -q '^git: committed [1-9][0-9]* file(s) of bridge github' "${out}.free" \
     || [ "$(git -C "${s}" rev-list --count HEAD)" != 2 ] \
     || git -C "${s}" status --porcelain -- tickets | grep -v -q '/blobs/'; then
    { git -C "${s}" log --oneline; git -C "${s}" status --porcelain; } > "${out}.git" 2>&1
    fail "git commit ${name}: the sweep after ${kind} let go did not commit the pending files" "${out}.free" "${out}.git"
    return 0
  fi
  ok "git commit ${name}: deferred while ${kind} held the lock, committed once it was free"
}

(
  # The commits are made by this script's git identity alone: no host
  # config, so no signing and no hooks.
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  export GIT_AUTHOR_NAME=smoke GIT_AUTHOR_EMAIL=smoke@example.org
  export GIT_COMMITTER_NAME=smoke GIT_COMMITTER_EMAIL=smoke@example.org
  if command -v flock > /dev/null 2>&1; then
    commit_variant flock flock
    # The same binary on a PATH without flock takes the in-process lock,
    # which a JVM file lock in another process excludes.
    noflock="${work}/noflock-bin"
    mkdir -p "${noflock}"
    for d in $(printf '%s' "${PATH}" | tr ':' ' '); do
      for f in "${d}"/*; do
        b=$(basename "${f}")
        [ "${b}" = flock ] || [ -e "${noflock}/${b}" ] || [ ! -x "${f}" ] || ln -s "${f}" "${noflock}/${b}"
      done
    done
    commit_variant in-process bb "${noflock}"
  else
    commit_variant in-process bb
  fi
  # On macOS flock(2) and fcntl locks exclude each other, so the
  # in-process lock also waits for a shell script holding flock(2).
  if [ "$(uname -s)" = Darwin ] && ! command -v flock > /dev/null 2>&1; then
    commit_variant in-process-vs-flock2 perl
  fi
  echo "${failures}" > "${work}/commit-failures"
)
failures=$(cat "${work}/commit-failures" 2>/dev/null || echo $((failures + 1)))

# ------------------------------------------------------------- TLS

# Every real remote speaks HTTPS. openssl s_server answers with a
# self-signed certificate: the binary must refuse it with its default trust
# store, and complete the handshake once -Djavax.net.ssl.trustStore names a
# store holding it, which then fails only on the HTML s_server returns.
if command -v keytool >/dev/null 2>&1; then
  tls_port=$(free_port)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -keyout "${work}/tls.key" -out "${work}/tls.crt" -subj /CN=127.0.0.1 \
    -addext subjectAltName=IP:127.0.0.1 >/dev/null 2>&1
  keytool -importcert -noprompt -alias smoke -file "${work}/tls.crt" \
    -keystore "${work}/trust.p12" -storetype PKCS12 -storepass smoke-trust >/dev/null 2>&1
  openssl s_server -quiet -www -accept "${tls_port}" \
    -cert "${work}/tls.crt" -key "${work}/tls.key" > "${work}/tls-server.out" 2>&1 &
  pids="${pids} $!"
  cat > "${work}/redmine-tls.edn" <<EOF
{:url "https://127.0.0.1:${tls_port}" :actor "bridge" :key "k"}
EOF
  if wait_for 30 curl -sk -o /dev/null "https://127.0.0.1:${tls_port}/"; then
    as_bridge bridge redmine --config "${work}/redmine-tls.edn" > "${work}/tls-untrusted.out" 2>&1 || true
    as_bridge -Djavax.net.ssl.trustStore="${work}/trust.p12" -Djavax.net.ssl.trustStorePassword=smoke-trust \
      bridge redmine --config "${work}/redmine-tls.edn" > "${work}/tls-trusted.out" 2>&1 || true
    if grep -q "unreachable at https://127.0.0.1:${tls_port}: SSLHandshakeException" "${work}/tls-untrusted.out" \
       && grep -q "Redmine API returned non-JSON" "${work}/tls-trusted.out"; then
      ok "TLS: an untrusted certificate is refused, a trusted one completes the handshake"
    else
      fail "TLS" "${work}/tls-untrusted.out" "${work}/tls-trusted.out" "${work}/tls-server.out"
    fi
  else
    fail "TLS: openssl s_server did not listen" "${work}/tls-server.out"
  fi
else
  fail "TLS: keytool is not on PATH"
fi

# ------------------------------------------------------------- serve

port=$(free_port)
openssl rand -hex 32 > "${work}/mcp-token"
chmod 600 "${work}/mcp-token"
TIK_ACTOR=smoke TIK_KEY="${work}/smoke_ckey" "${server}" serve --host 127.0.0.1 --port "${port}" \
  --mcp-token-file "${work}/mcp-token" --surfaces http,mcp > "${work}/serve.out" 2>&1 &
serve_pid=$!
pids="${pids} ${serve_pid}"
base="http://127.0.0.1:${port}"
token=$(cat "${work}/mcp-token")
if wait_on "${serve_pid}" 30 curl -fsS -o /dev/null "${base}/"; then
  if curl -fsS "${base}/tickets.edn" > "${work}/tickets.edn" && grep -q ':id' "${work}/tickets.edn"; then
    ok "serve: the board and /tickets.edn answer"
  else
    fail "serve: /tickets.edn" "${work}/tickets.edn" "${work}/serve.out"
  fi

  code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${base}/mcp" \
    -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}')
  if [ "${code}" = "401" ]; then
    ok "serve: /mcp refuses a request without the bearer token"
  else
    fail "serve: /mcp answered ${code} without a token"
  fi

  mcp() {
    curl -fsS -X POST "${base}/mcp" -H 'Content-Type: application/json' \
      -H "Authorization: Bearer ${token}" "$@"
  }
  legacy_init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}'
  legacy_call='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tik_board","arguments":{}}}'
  # a legacy client names the session initialize opened on every later request
  if mcp -D "${work}/mcp-init.headers" -d "${legacy_init}" > "${work}/mcp-init.json" \
     && jq -e '.result.serverInfo.name' "${work}/mcp-init.json" >/dev/null \
     && session=$(tr -d '\r' < "${work}/mcp-init.headers" | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: //p') \
     && [ -n "${session}" ] \
     && mcp -H "Mcp-Session-Id: ${session}" -d "${legacy_call}" > "${work}/mcp-board.json" \
     && jq -e '.result.content[0].text | fromjson | length >= 6' "${work}/mcp-board.json" >/dev/null; then
    ok "serve: MCP initialize and tools/call tik_board (legacy era)"
  else
    fail "serve: MCP legacy era" "${work}/mcp-init.json" "${work}/mcp-board.json" "${work}/serve.out"
  fi

  meta='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}'
  if mcp -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' \
       -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{${meta}}}" \
       > "${work}/mcp-discover.json" \
     && jq -e '.result.supportedVersions | index("2026-07-28")' "${work}/mcp-discover.json" >/dev/null \
     && mcp -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/call' -H 'Mcp-Name: tik_board' \
       -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"tik_board\",\"arguments\":{},${meta}}}" \
       > "${work}/mcp-board2.json" \
     && jq -e '.result.content[0].text | fromjson | length >= 6' "${work}/mcp-board2.json" >/dev/null \
     && mcp -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: skills/list' \
       -d "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"skills/list\",\"params\":{${meta}}}" \
       > "${work}/mcp-skills.json" \
     && jq -e '.result.skills[0].resources | length >= 1' "${work}/mcp-skills.json" >/dev/null; then
    ok "serve: MCP server/discover, tools/call tik_board and skills/list (2026-07-28)"
  else
    fail "serve: MCP modern era" "${work}/mcp-discover.json" "${work}/mcp-board2.json" \
      "${work}/mcp-skills.json" "${work}/serve.out"
  fi
else
  fail "serve: nothing answered on ${base}" "${work}/serve.out"
fi

# ------------------------------------------------------- the HTTP front end

# The native server answers hostile clients through Jetty (ADR 0056); a
# babashka wrapper runs http-kit, which dev/http-front-end-probe.sh bb
# describes, so only a binary runs the probes. The timing probes take
# minutes and run in that script alone.
if [ "$(head -c 2 "${server}")" = "#!" ]; then
  echo "skip the HTTP front end: ${server} is a script, not a native binary"
elif PROBES="trailer-smuggling keep-alive header-flood quadratic-header unauthenticated-length
past-every-limit unauthenticated-small unauthenticated-chunked authenticated-past-small
slow-clients accept-loop" sh dev/http-front-end-probe.sh "${server}" > "${work}/front-end.out" 2>&1; then
  ok "serve: the HTTP front end refuses every hostile client it is probed with"
else
  fail "serve: the HTTP front end" "${work}/front-end.out"
fi

# ------------------------------------------------------------- backend

cat > "${store}/pipelines.edn" <<EOF
{:pipelines [{:id :redmine :every "PT1H" :as "bridge"
              :run ["bridge" "redmine" "--config" "${work}/redmine.edn"]}]}
EOF
TIK_KEY="${work}/bridge_ckey" "${server}" backend > "${work}/backend.out" 2>&1 &
backend_pid=$!
pids="${pids} ${backend_pid}"
if wait_on "${backend_pid}" 60 grep -q '^\[redmine\] bridge redmine .* -> ok' "${work}/backend.out"; then
  ok "backend: the scheduled redmine sweep ran as bridge"
else
  fail "backend: the scheduled pipeline did not report ok" "${work}/backend.out"
fi
kill "${backend_pid}" 2>/dev/null || true

# ------------------------------------------------------------- notify

sock="${XDG_RUNTIME_DIR}/tik/notify.sock"
cat > "${work}/notify.edn" <<EOF
{:stores {"smoke" "${store}"} :socket "${sock}" :window "PT1S"}
EOF
"${server}" notify --config "${work}/notify.edn" > "${work}/notify.out" 2>&1 &
notify_pid=$!
pids="${pids} ${notify_pid}"
if wait_on "${notify_pid}" 30 test -S "${sock}"; then
  "${server}" notify watch --socket "${sock}" --store smoke > "${work}/watch.out" 2>"${work}/watch.err" &
  watch_pid=$!
  pids="${pids} ${watch_pid}"
  sleep 2
  id=$(as_smoke new track --title "a hint for the smoke test" 2>/dev/null | head -n 1)
  as_smoke set "${id}" 'outcome="shipped"' > "${work}/set.out" 2>&1 || true
  if wait_on "${watch_pid}" 30 grep -q "\"ticket\":\"${id}\"" "${work}/watch.out"; then
    ok "notify: notify watch received the hint for ${id}"
  else
    fail "notify: no hint reached notify watch" "${work}/notify.out" "${work}/watch.out" \
      "${work}/watch.err" "${work}/set.out"
  fi
else
  fail "notify: the socket never appeared" "${work}/notify.out"
fi

# The channel reads stdin within 1 MiB: an over-long line answers -32700
# and the next line is still read; the legacy handshake stays. No
# notifications/initialized is sent, so nothing subscribes.
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"server/discover"}'
  head -c 2097152 /dev/zero | tr '\0' x
  printf '\n%s\n' '{"jsonrpc":"2.0","id":3,"method":"ping"}'
} | "${server}" notify channel --socket "${sock}" --store smoke > "${work}/channel.out" 2>"${work}/channel.err" || true
if jq -s -e 'length == 4
             and .[0].result.capabilities.experimental["claude/channel"] == {}
             and .[1].error.code == -32601
             and .[2].error.code == -32700 and .[2].id == null and .[2].error.data.rule == "too-large"
             and .[3].id == 3 and .[3].result == {}' "${work}/channel.out" >/dev/null; then
  ok "notify: notify channel answered an over-long line with -32700 and read the next"
else
  fail "notify: notify channel did not bound its stdin" "${work}/channel.out" "${work}/channel.err"
fi

# ------------------------------------------------------------- multi-store backend

# A multi-store backend refuses the store variables and the bridges' secret
# variables in its environment, and labels its lines for the journal when
# JOURNAL_STREAM says it writes to one; none of them belong to this script.
# Only ever started with &: exec makes $! the backend itself, so cleanup's
# kill reaches it instead of the subshell around it.
backend_env() {
  exec env -u TIK_ROOT -u TIK_KEY -u TIK_ACTOR -u TIK_PQ_KEY -u JOURNAL_STREAM \
    -u GITHUB_TOKEN -u GITHUB_WEBHOOK_SECRET -u GITLAB_TOKEN -u REDMINE_API_KEY -u ODOO_PASSWORD \
    "${server}" "$@"
}

# One backend serves two stores, each signing with its own key as its own
# claude, each answering MCP on its own path with its own token (ADR 0041).
# Store alpha's key arrives through {:command …} and lands in a private
# runtime file; beta's is a plain path. The backend refuses TIK_ROOT in
# its environment, so it runs without the one this script exports.
for s in alpha beta; do
  mkdir -p "${work}/ms/${s}"
  (cd "${work}/ms/${s}" && "${bin}" init) > "${work}/ms-init-${s}.out" 2>&1 \
    || fail "multi-store: init ${s}" "${work}/ms-init-${s}.out"
  ckey "${work}/ms-${s}-claude"
  {
    cline claude "${work}/ms-${s}-claude"
    echo "smoke namespaces=\"tik-*\" $(cat "${work}/smoke_key.pub")"
    echo "smoke namespaces=\"tik-event,tik-process\" $(cat "${work}/smoke_ckey.pub")"
  } > "${work}/ms/${s}/actors"
  # the maintainer (smoke) publishes track with the composite key granted
  # tik-process, so claude may mint it over MCP
  TIK_ROOT="${work}/ms/${s}" TIK_ACTOR=smoke TIK_KEY="${work}/smoke_ckey" "${bin}" process sign track \
    > "${work}/ms-sign-${s}.out" 2>&1 \
    || fail "multi-store: publish track in ${s}" "${work}/ms-sign-${s}.out"
  TIK_ROOT="${work}/ms/${s}" as_smoke new track --title "seed ${s}" --no-repo > /dev/null 2>&1 || true
  openssl rand -hex 32 > "${work}/ms-${s}-token"
  chmod 600 "${work}/ms-${s}-token"
done
ms_port=$(free_port)
ms_sock="${work}/run/ms/notify.sock"
cat > "${work}/backend.edn" <<EOF
{:stores {:alpha {:root "${work}/ms/alpha" :org "alpha" :actor "claude"
                  :key {:command ["cat" "${work}/ms-alpha-claude"]}
                  :mcp-token-file "${work}/ms-alpha-token"}
          :beta {:root "${work}/ms/beta" :org "beta" :actor "claude"
                 :key "${work}/ms-beta-claude"
                 :mcp-token-file "${work}/ms-beta-token"}}
 :serve {:host "127.0.0.1" :port ${ms_port}}
 :notify {:socket "${ms_sock}" :window "PT1S"}
 :pipelines [{:id :weekly :store :beta :every "PT1H" :jitter "PT0S" :run ["recur" "track"] :period :iso-week}]}
EOF
backend_env backend --config "${work}/backend.edn" > "${work}/ms-backend.out" 2>&1 &
ms_pid=$!
pids="${pids} ${ms_pid}"
ms_base="http://127.0.0.1:${ms_port}"
# ms_mcp <store> <whose token> <json>: prints the HTTP status of a
# 2026-07-28 tools/call of tik_new, which needs no session; the body
# lands in ms-<store>-<whose token>.json
ms_mcp() {
  curl -sS -o "${work}/ms-$1-$2.json" -w '%{http_code}' -X POST "${ms_base}/s/$1/mcp" \
    -H 'Content-Type: application/json' -H "Authorization: Bearer $(cat "${work}/ms-$2-token")" \
    -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/call' -H 'Mcp-Name: tik_new' -d "$3"
}
mint() {
  printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tik_new","arguments":{"process":"track","title":"%s"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' "$1"
}
tickets_in() { find "${work}/ms/$1/tickets" -mindepth 1 -maxdepth 1 -type d | wc -l; }
if wait_on "${ms_pid}" 60 curl -fsS -o /dev/null "${ms_base}/s/alpha/" \
   && grep -q '2 store(s) (alpha, beta)' "${work}/ms-backend.out"; then
  ok "multi-store: one backend serves alpha and beta"
  ms_watch_pid=""
  if wait_on "${ms_pid}" 30 test -S "${ms_sock}"; then
    "${server}" notify watch --socket "${ms_sock}" --store alpha > "${work}/ms-watch.out" 2>"${work}/ms-watch.err" &
    ms_watch_pid=$!
    pids="${pids} ${ms_watch_pid}"
    sleep 2
  fi
  a_code=$(ms_mcp alpha alpha "$(mint 'written to alpha')")
  b_code=$(ms_mcp beta beta "$(mint 'written to beta')")
  fa=$(cfpr "${work}/ms-alpha-claude")
  fb=$(cfpr "${work}/ms-beta-claude")
  if [ "${a_code}" = 200 ] && [ "${b_code}" = 200 ] \
     && jq -e '.result.isError == false' "${work}/ms-alpha-alpha.json" >/dev/null \
     && jq -e '.result.isError == false' "${work}/ms-beta-beta.json" >/dev/null \
     && [ -n "$(find "${work}/ms/alpha" -name "*.csig.${fa}")" ] \
     && [ -n "$(find "${work}/ms/beta" -name "*.csig.${fb}")" ] \
     && [ -z "$(find "${work}/ms/alpha" -name "*.csig.${fb}")" ] \
     && [ -z "$(find "${work}/ms/beta" -name "*.csig.${fa}")" ]; then
    ok "multi-store: MCP writes to each store, each signed with its own store's key only"
  else
    fail "multi-store: MCP writes (alpha ${a_code}, beta ${b_code})" "${work}/ms-alpha-alpha.json" \
      "${work}/ms-beta-beta.json" "${work}/ms-backend.out"
  fi
  before=$(tickets_in beta)
  x_code=$(ms_mcp beta alpha "$(mint 'alpha token on beta')")
  if [ "${x_code}" = 401 ] && [ "$(tickets_in beta)" = "${before}" ]; then
    ok "multi-store: alpha's token cannot write to beta"
  else
    fail "multi-store: a cross-store write answered ${x_code}" "${work}/ms-beta-alpha.json"
  fi
  # a run is a child process, so its line may trail the MCP writes
  wait_on "${ms_pid}" 30 grep -q '^\[beta/weekly\] recur track .* -> ok' "${work}/ms-backend.out" || true
  if TIK_ROOT="${work}/ms/alpha" "${bin}" verify > "${work}/ms-verify-alpha.out" 2>&1 \
     && TIK_ROOT="${work}/ms/beta" "${bin}" verify > "${work}/ms-verify-beta.out" 2>&1 \
     && curl -fsS "${ms_base}/s/alpha/tickets.edn" > "${work}/ms-alpha.edn" \
     && grep -q 'written to alpha' "${work}/ms-alpha.edn" \
     && ! grep -q 'written to beta' "${work}/ms-alpha.edn" \
     && grep -q '^\[beta/weekly\] recur track .* -> ok' "${work}/ms-backend.out"; then
    ok "multi-store: both stores verify, each board shows its own store, beta's pipeline ran in beta"
  else
    fail "multi-store: verify, boards or pipeline" "${work}/ms-verify-alpha.out" "${work}/ms-verify-beta.out" \
      "${work}/ms-alpha.edn" "${work}/ms-backend.out"
  fi
  if [ -n "${ms_watch_pid}" ] && wait_on "${ms_watch_pid}" 30 grep -q '"store":"alpha"' "${work}/ms-watch.out"; then
    ok "notify: the multi-store backend's notifier sent a hint for alpha"
  else
    fail "notify: no hint from the multi-store backend's notifier" "${work}/ms-backend.out" "${work}/ms-watch.out" \
      "${work}/ms-watch.err"
  fi
else
  fail "multi-store: the backend did not serve both stores" "${work}/ms-backend.out"
fi
kill "${ms_pid}" 2>/dev/null || true

# ------------------------------------------------------------- bridge pipelines

# The local estate's shape: bridges and a mailbox as pipelines of one
# multi-store backend, each run a child process signing as its own
# delegate. :slow sweeps a Redmine whose first listing takes 2.5 s every
# second, so its runs would overlap without the guard; :stuck sweeps a
# GitHub that never answers, so its timeout must kill it and the failure
# report must fire; :mail watches an IMAP mailbox over IDLE with DKIM
# required at a pinned verifier, records each new ticket's sender as a
# pseudonym and refuses a blocked sender.
bp="${work}/bp/smoke"
mkdir -p "${bp}"
(cd "${bp}" && "${bin}" init) > "${work}/bp-init.out" 2>&1 || fail "pipelines: init" "${work}/bp-init.out"
ckey "${work}/bp-claude"
ckey "${work}/bp-mail"
{
  cline claude "${work}/bp-claude"
  cline bridge "${work}/bridge_ckey"
  cline mail "${work}/bp-mail"
} > "${bp}/actors"
echo '{:pin :any}' > "${bp}/definitions.edn"
cp "${store}/roles.edn" "${bp}/roles.edn"
for p in ci-failure redmine-issue; do
  mkdir -p "${bp}/processes"
  cp "processes/${p}.edn" "${bp}/processes/"
done
cat > "${bp}/redmine-slow.edn" <<EOF
{:url "${fake}/slow-redmine" :actor "bridge" :key {:credential "redmine-key"}
 :query {:assigned_to_id "me"} :users {11 "smoke"}}
EOF
cat > "${work}/github-stuck.edn" <<EOF
{:repos ["acme/widgets"] :api "${fake}/hang-github" :actor "bridge"
 :token {:command "printf %s gh-smoke-token"} :actions {:lookback "P14D"}}
EOF
cat > "${bp}/processes/mailed-report.edn" <<EOF
{:process/id :mailed-report :process/version 1 :process/guard-vocab 2
 :process/purpose "a report mailed to the smoke desk"
 :process/facts {[:reporter :id] [:re "^hmac-sha256:[0-9a-f]{64}\$"]}
 :process/stages [{:stage/id :reported :guards [[:fact [:reporter :id]]]}]}
EOF
openssl rand -hex 32 > "${work}/reporter.key"
cat > "${bp}/imap.edn" <<EOF
{:dkim {:require true :authserv-id "mx.smoke.test"}
 :default-actor "mail"
 :reporter {:key {:file "${work}/reporter.key"} :table "${work}/reporters"}
 :block {:addresses ["pest@example.org"]}
 :mailboxes [{:id "support-smoke" :process :mailed-report
              :imap {:host "127.0.0.1" :port ${imap_port} :tls false :poll-ms 2000
                     :user "support@smoke.test" :password {:command ["printf" "%s" "support-smoke-pw"]}}}]}
EOF
cat > "${work}/bp-backend.edn" <<EOF
{:stores {:bp {:root "${bp}" :org "smoke" :actor "claude" :key "${work}/bp-claude"}}
 :on-failure {:run ["touch" "${work}/failed-{store}-{pipeline}"]}
 :pipelines [{:id :slow :store :bp :every "PT1S" :jitter "PT0S" :timeout "PT30S" :as "bridge"
              :key "${work}/bridge_ckey" :config "redmine-slow.edn" :run ["bridge" "redmine"]}
             {:id :stuck :store :bp :every "PT1H" :jitter "PT0S" :timeout "PT2S" :as "bridge"
              :key "${work}/bridge_ckey" :config "${work}/github-stuck.edn" :run ["bridge" "github"]}
             {:id :mail :store :bp :watch true :as "mail" :key "${work}/bp-mail"
              :run ["bridge" "imap" "--watch"]}]}
EOF
backend_env backend --config "${work}/bp-backend.edn" > "${work}/bp-backend.out" 2>&1 &
bp_pid=$!
pids="${pids} ${bp_pid}"
slow_runs() { grep -c '^\[bp/slow\] bridge redmine --actor bridge -> ok' "${work}/bp-backend.out"; }
if wait_on "${bp_pid}" 90 sh -c "[ \$(grep -c '^\[bp/slow\] bridge redmine --actor bridge -> ok' '${work}/bp-backend.out') -ge 2 ]" \
   && grep -q '^\[bp/mail\] support-smoke: uid 1: new ticket' "${work}/bp-backend.out"; then
  ok "pipelines: two bridge pipelines and an IMAP watch ran as children of one backend"
else
  fail "pipelines: the bridge pipelines or the mailbox did not run" "${work}/bp-backend.out"
fi
if [ "$(slow_runs)" -ge 2 ] \
   && grep -q '^\[bp/slow\] skipped: the previous run is still running' "${work}/bp-backend.out" \
   && grep -q '^slow-redmine inflight=1' "${work}/requests.log" \
   && ! grep -q '^slow-redmine inflight=[2-9]' "${work}/requests.log"; then
  ok "pipelines: a pipeline whose runs outlast its interval never overlaps itself"
else
  fail "pipelines: overlap" "${work}/bp-backend.out" "${work}/requests.log"
fi
if wait_on "${bp_pid}" 30 test -f "${work}/failed-bp-stuck" \
   && grep -q '^\[bp/stuck\] FAILED: timed out after 2 s and was killed' "${work}/bp-backend.out" \
   && [ ! -f "${work}/failed-bp-slow" ]; then
  ok "pipelines: a run past its timeout is killed and the failure report names it"
else
  fail "pipelines: the timeout or the failure report" "${work}/bp-backend.out"
fi
if wait_on "${bp_pid}" 30 grep -q '^\[bp/mail\] support-smoke: uid 4: new ticket' "${work}/bp-backend.out" \
   && grep -q '^\[bp/mail\] support-smoke: skip uid 2: refusing boss@example.org' "${work}/bp-backend.out" \
   && grep -q '^imap IDLE' "${work}/requests.log"; then
  ok "pipelines: the mailbox took pushed mail over IDLE and refused a verdict from another verifier"
else
  fail "pipelines: the mailbox watch" "${work}/bp-backend.out" "${work}/requests.log"
fi
if grep -q '^\[bp/mail\] support-smoke: uid 1: new ticket [0-9a-f]* from hmac-sha256:[0-9a-f]\{8\}' "${work}/bp-backend.out" \
   && grep -q '^\[bp/mail\] support-smoke: skip uid 3: refusing a blocked sender: address #1 of :block :addresses' "${work}/bp-backend.out" \
   && ! grep -q 'pest@example.org' "${work}/bp-backend.out" \
   && grep -rq 'Please send help' "${bp}" \
   && ! grep -rq 'alice@example.org' "${bp}" \
   && [ "$(file_mode "${work}/reporters")" = 700 ] \
   && (cd "${bp}" && env -u TIK_ROOT "${bin}" reporter stats --table "${work}/reporters") > "${work}/bp-reporters.out" 2>&1 \
   && grep -q '^ *1  hmac-sha256:[0-9a-f]\{64\}  alice@example.org$' "${work}/bp-reporters.out" \
   && grep -q '^ *1  hmac-sha256:[0-9a-f]\{64\}  carol@example.org$' "${work}/bp-reporters.out"; then
  ok "pipelines: the mailbox recorded senders as pseudonyms outside the store and refused a blocked one"
else
  fail "pipelines: the reporter pseudonym or the block list" "${work}/bp-backend.out" "${work}/bp-reporters.out"
fi
kill "${bp_pid}" 2>/dev/null || true

# ------------------------------------------------------------- remote store

# A replica cloned from `serve`'s sync API (ADR 0050): it writes and the
# write reaches the server, a gated actor's write is refused and leaves the
# replica, and a write made offline is submitted by `tik sync`.
rs="${work}/remote-store"
mkdir -p "${rs}"
(cd "${rs}" && env -u TIK_ROOT "${bin}" init) > "${work}/rs-init.out" 2>&1
ckey "${work}/agent_ckey"
{
  cline smoke "${work}/smoke_ckey"
  cline agent "${work}/agent_ckey"
} > "${rs}/actors"
echo '{:pin :any}' > "${rs}/definitions.edn"
echo '{:default :gated :actors {"smoke" :open}}' > "${rs}/write-policy.edn"
rs_id=$(TIK_ROOT="${rs}" as_smoke new track --title "remote" --no-repo --edn 2>"${work}/rs-new.err" \
  | sed -n 's/.*:id "\{0,1\}\([0-9a-f-]\{36\}\).*/\1/p' | head -n 1)
rs_port=$(free_port)
rs_url="http://127.0.0.1:${rs_port}"
TIK_ROOT="${rs}" "${server}" serve --host 127.0.0.1 --port "${rs_port}" --mcp-origin "${rs_url}" \
  --surfaces sync > "${work}/rs-serve.out" 2>&1 &
rs_pid=$!
pids="${pids} ${rs_pid}"
rs_events() { find "${rs}/tickets/${rs_id}/events" -name 'sha256-*.edn' | wc -l | tr -d ' '; }
as_replica() { TIK_ROOT="${work}/replica" TIK_ACTOR=smoke TIK_KEY="${work}/smoke_ckey" "${bin}" "$@"; }
if [ -z "${rs_id}" ]; then
  fail "remote: no ticket was minted in the served store" "${work}/rs-new.err"
elif ! wait_on "${rs_pid}" 30 sh -c "curl -s -o /dev/null -w '%{http_code}' '${rs_url}/v1/heads' | grep -q 401"; then
  fail "remote: the sync API did not answer 401 without an assertion" "${work}/rs-serve.out"
else
  ok "remote: the sync API refuses a request without an assertion"
  if (cd "${work}" && env -u TIK_ROOT TIK_ACTOR=smoke TIK_KEY="${work}/smoke_ckey" \
        "${bin}" clone "${rs_url}" replica --accept-trust) > "${work}/rs-clone.out" 2>&1 \
     && [ -f "${work}/replica/tickets/${rs_id}/events/$(ls "${rs}/tickets/${rs_id}/events" | head -n 1)" ] \
     && grep -q '"actors"' "${work}/replica/remote.edn"; then
    ok "remote: clone pins the trust inputs and pulls the store"
  else
    fail "remote: clone" "${work}/rs-clone.out" "${work}/rs-serve.out"
  fi
  before=$(rs_events)
  if as_replica set "${rs_id}" note=from-the-replica > "${work}/rs-set.out" 2>&1 \
     && [ "$(rs_events)" -eq $((before + 1)) ] \
     && [ -z "$(find "${work}/replica/.tik-outbox" -type f 2>/dev/null)" ]; then
    ok "remote: a write on the replica is submitted when the command returns"
  else
    fail "remote: the write did not reach the server" "${work}/rs-set.out" "${work}/rs-serve.out"
  fi
  (cd "${work}" && env -u TIK_ROOT TIK_ACTOR=agent TIK_KEY="${work}/agent_ckey" \
     "${bin}" clone "${rs_url}" agent-replica --accept-trust) > "${work}/rs-clone2.out" 2>&1 || true
  before=$(rs_events)
  TIK_ROOT="${work}/agent-replica" TIK_ACTOR=agent TIK_KEY="${work}/agent_ckey" \
    "${bin}" set "${rs_id}" note=from-the-agent > "${work}/rs-refused.out" 2>&1 || true
  if [ "$(rs_events)" -eq "${before}" ] \
     && grep -q 'refused' "${work}/rs-refused.out" \
     && TIK_ROOT="${work}/agent-replica" TIK_ACTOR=agent TIK_KEY="${work}/agent_ckey" \
          "${bin}" outbox > "${work}/rs-outbox.out" 2>&1 \
     && grep -q 'REFUSED .*policy/not-admitted' "${work}/rs-outbox.out"; then
    ok "remote: the server refuses a gated actor's write, which leaves the replica with its reason"
  else
    fail "remote: the refusal" "${work}/rs-refused.out" "${work}/rs-outbox.out" "${work}/rs-serve.out"
  fi
  before=$(rs_events)
  if TIK_OFFLINE=1 as_replica set "${rs_id}" note=offline > "${work}/rs-offline.out" 2>&1 \
     && [ "$(rs_events)" -eq "${before}" ] \
     && as_replica outbox > "${work}/rs-pending.out" 2>&1 \
     && grep -q '^2 pending' "${work}/rs-pending.out" \
     && as_replica sync > "${work}/rs-sync.out" 2>&1 \
     && [ "$(rs_events)" -eq $((before + 1)) ] \
     && grep -q ': 2 stored' "${work}/rs-sync.out"; then
    ok "remote: a write made offline waits in the outbox until tik sync submits it"
  else
    fail "remote: offline write and sync" "${work}/rs-offline.out" "${work}/rs-pending.out" "${work}/rs-sync.out"
  fi
  if TIK_ROOT="${rs_url}" TIK_ACTOR=smoke TIK_KEY="${work}/smoke_ckey" \
       "${bin}" ls --all > "${work}/rs-url.out" 2>&1 \
     && grep -q 'remote' "${work}/rs-url.out" \
     && [ -n "$(find "${XDG_STATE_HOME}/tik/remotes/127.0.0.1_${rs_port}" -path "*/_-*/remote.edn" -type f 2>/dev/null)" ]; then
    ok "remote: a URL in TIK_ROOT clones a replica on first use"
  else
    fail "remote: TIK_ROOT as a URL" "${work}/rs-url.out"
  fi
fi
kill "${rs_pid}" 2>/dev/null || true

# ------------------------------------------------------------- SQLite store

# A store in one tik.db: the binary creates it, a server answers from the
# connections it keeps and shows a write another process made at the next
# read, and the migration to files keeps every event and signature.
# babashka has no SQLite driver, so the section is skipped for a tik that
# is a script; a binary without the driver fails it.
ss="${work}/sqlite-store"
mkdir -p "${ss}"
as_sqlite() { TIK_ROOT="${ss}" as_smoke "$@"; }
if [ "$(head -c 2 "${bin}")" = "#!" ]; then
  echo "skip sqlite: ${bin} is a script, not a native binary"
elif (cd "${ss}" && env -u TIK_ROOT "${bin}" init --sqlite) > "${work}/ss-init.out" 2>&1 \
   && [ -f "${ss}/tik.db" ]; then
  ok "sqlite: init --sqlite creates tik.db"
  cline smoke "${work}/smoke_ckey" > "${ss}/actors"
  echo '{:pin :any}' > "${ss}/definitions.edn"
  ss_id=$(as_sqlite new track --title "sqlite" --no-repo --edn 2>"${work}/ss-new.err" \
    | sed -n 's/.*:id "\{0,1\}\([0-9a-f-]\{36\}\).*/\1/p' | head -n 1)
  ss_port=$(free_port)
  ss_url="http://127.0.0.1:${ss_port}"
  mkdir -p "${work}/ss-config/tik"
  echo "{:stores {:sq {:url \"${ss_url}\" :mode :direct :org \"smoke\" :actor \"smoke\" :key \"${work}/smoke_ckey\"}}}" \
    > "${work}/ss-config/tik/stores.edn"
  # ss_served <verb…>: the verb answered by the server on the SQLite store
  ss_served() {
    (cd "${work}/ss-config" && env -u TIK_ROOT -u TIK_KEY -u TIK_ACTOR XDG_CONFIG_HOME="${work}/ss-config" \
       TIK_STORE=sq "${bin}" "$@" < /dev/null)
  }
  if [ -z "${ss_id}" ] || ! as_sqlite set "${ss_id}" note=second > "${work}/ss-set.out" 2>&1; then
    fail "sqlite: two writes" "${work}/ss-new.err" "${work}/ss-set.out"
  else
    TIK_ROOT="${ss}" "${server}" serve --host 127.0.0.1 --port "${ss_port}" --mcp-origin "${ss_url}" \
      --surfaces sync > "${work}/ss-serve.out" 2>&1 &
    ss_pid=$!
    pids="${pids} ${ss_pid}"
    if ! wait_on "${ss_pid}" 30 sh -c "curl -s -o /dev/null -w '%{http_code}' '${ss_url}/v1/heads' | grep -q 401"; then
      fail "sqlite: the server did not come up" "${work}/ss-serve.out"
    elif ss_served status "${ss_id}" > "${work}/ss-before.out" 2>&1 \
         && grep -q 'second' "${work}/ss-before.out" \
         && as_sqlite set "${ss_id}" note=third > "${work}/ss-third.out" 2>&1 \
         && ss_served status "${ss_id}" > "${work}/ss-after.out" 2>&1 \
         && grep -q 'third' "${work}/ss-after.out"; then
      ok "sqlite: a server shows a write of another process at the next status"
    else
      fail "sqlite: status over a SQLite store" "${work}/ss-before.out" "${work}/ss-third.out" \
        "${work}/ss-after.out" "${work}/ss-serve.out"
    fi
    kill "${ss_pid}" 2>/dev/null || true
    wait "${ss_pid}" 2>/dev/null || true
    if as_sqlite store migrate --to file > "${work}/ss-migrate.out" 2>&1 \
       && [ ! -e "${ss}/tik.db" ] \
       && [ "$(find "${ss}/tickets/${ss_id}/events" -name 'sha256-*.edn' | wc -l | tr -d ' ')" -eq 3 ] \
       && as_sqlite verify "${ss_id}" > "${work}/ss-verify.out" 2>&1 \
       && grep -q "signed by smoke" "${work}/ss-verify.out"; then
      ok "sqlite: migrated to files with every event, and verified"
    else
      fail "sqlite: migration to files" "${work}/ss-migrate.out" "${work}/ss-verify.out"
    fi
  fi
else
  fail "sqlite: init --sqlite" "${work}/ss-init.out"
fi

# ------------------------------------------------------------- direct mode

# A registry entry with :mode :direct (ADR 0062): every verb runs against
# the server's v1 API and leaves no file under $XDG_STATE_HOME/tik but the
# empty lock of a checkout it probed in (ADR 0072), and once the server is
# stopped every verb exits 69.
ds="${work}/direct-store"
dstate="${work}/direct-state"
dcfg="${work}/direct-config"
mkdir -p "${ds}/processes" "${dstate}" "${dcfg}/tik" "${dcfg}/ds-repo"
(cd "${ds}" && env -u TIK_ROOT "${bin}" init) > "${work}/ds-init.out" 2>&1
ckey "${work}/witness_ckey"
{
  echo "smoke namespaces=\"tik-event,tik-process\" $(cat "${work}/smoke_ckey.pub")"
  echo "smoke namespaces=\"tik-witness\" $(cat "${work}/witness_ckey.pub")"
} > "${ds}/actors"
echo '{:pin :any}' > "${ds}/definitions.edn"
cp "${repo}/processes/support-request.edn" "${ds}/processes/support-request.edn"
cat > "${ds}/processes/ds-proj.edn" <<'EOF'
{:process/id :ds-proj :process/version 1 :process/guard-vocab 1 :lint {:runbooks :off}
 :process/stages [{:stage/id :tracked :guards []}]}
EOF
echo '{:products {:list ["klimpi" "aro"]}}' > "${ds}/populations.edn"
ds_id=$(TIK_ROOT="${ds}" as_smoke new support-request --title "direct" --no-repo --edn 2>"${work}/ds-new.err" \
  | sed -n 's/.*:id "\{0,1\}\([0-9a-f-]\{36\}\).*/\1/p' | head -n 1)
# a server admits only definitions it has archived, which minting does
for p in ds-proj track; do
  TIK_ROOT="${ds}" as_smoke new "${p}" --title "archives ${p}" --no-repo >> "${work}/ds-archive.out" 2>&1 \
    || fail "direct: the served store archives ${p}" "${work}/ds-archive.out"
done
ds_port=$(free_port)
ds_url="http://127.0.0.1:${ds_port}"
TIK_ROOT="${ds}" "${server}" serve --host 127.0.0.1 --port "${ds_port}" --mcp-origin "${ds_url}" \
  --surfaces sync > "${work}/ds-serve.out" 2>&1 &
ds_pid=$!
pids="${pids} ${ds_pid}"
echo "{:stores {:direct {:url \"${ds_url}\" :mode :direct :org \"smoke\" :actor \"smoke\" :key \"${work}/smoke_ckey\"}}}" \
  > "${dcfg}/tik/stores.edn"
printf 'a log\n' > "${work}/ds-attach.txt"
# as_direct <verb…>: the verb in direct mode, with nothing of the store in TIK_ROOT or the cwd
as_direct() {
  (cd "${dcfg}" && env -u TIK_ROOT -u TIK_KEY -u TIK_ACTOR XDG_STATE_HOME="${dstate}" XDG_CONFIG_HOME="${dcfg}" \
     TIK_STORE=direct "${bin}" "$@" < /dev/null)
}
# The verbs of ADR 0062 section 3, each with the arguments it needs and
# the exit code it ends with while the server runs: support-request admits
# no attestation, so the gated one is refused (3) by the server.
direct_verbs() {
  cat <<EOF
0 ls
0 board
0 next
0 status ${ds_id}
0 explain ${ds_id}
0 log ${ds_id}
0 show support-request ${ds_id}
0 agent actions ${ds_id}
0 set ${ds_id} note=direct
0 agent set ${ds_id} severity=high
0 attest ${ds_id} :checked
3 agent attest ${ds_id} :checked
0 comment ${ds_id} from the smoke
0 attach ${ds_id} ${work}/ds-attach.txt
0 retract ${ds_id} note
0 dispute ${ds_id} severity --reason smoke
0 new support-request --title direct-new
0 process sign support-request
0 verify ${ds_id}
0 witness ${ds_id} --key ${work}/witness_ckey
0 set ${ds_id} repo=ds-repo
0 probe ${ds_id} --command true
0 review --yes
0 sign ${ds_id}
0 rollout ds-proj --population products --period 2026-W49
0 recur ds-proj --period 2026-W49
EOF
}
if [ -z "${ds_id}" ]; then
  fail "direct: no ticket was minted in the served store" "${work}/ds-new.err"
elif ! wait_on "${ds_pid}" 30 sh -c "curl -s -o /dev/null -w '%{http_code}' '${ds_url}/v1/heads' | grep -q 401"; then
  fail "direct: the server did not come up" "${work}/ds-serve.out"
else
  # The published definition of the store waits for its first signature, so
  # the mode has an item to show. Its screen needs stty and the terminal.
  if command -v script > /dev/null 2>&1; then
    cat > "${work}/ds-pick.sh" <<EOF
cd '${dcfg}'
stty rows 40 columns 100
env -u TIK_ROOT -u TIK_KEY -u TIK_ACTOR XDG_STATE_HOME='${dstate}' XDG_CONFIG_HOME='${dcfg}' \\
  TERM=xterm TIK_STORE=direct '${bin}' review --pick
echo "exit=\$?"
stty -a
EOF
    # several keys, since a slow start would miss a single early one
    (for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 1; printf q; done) | {
      if [ "$(uname)" = Darwin ]; then
        script -q /dev/null sh "${work}/ds-pick.sh"
      else
        script -qec "sh '${work}/ds-pick.sh'" /dev/null
      fi
    } > "${work}/ds-pick.out" 2>&1 || true
    if grep -q '1049h' "${work}/ds-pick.out" && grep -q 'exit=0' "${work}/ds-pick.out" \
      && grep -Eq '(^|[ ;])echo([ ;]|$)' "${work}/ds-pick.out"; then
      ok "direct: tik review --pick opens its screen and gives the terminal back"
    else
      fail "direct: tik review --pick did not open or restore the terminal" "${work}/ds-pick.out"
    fi
  elif [ -n "${CI:-}" ]; then
    fail "direct: script(1) is not installed, so tik review --pick went unchecked" /dev/null
  else
    echo "SKIPPED direct: tik review --pick needs script(1)"
  fi
  direct_verbs > "${work}/ds-verbs.txt"
  while read -r want line; do
    # shellcheck disable=SC2086 # each line is one verb with its words
    code=0
    as_direct ${line} > "${work}/ds-verb.out" 2>&1 || code=$?
    if [ "${code}" -eq "${want}" ]; then
      ok "direct: tik ${line%% *} against the server (exit ${code})"
    else
      echo "exit ${code}, expected ${want}" >> "${work}/ds-verb.out"
      fail "direct: tik ${line}" "${work}/ds-verb.out" "${work}/ds-serve.out"
    fi
  done < "${work}/ds-verbs.txt"
  find "${dstate}/tik" -type f ! \( -path "${dstate}/tik/clone-locks/*" -size 0 \) \
    > "${work}/ds-state.out" 2>/dev/null || true
  if [ ! -s "${work}/ds-state.out" ]; then
    ok "direct: no file under XDG_STATE_HOME/tik after every verb but an empty checkout lock"
  else
    fail "direct: files under XDG_STATE_HOME/tik" "${work}/ds-state.out"
  fi
  kill "${ds_pid}" 2>/dev/null || true
  wait "${ds_pid}" 2>/dev/null || true
  while read -r _ line; do
    # shellcheck disable=SC2086 # each line is one verb with its words
    code=0
    as_direct ${line} > "${work}/ds-down.out" 2>&1 || code=$?
    if [ "${code}" -eq 69 ] && grep -q "${ds_url}" "${work}/ds-down.out"; then
      ok "direct: tik ${line%% *} exits 69 when the server is stopped"
    else
      echo "exit ${code}" >> "${work}/ds-down.out"
      fail "direct: tik ${line} with the server stopped" "${work}/ds-down.out"
    fi
  done < "${work}/ds-verbs.txt"
fi
kill "${ds_pid}" 2>/dev/null || true

if [ "${failures}" -gt 0 ]; then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "all checks passed"
